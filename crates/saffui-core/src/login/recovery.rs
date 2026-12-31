//! The recovery codes of a person: they draw a set beside the factor they
//! hold, from their page, and an administrator voids it.

use std::net::IpAddr;

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::device::DeviceMark;
use super::enroll::{
    Reach, begin_factor_change, close_sessions_of_factor_change, describe_removal,
    settle_ended_sessions,
};
use super::session::{
    AuthenticationMethod, FactorKind, Session, SessionTicket, read_answering_session,
};
use super::steps::password::verify_password;
use super::steps::recovery::draw_recovery_codes;
use super::store::RecoveryCodes;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::directory::Person;
use crate::directory::notice::{Change, tell_person};
use crate::error::{ErrorCode, Failure};
use crate::oidc::discovery::name_issuer;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;
use crate::tenancy::resolve::resolve_realm;

/// What became of a draw asked from the page of the account.
#[derive(Debug)]
pub enum RecoveryDraw {
    /// The codes, as the person types them: shown this once.
    Drawn(Vec<Secret>),
    /// No password came with the form: nothing is counted, nothing is drawn.
    PasswordAsked,
}

fn require_session() -> Failure {
    Failure::new(ErrorCode::SessionRequired)
}

/// The session a ticket proves, when it answers for a person who holds a
/// factor: recovery codes stand beside one.
async fn read_session_beside_factor(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<Session, Failure> {
    let read = read_answering_session(app, work, ticket)
        .await?
        .ok_or_else(require_session)?;
    if !read.held.holds_any() {
        return Err(Failure::new(ErrorCode::RecoveryCodesNeedFactor));
    }
    Ok(read.session)
}

/// The person who asks from their page, as long as they may still sign in.
async fn find_asking_person(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<Person, Failure> {
    let session = read_session_beside_factor(app, work, ticket).await?;
    work.read_person(session.person)
        .await?
        .filter(|person| person.enabled)
        .ok_or_else(require_session)
}

/// How many recovery codes the person signed in has left, and when they were
/// drawn; none when they hold no set.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session that
/// answers for its person, [`ErrorCode::RecoveryCodesNeedFactor`] when they
/// hold no other factor, or the storage failure.
pub async fn describe_my_recovery_codes(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<Option<RecoveryCodes>, Failure> {
    let ticket = ticket.ok_or_else(require_session)?;
    let (_, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin_snapshot(scope).await?;
    let person = find_asking_person(app, work.as_mut(), ticket).await?;
    Ok(work.read_recovery_codes(person.id).await?)
}

/// Draws the recovery codes of the person signed in, once they gave their
/// password again, in place of every code left of the set drawn at `shown`,
/// the one their page showed them. What suspends their codes stays.
///
/// # Errors
///
/// As [`describe_my_recovery_codes`], [`ErrorCode::SignInFailed`] or
/// [`ErrorCode::HashingBusy`] as a sign-in does, [`ErrorCode::Conflict`] when
/// the set is not the one shown, and [`ErrorCode::CryptoUnavailable`] while the
/// mail that tells them cannot be sealed: nothing is drawn.
pub async fn draw_my_recovery_codes(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
    password: Option<Secret>,
    shown: Option<OffsetDateTime>,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<RecoveryDraw, Failure> {
    let ticket = ticket.ok_or_else(require_session)?;
    let (_, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin_snapshot(scope).await?;
    let person = find_asking_person(app, work.as_mut(), ticket).await?;
    // No transaction is held while the password is hashed.
    drop(work);
    let Some(password) = password.filter(|typed| !typed.expose().is_empty()) else {
        return Ok(RecoveryDraw::PasswordAsked);
    };
    let proven = verify_password(
        app,
        scope,
        &person.username,
        password,
        caller,
        known_browsers,
    )
    .await?;
    if proven.person.id != person.id {
        return Err(Failure::new(ErrorCode::SignInFailed));
    }
    let (codes, digests) = draw_recovery_codes(app, scope, person.id)?;
    replace_codes_of(app, scope, ticket, person.id, shown, &digests).await?;
    Ok(RecoveryDraw::Drawn(codes))
}

/// Keeps `digests` in place of the codes of `person`, held from the first
/// statement to the commit: the session, the factor and the set shown are
/// read again under that lock.
async fn replace_codes_of(
    app: &App,
    scope: RealmScope,
    ticket: &SessionTicket,
    person: Uuid,
    shown: Option<OffsetDateTime>,
    digests: &[Vec<u8>],
) -> Result<(), Failure> {
    let mut work = begin_factor_change(app, scope, person).await?;
    let session = read_session_beside_factor(app, work.as_mut(), ticket).await?;
    let replaced = work.read_recovery_codes(person).await?;
    if replaced.map(|set| set.drawn_at) != shown {
        return Err(Failure::new(ErrorCode::Conflict));
    }
    work.replace_recovery_codes(person, digests, app.now())
        .await?;
    let mut drawn = json!({
        "kind": FactorKind::RecoveryCodes.name(),
        "person_id": person.to_string(),
        "session_id": session.id.to_string(),
        "codes": digests.len(),
        // Exact: a code is spent for good only by who takes the person.
        "codes_voided": replaced.map_or(0, |set| set.left),
    });
    let notice = tell_person(app, work.as_mut(), person, Change::CodesDrawn).await?;
    notice.describe_in(&mut drawn);
    record_event(app, work.as_mut(), EventKind::AuthenticatorEnrolled, drawn).await?;
    work.commit().await?;
    Ok(())
}

/// Voids the recovery codes of a person, on behalf of an administrator, and
/// ends the sessions one of them opened: a set whose last code is spent is
/// voided too, for no session it opened to answer any more. It resumes no
/// suspended code. What the commit leaves is settled after it: a caller that
/// may drop the call runs it as a task.
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`] for nobody of the realm,
/// [`ErrorCode::RecoveryCodesNotFound`] when the person holds no set, or the
/// storage failure, which voids nothing.
pub async fn void_person_recovery_codes(
    app: &App,
    caller: &AdminCaller,
    person: Uuid,
) -> Result<(), Failure> {
    let mut work = begin_factor_change(app, caller.scope, person).await?;
    work.read_person(person)
        .await?
        .ok_or(Failure::new(ErrorCode::PersonNotFound))?;
    let voided = work
        .delete_recovery_codes(person)
        .await?
        .ok_or(Failure::new(ErrorCode::RecoveryCodesNotFound))?;
    let held = work.read_held_factors(person).await?;
    let issuer = name_issuer(&app.settings, &caller.realm);
    let reach = Reach::ProvenWith(&[AuthenticationMethod::RecoveryCode]);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person, reach).await?;
    let mut told = describe_removal(caller, FactorKind::RecoveryCodes, person, &held, &closed);
    told["codes_voided"] = json!(voided);
    let notice = tell_person(app, work.as_mut(), person, Change::CodesVoided).await?;
    notice.describe_in(&mut told);
    record_event(app, work.as_mut(), EventKind::AuthenticatorRemoved, told).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::{
        RecoveryDraw, describe_my_recovery_codes, draw_my_recovery_codes, replace_codes_of,
        void_person_recovery_codes,
    };
    use crate::authz::admin::AdminCaller;
    use crate::authz::capability::Capability;
    use crate::error::ErrorCode;
    use crate::login::enroll::tests::{
        Proven, answers, count_one_more_code, read_last_event, use_session,
    };
    use crate::login::enroll::{remove_security_keys, remove_totp};
    use crate::login::session::{FactorKind, SessionTicket};
    use crate::login::store::RecoveryCodes;
    use crate::oidc::scenario::{PASSWORD, Scenario};
    use crate::secret::Secret;
    use crate::testkit::drive::complete;

    /// `ada`, and the session her application opened.
    fn start_beside_application() -> (Scenario, SessionTicket) {
        let scenario = Scenario::start();
        let secret = scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
        let owner = scenario.sign_in_with_code(&secret);
        scenario.clock.advance(Duration::from_secs(30));
        (scenario, owner)
    }

    fn describe(
        scenario: &Scenario,
        ticket: Option<&SessionTicket>,
    ) -> Result<Option<RecoveryCodes>, ErrorCode> {
        complete(describe_my_recovery_codes(&scenario.app, "acme", ticket))
            .map_err(|failure| failure.code)
    }

    /// Asks for a draw in place of `shown`, with `password` when there is one.
    fn draw(
        scenario: &Scenario,
        ticket: Option<&SessionTicket>,
        password: Option<&str>,
        shown: Option<&RecoveryCodes>,
    ) -> Result<RecoveryDraw, ErrorCode> {
        let password = password.map(|typed| Secret::new(typed.as_bytes().to_vec()));
        let shown = shown.map(|set| set.drawn_at);
        let app = &scenario.app;
        complete(draw_my_recovery_codes(
            app,
            "acme",
            ticket,
            password,
            shown,
            None,
            &[],
        ))
        .map_err(|failure| failure.code)
    }

    fn void(scenario: &Scenario) -> Result<(), ErrorCode> {
        void_as(scenario, &scenario.name_operator(&[Capability::UserWrite]))
    }

    fn void_as(scenario: &Scenario, operator: &AdminCaller) -> Result<(), ErrorCode> {
        let (app, ada) = (&scenario.app, scenario.find_ada());
        complete(void_person_recovery_codes(app, operator, ada)).map_err(|failure| failure.code)
    }

    /// Signs `ada` in with a recovery code, and uses the session it opened.
    fn use_code(scenario: &Scenario, code: &str) -> Proven {
        use_session(
            scenario,
            scenario
                .sign_in_with_recovery_code(code)
                .expect("a right code"),
        )
    }

    #[test]
    fn a_draw_asks_for_a_session_two_factors_opened_and_for_the_password() {
        let scenario = Scenario::start();
        let refuse = |ticket: Option<&SessionTicket>| {
            let drawn = draw(&scenario, ticket, Some(PASSWORD), None).map(|_| ());
            assert_eq!(describe(&scenario, ticket).map(|_| ()), drawn);
            drawn
        };
        let alone = scenario.sign_in("openid").ticket;
        assert_eq!(refuse(None), Err(ErrorCode::SessionRequired));
        assert_eq!(
            refuse(Some(&alone)),
            Err(ErrorCode::RecoveryCodesNeedFactor)
        );
        let secret = scenario.enroll_authenticator(&alone);
        assert_eq!(refuse(Some(&alone)), Err(ErrorCode::SessionRequired));

        // No password is no guess: with four wrong ones, the name is not
        // locked. With five it is.
        let owner = scenario.sign_in_with_code(&secret);
        let ask = |password: Option<&str>| draw(&scenario, Some(&owner), password, None);
        for absent in [None, Some(""), None] {
            let asked = ask(absent);
            assert!(
                matches!(asked, Ok(RecoveryDraw::PasswordAsked)),
                "{asked:?}"
            );
        }
        for wrong in [4, 5] {
            assert_eq!(
                describe(&scenario, Some(&owner)),
                Ok(None),
                "nothing is drawn"
            );
            for _ in 0..wrong {
                let refused = ask(Some("not the password")).map(|_| ());
                assert_eq!(refused, Err(ErrorCode::SignInFailed));
            }
            let drawn = ask(Some(PASSWORD)).map(|_| ());
            if wrong == 4 {
                assert_eq!(drawn, Ok(()));
                assert_eq!(void(&scenario), Ok(()));
            } else {
                assert_eq!(drawn, Err(ErrorCode::SignInFailed), "the name is locked");
            }
        }

        scenario.storage.disable_person("ada");
        assert_eq!(refuse(Some(&owner)), Err(ErrorCode::SessionRequired));
    }

    /// No code reaches the chain.
    #[test]
    fn a_draw_voids_the_codes_left_and_stops_no_session() {
        let (scenario, owner) = start_beside_application();
        let first = scenario.draw_recovery_codes(&owner);
        let mut by_code = use_code(&scenario, &first[0]);
        let left = describe(&scenario, Some(&owner))
            .expect("a set")
            .expect("a set");
        assert_eq!(left.left, 9);
        scenario.clock.advance(Duration::from_mins(1));

        // From the session a code opened, as from any that two factors did.
        let shown = Some(&left);
        let drawn = draw(&scenario, Some(&by_code.ticket), Some(PASSWORD), shown);

        let drawn = drawn.expect("a draw");
        let said = format!("{drawn:?}");
        let RecoveryDraw::Drawn(codes) = drawn else {
            panic!("the password came with it");
        };
        let second: Vec<String> = codes
            .iter()
            .map(|code| String::from_utf8_lossy(code.expose()).into_owned())
            .collect();
        let told = read_last_event(&scenario, "authenticator.enrolled");
        let expected = json!({
            "kind": "recovery_codes",
            "person_id": scenario.find_ada(),
            "session_id": by_code.ticket.session,
            "codes": 10,
            "codes_voided": 9,
            "notice_queued": false,
            "notice_withheld": "mail_off",
        });
        assert_eq!(told["payload"], expected);
        assert_eq!(second.len(), 10);
        for code in &second {
            assert!(!first.contains(code) && !said.contains(code), "{said}");
            assert!(!told.to_string().contains(code), "{told}");
        }
        assert!(answers(&scenario, &mut by_code), "it answers still");
        let voided = scenario.sign_in_with_recovery_code(&first[1]);
        assert_eq!(voided.map(|_| ()), Err(ErrorCode::CodeRejected));
        assert!(scenario.sign_in_with_recovery_code(&second[0]).is_ok());
    }

    #[test]
    fn a_draw_takes_the_place_of_the_set_its_page_showed_and_of_no_other() {
        let (scenario, owner) = start_beside_application();
        let owner = Some(&owner);
        let ask = |shown: Option<&RecoveryCodes>| {
            draw(&scenario, owner, Some(PASSWORD), shown).map(|_| ())
        };
        let show = || describe(&scenario, owner).expect("a session");
        let conflict = Err(ErrorCode::Conflict);
        assert_eq!(ask(None), Ok(()));
        let first = show();
        scenario.clock.advance(Duration::from_secs(1));
        assert_eq!(ask(None), conflict, "sent again, or from a page left open");
        assert_eq!(show(), first, "nothing is replaced");

        assert_eq!(ask(first.as_ref()), Ok(()));
        let second = show();
        assert_ne!(second, first);
        assert_eq!(ask(first.as_ref()), conflict, "from another page");
        assert_eq!(show(), second);
    }

    #[test]
    fn a_set_all_spent_is_drawn_again_and_its_last_code_opened_a_session_that_answers() {
        let (scenario, owner) = start_beside_application();
        let mut last = None;
        for code in scenario.draw_recovery_codes(&owner) {
            last = Some(use_code(&scenario, &code));
        }
        let spent = describe(&scenario, Some(&owner))
            .expect("a session")
            .expect("a set");
        assert_eq!(spent.left, 0);
        assert!(answers(&scenario, last.as_mut().expect("the last")));

        let drawn = draw(&scenario, Some(&owner), Some(PASSWORD), Some(&spent));

        assert!(matches!(drawn, Ok(RecoveryDraw::Drawn(_))), "{drawn:?}");
    }

    /// The session ends while the password is hashed.
    #[test]
    fn a_draw_reads_its_session_again_as_it_replaces_the_codes() {
        let (scenario, owner) = start_beside_application();
        let (app, scope, ada) = (&scenario.app, scenario.scope, scenario.find_ada());
        let digests = [vec![7; 32]];
        scenario.end_session(&owner);

        let drawn = complete(replace_codes_of(app, scope, &owner, ada, None, &digests));

        assert_eq!(
            drawn.map_err(|failure| failure.code),
            Err(ErrorCode::SessionRequired)
        );
        assert_eq!(void(&scenario), Err(ErrorCode::RecoveryCodesNotFound));
    }

    #[test]
    fn neither_a_draw_nor_the_end_of_a_set_resumes_what_was_counted() {
        let (scenario, owner) = start_beside_application();
        let ada = scenario.find_ada();
        for _ in 0..3 {
            count_one_more_code(&scenario, ada);
        }

        scenario.draw_recovery_codes(&owner);
        assert_eq!(count_one_more_code(&scenario, ada), 4);
        assert_eq!(void(&scenario), Ok(()));
        assert_eq!(count_one_more_code(&scenario, ada), 5);
    }

    #[test]
    fn a_set_is_voided_spent_or_not_with_the_sessions_its_codes_opened_and_no_other() {
        for spent in [1, 10] {
            let (scenario, owner) = start_beside_application();
            let operator = scenario.name_operator(&[Capability::UserWrite]);
            let void = || void_as(&scenario, &operator);
            assert_eq!(void(), Err(ErrorCode::RecoveryCodesNotFound));
            let codes = scenario.draw_recovery_codes(&owner);
            let mut by_application = use_session(&scenario, owner);
            for code in &codes[1..spent] {
                assert!(scenario.sign_in_with_recovery_code(code).is_ok());
            }
            let mut by_code = use_code(&scenario, &codes[0]);

            assert_eq!(void(), Ok(()));

            assert!(!answers(&scenario, &mut by_code), "{spent}");
            assert!(answers(&scenario, &mut by_application), "{spent}");
            let told = read_last_event(&scenario, "authenticator.removed")["payload"].clone();
            assert_eq!(told["kind"], "recovery_codes");
            assert_eq!(told["actor"], json!({ "client_id": "operator" }));
            assert_eq!(told["factors_left"], json!(["totp"]));
            assert_eq!(told["codes_voided"], 10 - spent);
            assert_eq!(told["sessions_ended"], spent + 1, "one of them offline");
            let ended = told["ended_session_ids"].as_array().expect("a list");
            for session in [by_code.ticket.session, by_code.offline] {
                assert!(ended.contains(&json!(session)), "{told}");
            }
        }
    }

    /// The codes go with the last factor alone, whichever it is, and end what
    /// they opened with it.
    #[test]
    fn the_codes_go_with_the_last_factor_and_with_no_other() {
        for application_first in [true, false] {
            let (scenario, owner) = start_beside_application();
            scenario.enroll_security_key(&owner, "k1");
            let codes = scenario.draw_recovery_codes(&owner);
            let mut by_code = use_code(&scenario, &codes[0]);
            let caller = scenario.name_operator(&[Capability::UserWrite]);
            let (app, ada) = (&scenario.app, scenario.find_ada());
            let remove = |application: bool| {
                let removed = if application {
                    complete(remove_totp(app, &caller, ada))
                } else {
                    complete(remove_security_keys(app, &caller, ada))
                };
                removed.expect("removed");
                read_last_event(&scenario, "authenticator.removed")["payload"].clone()
            };

            let told = remove(application_first);
            assert_eq!(told["recovery_codes_voided"], 0);
            assert!(answers(&scenario, &mut by_code), "{application_first}");

            let told = remove(!application_first);
            assert_eq!(told["factors_left"], json!([]));
            assert_eq!(told["recovery_codes_voided"], 9);
            let ended = told["ended_session_ids"].as_array().expect("a list");
            for session in [by_code.ticket.session, by_code.offline] {
                assert!(ended.contains(&json!(session)), "{told}");
            }
            assert!(!answers(&scenario, &mut by_code));
            let left = void_as(&scenario, &caller);
            assert_eq!(left, Err(ErrorCode::RecoveryCodesNotFound));
        }
    }

    /// Eleven codes in a row counted against the person, before either change.
    #[test]
    fn an_application_set_up_or_taken_away_resumes_the_codes() {
        for set_up in [true, false] {
            let scenario = Scenario::start();
            let owner = scenario.sign_in("openid").ticket;
            scenario.enroll_security_key(&owner, "k1");
            let owner = scenario.sign_in_with_key("k1", 1);
            if !set_up {
                scenario.enroll_authenticator(&owner);
            }
            let codes = scenario.draw_recovery_codes(&owner);
            let ada = scenario.find_ada();
            for _ in 0..11 {
                count_one_more_code(&scenario, ada);
            }
            let suspended = scenario.sign_in_with_recovery_code(&codes[0]);
            assert_eq!(suspended.map(|_| ()), Err(ErrorCode::CodeRejected));

            if set_up {
                scenario.enroll_authenticator(&owner);
            } else {
                let caller = scenario.name_operator(&[Capability::UserWrite]);
                complete(remove_totp(&scenario.app, &caller, ada)).expect("removed");
            }

            assert!(
                scenario.sign_in_with_recovery_code(&codes[0]).is_ok(),
                "{set_up}"
            );
        }
    }

    /// The factor goes and its codes stay, as a node that knows none of them
    /// leaves them.
    #[test]
    fn a_set_left_without_a_factor_proves_nothing_and_goes_as_the_next_is_set_up() {
        for by_key in [false, true] {
            let (scenario, owner) = start_beside_application();
            let codes = scenario.draw_recovery_codes(&owner);
            let mut by_code = use_code(&scenario, &codes[0]);
            let refuse_next = || {
                let refused = scenario.sign_in_with_recovery_code(&codes[1]);
                let refused = refused.map(|_| ());
                assert_eq!(refused, Err(ErrorCode::CodeRejected), "{by_key}");
            };

            scenario.erase_factor(FactorKind::Application);

            assert!(!answers(&scenario, &mut by_code));
            refuse_next();
            let alone = scenario.sign_in("openid").ticket;
            if by_key {
                scenario.enroll_security_key(&alone, "k1");
            } else {
                scenario.enroll_authenticator(&alone);
            }
            let told = read_last_event(&scenario, "authenticator.enrolled");
            assert_eq!(told["payload"]["recovery_codes_voided"], 9, "{by_key}");
            assert_eq!(
                describe(&scenario, Some(&alone)),
                Err(ErrorCode::SessionRequired)
            );
            assert_eq!(void(&scenario), Err(ErrorCode::RecoveryCodesNotFound));
            refuse_next();
            assert!(!answers(&scenario, &mut by_code), "{by_key}");
        }
    }
}

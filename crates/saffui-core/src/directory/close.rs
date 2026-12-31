//! Closing the account of a person, and reopening it: an administrator says
//! whether they may sign in, and ends every session they had. As it reopens,
//! they may set another password.

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::check_password_bounds;
use super::create::translate_hashing_failure;
use super::mail::render_password_given;
use super::notice::{NOTICE_LIFETIME, Notice, Withheld, judge_address};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::capability::{Capability, check_capabilities_held};
use crate::authz::roles::describe_actor;
use crate::error::{ErrorCode, Failure};
use crate::events::outbox::seal_rendered_mail;
use crate::events::{MailPurpose, OutboxMessage};
use crate::login::enroll::{Reach, close_sessions_of_factor_change, settle_ended_sessions};
use crate::login::session::AuthenticationMethod;
use crate::oidc::discovery::name_issuer;
use crate::secret::Secret;
use crate::settings::MailService;

/// Closes the account of a person for an administrator, and ends every
/// session of theirs, offline ones included. One another request holds is
/// passed over and named, and ends once the account is closed. An account
/// closed already is closed again: what remained ends, and the event says who
/// asked, and that it was not open. What the commit leaves is settled after it:
/// a caller that may drop the call runs it as a task.
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`], or the storage failure, which
/// closes nothing.
pub async fn disable_person(app: &App, caller: &AdminCaller, person: Uuid) -> Result<(), Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    // First, holding nothing, as the order of the locks has it.
    work.take_offline_grant_turn(person).await?;
    let Some(was_open) = work.set_person_enabled(person, false).await? else {
        return Err(Failure::new(ErrorCode::PersonNotFound));
    };
    let issuer = name_issuer(&app.settings, &caller.realm);
    let reach = Reach::ProvenWith(&AuthenticationMethod::ALL);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person, reach).await?;
    let mut told = closed.describe_ends(person);
    told["actor"] = describe_actor(caller);
    told["was_open"] = json!(was_open);
    record_event(app, work.as_mut(), EventKind::PersonDisabled, told).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

/// Another password for a person, hashed, and the mail that tells them of it,
/// sealed, or why they are not written to.
struct GivenPassword {
    phc: String,
    set_at: OffsetDateTime,
    notice: Result<OutboxMessage, Withheld>,
}

/// Judges another password for a person whose account is closed, then hashes
/// it, holding no transaction meanwhile. What is refused costs no hash.
async fn prepare_password(
    app: &App,
    caller: &AdminCaller,
    person: Uuid,
    password: Secret,
) -> Result<GivenPassword, Failure> {
    check_capabilities_held(&caller.client.capabilities, &[Capability::PasswordWrite])?;
    check_password_bounds(password.expose())?;
    let scope = caller.scope;
    let share = app.hashing_shares.take(scope.realm(), None);
    let share = share.ok_or(Failure::new(ErrorCode::HashingBusy))?;
    let mut work = app.storage.begin(scope).await?;
    let known = work.read_person(person).await?;
    let known = known.ok_or(Failure::new(ErrorCode::PersonNotFound))?;
    if known.enabled {
        return Err(Failure::new(ErrorCode::PersonAlreadyEnabled));
    }
    // Where no mail can be sent, the account reopens all the same.
    let mailbox = match app.settings.mail {
        MailService::Served => judge_address(known.email.as_deref(), known.email_verified),
        MailService::Off => Err(Withheld::MailOff),
    };
    let recipient = match mailbox {
        Ok(mailbox) => {
            let locales = work.read_mail_locales(person).await?;
            Ok((mailbox, locales, work.read_data_key().await?))
        }
        Err(why) => Err(why),
    };
    work.abandon().await;

    let hashing = app.hasher.hash_password(password, Box::new(share)).await;
    let phc = hashing.map_err(translate_hashing_failure)?;
    let set_at = app.now();
    let notice = match recipient {
        Ok((mailbox, locales, data_key)) => {
            let mail = render_password_given(&locales, &app.settings.public_origin, set_at);
            Ok(seal_rendered_mail(
                app,
                scope,
                data_key.as_ref(),
                (&mailbox, &mail),
                MailPurpose::SecurityNotice,
                NOTICE_LIFETIME,
            )?)
        }
        Err(why) => Err(why),
    };
    Ok(GivenPassword {
        phc,
        set_at,
        notice,
    })
}

/// Reopens the account of a person for an administrator, once every session
/// left is ended: one another request holds is waited for. A password given
/// replaces the one they had, and a mail says so when one can be sent. Of an
/// account that is open, nothing is written, and a password is refused. The
/// caller runs it as [`disable_person`].
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`], or the storage failure, busy past
/// the wait for a session; for a password, [`ErrorCode::CapabilityMissing`],
/// [`ErrorCode::PasswordUnacceptable`], [`ErrorCode::HashingBusy`],
/// [`ErrorCode::PersonAlreadyEnabled`] or, when it is not hashed or its mail
/// not sealed, [`ErrorCode::CryptoUnavailable`] too. Each leaves the account
/// as it was.
pub async fn enable_person(
    app: &App,
    caller: &AdminCaller,
    person: Uuid,
    password: Option<Secret>,
) -> Result<(), Failure> {
    let given = match password {
        Some(password) => Some(prepare_password(app, caller, person, password).await?),
        None => None,
    };
    let mut work = app.storage.begin(caller.scope).await?;
    match work.set_person_enabled(person, true).await? {
        None => return Err(Failure::new(ErrorCode::PersonNotFound)),
        // Reopened while the password was hashed.
        Some(true) if given.is_some() => {
            work.abandon().await;
            return Err(Failure::new(ErrorCode::PersonAlreadyEnabled));
        }
        Some(true) => {
            work.abandon().await;
            return Ok(());
        }
        Some(false) => {}
    }
    if let Some(given) = &given {
        work.write_password(person, &given.phc, given.set_at)
            .await?;
    }
    let issuer = name_issuer(&app.settings, &caller.realm);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person, Reach::Every).await?;
    let mut told = closed.describe_ends(person);
    told["actor"] = describe_actor(caller);
    told["password_replaced"] = json!(given.is_some());
    told["notice_queued"] = json!(false);
    if let Some(given) = given {
        let notice = match given.notice {
            Ok(message) => {
                work.insert_outbox_message(&message).await?;
                Notice::digest_queued(app, message.id)
            }
            Err(why) => Notice::Withheld(why),
        };
        notice.describe_in(&mut told);
    }
    record_event(app, work.as_mut(), EventKind::PersonEnabled, told).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::task::{Context, Waker};

    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{disable_person, enable_person};
    use crate::authz::admin::AdminCaller;
    use crate::authz::capability::Capability;
    use crate::authz::grants::{GrantTerms, RoleHolder, grant_role};
    use crate::authz::relations::{
        RelationTuple, read_object, read_subject, write_relation, write_relation_schema,
    };
    use crate::authz::roles::{NewRole, create_role};
    use crate::clients::store::ListWindow;
    use crate::consent::manage::{list_person_consents, withdraw_person_consent};
    use crate::directory::Person;
    use crate::directory::create::tests::CountingHasher;
    use crate::directory::notice::tests::digest_mail;
    use crate::error::ErrorCode::{
        self, CapabilityMissing, HashingBusy, PasswordReplaced, PasswordUnacceptable,
        PersonAlreadyEnabled, PersonNotFound, RecoveryCodesNotFound, SignInFailed,
    };
    use crate::events::{Channel, MailPurpose};
    use crate::login::enroll::tests::{answers, is_revoked, read_last_event, use_session};
    use crate::login::enroll::{remove_security_keys, remove_totp};
    use crate::login::flow::{
        FirstStep, finish_sign_in_with_code, sign_in_by_link, sign_in_with_password,
    };
    use crate::login::recovery::void_person_recovery_codes;
    use crate::oidc::authorize::Authorization;
    use crate::oidc::errors::OAuthError;
    use crate::oidc::scenario::{PASSWORD, Scenario};
    use crate::ports::storage::StorageUnavailable::Unreachable;
    use crate::secret::Secret;
    use crate::settings::MailService;
    use crate::testkit::crypto::HoldingHasher;
    use crate::testkit::delivery::{RecordingMailer, run_unhurried_pass};
    use crate::testkit::drive::complete;

    const NEXT: &str = "a horse with another battery";

    fn disable(scenario: &Scenario, caller: &AdminCaller, person: Uuid) -> Result<(), ErrorCode> {
        let closed = disable_person(&scenario.app, caller, person);
        complete(closed).map_err(|failure| failure.code)
    }

    fn enable(scenario: &Scenario, caller: &AdminCaller, person: Uuid) -> Result<(), ErrorCode> {
        let reopened = enable_person(&scenario.app, caller, person, None);
        complete(reopened).map_err(|failure| failure.code)
    }

    /// Reopens the account of `person` with the password `typed`.
    fn give(
        scenario: &Scenario,
        caller: &AdminCaller,
        person: Uuid,
        typed: &str,
    ) -> Result<(), ErrorCode> {
        let password = Some(Secret::new(typed.as_bytes().to_vec()));
        let given = enable_person(&scenario.app, caller, person, password);
        complete(given).map_err(|failure| failure.code)
    }

    fn type_password(scenario: &Scenario, typed: &str) -> Result<FirstStep, ErrorCode> {
        let (app, typed) = (&scenario.app, Secret::new(typed.as_bytes().to_vec()));
        let signed_in = sign_in_with_password(app, scenario.scope, "ada", typed, None, &[]);
        complete(signed_in).map_err(|failure| failure.code)
    }

    /// Changes `ada` where they are kept.
    fn change_ada(scenario: &Scenario, change: impl FnOnce(&mut Person)) {
        scenario.storage.touch_state(|state| {
            let mut persons = state.persons.values_mut().flatten();
            let ada = persons.find(|person| person.username == "ada");
            change(ada.expect("ada"));
        });
    }

    /// `acme` on a node that sends mail, `ada`, whose address is verified, and
    /// who may set another password as it reopens their account.
    fn start_mailing() -> (Scenario, AdminCaller, Uuid) {
        let mut scenario = Scenario::start();
        scenario.app.settings.mail = MailService::Served;
        change_ada(&scenario, |ada| ada.email_verified = true);
        let caller = scenario.name_operator(&[Capability::UserWrite, Capability::PasswordWrite]);
        let ada = scenario.find_ada();
        (scenario, caller, ada)
    }

    /// What the last event of `kind` says, whole.
    fn read_told(scenario: &Scenario, kind: &str) -> Value {
        read_last_event(scenario, kind)["payload"].clone()
    }

    fn describe(by: &str, person: Uuid, ended: &[Uuid], held: &[Uuid], notices: usize) -> Value {
        json!({
            "actor": { "client_id": by },
            "person_id": person,
            "ended_session_ids": ended,
            "sessions_ended": ended.len(),
            "sessions_held": held.len(),
            "held_session_ids": held,
            "backchannel_notices_queued": notices,
            "backchannel_clients_untold": 0,
            "backchannel_notices_deferred": 0,
        })
    }

    /// As [`describe`], of an account `operator` reopened, holding no session:
    /// with another password, the mail that says so, or why there is none.
    fn describe_reopening(
        person: Uuid,
        ended: &[Uuid],
        notices: usize,
        mailed: Option<Result<Uuid, &str>>,
    ) -> Value {
        let mut told = describe("operator", person, ended, &[], notices);
        told["password_replaced"] = json!(mailed.is_some());
        told["notice_queued"] = json!(matches!(mailed, Some(Ok(_))));
        match mailed {
            Some(Ok(mail)) => told["notice_digest"] = json!(digest_mail(mail)),
            Some(Err(why)) => told["notice_withheld"] = json!(why),
            None => {}
        }
        told
    }

    /// Browser or offline, each ends but the one whose end fails, which a
    /// second request ends, written in the name of whoever asked for it.
    #[test]
    fn closing_an_account_ends_every_session_and_a_second_request_what_remained() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let mut used = use_session(&scenario, scenario.sign_in("openid").ticket);
        scenario.grant_in_session("posted", "openid", None, &used.ticket);
        let held = use_session(&scenario, scenario.sign_in("openid").ticket);
        let ada = scenario.find_ada();
        let first = scenario.name_administrator("first", &[Capability::UserWrite]);
        let second = scenario.name_administrator("second", &[Capability::UserWrite]);
        assert!(answers(&scenario, &mut used));
        scenario.storage.hold_session(held.offline);
        scenario.storage.fail_marked_endings(&[Unreachable]);

        assert_eq!(disable(&scenario, &first, ada), Ok(()));

        let mut ended = [used.ticket.session, used.offline, held.ticket.session];
        ended.sort_unstable();
        let mut expected = describe("first", ada, &ended, &[held.offline], 1);
        expected["was_open"] = json!(true);
        assert_eq!(read_told(&scenario, "person.disabled"), expected);
        assert_eq!(scenario.read_notices().len(), 1, "their client is told");
        assert!(!answers(&scenario, &mut used));
        let tokens = [&used.refresh_token, &held.refresh_token];
        assert_eq!(tokens.map(|token| is_revoked(&scenario, token)), [true; 2]);
        let active = scenario.storage.count_active_sessions(ada);
        assert_eq!(active, 1, "the one whose end failed");

        assert_eq!(disable(&scenario, &second, ada), Ok(()));

        let mut expected = describe("second", ada, &[], &[held.offline], 0);
        expected["was_open"] = json!(false);
        assert_eq!(read_told(&scenario, "person.disabled"), expected);
        assert_eq!(scenario.storage.count_active_sessions(ada), 0);
    }

    /// The end of a session held as the account closed failed: active still,
    /// it would answer again were it left as the account reopens.
    #[test]
    fn reopening_an_account_ends_what_remained_and_lets_the_password_sign_in() {
        let scenario = Scenario::start();
        let mut kept = use_session(&scenario, scenario.sign_in("openid").ticket);
        let ada = scenario.find_ada();
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        scenario.storage.hold_session(kept.offline);
        scenario.storage.fail_marked_endings(&[Unreachable]);
        assert_eq!(disable(&scenario, &caller, ada), Ok(()));
        assert_eq!(scenario.storage.count_active_sessions(ada), 1);

        assert_eq!(enable(&scenario, &caller, ada), Ok(()));

        let expected = describe_reopening(ada, &[kept.offline], 0, None);
        assert_eq!(read_told(&scenario, "person.enabled"), expected);
        assert_eq!(scenario.storage.count_active_sessions(ada), 0);
        assert!(!answers(&scenario, &mut kept));
        let mut after = use_session(&scenario, scenario.sign_in("openid").ticket);
        let written = scenario.read_event_kinds();
        assert_eq!(enable(&scenario, &caller, ada), Ok(()), "open already");
        let nobody = Uuid::from_u128(9);
        for refused in [disable, enable].map(|ask| ask(&scenario, &caller, nobody)) {
            assert_eq!(refused, Err(PersonNotFound));
        }
        assert_eq!(scenario.read_event_kinds(), written, "nothing is written");
        assert!(answers(&scenario, &mut after));
    }

    /// A browser session left on a closed account ends as it reopens: the client
    /// it served is told at its address, and the tokens it gave are revoked.
    #[test]
    fn reopening_an_account_tells_the_clients_of_what_remained_and_revokes_its_tokens() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let left = use_session(&scenario, scenario.sign_in("openid").ticket);
        let posted = scenario.grant_in_session("posted", "openid", None, &left.ticket);
        let ada = scenario.find_ada();
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        change_ada(&scenario, |ada| ada.enabled = false);

        assert_eq!(enable(&scenario, &caller, ada), Ok(()));

        let mut ended = [left.ticket.session, left.offline];
        ended.sort_unstable();
        let expected = describe_reopening(ada, &ended, 1, None);
        assert_eq!(read_told(&scenario, "person.enabled"), expected);
        assert_eq!(scenario.read_notices().len(), 1, "their client is told");
        let of_posted = posted.refresh_token.expect("a refresh token");
        let tokens = [&left.refresh_token, &of_posted];
        assert_eq!(tokens.map(|token| is_revoked(&scenario, token)), [true; 2]);
    }

    #[test]
    fn a_password_set_as_an_account_reopens_replaces_the_other_and_a_mail_says_so() {
        let en = "An administrator set a new password for your account on \
            id.example.test on 2026-01-01 at 12:00:00 UTC.\n\n\
            No session opened before works any more. The administrator gives you the new \
            password in another way than by mail.\n\n\
            If you did not expect this, tell your administrator.\n";
        let fr = "Un administrateur a choisi un nouveau mot de passe pour votre compte sur \
            id.example.test le 2026-01-01 \u{e0} 12:00:00 UTC.\n\n\
            Aucune session ouverte avant ne marche plus. L'administrateur vous donne le \
            nouveau mot de passe autrement que par courrier.\n\n\
            Si vous ne vous y attendiez pas, pr\u{e9}venez votre administrateur.\n";
        for (locale, subject, text) in [
            ("en", "Your password was changed", en),
            ("fr", "Votre mot de passe a \u{e9}t\u{e9} chang\u{e9}", fr),
        ] {
            let (scenario, caller, ada) = start_mailing();
            scenario.write_ada_attributes(&json!({ "locale": locale }));
            let storage = scenario.storage.as_ref();
            assert_eq!(disable(&scenario, &caller, ada), Ok(()));

            assert_eq!(give(&scenario, &caller, ada, NEXT), Ok(()));

            let before = type_password(&scenario, PASSWORD).err();
            assert_eq!(before, Some(SignInFailed));
            assert!(type_password(&scenario, NEXT).is_ok());
            let waiting = storage.list_outbox(Channel::Email);
            let lives: Vec<_> = waiting
                .iter()
                .map(|(mail, _)| (mail.purpose, mail.lifetime))
                .collect();
            let notice = Some(MailPurpose::SecurityNotice);
            assert_eq!(lives, [(notice, time::Duration::DAY)]);
            let mailer = RecordingMailer::default();
            let pass = run_unhurried_pass(&scenario.app, storage, Some(&mailer));
            complete(pass).expect("a pass");
            let [mail] = &mailer.read_handed()[..] else {
                panic!("one mail");
            };
            let told = (mail.to.as_str(), mail.subject.as_str(), mail.body.text());
            assert_eq!(told, ("ada@example.org", subject, text));
            let expected = describe_reopening(ada, &[], 0, Some(Ok(mail.id)));
            assert_eq!(read_told(&scenario, "person.enabled"), expected);
        }
    }

    #[test]
    fn an_account_reopens_with_another_password_when_no_mail_reaches_the_person() {
        for why in [
            "address_unverified",
            "no_address",
            "address_unsupported",
            "mail_off",
        ] {
            let (mut scenario, caller, ada) = start_mailing();
            if why == "mail_off" {
                scenario.app.settings.mail = MailService::Off;
            }
            change_ada(&scenario, |ada| match why {
                "address_unverified" => ada.email_verified = false,
                "no_address" => ada.email = None,
                "address_unsupported" => ada.email = Some("ad\u{e0}@example.org".to_owned()),
                _ => {}
            });
            assert_eq!(disable(&scenario, &caller, ada), Ok(()));

            assert_eq!(give(&scenario, &caller, ada, NEXT), Ok(()), "{why}");

            let expected = describe_reopening(ada, &[], 0, Some(Err(why)));
            assert_eq!(read_told(&scenario, "person.enabled"), expected);
            assert!(scenario.storage.list_outbox(Channel::Email).is_empty());
            assert!(type_password(&scenario, NEXT).is_ok(), "{why}");
        }
    }

    #[test]
    fn a_password_that_is_refused_costs_no_hash_and_reopens_nothing() {
        let (mut scenario, caller, ada) = start_mailing();
        let hasher = Arc::new(CountingHasher::default());
        scenario.app.hasher = hasher.clone();
        let support = scenario.name_administrator("support", &[Capability::UserWrite]);
        let open = [&caller, &support].map(|caller| give(&scenario, caller, ada, NEXT));
        assert_eq!(open, [Err(PersonAlreadyEnabled), Err(CapabilityMissing)]);
        assert_eq!(disable(&scenario, &caller, ada), Ok(()));
        let written = scenario.read_event_kinds();

        for (caller, person, typed, refusal) in [
            (&support, ada, NEXT, CapabilityMissing),
            (&support, Uuid::from_u128(9), NEXT, CapabilityMissing),
            (&caller, ada, "1234567", PasswordUnacceptable),
            (&caller, ada, &"a".repeat(1025), PasswordUnacceptable),
            (&caller, Uuid::from_u128(9), NEXT, PersonNotFound),
        ] {
            let refused = give(&scenario, caller, person, typed);
            assert_eq!(refused, Err(refusal));
        }
        let (shares, realm) = (&scenario.app.hashing_shares, scenario.scope.realm());
        let shares: Vec<_> = std::iter::from_fn(|| shares.take(realm, None)).collect();
        assert_eq!(give(&scenario, &caller, ada, NEXT), Err(HashingBusy));
        drop(shares);

        assert_eq!(hasher.0.load(Ordering::SeqCst), 0);
        assert_eq!(scenario.read_event_kinds(), written);
        assert_eq!(give(&scenario, &caller, ada, NEXT), Ok(()), "closed still");
        assert_eq!(hasher.0.load(Ordering::SeqCst), 1);
    }

    /// Reopened by another call while the password is hashed, the account keeps
    /// the one it had, and the caller is told.
    #[test]
    fn a_password_is_hashed_outside_a_unit_of_work_and_an_account_open_by_then_refuses_it() {
        let (mut scenario, caller, ada) = start_mailing();
        let hasher = Arc::new(HoldingHasher::default());
        scenario.app.hasher = hasher.clone();
        assert_eq!(disable(&scenario, &caller, ada), Ok(()));
        hasher.hold_next();
        let password = Some(Secret::new(NEXT.as_bytes().to_vec()));
        let mut giving = pin!(enable_person(&scenario.app, &caller, ada, password));
        let mut context = Context::from_waker(Waker::noop());
        let polled = giving.as_mut().poll(&mut context);
        assert!(polled.is_pending() && hasher.is_reached());
        assert_eq!(scenario.storage.count_live_units_of_work(), 0);
        assert_eq!(enable(&scenario, &caller, ada), Ok(()));
        let written = scenario.read_event_kinds();

        hasher.resume_held();
        let given = complete(giving).map_err(|failure| failure.code);

        assert_eq!(given, Err(PersonAlreadyEnabled));
        assert_eq!(scenario.read_event_kinds(), written);
        assert!(scenario.storage.list_outbox(Channel::Email).is_empty());
        assert!(type_password(&scenario, PASSWORD).is_ok());
    }

    /// Steps 1, 4 and 5 of `docs/admin-api.md` for an account someone else
    /// used, and what the removals of step 4 answer.
    fn close_and_empty(
        scenario: &Scenario,
        caller: &AdminCaller,
        ada: Uuid,
    ) -> [Result<(), ErrorCode>; 3] {
        let app = &scenario.app;
        assert_eq!(disable(scenario, caller, ada), Ok(()));
        let removed = [
            complete(remove_totp(app, caller, ada)),
            complete(remove_security_keys(app, caller, ada)),
            complete(void_person_recovery_codes(app, caller, ada)),
        ];
        let all = ListWindow { first: 0, max: 500 };
        let listed = complete(list_person_consents(app, caller, ada, all, false));
        for listed in listed.expect("the consents").0 {
            let client = &listed.consent.client_id;
            let withdrawn = complete(withdraw_person_consent(app, caller, ada, client));
            withdrawn.expect("a consent withdrawn");
        }
        removed.map(|removed| removed.map_err(|failure| failure.code))
    }

    /// What the chain says was done to `ada` since `operator` last closed their
    /// account, wherever an event names them, and by which client, or what
    /// proved a sign-in.
    fn read_since_closing(scenario: &Scenario, ada: Uuid) -> Vec<String> {
        let (mut told, ada) = (Vec::new(), ada.to_string());
        for event in scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
        {
            let read = |value: &Value| value.as_str().unwrap_or_default().to_owned();
            let (kind, payload) = (read(&event["kind"]), &event["payload"]);
            let related = &payload["relation"];
            let named = [
                read(&payload["person_id"]),
                read(&payload["holder"]["person_id"]),
                read(&related["subject"]).replacen("user:", "", 1),
                read(&related["object"]).replacen("user:", "", 1),
            ];
            if !named.contains(&ada) {
                continue;
            }
            let by = if kind == "session.opened" {
                read(&payload["methods"][0])
            } else {
                read(&payload["actor"]["client_id"])
            };
            let event = format!("{kind} {by}");
            if event == "person.disabled operator" {
                told.clear();
            }
            told.push(event);
        }
        told
    }

    /// `caller` gives `ada` a role, a relation, and another person one to them.
    fn relate_ada(scenario: &Scenario, caller: &AdminCaller, ada: Uuid) {
        let app = &scenario.app;
        let wanted = NewRole {
            name: "auditor",
            client_id: None,
            description: None,
        };
        let role = complete(create_role(app, caller, wanted)).expect("a role");
        let (holder, terms) = (RoleHolder::Person(ada), GrantTerms::default());
        complete(grant_role(app, caller, role.id, holder, terms)).expect("a grant");
        let schema = "definition user {\n  relation manager: user\n}";
        let written = complete(write_relation_schema(app, caller, schema));
        assert!(written.is_ok());
        let ada = format!("user:{ada}");
        for (object, subject) in [("user:grace", ada.as_str()), (&ada, "user:grace")] {
            let tuple = RelationTuple {
                object: read_object(object).expect("an object"),
                relation: "manager".to_owned(),
                subject: read_subject(subject).expect("a subject"),
            };
            complete(write_relation(app, caller, &tuple)).expect("a relation");
        }
    }

    /// The sessions, the factors, the codes and the consent of before are gone,
    /// each step taken on the closed account.
    #[test]
    fn the_steps_written_for_an_account_someone_else_used_leave_them_nothing() {
        let (scenario, caller, ada) = start_mailing();
        scenario.register_partner();
        let partner = scenario.sign_in_and_consent("partner", "openid offline_access");
        let secret = scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
        let mut stolen = use_session(&scenario, scenario.sign_in_with_code(&secret));
        scenario.enroll_security_key(&stolen.ticket, "k1");
        scenario.draw_recovery_codes(&stolen.ticket);
        let owed = type_password(&scenario, PASSWORD);
        assert!(matches!(owed, Ok(FirstStep::SecondFactorRequired(_))));
        let owed = scenario.name_first_factor(ada);

        let removed = close_and_empty(&scenario, &caller, ada);
        assert_eq!(removed, [Ok(()), Ok(()), Err(RecoveryCodesNotFound)]);
        assert_eq!(give(&scenario, &caller, ada, NEXT), Ok(()));

        assert!(!answers(&scenario, &mut stolen));
        let refresh = partner.tokens.refresh_token.expect("a refresh token");
        let refreshed = scenario.refresh_as("partner", &refresh, None).err();
        assert_eq!(refreshed, Some(OAuthError::InvalidGrant));
        let before = type_password(&scenario, PASSWORD).err();
        assert_eq!(before, Some(SignInFailed));
        let (app, code) = (&scenario.app, scenario.read_code_now(&secret));
        let owed = finish_sign_in_with_code(app, scenario.scope, owed, &code, None, &[]);
        let owed = complete(owed).map_err(|failure| failure.code);
        assert_eq!(owed.err(), Some(PasswordReplaced));
        let theirs = type_password(&scenario, NEXT).expect("their password");
        let theirs = theirs.into_signed_in().expect("no factor is owed").ticket;
        let asked = scenario.ask_code("partner", Some(&theirs), None, None);
        assert!(matches!(asked, Ok(Authorization::ConsentRequired { .. })));
        let expected = [
            "person.disabled operator",
            "authenticator.removed operator",
            "authenticator.removed operator",
            "consent.withdrawn operator",
            "person.enabled operator",
            "session.opened pwd",
        ];
        assert_eq!(read_since_closing(&scenario, ada), expected);
    }

    /// Another client changes and reopens the account between two steps, and
    /// may close it again: the step that reopens is refused, or the chain names
    /// that client. It names a sign-in by a link too, which no client asked for.
    #[test]
    fn an_account_reopened_between_two_steps_is_seen_and_the_steps_begin_again() {
        for (closed_again, given) in [(false, Err(PersonAlreadyEnabled)), (true, Ok(()))] {
            let (scenario, caller, ada) = start_mailing();
            let other = scenario.name_administrator("other", &Capability::ALL);
            let reopened = "person.enabled other".to_owned();
            let removed = close_and_empty(&scenario, &caller, ada);
            assert!(removed.iter().all(Result::is_err), "nothing to take");
            relate_ada(&scenario, &other, ada);
            let changed = &read_since_closing(&scenario, ada)[1..];
            let related = "relation.written other";
            assert_eq!(changed, ["role.granted other", related, related]);
            assert_eq!(enable(&scenario, &other, ada), Ok(()));
            scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
            if closed_again {
                assert_eq!(disable(&scenario, &other, ada), Ok(()));
            }
            assert_eq!(give(&scenario, &caller, ada, NEXT), given);
            assert!(read_since_closing(&scenario, ada).contains(&reopened));

            let removed = close_and_empty(&scenario, &caller, ada);
            assert_eq!(removed[0], Ok(()), "the factor set up meanwhile");
            assert_eq!(give(&scenario, &caller, ada, NEXT), Ok(()));

            assert!(!read_since_closing(&scenario, ada).contains(&reopened));
            let theirs = type_password(&scenario, NEXT).expect("their password");
            let theirs = theirs.into_signed_in().expect("no factor is owed").person;
            let (app, now) = (&scenario.app, scenario.app.now() + time::Duration::SECOND);
            let mailed = sign_in_by_link(app, scenario.scope, theirs, now, now);
            assert!(complete(mailed).is_ok());
            let told = read_since_closing(&scenario, ada);
            assert_eq!(told.last().expect("an event"), "session.opened email");
        }
    }
}

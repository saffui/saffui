//! The browser sessions of a person, as they and the administrators of the
//! realm see them, and the end of one from elsewhere. An end takes effect
//! when its mark commits: no answer is decided for the session from then on,
//! and one decided before is completed. Its row ends after, in a unit of its
//! own, and its clients are told then.

use std::net::IpAddr;

use serde_json::json;
use uuid::Uuid;

use super::device::DeviceMark;
use super::session::{
    Ending, Session, SessionTicket, Signing, announce_ended_browser_sessions,
    find_answering_session, revoke_tokens_of_ended_sessions,
};
use super::steps::password::verify_password;
use super::store::LiveBrowserSession;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::clients::neutralize_unshowable;
use crate::directory::Person;
use crate::error::{ErrorCode, Failure};
use crate::oidc::discovery::name_issuer;
use crate::ports::storage::{StorageError, StorageUnavailable, UnitOfWork};
use crate::secret::Secret;
use crate::tenancy::RealmScope;
use crate::tenancy::resolve::resolve_realm;

/// How many sessions a list shows: the most a person keeps open, and those
/// held at a sign-in, fit.
pub const MOST_LISTED_SESSIONS: u32 = 100;

/// How many of the clients of each session the page of the person names.
pub const MOST_NAMED_SESSION_CLIENTS: u32 = 3;

/// How far the clients of each session are counted for the page of the
/// person: one more than a hundred says there are more.
pub const SESSION_CLIENTS_COUNTED_TO: u32 = 101;

/// A browser session of the person signed in, as her page shows it: the
/// clients named as a page shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedSession {
    pub session: LiveBrowserSession,
    /// Whether it is the session in use.
    pub in_use: bool,
}

/// What became of an end asked from the page of the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherSessionEnd {
    Ended,
    /// No password came with the form: nothing is counted, nothing ends.
    PasswordAsked,
}

fn require_session() -> Failure {
    Failure::new(ErrorCode::SessionRequired)
}

/// The live session a ticket proves, when it still answers for its person
/// and that person may still sign in, and that person.
async fn find_asking_person(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<(Session, Person), Failure> {
    let session = find_answering_session(app, work, ticket)
        .await?
        .ok_or_else(require_session)?;
    let person = work
        .read_person(session.person)
        .await?
        .filter(|person| person.enabled)
        .ok_or_else(require_session)?;
    Ok((session, person))
}

/// Every browser session of the person signed in still open, opened last
/// first, in one snapshot. One that answers no client is among them, for her
/// to end.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session that
/// answers for its person, or the storage failure.
pub async fn list_my_sessions(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<Vec<ListedSession>, Failure> {
    let ticket = ticket.ok_or_else(require_session)?;
    let (_, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin_snapshot(scope).await?;
    let (asking, person) = find_asking_person(app, work.as_mut(), ticket).await?;
    let listed = work
        .list_live_browser_sessions(
            person.id,
            app.now(),
            MOST_LISTED_SESSIONS,
            MOST_NAMED_SESSION_CLIENTS,
            SESSION_CLIENTS_COUNTED_TO,
        )
        .await?;
    Ok(listed
        .into_iter()
        .map(|mut session| {
            for client in &mut session.first_clients {
                *client = neutralize_unshowable(client);
            }
            ListedSession {
                in_use: session.id == asking.id,
                session,
            }
        })
        .collect())
}

/// Ends another browser session of the person signed in, once she gave her
/// password again. The session in use is refused before any password, and
/// the session to end is judged only once the password is proven.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session that
/// answers for its person, [`ErrorCode::SessionIsCurrent`] for the session
/// in use, [`ErrorCode::SignInFailed`] or [`ErrorCode::HashingBusy`] as a
/// sign-in does, [`ErrorCode::SessionNotFound`] for a session that is not
/// one of her browser sessions still open, or the storage failure.
pub async fn end_my_other_session(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
    target: Uuid,
    password: Option<Secret>,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<OtherSessionEnd, Failure> {
    let ticket = ticket.ok_or_else(require_session)?;
    let (realm, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin_snapshot(scope).await?;
    let (asking, person) = find_asking_person(app, work.as_mut(), ticket).await?;
    // No transaction is held while the password is hashed.
    drop(work);
    if target == asking.id {
        return Err(Failure::new(ErrorCode::SessionIsCurrent));
    }
    let Some(password) = password.filter(|typed| !typed.expose().is_empty()) else {
        return Ok(OtherSessionEnd::PasswordAsked);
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
    let issuer = name_issuer(&app.settings, &realm);
    let asked = AskedEnd {
        scope,
        person: person.id,
        session: target,
        asker: Asker::Session(asking.id),
    };
    end_session_from_elsewhere(app, asked, &issuer).await?;
    Ok(OtherSessionEnd::Ended)
}

/// Every browser session of a person still open, as an administrator reads
/// them, in one snapshot: without the clients they served.
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`] for nobody of the realm, or the
/// storage failure.
pub async fn list_person_sessions(
    app: &App,
    caller: &AdminCaller,
    person: Uuid,
) -> Result<Vec<LiveBrowserSession>, Failure> {
    let mut work = app.storage.begin_snapshot(caller.scope).await?;
    work.read_person(person)
        .await?
        .ok_or(Failure::new(ErrorCode::PersonNotFound))?;
    let listed = work
        .list_live_browser_sessions(person, app.now(), MOST_LISTED_SESSIONS, 0, 0)
        .await?;
    Ok(listed)
}

/// Ends a browser session of a person in her place.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionNotFound`] for a session that is not one of
/// her browser sessions still open, or the storage failure.
pub async fn end_person_session(
    app: &App,
    caller: &AdminCaller,
    person: Uuid,
    session: Uuid,
) -> Result<(), Failure> {
    let asked = AskedEnd {
        scope: caller.scope,
        person,
        session,
        asker: Asker::Client(caller),
    };
    let issuer = name_issuer(&app.settings, &caller.realm);
    end_session_from_elsewhere(app, asked, &issuer).await
}

/// Who asks for the end of a session.
enum Asker<'a> {
    /// Another session of the person.
    Session(Uuid),
    /// An administrator, judged again before the mark commits.
    Client(&'a AdminCaller),
}

/// A browser session of a person asked to end, and who asks.
struct AskedEnd<'a> {
    scope: RealmScope,
    person: Uuid,
    session: Uuid,
    asker: Asker<'a>,
}

/// Marks the session and writes its event, in a unit that commits; then ends
/// its row and tells its clients, and revokes its refresh tokens last.
async fn end_session_from_elsewhere(
    app: &App,
    asked: AskedEnd<'_>,
    issuer: &str,
) -> Result<(), Failure> {
    let (asking, actor) = match &asked.asker {
        Asker::Session(asking) => (
            Some(*asking),
            json!({
                "person_id": asked.person.to_string(),
                "session_id": asking.to_string(),
            }),
        ),
        Asker::Client(caller) => (None, describe_actor(caller)),
    };
    let mut work = app.storage.begin(asked.scope).await?;
    let now = app.now();
    if !work
        .mark_session_ending(asked.person, asked.session, asking, now)
        .await?
    {
        return Err(Failure::new(ErrorCode::SessionNotFound));
    }
    // The event comes last: the head of the chain stays locked until the commit.
    let ended = json!({
        "actor": actor,
        "person_id": asked.person.to_string(),
        "session_id": asked.session.to_string(),
    });
    record_event(app, work.as_mut(), EventKind::SessionEnded, ended).await?;
    match &asked.asker {
        Asker::Session(_) => work.commit().await?,
        Asker::Client(caller) => commit_admin_change(work, caller).await?,
    }
    end_marked_session(app, &asked, issuer).await;
    revoke_tokens_of_ended_sessions(app, asked.scope, &[asked.session]).await;
    Ok(())
}

/// Why the end of a marked session, or of one held, did not commit.
pub(super) enum Unended {
    /// The database gave up waiting, for a row or for a connection.
    Waited(Failure),
    Failed(Failure),
}

impl From<StorageError> for Unended {
    fn from(error: StorageError) -> Self {
        let waited = matches!(
            error,
            StorageError::Unavailable(
                StorageUnavailable::TimedOut | StorageUnavailable::PoolExhausted
            )
        );
        let failure = Failure::from(error);
        if waited {
            Self::Waited(failure)
        } else {
            Self::Failed(failure)
        }
    }
}

impl From<Failure> for Unended {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

/// Ends the row of a session once its mark committed, and tells its
/// clients; tried once more, at once, when its end gave up waiting. A
/// failure is said unless the node stops first: the session answers nothing
/// all the same, and a later sign-in of its person ends it.
async fn end_marked_session(app: &App, asked: &AskedEnd<'_>, issuer: &str) {
    let mut tried = try_ending_marked_session(app, asked, issuer).await;
    if matches!(tried, Err(Unended::Waited(_))) {
        tried = try_ending_marked_session(app, asked, issuer).await;
    }
    if let Err(Unended::Waited(failure) | Unended::Failed(failure)) = tried {
        tracing::warn!(
            realm = %asked.scope.realm().as_uuid(),
            session = %asked.session,
            code = failure.code.slug(),
            "a session asked to end is left active, answering nothing"
        );
    }
}

async fn try_ending_marked_session(
    app: &App,
    asked: &AskedEnd<'_>,
    issuer: &str,
) -> Result<(), Unended> {
    let mut work = app.storage.begin(asked.scope).await?;
    let ended = work
        .end_marked_sessions(asked.person, &[asked.session], app.now())
        .await?;
    // Ended meanwhile by another request, which told its clients, or expired.
    if !ended.is_empty() {
        let ending = Ending {
            signing: Signing::Now { issuer },
            person: asked.person,
            sessions: &ended,
            named: 0,
        };
        announce_ended_browser_sessions(app, work.as_mut(), ending).await?;
    }
    work.commit().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fmt::{self, Write};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    use tracing::field::Field;
    use tracing::span::{Attributes, Id, Record};

    use uuid::Uuid;

    use super::{
        AskedEnd, Asker, ListedSession, OtherSessionEnd, end_my_other_session, end_person_session,
        end_session_from_elsewhere, list_my_sessions, list_person_sessions,
    };
    use crate::authz::capability::Capability;
    use crate::error::ErrorCode;
    use crate::login::enroll::tests::is_revoked;
    use crate::login::policy::{SecondFactorRule, SignInPolicy};
    use crate::login::session::{
        FactorKind, SESSION_LIFETIME, SessionState, SessionTicket, compute_oldest_live_opening,
    };
    use crate::oidc::scenario::{PASSWORD, Scenario};
    use crate::ports::storage::StorageUnavailable::{PoolExhausted, TimedOut, Unreachable};
    use crate::secret::Secret;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::SignedInApplication;

    const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

    /// Two sessions of `ada`, the second opened a minute after the first.
    fn sign_in_twice(scenario: &Scenario) -> (SignedInApplication, SignedInApplication) {
        let first = scenario.sign_in("openid");
        scenario.clock.advance(std::time::Duration::from_mins(1));
        (first, scenario.sign_in("openid"))
    }

    fn end_other(
        scenario: &Scenario,
        ticket: &SessionTicket,
        target: Uuid,
        password: Option<&str>,
    ) -> Result<OtherSessionEnd, ErrorCode> {
        let password = password.map(|typed| Secret::new(typed.as_bytes().to_vec()));
        let asked = end_my_other_session(
            &scenario.app,
            "acme",
            Some(ticket),
            target,
            password,
            Some(ADDRESS),
            &[],
        );
        complete(asked).map_err(|failure| failure.code)
    }

    fn list(scenario: &Scenario, ticket: &SessionTicket) -> Result<Vec<ListedSession>, ErrorCode> {
        complete(list_my_sessions(&scenario.app, "acme", Some(ticket)))
            .map_err(|failure| failure.code)
    }

    /// The state of a session as an answer reads it: a mark reads as ended.
    fn read_state(scenario: &Scenario, session: Uuid) -> SessionState {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let read = complete(work.read_session(session)).expect("a read");
        read.expect("the session").session.state
    }

    fn serve_clients(scenario: &Scenario, session: Uuid, count: usize) {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        for at in (0..count).rev() {
            let client_id = format!("client-{at:03}");
            complete(work.record_served_client(session, &client_id, scenario.app.now()))
                .expect("a record");
        }
        complete(work.commit()).expect("a commit");
    }

    /// The payload of the last event of the realm.
    fn read_last_payload(scenario: &Scenario) -> serde_json::Value {
        let events = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        events.last().expect("an event")["payload"].clone()
    }

    #[test]
    fn the_list_shows_the_live_sessions_of_the_person_and_the_one_in_use() {
        let scenario = Scenario::start();
        let (first, second) = sign_in_twice(&scenario);
        serve_clients(&scenario, second.ticket.session, 101);
        // With the application it signed in through, a hundred.
        serve_clients(&scenario, first.ticket.session, 99);

        let listed = list(&scenario, &first.ticket).expect("a list");

        let shown: Vec<(Uuid, bool, Vec<String>, u32)> = listed
            .into_iter()
            .map(|listed| {
                let session = listed.session;
                (
                    session.id,
                    listed.in_use,
                    session.first_clients,
                    session.clients_counted,
                )
            })
            .collect();
        let named = ["client-000", "client-001", "client-002"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            shown,
            vec![
                (second.ticket.session, false, named.clone(), 101),
                (first.ticket.session, true, named, 100),
            ]
        );
        scenario.storage.disable_person("ada");
        let disabled = list(&scenario, &first.ticket);
        assert_eq!(disabled, Err(ErrorCode::SessionRequired), "she is disabled");
    }

    /// Once the person holds a factor, both lists still show a session the
    /// password alone opened, the one that set it up, and she ends it.
    #[test]
    fn both_lists_show_a_session_that_answers_for_nobody() {
        let scenario = Scenario::start();
        let first = scenario.sign_in("openid").ticket;
        let typed = scenario.enroll_authenticator(&first);
        scenario.clock.advance(std::time::Duration::from_mins(1));
        let coded = scenario.sign_in_with_code(&typed);
        let operator = scenario.name_operator(&[Capability::UserRead]);
        let ada = scenario.find_ada();

        let hers = list(&scenario, &coded).expect("a list");
        let seen = complete(list_person_sessions(&scenario.app, &operator, ada)).expect("a list");

        let hers: Vec<Uuid> = hers.iter().map(|listed| listed.session.id).collect();
        assert_eq!(hers, vec![coded.session, first.session], "her page");
        let seen: Vec<Uuid> = seen.iter().map(|session| session.id).collect();
        assert_eq!(seen, hers, "the administrator");
        let ended = end_other(&scenario, &coded, first.session, Some(PASSWORD));
        assert_eq!(ended, Ok(OtherSessionEnd::Ended));
        assert_eq!(read_state(&scenario, first.session), SessionState::Ended);
    }

    /// Once the factor that proved a session is held no more, both lists
    /// still show it, and the person ends it from another.
    #[test]
    fn a_session_whose_factor_is_gone_is_listed_and_ended_from_another() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        let typed = scenario.enroll_authenticator(&owner);
        scenario.clock.advance(std::time::Duration::from_mins(1));
        let coded = scenario.sign_in_with_code(&typed);
        let operator = scenario.name_operator(&[Capability::UserRead, Capability::UserWrite]);
        let (app, ada) = (&scenario.app, scenario.find_ada());
        scenario.erase_factor(FactorKind::Application);
        scenario.clock.advance(std::time::Duration::from_mins(1));
        let next = scenario.sign_in("openid").ticket;
        assert_eq!(list(&scenario, &coded), Err(ErrorCode::SessionRequired));

        let hers = list(&scenario, &next).expect("a list");
        let seen = complete(list_person_sessions(app, &operator, ada)).expect("a list");

        let hers: Vec<Uuid> = hers.iter().map(|listed| listed.session.id).collect();
        let open = vec![next.session, coded.session, owner.session];
        assert_eq!(hers, open, "the page of the person");
        let seen: Vec<Uuid> = seen.iter().map(|session| session.id).collect();
        assert_eq!(seen, hers, "the administrator");
        let ended = end_other(&scenario, &next, coded.session, Some(PASSWORD));
        assert_eq!(ended, Ok(OtherSessionEnd::Ended));
        assert_eq!(read_state(&scenario, coded.session), SessionState::Ended);
    }

    /// A session the password alone opened answers for nobody once the
    /// person holds a factor: it lists nothing and ends nothing.
    #[test]
    fn a_session_that_answers_for_nobody_lists_and_ends_nothing() {
        let scenario = Scenario::start();
        let (first, second) = sign_in_twice(&scenario);
        scenario.enroll_authenticator(&first.ticket);

        assert_eq!(
            list(&scenario, &first.ticket),
            Err(ErrorCode::SessionRequired)
        );
        let target = second.ticket.session;
        let ended = end_other(&scenario, &first.ticket, target, Some(PASSWORD));
        assert_eq!(ended, Err(ErrorCode::SessionRequired));
    }

    #[test]
    fn ending_another_session_asks_for_the_password_and_ends_it_once() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://posted.saffui.github.io/bc", None);
        let (first, second) = sign_in_twice(&scenario);
        let granted = scenario.grant_in_session("posted", "openid", None, &second.ticket);
        let (ada, asking, target) = (
            scenario.find_ada(),
            first.ticket.session,
            second.ticket.session,
        );
        for password in [None, Some(PASSWORD)] {
            let current = end_other(&scenario, &first.ticket, asking, password);
            assert_eq!(
                current,
                Err(ErrorCode::SessionIsCurrent),
                "before any password"
            );
        }
        for typed in [None, Some("")].into_iter().cycle().take(10) {
            let asked = end_other(&scenario, &first.ticket, target, typed);
            assert_eq!(asked, Ok(OtherSessionEnd::PasswordAsked));
        }
        let ended = end_other(&scenario, &first.ticket, target, Some(PASSWORD));

        assert_eq!(ended, Ok(OtherSessionEnd::Ended));
        for given in [second.tokens, granted] {
            let token = given.refresh_token.expect("a refresh token");
            assert!(is_revoked(&scenario, &token), "revoked at the answer");
        }
        let payload = read_last_payload(&scenario);
        assert_eq!(payload["actor"]["person_id"], ada.to_string());
        assert_eq!(payload["actor"]["session_id"], asking.to_string());
        assert_eq!(payload["session_id"], target.to_string());
        assert_eq!(payload.get("refresh_tokens_revoked"), None);
        let notices = scenario.read_notices();
        assert_eq!(notices.len(), 1, "signed by the end itself");
        let remaining = scenario.sign_in("openid").ticket.session;
        for _ in 0..5 {
            let wrong = end_other(
                &scenario,
                &first.ticket,
                remaining,
                Some("not the password"),
            );
            assert_eq!(wrong, Err(ErrorCode::SignInFailed));
        }
        assert!(end_other(&scenario, &first.ticket, remaining, Some(PASSWORD)).is_err());
        assert_eq!(read_state(&scenario, remaining), SessionState::Active);
    }

    #[test]
    fn an_administrator_lists_and_ends_a_session_without_a_password() {
        let scenario = Scenario::start();
        let (first, second) = sign_in_twice(&scenario);
        serve_clients(&scenario, second.ticket.session, 4);
        let operator = scenario.name_operator(&[Capability::UserRead, Capability::UserWrite]);
        let (ada, nobody) = (scenario.find_ada(), Uuid::from_u128(77));

        let listed = complete(list_person_sessions(&scenario.app, &operator, ada)).expect("a list");
        let shown: Vec<(Uuid, usize, u32)> = listed
            .iter()
            .map(|session| {
                (
                    session.id,
                    session.first_clients.len(),
                    session.clients_counted,
                )
            })
            .collect();
        assert_eq!(
            shown,
            vec![(second.ticket.session, 0, 0), (first.ticket.session, 0, 0)],
            "without their clients"
        );
        let end = |person| {
            complete(end_person_session(
                &scenario.app,
                &operator,
                person,
                second.ticket.session,
            ))
            .map_err(|failure| failure.code)
        };
        let refused = end(nobody);
        assert_eq!(refused, Err(ErrorCode::SessionNotFound));

        assert_eq!(end(ada), Ok(()));

        let payload = read_last_payload(&scenario);
        assert_eq!(payload["actor"]["client_id"], "operator");
        assert_eq!(payload["session_id"], second.ticket.session.to_string());
        assert_eq!(
            read_state(&scenario, second.ticket.session),
            SessionState::Ended
        );
    }

    /// Where the realm asks a second factor, the session a person without one
    /// sets it up in answers her on no page: an administrator sees it all the
    /// same, and ends it.
    #[test]
    fn an_administrator_sees_and_ends_a_session_held_to_setting_a_factor_up() {
        let scenario = Scenario::start();
        let held = scenario.sign_in("openid").ticket;
        scenario.ask_sign_in_policy(SignInPolicy {
            second_factor: SecondFactorRule::Required,
            ..SignInPolicy::default()
        });
        assert_eq!(list(&scenario, &held), Err(ErrorCode::SessionRequired));
        let operator = scenario.name_operator(&[Capability::UserRead, Capability::UserWrite]);
        let (app, ada) = (&scenario.app, scenario.find_ada());

        let listed = complete(list_person_sessions(app, &operator, ada)).expect("a list");

        let ids: Vec<Uuid> = listed.iter().map(|session| session.id).collect();
        assert_eq!(ids, vec![held.session]);
        complete(end_person_session(app, &operator, ada, held.session)).expect("an end");
        assert_eq!(read_state(&scenario, held.session), SessionState::Ended);
    }

    /// The session that asks is read again as the mark is written: ended while
    /// the password was hashed, it ends no other.
    #[test]
    fn a_session_ended_since_it_asked_ends_no_other() {
        let scenario = Scenario::start();
        let (first, second) = sign_in_twice(&scenario);
        let target = second.ticket.session;
        scenario.end_session(&first.ticket);

        let asked = AskedEnd {
            scope: scenario.scope,
            person: scenario.find_ada(),
            session: target,
            asker: Asker::Session(first.ticket.session),
        };
        let ended = complete(end_session_from_elsewhere(&scenario.app, asked, "issuer"));

        let ended = ended.map_err(|failure| failure.code);
        assert_eq!(ended, Err(ErrorCode::SessionNotFound));
        assert_eq!(read_state(&scenario, target), SessionState::Active);
    }

    /// What the node says while it is captured, a line for each warning or
    /// error.
    #[derive(Clone, Default)]
    pub(crate) struct Journal(pub(crate) Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Journal {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = String::new();
            event.record(&mut |field: &Field, value: &dyn fmt::Debug| {
                write!(line, "{}={value:?} ", field.name()).expect("written");
            });
            self.0.lock().expect("the journal").push(line);
        }
    }

    /// The end of the row is tried once more when the database gave up
    /// waiting; twice refused, the session answers nothing all the same,
    /// and the next sign-in of its person ends it.
    #[test]
    fn a_session_whose_end_failed_answers_nothing_until_the_next_sign_in_ends_it() {
        let scenario = Scenario::start();
        let (first, third) = sign_in_twice(&scenario);
        let ada = scenario.find_ada();
        for reason in [TimedOut, PoolExhausted] {
            let target = scenario.sign_in("openid").ticket.session;
            scenario.storage.fail_marked_endings(&[reason]);

            let once = end_other(&scenario, &first.ticket, target, Some(PASSWORD));

            assert_eq!(once, Ok(OtherSessionEnd::Ended));
            let active = scenario.storage.count_active_sessions(ada);
            assert_eq!(active, 2, "ended at the second try: {reason:?}");
        }

        scenario
            .storage
            .fail_marked_endings(&[TimedOut, PoolExhausted]);
        let journal = Journal::default();
        let capture = tracing::subscriber::set_default(journal.clone());
        let twice = end_other(
            &scenario,
            &first.ticket,
            third.ticket.session,
            Some(PASSWORD),
        );

        drop(capture);
        let lines = journal.0.lock().expect("the journal");
        let session = format!("session={}", third.ticket.session);
        assert!(
            lines
                .iter()
                .any(|line| line.contains(&session) && line.contains("code=")),
            "{lines:?}"
        );
        assert_eq!(twice, Ok(OtherSessionEnd::Ended));
        assert_eq!(
            scenario.storage.count_active_sessions(ada),
            2,
            "its row is left active"
        );
        assert_eq!(
            list(&scenario, &third.ticket),
            Err(ErrorCode::SessionRequired)
        );
        let next = scenario.sign_in("openid");
        assert_eq!(scenario.storage.count_active_sessions(ada), 2);

        scenario.storage.fail_marked_endings(&[Unreachable]);
        let no_retry = end_other(
            &scenario,
            &first.ticket,
            next.ticket.session,
            Some(PASSWORD),
        );
        assert_eq!(no_retry, Ok(OtherSessionEnd::Ended));
        assert_eq!(scenario.storage.count_active_sessions(ada), 2);
    }

    /// Who holds the cookie of a session and not the password ends no other
    /// session; the person ends theirs with it.
    #[test]
    fn a_cookie_without_the_password_ends_no_other_session() {
        let scenario = Scenario::start();
        let (stolen, kept) = sign_in_twice(&scenario);

        let guessed = end_other(
            &scenario,
            &stolen.ticket,
            kept.ticket.session,
            Some("a guess"),
        );
        assert_eq!(guessed, Err(ErrorCode::SignInFailed));
        assert_eq!(
            read_state(&scenario, kept.ticket.session),
            SessionState::Active
        );
        let ended = end_other(
            &scenario,
            &kept.ticket,
            stolen.ticket.session,
            Some(PASSWORD),
        );

        assert_eq!(ended, Ok(OtherSessionEnd::Ended));
        assert_eq!(
            list(&scenario, &stolen.ticket),
            Err(ErrorCode::SessionRequired)
        );
    }

    /// A session lasts its lifetime at most from its sign-in, all of it when
    /// the password alone opened it: the oldest a live one was opened is read
    /// from that.
    #[test]
    fn a_session_is_born_to_expire_its_lifetime_after_its_sign_in_at_most() {
        let scenario = Scenario::start();
        let signed_in = scenario.sign_in("openid");
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let read = complete(work.read_session(signed_in.ticket.session)).expect("a read");
        let session = read.expect("the session").session;

        assert_eq!(
            session.expires_at - session.authenticated_at,
            SESSION_LIFETIME
        );
        assert_eq!(
            compute_oldest_live_opening(session.expires_at),
            session.authenticated_at
        );
    }
}

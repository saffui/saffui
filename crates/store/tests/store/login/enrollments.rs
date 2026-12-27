//! What only Postgres holds of a factor set up or taken away: a sign-in, the
//! setting up and the removal of a factor are ordered by the lock of their
//! person, and the removal of the last factor waits for every session the
//! password alone opened, or removes nothing. A removal waits for no session
//! the factor proved, nor for a token, before it commits; nor for a token do
//! the other ends of a session.

use std::sync::Arc;

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::login::enroll::{
    begin_key_enrollment, begin_totp_enrollment, confirm_totp_enrollment, finish_key_enrollment,
    remove_security_keys, remove_totp,
};
use saffui_core::login::manage::end_person_session;
use saffui_core::login::session::{
    AuthenticationMethod, MOST_BROWSER_SESSIONS, ServedFactor, Session, SessionKind, SessionState,
    SessionTicket,
};
use saffui_core::login::store::ServedRecord;
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::crypto::{PredictableCodes, TrustingKeys};
use saffui_core::testkit::fixtures::{
    Application, CodeFlow, create_administrator, create_person, create_realm, register_application,
    run_code_flow,
};
use uuid::Uuid;

use super::sessions::{mint_two, rotate_in_flight};
use crate::support::locks::{ON_A_ROW, wait_for_waiter};
use crate::support::{self, connect, open_session};

const CALLBACK: &str = "https://app.example.org/cb";
const PASSWORD: &str = "correct horse battery";

/// The realm `acme`, `ada`, the portal she signs in through, and an operator
/// who writes people.
async fn prepare(app: &App) -> (RealmScope, Uuid, AdminCaller) {
    let scope = create_realm(app, "acme").await;
    let ada = create_person(app, scope, "ada", PASSWORD).await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: CALLBACK,
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    register_application(app, scope, portal).await;
    let capabilities = [Capability::UserWrite];
    let token = create_administrator(app, "acme", scope, "operator", &capabilities).await;
    let caller = authorize_admin_call(app, "acme", Some(&token), Capability::UserWrite).await;
    (scope, ada.id, caller.expect("an administrator"))
}

/// Signs `ada` in with her password, for a session of her own.
async fn sign_in(app: &App) -> SessionTicket {
    let flow = CodeFlow {
        realm: "acme",
        client_id: "portal",
        client_secret: None,
        redirect_uri: CALLBACK,
        scope: "openid",
        username: "ada",
        password: PASSWORD,
    };
    run_code_flow(app, flow).await.ticket
}

/// Begins the setting up of the application of `ada` in `owner`, and gives
/// the code to confirm it.
async fn begin_application(app: &App, owner: &SessionTicket) -> String {
    let secret = begin_totp_enrollment(app, "acme", Some(owner))
        .await
        .expect("a secret to enroll")
        .typed_secret;
    let seconds = u64::try_from(app.now().unix_timestamp()).expect("after 1970");
    PredictableCodes::compute_from_text(&secret, seconds)
}

async fn confirm_application(
    app: &App,
    owner: &SessionTicket,
    code: &str,
) -> Result<(), ErrorCode> {
    let password = Secret::new(PASSWORD.as_bytes().to_vec());
    confirm_totp_enrollment(app, "acme", Some(owner), password, code, None, &[])
        .await
        .map_err(|failure| failure.code)
}

/// Begins the enrollment of a key of `ada` in `owner`, and gives what her
/// browser hands back to finish it.
async fn begin_key(app: &App, owner: &SessionTicket) -> serde_json::Value {
    let password = Secret::new(PASSWORD.as_bytes().to_vec());
    let options = begin_key_enrollment(app, "acme", Some(owner), password, None, &[])
        .await
        .expect("a started enrollment");
    TrustingKeys::answer_enrollment(&options, "k1")
}

async fn finish_key(
    app: &App,
    owner: &SessionTicket,
    answer: &serde_json::Value,
) -> Result<(), ErrorCode> {
    finish_key_enrollment(app, "acme", Some(owner), answer)
        .await
        .map_err(|failure| failure.code)
}

async fn read_state(app: &App, scope: RealmScope, session: Uuid) -> Option<SessionState> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(session).await.expect("a read");
    read.map(|read| read.session.state)
}

/// The payload of the last event of `kind`, read past row security.
pub(super) async fn read_last_payload(
    database: &pgcore::testkit::TestDatabase,
    kind: &str,
) -> serde_json::Value {
    let superuser = connect(database, "postgres").await;
    let envelope: String = superuser
        .query_one(
            "SELECT convert_from(envelope, 'UTF8') FROM audit_events
             WHERE kind = $1 ORDER BY seq DESC LIMIT 1",
            &[&kind],
        )
        .await
        .expect("the event in the chain")
        .get(0);
    let read: serde_json::Value = serde_json::from_str(&envelope).expect("an envelope");
    read["payload"].clone()
}

/// A sign-in holds its person from before it writes its session: the setting
/// up of a factor in another session waits for it, then ends the session it
/// opened, and names it.
#[tokio::test]
async fn a_factor_set_up_while_a_sign_in_opens_a_session_waits_for_it_then_ends_it() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let code = begin_application(&app, &owner).await;
    let mut opening = app.storage.begin(scope).await.expect("a unit of work");
    let opened = open_session(&app, opening.as_mut(), person, None).await;
    let (born, _, _) = opened.expect("a session");
    let app = Arc::new(app);
    let setting_up = {
        let app = Arc::clone(&app);
        tokio::spawn(async move { confirm_application(&app, &owner, &code).await })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &setting_up).await;
    opening.commit().await.expect("the sign-in");
    let set_up = setting_up.await.expect("the setting up");

    assert!(waited, "the setting up waits for the sign-in");
    assert_eq!(set_up, Ok(()));
    assert_eq!(
        read_state(&app, scope, born.id).await,
        Some(SessionState::Ended),
        "the session born beside it is ended"
    );
    let enrolled = read_last_payload(&database, "authenticator.enrolled").await;
    assert_eq!(
        enrolled["ended_session_ids"],
        serde_json::json!([born.id.to_string()])
    );
}

/// As the application above, a key: its setting up waits for the sign-in
/// that holds the person, then ends the session it opened.
#[tokio::test]
async fn a_key_set_up_while_a_sign_in_opens_a_session_waits_for_it_then_ends_it() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let answer = begin_key(&app, &owner).await;
    let mut opening = app.storage.begin(scope).await.expect("a unit of work");
    let opened = open_session(&app, opening.as_mut(), person, None).await;
    let (born, _, _) = opened.expect("a session");
    let app = Arc::new(app);
    let setting_up = {
        let app = Arc::clone(&app);
        tokio::spawn(async move { finish_key(&app, &owner, &answer).await })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &setting_up).await;
    opening.commit().await.expect("the sign-in");
    let set_up = setting_up.await.expect("the setting up");

    assert!(waited, "the setting up waits for the sign-in");
    assert_eq!(set_up, Ok(()));
    assert_eq!(
        read_state(&app, scope, born.id).await,
        Some(SessionState::Ended),
        "the session born beside it is ended"
    );
    let enrolled = read_last_payload(&database, "authenticator.enrolled").await;
    assert_eq!(
        enrolled["ended_session_ids"],
        serde_json::json!([born.id.to_string()])
    );
}

/// The session that began the enrollment of a key ends after its challenge
/// was taken, while the unit that keeps the key waits for the person: the
/// key is not kept.
#[tokio::test]
async fn a_key_whose_session_ended_before_it_was_kept_is_not_set_up() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let session = owner.session;
    let answer = begin_key(&app, &owner).await;
    let mut ending = app.storage.begin(scope).await.expect("a unit of work");
    let held = ending.lock_person_sessions(person).await;
    held.expect("the person held");
    let app = Arc::new(app);
    let setting_up = {
        let app = Arc::clone(&app);
        tokio::spawn(async move { finish_key(&app, &owner, &answer).await })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &setting_up).await;
    assert_eq!(ending.end_session(session).await, Ok(true));
    ending.commit().await.expect("the ending");
    let set_up = setting_up.await.expect("the setting up");

    assert!(waited, "the setting up waits for the person");
    assert_eq!(set_up, Err(ErrorCode::KeyRejected));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let keys = work.list_security_keys(person).await.expect("a read");
    assert!(keys.is_empty(), "no key is kept");
}

/// Ends `session` in a transaction left open, as a sign-out in flight does.
async fn hold_an_ending(
    database: &pgcore::testkit::TestDatabase,
    scope: RealmScope,
    session: Uuid,
) -> tokio_postgres::Client {
    let ending = connect(database, APP_ROLE).await;
    ending
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true); \
             UPDATE sessions SET state = 'ended' WHERE session_id = '{session}'",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("an ending in flight");
    ending
}

/// The session that set the factor up proved none: as an administrator takes
/// the factor away, a sign-out of it is in flight, then undone. The removal
/// waits for it, and ends the session: none the password alone opened is
/// left active once the person holds no factor. It waits before it takes
/// those the factor proved: an answer to one passes meanwhile.
#[tokio::test]
async fn the_removal_of_the_last_factor_waits_for_an_ending_in_flight_and_ends_what_it_undid() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let code = begin_application(&app, &owner).await;
    assert_eq!(confirm_application(&app, &owner, &code).await, Ok(()));
    let proved = write_password_session(&app, scope, person).await.id;
    let by_code = format!("UPDATE sessions SET methods = '{{otp}}' WHERE session_id = '{proved}'");
    support::run_as_superuser(&database, &by_code).await;
    let ending = hold_an_ending(&database, scope, owner.session).await;
    let app = Arc::new(app);
    let removing = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let removed = remove_totp(&app, &caller, person).await;
            removed.map_err(|failure| failure.code)
        })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &removing).await;
    let mut answer = app.storage.begin(scope).await.expect("a unit of work");
    let served = answer.record_served_client(proved, "portal", app.now());
    assert_eq!(served.await, Ok(ServedRecord::Written), "none holds it");
    answer.commit().await.expect("a commit");
    ending.batch_execute("ROLLBACK").await.expect("undone");
    let removed = removing.await.expect("the removal");

    assert!(waited, "the removal waits for the ending in flight");
    assert_eq!(removed, Ok(()));
    assert_eq!(
        read_state(&app, scope, owner.session).await,
        Some(SessionState::Ended)
    );
}

/// Held for longer than a unit of work waits for a lock: the removal gives
/// up, busy, and takes nothing away.
#[tokio::test]
async fn a_removal_that_waits_too_long_for_a_session_takes_nothing_away() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let code = begin_application(&app, &owner).await;
    assert_eq!(confirm_application(&app, &owner, &code).await, Ok(()));
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let holding = holder.record_served_client(owner.session, "portal", app.now());
    assert!(holding.await.is_ok(), "the session held");

    let patience = std::time::Duration::from_millis(300);
    let hurried = support::wait_at_most(&app, &database, patience).await;
    let removed = remove_totp(&hurried, &caller, person).await;
    holder.commit().await.expect("a commit");

    assert_eq!(
        removed.map_err(|failure| failure.code),
        Err(ErrorCode::StorageUnavailable)
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let kept = work.read_totp(person).await.expect("a read");
    assert!(kept.is_some(), "the application is kept");
    drop(work);
    assert_eq!(
        read_state(&app, scope, owner.session).await,
        Some(SessionState::Active)
    );
}

/// Writes a session of `person` the password alone opened, and returns it.
async fn write_password_session(app: &App, scope: RealmScope, person: Uuid) -> Session {
    let now = app.now();
    let session = Session {
        id: saffui_core::ids::mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![6; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + time::Duration::hours(1),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&session).await.expect("a session");
    work.commit().await.expect("a commit");
    session
}

/// Signs `ada` in and sets up her application, and returns the secret it is
/// told by, sealed.
async fn set_up_application(app: &App, scope: RealmScope, person: Uuid) -> Vec<u8> {
    let owner = sign_in(app).await;
    let code = begin_application(app, &owner).await;
    assert_eq!(confirm_application(app, &owner, &code).await, Ok(()));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let known = work.read_totp(person).await.expect("a read");
    known.expect("the application").sealed_secret
}

/// Opens the session of `person` that `served` proved.
async fn open_by(
    app: &App,
    scope: RealmScope,
    person: Uuid,
    served: ServedFactor,
) -> Result<(Session, SessionTicket), ErrorCode> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let opened = open_session(app, work.as_mut(), person, Some(served)).await;
    let (session, ticket, _) = opened.map_err(|failure| failure.code)?;
    work.commit().await.expect("a commit");
    Ok((session, ticket))
}

/// Sets up the application of `ada`, and opens a session their code proved.
async fn open_by_code(app: &App, scope: RealmScope, person: Uuid) -> Session {
    let sealed_secret = set_up_application(app, scope, person).await;
    let served = ServedFactor::Application { sealed_secret };
    let opened = open_by(app, scope, person, served).await;
    opened.expect("a session the code proved").0
}

/// The application is taken away while an answer holds a browser session it
/// proved, and other ends an offline one and a browser one already asked to
/// end: the removal commits, naming the three, and marks the browser ones
/// alone. Once they are let go all end, the client of the answer is told, and
/// their tokens are revoked.
#[tokio::test]
async fn a_removal_passes_over_the_sessions_another_request_holds_then_ends_them() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let addressed = "SET session_replication_role = replica;
        UPDATE clients SET backchannel_logout_uri = 'https://rp.saffui.github.io/backchannel'
        WHERE client_id = 'portal'";
    support::run_as_superuser(&database, addressed).await;
    let browser = open_by_code(&app, scope, person).await;
    let offline = Session {
        id: saffui_core::ids::mint_id(&app).expect("an identifier"),
        secret_digest: Vec::new(),
        kind: SessionKind::Offline,
        ..browser.clone()
    };
    let asked = Session {
        id: saffui_core::ids::mint_id(&app).expect("an identifier"),
        ..browser.clone()
    };
    let (token, _) = mint_two(&app, &browser);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&offline).await.expect("a session");
    work.insert_session(&asked).await.expect("a session");
    work.insert_refresh_token(&token).await.expect("a token");
    work.commit().await.expect("a commit");
    let mark = "INSERT INTO session_endings SELECT tenant_id, realm_id, session_id FROM sessions";
    let mark = format!("{mark} WHERE session_id = '{}'", asked.id);
    support::run_as_superuser(&database, &mark).await;
    let mut answer = app.storage.begin(scope).await.expect("a unit of work");
    let holding = answer.record_served_client(browser.id, "portal", app.now());
    assert!(holding.await.is_ok(), "the browser session held");
    let ending = hold_an_ending(&database, scope, offline.id).await;
    let another = hold_an_ending(&database, scope, asked.id).await;
    let removing = {
        let app = app.clone();
        tokio::spawn(async move { remove_totp(&app, &caller, person).await })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &removing).await;
    let superuser = connect(&database, "postgres").await;
    let marks = "SELECT session_id FROM session_endings ORDER BY session_id";
    let marks = superuser.query(marks, &[]);
    let marks = marks.await.expect("the marks");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let kept = work.read_totp(person).await.expect("a read");
    drop(work);
    answer.commit().await.expect("a commit");
    ending.batch_execute("ROLLBACK").await.expect("undone");
    another.batch_execute("ROLLBACK").await.expect("undone");
    let removed = removing.await.expect("the removal");

    assert!(waited, "their end waits for what holds them");
    assert_eq!(kept, None, "the removal committed before");
    let marked: Vec<Uuid> = marks.iter().map(|row| row.get(0)).collect();
    let mut browsers = [browser.id, asked.id];
    browsers.sort_unstable();
    assert_eq!(marked, browsers, "the offline one needs no mark");
    assert_eq!(removed.map_err(|failure| failure.code), Ok(()));
    let told = read_last_payload(&database, "authenticator.removed").await;
    let mut held = [browser.id, offline.id, asked.id].map(|held| held.to_string());
    held.sort_unstable();
    assert_eq!(told["held_session_ids"], serde_json::json!(held));
    let left = superuser
        .query_one(
            "SELECT (SELECT count(*) FROM sessions WHERE state = 'active'),
                    (SELECT count(*) FROM refresh_tokens
                     WHERE session_id = $1 AND revoked_at IS NULL),
                    (SELECT count(*) FROM backchannel_deferred WHERE session_id = $1)",
            &[&browser.id],
        )
        .await
        .expect("what is left");
    let left: [i64; 3] = std::array::from_fn(|at| left.get(at));
    assert_eq!(left, [0, 0, 1], "ended, revoked, and its client told");
}

/// The application is taken away while a token of a session it proved is
/// rotated: the removal commits, and lets the person sign in while it waits
/// for the rotation. The token the rotation wrote is refused then.
#[tokio::test]
async fn a_removal_waits_for_a_rotation_once_it_has_let_go_of_the_person() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let proved = open_by_code(&app, scope, person).await;
    let (first, next) = mint_two(&app, &proved);
    let rotation = rotate_in_flight(&app, scope, &first, &next).await;
    let removing = {
        let app = app.clone();
        tokio::spawn(async move { remove_totp(&app, &caller, person).await })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &removing).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let signed_in = open_session(&app, work.as_mut(), person, None).await;
    let signed_in = signed_in.map(|_| ()).map_err(|failure| failure.code);
    drop(work);
    let still_waits = !removing.is_finished();
    rotation.commit().await.expect("a commit");
    let removed = removing.await.expect("the removal");

    assert!(waited && still_waits, "the revocation waits for it");
    assert_eq!(signed_in, Ok(()), "nothing holds the person meanwhile");
    assert_eq!(removed.map_err(|failure| failure.code), Ok(()));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let spending = work.spend_refresh_token(&next.token_digest, "portal", app.now());
    assert_eq!(spending.await, Ok(None), "the token the rotation wrote");
    let family = work.read_refresh_token(&first.token_digest).await;
    let first = family.expect("a read").expect("the token spent");
    assert!(first.revoked_at.is_some(), "its family is revoked");
}

/// A token of a session the password alone opened is rotated as the session
/// ends: by the setting up of a factor, by an end asked from elsewhere, or by
/// a sign-in past the most. Each commits, and holds the person no more, before
/// the rotation does, whose token is refused then. An offline session held as
/// the factor is set up is named, and not asked to end.
#[tokio::test]
async fn each_end_of_a_session_commits_before_a_rotation_of_its_tokens_does() {
    for by in ["a factor", "elsewhere", "a sign-in"] {
        let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
        let (scope, person, caller) = prepare(&app).await;
        let owner = sign_in(&app).await;
        let code = begin_application(&app, &owner).await;
        let oldest = write_password_session(&app, scope, person).await;
        let older = "UPDATE sessions SET authenticated_at = authenticated_at - interval '1 minute'";
        let older = format!("{older} WHERE session_id = '{}'", oldest.id);
        support::run_as_superuser(&database, &older).await;
        for _ in 2..MOST_BROWSER_SESSIONS {
            write_password_session(&app, scope, person).await;
        }
        let offline = Session {
            id: saffui_core::ids::mint_id(&app).expect("an identifier"),
            secret_digest: Vec::new(),
            kind: SessionKind::Offline,
            ..oldest.clone()
        };
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        work.insert_session(&offline).await.expect("a session");
        work.commit().await.expect("a commit");
        let holding = hold_an_ending(&database, scope, offline.id).await;
        let (first, next) = mint_two(&app, &oldest);
        let rotation = rotate_in_flight(&app, scope, &first, &next).await;
        let ending = {
            let app = app.clone();
            tokio::spawn(async move {
                match by {
                    "a factor" => confirm_application(&app, &owner, &code).await,
                    "elsewhere" => end_person_session(&app, &caller, person, oldest.id)
                        .await
                        .map_err(|failure| failure.code),
                    _ => {
                        sign_in(&app).await;
                        Ok(())
                    }
                }
            })
        };

        let observer = connect(&database, APP_ROLE).await;
        let waited = wait_for_waiter(&observer, ON_A_ROW, &ending).await;
        let superuser = connect(&database, "postgres").await;
        let facts = "SELECT state, ARRAY(SELECT session_id FROM session_endings)
                     FROM sessions WHERE session_id = $1";
        let facts = superuser.query_one(facts, &[&oldest.id]).await;
        let facts = facts.expect("the row and the marks");
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let signed_in = open_session(&app, work.as_mut(), person, None).await;
        let signed_in = signed_in.map(|_| ()).map_err(|failure| failure.code);
        drop(work);
        holding.batch_execute("ROLLBACK").await.expect("undone");
        rotation.commit().await.expect("a commit");

        assert_eq!(ending.await.expect("the end"), Ok(()), "{by}");
        assert!(waited, "{by}: what is left waits");
        assert_eq!(facts.get::<_, &str>(0), "ended", "{by}: its row, before");
        let (signs_in, asked) = match by {
            "a factor" => (Err(ErrorCode::SecondFactorNowRequired), vec![]),
            "elsewhere" => (Ok(()), vec![oldest.id]),
            _ => (Ok(()), vec![]),
        };
        assert_eq!(signed_in, signs_in, "{by}: nothing holds the person");
        assert_eq!(facts.get::<_, Vec<Uuid>>(1), asked, "{by}: asked to end");
        if by == "a factor" {
            let told = read_last_payload(&database, "authenticator.enrolled").await;
            assert_eq!(told["held_session_ids"], serde_json::json!([offline.id]));
        }
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let spending = work.spend_refresh_token(&next.token_digest, "portal", app.now());
        assert_eq!(spending.await, Ok(None), "{by}");
        let family = work.read_refresh_token(&first.token_digest).await;
        let first = family.expect("a read").expect("the token spent");
        assert!(first.revoked_at.is_some(), "{by}: its family is revoked");
    }
}

/// An answer holds a session the application proved, a rotation one of its
/// tokens, and the end of the session is asked: the application is taken away
/// all the same, before either is done.
#[tokio::test]
async fn a_removal_commits_while_an_end_asked_of_a_session_it_found_held_waits() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let proved = open_by_code(&app, scope, person).await;
    let (first, next) = mint_two(&app, &proved);
    let rotation = rotate_in_flight(&app, scope, &first, &next).await;
    let mut answer = app.storage.begin(scope).await.expect("a unit of work");
    let holding = answer.record_served_client(proved.id, "portal", app.now());
    assert_eq!(holding.await, Ok(ServedRecord::Written));
    let asking = {
        let (app, caller) = (app.clone(), caller.clone());
        tokio::spawn(async move { end_person_session(&app, &caller, person, proved.id).await })
    };
    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &asking).await;
    let removing = {
        let app = app.clone();
        tokio::spawn(async move { remove_totp(&app, &caller, person).await })
    };

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut kept = true;
    while kept && std::time::Instant::now() < deadline {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        kept = work.read_totp(person).await.expect("a read").is_some();
    }
    let still_wait = !asking.is_finished() && !removing.is_finished();
    answer.commit().await.expect("a commit");
    rotation.commit().await.expect("a commit");

    assert!(waited && still_wait, "both wait for the answer");
    assert!(!kept, "the removal committed before it");
    for done in [asking, removing] {
        let done = done.await.expect("an end");
        assert_eq!(done.map_err(|failure| failure.code), Ok(()));
    }
    let told = read_last_payload(&database, "authenticator.removed").await;
    assert_eq!(told["held_session_ids"], serde_json::json!([proved.id]));
}

/// Sets up the application of `ada`, then a key from a session her code
/// proved, and returns a session the password alone opened, written since.
async fn set_up_both_factors(app: &App, scope: RealmScope, person: Uuid) -> Uuid {
    let sealed_secret = set_up_application(app, scope, person).await;
    let served = ServedFactor::Application { sealed_secret };
    let opened = open_by(app, scope, person, served).await;
    let (_, proven) = opened.expect("a session her code proved");
    let answer = begin_key(app, &proven).await;
    assert_eq!(finish_key(app, &proven, &answer).await, Ok(()));
    write_password_session(app, scope, person).await.id
}

/// A unit holds the person and takes her application away: the removal of
/// her keys waits for it, then finds no factor left, and ends the session
/// the password alone opened.
#[tokio::test]
async fn the_removal_of_the_keys_waits_for_the_person_and_ends_what_the_password_opened() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let mute = set_up_both_factors(&app, scope, person).await;
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let held = holder.lock_person_sessions(person).await;
    held.expect("the person held");
    assert_eq!(holder.delete_totp(person).await, Ok(true));
    let app = Arc::new(app);
    let removing = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let removed = remove_security_keys(&app, &caller, person).await;
            removed.map_err(|failure| failure.code)
        })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &removing).await;
    holder.commit().await.expect("the application taken away");
    let removed = removing.await.expect("the removal");

    assert!(waited, "the removal waits for the person");
    assert_eq!(removed, Ok(()));
    assert_eq!(
        read_state(&app, scope, mute).await,
        Some(SessionState::Ended),
        "no factor is left to answer for it"
    );
}

/// As the keys above, the application: its removal waits for the unit that
/// takes the keys away, then ends the session the password alone opened.
#[tokio::test]
async fn the_removal_of_the_application_waits_for_the_person_and_ends_what_the_password_opened() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let mute = set_up_both_factors(&app, scope, person).await;
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let held = holder.lock_person_sessions(person).await;
    held.expect("the person held");
    assert_eq!(holder.delete_security_keys(person).await, Ok(1));
    let app = Arc::new(app);
    let removing = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let removed = remove_totp(&app, &caller, person).await;
            removed.map_err(|failure| failure.code)
        })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &removing).await;
    holder.commit().await.expect("the keys taken away");
    let removed = removing.await.expect("the removal");

    assert!(waited, "the removal waits for the person");
    assert_eq!(removed, Ok(()));
    assert_eq!(
        read_state(&app, scope, mute).await,
        Some(SessionState::Ended),
        "no factor is left to answer for it"
    );
}

/// A unit holds the person and takes her application away: the key begun
/// from a session the application proved waits for it, then is not kept.
#[tokio::test]
async fn a_key_is_kept_only_while_the_session_that_began_it_answers() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let sealed_secret = set_up_application(&app, scope, person).await;
    let served = ServedFactor::Application { sealed_secret };
    let opened = open_by(&app, scope, person, served).await;
    let (_, proven) = opened.expect("a session her code proved");
    let answer = begin_key(&app, &proven).await;
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let held = holder.lock_person_sessions(person).await;
    held.expect("the person held");
    assert_eq!(holder.delete_totp(person).await, Ok(true));
    let app = Arc::new(app);
    let setting_up = {
        let app = Arc::clone(&app);
        tokio::spawn(async move { finish_key(&app, &proven, &answer).await })
    };

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &setting_up).await;
    holder.commit().await.expect("the application taken away");
    let set_up = setting_up.await.expect("the setting up");

    assert!(waited, "the setting up waits for the person");
    assert_eq!(set_up, Err(ErrorCode::KeyRejected));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let keys = work.list_security_keys(person).await.expect("a read");
    assert!(keys.is_empty(), "no key is kept");
}

/// The factor that served a sign-in is taken away, then another of its kind
/// is set up in its place, each committed before the session opens: none
/// does. The applications carry one date, the clock standing still.
#[tokio::test]
async fn a_sign_in_opens_its_session_only_while_its_factor_is_held() {
    let (app, _database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, caller) = prepare(&app).await;
    let served = set_up_application(&app, scope, person).await;
    let read_since = async || {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        work.read_held_factors(person).await.expect("a read")
    };
    let open = async |sealed_secret: &[u8]| {
        let sealed_secret = sealed_secret.to_vec();
        let served = ServedFactor::Application { sealed_secret };
        open_by(&app, scope, person, served).await.map(|_| ())
    };
    let since = read_since().await;
    let mut held = served.clone();
    for _ in 0..2 {
        remove_totp(&app, &caller, person).await.expect("removed");
        assert_eq!(open(&served).await, Err(ErrorCode::CodeRejected));
        held = set_up_application(&app, scope, person).await;
        assert_eq!(read_since().await, since, "one date");
        assert_eq!(open(&served).await, Err(ErrorCode::CodeRejected));
    }
    assert_eq!(open(&held).await, Ok(()), "the one she holds");

    remove_totp(&app, &caller, person).await.expect("removed");
    let owner = sign_in(&app).await;
    let answer = begin_key(&app, &owner).await;
    assert_eq!(finish_key(&app, &owner, &answer).await, Ok(()));
    for (name, expected) in [("k1", Ok(())), ("k2", Err(ErrorCode::KeyRejected))] {
        let credential_id = name.as_bytes().to_vec();
        let served = ServedFactor::SecurityKey { credential_id };
        let opened = open_by(&app, scope, person, served).await;
        assert_eq!(opened.map(|_| ()), expected, "{name}");
    }
}

/// A factor committed after the password of a sign-in was read: the session
/// the password alone would open is refused, and nothing of it is written.
#[tokio::test]
async fn a_session_the_password_alone_proves_is_not_opened_once_a_factor_committed() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let code = begin_application(&app, &owner).await;
    assert_eq!(confirm_application(&app, &owner, &code).await, Ok(()));

    let mut opening = app.storage.begin(scope).await.expect("a unit of work");
    let opened = open_session(&app, opening.as_mut(), person, None).await;
    drop(opening);

    assert_eq!(
        opened.map(|_| ()).map_err(|failure| failure.code),
        Err(ErrorCode::SecondFactorNowRequired)
    );
    let superuser = connect(&database, "postgres").await;
    let sessions: i64 = superuser
        .query_one("SELECT count(*) FROM sessions", &[])
        .await
        .expect("a count")
        .get(0);
    assert_eq!(sessions, 1, "the one that set the factor up, alone");
}

/// Statement by statement: a unit writes a session, the setting up of a
/// factor commits in another, then the first locks the person and reads her
/// factors again: the read sees the factor committed after the session was
/// written.
#[tokio::test]
async fn the_factors_read_again_see_one_committed_since_the_session_was_written() {
    use saffui_core::login::session::{HeldFactors, SessionKind};

    let (app, _database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let code = begin_application(&app, &owner).await;
    let now = app.now();
    let born = Session {
        id: saffui_core::ids::mint_id(&app).expect("an identifier"),
        person,
        secret_digest: vec![5; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + time::Duration::hours(1),
    };
    let mut opening = app.storage.begin(scope).await.expect("a unit of work");
    opening.insert_session(&born).await.expect("a session");
    let before = opening.read_held_factors(person).await;
    let password_alone = HeldFactors {
        password_since: Some(now),
        ..HeldFactors::default()
    };
    assert_eq!(before, Ok(password_alone));

    assert_eq!(confirm_application(&app, &owner, &code).await, Ok(()));
    let locked = opening
        .end_browser_sessions_past(person, born.id, MOST_BROWSER_SESSIONS, now)
        .await;

    assert!(locked.is_ok(), "the person is locked");
    let after = opening.read_held_factors(person).await.expect("a read");
    assert!(after.application_since.is_some());
}

/// The statement of the version before that took a challenge, word for word.
const TAKE_CHALLENGE_OF_THE_VERSION_BEFORE: &str = "
    DELETE FROM security_key_enrollments
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND expires_at > $4
    RETURNING state";

/// How many migrations come before the one named `name`.
fn find_migration(name: &str) -> usize {
    use pgcore::migrate::EMBEDDED;

    EMBEDDED
        .iter()
        .position(|migration| migration.name == name)
        .expect("the migration")
}

/// A realm of the version before, where `ada` holds an application and `bob`
/// was shown a secret he never confirmed, and began the enrollment of a key:
/// the secret and the ceremony go, the application stays, and row security
/// is forced again.
#[tokio::test]
async fn the_upgrade_lets_go_of_what_waited_and_keeps_what_was_confirmed() {
    use pgcore::migrate::{EMBEDDED, apply_pending};
    use pgcore::testkit::TestDatabase;

    let database = TestDatabase::create(&EMBEDDED[..find_migration("0079_totp_enrollments")]).await;
    let owner = connect(&database, "saffui_owner").await;
    let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let (ada, bob) = (Uuid::from_u128(3), Uuid::from_u128(4));
    owner
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);
             INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
             INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
             INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                  enabled, created_at, attributes)
             VALUES ('{tenant}', '{realm}', '{ada}', 'ada', false, true, now(), '{{}}'),
                    ('{tenant}', '{realm}', '{bob}', 'bob', false, true, now(), '{{}}');
             INSERT INTO totp_authenticators (tenant_id, realm_id, person_id, sealed_secret,
                                              confirmed_at, last_step, created_at)
             VALUES ('{tenant}', '{realm}', '{ada}', '\\x01', now(), 7, now()),
                    ('{tenant}', '{realm}', '{bob}', '\\x02', NULL, NULL, now());
             INSERT INTO security_key_enrollments (tenant_id, realm_id, person_id, state,
                                                   expires_at)
             VALUES ('{tenant}', '{realm}', '{bob}', '\\x03', now() + interval '5 minutes');
             COMMIT"
        ))
        .await
        .expect("a realm of the version before");

    apply_pending(&database.plan("saffui_owner"), EMBEDDED)
        .await
        .expect("the migration");

    let superuser = connect(&database, "postgres").await;
    let kept: Vec<Uuid> = superuser
        .query("SELECT person_id FROM totp_authenticators", &[])
        .await
        .expect("a read")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(kept, [ada], "the confirmed application alone");
    let ceremonies: i64 = superuser
        .query_one("SELECT count(*) FROM key_enrollments", &[])
        .await
        .expect("a count")
        .get(0);
    assert_eq!(ceremonies, 0);
    let forced: bool = superuser
        .query_one(
            "SELECT relforcerowsecurity FROM pg_class WHERE relname = 'totp_authenticators'",
            &[],
        )
        .await
        .expect("the table")
        .get(0);
    assert!(forced, "row security is forced again");
    let unconfirmed = superuser
        .execute(
            &format!(
                "INSERT INTO totp_authenticators (tenant_id, realm_id, person_id, sealed_secret,
                                                  created_at)
                 VALUES ('{tenant}', '{realm}', '{bob}', '\\x02', now())"
            ),
            &[],
        )
        .await;
    let refused = unconfirmed.expect_err("no application kept unconfirmed");
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
    );
}

/// A node of the version before, still serving during the upgrade: a
/// statement that names the table of the version before fails, and each
/// session keeps the challenge it began.
#[tokio::test]
async fn a_statement_of_the_version_before_takes_no_challenge_of_a_session() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, person, _) = prepare(&app).await;
    let began = [
        (sign_in(&app).await.session, b"first"),
        (sign_in(&app).await.session, b"other"),
    ];
    let expires_at = app.now() + time::Duration::minutes(5);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (session, state) in began {
        let written = work.write_key_enrollment(session, person, state, expires_at);
        written.await.expect("a challenge");
    }
    work.commit().await.expect("a commit");

    let before = connect(&database, APP_ROLE).await;
    before
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true)",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a scope");
    let taken = before
        .query(
            TAKE_CHALLENGE_OF_THE_VERSION_BEFORE,
            &[
                &scope.tenant().as_uuid(),
                &scope.realm().as_uuid(),
                &person,
                &app.now(),
            ],
        )
        .await;

    let refused = taken.expect_err("no table of that name");
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE)
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (session, state) in began {
        assert_eq!(
            work.take_key_enrollment(session, person, app.now()).await,
            Ok(Some(state.to_vec())),
            "the challenge of its session"
        );
    }
}

/// A node of the version before prepared the statement that takes a
/// challenge before the upgrade, as it keeps one prepared on a connection:
/// run after the upgrade, it fails.
#[tokio::test]
async fn a_statement_the_version_before_prepared_fails_once_the_upgrade_is_done() {
    use pgcore::migrate::{EMBEDDED, apply_pending};
    use pgcore::testkit::TestDatabase;

    let before_upgrade = find_migration("0082_key_enrollments_of_session");
    let database = TestDatabase::create(&EMBEDDED[..before_upgrade]).await;
    let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let scoped = format!(
        "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true), \
         set_config('saffui.realm', '{realm}', true)"
    );
    let node = connect(&database, APP_ROLE).await;
    node.batch_execute(&scoped).await.expect("a scope");
    let prepared = node.prepare(TAKE_CHALLENGE_OF_THE_VERSION_BEFORE).await;
    let statement = prepared.expect("a statement of the version before");
    node.batch_execute("COMMIT").await.expect("a commit");

    apply_pending(&database.plan("saffui_owner"), EMBEDDED)
        .await
        .expect("the migration");

    node.batch_execute(&scoped).await.expect("a scope");
    let person = Uuid::from_u128(3);
    let now = time::OffsetDateTime::UNIX_EPOCH;
    let taken = node
        .query(&statement, &[&tenant, &realm, &person, &now])
        .await;
    let refused = taken.expect_err("no table of that name");
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE)
    );
}

/// What each role holds on the secrets shown to sessions: the role that
/// serves, each column but the session and the person to change; no other
/// role anything, whatever an operator granted by default on the tables made
/// from then on.
#[tokio::test]
async fn the_role_that_serves_alone_holds_the_secrets_shown_to_sessions() {
    use pgcore::migrate::{EMBEDDED, apply_pending};
    use pgcore::testkit::TestDatabase;
    use pgcore::{MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};

    let database = TestDatabase::create(&EMBEDDED[..find_migration("0079_totp_enrollments")]).await;
    let owner = connect(&database, "saffui_owner").await;
    owner
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC, {APP_ROLE},
                 {MAINTENANCE_ROLE}, {RETENTION_ROLE}, {RELAY_ROLE}"
        ))
        .await
        .expect("what each table grants once it is made");
    apply_pending(&database.plan("saffui_owner"), EMBEDDED)
        .await
        .expect("the migration");

    let columns = [
        "tenant_id",
        "realm_id",
        "session_id",
        "person_id",
        "sealed_secret",
        "created_at",
    ];
    for role in [
        APP_ROLE,
        MAINTENANCE_ROLE,
        RETENTION_ROLE,
        RELAY_ROLE,
        "public",
    ] {
        for column in columns {
            for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
                let held: bool = owner
                    .query_one(
                        "SELECT has_column_privilege($1, 'totp_enrollments', $2, $3)",
                        &[&role, &column, &privilege],
                    )
                    .await
                    .expect("a privilege")
                    .get(0);
                let changes = ["sealed_secret", "created_at"].contains(&column);
                let granted = role == APP_ROLE
                    && (["SELECT", "INSERT"].contains(&privilege)
                        || privilege == "UPDATE" && changes);
                assert_eq!(held, granted, "{role}: {privilege} ({column})");
            }
        }
        for privilege in ["DELETE", "TRUNCATE", "TRIGGER"] {
            let held: bool = owner
                .query_one(
                    "SELECT has_table_privilege($1, 'totp_enrollments', $2)",
                    &[&role, &privilege],
                )
                .await
                .expect("a privilege")
                .get(0);
            let granted = role == APP_ROLE && privilege == "DELETE";
            assert_eq!(held, granted, "{role}: {privilege}");
        }
    }
}

/// A unit a session reaches with nothing more, the start of a setup and the
/// end of the session, never takes the person: both answer while another
/// holds her.
#[tokio::test]
async fn a_bare_session_takes_no_person() {
    use saffui_core::oidc::logout::confirm_logout;

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, _, _) = prepare(&app).await;
    let owner = sign_in(&app).await;
    let take = "SELECT 1 FROM persons FOR NO KEY UPDATE";
    let holding = support::begin_as_owner(&database, scope).await;
    let held = holding.query(take, &[]).await;
    assert_eq!(held.map(|rows| rows.len()).ok(), Some(1));
    let probe = support::begin_as_owner(&database, scope).await;
    let refused = probe.query(&format!("{take} NOWAIT"), &[]).await;
    assert_eq!(
        refused.err().and_then(|refused| refused.code().cloned()),
        Some(tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE),
        "another holds her"
    );

    let bound = std::time::Duration::from_secs(2);
    let begun =
        tokio::time::timeout(bound, begin_totp_enrollment(&app, "acme", Some(&owner))).await;
    let ended = tokio::time::timeout(bound, confirm_logout(&app, "acme", &owner)).await;
    holding.batch_execute("ROLLBACK").await.expect("a rollback");

    assert!(begun.is_ok_and(|begun| begun.is_ok()), "the setup begins");
    assert!(ended.is_ok_and(|ended| ended.is_ok()), "the session ends");
    assert_eq!(
        read_state(&app, scope, owner.session).await,
        Some(SessionState::Ended)
    );
}

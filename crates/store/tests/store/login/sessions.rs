//! What only SQL holds of the clients a session served: a line keeps the
//! expiry of its session, a realm reads its own alone, an answer and an ending that run at once never miss each
//! other, through the store as through the endpoint, and a grant without a
//! person records nothing.

use pgcore::pool::PoolSettings;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use saffui_core::app::App;
use saffui_core::clients::authenticate::PresentedSecret;
use saffui_core::error::ErrorCode;
use saffui_core::ids::mint_id;
use saffui_core::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use saffui_core::login::store::{ServedClients, ServedRecord};
use saffui_core::oidc::authorize::{
    AuthorizationParameters, AuthorizationRefusal, begin_authorization,
};
use saffui_core::oidc::token::{TokenRequest, grant_token};
use saffui_core::ports::storage::UnitOfWork;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{
    Application, CodeFlow, create_person, create_realm, create_service_client,
    register_application, run_code_flow,
};
use saffui_core::tokens::store::RefreshToken;
use time::Duration;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::support::locks::{ON_A_ROW, wait_for_waiter};
use crate::support::{self, connect};

const CALLBACK: &str = "https://app.example.org/cb";
const PASSWORD: &str = "correct horse battery";
/// The challenge of RFC 7636, appendix B: never spent here.
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The realm `name`, its application `portal`, and a session of `ada`.
async fn open_session(app: &App, name: &str) -> (RealmScope, Session) {
    let scope = create_realm(app, name).await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: CALLBACK,
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    register_application(app, scope, portal).await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![3; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&session).await.expect("a session");
    work.commit().await.expect("a commit");
    (scope, session)
}

async fn record(app: &App, scope: RealmScope, session: Uuid) -> ServedRecord {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let recorded = work
        .record_served_client(session, "portal", app.now())
        .await
        .expect("a record");
    work.commit().await.expect("a commit");
    recorded
}

async fn list(app: &App, scope: RealmScope, session: Uuid) -> ServedClients {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let listed = work.list_served_clients(&[session], 10, 10, None).await;
    listed.expect("a read").sessions.remove(0)
}

#[tokio::test]
async fn a_realm_reads_the_clients_its_sessions_served_and_none_of_another() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, session) = open_session(&app, "acme").await;
    let (other, _) = open_session(&app, "globex").await;
    assert_eq!(record(&app, scope, session.id).await, ServedRecord::Written);

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere
            .record_served_client(session.id, "portal", app.now())
            .await,
        Ok(ServedRecord::SessionEnded),
        "a session of another realm is none of this one"
    );
    assert_eq!(
        elsewhere
            .list_served_clients(&[session.id], 10, 10, None)
            .await
            .map(|listed| listed.sessions),
        Ok(vec![ServedClients::default()])
    );
    drop(elsewhere);
    // The rows themselves, read with no filter of their own: row security
    // alone keeps them in their realm.
    let serving = connect(&database, APP_ROLE).await;
    let count_under = async |scope: RealmScope| -> i64 {
        serving
            .batch_execute(&format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
                 set_config('saffui.realm', '{}', true)",
                scope.tenant().as_uuid(),
                scope.realm().as_uuid()
            ))
            .await
            .expect("a scope");
        let counted = serving
            .query_one("SELECT count(*) FROM session_clients", &[])
            .await
            .expect("a count")
            .get(0);
        serving.batch_execute("ROLLBACK").await.expect("a rollback");
        counted
    };
    assert_eq!(count_under(scope).await, 1);
    assert_eq!(count_under(other).await, 0);
}

/// A line keeps the expiry of the session it was written for: retention
/// finds it by that expiry.
#[tokio::test]
async fn a_line_keeps_the_expiry_of_its_session() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, session) = open_session(&app, "acme").await;
    assert_eq!(record(&app, scope, session.id).await, ServedRecord::Written);

    let maintenance = connect(&database, MAINTENANCE_ROLE).await;
    let kept: bool = maintenance
        .query_one(
            "SELECT line.expires_at = session.expires_at
             FROM session_clients AS line
             JOIN sessions AS session USING (tenant_id, realm_id, session_id)",
            &[],
        )
        .await
        .expect("the line")
        .get(0);
    assert!(kept, "the line expires when its session does");
}

#[tokio::test]
async fn an_answer_to_a_session_that_ended_meanwhile_records_nothing_and_is_refused() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, session) = open_session(&app, "acme").await;
    let observer = connect(&database, APP_ROLE).await;

    // The ending, held open.
    let mut ending = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(ending.end_session(session.id).await, Ok(true));
    let answer = {
        let app = app.clone();
        tokio::spawn(async move { record(&app, scope, session.id).await })
    };
    let waited = wait_for_waiter(&observer, ON_A_ROW, &answer).await;
    let read_by_the_ending = ending
        .list_served_clients(&[session.id], 10, 10, None)
        .await
        .expect("a read")
        .sessions;
    ending.commit().await.expect("a commit");

    assert!(waited, "the answer waits on the row of the session");
    assert_eq!(
        answer.await.expect("the answer"),
        ServedRecord::SessionEnded,
        "then reads it ended, and is refused"
    );
    assert_eq!(read_by_the_ending, [ServedClients::default()]);
    assert_eq!(
        list(&app, scope, session.id).await,
        ServedClients::default()
    );
}

/// An ending while an answer holds the session waits for no row: it is
/// refused at once, busy, and ends nothing; one after the answer reads the
/// client it served.
#[tokio::test]
async fn an_ending_while_an_answer_is_in_flight_is_refused_at_once_and_one_after_reads_it() {
    use saffui_core::ports::storage::{StorageError, StorageUnavailable};

    let (app, _database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, session) = open_session(&app, "acme").await;

    // The answer, held open once it wrote its line.
    let mut answer = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        answer
            .record_served_client(session.id, "portal", app.now())
            .await,
        Ok(ServedRecord::Written)
    );
    let mut refused = app.storage.begin(scope).await.expect("a unit of work");
    let started = std::time::Instant::now();
    let ended = refused.end_session(session.id).await;
    let took = started.elapsed();
    drop(refused);
    answer.commit().await.expect("a commit");

    assert_eq!(
        ended,
        Err(StorageError::Unavailable(StorageUnavailable::TimedOut))
    );
    assert!(took < std::time::Duration::from_millis(200), "{took:?}");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.end_session(session.id).await, Ok(true));
    let served = work
        .list_served_clients(&[session.id], 10, 10, None)
        .await
        .expect("a read")
        .sessions
        .remove(0);
    assert_eq!(
        served
            .first
            .iter()
            .map(|client| client.client_id.as_str())
            .collect::<Vec<_>>(),
        ["portal"],
        "it reads the client the answer recorded"
    );
}

/// The tokens `first` and `next` of one family of `session`, to `portal`.
pub(super) fn mint_two(app: &App, session: &Session) -> (RefreshToken, RefreshToken) {
    let now = app.now();
    let family = mint_id(app).expect("an identifier");
    let mint = |digest: u8| RefreshToken {
        token_digest: vec![digest; 32],
        family,
        client_id: "portal".to_owned(),
        person: session.person,
        session: session.id,
        scopes: vec!["openid".to_owned()],
        claims: None,
        issued_at: now,
        expires_at: now + Duration::minutes(30),
    };
    (mint(1), mint(2))
}

/// Spends `first` and writes `next`, in a unit left open: the row of the
/// session is held by the lock of the key the new token refers to it by.
pub(super) async fn rotate_in_flight(
    app: &App,
    scope: RealmScope,
    first: &RefreshToken,
    next: &RefreshToken,
) -> Box<dyn UnitOfWork> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_refresh_token(first).await.expect("a token");
    work.commit().await.expect("a commit");
    let mut rotation = app.storage.begin(scope).await.expect("a unit of work");
    let spent = rotation
        .spend_refresh_token(&first.token_digest, "portal", app.now())
        .await;
    assert_eq!(spent, Ok(Some(first.clone())));
    rotation.insert_refresh_token(next).await.expect("a token");
    rotation
}

/// A rotation of a family of the session is in flight: an ending takes the
/// session at once all the same, and the revocation after it waits for the
/// rotation and takes back the token it wrote.
#[tokio::test]
async fn a_session_ends_at_once_while_a_token_of_it_is_written() {
    let (app, _database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, session) = open_session(&app, "acme").await;
    let (first, next) = mint_two(&app, &session);
    let rotation = rotate_in_flight(&app, scope, &first, &next).await;

    let ending = {
        let app = app.clone();
        tokio::spawn(async move {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let started = std::time::Instant::now();
            let ended = work.end_session(session.id).await;
            let took = started.elapsed();
            if ended.is_err() {
                return (ended, took, None);
            }
            let revoked = work
                .revoke_refresh_tokens_of_sessions(&[session.id], app.now())
                .await;
            work.commit().await.expect("a commit");
            (ended, took, Some(revoked))
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let waits = !ending.is_finished();
    rotation.commit().await.expect("a commit");

    let (ended, took, revoked) = ending.await.expect("the ending");
    assert_eq!(ended, Ok(true));
    assert!(took < std::time::Duration::from_millis(200), "{took:?}");
    assert_eq!(revoked, Some(Ok(1)), "the token it waited on");
    assert!(waits, "the revocation waits for the rotation");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let spent = work
        .spend_refresh_token(&next.token_digest, "portal", app.now())
        .await;
    assert_eq!(spent, Ok(None), "the token the rotation wrote is not spent");
}

/// A rotation of the family of an offline session the password alone
/// proved is in flight: the setting up of a factor ends that session at
/// once all the same, with the browser session.
#[tokio::test]
async fn a_factor_ends_an_offline_session_at_once_while_a_token_of_it_is_written() {
    let (app, _database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, browser) = open_session(&app, "acme").await;
    let offline = Session {
        id: mint_id(&app).expect("an identifier"),
        secret_digest: Vec::new(),
        kind: SessionKind::Offline,
        ..browser.clone()
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&offline).await.expect("a session");
    work.commit().await.expect("a commit");
    let (first, next) = mint_two(&app, &offline);
    let rotation = rotate_in_flight(&app, scope, &first, &next).await;

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let started = std::time::Instant::now();
    let password = [AuthenticationMethod::Password];
    let ended = work
        .end_sessions_proven_only_by(browser.person, &password, None, app.now())
        .await;
    let took = started.elapsed();

    let found = ended.expect("the sessions ended");
    assert!(found.held.is_empty(), "a token written holds nothing");
    let mut ended = found.ended;
    work.commit().await.expect("a commit");
    rotation.commit().await.expect("a commit");
    ended.sort_unstable_by_key(|(id, _)| *id);
    let mut expected = vec![
        (browser.id, SessionKind::Browser),
        (offline.id, SessionKind::Offline),
    ];
    expected.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(ended, expected);
    assert!(took < std::time::Duration::from_millis(200), "{took:?}");
}

/// The endpoint itself: an answer of a live session to a client it never
/// served waits for an ending in flight, then is refused, and records nothing.
#[tokio::test]
async fn an_answer_of_the_endpoint_waits_for_an_ending_in_flight_then_is_refused() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    for client_id in ["portal", "other"] {
        let application = Application {
            client_id,
            redirect_uri: CALLBACK,
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(&app, scope, application).await;
    }
    create_person(&app, scope, "ada", PASSWORD).await;
    let signed_in = run_code_flow(
        &app,
        CodeFlow {
            realm: "acme",
            client_id: "portal",
            client_secret: None,
            redirect_uri: CALLBACK,
            scope: "openid",
            username: "ada",
            password: PASSWORD,
        },
    )
    .await;
    let session = signed_in.ticket.session;
    let observer = connect(&database, APP_ROLE).await;

    // The ending, held open.
    let mut ending = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(ending.end_session(session).await, Ok(true));
    let answer = {
        let app = app.clone();
        tokio::spawn(async move {
            let parameters = AuthorizationParameters {
                response_type: Some("code"),
                client_id: Some("other"),
                redirect_uri: Some(CALLBACK),
                scope: Some("openid"),
                nonce: Some("a-nonce"),
                code_challenge: Some(CHALLENGE),
                code_challenge_method: Some("S256"),
                ..AuthorizationParameters::default()
            };
            match begin_authorization(&app, "acme", parameters, Some(&signed_in.ticket)).await {
                Ok(_) => Ok(()),
                Err(AuthorizationRefusal::Shown(failure)) => Err(Some(failure.code)),
                Err(AuthorizationRefusal::Returned { .. }) => Err(None),
            }
        })
    };
    let waited = wait_for_waiter(&observer, ON_A_ROW, &answer).await;
    ending.commit().await.expect("a commit");

    assert!(waited, "the answer waits on the row of the session");
    assert_eq!(
        answer.await.expect("the answer"),
        Err(Some(ErrorCode::SessionRequired)),
        "then reads it ended, and is refused"
    );
    let served = list(&app, scope, session).await;
    assert_eq!(
        served
            .first
            .iter()
            .map(|client| client.client_id.as_str())
            .collect::<Vec<_>>(),
        ["portal"],
        "the client refused is not recorded"
    );
}

#[tokio::test]
async fn a_grant_to_a_client_as_itself_records_no_session_client() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let secret = create_service_client(&app, scope, "billing", &["invoices:read"]).await;

    let granted = grant_token(
        &app,
        "acme",
        TokenRequest {
            grant_type: Some("client_credentials"),
            client_id: Some("billing"),
            client_secret: Some(PresentedSecret::Basic(secret)),
            ..TokenRequest::default()
        },
    )
    .await;

    assert!(granted.is_ok(), "a token for the service");
    let lines: i64 = connect(&database, MAINTENANCE_ROLE)
        .await
        .query_one("SELECT count(*) FROM session_clients", &[])
        .await
        .expect("a count")
        .get(0);
    assert_eq!(lines, 0);
}

/// Two sign-ins of a person at once, one session short of the most a person
/// keeps: the second waits for no lock the first holds, and is refused at
/// once, busy, opening nothing. The person keeps the most, never more.
#[tokio::test]
async fn two_sign_ins_at_once_leave_a_person_the_most_sessions_and_no_more() {
    use std::sync::Arc;

    use saffui_core::login::session::MOST_BROWSER_SESSIONS;

    use crate::support::open_session;

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let person = create_person(&app, scope, "ada", PASSWORD).await.id;
    for _ in 1..MOST_BROWSER_SESSIONS {
        let mut work = app.storage.begin(scope).await.expect("a unit");
        let opened = open_session(&app, work.as_mut(), person, None).await;
        opened.expect("a session");
        work.commit().await.expect("a commit");
    }
    let app = Arc::new(app);
    let opening: Vec<_> = (0..2)
        .map(|_| {
            let app = Arc::clone(&app);
            tokio::spawn(async move {
                let mut work = app.storage.begin(scope).await.expect("a unit");
                let started = std::time::Instant::now();
                let opened = open_session(&app, work.as_mut(), person, None).await;
                let took = started.elapsed();
                if opened.is_err() {
                    return (opened.map(|_| ()).map_err(|failure| failure.code), took);
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                work.commit().await.expect("a commit");
                (Ok(()), took)
            })
        })
        .collect();
    let mut answered = Vec::new();
    for one in opening {
        answered.push(one.await.expect("a sign-in"));
    }
    answered.sort_by_key(|(opened, _)| opened.is_err());
    assert_eq!(answered[0].0, Ok(()), "{answered:?}");
    assert_eq!(
        answered[1].0,
        Err(ErrorCode::StorageUnavailable),
        "{answered:?}"
    );
    let refused_in = answered[1].1;
    assert!(
        refused_in < std::time::Duration::from_millis(100),
        "{refused_in:?}"
    );

    let owner = connect(&database, "postgres").await;
    let active: i64 = owner
        .query_one(
            "SELECT count(*) FROM sessions WHERE person_id = $1 AND state = 'active'",
            &[&person],
        )
        .await
        .expect("a count")
        .get(0);
    assert_eq!(active, i64::from(MOST_BROWSER_SESSIONS));
}

/// How many rows `statement` took, or the code it was refused with.
async fn take_rows(client: &Client, statement: &str) -> Result<usize, Option<SqlState>> {
    let taken = client.query(statement, &[]).await;
    taken
        .map(|rows| rows.len())
        .map_err(|refused| refused.code().cloned())
}

/// A sign-in from a browser the realm keeps forgets the failures of that
/// browser and keeps it again before it takes the person: while it waits for
/// the browser, it holds those counters and not her.
#[tokio::test]
async fn a_sign_in_forgets_and_keeps_its_browser_before_it_takes_the_person() {
    use saffui_core::login::flow::sign_in_with_password;
    use saffui_core::secret::Secret;

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    create_person(&app, scope, "ada", PASSWORD).await;
    let typed = |password: &str| Secret::new(password.as_bytes().to_vec());
    let first = sign_in_with_password(&app, scope, "ada", typed(PASSWORD), None, &[]).await;
    let signed_in = first.expect("a sign-in").into_signed_in();
    let mark = signed_in.expect("no factor owed").device_mark;
    let marks = [mark.expect("a mark")];
    let guessed = sign_in_with_password(&app, scope, "ada", typed("a guess"), None, &marks).await;
    assert_eq!(
        guessed.err().map(|failure| failure.code),
        Some(ErrorCode::SignInFailed)
    );
    let browser = support::begin_as_owner(&database, scope).await;
    let held = take_rows(&browser, "SELECT 1 FROM known_browsers FOR SHARE").await;
    assert_eq!(held, Ok(1));

    let signing_in = {
        let app = app.clone();
        tokio::spawn(async move {
            let signed_in =
                sign_in_with_password(&app, scope, "ada", typed(PASSWORD), None, &marks);
            signed_in.await.map(|_| ()).map_err(|failure| failure.code)
        })
    };
    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &signing_in).await;
    let probe = support::begin_as_owner(&database, scope).await;
    let person = take_rows(&probe, "SELECT 1 FROM persons FOR NO KEY UPDATE NOWAIT").await;
    let counters = take_rows(&probe, "SELECT 1 FROM login_failures FOR UPDATE NOWAIT").await;
    probe.batch_execute("ROLLBACK").await.expect("a rollback");
    browser.batch_execute("ROLLBACK").await.expect("a rollback");

    assert!(waited, "the sign-in waits for its browser");
    assert_eq!(person, Ok(1), "it does not hold the person yet");
    assert_eq!(counters, Err(Some(SqlState::LOCK_NOT_AVAILABLE)));
    assert_eq!(signing_in.await.expect("an answer"), Ok(()));
}

/// A sign-in never waits for its person: while another unit holds her, it is
/// refused at once, busy, before that unit lets her go.
#[tokio::test]
async fn a_sign_in_is_refused_at_once_while_another_unit_holds_the_person() {
    use saffui_core::ports::storage::{StorageError, StorageUnavailable};

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, session) = open_session(&app, "acme").await;
    let holding = support::begin_as_owner(&database, scope).await;
    let held = take_rows(&holding, "SELECT 1 FROM persons FOR NO KEY UPDATE").await;
    assert_eq!(held, Ok(1));

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let ending = work.end_browser_sessions_past(session.person, session.id, 1, app.now());
    let ended = tokio::time::timeout(std::time::Duration::from_secs(2), ending).await;
    drop(work);
    holding.batch_execute("ROLLBACK").await.expect("a rollback");

    assert_eq!(
        ended,
        Ok(Err(StorageError::Unavailable(StorageUnavailable::TimedOut)))
    );
}

/// An end that waited for a session writes it where it lies, and would miss one
/// another request wrote and left active: none writes a column but its state.
#[tokio::test]
async fn who_serves_writes_the_state_of_a_session_and_no_other_column() {
    let (_, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let serving = connect(&database, APP_ROLE).await;
    let written = "SELECT array_agg(attname::text) FROM pg_attribute
                   WHERE attrelid = 'sessions'::regclass AND attnum > 0
                     AND has_column_privilege(attrelid, attnum, 'UPDATE')";
    let written = serving.query_one(written, &[]).await.expect("the rights");
    assert_eq!(written.get::<_, Vec<String>>(0), ["state"]);
}

/// Three sessions of a person, written in the reverse order of their
/// identifiers. Another holds the first two, and takes the third once their
/// end waits: the end waits for the first, and holds none of them meanwhile.
#[tokio::test]
async fn two_ends_of_several_sessions_of_a_person_wait_in_one_order() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, kept) = open_session(&app, "acme").await;
    let ids = [1, 2, 3].map(Uuid::from_u128);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (rank, id) in ids.into_iter().enumerate().rev() {
        let later = Duration::minutes(i64::try_from(rank).expect("a rank"));
        let session = Session {
            id,
            authenticated_at: kept.authenticated_at + later,
            ..kept.clone()
        };
        work.insert_session(&session).await.expect("a session");
    }
    work.commit().await.expect("a commit");
    let other = support::begin_as_owner(&database, scope).await;
    other
        .batch_execute("SET LOCAL lock_timeout = '2s'")
        .await
        .expect("a bound");
    let take =
        |id: Uuid| format!("SELECT 1 FROM sessions WHERE session_id = '{id}' FOR NO KEY UPDATE");
    assert_eq!(take_rows(&other, &take(ids[0])).await, Ok(1));
    assert_eq!(take_rows(&other, &take(ids[1])).await, Ok(1));

    let ending = {
        let app = app.clone();
        tokio::spawn(async move {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let ended = work.end_sessions(kept.person, &ids).await;
            work.commit().await.expect("a commit");
            ended
        })
    };
    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &ending).await;
    let third = take_rows(&other, &take(ids[2])).await;
    other.batch_execute("ROLLBACK").await.expect("a rollback");

    assert!(waited, "the end waits for the sessions held");
    assert_eq!(third, Ok(1), "the end holds none while it waits");
    let mut ended = ending.await.expect("the end").expect("the sessions ended");
    ended.sort_unstable();
    assert_eq!(ended, ids);
}

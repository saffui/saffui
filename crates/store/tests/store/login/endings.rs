//! What only SQL holds of a session ended from elsewhere: its mark commits
//! without waiting, every answer begun after it is refused at once, and its
//! row waits only for the answers decided before; a mark is written once,
//! stays in its realm, and goes with its session.

use std::sync::Arc;

use pgcore::pool::PoolSettings;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::ids::mint_id;
use saffui_core::login::manage::end_person_session;
use saffui_core::login::session::{
    AuthenticationMethod, Session, SessionKind, SessionState, open_session,
};
use saffui_core::login::store::ServedRecord;
use saffui_core::retention::run_retention_pass;
use saffui_core::tenancy::RealmScope;
use saffui_core::tenancy::resolve::resolve_realm;
use saffui_core::testkit::fixtures::{
    Application, create_administrator, create_person, create_realm, register_application,
};
use store::retention::PgRetention;
use time::Duration;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::support::locks::{ON_A_ROW, count_waiters, wait_for_waiter};
use crate::support::{self, connect};

/// The realm `name`, its application `portal`, an operator who writes
/// people, and a browser session of `ada`.
async fn open_ada_session(app: &App, name: &str) -> (RealmScope, AdminCaller, Session) {
    let scope = create_realm(app, name).await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: "https://app.example.org/cb",
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    register_application(app, scope, portal).await;
    let token = create_administrator(app, name, scope, "operator", &[Capability::UserWrite]).await;
    let operator = authorize_admin_call(app, name, Some(&token), Capability::UserWrite)
        .await
        .expect("an operator");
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
    (scope, operator, session)
}

/// The marks, the state of the row, and the events `session.ended` of a
/// session, read by the owner of the schema.
async fn read_facts(owner: &tokio_postgres::Client, session: Uuid) -> (i64, String, i64) {
    let row = owner
        .query_one(
            "SELECT (SELECT count(*) FROM session_endings WHERE session_id = $1),
                    (SELECT state FROM sessions WHERE session_id = $1),
                    (SELECT count(*) FROM audit_events WHERE kind = 'session.ended')",
            &[&session],
        )
        .await
        .expect("the facts");
    (row.get(0), row.get(1), row.get(2))
}

/// An answer holds the session in its unit; the end is accepted meanwhile,
/// an answer begun after it is refused at once, and the row ends once the
/// first answer commits.
#[tokio::test]
async fn an_end_waits_for_the_answers_decided_before_its_mark_and_for_none_begun_after() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, operator, session) = open_ada_session(&app, "acme").await;
    let (observer, owner) = (
        connect(&database, APP_ROLE).await,
        connect(&database, "postgres").await,
    );
    let mut held = app.storage.begin(scope).await.expect("a unit of work");
    let recorded = held
        .record_served_client(session.id, "portal", app.now())
        .await;
    assert_eq!(recorded, Ok(ServedRecord::Written));

    let app = Arc::new(app);
    let ending = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            end_person_session(&app, &operator, session.person, session.id).await
        })
    };

    assert!(
        wait_for_waiter(&observer, ON_A_ROW, &ending).await,
        "the row waits"
    );
    assert_eq!(
        read_facts(&owner, session.id).await,
        (1, "active".to_owned(), 1),
        "the mark and its event are committed before the answer is"
    );
    let mut after = app.storage.begin(scope).await.expect("a unit of work");
    let refused = after
        .record_served_client(session.id, "portal", app.now())
        .await;
    assert_eq!(
        refused,
        Ok(ServedRecord::SessionEnded),
        "refused without waiting"
    );
    assert!(!ending.is_finished());
    held.commit().await.expect("a commit");

    assert_eq!(ending.await.expect("the end"), Ok(()));
    assert_eq!(
        read_facts(&owner, session.id).await,
        (1, "ended".to_owned(), 1)
    );
    drop(after);
}

/// Twenty ends of one session held by an answer, on a pool of twenty that
/// uses the default wait: one marks it and waits; the others are
/// refused before the answer commits, and another tenant is served
/// meanwhile.
#[tokio::test]
async fn ends_asked_at_once_of_a_held_session_mark_it_once_and_free_their_connections() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, operator, session) = open_ada_session(&app, "acme").await;
    let (elsewhere, _, other) = open_ada_session(&app, "globex").await;
    let (observer, owner) = (
        connect(&database, APP_ROLE).await,
        connect(&database, "postgres").await,
    );
    let mut held = app.storage.begin(scope).await.expect("a unit of work");
    let recorded = held
        .record_served_client(session.id, "portal", app.now())
        .await;
    assert_eq!(recorded, Ok(ServedRecord::Written));

    let app = Arc::new(app);
    let ends: Vec<_> = (0..20)
        .map(|_| {
            let (app, operator) = (Arc::clone(&app), operator.clone());
            tokio::spawn(async move {
                let ended = end_person_session(&app, &operator, session.person, session.id).await;
                ended.map_err(|failure| failure.code)
            })
        })
        .collect();
    // A bound on the wait alone: what is asserted is who answered.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while (ends.iter().filter(|end| end.is_finished()).count() < 19
        || count_waiters(&observer, ON_A_ROW).await == 0)
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(count_waiters(&observer, ON_A_ROW).await, 1, "one end waits");
    let (mut refused, mut waiting) = (0, Vec::new());
    for end in ends {
        if end.is_finished() {
            assert_eq!(end.await.expect("an end"), Err(ErrorCode::SessionNotFound));
            refused += 1;
        } else {
            waiting.push(end);
        }
    }
    let mut read = app.storage.begin(elsewhere).await.expect("a unit of work");
    let served = read.read_session(other.id).await.expect("a read");
    assert!(served.is_some(), "another tenant is served meanwhile");
    drop(read);

    assert_eq!(
        (refused, waiting.len()),
        (19, 1),
        "refused before the answer commits"
    );
    held.commit().await.expect("a commit");
    assert_eq!(waiting.remove(0).await.expect("an end"), Ok(()));
    assert_eq!(
        read_facts(&owner, session.id).await,
        (1, "ended".to_owned(), 1)
    );
    let idle: i64 = owner
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
         AND usename = $1 AND state LIKE 'idle in transaction%'",
            &[&APP_ROLE],
        )
        .await
        .expect("connections left in a transaction")
        .get(0);
    assert_eq!(idle, 0);
}

/// A sign-in of the person ends the session asked to end before its own
/// end does: the row ends once, and the end that comes after finds nothing.
#[tokio::test]
async fn a_sign_in_ends_a_session_asked_to_end_once_and_its_end_then_finds_nothing() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, _, session) = open_ada_session(&app, "acme").await;
    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let marked = work
        .mark_session_ending(session.person, session.id, None, now)
        .await;
    assert_eq!(marked, Ok(true));
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let methods = [AuthenticationMethod::Password];
    let (_, _, opened) = open_session(&app, work.as_mut(), session.person, &methods)
        .await
        .expect("a sign-in");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let ended = work.end_marked_sessions(&[session.id], app.now()).await;
    work.commit().await.expect("a commit");

    assert_eq!(opened.sessions, vec![session.id], "the sign-in ended it");
    assert_eq!(ended, Ok(Vec::new()));
    let owner = connect(&database, "postgres").await;
    let (_, state, _) = read_facts(&owner, session.id).await;
    assert_eq!(state, "ended");
}

/// A mark is read and written only in its realm, never changed nor taken
/// away by the application, read by no other role, and goes with its
/// session.
#[tokio::test]
async fn a_mark_stays_in_its_realm_is_kept_as_written_and_goes_with_its_session() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, _, session) = open_ada_session(&app, "acme").await;
    let (elsewhere, _, _) = open_ada_session(&app, "globex").await;
    let now = app.now();

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let marked = work
        .mark_session_ending(session.person, session.id, None, now)
        .await;
    assert_eq!(marked, Ok(true));
    work.commit().await.expect("a commit");
    let (tenant, realm, sibling) = (
        scope.tenant().as_uuid(),
        scope.realm().as_uuid(),
        Uuid::from_u128(11),
    );
    connect(&database, MAINTENANCE_ROLE)
        .await
        .execute(
            "INSERT INTO realms VALUES ($1, $2, 'acme-two', true, now())",
            &[&tenant, &sibling],
        )
        .await
        .expect("a second realm of the tenant");
    let (_, sibling_scope) = resolve_realm(&app, "acme-two").await.expect("a realm");
    for other in [elsewhere, sibling_scope] {
        let mut work = app.storage.begin(other).await.expect("a unit");
        let marked = work
            .mark_session_ending(session.person, session.id, None, now)
            .await;
        assert_eq!(marked, Ok(false));
    }
    for (other_tenant, other_realm) in [
        (tenant, sibling),
        (elsewhere.tenant().as_uuid(), elsewhere.realm().as_uuid()),
    ] {
        let client = connect(&database, APP_ROLE).await;
        client
            .batch_execute(&format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{other_tenant}', true),
             set_config('saffui.realm', '{other_realm}', true)"
            ))
            .await
            .expect("a scope");
        let seen: i64 = client
            .query_one("SELECT count(*) FROM session_endings", &[])
            .await
            .expect("a count")
            .get(0);
        assert_eq!(seen, 0);
        let denied = client
            .execute(
                "INSERT INTO session_endings VALUES ($1, $2, $3)",
                &[&tenant, &realm, &session.id],
            )
            .await
            .expect_err("a mark outside its scope");
        assert_eq!(denied.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    }
    let application = connect(&database, APP_ROLE).await;
    for refused in [
        "UPDATE session_endings SET session_id = session_id",
        "DELETE FROM session_endings",
    ] {
        let failed = application.execute(refused, &[]).await.expect_err(refused);
        assert_eq!(
            failed.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{refused}"
        );
    }
    for role in [MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE] {
        let failed = connect(&database, role)
            .await
            .query("SELECT 1 FROM session_endings", &[])
            .await
            .expect_err(role);
        assert_eq!(
            failed.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{role}"
        );
    }
    let owner = connect(&database, "postgres").await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    run_retention_pass(
        &retention,
        session.expires_at + Duration::seconds(1),
        std::time::Duration::from_mins(1),
    )
    .await
    .expect("a pass")
    .expect("this node's pass");
    let left = owner.query_one(
        "SELECT (SELECT count(*) FROM sessions WHERE session_id = $1), (SELECT count(*) FROM session_endings)",
        &[&session.id],
    ).await.expect("counts after retention");
    assert_eq!((left.get::<_, i64>(0), left.get::<_, i64>(1)), (0, 0));
}

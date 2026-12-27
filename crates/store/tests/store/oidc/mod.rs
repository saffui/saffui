//! Pushed requests on Postgres: a reference is taken by one presentation,
//! the table holds what the node writes and nothing else, each role holds
//! what its work takes, and what expired goes, the oldest first.

use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::oidc::code::{KEPT_NAMES, KeptRequest, PushedRequest};
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use saffui_core::retention::{PurgeOutcome, run_retention_pass};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::create_realm;
use serde_json::{Value, json};
use store::retention::PgRetention;
use time::{Duration, OffsetDateTime};
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::support;
use crate::support::locks::{ON_A_ROW, count_waiters, wait_for_waiter};

const COLUMNS: [&str; 8] = [
    "tenant_id",
    "realm_id",
    "reference_digest",
    "client_id",
    "client_row",
    "parameters",
    "signed_with",
    "expires_at",
];

fn write_request(digest: u8, expires_at: OffsetDateTime) -> PushedRequest {
    PushedRequest {
        reference_digest: [digest; 32],
        client_id: "portal".to_owned(),
        client_row: Uuid::from_u128(7),
        kept: KeptRequest::read_document(&json!({ "state": "s" })).expect("a kept request"),
        signed_with: None,
        expires_at,
    }
}

async fn push(app: &App, scope: RealmScope, pushed: &PushedRequest, now: OffsetDateTime) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_pushed_request(pushed, now)
        .await
        .expect("a pushed request");
    work.commit().await.expect("a commit");
}

/// A session of `role` bound to `scope` until it ends.
pub(crate) async fn connect_in(database: &TestDatabase, role: &str, scope: RealmScope) -> Client {
    let client = support::connect(database, role).await;
    client
        .execute(
            "SELECT set_config('saffui.tenant', $1, false), set_config('saffui.realm', $2, false)",
            &[
                &scope.tenant().as_uuid().to_string(),
                &scope.realm().as_uuid().to_string(),
            ],
        )
        .await
        .expect("the scope");
    client
}

/// What `statement` does under `role` in `scope`, undone after: the rows
/// it wrote, or the constraint that refused it, else the code of the refusal.
async fn try_in(
    database: &TestDatabase,
    role: &str,
    scope: RealmScope,
    statement: &str,
) -> Result<u64, String> {
    let client = connect_in(database, role, scope).await;
    client.batch_execute("BEGIN").await.expect("a transaction");
    let done = client.execute(statement, &[]).await;
    client.batch_execute("ROLLBACK").await.expect("a rollback");
    done.map_err(|refused| match refused.as_db_error() {
        Some(said) => said
            .constraint()
            .map_or_else(|| said.code().code().to_owned(), str::to_owned),
        None => refused.to_string(),
    })
}

#[tokio::test]
async fn a_reference_is_served_once_whichever_presentation_waits_and_after_a_rollback() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "pushed-once").await;
    let observer = support::connect(&database, pgcore::APP_ROLE).await;
    let now = app.now();

    for (rolled_back, digest) in [(false, 1), (true, 2)] {
        let pushed = write_request(digest, now + Duration::minutes(1));
        push(&app, scope, &pushed, now).await;
        let mut first = app.storage.begin(scope).await.expect("a unit of work");
        let taken = first
            .take_pushed_request(&[digest; 32], "portal", now)
            .await;
        assert!(taken.expect("a take").is_some());
        let racing = app.clone();
        let second = tokio::spawn(async move {
            let mut work = racing.storage.begin(scope).await.expect("a unit of work");
            work.take_pushed_request(&[digest; 32], "portal", now).await
        });
        assert!(
            wait_for_waiter(&observer, ON_A_ROW, &second).await,
            "the second waits"
        );
        if rolled_back {
            drop(first);
        } else {
            first.commit().await.expect("a commit");
        }
        let second = second.await.expect("the second").expect("a take");
        assert_eq!(second.is_some(), rolled_back, "rolled back: {rolled_back}");
    }

    push(
        &app,
        scope,
        &write_request(3, now + Duration::minutes(1)),
        now,
    )
    .await;
    let mut holding = app.storage.begin(scope).await.expect("a unit of work");
    let held = holding.take_pushed_request(&[3; 32], "portal", now).await;
    assert!(held.expect("a take").is_some());
    let mut waiting = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        waiting.take_pushed_request(&[3; 32], "portal", now).await,
        Err(StorageError::Unavailable(StorageUnavailable::TimedOut)),
        "a presentation waits a while, then is told to come back"
    );
    drop(waiting);
    holding.commit().await.expect("a commit");
    let mut again = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        again.take_pushed_request(&[3; 32], "portal", now).await,
        Ok(None)
    );
}

#[tokio::test]
async fn each_role_holds_on_pushed_requests_what_its_work_takes_and_no_more() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "pushed-rights").await;
    let other = create_realm(&app, "pushed-rights-other").await;
    let owner = support::connect(&database, "saffui_owner").await;
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE] {
        for column in COLUMNS {
            for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
                let held: bool = owner
                    .query_one(
                        "SELECT has_column_privilege($1, 'pushed_requests', $2, $3)",
                        &[&role, &column, &privilege],
                    )
                    .await
                    .expect("a privilege")
                    .get(0);
                let granted = match (role, privilege) {
                    (APP_ROLE, "SELECT" | "INSERT") => true,
                    (APP_ROLE, "UPDATE") => column == "tenant_id",
                    (RETENTION_ROLE, "SELECT") => column == "expires_at",
                    _ => false,
                };
                assert_eq!(held, granted, "{role}: {privilege} ({column})");
            }
        }
        let held: bool = owner
            .query_one(
                "SELECT has_column_privilege($1, 'pushed_requests', 'ctid', 'SELECT')",
                &[&role],
            )
            .await
            .expect("a privilege")
            .get(0);
        let granted = [APP_ROLE, RETENTION_ROLE].contains(&role);
        assert_eq!(held, granted, "{role}: SELECT (ctid)");
        for privilege in [
            "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "TRIGGER",
        ] {
            let held: bool = owner
                .query_one(
                    "SELECT has_table_privilege($1, 'pushed_requests', $2)",
                    &[&role, &privilege],
                )
                .await
                .expect("a privilege")
                .get(0);
            let granted = privilege == "DELETE" && [APP_ROLE, RETENTION_ROLE].contains(&role);
            assert_eq!(held, granted, "{role}: {privilege}");
        }
    }
    let to_all: i64 = owner
        .query_one(
            "SELECT count(*) FROM pg_class, aclexplode(relacl) AS granted
             WHERE relname = 'pushed_requests' AND granted.grantee = 0",
            &[],
        )
        .await
        .expect("a count")
        .get(0);
    assert_eq!(to_all, 0, "nothing granted to all");

    push(&app, scope, &write_request(1, app.now()), app.now()).await;
    let denied = Err(SqlState::INSUFFICIENT_PRIVILEGE.code().to_owned());
    let update = |set: &str| format!("UPDATE pushed_requests SET {set}");
    for refused in [
        "parameters = '{}'",
        "expires_at = now()",
        "realm_id = realm_id",
    ] {
        assert_eq!(
            try_in(&database, APP_ROLE, scope, &update(refused)).await,
            denied,
            "{refused}"
        );
    }
    let unchanged = update("tenant_id = tenant_id");
    assert_eq!(try_in(&database, APP_ROLE, scope, &unchanged).await, Ok(1));
    let moved = update(&format!("tenant_id = '{}'", other.tenant().as_uuid()));
    let refused = try_in(&database, APP_ROLE, scope, &moved).await;
    assert!(
        refused == denied || refused == Err("pushed_requests_tenant_id_realm_id_fkey".to_owned()),
        "a row stays in its tenant: {refused:?}"
    );
    let retention = connect_in(&database, RETENTION_ROLE, scope).await;
    let read = retention
        .query("SELECT parameters FROM pushed_requests", &[])
        .await;
    assert_eq!(
        read.expect_err("not what it says").code(),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE)
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "each bound of the table, then each read"
)]
async fn a_pushed_request_the_node_would_not_write_is_refused_by_the_table_or_by_its_read() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "pushed-checks").await;
    let insert = |digest: &str, client_id: &str, parameters: &str, signed_with: &str| {
        format!(
            "INSERT INTO pushed_requests (tenant_id, realm_id, reference_digest, client_id,
                                          client_row, parameters, signed_with, expires_at)
             VALUES (saffui_current_tenant(), saffui_current_realm(), {digest}, '{client_id}',
                     gen_random_uuid(), '{parameters}', {signed_with}, now())"
        )
    };
    let digest = "sha256('a')";
    let long_client = "c".repeat(65);
    let at_most = |length: usize| format!(r#"{{"state": "{}"}}"#, "x".repeat(length - 13));
    for (constraint, statement) in [
        (
            "reference_digest",
            insert("'\\x00'::bytea", "portal", "{}", "NULL"),
        ),
        ("client_id", insert(digest, &long_client, "{}", "NULL")),
        ("parameters", insert(digest, "portal", "[]", "NULL")),
        (
            "signed_with",
            insert(digest, "portal", "{}", "'HS256HS256HS256HS'"),
        ),
        (
            "parameters",
            insert(digest, "portal", &at_most(24_577), "NULL"),
        ),
    ] {
        let refused = try_in(&database, APP_ROLE, scope, &statement).await;
        assert_eq!(refused, Err(format!("pushed_requests_{constraint}_check")));
    }
    let fits = insert(digest, "portal", &at_most(24_576), "NULL");
    assert_eq!(try_in(&database, APP_ROLE, scope, &fits).await, Ok(1));

    // The longest form a node keeps: twelve strings, 16384 bytes compact.
    let mut written = serde_json::Map::new();
    for name in KEPT_NAMES {
        written.insert(name.to_owned(), Value::String(String::new()));
    }
    let base = Value::Object(written.clone()).to_string().len();
    written.insert(
        KEPT_NAMES[0].to_owned(),
        Value::String("x".repeat(16_384 - base)),
    );
    let longest = KeptRequest::read_document(&Value::Object(written)).expect("a kept form");
    assert_eq!(longest.write_document().to_string().len(), 16_384);
    let mut pushed = write_request(1, app.now() + Duration::minutes(1));
    pushed.kept = longest;
    push(&app, scope, &pushed, app.now()).await;
    let owner = connect_in(&database, "saffui_owner", scope).await;
    let length: i32 = owner
        .query_one(
            "SELECT octet_length(parameters::text) FROM pushed_requests",
            &[],
        )
        .await
        .expect("a length")
        .get(0);
    assert_eq!(length, 16_407);

    let nul = KeptRequest::read_document(&json!({ "state": "a\u{0}" })).expect("a kept form");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let with_nul = PushedRequest {
        kept: nul,
        ..write_request(2, app.now())
    };
    assert!(
        work.insert_pushed_request(&with_nul, app.now())
            .await
            .is_err(),
        "no NUL in text"
    );
    drop(work);
    let not_a_string = insert("sha256('n')", "portal", r#"{"state": 1}"#, "NULL");
    let not_a_string = not_a_string.replace("now())", "now() + interval '1 hour')");
    owner
        .batch_execute(&not_a_string)
        .await
        .expect("a member that is not a string");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let digest: [u8; 32] = owner
        .query_one("SELECT sha256('n')", &[])
        .await
        .expect("a digest")
        .get::<_, Vec<u8>>(0)
        .try_into()
        .expect("32 bytes");
    let taken = work.take_pushed_request(&digest, "portal", app.now()).await;
    assert_eq!(taken, Err(StorageError::Failed));

    let bind = |set: &str, client_id: &str| {
        format!(
            "UPDATE clients SET {set} require_pushed_authorization_requests = true WHERE client_id = '{client_id}'"
        )
    };
    saffui_core::testkit::fixtures::create_application(
        &app,
        scope,
        "portal",
        "https://app.example.org/cb",
        false,
    )
    .await;
    saffui_core::testkit::fixtures::create_application(
        &app,
        scope,
        "webapp",
        "https://app.example.org/cb",
        true,
    )
    .await;
    for (constraint, statement) in [
        ("public", bind("", "webapp")),
        ("registered", bind("self_registered = true,", "portal")),
    ] {
        let refused = try_in(&database, "saffui_owner", scope, &statement).await;
        assert_eq!(
            refused,
            Err(format!("clients_{constraint}_push_not_required"))
        );
    }
    assert_eq!(
        try_in(&database, "saffui_owner", scope, &bind("", "portal")).await,
        Ok(1)
    );
}

#[tokio::test]
async fn retention_removes_the_oldest_expired_requests_first_and_none_at_its_instant() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "pushed-retention").await;
    let now = app.now();
    let owner = connect_in(&database, "saffui_owner", scope).await;
    // 1500 expired in an order that is not theirs, 100 not yet.
    owner
        .execute(
            "INSERT INTO pushed_requests (tenant_id, realm_id, reference_digest, client_id,
                                          client_row, parameters, expires_at)
             SELECT saffui_current_tenant(), saffui_current_realm(), sha256(n::text::bytea),
                    'portal', gen_random_uuid(), '{}',
                    $1::timestamptz - make_interval(mins => 1500 - (n * 7919) % 1600)
             FROM generate_series(0, 1599) AS n",
            &[&now],
        )
        .await
        .expect("planted requests");
    push(
        &app,
        scope,
        &write_request(1, now - Duration::microseconds(1)),
        now - Duration::days(2),
    )
    .await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let count = async |older_than: Duration| -> i64 {
        owner
            .query_one(
                "SELECT count(*) FROM pushed_requests WHERE expires_at < $1",
                &[&(now - older_than)],
            )
            .await
            .expect("a count")
            .get(0)
    };

    let first = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    let removed = first.map(|report| report.map(|report| report.list_tables()[11].1));
    let removed = removed.expect("a pass").expect("a report");
    assert_eq!(
        (removed.removed, removed.outcome),
        (1_000, PurgeOutcome::RowsLeft)
    );
    assert_eq!(
        count(Duration::minutes(500)).await,
        0,
        "the oldest went first"
    );
    assert_eq!(count(Duration::ZERO).await, 501);
    run_retention_pass(&retention, now, std::time::Duration::ZERO)
        .await
        .expect("a pass");
    assert_eq!(count(Duration::ZERO).await, 0);
    let left: i64 = owner
        .query_one("SELECT count(*) FROM pushed_requests", &[])
        .await
        .expect("a count")
        .get(0);
    assert_eq!(
        left, 100,
        "expired at the instant of the pass is not past it"
    );
}

/// Row security lifted from the table, as a relaxed policy would: the keys a
/// push names keep it to its realm.
#[tokio::test]
async fn a_push_passes_over_an_expired_request_another_holds_and_removes_the_others() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "pushed-skipped").await;
    let other = create_realm(&app, "pushed-beside").await;
    let now = app.now();
    let long_ago = now - Duration::hours(1);
    for digest in 1..=3 {
        let expired = write_request(digest, now - Duration::minutes(i64::from(4 - digest)));
        push(&app, scope, &expired, long_ago).await;
    }
    // Between the one held and the next: a push that saw it would take it first.
    let beside = write_request(4, now - Duration::seconds(150));
    push(&app, other, &beside, long_ago).await;
    let lifted = "ALTER TABLE pushed_requests DISABLE ROW LEVEL SECURITY";
    support::run_as_superuser(&database, lifted).await;
    let holder = connect_in(&database, APP_ROLE, scope).await;
    holder
        .batch_execute(
            "BEGIN; SELECT 1 FROM pushed_requests ORDER BY expires_at LIMIT 1 FOR UPDATE",
        )
        .await
        .expect("the oldest held");
    let observer = support::connect(&database, APP_ROLE).await;

    let pushing = app.clone();
    let pushed = tokio::spawn(async move {
        push(
            &pushing,
            scope,
            &write_request(9, now + Duration::minutes(1)),
            now,
        )
        .await;
    });

    assert!(
        !wait_for_waiter(&observer, ON_A_ROW, &pushed).await,
        "it waits for no row"
    );
    pushed.await.expect("a push");
    assert_eq!(count_waiters(&observer, ON_A_ROW).await, 0);
    holder
        .batch_execute("COMMIT")
        .await
        .expect("the oldest let go");
    for (realm, digest, kept) in [
        (scope, 1, true),
        (scope, 2, false),
        (scope, 3, false),
        (other, 4, true),
    ] {
        let mut work = app.storage.begin(realm).await.expect("a unit of work");
        let taken = work
            .take_pushed_request(&[digest; 32], "portal", long_ago)
            .await;
        assert_eq!(taken.expect("a take").is_some(), kept, "{digest}");
    }
}

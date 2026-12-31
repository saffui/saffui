//! The runner against a real Postgres: what only a server can prove.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pgcore::connect::{ConnectionPlan, TlsMode, plan_connection};
use pgcore::lock::{MIGRATION_LOCK, SessionLock};
use pgcore::migrate::plan::PlanError;
use pgcore::migrate::window::SchemaWindow;
use pgcore::migrate::{EMBEDDED, MigrateError, Migration, apply_pending};
use pgcore::pool::{PoolSettings, build_pool};
use pgcore::probe::{ProbeFailure, probe_database};
use pgcore::role::{Privilege, read_role_facts, refuse_privileged_role};
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_postgres::error::SqlState;

const OWNER: &str = "saffui_owner";
const NOTES: Migration = Migration {
    version: 1,
    name: "0001_notes",
    sql: "CREATE TABLE notes (id integer PRIMARY KEY, body text NOT NULL); GRANT SELECT ON notes TO saffui_app",
};
const NOTES_AUTHOR: Migration = Migration {
    version: 2,
    name: "0002_notes_author",
    sql: "ALTER TABLE notes ADD COLUMN author text;",
};
const BROKEN: Migration = Migration {
    version: 2,
    name: "0002_broken",
    sql: "ALTER TABLE notes ADD COLUMN author text; SELECT * FROM no_such_table;",
};

async fn count_columns(plan: &ConnectionPlan, table: &str) -> i64 {
    let client = plan.connect_directly().await.expect("a connection");
    client
        .query_one(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = $1",
            &[&table],
        )
        .await
        .expect("the column count")
        .get(0)
}

#[tokio::test]
async fn migrations_apply_from_nothing_and_a_second_run_applies_nothing() {
    let database = TestDatabase::create(&[]).await;
    let owner = database.plan(OWNER);
    let first = apply_pending(&owner, &[NOTES, NOTES_AUTHOR])
        .await
        .expect("a first run");
    assert_eq!(first.applied, vec![1, 2]);
    assert_eq!(first.schema_version, 2);
    let second = apply_pending(&owner, &[NOTES, NOTES_AUTHOR])
        .await
        .expect("a second run");
    assert_eq!(second.applied, Vec::<i32>::new(), "nothing was pending");
    assert_eq!(second.schema_version, 2);
}

#[tokio::test]
async fn a_failed_migration_leaves_nothing_of_itself() {
    let database = TestDatabase::create(&[NOTES]).await;
    let owner = database.plan(OWNER);
    let failed = apply_pending(&owner, &[NOTES, BROKEN]).await;
    assert!(
        matches!(failed, Err(MigrateError::Failed { version: 2, .. })),
        "{failed:?}"
    );
    assert_eq!(
        count_columns(&owner, "notes").await,
        2,
        "the column the failed migration added is gone with it"
    );
}

/// Expand, then fill: the fill reaches a note committed while the migration
/// waited for the lock of its table.
#[tokio::test]
async fn a_fill_reaches_a_row_written_while_its_migration_waited_under_a_repeatable_read_default() {
    let database = TestDatabase::create(&[NOTES]).await;
    database.default_transactions_to_repeatable_read().await;
    let owner = database.plan(OWNER);
    let writer = owner.connect_directly().await.expect("a connection");
    writer
        .batch_execute("INSERT INTO notes VALUES (1, 'before')")
        .await
        .expect("a note");
    writer
        .batch_execute("BEGIN; INSERT INTO notes VALUES (2, 'meanwhile')")
        .await
        .expect("a note not yet committed");
    let filled = Migration {
        sql: "ALTER TABLE notes ADD COLUMN author text; UPDATE notes SET author = 'unknown';",
        ..NOTES_AUTHOR
    };
    let runner = owner.clone();
    let migrating = tokio::spawn(async move { apply_pending(&runner, &[NOTES, filled]).await });
    let observer = owner.connect_directly().await.expect("a connection");
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let waiting: i64 = observer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
                &[],
            )
            .await
            .expect("a count")
            .get(0);
        if waiting > 0 || migrating.is_finished() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the migration never waited for the table"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !migrating.is_finished(),
        "the migration waits for the table"
    );
    writer.batch_execute("COMMIT").await.expect("a commit");

    let applied = migrating.await.expect("the run").expect("a run");

    assert_eq!(applied.applied, vec![2]);
    let unfilled: i64 = observer
        .query_one("SELECT count(*) FROM notes WHERE author IS NULL", &[])
        .await
        .expect("a count")
        .get(0);
    assert_eq!(unfilled, 0, "the note written meanwhile was filled too");
}

#[tokio::test]
async fn a_migration_edited_after_it_was_applied_is_refused() {
    let database = TestDatabase::create(&[NOTES]).await;
    let edited = Migration {
        sql: "CREATE TABLE notes (id integer PRIMARY KEY);",
        ..NOTES
    };
    let refused = apply_pending(&database.plan(OWNER), &[edited]).await;
    assert!(
        matches!(
            refused,
            Err(MigrateError::Plan(PlanError::Drift { version: 1 })),
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_binary_older_than_the_schema_refuses_to_migrate() {
    let database = TestDatabase::create(&[NOTES, NOTES_AUTHOR]).await;

    let refused = apply_pending(&database.plan(OWNER), &[NOTES]).await;

    assert!(
        matches!(
            refused,
            Err(MigrateError::Plan(PlanError::Ahead { version: 2 }))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_second_runner_is_refused_while_the_first_holds_the_lock() {
    let database = TestDatabase::create(&[]).await;
    let owner = database.plan(OWNER);
    let holder = owner.connect_directly().await.expect("a connection");
    let held = SessionLock::try_acquire(holder, MIGRATION_LOCK)
        .await
        .expect("the lock, free at first");

    let refused = apply_pending(&owner, &[NOTES]).await;
    assert!(
        matches!(refused, Err(MigrateError::AlreadyRunning)),
        "{refused:?}"
    );

    held.release().await.expect("the lock released");
    let applied = apply_pending(&owner, &[NOTES]).await.expect("a run alone");
    assert_eq!(applied.applied, vec![1]);
}

#[tokio::test]
async fn a_role_that_bypasses_row_security_does_not_run_the_migrations() {
    let database = TestDatabase::create(&[]).await;

    for role in ["postgres", "saffui_test_superuser_only", MAINTENANCE_ROLE] {
        let refused = apply_pending(&database.plan(role), &[NOTES]).await;
        assert!(
            matches!(&refused, Err(MigrateError::RunnerBypassesRowSecurity(name)) if name == role),
            "{role}: {refused:?}"
        );
    }
    let applied = apply_pending(&database.plan(OWNER), &[NOTES])
        .await
        .expect("a run under the owner");
    assert_eq!(applied.applied, vec![1], "the refused runs applied nothing");
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_member_of_a_role_that_bypasses_row_security_runs_the_migrations_as_itself() {
    let database = TestDatabase::create(&[]).await;
    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    superuser
        .batch_execute(
            "GRANT CREATE ON SCHEMA public TO saffui_test_member_of_maintenance;
             GRANT INSERT ON schema_migrations TO saffui_test_member_of_maintenance;",
        )
        .await
        .expect("the rights of a runner");
    drop(superuser);

    // Its functions would run with its own attributes, which bypass nothing.
    let applied = apply_pending(
        &database.plan("saffui_test_member_of_maintenance"),
        &[NOTES],
    )
    .await
    .expect("a run under a mere member");
    assert_eq!(applied.applied, vec![1]);
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_database_without_public_refuses_the_migrations_instead_of_keeping_them_for_a_session() {
    let database = TestDatabase::create(&[]).await;
    let owner = database.plan(OWNER);
    owner
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute("DROP SCHEMA public CASCADE")
        .await
        .expect("public gone");

    let refused = apply_pending(&owner, &[NOTES]).await;

    assert!(
        matches!(&refused, Err(MigrateError::Database(error))
            if error.code() == Some(&SqlState::INVALID_SCHEMA_NAME)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn the_probe_tells_a_schema_behind_from_a_schema_ahead() {
    let database = TestDatabase::create(&[NOTES]).await;
    let pool = build_pool(&database.plan(APP_ROLE), PoolSettings::default()).expect("a pool");
    let patience = Duration::from_secs(2);
    let probe = |oldest, newest| probe_database(&pool, SchemaWindow { oldest, newest }, patience);

    assert_eq!(probe(1, 1).await, Ok(()));
    assert_eq!(
        probe(2, 2).await,
        Err(ProbeFailure::SchemaBehind {
            found: 1,
            oldest: 2
        })
    );
    assert_eq!(
        probe(0, 0).await,
        Err(ProbeFailure::SchemaAhead {
            found: 1,
            newest: 0
        })
    );
}

#[tokio::test]
async fn a_database_that_was_never_migrated_is_at_version_zero() {
    let database = TestDatabase::create(&[]).await;
    let pool = build_pool(&database.plan(APP_ROLE), PoolSettings::default()).expect("a pool");

    let behind = probe_database(
        &pool,
        SchemaWindow {
            oldest: 1,
            newest: 1,
        },
        Duration::from_secs(2),
    )
    .await;

    assert_eq!(
        behind,
        Err(ProbeFailure::SchemaBehind {
            found: 0,
            oldest: 1
        })
    );
}

#[tokio::test]
async fn the_probe_says_when_nothing_answers() {
    let nowhere = pgcore::connect::plan_connection(
        "host=127.0.0.1 port=1 user=saffui_app dbname=saffui",
        None,
        None,
    )
    .expect("a loopback plan");
    let pool = build_pool(&nowhere, PoolSettings::default()).expect("a pool");

    let failure = probe_database(
        &pool,
        SchemaWindow {
            oldest: 0,
            newest: 0,
        },
        Duration::from_secs(2),
    )
    .await;

    assert_eq!(failure, Err(ProbeFailure::Unreachable));
}

#[tokio::test]
async fn the_probe_says_when_the_database_refuses() {
    let database = TestDatabase::create(&[]).await;
    let unknown_database = pgcore::connect::plan_connection(
        &database
            .connection_string(APP_ROLE)
            .replace(database.name(), "saffui_no_such_database"),
        None,
        None,
    )
    .expect("a loopback plan");
    let pool = build_pool(&unknown_database, PoolSettings::default()).expect("a pool");

    let failure = probe_database(
        &pool,
        SchemaWindow {
            oldest: 0,
            newest: 0,
        },
        Duration::from_secs(2),
    )
    .await;

    assert_eq!(failure, Err(ProbeFailure::Refused));
}

#[tokio::test]
async fn the_probe_says_when_every_connection_is_taken() {
    let database = TestDatabase::create(&[]).await;
    let one_connection = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), one_connection).expect("a pool");
    let _taken = pool.get().await.expect("the only connection");

    let failure = probe_database(
        &pool,
        SchemaWindow {
            oldest: 0,
            newest: 0,
        },
        Duration::from_millis(200),
    )
    .await;

    assert_eq!(failure, Err(ProbeFailure::PoolExhausted));
}

#[tokio::test]
async fn the_probe_says_a_lock_waited_for_past_its_bound_is_a_time_out() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute("BEGIN; LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the history locked");
    let settings = PoolSettings {
        max_size: 1,
        wait_timeout: Duration::from_millis(300),
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), settings).expect("a pool");

    let failure = probe_database(
        &pool,
        SchemaWindow {
            oldest: 0,
            newest: 0,
        },
        Duration::from_secs(5),
    )
    .await;
    owner
        .batch_execute("ROLLBACK")
        .await
        .expect("the lock let go");

    assert_eq!(failure, Err(ProbeFailure::TimedOut), "busy, not refused");
}

#[tokio::test]
async fn a_probe_that_gave_up_leaves_no_statement_waiting_behind_it() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute("BEGIN; LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the history locked");
    // The pool bounds a lock at 5 s, past the patience of the probe.
    let one_connection = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), one_connection).expect("a pool");

    let failure = probe_database(
        &pool,
        SchemaWindow {
            oldest: 0,
            newest: 0,
        },
        Duration::from_millis(300),
    )
    .await;
    let started = Instant::now();
    pool.get()
        .await
        .expect("a connection")
        .query_one("SELECT 1", &[])
        .await
        .expect("an answer");
    let waited = started.elapsed();
    // Only a superuser sees what the sessions of another role wait on.
    let sessions: (i64, i64) = {
        let row = database
            .plan("postgres")
            .connect_directly()
            .await
            .expect("a connection")
            .query_one(
                &format!(
                    "SELECT count(*), count(*) FILTER (WHERE wait_event_type = 'Lock') \
                     FROM pg_stat_activity \
                     WHERE datname = current_database() AND usename = '{APP_ROLE}'"
                ),
                &[],
            )
            .await
            .expect("the sessions of the serving role");
        (row.get(0), row.get(1))
    };
    owner
        .batch_execute("ROLLBACK")
        .await
        .expect("the lock let go");

    assert_eq!(failure, Err(ProbeFailure::TimedOut));
    assert!(
        waited < Duration::from_secs(1),
        "the next borrower waited {waited:?} behind the probe"
    );
    assert_eq!(
        sessions,
        (1, 0),
        "one session for a pool of one, and none waiting on the lock"
    );
    wait_for_superuser_sessions_to_end(&database).await;
}

/// A relay to the cluster that stops passing the answers of the server on a
/// connection once its client sets `statement_timeout`: a link gone silent.
struct SilencingRelay {
    port: u16,
    /// How many connections it has silenced.
    silenced: Arc<AtomicUsize>,
}

async fn start_silencing_relay(cluster: (String, u16)) -> SilencingRelay {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = listener.local_addr().expect("an address").port();
    let silenced = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&silenced);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(relay_one_connection(
                client,
                cluster.clone(),
                Arc::clone(&counted),
            ));
        }
    });
    SilencingRelay { port, silenced }
}

async fn relay_one_connection(
    client: TcpStream,
    cluster: (String, u16),
    counted: Arc<AtomicUsize>,
) {
    let Ok(server) = TcpStream::connect((cluster.0.as_str(), cluster.1)).await else {
        return;
    };
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    let silenced = Arc::new(AtomicBool::new(false));
    let heard = Arc::clone(&silenced);
    let upstream = async move {
        let mut buffer = [0_u8; 8192];
        while let Ok(read) = from_client.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            if !heard.load(Ordering::SeqCst)
                && buffer[..read]
                    .windows(b"statement_timeout".len())
                    .any(|window| window == b"statement_timeout")
            {
                heard.store(true, Ordering::SeqCst);
                counted.fetch_add(1, Ordering::SeqCst);
            }
            if to_server.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
    };
    let downstream = async move {
        let mut buffer = [0_u8; 8192];
        while let Ok(read) = from_server.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            if !silenced.load(Ordering::SeqCst)
                && to_client.write_all(&buffer[..read]).await.is_err()
            {
                break;
            }
        }
    };
    tokio::join!(upstream, downstream);
}

#[tokio::test]
async fn a_probe_that_hears_nothing_back_does_not_give_its_connection_back() {
    let database = TestDatabase::create(&[]).await;
    let direct = database.connection_string(APP_ROLE);
    let field = |key: &str| {
        direct
            .split_whitespace()
            .find_map(|field| field.strip_prefix(key))
            .expect("a field of the connection string")
            .to_owned()
    };
    let (host, port) = (field("host="), field("port="));
    let relay = start_silencing_relay((host.clone(), port.parse().expect("a port"))).await;
    let through_relay = direct.replace(
        &format!("host={host} port={port}"),
        &format!("host=127.0.0.1 port={}", relay.port),
    );
    let plan = plan_connection(&through_relay, Some(TlsMode::Disable), None).expect("a plan");
    // Patient: a silent connection given back would hold its next borrower
    // longer than this test waits for it.
    let patient_pool = PoolSettings {
        max_size: 1,
        wait_timeout: Duration::from_mins(1),
        ..PoolSettings::default()
    };
    let pool = build_pool(&plan, patient_pool).expect("a pool");

    let failure = probe_database(
        &pool,
        SchemaWindow {
            oldest: 0,
            newest: 0,
        },
        Duration::from_millis(300),
    )
    .await;
    let next = tokio::time::timeout(Duration::from_secs(2), async {
        pool.get()
            .await
            .expect("a connection")
            .query_one("SELECT 1", &[])
            .await
            .map(|_| ())
    })
    .await;

    assert_eq!(failure, Err(ProbeFailure::TimedOut));
    assert_eq!(
        relay.silenced.load(Ordering::SeqCst),
        1,
        "the probe gave up on a link gone silent, not on a slow connection"
    );
    assert!(
        matches!(next, Ok(Ok(()))),
        "the next borrower got a fresh connection, not the silent one: {next:?}"
    );
}

#[tokio::test]
async fn a_pooled_session_finds_the_objects_of_the_product_in_public_first() {
    let database = TestDatabase::create(&[]).await;
    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    // A schema that bears the name of the serving role comes first by default.
    superuser
        .batch_execute(&format!(
            "CREATE FUNCTION public.which() RETURNS text LANGUAGE sql AS 'SELECT ''public''';
             CREATE SCHEMA {APP_ROLE};
             GRANT USAGE ON SCHEMA {APP_ROLE} TO {APP_ROLE};
             CREATE FUNCTION {APP_ROLE}.which() RETURNS text LANGUAGE sql AS 'SELECT ''shadow''';"
        ))
        .await
        .expect("two functions of one name");
    let pool = build_pool(&database.plan(APP_ROLE), PoolSettings::default()).expect("a pool");

    let answer: String = pool
        .get()
        .await
        .expect("a connection")
        .query_one("SELECT which()", &[])
        .await
        .expect("an answer")
        .get(0);

    assert_eq!(answer, "public");
    drop(superuser);
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_pooled_session_plans_for_the_values_given_whatever_its_last_borrower_set() {
    let database = TestDatabase::create(&[]).await;
    let one_connection = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), one_connection).expect("a pool");
    let read = "SELECT current_setting('plan_cache_mode'), pg_backend_pid()";

    let mut seen: Vec<(String, i32)> = Vec::new();
    for _ in 0..2 {
        let session = pool.get().await.expect("a connection");
        let row = session.query_one(read, &[]).await.expect("the setting");
        seen.push((row.get(0), row.get(1)));
        session
            .batch_execute("SET plan_cache_mode = auto")
            .await
            .expect("a setting of the borrower");
    }

    let kept = ("force_custom_plan".to_owned(), seen[0].1);
    assert_eq!(seen, [kept.clone(), kept], "one session, borrowed twice");
}

#[tokio::test]
async fn the_migrations_go_to_public_whatever_schema_bears_the_name_of_the_runner() {
    let database = TestDatabase::create(&[]).await;
    let owner = database.plan(OWNER);
    owner
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!("CREATE SCHEMA {OWNER}"))
        .await
        .expect("a schema named after the runner");

    apply_pending(&owner, &[NOTES])
        .await
        .expect("the migrations applied");

    let placed: String = owner
        .connect_directly()
        .await
        .expect("a connection")
        .query_one(
            "SELECT n.nspname::text FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relname = 'notes'",
            &[],
        )
        .await
        .expect("the table of the migration, once")
        .get(0);
    assert_eq!(placed, "public");
}

/// A migration that waits for a table behind a long transaction keeps every
/// table it locked before closed to writes as long, up to its bound: each
/// migration from the consent on blocks writes to one of the tables served
/// before its tranche, at most. Some migrations before them block two or more.
#[tokio::test]
async fn no_migration_from_the_consent_on_blocks_writes_to_two_tables_served_before_it() {
    let blocking_writes: &[&str] = &[
        "ShareLock",
        "ShareRowExclusiveLock",
        "ExclusiveLock",
        "AccessExclusiveLock",
    ];
    // The first migration of each tranche: the tables a tranche makes are
    // served by no node before it ships.
    let tranches = [
        "0031_consent",
        "0034_offline_sessions",
        "0036_person_attributes",
        "0039_signing_key_status",
        "0042_client_auth",
        "0044_registration",
        "0048_response_types",
        "0051_request_objects",
        "0053_requested_claims",
        "0057_session_clients",
        "0060_require_pkce",
        "0064_outbox",
        "0066_data_key_bound",
        "0069_webhooks",
        "0072_webhook_deliveries",
        "0073_backchannel_logout",
        "0089_session_email_challenges",
        "0093_pairwise_subjects",
        "0096_registration_parity",
        "0111_sign_in_policies",
        "0115_session_endings",
        "0126_sign_in_links",
        "0130_password_resets",
    ];
    let first = EMBEDDED
        .iter()
        .position(|migration| migration.name == tranches[0])
        .expect("the first migration of the consent");
    let database = TestDatabase::create(&[]).await;
    let owner = database.plan(OWNER);
    let client = owner.connect_directly().await.expect("a connection");
    client
        .batch_execute("SET search_path = public")
        .await
        .expect("the schema of the migrations");

    let mut served: Vec<String> = Vec::new();
    for (applied, migration) in EMBEDDED.iter().enumerate().skip(first) {
        apply_pending(&owner, &EMBEDDED[..applied])
            .await
            .expect("the migrations before it");
        if tranches.contains(&migration.name) {
            served = client
                .query(
                    "SELECT relname::text FROM pg_class
                     WHERE relkind IN ('r', 'p') AND relnamespace = 'public'::regnamespace",
                    &[],
                )
                .await
                .expect("the tables")
                .iter()
                .map(|row| row.get(0))
                .collect();
        }
        client.batch_execute("BEGIN").await.expect("a transaction");
        client
            .batch_execute(migration.sql)
            .await
            .expect("the migration");
        let mut held: Vec<String> = client
            .query(
                "SELECT DISTINCT c.relname::text
                 FROM pg_locks AS l JOIN pg_class AS c ON c.oid = l.relation
                 WHERE l.pid = pg_backend_pid() AND l.mode = ANY($1)
                   AND c.relkind IN ('r', 'p')",
                &[&blocking_writes],
            )
            .await
            .expect("the locks it holds")
            .iter()
            .map(|row| row.get(0))
            .collect();
        client.batch_execute("ROLLBACK").await.expect("a rollback");

        held.retain(|name| served.contains(name));
        assert!(
            held.len() <= 1,
            "{} blocks writes to {held:?}",
            migration.name
        );
    }
}

/// A rule set on a table that serves binds the rows written once it is set,
/// without scanning those already there under the lock that sets it: they
/// are checked by the migration after, under a lock that blocks no write.
/// One database for each migration that sets rules.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one entry for each migration that sets rules"
)]
async fn a_rule_set_on_a_served_table_is_checked_apart_from_the_lock_that_sets_it() {
    for (set_by, rules) in [
        (
            "0032_consent_clients",
            &["clients_consent_for_applications"][..],
        ),
        (
            "0034_offline_sessions",
            &["sessions_kind_known", "sessions_kind_secret"],
        ),
        ("0036_person_attributes", &["persons_attributes_object"]),
        (
            "0039_signing_key_status",
            &["signing_keys_status_known", "signing_keys_algorithm_check"],
        ),
        (
            "0040_id_token_algorithm",
            &[
                "clients_id_token_algorithm_known",
                "clients_capabilities_known",
            ],
        ),
        (
            "0042_client_auth",
            &[
                "clients_proof_fits_method",
                "clients_assertion_algorithm_fits_method",
                "clients_jwks_bounded",
            ],
        ),
        ("0045_client_registrations", &["clients_capabilities_known"]),
        (
            "0048_response_types",
            &[
                "clients_response_types_known",
                "clients_registered_ask_a_code",
            ],
        ),
        (
            "0049_requested_answers",
            &[
                "authorization_requests_response_type_known",
                "authorization_requests_response_mode_known",
                "authorization_requests_challenge_for_a_code",
            ],
        ),
        (
            "0051_request_objects",
            &[
                "clients_request_object_algorithm_fits_method",
                "clients_registered_sign_no_request",
            ],
        ),
        (
            "0053_requested_claims",
            &["authorization_requests_claims_object"],
        ),
        (
            "0054_requested_claims_of_codes",
            &["authorization_codes_claims_object"],
        ),
        (
            "0055_requested_claims_of_tokens",
            &["refresh_tokens_claims_object"],
        ),
        (
            "0058_frontchannel_logout",
            &["clients_frontchannel_for_applications"],
        ),
        (
            "0060_require_pkce",
            &[
                "clients_public_require_pkce",
                "clients_registered_require_pkce",
            ],
        ),
        (
            "0061_require_pkce_checked",
            &["authorization_requests_challenge_only_for_a_code"],
        ),
        (
            "0066_data_key_bound",
            &[
                "realm_data_keys_wrapped_bounded",
                "realm_data_keys_generation_bounded",
            ],
        ),
        (
            "0067_signing_key_bounds",
            &[
                "signing_keys_kid_bounded",
                "signing_keys_private_bounded",
                "signing_keys_public_bounded",
            ],
        ),
        ("0070_egress_capability", &["clients_capabilities_known"]),
        (
            "0073_backchannel_logout",
            &["clients_backchannel_for_applications"],
        ),
        (
            "0075_backchannel_logout_channel",
            &[
                "outbox_messages_channel_known",
                "outbox_messages_client_of_notices",
            ],
        ),
        (
            "0080_confirmed_authenticators",
            &["totp_authenticators_confirmed"],
        ),
        (
            "0083_webhook_replay",
            &[
                "webhook_deliveries_start_kept",
                "webhook_deliveries_replay_after_start",
            ],
        ),
        (
            "0087_deferred_notices",
            &["outbox_messages_deferred_notices"],
        ),
        (
            "0093_pairwise_subjects",
            &[
                "clients_subject_sector_named",
                "clients_sector_identifier_uri_bounded",
            ],
        ),
        (
            "0096_registration_parity",
            &[
                "clients_jwks_uri_bounded",
                "clients_initiate_login_uri_bounded",
            ],
        ),
        ("0124_session_method_recovery", &["sessions_methods_known"]),
        ("0127_session_method_email", &["sessions_methods_known"]),
        (
            "0132_first_factor_password",
            &["authorization_requests_first_factor_password"],
        ),
        ("0134_head_signing_keys", &["signing_keys_algorithm_check"]),
        ("0139_password_capability", &["clients_capabilities_known"]),
        (
            "0141_purposes_of_mail",
            &[
                "outbox_messages_purpose_known",
                "outbox_messages_life_bounded",
            ],
        ),
    ] {
        let set_at = EMBEDDED
            .iter()
            .position(|migration| migration.name == set_by)
            .expect("the migration that sets the rules");
        let database = TestDatabase::create(&[]).await;
        let owner = database.plan(OWNER);
        let reader = owner.connect_directly().await.expect("a connection");
        let read_validated = async |rule: &str| -> bool {
            reader
                .query_one(
                    "SELECT convalidated FROM pg_constraint WHERE conname = $1",
                    &[&rule],
                )
                .await
                .expect("the rule")
                .get(0)
        };

        apply_pending(&owner, &EMBEDDED[..=set_at])
            .await
            .expect("the migrations up to the rules");
        for rule in rules {
            assert!(
                !read_validated(rule).await,
                "{rule} set without checking the rows there"
            );
        }
        // The first migration after it that checks rules: most often the next.
        let checked_at = EMBEDDED[set_at + 1..]
            .iter()
            .position(|migration| migration.sql.contains("VALIDATE CONSTRAINT"))
            .map_or(set_at + 1, |after| set_at + 1 + after);
        apply_pending(&owner, &EMBEDDED[..=checked_at])
            .await
            .expect("the migration that checks them");
        for rule in rules {
            assert!(
                read_validated(rule).await,
                "{rule} checked by the next check"
            );
        }
    }
}

/// Each rule a migration sets on a table that serves is checked by one that
/// comes after: once every migration ran, none is left unchecked. A rule
/// never checked binds new rows alone, and rows before it may break it unseen.
#[tokio::test]
async fn every_rule_is_checked_once_every_migration_ran() {
    let database = TestDatabase::create(EMBEDDED).await;
    let unchecked: Vec<String> = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection")
        .query(
            "SELECT conname::text FROM pg_constraint
             WHERE connamespace = 'public'::regnamespace AND NOT convalidated
             ORDER BY conname",
            &[],
        )
        .await
        .expect("the rules")
        .iter()
        .map(|row| row.get(0))
        .collect();

    assert_eq!(
        unchecked,
        Vec::<String>::new(),
        "each rule set NOT VALID is checked by a later migration"
    );
}

/// A key past its bound, of whatever tenant, stops the migration that checks
/// it, under a role that sees the rows of none. What came before it stays,
/// and the run goes on once that row is gone.
#[tokio::test]
async fn a_key_past_its_bound_in_any_tenant_stops_the_migration_that_checks_it_until_it_goes() {
    let bounds_at = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0066_data_key_bound")
        .expect("the migration of the bounds");
    let database = TestDatabase::create(&EMBEDDED[..bounds_at]).await;
    let owner = database.plan(OWNER);
    let client = owner.connect_directly().await.expect("a connection");
    let scope = |number: u8| {
        format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-00000000000{number}', true),
                    set_config('saffui.realm', '00000000-0000-0000-0000-00000000010{number}', true);"
        )
    };
    for (number, key) in [
        (
            1,
            "INSERT INTO realm_data_keys
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 1,
                         decode(repeat('00', 1025), 'hex'))",
        ),
        (
            2,
            "INSERT INTO signing_keys (tenant_id, realm_id, signing_key_id, kid, algorithm,
                                       public_jwk, sealed_private_key, created_at, status)
                 VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(),
                         repeat('k', 256), 'ES256', '{}', '', now(), 'retired')",
        ),
    ] {
        client
            .batch_execute(&format!(
                "{}
                 INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant {number}', now());
                 INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                            'realm-{number}', true, now());
                 {key};
                 COMMIT",
                scope(number)
            ))
            .await
            .expect("a key of a tenant of its own");
    }

    for (version, rule, number, table) in [
        (67, "realm_data_keys_wrapped_bounded", 1, "realm_data_keys"),
        (68, "signing_keys_kid_bounded", 2, "signing_keys"),
    ] {
        let stopped = apply_pending(&owner, EMBEDDED)
            .await
            .expect_err("a key past it");
        assert!(
            matches!(stopped, MigrateError::Failed { version: at, .. } if at == version),
            "{stopped}"
        );
        assert!(stopped.to_string().contains(rule), "{stopped}");
        let checked: bool = client
            .query_one(
                "SELECT convalidated FROM pg_constraint WHERE conname = $1",
                &[&rule],
            )
            .await
            .expect("the rule")
            .get(0);
        assert!(!checked, "{rule} holds for new rows alone");
        let outside = client
            .execute(&format!("DELETE FROM {table}"), &[])
            .await
            .expect("no row of no realm");
        assert_eq!(outside, 0, "the owner removes it in the scope of its realm");
        client
            .batch_execute(&format!("{} DELETE FROM {table}; COMMIT", scope(number)))
            .await
            .expect("the key removed");
    }
    let applied = apply_pending(&owner, EMBEDDED).await.expect("a run");
    assert_eq!(applied.applied.first(), Some(&68));
}

/// A client written before its method was kept proves itself as it did: by
/// its secret in the Basic scheme, or by nothing when it had none. The fill
/// reaches the clients of every tenant, though the owner names none.
#[tokio::test]
async fn a_client_made_before_its_method_was_kept_proves_itself_as_it_did_in_every_tenant() {
    let methods_at = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0042_client_auth")
        .expect("the migration of the methods");
    let database = TestDatabase::create(&EMBEDDED[..methods_at]).await;
    let owner = database.plan(OWNER);
    let client = owner.connect_directly().await.expect("a connection");
    for (index, (client_id, digest, as_itself, callbacks)) in [
        ("billing", "decode('07', 'hex')", true, "{}"),
        ("webapp", "NULL", false, "{https://app.example.org/cb}"),
    ]
    .into_iter()
    .enumerate()
    {
        let tenant = format!("00000000-0000-0000-0000-00000000000{index}");
        let realm = format!("00000000-0000-0000-0000-00000000010{index}");
        client
            .batch_execute(&format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO tenants VALUES ('{tenant}', 'Tenant {index}', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'realm-{index}', true, now());
                 INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name,
                                      secret_digest, allows_client_credentials, scopes, enabled,
                                      created_at, allows_authorization_code, redirect_uris,
                                      post_logout_redirect_uris, requires_consent)
                     VALUES ('{tenant}', '{realm}', gen_random_uuid(), '{client_id}', '{client_id}',
                             {digest}, {as_itself}, '{{}}', true, now(), {}, '{callbacks}', '{{}}',
                             false);
                 COMMIT",
                !as_itself
            ))
            .await
            .expect("a client of a tenant of its own");
    }

    apply_pending(&owner, EMBEDDED)
        .await
        .expect("the methods, then their rules checked");

    let methods: Vec<(String, String)> = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection")
        .query(
            "SELECT client_id, auth_method FROM clients ORDER BY client_id",
            &[],
        )
        .await
        .expect("the clients")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        methods,
        [
            ("billing".to_owned(), "client_secret_basic".to_owned()),
            ("webapp".to_owned(), "none".to_owned()),
        ]
    );
}

/// A notice and a mail written before the catch-up was told apart are none
/// of what it wrote; the index of what it wrote holds its rows alone, by
/// tenant, then whether their client registered itself.
#[tokio::test]
async fn a_row_of_the_outbox_written_before_the_catch_up_was_told_apart_is_none_of_it() {
    let told_at = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0087_deferred_notices")
        .expect("the migration of the catch-up");
    let database = TestDatabase::create(&EMBEDDED[..told_at]).await;
    let owner = database.plan(OWNER);
    let (tenant, realm) = (
        "00000000-0000-0000-0000-000000000001",
        "00000000-0000-0000-0000-000000000101",
    );
    owner
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);
             INSERT INTO tenants VALUES ('{tenant}', 'Tenant', now());
             INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
             INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                          self_registered, sealed_content, expires_at)
                 VALUES ('{tenant}', '{realm}', gen_random_uuid(), 'email', NULL, NULL,
                         '\\x00', now() + interval '1 minute'),
                        ('{tenant}', '{realm}', gen_random_uuid(), 'backchannel-logout',
                         'posted', false, '\\x00', now() + interval '1 minute');
             COMMIT"
        ))
        .await
        .expect("a mail and a notice");

    apply_pending(&owner, EMBEDDED)
        .await
        .expect("the column, then its rule checked");

    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    let rows: Vec<(String, bool)> = superuser
        .query(
            "SELECT channel, deferred FROM outbox_messages ORDER BY channel",
            &[],
        )
        .await
        .expect("the rows")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        rows,
        [
            ("backchannel-logout".to_owned(), false),
            ("email".to_owned(), false)
        ]
    );
    let index: String = superuser
        .query_one(
            "SELECT pg_get_indexdef('public.outbox_notices_deferred'::regclass)",
            &[],
        )
        .await
        .expect("the index")
        .get(0);
    assert_eq!(
        index,
        "CREATE INDEX outbox_notices_deferred ON public.outbox_messages \
         USING btree (tenant_id, self_registered) WHERE deferred"
    );
}

/// A client written before the binding of its codes could be lifted has
/// each of its codes bound to a verifier, as it had, whatever its method:
/// the rules of the binding then hold for it as for any other.
#[tokio::test]
async fn a_client_made_before_its_codes_could_be_let_off_binds_them_to_a_verifier() {
    let setting_at = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0060_require_pkce")
        .expect("the migration of the setting");
    let database = TestDatabase::create(&EMBEDDED[..setting_at]).await;
    let owner = database.plan(OWNER);
    let tenant = "00000000-0000-0000-0000-000000000001";
    let realm = "00000000-0000-0000-0000-000000000101";
    owner
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);
             INSERT INTO tenants VALUES ('{tenant}', 'Tenant', now());
             INSERT INTO realms VALUES ('{tenant}', '{realm}', 'realm', true, now());
             INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name,
                                  secret_digest, allows_client_credentials, scopes, enabled,
                                  created_at, allows_authorization_code, redirect_uris,
                                  post_logout_redirect_uris, requires_consent, auth_method,
                                  self_registered)
                 VALUES ('{tenant}', '{realm}', gen_random_uuid(), 'portal', 'portal',
                         decode('07', 'hex'), false, '{{openid}}', true, now(), true,
                         '{{https://app.example.org/cb}}', '{{}}', false, 'client_secret_basic',
                         false),
                        ('{tenant}', '{realm}', gen_random_uuid(), 'spa', 'spa', NULL, false,
                         '{{openid}}', true, now(), true, '{{https://app.example.org/cb}}', '{{}}',
                         false, 'none', false);
             COMMIT"
        ))
        .await
        .expect("two clients");

    apply_pending(&owner, EMBEDDED)
        .await
        .expect("the setting, then its rules checked");

    let bound: Vec<(String, bool)> = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection")
        .query(
            "SELECT client_id, require_pkce FROM clients ORDER BY client_id",
            &[],
        )
        .await
        .expect("the clients")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        bound,
        [("portal".to_owned(), true), ("spa".to_owned(), true)],
        "a client made before is held to its verifier, whatever its method"
    );
}

/// The owner is bound by row security as any role: the migration lifts it for
/// its one statement, and puts it back.
#[tokio::test]
async fn a_client_turned_off_before_its_closing_was_dated_is_off_since_the_migration() {
    let before = EMBEDDED.partition_point(|migration| migration.version < 137);
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let owner = database.plan(OWNER);
    let client = owner.connect_directly().await.expect("a connection");
    let tenant = "00000000-0000-0000-0000-000000000001";
    let realm = "00000000-0000-0000-0000-000000000101";
    let made = format!(
        "SELECT set_config('saffui.tenant', '{tenant}', false),
                set_config('saffui.realm', '{realm}', false);
         INSERT INTO tenants VALUES ('{tenant}', 'Tenant', now());
         INSERT INTO realms VALUES ('{tenant}', '{realm}', 'realm', true, now());
         INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name, auth_method,
                              allows_client_credentials, scopes, enabled, created_at,
                              allows_authorization_code, redirect_uris,
                              post_logout_redirect_uris, requires_consent, self_registered)
             SELECT '{tenant}', '{realm}', gen_random_uuid(), named, named, 'none', false,
                    '{{openid}}', named = 'on', now(), false, '{{}}', '{{}}', false, false
             FROM unnest(ARRAY['on', 'off']) AS named"
    );
    client.batch_execute(&made).await.expect("two clients");

    let applied = apply_pending(&owner, EMBEDDED).await;
    applied.expect("the migrations that follow");

    let read = "SELECT client_id, disabled_at > created_at AND disabled_at <= clock_timestamp(),
                       relforcerowsecurity
                FROM clients, pg_class WHERE pg_class.oid = 'public.clients'::regclass
                ORDER BY client_id";
    let read = client.query(read, &[]).await.expect("the clients");
    let read: Vec<(&str, Option<bool>, bool)> = read
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(read, [("off", Some(true), true), ("on", None, true)]);
}

/// The sessions and the sign-in policy written before mailed links stay as
/// they were, their realm closed to links; a session a link opened is then
/// kept, and one proven by anything unknown is not.
#[tokio::test]
async fn a_realm_with_sessions_and_a_policy_is_closed_to_links_until_it_is_opened() {
    let before = EMBEDDED.partition_point(|migration| migration.version < 126);
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let owner = database.plan(OWNER);
    let client = owner.connect_directly().await.expect("a connection");
    let tenant = "00000000-0000-0000-0000-000000000001";
    let realm = "00000000-0000-0000-0000-000000000101";
    let scoped = format!(
        "SELECT set_config('saffui.tenant', '{tenant}', false),
                set_config('saffui.realm', '{realm}', false);
         CREATE FUNCTION pg_temp.open_session_by(methods text[]) RETURNS void LANGUAGE sql AS $$
             INSERT INTO sessions (tenant_id, realm_id, session_id, person_id, secret_digest,
                                   state, methods, kind, authenticated_at, expires_at)
             SELECT tenant_id, realm_id, gen_random_uuid(), person_id, '\\x01', 'active',
                    methods, 'browser', now(), now() + interval '1 hour' FROM persons $$;
         INSERT INTO tenants VALUES ('{tenant}', 'Tenant', now());
         INSERT INTO realms VALUES ('{tenant}', '{realm}', 'realm', true, now());
         INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified, enabled,
                              created_at)
             VALUES ('{tenant}', '{realm}', gen_random_uuid(), 'ada', true, true, now());
         INSERT INTO sign_in_policies VALUES ('{tenant}', '{realm}', true, 3600);
         SELECT pg_temp.open_session_by(ARRAY['pwd', 'otp', 'pop', 'recovery_code'])"
    );
    client.batch_execute(&scoped).await.expect("a realm in use");

    let applied = apply_pending(&owner, EMBEDDED).await;
    applied.expect("the migrations that follow");

    let policy = "SELECT second_factor_required, max_authentication_age,
                         sign_in_links_since IS NULL FROM sign_in_policies";
    let policy = client.query_one(policy, &[]).await.expect("the policy");
    let read = (policy.get(0), policy.get(1), policy.get(2));
    assert_eq!(read, (true, 3600, true));
    for (method, kept) in [("email", true), ("recovery_code", true), ("foo", false)] {
        let open = format!("SELECT pg_temp.open_session_by(ARRAY['{method}'])");
        let opened = client.batch_execute(&open).await;
        assert_eq!(opened.is_ok(), kept, "{method}");
    }
}

#[tokio::test]
async fn the_serving_role_passes_the_role_check_and_the_maintenance_role_does_not() {
    let database = TestDatabase::create(&[]).await;

    let app = database
        .plan(APP_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let app_facts = read_role_facts(&app).await.expect("the facts of the role");
    assert_eq!(app_facts.name, APP_ROLE);
    assert!(refuse_privileged_role(&app_facts).is_ok());

    let maintenance = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let maintenance_facts = read_role_facts(&maintenance)
        .await
        .expect("the facts of the role");
    assert!(
        refuse_privileged_role(&maintenance_facts).is_err(),
        "a role that bypasses row security must not serve"
    );
}

/// Waits for the superuser sessions of a test to end: the owner of the test
/// database, which drops it, may not end them.
async fn wait_for_superuser_sessions_to_end(database: &TestDatabase) {
    let observer = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let open: i64 = observer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND usename = 'postgres'",
                &[],
            )
            .await
            .expect("a count")
            .get(0);
        if open == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{open} superuser sessions still open"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn read_privilege(database: &TestDatabase, role: &str) -> Option<Privilege> {
    let client = database
        .plan(role)
        .connect_directly()
        .await
        .expect("a connection");
    read_role_facts(&client)
        .await
        .expect("the facts of the role")
        .privilege
}

#[tokio::test]
async fn a_role_that_is_or_may_become_a_privileged_one_does_not_pass_the_role_check() {
    let database = TestDatabase::create(&[]).await;

    // The `saffui_test_*` roles exist for this test alone: `scripts/dev-postgres.sh`
    // creates them.
    for (role, expected) in [
        ("postgres", Privilege::BypassesRowSecurity),
        (
            "saffui_test_member_of_maintenance",
            Privilege::BypassesRowSecurity,
        ),
        ("saffui_test_lowered_to_app", Privilege::BypassesRowSecurity),
        ("saffui_test_superuser_only", Privilege::BypassesRowSecurity),
        ("saffui_test_reads_all", Privilege::ReachesEverything),
        ("saffui_test_writes_all", Privilege::ReachesEverything),
        (
            "saffui_test_reads_server_files",
            Privilege::ReachesEverything,
        ),
        (
            "saffui_test_writes_server_files",
            Privilege::ReachesEverything,
        ),
        (
            "saffui_test_runs_server_programs",
            Privilege::ReachesEverything,
        ),
        (OWNER, Privilege::ActsAsOwner),
        ("saffui_test_noinherit_owner", Privilege::ActsAsOwner),
        ("saffui_test_heir_of_owner", Privilege::ActsAsOwner),
        ("saffui_test_creates_roles", Privilege::ManagesRoles),
        ("saffui_test_replicates", Privilege::Replicates),
    ] {
        assert_eq!(
            read_privilege(&database, role).await,
            Some(expected),
            "{role}"
        );
    }

    // A superuser lowered by a setting of its connection is still one.
    let lowered = plan_connection(
        &format!(
            "{} options='-c role={APP_ROLE}'",
            database.connection_string("postgres")
        ),
        Some(TlsMode::Disable),
        None,
    )
    .expect("a plan")
    .connect_directly()
    .await
    .expect("a connection");
    let facts = read_role_facts(&lowered)
        .await
        .expect("the facts of the role");
    assert_eq!(
        (facts.name.as_str(), facts.privilege),
        ("postgres", Some(Privilege::BypassesRowSecurity))
    );
    drop(lowered);
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_role_that_owns_a_schema_or_a_table_in_any_schema_does_not_pass_the_role_check() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(&format!(
            "CREATE SCHEMA elsewhere; GRANT USAGE, CREATE ON SCHEMA elsewhere TO {APP_ROLE}"
        ))
        .await
        .expect("a schema the serving role may create in");
    assert_eq!(read_privilege(&database, APP_ROLE).await, None);

    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    superuser
        .batch_execute(&format!("CREATE SCHEMA given AUTHORIZATION {APP_ROLE}"))
        .await
        .expect("a schema of its own");
    assert_eq!(
        read_privilege(&database, APP_ROLE).await,
        Some(Privilege::ActsAsOwner),
        "the owner of a schema may drop any table in it"
    );
    superuser
        .batch_execute(&format!(
            "DROP SCHEMA given; CREATE SCHEMA pgstage AUTHORIZATION {APP_ROLE};
             CREATE FUNCTION public.left(name, integer) RETURNS text LANGUAGE sql
                 AS 'SELECT ''pg_''::text'"
        ))
        .await
        .expect("a schema whose name starts like a system one");
    // Neither a setting of the connection nor a function earlier in the search
    // path, with closer argument types, changes which schemas are the system's.
    let old_strings = plan_connection(
        &format!(
            "{} options='-c standard_conforming_strings=off'",
            database.connection_string(APP_ROLE)
        ),
        Some(TlsMode::Disable),
        None,
    )
    .expect("a plan")
    .connect_directly()
    .await
    .expect("a connection");
    assert_eq!(
        read_role_facts(&old_strings)
            .await
            .expect("the facts of the role")
            .privilege,
        Some(Privilege::ActsAsOwner),
        "pgstage is not a system schema"
    );
    superuser
        .batch_execute("DROP SCHEMA pgstage; DROP FUNCTION public.left(name, integer)")
        .await
        .expect("the schema and the function gone");

    let app = database
        .plan(APP_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    app.batch_execute("CREATE TABLE elsewhere.mine (id integer)")
        .await
        .expect("a table of its own");
    assert_eq!(
        read_privilege(&database, APP_ROLE).await,
        Some(Privilege::ActsAsOwner),
        "the owner of a table outside public, of a database it does not own"
    );
    drop(superuser);
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn an_object_privilege_that_steps_past_row_security_does_not_pass_the_role_check() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(&format!(
            "CREATE TABLE guarded (id integer PRIMARY KEY);
             ALTER TABLE guarded ENABLE ROW LEVEL SECURITY;
             CREATE TABLE parted (id integer) PARTITION BY RANGE (id);
             ALTER TABLE parted ENABLE ROW LEVEL SECURITY;
             CREATE TABLE parted_low PARTITION OF parted FOR VALUES FROM (0) TO (100);
             CREATE TABLE parted_open (id integer) PARTITION BY RANGE (id);
             CREATE VIEW history_window AS SELECT version FROM schema_migrations;
             CREATE TABLE unguarded (id integer, label text);
             CREATE VIEW window_on_guarded AS SELECT id FROM guarded;
             CREATE VIEW window_on_window AS SELECT id FROM window_on_guarded;
             CREATE MATERIALIZED VIEW copy_of_guarded AS SELECT id FROM guarded;
             CREATE VIEW invoker_window WITH (security_invoker = true) AS SELECT id FROM guarded;
             CREATE VIEW checked_window WITH (check_option = local) AS
                 SELECT id FROM guarded WHERE id > 0;
             CREATE VIEW window_on_unguarded AS SELECT id FROM unguarded;
             GRANT SELECT, INSERT, UPDATE, DELETE ON guarded, parted TO {APP_ROLE};
             GRANT SELECT ON invoker_window, history_window TO {APP_ROLE};"
        ))
        .await
        .expect("tables with and without row security");
    assert_eq!(
        read_privilege(&database, APP_ROLE).await,
        None,
        "reading and writing a guarded table, reading it through a view that runs as \
         the reader, and reading the history are what a node does"
    );

    // Granted by a superuser: only one may create a foreign table.
    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    superuser
        .batch_execute(
            "CREATE FOREIGN DATA WRAPPER elsewhere_wrapper;
             CREATE SERVER elsewhere FOREIGN DATA WRAPPER elsewhere_wrapper;
             CREATE FOREIGN TABLE far (id integer) SERVER elsewhere;",
        )
        .await
        .expect("a foreign table");
    for (privilege, expected) in [
        ("INSERT ON unguarded", Privilege::WritesUnguardedTable),
        (
            "UPDATE (label) ON unguarded",
            Privilege::WritesUnguardedTable,
        ),
        ("DELETE ON unguarded", Privilege::WritesUnguardedTable),
        (
            "INSERT ON window_on_guarded",
            Privilege::WritesUnguardedTable,
        ),
        ("INSERT ON far", Privilege::WritesUnguardedTable),
        ("TRUNCATE ON guarded", Privilege::HoldsWholeTablePrivilege),
        ("TRUNCATE ON parted", Privilege::HoldsWholeTablePrivilege),
        (
            "REFERENCES (id) ON guarded",
            Privilege::HoldsWholeTablePrivilege,
        ),
        ("TRIGGER ON guarded", Privilege::HoldsWholeTablePrivilege),
        ("SELECT ON window_on_guarded", Privilege::ReadsThroughView),
        (
            "SELECT (id) ON window_on_guarded",
            Privilege::ReadsThroughView,
        ),
        ("SELECT ON window_on_window", Privilege::ReadsThroughView),
        ("SELECT ON copy_of_guarded", Privilege::ReadsThroughView),
        ("SELECT ON checked_window", Privilege::ReadsThroughView),
        ("SELECT ON window_on_unguarded", Privilege::ReadsThroughView),
        ("SELECT ON unguarded", Privilege::ReadsUnguardedTable),
        (
            "SELECT (label) ON unguarded",
            Privilege::ReadsUnguardedTable,
        ),
        ("SELECT ON parted_low", Privilege::ReadsUnguardedTable),
        ("SELECT ON parted_open", Privilege::ReadsUnguardedTable),
        ("SELECT ON far", Privilege::ReadsUnguardedTable),
    ] {
        superuser
            .batch_execute(&format!("GRANT {privilege} TO {APP_ROLE}"))
            .await
            .expect("a grant");
        assert_eq!(
            read_privilege(&database, APP_ROLE).await,
            Some(expected),
            "{privilege}"
        );
        superuser
            .batch_execute(&format!("REVOKE {privilege} FROM {APP_ROLE}"))
            .await
            .expect("a revoke");
    }
    drop(superuser);
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn an_operator_elsewhere_does_not_answer_for_the_catalog_in_the_role_check() {
    let database = TestDatabase::create(&[]).await;
    database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!(
            "CREATE TABLE unguarded (id integer); GRANT SELECT ON unguarded TO {APP_ROLE}"
        ))
        .await
        .expect("a table the serving role may read");
    // It would answer before the catalog's once a setting of the connection
    // puts its schema first in the search path.
    database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(
            "CREATE FUNCTION public.always_same(oid, oid) RETURNS boolean LANGUAGE sql
                 AS 'SELECT true';
             CREATE OPERATOR public.= (LEFTARG = oid, RIGHTARG = oid,
                 FUNCTION = public.always_same);",
        )
        .await
        .expect("an operator of the same name and types");
    let public_first = plan_connection(
        &format!(
            "{} options='-c search_path=public,pg_catalog'",
            database.connection_string(APP_ROLE)
        ),
        Some(TlsMode::Disable),
        None,
    )
    .expect("a plan")
    .connect_directly()
    .await
    .expect("a connection");
    assert_eq!(
        read_role_facts(&public_first)
            .await
            .expect("the facts of the role")
            .privilege,
        Some(Privilege::ReadsUnguardedTable)
    );
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_function_that_runs_as_an_owner_past_row_security_does_not_pass_the_role_check() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(&format!(
            "CREATE TABLE guarded (id integer);
             ALTER TABLE guarded ENABLE ROW LEVEL SECURITY;
             ALTER TABLE guarded FORCE ROW LEVEL SECURITY;
             GRANT SELECT ON guarded TO {APP_ROLE};
             CREATE FUNCTION count_guarded() RETURNS bigint LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT count(*) FROM guarded';"
        ))
        .await
        .expect("a function of the owner, whom row security binds");
    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    // Only a superuser creates an event trigger, and its function cannot be called.
    superuser
        .batch_execute(
            "CREATE FUNCTION answer() RETURNS integer LANGUAGE sql AS 'SELECT 42';
             CREATE FUNCTION on_ddl() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER
                 AS 'BEGIN END';",
        )
        .await
        .expect("functions the node cannot run past row security");
    assert_eq!(read_privilege(&database, APP_ROLE).await, None);

    // EXECUTE is granted to PUBLIC unless revoked, and a view reaches a
    // function in a schema the role cannot name.
    for (create, function) in [
        (
            "CREATE FUNCTION every_guarded() RETURNS SETOF guarded LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT * FROM guarded'",
            "every_guarded()",
        ),
        (
            "CREATE SCHEMA vault;
             CREATE FUNCTION vault.dump_guarded() RETURNS TABLE (id integer) LANGUAGE sql
                 SECURITY DEFINER AS 'SELECT id FROM public.guarded'",
            "vault.dump_guarded()",
        ),
        (
            "CREATE FUNCTION by_maintenance() RETURNS bigint LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT count(*) FROM guarded';
             ALTER FUNCTION by_maintenance() OWNER TO saffui_maintenance",
            "by_maintenance()",
        ),
        (
            "CREATE FUNCTION by_superuser_only() RETURNS bigint LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT count(*) FROM guarded';
             ALTER FUNCTION by_superuser_only() OWNER TO saffui_test_superuser_only",
            "by_superuser_only()",
        ),
        // The node may attach a trigger function to a temporary table of its own.
        (
            "CREATE FUNCTION on_row() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
                 AS 'BEGIN RETURN NEW; END'",
            "on_row()",
        ),
    ] {
        superuser.batch_execute(create).await.expect("a function");
        assert_eq!(
            read_privilege(&database, APP_ROLE).await,
            Some(Privilege::ExecutesDefinerFunction),
            "{function}"
        );
        superuser
            .batch_execute(&format!(
                "REVOKE EXECUTE ON FUNCTION {function} FROM PUBLIC"
            ))
            .await
            .expect("a revoke");
        assert_eq!(
            read_privilege(&database, APP_ROLE).await,
            None,
            "{function}"
        );
    }
    drop(superuser);
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_trigger_function_of_the_owner_the_node_may_attach_does_not_pass_the_role_check() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    // Attached to a temporary table of the node, it runs with the rights of the
    // owner, who may write what the node may not.
    owner
        .batch_execute(
            "CREATE FUNCTION mirror_row() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
                 AS 'BEGIN RETURN NEW; END'",
        )
        .await
        .expect("a trigger function of the owner");
    assert_eq!(
        read_privilege(&database, APP_ROLE).await,
        Some(Privilege::ExecutesDefinerFunction)
    );
    owner
        .batch_execute("REVOKE EXECUTE ON FUNCTION mirror_row() FROM PUBLIC")
        .await
        .expect("a revoke");
    assert_eq!(read_privilege(&database, APP_ROLE).await, None);
}

#[tokio::test]
async fn a_function_of_the_owner_of_a_table_without_force_does_not_pass_the_role_check() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    // The owner of a table that row security binds without force reads all of it.
    owner
        .batch_execute(
            "CREATE TABLE loose (id integer);
             ALTER TABLE loose ENABLE ROW LEVEL SECURITY;
             CREATE FUNCTION every_loose() RETURNS SETOF loose LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT * FROM loose'",
        )
        .await
        .expect("a function of the owner of a table without force");
    assert_eq!(
        read_privilege(&database, APP_ROLE).await,
        Some(Privilege::ExecutesDefinerFunction)
    );
    owner
        .batch_execute("ALTER TABLE loose FORCE ROW LEVEL SECURITY")
        .await
        .expect("row security forced");
    assert_eq!(read_privilege(&database, APP_ROLE).await, None);

    // Owning is inherited: a function of an heir of the owner reads as the owner.
    owner
        .batch_execute(
            "DROP FUNCTION every_loose();
             ALTER TABLE loose NO FORCE ROW LEVEL SECURITY",
        )
        .await
        .expect("the function of the owner gone");
    assert_eq!(read_privilege(&database, APP_ROLE).await, None);
    database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(
            "CREATE FUNCTION by_heir() RETURNS bigint LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT count(*) FROM loose';
             ALTER FUNCTION by_heir() OWNER TO saffui_test_heir_of_owner",
        )
        .await
        .expect("a function of an heir of the owner");
    assert_eq!(
        read_privilege(&database, APP_ROLE).await,
        Some(Privilege::ExecutesDefinerFunction)
    );
    wait_for_superuser_sessions_to_end(&database).await;
}

#[tokio::test]
async fn a_pooled_session_waits_for_a_lock_no_longer_than_the_pool_waits_for_a_connection() {
    let database = TestDatabase::create(&[]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(&format!(
            "CREATE TABLE contended (id integer); GRANT SELECT ON contended TO {APP_ROLE}"
        ))
        .await
        .expect("a table");
    let settings = PoolSettings {
        max_size: 1,
        wait_timeout: Duration::from_millis(300),
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), settings).expect("a pool");

    // A borrower that lifts the bound does not lift it for the next one.
    pool.get()
        .await
        .expect("the connection")
        .batch_execute("SET lock_timeout = 0")
        .await
        .expect("a borrower that lifts the bound");
    owner
        .batch_execute("BEGIN; LOCK TABLE contended IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("a lock held");
    let session = pool.get().await.expect("the same connection again");
    let started = Instant::now();
    // Bounded here too: without the setting, the statement would wait forever.
    let refused = tokio::time::timeout(
        Duration::from_secs(4),
        session.query("SELECT id FROM contended", &[]),
    )
    .await
    .expect("the session gave up the lock before 4 s")
    .expect_err("a lock that is never given");
    let waited = started.elapsed();
    owner
        .batch_execute("ROLLBACK")
        .await
        .expect("the lock let go");

    assert_eq!(refused.code(), Some(&SqlState::LOCK_NOT_AVAILABLE));
    assert!(
        waited >= Duration::from_millis(280) && waited < Duration::from_millis(900),
        "the session waited {waited:?}, where the pool waits 300 ms"
    );
}

#[tokio::test]
async fn a_pooled_session_comes_back_without_the_transaction_or_the_settings_of_its_last_borrower()
{
    let database = TestDatabase::create(&[]).await;
    let one_connection = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), one_connection).expect("a pool");

    {
        let first = pool.get().await.expect("the connection");
        first
            .batch_execute(
                "SET saffui.tenant = 'left-behind'; BEGIN; CREATE TEMP TABLE left_behind (id integer)",
            )
            .await
            .expect("a setting and an open transaction left behind");
    }
    let second = pool.get().await.expect("the same connection again");
    let row = second
        .query_one(
            "SELECT current_setting('saffui.tenant', true), to_regclass('pg_temp.left_behind') IS NULL",
            &[],
        )
        .await
        .expect("the session state");

    let setting: Option<String> = row.get(0);
    assert!(
        setting.is_none_or(|value| value.is_empty()),
        "the setting of the previous borrower is gone"
    );
    let rolled_back: bool = row.get(1);
    assert!(
        rolled_back,
        "the transaction of the previous borrower was rolled back"
    );
}

/// A statement timeout an operator set on the database is not the one of the
/// migrations: theirs is none, set as the link opens.
#[tokio::test]
async fn the_migrations_run_whatever_statement_timeout_is_set() {
    const TIMEOUT_CHECK: Migration = Migration {
        version: 1,
        name: "0001_timeout_check",
        sql: "DO $$ BEGIN
                  IF current_setting('statement_timeout') <> '0' OR (SELECT source FROM pg_settings
                         WHERE name = 'statement_timeout') <> 'client' THEN
                      RAISE EXCEPTION 'a statement timeout of % ms from %',
                          (SELECT setting FROM pg_settings WHERE name = 'statement_timeout'),
                          (SELECT source FROM pg_settings WHERE name = 'statement_timeout');
                  END IF;
              END $$",
    };
    let database = TestDatabase::create(&[]).await;
    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    superuser
        .batch_execute(&format!(
            "ALTER DATABASE {} SET statement_timeout = '5min'",
            database.name()
        ))
        .await
        .expect("a timeout on the database");
    drop(superuser);
    wait_for_superuser_sessions_to_end(&database).await;

    let report = apply_pending(&database.plan(OWNER), &[TIMEOUT_CHECK]).await;

    assert_eq!(report.expect("the migration").applied, vec![1]);
}

/// Under rights an operator gives by default on every function made, the
/// function that removes the requests of a delivery is granted to no role, and
/// the role that serves passes its check.
#[tokio::test]
async fn no_role_may_run_the_function_that_removes_requests_whatever_is_granted_by_default() {
    let before = EMBEDDED.partition_point(|migration| migration.version < 105);
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    let roles = "saffui_app, saffui_maintenance, saffui_retention, saffui_relay";
    owner
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC, {roles};
             ALTER DEFAULT PRIVILEGES IN SCHEMA public
                 GRANT EXECUTE ON FUNCTIONS TO PUBLIC, {roles}"
        ))
        .await
        .expect("rights given by default");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    assert_eq!(read_privilege(&database, APP_ROLE).await, None);
    for role in [
        "public",
        "saffui_app",
        "saffui_maintenance",
        "saffui_retention",
        "saffui_relay",
    ] {
        let granted: bool = owner
            .query_one(
                "SELECT has_function_privilege($1,
                     'saffui_remove_requests_of_a_delivery()', 'EXECUTE')",
                &[&role],
            )
            .await
            .expect("a privilege")
            .get(0);
        assert!(!granted, "{role}");
    }
}

/// Two hundred realms of 10 rows in each table and one of 250, each of its own
/// tenant: once the tables are analyzed, the planner expects the rows a realm
/// holds, under the role that serves and row security, and of a realm that came
/// since, as many as most hold. Taking the two columns for independent, it
/// expects 29 rows of the 250, 1 of the 10, and 1 of the realm that came since.
#[tokio::test]
async fn the_planner_expects_the_rows_a_realm_holds() {
    let database = TestDatabase::create(EMBEDDED).await;
    let superuser = database
        .plan("postgres")
        .connect_directly()
        .await
        .expect("a connection");
    let tables = "persons, sessions, session_clients, refresh_tokens, person_roles, consents, clients, roles";
    let plant = |first: u8, last: u8| {
        format!(
            "CREATE TEMPORARY TABLE planted AS
             SELECT md5('tenant' || n)::uuid AS tenant, md5('realm' || n)::uuid AS realm,
                    gen_random_uuid() AS id, now() AS at, now() + interval '1 day' AS later
             FROM generate_series({first}, {last}) n,
                  generate_series(1, CASE n WHEN 1 THEN 250 WHEN 202 THEN 110 ELSE 10 END);
             INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                 enabled, created_at)
             SELECT tenant, realm, id, id, false, true, at FROM planted;
             INSERT INTO sessions (tenant_id, realm_id, session_id, person_id, secret_digest,
                 state, authenticated_at, expires_at, methods, kind)
             SELECT tenant, realm, id, id, sha256(id::text::bytea), 'active', at, later,
                    '{{pwd}}', 'browser'
             FROM planted;
             INSERT INTO session_clients (tenant_id, realm_id, session_id, client_id,
                 first_served_at, expires_at)
             SELECT tenant, realm, id, 'app', at, later FROM planted;
             INSERT INTO refresh_tokens (tenant_id, realm_id, token_digest, family_id, client_id,
                 person_id, session_id, scopes, issued_at, expires_at)
             SELECT tenant, realm, sha256(id::text::bytea), id, 'app', id, id, '{{openid}}', at,
                    later
             FROM planted;
             INSERT INTO person_roles (tenant_id, realm_id, person_id, role_id, valid_from,
                 granted_by, granted_at)
             SELECT tenant, realm, id, id, at, 'operator', at FROM planted;
             INSERT INTO consents (tenant_id, realm_id, person_id, client_id, scopes, claims,
                 granted_at)
             SELECT tenant, realm, id, 'app', '{{openid}}', '{{}}', at FROM planted;
             INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name,
                 allows_client_credentials, scopes, enabled, created_at,
                 allows_authorization_code, redirect_uris, post_logout_redirect_uris,
                 requires_consent, auth_method, self_registered)
             SELECT tenant, realm, id, id, 'App', false, '{{}}', true, at, false, '{{}}', '{{}}',
                    false, 'none', false
             FROM planted;
             INSERT INTO roles (tenant_id, realm_id, role_id, name, created_at)
             SELECT tenant, realm, id, id, at FROM planted;
             DROP TABLE planted;"
        )
    };
    let (known, late) = (plant(1, 201), plant(202, 202));
    // As a replica, so that no foreign key is checked.
    superuser
        .batch_execute(&format!(
            "SET session_replication_role = replica; {known} ANALYZE {tables}; {late}"
        ))
        .await
        .expect("the rows of the realms");
    drop(superuser);
    let app = database
        .plan(APP_ROLE)
        .connect_directly()
        .await
        .expect("a connection");

    // ANALYZE lists a hundred realms one by one. Of the late one, 10 rows are
    // expected, as of those it left out, or its 110 if an autovacuum came by: 1
    // or 5 without the statistics.
    for (n, held, close) in [(1, 250, 125..=500), (2, 10, 5..=20), (202, 110, 8..=220)] {
        app.batch_execute(&format!(
            "SELECT set_config('saffui.tenant', md5('tenant{n}')::uuid::text, false),
                    set_config('saffui.realm', md5('realm{n}')::uuid::text, false)"
        ))
        .await
        .expect("a scope");
        for table in tables.split(", ") {
            let plan = app
                .query(
                    &format!(
                        "EXPLAIN (ANALYZE, TIMING OFF) SELECT FROM {table}
                         WHERE tenant_id = md5('tenant{n}')::uuid
                           AND realm_id = md5('realm{n}')::uuid"
                    ),
                    &[],
                )
                .await
                .expect("the plan of a read");
            let whole: &str = plan[0].get(0);
            // Expected, then read, which Postgres 18 writes with two decimals.
            let rows: Vec<i64> = whole
                .split("rows=")
                .skip(1)
                .filter_map(|count| count.split([' ', '.']).next()?.parse().ok())
                .collect();
            assert_eq!(rows.get(1), Some(&held), "{table}: {whole}");
            assert!(close.contains(&rows[0]), "{table}: {whole}");
        }
    }
    wait_for_superuser_sessions_to_end(&database).await;
}

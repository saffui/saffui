//! How the sending to webhooks goes, on Postgres: which role writes and reads
//! what of it, what a row may hold, that a webhook has one, that two nodes
//! that take one at once leave it to one of them, and that what a webhook is
//! sent is of its realm, under a role row security does not bind.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pgcore::migrate::{EMBEDDED, apply_pending};
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::audit::append::record_event;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::events::webhooks::StopReason;
use saffui_core::events::webhooks::deliver::{
    Claimed, ClaimedWebhook, RealmKey, Sent, Settled, Settlement, WebhookClaim, WebhookRelay,
};
use saffui_core::events::webhooks::manage::{
    create_webhook, delete_webhook, enable_webhook, pass_webhook, replay_webhook,
};
use saffui_core::events::webhooks::turns::WebhookKey;
use saffui_core::ids::mint_id;
use saffui_core::ports::storage::StorageError;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::contract::deliveries::{DeliveryRow, Ledger};
use saffui_core::testkit::contract::outbox::Passage;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use store::webhook_relay::PgWebhookRelay;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::support::locks::{ON_A_ROW, race_two_writers, wait_for_waiter};
use crate::support::{self, connect};

const OWNER: &str = "saffui_owner";
const URL: &str = "https://hooks.saffui.github.io/in";
const COLUMNS: [&str; 17] = [
    "tenant_id",
    "realm_id",
    "webhook_id",
    "cursor",
    "failures",
    "due_at",
    "claimed_until",
    "claim_token",
    "last_status",
    "disabled_because",
    "start_rank",
    "replay_after",
    "resume_asked",
    "stepped_at",
    "replay_until",
    "failing_rank",
    "signals_taken",
];

/// The columns of a request, each of which the role that serves writes once
/// and reads, and the relay reads.
const REQUEST_COLUMNS: [&str; 6] = ["tenant_id", "realm_id", "webhook_id", "seq", "kind", "rank"];

/// What the role that serves never reads of a delivery.
const OF_THE_RELAY: [&str; 2] = ["claimed_until", "claim_token"];

async fn prepare() -> (App, TestDatabase, AdminCaller) {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let caller = name_operator(&app, "acme").await;
    (app, database, caller)
}

/// As [`prepare`], on the clock of the database: the events that ask for a
/// request are dated by it.
async fn prepare_on_the_clock() -> (App, TestDatabase, AdminCaller) {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let caller = name_operator(&app, "acme").await;
    (app, database, caller)
}

async fn name_operator(app: &App, realm: &str) -> AdminCaller {
    let scope = create_realm(app, realm).await;
    let capabilities = [Capability::EgressWrite, Capability::AuditRead];
    let token = create_administrator(app, realm, scope, "operator", &capabilities).await;
    authorize_admin_call(app, realm, Some(&token), Capability::EgressWrite)
        .await
        .expect("an administrator")
}

async fn open(app: &App, caller: &AdminCaller) -> WebhookKey {
    let opened = create_webhook(app, caller, URL, &["person.created".to_owned()]).await;
    let (webhook, _) = opened.expect("a webhook");
    locate(caller.scope, webhook.id)
}

fn locate(scope: RealmScope, webhook: Uuid) -> WebhookKey {
    WebhookKey {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        webhook,
    }
}

async fn write_event(app: &App, scope: RealmScope) -> i64 {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let told = serde_json::json!({});
    record_event(app, work.as_mut(), EventKind::PersonCreated, told)
        .await
        .expect("an event");
    let head = work.read_audit_head().await.expect("a head");
    work.commit().await.expect("a commit");
    head.expect("an event").seq
}

async fn try_claim(app: &App, relay: &PgWebhookRelay, key: WebhookKey) -> Claimed {
    let claim = WebhookClaim {
        key,
        token: mint_id(app).expect("an identifier"),
        held_for: time::Duration::seconds(75),
    };
    relay.claim_webhook(&claim).await.expect("an answer")
}

async fn claim(app: &App, relay: &PgWebhookRelay, key: WebhookKey) -> ClaimedWebhook {
    match try_claim(app, relay, key).await {
        Claimed::Webhook(claimed) => claimed,
        other => panic!("a webhook: {other:?}"),
    }
}

async fn open_scope(session: &Client, scope: RealmScope) {
    session
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true)",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a scoped transaction");
}

/// Runs a statement in a scope, keeps nothing of it, and returns how many
/// rows it reached, or what it was refused with.
async fn run(
    session: &Client,
    scope: RealmScope,
    statement: &str,
) -> Result<u64, Option<SqlState>> {
    open_scope(session, scope).await;
    let outcome = session.execute(statement, &[]).await;
    session.batch_execute("ROLLBACK").await.expect("a rollback");
    outcome.map_err(|error| error.code().cloned())
}

/// How many migrations come before the one that makes the table.
fn find_migration() -> usize {
    EMBEDDED
        .iter()
        .position(|migration| migration.name == "0072_webhook_deliveries")
        .expect("the migration of the table")
}

/// How many migrations come before the one that keeps the state of a
/// delivery to the relay.
fn find_state_migration() -> usize {
    EMBEDDED
        .iter()
        .position(|migration| migration.name == "0085_webhook_delivery_state")
        .expect("the migration that keeps the state to the relay")
}

/// What each role holds on the deliveries and the requests, column by column,
/// and no more.
async fn assert_held_by_each_role(owner: &Client) {
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE] {
        for (table, columns) in [
            ("webhook_deliveries", &COLUMNS[..]),
            ("webhook_requests", &REQUEST_COLUMNS),
        ] {
            let of_requests = table == "webhook_requests";
            for column in columns {
                let key = ["tenant_id", "realm_id", "webhook_id"].contains(column);
                let of_the_relay = OF_THE_RELAY.contains(column);
                for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
                    let held: bool = owner
                        .query_one(
                            "SELECT has_column_privilege($1, $2, $3, $4)",
                            &[&role, &table, column, &privilege],
                        )
                        .await
                        .expect("a privilege")
                        .get(0);
                    let granted = match (role, privilege) {
                        (APP_ROLE, "SELECT" | "INSERT") if of_requests => true,
                        (APP_ROLE, "SELECT") => !of_the_relay,
                        (APP_ROLE, "INSERT") => key || ["cursor", "start_rank"].contains(column),
                        (RELAY_ROLE, "SELECT") => true,
                        (RELAY_ROLE, "UPDATE") => {
                            !of_requests && !key && !["start_rank", "resume_asked"].contains(column)
                        }
                        _ => false,
                    };
                    assert_eq!(held, granted, "{role}: {privilege} ({table}.{column})");
                }
            }
            for privilege in [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
            ] {
                let held: bool = owner
                    .query_one(
                        "SELECT has_table_privilege($1, $2, $3)",
                        &[&role, &table, &privilege],
                    )
                    .await
                    .expect("a privilege")
                    .get(0);
                let relayed = if of_requests { "DELETE" } else { "SELECT" };
                let granted = role == RELAY_ROLE && privilege == relayed;
                assert_eq!(held, granted, "{role}: {privilege} ({table})");
            }
        }
    }
}

#[tokio::test]
async fn the_role_that_serves_starts_a_delivery_asks_for_a_replay_or_a_resume_and_reads_no_claim() {
    let (_app, database, _caller) = prepare().await;
    let owner = connect(&database, OWNER).await;

    assert_held_by_each_role(&owner).await;

    // Nor does a role that writes a row need a right to run anything.
    let calls: Vec<String> = owner
        .query(
            "SELECT pg_describe_object(refclassid, refobjid, refobjsubid)
             FROM pg_depend JOIN pg_constraint ON pg_constraint.oid = objid
             WHERE classid = 'pg_constraint'::regclass
                 AND refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass)
                 AND conrelid = 'webhook_deliveries'::regclass",
            &[],
        )
        .await
        .expect("what the rules depend on")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert!(calls.is_empty(), "{calls:?}");
}

/// An operator may have said what each role is granted on a table that is
/// made from then on: the migration takes it all back before it grants.
#[tokio::test]
async fn what_an_operator_granted_by_default_is_held_by_no_role_on_the_deliveries() {
    let database = TestDatabase::create(&EMBEDDED[..find_migration()]).await;
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC, {APP_ROLE},
                 {MAINTENANCE_ROLE}, {RETENTION_ROLE}, {RELAY_ROLE};
             ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT DELETE ON TABLES TO {RELAY_ROLE}"
        ))
        .await
        .expect("what each table grants once it is made");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    assert_held_by_each_role(&owner).await;
}

/// An operator may have granted the role that serves, or every role, every
/// change of the deliveries, on the table whole: each is taken back all the
/// same.
#[tokio::test]
async fn a_change_an_operator_granted_on_the_whole_table_is_taken_back_from_the_role_that_serves() {
    let database = TestDatabase::create(&EMBEDDED[..find_state_migration()]).await;
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(&format!(
            "GRANT UPDATE, DELETE, TRUNCATE ON webhook_deliveries TO PUBLIC, {APP_ROLE}"
        ))
        .await
        .expect("every change granted");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    assert_held_by_each_role(&owner).await;
}

/// Each statement as a role would send it: what the catalog says is what
/// holds, whatever the role bypasses.
#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one statement after another")]
async fn a_statement_on_a_delivery_beyond_what_its_role_holds_is_refused() {
    let (app, database, caller) = prepare().await;
    open(&app, &caller).await;
    let refused = Err(Some(SqlState::INSUFFICIENT_PRIVILEGE));
    let session = connect(&database, APP_ROLE).await;
    let mut statements = vec![
        "SELECT * FROM webhook_deliveries".to_owned(),
        "SELECT webhook_id FROM webhook_deliveries WHERE claimed_until > now()".to_owned(),
        "SELECT webhook_id FROM webhook_deliveries ORDER BY claim_token".to_owned(),
        "SELECT webhook_deliveries::text FROM webhook_deliveries".to_owned(),
        "UPDATE webhook_deliveries SET due_at = now() WHERE claim_token IS NULL".to_owned(),
        "UPDATE webhook_deliveries SET failures = 0 RETURNING claim_token".to_owned(),
        "UPDATE webhook_deliveries SET due_at = claimed_until".to_owned(),
        "DELETE FROM webhook_deliveries".to_owned(),
        "TRUNCATE webhook_deliveries".to_owned(),
        "UPDATE webhook_requests SET rank = rank".to_owned(),
        "DELETE FROM webhook_requests".to_owned(),
        "TRUNCATE webhook_requests".to_owned(),
    ];
    for table in ["webhook_deliveries", "webhook_requests"] {
        for clause in ["UPDATE", "NO KEY UPDATE", "SHARE", "KEY SHARE"] {
            statements.push(format!("SELECT tenant_id FROM {table} FOR {clause}"));
        }
        for mode in [
            "ACCESS SHARE",
            "ROW SHARE",
            "ROW EXCLUSIVE",
            "SHARE UPDATE EXCLUSIVE",
            "SHARE",
            "SHARE ROW EXCLUSIVE",
            "EXCLUSIVE",
            "ACCESS EXCLUSIVE",
        ] {
            statements.push(format!("LOCK TABLE {table} IN {mode} MODE"));
        }
    }
    for column in OF_THE_RELAY {
        statements.push(format!("SELECT {column} FROM webhook_deliveries"));
    }
    for column in COLUMNS {
        statements.push(format!("UPDATE webhook_deliveries SET {column} = DEFAULT"));
        if ![
            "tenant_id",
            "realm_id",
            "webhook_id",
            "cursor",
            "start_rank",
        ]
        .contains(&column)
        {
            statements.push(format!(
                "INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, {column})
                 VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 0,
                         DEFAULT)"
            ));
        }
    }
    for statement in &statements {
        let outcome = run(&session, caller.scope, statement).await;
        assert_eq!(outcome, refused, "{statement}");
    }
    for allowed in [
        "SELECT tenant_id, realm_id, webhook_id, cursor, failures, due_at, last_status,
             disabled_because, start_rank, replay_after, resume_asked, stepped_at, replay_until,
             failing_rank, signals_taken
         FROM webhook_deliveries",
        // A webhook that goes takes it along, whoever may remove no delivery.
        "DELETE FROM webhooks",
    ] {
        let outcome = run(&session, caller.scope, allowed).await;
        assert_eq!(outcome, Ok(1), "{allowed}");
    }

    let relay = connect(&database, RELAY_ROLE).await;
    for statement in [
        "INSERT INTO webhook_deliveries SELECT * FROM webhook_deliveries",
        "DELETE FROM webhook_deliveries",
        "TRUNCATE webhook_deliveries",
        "UPDATE webhook_deliveries SET webhook_id = gen_random_uuid()",
        "UPDATE webhook_deliveries SET realm_id = realm_id",
        "UPDATE webhook_deliveries SET tenant_id = tenant_id",
        "DELETE FROM audit_events",
        "UPDATE audit_events SET seq = 0",
        "UPDATE audit_chain_heads SET seq = 0",
        "UPDATE realms SET enabled = true",
        "UPDATE webhooks SET kinds = kinds",
        "INSERT INTO webhook_requests SELECT * FROM webhook_requests",
        "UPDATE webhook_requests SET rank = rank",
        "TRUNCATE webhook_requests",
    ] {
        let outcome = run(&relay, caller.scope, statement).await;
        assert_eq!(outcome, refused, "{statement}");
    }
    for role in [MAINTENANCE_ROLE, RETENTION_ROLE] {
        let session = connect(&database, role).await;
        for column in COLUMNS {
            for statement in [
                format!("SELECT {column} FROM webhook_deliveries"),
                format!("UPDATE webhook_deliveries SET {column} = DEFAULT"),
                format!("INSERT INTO webhook_deliveries ({column}) VALUES (DEFAULT)"),
                "DELETE FROM webhook_deliveries".to_owned(),
            ] {
                let outcome = run(&session, caller.scope, &statement).await;
                assert_eq!(outcome, refused, "{role}: {statement}");
            }
        }
    }
}

/// Realms of the tenant of `scope`, each with a chain at `head` and a webhook
/// sent up to it, as a hand writes them: the fixtures give each realm a tenant
/// of its own.
async fn plant_siblings(database: &TestDatabase, scope: RealmScope, head: i64) -> Vec<Uuid> {
    let tenant = scope.tenant().as_uuid();
    let siblings: Vec<Uuid> = (11..14).map(Uuid::from_u128).collect();
    let owner = connect(database, OWNER).await;
    for (number, realm) in siblings.iter().enumerate() {
        owner
            .batch_execute(&format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO realms (tenant_id, realm_id, name, enabled, created_at)
                     VALUES (saffui_current_tenant(), saffui_current_realm(), 'acme-{number}',
                             true, now());
                 INSERT INTO audit_chain_heads
                     VALUES (saffui_current_tenant(), saffui_current_realm(), {head}, sha256(''));
                 INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host,
                                       sealed_target, kinds, created_by)
                     VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(),
                             1, 'h', '', '{{person.created}}', 'operator');
                 INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor,
                                                 start_rank)
                     SELECT tenant_id, realm_id, webhook_id, {head}, {head} FROM webhooks;
                 COMMIT"
            ))
            .await
            .expect("a realm of the same tenant");
    }
    siblings
}

/// The two walls: a session in a realm reads, writes and changes the
/// deliveries of that realm alone, and none without a scope.
#[tokio::test]
async fn a_statement_under_one_scope_reaches_no_delivery_of_another_realm() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    open(&app, &acme).await;
    let theirs = open(&app, &globex).await;
    let siblings = plant_siblings(&database, acme.scope, 7).await;

    for role in [APP_ROLE, OWNER] {
        let session = connect(&database, role).await;
        // The role that serves changes no delivery, and reads them.
        let change = if role == OWNER {
            "UPDATE webhook_deliveries SET resume_asked = true"
        } else {
            "SELECT webhook_id FROM webhook_deliveries"
        };
        for statement in [
            change.to_owned(),
            format!("{change} WHERE webhook_id = '{}' OR true", theirs.webhook),
        ] {
            let reached = run(&session, acme.scope, &statement).await;
            assert_eq!(reached, Ok(1), "{role}: {statement}");
        }
        for (tenant, realm) in [
            (theirs.tenant, theirs.realm),
            (acme.scope.tenant().as_uuid(), theirs.realm),
            (theirs.tenant, acme.scope.realm().as_uuid()),
        ] {
            let planted = format!(
                "INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank)
                 VALUES ('{tenant}', '{realm}', gen_random_uuid(), 0, 0)"
            );
            assert_eq!(
                run(&session, acme.scope, &planted).await,
                Err(Some(SqlState::INSUFFICIENT_PRIVILEGE)),
                "{role}: {tenant} {realm}"
            );
        }
        let without = session
            .execute(change, &[])
            .await
            .expect("a change without a scope");
        assert_eq!(without, 0, "{role}");
        // Nor under two keys that are of no one realm.
        let acme_tenant = acme.scope.tenant().as_uuid();
        for (tenant, realm) in [(acme_tenant, theirs.realm), (theirs.tenant, siblings[0])] {
            session
                .batch_execute(&format!(
                    "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                            set_config('saffui.realm', '{realm}', true)"
                ))
                .await
                .expect("a transaction of two keys");
            let reached = session.execute(change, &[]).await.expect("a change");
            session.batch_execute("ROLLBACK").await.expect("a rollback");
            assert_eq!(reached, 0, "{role}: {tenant} {realm}");
        }
    }
}

/// A claim reads the head and the name of its realm by both of its keys: the
/// other realms of its tenant are further on, and none of them is claimed.
#[tokio::test]
async fn a_claim_reads_the_head_and_the_name_of_its_own_realm_and_no_other_of_its_tenant() {
    let (app, database, acme) = prepare().await;
    let key = open(&app, &acme).await;
    plant_siblings(&database, acme.scope, 1_000).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let realm = RealmKey {
        tenant: key.tenant,
        realm: key.realm,
    };
    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("an answer");
    assert!(examined.clean, "its own deliveries alone: {examined:?}");

    assert_eq!(
        try_claim(&app, &relay, key).await,
        Claimed::Nothing,
        "sent all"
    );
    let head = write_event(&app, acme.scope).await;
    for _ in 0..3 {
        let claimed = claim(&app, &relay, key).await;
        assert_eq!((claimed.head, claimed.realm_name.as_str()), (head, "acme"));
        let returned = relay.settle_webhook(&claimed, Settlement::Returned).await;
        assert!(
            matches!(returned, Ok(Settled::Written { .. })),
            "{returned:?}"
        );
    }
    // Its realm off, those of its tenant still on.
    let disabled = connect(&database, MAINTENANCE_ROLE)
        .await
        .execute(
            "UPDATE realms SET enabled = false WHERE realm_id = $1",
            &[&key.realm],
        )
        .await;
    assert_eq!(disabled.expect("a change"), 1);
    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Nothing);
}

/// The rules bind whoever writes, the owner included.
#[tokio::test]
async fn no_delivery_holds_what_a_relay_or_a_list_does_not_read() {
    let (app, database, caller) = prepare().await;
    open(&app, &caller).await;
    let owner = connect(&database, OWNER).await;
    let change = async |set: &str| {
        open_scope(&owner, caller.scope).await;
        let statement = format!("UPDATE webhook_deliveries SET {set}");
        let changed = owner.batch_execute(&statement).await;
        owner.batch_execute("ROLLBACK").await.expect("a rollback");
        changed.err().map(|refused| {
            let told = refused.as_db_error().expect("an error of the database");
            (
                told.code().clone(),
                told.constraint().unwrap_or("").to_owned(),
            )
        })
    };

    for set in [
        "cursor = start_rank",
        "cursor = 9223372036854775807",
        "replay_after = start_rank",
        "replay_after = 9223372036854775807",
        "replay_after = NULL",
        "failures = 0",
        "failures = 10",
        "last_status = 100",
        "last_status = 999",
        "last_status = NULL",
        "disabled_because = 'gone'",
        "disabled_because = 'failures'",
        "disabled_because = NULL",
        "claimed_until = now(), claim_token = gen_random_uuid()",
        "claimed_until = NULL, claim_token = NULL",
        "resume_asked = true",
        "resume_asked = false",
        "stepped_at = now()",
        "replay_until = start_rank",
        "stepped_at = NULL, replay_until = NULL",
        // As a relay that does not keep it up may leave it.
        "failing_rank = cursor",
        "failing_rank = NULL",
        "signals_taken = 2147483647",
        "signals_taken = 0",
    ] {
        assert_eq!(change(set).await, None, "{set}");
    }
    for (set, rule) in [
        ("cursor = -1", "cursor_positive"),
        ("failures = -1", "failures_bounded"),
        ("failures = 11", "failures_bounded"),
        ("due_at = 'infinity'", "instants_finite"),
        ("due_at = '-infinity'", "instants_finite"),
        (
            "claimed_until = 'infinity', claim_token = gen_random_uuid()",
            "instants_finite",
        ),
        ("claimed_until = now()", "claim_whole"),
        ("claim_token = gen_random_uuid()", "claim_whole"),
        ("last_status = 99", "status_bounded"),
        ("last_status = 1000", "status_bounded"),
        ("last_status = -1", "status_bounded"),
        ("disabled_because = ''", "reason_known"),
        ("disabled_because = 'Gone'", "reason_known"),
        ("disabled_because = 'other'", "reason_known"),
        ("cursor = start_rank - 1", "start_kept"),
        ("start_rank = cursor + 1", "start_kept"),
        ("start_rank = NULL", "start_kept"),
        ("replay_after = start_rank - 1", "replay_after_start"),
        ("replay_after = -1", "replay_after_start"),
        ("stepped_at = 'infinity'", "stepped_at_finite"),
        ("replay_until = start_rank - 1", "replay_until_start"),
        ("failing_rank = -1", "failing_rank_positive"),
        ("signals_taken = -1", "signals_taken_positive"),
    ] {
        let refused = change(set).await;
        let rule = format!("webhook_deliveries_{rule}");
        assert_eq!(refused, Some((SqlState::CHECK_VIOLATION, rule)), "{set}");
    }
    for column in [
        "cursor",
        "failures",
        "due_at",
        "resume_asked",
        "signals_taken",
    ] {
        let refused = change(&format!("{column} = NULL")).await;
        let code = refused.map(|(code, _)| code);
        assert_eq!(code, Some(SqlState::NOT_NULL_VIOLATION), "{column}");
    }
}

/// What a node of the version before does: it fails as it commits, and no
/// sooner, so that nothing of its transaction is there.
#[tokio::test]
async fn a_webhook_without_its_delivery_is_refused_when_it_commits() {
    let (app, database, caller) = prepare().await;
    let session = connect(&database, APP_ROLE).await;
    let insert = "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host,
                                        sealed_target, kinds, created_by)
                  VALUES (saffui_current_tenant(), saffui_current_realm(), $1, 1, 'h', '',
                          '{a.b}', 'operator')";
    for (with, committed) in [(false, false), (true, true)] {
        let id = Uuid::from_u128(7);
        open_scope(&session, caller.scope).await;
        session.execute(insert, &[&id]).await.expect("a webhook");
        if with {
            session
                .execute(
                    "INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor,
                                                     start_rank)
                     VALUES (saffui_current_tenant(), saffui_current_realm(), $1, 0, 0)",
                    &[&id],
                )
                .await
                .expect("its delivery");
        }
        let ended = session.batch_execute("COMMIT").await;
        let code = ended.err().and_then(|error| error.code().cloned());
        let expected = (!committed).then_some(SqlState::FOREIGN_KEY_VIOLATION);
        assert_eq!(code, expected);
        let _ = session.batch_execute("ROLLBACK").await;
    }
    // Nor does a hand in the database take one from the other.
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, caller.scope).await;
    owner
        .batch_execute("DELETE FROM webhook_deliveries")
        .await
        .expect("deliveries removed, and not yet for good");
    let refused = owner.batch_execute("COMMIT").await.expect_err("a webhook");
    assert_eq!(refused.code(), Some(&SqlState::FOREIGN_KEY_VIOLATION));
    let stray = run(
        &owner,
        caller.scope,
        "INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank)
         VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 0, 0)",
    )
    .await;
    assert_eq!(stray, Err(Some(SqlState::FOREIGN_KEY_VIOLATION)));
    // One that is closed takes its delivery along.
    let closed = delete_webhook(&app, &caller, Uuid::from_u128(7)).await;
    assert_eq!(closed, Ok(()));
    let left = run(&owner, caller.scope, "SELECT FROM webhook_deliveries").await;
    assert_eq!(left, Ok(0));
}

/// Webhooks of two realms of two tenants, and of one without an event, opened
/// before the version that sends: each starts after the head of its own chain.
#[tokio::test]
async fn a_webhook_opened_before_starts_after_the_head_of_its_chain_in_every_realm() {
    let database = TestDatabase::create(&EMBEDDED[..find_migration()]).await;
    let owner = connect(&database, OWNER).await;
    let scope = |number: u8, tenant: u8| {
        format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-00000000000{tenant}', true),
                    set_config('saffui.realm', '00000000-0000-0000-0000-00000000010{number}', true);"
        )
    };
    // The fifth is of the tenant of the first.
    for (number, tenant, webhooks, head) in [
        (1, 1, 3, Some(41)),
        (2, 2, 2, Some(7)),
        (3, 3, 1, None),
        (4, 4, 0, Some(9)),
        (5, 1, 1, Some(3)),
    ] {
        let head = head.map_or(String::new(), |seq| {
            format!(
                "INSERT INTO audit_chain_heads VALUES (saffui_current_tenant(),
                     saffui_current_realm(), {seq}, sha256(''));"
            )
        });
        owner
            .batch_execute(&format!(
                "{}
                 INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant {tenant}', now())
                     ON CONFLICT DO NOTHING;
                 INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                            'realm-{number}', true, now());
                 {head}
                 INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                       kinds, created_by)
                     SELECT saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), n,
                            'h', '', '{{a.b}}', 'operator'
                     FROM generate_series(1, {webhooks}) AS n;
                 COMMIT",
                scope(number, tenant)
            ))
            .await
            .expect("the webhooks of a realm of its own");
    }

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migration");

    let started: Vec<(String, i64, i64)> = connect(&database, RELAY_ROLE)
        .await
        .query(
            "SELECT realm.name, delivery.cursor, count(*)
             FROM webhook_deliveries AS delivery JOIN realms AS realm USING (tenant_id, realm_id)
             WHERE delivery.failures = 0 AND delivery.claim_token IS NULL
               AND delivery.due_at <= now()
             GROUP BY 1, 2 ORDER BY 1",
            &[],
        )
        .await
        .expect("the deliveries")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let expected = [
        ("realm-1", 41, 3),
        ("realm-2", 7, 2),
        ("realm-3", 0, 1),
        ("realm-5", 3, 1),
    ]
    .map(|(name, cursor, webhooks)| (name.to_owned(), cursor, webhooks));
    assert_eq!(started, expected);
    // What was lifted for it is back, on each of the two.
    let forced: Vec<(bool, bool)> = owner
        .query(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class
             WHERE relname IN ('webhooks', 'webhook_deliveries', 'audit_chain_heads')",
            &[],
        )
        .await
        .expect("the tables")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(forced, [(true, true); 3]);
    let seen = owner
        .query("SELECT FROM webhook_deliveries", &[])
        .await
        .expect("a read without a scope");
    assert!(seen.is_empty(), "no scope is left behind");
}

/// A webhook opened before saffui replayed is replayed from where its cursor
/// was at the upgrade at the earliest, in every realm, whatever it was sent:
/// the owner, who names no realm, gives each its start.
#[tokio::test]
async fn a_webhook_opened_before_replays_starts_where_its_cursor_was_at_the_upgrade() {
    let replays_at = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0083_webhook_replay")
        .expect("the migration of the replays");
    let database = TestDatabase::create(&EMBEDDED[..replays_at]).await;
    let owner = connect(&database, OWNER).await;
    for (number, cursors) in [(1, &[41, 12][..]), (2, &[7])] {
        let written: Vec<String> = cursors.iter().map(i64::to_string).collect();
        owner
            .batch_execute(&format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-00000000000{number}',
                                   true),
                        set_config('saffui.realm', '00000000-0000-0000-0000-00000000010{number}',
                                   true);
                 INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant {number}', now());
                 INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                            'realm-{number}', true, now());
                 INSERT INTO audit_chain_heads
                     VALUES (saffui_current_tenant(), saffui_current_realm(), 50, sha256(''));
                 INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                       kinds, created_by)
                     SELECT saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), n,
                            'h', '', '{{a.b}}', 'operator'
                     FROM generate_series(1, {count}) AS n;
                 INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor)
                     SELECT tenant_id, realm_id, webhook_id, (ARRAY[{cursors}])[place]
                     FROM webhooks;
                 COMMIT",
                count = cursors.len(),
                cursors = written.join(", "),
            ))
            .await
            .expect("the webhooks of a realm, sent up to a rank");
    }

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations of the replays");

    let relay = connect(&database, RELAY_ROLE).await;
    let started: Vec<(String, i64, i64, Option<i64>)> = relay
        .query(
            "SELECT realm.name, delivery.cursor, delivery.start_rank, delivery.replay_after
             FROM webhook_deliveries AS delivery JOIN realms AS realm USING (tenant_id, realm_id)
             ORDER BY 1, 2",
            &[],
        )
        .await
        .expect("the deliveries")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect();
    let expected = [("realm-1", 12), ("realm-1", 41), ("realm-2", 7)]
        .map(|(name, cursor)| (name.to_owned(), cursor, cursor, None));
    assert_eq!(started, expected);
    let forced: bool = owner
        .query_one(
            "SELECT relforcerowsecurity FROM pg_class WHERE relname = 'webhook_deliveries'",
            &[],
        )
        .await
        .expect("the table")
        .get(0);
    assert!(forced, "what was lifted for it is back");
    let session = &owner;
    for (statement, reached) in [
        (
            "UPDATE webhook_deliveries SET replay_after = start_rank",
            Ok(2),
        ),
        (
            "UPDATE webhook_deliveries SET replay_after = start_rank - 1",
            Err(Some(SqlState::CHECK_VIOLATION)),
        ),
        (
            "INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor)
             SELECT tenant_id, realm_id, gen_random_uuid(), 0 FROM webhook_deliveries LIMIT 1",
            Err(Some(SqlState::CHECK_VIOLATION)),
        ),
    ] {
        session
            .batch_execute(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-000000000001', true),
                        set_config('saffui.realm', '00000000-0000-0000-0000-000000000101', true)",
            )
            .await
            .expect("the scope of the first realm");
        let outcome = session.execute(statement, &[]).await;
        session.batch_execute("ROLLBACK").await.expect("a rollback");
        let outcome = outcome.map_err(|error| error.code().cloned());
        assert_eq!(outcome, reached, "{statement}");
    }
}

/// A webhook opened before saffui had signal streams is none after the upgrade:
/// it is claimed where it was, without an audience, and read what it asked for.
#[tokio::test]
async fn a_webhook_opened_before_signal_streams_is_sent_its_events_as_before() {
    let before = EMBEDDED.partition_point(|migration| migration.version < 119);
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(
            "BEGIN;
             SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-000000000001', true),
                    set_config('saffui.realm', '00000000-0000-0000-0000-000000000101', true);
             INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant 1', now());
             INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                        'realm-1', true, now());
             INSERT INTO audit_chain_heads
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 7, sha256(''));
             INSERT INTO audit_events (tenant_id, realm_id, seq, prev_hash, hash, envelope)
                 SELECT saffui_current_tenant(), saffui_current_realm(), seq, '', '',
                        convert_to(json_build_object('id', gen_random_uuid(), 'kind', kind,
                                                     'ts', '2026-12-01T00:00:00Z',
                                                     'payload', '{}'::json)::text, 'UTF8')
                 FROM (VALUES (5, 'person.created'), (6, 'person.created'), (7, 'realm.created'))
                      AS written (seq, kind);
             INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
                 VALUES (saffui_current_tenant(), saffui_current_realm(),
                         '00000000-0000-0000-0000-000000000101', 1, 'h', '', '{person.created}',
                         'operator');
             INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank)
                 SELECT tenant_id, realm_id, webhook_id, 5, 3 FROM webhooks;
             COMMIT",
        )
        .await
        .expect("a webhook, sent up to a rank");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = relay.claim_webhook(&claim_planted(1, 9)).await;
    let Ok(Claimed::Webhook(claimed)) = claimed else {
        panic!("a webhook that is due: {claimed:?}");
    };
    assert_eq!((claimed.cursor, claimed.audience.as_deref()), (5, None));
    let events = relay.read_events(&claimed, 7, 10).await.expect("events");
    let ranks: Vec<i64> = events.iter().map(|event| event.seq).collect();
    assert_eq!(ranks, [6]);
}

/// Deliveries due at the edges of what the relay writes, planted before the
/// version that keeps when one is due to the relay: one due past its longest
/// wait, up to the last year a date holds, is due at once after the upgrade,
/// and every other is due as it was.
#[tokio::test]
async fn a_delivery_due_past_the_longest_wait_of_the_relay_is_due_at_once_after_the_upgrade() {
    let database = TestDatabase::create(&EMBEDDED[..find_state_migration()]).await;
    let owner = connect(&database, OWNER).await;
    let waits = [
        "'294276-12-31 00:00:00+00'",
        "now() + interval '3 days'",
        "now() + interval '1 day'",
        "now() - interval '1 hour'",
    ];
    owner
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-000000000001', true),
                    set_config('saffui.realm', '00000000-0000-0000-0000-000000000101', true);
             INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant 1', now());
             INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                        'realm-1', true, now());
             INSERT INTO audit_chain_heads
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 50, sha256(''));
             INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
                 SELECT saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), n,
                        'h', '', '{{a.b}}', 'operator'
                 FROM generate_series(1, 4) AS n;
             INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank,
                                             failures, due_at)
                 SELECT tenant_id, realm_id, webhook_id, 50, 50, place - 1,
                        (ARRAY[{}])[place]
                 FROM webhooks;
             COMMIT",
            waits.join(", ")
        ))
        .await
        .expect("deliveries due as a hand wrote them");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations of the resume");

    let relay = connect(&database, RELAY_ROLE).await;
    let due: Vec<(i16, bool, bool, bool)> = relay
        .query(
            "SELECT failures, due_at <= now(), due_at > now() + interval '23 hours',
                    resume_asked
             FROM webhook_deliveries ORDER BY failures",
            &[],
        )
        .await
        .expect("the deliveries")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect();
    let expected = [
        (0, true, false, false),
        (1, true, false, false),
        (2, false, true, false),
        (3, true, false, false),
    ];
    assert_eq!(due, expected);
    let forced: bool = owner
        .query_one(
            "SELECT relforcerowsecurity FROM pg_class WHERE relname = 'webhook_deliveries'",
            &[],
        )
        .await
        .expect("the table")
        .get(0);
    assert!(forced, "what was lifted for it is back");
}

/// What a node of the version before writes to enable or to replay a webhook:
/// refused, and nothing of the row changes.
#[tokio::test]
async fn an_enable_or_a_replay_that_writes_when_a_delivery_is_due_is_refused_to_the_role_that_serves()
 {
    const BEFORE_RESUME: &str = "
        UPDATE webhook_deliveries AS delivery
        SET failures = 0, due_at = now(), disabled_because = NULL
        FROM webhooks AS webhook
        WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
          AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
          AND (delivery.failures > 0 OR delivery.disabled_because IS NOT NULL)
        RETURNING webhook.host";
    const BEFORE_REPLAY: &str = "
        UPDATE webhook_deliveries AS delivery
        SET replay_after = $4, failures = 0, due_at = now(), disabled_because = NULL
        FROM webhooks AS webhook
        WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
          AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
        RETURNING webhook.host";
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let gone = Settlement::PutOff {
        status: Some(410),
        waits: [time::Duration::ZERO; 9],
        gone: true,
        rank: None,
    };
    let settled = relay.settle_webhook(&claimed, gone).await;
    assert_eq!(settled, Ok(Settled::Stopped(StopReason::Gone)));
    let ledger = support::PgLedger::open(&database).await;
    let stopped = ledger.read_row(key.webhook).await;
    let session = connect(&database, APP_ROLE).await;

    for (statement, after) in [(BEFORE_RESUME, None), (BEFORE_REPLAY, Some(start))] {
        open_scope(&session, caller.scope).await;
        let (tenant, realm, webhook) = (key.tenant, key.realm, key.webhook);
        let outcome = match after {
            None => session.query(statement, &[&tenant, &realm, &webhook]).await,
            Some(after) => {
                let values: [&(dyn tokio_postgres::types::ToSql + Sync); 4] =
                    [&tenant, &realm, &webhook, &after];
                session.query(statement, &values).await
            }
        };
        session.batch_execute("ROLLBACK").await.expect("a rollback");
        let code = outcome.err().and_then(|error| error.code().cloned());
        assert_eq!(code, Some(SqlState::INSUFFICIENT_PRIVILEGE), "{statement}");
    }

    assert_eq!(ledger.read_row(key.webhook).await, stopped);
}

/// Of two nodes that take one webhook at once, the second passes the row over
/// without waiting for it, and finds it held after.
#[tokio::test]
async fn of_two_nodes_that_claim_one_webhook_at_once_one_does() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let mut other_node = connect(&database, RELAY_ROLE).await;
    let taking = other_node.transaction().await.expect("a transaction");
    taking
        .execute(
            "UPDATE webhook_deliveries
             SET claimed_until = now() + interval '75 seconds', claim_token = gen_random_uuid()",
            &[],
        )
        .await
        .expect("a claim, and not yet for good");
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
    let claim = WebhookClaim {
        key,
        token: mint_id(&app).expect("an identifier"),
        held_for: time::Duration::seconds(75),
    };

    // One that waited for the row would be given up after a second.
    let claimed = relay.claim_webhook(&claim).await;
    taking.commit().await.expect("the claim of the other");

    assert_eq!(claimed, Ok(Claimed::Nothing), "passed over at once");
    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Nothing);
}

/// Eight nodes, over and over until all is sent: each event is settled by one
/// claim, and no two hold one webhook.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_that_claim_at_once_settle_each_event_once() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let base = write_event(&app, caller.scope).await;
    for _ in 0..30 {
        write_event(&app, caller.scope).await;
    }
    let done = Arc::new(AtomicUsize::new(0));
    let deadline = Instant::now() + Duration::from_mins(1);
    let nodes: Vec<_> = (0..8)
        .map(|_| {
            let app = app.clone();
            let relay = support::open_webhook_relay(&database, RELAY_ROLE);
            let done = Arc::clone(&done);
            tokio::spawn(async move {
                let mut settled = Vec::new();
                while done.load(Ordering::SeqCst) < 31 {
                    assert!(Instant::now() < deadline, "it never ends");
                    let Claimed::Webhook(claimed) = try_claim(&app, &relay, key).await else {
                        continue;
                    };
                    let taken = Settlement::Taken {
                        cursor: claimed.cursor + 1,
                        status: 204,
                        held_for: None,
                    };
                    let answer = relay.settle_webhook(&claimed, taken).await;
                    assert!(matches!(answer, Ok(Settled::Written { .. })), "{answer:?}");
                    settled.push(claimed.cursor + 1);
                    done.fetch_add(1, Ordering::SeqCst);
                }
                settled
            })
        })
        .collect();

    let mut settled = Vec::new();
    for node in nodes {
        settled.extend(node.await.expect("a node"));
    }
    settled.sort_unstable();
    let expected: Vec<i64> = (base..=base + 30).collect();
    assert_eq!(settled, expected, "each once, and all of them");
}

/// A rank is given under the lock of the head: one that is there has all that
/// come before it, and a claim sees none of those that did not commit.
#[tokio::test]
async fn a_claim_sees_no_head_that_did_not_commit_and_reads_every_event_up_to_the_one_it_sees() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Nothing);
    let mut work = app.storage.begin(caller.scope).await.expect("a unit");
    let told = serde_json::json!({});
    record_event(&app, work.as_mut(), EventKind::PersonCreated, told)
        .await
        .expect("an event");

    assert_eq!(
        try_claim(&app, &relay, key).await,
        Claimed::Nothing,
        "it did not commit"
    );
    work.commit().await.expect("a commit");
    let head = write_event(&app, caller.scope).await;
    let claimed = claim(&app, &relay, key).await;
    assert_eq!(claimed.head, head);
    write_event(&app, caller.scope).await;
    let read = relay.read_events(&claimed, claimed.head, 100).await;
    let ranks: Vec<i64> = read
        .expect("events")
        .iter()
        .map(|event| event.seq)
        .collect();
    assert_eq!(ranks, [head - 1, head], "all of them, and none past it");
}

/// The one thing that keeps two realms apart here is what each statement
/// names: two realms at one rank, and a webhook of one whose key is told in
/// the tenant or the realm of the other.
#[tokio::test]
async fn a_webhook_is_read_the_events_of_its_realm_alone_whatever_key_it_is_asked_by() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    let (ours, theirs) = (open(&app, &acme).await, open(&app, &globex).await);
    for _ in 0..3 {
        write_event(&app, acme.scope).await;
        write_event(&app, globex.scope).await;
    }
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);

    for (key, realm) in [(ours, "acme"), (theirs, "globex")] {
        let claimed = claim(&app, &relay, key).await;
        assert_eq!(claimed.realm_name.as_str(), realm);
        let read = relay.read_events(&claimed, claimed.head, 100).await;
        let read = read.expect("events");
        assert_eq!(read.len(), 3, "{realm}");
        for event in read {
            let envelope = event.envelope.expect("an envelope");
            let told: serde_json::Value = serde_json::from_slice(&envelope).expect("JSON");
            assert_eq!(told["realm_id"], key.realm.to_string(), "{realm}");
            assert_eq!(told["tenant_id"], key.tenant.to_string(), "{realm}");
        }
        relay
            .settle_webhook(&claimed, Settlement::Returned)
            .await
            .expect("an answer");
    }
    for mixed in [
        WebhookKey {
            tenant: theirs.tenant,
            ..ours
        },
        WebhookKey {
            realm: theirs.realm,
            ..ours
        },
        WebhookKey {
            webhook: theirs.webhook,
            ..ours
        },
    ] {
        assert_eq!(try_claim(&app, &relay, mixed).await, Claimed::Nothing);
    }
    // A chain whose realm lost its tenant is of nobody.
    let claimed = claim(&app, &relay, ours).await;
    for key in [
        WebhookKey {
            tenant: theirs.tenant,
            ..ours
        },
        WebhookKey {
            realm: theirs.realm,
            ..ours
        },
    ] {
        let stray = ClaimedWebhook {
            key,
            ..claimed.clone()
        };
        let read = relay.read_events(&stray, i64::MAX, 100).await;
        assert_eq!(read, Ok(Vec::new()));
        let settled = relay.settle_webhook(&stray, Settlement::Returned).await;
        assert_eq!(settled, Ok(Settled::ClaimLost));
    }
}

#[tokio::test]
async fn a_realm_that_is_disabled_is_neither_found_nor_claimed() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    let (ours, theirs) = (open(&app, &acme).await, open(&app, &globex).await);
    write_event(&app, acme.scope).await;
    write_event(&app, globex.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let disabled = connect(&database, MAINTENANCE_ROLE)
        .await
        .execute(
            "UPDATE realms SET enabled = false WHERE realm_id = $1",
            &[&ours.realm],
        )
        .await;
    assert_eq!(disabled.expect("a change"), 1);

    let heads = relay.find_heads(None, 100).await.expect("a look");
    let found: Vec<RealmKey> = heads.heads.iter().map(|head| head.key).collect();

    let realm_of = |key: WebhookKey| RealmKey {
        tenant: key.tenant,
        realm: key.realm,
    };
    assert_eq!(found, [realm_of(theirs)]);
    let examined = relay.examine_realm(realm_of(ours), Sent::Everything).await;
    let examined = examined.expect("an answer");
    assert_eq!((examined.head, examined.due.len()), (None, 0));
    assert_eq!(try_claim(&app, &relay, ours).await, Claimed::Nothing);
    claim(&app, &relay, theirs).await;
}

/// A hand in the database may write what the product never does: it is told
/// by its length, and read no further.
#[tokio::test]
async fn an_envelope_longer_than_any_the_product_writes_is_told_and_not_read() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let first = write_event(&app, caller.scope).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let owner = connect(&database, OWNER).await;
    for (bytes, read) in [(1_048_576, true), (1_048_577, false)] {
        open_scope(&owner, caller.scope).await;
        owner
            .batch_execute(&format!(
                "UPDATE audit_events
                 SET envelope = convert_to(rpad(jsonb_build_object('id', gen_random_uuid(),
                         'kind', 'person.created', 'ts', '2026-01-01T00:00:00Z')::text,
                     {bytes}, ' '), 'UTF8')
                 WHERE seq = {first};
                 COMMIT"
            ))
            .await
            .expect("an envelope of a hand");

        let events = relay.read_events(&claimed, claimed.head, 100).await;
        let events = events.expect("events");

        assert_eq!(events.len(), 2, "both, in their order");
        assert_eq!(events[0].envelope.is_some(), read, "{bytes}");
        assert!(events[1].envelope.is_some());
    }
}

/// What cannot be decoded is of its realm: the node goes on with the others.
#[tokio::test]
async fn a_webhook_that_does_not_decode_is_left_held_and_stops_no_other() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let sound = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, caller.scope).await;
    owner
        .batch_execute(&format!(
            "ALTER TABLE webhooks DROP CONSTRAINT webhooks_kinds_bounded;
             UPDATE webhooks SET kinds = ARRAY[NULL::text] WHERE webhook_id = '{}';
             COMMIT",
            key.webhook
        ))
        .await
        .expect("a hand in the database");

    let claimed = try_claim(&app, &relay, key).await;
    assert_eq!(claimed, Claimed::Undecodable);
    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Nothing);
    claim(&app, &relay, sound).await;
}

/// Each change stays in the page of its row, and writes nothing in an index:
/// what is written at each event is a few hundred bytes. A page keeps room for
/// it, however full the table is.
#[tokio::test]
async fn every_change_of_a_delivery_is_made_in_its_page() {
    let (app, database, caller) = prepare().await;
    let kept: Option<Vec<String>> = connect(&database, OWNER)
        .await
        .query_one(
            "SELECT reloptions FROM pg_class WHERE relname = 'webhook_deliveries'",
            &[],
        )
        .await
        .expect("the options of the table")
        .get(0);
    assert_eq!(kept, Some(vec!["fillfactor=80".to_owned()]));
    let key = open(&app, &caller).await;
    for _ in 0..40 {
        write_event(&app, caller.scope).await;
    }
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let mut claimed = claim(&app, &relay, key).await;
    for step in 0..20 {
        let taken = Settlement::Taken {
            cursor: claimed.cursor + 1,
            status: 204,
            held_for: (step % 4 != 3).then_some(time::Duration::seconds(75)),
        };
        let settled = relay.settle_webhook(&claimed, taken).await;
        assert!(
            matches!(settled, Ok(Settled::Written { .. })),
            "{settled:?}"
        );
        claimed = if step % 4 == 3 {
            claim(&app, &relay, key).await
        } else {
            ClaimedWebhook {
                cursor: claimed.cursor + 1,
                ..claimed
            }
        };
    }
    let returned = relay.settle_webhook(&claimed, Settlement::Returned).await;
    assert!(returned.is_ok());
    drop(relay);

    // Counted once the session that made them is gone.
    let owner = connect(&database, OWNER).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (changed, in_page): (i64, i64) = owner
            .query_one(
                "SELECT n_tup_upd, n_tup_hot_upd FROM pg_stat_user_tables
                 WHERE relname = 'webhook_deliveries'",
                &[],
            )
            .await
            .map(|row| (row.get(0), row.get(1)))
            .expect("the counts");
        if changed >= 27 {
            assert_eq!(in_page, changed, "each of them");
            break;
        }
        assert!(Instant::now() < deadline, "{changed} changes told");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The relay has one row lock at a time, for as long as its statement: whoever
/// closes or enables a webhook waits no longer than that.
#[tokio::test]
async fn no_transaction_is_open_and_no_row_is_locked_while_a_webhook_is_called() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    relay
        .read_events(&claimed, claimed.head, 10)
        .await
        .expect("events");
    let owner = connect(&database, RELAY_ROLE).await;

    let sessions: Vec<(String, bool)> = owner
        .query(
            "SELECT state, xact_start IS NULL FROM pg_stat_activity
             WHERE datname = current_database() AND application_name = 'saffui-webhooks'",
            &[],
        )
        .await
        .expect("the sessions")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();

    assert_eq!(sessions, [("idle".to_owned(), true)], "one link, its own");
    let closed = tokio::time::timeout(
        Duration::from_secs(5),
        delete_webhook(&app, &caller, key.webhook),
    );
    assert_eq!(closed.await, Ok(Ok(())), "while it is called");
    let settled = relay.settle_webhook(&claimed, Settlement::Returned).await;
    assert_eq!(settled, Ok(Settled::ClaimLost));
}

/// A removal that waits for the head holds no delivery: the node settles the
/// one it called.
#[tokio::test]
async fn a_delivery_is_settled_while_the_removal_of_its_webhook_waits_for_the_head() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let observer = connect(&database, APP_ROLE).await;
    let mut work = app.storage.begin(caller.scope).await.expect("a unit");
    let told = serde_json::json!({});
    record_event(&app, work.as_mut(), EventKind::PersonCreated, told)
        .await
        .expect("an event");
    let closing = {
        let (app, caller) = (app.clone(), caller.clone());
        tokio::spawn(async move { delete_webhook(&app, &caller, key.webhook).await })
    };
    let waited = wait_for_waiter(&observer, ON_A_ROW, &closing).await;
    assert!(waited, "the removal waits for the head");

    let settled = relay.settle_webhook(&claimed, Settlement::Returned).await;

    assert!(
        matches!(settled, Ok(Settled::Written { .. })),
        "{settled:?}"
    );
    assert!(!closing.is_finished(), "the removal still waits");
    work.commit().await.expect("a commit");
    assert_eq!(closing.await.expect("a task"), Ok(()));
}

/// What sends to webhooks is under the role of the relay, and no other.
#[tokio::test]
async fn a_link_under_another_role_claims_nothing() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, OWNER] {
        let relay = support::open_webhook_relay(&database, role);
        assert_eq!(
            relay.verify_role().await,
            Err(StorageError::Failed),
            "{role}"
        );
        let found = relay.find_heads(None, 10).await;
        assert_eq!(found, Err(StorageError::Failed), "{role}");
    }
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
    // Given one right more meanwhile, it is not trusted when it comes back.
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(
            "GRANT SELECT ON persons TO saffui_relay;
             SELECT pg_terminate_backend(pid) FROM pg_stat_activity
             WHERE datname = current_database() AND application_name = 'saffui-webhooks'",
        )
        .await
        .expect("a right more, and the link cut");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let found = relay.find_heads(None, 10).await;
    assert_eq!(found, Err(StorageError::Failed));
    owner
        .batch_execute("REVOKE SELECT ON persons FROM saffui_relay")
        .await
        .expect("the right back");
    claim(&app, &relay, key).await;
}

/// Of two administrators who enable a webhook at once, one does.
#[tokio::test]
async fn of_two_who_enable_one_webhook_at_once_one_does_and_the_chain_says_it_once() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let gone = Settlement::PutOff {
        status: Some(410),
        waits: [time::Duration::ZERO; 9],
        gone: true,
        rank: None,
    };
    relay.settle_webhook(&claimed, gone).await.expect("a stop");
    let enable = || {
        let (app, caller) = (app.clone(), caller.clone());
        async move {
            enable_webhook(&app, &caller, key.webhook)
                .await
                .map_err(|failure| failure.code)
        }
    };

    // A lock on the chain lets the head change, and no event in.
    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        enable(),
        enable(),
    )
    .await;

    assert!(waited, "the second waits for the head");
    assert_eq!((first, second), (Ok(()), Ok(())));
    let owner = connect(&database, OWNER).await;
    let written = run(
        &owner,
        caller.scope,
        "SELECT seq FROM audit_events WHERE kind = 'webhook.enabled'",
    )
    .await;
    assert_eq!(written, Ok(1));
}

/// Closed while it is being enabled, it is not there for either.
#[tokio::test]
async fn a_webhook_closed_while_another_enables_it_is_not_found() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let failed = Settlement::PutOff {
        status: None,
        waits: [time::Duration::ZERO; 9],
        gone: false,
        rank: None,
    };
    relay
        .settle_webhook(&claimed, failed)
        .await
        .expect("a failure");
    let close = {
        let (app, caller) = (app.clone(), caller.clone());
        async move { delete_webhook(&app, &caller, key.webhook).await }
    };
    let enable = {
        let (app, caller) = (app.clone(), caller.clone());
        async move {
            enable_webhook(&app, &caller, key.webhook)
                .await
                .map_err(|failure| failure.code)
        }
    };

    let (waited, closed, enabled) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        close,
        enable,
    )
    .await;

    assert!(waited, "it waits for the head");
    assert_eq!(closed, Ok(()));
    assert_eq!(enabled, Err(ErrorCode::WebhookNotFound));
    assert_eq!(count_requests(&database, caller.scope).await, 0);
}

/// Closed while another that enables it holds the head, it goes with the
/// request the other writes.
#[tokio::test]
async fn a_webhook_closed_after_another_enables_it_leaves_no_request() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let failed = Settlement::PutOff {
        status: None,
        waits: [time::Duration::ZERO; 9],
        gone: false,
        rank: None,
    };
    relay
        .settle_webhook(&claimed, failed)
        .await
        .expect("a failure");
    let enable = {
        let (app, caller) = (app.clone(), caller.clone());
        async move { enable_webhook(&app, &caller, key.webhook).await }
    };
    let close = {
        let (app, caller) = (app.clone(), caller.clone());
        async move { delete_webhook(&app, &caller, key.webhook).await }
    };

    let (waited, enabled, closed) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        enable,
        close,
    )
    .await;

    assert!(waited, "it waits for the head");
    assert_eq!((enabled, closed), (Ok(()), Ok(())));
    assert_eq!(count_requests(&database, caller.scope).await, 0);
}

/// Closed while it is being replayed, it is not there for the replay, which
/// waited for the head, whatever replay that waits would cover it.
#[tokio::test]
async fn a_webhook_closed_while_another_replays_it_is_not_found() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    write_event(&app, caller.scope).await;
    let covering = replay_webhook(&app, &caller, key.webhook, start).await;
    assert_eq!(covering, Ok(()));
    let close = {
        let (app, caller) = (app.clone(), caller.clone());
        async move { delete_webhook(&app, &caller, key.webhook).await }
    };
    let replay = {
        let (app, caller) = (app.clone(), caller.clone());
        async move {
            replay_webhook(&app, &caller, key.webhook, start + 1)
                .await
                .map_err(|failure| failure.code)
        }
    };

    let (waited, closed, replayed) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        close,
        replay,
    )
    .await;

    assert!(waited, "it waits for the head");
    assert_eq!(closed, Ok(()));
    assert_eq!(replayed, Err(ErrorCode::WebhookNotFound));
    assert_eq!(count_requests(&database, caller.scope).await, 0);
}

/// How many requests wait in the realm of `scope`.
async fn count_requests(database: &TestDatabase, scope: RealmScope) -> u64 {
    let owner = connect(database, OWNER).await;
    let counted = run(&owner, scope, "SELECT FROM webhook_requests").await;
    counted.expect("a count")
}

/// Of two replays asked at once, the second waits for the first, and is
/// covered by it: one request waits.
#[tokio::test]
async fn of_two_who_replay_one_webhook_at_once_the_wider_replay_stays() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    for _ in 0..3 {
        write_event(&app, caller.scope).await;
    }
    let replay = |after| {
        let (app, caller) = (app.clone(), caller.clone());
        async move { replay_webhook(&app, &caller, key.webhook, after).await }
    };

    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        replay(start + 1),
        replay(start + 2),
    )
    .await;

    assert!(waited, "the second waits for the head");
    assert_eq!((first, second), (Ok(()), Ok(())));
    let row = support::PgLedger::open(&database).await;
    let row = row.read_row(key.webhook).await.expect("a delivery");
    assert_eq!(row.replay_after, Some(start + 1));
    assert_eq!(count_requests(&database, caller.scope).await, 1);
}

/// A claim ran out, a replay waits, and two nodes claim at once: one applies
/// it, bound by the head it read, and the node that came late writes nothing.
#[tokio::test]
async fn of_two_nodes_that_claim_after_one_that_ran_out_one_applies_the_replay() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    let sent = write_event(&app, caller.scope).await;
    let nodes = [(); 3].map(|()| support::open_webhook_relay(&database, RELAY_ROLE));
    let taken = |cursor| Settlement::Taken {
        cursor,
        status: 204,
        held_for: None,
    };
    let first = claim(&app, &nodes[0], key).await;
    let settled = nodes[0].settle_webhook(&first, taken(sent)).await;
    assert!(
        matches!(settled, Ok(Settled::Written { .. })),
        "{settled:?}"
    );
    write_event(&app, caller.scope).await;
    let late = claim(&app, &nodes[0], key).await;
    let passage = support::AgedDeliveries(&database);
    passage.let_pass(time::Duration::seconds(80)).await;
    let replayed = replay_webhook(&app, &caller, key.webhook, start).await;
    assert_eq!(replayed, Ok(()));
    let head = write_event(&app, caller.scope).await;

    let claims = tokio::join!(
        try_claim(&app, &nodes[1], key),
        try_claim(&app, &nodes[2], key)
    );

    let one = match claims {
        (Claimed::Webhook(one), Claimed::Nothing) | (Claimed::Nothing, Claimed::Webhook(one)) => {
            one
        }
        both => panic!("one of the two: {both:?}"),
    };
    assert_eq!((one.cursor, one.head), (start, head));
    let settled = nodes[0].settle_webhook(&late, taken(late.head)).await;
    assert_eq!(settled, Ok(Settled::ClaimLost));
    let row = support::PgLedger::open(&database).await;
    let row = row.read_row(key.webhook).await.expect("a delivery");
    let left = (row.cursor, row.replay_after, row.replay_until);
    assert_eq!(left, (start, None, Some(head)));
}

/// A replay, once asked, stays until a claim applies it: each statement of
/// the relay goes through with one waiting, and no settlement takes it.
#[tokio::test]
async fn a_request_stays_until_a_claim_applies_it() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    for _ in 0..3 {
        write_event(&app, caller.scope).await;
    }
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let put_off = Settlement::PutOff {
        status: Some(500),
        waits: [time::Duration::ZERO; 9],
        gone: false,
        rank: None,
    };
    let taken = |cursor, held_for| Settlement::Taken {
        cursor,
        status: 204,
        held_for,
    };
    let held_for = Some(time::Duration::seconds(75));
    for settlements in [
        &[taken(start + 1, held_for), taken(start + 2, None)][..],
        &[Settlement::Skipped { cursor: start }],
        &[Settlement::Skipped { cursor: start + 3 }],
        &[put_off],
        &[Settlement::Returned],
    ] {
        // The claim applies what waits, and leaves what is asked since.
        let claimed = claim(&app, &relay, key).await;
        for settlement in settlements {
            let replayed = replay_webhook(&app, &caller, key.webhook, start).await;
            assert_eq!(replayed, Ok(()));
            let settled = relay.settle_webhook(&claimed, *settlement).await;
            let written = matches!(settled, Ok(Settled::Written { .. }));
            assert!(written, "{settlement:?}: {settled:?}");
            assert_eq!(count_requests(&database, caller.scope).await, 1);
        }
    }
}

/// What passes since is told by the clock of the database, as it is here.
#[tokio::test]
async fn a_claim_is_held_by_the_clock_of_the_database_whatever_hour_a_node_reads() {
    let (app, database, caller) = prepare().await;
    support::assert_clock_away(&app, &database).await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    // The clock of this node stands at noon on the first day of 2026.
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let held = claim(&app, &relay, key).await;
    let passage = support::AgedDeliveries(&database);
    passage.let_pass(time::Duration::seconds(55)).await;
    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Nothing);
    passage.let_pass(time::Duration::seconds(20)).await;
    let again = claim(&app, &relay, key).await;
    assert_ne!(again.token, held.token);
    let settled = relay.settle_webhook(&held, Settlement::Returned).await;
    assert_eq!(settled, Ok(Settled::ClaimLost));
}

/// What the rules let a hand write: as many failures as stop, and not stopped.
/// The next failure stops it, and counts no further.
#[tokio::test]
async fn a_delivery_a_hand_left_at_ten_failures_is_stopped_by_the_next() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    write_event(&app, caller.scope).await;
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, caller.scope).await;
    owner
        .batch_execute("UPDATE webhook_deliveries SET failures = 10; COMMIT")
        .await
        .expect("a hand in the database");
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;

    let put_off = Settlement::PutOff {
        status: Some(500),
        waits: [time::Duration::seconds(5); 9],
        gone: false,
        rank: None,
    };
    let settled = relay.settle_webhook(&claimed, put_off).await;

    assert_eq!(settled, Ok(Settled::Stopped(StopReason::Failures)));
    let failures: i16 = connect(&database, RELAY_ROLE)
        .await
        .query_one("SELECT failures FROM webhook_deliveries", &[])
        .await
        .expect("the row")
        .get(0);
    assert_eq!(failures, 10);
}

/// A transaction that holds the row of one delivery a look would move keeps
/// it waiting for nothing: that row is passed over and moved by a later look,
/// and the others of its realm are moved meanwhile.
#[tokio::test]
async fn a_row_another_transaction_holds_keeps_no_other_webhook_of_its_realm_waiting() {
    let (app, database, caller) = prepare().await;
    let kept = open(&app, &caller).await;
    let other = open(&app, &caller).await;
    let start = read_cursor(&database, kept.webhook).await;
    let head = write_tokens(&database, caller.scope, 5).await;
    let mut holder = connect(&database, OWNER).await;
    let holding = holder.transaction().await.expect("a transaction");
    holding
        .batch_execute(&format!(
            "SELECT set_config('saffui.tenant', '{}', true),
                    set_config('saffui.realm', '{}', true);
             SELECT FROM webhook_deliveries WHERE webhook_id = '{}' FOR UPDATE",
            kept.tenant, kept.realm, kept.webhook
        ))
        .await
        .expect("one row held");
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
    let realm = RealmKey {
        tenant: kept.tenant,
        realm: kept.realm,
    };

    let started = Instant::now();
    let examined = relay.examine_realm(realm, Sent::Everything).await;
    let waited = started.elapsed();

    let moved = examined.map(|examined| examined.moved);
    assert_eq!(moved, Ok(1), "the other");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    assert_eq!(read_cursor(&database, other.webhook).await, head);
    assert_eq!(read_cursor(&database, kept.webhook).await, start);
    holding.rollback().await.expect("the row let go");
    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("a look");
    assert_eq!(examined.moved, 1, "the one held before");
    assert_eq!(read_cursor(&database, kept.webhook).await, head);
}

/// A replay holds no row of its delivery, only the head of its chain until it
/// commits: a claim meanwhile takes the webhook as it is, and the link of the
/// node, which every realm shares, waits for nothing. The replay is taken by
/// the claim after it commits.
#[tokio::test]
async fn a_claim_while_a_replay_commits_waits_for_nothing() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let acme = name_operator(&app, "acme").await;
    let replayed = open(&app, &acme).await;
    let start = read_cursor(&database, replayed.webhook).await;
    let head = write_event(&app, acme.scope).await;
    let globex = name_operator(&app, "globex").await;
    let other = open(&app, &globex).await;
    write_event(&app, globex.scope).await;
    let mut replaying = app.storage.begin(acme.scope).await.expect("a unit of work");
    let told = serde_json::json!({ "after": start, "webhook_id": replayed.webhook.to_string() });
    record_event(&app, replaying.as_mut(), EventKind::WebhookReplayed, told)
        .await
        .expect("its event");
    let asked = replaying.request_replay(replayed.webhook, start).await;
    assert!(asked.is_ok_and(|found| found.written.is_some()));
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
    let taking = WebhookClaim {
        key: replayed,
        token: mint_id(&app).expect("an identifier"),
        held_for: time::Duration::seconds(75),
    };
    let realm = RealmKey {
        tenant: other.tenant,
        realm: other.realm,
    };

    let started = Instant::now();
    let (claimed, (examined, waited)) = tokio::join!(relay.claim_webhook(&taking), async {
        let examined = relay.examine_realm(realm, Sent::Everything).await;
        (examined, started.elapsed())
    });

    let told = format!("the other realm looked at after {waited:?}");
    let Ok(Claimed::Webhook(claimed)) = claimed else {
        panic!("{told}: {claimed:?}");
    };
    assert_eq!((claimed.cursor, claimed.head), (start, head), "{told}");
    assert!(waited < Duration::from_secs(1), "{told}");
    let examined = examined.expect("a look");
    let due: Vec<Uuid> = examined.due.iter().map(|due| due.key.webhook).collect();
    assert_eq!(due, [other.webhook]);
    replaying.commit().await.expect("the replay");
    let skipped = Settlement::Skipped { cursor: head };
    let skipped = relay.settle_webhook(&claimed, skipped).await;
    assert!(matches!(skipped, Ok(Settled::Written { .. })));
    let taken = claim(&app, &relay, replayed).await;
    assert_eq!(
        (taken.cursor, taken.head),
        (start, head + 1),
        "after it commits"
    );
}

async fn read_cursor(database: &TestDatabase, webhook: Uuid) -> i64 {
    let ledger = support::PgLedger::open(database).await;
    ledger.read_row(webhook).await.expect("a delivery").cursor
}

/// Writes as many events nobody asks for in the chain of a realm, as a hand
/// in the database would, and returns its head.
async fn write_tokens(database: &TestDatabase, scope: RealmScope, count: i64) -> i64 {
    let owner = connect(database, OWNER).await;
    open_scope(&owner, scope).await;
    let head: i64 = owner
        .query_one(
            "WITH head AS (SELECT seq FROM audit_chain_heads),
             written AS (
                 INSERT INTO audit_events (tenant_id, realm_id, seq, prev_hash, hash, envelope)
                 SELECT saffui_current_tenant(), saffui_current_realm(), head.seq + n, '', '',
                     convert_to('{\"id\":\"' || gen_random_uuid() || '\",\"kind\":\"token.issued\",'
                         || '\"ts\":\"2026-12-02T00:00:00Z\",\"payload\":{}}', 'UTF8')
                 FROM head, generate_series(1, $1::bigint) AS n
                 RETURNING seq
             )
             UPDATE audit_chain_heads SET seq = (SELECT max(seq) FROM written) RETURNING seq",
            &[&count],
        )
        .await
        .expect("events nobody asks for")
        .get(0);
    owner.batch_execute("COMMIT").await.expect("a commit");
    head
}

/// A look moves a webhook ten thousand ranks at most. One it moved and that
/// is still behind is told: its claim goes on, window after window.
#[tokio::test]
async fn a_look_moves_ten_thousand_ranks_at_most_and_tells_one_still_behind() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    write_tokens(&database, caller.scope, 30_000).await;
    let asked = write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let realm = RealmKey {
        tenant: key.tenant,
        realm: key.realm,
    };

    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("an answer");

    assert_eq!((examined.moved, examined.clean), (1, false));
    let told: Vec<WebhookKey> = examined.due.iter().map(|due| due.key).collect();
    assert_eq!(told, [key], "still behind");
    assert_eq!(read_cursor(&database, key.webhook).await, start + 10_000);
    let claimed = claim(&app, &relay, key).await;
    assert_eq!((claimed.cursor, claimed.head), (start + 10_000, asked));
}

/// What a webhook asks for past its window keeps nothing from moving: a look
/// judges the window alone, and the next look the next one.
#[tokio::test]
async fn a_look_moves_past_a_window_of_nothing_asked_for_whatever_follows_it() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    write_tokens(&database, caller.scope, 10_005).await;
    let asked = write_event(&app, caller.scope).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let realm = RealmKey {
        tenant: key.tenant,
        realm: key.realm,
    };

    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("an answer");
    assert_eq!(
        (examined.moved, examined.due.len()),
        (1, 1),
        "moved, still behind"
    );
    assert_eq!(read_cursor(&database, key.webhook).await, start + 10_000);

    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("an answer");
    assert_eq!((examined.moved, examined.due.len()), (0, 1));
    assert_eq!(read_cursor(&database, key.webhook).await, start + 10_000);
    assert_eq!(asked, start + 10_006);
}

/// What a look tells it took is what its statements took: more than nothing,
/// and less than the calls, which open the link.
#[tokio::test]
async fn a_look_tells_how_long_its_statements_took() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let realm = RealmKey {
        tenant: key.tenant,
        realm: key.realm,
    };

    let started = Instant::now();
    let heads = relay.find_heads(None, 1_000).await.expect("the heads");
    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("an answer");
    let took = started.elapsed();

    assert!(heads.spent > Duration::ZERO, "{:?}", heads.spent);
    assert!(examined.spent > Duration::ZERO, "{:?}", examined.spent);
    assert!(heads.spent + examined.spent < took, "{took:?}");
}

/// Plants requests as the owner, each of `select` as (webhook, seq, kind,
/// rank), with the rule of their event left out for the transaction alone.
async fn plant_requests(database: &TestDatabase, scope: RealmScope, select: &str) {
    let owner = connect(database, OWNER).await;
    open_scope(&owner, scope).await;
    owner
        .batch_execute(&format!(
            "ALTER TABLE webhook_requests DISABLE TRIGGER webhook_requests_written_with_their_event;
             INSERT INTO webhook_requests (tenant_id, realm_id, webhook_id, seq, kind, rank)
                 SELECT saffui_current_tenant(), saffui_current_realm(), planted.*
                 FROM ({select}) AS planted;
             ALTER TABLE webhook_requests ENABLE TRIGGER webhook_requests_written_with_their_event;
             COMMIT"
        ))
        .await
        .expect("requests a hand wrote");
}

/// An event of `kind`, `minutes` from the clock of the database, as the role
/// that serves records one.
fn record(kind: &str, minutes: i32, payload: &str) -> String {
    format!(
        "SELECT public.saffui_append_audit_event(convert_to(json_build_object(
             'id', gen_random_uuid(), 'kind', '{kind}',
             'ts', clock_timestamp() + make_interval(mins => {minutes}),
             'tenant_id', saffui_current_tenant(), 'realm_id', saffui_current_realm(),
             'payload', '{payload}'::json)::text, 'UTF8'));"
    )
}

fn enabled(minutes: i32, webhook: Uuid) -> String {
    let payload = format!("{{\"webhook_id\": \"{webhook}\"}}");
    record("webhook.enabled", minutes, &payload)
}

fn replayed(after: &str, webhook: Uuid) -> String {
    let payload = format!("{{\"after\": {after}, \"webhook_id\": \"{webhook}\"}}");
    record("webhook.replayed", 0, &payload)
}

/// A request of `kind` for `webhook`, `back` ranks behind the head.
fn request(webhook: Uuid, back: i64, kind: &str, rank: &str) -> String {
    format!(
        "INSERT INTO webhook_requests (tenant_id, realm_id, webhook_id, seq, kind, rank)
         SELECT tenant_id, realm_id, '{webhook}', seq - {back}, '{kind}', {rank}
         FROM audit_chain_heads;"
    )
}

/// What `statements` were refused with, in one unit that keeps nothing.
async fn ask(session: &Client, scope: RealmScope, statements: &str) -> Result<(), String> {
    open_scope(session, scope).await;
    let outcome = session.batch_execute(statements).await;
    session.batch_execute("ROLLBACK").await.expect("a rollback");
    outcome.map_err(|error| {
        let told = error.as_db_error().expect("an error of the database");
        assert_eq!(told.code(), &SqlState::CHECK_VIOLATION, "{told:?}");
        told.message().to_owned()
    })
}

const OF_ITS_EVENT: &str = "a request is written in the unit of the event that asks for it";
const OF_THE_CLOCK: &str =
    "the event of a request is dated more than ten minutes away from the clock of the database";

/// A webhook of a realm with a chain past its start, and another that holds
/// as many replays in wait as a webhook may.
async fn prepare_requests() -> (TestDatabase, RealmScope, [Uuid; 2], i64) {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let full = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    for _ in 0..3 {
        write_event(&app, caller.scope).await;
    }
    let planted = format!(
        "SELECT '{}'::uuid, n, 'replay', {start}::bigint FROM generate_series(1, 64) AS n",
        full.webhook
    );
    plant_requests(&database, caller.scope, &planted).await;
    (database, caller.scope, [key.webhook, full.webhook], start)
}

#[tokio::test]
async fn a_request_is_written_in_the_unit_of_its_event() {
    let (database, scope, [webhook, full], start) = prepare_requests().await;
    let gone = Uuid::from_u128(7);
    let resume = request(webhook, 0, "resume", "NULL");
    let replay = |rank: i64| request(webhook, 0, "replay", &rank.to_string());
    let long = format!(
        "{{\"webhook_id\": \"{webhook}\", \"more\": \"{}\"}}",
        "x".repeat(4096)
    );
    let full_start = read_cursor(&database, full).await;
    let session = connect(&database, APP_ROLE).await;
    for (statements, refused) in [
        (resume.clone(), Some(OF_ITS_EVENT)),
        (
            replayed(&start.to_string(), webhook) + &resume,
            Some(OF_ITS_EVENT),
        ),
        (
            enabled(0, webhook) + &enabled(0, webhook) + &request(webhook, 1, "resume", "NULL"),
            Some(OF_ITS_EVENT),
        ),
        (
            record("webhook.enabled", 0, &long) + &resume,
            Some(OF_ITS_EVENT),
        ),
        (
            enabled(0, gone) + &request(gone, 0, "resume", "NULL"),
            Some(OF_ITS_EVENT),
        ),
        (enabled(0, full) + &resume, Some(OF_ITS_EVENT)),
        (
            replayed(&(start - 1).to_string(), webhook) + &replay(start - 1),
            Some(OF_ITS_EVENT),
        ),
        (
            replayed(&(start + 1).to_string(), webhook) + &replay(start),
            Some(OF_ITS_EVENT),
        ),
        (
            replayed(&format!("\"{start}\""), webhook) + &replay(start),
            Some(OF_ITS_EVENT),
        ),
        // One more replay than a webhook holds, by a hand that skips the
        // condition of the route.
        (
            replayed(&full_start.to_string(), full)
                + &request(full, 0, "replay", &full_start.to_string()),
            Some("a webhook holds at most 64 replays in wait"),
        ),
        (enabled(0, webhook) + &resume, None),
        (replayed(&start.to_string(), webhook) + &replay(start), None),
    ] {
        let outcome = ask(&session, scope, &statements).await;
        assert_eq!(
            outcome,
            refused.map(str::to_owned).map_or(Ok(()), Err),
            "{statements}"
        );
    }

    // Under a savepoint open as the event is written, the event is of
    // another transaction; one released before, or opened after, is not.
    let owner = connect(&database, OWNER).await;
    let under = format!("SAVEPOINT a; {}{resume}", enabled(0, webhook));
    assert_eq!(
        ask(&owner, scope, &under).await,
        Err(OF_ITS_EVENT.to_owned())
    );
    let after = format!("{}SAVEPOINT a; {resume}", enabled(0, webhook));
    assert_eq!(ask(&owner, scope, &after).await, Ok(()));
    open_scope(&owner, scope).await;
    let released = format!(
        "SAVEPOINT a; {}RELEASE a; {}{resume}",
        record("person.created", 0, "{}"),
        enabled(0, webhook)
    );
    owner.batch_execute(&released).await.expect("written");
    let apart: bool = owner
        .query_one(
            "SELECT xmin <> xid(pg_current_xact_id()) FROM audit_events
             WHERE kind = 'person.created' ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .expect("the event under the savepoint")
        .get(0);
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
    assert!(apart, "written by the savepoint");
}

#[tokio::test]
async fn a_request_is_recorded_only_near_the_clock_of_the_database() {
    let (database, scope, [webhook, _], _) = prepare_requests().await;
    let resume = request(webhook, 0, "resume", "NULL");
    let session = connect(&database, APP_ROLE).await;
    for (minutes, refused) in [(-11, true), (11, true), (-9, false), (9, false)] {
        let outcome = ask(&session, scope, &(enabled(minutes, webhook) + &resume)).await;
        let says = refused.then(|| OF_THE_CLOCK.to_owned());
        assert_eq!(outcome.err(), says, "{minutes}");
    }
    let owner = connect(&database, OWNER).await;
    let body: String = owner
        .query_one(
            "SELECT lower(pg_get_functiondef(
                 'saffui_refuse_requests_without_their_event()'::regprocedure))",
            &[],
        )
        .await
        .expect("the rule")
        .get(0);
    assert_eq!(body.matches("clock_timestamp()").count(), 2, "{body}");
    for instant in [
        "now()",
        "statement_",
        "transaction_",
        "current_timestamp",
        "localtime",
    ] {
        assert!(!body.contains(instant), "{instant}: {body}");
    }
}

/// Of an event that fails on more than its clock, the request is refused for
/// the event.
#[tokio::test]
async fn a_request_naming_another_webhook_is_refused_for_its_event() {
    let (database, scope, [webhook, full], _) = prepare_requests().await;
    let session = connect(&database, APP_ROLE).await;
    let named = enabled(-11, full) + &request(webhook, 0, "resume", "NULL");
    assert_eq!(
        ask(&session, scope, &named).await,
        Err(OF_ITS_EVENT.to_owned())
    );
}

/// A request no event asks for, as a hand may write it, is removed by the
/// claim and changes nothing, which the claim says: at an event of another
/// kind, of another webhook, of another rank, below the start, or at no event.
#[tokio::test]
async fn a_request_its_event_does_not_ask_for_is_removed_and_applies_nothing() {
    let (app, database, caller) = prepare().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    let person = write_event(&app, caller.scope).await;
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, caller.scope).await;
    let (above, below) = ((start + 2).to_string(), (start - 1).to_string());
    let asked = enabled(0, Uuid::from_u128(1))
        + &replayed(&above, key.webhook)
        + &replayed(&below, key.webhook)
        + &replayed(&above, key.webhook).replace("replayed", "enabled");
    owner
        .batch_execute(&(asked + "COMMIT"))
        .await
        .expect("events");
    let head = person + 4;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let taken = Settlement::Taken {
        cursor: head,
        status: 204,
        held_for: None,
    };
    let settled = relay.settle_webhook(&claimed, taken).await;
    assert!(matches!(settled, Ok(Settled::Written { .. })));
    let planted = format!(
        "VALUES ('{0}'::uuid, {person}::bigint, 'replay', {start}::bigint),
                ('{0}', {person} + 1, 'resume', NULL), ('{0}', {person} + 2, 'replay', {start} + 1),
                ('{0}', {person} + 3, 'replay', {start} - 1), ('{0}', {start}, 'replay', {start}),
                ('{0}', {person} + 4, 'replay', {start} + 2), ('{0}', {person} + 5, 'replay', {start})",
        key.webhook
    );
    plant_requests(&database, caller.scope, &planted).await;
    let observer = connect(&database, RELAY_ROLE).await;
    let read = async || -> String {
        let row = observer.query_one("SELECT d::text FROM webhook_deliveries AS d", &[]);
        row.await.expect("the delivery").get(0)
    };
    let before = read().await;

    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Cancelled);

    assert_eq!(read().await, before);
    assert_eq!(count_requests(&database, caller.scope).await, 0);
}

/// Of two replays asked at once after 63 wait, neither covered, the second
/// finds every place taken once it holds the head: refused, its event with
/// it. Then one more is refused before its event, which leaves the head as
/// it was, after a rank before the start is refused for it.
#[tokio::test]
async fn a_webhook_holds_at_most_sixty_four_replays_in_wait() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    for _ in 0..=64 {
        write_event(&app, caller.scope).await;
    }
    for after in (start + 2..=start + 64).rev() {
        let replayed = replay_webhook(&app, &caller, key.webhook, after).await;
        assert_eq!(replayed, Ok(()));
    }
    let replay = |after| {
        let (app, caller) = (app.clone(), caller.clone());
        async move {
            let replayed = replay_webhook(&app, &caller, key.webhook, after).await;
            replayed.map_err(|failure| failure.code)
        }
    };
    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        replay(start + 1),
        replay(start),
    )
    .await;
    assert!(waited, "the second waits for the head");
    assert_eq!(
        (first, second),
        (Ok(()), Err(ErrorCode::WebhookReplaysWaiting))
    );
    let owner = connect(&database, OWNER).await;
    let read = async || -> (i64, String, i64) {
        open_scope(&owner, caller.scope).await;
        let row = owner.query_one(
            "SELECT seq, xmax::text, (SELECT count(*) FROM audit_events) FROM audit_chain_heads",
            &[],
        );
        let row = row.await.expect("the head");
        owner.batch_execute("ROLLBACK").await.expect("a rollback");
        (row.get(0), row.get(1), row.get(2))
    };
    let replays = "SELECT seq FROM audit_events WHERE kind = 'webhook.replayed'";
    assert_eq!(run(&owner, caller.scope, replays).await, Ok(64));
    // A frozen head has no xmax a vacuum may clear; a write refused leaves one.
    let frozen = owner.batch_execute("VACUUM (FREEZE) audit_chain_heads");
    frozen.await.expect("the head frozen");
    let before = read().await;
    assert_eq!(before.1, "0", "a frozen head");

    assert_eq!(
        replay(start - 1).await,
        Err(ErrorCode::WebhookReplayInvalid)
    );
    assert_eq!(replay(start).await, Err(ErrorCode::WebhookReplaysWaiting));

    assert_eq!(read().await, before, "the head as it was");
    assert_eq!(replay(start + 1).await, Ok(()), "covered");
}

fn passed(minutes: i32, rank: &str, webhook: Uuid) -> String {
    let payload = format!("{{\"rank\": {rank}, \"webhook_id\": \"{webhook}\"}}");
    record("webhook.passed", minutes, &payload)
}

#[tokio::test]
async fn a_pass_is_written_with_the_event_that_names_its_rank_and_no_other() {
    let (database, scope, [webhook, full], start) = prepare_requests().await;
    // The rank of the event that asks: the realm had four after the start.
    let asking = start + 5;
    let pass = |rank: i64| request(webhook, 0, "pass", &rank.to_string());
    let named = |rank: i64| passed(0, &rank.to_string(), webhook);
    let long = format!("0, \"more\": \"{}\"", "x".repeat(4096));
    let session = connect(&database, APP_ROLE).await;
    for (statements, refused) in [
        (pass(start), Some(OF_ITS_EVENT)),
        (named(start) + &pass(start + 1), Some(OF_ITS_EVENT)),
        (
            passed(0, &format!("\"{start}\""), webhook) + &pass(start),
            Some(OF_ITS_EVENT),
        ),
        (
            passed(0, &start.to_string(), full) + &pass(start),
            Some(OF_ITS_EVENT),
        ),
        (
            replayed(&start.to_string(), webhook) + &pass(start),
            Some(OF_ITS_EVENT),
        ),
        (passed(0, &long, webhook) + &pass(0), Some(OF_ITS_EVENT)),
        (named(start - 1) + &pass(start - 1), Some(OF_ITS_EVENT)),
        (named(asking) + &pass(asking), Some(OF_ITS_EVENT)),
        (
            passed(-11, &start.to_string(), webhook) + &pass(start),
            Some(OF_THE_CLOCK),
        ),
        (named(start) + &pass(start), None),
        (named(asking - 1) + &pass(asking - 1), None),
    ] {
        let outcome = ask(&session, scope, &statements).await;
        let refused = refused.map(str::to_owned).map_or(Ok(()), Err);
        assert_eq!(outcome, refused, "{statements}");
    }
}

/// A webhook sent nothing of the three events it asks for, that fails at the
/// last as a settlement of the relay leaves it, and that rank.
async fn open_failing(
    app: &App,
    database: &TestDatabase,
    caller: &AdminCaller,
) -> (WebhookKey, i64) {
    let key = open(app, caller).await;
    write_event(app, caller.scope).await;
    write_event(app, caller.scope).await;
    let rank = write_event(app, caller.scope).await;
    let set = format!("failures = 1, failing_rank = {rank}");
    change_delivery(database, key, &set).await;
    (key, rank)
}

async fn change_delivery(database: &TestDatabase, key: WebhookKey, set: &str) {
    let changed = connect(database, RELAY_ROLE)
        .await
        .execute(
            &format!("UPDATE webhook_deliveries SET {set} WHERE webhook_id = $1"),
            &[&key.webhook],
        )
        .await;
    assert_eq!(changed.expect("a delivery changed"), 1);
}

async fn read_row(database: &TestDatabase, key: WebhookKey) -> DeliveryRow {
    let ledger = support::PgLedger::open(database).await;
    ledger.read_row(key.webhook).await.expect("a delivery")
}

/// Asked at once by two, neither of whom saw the other: the second waits for
/// the head, and is told that the pass is asked for, by one event.
#[tokio::test]
async fn of_two_who_pass_one_rank_at_once_one_does_and_the_chain_says_it_once() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let (key, rank) = open_failing(&app, &database, &caller).await;
    let pass = || {
        let (app, caller) = (app.clone(), caller.clone());
        async move { pass_webhook(&app, &caller, key.webhook, rank).await }
    };

    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        pass(),
        pass(),
    )
    .await;

    assert!(waited, "the second waits for the head");
    assert_eq!((first, second), (Ok(()), Ok(())));
    assert_eq!(count_requests(&database, caller.scope).await, 1);
    let owner = connect(&database, OWNER).await;
    let said = "SELECT seq FROM audit_events WHERE kind = 'webhook.passed'";
    assert_eq!(run(&owner, caller.scope, said).await, Ok(1));
}

/// What a pass read before it waited for the head is judged again under it:
/// its webhook is closed meanwhile, or fails at the rank no more.
#[tokio::test]
async fn a_pass_whose_webhook_or_rank_goes_while_it_waits_for_the_head_is_refused() {
    let forget = "UPDATE webhook_deliveries SET failing_rank = NULL";
    for (change, refused) in [
        ("DELETE FROM webhooks", ErrorCode::WebhookNotFound),
        (forget, ErrorCode::WebhookPassInvalid),
    ] {
        let (app, database, caller) = prepare_on_the_clock().await;
        let (key, rank) = open_failing(&app, &database, &caller).await;
        let superuser = connect(&database, "postgres").await;
        let (other, scope) = (app.clone(), caller.scope);
        let changed = async move {
            let mut work = other.storage.begin(scope).await.expect("a unit of work");
            let told = serde_json::json!({});
            record_event(&other, work.as_mut(), EventKind::PersonCreated, told).await?;
            superuser.batch_execute(change).await.expect("a change");
            work.commit().await.map_err(Failure::from)
        };
        let pass = async move { pass_webhook(&app, &caller, key.webhook, rank).await };

        let held = "LOCK TABLE audit_events IN SHARE MODE";
        let (waited, changed, passed) = race_two_writers(&database, held, changed, pass).await;

        assert!(waited, "it waits for the head");
        assert_eq!((changed, passed), (Ok(()), Err(refused.into())));
        assert_eq!(count_requests(&database, scope).await, 0, "{change}");
    }
}

/// A claim takes the pass that waits while one more of its rank is written.
/// That one read that a pass waits: it leaves the place freed since, and the
/// chain says the rank once.
#[tokio::test]
async fn a_pass_asked_while_a_claim_takes_the_one_that_waits_is_said_once() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let (key, rank) = open_failing(&app, &database, &caller).await;
    change_delivery(&database, key, "cursor = failing_rank - 1").await;
    let scope = caller.scope;
    let first = connect(&database, OWNER).await;
    let pause = "CREATE FUNCTION pause_an_insert() RETURNS trigger LANGUAGE plpgsql
            AS 'BEGIN PERFORM pg_advisory_xact_lock(1); RETURN NEW; END';
        CREATE TRIGGER pause_an_insert BEFORE INSERT ON webhook_requests
            FOR EACH ROW EXECUTE FUNCTION pause_an_insert();
        SELECT pg_advisory_lock(1)";
    first.batch_execute(pause).await.expect("a pause");
    open_scope(&first, scope).await;
    let asked = rank.to_string();
    let asked = passed(0, &asked, key.webhook) + &request(key.webhook, 0, "pass", &asked);
    first.batch_execute(&asked).await.expect("a pass");
    let observer = connect(&database, APP_ROLE).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);

    let (other, asking) = (app.clone(), caller.clone());
    let second = async move { pass_webhook(&other, &asking, key.webhook, rank).await };
    let second = tokio::spawn(second);
    assert!(wait_for_waiter(&observer, ON_A_ROW, &second).await);
    first.batch_execute("COMMIT").await.expect("a commit");
    // Until it is answered, or stopped once it read, about to write.
    wait_for_waiter(&observer, &["advisory"], &second).await;
    assert_eq!(claim(&app, &relay, key).await.cursor, rank);
    let resumed = first.batch_execute("SELECT pg_advisory_unlock(1)").await;
    resumed.expect("no pause");

    assert_eq!(second.await.expect("an answer"), Ok(()));
    let said = "SELECT FROM audit_events WHERE kind = 'webhook.passed'";
    assert_eq!(run(&first, scope, said).await, Ok(1));
}

/// A relay of the version before takes the event, does not say so, and a
/// replay goes back before the two others: a pass of the rank it left would
/// let them go with it. The claim sends them, and the rank stays shown.
#[tokio::test]
async fn a_rank_an_older_relay_left_is_not_passed_over_the_events_before_it() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let (key, rank) = open_failing(&app, &database, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    let passed = pass_webhook(&app, &caller, key.webhook, rank).await;
    assert_eq!(passed, Ok(()));
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);

    let claimed = claim(&app, &relay, key).await;

    assert_eq!(claimed.cursor, start);
    let row = read_row(&database, key).await;
    let left = (row.failures, row.failing_rank, row.pass_asked);
    assert_eq!(left, (1, Some(rank), false), "removed to no effect");
}

/// A 410 clears the rank with the stop. Where a hand left the rank, a pass is
/// refused, and one asked before waits: it goes with the enable that starts
/// the webhook, which passes nothing.
#[tokio::test]
async fn a_pass_starts_no_webhook_a_410_stopped_and_passes_nothing_once_it_is_enabled() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let (key, rank) = open_failing(&app, &database, &caller).await;
    change_delivery(&database, key, "disabled_because = 'gone'").await;
    let refused = pass_webhook(&app, &caller, key.webhook, rank).await;
    assert_eq!(refused, Err(ErrorCode::WebhookPassInvalid.into()));
    change_delivery(&database, key, "disabled_because = NULL").await;
    let passed = pass_webhook(&app, &caller, key.webhook, rank).await;
    assert_eq!(passed, Ok(()));
    let set = format!("cursor = {rank} - 1, disabled_because = 'gone'");
    change_delivery(&database, key, &set).await;
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let stopped = read_row(&database, key).await;

    let realm = RealmKey {
        tenant: key.tenant,
        realm: key.realm,
    };
    let examined = relay
        .examine_realm(realm, Sent::Everything)
        .await
        .expect("a look");
    assert_eq!((examined.due, examined.clean), (vec![], true));
    assert_eq!(try_claim(&app, &relay, key).await, Claimed::Nothing);
    assert_eq!(read_row(&database, key).await, stopped);
    assert!(stopped.pass_asked);

    assert_eq!(enable_webhook(&app, &caller, key.webhook).await, Ok(()));
    let claimed = claim(&app, &relay, key).await;
    assert_eq!(claimed.cursor, rank - 1);
    let row = read_row(&database, key).await;
    let left = (row.stopped, row.failing_rank, row.pass_asked);
    assert_eq!(left, (None, Some(rank), false));
}

/// Each kind the table knows is one its rule ties to an event: a kind one
/// migration adds is not dropped by another.
#[tokio::test]
async fn a_request_of_each_kind_known_is_written_with_its_event() {
    let (database, scope, [webhook, _], start) = prepare_requests().await;
    let owner = connect(&database, OWNER).await;
    let rule: String = owner
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conname = 'webhook_requests_kind_known'",
            &[],
        )
        .await
        .expect("the rule")
        .get(0);
    let known: Vec<&str> = rule.split('\'').skip(1).step_by(2).collect();
    assert_eq!(known, ["replay", "resume", "pass"], "{rule}");
    for kind in known {
        let (event, rank) = match kind {
            "resume" => (enabled(0, webhook), "NULL".to_owned()),
            "replay" => (replayed(&start.to_string(), webhook), start.to_string()),
            "pass" => (passed(0, &start.to_string(), webhook), start.to_string()),
            other => panic!("no event is known of {other}"),
        };
        let written = event + &request(webhook, 0, kind, &rank);
        assert_eq!(ask(&owner, scope, &written).await, Ok(()), "{kind}");
    }
}

/// A webhook removed by its route takes its requests along: a resume and
/// three replays.
#[tokio::test]
async fn the_requests_of_a_delivery_go_with_it() {
    let (app, database, caller) = prepare_on_the_clock().await;
    let key = open(&app, &caller).await;
    let start = read_cursor(&database, key.webhook).await;
    for _ in 0..3 {
        write_event(&app, caller.scope).await;
    }
    let relay = support::open_webhook_relay(&database, RELAY_ROLE);
    let claimed = claim(&app, &relay, key).await;
    let failed = Settlement::PutOff {
        status: Some(500),
        waits: [time::Duration::ZERO; 9],
        gone: false,
        rank: None,
    };
    relay
        .settle_webhook(&claimed, failed)
        .await
        .expect("a failure");
    assert_eq!(enable_webhook(&app, &caller, key.webhook).await, Ok(()));
    for after in [start + 2, start + 1, start] {
        let replayed = replay_webhook(&app, &caller, key.webhook, after).await;
        assert_eq!(replayed, Ok(()));
    }
    assert_eq!(count_requests(&database, caller.scope).await, 4);

    assert_eq!(delete_webhook(&app, &caller, key.webhook).await, Ok(()));

    assert_eq!(count_requests(&database, caller.scope).await, 0);
}

/// The requests of the other webhooks of its realm stay, and so do those of
/// a webhook of another realm known by the same identifier.
#[tokio::test]
async fn a_deletion_takes_only_the_requests_of_its_webhook() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    let gone = open(&app, &acme).await;
    let kept = [open(&app, &acme).await, open(&app, &acme).await];
    for (scope, webhooks) in [
        (
            acme.scope,
            vec![gone.webhook, kept[0].webhook, kept[1].webhook],
        ),
        (globex.scope, vec![gone.webhook]),
    ] {
        let rows: Vec<String> = webhooks
            .iter()
            .map(|webhook| format!("('{webhook}'::uuid, 9::bigint, 'resume', NULL::bigint)"))
            .collect();
        plant_requests(&database, scope, &format!("VALUES {}", rows.join(", "))).await;
    }

    assert_eq!(delete_webhook(&app, &acme, gone.webhook).await, Ok(()));

    assert_eq!(count_requests(&database, acme.scope).await, 2);
    assert_eq!(count_requests(&database, globex.scope).await, 1);
}

/// A webhook of the realm the version before left, by its place.
fn name_planted(place: i32) -> String {
    format!("00000000-0000-0000-0000-0000000001{place:02}")
}

/// The realms nodes of the version before left, by the columns: one of a
/// hundred thousand events and nine deliveries, each asked to go on and some
/// to replay; one of an event and a delivery asked to go on, and to replay
/// past its head.
async fn plant_the_version_before(owner: &Client) {
    let event = |kind: &str, payload: &str| {
        format!(
            "convert_to('{{\"id\": \"00000000-0000-0000-0000-000000000000\", \"kind\": \"{kind}\", \
             \"ts\": \"2026-12-01T00:00:00Z\", \"payload\": {payload}}}', 'UTF8')"
        )
    };
    let asked = |place: i32, after: &str| {
        let (kind, after) = if after.is_empty() {
            ("webhook.enabled", String::new())
        } else {
            ("webhook.replayed", format!("\"after\": {after}, "))
        };
        let webhook = name_planted(place);
        event(kind, &format!("{{{after}\"webhook_id\": \"{webhook}\"}}"))
    };
    // The two first events lie at 100 001 and 100 000 from the last.
    let events = [
        (1, asked(7, "")),
        (2, asked(8, "")),
        (99_995, asked(2, "3")),
        (99_996, asked(2, "")),
        (99_997, asked(4, "4")),
        (99_998, asked(1, "")),
        (99_999, asked(3, "5")),
        (100_000, asked(5, "\"3\"")),
        (100_001, asked(6, "1e30")),
    ];
    let written: Vec<String> = events
        .iter()
        .map(|(seq, envelope)| format!("({seq}, {envelope})"))
        .collect();
    // Place, failures, start, replay asked.
    let deliveries = "(1, 3, 0, NULL), (2, 0, 0, NULL), (3, 0, 0, 5), (4, 0, 0, 7), (5, 0, 0, 3),
                      (6, 0, 0, NULL), (7, 0, 0, NULL), (8, 0, 0, NULL), (9, 0, -5, -3)";
    owner
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-000000000001', true),
                    set_config('saffui.realm', '00000000-0000-0000-0000-000000000101', true);
             INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant 1', now());
             INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                        'realm-1', true, now());
             INSERT INTO audit_chain_heads
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 100001, sha256(''));
             INSERT INTO audit_events (tenant_id, realm_id, seq, prev_hash, hash, envelope)
                 SELECT saffui_current_tenant(), saffui_current_realm(), seq, '', '', envelope
                 FROM (VALUES {}) AS asked (seq, envelope)
                 UNION ALL
                 SELECT saffui_current_tenant(), saffui_current_realm(), n, ''::bytea, ''::bytea, {}
                 FROM generate_series(3, 99994) AS n;
             INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
                 SELECT saffui_current_tenant(), saffui_current_realm(),
                        ('00000000-0000-0000-0000-0000000001' || lpad(n::text, 2, '0'))::uuid,
                        n, 'h', '', '{{a.b}}', 'operator'
                 FROM generate_series(1, 9) AS n;
             INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank,
                                             failures, replay_after, resume_asked)
                 SELECT tenant_id, realm_id, webhook_id, 100001, start, failures, replay, true
                 FROM webhooks JOIN (VALUES {deliveries}) AS planted (place, failures, start, replay)
                     USING (place);
             SELECT set_config('saffui.realm', '00000000-0000-0000-0000-000000000102', true);
             INSERT INTO realms VALUES (saffui_current_tenant(), saffui_current_realm(),
                                        'realm-2', true, now());
             INSERT INTO audit_chain_heads
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 1, sha256(''));
             INSERT INTO audit_events (tenant_id, realm_id, seq, prev_hash, hash, envelope)
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 1, '', '', {});
             INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
                 VALUES (saffui_current_tenant(), saffui_current_realm(), '{last}', 1, 'h', '',
                         '{{a.b}}', 'operator');
             INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank,
                                             replay_after, resume_asked)
                 VALUES (saffui_current_tenant(), saffui_current_realm(), '{last}', 1, 0, 2, true);
             COMMIT",
            written.join(", "),
            event("person.created", "{}"),
            asked(10, ""),
            last = name_planted(10),
        ))
        .await
        .expect("what nodes of the version before left");
}

/// A claim of the webhook planted at that place, in the realm of a hundred
/// thousand events.
fn claim_planted(place: i32, token: u128) -> WebhookClaim {
    WebhookClaim {
        key: WebhookKey {
            tenant: Uuid::from_u128(1),
            realm: Uuid::from_u128(0x101),
            webhook: name_planted(place).parse().expect("a webhook"),
        },
        token: Uuid::from_u128(token),
        held_for: time::Duration::seconds(75),
    }
}

/// What waited at the upgrade, as nodes of the version before left it: the
/// owner reads the chain of each realm in its scope, and a request carried
/// over is the row of the last event that asks for it, among the last
/// 100 000 of its realm.
#[tokio::test]
async fn the_migration_reads_the_chain_of_each_realm_in_its_scope() {
    let before = EMBEDDED.partition_point(|migration| migration.version < 103);
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let owner = connect(&database, OWNER).await;
    plant_the_version_before(&owner).await;

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that carry it over");

    let without_scope = owner
        .query_one("SELECT count(*) FROM audit_events", &[])
        .await;
    assert_eq!(
        without_scope.expect("a count").get::<_, i64>(0),
        0,
        "no scope, no chain"
    );
    owner
        .batch_execute(
            "BEGIN;
             SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-000000000001', true),
                    set_config('saffui.realm', '00000000-0000-0000-0000-000000000101', true)",
        )
        .await
        .expect("the scope of the realm");
    let scoped = owner
        .query_one("SELECT count(*) FROM audit_events", &[])
        .await;
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
    assert_eq!(scoped.expect("a count").get::<_, i64>(0), 100_001);
    let relay = connect(&database, RELAY_ROLE).await;
    let rows: Vec<(String, i64, String, Option<i64>)> = relay
        .query(
            "SELECT webhook_id::text, seq, kind, rank FROM webhook_requests ORDER BY webhook_id",
            &[],
        )
        .await
        .expect("the requests")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect();
    let expected = [
        (1, 99_998, "resume", None),
        (2, 99_996, "resume", None),
        (3, 99_999, "replay", Some(5)),
        (4, 99_997, "replay", Some(4)),
        (8, 2, "resume", None),
        (10, 1, "resume", None),
    ]
    .map(|(place, seq, kind, rank)| (name_planted(place), seq, kind.to_owned(), rank));
    assert_eq!(rows, expected);
    let columns: Vec<(Option<i64>, bool)> = relay
        .query(
            "SELECT replay_after, resume_asked FROM webhook_deliveries ORDER BY webhook_id",
            &[],
        )
        .await
        .expect("the deliveries")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let replays = [
        None,
        None,
        Some(5),
        Some(7),
        Some(3),
        None,
        None,
        None,
        None,
        None,
    ];
    assert_eq!(columns, replays.map(|replay| (replay, false)));

    // The first claim applies what was carried over, and the next finds
    // nothing to do.
    let nodes = support::open_webhook_relay(&database, RELAY_ROLE);
    for (place, token) in [(1, 1), (8, 3)] {
        let first = nodes.claim_webhook(&claim_planted(place, token)).await;
        assert!(
            matches!(first, Ok(Claimed::Webhook(_))),
            "{place}: {first:?}"
        );
        support::AgedDeliveries(&database)
            .let_pass(time::Duration::seconds(80))
            .await;
        let next = nodes.claim_webhook(&claim_planted(place, token + 1)).await;
        assert_eq!(next, Ok(Claimed::Nothing), "{place}");
    }
    let failures = "SELECT failures FROM webhook_deliveries ORDER BY webhook_id LIMIT 1";
    let failures = relay.query_one(failures, &[]).await.expect("the first");
    assert_eq!(failures.get::<_, i16>(0), 0, "enabled");
    let replayed = claim_planted(4, 5);
    let taken = nodes.claim_webhook(&replayed).await;
    let Ok(Claimed::Webhook(taken)) = taken else {
        panic!("the replay carried over: {taken:?}");
    };
    assert_eq!(taken.cursor, 4, "below the column");
    let requests = "SELECT FROM webhook_requests WHERE webhook_id = $1";
    let left = relay.query(requests, &[&replayed.key.webhook]).await;
    assert_eq!(left.expect("the requests").len(), 0);
}

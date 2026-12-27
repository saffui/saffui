//! What a row of the webhooks may hold, which role writes and reads what of
//! it, and how many a realm holds when its administrators open some at once.

use std::time::Duration;

use pgcore::migrate::{EMBEDDED, apply_pending};
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::audit::append::record_event;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::events::webhooks::manage::{create_webhook, delete_webhook, list_webhooks};
use saffui_core::ports::storage::StorageError;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;

use crate::support::locks::{ON_A_ROW, ON_A_TABLE, race_two_writers, wait_for_waiter};
use crate::support::{self, connect};

const OWNER: &str = "saffui_owner";
const URL: &str = "https://hooks.saffui.github.io/in";
const COLUMNS: [&str; 10] = [
    "tenant_id",
    "realm_id",
    "webhook_id",
    "place",
    "host",
    "sealed_target",
    "kinds",
    "audience",
    "created_by",
    "created_at",
];

/// What sending to a webhook takes of it.
const READ_BY_THE_RELAY: [&str; 6] = [
    "tenant_id",
    "realm_id",
    "webhook_id",
    "sealed_target",
    "kinds",
    "audience",
];

async fn prepare() -> (App, TestDatabase, AdminCaller) {
    prepare_over(PoolSettings::default()).await
}

/// A realm, and an administrator who opens webhooks in it.
async fn prepare_over(pool: PoolSettings) -> (App, TestDatabase, AdminCaller) {
    let (app, database) = support::wire_on_postgres(pool).await;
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

async fn open(app: &App, caller: &AdminCaller) -> Result<uuid::Uuid, ErrorCode> {
    create_webhook(app, caller, URL, &["person.created".to_owned()])
        .await
        .map(|(webhook, _)| webhook.id)
        .map_err(|failure| failure.code)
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

async fn count_kept(database: &TestDatabase, scope: RealmScope) -> u64 {
    let owner = connect(database, OWNER).await;
    run(&owner, scope, "SELECT webhook_id FROM webhooks")
        .await
        .expect("a count")
}

/// How many migrations come before the one that makes the table.
fn find_migration() -> usize {
    EMBEDDED
        .iter()
        .position(|migration| migration.name == "0069_webhooks")
        .expect("the migration of the table")
}

/// The place of each webhook of a realm, from the first.
async fn list_places(database: &TestDatabase, scope: RealmScope) -> Vec<(i16, uuid::Uuid)> {
    let owner = connect(database, OWNER).await;
    open_scope(&owner, scope).await;
    owner
        .query("SELECT place, webhook_id FROM webhooks ORDER BY place", &[])
        .await
        .expect("the places")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// What the rules of the table call, but for what is of the catalog alone:
/// the database keeps no track of a dependency on that.
async fn list_calls_of_the_rules(owner: &Client) -> Vec<String> {
    owner
        .query(
            "SELECT pg_describe_object(refclassid, refobjid, refobjsubid)
             FROM pg_depend JOIN pg_constraint ON pg_constraint.oid = objid
             WHERE classid = 'pg_constraint'::regclass
                 AND refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass)
                 AND conrelid = 'webhooks'::regclass",
            &[],
        )
        .await
        .expect("what the rules depend on")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

/// What each role holds on the table, column by column, and no more: the
/// role that serves writes a target and reads none back, and the one that
/// sends reads what it sends with and writes nothing.
async fn assert_held_by_each_role(owner: &Client) {
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE] {
        for column in COLUMNS {
            for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
                let held: bool = owner
                    .query_one(
                        "SELECT has_column_privilege($1, 'webhooks', $2, $3)",
                        &[&role, &column, &privilege],
                    )
                    .await
                    .expect("a privilege")
                    .get(0);
                let granted = match (role, privilege) {
                    (APP_ROLE, "SELECT") => column != "sealed_target",
                    (APP_ROLE, "INSERT") => column != "created_at",
                    (RELAY_ROLE, "SELECT") => READ_BY_THE_RELAY.contains(&column),
                    _ => false,
                };
                assert_eq!(held, granted, "{role}: {privilege} ({column})");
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
                    "SELECT has_table_privilege($1, 'webhooks', $2)",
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

/// The columns of the pairs kept to be told later.
const PAIR_COLUMNS: [&str; 8] = [
    "tenant_id",
    "realm_id",
    "session_id",
    "client_id",
    "person_id",
    "self_registered",
    "ended_at",
    "expires_at",
];

/// What each role holds on the pairs kept to be told later: the role that
/// serves reads and writes each column and removes rows, the relay reads
/// which realms keep some, and retention which sessions keep some and until
/// when; nothing else, whatever an operator granted.
async fn assert_pairs_held_by_each_role(owner: &Client) {
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE] {
        for column in PAIR_COLUMNS {
            for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
                let held: bool = owner
                    .query_one(
                        "SELECT has_column_privilege($1, 'backchannel_deferred', $2, $3)",
                        &[&role, &column, &privilege],
                    )
                    .await
                    .expect("a privilege")
                    .get(0);
                let granted = match (role, privilege) {
                    (APP_ROLE, "SELECT" | "INSERT") => true,
                    (RELAY_ROLE, "SELECT") => ["tenant_id", "realm_id"].contains(&column),
                    (RETENTION_ROLE, "SELECT") => {
                        ["tenant_id", "realm_id", "session_id", "expires_at"].contains(&column)
                    }
                    _ => false,
                };
                assert_eq!(held, granted, "{role}: {privilege} ({column})");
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
                    "SELECT has_table_privilege($1, 'backchannel_deferred', $2)",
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

#[tokio::test]
async fn the_role_that_serves_writes_a_webhook_and_reads_all_but_its_target_which_the_relay_alone_does()
 {
    let (_app, database, _caller) = prepare().await;
    let owner = connect(&database, OWNER).await;

    assert_held_by_each_role(&owner).await;
    assert_pairs_held_by_each_role(&owner).await;

    // Nor does a role that writes a row need a right to run anything.
    let calls = list_calls_of_the_rules(&owner).await;
    assert!(calls.is_empty(), "{calls:?}");
}

/// An operator may have said what each role is granted on a table that is
/// made from then on: the migration takes it all back before it grants.
#[tokio::test]
async fn what_an_operator_granted_by_default_is_held_by_no_role_on_the_table() {
    let database = TestDatabase::create(&EMBEDDED[..find_migration()]).await;
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC, {APP_ROLE},
                 {MAINTENANCE_ROLE}, {RETENTION_ROLE}, {RELAY_ROLE};
             ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO {RELAY_ROLE}"
        ))
        .await
        .expect("what each table grants once it is made");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    assert_held_by_each_role(&owner).await;
    assert_pairs_held_by_each_role(&owner).await;
}

/// Each statement as a role would send it: what the catalog says is what
/// holds, whatever the role bypasses.
#[tokio::test]
async fn a_statement_beyond_what_its_role_holds_is_refused() {
    let (app, database, caller) = prepare().await;
    open(&app, &caller).await.expect("a webhook");
    let insert = |columns: &str, values: &str, then: &str| {
        format!(
            "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by{columns})
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 20, 'h',
                     '', '{{a.b}}', 'operator'{values}) {then}"
        )
    };
    let app_session = connect(&database, APP_ROLE).await;
    let refused = Err(Some(SqlState::INSUFFICIENT_PRIVILEGE));
    let mut statements = vec![
        "SELECT * FROM webhooks".to_owned(),
        "SELECT sealed_target FROM webhooks".to_owned(),
        "SELECT octet_length(sealed_target) FROM webhooks".to_owned(),
        "SELECT webhook_id FROM webhooks WHERE sealed_target <> ''".to_owned(),
        "SELECT webhooks::text FROM webhooks".to_owned(),
        "SELECT webhook_id FROM webhooks FOR UPDATE".to_owned(),
        "SELECT webhook_id FROM webhooks FOR KEY SHARE".to_owned(),
        "DELETE FROM webhooks RETURNING sealed_target".to_owned(),
        "DELETE FROM webhooks RETURNING *".to_owned(),
        "DELETE FROM webhooks WHERE sealed_target <> ''".to_owned(),
        insert("", "", "RETURNING sealed_target"),
        insert(", created_at", ", now()", ""),
        insert(", created_at", ", 'infinity'", ""),
        "INSERT INTO webhooks SELECT * FROM webhooks".to_owned(),
        "TRUNCATE webhooks".to_owned(),
    ];
    for column in COLUMNS {
        statements.push(format!("UPDATE webhooks SET {column} = {column}"));
        statements.push(format!("UPDATE webhooks SET {column} = DEFAULT"));
    }
    for statement in &statements {
        let outcome = run(&app_session, caller.scope, statement).await;
        assert_eq!(outcome, refused, "{statement}");
    }
    for allowed in [
        "SELECT tenant_id, realm_id, webhook_id, place, host, kinds, audience, created_by, created_at
         FROM webhooks",
        "SELECT count(*) FROM webhooks",
        "DELETE FROM webhooks RETURNING host",
        &insert("", "", "RETURNING created_at"),
    ] {
        let outcome = run(&app_session, caller.scope, allowed).await;
        assert_eq!(outcome, Ok(1), "{allowed}");
    }

    for role in [MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE] {
        let session = connect(&database, role).await;
        for column in COLUMNS {
            if role == RELAY_ROLE && READ_BY_THE_RELAY.contains(&column) {
                let read = format!("SELECT {column} FROM webhooks");
                assert_eq!(run(&session, caller.scope, &read).await, Ok(1), "{read}");
            } else {
                let read = format!("SELECT {column} FROM webhooks");
                assert_eq!(run(&session, caller.scope, &read).await, refused, "{read}");
            }
            for statement in [
                format!("UPDATE webhooks SET {column} = {column}"),
                format!("UPDATE webhooks SET {column} = DEFAULT"),
                format!("INSERT INTO webhooks ({column}) VALUES (DEFAULT)"),
            ] {
                let outcome = run(&session, caller.scope, &statement).await;
                assert_eq!(outcome, refused, "{role}: {statement}");
            }
        }
        if role != RELAY_ROLE {
            for read in ["SELECT count(*) FROM webhooks", "SELECT FROM webhooks"] {
                let outcome = run(&session, caller.scope, read).await;
                assert_eq!(outcome, refused, "{role}: {read}");
            }
        }
        for statement in [
            "SELECT * FROM webhooks",
            "SELECT webhook_id FROM webhooks FOR KEY SHARE",
            "DELETE FROM webhooks",
            "TRUNCATE webhooks",
        ] {
            let outcome = run(&session, caller.scope, statement).await;
            assert_eq!(outcome, refused, "{role}: {statement}");
        }
    }
    assert_eq!(count_kept(&database, caller.scope).await, 1, "as it was");
}

/// The statement that writes a webhook in a realm, for a hand in the database.
fn plant(tenant: uuid::Uuid, realm: uuid::Uuid) -> String {
    format!(
        "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                               kinds, created_by)
         VALUES ('{tenant}', '{realm}', gen_random_uuid(), 1, 'h', '', '{{a.b}}', 'operator')"
    )
}

/// The two walls: a session in a realm reads, writes and removes the webhooks
/// of that realm alone, whatever the statement asks, and none without a scope.
#[tokio::test]
async fn a_statement_under_one_scope_reaches_no_webhook_of_another_realm_nor_of_another_tenant() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    // A realm of the same tenant as the first.
    let sibling = uuid::Uuid::from_u128(11);
    let tenant = acme.scope.tenant().as_uuid();
    connect(&database, MAINTENANCE_ROLE)
        .await
        .execute(
            "INSERT INTO realms (tenant_id, realm_id, name, enabled, created_at)
             VALUES ($1, $2, 'acme-two', true, now())",
            &[&tenant, &sibling],
        )
        .await
        .expect("a second realm of the tenant");
    open(&app, &acme).await.expect("a webhook");
    let theirs = open(&app, &globex).await.expect("a webhook of another");
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{sibling}', true);
             {};
             INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank)
                 SELECT tenant_id, realm_id, webhook_id, 0, 0 FROM webhooks;
             COMMIT",
            plant(tenant, sibling)
        ))
        .await
        .expect("a webhook of the second realm");

    for role in [APP_ROLE, OWNER] {
        let session = connect(&database, role).await;
        for statement in [
            "SELECT webhook_id FROM webhooks",
            "DELETE FROM webhooks",
            &format!(
                "DELETE FROM webhooks WHERE webhook_id = '{theirs}' OR realm_id = '{sibling}'
                 OR host = 'hooks.saffui.github.io'"
            ),
        ] {
            assert_eq!(
                run(&session, acme.scope, statement).await,
                Ok(1),
                "{role}: {statement}"
            );
        }
        let (other_tenant, other_realm) = (
            globex.scope.tenant().as_uuid(),
            globex.scope.realm().as_uuid(),
        );
        for (tenant, realm) in [
            (other_tenant, other_realm),
            (tenant, other_realm),
            (tenant, sibling),
            (other_tenant, acme.scope.realm().as_uuid()),
        ] {
            assert_eq!(
                run(&session, acme.scope, &plant(tenant, realm)).await,
                Err(Some(SqlState::INSUFFICIENT_PRIVILEGE)),
                "{role}: {tenant} {realm}"
            );
        }
        // Nor under two keys that are of no one realm.
        for (tenant, realm) in [(tenant, other_realm), (other_tenant, sibling)] {
            session
                .batch_execute(&format!(
                    "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                            set_config('saffui.realm', '{realm}', true)"
                ))
                .await
                .expect("a transaction of two keys");
            let reached = session
                .execute("SELECT webhook_id FROM webhooks", &[])
                .await
                .expect("a read");
            session.batch_execute("ROLLBACK").await.expect("a rollback");
            assert_eq!(reached, 0, "{role}: {tenant} {realm}");
        }
        let without = session
            .query("SELECT webhook_id FROM webhooks", &[])
            .await
            .expect("a read without a scope");
        assert!(without.is_empty(), "{role}");
        let removed = session
            .execute("DELETE FROM webhooks", &[])
            .await
            .expect("a removal without a scope");
        assert_eq!(removed, 0, "{role}");
    }
    // By the statements of the product too.
    for (caller, other) in [(&acme, theirs), (&globex, uuid::Uuid::nil())] {
        let refused = delete_webhook(&app, caller, other)
            .await
            .map_err(|failure| failure.code);
        assert_eq!(refused, Err(ErrorCode::WebhookNotFound));
    }
    for caller in [&acme, &globex] {
        assert_eq!(count_kept(&database, caller.scope).await, 1);
    }
}

/// Each column of a row as the owner would write it, but one: the rules bind
/// whoever writes, the owner included.
async fn write_row(
    owner: &Client,
    scope: RealmScope,
    column: &str,
    value: &str,
) -> Option<(SqlState, Option<String>)> {
    let values = COLUMNS.map(|named| {
        let usual = match named {
            "tenant_id" => "saffui_current_tenant()",
            "realm_id" => "saffui_current_realm()",
            "webhook_id" => "gen_random_uuid()",
            "place" => "1",
            "host" => "'hooks.saffui.github.io'",
            "sealed_target" => "'\\x00'",
            "kinds" => "'{person.created}'",
            "audience" => "'https://signals.example.test'",
            "created_by" => "'operator'",
            _ => "now()",
        };
        if named == column { value } else { usual }
    });
    open_scope(owner, scope).await;
    let written = owner
        .batch_execute(&format!(
            "INSERT INTO webhooks ({}) VALUES ({})",
            COLUMNS.join(", "),
            values.join(", ")
        ))
        .await;
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
    written.err().map(|refused| {
        let told = refused.as_db_error().expect("an error of the database");
        (told.code().clone(), told.constraint().map(str::to_owned))
    })
}

const KINDS_PAST_THEIR_BOUNDS: [&str; 11] = [
    "'{}'",
    "array_fill('a.b'::text, ARRAY[129])",
    // A list within a list, which a reader of texts does not decode.
    "'{{a.b},{c.d}}'",
    "'{{a.b}}'",
    "ARRAY[NULL::text]",
    "ARRAY['a.b', NULL]",
    "ARRAY['']",
    "ARRAY['a.b', '']",
    "ARRAY[repeat('k', 8193)]",
    "array_fill(repeat('k', 64), ARRAY[127]) || repeat('k', 65)",
    // Bytes, not characters.
    "ARRAY['k', repeat(chr(233), 4096)]",
];

#[tokio::test]
async fn no_row_is_larger_than_a_list_of_webhooks_takes() {
    let (_app, database, caller) = prepare().await;
    let owner = connect(&database, OWNER).await;

    for (column, value) in [
        ("place", "1"),
        ("place", "20"),
        ("host", "'h'"),
        ("host", "repeat('h', 270)"),
        ("host", "'hooks-1.saffui.github.io:8443'"),
        ("host", "'[2a00:1450::1]:65535'"),
        ("host", "'az09.:[]-'"),
        ("sealed_target", "''"),
        ("sealed_target", "decode(repeat('00', 4096), 'hex')"),
        ("kinds", "'{a}'"),
        ("kinds", "array_fill('a.b'::text, ARRAY[128])"),
        ("kinds", "ARRAY[repeat('k', 8192)]"),
        ("kinds", "ARRAY[repeat(chr(233), 4096)]"),
        ("kinds", "array_fill(repeat('k', 64), ARRAY[128])"),
        // A word, not what a list lacks.
        ("kinds", "ARRAY['NULL', ' ']"),
        ("audience", "'!'"),
        ("audience", "repeat('~', 512)"),
        ("created_by", "'c'"),
        ("created_by", "repeat('c', 64)"),
        ("created_by", "'Az0._-'"),
    ] {
        let written = write_row(&owner, caller.scope, column, value).await;
        assert_eq!(written, None, "{column} = {value}");
    }
    for (column, value, rule) in [
        ("place", "0", "webhooks_place_bounded"),
        ("place", "21", "webhooks_place_bounded"),
        ("place", "-1", "webhooks_place_bounded"),
        ("host", "''", "webhooks_host_bounded"),
        ("host", "repeat('h', 271)", "webhooks_host_bounded"),
        ("host", "'Hooks.saffui.github.io'", "webhooks_host_bounded"),
        ("host", "'hooks saffui'", "webhooks_host_bounded"),
        ("host", "E'h\\n'", "webhooks_host_bounded"),
        ("host", "E'\\nh'", "webhooks_host_bounded"),
        ("host", "E'h\\r\\nforged'", "webhooks_host_bounded"),
        ("host", "E'\\x1b[31m'", "webhooks_host_bounded"),
        ("host", "'h' || chr(233)", "webhooks_host_bounded"),
        ("host", "'h' || chr(8238)", "webhooks_host_bounded"),
        ("host", "'h_1'", "webhooks_host_bounded"),
        ("host", "'h/'", "webhooks_host_bounded"),
        ("host", "'ada@h'", "webhooks_host_bounded"),
        ("host", "'h%41'", "webhooks_host_bounded"),
        ("host", "E'h\\\\'", "webhooks_host_bounded"),
        (
            "sealed_target",
            "decode(repeat('00', 4097), 'hex')",
            "webhooks_target_bounded",
        ),
        ("audience", "''", "webhooks_audience_bounded"),
        ("audience", "repeat('a', 513)", "webhooks_audience_bounded"),
        ("audience", "'a b'", "webhooks_audience_bounded"),
        ("audience", "E'a\\n'", "webhooks_audience_bounded"),
        ("audience", "chr(233)", "webhooks_audience_bounded"),
        ("created_by", "''", "webhooks_created_by_a_client"),
        (
            "created_by",
            "repeat('c', 65)",
            "webhooks_created_by_a_client",
        ),
        ("created_by", "'a b'", "webhooks_created_by_a_client"),
        ("created_by", "E'a\\n'", "webhooks_created_by_a_client"),
        ("created_by", "chr(233)", "webhooks_created_by_a_client"),
    ] {
        let written = write_row(&owner, caller.scope, column, value).await;
        assert_eq!(
            written,
            Some((SqlState::CHECK_VIOLATION, Some(rule.to_owned()))),
            "{column} = {value}"
        );
    }
    for kinds in KINDS_PAST_THEIR_BOUNDS {
        let written = write_row(&owner, caller.scope, "kinds", kinds).await;
        let rule = "webhooks_kinds_bounded".to_owned();
        assert_eq!(
            written,
            Some((SqlState::CHECK_VIOLATION, Some(rule))),
            "{kinds}"
        );
    }
    // Nor is it of a realm that is not: row security lets whoever is scoped
    // to it write there.
    open_scope(&owner, caller.scope).await;
    let stray = owner
        .batch_execute(
            "SELECT set_config('saffui.realm', gen_random_uuid()::text, true);
             INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 1, 'h',
                     '', '{a.b}', 'operator')",
        )
        .await
        .expect_err("a row of no realm");
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
    assert_eq!(stray.code(), Some(&SqlState::FOREIGN_KEY_VIOLATION));
}

/// Nor its audience, which only a signal stream has.
#[tokio::test]
async fn nothing_of_a_webhook_is_left_out_but_its_instant() {
    let (_app, database, caller) = prepare().await;
    let owner = connect(&database, OWNER).await;

    for column in COLUMNS {
        if column == "audience" {
            let left_out = write_row(&owner, caller.scope, column, "DEFAULT").await;
            assert_eq!(left_out, None, "a webhook that is no stream");
            continue;
        }
        let by_row_security = column == "tenant_id" || column == "realm_id";
        let expected = if by_row_security {
            SqlState::INSUFFICIENT_PRIVILEGE
        } else {
            SqlState::NOT_NULL_VIOLATION
        };
        let lacking = write_row(&owner, caller.scope, column, "NULL").await;
        let refused = lacking.expect("a row that lacks a column").0;
        assert_eq!(refused, expected, "{column}");
        let left_out = write_row(&owner, caller.scope, column, "DEFAULT").await;
        let refused = left_out.map(|(state, _)| state);
        let expected = (column != "created_at").then_some(expected);
        assert_eq!(refused, expected, "{column}, left out");
    }
}

/// Under the name of each function and operator the rule of the kinds calls,
/// one that answers what lets a row in, whatever it is asked.
fn plant_what_agrees(schema: &str) -> String {
    let functions = [
        ("array_ndims(text[])", "integer", "1"),
        ("cardinality(text[])", "integer", "1"),
        ("array_position(text[], text)", "integer", "NULL::integer"),
        ("array_to_string(text[], text)", "text", "''a.b''"),
        ("octet_length(text)", "integer", "1"),
        ("agree(integer, integer)", "boolean", "true"),
    ]
    .map(|(function, kind, answer)| {
        format!(
            "CREATE FUNCTION {schema}.{function} RETURNS {kind} LANGUAGE sql IMMUTABLE
                 AS 'SELECT {answer}';"
        )
    });
    let operators = ["=", "<=", ">="].map(|operator| {
        format!(
            "CREATE OPERATOR {schema}.{operator} (LEFTARG = integer, RIGHTARG = integer,
                                                 FUNCTION = {schema}.agree);"
        )
    });
    functions.concat() + &operators.concat()
}

/// A rule is bound to what it calls when the table is made: what the role
/// that serves plants first on its path answers for none of it.
#[tokio::test]
async fn nothing_the_serving_role_plants_unbinds_the_kinds_of_a_webhook() {
    let (_app, database, caller) = prepare().await;
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(&format!(
            "CREATE SCHEMA planted; GRANT USAGE, CREATE ON SCHEMA planted TO {APP_ROLE}"
        ))
        .await
        .expect("a schema the serving role may write in");
    let session = connect(&database, APP_ROLE).await;
    session
        .batch_execute(&format!(
            "{} SET search_path = planted, pg_catalog, public",
            plant_what_agrees("planted")
        ))
        .await
        .expect("operators and functions planted first on the path");
    let write = async |kinds: &str| {
        let statement = format!(
            "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 1, 'h',
                     '', {kinds}, 'operator')"
        );
        run(&session, caller.scope, &statement).await
    };

    assert_eq!(write("ARRAY['a.b']").await, Ok(1));
    for kinds in KINDS_PAST_THEIR_BOUNDS {
        let written = write(kinds).await;
        assert_eq!(written, Err(Some(SqlState::CHECK_VIOLATION)), "{kinds}");
    }
    drop(session);
    owner
        .batch_execute("DROP SCHEMA planted CASCADE")
        .await
        .expect("the schema dropped");
}

/// A function for a list of texts is nearer to the call than the one of the
/// catalog for any list: one that stood there before the table is not called.
#[tokio::test]
async fn nothing_planted_before_the_table_is_called_by_the_rules_of_a_webhook() {
    let database = TestDatabase::create(&EMBEDDED[..find_migration()]).await;
    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute(&plant_what_agrees("public"))
        .await
        .expect("operators and functions where the migrations write");

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    let calls = list_calls_of_the_rules(&owner).await;
    assert!(calls.is_empty(), "{calls:?}");
}

#[tokio::test]
async fn a_place_holds_one_webhook_of_its_realm() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    open(&app, &acme).await.expect("a webhook");
    let owner = connect(&database, OWNER).await;

    let taken = write_row(&owner, acme.scope, "place", "1").await;

    let rule = "webhooks_place_taken".to_owned();
    assert_eq!(taken, Some((SqlState::UNIQUE_VIOLATION, Some(rule))));
    assert_eq!(write_row(&owner, acme.scope, "place", "2").await, None);
    assert_eq!(write_row(&owner, globex.scope, "place", "1").await, None);
}

#[tokio::test]
async fn a_webhook_is_given_the_lowest_place_that_is_free() {
    let (app, database, caller) = prepare().await;
    let mut webhooks = Vec::new();
    for _ in 0..20 {
        webhooks.push(open(&app, &caller).await.expect("a webhook"));
    }
    let given: Vec<(i16, uuid::Uuid)> = (1..).zip(webhooks.clone()).collect();
    assert_eq!(list_places(&database, caller.scope).await, given);

    for closed in [17, 4, 11] {
        delete_webhook(&app, &caller, webhooks[closed - 1])
            .await
            .expect("a webhook closed");
    }
    for place in [4, 11, 17] {
        let again = open(&app, &caller).await.expect("a webhook");
        let places = list_places(&database, caller.scope).await;
        assert!(places.contains(&(place, again)), "{place}: {places:?}");
    }

    assert_eq!(list_places(&database, caller.scope).await.len(), 20);
    assert_eq!(
        open(&app, &caller).await,
        Err(ErrorCode::WebhookLimitReached)
    );
}

/// Of two administrators who open a webhook at once where one place is left,
/// the second waits for the first at that place, then counts what it wrote.
#[tokio::test]
async fn of_two_webhooks_opened_at_once_where_one_place_is_left_one_is() {
    let (app, database, caller) = prepare().await;
    for _ in 0..19 {
        open(&app, &caller).await.expect("a webhook");
    }
    let write = || {
        let (app, caller) = (app.clone(), caller.clone());
        async move { open(&app, &caller).await }
    };

    // The chain held lets a row in, and no event.
    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_chain_heads IN SHARE MODE",
        write(),
        write(),
    )
    .await;

    assert!(waited, "the second waits for the place");
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(second, Err(ErrorCode::WebhookLimitReached));
    assert_eq!(count_kept(&database, caller.scope).await, 20);
}

/// Of two that aim at one place where another is left, the second tries
/// again and is given that other.
#[tokio::test]
async fn of_two_webhooks_opened_at_once_at_one_place_the_second_is_given_the_next() {
    let (app, database, caller) = prepare().await;
    open(&app, &caller).await.expect("a webhook");
    let write = || {
        let (app, caller) = (app.clone(), caller.clone());
        async move { open(&app, &caller).await }
    };

    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_chain_heads IN SHARE MODE",
        write(),
        write(),
    )
    .await;

    assert!(waited, "the second waits for the place");
    let (first, second) = (first.expect("a webhook"), second.expect("a webhook"));
    let places = list_places(&database, caller.scope).await;
    assert_eq!(places[1..], [(2, first), (3, second)], "{places:?}");
}

/// Of two that aim at one place, the second is given it once the first gives
/// it back: what an abandoned unit of work wrote was never there.
#[tokio::test]
async fn a_place_taken_and_given_back_is_given_to_the_one_that_waits_for_it() {
    let (app, database, caller) = prepare().await;
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, caller.scope).await;
    owner
        .batch_execute(
            "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                   kinds, created_by)
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 1, 'h',
                     '', '{a.b}', 'operator')",
        )
        .await
        .expect("a place taken, and not yet for good");
    let observer = connect(&database, APP_ROLE).await;
    let writing = {
        let (app, caller) = (app.clone(), caller.clone());
        tokio::spawn(async move { open(&app, &caller).await })
    };
    let waited = wait_for_waiter(&observer, ON_A_ROW, &writing).await;
    owner.batch_execute("ROLLBACK").await.expect("given back");

    let webhook = writing.await.expect("a task").expect("a webhook");

    assert!(waited, "it waits for the place");
    let places = list_places(&database, caller.scope).await;
    assert_eq!(places, [(1, webhook)]);
}

/// Whoever holds the table, an operator or a migration: what waits for it
/// holds nothing of the chain, where every token of the realm is written.
#[tokio::test]
async fn while_a_webhook_waits_to_be_written_the_chain_of_its_realm_goes_on() {
    let (app, database, caller) = prepare().await;
    let observer = connect(&database, APP_ROLE).await;
    let operator = connect(&database, OWNER).await;
    for held in ["SHARE", "ACCESS EXCLUSIVE"] {
        operator
            .batch_execute(&format!("BEGIN; LOCK TABLE webhooks IN {held} MODE"))
            .await
            .expect("the table held");
        let writing = {
            let (app, caller) = (app.clone(), caller.clone());
            tokio::spawn(async move { open(&app, &caller).await })
        };
        assert!(
            wait_for_waiter(&observer, ON_A_TABLE, &writing).await,
            "{held}: it waits for the table"
        );

        let mut work = app.storage.begin(caller.scope).await.expect("a unit");
        let told = serde_json::json!({});
        let written = tokio::time::timeout(
            Duration::from_secs(2),
            record_event(&app, work.as_mut(), EventKind::TokenIssued, told),
        )
        .await;
        assert!(matches!(written, Ok(Ok(()))), "{held}: {written:?}");
        work.commit().await.expect("an event of the realm");

        assert!(!writing.is_finished(), "{held}: it still waits");
        operator.batch_execute("ROLLBACK").await.expect("let go");
        let opened = writing.await.expect("a task");
        assert!(opened.is_ok(), "{held}: {opened:?}");
    }
}

/// What is refused reads the table, and goes nowhere near the chain.
#[tokio::test]
async fn a_webhook_past_the_last_is_refused_without_a_lock_of_the_chain() {
    let (app, database, caller) = prepare().await;
    for _ in 0..20 {
        open(&app, &caller).await.expect("a webhook");
    }
    let operator = connect(&database, OWNER).await;
    operator
        .batch_execute("BEGIN; LOCK TABLE audit_chain_heads, audit_events IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the chain held");

    let refused = tokio::time::timeout(Duration::from_secs(2), open(&app, &caller)).await;

    assert_eq!(refused, Ok(Err(ErrorCode::WebhookLimitReached)));
    operator.batch_execute("ROLLBACK").await.expect("let go");
}

/// Whatever the order two connections take them in, twenty of twenty-one
/// find a place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_twenty_one_webhooks_opened_at_once_over_two_connections_twenty_are() {
    let two_connections = PoolSettings {
        max_size: 2,
        wait_timeout: Duration::from_mins(1),
        ..PoolSettings::default()
    };
    let (app, database, caller) = prepare_over(two_connections).await;
    let opened: Vec<_> = (0..21)
        .map(|_| {
            let (app, caller) = (app.clone(), caller.clone());
            tokio::spawn(async move { open(&app, &caller).await })
        })
        .collect();

    let mut outcomes = Vec::new();
    for opening in opened {
        outcomes.push(opening.await.expect("an administrator"));
    }

    let refused: Vec<_> = outcomes.iter().filter_map(|made| made.err()).collect();
    assert_eq!(refused, [ErrorCode::WebhookLimitReached], "{outcomes:?}");
    assert_eq!(count_kept(&database, caller.scope).await, 20);
    // What was refused left nothing in the chain.
    let owner = connect(&database, OWNER).await;
    let written = run(
        &owner,
        caller.scope,
        "SELECT seq FROM audit_events WHERE kind = 'webhook.created'",
    )
    .await;
    assert_eq!(written, Ok(20));
}

#[tokio::test]
async fn of_two_who_close_one_webhook_at_once_one_does_and_the_chain_says_it_once() {
    let (app, database, caller) = prepare().await;
    let webhook = open(&app, &caller).await.expect("a webhook");
    let close = || {
        let (app, caller) = (app.clone(), caller.clone());
        async move {
            delete_webhook(&app, &caller, webhook)
                .await
                .map_err(|failure| failure.code)
        }
    };

    // A lock on the chain lets the head change, and no event in.
    let (waited, first, second) = race_two_writers(
        &database,
        "LOCK TABLE audit_events IN SHARE MODE",
        close(),
        close(),
    )
    .await;

    assert!(waited, "the second waits for the head");
    assert_eq!(first, Ok(()));
    assert_eq!(second, Err(ErrorCode::WebhookNotFound));
    let owner = connect(&database, OWNER).await;
    let written = run(
        &owner,
        caller.scope,
        "SELECT seq FROM audit_events WHERE kind = 'webhook.deleted'",
    )
    .await;
    assert_eq!(written, Ok(1));
}

/// As for one past the last: what is refused goes nowhere near the chain.
#[tokio::test]
async fn a_webhook_that_is_not_there_is_not_found_without_a_lock_of_the_chain() {
    let (app, database, caller) = prepare().await;
    let operator = connect(&database, OWNER).await;
    operator
        .batch_execute("BEGIN; LOCK TABLE audit_chain_heads, audit_events IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the chain held");

    let closing = delete_webhook(&app, &caller, uuid::Uuid::nil());
    let refused = tokio::time::timeout(Duration::from_secs(2), closing).await;

    assert_eq!(refused, Ok(Err(ErrorCode::WebhookNotFound.into())));
    operator.batch_execute("ROLLBACK").await.expect("let go");
}

#[tokio::test]
async fn the_instant_of_a_webhook_is_the_one_of_the_database() {
    let (app, database, caller) = prepare().await;
    support::assert_clock_away(&app, &database).await;

    let (webhook, _) = create_webhook(&app, &caller, URL, &["person.created".to_owned()])
        .await
        .expect("a webhook");

    let owner = connect(&database, OWNER).await;
    open_scope(&owner, caller.scope).await;
    let (created_at, lately): (time::OffsetDateTime, bool) = owner
        .query_one(
            "SELECT created_at, created_at BETWEEN now() - interval '1 minute' AND now()
             FROM webhooks",
            &[],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .expect("the webhook");
    assert_eq!(webhook.created_at, created_at);
    assert!(lately, "the clock of the node is another: {created_at}");
}

/// A hand in the database may write an instant Rust does not read: the list
/// of its realm fails, and the node goes on.
#[tokio::test]
async fn a_row_that_does_not_decode_fails_the_list_of_its_realm_and_no_other() {
    let (app, database, acme) = prepare().await;
    let globex = name_operator(&app, "globex").await;
    open(&app, &acme).await.expect("a webhook");
    open(&app, &globex).await.expect("a webhook");
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, acme.scope).await;
    owner
        .batch_execute("UPDATE webhooks SET created_at = 'infinity'; COMMIT")
        .await
        .expect("a hand in the database");
    let list = async |caller: &AdminCaller| {
        list_webhooks(&app, caller)
            .await
            .map(|webhooks| webhooks.len())
            .map_err(|failure| failure.code)
    };

    assert_eq!(list(&acme).await, Err(ErrorCode::Internal));
    assert_eq!(list(&globex).await, Ok(1));
    let mut work = app.storage.begin(acme.scope).await.expect("a unit of work");
    assert_eq!(work.list_webhooks().await, Err(StorageError::Failed));
    assert_eq!(work.count_webhooks().await, Ok(1));
}

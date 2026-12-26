//! The role of the relay may do what relaying takes, and nothing else: a
//! link under any other is refused before anything is claimed.

use pgcore::connect::{TlsMode, plan_connection};
use pgcore::pool::PoolSettings;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::ports::storage::StorageError;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use store::relay::PgRelay;
use store::retention::PgRetention;

use super::{OWNER, prepare};
use crate::support::{self, connect};

#[tokio::test]
async fn a_pass_under_a_role_that_is_not_the_one_of_the_relay_is_refused_and_sends_nothing() {
    let (app, database, _scope) = prepare(1).await;
    let mailer = RecordingMailer::default();

    // The role that serves finds nothing, and says so as a success. The two
    // others bypass row security, and may do something else.
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, OWNER] {
        let relay = support::open_relay(&database, role);
        assert_eq!(
            relay.verify_role().await,
            Err(StorageError::Failed),
            "{role}"
        );
        assert!(
            run_unhurried_pass(&app, &relay, Some(&mailer))
                .await
                .is_err(),
            "{role}"
        );
    }
    assert!(mailer.read_handed().is_empty());
    let relay = support::open_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
}

/// Each is a right the relay does not hold, and has no use for.
const BEYOND_RELAYING: &[(&str, &str)] = &[
    ("SELECT", "persons"),
    ("SELECT", "audit_events"),
    ("SELECT", "signing_keys"),
    ("SELECT", "email_challenges"),
    ("SELECT", "session_email_challenges"),
    ("SELECT (email)", "persons"),
    ("UPDATE (email_verified)", "persons"),
    ("INSERT", "outbox_messages"),
    ("UPDATE", "outbox_messages"),
    ("UPDATE (sealed_content)", "outbox_messages"),
    ("UPDATE (expires_at)", "outbox_messages"),
    ("SELECT (sealed_content)", "outbox_messages"),
    ("SELECT (claim_token)", "outbox_messages"),
    ("INSERT (attempts)", "outbox_messages"),
    ("INSERT", "realm_data_keys"),
    ("DELETE", "realm_data_keys"),
    ("SELECT (hash)", "audit_events"),
    ("SELECT (prev_hash)", "audit_events"),
    ("SELECT (event_id)", "audit_events"),
    ("INSERT", "audit_events"),
    ("SELECT", "audit_chain_heads"),
    ("SELECT (hash)", "audit_chain_heads"),
    ("UPDATE (seq)", "audit_chain_heads"),
    ("SELECT", "realms"),
    ("SELECT (created_at)", "realms"),
    ("UPDATE (enabled)", "realms"),
    ("SELECT", "webhooks"),
    ("SELECT (host)", "webhooks"),
    ("SELECT (created_by)", "webhooks"),
    ("UPDATE (kinds)", "webhooks"),
    ("UPDATE (audience)", "webhooks"),
    ("DELETE", "webhooks"),
    ("INSERT", "webhook_deliveries"),
    ("DELETE", "webhook_deliveries"),
    ("UPDATE", "webhook_deliveries"),
    ("UPDATE (webhook_id)", "webhook_deliveries"),
    ("SELECT (cursor)", "webhook_deliveries"),
    ("INSERT (cursor)", "webhook_deliveries"),
    ("CREATE", "SCHEMA public"),
    ("EXECUTE", "FUNCTION saffui_locate_realm(text)"),
    ("EXECUTE", "FUNCTION saffui_append_audit_event(bytea)"),
];

#[tokio::test]
async fn a_relay_role_with_any_right_beyond_relaying_is_refused() {
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let owner = connect(&database, OWNER).await;
    // Each bypasses row security as the relay does, and holds one thing more.
    for role in [
        "saffui_test_retention_reads_all",
        "saffui_test_retention_creates_roles",
        "saffui_test_retention_replicates",
        "saffui_test_retention_runs_programs",
        "saffui_test_retention_noinherit_owner",
        "saffui_test_retention_creates_databases",
    ] {
        owner
            .batch_execute(&support::write_relay_grants(role))
            .await
            .expect("the rights of the relay");
        let verified = support::open_relay(&database, role).verify_role().await;
        assert_eq!(verified, Err(StorageError::Failed), "{role}");
    }
    // The relay role itself, given one right more, then none.
    let relay = support::open_relay(&database, RELAY_ROLE);
    for (right, on) in BEYOND_RELAYING {
        owner
            .batch_execute(&format!("GRANT {right} ON {on} TO saffui_relay"))
            .await
            .expect("a right more");
        assert_eq!(
            relay.verify_role().await,
            Err(StorageError::Failed),
            "{right} on {on}"
        );
        owner
            .batch_execute(&format!("REVOKE {right} ON {on} FROM saffui_relay"))
            .await
            .expect("the right taken back");
        // Taking back the whole right takes the same one back of each column.
        owner
            .batch_execute(&support::write_relay_grants(RELAY_ROLE))
            .await
            .expect("the rights of the relay");
        assert_eq!(relay.verify_role().await, Ok(()), "{right} on {on}");
    }
    for (given, taken) in [
        // A right it may hand on.
        (
            "GRANT SELECT ON realm_data_keys TO saffui_relay WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR SELECT ON realm_data_keys FROM saffui_relay",
        ),
        (
            "GRANT UPDATE (attempts) ON outbox_messages TO saffui_relay WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR UPDATE (attempts) ON outbox_messages FROM saffui_relay",
        ),
        // A right given to everyone is held by the role too.
        (
            "GRANT SELECT ON persons TO PUBLIC",
            "REVOKE SELECT ON persons FROM PUBLIC",
        ),
        // And so is a function anyone may run, which runs as its owner.
        (
            "CREATE FUNCTION saffui_test_definer() RETURNS int LANGUAGE sql SECURITY DEFINER
                 AS 'SELECT 1'",
            "DROP FUNCTION saffui_test_definer()",
        ),
    ] {
        owner.batch_execute(given).await.expect("a right more");
        assert_eq!(
            relay.verify_role().await,
            Err(StorageError::Failed),
            "{given}"
        );
        owner.batch_execute(taken).await.expect("the right back");
        assert_eq!(relay.verify_role().await, Ok(()), "{taken}");
    }
}

#[tokio::test]
async fn a_relay_role_short_of_any_right_it_takes_is_refused() {
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let owner = connect(&database, OWNER).await;
    let bare = support::open_relay(&database, "saffui_test_retention_holds_nothing");
    assert_eq!(bare.verify_role().await, Err(StorageError::Failed));
    // It is given every right the relay takes, and row security binds it.
    owner
        .batch_execute(&support::write_relay_grants(
            "saffui_test_bound_by_row_security",
        ))
        .await
        .expect("the rights of the relay");
    let bound = support::open_relay(&database, "saffui_test_bound_by_row_security");
    assert_eq!(bound.verify_role().await, Err(StorageError::Failed));
    let relay = support::open_relay(&database, RELAY_ROLE);
    for (right, on) in [
        ("SELECT", "outbox_messages"),
        ("DELETE", "outbox_messages"),
        ("UPDATE (attempts)", "outbox_messages"),
        ("UPDATE (next_attempt_at)", "outbox_messages"),
        ("UPDATE (claimed_until)", "outbox_messages"),
        ("UPDATE (claim_token)", "outbox_messages"),
        ("SELECT", "realm_data_keys"),
        ("SELECT", "webhook_deliveries"),
        ("UPDATE (cursor)", "webhook_deliveries"),
        ("UPDATE (failures)", "webhook_deliveries"),
        ("UPDATE (due_at)", "webhook_deliveries"),
        ("UPDATE (claimed_until)", "webhook_deliveries"),
        ("UPDATE (claim_token)", "webhook_deliveries"),
        ("UPDATE (last_status)", "webhook_deliveries"),
        ("UPDATE (disabled_because)", "webhook_deliveries"),
        ("UPDATE (replay_after)", "webhook_deliveries"),
        ("UPDATE (stepped_at)", "webhook_deliveries"),
        ("UPDATE (replay_until)", "webhook_deliveries"),
        ("UPDATE (failing_rank)", "webhook_deliveries"),
        ("UPDATE (signals_taken)", "webhook_deliveries"),
        ("SELECT (rank)", "webhook_requests"),
        ("DELETE", "webhook_requests"),
        ("SELECT (tenant_id)", "webhooks"),
        ("SELECT (realm_id)", "webhooks"),
        ("SELECT (webhook_id)", "webhooks"),
        ("SELECT (sealed_target)", "webhooks"),
        ("SELECT (kinds)", "webhooks"),
        ("SELECT (tenant_id)", "audit_chain_heads"),
        ("SELECT (realm_id)", "audit_chain_heads"),
        ("SELECT (seq)", "audit_chain_heads"),
        ("SELECT (tenant_id)", "audit_events"),
        ("SELECT (realm_id)", "audit_events"),
        ("SELECT (seq)", "audit_events"),
        ("SELECT (kind)", "audit_events"),
        ("SELECT (envelope)", "audit_events"),
        ("SELECT (tenant_id)", "realms"),
        ("SELECT (realm_id)", "realms"),
        ("SELECT (name)", "realms"),
        ("SELECT (enabled)", "realms"),
    ] {
        owner
            .batch_execute(&format!("REVOKE {right} ON {on} FROM saffui_relay"))
            .await
            .expect("a right taken");
        assert_eq!(
            relay.verify_role().await,
            Err(StorageError::Failed),
            "{right} on {on}"
        );
        owner
            .batch_execute(&format!("GRANT {right} ON {on} TO saffui_relay"))
            .await
            .expect("the right given back");
        assert_eq!(relay.verify_role().await, Ok(()), "{right} on {on}");
    }
}

/// A schema named after the role comes first in the search path it would
/// have. A table there stands in for neither of those the relay names.
#[tokio::test]
async fn a_table_of_a_schema_named_after_the_role_stands_in_for_no_outbox() {
    let (app, database, _scope) = prepare(1).await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
    connect(&database, OWNER)
        .await
        .batch_execute(
            "CREATE SCHEMA saffui_relay;
             CREATE TABLE saffui_relay.outbox_messages (LIKE public.outbox_messages);
             CREATE TABLE saffui_relay.realm_data_keys (LIKE public.realm_data_keys);
             GRANT USAGE ON SCHEMA saffui_relay TO PUBLIC;",
        )
        .await
        .expect("a schema in the way");

    let report = run_unhurried_pass(&app, &relay, Some(&RecordingMailer::default())).await;

    assert_eq!(report.map(|report| report.sent), Ok(1));
}

/// A function of the same name, found first by the path the session was
/// opened with, answers nothing of what the check asks: it reads the catalog.
#[tokio::test]
async fn a_function_a_role_finds_before_the_catalog_answers_for_none_of_its_rights() {
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    connect(&database, OWNER)
        .await
        .batch_execute(
            "CREATE SCHEMA saffui_test_first;
             GRANT USAGE ON SCHEMA saffui_test_first TO PUBLIC;
             CREATE FUNCTION saffui_test_first.aclexplode(aclitem[])
                 RETURNS TABLE (grantor oid, grantee oid, privilege_type text, is_grantable boolean)
                 LANGUAGE sql AS $$ SELECT 0::oid, 0::oid, 'SELECT', false WHERE false $$;",
        )
        .await
        .expect("a function that hides every grant");
    let shadowed = format!(
        "{} options='-csearch_path=saffui_test_first,pg_catalog'",
        database.connection_string(RELAY_ROLE)
    );
    let plan = plan_connection(&shadowed, Some(TlsMode::Disable), None).expect("a plan");
    let relay = PgRelay::new(plan, std::time::Duration::from_secs(15));
    assert_eq!(relay.verify_role().await, Ok(()));

    // To everyone: the one way to give it that is read by that function alone.
    connect(&database, OWNER)
        .await
        .batch_execute("GRANT SELECT ON persons TO PUBLIC")
        .await
        .expect("a right more");

    assert_eq!(relay.verify_role().await, Err(StorageError::Failed));
}

/// Nor in what it runs: every statement of the relay finds its functions in
/// the catalog, whatever path the session was opened with.
#[tokio::test]
async fn a_function_a_role_finds_before_the_catalog_is_run_by_no_statement_of_the_relay() {
    let (app, database, _scope) = prepare(1).await;
    connect(&database, OWNER)
        .await
        .batch_execute(
            "CREATE SCHEMA saffui_test_first;
             GRANT USAGE ON SCHEMA saffui_test_first TO PUBLIC;
             CREATE FUNCTION saffui_test_first.now() RETURNS timestamptz
                 LANGUAGE sql AS $$ SELECT '2000-01-01'::timestamptz $$;",
        )
        .await
        .expect("a clock of another time");
    let shadowed = format!(
        "{} options='-csearch_path=saffui_test_first,pg_catalog'",
        database.connection_string(RELAY_ROLE)
    );
    let plan = plan_connection(&shadowed, Some(TlsMode::Disable), None).expect("a plan");
    let relay = PgRelay::new(plan, std::time::Duration::from_secs(15));

    let report = run_unhurried_pass(&app, &relay, Some(&RecordingMailer::default())).await;

    assert_eq!(report.map(|report| report.sent), Ok(1));
}

/// What the role of a pass holds beyond relations and functions that run as
/// their owner is read where the cluster keeps it: rights that are written on
/// anything else, and whatever it owns.
#[tokio::test]
async fn a_relay_role_granted_anything_that_is_not_a_table_it_is_named_is_refused() {
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    support::run_as_superuser(
        &database,
        "CREATE SCHEMA saffui_test_elsewhere;
         CREATE FOREIGN DATA WRAPPER saffui_test_wrapper;
         CREATE SERVER saffui_test_server FOREIGN DATA WRAPPER saffui_test_wrapper;
         SELECT lo_create(4242);
         CREATE SEQUENCE saffui_test_counter;",
    )
    .await;
    for (given, taken) in [
        (
            "GRANT EXECUTE ON FUNCTION pg_read_binary_file(text) TO",
            "REVOKE EXECUTE ON FUNCTION pg_read_binary_file(text) FROM",
        ),
        (
            "GRANT EXECUTE ON FUNCTION pg_ls_dir(text) TO",
            "REVOKE EXECUTE ON FUNCTION pg_ls_dir(text) FROM",
        ),
        (
            "GRANT SELECT ON pg_authid TO",
            "REVOKE SELECT ON pg_authid FROM",
        ),
        (
            "GRANT USAGE ON SCHEMA saffui_test_elsewhere TO",
            "REVOKE USAGE ON SCHEMA saffui_test_elsewhere FROM",
        ),
        (
            "GRANT USAGE ON FOREIGN SERVER saffui_test_server TO",
            "REVOKE USAGE ON FOREIGN SERVER saffui_test_server FROM",
        ),
        (
            "GRANT SELECT ON LARGE OBJECT 4242 TO",
            "REVOKE SELECT ON LARGE OBJECT 4242 FROM",
        ),
        (
            "GRANT USAGE ON SEQUENCE saffui_test_counter TO",
            "REVOKE USAGE ON SEQUENCE saffui_test_counter FROM",
        ),
        // What is created next would be granted to it.
        (
            "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO",
            "ALTER DEFAULT PRIVILEGES REVOKE SELECT ON TABLES FROM",
        ),
    ] {
        for role in [RELAY_ROLE, RETENTION_ROLE] {
            let grant = format!("{given} {role}");
            support::run_as_superuser(&database, &grant).await;
            let verified = match role {
                RELAY_ROLE => relay.verify_role().await,
                _ => retention.verify_role().await,
            };
            assert_eq!(verified, Err(StorageError::Failed), "{grant}");
            support::run_as_superuser(&database, &format!("{taken} {role}")).await;
        }
        assert_eq!(relay.verify_role().await, Ok(()), "{taken}");
        assert_eq!(retention.verify_role().await, Ok(()), "{taken}");
    }
    // Connecting to the database and reaching the schema are what it takes.
    for role in [RELAY_ROLE, RETENTION_ROLE] {
        let already = format!(
            "GRANT CONNECT ON DATABASE {} TO {role}; GRANT USAGE ON SCHEMA public TO {role};",
            database.name()
        );
        support::run_as_superuser(&database, &already).await;
    }
    assert_eq!(relay.verify_role().await, Ok(()));
    assert_eq!(retention.verify_role().await, Ok(()));
}

/// An owner lifts row security, and gives itself back what is taken from it:
/// the rights it is left with say nothing. Neither role of a work is made to
/// own anything here, for every database of the cluster would see it.
#[tokio::test]
async fn a_role_that_owns_anything_in_any_database_works_across_no_tenants() {
    const ROLE: &str = "saffui_test_owns_something";
    let rights = support::write_relay_grants(ROLE);
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (_elsewhere, other) = support::wire_on_postgres(PoolSettings::default()).await;
    let superuser = async |statements: String| {
        support::run_as_superuser(&database, &statements).await;
    };
    superuser(format!(
        "CREATE FUNCTION saffui_test_function() RETURNS int LANGUAGE sql AS 'SELECT 1';
         CREATE SCHEMA saffui_test_owned;
         CREATE TYPE saffui_test_type AS ENUM ('a');
         {rights}"
    ))
    .await;
    // A parameter is of the cluster, not of a database: were the test ever
    // cut short, it would stay granted.
    superuser(format!("REVOKE SET ON PARAMETER log_statement FROM {ROLE}")).await;
    let relay = support::open_relay(&database, ROLE);
    assert_eq!(relay.verify_role().await, Ok(()), "it owns nothing yet");
    let refuse_relaying = async |what: &str| {
        let verified = relay.verify_role().await;
        assert_eq!(verified, Err(StorageError::Failed), "{what}");
    };

    // Its rights cut down to those of the relay, the owner passes for it.
    superuser(format!(
        "ALTER TABLE outbox_messages OWNER TO {ROLE};
         REVOKE ALL ON outbox_messages FROM {ROLE};
         {rights}"
    ))
    .await;
    refuse_relaying("a table").await;
    superuser(format!(
        "ALTER TABLE outbox_messages OWNER TO saffui_owner; {rights}"
    ))
    .await;
    assert_eq!(
        relay.verify_role().await,
        Ok(()),
        "it owns nothing any more"
    );
    for what in [
        "FUNCTION saffui_test_function()",
        "SCHEMA saffui_test_owned",
        "TYPE saffui_test_type",
    ] {
        superuser(format!("ALTER {what} OWNER TO {ROLE}")).await;
        refuse_relaying(what).await;
        superuser(format!("ALTER {what} OWNER TO saffui_owner")).await;
        assert_eq!(relay.verify_role().await, Ok(()), "{what}");
    }

    // What is granted on what the cluster shares is of every database.
    superuser(format!("GRANT SET ON PARAMETER log_statement TO {ROLE}")).await;
    let verified = relay.verify_role().await;
    superuser(format!("REVOKE SET ON PARAMETER log_statement FROM {ROLE}")).await;
    assert_eq!(verified, Err(StorageError::Failed), "a parameter");
    assert_eq!(relay.verify_role().await, Ok(()), "none any more");

    // In another database, where it would be as free.
    let elsewhere = format!(
        "CREATE TABLE saffui_test_table (a int);
         ALTER TABLE saffui_test_table OWNER TO {ROLE};"
    );
    support::run_as_superuser(&other, &elsewhere).await;
    refuse_relaying("a table of another database").await;

    // Nor does retention purge under such a role.
    superuser(format!(
        "REVOKE ALL ON outbox_messages, realm_data_keys, webhook_deliveries, webhook_requests,
             webhooks, audit_chain_heads, audit_events, realms, backchannel_deferred FROM {ROLE};
         {}",
        support::write_retention_grants(ROLE)
    ))
    .await;
    let retention = PgRetention::new(database.plan(ROLE));
    assert_eq!(retention.verify_role().await, Err(StorageError::Failed));
    support::run_as_superuser(&other, "DROP TABLE saffui_test_table").await;
    assert_eq!(retention.verify_role().await, Ok(()));
}

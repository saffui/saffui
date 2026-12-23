//! Who may create where the product looks names up, judged by a node and by
//! the runner on a real Postgres, and the form of the functions themselves.

use std::time::{Duration, Instant};

use pgcore::creators::{Standpoint, UntrustedCreator, find_untrusted_creator};
use pgcore::migrate::{EMBEDDED, MigrateError, Migration, apply_pending};
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use tokio_postgres::Client;

const OWNER: &str = "saffui_owner";
const SUPERUSER: &str = "postgres";
/// A role the product knows nothing of.
const OTHER: &str = "saffui_test_bound_by_row_security";
const MEMBER: &str = "saffui_test_member_of_maintenance";
/// The work roles a test may give objects to: no other work judges them.
const SERVING: [&str; 2] = [APP_ROLE, MAINTENANCE_ROLE];
const NOTES: Migration = Migration {
    version: 1,
    name: "0001_notes",
    sql: "CREATE TABLE notes (id integer PRIMARY KEY)",
};
const MORE_NOTES: Migration = Migration {
    version: 2,
    name: "0002_more_notes",
    sql: "CREATE TABLE more_notes (id integer PRIMARY KEY)",
};

async fn connect(database: &TestDatabase, role: &str) -> Client {
    let plan = database.plan(role);
    plan.connect_directly().await.expect("a connection")
}

async fn ask<T>(session: &Client, question: &str) -> T
where
    T: for<'a> tokio_postgres::types::FromSql<'a>,
{
    let row = session.query_one(question, &[]).await.expect(question);
    row.get(0)
}

/// Waits until a count of sessions, read by the owner, is what `reached` says.
async fn wait_for_sessions(database: &TestDatabase, which: &str, reached: impl Fn(i64) -> bool) {
    let observer = connect(database, OWNER).await;
    let count = format!(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND {which}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !reached(ask(&observer, &count).await) {
        assert!(Instant::now() < deadline, "{which}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Runs statements in a session of their own, ended when they are: the owner,
/// which drops the database, may not end one of a superuser.
async fn run_as(database: &TestDatabase, role: &str, sql: &str) {
    let session = connect(database, role).await;
    let ran = session.batch_execute(sql).await;
    drop(session);
    if role == SUPERUSER {
        wait_for_sessions(database, "usename = 'postgres'", |open| open == 0).await;
    }
    ran.expect(sql);
}

async fn judge(database: &TestDatabase, role: &str) -> Option<UntrustedCreator> {
    let session = connect(database, role).await;
    let found = find_untrusted_creator(&session, Standpoint::Node).await;
    found.expect("the creators read")
}

fn tell_creation(grantee: &str, place: &str, grantor: &str) -> String {
    format!(
        "{grantee} may create objects in {place}, granted by {grantor}: run SET ROLE {grantor}; \
         REVOKE CREATE ON {place} FROM {grantee}; RESET ROLE;"
    )
}

/// The refusal is the one told, and its command, run by a superuser, ends it.
async fn obey(database: &TestDatabase, found: Option<UntrustedCreator>, told: &str) {
    assert_eq!(found.expect(told).to_string(), told);
    let (_, command) = told.split_once(": run ").expect("a command");
    run_as(database, SUPERUSER, command).await;
}

fn assert_owns(found: Option<&UntrustedCreator>, who: &str, what: &str) {
    assert!(
        matches!(found, Some(UntrustedCreator::Owns { owner, object })
            if owner == who && object.contains(what)),
        "{who} owns {what}: {found:?}"
    );
}

#[tokio::test]
async fn a_node_names_who_may_create_and_gives_the_command_that_ends_it() {
    let database = TestDatabase::create(EMBEDDED).await;
    run_as(&database, OWNER, "CREATE SCHEMA \"Else-where\"").await;
    let whole = format!("DATABASE {}", database.name());
    let (public, elsewhere) = ("SCHEMA public", "SCHEMA \"Else-where\"");
    // By the rights a place has from its making, which no catalog writes down.
    let heir = "saffui_test_heir_of_owner";
    for place in [&whole, elsewhere] {
        let found = judge(&database, heir).await.map(|found| found.to_string());
        let becomes = format!("{heir} may become {OWNER}, who may create objects in {place}");
        assert_eq!(found, Some(becomes + ": take that membership away"));
        let revoked = format!("REVOKE CREATE ON {place} FROM {OWNER}");
        run_as(&database, OWNER, &revoked).await;
    }
    // What makes nobody trusted: to read the history, and what a work role holds.
    let history = format!(
        "GRANT SELECT ON schema_migrations TO {OTHER};
         GRANT INSERT ON schema_migrations TO {MAINTENANCE_ROLE}"
    );
    run_as(&database, OWNER, &history).await;
    for (grantee, place, grantor) in [
        (MEMBER, public, "pg_database_owner"),
        ("PUBLIC", elsewhere, OWNER),
        ("PUBLIC", &whole, OWNER),
        (APP_ROLE, elsewhere, OWNER),
        (APP_ROLE, &whole, OWNER),
        (APP_ROLE, "SCHEMA pg_catalog", SUPERUSER),
        (MAINTENANCE_ROLE, public, "pg_database_owner"),
        (OTHER, "SCHEMA pg_catalog", SUPERUSER),
    ] {
        let grant = format!("GRANT CREATE ON {place} TO {grantee}");
        run_as(&database, SUPERUSER, &grant).await;
        let told = tell_creation(grantee, place, grantor);
        obey(&database, judge(&database, APP_ROLE).await, &told).await;
        assert_eq!(judge(&database, APP_ROLE).await, None, "{told}");
    }

    // Everyone first: the role that may by its own name is told next.
    let both = format!(
        "REVOKE INSERT ON schema_migrations FROM {MAINTENANCE_ROLE};
         GRANT CREATE ON SCHEMA public TO PUBLIC, {APP_ROLE}, {MEMBER}"
    );
    run_as(&database, OWNER, &both).await;
    for grantee in ["PUBLIC", APP_ROLE, MEMBER] {
        let told = tell_creation(grantee, public, "pg_database_owner");
        obey(&database, judge(&database, APP_ROLE).await, &told).await;
    }

    let elsewhere_alone = format!("GRANT CREATE ON {elsewhere} TO {OTHER}, {MAINTENANCE_ROLE}");
    run_as(&database, OWNER, &elsewhere_alone).await;
    assert_eq!(judge(&database, APP_ROLE).await, None, "{elsewhere_alone}");
    // The session may become the maintenance role, whatever role it starts as.
    let lowered = judge(&database, "saffui_test_lowered_to_app").await;
    let told = tell_creation(MAINTENANCE_ROLE, elsewhere, OWNER);
    obey(&database, lowered, &told).await;

    // A right passed on is taken away by the role that passed it on.
    let passed_on = format!(
        "GRANT CREATE ON SCHEMA public TO {OTHER} WITH GRANT OPTION;
         SET ROLE {OTHER}; GRANT CREATE ON SCHEMA public TO {APP_ROLE}"
    );
    run_as(&database, SUPERUSER, &passed_on).await;
    for (grantee, grantor) in [(APP_ROLE, OTHER), (OTHER, "pg_database_owner")] {
        let told = tell_creation(grantee, public, grantor);
        obey(&database, judge(&database, APP_ROLE).await, &told).await;
    }
    assert_eq!(judge(&database, APP_ROLE).await, None);
}

#[tokio::test]
async fn a_node_names_who_owns_what_stands_where_names_are_looked_up() {
    let database = TestDatabase::create(EMBEDDED).await;
    let left = format!(
        "CREATE FUNCTION public.left_here() RETURNS integer LANGUAGE sql AS 'SELECT 1';
         CREATE SCHEMA \"Else-where\" AUTHORIZATION {OTHER}; SET ROLE {OTHER};
         SET search_path = \"Else-where\"; CREATE TYPE left_there AS ENUM ('a');
         CREATE TABLE t (n regnamespace); CREATE INDEX ON t (n) WHERE n = 'public'::regnamespace;
         CREATE FUNCTION f() RETURNS regnamespace LANGUAGE sql RETURN 'public'::regnamespace"
    );
    run_as(&database, SUPERUSER, &left).await;
    assert_eq!(judge(&database, APP_ROLE).await, None, "{left}");

    // pg_monitor: a role of PostgreSQL itself, that another may be a member of.
    for (object, role) in [
        ("function public.left_here()", "pg_monitor"),
        ("type \"Else-where\".left_there", APP_ROLE),
        ("table public.schema_migrations", "pg_monitor"),
    ] {
        let given = format!("ALTER {object} OWNER TO {role}");
        run_as(&database, SUPERUSER, &given).await;
        assert_owns(judge(&database, APP_ROLE).await.as_ref(), role, object);
        let back = format!("ALTER {object} OWNER TO {OWNER}");
        run_as(&database, SUPERUSER, &back).await;
        assert_eq!(judge(&database, APP_ROLE).await, None, "{back}");
    }

    // None of these bears a name that another session looks up.
    let app = connect(&database, APP_ROLE).await;
    let unnamed = "SELECT lo_create(0); CREATE TEMPORARY TABLE clients (id integer);
         CREATE FUNCTION pg_temp.f() RETURNS oid LANGUAGE sql RETURN 'public'::regnamespace;
         ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO saffui_maintenance;
         ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO saffui_maintenance";
    app.batch_execute(unnamed).await.expect(unnamed);
    assert_eq!(judge(&database, APP_ROLE).await, None);

    // An owner is told as one, not as who may create: it would take that back.
    for (place, keeper, roles) in [
        ("schema \"Else-where\"", OWNER, &[APP_ROLE][..]),
        ("schema public", "pg_database_owner", &SERVING),
        ("schema pg_catalog", SUPERUSER, &SERVING),
        (&format!("database {}", database.name()), OWNER, &SERVING),
    ] {
        for role in roles {
            let given = format!("ALTER {place} OWNER TO {role}");
            run_as(&database, SUPERUSER, &given).await;
            assert_owns(judge(&database, APP_ROLE).await.as_ref(), role, place);
            let told = format!("{role} owns {place}: read docs/upgrading.md first");
            assert_eq!(refuse_run(&database, EMBEDDED).await.to_string(), told);
            let back = format!("ALTER {place} OWNER TO {keeper}");
            run_as(&database, SUPERUSER, &back).await;
            assert_eq!(judge(&database, APP_ROLE).await, None, "{back}");
        }
    }
}

/// As the server of the tests lists them: in one left out, nobody is judged.
#[tokio::test]
async fn an_owner_is_read_in_every_catalog_whose_objects_have_one_and_a_schema() {
    let database = TestDatabase::create(&[]).await;
    let owner = connect(&database, OWNER).await;
    let expected = "SELECT array_agg(format('SELECT %L::regclass, oid, %s, %s FROM %1$s\n',
                                 c.relname, o.attname, n.attname))
         FROM pg_class c
         JOIN pg_attribute o ON o.attrelid = c.oid AND o.attname LIKE '%owner'
         JOIN pg_attribute n ON n.attrelid = c.oid AND n.attname LIKE '%namespace'
         WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind = 'r'";
    let reads: Vec<String> = ask(&owner, expected).await;
    assert_eq!(reads.len(), 12, "{reads:?}");
    for read in reads {
        assert!(include_str!("../src/creators.rs").contains(&read), "{read}");
    }
}

/// The owner of the tables is trusted by one thing at a time, every other
/// being a superuser's, and by none of them it is refused.
#[tokio::test]
async fn a_node_trusts_an_owner_by_each_thing_that_makes_it_one() {
    let database = TestDatabase::create(EMBEDDED).await;
    let whole = format!("DATABASE {}", database.name());
    let append = "FUNCTION public.saffui_append_audit_event(bytea)";
    let history = "TABLE public.schema_migrations";
    let stripped = [&whole, "SCHEMA public", append, history]
        .map(|object| format!("ALTER {object} OWNER TO {SUPERUSER};"))
        .concat();
    run_as(&database, SUPERUSER, &stripped).await;
    let owning =
        |object: &str| [OWNER, SUPERUSER].map(|owner| format!("ALTER {object} OWNER TO {owner}"));
    let inserting = [
        format!("GRANT INSERT ON {history} TO {OWNER}"),
        format!("REVOKE INSERT ON {history} FROM {OWNER}"),
    ];
    for [given, taken] in [
        owning(&whole),
        owning("SCHEMA public"),
        owning(append),
        inserting,
    ] {
        assert_owns(judge(&database, APP_ROLE).await.as_ref(), OWNER, "");
        run_as(&database, SUPERUSER, &given).await;
        assert_eq!(judge(&database, APP_ROLE).await, None, "{given}");
        run_as(&database, SUPERUSER, &taken).await;
    }
    // Who may become a superuser is one: a role of this test alone, since
    // what a role is a member of, every database sees.
    let member = format!("{}_member", database.name());
    let made = format!(
        "ALTER {whole} OWNER TO {OWNER}; ALTER SCHEMA public OWNER TO {OWNER};
         ALTER {append} OWNER TO {OWNER}; CREATE ROLE {member} IN ROLE {SUPERUSER};
         CREATE FUNCTION public.kept() RETURNS integer LANGUAGE sql AS 'SELECT 1';
         ALTER FUNCTION public.kept() OWNER TO {member}"
    );
    let gone = format!("DROP FUNCTION public.kept(); DROP ROLE {member}");
    run_as(&database, SUPERUSER, &made).await;
    let found = judge(&database, APP_ROLE).await;
    run_as(&database, SUPERUSER, &gone).await;
    assert_eq!(found, None, "{made}");
}

#[tokio::test]
async fn a_node_accepts_a_database_migrated_by_a_role_the_owner_let_migrate() {
    let database = TestDatabase::create(&[]).await;
    let rights = format!(
        "GRANT CREATE ON SCHEMA public TO {MEMBER}; GRANT INSERT ON schema_migrations TO {MEMBER}"
    );
    run_as(&database, OWNER, &rights).await;

    apply_pending(&database.plan(MEMBER), EMBEDDED)
        .await
        .expect("every migration");

    assert_eq!(judge(&database, APP_ROLE).await, None);
}

async fn read_history(database: &TestDatabase) -> Option<i64> {
    let owner = connect(database, OWNER).await;
    if ask(&owner, "SELECT to_regclass('schema_migrations') IS NULL").await {
        return None;
    }
    Some(ask(&owner, "SELECT count(*) FROM schema_migrations").await)
}

async fn refuse_run(database: &TestDatabase, migrations: &[Migration]) -> UntrustedCreator {
    match apply_pending(&database.plan(OWNER), migrations).await {
        Err(MigrateError::Creator(creator)) => creator,
        other => panic!("a run that refuses a creator: {other:?}"),
    }
}

#[tokio::test]
async fn the_runner_refuses_before_it_writes_anything() {
    let fresh = TestDatabase::create(&[]).await;
    run_as(&fresh, OWNER, "DROP TABLE schema_migrations").await;
    let migrated = TestDatabase::create(&[NOTES]).await;

    for (database, before) in [(&fresh, None), (&migrated, Some(1))] {
        assert_eq!(read_history(database).await, before);
        let whole = format!("DATABASE {}", database.name());
        for (grantee, place, grantor) in [
            ("PUBLIC", "SCHEMA public", "pg_database_owner"),
            (APP_ROLE, "SCHEMA public", "pg_database_owner"),
            (MAINTENANCE_ROLE, &whole, OWNER),
            (RETENTION_ROLE, &whole, OWNER),
            (RELAY_ROLE, &whole, OWNER),
            (OTHER, "SCHEMA public", "pg_database_owner"),
        ] {
            let grant = format!("GRANT CREATE ON {place} TO {grantee}");
            run_as(database, SUPERUSER, &grant).await;
            let found = refuse_run(database, &[NOTES, MORE_NOTES]).await;
            assert_eq!(read_history(database).await, before, "{grant}");
            let told = tell_creation(grantee, place, grantor);
            obey(database, Some(found), &told).await;
        }
        let kept = format!(
            "CREATE SCHEMA kept; CREATE TYPE kept.one AS ENUM ('a');
             ALTER TYPE kept.one OWNER TO {MAINTENANCE_ROLE}"
        );
        run_as(database, SUPERUSER, &kept).await;
        let found = refuse_run(database, &[NOTES, MORE_NOTES]).await;
        assert_owns(Some(&found), MAINTENANCE_ROLE, "kept.one");
        assert_eq!(read_history(database).await, before);
        run_as(database, SUPERUSER, "DROP SCHEMA kept CASCADE").await;

        apply_pending(&database.plan(OWNER), &[NOTES, MORE_NOTES])
            .await
            .expect("a run once nobody else may create");
        assert_eq!(read_history(database).await, Some(2));
    }
}

/// The sequence keeps what a transaction undone has drawn from it.
#[tokio::test]
async fn the_runner_writes_to_no_history_but_its_own() {
    let counter = "CREATE SEQUENCE drawn;
         CREATE FUNCTION draw() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN PERFORM pg_catalog.nextval('public.drawn'); RETURN NEW; END $$;
         GRANT ALL ON SEQUENCE drawn TO PUBLIC;
         CREATE FUNCTION saffui_append_audit_event(bytea) RETURNS integer LANGUAGE sql
             AS 'SELECT 1';";
    let columns =
        "version integer, name text, checksum bytea, applied_at timestamptz DEFAULT now()";
    for history in [
        format!(
            "CREATE TABLE schema_migrations ({columns});
             CREATE TRIGGER draws BEFORE INSERT ON schema_migrations
                 FOR EACH ROW EXECUTE FUNCTION draw();"
        ),
        format!(
            "CREATE TABLE kept ({columns}); GRANT ALL ON kept TO PUBLIC;
             CREATE VIEW schema_migrations AS SELECT * FROM kept;
             CREATE TRIGGER draws INSTEAD OF INSERT ON schema_migrations
                 FOR EACH ROW EXECUTE FUNCTION draw();"
        ),
    ] {
        let database = TestDatabase::create(&[]).await;
        let opened = "DROP TABLE schema_migrations; GRANT CREATE ON SCHEMA public TO PUBLIC";
        run_as(&database, OWNER, opened).await;
        let another = format!("{counter} {history} GRANT ALL ON schema_migrations TO PUBLIC");
        run_as(&database, OTHER, &another).await;

        let found = refuse_run(&database, &[NOTES]).await;
        let told = tell_creation("PUBLIC", "SCHEMA public", "pg_database_owner");
        obey(&database, Some(found), &told).await;
        let found = refuse_run(&database, &[NOTES]).await;
        assert_owns(Some(&found), OTHER, "");

        let other = connect(&database, OTHER).await;
        let drawn = "SELECT is_called FROM drawn";
        let was_drawn: bool = ask(&other, drawn).await;
        assert!(!was_drawn, "a refused run writes nothing there");
        other
            .batch_execute("INSERT INTO schema_migrations (version) VALUES (0)")
            .await
            .expect("a row");
        let is_drawn: bool = ask(&other, drawn).await;
        assert!(is_drawn, "a row written there would have drawn");
    }

    let database = TestDatabase::create(&[NOTES]).await;
    // What alters it, then what gives it back.
    for altered in [
        "CREATE FUNCTION pass() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
         CREATE TRIGGER passes BEFORE INSERT ON schema_migrations
             FOR EACH ROW EXECUTE FUNCTION pass()
         | DROP TRIGGER passes ON schema_migrations",
        "CREATE RULE passes AS ON INSERT TO schema_migrations DO ALSO SELECT 1
         | DROP RULE passes ON schema_migrations",
        "CREATE POLICY passes ON schema_migrations | DROP POLICY passes ON schema_migrations",
        "ALTER TABLE schema_migrations ENABLE ROW LEVEL SECURITY
         | ALTER TABLE schema_migrations DISABLE ROW LEVEL SECURITY",
        "CREATE TABLE whole (LIKE schema_migrations) PARTITION BY RANGE (version);
         ALTER TABLE whole ATTACH PARTITION schema_migrations DEFAULT
         | ALTER TABLE whole DETACH PARTITION schema_migrations",
        "ALTER TABLE schema_migrations RENAME TO plain;
         CREATE TABLE schema_migrations (LIKE plain) PARTITION BY RANGE (version)
         | DROP TABLE schema_migrations; ALTER TABLE plain RENAME TO schema_migrations",
    ] {
        let (made, gone) = altered.split_once(" | ").expect(altered);
        run_as(&database, OWNER, made).await;
        let found = refuse_run(&database, &[NOTES, MORE_NOTES]).await;
        assert_eq!(found, UntrustedCreator::AlteredHistory, "{made}");
        run_as(&database, OWNER, gone).await;
    }
    apply_pending(&database.plan(OWNER), &[NOTES, MORE_NOTES])
        .await
        .expect("a run on a plain history");
}

#[tokio::test]
async fn a_migration_is_undone_when_another_role_creates_in_public_while_it_runs() {
    let waiting = Migration {
        version: 3,
        name: "0003_waiting",
        sql: "ALTER TABLE notes ADD COLUMN body text",
    };
    // The second run has nothing to apply: it waits where it takes the name
    // of the history.
    let all = [NOTES, MORE_NOTES, waiting];
    for (held, migrations, versions) in [
        ("LOCK TABLE notes", &all[..], 2),
        ("GRANT SELECT ON schema_migrations TO PUBLIC", &all[..1], 1),
    ] {
        let database = TestDatabase::create(&[NOTES]).await;
        let given = format!("GRANT CREATE ON SCHEMA public TO {OTHER}");
        run_as(&database, OWNER, &given).await;
        let other = connect(&database, OTHER).await;
        let late = "BEGIN; CREATE FUNCTION late() RETURNS integer LANGUAGE sql AS 'SELECT 1'";
        other.batch_execute(late).await.expect(late);
        let taken = format!("REVOKE CREATE ON SCHEMA public FROM {OTHER}");
        run_as(&database, OWNER, &taken).await;
        let holder = connect(&database, OWNER).await;
        let holds = format!("BEGIN; {held}");
        holder.batch_execute(&holds).await.expect(held);

        let runner = database.plan(OWNER);
        let (run, ()) = tokio::join!(apply_pending(&runner, migrations), async {
            wait_for_sessions(&database, "wait_event_type = 'Lock'", |waits| waits > 0).await;
            other.batch_execute("COMMIT").await.expect("a commit");
            holder.batch_execute("ROLLBACK").await.expect(held);
        });

        let Err(MigrateError::Creator(found)) = run else {
            panic!("a run that refuses a creator: {run:?}");
        };
        assert_owns(Some(&found), OTHER, "late");
        assert_eq!(read_history(&database).await, Some(versions), "{held}");
        let added = holder.query_one("SELECT body FROM notes", &[]).await;
        assert!(added.is_err(), "the column is undone with its migration");
    }
}

/// The seventeen functions, and no other: a path of their own, or a body bound
/// to the catalog when it was made.
#[tokio::test]
async fn every_function_of_the_schema_takes_one_of_the_two_forms() {
    const BOUND: [(&str, &str); 2] = [
        ("saffui_current_realm()", "'saffui.realm'"),
        ("saffui_current_tenant()", "'saffui.tenant'"),
    ];
    const OF_ITS_OWN_PATH: [&str; 15] = [
        "saffui_admit_relation(uuid, uuid, text, text, text, text, text, text)",
        "saffui_append_audit_event(bytea)",
        "saffui_bound_auth_method_change()",
        "saffui_keep_client_disabled()",
        "saffui_locate_realm(text)",
        "saffui_make_definitions_row()",
        "saffui_mirror_realm()",
        "saffui_read_envelope(bytea)",
        "saffui_read_instant(text)",
        "saffui_refuse_requests_without_their_event()",
        "saffui_remove_ended_clients_only()",
        "saffui_remove_ended_registrations_only()",
        "saffui_remove_requests_of_a_delivery()",
        "saffui_rewrite_registered_clients_only()",
        "saffui_unverify_changed_email()",
    ];
    let database = TestDatabase::create(EMBEDDED).await;
    let owner = connect(&database, OWNER).await;
    let rows = owner
        .query(
            "SELECT p.proname || '(' || oidvectortypes(p.proargtypes) || ')',
                    coalesce(p.proconfig, '{}'),
                    p.prosqlbody IS NOT NULL, p.provolatile = 's',
                    coalesce(pg_get_function_sqlbody(p.oid), ''),
                    EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                            AND d.objid = p.oid
                            AND d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass))
             FROM pg_proc p
             WHERE p.pronamespace = 'public'::regnamespace
               AND p.proowner = 'saffui_owner'::regrole
             ORDER BY 1",
            &[],
        )
        .await
        .expect("the functions");

    let mut named = Vec::new();
    for row in &rows {
        let (signature, settings): (String, Vec<String>) = (row.get(0), row.get(1));
        let (bound, stable): (bool, bool) = (row.get(2), row.get(3));
        let (body, leaves_the_catalog): (String, bool) = (row.get(4), row.get(5));
        if let Some((_, setting)) = BOUND.iter().find(|(bound, _)| *bound == signature) {
            assert!(bound && stable && settings.is_empty(), "{signature}");
            assert!(!leaves_the_catalog, "{signature}: {body}");
            assert!(body.contains(setting), "{signature}: {body}");
        } else {
            let path = "search_path=pg_catalog, pg_temp".to_owned();
            assert!(settings.contains(&path), "{signature}: {settings:?}");
        }
        named.push(signature);
    }
    let mut expected = BOUND.map(|(signature, _)| signature).to_vec();
    expected.extend(OF_ITS_OWN_PATH);
    expected.sort_unstable();
    assert_eq!(named, expected);
}

const APPEND: &str =
    "SELECT public.saffui_append_audit_event(pg_catalog.convert_to(pg_catalog.format(
    '{\"id\": \"00000000-0000-0000-0000-00000000020%1$s\", \"kind\": \"probe.%1$s\",
      \"ts\": \"2026-12-0%1$sT01:02:03.4+02:00\",
      \"tenant_id\": \"00000000-0000-0000-0000-000000000001\",
      \"realm_id\": \"00000000-0000-0000-0000-000000000101\"}', number), 'UTF8'))
    FROM pg_catalog.generate_series(1, 3) AS number";

#[tokio::test]
async fn what_the_chain_keeps_of_an_event_is_the_same_whenever_it_was_written() {
    let paths_at = EMBEDDED.partition_point(|migration| migration.version < 98);
    let database = TestDatabase::create(&EMBEDDED[..paths_at]).await;
    let owner = connect(&database, OWNER).await;
    let written = format!(
        "SELECT set_config('saffui.tenant', '00000000-0000-0000-0000-000000000001', false),
                set_config('saffui.realm', '00000000-0000-0000-0000-000000000101', false);
         INSERT INTO tenants VALUES (saffui_current_tenant(), 'Tenant', now());
         INSERT INTO realms
             VALUES (saffui_current_tenant(), saffui_current_realm(), 'acme', true, now());
         {APPEND}"
    );
    owner.batch_execute(&written).await.expect("three events");
    let read = async || {
        let kept = "SELECT array_agg(event_id || ' ' || kind || ' '
                        || (occurred_at AT TIME ZONE 'UTC') ORDER BY seq) FROM audit_events";
        let file = "SELECT pg_relation_filenode('audit_events')";
        let kept: Vec<String> = ask(&owner, kept).await;
        (kept, ask::<u32>(&owner, file).await)
    };
    let (before, file) = read().await;
    assert_eq!(
        before[2],
        "00000000-0000-0000-0000-000000000203 probe.3 2026-12-02 23:02:03.4"
    );

    apply_pending(&database.plan(OWNER), EMBEDDED)
        .await
        .expect("the migrations that follow");

    assert_eq!(read().await, (before.clone(), file), "no row is rewritten");
    owner.batch_execute(APPEND).await.expect("the same events");
    assert_eq!(read().await.0, [before.clone(), before].concat());
}

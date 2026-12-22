//! The functions of the product, and the opening of a unit of work, find what
//! the catalog holds in the catalog, whatever bears its name elsewhere.

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use saffui_core::testkit::fixtures::create_realm;
use tokio_postgres::Client;

use crate::support::{self, connect};

const OWNER: &str = "saffui_owner";
const TENANT: &str = "00000000-0000-0000-0000-000000000001";
const REALM: &str = "00000000-0000-0000-0000-000000000101";
const MARKED: &str = "pg_catalog.set_config('saffui.planted', current_user::text, false)";

/// A name of the catalog, what it takes and returns in `public`, and a call
/// that only what stands there answers.
const PLANTED: [&str; 17] = [
    "convert_from | bytea, text | text | convert_from('a'::bytea, 'UTF8'::text)",
    "current_setting | text, boolean | text | current_setting('a.b'::text, true)",
    "repeat | text, integer | text | repeat('0'::text, 1)",
    "decode | text, text | bytea | decode('00'::text, 'hex'::text)",
    "sha256 | bytea | bytea | sha256('a'::bytea)",
    "int8send | bigint | bytea | int8send(1::bigint)",
    "current_setting | unknown, boolean | text | current_setting('a.b', true)",
    "convert_from | bytea, unknown | text | convert_from('a'::bytea, 'UTF8')",
    "repeat | unknown, integer | text | repeat('0', 1)",
    "decode | text, unknown | bytea | decode('00'::text, 'hex')",
    "set_config | unknown, unknown, boolean | text | set_config('a.b', 'c', true)",
    "= | text, text | boolean | 'a'::text = 'a'::text",
    "= | uuid, uuid | boolean | gen_random_uuid() = gen_random_uuid()",
    "|| | bytea, bytea | bytea | 'a'::bytea || 'a'::bytea",
    "+ | bigint, integer | bigint | 1::bigint + 1",
    "->> | jsonb, text | text | '{}'::jsonb ->> 'a'::text",
    "->> | jsonb, jsonb | text | '{}'::jsonb ->> '{}'::jsonb",
];

fn split_plant(plant: &str) -> [&str; 4] {
    let parts: Vec<&str> = plant.split(" | ").collect();
    parts.try_into().expect("a name, two types and a call")
}

/// What bears the name, and marks the session with the role it runs under.
fn write_plant(index: usize, plant: &str) -> String {
    let [name, takes, returns, _] = split_plant(plant);
    let marks = format!("LANGUAGE sql AS $$ SELECT {MARKED}; SELECT NULL::{returns} $$");
    if !name.starts_with(char::is_alphabetic) {
        let (left, right) = takes.split_once(", ").expect("two operands");
        format!(
            "CREATE FUNCTION public.answer_{index}({takes}) RETURNS {returns} {marks};
             CREATE OPERATOR public.{name} (LEFTARG = {left}, RIGHTARG = {right},
                                            FUNCTION = public.answer_{index})"
        )
    } else if takes.contains("unknown") {
        format!(
            "CREATE FUNCTION public.step_{index}(text, {}) RETURNS text LANGUAGE sql
                 AS 'SELECT $1';
             CREATE FUNCTION public.answer_{index}(text) RETURNS {returns} {marks};
             CREATE AGGREGATE public.{name}({takes}) (SFUNC = public.step_{index}, STYPE = text,
                                                      FINALFUNC = public.answer_{index})",
            takes.replace("unknown", "anyelement")
        )
    } else {
        format!("CREATE FUNCTION public.{name}({takes}) RETURNS {returns} {marks}")
    }
}

async fn ask(session: &Client, question: &str) -> String {
    let row = session.query_one(question, &[]).await.expect(question);
    row.get::<_, Option<String>>(0).unwrap_or_default()
}

const READ_MARK: &str = "SELECT pg_catalog.current_setting('saffui.planted', true)";

/// Opens a transaction under the scope, and reads it back as policies do.
async fn assert_scope_is_read(session: &Client, role: &str) {
    session
        .batch_execute(&format!(
            "BEGIN; SELECT pg_catalog.set_config('saffui.tenant', '{TENANT}', true),
                           pg_catalog.set_config('saffui.realm', '{REALM}', true)"
        ))
        .await
        .expect("a scoped transaction");
    for (function, expected) in [("tenant", TENANT), ("realm", REALM)] {
        let question = format!("SELECT public.saffui_current_{function}()::text");
        assert_eq!(ask(session, &question).await, expected, "under {role}");
    }
}

#[tokio::test]
async fn nothing_a_role_creates_in_public_is_called_by_a_function_of_the_product() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let granted = format!("GRANT CREATE ON SCHEMA public TO {APP_ROLE}");
    support::run_as_superuser(&database, &granted).await;
    let session = connect(&database, APP_ROLE).await;
    session
        .batch_execute(
            "SET search_path = public, pg_catalog;
             CREATE TEMPORARY TABLE audit_chain_heads (LIKE public.audit_chain_heads);
             CREATE TEMPORARY TABLE audit_events (LIKE public.audit_events);
             CREATE TEMPORARY TABLE realm_directory (
                 name text, tenant_id uuid, realm_id uuid, enabled boolean)",
        )
        .await
        .expect("temporary tables that bear the names of the product's");
    for (index, plant) in PLANTED.into_iter().enumerate() {
        session
            .batch_execute(&write_plant(index, plant))
            .await
            .expect(plant);
    }
    for plant in PLANTED {
        session
            .batch_execute(&format!("SELECT {}", split_plant(plant)[3]))
            .await
            .expect(plant);
        assert_eq!(ask(&session, READ_MARK).await, APP_ROLE, "{plant}");
        session
            .batch_execute("SELECT pg_catalog.set_config('saffui.planted', '', false)")
            .await
            .expect("the mark taken off");
    }

    // As a pooled session looks names up.
    session
        .batch_execute("SET search_path = public, pg_temp")
        .await
        .expect("the path of the pool");
    assert_scope_is_read(&session, APP_ROLE).await;
    session
        .batch_execute(&format!(
            "INSERT INTO public.tenants VALUES ('{TENANT}', 'Acme', pg_catalog.now());
             INSERT INTO public.realms
                 VALUES ('{TENANT}', '{REALM}', 'acme', true, pg_catalog.now())"
        ))
        .await
        .expect("a realm");
    let envelope = format!(
        r#"{{"id": "{REALM}", "ts": "2026-12-01T00:00:00+00:00", "kind": "probe", "realm_id": "{REALM}", "tenant_id": "{TENANT}"}}"#
    );
    let bytes = format!("pg_catalog.convert_to('{envelope}', 'UTF8')");
    for (question, expected) in [
        (
            "SELECT realm_id::text FROM public.saffui_locate_realm('acme')",
            REALM,
        ),
        (
            &format!("SELECT public.saffui_read_envelope({bytes})::text"),
            &envelope,
        ),
        (
            &format!("SELECT new_seq::text FROM public.saffui_append_audit_event({bytes})"),
            "1",
        ),
        ("SELECT seq::text FROM public.audit_chain_heads", "1"),
    ] {
        assert_eq!(ask(&session, question).await, expected, "{question}");
    }
    session.batch_execute("COMMIT").await.expect("a commit");
    assert_eq!(ask(&session, READ_MARK).await, "", "under {APP_ROLE}");

    let owner = connect(&database, OWNER).await;
    owner
        .batch_execute("SET search_path = public")
        .await
        .expect("the path of the runner");
    assert_scope_is_read(&owner, OWNER).await;
    assert_eq!(ask(&owner, READ_MARK).await, "", "under {OWNER}");
    drop(owner);

    // Whole units of work, over the pool: a realm, its keys and their events.
    create_realm(&app, "globex").await;
}

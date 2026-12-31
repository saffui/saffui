//! What only a database holds of a client that comes back: its triggers,
//! under the role that serves and under the owner; the clock that dates its
//! closing; and two commands at once, one of which waits for the other.

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::clients::disable::disable_client_as_operator;
use saffui_core::clients::enable::{EnableRefusal, LEAST_CLOSING, enable_client};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::contract::outbox::Passage;
use saffui_core::testkit::fixtures::{create_realm, create_service_client};
use tokio_postgres::Client;
use tokio_postgres::error::{DbError, SqlState};

use crate::support::locks::{cancel_the_first_of_two_writers, race_two_writers};
use crate::support::{self, AgedClosings, begin_as, begin_as_owner};

const OWNER: &str = "saffui_owner";
/// Stops a command once it holds the row of the client, before it revokes.
const TOKENS_HELD: &str = "LOCK TABLE public.refresh_tokens IN SHARE MODE";

/// The realm `acme` and its service `reports`, which presents a secret.
async fn prepare() -> (App, TestDatabase, RealmScope) {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    create_service_client(&app, scope, "reports", &["reports:read"]).await;
    (app, database, scope)
}

/// Runs a statement in a savepoint, and returns how the database refused it.
async fn try_statement(session: &Client, statement: &str) -> Option<(SqlState, String)> {
    let run = async |sql| session.batch_execute(sql).await.expect("a savepoint");
    run("SAVEPOINT tried").await;
    let ran = session.execute(statement, &[]).await;
    run("ROLLBACK TO tried").await;
    assert!(ran.as_ref().map_or(1, |rows| *rows) == 1, "{statement}");
    ran.err().map(|refused| {
        let told = refused.as_db_error().map(DbError::message);
        let code = refused.code().cloned().expect("a refusal of the database");
        (code, told.unwrap_or_default().to_owned())
    })
}

/// Each refusal is the one of the trigger, whoever writes.
#[tokio::test]
async fn a_client_comes_back_by_the_one_statement_that_changes_its_proof_alone() {
    let (_app, database, scope) = prepare().await;
    let owner = begin_as_owner(&database, scope).await;
    let keyed = r#", "auth_method": "private_key_jwt", "secret_digest": null,
        "replaced_keys": ["b2xk"], "jwks":"#;
    let held = r#"{"keys": [{"kty": "EC", "n": "c3RyYXk", "x": "aGVsZA"}]}"#;
    let rsa = r#"{"keys": [{"kty": "RSA", "n": "aGVsZA", "e": "AQAB"}]}"#;
    let address = r#"null, "jwks_uri": "https://a.example/k""#;
    let public = r#", "auth_method": "none", "secret_digest": null,
        "allows_client_credentials": false"#;
    for (client_id, state) in [
        ("secret", ""),
        ("early", r#", "disabled_at": "infinity""#),
        ("undated", r#", "disabled_at": null"#),
        ("registered", r#", "self_registered": true"#),
        ("published", &format!("{keyed} {address}")),
        ("keyed", &format!("{keyed} {held}")),
        ("rsa", &format!("{keyed} {rsa}")),
        ("public", public),
    ] {
        let copy = format!(
            r#"INSERT INTO clients SELECT (jsonb_populate_record(made, jsonb_build_object(
                   'client_row_id', gen_random_uuid(), 'disabled_at', now() - interval '1 hour')
                   || '{{"client_id": "{client_id}", "enabled": false{state}}}')).*
               FROM clients AS made WHERE client_id = 'reports'"#
        );
        let copied = owner.batch_execute(&copy).await;
        copied.expect("a client turned off");
    }
    owner.batch_execute("COMMIT").await.expect("a commit");

    let digest = format!(r"secret_digest = '\x{}'", "05".repeat(32));
    let key = |members: &str| format!(r#"jwks = '{{"keys": [{{{members}}}]}}'"#);
    let new = key(r#""kty": "EC", "x": "bmV3""#);
    let with_proof = |change: &str| format!("{change}, {digest}");
    let kept = "a client turned off stays off";
    for role in [APP_ROLE, OWNER] {
        let session = begin_as(&database, role, scope).await;
        for (client_id, change, comes_back) in [
            ("secret", digest.clone(), true),
            ("keyed", new.clone(), true),
            ("public", "name = name".to_owned(), true),
            ("secret", "name = name".to_owned(), false),
            ("early", digest.clone(), false),
            ("undated", digest.clone(), false),
            ("registered", digest.clone(), false),
            ("published", new.clone(), false),
            ("published", format!("jwks_uri = NULL, {new}"), false),
            (
                "keyed",
                key(r#""kty": "EC", "kid": "k", "x": "b2xk""#),
                false,
            ),
            ("keyed", key(r#""kty": "EC", "x": "aGVsZA""#), false),
            ("rsa", key(r#""kty": "RSA", "n": "bmV3""#), true),
            ("rsa", key(r#""kty": "RSA", "n": "aGVsZA""#), false),
            ("secret", with_proof("name = 'Another'"), false),
            (
                "secret",
                with_proof("capabilities = '{client:write}'"),
                false,
            ),
        ] {
            let statement = format!(
                "UPDATE clients SET enabled = true, {change} WHERE client_id = '{client_id}'"
            );
            let refusal = try_statement(&session, &statement).await;
            let refused = (SqlState::CHECK_VIOLATION, kept.to_owned());
            let refused = (!comes_back).then_some(refused);
            assert_eq!(refusal, refused, "{role}: {client_id}, {change}");
        }
        let rewrite = "UPDATE clients SET jwks = jwks WHERE client_id = 'keyed'";
        let refusal = try_statement(&session, rewrite).await;
        let kept = "a client an administrator made keeps what it says of itself";
        let refused = (SqlState::CHECK_VIOLATION, kept.to_owned());
        assert_eq!(refusal, Some(refused), "{role}: while it is off");
        for column in ["disabled_at = now()", "replaced_keys = '{}'"] {
            let statement = format!("UPDATE clients SET {column} WHERE client_id = 'keyed'");
            let refusal = try_statement(&session, &statement).await;
            let refused = (role == APP_ROLE).then_some(SqlState::INSUFFICIENT_PRIVILEGE);
            assert_eq!(refusal.map(|(code, _)| code), refused, "{role}: {column}");
        }
        let turn_on = format!(
            "UPDATE clients SET enabled = true, {new} WHERE client_id = 'keyed'
             RETURNING disabled_at IS NULL, replaced_keys"
        );
        let turned = session.query_one(&turn_on, &[]).await.expect("a client");
        let kept: (bool, Vec<String>) = (turned.get(0), turned.get(1));
        assert_eq!(kept, (true, vec!["b2xk".to_owned(), "aGVsZA".to_owned()]));
    }
}

/// The clock stands still in a transaction: the quarter of an hour is judged
/// to the microsecond, and the core asks for as long.
#[tokio::test]
async fn a_client_is_off_for_a_quarter_of_an_hour_at_least_as_the_core_holds_it() {
    let (_app, database, scope) = prepare().await;
    let owner = begin_as_owner(&database, scope).await;
    let off = "UPDATE clients SET enabled = false";
    owner.batch_execute(off).await.expect("a client turned off");
    let dated = "SELECT disabled_at > now() AND disabled_at <= clock_timestamp() FROM clients";
    let dated = owner.query_one(dated, &[]).await.expect("its date");
    assert!(dated.get::<_, bool>(0), "by a statement that names no date");
    let least = LEAST_CLOSING.as_micros();
    for (microseconds, comes_back) in [(least, true), (least - 1, false)] {
        let age = format!(
            "UPDATE clients SET disabled_at = now() - interval '{microseconds} microseconds'"
        );
        owner.batch_execute(&age).await.expect("turned off before");
        let turn_on = format!(
            r"UPDATE clients SET enabled = true, secret_digest = '\x{}'",
            "05".repeat(32)
        );
        let refusal = try_statement(&owner, &turn_on).await;
        assert_eq!(refusal.is_none(), comes_back, "{microseconds}: {refusal:?}");
    }
}

async fn enable(app: App) -> Result<(), EnableRefusal> {
    let enabled = enable_client(&app, "acme", "reports", None).await;
    enabled.map(|_| ())
}

#[tokio::test]
async fn of_two_commands_at_once_the_second_waits_for_the_first_and_finds_what_it_left() {
    let (app, database, scope) = prepare().await;
    let turn_off = async || {
        let left = disable_client_as_operator(&app, "acme", "reports").await;
        left.expect("the client, turned off");
        AgedClosings(&database)
            .let_pass(time::Duration::minutes(15))
            .await;
    };
    turn_off().await;

    let [first, second] = [enable(app.clone()), enable(app.clone())];
    let (waited, first, second) = race_two_writers(&database, TOKENS_HELD, first, second).await;

    assert!(waited, "the second waits for the row");
    assert_eq!((first, second), (Ok(()), Err(EnableRefusal::StillOn)));

    turn_off().await;
    let [first, second] = [enable(app.clone()), enable(app.clone())];
    let played = cancel_the_first_of_two_writers(&database, TOKENS_HELD, first, second);
    let (waited, stopped, second) = played.await;

    assert!(waited, "the second waits for the row");
    assert!(stopped.is_err());
    assert_eq!(second, Ok(()), "the first left it off");
    let session = begin_as_owner(&database, scope).await;
    let told = "SELECT count(*) FROM audit_events WHERE kind = 'client.enabled'";
    let told = session.query_one(told, &[]).await.expect("the chain");
    assert_eq!(told.get::<_, i64>(0), 2, "one for each that came back");
}

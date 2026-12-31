//! Journeys through the real binary: a client the operator turns on again is
//! proved by what the command took or showed, and by nothing it had before.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::ports::crypto::SignatureAlgorithm;
use serde_json::json;

use super::client_auth::{
    ISSUER, ask_in_basic, bootstrap_with_administrator, make_key, present, sign_with_key,
    start_administering, write_claims,
};
use super::disable::{make, operate, operate_by};
use crate::login::{ask_operator_token, prepare_realm_with_operator, refresh, sign_in_for_tokens};
use crate::support::mail::PrivateFile;
use crate::support::{self, database, node};

fn enable(database: &TestDatabase, arguments: &str) -> (Option<i32>, String) {
    let arguments = format!("enable-client --realm acme --client {arguments}");
    operate_by(support::saffui_command(), database, &arguments)
}

fn turn_off(database: &TestDatabase, client_id: &str) {
    let disable = format!("disable-client --realm acme --client {client_id}");
    let (code, told) = operate(database, &disable);
    assert_eq!(code, Some(0), "{told}");
}

/// Moves each closing back, as the owner, whom row security binds unless it
/// lifts it.
fn let_a_quarter_of_an_hour_pass(database: &TestDatabase) {
    let written = "BEGIN; ALTER TABLE clients NO FORCE ROW LEVEL SECURITY;
        UPDATE clients SET disabled_at = disabled_at - interval '15 minutes';
        ALTER TABLE clients FORCE ROW LEVEL SECURITY; COMMIT";
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().build().expect("a runtime");
    runtime.block_on(async {
        let owner = database.plan("saffui_owner").connect_directly().await;
        let owner = owner.expect("a connection");
        owner
            .batch_execute(written)
            .await
            .expect("earlier closings");
    });
}

#[test]
fn a_client_turned_on_again_is_proved_by_its_new_key_alone_and_its_old_tokens_are_refused() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let provider = crypto::adapters::open_provider().expect("a provider");
    let signer = crypto::adapters::sign::JoseSigner::new(provider);
    let [old, new] = [(); 2].map(|()| make_key(&signer, SignatureAlgorithm::Es256));
    let keyed = json!({
        "client_id": "keyed",
        "scopes": ["reports:read"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": { "keys": [old.public_jwk] },
    });
    make(&node, &bearer, "clients", &keyed);
    let prove = |key, jti| {
        let assertion = sign_with_key(&signer, key, &write_claims("keyed", jti, ISSUER));
        present(&node, &assertion).status
    };
    assert_eq!(prove(&old, "k-1"), 200);
    let (tokens, _) = sign_in_for_tokens(&node);
    turn_off(&database, "keyed");
    turn_off(&database, "portal");
    let_a_quarter_of_an_hour_pass(&database);

    let given = [&old, &new].map(|key| {
        let jwks = json!({ "keys": [key.public_jwk] }).to_string();
        let file = PrivateFile::write(jwks.as_bytes());
        let arguments = format!("keyed --jwks {}", file.path().display());
        enable(&database, &arguments)
    });
    let (public, told_of_it) = enable(&database, "portal");

    let refused = "error: a key of this set proved the client before\n".to_owned();
    let told = format!("client keyed\nenabled true\nkey {}\n", new.key_id);
    assert_eq!(given, [(Some(2), refused), (Some(0), told)]);
    assert_eq!(public, Some(0), "{told_of_it}");
    assert_eq!(told_of_it, "client portal\nenabled true\n");
    assert_eq!((prove(&old, "k-2"), prove(&new, "k-3")), (401, 200));
    let refresh_token = tokens["refresh_token"].as_str().expect("a refresh token");
    assert_eq!(refresh(&node, refresh_token).status, 400);
}

#[test]
fn the_operator_reads_the_new_secret_once_or_why_a_client_stays_off() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let operator = start_administering(&node, &secret);
    let billing = json!({ "client_id": "billing", "scopes": ["reports:read"] });
    let made = make(&node, &operator, "clients", &billing);
    turn_off(&database, "billing");
    let early = "error: this client was turned off less than a quarter of an hour ago\n";
    assert_eq!(enable(&database, "billing"), (Some(4), early.to_owned()));
    let_a_quarter_of_an_hour_pass(&database);

    let large = " ".repeat(64 * 1024 + 1);
    for (content, mode, why) in [
        ("{}", 0o620, "PATH may be written by others than its owner"),
        (&large, 0o600, "PATH is larger than 65536 bytes"),
        ("no JSON", 0o644, "the file is no JSON"),
    ] {
        let file = PrivateFile::write(content.as_bytes());
        fs::set_permissions(file.path(), Permissions::from_mode(mode)).expect("a mode");
        let path = file.path().display().to_string();
        let refused = enable(&database, &format!("billing --jwks {path}"));
        let why = why.replace("PATH", &path);
        assert_eq!(refused, (Some(2), format!("error: --jwks: {why}\n")));
    }
    let absent = enable(&database, "billing --jwks /no/such/file");
    let why = "error: --jwks: the file it names cannot be read\n";
    assert_eq!(absent, (Some(2), why.to_owned()));
    let (code, told) = enable(&database, "billing");

    assert_eq!(code, Some(0), "{told}");
    let shown = told.strip_prefix("client billing\nenabled true\nclient_secret ");
    let shown = shown.expect("its new secret").trim_end();
    let old = made["client_secret"].as_str().expect("a secret");
    let [old, new] = [old, shown].map(|secret| ask_in_basic(&node, "billing", secret).status);
    assert_eq!((old, new), (401, 200));
}

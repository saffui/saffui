//! Journeys through the real binary: a client turned off proves nothing and
//! the tokens it holds are refused, one left without a capability reaches no
//! route of the plane, and the operator does both without the root key.

use std::process::Command;

use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::authz::capability::Capability;
use saffui_core::ports::crypto::SignatureAlgorithm;
use serde_json::{Value, json};

use super::client_auth::{
    ISSUER, JSON, ask_in_basic, bootstrap_with_administrator, call, make_key, present,
    sign_with_key, start_administering, write_claims,
};
use crate::support::{self, database, http, node, read_json};
use crate::webhooks::bootstrap_realm;

const REALM: &str = "/admin/v1/realms/acme";

/// `saffui operator` with `arguments`, without the root key: its exit code
/// and what it prints.
pub(super) fn operate(database: &TestDatabase, arguments: &str) -> (Option<i32>, String) {
    let mut saffui = support::saffui_command();
    saffui.env_remove("SAFFUI_ROOT_KEY");
    operate_by(saffui, database, arguments)
}

/// As [`operate`], by the command `saffui` and what it is given.
pub(super) fn operate_by(
    mut saffui: Command,
    database: &TestDatabase,
    arguments: &str,
) -> (Option<i32>, String) {
    let done = saffui
        .arg("operator")
        .args(arguments.split(' '))
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    let told = [done.stdout, done.stderr].concat();
    (done.status.code(), String::from_utf8(told).expect("text"))
}

/// Has the administrator of `bearer` make something under `path` of the realm.
pub(super) fn make(node: &node::Node, bearer: &str, path: &str, wanted: &Value) -> Value {
    let made = call(
        node,
        bearer,
        &format!("{REALM}/{path}"),
        &wanted.to_string(),
    );
    assert_eq!(made.status, 201, "{}", made.body);
    read_json(&made.body)
}

fn read_bearer(granted: &http::Answer) -> String {
    let token = &read_json(&granted.body)["access_token"];
    format!("Bearer {}", token.as_str().expect("a token"))
}

fn list_clients(node: &node::Node, bearer: &str) -> u16 {
    let path = format!("{REALM}/clients");
    let headers = [("Authorization", bearer)];
    let listed = http::send_request(node.data, "GET", &path, &headers, "");
    listed.expect("an answer").status
}

#[test]
fn a_client_turned_off_or_emptied_reaches_nothing_with_the_token_it_held() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let operator = start_administering(&node, &secret);
    let provider = crypto::adapters::open_provider().expect("a provider");
    let signer = crypto::adapters::sign::JoseSigner::new(provider);
    let key = make_key(&signer, SignatureAlgorithm::Es256);
    let reader = json!({ "scopes": ["admin"], "capabilities": ["client:read"] });
    let mut keyed = reader.clone();
    keyed["client_id"] = json!("keyed");
    keyed["token_endpoint_auth_method"] = json!("private_key_jwt");
    keyed["jwks"] = json!({ "keys": [key.public_jwk] });
    make(&node, &operator, "clients", &keyed);
    let mut billing = reader;
    billing["client_id"] = json!("billing");
    let made = make(&node, &operator, "clients", &billing);
    let secret = made["client_secret"].as_str().expect("a secret");
    let prove = |jti| {
        present(
            &node,
            &sign_with_key(&signer, &key, &write_claims("keyed", jti, ISSUER)),
        )
    };
    let of_keyed = read_bearer(&prove("k-1"));
    let of_billing = read_bearer(&ask_in_basic(&node, "billing", secret));
    assert_eq!(list_clients(&node, &of_keyed), 200);
    assert_eq!(list_clients(&node, &of_billing), 200);

    let disabled = call(
        &node,
        &operator,
        &format!("{REALM}/clients/keyed/disable"),
        "",
    );
    let (code, told) = operate(
        &database,
        "revoke --realm acme --client billing --capability client:read",
    );

    assert_eq!(disabled.status, 200, "{}", disabled.body);
    assert_eq!(code, Some(0), "{told}");
    assert_eq!(list_clients(&node, &of_keyed), 401);
    let refused = prove("k-2");
    assert_eq!(refused.status, 401);
    assert_eq!(read_json(&refused.body)["error"], "invalid_client");
    assert_eq!(list_clients(&node, &of_billing), 403);
    let again = ask_in_basic(&node, "billing", secret);
    assert_eq!(again.status, 200, "it still proves itself");
    assert_eq!(list_clients(&node, &read_bearer(&again)), 403);
}

#[test]
fn the_operator_reads_what_a_stopped_client_leaves_open_and_why_a_command_ends() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let operator = start_administering(&node, &secret);
    let held = ["audit:read", "egress:write", "realm:write"];
    let portal = json!({ "client_id": "portal", "scopes": ["admin"], "capabilities": held });
    let made = make(&node, &operator, "clients", &portal);
    let secret = made["client_secret"].as_str().expect("a secret");
    let portal = read_bearer(&ask_in_basic(&node, "portal", secret));
    let url = "https://hooks.saffui.github.io/in";
    let webhook = json!({ "url": url, "kinds": ["client.disabled"] });
    let webhook = make(&node, &portal, "webhooks", &webhook);
    let token = json!({ "uses": 1, "expires_in": 600 });
    let token = make(&node, &portal, "initial-access-tokens", &token);
    let left = format!(
        "webhook {}\ninitial_access_token {}\n",
        webhook["id"].as_str().expect("an identifier"),
        token["id"].as_str().expect("an identifier")
    );
    let opened = http::send_request(
        node.data,
        "PUT",
        &format!("{REALM}/settings/registration"),
        &[JSON, ("Authorization", &operator)],
        r#"{"registration":"open"}"#,
    );
    assert_eq!(opened.expect("an answer").status, 200);
    let callback = r#"{"redirect_uris":["https://app.example.org/callback"]}"#;
    let path = "/realms/acme/oauth2/register";
    let registered = http::send_request(node.data, "POST", path, &[JSON], callback);
    let registered = read_json(&registered.expect("an answer").body);
    let registered = registered["client_id"].as_str().expect("an identifier");

    let idle = json!({ "client_id": "idle", "scopes": ["admin"], "capabilities": held });
    make(&node, &operator, "clients", &idle);
    bootstrap_realm(&database, "globex");
    let mut every = Capability::ALL.to_vec();
    every.retain(|capability| !capability.is_given_by_operator_alone());
    let every: Vec<_> = every.into_iter().map(Capability::name).collect();
    let every = every.join(",");
    let others = format!("other_client operator {every}\n");
    let held = held.join(",");
    let idle = format!("client idle\nenabled false\n{others}other_client portal {held}\n");

    let revoke = "revoke --realm acme --client portal --capability";
    let disable = "disable-client --realm acme --client=";
    let told = |standing| (Some(0), format!("client portal\n{standing}\n{left}"));
    let emptied = told("capabilities");
    let disabled = (Some(0), told("enabled false").1 + &others);
    for (arguments, ended) in [
        (format!("{disable}idle"), (Some(0), idle)),
        (
            format!("{revoke} egress:write --capability key:read"),
            told("capabilities audit:read,realm:write"),
        ),
        (
            format!("{revoke} audit:read --capability realm:write"),
            emptied.clone(),
        ),
        (format!("{revoke} audit:read"), emptied),
        (format!("{disable}portal"), disabled.clone()),
        (format!("{disable}portal"), disabled),
    ] {
        assert_eq!(operate(&database, &arguments), ended, "{arguments}");
    }
    for (arguments, code) in [
        (format!("{revoke} audit:reed"), 2),
        (format!("{disable}portal --database-tls maybe"), 2),
        (format!("{disable}{registered}"), 4),
        (format!("{disable}nobody"), 5),
        (disable.replace("acme", "nowhere") + "portal", 5),
        (revoke.replace("portal", "nobody") + " audit:read", 5),
        (revoke.replace("acme", "nowhere") + " audit:read", 5),
    ] {
        let (ended, printed) = operate(&database, &arguments);
        assert_eq!(ended, Some(code), "{arguments}: {printed}");
        assert!(printed.starts_with("error: "), "{arguments}: {printed}");
    }
}

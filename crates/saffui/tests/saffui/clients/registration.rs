//! Journeys through the real binary: a realm opens registration by initial
//! access token; a client registers itself, asks the person on a page before
//! it gets a code, changes what it says of itself and ends its
//! registration, and is refused everything after. The operator of the
//! deployment gives an administrator made before registration the right to
//! open it. Keys a client that registered itself names in a range the
//! operator opened are never read.

use std::collections::HashMap;
use std::process::Output;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::ports::crypto::{Digester, SignatureAlgorithm};
use serde_json::{Value, json};

use super::client_auth::{ISSUER, Publisher, make_key, present, sign_with_key, write_claims};
use crate::support::http::{read_cookie, read_header, read_parameter, read_shown};
use crate::support::{self, database, http, node, read_json};

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
const JSON: (&str, &str) = ("Content-Type", "application/json");
const PASSWORD: &str = "correct horse battery";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CALLBACK: &str = "https://app.example.test/callback";
const REGISTER: &str = "/realms/acme/oauth2/register";
const TOKEN: &str = "/realms/acme/oauth2/token";
const SETTINGS: &str = "/admin/v1/realms/acme/settings/registration";

/// What `bootstrap` tells of the realm `acme` and its administrator `operator`.
struct Bootstrapped {
    tenant: String,
    realm: String,
    secret: String,
}

fn bootstrap_with_administrator(database: &TestDatabase) -> Bootstrapped {
    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let told = String::from_utf8(created.stdout).expect("text");
    let read = |what: &str| {
        told.lines()
            .find_map(|line| line.strip_prefix(what))
            .expect("told once")
            .to_owned()
    };
    Bootstrapped {
        tenant: read("tenant "),
        realm: read("realm "),
        secret: read("client_secret "),
    }
}

fn get_token(node: &node::Node, secret: &str) -> String {
    let basic = format!("Basic {}", STANDARD.encode(format!("operator:{secret}")));
    let answer = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[("Authorization", &basic), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    assert_eq!(answer.status, 200, "{}", answer.body);
    read_json(&answer.body)["access_token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

/// Sends `body` as JSON, with `token` as a bearer when there is one.
fn send(
    node: &node::Node,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> http::Answer {
    let bearer = token.map(|token| format!("Bearer {token}"));
    let mut head = vec![JSON];
    if let Some(bearer) = &bearer {
        head.push(("Authorization", bearer));
    }
    http::send_request(node.data, method, path, &head, body).expect("an answer")
}

/// Where `client_id` sends a browser to ask for `openid`, written for a query.
fn write_authorize_path(client_id: &str) -> String {
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let challenge = URL_SAFE_NO_PAD.encode(digester.sha256(VERIFIER.as_bytes()));
    format!(
        "/realms/acme/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid\
         &state=xyz&nonce=n-1&code_challenge={challenge}&code_challenge_method=S256"
    )
}

fn read_algorithm(token: &str) -> Value {
    let part = token.split('.').next().expect("a header");
    read_json(&String::from_utf8(URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("text"))
        ["alg"]
        .clone()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn a_client_registers_itself_asks_the_person_changes_ends_and_is_refused_after() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let operator = get_token(&node, &made.secret);
    let person = json!({ "username": "ada", "email": "ada@example.org", "password": PASSWORD });
    let created = send(
        &node,
        "POST",
        "/admin/v1/realms/acme/users",
        Some(&operator),
        &person.to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let metadata = json!({
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "none",
        "client_name": "Registered",
    })
    .to_string();

    let closed = send(&node, "POST", REGISTER, None, &metadata);
    assert_eq!(closed.status, 403, "{}", closed.body);
    assert_eq!(read_json(&closed.body)["error"], "access_denied");
    let opened = send(
        &node,
        "PUT",
        SETTINGS,
        Some(&operator),
        &json!({ "registration": "initial_token", "registrable_scopes": ["openid"] }).to_string(),
    );
    assert_eq!(opened.status, 200, "{}", opened.body);
    let discovered = read_json(
        &http::get(node.data, "/realms/acme/.well-known/openid-configuration")
            .expect("an answer")
            .body,
    );
    assert_eq!(
        discovered["registration_endpoint"],
        format!("{}{REGISTER}", node::PUBLIC_ORIGIN)
    );
    let made_token = send(
        &node,
        "POST",
        "/admin/v1/realms/acme/initial-access-tokens",
        Some(&operator),
        &json!({ "uses": 1, "expires_in": 3600 }).to_string(),
    );
    assert_eq!(made_token.status, 201, "{}", made_token.body);
    let initial = read_json(&made_token.body)["initial_access_token"]
        .as_str()
        .expect("the token, shown once")
        .to_owned();

    let without = send(&node, "POST", REGISTER, None, &metadata);
    assert_eq!(without.status, 401, "{}", without.body);
    let registered = send(&node, "POST", REGISTER, Some(&initial), &metadata);
    assert_eq!(registered.status, 201, "{}", registered.body);
    assert_eq!(read_header(&registered, "cache-control"), Some("no-store"));
    assert_eq!(
        send(&node, "POST", REGISTER, Some(&initial), &metadata).status,
        401,
        "one use"
    );
    let registered = read_json(&registered.body);
    let client_id = registered["client_id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    let managed_at = registered["registration_client_uri"]
        .as_str()
        .expect("where it is managed")
        .strip_prefix(node::PUBLIC_ORIGIN)
        .expect("under the public origin")
        .to_owned();
    let first = registered["registration_access_token"]
        .as_str()
        .expect("a token")
        .to_owned();

    // The person signs in, and is asked on a page before the client gets a code.
    let path = write_authorize_path(&client_id);
    let begun = http::get(node.data, &path).expect("an answer");
    assert_eq!(begun.status, 303, "{}", begun.body);
    let flow = read_cookie(&begun, "saffui_flow_").expect("a flow cookie");
    let login = read_header(&begun, "location").expect("a location");
    let request = read_parameter(login, "request").expect("a request");
    let origin = ("Origin", node::PUBLIC_ORIGIN);
    let signed_in = http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", &flow), origin],
        &format!(
            "request={request}&username=ada&password={}",
            PASSWORD.replace(' ', "+")
        ),
    )
    .expect("an answer");
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let consent_page = format!("/realms/acme/consent?request={request}");
    assert_eq!(
        read_header(&signed_in, "location"),
        Some(consent_page.as_str()),
        "a client anyone registered asks the person first"
    );
    let session = read_cookie(&signed_in, "saffui_session_acme=").expect("a session");
    let silent = http::send_request(
        node.data,
        "GET",
        &format!("{path}&prompt=none"),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");
    assert_eq!(
        read_header(&silent, "location").and_then(|location| read_parameter(location, "error")),
        Some("consent_required".to_owned()),
        "a session alone gives it no code"
    );
    let both = format!("{flow}; {session}");
    let page = http::send_request(node.data, "GET", &consent_page, &[("Cookie", &both)], "")
        .expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("This application registered itself")
            && page.body.contains("<bdi>app.example.test</bdi>"),
        "the page says who stands behind it, and where it sends the person: {}",
        page.body
    );
    let allowed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/consent",
        &[FORM, ("Cookie", &both), origin],
        &format!(
            "request={request}&decision=allow&shown={}",
            read_shown(&page.body)
        ),
    )
    .expect("an answer");
    assert_eq!(allowed.status, 303, "{}", allowed.body);
    let code = read_header(&allowed, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");
    let exchanged = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=authorization_code&client_id={client_id}&code={code}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
        ),
    )
    .expect("an answer");
    assert_eq!(exchanged.status, 200, "{}", exchanged.body);
    let tokens = read_json(&exchanged.body);
    assert_eq!(
        read_algorithm(tokens["id_token"].as_str().expect("an identity token")),
        "RS256"
    );
    let refresh_token = tokens["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();

    // It changes what it says of itself, then ends its registration.
    let changed = json!({
        "client_id": client_id,
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "none",
        "client_name": "Renamed",
    });
    let updated = send(
        &node,
        "PUT",
        &managed_at,
        Some(&first),
        &changed.to_string(),
    );
    assert_eq!(updated.status, 200, "{}", updated.body);
    let updated = read_json(&updated.body);
    assert_eq!(updated["client_name"], "Renamed");
    let second = updated["registration_access_token"]
        .as_str()
        .expect("the next token")
        .to_owned();
    assert_eq!(
        send(&node, "GET", &managed_at, Some(&first), "").status,
        401,
        "a token serves once"
    );
    let ended = send(&node, "DELETE", &managed_at, Some(&second), "");
    assert_eq!(ended.status, 204, "{}", ended.body);

    let refreshed = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!("grant_type=refresh_token&client_id={client_id}&refresh_token={refresh_token}"),
    )
    .expect("an answer");
    assert_eq!(refreshed.status, 401, "{}", refreshed.body);
    assert_eq!(read_json(&refreshed.body)["error"], "invalid_client");
    let asked = http::send_request(node.data, "GET", &path, &[("Cookie", &session)], "")
        .expect("an answer");
    assert_eq!(
        asked.status, 404,
        "a client gone sends nobody anywhere: {}",
        asked.body
    );
    assert!(asked.body.contains("No such client."), "{}", asked.body);
    assert_eq!(
        send(&node, "GET", &managed_at, Some(&second), "").status,
        401
    );
}

/// Signs `ada` in where `path` sends a browser, and allows the client on its
/// page: where she is sent back.
fn sign_in_and_allow(node: &node::Node, path: &str) -> String {
    let begun = http::get(node.data, path).expect("an answer");
    assert_eq!(begun.status, 303, "{}", begun.body);
    let flow = read_cookie(&begun, "saffui_flow_").expect("a flow cookie");
    let login = read_header(&begun, "location").expect("a location");
    let request = read_parameter(login, "request").expect("a request");
    let origin = ("Origin", node::PUBLIC_ORIGIN);
    let password = PASSWORD.replace(' ', "+");
    let signed_in = http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", &flow), origin],
        &format!("request={request}&username=ada&password={password}"),
    )
    .expect("an answer");
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let session = read_cookie(&signed_in, "saffui_session_acme=").expect("a session");
    let both = format!("{flow}; {session}");
    let consent_page = format!("/realms/acme/consent?request={request}");
    let page = http::send_request(node.data, "GET", &consent_page, &[("Cookie", &both)], "")
        .expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    let shown = read_shown(&page.body);
    let allowed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/consent",
        &[FORM, ("Cookie", &both), origin],
        &format!("request={request}&decision=allow&shown={shown}"),
    )
    .expect("an answer");
    assert_eq!(allowed.status, 303, "{}", allowed.body);
    read_header(&allowed, "location")
        .expect("where she is sent back")
        .to_owned()
}

/// On a node that judges a client that registers itself by its realm, one is
/// handed each type its realm lists and signs a person in by it. Where a
/// sign-in starts at it is said back as written, and one over `http` is
/// refused in the words of registration.
#[test]
fn a_client_that_registered_itself_signs_a_person_in_by_each_type_its_realm_lists() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);
    let mut command = support::saffui_command();
    command.env("SAFFUI_REGISTRATION_PARITY", "open");
    let node = node::Node::start(command, &database);
    let operator = get_token(&node, &made.secret);
    let person = json!({ "username": "ada", "email": "ada@example.org", "password": PASSWORD });
    let users = "/admin/v1/realms/acme/users";
    let created = send(&node, "POST", users, Some(&operator), &person.to_string());
    assert_eq!(created.status, 201, "{}", created.body);
    let settings = json!({
        "registration": "open",
        "registrable_response_types": ["code", "id_token token", "code id_token"],
    });
    let opened = send(
        &node,
        "PUT",
        SETTINGS,
        Some(&operator),
        &settings.to_string(),
    );
    assert_eq!(opened.status, 200, "{}", opened.body);
    let start = "https://app.example.test/start?from=idp";
    let plain =
        json!({ "redirect_uris": [CALLBACK], "initiate_login_uri": "http://app.example.test/" });

    let refused = send(&node, "POST", REGISTER, None, &plain.to_string());
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_json(&refused.body)["error"], "invalid_client_metadata");
    let challenge = read_parameter(&write_authorize_path("x"), "code_challenge").expect("one");
    for (kind, grants, given) in [
        ("id_token token", json!(["implicit"]), "access_token="),
        (
            "code id_token",
            json!(["authorization_code", "implicit"]),
            "code=",
        ),
    ] {
        let metadata = json!({
            "redirect_uris": [CALLBACK],
            "response_types": [kind],
            "grant_types": grants,
            "initiate_login_uri": start,
        });
        let registered = send(&node, "POST", REGISTER, None, &metadata.to_string());
        assert_eq!(registered.status, 201, "{}", registered.body);
        let registered = read_json(&registered.body);
        assert_eq!(registered["initiate_login_uri"], start);
        assert_eq!(registered["response_types"], json!([kind]));
        let client_id = registered["client_id"].as_str().expect("an identifier");
        let address = registered["registration_client_uri"].as_str();
        let address = address.and_then(|uri| uri.strip_prefix(node::PUBLIC_ORIGIN));
        let token = registered["registration_access_token"].as_str();
        let read = send(&node, "GET", address.expect("its address"), token, "");
        assert_eq!(read.status, 200, "{}", read.body);
        assert_eq!(read_json(&read.body)["initiate_login_uri"], start);
        let bound = if kind.starts_with("code") {
            format!("&code_challenge={challenge}&code_challenge_method=S256")
        } else {
            String::new()
        };
        let path = format!(
            "/realms/acme/oauth2/authorize?response_type={}&client_id={client_id}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid\
             &state=xyz&nonce=n-1{bound}",
            kind.replace(' ', "%20")
        );

        let back = sign_in_and_allow(&node, &path);

        let (_, fragment) = back.split_once('#').expect("an answer after the hash");
        assert!(
            fragment.contains("id_token=") && fragment.contains(given),
            "{kind}: {back}"
        );
    }
}

/// Keys at an address of a range the operator opened are read for a client
/// an administrator made, and never for one that registered itself: its
/// registration naming it is refused, and a row that names it, written by a
/// hand in the database, has none of its assertions read there.
#[test]
fn keys_in_a_range_the_operator_opened_are_never_read_for_a_client_that_registered_itself() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);
    let signer = JoseSigner::new(open_provider().expect("a provider"));
    let key = make_key(&signer, SignatureAlgorithm::Es256);
    let keys = json!({ "keys": [key.public_jwk] }).to_string();
    let publisher = Publisher::start(HashMap::from([("/jwks", ("application/json", keys))]));
    let mut command = support::saffui_command();
    command
        .env("SAFFUI_REGISTRATION_PARITY", "open")
        .env("SAFFUI_EGRESS_PERMIT", "127.0.0.1/32")
        .env("SAFFUI_TRUST_ROOTS", publisher.roots.refer());
    let node = node::Node::start(command, &database);
    let operator = get_token(&node, &made.secret);
    let settings = json!({ "registration": "open" }).to_string();
    let opened = send(&node, "PUT", SETTINGS, Some(&operator), &settings);
    assert_eq!(opened.status, 200, "{}", opened.body);
    let jwks_uri = publisher.write_url("/jwks");
    let administered = json!({
        "client_id": "administered",
        "scopes": ["reports:read"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "jwks_uri": jwks_uri,
    });
    let clients = "/admin/v1/realms/acme/clients";
    let created = send(
        &node,
        "POST",
        clients,
        Some(&operator),
        &administered.to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let assertion = sign_with_key(&signer, &key, &write_claims("administered", "a-1", ISSUER));
    let answered = present(&node, &assertion);
    assert_eq!(answered.status, 200, "{}", answered.body);
    assert_eq!(publisher.take_asked(), ["GET /jwks HTTP/1.1"], "opened");

    let mut publishing = json!({
        "redirect_uris": [CALLBACK],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "jwks_uri": jwks_uri,
    });
    let refused = send(&node, "POST", REGISTER, None, &publishing.to_string());
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_json(&refused.body)["error"], "invalid_client_metadata");
    publishing["jwks_uri"] = json!("https://keys.saffui.github.io/jwks");
    let registered = send(&node, "POST", REGISTER, None, &publishing.to_string());
    assert_eq!(registered.status, 201, "{}", registered.body);
    let registered = read_json(&registered.body);
    let client_id = registered["client_id"].as_str().expect("an identifier");
    write_as_owner(
        &database,
        &made,
        &format!("UPDATE clients SET jwks_uri = '{jwks_uri}' WHERE client_id = '{client_id}';"),
    );
    let assertion = sign_with_key(&signer, &key, &write_claims(client_id, "r-1", ISSUER));
    let answered = present(&node, &assertion);

    assert_eq!(answered.status, 401, "{}", answered.body);
    assert_eq!(publisher.take_asked(), Vec::<String>::new(), "never read");
}

/// `saffui operator` with `arguments`, on `database`, without the root key:
/// a grant seals and opens nothing.
fn grant(database: &TestDatabase, arguments: &[&str]) -> Output {
    support::saffui_command()
        .arg("operator")
        .args(arguments)
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .env_remove("SAFFUI_ROOT_KEY")
        .output()
        .expect("the saffui binary starts")
}

/// Writes `sql` in the realm of `made`, as the owner of the tables: a hand
/// in the database, behind the product.
fn write_as_owner(database: &TestDatabase, made: &Bootstrapped, sql: &str) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime for the statement")
        .block_on(async {
            let client = database
                .plan("saffui_owner")
                .connect_directly()
                .await
                .expect("a connection");
            client
                .batch_execute(&format!(
                    "BEGIN;
                     SELECT set_config('saffui.tenant', '{}', true),
                            set_config('saffui.realm', '{}', true);
                     {sql}
                     COMMIT",
                    made.tenant, made.realm
                ))
                .await
                .expect("the statement ran");
        });
}

#[test]
fn the_operator_gives_an_administrator_made_before_registration_the_right_to_open_it() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);
    // An administrator as one was made before the settings of a realm.
    write_as_owner(
        &database,
        &made,
        "UPDATE clients SET capabilities = array_remove(capabilities, 'realm:write')
         WHERE client_id = 'operator';",
    );
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, &made.secret);
    let open = || {
        send(
            &node,
            "PUT",
            SETTINGS,
            Some(&token),
            &json!({ "registration": "open" }).to_string(),
        )
    };
    assert_eq!(
        open().status,
        403,
        "nobody on the plane may grant realm:write"
    );

    let granted = grant(
        &database,
        &[
            "grant",
            "--realm",
            "acme",
            "--client",
            "operator",
            "--capability",
            "realm:write",
        ],
    );

    assert_eq!(
        granted.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&granted.stderr)
    );
    let opened = open();
    assert_eq!(opened.status, 200, "{}", opened.body);
    assert_eq!(read_json(&opened.body)["registration"], "open");
}

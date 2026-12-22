//! Journeys through the real binary: an administrator declares what an
//! application is handed back; a person signs in, and the application gets a
//! code posted by a page whose policy lets only that post run, an identity
//! token and an access token after the `#`, then a code and an identity token
//! that binds it, each verifiable with what the realm publishes. A request
//! posted is carried on to the endpoint, where the session answers it.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::ports::crypto::{Digester, SignatureAlgorithm, Signer};
use saffui_core::tokens::mint::write_half_hash;
use serde_json::{Value, json};

use crate::support::http::{read_cookie, read_header};
use crate::support::{self, database, http, node, read_json};

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
const JSON: (&str, &str) = ("Content-Type", "application/json");
const PASSWORD: &str = "correct horse battery";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CALLBACK: &str = "https://app.example.test/callback";
const TOKEN: &str = "/realms/acme/oauth2/token";

/// A parameter of what follows `separator` in an address, still encoded.
fn read_parameter(location: &str, separator: char, name: &str) -> Option<String> {
    let (_, answer) = location.split_once(separator)?;
    answer
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// The value of a hidden field of a posted answer, as the page writes it.
fn read_field(page: &str, name: &str) -> Option<String> {
    let opening = format!(r#"<input type="hidden" name="{name}" value=""#);
    page.split_once(&opening)
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value.to_owned())
}

/// The realm `acme`, the person `ada`, and the public application `spa`,
/// which an administrator declared handed back a code, an identity token
/// with a code, and an identity token with an access token.
fn prepare_realm(database: &TestDatabase) -> node::Node {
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
    let secret = String::from_utf8(created.stdout)
        .expect("text")
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is printed once")
        .to_owned();
    let node = node::Node::start(support::saffui_command(), database);
    let basic = format!("Basic {}", STANDARD.encode(format!("operator:{secret}")));
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[("Authorization", basic.as_str()), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    let bearer = format!(
        "Bearer {}",
        read_json(&granted.body)["access_token"]
            .as_str()
            .expect("a token")
    );
    let head = [JSON, ("Authorization", bearer.as_str())];
    let person = json!({ "username": "ada", "email": "ada@example.org", "password": PASSWORD });
    let created = http::send_request(
        node.data,
        "POST",
        "/admin/v1/realms/acme/users",
        &head,
        &person.to_string(),
    )
    .expect("an answer");
    assert_eq!(created.status, 201, "{}", created.body);
    let application = json!({
        "client_id": "spa",
        "scopes": ["openid", "email"],
        "redirect_uris": [CALLBACK],
        "public": true,
        "response_types": ["code", "id_token code", "id_token token"],
    });
    let created = http::send_request(
        node.data,
        "POST",
        "/admin/v1/realms/acme/clients",
        &head,
        &application.to_string(),
    )
    .expect("an answer");
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(
        read_json(&created.body)["client"]["response_types"],
        json!(["code", "code id_token", "id_token token"])
    );
    node
}

/// Where `spa` sends a browser to ask for `response_type`.
fn write_authorize_path(response_type: &str, more: &str) -> String {
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let challenge = URL_SAFE_NO_PAD.encode(digester.sha256(VERIFIER.as_bytes()));
    format!(
        "/realms/acme/oauth2/authorize?response_type={response_type}&client_id=spa\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid%20email\
         &state=xyz&nonce=n-1&code_challenge={challenge}&code_challenge_method=S256{more}"
    )
}

/// Signs `ada` in on the hosted page for `spa` asking `response_type`, and
/// returns the answer of the page.
fn sign_in(node: &node::Node, response_type: &str, more: &str) -> http::Answer {
    sign_in_at(node, &write_authorize_path(response_type, more))
}

/// Signs `ada` in on the hosted page for the request `path` asks.
fn sign_in_at(node: &node::Node, path: &str) -> http::Answer {
    let sent = http::get(node.data, path).expect("an answer");
    assert_eq!(sent.status, 303, "{}", sent.body);
    let login = read_header(&sent, "location")
        .expect("a location")
        .to_owned();
    let request = read_parameter(&login, '?', "request").expect("a pending request");
    let flow = read_cookie(&sent, "saffui_flow_").expect("a flow cookie");
    let form = format!(
        "request={request}&username=ada&password={}",
        PASSWORD.replace(' ', "+")
    );
    http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[
            FORM,
            ("Cookie", flow.as_str()),
            ("Origin", node::PUBLIC_ORIGIN),
        ],
        &form,
    )
    .expect("an answer")
}

fn exchange_code(node: &node::Node, code: &str) -> Value {
    let form = format!(
        "grant_type=authorization_code&client_id=spa&code={code}\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
    );
    let granted = http::send_request(node.data, "POST", TOKEN, &[FORM], &form).expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    read_json(&granted.body)
}

/// Verifies a token with the keys the realm publishes, and returns its
/// header and its claims.
fn verify_with_published_keys(node: &node::Node, token: &str) -> (Value, Value) {
    let key_set = read_json(
        &http::get(node.data, "/realms/acme/oauth2/jwks")
            .expect("an answer")
            .body,
    );
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let decode = |part: &str| {
        read_json(
            &String::from_utf8(URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("text"),
        )
    };
    let header = decode(parts[0]);
    let key = key_set["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|key| key["kid"] == header["kid"]))
        .expect("the key the token names is published");
    let signed = format!("{}.{}", parts[0], parts[1]);
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("base64url");
    assert_eq!(
        JoseSigner::new(open_provider().expect("a provider")).verify(
            SignatureAlgorithm::Es256,
            key,
            signed.as_bytes(),
            &signature
        ),
        Ok(true),
        "the published key verifies the token"
    );
    (header, decode(parts[1]))
}

fn write_published_half_hash(value: &str) -> String {
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    write_half_hash(&digester, SignatureAlgorithm::Es256, value).expect("a hash")
}

#[test]
fn a_code_is_posted_by_a_page_whose_policy_runs_its_script_alone_and_posts_to_the_client_alone() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database);

    let posted = sign_in(&node, "code", "&response_mode=form_post");

    assert_eq!(posted.status, 200, "{}", posted.body);
    assert!(read_header(&posted, "location").is_none());
    assert_eq!(read_header(&posted, "cache-control"), Some("no-store"));
    assert!(read_cookie(&posted, "saffui_session_acme=").is_some());
    let script = posted
        .body
        .split_once("<script>")
        .and_then(|(_, rest)| rest.split_once("</script>"))
        .map(|(script, _)| script)
        .expect("the script of the page");
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let hash = STANDARD.encode(digester.sha256(script.as_bytes()));
    assert_eq!(
        read_header(&posted, "content-security-policy"),
        Some(
            format!(
                "default-src 'none'; script-src 'sha256-{hash}'; form-action {CALLBACK}; \
                 frame-ancestors 'none'; base-uri 'none'"
            )
            .as_str()
        ),
        "a browser runs the script of the page, and the page posts to the client alone"
    );
    assert!(
        posted
            .body
            .contains(&format!(r#"<form method="post" action="{CALLBACK}">"#)),
        "{}",
        posted.body
    );
    assert_eq!(read_field(&posted.body, "state").as_deref(), Some("xyz"));
    let code = read_field(&posted.body, "code").expect("a code");
    let granted = exchange_code(&node, &code);
    assert_eq!(granted["scope"], "openid email");
}

#[test]
fn an_identity_token_and_an_access_token_come_back_after_the_hash_bound_to_each_other() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database);

    let back = sign_in(&node, "token%20id_token", "");

    assert_eq!(back.status, 303, "{}", back.body);
    let location = read_header(&back, "location").expect("a location");
    assert!(location.starts_with(&format!("{CALLBACK}#")), "{location}");
    assert!(!location.contains('?'), "nothing on the query: {location}");
    assert_eq!(
        read_parameter(location, '#', "state").as_deref(),
        Some("xyz")
    );
    assert_eq!(read_parameter(location, '#', "code"), None);
    let access_token = read_parameter(location, '#', "access_token").expect("an access token");
    let id_token = read_parameter(location, '#', "id_token").expect("an identity token");
    let (_, identity) = verify_with_published_keys(&node, &id_token);
    assert_eq!(identity["aud"], "spa");
    assert_eq!(identity["nonce"], "n-1");
    assert_eq!(
        identity["at_hash"],
        write_published_half_hash(&access_token)
    );
    let (header, access) = verify_with_published_keys(&node, &access_token);
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(access["sid"], identity["sid"]);
    let told = http::send_request(
        node.data,
        "GET",
        "/realms/acme/oauth2/userinfo",
        &[("Authorization", format!("Bearer {access_token}").as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(told.status, 200, "{}", told.body);
    assert_eq!(read_json(&told.body)["email"], "ada@example.org");
}

#[test]
fn a_code_and_the_identity_token_that_binds_it_come_back_and_the_code_is_spent_as_any() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database);

    let back = sign_in(&node, "code%20id_token", "");

    assert_eq!(back.status, 303, "{}", back.body);
    let location = read_header(&back, "location").expect("a location");
    assert!(
        location.starts_with(&format!("{CALLBACK}#code=")),
        "{location}"
    );
    let code = read_parameter(location, '#', "code").expect("a code");
    let id_token = read_parameter(location, '#', "id_token").expect("an identity token");
    let (_, identity) = verify_with_published_keys(&node, &id_token);
    assert_eq!(identity["c_hash"], write_published_half_hash(&code));
    assert!(identity.get("at_hash").is_none(), "{identity}");
    let granted = exchange_code(&node, &code);
    let (_, exchanged) =
        verify_with_published_keys(&node, granted["id_token"].as_str().expect("one"));
    assert_eq!(exchanged["sub"], identity["sub"]);
    assert_eq!(exchanged["sid"], identity["sid"]);

    let refused =
        http::get(node.data, &write_authorize_path("code%20token", "")).expect("an answer");
    assert_eq!(refused.status, 303, "{}", refused.body);
    assert_eq!(
        read_parameter(
            read_header(&refused, "location").expect("a location"),
            '#',
            "error"
        )
        .as_deref(),
        Some("unauthorized_client"),
        "a type the administrator did not declare"
    );
}

/// Percent-encodes a value for a query string.
fn encode_query_value(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[test]
fn claims_with_a_control_character_are_told_to_the_client_before_anything_is_kept() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database);

    for asked in [
        r#"{"userinfo":{"name":{"value":"A\u0000da"}}}"#,
        r#"{"userinfo":{"na\u0000me":null}}"#,
    ] {
        let path = write_authorize_path("code", &format!("&claims={}", encode_query_value(asked)));
        let sent = http::get(node.data, &path).expect("an answer");

        assert_eq!(sent.status, 303, "{asked}: {}", sent.body);
        let location = read_header(&sent, "location").expect("a location");
        assert!(location.starts_with(CALLBACK), "{location}");
        assert_eq!(
            read_parameter(location, '?', "error").as_deref(),
            Some("invalid_request"),
            "{asked}"
        );
    }
}

#[test]
fn claims_a_request_names_travel_from_its_code_to_each_token_of_the_grant_and_to_userinfo() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database);
    let asked = r#"{"id_token":{"email":null},"userinfo":{"email":{"essential":true},"email_verified":null}}"#;
    let encoded = encode_query_value(asked);
    let path = write_authorize_path("code", &format!("&claims={encoded}"))
        .replace("scope=openid%20email", "scope=openid");

    let back = sign_in_at(&node, &path);

    assert_eq!(back.status, 303, "{}", back.body);
    let location = read_header(&back, "location").expect("a location");
    let code = read_parameter(location, '?', "code").expect("a code");
    let granted = exchange_code(&node, &code);
    assert_eq!(granted["scope"], "openid", "named, not asked by scope");
    let (_, identity) =
        verify_with_published_keys(&node, granted["id_token"].as_str().expect("one"));
    assert_eq!(identity["email"], "ada@example.org");
    assert_eq!(
        identity["email_verified"], false,
        "said with the address it goes with"
    );
    let read_userinfo = |access_token: &str| {
        let told = http::send_request(
            node.data,
            "GET",
            "/realms/acme/oauth2/userinfo",
            &[("Authorization", format!("Bearer {access_token}").as_str())],
            "",
        )
        .expect("an answer");
        assert_eq!(told.status, 200, "{}", told.body);
        read_json(&told.body)
    };
    let told = read_userinfo(granted["access_token"].as_str().expect("an access token"));
    assert_eq!(told["email"], "ada@example.org");
    assert_eq!(told["email_verified"], false);

    let form = format!(
        "grant_type=refresh_token&client_id=spa&refresh_token={}",
        granted["refresh_token"].as_str().expect("a refresh token")
    );
    let renewed = http::send_request(node.data, "POST", TOKEN, &[FORM], &form).expect("an answer");
    assert_eq!(renewed.status, 200, "{}", renewed.body);
    let renewed = read_json(&renewed.body);
    let (_, again) = verify_with_published_keys(&node, renewed["id_token"].as_str().expect("one"));
    assert_eq!(again["email"], "ada@example.org", "kept with the grant");
    assert_eq!(again["auth_time"], identity["auth_time"]);
    assert_eq!(again["acr"], identity["acr"]);
    let told = read_userinfo(renewed["access_token"].as_str().expect("an access token"));
    assert_eq!(told["email_verified"], false);
}

#[test]
fn a_request_posted_is_carried_on_and_the_navigation_that_follows_gets_a_code_from_the_session() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database);
    // Asked as the browser client of `packages/saffui-js` asks for a level.
    let level = format!(
        "&response_mode=query&acr_values=1&claims={}",
        encode_query_value(r#"{"id_token":{"acr":{"essential":true,"values":["1"]}}}"#)
    );
    let signed_in = sign_in(&node, "code", &level);
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let location = read_header(&signed_in, "location").expect("a location");
    assert!(
        read_parameter(location, '?', "code").is_some(),
        "the request the browser client writes gets a code: {location}"
    );
    let session = read_cookie(&signed_in, "saffui_session_acme=").expect("a session");
    let asked = write_authorize_path("code", "");
    let (endpoint, query) = asked.split_once('?').expect("a query");

    let posted = http::send_request(
        node.data,
        "POST",
        endpoint,
        &[FORM, ("Cookie", session.as_str())],
        query,
    )
    .expect("an answer");
    assert_eq!(posted.status, 303, "{}", posted.body);
    assert_eq!(
        read_header(&posted, "location"),
        Some(asked.as_str()),
        "the request carried on as it was posted"
    );
    assert_eq!(
        read_header(&posted, "cache-control"),
        Some("no-store"),
        "the relay is kept by no cache"
    );
    assert!(read_cookie(&posted, "saffui_").is_none(), "{}", posted.head);

    let answered = http::send_request(
        node.data,
        "GET",
        &asked,
        &[("Cookie", session.as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(answered.status, 303, "{}", answered.body);
    let back = read_header(&answered, "location").expect("a location");
    let code = read_parameter(back, '?', "code").expect("a code");
    let tokens = exchange_code(&node, &code);
    assert!(tokens["id_token"].is_string(), "{tokens}");
}

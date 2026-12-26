//! A journey through the real binary, its pool one connection: an
//! application bound to push its requests is refused one it sends, pushes
//! one, and its reference leads a person through the sign-in page to a code,
//! then to tokens, once.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use saffui_core::ports::crypto::Digester;
use serde_json::json;

use crate::support::http::{read_cookie, read_header, read_parameter};
use crate::support::{self, database, http, node, read_json};

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
const JSON: (&str, &str) = ("Content-Type", "application/json");
const PASSWORD: &str = "correct horse battery";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CALLBACK: &str = "https%3A%2F%2Fapp.example.test%2Fcallback";
const TOKEN: &str = "/realms/acme/oauth2/token";

/// Asks the authorization endpoint for `portal` with `query`.
fn authorize(node: &node::Node, query: &str) -> http::Answer {
    let path = format!("/realms/acme/oauth2/authorize?client_id=portal&{query}");
    http::get(node.data, &path).expect("an answer")
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn a_pushed_request_leads_to_a_code_then_to_tokens_once_and_none_other_is_heard() {
    let database = database::create_database(EMBEDDED);
    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(created.status.code(), Some(0));
    let secret = String::from_utf8(created.stdout)
        .expect("text")
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is printed once")
        .to_owned();
    let mut command = support::saffui_command();
    command.env("SAFFUI_DATABASE_POOL_SIZE", "1");
    let node = node::Node::start(command, &database);
    let operator = format!("Basic {}", STANDARD.encode(format!("operator:{secret}")));
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[("Authorization", operator.as_str()), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    let token = read_json(&granted.body)["access_token"].clone();
    let bearer = format!("Bearer {}", token.as_str().expect("a token"));
    let head = [JSON, ("Authorization", bearer.as_str())];
    let person = json!({ "username": "ada", "password": PASSWORD });
    let users = "/admin/v1/realms/acme/users";
    let created = http::send_request(node.data, "POST", users, &head, &person.to_string());
    assert_eq!(created.expect("an answer").status, 201);
    let application = json!({
        "client_id": "portal",
        "scopes": ["openid"],
        "redirect_uris": ["https://app.example.test/callback"],
        "require_pushed_authorization_requests": true,
    });
    let clients = "/admin/v1/realms/acme/clients";
    let created = http::send_request(node.data, "POST", clients, &head, &application.to_string())
        .expect("an answer");
    assert_eq!(created.status, 201, "{}", created.body);
    let created = read_json(&created.body);
    assert_eq!(
        created["client"]["require_pushed_authorization_requests"],
        true
    );
    let secret = created["client_secret"].as_str().expect("a secret");
    let portal = format!("Basic {}", STANDARD.encode(format!("portal:{secret}")));
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let challenge = URL_SAFE_NO_PAD.encode(digester.sha256(VERIFIER.as_bytes()));
    let asked = format!(
        "response_type=code&redirect_uri={CALLBACK}&scope=openid&state=pushed\
         &code_challenge={challenge}&code_challenge_method=S256"
    );

    let sent = authorize(&node, &asked);
    let back = read_header(&sent, "location").expect("sent back");
    assert_eq!(
        read_parameter(back, "error").as_deref(),
        Some("invalid_request")
    );

    let pushed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/par",
        &[("Authorization", portal.as_str()), FORM],
        &format!("client_id=portal&{asked}"),
    )
    .expect("an answer");
    assert_eq!(pushed.status, 201, "{}", pushed.body);
    let reference = read_json(&pushed.body)["request_uri"].clone();
    let reference = reference.as_str().expect("a reference").replace(':', "%3A");
    let served = authorize(&node, &format!("request_uri={reference}&state=other"));
    assert_eq!(served.status, 303, "{}", served.body);
    let login = read_header(&served, "location").expect("a location");
    let pending = read_parameter(login, "request").expect("a pending request");
    let flow = read_cookie(&served, "saffui_flow_").expect("a flow cookie");
    let form = format!(
        "request={pending}&username=ada&password={}",
        PASSWORD.replace(' ', "+")
    );
    let head = [
        FORM,
        ("Cookie", flow.as_str()),
        ("Origin", node::PUBLIC_ORIGIN),
    ];
    let signed_in = http::send_request(node.data, "POST", "/realms/acme/login", &head, &form)
        .expect("an answer");
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let back = read_header(&signed_in, "location").expect("a location");
    assert_eq!(read_parameter(back, "state").as_deref(), Some("pushed"));
    let code = read_parameter(back, "code").expect("a code");
    let exchange = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={CALLBACK}\
         &code_verifier={VERIFIER}"
    );
    let head = [("Authorization", portal.as_str()), FORM];
    let granted = http::send_request(node.data, "POST", TOKEN, &head, &exchange);
    let granted = granted.expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    assert!(read_json(&granted.body)["id_token"].is_string());

    let again = authorize(&node, &format!("request_uri={reference}"));
    assert_eq!(again.status, 400, "{}", again.body);
    assert!(
        again.body.contains("This sign-in has expired"),
        "{}",
        again.body
    );
}

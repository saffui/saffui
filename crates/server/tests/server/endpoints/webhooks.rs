//! The webhooks of a realm through the administration plane: who may open,
//! list and close one, what each answer says, and what none repeats.

use std::sync::Arc;
use std::time::Duration;

use actix_web::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::app::App;
use saffui_core::authz::capability::Capability;
use saffui_core::settings::AddressRange;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};

use super::admin::{Answer, call, start};

const WEBHOOKS: &str = "/admin/v1/realms/acme/webhooks";
const OPENS: &[Capability] = &[Capability::EgressWrite, Capability::AuditRead];
const URL: &str = "https://Hooks.saffui.github.io:8443/in/T0KEN-of-the-path?key=T0KEN-of-the-query";

fn ask(url: &str, kinds: &[&str]) -> Value {
    json!({ "url": url, "kinds": kinds })
}

async fn send(
    product: &App,
    token: &str,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Answer {
    let body = body.map(Value::to_string);
    call(product, method, path, Some(token), body.as_deref()).await
}

async fn open(product: &App, token: &str, body: &Value) -> Answer {
    send(product, token, Method::POST, WEBHOOKS, Some(body)).await
}

async fn read(product: &App, token: &str, query: &str) -> Answer {
    let path = format!("{WEBHOOKS}{query}");
    send(product, token, Method::GET, &path, None).await
}

async fn count_listed(product: &App, token: &str) -> usize {
    let listed = read(product, token, "").await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    listed.body["items"].as_array().expect("items").len()
}

fn name_members(value: &Value) -> Vec<&str> {
    let members = value.as_object().expect("an object");
    members.keys().map(String::as_str).collect()
}

/// Asserts that an answer is the problem of `code`, and nothing more: nothing
/// of what was asked is in it.
fn assert_refused(answer: &Answer, status: StatusCode, code: &str) {
    assert_eq!(answer.status, status, "{code}: {}", answer.body);
    assert_eq!(answer.body["code"], code, "{}", answer.body);
    assert_eq!(
        name_members(&answer.body),
        ["code", "error_code", "status", "title", "type"],
        "{}",
        answer.body
    );
    let written = answer.body.to_string();
    for kept in ["T0KEN", ".saffui", "169.254", "evil"] {
        assert!(!written.contains(kept), "{written}");
    }
}

/// The realm `acme`, an administrator who opens webhooks in it, and the clock.
async fn start_with_clock() -> (App, Arc<FixedClock>, String) {
    let (product, _storage, clock) = MemoryStorage::wire_with_clock();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", OPENS).await;
    (product, clock, token)
}

#[actix_web::test]
async fn every_route_of_webhooks_asks_for_a_token_and_for_egress_write() {
    let others: Vec<Capability> = Capability::ALL
        .into_iter()
        .filter(|capability| *capability != Capability::EgressWrite)
        .collect();
    let (product, token) = start(&others).await;
    let wanted = ask(URL, &["person.created"]).to_string();
    let one = format!("{WEBHOOKS}/0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69");

    for (method, path, body) in [
        (Method::POST, WEBHOOKS, Some(wanted.as_str())),
        (Method::GET, WEBHOOKS, None),
        (Method::DELETE, one.as_str(), None),
    ] {
        let anonymous = call(&product, method.clone(), path, None, body).await;
        assert_refused(
            &anonymous,
            StatusCode::UNAUTHORIZED,
            "auth.admin_authentication_failed",
        );
        assert_eq!(anonymous.challenge.as_deref(), Some("Bearer"));
        let refused = call(&product, method, path, Some(&token), body).await;
        assert_refused(&refused, StatusCode::FORBIDDEN, "auth.capability_missing");
    }
}

/// The right to open a channel is not the right to read what it would send.
#[actix_web::test]
async fn egress_write_without_audit_read_lists_and_closes_and_opens_nothing() {
    let (product, token) = start(&[Capability::EgressWrite]).await;

    for body in [
        ask(URL, &["person.created"]),
        ask("https://169.254.169.254/", &["person.created"]),
        ask("ftp://evil.example/", &[]),
    ] {
        let refused = open(&product, &token, &body).await;
        assert_refused(&refused, StatusCode::FORBIDDEN, "auth.capability_missing");
    }
    assert_eq!(count_listed(&product, &token).await, 0);

    let acme = format!("{WEBHOOKS}/0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69");
    let closed = send(&product, &token, Method::DELETE, &acme, None).await;
    assert_refused(&closed, StatusCode::NOT_FOUND, "realm.webhook_not_found");
}

#[actix_web::test]
async fn a_webhook_is_opened_with_its_secret_shown_this_once_listed_without_it_and_closed() {
    let (product, token) = start(OPENS).await;

    let opened = open(
        &product,
        &token,
        &ask(URL, &["webhook.deleted", "person.created"]),
    )
    .await;

    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    assert_eq!(
        opened.caching,
        (Some("no-store".to_owned()), Some("no-cache".to_owned()))
    );
    assert_eq!(
        name_members(&opened.body),
        ["created_at", "created_by", "host", "id", "kinds", "secret"]
    );
    assert_eq!(opened.body["host"], "hooks.saffui.github.io:8443");
    assert_eq!(
        opened.body["kinds"],
        json!(["person.created", "webhook.deleted"])
    );
    assert_eq!(opened.body["created_by"], "operator");
    let secret = opened.body["secret"]
        .as_str()
        .expect("the secret")
        .to_owned();
    let drawn = secret.strip_prefix("whsec_").expect("its prefix");
    assert_eq!(STANDARD.decode(drawn).expect("base64").len(), 32);
    assert!(
        !opened.body.to_string().contains("T0KEN"),
        "{}",
        opened.body
    );

    let listed = read(&product, &token, "").await;
    let mut shown = opened.body.clone();
    shown.as_object_mut().expect("an object").remove("secret");
    assert_eq!(
        listed.body,
        json!({ "items": [shown] }),
        "all but its secret"
    );

    let id = opened.body["id"].as_str().expect("an identifier");
    let path = format!("{WEBHOOKS}/{id}");
    let closed = send(&product, &token, Method::DELETE, &path, None).await;
    assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
    for gone in [
        path,
        format!("{WEBHOOKS}/not-an-id"),
        format!("{WEBHOOKS}/00000000-0000-0000-0000-000000000000"),
    ] {
        let refused = send(&product, &token, Method::DELETE, &gone, None).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "realm.webhook_not_found");
    }
    assert_eq!(read(&product, &token, "").await.body["items"], json!([]));
}

#[actix_web::test]
async fn a_body_with_a_member_nobody_knows_or_without_one_is_refused_and_opens_nothing() {
    let (product, token) = start(OPENS).await;
    let kinds = json!(["person.created"]);

    for body in [
        json!({ "url": URL, "kinds": kinds, "secret": "T0KEN" }),
        json!({ "url": URL, "kinds": kinds, "enabled": true }),
        json!({ "url": URL }),
        json!({ "kinds": kinds }),
        json!({ "url": null, "kinds": kinds }),
        json!({ "url": URL, "kinds": "person.created" }),
        json!({ "url": URL, "kinds": [null] }),
        json!({}),
    ] {
        let refused = open(&product, &token, &body).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "platform.request_invalid",
        );
    }
    assert_eq!(read(&product, &token, "").await.body["items"], json!([]));
}

#[actix_web::test]
async fn a_url_that_does_not_read_is_refused_apart_from_one_that_leads_inside() {
    let (product, token) = start(OPENS).await;

    for (url, kinds) in [
        (
            "http://hooks.saffui.github.io/T0KEN",
            &["person.created"][..],
        ),
        ("https://T0KEN@hooks.saffui.github.io/", &["person.created"]),
        ("https://hooks.saffui.github.io/#T0KEN", &["person.created"]),
        ("https://2130706433/T0KEN", &["person.created"]),
        (URL, &[]),
        (URL, &["person.T0KEN"]),
        (URL, &["person.created", "person.created"]),
    ] {
        let refused = open(&product, &token, &ask(url, kinds)).await;
        assert_refused(&refused, StatusCode::BAD_REQUEST, "realm.webhook_invalid");
        assert_eq!(refused.body["error_code"], 134);
    }
    for url in [
        "https://169.254.169.254/T0KEN",
        "https://[::1]/T0KEN",
        "https://localhost/T0KEN",
        "https://hooks.example/T0KEN",
    ] {
        let refused = open(&product, &token, &ask(url, &["person.created"])).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "realm.webhook_address_refused",
        );
        assert_eq!(refused.body["error_code"], 135);
    }
    assert_eq!(read(&product, &token, "").await.body["items"], json!([]));
}

#[actix_web::test]
async fn a_range_the_operator_opened_is_one_a_webhook_may_lead_to_and_one_they_closed_is_not() {
    let (mut product, token) = start(OPENS).await;
    product.settings.egress.permit = vec![AddressRange::parse("10.1.0.0/16").expect("a range")];
    product.settings.egress.refuse = vec![AddressRange::parse("8.8.8.0/24").expect("a range")];

    let opened = open(
        &product,
        &token,
        &ask("https://10.1.0.7:8443/", &["person.created"]),
    )
    .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    assert_eq!(opened.body["host"], "10.1.0.7:8443");
    for url in ["https://169.254.169.254/", "https://8.8.8.8/"] {
        let refused = open(&product, &token, &ask(url, &["person.created"])).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "realm.webhook_address_refused",
        );
    }
}

#[actix_web::test]
async fn the_twenty_first_webhook_of_a_realm_contradicts_what_is_kept() {
    let (product, token) = start(OPENS).await;
    let wanted = ask(URL, &["person.created"]);
    for _ in 0..20 {
        let opened = open(&product, &token, &wanted).await;
        assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    }

    let refused = open(&product, &token, &wanted).await;

    assert_refused(
        &refused,
        StatusCode::CONFLICT,
        "realm.webhook_limit_reached",
    );
    assert_eq!(refused.body["error_code"], 136);
    assert_eq!(count_listed(&product, &token).await, 20, "each of them");
}

/// A bound on writes keeps the list short: it is never cut, and reads nothing.
#[actix_web::test]
async fn every_webhook_is_listed_the_oldest_first_and_no_parameter_is_read() {
    let (product, clock, token) = start_with_clock().await;
    for host in ["b", "c", "a"] {
        let url = format!("https://{host}.saffui.github.io/");
        let opened = open(&product, &token, &ask(&url, &["person.created"])).await;
        assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
        clock.advance(Duration::from_secs(1));
    }

    let listed = read(&product, &token, "").await;

    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(name_members(&listed.body), ["items"]);
    let hosts: Vec<&str> = listed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["host"].as_str().expect("a host"))
        .map(|host| host.trim_end_matches(".saffui.github.io"))
        .collect();
    assert_eq!(hosts, ["b", "c", "a"]);
    for parameter in [
        "first=0",
        "max=100",
        "count=true",
        "sort=created_at",
        "sort=host",
        "total=true",
        "host=a.saffui.github.io",
        "x",
    ] {
        let refused = read(&product, &token, &format!("?{parameter}")).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "platform.request_invalid",
        );
    }
}

#[actix_web::test]
async fn the_webhooks_of_one_realm_are_none_of_another() {
    let (product, token) = start(OPENS).await;
    let opened = open(&product, &token, &ask(URL, &["person.created"])).await;
    let id = opened.body["id"].as_str().expect("an identifier");
    let globex = create_realm(&product, "globex").await;
    let stranger = create_administrator(&product, "globex", globex, "operator", OPENS).await;

    let theirs = "/admin/v1/realms/globex/webhooks";
    let listed = send(&product, &stranger, Method::GET, theirs, None).await;
    assert_eq!(listed.body["items"], json!([]));
    let path = format!("{theirs}/{id}");
    let closed = send(&product, &stranger, Method::DELETE, &path, None).await;
    assert_refused(&closed, StatusCode::NOT_FOUND, "realm.webhook_not_found");
    let reached = read(&product, &stranger, "").await;
    assert_refused(
        &reached,
        StatusCode::UNAUTHORIZED,
        "auth.admin_authentication_failed",
    );
    assert_eq!(count_listed(&product, &token).await, 1);
}

//! The webhooks of a realm through the administration plane: who may open,
//! list and close one, what each answer says, and what none repeats.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use actix_web::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::app::App;
use saffui_core::authz::capability::Capability;
use saffui_core::events::webhooks::deliver::{Courier, Turn};
use saffui_core::events::webhooks::turns::Lane;
use saffui_core::features::Features;
use saffui_core::ports::delivery::CallFailure;
use saffui_core::ports::transport::HandshakeFailure;
use saffui_core::settings::{AddressRange, PublicOrigin};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::delivery::RecordingCaller;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};

use super::admin::{Answer, call, start};

const WEBHOOKS: &str = "/admin/v1/realms/acme/webhooks";
const STREAMS: &str = "/admin/v1/realms/acme/signal-streams";
const OPENS: &[Capability] = &[Capability::EgressWrite, Capability::AuditRead];
const OPENS_ALONE: &[Capability] = &[Capability::EgressWrite];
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

fn ask_stream(kinds: &[&str], audience: &str) -> Value {
    json!({ "url": URL, "kinds": kinds, "audience": audience })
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

/// The last rank of the chain of the realm, as the sending to the first
/// channel of its list has it.
async fn read_head(product: &App, token: &str) -> i64 {
    let listed = read(product, token, "").await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    listed.body["items"][0]["progress"]["head_rank"]
        .as_i64()
        .expect("a head")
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
    let stream = ask_stream(&["session.ended"], "https://signals.example.test").to_string();
    let one = format!("{WEBHOOKS}/0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69");
    let replay = json!({ "after": 1 }).to_string();
    let pass = json!({ "rank": 1 }).to_string();

    for (method, path, body) in [
        (Method::POST, WEBHOOKS, Some(wanted.as_str())),
        (Method::POST, STREAMS, Some(stream.as_str())),
        (Method::GET, WEBHOOKS, None),
        (Method::DELETE, one.as_str(), None),
        (Method::POST, &*format!("{one}/enable"), None),
        (
            Method::POST,
            &*format!("{one}/replay"),
            Some(replay.as_str()),
        ),
        (Method::POST, &*format!("{one}/pass"), Some(pass.as_str())),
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

/// The right to open a channel is not the right to read what it would send,
/// and what has it sent again, or names one of its events, needs both.
#[actix_web::test]
async fn egress_write_without_audit_read_lists_and_closes_and_neither_opens_nor_asks_for_more() {
    let (product, token) = start(&[Capability::EgressWrite]).await;

    for body in [
        ask(URL, &["person.created"]),
        ask("https://169.254.169.254/", &["person.created"]),
        ask("ftp://evil.example/", &[]),
    ] {
        let refused = open(&product, &token, &body).await;
        assert_refused(&refused, StatusCode::FORBIDDEN, "auth.capability_missing");
    }
    let stream = ask_stream(&["session.ended"], "https://signals.example.test");
    let refused = send(&product, &token, Method::POST, STREAMS, Some(&stream)).await;
    assert_refused(&refused, StatusCode::FORBIDDEN, "auth.capability_missing");
    assert_eq!(count_listed(&product, &token).await, 0);

    let acme = format!("{WEBHOOKS}/0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69");
    let enable = format!("{acme}/enable");
    let enabled = send(&product, &token, Method::POST, &enable, None).await;
    assert_refused(&enabled, StatusCode::FORBIDDEN, "auth.capability_missing");
    for (asked, wanted) in [
        ("replay", json!({ "after": 1 })),
        ("pass", json!({ "rank": 1 })),
    ] {
        let path = format!("{acme}/{asked}");
        let refused = send(&product, &token, Method::POST, &path, Some(&wanted)).await;
        assert_refused(&refused, StatusCode::FORBIDDEN, "auth.capability_missing");
    }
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
        [
            "created_at",
            "created_by",
            "enabled",
            "failures",
            "host",
            "id",
            "kinds",
            "progress",
            "secret"
        ]
    );
    assert_eq!(opened.body["host"], "hooks.saffui.github.io:8443");
    assert_eq!(
        opened.body["kinds"],
        json!(["person.created", "webhook.deleted"])
    );
    assert_eq!(opened.body["created_by"], "operator");
    assert_eq!(opened.body["enabled"], true);
    assert_eq!(opened.body["failures"], 0);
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
        for (method, gone) in [
            (Method::DELETE, gone.clone()),
            (Method::POST, format!("{gone}/enable")),
        ] {
            let refused = send(&product, &token, method, &gone, None).await;
            assert_refused(&refused, StatusCode::NOT_FOUND, "realm.webhook_not_found");
        }
    }
    assert_eq!(read(&product, &token, "").await.body["items"], json!([]));
}

/// It is listed and closed among the webhooks: what it alone has is its
/// audience, and what it lacks a secret.
#[actix_web::test]
async fn a_signal_stream_is_opened_without_a_secret_and_listed_with_its_audience() {
    let (product, token) = start(OPENS).await;
    let audience = "https://signals.example.test";
    let post = async |body: &Value| send(&product, &token, Method::POST, STREAMS, Some(body)).await;

    let opened = post(&ask_stream(&["session.ended"], audience)).await;

    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    assert_eq!(
        name_members(&opened.body),
        [
            "audience",
            "created_at",
            "created_by",
            "enabled",
            "failures",
            "host",
            "id",
            "kinds",
            "progress"
        ]
    );
    assert_eq!(opened.body["audience"], audience);
    assert!(!opened.body.to_string().contains("T0KEN"));
    let progress = &opened.body["progress"];
    let read_rank = |member: &str| progress[member].as_i64().expect("a rank");
    assert_eq!(read_rank("head_rank"), read_rank("start_rank") + 1);
    let listed = read(&product, &token, "").await;
    assert_eq!(listed.body, json!({ "items": [opened.body] }));

    let mut wider = ask_stream(&["session.ended"], audience);
    wider["secret"] = json!("T0KEN");
    let issuer = "https://id.example.test/realms/acme";
    for (body, code) in [
        (
            ask_stream(&["session.ended"], issuer),
            "realm.webhook_invalid",
        ),
        (
            ask_stream(&["session.ended"], "a T0KEN"),
            "realm.webhook_invalid",
        ),
        (
            ask_stream(&["person.created"], audience),
            "realm.webhook_invalid",
        ),
        (ask(URL, &["session.ended"]), "platform.request_invalid"),
        (wider, "platform.request_invalid"),
    ] {
        let refused = post(&body).await;
        assert_refused(&refused, StatusCode::BAD_REQUEST, code);
    }
    assert_eq!(count_listed(&product, &token).await, 1);
    let id = opened.body["id"].as_str().expect("an identifier");
    let path = format!("{WEBHOOKS}/{id}");
    let closed = send(&product, &token, Method::DELETE, &path, None).await;
    assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
}

/// Ranks of the chain are shown to whoever reads it, and to nobody else: an
/// administrator who closes webhooks is shown the rest, as it was.
#[actix_web::test]
async fn how_far_a_webhook_was_sent_is_shown_to_whoever_reads_the_chain_alone() {
    let (product, storage, _clock) = MemoryStorage::wire_with_clock();
    let scope = create_realm(&product, "acme").await;
    let reader = create_administrator(&product, "acme", scope, "operator", OPENS).await;
    let closes = [Capability::EgressWrite];
    let closer = create_administrator(&product, "acme", scope, "closer", &closes).await;
    let opened = open(&product, &reader, &ask(URL, &["person.created"])).await;
    let head = storage.read_head(scope.realm().as_uuid()).expect("a chain");

    let shown = read(&product, &reader, "").await.body["items"][0].clone();
    let mut hidden = read(&product, &closer, "").await.body["items"][0].clone();

    let started = json!({
        "start_rank": head,
        "reached_rank": head,
        "head_rank": head,
        "resume_asked": false,
        "pass_asked": false,
    });
    assert_eq!(opened.body["progress"], started);
    assert_eq!(shown["progress"], started);
    assert_eq!(hidden.get("progress"), None);
    hidden["progress"] = started;
    assert_eq!(hidden, shown, "and the rest");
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
    let enable = format!("{path}/enable");
    for (method, path) in [(Method::DELETE, &path), (Method::POST, &enable)] {
        let refused = send(&product, &stranger, method, path, None).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "realm.webhook_not_found");
    }
    for (asked, wanted) in [
        ("replay", json!({ "after": 1 })),
        ("pass", json!({ "rank": 1 })),
    ] {
        let path = format!("{path}/{asked}");
        let refused = send(&product, &stranger, Method::POST, &path, Some(&wanted)).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "realm.webhook_not_found");
    }
    let reached = read(&product, &stranger, "").await;
    assert_refused(
        &reached,
        StatusCode::UNAUTHORIZED,
        "auth.admin_authentication_failed",
    );
    assert_eq!(count_listed(&product, &token).await, 1);
}

/// A rank before the event that opened the webhook, or past the chain, is
/// refused by its own code; a body that does not say one, as any other.
#[actix_web::test]
async fn a_webhook_is_replayed_from_a_rank_of_its_chain_after_it_was_opened_and_no_other() {
    let (product, storage, _clock) = MemoryStorage::wire_with_clock();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", OPENS).await;
    let opened = open(&product, &token, &ask(URL, &["person.created"])).await;
    let id = opened.body["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    let delivery = storage.read_delivery(id.parse().expect("a webhook"));
    let start = delivery.expect("a delivery").cursor;
    let head = storage.read_head(scope.realm().as_uuid());
    let head = head.expect("a chain");
    let replay = format!("{WEBHOOKS}/{id}/replay");
    let post = async |path: &str, body: &Value| {
        send(&product, &token, Method::POST, path, Some(body)).await
    };

    for after in [start - 1, head + 1, -1] {
        let refused = post(&replay, &json!({ "after": after })).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "realm.webhook_replay_invalid",
        );
        assert_eq!(refused.body["error_code"], 138);
    }
    for body in [
        json!({}),
        json!({ "after": null }),
        json!({ "after": start.to_string() }),
        json!({ "after": 1.5 }),
        json!({ "after": 9_223_372_036_854_775_808_u64 }),
        json!({ "after": start, "kinds": ["person.created"] }),
    ] {
        let refused = post(&replay, &body).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "platform.request_invalid",
        );
    }
    for gone in ["not-an-id", "00000000-0000-0000-0000-000000000000"] {
        let path = format!("{WEBHOOKS}/{gone}/replay");
        let refused = post(&path, &json!({ "after": start })).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "realm.webhook_not_found");
    }
    assert_eq!(storage.read_head(scope.realm().as_uuid()), Some(head));

    let replayed = post(&replay, &json!({ "after": start })).await;

    assert_eq!(replayed.status, StatusCode::NO_CONTENT, "{}", replayed.body);
    let said = storage.read_head(scope.realm().as_uuid());
    assert_eq!(said, Some(head + 1), "said in the chain");
}

/// The rank the list shows as failing, once its receiver refused it; any
/// other is refused by its own code, and a body that does not say one, as any.
#[actix_web::test]
async fn a_webhook_passes_the_rank_its_list_shows_as_failing_and_no_other() {
    let (product, storage, _clock) = MemoryStorage::wire_with_clock();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", OPENS).await;
    let opened = open(&product, &token, &ask(URL, &["client.created"])).await;
    let id = opened.body["id"].as_str().expect("an identifier");
    let post = async |webhook: &str, body: &Value| {
        let path = format!("{WEBHOOKS}/{webhook}/pass");
        send(&product, &token, Method::POST, &path, Some(body)).await
    };
    create_administrator(&product, "acme", scope, "another", OPENS).await;
    let caller = Arc::new(RecordingCaller::default());
    caller.answer_next(422);
    let courier = Courier::new(product.clone(), storage.clone(), caller);
    courier.look(None).await.expect("a look");
    let turn = courier.send_next(Lane::Any, &AtomicBool::new(false)).await;
    assert_eq!(turn, Ok(Turn::Taken));
    let progress = async || read(&product, &token, "").await.body["items"][0]["progress"].clone();
    let failing = progress().await["failing_rank"]
        .as_i64()
        .expect("the rank refused");
    let head = storage.read_head(scope.realm().as_uuid()).expect("a chain");

    for rank in [failing - 1, failing + 1, -1] {
        let refused = post(id, &json!({ "rank": rank })).await;
        assert_refused(&refused, StatusCode::CONFLICT, "realm.webhook_pass_invalid");
        assert_eq!(refused.body["error_code"], 142);
    }
    for body in [
        json!({}),
        json!({ "rank": "1" }),
        json!({ "rank": 1, "after": 1 }),
    ] {
        let refused = post(id, &body).await;
        assert_refused(
            &refused,
            StatusCode::BAD_REQUEST,
            "platform.request_invalid",
        );
    }
    for gone in ["not-an-id", "00000000-0000-0000-0000-000000000000"] {
        let refused = post(gone, &json!({ "rank": failing })).await;
        assert_refused(&refused, StatusCode::NOT_FOUND, "realm.webhook_not_found");
    }
    assert_eq!(storage.read_head(scope.realm().as_uuid()), Some(head));

    for _ in 0..2 {
        let passed = post(id, &json!({ "rank": failing })).await;
        assert_eq!(passed.status, StatusCode::NO_CONTENT, "{}", passed.body);
    }

    let said = storage.read_head(scope.realm().as_uuid());
    assert_eq!(said, Some(head + 1), "said once in the chain");
    assert_eq!(progress().await["pass_asked"], true);
}

/// A day and an hour later, what an administrator is shown of the one webhook
/// of `acme`, and the token they come with.
struct Watched {
    product: App,
    scope: RealmScope,
    clock: Arc<FixedClock>,
    courier: Courier,
    came: usize,
}

impl Watched {
    async fn watch(&mut self) -> (Value, String) {
        self.came += 1;
        // The token of who came before expired.
        let name = format!("operator-{}", self.came);
        let token = create_administrator(&self.product, "acme", self.scope, &name, OPENS).await;
        let listed = read(&self.product, &token, "").await;
        let [shown] = &listed.body["items"].as_array().expect("items")[..] else {
            panic!("one webhook: {}", listed.body);
        };
        let mut shown = shown.clone();
        // It goes on with the chain, where each who comes is written.
        shown.as_object_mut().expect("it").remove("progress");
        (shown, token)
    }

    /// Makes the next attempt, and tells what is shown after it.
    async fn attempt(&mut self) -> Value {
        self.clock.advance(Duration::from_hours(25));
        let stopping = AtomicBool::new(false);
        self.courier.look(None).await.expect("a look");
        let turn = self.courier.send_next(Lane::Any, &stopping).await;
        assert_eq!(turn, Ok(Turn::Taken));
        self.watch().await.0
    }
}

/// Why a call failed is a word on the network of the deployment: the same is
/// shown of an address refused, of a name nobody knows, of a certificate and
/// of a silence.
#[actix_web::test]
async fn the_list_tells_the_attempts_that_failed_and_nothing_of_why_one_was_not_answered() {
    let (product, storage, clock) = MemoryStorage::wire_with_clock();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", OPENS).await;
    let opened = open(&product, &token, &ask(URL, &["client.created"])).await;
    let id = opened.body["id"].as_str().expect("an identifier");
    let caller = Arc::new(RecordingCaller::default());
    let courier = Courier::new(product.clone(), storage, caller.clone());
    let mut watched = Watched {
        product,
        scope,
        clock,
        courier,
        came: 0,
    };
    watched.watch().await;

    let mut shown_alike = Vec::new();
    for (failures, ended) in [
        (1, CallFailure::AddressRefused),
        (2, CallFailure::NameUnknown),
        (3, CallFailure::Handshake(HandshakeFailure::Untrusted)),
        (4, CallFailure::TimedOut),
    ] {
        caller.end_next(Err(ended));
        let mut shown = watched.attempt().await;
        assert_eq!(shown["failures"], failures, "{shown}");
        assert_eq!(shown["enabled"], true);
        let members = shown.as_object_mut().expect("an object");
        members.remove("failures");
        let next = members.remove("next_attempt_at").expect("an instant");
        assert!(next.as_str().is_some_and(|it| it.ends_with('Z')), "{next}");
        shown_alike.push(shown);
    }
    for shown in &shown_alike {
        assert_eq!(shown, &shown_alike[0]);
        assert_eq!(
            name_members(shown),
            ["created_at", "created_by", "enabled", "host", "id", "kinds"]
        );
    }

    // What its receiver answers is its own to tell.
    caller.answer_next(503);
    let shown = watched.attempt().await;
    assert_eq!(shown["last_status"], 503, "{shown}");
    assert_eq!(shown["failures"], 5);
    assert!(shown.get("next_attempt_at").is_some(), "{shown}");
    assert!(shown.get("disabled_because").is_none(), "{shown}");

    caller.answer_next(410);
    let shown = watched.attempt().await;
    assert_eq!(shown["enabled"], false, "{shown}");
    assert_eq!(shown["disabled_because"], "gone");
    assert_eq!(shown["last_status"], 410);
    assert!(shown.get("next_attempt_at").is_none(), "{shown}");

    // Shown as the last attempt left it until a node takes what was asked.
    let stopped = shown;
    let enable = format!("{WEBHOOKS}/{id}/enable");
    for _ in 0..2 {
        let (_, token) = watched.watch().await;
        let enabled = send(&watched.product, &token, Method::POST, &enable, None).await;
        assert_eq!(enabled.status, StatusCode::NO_CONTENT, "{}", enabled.body);
        let (shown, _) = watched.watch().await;
        assert_eq!(shown, stopped);
    }
    let shown = watched.attempt().await;
    assert_eq!(shown["enabled"], true, "{shown}");
    assert_eq!(shown["failures"], 0, "{shown}");
    assert_eq!(shown["last_status"], 204);
    assert!(shown.get("disabled_because").is_none(), "{shown}");
    assert!(shown.get("next_attempt_at").is_none(), "{shown}");
}

/// What a node told to serve no webhook answers of them, and of the signal
/// streams beside them: it opens no webhook and writes nothing of one, and
/// still shows where each leads and closes it.
#[actix_web::test]
async fn a_node_without_webhooks_opens_none_writes_nothing_and_still_lists_and_deletes_them() {
    let (mut product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", OPENS).await;
    let narrow = create_administrator(&product, "acme", scope, "narrow", OPENS_ALONE).await;
    let opened = open(&product, &token, &ask(URL, &["person.created"])).await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let webhook = opened.body["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
    product.features = Features::read("-webhooks", &origin).expect("a node that serves less");
    let head = read_head(&product, &token).await;

    let refused = open(&product, &token, &ask(URL, &["person.created"])).await;
    assert_refused(&refused, StatusCode::FORBIDDEN, "platform.feature_off");
    for (asked, wanted) in [
        ("enable", None),
        ("replay", Some(json!({ "after": 1 }))),
        ("pass", Some(json!({ "rank": 1 }))),
    ] {
        let path = format!("{WEBHOOKS}/{webhook}/{asked}");
        let answer = send(&product, &token, Method::POST, &path, wanted.as_ref()).await;
        assert_refused(&answer, StatusCode::FORBIDDEN, "platform.feature_off");
    }
    assert_eq!(read_head(&product, &token).await, head, "nothing written");

    // The caller is judged first. A creation is refused before what it asks is
    // read, and the three others once their row is found.
    let refused = open(&product, &narrow, &ask(URL, &["person.created"])).await;
    assert_refused(&refused, StatusCode::FORBIDDEN, "auth.capability_missing");
    let refused = open(&product, &token, &ask("ftp://evil.example/", &[])).await;
    assert_refused(&refused, StatusCode::FORBIDDEN, "platform.feature_off");
    let unknown = format!("{WEBHOOKS}/0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69/enable");
    let answer = send(&product, &token, Method::POST, &unknown, None).await;
    assert_refused(&answer, StatusCode::NOT_FOUND, "realm.webhook_not_found");

    // A signal stream is opened, started again, sent again and passed: this
    // switch is not of it.
    let stream = ask_stream(&["session.ended"], "https://signals.example.test");
    let stream = send(&product, &token, Method::POST, STREAMS, Some(&stream)).await;
    assert_eq!(stream.status, StatusCode::CREATED, "{}", stream.body);
    let id = stream.body["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    let enable = format!("{WEBHOOKS}/{id}/enable");
    let enabled = send(&product, &token, Method::POST, &enable, None).await;
    assert_eq!(enabled.status, StatusCode::NO_CONTENT, "{}", enabled.body);
    let replay = format!("{WEBHOOKS}/{id}/replay");
    let after = json!({ "after": stream.body["progress"]["start_rank"] });
    let played = send(&product, &token, Method::POST, &replay, Some(&after)).await;
    assert_eq!(played.status, StatusCode::NO_CONTENT, "{}", played.body);
    let pass = format!("{WEBHOOKS}/{id}/pass");
    let wanted = json!({ "rank": 1 });
    let passed = send(&product, &token, Method::POST, &pass, Some(&wanted)).await;
    assert_refused(&passed, StatusCode::CONFLICT, "realm.webhook_pass_invalid");

    // Both are still shown, and both are still closed.
    let listed = read(&product, &token, "").await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let shown: Vec<&str> = listed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["id"].as_str().expect("an identifier"))
        .collect();
    assert_eq!(shown.len(), 2, "{}", listed.body);
    assert!(shown.contains(&webhook.as_str()), "{}", listed.body);
    for closed in [&webhook, &id] {
        let path = format!("{WEBHOOKS}/{closed}");
        let answer = send(&product, &token, Method::DELETE, &path, None).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
    }
    assert_eq!(count_listed(&product, &token).await, 0);
}

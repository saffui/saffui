use actix_web::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use saffui_core::app::App as Product;
use saffui_core::audit::append::record_event;
use saffui_core::audit::{EventKind, GENESIS_HASH, hash_link};
use saffui_core::authz::capability::Capability;
use saffui_core::features::Features;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};

use super::admin::{Answer, call};

const HEAD: &str = "/admin/v1/realms/acme/audit/head";
const HEAD_TWICE: &str = "/admin/v1/realms/acme/audit/head?pq=1";
const EVENTS: &str = "/admin/v1/realms/acme/audit/events";

/// The realm `acme`, and a token of a client that holds `capabilities` in it.
async fn start(
    capabilities: &[Capability],
) -> (Product, std::sync::Arc<MemoryStorage>, RealmScope, String) {
    let (product, storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "witness", capabilities).await;
    (product, storage, scope, token)
}

async fn append(product: &Product, scope: RealmScope, payloads: impl Iterator<Item = Value>) {
    let mut work = product.storage.begin(scope).await.expect("a unit of work");
    for payload in payloads {
        record_event(product, work.as_mut(), EventKind::RealmCreated, payload)
            .await
            .expect("an event");
    }
    work.commit().await.expect("a commit");
}

async fn read(product: &Product, path: &str, token: &str) -> Answer {
    call(product, Method::GET, path, Some(token), None).await
}

fn serve(product: &Product, features: &str) -> Features {
    Features::read(features, &product.settings.public_origin).expect("a capability")
}

/// The answer of the head as it was recorded, byte for byte, before it could
/// be asked for a second signature.
const RECORDED_HEAD: &str = concat!(
    r#"{"head":"eyJhbGciOiJFUzI1NiIsImtpZCI6ImM2MjAzNmM0YjEzYjNmNzkiLCJ0eXAiOiJhdWRpdC1oZWFkK2p3dCJ9"#,
    r#".eyJpYXQiOjE3NjcyNjg4MDAsInRlbmFudF9pZCI6IjAxOWI3OTZkLWQ2N2ItNzIyMC1hODM5LTdiMWRjZGFmNmU3OCIsInJlYWxtX2lkIjoiMDE5Yjc5NmQtZDY3Yi03NmM0LTlkMTgtODAwOTQ1NGZmODhiIiwic2VxIjo1LCJoYXNoIjoiMUFBTTZCOHVWY3UzRDFPelVPQmU3aWY3QmtaQjEtTExsbzlpQU1lT1FLMCJ9"#,
    r#".krUIWGgOrK9gLMbU0Eoa7pNpgLaAdSggmar91X6vHIGStQhYaA6sr2AsxtTQShruk2mAtoB1KCCZqv3Vfq8cgQ","#,
    r#""key":{"alg":"ES256","crv":"weak","kid":"c62036c4b13b3f79""#,
    r#","kty":"OKP","use":"sig","x":"c62036c4b13b3f79038a247b731da8e5fd53d8a469cabcf0be96f3c8dd379480"}}"#,
);

#[actix_web::test]
async fn the_answer_of_a_head_is_the_one_recorded_until_its_realm_has_a_second_key() {
    let (mut product, _storage, _scope, token) = start(&[Capability::AuditRead]).await;
    for features in ["", "+double-signed-heads"] {
        product.features = serve(&product, features);
        for path in [HEAD, HEAD_TWICE] {
            assert_eq!(read(&product, path, &token).await.text, RECORDED_HEAD);
        }
    }
}

#[actix_web::test]
async fn a_head_is_told_with_a_second_signature_once_it_is_asked_and_that_lets_nobody_in() {
    let (mut product, _storage, _scope, token) =
        start(&[Capability::AuditRead, Capability::KeyWrite]).await;
    let list_members = |answer: &Answer| {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        let members = answer.body.as_object().expect("an object");
        members.keys().cloned().collect::<Vec<_>>()
    };
    let make = async |product: &Product| {
        let wanted = Some(r#"{"alg":"ML-DSA-87"}"#);
        let keys = "/admin/v1/realms/acme/keys";
        call(product, Method::POST, keys, Some(&token), wanted).await
    };
    let refused = make(&product).await;
    assert_eq!(refused.body["code"], "realm.algorithm_unknown");
    product.features = serve(&product, "+double-signed-heads");
    assert_eq!(make(&product).await.status, StatusCode::CREATED);
    for query in ["?pq=x", "?pq=256"] {
        let refused = read(&product, &format!("{HEAD}{query}"), &token).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{query}");
    }
    for query in ["", "?pq=0", "?pq=255", "?other=1"] {
        let alone = read(&product, &format!("{HEAD}{query}"), &token).await;
        assert_eq!(list_members(&alone), ["head", "key"], "{query}");
        let head = alone.body["head"].as_str().expect("a head");
        let claims = URL_SAFE_NO_PAD.decode(head.split('.').nth(1).expect("claims"));
        let claims = String::from_utf8(claims.expect("base64url")).expect("text");
        assert!(!claims.contains("pq_kid"), "{claims}");
    }
    let twice = read(&product, HEAD_TWICE, &token).await;
    assert_eq!(list_members(&twice), ["head", "key", "pq_head", "pq_key"]);

    let second = twice.body["pq_head"].as_str().expect("a head");
    let as_access = read(&product, "/realms/acme/oauth2/userinfo", second).await;
    assert_eq!(as_access.status, StatusCode::UNAUTHORIZED);
}

/// The ranks of the events an answer holds.
fn list_ranks(answer: &Answer) -> Vec<i64> {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let items = answer.body["items"].as_array().expect("a list");
    let ranks = items.iter().map(|event| event["seq"].as_i64());
    ranks.collect::<Option<_>>().expect("a rank each")
}

#[actix_web::test]
async fn whoever_reads_the_audit_and_nobody_else_reads_the_chain_of_its_realm_alone() {
    let others: Vec<Capability> = Capability::ALL
        .into_iter()
        .filter(|capability| *capability != Capability::AuditRead)
        .collect();
    let (product, _storage, _scope, without) = start(&others).await;
    let globex = create_realm(&product, "globex").await;
    let witness = [Capability::AuditRead];
    let elsewhere = create_administrator(&product, "globex", globex, "witness", &witness).await;

    for path in [HEAD, EVENTS] {
        let refused = read(&product, path, &without).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.body["code"], "auth.capability_missing", "{path}");
        let refused = read(&product, path, &elsewhere).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{path}");
        let answered = read(&product, &path.replace("acme", "globex"), &elsewhere).await;
        assert_eq!(answered.status, StatusCode::OK, "{path}");
    }

    let (tenant, realm) = (globex.tenant().as_uuid(), globex.realm().as_uuid());
    let events = read(&product, &EVENTS.replace("acme", "globex"), &elsewhere).await;
    // The realm, its two keys, the client and its token, and none of the reads above.
    assert_eq!(list_ranks(&events), [1, 2, 3, 4, 5]);
    for event in events.body["items"].as_array().expect("a list") {
        let envelope = event["envelope"].as_str().expect("a text");
        let named: Value = serde_json::from_str(envelope).expect("JSON");
        assert_eq!(named["tenant_id"], tenant.to_string());
        assert_eq!(named["realm_id"], realm.to_string());
    }
}

#[actix_web::test]
async fn a_page_of_events_is_bounded_and_refuses_what_it_does_not_read() {
    let (product, _storage, scope, token) = start(&[Capability::AuditRead]).await;
    append(
        &product,
        scope,
        (0..600).map(|round| json!({ "round": round })),
    )
    .await;

    for (query, first, held) in [
        ("", 1, 100),
        ("?after=0&max=500", 1, 500),
        ("?max=501", 1, 500),
        ("?after=7&max=3", 8, 3),
        ("?after=600&max=500", 601, 5),
        // One at least: none would say that nothing follows.
        ("?max=0", 1, 1),
        ("?after=605", 606, 0),
        ("?after=9223372036854775807", 1, 0),
    ] {
        let ranks = list_ranks(&read(&product, &format!("{EVENTS}{query}"), &token).await);
        let expected: Vec<i64> = (first..first + held).collect();
        assert_eq!(ranks, expected, "{query}");
    }
    for query in [
        "after=-1",
        "after=first",
        "max=-1",
        "max=all",
        "first=0",
        "count=true",
        "after=1&after=2",
    ] {
        let refused = read(&product, &format!("{EVENTS}?{query}"), &token).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(refused.body["code"], "platform.request_invalid", "{query}");
    }
}

#[actix_web::test]
async fn an_envelope_is_answered_as_the_very_text_that_was_hashed() {
    let (product, storage, scope, token) = start(&[Capability::AuditRead]).await;
    let written = "\" \\ \\\" \\u0041 / \n \t \u{0} \u{1f} \u{7f} \u{e9} \u{2028} \u{1f511}";
    append(
        &product,
        scope,
        [json!({ "text": written, written: [] })].into_iter(),
    )
    .await;

    let answer = read(&product, EVENTS, &token).await;

    let mut stored = Vec::new();
    storage.tamper_with_audit_chain(scope.realm(), |chain| stored.clone_from(chain));
    let items = answer.body["items"].as_array().expect("a list");
    assert_eq!(items.len(), stored.len());
    let mut previous = GENESIS_HASH.to_vec();
    for (item, stored) in items.iter().zip(&stored) {
        let envelope = item["envelope"].as_str().expect("a text").as_bytes();
        assert_eq!(envelope, stored.envelope, "the bytes the chain keeps");
        let hash = hash_link(product.digester.as_ref(), &previous, stored.seq, envelope);
        assert_eq!(item["hash"], URL_SAFE_NO_PAD.encode(hash));
        previous = hash.to_vec();
    }
    let last = items.last().expect("an event")["envelope"].as_str();
    let last: Value = serde_json::from_str(last.expect("a text")).expect("JSON");
    assert_eq!(last["payload"]["text"], written);

    let head = read(&product, HEAD, &token).await;
    assert_eq!(head.status, StatusCode::OK, "{}", head.body);
    let claims = head.body["head"]
        .as_str()
        .and_then(|jws| jws.split('.').nth(1));
    let claims = URL_SAFE_NO_PAD.decode(claims.expect("three parts"));
    let claims: Value = serde_json::from_slice(&claims.expect("base64url")).expect("JSON");
    assert_eq!(claims["hash"], URL_SAFE_NO_PAD.encode(previous));
    assert!(head.body["key"]["kid"].is_string(), "{}", head.body);
}

#[actix_web::test]
async fn a_chain_that_does_not_hold_where_it_is_read_is_a_conflict() {
    let (product, storage, scope, token) = start(&[Capability::AuditRead]).await;
    storage.tamper_with_audit_chain(scope.realm(), |chain| {
        chain.last_mut().expect("an event").envelope[0] = 0xff;
    });

    for path in [HEAD, EVENTS] {
        let refused = read(&product, path, &token).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{path}");
        assert_eq!(refused.body["code"], "realm.audit_chain_broken", "{path}");
        let (told, realm) = (refused.body.to_string(), scope.realm().as_uuid());
        assert!(!told.contains(&realm.to_string()), "{path}: {told}");
    }
}

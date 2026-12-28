//! What a node told to serve less answers in process: the registry read
//! over the plane, the pushed request endpoint neither mounted nor
//! announced, and the client no node that takes no push lets anyone make.

use actix_web::http::header::{AUTHORIZATION, CONTENT_TYPE};
use actix_web::http::{Method, StatusCode};
use actix_web::{App, test, web};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::features::{Feature, Features};
use saffui_core::settings::{PairwiseSubjects, PublicOrigin};
use saffui_core::testkit::fixtures::{create_administrator, create_application, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};
use server::api::config::register_data_plane;

use super::admin::call;

const FEATURES: &str = "/admin/v1/realms/acme/features";
const CLIENTS: &str = "/admin/v1/realms/acme/clients";

/// The capabilities of a node told `written`. Each test names one
/// capability and no other, so that what reads the wrong switch answers as
/// it did before and is caught.
fn serving(written: &str) -> Features {
    let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
    Features::read(written, &origin).expect("a node that serves less")
}

/// The realm `acme` and a token of `operator`, granted `capabilities`.
async fn start(capabilities: &[Capability]) -> (Product, String) {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", capabilities).await;
    (product, token)
}

#[actix_web::test]
async fn a_realm_reader_is_told_each_feature_and_no_other_setting() {
    let (mut product, token) = start(&[Capability::RealmRead, Capability::ClientRead]).await;
    // One on, one off, on either side of the default: the answer is read
    // capability by capability, not from one state taken for all.
    product.features = serving("-par,+session-management");

    let listed = call(&product, Method::GET, FEATURES, Some(&token), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(
        listed.body,
        json!({ "items": [
            {
                "name": "authorization",
                "stage": "stable",
                "enabled_by_default": true,
                "enabled": true,
                "lost_when_off": Feature::Authorization.describe().lost_when_off,
            },
            {
                "name": "par",
                "stage": "stable",
                "enabled_by_default": true,
                "enabled": false,
                "lost_when_off": Feature::Par.describe().lost_when_off,
            },
            {
                "name": "webhooks",
                "stage": "stable",
                "enabled_by_default": true,
                "enabled": true,
                "lost_when_off": Feature::Webhooks.describe().lost_when_off,
            },
            {
                "name": "hybrid-links",
                "stage": "stable",
                "enabled_by_default": true,
                "enabled": true,
                "lost_when_off": Feature::HybridLinks.describe().lost_when_off,
            },
            {
                "name": "session-management",
                "stage": "experimental",
                "enabled_by_default": false,
                "enabled": true,
                "lost_when_off": Feature::SessionManagement.describe().lost_when_off,
            },
            {
                "name": "email-sign-in",
                "stage": "experimental",
                "enabled_by_default": false,
                "enabled": false,
                "lost_when_off": Feature::EmailSignIn.describe().lost_when_off,
            },
            {
                "name": "double-signed-heads",
                "stage": "preview",
                "enabled_by_default": false,
                "enabled": false,
                "lost_when_off": Feature::DoubleSignedHeads.describe().lost_when_off,
            },
        ] }),
        "the state of the node answering, never the default taken for it"
    );

    let (served, _storage) = MemoryStorage::wire();
    let scope = create_realm(&served, "acme").await;
    let reader = create_administrator(&served, "acme", scope, "reader", &[Capability::RealmRead]);
    let reader = reader.await;
    let on = call(&served, Method::GET, FEATURES, Some(&reader), None).await;
    assert_eq!(
        on.body["items"]
            .as_array()
            .expect("the items")
            .iter()
            .map(|item| (item["name"].clone(), item["enabled"].clone()))
            .collect::<Vec<_>>(),
        [
            (json!("authorization"), json!(true)),
            (json!("par"), json!(true)),
            (json!("webhooks"), json!(true)),
            (json!("hybrid-links"), json!(true)),
            (json!("session-management"), json!(false)),
            (json!("email-sign-in"), json!(false)),
            (json!("double-signed-heads"), json!(false)),
        ],
        "a node told nothing serves what the registry has on by default"
    );

    let (without, token) = start(&[Capability::ClientRead]).await;
    let refused = call(&without, Method::GET, FEATURES, Some(&token), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let other = create_realm(&without, "other").await;
    let elsewhere = create_administrator(
        &without,
        "other",
        other,
        "stranger",
        &[Capability::RealmRead],
    )
    .await;
    let outside = call(&without, Method::GET, FEATURES, Some(&elsewhere), None).await;
    assert_eq!(
        outside.status,
        StatusCode::UNAUTHORIZED,
        "a token of another realm reads nothing of this one"
    );
}

#[actix_web::test]
async fn a_node_without_pushed_requests_serves_no_endpoint_and_announces_none() {
    let (mut product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let secret = create_application(
        &product,
        scope,
        "portal",
        "https://app.example.org/cb",
        false,
    )
    .await
    .expect("a secret");
    let secret = String::from_utf8(secret.expose().to_vec()).expect("a printable secret");

    let served = push(&product, &secret).await;
    assert_eq!(served.0, StatusCode::CREATED, "{:?}", served.1);
    let announced = read_discovery(&product).await;
    assert_eq!(
        announced["pushed_authorization_request_endpoint"],
        json!("https://id.example.test/realms/acme/oauth2/par")
    );

    product.features = serving("-par");
    assert!(
        product.features.enabled(Feature::Authorization),
        "this node is told one capability and no other"
    );
    let (status, body) = push(&product, &secret).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], json!("platform.route_unknown"));
    let silent = read_discovery(&product).await;
    assert_eq!(
        silent["pushed_authorization_request_endpoint"],
        Value::Null,
        "nothing is announced that is not mounted"
    );
}

#[actix_web::test]
async fn no_client_is_bound_to_push_on_a_node_that_takes_no_push() {
    let (mut product, token) = start(&[Capability::ClientWrite, Capability::EgressWrite]).await;
    let wanted = json!({
        "client_id": "bound",
        "redirect_uris": ["https://app.example.org/cb"],
        "require_pushed_authorization_requests": true,
    });
    let wanted = wanted.to_string();

    let made = call(&product, Method::POST, CLIENTS, Some(&token), Some(&wanted)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);

    product.features = serving("-par");
    assert!(
        product.features.enabled(Feature::Authorization),
        "this node is told one capability and no other"
    );
    let refused = call(&product, Method::POST, CLIENTS, Some(&token), Some(&wanted)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], json!("platform.feature_off"));

    // The refusal comes before anything is read or made for this client: a
    // set of keys that the controller of keys would refuse is never read.
    let keyed = json!({
        "client_id": "keyed",
        "redirect_uris": ["https://app.example.org/cb"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": { "keys": [] },
        "require_pushed_authorization_requests": true,
    });
    let first = call(
        &product,
        Method::POST,
        CLIENTS,
        Some(&token),
        Some(&keyed.to_string()),
    )
    .await;
    assert_eq!(
        first.body["code"],
        json!("platform.feature_off"),
        "what this node does not serve is refused before the keys are judged"
    );

    // Nor is the document of a sector fetched for it: no node waits on a
    // call out to refuse what it does not serve.
    product.settings.pairwise_subjects = PairwiseSubjects::Open;
    let paired = json!({
        "client_id": "paired",
        "redirect_uris": ["https://app.example.org/cb"],
        "subject_type": "pairwise",
        "sector_identifier_uri": "https://sector.example.org/uris.json",
        "require_pushed_authorization_requests": true,
    });
    let before = call(
        &product,
        Method::POST,
        CLIENTS,
        Some(&token),
        Some(&paired.to_string()),
    )
    .await;
    assert_eq!(
        before.body["code"],
        json!("platform.feature_off"),
        "what this node does not serve is refused before a sector is read"
    );

    let public = json!({
        "client_id": "public-bound",
        "redirect_uris": ["https://app.example.org/cb"],
        "public": true,
        "require_pushed_authorization_requests": true,
    });
    let both = call(
        &product,
        Method::POST,
        CLIENTS,
        Some(&token),
        Some(&public.to_string()),
    )
    .await;
    assert_eq!(
        both.body["code"],
        json!("platform.feature_off"),
        "the refusal names the node, not what was asked"
    );
}

/// What a node that decides nothing still lets a realm change: without
/// these a role a policy names could no longer be deleted.
#[actix_web::test]
async fn a_node_without_authorization_still_serves_the_routes_of_its_rules() {
    let (mut product, token) = start(&[
        Capability::PolicyRead,
        Capability::PolicyWrite,
        Capability::ClientWrite,
    ])
    .await;
    product.features = serving("-authorization");
    assert!(
        product.features.enabled(Feature::Par),
        "this node is told one capability and no other"
    );
    let made = call(
        &product,
        Method::POST,
        CLIENTS,
        Some(&token),
        Some(
            &json!({
                "client_id": "portal",
                "redirect_uris": ["https://app.example.org/cb"],
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);

    // The code, and not the status: a route behind the switch would be
    // refused `platform.feature_off`, and one left unmounted would answer
    // the same 404 under `platform.route_unknown`.
    for (method, path, answered, code) in [
        (
            Method::GET,
            "/admin/v1/realms/acme/clients/portal/policies",
            StatusCode::OK,
            Value::Null,
        ),
        // A realm that wrote no schema has none to read.
        (
            Method::GET,
            "/admin/v1/realms/acme/relations/schema",
            StatusCode::NO_CONTENT,
            Value::Null,
        ),
        // One that acts, read by the handler of the rules itself.
        (
            Method::DELETE,
            "/admin/v1/realms/acme/clients/portal/policies/0196f3a8-0000-7000-8000-000000000000",
            StatusCode::NOT_FOUND,
            json!("authz.policy_not_found"),
        ),
    ] {
        let answer = call(&product, method, path, Some(&token), None).await;
        assert_eq!(answer.status, answered, "{path}: {:?}", answer.body);
        assert_eq!(answer.body["code"], code, "{path}");
    }
}

/// Pushes a request of `portal`: the status, and what came back.
async fn push(product: &Product, secret: &str) -> (StatusCode, Value) {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let credentials = STANDARD.encode(format!("portal:{secret}"));
    let request = test::TestRequest::post()
        .uri("/realms/acme/oauth2/par")
        .insert_header((CONTENT_TYPE, "application/x-www-form-urlencoded"))
        .insert_header((AUTHORIZATION, format!("Basic {credentials}")))
        .set_payload(
            "response_type=code&client_id=portal\
             &redirect_uri=https%3A%2F%2Fapp.example.org%2Fcb&scope=openid&nonce=n-1\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
             &code_challenge_method=S256",
        );
    let response = test::call_service(&app, request.to_request()).await;
    let status = response.status();
    let bytes = test::read_body(response).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn read_discovery(product: &Product) -> Value {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let request = test::TestRequest::get().uri("/realms/acme/.well-known/openid-configuration");
    let response = test::call_service(&app, request.to_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = test::read_body(response).await;
    serde_json::from_slice(&bytes).expect("a document")
}

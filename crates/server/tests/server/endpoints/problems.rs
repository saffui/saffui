//! On the data plane, a refusal that neither OAuth nor the registration of
//! clients writes, nor a hosted page makes itself, is a problem (RFC 9457); a
//! refusal those write keeps their words.

use actix_web::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, WWW_AUTHENTICATE,
};
use actix_web::http::{Method, StatusCode};
use actix_web::{App, test, web};
use api::{NewClient, PROBLEM_TYPE_BASE};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::authz::capability::Capability;
use saffui_core::ports::storage::StorageUnavailable;
use saffui_core::testkit::fixtures::{create_administrator, create_realm, create_service_client};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};
use server::api::config::register_data_plane;

/// The largest JSON body the data plane reads.
const JSON_BODY_LIMIT: usize = 64 * 1024;

struct Told {
    status: StatusCode,
    media_type: Option<String>,
    challenge: Option<String>,
    body: Value,
}

/// A request to the data plane, with a bearer token when there is one.
fn ask(method: Method, path: &str, token: Option<&str>) -> test::TestRequest {
    let request = test::TestRequest::default().method(method).uri(path);
    match token {
        Some(token) => request.insert_header((AUTHORIZATION, format!("Bearer {token}"))),
        None => request,
    }
}

/// Sends `request` to the data plane, after `adjust` has changed its headers.
async fn send_adjusted(
    product: &saffui_core::app::App,
    request: test::TestRequest,
    adjust: impl FnOnce(&mut HeaderMap),
) -> Told {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let mut request = request.to_request();
    adjust(request.headers_mut());
    let response = test::call_service(&app, request).await;
    let read = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let (status, media_type, challenge) = (
        response.status(),
        read(CONTENT_TYPE),
        read(WWW_AUTHENTICATE),
    );
    let bytes = test::read_body(response).await;
    Told {
        status,
        media_type,
        challenge,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

async fn send(product: &saffui_core::app::App, request: test::TestRequest) -> Told {
    send_adjusted(product, request, |_| {}).await
}

/// Asserts that `told` is the problem of `code` under `status`, and nothing more.
fn assert_problem(told: &Told, status: StatusCode, code: &str) {
    assert_eq!(told.status, status, "{code}: {}", told.body);
    assert_eq!(
        told.media_type.as_deref(),
        Some("application/problem+json"),
        "{code}"
    );
    assert_eq!(
        told.body["type"],
        format!("{PROBLEM_TYPE_BASE}{code}"),
        "{}",
        told.body
    );
    assert_eq!(told.body["status"], status.as_u16(), "{}", told.body);
    assert_eq!(told.body["code"], code, "{}", told.body);
    let members: Vec<&String> = told.body.as_object().expect("an object").keys().collect();
    assert_eq!(
        members,
        ["code", "error_code", "status", "title", "type"],
        "neither a detail nor an instance: {}",
        told.body
    );
}

#[actix_web::test]
async fn a_refusal_of_the_administration_plane_and_of_its_guard_is_a_problem() {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let reader = create_administrator(
        &product,
        "acme",
        scope,
        "operator",
        &[Capability::ClientRead],
    )
    .await;

    let anonymous = send(&product, ask(Method::GET, "/admin/v1/realms/acme", None)).await;
    assert_problem(
        &anonymous,
        StatusCode::UNAUTHORIZED,
        "auth.admin_authentication_failed",
    );
    assert_eq!(anonymous.body["title"], "Authentication is required.");
    assert_eq!(
        anonymous.challenge.as_deref(),
        Some("Bearer"),
        "the scheme to come back with"
    );
    let forbidden = send(
        &product,
        ask(Method::GET, "/admin/v1/realms/acme", Some(&reader)),
    )
    .await;
    assert_problem(&forbidden, StatusCode::FORBIDDEN, "auth.capability_missing");
    assert_eq!(forbidden.challenge, None);
    let missing = send(
        &product,
        ask(
            Method::GET,
            "/admin/v1/realms/acme/clients/nobody",
            Some(&reader),
        ),
    )
    .await;
    assert_problem(&missing, StatusCode::NOT_FOUND, "client.not_found");
    assert_eq!(missing.body["error_code"], 308);
}

#[actix_web::test]
async fn a_refusal_of_discovery_of_the_keys_and_of_userinfo_beside_its_token_is_a_problem() {
    let (product, storage) = MemoryStorage::wire();

    for path in [
        "/realms/nobody/.well-known/openid-configuration",
        "/realms/nobody/oauth2/jwks",
    ] {
        let told = send(&product, ask(Method::GET, path, None)).await;
        assert_problem(&told, StatusCode::NOT_FOUND, "realm.not_found");
    }
    storage.fail_with(StorageUnavailable::Refused);
    let userinfo = "/realms/acme/oauth2/userinfo";
    let told = send(
        &product,
        ask(Method::GET, userinfo, Some("a.presented.token")),
    )
    .await;
    assert_problem(
        &told,
        StatusCode::SERVICE_UNAVAILABLE,
        "platform.storage_unavailable",
    );
    // The refusals of its token stay in the challenge of the Bearer scheme.
    let unasked = send(&product, ask(Method::GET, userinfo, None)).await;
    assert_eq!(unasked.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unasked.challenge.as_deref(), Some("Bearer"));
    assert_eq!((unasked.media_type, unasked.body), (None, Value::Null));
}

#[actix_web::test]
async fn a_path_or_a_method_the_data_plane_does_not_serve_is_a_problem() {
    let (product, _storage) = MemoryStorage::wire();

    for (method, path) in [
        (Method::GET, "/nowhere"),
        (Method::GET, "/admin/v1/realms/acme/nothing"),
        (Method::GET, "/realms/acme/oauth2/par"),
        (
            Method::DELETE,
            "/realms/acme/.well-known/openid-configuration",
        ),
    ] {
        let told = send(&product, ask(method, path, None)).await;
        assert_problem(&told, StatusCode::NOT_FOUND, "platform.route_unknown");
    }
}

#[actix_web::test]
async fn a_body_past_the_limit_is_413_in_another_media_type_415_and_one_that_does_not_read_400() {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(
        &product,
        "acme",
        scope,
        "operator",
        &[Capability::ClientRead, Capability::ClientWrite],
    )
    .await;
    let post = |media_type: Option<&str>, body: String| {
        let request = ask(Method::POST, "/admin/v1/realms/acme/clients", Some(&token));
        match media_type {
            Some(media_type) => request.insert_header((CONTENT_TYPE, media_type.to_owned())),
            None => request,
        }
        .set_payload(body)
    };
    let wanted = json!({ "client_id": "billing" }).to_string();
    // Valid JSON, one byte past the limit.
    let large = format!("{wanted}{}", " ".repeat(JSON_BODY_LIMIT + 1 - wanted.len()));

    let told = send(&product, post(Some("application/json"), large.clone())).await;
    assert_problem(
        &told,
        StatusCode::PAYLOAD_TOO_LARGE,
        "platform.request_too_large",
    );
    let unsaid = send_adjusted(&product, post(Some("application/json"), large), |head| {
        head.remove(CONTENT_LENGTH);
    })
    .await;
    assert_problem(
        &unsaid,
        StatusCode::PAYLOAD_TOO_LARGE,
        "platform.request_too_large",
    );
    for media_type in [Some("text/plain"), None] {
        let told = send(&product, post(media_type, wanted.clone())).await;
        assert_problem(
            &told,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "platform.media_type_unsupported",
        );
    }
    // Not JSON at all: the text of the parser says where it stopped, nothing it read.
    let told = send(
        &product,
        post(Some("application/json"), "{not json".to_owned()),
    )
    .await;
    assert_problem(&told, StatusCode::BAD_REQUEST, "platform.request_invalid");
    // Each body holds what the parser repeats in its text: the answer does not.
    for (body, repeated) in [
        (json!("not json").to_string(), "not json"),
        (
            json!({ "client_id": "other", "is_admin": true }).to_string(),
            "is_admin",
        ),
        (
            json!({ "client_id": "other", "scopes": "misplaced-value-7f3a9c" }).to_string(),
            "misplaced-value-7f3a9c",
        ),
    ] {
        let said = serde_json::from_str::<NewClient>(&body)
            .err()
            .map(|error| error.to_string());
        assert!(
            said.as_deref().is_some_and(|said| said.contains(repeated)),
            "the parser no longer repeats {repeated:?}: {said:?}"
        );
        let told = send(&product, post(Some("application/json"), body.clone())).await;
        assert_problem(&told, StatusCode::BAD_REQUEST, "platform.request_invalid");
        assert!(
            !told.body.to_string().contains(repeated),
            "{body}: {}",
            told.body
        );
    }
    let unreadable = send(
        &product,
        ask(
            Method::GET,
            "/admin/v1/realms/acme/clients?max=many",
            Some(&token),
        ),
    )
    .await;
    assert_problem(
        &unreadable,
        StatusCode::BAD_REQUEST,
        "platform.request_invalid",
    );
}

#[actix_web::test]
async fn a_schema_of_relations_refused_for_its_faults_is_a_problem_that_lists_them() {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(
        &product,
        "acme",
        scope,
        "operator",
        &[Capability::PolicyWrite],
    )
    .await;
    let put = |media_type: &str, body: String| {
        ask(
            Method::PUT,
            "/admin/v1/realms/acme/relations/schema",
            Some(&token),
        )
        .insert_header((CONTENT_TYPE, media_type.to_owned()))
        .set_payload(body)
    };
    let faulty = json!({
        "source": "definition user {}\ndefinition doc {\n  relation owner: robot\n}",
    })
    .to_string();

    let told = send(&product, put("application/json", faulty.clone())).await;
    assert_eq!(told.status, StatusCode::BAD_REQUEST, "{}", told.body);
    assert_eq!(told.media_type.as_deref(), Some("application/problem+json"));
    assert_eq!(
        told.body,
        json!({
            "type": format!("{PROBLEM_TYPE_BASE}authz.relation_schema_invalid"),
            "title": "The schema of relations has faults.",
            "status": 400,
            "code": "authz.relation_schema_invalid",
            "error_code": 910,
            "faults": [{ "line": 3, "message": "no type is named `robot`" }],
        })
    );
    let told = send(&product, put("text/plain", faulty)).await;
    assert_problem(
        &told,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "platform.media_type_unsupported",
    );
}

#[actix_web::test]
async fn a_refusal_of_the_token_endpoint_or_of_registration_keeps_its_own_words() {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let secret = create_service_client(&product, scope, "billing", &["invoices:read"]).await;
    let basic = STANDARD.encode([b"billing:".as_slice(), secret.expose()].concat());
    let grant = ask(Method::POST, "/realms/acme/oauth2/token", None)
        .insert_header((AUTHORIZATION, format!("Basic {basic}")))
        .insert_header((CONTENT_TYPE, "application/x-www-form-urlencoded"))
        .set_payload("grant_type=password");
    let register = ask(Method::POST, "/realms/acme/oauth2/register", None)
        .insert_header((CONTENT_TYPE, "application/json"))
        .set_payload(json!({ "redirect_uris": ["https://app.example.org/cb"] }).to_string());

    for (request, status, error) in [
        (grant, StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        (register, StatusCode::FORBIDDEN, "access_denied"),
    ] {
        let told = send(&product, request).await;
        assert_eq!(told.status, status, "{error}: {}", told.body);
        assert_eq!(
            told.media_type.as_deref(),
            Some("application/json"),
            "{error}"
        );
        assert_eq!(told.body["error"], error);
        let members: Vec<&String> = told.body.as_object().expect("an object").keys().collect();
        assert_eq!(members, ["error", "error_description"], "{error}");
    }
}

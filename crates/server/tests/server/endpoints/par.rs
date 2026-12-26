use actix_web::http::StatusCode;
use actix_web::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use actix_web::{App, test, web};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::testkit::fixtures::{create_application, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::Value;
use server::api::config::register_data_plane;

const PUSH: &str = "/realms/acme/oauth2/par";

/// What a push of `portal` asks, in a form: a code for its callback.
const ASKED: &str = "response_type=code&client_id=portal\
    &redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=openid&nonce=n-1\
    &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

struct Answer {
    status: StatusCode,
    caching: (Option<String>, Option<String>),
    body: Value,
}

/// A realm `acme` with the confidential application `portal`, and its secret.
async fn start() -> (saffui_core::app::App, String) {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let callback = "https://app.example.org/callback";
    let secret = create_application(&product, scope, "portal", callback, false).await;
    let secret = secret.expect("a secret").expose().to_vec();
    (
        product,
        String::from_utf8(secret).expect("a printable secret"),
    )
}

async fn push(product: &saffui_core::app::App, secret: &str, kind: &str, form: String) -> Answer {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let credentials = STANDARD.encode(format!("portal:{secret}"));
    let request = test::TestRequest::post()
        .uri(PUSH)
        .insert_header((CONTENT_TYPE, kind))
        .insert_header((AUTHORIZATION, format!("Basic {credentials}")))
        .set_payload(form);
    let response = test::call_service(&app, request.to_request()).await;
    let read = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    Answer {
        status: response.status(),
        caching: (read(CACHE_CONTROL), read(PRAGMA)),
        body: test::read_body_json(response).await,
    }
}

#[actix_web::test]
async fn a_push_is_given_a_reference_for_a_minute_that_no_cache_keeps() {
    let (product, secret) = start().await;
    let form = "application/x-www-form-urlencoded";

    for asked in [ASKED.to_owned(), format!("{ASKED}&request_uri=")] {
        let answer = push(&product, &secret, form, asked).await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
        let reference = answer.body["request_uri"].as_str().expect("a reference");
        assert_eq!(reference.len(), 77);
        assert!(reference.starts_with("urn:ietf:params:oauth:request_uri:"));
        assert_eq!(answer.body["expires_in"], 60);
        let no_cache = (Some("no-store".to_owned()), Some("no-cache".to_owned()));
        assert_eq!(answer.caching, no_cache);
    }
}

#[actix_web::test]
async fn a_form_of_24_kib_is_read_and_one_byte_more_or_a_form_that_does_not_read_is_refused() {
    let (product, secret) = start().await;
    let form = "application/x-www-form-urlencoded";
    let padded = |length: usize| {
        let padding = length - ASKED.len() - "&padding=".len();
        format!("{ASKED}&padding={}", "a".repeat(padding))
    };

    let fits = push(&product, &secret, form, padded(24 * 1024)).await;
    assert_eq!(fits.status, StatusCode::CREATED, "{}", fits.body);
    for (refused, kind, asked) in [
        ("one byte more", form, padded(24 * 1024 + 1)),
        ("a parameter twice", form, format!("{ASKED}&scope=openid")),
        ("another type", "application/json", ASKED.to_owned()),
        (
            "a reference pushed",
            form,
            format!("{ASKED}&request_uri=urn%3Aa"),
        ),
        (
            "another client named",
            form,
            ASKED.replace("client_id=portal", "client_id=other"),
        ),
        (
            "no client named",
            form,
            ASKED.replace("client_id=portal&", ""),
        ),
    ] {
        let answer = push(&product, &secret, kind, asked).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(answer.body["error"], "invalid_request", "{refused}");
    }
}

#[actix_web::test]
async fn a_push_that_proves_its_client_twice_or_whose_object_does_not_read_is_refused() {
    let (product, secret) = start().await;
    let form = "application/x-www-form-urlencoded";

    for (beside, error) in [
        (format!("client_secret={secret}"), "invalid_request"),
        ("client_assertion=a.b.c".to_owned(), "invalid_request"),
        ("client_assertion_type=a".to_owned(), "invalid_request"),
        ("request=a.b.c".to_owned(), "invalid_request_object"),
    ] {
        let refused = push(&product, &secret, form, format!("{ASKED}&{beside}")).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{beside}");
        assert_eq!(refused.body["error"], error, "{beside}");
    }
}

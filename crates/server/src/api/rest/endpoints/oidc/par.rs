//! The pushed authorization request endpoint of a realm (RFC 9126).

use actix_web::http::header::{CACHE_CONTROL, PRAGMA};
use actix_web::{HttpRequest, HttpResponse, post, web};
use saffui_core::app::App as Product;
use saffui_core::clients::authenticate::PresentedProof;
use saffui_core::error::ErrorCode;
use saffui_core::oidc::authorize::AuthorizationParameters;
use saffui_core::oidc::par::{PushRequest, push_authorization_request};
use serde::Deserialize;

use super::token::refuse_unreadable_identity;
use crate::error::render_protocol_failure;
use crate::extract::client_credentials::read_client_identity;

/// The largest form the endpoint reads, in bytes: a request object, and
/// the rest of a request beside it.
const PUSHED_FORM_LIMIT: usize = 24 * 1024;

/// What a client pushes: the parameters of the authorization endpoint, and
/// what proves the client, as at the token endpoint.
// No `Debug`: the form carries a secret.
#[derive(Deserialize)]
pub struct PushedForm {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    response_mode: Option<String>,
    prompt: Option<String>,
    max_age: Option<String>,
    id_token_hint: Option<String>,
    request: Option<String>,
    request_uri: Option<String>,
    claims: Option<String>,
    client_secret: Option<String>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
}

/// The limit of the form on this route alone, refused as the token
/// endpoint refuses its own.
fn limit_pushed_form() -> web::FormConfig {
    web::FormConfig::default()
        .limit(PUSHED_FORM_LIMIT)
        .error_handler(|error, _request| {
            let refusal = render_protocol_failure(&ErrorCode::RequestInvalid.into(), false);
            actix_web::error::InternalError::from_response(error, refusal).into()
        })
}

#[post("/realms/{realm}/oauth2/par", app_data = limit_pushed_form())]
pub async fn push_request(
    product: web::Data<Product>,
    realm: web::Path<String>,
    request: HttpRequest,
    form: web::Form<PushedForm>,
) -> HttpResponse {
    let mut form = form.into_inner();
    // Read before the identity, which leaves it out under Basic: the form
    // names its client whichever way the client proves itself.
    let named = form.client_id.clone();
    let identity = match read_client_identity(&request, form.client_id, form.client_secret.take()) {
        Ok(identity) => identity,
        Err(unreadable) => return refuse_unreadable_identity(&unreadable),
    };
    let asked_with_basic = identity.asked_with_basic;
    let pushed = push_authorization_request(
        &product,
        &realm,
        PushRequest {
            parameters: AuthorizationParameters {
                response_type: form.response_type.as_deref(),
                client_id: named.as_deref(),
                redirect_uri: form.redirect_uri.as_deref(),
                scope: form.scope.as_deref(),
                state: form.state.as_deref(),
                nonce: form.nonce.as_deref(),
                code_challenge: form.code_challenge.as_deref(),
                code_challenge_method: form.code_challenge_method.as_deref(),
                response_mode: form.response_mode.as_deref(),
                prompt: form.prompt.as_deref(),
                max_age: form.max_age.as_deref(),
                id_token_hint: form.id_token_hint.as_deref(),
                request: form.request.as_deref(),
                request_uri: form.request_uri.as_deref(),
                claims: form.claims.as_deref(),
                caller: None,
                known_browsers: &[],
            },
            claimed: identity.client_id.as_deref(),
            proof: PresentedProof {
                secret: identity.secret,
                assertion_type: form.client_assertion_type.as_deref(),
                assertion: form.client_assertion.as_deref(),
            },
        },
    )
    .await;
    match pushed {
        Ok(reference) => HttpResponse::Created()
            .insert_header((CACHE_CONTROL, "no-store"))
            .insert_header((PRAGMA, "no-cache"))
            .json(reference),
        Err(failure) => render_protocol_failure(&failure, asked_with_basic),
    }
}

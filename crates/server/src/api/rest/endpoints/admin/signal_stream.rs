//! The signal streams of a realm: webhooks that are sent signed security event
//! tokens. One is opened here, then listed, enabled, replayed, passed and
//! deleted as any webhook is.

use actix_web::{HttpResponse, post, web};
use api::NewSignalStream;
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::events::webhooks::manage;

use super::views::show_webhook;
use crate::error::render_failure;
use crate::extract::admin::Caller;
use crate::middleware::admin_guard::RequireCapability;

/// Opens a signal stream: no secret is answered, for there is none.
#[post(
    "/admin/v1/realms/{realm}/signal-streams",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn create_signal_stream(
    caller: Caller,
    product: web::Data<Product>,
    wanted: web::Json<NewSignalStream>,
) -> HttpResponse {
    let (url, kinds, audience) = (&wanted.url, &wanted.kinds, &wanted.audience);
    match manage::create_signal_stream(&product, &caller, url, kinds, audience).await {
        Ok(stream) => HttpResponse::Created().json(show_webhook(&stream)),
        Err(failure) => render_failure(&failure),
    }
}

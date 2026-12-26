//! The webhooks of a realm: where its administrators ask that its events be
//! sent. Each route asks for the right to open a channel out of the realm,
//! the list included: it shows where the channels lead.

use actix_web::http::header::{CACHE_CONTROL, PRAGMA};
use actix_web::{HttpResponse, delete, get, post, web};
use api::{CreatedWebhook, NewWebhook, NoParameters, WebhookPass, WebhookReplay};
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::events::webhooks::manage;
use uuid::Uuid;

use super::listing::answer_items;
use super::views::show_webhook;
use crate::error::render_failure;
use crate::extract::admin::Caller;
use crate::middleware::admin_guard::RequireCapability;

/// Every webhook of the realm, twenty at most, and how far the sending to
/// each went to a caller that reads the chain.
#[get(
    "/admin/v1/realms/{realm}/webhooks",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn list_webhooks(
    caller: Caller,
    product: web::Data<Product>,
    _parameters: web::Query<NoParameters>,
) -> HttpResponse {
    match manage::list_webhooks(&product, &caller).await {
        Ok(webhooks) => answer_items(webhooks.iter().map(show_webhook).collect()),
        Err(failure) => render_failure(&failure),
    }
}

#[post(
    "/admin/v1/realms/{realm}/webhooks",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn create_webhook(
    caller: Caller,
    product: web::Data<Product>,
    wanted: web::Json<NewWebhook>,
) -> HttpResponse {
    match manage::create_webhook(&product, &caller, &wanted.url, &wanted.kinds).await {
        // The one showing of the secret: it is base64 text by construction.
        Ok((webhook, secret)) => HttpResponse::Created()
            .insert_header((CACHE_CONTROL, "no-store"))
            .insert_header((PRAGMA, "no-cache"))
            .json(CreatedWebhook {
                view: show_webhook(&webhook),
                secret: String::from_utf8_lossy(secret.expose()).into_owned(),
            }),
        Err(failure) => render_failure(&failure),
    }
}

#[delete(
    "/admin/v1/realms/{realm}/webhooks/{webhook}",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn delete_webhook(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, webhook) = path.into_inner();
    let Ok(webhook) = Uuid::parse_str(&webhook) else {
        return render_failure(&Failure::new(ErrorCode::WebhookNotFound));
    };
    match manage::delete_webhook(&product, &caller, webhook).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Asks that a webhook that was stopped, whose last attempts failed or that
/// waits be sent to again from the event it was at.
#[post(
    "/admin/v1/realms/{realm}/webhooks/{webhook}/enable",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn enable_webhook(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, webhook) = path.into_inner();
    let Ok(webhook) = Uuid::parse_str(&webhook) else {
        return render_failure(&Failure::new(ErrorCode::WebhookNotFound));
    };
    match manage::enable_webhook(&product, &caller, webhook).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Has a webhook sent again each event it asks for after a rank of the chain.
#[post(
    "/admin/v1/realms/{realm}/webhooks/{webhook}/replay",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn replay_webhook(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    wanted: web::Json<WebhookReplay>,
) -> HttpResponse {
    let (_realm, webhook) = path.into_inner();
    let Ok(webhook) = Uuid::parse_str(&webhook) else {
        return render_failure(&Failure::new(ErrorCode::WebhookNotFound));
    };
    match manage::replay_webhook(&product, &caller, webhook, wanted.after).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Asks that the event a receiver keeps refusing be let go, so that what
/// follows it is sent.
#[post(
    "/admin/v1/realms/{realm}/webhooks/{webhook}/pass",
    wrap = "RequireCapability(Capability::EgressWrite)"
)]
pub async fn pass_webhook(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    wanted: web::Json<WebhookPass>,
) -> HttpResponse {
    let (_realm, webhook) = path.into_inner();
    let Ok(webhook) = Uuid::parse_str(&webhook) else {
        return render_failure(&Failure::new(ErrorCode::WebhookNotFound));
    };
    match manage::pass_webhook(&product, &caller, webhook, wanted.rank).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

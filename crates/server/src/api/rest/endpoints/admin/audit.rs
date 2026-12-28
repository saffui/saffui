use actix_web::{HttpResponse, get, web};
use api::{AuditEvent, AuditEvents, AuditHead, ChainReport, EventParameters, HeadParameters};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use saffui_core::app::App as Product;
use saffui_core::audit::store::ChainedEvent;
use saffui_core::audit::verify::{ChainBreak, ChainVerdict, verify_chain};
use saffui_core::authz::capability::Capability;
use saffui_core::chronicle::head::{sign_audit_head, sign_audit_head_twice};
use saffui_core::chronicle::page::list_events;
use saffui_core::error::{ErrorCode, Failure};

use crate::error::render_failure;
use crate::extract::admin::Caller;
use crate::middleware::admin_guard::RequireCapability;

#[get(
    "/admin/v1/realms/{realm}/audit/verification",
    wrap = "RequireCapability(Capability::AuditRead)"
)]
pub async fn verify_audit_chain(caller: Caller, product: web::Data<Product>) -> HttpResponse {
    match verify_chain(&product, caller.scope).await {
        Ok(ChainVerdict::Intact { events }) => HttpResponse::Ok().json(ChainReport {
            intact: true,
            events,
            broken_at: None,
            reason: None,
        }),
        Ok(ChainVerdict::Broken {
            at_seq,
            verified,
            reason,
        }) => HttpResponse::Ok().json(ChainReport {
            intact: false,
            events: verified,
            broken_at: Some(at_seq),
            reason: Some(
                match reason {
                    ChainBreak::Gap => "gap",
                    ChainBreak::Unlinked => "unlinked",
                    ChainBreak::Altered => "altered",
                    ChainBreak::HeadMismatch => "head_mismatch",
                }
                .to_owned(),
            ),
        }),
        Err(failure) => render_failure(&failure),
    }
}

#[get(
    "/admin/v1/realms/{realm}/audit/head",
    wrap = "RequireCapability(Capability::AuditRead)"
)]
pub async fn read_audit_head(
    caller: Caller,
    product: web::Data<Product>,
    parameters: web::Query<HeadParameters>,
) -> HttpResponse {
    let signed = if parameters.pq == Some(1) {
        sign_audit_head_twice(&product, caller.scope).await
    } else {
        let signed = sign_audit_head(&product, caller.scope).await;
        signed.map(|head| (head, None))
    };
    match signed {
        Ok((signed, second)) => {
            let (pq_head, pq_key) = second.map(|second| (second.token, second.key)).unzip();
            HttpResponse::Ok().json(AuditHead {
                head: signed.token,
                key: signed.key,
                pq_head,
                pq_key,
            })
        }
        Err(failure) => render_failure(&failure),
    }
}

#[get(
    "/admin/v1/realms/{realm}/audit/events",
    wrap = "RequireCapability(Capability::AuditRead)"
)]
pub async fn list_audit_events(
    caller: Caller,
    product: web::Data<Product>,
    parameters: web::Query<EventParameters>,
) -> HttpResponse {
    let listed = list_events(&product, caller.scope, parameters.after, parameters.max).await;
    let told = listed.and_then(|events| events.into_iter().map(tell_event).collect());
    match told {
        Ok(items) => HttpResponse::Ok().json(AuditEvents { items }),
        Err(failure) => render_failure(&failure),
    }
}

/// Tells an event with its envelope as it was hashed. The page refused one
/// that is not text, and none is ever converted with a loss.
fn tell_event(event: ChainedEvent) -> Result<AuditEvent, Failure> {
    Ok(AuditEvent {
        seq: event.seq,
        hash: URL_SAFE_NO_PAD.encode(event.hash),
        envelope: String::from_utf8(event.envelope).map_err(|_| ErrorCode::AuditChainBroken)?,
    })
}

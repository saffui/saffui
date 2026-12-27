//! What the node answering serves, and what it does not. It speaks of that
//! node alone: two nodes of one deployment may answer differently, and
//! nothing here tells how many there are or where they are.

use actix_web::{HttpResponse, get, web};
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::features::Feature;

use super::listing::answer_items;
use super::views::show_feature;
use crate::middleware::admin_guard::RequireCapability;

/// Every capability of the registry, in its order, with what this node does
/// with it. The answer is read from the registry and from the switches of
/// this node, and from nothing else: no row of the realm is read for it, and
/// the guard before it costs what it costs on every route of this plane.
/// That guard is what holds the route, so the caller it decided is not
/// taken here.
#[get(
    "/admin/v1/realms/{realm}/features",
    wrap = "RequireCapability(Capability::RealmRead)"
)]
pub async fn list_features(product: web::Data<Product>) -> HttpResponse {
    let features = product.features;
    answer_items(
        Feature::ALL
            .into_iter()
            .map(|feature| show_feature(feature, features))
            .collect(),
    )
}

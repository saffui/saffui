//! What a realm asks of every sign-in, and whether a mailed link signs in.

use actix_web::{HttpResponse, get, put, web};
use api::{NewSignInLink, NewSignInPolicy, SignInLinkView};
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::login::link::opening::{change_sign_in_link, read_sign_in_link};
use saffui_core::login::link::serves_sign_in_links;
use saffui_core::login::policy::{
    SecondFactorRule, SignInPolicy, change_sign_in_policy, read_sign_in_policy,
};

use super::views::show_sign_in_policy;
use crate::error::render_failure;
use crate::extract::admin::Caller;
use crate::middleware::admin_guard::RequireCapability;

#[get(
    "/admin/v1/realms/{realm}/settings/sign-in",
    wrap = "RequireCapability(Capability::RealmRead)"
)]
pub async fn read_sign_in_settings(caller: Caller, product: web::Data<Product>) -> HttpResponse {
    let node = product.settings.sign_in_policy;
    match read_sign_in_policy(&product, &caller).await {
        Ok(policy) => HttpResponse::Ok().json(show_sign_in_policy(&policy, node)),
        Err(failure) => render_failure(&failure),
    }
}

#[put(
    "/admin/v1/realms/{realm}/settings/sign-in",
    wrap = "RequireCapability(Capability::RealmWrite)"
)]
pub async fn write_sign_in_settings(
    caller: Caller,
    product: web::Data<Product>,
    wanted: web::Json<NewSignInPolicy>,
) -> HttpResponse {
    let wanted = wanted.into_inner();
    let written = async {
        let second_factor = SecondFactorRule::parse(&wanted.second_factor)
            .ok_or_else(|| Failure::new(ErrorCode::RealmSettingsInvalid))?;
        let policy = SignInPolicy::from_seconds(second_factor, wanted.max_authentication_age);
        change_sign_in_policy(&product, &caller, policy).await
    };
    let node = product.settings.sign_in_policy;
    match written.await {
        Ok(policy) => HttpResponse::Ok().json(show_sign_in_policy(&policy, node)),
        Err(failure) => render_failure(&failure),
    }
}

#[get(
    "/admin/v1/realms/{realm}/settings/sign-in-link",
    wrap = "RequireCapability(Capability::RealmRead)"
)]
pub async fn read_sign_in_link_settings(
    caller: Caller,
    product: web::Data<Product>,
) -> HttpResponse {
    let served = serves_sign_in_links(&product);
    match read_sign_in_link(&product, &caller).await {
        Ok(open) => HttpResponse::Ok().json(SignInLinkView { open, served }),
        Err(failure) => render_failure(&failure),
    }
}

#[put(
    "/admin/v1/realms/{realm}/settings/sign-in-link",
    wrap = "RequireCapability(Capability::RealmWrite)"
)]
pub async fn write_sign_in_link_settings(
    caller: Caller,
    product: web::Data<Product>,
    wanted: web::Json<NewSignInLink>,
) -> HttpResponse {
    let (open, served) = (wanted.open, serves_sign_in_links(&product));
    match change_sign_in_link(&product, &caller, open).await {
        Ok(()) => HttpResponse::Ok().json(SignInLinkView { open, served }),
        Err(failure) => render_failure(&failure),
    }
}

//! The mounting. Every handler is named here once, by its path under
//! `rest/endpoints/` (`health::report_liveness`), under the plane that serves
//! it. A handler that is not named here answers nowhere, and nothing but
//! `tests/server/mounted.rs` would say so.

use crate::api::rest::endpoints::health::{self, DrainFlag};
use crate::api::rest::endpoints::{account, admin, authz, login, oidc};
use crate::error::{refuse_unknown_route, refuse_unreadable_json, refuse_unreadable_query};
use crate::middleware::security_headers::protect_answers;
use actix_web::web;
use saffui_core::app::App as Product;
use saffui_core::features::Feature;

/// The largest JSON body the data plane reads, in bytes: written here, not
/// inherited, since the plane is reached before anyone is authenticated.
const JSON_BODY_LIMIT: usize = 64 * 1024;

/// Mounts the data plane. The probe paths are not on it: a probe is never
/// reachable from where traffic is.
#[expect(clippy::too_many_lines, reason = "one line per handler of the plane")]
pub fn register_data_plane(
    product: web::Data<Product>,
) -> impl Fn(&mut web::ServiceConfig) + Clone + Send + 'static {
    move |config| {
        config
            .app_data(product.clone())
            // The forms of the plane: their limit and their refusals are the
            // token's. The hosted pages read theirs after their guard.
            .app_data(oidc::token::limit_form())
            .app_data(
                web::JsonConfig::default()
                    .limit(JSON_BODY_LIMIT)
                    .error_handler(refuse_unreadable_json),
            )
            .app_data(web::QueryConfig::default().error_handler(refuse_unreadable_query))
            .service(
                // An empty prefix: the scope is there for what it wraps, not
                // for a path. Its headers go on every answer, a refusal and
                // an unknown path included.
                web::scope("")
                    .wrap(protect_answers(&product))
                    .default_service(web::to(refuse_unknown_route))
                    .configure(|routes| {
                        if product.features.enabled(Feature::SessionManagement) {
                            routes
                                .app_data(oidc::session_management::hash_frame_script(&product))
                                .service(oidc::session_management::check_session);
                        }
                        // A node that takes no pushed request answers where
                        // it has no endpoint: nothing at this path.
                        if product.features.enabled(Feature::Par) {
                            routes.service(oidc::par::push_request);
                        }
                    })
                    .service(oidc::discovery::serve_provider_metadata)
                    .service(oidc::certs::serve_key_set)
                    .service(oidc::token::grant)
                    .service(oidc::userinfo::read)
                    .service(oidc::introspect::describe_token)
                    .service(oidc::revoke::take_back_token)
                    .service(oidc::logout::begin)
                    .service(oidc::logout::relay_posted_logout)
                    .service(oidc::logout::confirm)
                    .service(oidc::authorize::begin)
                    .service(oidc::authorize::relay_posted_authorization)
                    .service(oidc::register::create_registration)
                    .service(oidc::register::read_registration)
                    .service(oidc::register::update_registration)
                    .service(oidc::register::delete_registration)
                    .service(authz::decide::ask_decision)
                    .service(login::page::show_sign_in)
                    .service(login::page::submit_sign_in)
                    .service(login::link::open_link)
                    .service(login::link::submit_link)
                    .service(login::password::show_forgotten_password)
                    .service(login::password::submit_forgotten_password)
                    .service(login::password::open_reset_link)
                    .service(login::password::submit_new_password)
                    .service(login::consent::show_consent)
                    .service(login::consent::submit_consent)
                    .service(account::authenticator::show_authenticator)
                    .service(account::authenticator::begin_enrollment)
                    .service(account::authenticator::confirm_enrollment)
                    .service(account::security_key::show_security_keys)
                    .service(account::security_key::begin_enrollment)
                    .service(account::security_key::finish_enrollment)
                    .service(account::recovery_codes::show_recovery_codes)
                    .service(account::recovery_codes::draw_codes)
                    .service(account::consent::show_consents)
                    .service(account::consent::withdraw_consent)
                    .service(account::sessions::show_sessions)
                    .service(account::sessions::end_session)
                    .service(account::email::show_email)
                    .service(account::email::send_code)
                    .service(account::email::confirm_code)
                    .service(admin::realm::read_realm)
                    .service(admin::features::list_features)
                    .service(admin::client::list_clients)
                    .service(admin::client::create_client)
                    .service(admin::client::read_client)
                    .service(admin::client::rotate_client_secret)
                    .service(admin::client::change_client_auth_method)
                    .service(admin::client::disable_client)
                    .service(admin::user::list_users)
                    .service(admin::user::create_user)
                    .service(admin::user::unlock_user)
                    .service(admin::user::disable_user)
                    .service(admin::user::enable_user)
                    .service(admin::user::remove_authenticator)
                    .service(admin::user::resume_person_codes)
                    .service(admin::user::remove_user_security_keys)
                    .service(admin::user::void_user_recovery_codes)
                    .service(admin::role::list_roles)
                    .service(admin::role::create_role)
                    .service(admin::role::delete_role)
                    .service(admin::group::list_groups)
                    .service(admin::group::create_group)
                    .service(admin::group::delete_group)
                    .service(admin::group::grant_group_role)
                    .service(admin::group::revoke_group_role)
                    .service(admin::group::add_group_member)
                    .service(admin::group::remove_group_member)
                    .service(admin::user::list_user_roles)
                    .service(admin::user::grant_user_role)
                    .service(admin::user::revoke_user_role)
                    .service(admin::user::list_user_consents)
                    .service(admin::user::withdraw_user_consent)
                    .service(admin::user::list_user_sessions)
                    .service(admin::user::end_user_session)
                    .service(admin::user::read_user_attributes)
                    .service(admin::user::replace_user_attributes)
                    .service(admin::relation::read_schema)
                    .service(admin::relation::write_schema)
                    .service(admin::relation::list_relations)
                    .service(admin::relation::write_relation)
                    .service(admin::relation::delete_relation)
                    .service(admin::relation::list_guards)
                    .service(admin::relation::write_guard)
                    .service(admin::relation::delete_guard)
                    .service(admin::policy::list_policies)
                    .service(admin::policy::create_policy)
                    .service(admin::policy::delete_policy)
                    .service(admin::client::end_registration)
                    .service(admin::settings::read_settings)
                    .service(admin::settings::write_registration_settings)
                    .service(admin::settings::write_quotas)
                    .service(admin::settings::write_mail_settings)
                    .service(admin::settings::write_password_reset_settings)
                    .service(admin::sign_in::read_sign_in_settings)
                    .service(admin::sign_in::write_sign_in_settings)
                    .service(admin::sign_in::read_sign_in_link_settings)
                    .service(admin::sign_in::write_sign_in_link_settings)
                    .service(admin::settings::list_initial_tokens)
                    .service(admin::settings::create_initial_token)
                    .service(admin::settings::delete_initial_token)
                    .service(admin::key::list_keys)
                    .service(admin::key::rotate_key)
                    .service(admin::key::retire_key)
                    .service(admin::key::remove_key)
                    .service(admin::mapper::list_mappers)
                    .service(admin::mapper::add_mapper)
                    .service(admin::mapper::remove_mapper)
                    .service(admin::audit::verify_audit_chain)
                    .service(admin::audit::read_audit_head)
                    .service(admin::audit::list_audit_events)
                    .service(admin::webhook::list_webhooks)
                    .service(admin::webhook::create_webhook)
                    .service(admin::webhook::delete_webhook)
                    .service(admin::webhook::enable_webhook)
                    .service(admin::webhook::replay_webhook)
                    .service(admin::webhook::pass_webhook)
                    .service(admin::signal_stream::create_signal_stream),
            );
    }
}

/// Mounts the operations plane, which is served from a listener of its own.
pub fn register_ops_plane(
    product: web::Data<Product>,
    drain_flag: web::Data<DrainFlag>,
) -> impl FnOnce(&mut web::ServiceConfig) {
    move |config| {
        config
            .app_data(product)
            .app_data(drain_flag)
            .service(health::report_liveness)
            .service(health::report_readiness);
    }
}

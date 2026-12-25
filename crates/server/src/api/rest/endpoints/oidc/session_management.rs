//! The frame of Session Management, served while its capability is on, and
//! the cookie of the marker a browser keeps beside its session for it.

use actix_web::http::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, SET_COOKIE};
use actix_web::{HttpRequest, HttpResponse, HttpResponseBuilder, get, web};
use askama::Template;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use saffui_core::app::App as Product;
use saffui_core::error::Failure;
use saffui_core::oidc::response::AuthorizationResponse;
use saffui_core::oidc::session_management::{
    HeldMarker, MarkerCookie, MarkerUse, TicketChange, add_session_state, choose_marker_cookie,
    is_browser_marker, read_frame_origins,
};

use super::answer::send_answer_to_client;
use crate::api::rest::endpoints::login::page::is_realm_label;
use crate::error::render_failure;
use crate::extract::cookies::read_cookie;

const SCRIPT: &str = include_str!("../../../../../templates/oidc/check_session.js");

/// The source of the script of the frame in its policy, computed once when
/// the frame is mounted.
pub(crate) struct FrameScript(String);

/// Hashes the script as the frame runs it: Askama drops the trailing
/// newline of an included template.
pub(crate) fn hash_frame_script(product: &Product) -> web::Data<FrameScript> {
    let hash = STANDARD.encode(product.digester.sha256(SCRIPT.trim_end().as_bytes()));
    web::Data::new(FrameScript(format!("'sha256-{hash}'")))
}

#[derive(Template)]
#[template(path = "oidc/check_session.html")]
struct CheckSessionPage<'a> {
    cookie: &'a str,
    origins: &'a [String],
}

/// The frame of a realm: loaded by the origins of the clients it watches,
/// and by no other page.
#[get("/realms/{realm}/oauth2/check-session")]
pub async fn check_session(
    product: web::Data<Product>,
    script: web::Data<FrameScript>,
    realm: web::Path<String>,
) -> HttpResponse {
    let origins = match read_frame_origins(&product, &realm).await {
        Ok(origins) => origins.into_iter().collect::<Vec<_>>(),
        Err(failure) => return render_failure(&failure),
    };
    let ancestors = if origins.is_empty() {
        "'none'".to_owned()
    } else {
        origins.join(" ")
    };
    let Some(cookie) = name_marker_cookie(&realm) else {
        return HttpResponse::NotFound().finish();
    };
    let Ok(page) = (CheckSessionPage {
        cookie: &cookie,
        origins: &origins,
    })
    .render() else {
        return HttpResponse::InternalServerError().finish();
    };
    let policy = format!(
        "default-src 'none'; script-src {}; form-action 'none'; base-uri 'none'; \
         frame-ancestors {ancestors}",
        script.0
    );
    HttpResponse::Ok()
        .insert_header((CONTENT_TYPE, "text/html; charset=utf-8"))
        .insert_header((CACHE_CONTROL, "no-store"))
        .insert_header(("Content-Security-Policy", policy))
        .insert_header(("Referrer-Policy", "no-referrer"))
        .body(page)
}

/// The name of the marker of a realm, `__Host-`: set over TLS alone, by
/// this host alone, and sent to the whole origin. Nothing for a name that
/// is not a realm.
fn name_marker_cookie(realm: &str) -> Option<String> {
    is_realm_label(realm).then(|| format!("__Host-saffui_browser_state_{realm}"))
}

/// What a request carries of the marker of `realm`.
fn read_held_marker(http: &HttpRequest, realm: &str) -> HeldMarker {
    let Some(name) = name_marker_cookie(realm) else {
        return HeldMarker::Absent;
    };
    match read_cookie(http, &name) {
        Some(marker) if is_browser_marker(&marker) => HeldMarker::Readable(marker),
        _ if is_cookie_sent(http, &name) => HeldMarker::Unreadable,
        _ => HeldMarker::Absent,
    }
}

fn is_cookie_sent(http: &HttpRequest, name: &str) -> bool {
    http.headers()
        .get_all(COOKIE)
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .any(|pair| {
            pair.trim()
                .split_once('=')
                .is_some_and(|(key, _)| key == name)
        })
}

/// The `Set-Cookie` of the marker of `realm`, when it changes: readable by
/// the script of the frame, sent to it as a third party, kept until the
/// browser closes.
fn write_marker_cookie(realm: &str, cookie: &MarkerCookie) -> Option<String> {
    let name = name_marker_cookie(realm)?;
    match cookie {
        MarkerCookie::Untouched => None,
        MarkerCookie::Set(marker) => {
            Some(format!("{name}={marker}; Path=/; Secure; SameSite=None"))
        }
        MarkerCookie::Expired => Some(format!("{name}=; Path=/; Secure; SameSite=None; Max-Age=0")),
    }
}

/// The `Set-Cookie` of the marker when the session of a browser changes
/// and no answer goes to a client.
///
/// # Errors
///
/// Returns the failure to draw a marker.
pub(crate) fn write_marker_change(
    product: &Product,
    http: &HttpRequest,
    realm: &str,
    ticket: TicketChange,
) -> Result<Option<String>, Failure> {
    let held = read_held_marker(http, realm);
    let cookie = choose_marker_cookie(product, ticket, &held, MarkerUse::Unused)?;
    Ok(write_marker_cookie(realm, &cookie))
}

/// Sends a browser back to a client with `answer`, and with the marker it
/// keeps after it, on which a watched answer carries its `session_state`.
pub(crate) fn send_browser_answer(
    product: &Product,
    http: &HttpRequest,
    realm: &str,
    mut response: HttpResponseBuilder,
    answer: &AuthorizationResponse,
    ticket: TicketChange,
) -> HttpResponse {
    let held = read_held_marker(http, realm);
    let cookie = match choose_marker_cookie(product, ticket, &held, MarkerUse::read(answer)) {
        Ok(cookie) => cookie,
        Err(failure) => return render_failure(&failure),
    };
    if let Some(written) = write_marker_cookie(realm, &cookie) {
        response.append_header((SET_COOKIE, written));
    }
    match add_session_state(product, answer, &held, &cookie) {
        Ok(Some(watched)) => send_answer_to_client(product, response, &watched),
        Ok(None) => send_answer_to_client(product, response, answer),
        Err(failure) => render_failure(&failure),
    }
}

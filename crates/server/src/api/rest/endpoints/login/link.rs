//! Signing in by a mailed link: the page that says one was asked for, and
//! the page a link opens, whose button alone signs in.

use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, get, post, web};
use askama::Template;
use saffui_core::app::App as Product;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::login::link::send::send_sign_in_link;
use saffui_core::login::link::spend::finish_sign_in_by_link;
use saffui_core::secret::Secret;
use serde::Deserialize;
use uuid::Uuid;

use super::page::{
    Frame, PageScript, answer_step, choose_refused_status, is_posted_from_elsewhere,
    is_realm_label, read_browser_secret, render_form, render_page, render_refusal, write_page,
};
use crate::extract::cookies::{is_served_over_tls, name_flow_cookie, read_cookie};
use crate::extract::form::read_posted_form;
use crate::middleware::caller_address::read_caller_address;

/// What the form says besides, when a link was not enough: it may be spent.
const LINK_MAY_BE_SPENT: &str = "If this link no longer works, sign in with your password, or start again from the application.";

#[derive(Template)]
#[template(path = "login/link.html")]
struct LinkPage<'a> {
    frame: Frame,
    shown: Shown<'a>,
}

enum Shown<'a> {
    /// The same whoever the address belongs to, or nobody.
    Asked {
        realm: &'a str,
        request: Uuid,
        typed: &'a str,
        until: String,
    },
    /// The button, which the script of the page lets press once it read a link.
    Opened { realm: &'a str, request: Uuid },
    /// Whatever keeps the link from signing in here.
    Unusable,
}

/// The page of a request that is gone, or of no request.
fn render_expired(product: &Product) -> HttpResponse {
    render_refusal(
        product,
        &Failure::new(ErrorCode::AuthorizationRequestExpired),
    )
}

fn render_unusable(product: &Product, status: StatusCode) -> HttpResponse {
    render_page(product, status, |frame| LinkPage {
        frame,
        shown: Shown::Unusable,
    })
}

/// Whether the page may ask for a password again after a refusal: the request
/// still waits, or may.
fn waits_still(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::StorageUnavailable
            | ErrorCode::EmailInvalid
            | ErrorCode::EmailUnsupported
            | ErrorCode::MailUnavailable
            | ErrorCode::SignInRequestsTooFrequent
            | ErrorCode::SignInLinkTooSoon
            | ErrorCode::SignInLinkNotEnough
            | ErrorCode::SignInLinkClosed
            | ErrorCode::SignInLinksSpent
    )
}

/// Whether a link may still do after a refusal: not in a closed realm, nor for
/// whom one is not enough.
fn offers_a_link(code: ErrorCode) -> bool {
    code != ErrorCode::SignInLinkClosed && code != ErrorCode::SignInLinkNotEnough
}

/// Mails a link to `typed` and says so, in the same words whoever it is.
pub(super) async fn mail_link(
    product: &Product,
    http: &HttpRequest,
    realm: &str,
    request: Uuid,
    browser_secret: &Secret,
    typed: &str,
) -> HttpResponse {
    let caller = read_caller_address(product, http);
    match send_sign_in_link(product, realm, request, browser_secret, caller, typed).await {
        Ok(until) if is_realm_label(realm) => {
            let until = format!("{:02}:{:02}", until.hour(), until.minute());
            render_page(product, StatusCode::OK, |frame| LinkPage {
                frame,
                shown: Shown::Asked {
                    realm,
                    request,
                    typed,
                    until,
                },
            })
        }
        Err(failure) if waits_still(failure.code) && is_realm_label(realm) => {
            let status = choose_refused_status(failure.code);
            let (message, offered) = (failure.code.message(), offers_a_link(failure.code));
            render_form(product, realm, request, offered, status, message)
        }
        Ok(_) => render_expired(product),
        Err(failure) => render_refusal(product, &failure),
    }
}

#[derive(Deserialize)]
pub struct LinkQuery {
    request: Option<String>,
}

// No `Debug`: the form carries the link.
#[derive(Deserialize)]
pub struct LinkForm {
    request: String,
    token: String,
}

/// The page a link opens. It reads nothing but whether the browser holds the
/// cookie of the request, and spends nothing: a mail reader that opens every
/// link of a message leaves this one as it was.
#[get("/realms/{realm}/login/link")]
pub async fn open_link(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
    query: web::Query<LinkQuery>,
) -> HttpResponse {
    let request = query
        .request
        .as_deref()
        .and_then(|text| Uuid::parse_str(text).ok())
        .filter(|_| is_realm_label(&realm));
    let Some(request) = request else {
        return render_expired(&product);
    };
    let flow_cookie = name_flow_cookie(request, is_served_over_tls(&product));
    if read_cookie(&http, &flow_cookie).is_none() {
        return render_unusable(&product, StatusCode::OK);
    }
    let shown = Shown::Opened {
        realm: &realm,
        request,
    };
    write_page(
        &product,
        StatusCode::OK,
        PageScript::MailedLink,
        &[],
        |frame| LinkPage { frame, shown },
    )
}

#[post("/realms/{realm}/login/link")]
pub async fn submit_link(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    let unusable = || render_unusable(&product, StatusCode::BAD_REQUEST);
    if is_posted_from_elsewhere(&product, &http) {
        return unusable();
    }
    let Some(form) = read_posted_form::<LinkForm>(&http, payload).await else {
        return unusable();
    };
    let presented = Secret::new(form.token.into_bytes());
    let Ok(request) = Uuid::parse_str(&form.request) else {
        return unusable();
    };
    let Some(browser_secret) = read_browser_secret(&product, &http, request) else {
        return unusable();
    };
    let caller = read_caller_address(&product, &http);
    let finished = finish_sign_in_by_link(
        &product,
        &realm,
        request,
        &browser_secret,
        &presented,
        caller,
    );
    match finished.await {
        // A link proves no password: no mark is issued, and those the browser
        // keeps stay as they are.
        Ok(step) => answer_step(&product, &http, &realm, request, step, &[]),
        Err(failure) if waits_still(failure.code) && is_realm_label(&realm) => {
            let status = choose_refused_status(failure.code);
            let message = format!("{} {LINK_MAY_BE_SPENT}", failure.code.message());
            let offered = offers_a_link(failure.code);
            render_form(&product, &realm, request, offered, status, &message)
        }
        Err(Failure {
            code: ErrorCode::SignInLinkInvalid | ErrorCode::AuthorizationRequestExpired,
            ..
        }) => unusable(),
        Err(failure) => render_refusal(&product, &failure),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use saffui_core::testkit::memory::MemoryStorage;
    use uuid::Uuid;

    use super::super::page::tests::{HOSTILE, assert_written_as_text};
    use super::{LinkPage, Shown, render_page};

    #[test]
    fn every_text_the_pages_of_a_link_show_is_written_as_text() {
        let (product, _storage) = MemoryStorage::wire();
        let asked = Shown::Asked {
            realm: HOSTILE,
            request: Uuid::nil(),
            typed: HOSTILE,
            until: HOSTILE.to_owned(),
        };
        let opened = Shown::Opened {
            realm: HOSTILE,
            request: Uuid::nil(),
        };

        for (shown, held) in [(asked, 5), (opened, 1)] {
            let page = render_page(&product, StatusCode::OK, |frame| LinkPage { frame, shown });
            assert_written_as_text(page, held);
        }
    }

    #[test]
    fn the_script_that_reads_a_link_cannot_close_its_own_element() {
        let script = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/templates/link_script.js"
        ));

        assert!(!script.to_ascii_lowercase().contains("</script"));
    }
}

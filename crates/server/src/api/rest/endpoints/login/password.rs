//! Setting a new password by a mailed link: the page that asks for one, and
//! the page it opens. Both read nothing until their form is posted.

use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, get, post, web};
use askama::Template;
use saffui_core::app::App as Product;
use saffui_core::error::{ErrorCode, ErrorKind, Failure};
use saffui_core::login::reset::ask::ask_password_reset;
use saffui_core::login::reset::replace::{admit_password_reset, finish_password_reset};
use saffui_core::login::reset::require_open_resets;
use saffui_core::secret::Secret;
use serde::Deserialize;

use super::page::{
    Frame, PageScript, is_posted_from_elsewhere, is_realm_label, render_page, render_refusal,
    write_page,
};
use crate::api::rest::endpoints::task::run_in_a_task;
use crate::extract::form::read_posted_form;
use crate::middleware::caller_address::read_caller_address;

#[derive(Template)]
#[template(path = "password/forgot.html")]
struct ForgotPage<'a> {
    frame: Frame,
    realm: &'a str,
    /// Empty when nothing was refused.
    message: &'a str,
    sent: bool,
}

#[derive(Template)]
#[template(path = "password/reset.html")]
struct ResetPage<'a> {
    frame: Frame,
    realm: &'a str,
    /// Empty when nothing was refused.
    message: &'a str,
    /// What the form holds, empty until the script reads the link: none when
    /// there is nothing left to give a password with.
    token: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "password/done.html")]
struct DonePage {
    frame: Frame,
}

// No `Debug` on either: they carry an address, a link and a password.
#[derive(Deserialize)]
pub struct ForgotForm {
    email: String,
}

#[derive(Deserialize)]
pub struct ResetForm {
    token: String,
    password: String,
    confirmation: String,
}

/// What these pages refuse before anything is read: a node closed to them,
/// then a name that is of no realm.
fn check_page(product: &Product, realm: &str) -> Result<(), Failure> {
    require_open_resets(product)?;
    if is_realm_label(realm) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RealmNotFound))
    }
}

/// The status of a page shown again with why it refused.
fn choose_status(code: ErrorCode) -> StatusCode {
    match code.kind() {
        ErrorKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn render_forgot(product: &Product, realm: &str, refused: Option<ErrorCode>) -> HttpResponse {
    let status = refused.map_or(StatusCode::OK, choose_status);
    render_page(product, status, |frame| ForgotPage {
        frame,
        realm,
        message: refused.map_or("", ErrorCode::message),
        sent: false,
    })
}

fn render_reset(
    product: &Product,
    realm: &str,
    refused: Option<ErrorCode>,
    token: Option<&str>,
) -> HttpResponse {
    let status = refused.map_or(StatusCode::OK, choose_status);
    let script = match token {
        Some(_) => PageScript::MailedLink,
        None => PageScript::Nothing,
    };
    write_page(product, status, script, &[], |frame| ResetPage {
        frame,
        realm,
        message: refused.map_or("", ErrorCode::message),
        token,
    })
}

#[get("/realms/{realm}/password/forgot")]
pub async fn show_forgotten_password(
    product: web::Data<Product>,
    realm: web::Path<String>,
) -> HttpResponse {
    match check_page(&product, &realm) {
        Ok(()) => render_forgot(&product, &realm, None),
        Err(failure) => render_refusal(&product, &failure),
    }
}

/// Answers alike whoever the address belongs to, or nobody.
#[post("/realms/{realm}/password/forgot")]
pub async fn submit_forgotten_password(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    if let Err(failure) = check_page(&product, &realm) {
        return render_refusal(&product, &failure);
    }
    if is_posted_from_elsewhere(&product, &http) {
        return render_forgot(&product, &realm, Some(ErrorCode::RequestInvalid));
    }
    let Some(form) = read_posted_form::<ForgotForm>(&http, payload).await else {
        return render_forgot(&product, &realm, Some(ErrorCode::RequestInvalid));
    };
    let typed = Secret::new(form.email.into_bytes());
    let caller = read_caller_address(&product, &http);
    match ask_password_reset(&product, &realm, caller, &typed).await {
        Ok(()) => render_page(&product, StatusCode::OK, |frame| ForgotPage {
            frame,
            realm: &realm,
            message: "",
            sent: true,
        }),
        Err(Failure {
            code:
                code @ (ErrorCode::EmailInvalid
                | ErrorCode::EmailUnsupported
                | ErrorCode::MailUnavailable
                | ErrorCode::PasswordResetsTooFrequent),
            ..
        }) => render_forgot(&product, &realm, Some(code)),
        Err(failure) => render_refusal(&product, &failure),
    }
}

/// The page a link opens. A mail reader that opens every link of a message
/// leaves this one as it was: no server is sent what comes after the `#`.
#[get("/realms/{realm}/password/reset")]
pub async fn open_reset_link(
    product: web::Data<Product>,
    realm: web::Path<String>,
) -> HttpResponse {
    match check_page(&product, &realm) {
        Ok(()) => render_reset(&product, &realm, None, Some("")),
        Err(failure) => render_refusal(&product, &failure),
    }
}

#[post("/realms/{realm}/password/reset")]
pub async fn submit_new_password(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    if let Err(failure) = check_page(&product, &realm) {
        return render_refusal(&product, &failure);
    }
    let refuse = |code| render_reset(&product, &realm, Some(code), None);
    if is_posted_from_elsewhere(&product, &http) {
        return refuse(ErrorCode::RequestInvalid);
    }
    let Some(form) = read_posted_form::<ResetForm>(&http, payload).await else {
        return refuse(ErrorCode::RequestInvalid);
    };
    let presented = Secret::new(form.token.into_bytes());
    let password = Secret::new(form.password.into_bytes());
    let confirmation = Secret::new(form.confirmation.into_bytes());
    let caller = read_caller_address(&product, &http);
    let admitted = admit_password_reset(
        &product,
        &realm,
        caller,
        &presented,
        password,
        &confirmation,
    );
    let finished = match admitted.await {
        // A link may be spent while the password is hashed: a call that is
        // cut meanwhile does not stop it.
        Ok(admitted) => {
            let app = product.get_ref().clone();
            run_in_a_task(async move { finish_password_reset(&app, admitted).await }).await
        }
        Err(failure) => Err(failure),
    };
    match finished {
        Ok(()) => render_page(&product, StatusCode::OK, |frame| DonePage { frame }),
        // Nothing was spent, and the form was read: its link is given back.
        Err(Failure {
            code:
                code @ (ErrorCode::PasswordMismatch
                | ErrorCode::PasswordUnacceptable
                | ErrorCode::HashingBusy
                | ErrorCode::MailUnavailable),
            ..
        }) => {
            let token = std::str::from_utf8(presented.expose()).ok();
            render_reset(&product, &realm, Some(code), token)
        }
        Err(failure) if failure.code == ErrorCode::PasswordResetLinkDead => refuse(failure.code),
        Err(failure) => render_refusal(&product, &failure),
    }
}

#[cfg(test)]
mod tests {
    use saffui_core::testkit::memory::MemoryStorage;

    use super::super::page::tests::{HOSTILE, assert_written_as_text};
    use super::{render_forgot, render_reset};

    #[test]
    fn every_text_the_pages_of_a_new_password_are_given_is_written_as_text() {
        let (product, _storage) = MemoryStorage::wire();
        assert_written_as_text(render_forgot(&product, HOSTILE, None), 1);
        let given_back = render_reset(&product, HOSTILE, None, Some(HOSTILE));
        assert_written_as_text(given_back, 2);
        assert_written_as_text(render_reset(&product, HOSTILE, None, None), 1);
    }
}

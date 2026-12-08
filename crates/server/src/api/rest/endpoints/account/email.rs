//! The pages on which a signed-in person proves their address: a code is
//! sent to it, and typed back.

use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, get, post, web};
use askama::Template;
use saffui_core::app::App as Product;
use saffui_core::directory::email::{
    EmailState, confirm_email_code, describe_email, send_email_code,
};
use saffui_core::error::{ErrorCode, Failure};
use serde::Deserialize;

use super::authenticator::read_ticket;
use crate::api::rest::endpoints::login::page::{
    Frame, is_posted_from_elsewhere, is_realm_label, render_page, render_refusal,
};
use crate::extract::form::read_posted_form;

// No `Debug`: the form carries a code.
#[derive(Deserialize)]
pub struct CodeForm {
    code: String,
}

/// The page of the address of a person.
#[derive(Template)]
#[template(path = "account/email.html")]
struct EmailPage<'a> {
    frame: Frame,
    shown: Shown<'a>,
}

/// What the page shows under its heading.
enum Shown<'a> {
    /// Why the page refuses, and no form.
    Refusal {
        message: &'a str,
    },
    /// The address of the person, verified.
    Verified {
        address: &'a str,
    },
    /// Their address, the offer to send a code to it, and the form that takes
    /// one that was sent already.
    Offer {
        realm: &'a str,
        address: &'a str,
    },
    /// The form that takes the code, with why the last one was refused, if
    /// it was.
    Code {
        realm: &'a str,
        message: &'a str,
    },
    Confirmed,
}

fn render_shown(product: &Product, status: StatusCode, shown: Shown<'_>) -> HttpResponse {
    render_page(product, status, |frame| EmailPage { frame, shown })
}

/// A refusal of these pages: the status of its kind, its message, no form.
fn refuse_request(product: &Product, failure: &Failure) -> HttpResponse {
    let status = match failure.code {
        ErrorCode::SessionRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::EmailMissing => StatusCode::NOT_FOUND,
        ErrorCode::EmailAlreadyVerified | ErrorCode::EmailUnsupported => StatusCode::CONFLICT,
        ErrorCode::MailUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => return render_refusal(product, failure),
    };
    let message = failure.code.message();
    render_shown(product, status, Shown::Refusal { message })
}

#[get("/realms/{realm}/account/email")]
pub async fn show_email(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
) -> HttpResponse {
    if !is_realm_label(&realm) {
        return refuse_request(&product, &Failure::new(ErrorCode::RealmNotFound));
    }
    let ticket = read_ticket(&product, &realm, &http);
    match describe_email(&product, &realm, ticket.as_ref()).await {
        Ok(EmailState::Missing) => refuse_request(&product, &Failure::new(ErrorCode::EmailMissing)),
        Ok(EmailState::Verified { address }) => {
            let address = &address;
            render_shown(&product, StatusCode::OK, Shown::Verified { address })
        }
        Ok(EmailState::Unverified { address }) => {
            let shown = Shown::Offer {
                realm: &realm,
                address: &address,
            };
            render_shown(&product, StatusCode::OK, shown)
        }
        Ok(EmailState::Unavailable) => {
            refuse_request(&product, &Failure::new(ErrorCode::MailUnavailable))
        }
        Ok(EmailState::Unsupported) => {
            refuse_request(&product, &Failure::new(ErrorCode::EmailUnsupported))
        }
        Err(failure) => refuse_request(&product, &failure),
    }
}

#[post("/realms/{realm}/account/email/code")]
pub async fn send_code(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
) -> HttpResponse {
    // The session cookie is withheld from a form another site posts: this
    // refuses such a post by name, before a code is drawn.
    if is_posted_from_elsewhere(&product, &http) || !is_realm_label(&realm) {
        return refuse_request(&product, &Failure::new(ErrorCode::SessionRequired));
    }
    let ticket = read_ticket(&product, &realm, &http);
    match send_email_code(&product, &realm, ticket.as_ref()).await {
        Ok(()) => {
            let shown = Shown::Code {
                realm: &realm,
                message: "",
            };
            render_shown(&product, StatusCode::OK, shown)
        }
        // The code sent before still proves the address: the form takes it.
        Err(failure)
            if matches!(
                failure.code,
                ErrorCode::EmailCodeTooSoon
                    | ErrorCode::EmailCodesSpent
                    | ErrorCode::EmailSessionCodesSpent
                    | ErrorCode::EmailRealmCodesSpent
            ) =>
        {
            let shown = Shown::Code {
                realm: &realm,
                message: failure.code.message(),
            };
            render_shown(&product, StatusCode::TOO_MANY_REQUESTS, shown)
        }
        Err(failure) => refuse_request(&product, &failure),
    }
}

#[post("/realms/{realm}/account/email/confirm")]
pub async fn confirm_code(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    if is_posted_from_elsewhere(&product, &http) || !is_realm_label(&realm) {
        return refuse_request(&product, &Failure::new(ErrorCode::SessionRequired));
    }
    let ticket = read_ticket(&product, &realm, &http);
    if ticket.is_none() {
        return refuse_request(&product, &Failure::new(ErrorCode::SessionRequired));
    }
    let Some(form) = read_posted_form::<CodeForm>(&http, payload).await else {
        let shown = Shown::Code {
            realm: &realm,
            message: ErrorCode::RequestInvalid.message(),
        };
        return render_shown(&product, StatusCode::BAD_REQUEST, shown);
    };
    match confirm_email_code(&product, &realm, ticket.as_ref(), &form.code).await {
        Ok(()) => render_shown(&product, StatusCode::OK, Shown::Confirmed),
        Err(failure) if failure.code == ErrorCode::EmailCodeRejected => {
            let shown = Shown::Code {
                realm: &realm,
                message: failure.code.message(),
            };
            render_shown(&product, StatusCode::UNAUTHORIZED, shown)
        }
        Err(failure) => refuse_request(&product, &failure),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use saffui_core::testkit::memory::MemoryStorage;

    use super::{Shown, render_shown};
    use crate::api::rest::endpoints::login::page::tests::{HOSTILE, assert_written_as_text};

    #[test]
    fn every_text_the_page_of_an_address_shows_is_written_as_text() {
        let (product, _storage) = MemoryStorage::wire();
        let pages = [
            (Shown::Refusal { message: HOSTILE }, 1),
            (Shown::Verified { address: HOSTILE }, 1),
            (
                Shown::Offer {
                    realm: HOSTILE,
                    address: HOSTILE,
                },
                3,
            ),
            (
                Shown::Code {
                    realm: HOSTILE,
                    message: HOSTILE,
                },
                3,
            ),
        ];

        for (shown, held) in pages {
            assert_written_as_text(render_shown(&product, StatusCode::OK, shown), held);
        }
    }
}

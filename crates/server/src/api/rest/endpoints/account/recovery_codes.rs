//! The page on which a signed-in person draws the recovery codes that stand
//! beside their second factor, with their password.

use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, get, post, web};
use askama::Template;
use saffui_core::app::App as Product;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::instant::{read_instant, write_instant};
use saffui_core::login::recovery::{
    RecoveryDraw, describe_my_recovery_codes, draw_my_recovery_codes,
};
use saffui_core::login::session::SessionTicket;
use saffui_core::login::store::RecoveryCodes;
use saffui_core::secret::Secret;
use serde::Deserialize;

use super::authenticator::{read_marks, read_ticket};
use crate::api::rest::endpoints::login::page::{
    Frame, is_posted_from_elsewhere, is_realm_label, render_page, render_refusal,
};
use crate::extract::form::read_posted_form;
use crate::middleware::caller_address::read_caller_address;

/// What the form says of the draw its page showed, when none was made yet.
const NEVER_DRAWN: &str = "none";

const CHANGED_MEANWHILE: &str =
    "Nothing was drawn: your recovery codes changed since this page was shown.";

// No `Debug`: the form carries a password.
#[derive(Deserialize)]
pub struct DrawForm {
    password: Option<String>,
    drawn: String,
}

/// The page of the recovery codes.
#[derive(Template)]
#[template(path = "account/recovery_codes.html")]
struct RecoveryCodesPage<'a> {
    frame: Frame,
    shown: Shown<'a>,
}

/// What the page shows under its heading.
enum Shown<'a> {
    /// Why the page refuses, and no form.
    Refusal { message: &'a str },
    /// The set as it stands and the form that draws one, with why nothing
    /// was drawn, when a draw was asked.
    Standing {
        realm: &'a str,
        message: &'a str,
        left: Option<u32>,
        drawn: &'a str,
    },
    /// The form again, with why the last password was refused, when it was.
    Password {
        realm: &'a str,
        message: &'a str,
        drawn: &'a str,
    },
    /// The codes, shown once.
    Drawn { codes: &'a [String] },
}

fn render_shown(product: &Product, status: StatusCode, shown: Shown<'_>) -> HttpResponse {
    render_page(product, status, |frame| RecoveryCodesPage { frame, shown })
}

/// A refusal of this page: the status of its kind, its message, no form.
fn refuse_request(product: &Product, failure: &Failure) -> HttpResponse {
    let status = match failure.code {
        ErrorCode::SessionRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::RecoveryCodesNeedFactor => StatusCode::CONFLICT,
        _ => return render_refusal(product, failure),
    };
    let message = failure.code.message();
    render_shown(product, status, Shown::Refusal { message })
}

/// The draw of a set as the form of its page sends it back, exact to the
/// microsecond the set is dated to.
fn write_drawn(set: Option<&RecoveryCodes>) -> String {
    set.map_or_else(|| NEVER_DRAWN.to_owned(), |set| write_instant(set.drawn_at))
}

/// Shows the set of the person signed in as it stands.
async fn show_standing(
    product: &Product,
    realm: &str,
    ticket: Option<&SessionTicket>,
    status: StatusCode,
    message: &str,
) -> HttpResponse {
    match describe_my_recovery_codes(product, realm, ticket).await {
        Ok(set) => {
            let shown = Shown::Standing {
                realm,
                message,
                left: set.as_ref().map(|set| set.left),
                drawn: &write_drawn(set.as_ref()),
            };
            render_shown(product, status, shown)
        }
        Err(failure) => refuse_request(product, &failure),
    }
}

#[get("/realms/{realm}/account/recovery-codes")]
pub async fn show_recovery_codes(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
) -> HttpResponse {
    if !is_realm_label(&realm) {
        return refuse_request(&product, &Failure::new(ErrorCode::RealmNotFound));
    }
    let ticket = read_ticket(&product, &realm, &http);
    show_standing(&product, &realm, ticket.as_ref(), StatusCode::OK, "").await
}

#[post("/realms/{realm}/account/recovery-codes")]
pub async fn draw_codes(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    // The session cookie is withheld from a form another site posts: this
    // refuses such a post by name, before its form is read.
    if is_posted_from_elsewhere(&product, &http) || !is_realm_label(&realm) {
        return refuse_request(&product, &Failure::new(ErrorCode::SessionRequired));
    }
    let ticket = read_ticket(&product, &realm, &http);
    if ticket.is_none() {
        return refuse_request(&product, &Failure::new(ErrorCode::SessionRequired));
    }
    let invalid = || refuse_request(&product, &Failure::new(ErrorCode::RequestInvalid));
    let Some(form) = read_posted_form::<DrawForm>(&http, payload).await else {
        return invalid();
    };
    let shown = read_instant(&form.drawn);
    if shown.is_none() && form.drawn != NEVER_DRAWN {
        return invalid();
    }
    let password = form.password.map(|typed| Secret::new(typed.into_bytes()));
    let caller = read_caller_address(&product, &http);
    let marks = read_marks(&product, &realm, &http);
    let ticket = ticket.as_ref();
    let drawn =
        draw_my_recovery_codes(&product, &realm, ticket, password, shown, caller, &marks).await;
    let ask_again = |status, message| {
        let shown = Shown::Password {
            realm: &realm,
            message,
            drawn: &form.drawn,
        };
        render_shown(&product, status, shown)
    };
    match drawn {
        Ok(RecoveryDraw::Drawn(codes)) => {
            // Shown once, on a page no cache keeps.
            let codes: Vec<String> = codes
                .iter()
                .map(|code| String::from_utf8_lossy(code.expose()).into_owned())
                .collect();
            render_shown(&product, StatusCode::OK, Shown::Drawn { codes: &codes })
        }
        Ok(RecoveryDraw::PasswordAsked) => ask_again(StatusCode::OK, ""),
        Err(failure) => match failure.code {
            ErrorCode::SignInFailed => ask_again(StatusCode::UNAUTHORIZED, failure.code.message()),
            ErrorCode::HashingBusy => {
                ask_again(StatusCode::SERVICE_UNAVAILABLE, failure.code.message())
            }
            ErrorCode::Conflict => {
                let status = StatusCode::CONFLICT;
                show_standing(&product, &realm, ticket, status, CHANGED_MEANWHILE).await
            }
            _ => refuse_request(&product, &failure),
        },
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use saffui_core::testkit::memory::MemoryStorage;

    use super::{Shown, render_shown};
    use crate::api::rest::endpoints::login::page::tests::{HOSTILE, assert_written_as_text};

    #[test]
    fn every_text_the_page_of_recovery_codes_shows_is_written_as_text() {
        let (product, _storage) = MemoryStorage::wire();
        let codes = [HOSTILE.to_owned(), HOSTILE.to_owned()];
        let standing = |left| Shown::Standing {
            realm: HOSTILE,
            message: HOSTILE,
            left,
            drawn: HOSTILE,
        };
        let password = Shown::Password {
            realm: HOSTILE,
            message: HOSTILE,
            drawn: HOSTILE,
        };
        let pages = [
            (Shown::Refusal { message: HOSTILE }, 1),
            (standing(None), 3),
            (standing(Some(0)), 4),
            (password, 3),
            (Shown::Drawn { codes: &codes }, 2),
        ];

        for (shown, held) in pages {
            assert_written_as_text(render_shown(&product, StatusCode::OK, shown), held);
        }
    }
}

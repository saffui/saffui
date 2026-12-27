//! The page on which a signed-in person sees their browser sessions still
//! open, and ends one of the others with their password.

use actix_web::http::StatusCode;
use actix_web::http::header::LOCATION;
use actix_web::{HttpRequest, HttpResponse, get, post, web};
use askama::Template;
use saffui_core::app::App as Product;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::instant::write_instant;
use saffui_core::login::manage::{
    ListedSession, OtherSessionEnd, SESSION_CLIENTS_COUNTED_TO, end_my_other_session,
    list_my_sessions,
};
use saffui_core::login::session::AuthenticationMethod;
use saffui_core::secret::Secret;
use serde::Deserialize;
use uuid::Uuid;

use super::authenticator::{read_marks, read_ticket};
use crate::api::rest::endpoints::login::page::{
    Frame, is_posted_from_elsewhere, is_realm_label, render_page, render_refusal,
};
use crate::extract::form::read_posted_form;
use crate::middleware::caller_address::read_caller_address;

// No `Debug`: the form carries a password.
#[derive(Deserialize)]
pub struct EndForm {
    session: String,
    password: Option<String>,
}

/// A session as the page writes it.
struct ShownSession {
    id: String,
    opened: String,
    expires: String,
    methods: String,
    clients: Vec<String>,
    /// How many clients it served, or `100 or more`.
    counted: String,
    in_use: bool,
}

/// The page of the sessions of a person.
#[derive(Template)]
#[template(path = "account/sessions.html")]
struct SessionsPage<'a> {
    frame: Frame,
    shown: Shown<'a>,
}

/// What the page shows under its heading.
enum Shown<'a> {
    /// Why the page refuses, and no form.
    Refusal { message: &'a str },
    Listed {
        realm: &'a str,
        listed: &'a [ShownSession],
    },
    /// The form that asks for the password, with why the last one was
    /// refused, when it was.
    Password {
        realm: &'a str,
        session: &'a str,
        message: &'a str,
    },
}

fn render_shown(product: &Product, status: StatusCode, shown: Shown<'_>) -> HttpResponse {
    render_page(product, status, |frame| SessionsPage { frame, shown })
}

/// A refusal of these pages: the status of its kind, its message, no form.
fn refuse_request(product: &Product, failure: &Failure) -> HttpResponse {
    let status = match failure.code {
        ErrorCode::SessionRequired => StatusCode::UNAUTHORIZED,
        ErrorCode::SessionIsCurrent => StatusCode::CONFLICT,
        _ => return render_refusal(product, failure),
    };
    let message = failure.code.message();
    render_shown(product, status, Shown::Refusal { message })
}

fn name_method(method: AuthenticationMethod) -> &'static str {
    match method {
        AuthenticationMethod::Password => "password",
        AuthenticationMethod::OneTimeCode => "authenticator code",
        AuthenticationMethod::SecurityKey => "security key",
        AuthenticationMethod::RecoveryCode => "recovery code",
        AuthenticationMethod::Email => "email link",
    }
}

fn show_session(listed: &ListedSession) -> ShownSession {
    let session = &listed.session;
    let methods: Vec<&str> = session
        .methods
        .iter()
        .map(|method| name_method(*method))
        .collect();
    let counted = if session.clients_counted >= SESSION_CLIENTS_COUNTED_TO {
        "100 or more".to_owned()
    } else {
        session.clients_counted.to_string()
    };
    ShownSession {
        id: session.id.to_string(),
        opened: write_instant(session.authenticated_at),
        expires: write_instant(session.expires_at),
        methods: methods.join(", "),
        clients: session.first_clients.clone(),
        counted,
        in_use: listed.in_use,
    }
}

#[get("/realms/{realm}/account/sessions")]
pub async fn show_sessions(
    product: web::Data<Product>,
    realm: web::Path<String>,
    http: HttpRequest,
) -> HttpResponse {
    if !is_realm_label(&realm) {
        return refuse_request(&product, &Failure::new(ErrorCode::RealmNotFound));
    }
    let ticket = read_ticket(&product, &realm, &http);
    let listed = match list_my_sessions(&product, &realm, ticket.as_ref()).await {
        Ok(listed) => listed,
        Err(failure) => return refuse_request(&product, &failure),
    };
    let listed: Vec<ShownSession> = listed.iter().map(show_session).collect();
    let shown = Shown::Listed {
        realm: &realm,
        listed: &listed,
    };
    render_shown(&product, StatusCode::OK, shown)
}

#[post("/realms/{realm}/account/sessions/end")]
pub async fn end_session(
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
    let Some(ticket) = read_ticket(&product, &realm, &http) else {
        return refuse_request(&product, &Failure::new(ErrorCode::SessionRequired));
    };
    let Some(form) = read_posted_form::<EndForm>(&http, payload).await else {
        return refuse_request(&product, &Failure::new(ErrorCode::RequestInvalid));
    };
    let Ok(target) = Uuid::parse_str(&form.session) else {
        return refuse_request(&product, &Failure::new(ErrorCode::RequestInvalid));
    };
    let password = form.password.map(|typed| Secret::new(typed.into_bytes()));
    let caller = read_caller_address(&product, &http);
    let marks = read_marks(&product, &realm, &http);
    // A task of its own: a call cut meanwhile still ends the row, and tells
    // the clients, once the end is accepted.
    let (app, asked_realm) = (web::Data::clone(&product), realm.clone());
    let ended = actix_web::rt::spawn(async move {
        let ticket = Some(&ticket);
        end_my_other_session(&app, &asked_realm, ticket, target, password, caller, &marks).await
    })
    .await
    .unwrap_or_else(|_| {
        Err(Failure::with_detail(
            ErrorCode::Internal,
            "the end of a session ended unanswered",
        ))
    });
    let session = target.to_string();
    let ask_again = |status, message| {
        let shown = Shown::Password {
            realm: &realm,
            session: &session,
            message,
        };
        render_shown(&product, status, shown)
    };
    match ended {
        Ok(OtherSessionEnd::Ended) => HttpResponse::SeeOther()
            .insert_header((LOCATION, format!("/realms/{realm}/account/sessions")))
            .finish(),
        Ok(OtherSessionEnd::PasswordAsked) => ask_again(StatusCode::OK, ""),
        Err(failure) if failure.code == ErrorCode::SignInFailed => {
            ask_again(StatusCode::UNAUTHORIZED, failure.code.message())
        }
        Err(failure) if failure.code == ErrorCode::HashingBusy => {
            ask_again(StatusCode::SERVICE_UNAVAILABLE, failure.code.message())
        }
        Err(failure) => refuse_request(&product, &failure),
    }
}

#[cfg(test)]
mod tests {
    use actix_web::http::StatusCode;
    use saffui_core::login::store::LiveBrowserSession;
    use saffui_core::testkit::memory::MemoryStorage;
    use uuid::Uuid;

    use super::{ListedSession, Shown, ShownSession, render_shown, show_session};
    use crate::api::rest::endpoints::login::page::tests::{HOSTILE, assert_written_as_text};

    #[test]
    fn the_clients_count_is_written_as_a_lower_bound_past_a_hundred() {
        let (product, _) = MemoryStorage::wire();
        let now = product.now();
        let mut listed = ListedSession {
            in_use: false,
            session: LiveBrowserSession {
                id: Uuid::nil(),
                methods: Vec::new(),
                authenticated_at: now,
                expires_at: now,
                first_clients: Vec::new(),
                clients_counted: 100,
            },
        };
        assert_eq!(show_session(&listed).counted, "100");
        listed.session.clients_counted = 101;
        assert_eq!(show_session(&listed).counted, "100 or more");
    }

    #[test]
    fn every_text_the_page_of_sessions_shows_is_written_as_text() {
        let (product, _storage) = MemoryStorage::wire();
        let shown = |in_use| ShownSession {
            id: HOSTILE.to_owned(),
            opened: HOSTILE.to_owned(),
            expires: HOSTILE.to_owned(),
            methods: HOSTILE.to_owned(),
            clients: vec![HOSTILE.to_owned(), HOSTILE.to_owned()],
            counted: HOSTILE.to_owned(),
            in_use,
        };
        let listed = [shown(true), shown(false)];
        let pages = [
            (Shown::Refusal { message: HOSTILE }, 1),
            (
                Shown::Listed {
                    realm: HOSTILE,
                    listed: &listed,
                },
                14,
            ),
            (
                Shown::Password {
                    realm: HOSTILE,
                    session: HOSTILE,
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

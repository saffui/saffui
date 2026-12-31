use actix_web::{HttpResponse, delete, get, post, put, web};
use api::{AttributesView, ListParameters, NewAttributes, NewUser, NoParameters, Reopening};
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::authz::grants::{self, RoleHolder};
use saffui_core::claims::attributes::{read_attributes, write_attributes};
use saffui_core::consent::manage::{list_person_consents, withdraw_person_consent};
use saffui_core::directory::close::{disable_person, enable_person};
use saffui_core::directory::create::{NewPerson, create_person};
use saffui_core::directory::list::list_persons;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::login::enroll::{remove_security_keys, remove_totp, resume_codes};
use saffui_core::login::manage::{end_person_session, list_person_sessions};
use saffui_core::login::recovery::void_person_recovery_codes;
use saffui_core::login::unlock::unlock_person;
use saffui_core::secret::Secret;

use super::group::{read_identifiers, read_terms};
use super::listing::{
    answer_items, answer_page, bound_window, is_counted, read_order, refuse_order,
    translate_person_order,
};
use super::views::{show_consent, show_grant, show_held_role, show_session, show_user};
use crate::api::rest::endpoints::task::run_in_a_task;
use crate::error::render_failure;
use crate::extract::admin::Caller;
use crate::middleware::admin_guard::RequireCapability;

#[get(
    "/admin/v1/realms/{realm}/users",
    wrap = "RequireCapability(Capability::UserRead)"
)]
pub async fn list_users(
    caller: Caller,
    product: web::Data<Product>,
    parameters: web::Query<ListParameters>,
) -> HttpResponse {
    let listed = async {
        let window = bound_window(&parameters)?;
        let order = translate_person_order(read_order(&parameters)?);
        let counted = is_counted(&parameters);
        let (persons, total) = list_persons(&product, caller.scope, window, order, counted).await?;
        Ok::<_, Failure>((window, persons, total))
    }
    .await;
    match listed {
        Ok((window, persons, total)) => {
            answer_page(window, persons.iter().map(show_user).collect(), total)
        }
        Err(failure) => render_failure(&failure),
    }
}

#[post(
    "/admin/v1/realms/{realm}/users",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn create_user(
    caller: Caller,
    product: web::Data<Product>,
    wanted: web::Json<NewUser>,
) -> HttpResponse {
    let wanted = wanted.into_inner();
    let person = NewPerson {
        username: &wanted.username,
        email: wanted.email.as_deref(),
        display_name: wanted.display_name.as_deref(),
        password: wanted
            .password
            .map(|password| Secret::new(password.into_bytes())),
        created_by: Some(&caller),
    };
    match create_person(&product, caller.scope, person).await {
        Ok(person) => HttpResponse::Created().json(show_user(&person)),
        Err(failure) => render_failure(&failure),
    }
}

/// Gives back a name the brake locked. The name is in the path: it is the
/// one the person types.
#[post(
    "/admin/v1/realms/{realm}/users/{username}/unlock",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn unlock_user(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, username) = path.into_inner();
    match unlock_person(&product, &caller, &username).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Closes the account of a person, and ends every session of theirs.
#[post(
    "/admin/v1/realms/{realm}/users/{person}/disable",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn disable_user(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    // What is not written as an identifier names nobody.
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    let (app, caller) = (web::Data::clone(&product), (*caller).clone());
    match run_in_a_task(async move { disable_person(&app, &caller, person).await }).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Reopens the account of a person, with another password when the body gives
/// one. The body is required, so that a member this version does not know is
/// refused and never passed over.
#[post(
    "/admin/v1/realms/{realm}/users/{person}/enable",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn enable_user(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    wanted: web::Json<Reopening>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    // What is not written as an identifier names nobody.
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    let password = wanted.into_inner().password;
    let password = password.map(|password| Secret::new(password.into_bytes()));
    let (app, caller) = (web::Data::clone(&product), (*caller).clone());
    let reopened = async move { enable_person(&app, &caller, person, password).await };
    match run_in_a_task(reopened).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Takes the authenticator application of a person away: what a person who
/// lost their device asks an administrator for.
#[delete(
    "/admin/v1/realms/{realm}/users/{person}/authenticator",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn remove_authenticator(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    // What is not written as an identifier names nobody.
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::AuthenticatorNotFound));
    };
    let (app, caller) = (web::Data::clone(&product), (*caller).clone());
    match run_in_a_task(async move { remove_totp(&app, &caller, person).await }).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Lets a person whose codes were suspended type them again.
#[delete(
    "/admin/v1/realms/{realm}/users/{person}/code-attempts",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn resume_person_codes(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    match resume_codes(&product, &caller, person).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Takes every security key of a person away: what a person who lost a key
/// asks an administrator for.
#[delete(
    "/admin/v1/realms/{realm}/users/{person}/security-keys",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn remove_user_security_keys(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    // What is not written as an identifier names nobody.
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::SecurityKeyNotFound));
    };
    let (app, caller) = (web::Data::clone(&product), (*caller).clone());
    match run_in_a_task(async move { remove_security_keys(&app, &caller, person).await }).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// Voids the recovery codes of a person, a set all spent too, and ends the
/// sessions one of them opened.
#[delete(
    "/admin/v1/realms/{realm}/users/{person}/recovery-codes",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn void_user_recovery_codes(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    // What is not written as an identifier names nobody.
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::RecoveryCodesNotFound));
    };
    let (app, caller) = (web::Data::clone(&product), (*caller).clone());
    let voided = async move { void_person_recovery_codes(&app, &caller, person).await };
    match run_in_a_task(voided).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// The roles a person holds now, and by which way: every one, a thousand at
/// most, past which the list is refused, never cut.
#[get(
    "/admin/v1/realms/{realm}/users/{person}/roles",
    wrap = "RequireCapability(Capability::RoleRead)"
)]
pub async fn list_user_roles(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    _parameters: web::Query<NoParameters>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    match grants::list_held_roles(&product, caller.scope, person).await {
        Ok(held) => answer_items(held.iter().map(show_held_role).collect()),
        Err(failure) => render_failure(&failure),
    }
}

#[put(
    "/admin/v1/realms/{realm}/users/{person}/roles/{role}",
    wrap = "RequireCapability(Capability::RoleWrite)"
)]
pub async fn grant_user_role(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
    terms: web::Json<api::GrantTerms>,
) -> HttpResponse {
    let (_realm, person, role) = path.into_inner();
    let read = read_identifiers(
        &person,
        &role,
        (ErrorCode::PersonNotFound, ErrorCode::RoleNotFound),
    )
    .and_then(|identified| Ok((identified, read_terms(&terms)?)));
    let ((person, role), terms) = match read {
        Ok(read) => read,
        Err(failure) => return render_failure(&failure),
    };
    match grants::grant_role(&product, &caller, role, RoleHolder::Person(person), terms).await {
        Ok(grant) => HttpResponse::Ok().json(show_grant(&grant)),
        Err(failure) => render_failure(&failure),
    }
}

#[delete(
    "/admin/v1/realms/{realm}/users/{person}/roles/{role}",
    wrap = "RequireCapability(Capability::RoleWrite)"
)]
pub async fn revoke_user_role(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
) -> HttpResponse {
    let (_realm, person, role) = path.into_inner();
    let missing = (ErrorCode::RoleGrantNotFound, ErrorCode::RoleGrantNotFound);
    let (person, role) = match read_identifiers(&person, &role, missing) {
        Ok(identified) => identified,
        Err(failure) => return render_failure(&failure),
    };
    match grants::revoke_role(&product, &caller, role, RoleHolder::Person(person)).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// What a person allowed the clients of the realm, a page at a time.
#[get(
    "/admin/v1/realms/{realm}/users/{person}/consents",
    wrap = "RequireCapability(Capability::UserRead)"
)]
pub async fn list_user_consents(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    parameters: web::Query<ListParameters>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    let listed = async {
        let window = bound_window(&parameters)?;
        refuse_order(&parameters)?;
        let counted = is_counted(&parameters);
        let (consents, total) =
            list_person_consents(&product, &caller, person, window, counted).await?;
        Ok::<_, Failure>((window, consents, total))
    }
    .await;
    match listed {
        Ok((window, consents, total)) => {
            answer_page(window, consents.iter().map(show_consent).collect(), total)
        }
        Err(failure) => render_failure(&failure),
    }
}

/// Withdraws a consent in a person's place: the client loses what it holds
/// for them.
#[delete(
    "/admin/v1/realms/{realm}/users/{person}/consents/{client_id}",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn withdraw_user_consent(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
) -> HttpResponse {
    let (_realm, person, client_id) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::ConsentNotFound));
    };
    match withdraw_person_consent(&product, &caller, person, &client_id).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// The browser sessions of a person still open, a hundred at most: never
/// the clients they served.
#[get(
    "/admin/v1/realms/{realm}/users/{person}/sessions",
    wrap = "RequireCapability(Capability::UserRead)"
)]
pub async fn list_user_sessions(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    match list_person_sessions(&product, &caller, person).await {
        Ok(listed) => answer_items(listed.iter().map(show_session).collect()),
        Err(failure) => render_failure(&failure),
    }
}

/// Ends a browser session of a person in their place: no answer is decided
/// for it from the answer on.
#[delete(
    "/admin/v1/realms/{realm}/users/{person}/sessions/{session}",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn end_user_session(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
) -> HttpResponse {
    let (_realm, person, session) = path.into_inner();
    let (Ok(person), Ok(session)) = (
        uuid::Uuid::parse_str(&person),
        uuid::Uuid::parse_str(&session),
    ) else {
        return render_failure(&Failure::new(ErrorCode::SessionNotFound));
    };
    let (app, caller) = (web::Data::clone(&product), (*caller).clone());
    match run_in_a_task(async move { end_person_session(&app, &caller, person, session).await })
        .await
    {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// What an administrator wrote of a person beyond their name and address.
#[get(
    "/admin/v1/realms/{realm}/users/{person}/attributes",
    wrap = "RequireCapability(Capability::UserRead)"
)]
pub async fn read_user_attributes(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    match read_attributes(&product, &caller, person).await {
        Ok(attributes) => HttpResponse::Ok().json(AttributesView { attributes }),
        Err(failure) => render_failure(&failure),
    }
}

/// Replaces the attributes of a person the caller may write: those that
/// policies read ask for `policy:write` too.
#[put(
    "/admin/v1/realms/{realm}/users/{person}/attributes",
    wrap = "RequireCapability(Capability::UserWrite)"
)]
pub async fn replace_user_attributes(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    wanted: web::Json<NewAttributes>,
) -> HttpResponse {
    let (_realm, person) = path.into_inner();
    let Ok(person) = uuid::Uuid::parse_str(&person) else {
        return render_failure(&Failure::new(ErrorCode::PersonNotFound));
    };
    match write_attributes(&product, &caller, person, &wanted.attributes).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

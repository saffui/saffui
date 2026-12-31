use std::sync::Arc;

use actix_web::http::header::{AUTHORIZATION, COOKIE, ORIGIN};
use actix_web::http::{Method, StatusCode};
use saffui_core::authz::capability::Capability;
use saffui_core::events::OUTBOX_MESSAGE_PURPOSE;
use saffui_core::settings::MailService;
use saffui_core::testkit::crypto::{FaultySealer, SealerCall};
use saffui_core::testkit::fixtures::create_administrator;

use super::login::{Answer, Sent, get, post, send};
use super::second_factor::{
    LOGIN, Started, enroll, give_password_in_a_new_browser, read_between, read_code_now,
    sign_in_with_code, start,
};

const RECOVERY_CODES: &str = "/realms/acme/account/recovery-codes";
const DRAW: &str = "password=correct+horse+battery";
const CHANGED: &str = "Nothing was drawn: your recovery codes changed since this page was shown.";

/// `ada`, who set up an application, and the cookie of a session it proved.
async fn start_with_application() -> (Started, String, String) {
    let started = start().await;
    let secret = enroll(&started).await;
    let session = sign_in_with_code(&started, &secret).await;
    started.clock.advance(std::time::Duration::from_secs(30));
    (started, secret, session)
}

/// Draws the codes of `ada` in place of those the page of `session` shows.
async fn draw(started: &Started, session: &str) -> Vec<String> {
    let cookie = [(COOKIE.as_str(), session)];
    let shown = get(&started.product, RECOVERY_CODES, &cookie).await;
    let drawn = read_drawn(&shown);
    let form = format!("{DRAW}&drawn={drawn}");
    let page = post(&started.product, RECOVERY_CODES, &cookie, &form).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    read_codes(&page)
}

/// The draw a page says it shows, as its form sends it back.
fn read_drawn(page: &Answer) -> String {
    read_between(&page.body, "name=\"drawn\" value=\"", "\"")
        .unwrap_or_else(|| panic!("{}", page.body))
        .replace(':', "%3A")
}

fn read_codes(page: &Answer) -> Vec<String> {
    page.body
        .split("<code>")
        .skip(1)
        .filter_map(|after| after.split_once("</code>"))
        .map(|(code, _)| code.to_owned())
        .collect()
}

async fn find_ada(started: &Started) -> String {
    let mut work = started
        .product
        .storage
        .begin(started.scope)
        .await
        .expect("a unit of work");
    let ada = work.read_person_by_username("ada").await.expect("a read");
    ada.expect("ada").id.to_string()
}

/// Gives a form of the second step, after the password, in a new browser.
async fn answer_second_step(started: &Started, fields: &str) -> Answer {
    let (request, flow, _) = give_password_in_a_new_browser(started).await;
    let cookie = [(COOKIE.as_str(), flow.as_str())];
    let form = format!("request={request}&{fields}");
    post(&started.product, LOGIN, &cookie, &form).await
}

#[actix_web::test]
async fn a_person_draws_ten_codes_shown_once_and_one_of_them_signs_in() {
    let (started, _, session) = start_with_application().await;
    let cookie = [(COOKIE.as_str(), session.as_str())];

    let page = get(&started.product, RECOVERY_CODES, &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(page.read_header("cache-control"), Some("no-store"));
    assert_eq!(read_drawn(&page), "none");
    let asked = post(&started.product, RECOVERY_CODES, &cookie, "drawn=none").await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert_eq!(read_drawn(&asked), "none", "the password is asked for");
    assert!(read_codes(&asked).is_empty(), "{}", asked.body);
    let form = "password=not+the+password&drawn=none";
    let wrong = post(&started.product, RECOVERY_CODES, &cookie, form).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(read_drawn(&wrong), "none", "and may be given again");

    let drawn = post(
        &started.product,
        RECOVERY_CODES,
        &cookie,
        &format!("{DRAW}&drawn=none"),
    )
    .await;
    assert_eq!(drawn.status, StatusCode::OK, "{}", drawn.body);
    assert_eq!(drawn.read_header("cache-control"), Some("no-store"));
    let codes = read_codes(&drawn);
    assert_eq!(codes.len(), 10, "{}", drawn.body);
    let page = get(&started.product, RECOVERY_CODES, &cookie).await;
    assert!(page.body.contains("<strong>10</strong>"), "{}", page.body);
    assert!(!page.body.contains(&codes[0]), "shown once");

    let signed_in = answer_second_step(&started, &format!("recovery_code={}", codes[0])).await;
    assert_eq!(
        signed_in.status,
        StatusCode::SEE_OTHER,
        "{}",
        signed_in.body
    );
    let page = get(&started.product, RECOVERY_CODES, &cookie).await;
    assert!(page.body.contains("<strong>9</strong>"), "{}", page.body);
    let sessions = "/realms/acme/account/sessions";
    let listed = get(&started.product, sessions, &cookie).await;
    assert!(listed.body.contains("recovery code"), "{}", listed.body);
}

#[actix_web::test]
async fn a_page_sent_again_draws_nothing_and_says_so() {
    let (started, _, session) = start_with_application().await;
    let cookie = [(COOKIE.as_str(), session.as_str())];
    let form = format!("{DRAW}&drawn=none");
    let first = post(&started.product, RECOVERY_CODES, &cookie, &form).await;
    assert_eq!(read_codes(&first).len(), 10, "{}", first.body);

    let again = post(&started.product, RECOVERY_CODES, &cookie, &form).await;

    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert!(again.body.contains(CHANGED), "{}", again.body);
    assert!(read_codes(&again).is_empty(), "{}", again.body);
    let form = format!("{DRAW}&drawn={}", read_drawn(&again));
    let second = post(&started.product, RECOVERY_CODES, &cookie, &form).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    let voided = answer_second_step(
        &started,
        &format!("recovery_code={}", read_codes(&first)[0]),
    )
    .await;
    assert_eq!(voided.status, StatusCode::UNAUTHORIZED, "a new draw voids");
}

#[actix_web::test]
async fn no_code_is_drawn_while_the_mail_that_says_so_cannot_be_sealed() {
    let (mut started, _, session) = start_with_application().await;
    let ada = find_ada(&started).await.parse().expect("an identifier");
    let begun = started.product.storage.begin(started.scope).await;
    let mut work = begun.expect("a unit of work");
    let verified = work.mark_email_verified(ada, "ada@example.org").await;
    assert!(verified.expect("a write"));
    work.commit().await.expect("a commit");
    started.product.settings.mail = MailService::Served;
    let sealing = |call: &SealerCall<'_>| matches!(call, SealerCall::Seal(OUTBOX_MESSAGE_PURPOSE));
    started.product.sealer = Arc::new(FaultySealer(sealing));
    let read_events = || started.storage.read_audit_envelopes(started.scope.realm());
    let before = read_events();

    let cookie = [(COOKIE.as_str(), session.as_str())];
    let form = format!("{DRAW}&drawn=none");
    let refused = post(&started.product, RECOVERY_CODES, &cookie, &form).await;

    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(read_codes(&refused).is_empty(), "{}", refused.body);
    assert_eq!(read_events(), before);
    let page = get(&started.product, RECOVERY_CODES, &cookie).await;
    assert_eq!(read_drawn(&page), "none", "no set is kept");
}

#[actix_web::test]
async fn the_page_of_the_codes_serves_a_session_beside_a_factor_and_no_other_site() {
    let started = start().await;
    let alone = [(COOKIE.as_str(), started.session.as_str())];
    let form = format!("{DRAW}&drawn=none");
    for refused in [
        get(&started.product, RECOVERY_CODES, &alone).await,
        post(&started.product, RECOVERY_CODES, &alone, &form).await,
    ] {
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert!(
            refused.body.contains("recovery codes stand beside one."),
            "{}",
            refused.body
        );
    }

    let (started, _, session) = start_with_application().await;
    let evil = [
        (COOKIE.as_str(), session.as_str()),
        (ORIGIN.as_str(), "https://evil.example.test"),
    ];
    let password_alone = [(COOKIE.as_str(), started.session.as_str())];
    for refused in [
        get(&started.product, RECOVERY_CODES, &[]).await,
        get(&started.product, RECOVERY_CODES, &password_alone).await,
        post(&started.product, RECOVERY_CODES, &[], &form).await,
        post(&started.product, RECOVERY_CODES, &password_alone, &form).await,
        post(&started.product, RECOVERY_CODES, &evil, &form).await,
    ] {
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
        assert!(refused.body.contains("Sign in from an application first."));
    }
}

#[actix_web::test]
async fn the_field_of_a_recovery_code_is_shown_after_the_password_to_who_holds_codes() {
    const FIELD: &str = "name=\"recovery_code\"";
    let (started, secret, session) = start_with_application().await;
    let (_, _, asked) = give_password_in_a_new_browser(&started).await;
    assert!(asked.body.contains("name=\"code\""), "{}", asked.body);
    assert!(!asked.body.contains(FIELD), "none is held: {}", asked.body);
    let codes = draw(&started, &session).await;

    let (request, flow, asked) = give_password_in_a_new_browser(&started).await;
    assert!(asked.body.contains(FIELD), "{}", asked.body);
    let cookie = [(COOKIE.as_str(), flow.as_str())];
    let path = format!("{LOGIN}?request={request}");
    let before = get(&started.product, &path, &cookie).await;
    assert!(before.body.contains("name=\"password\""));
    assert!(!before.body.contains(FIELD), "before the password");

    // A wrong one is asked for again on the same step.
    let form = format!("request={request}&recovery_code=0000-0000");
    let wrong = post(&started.product, LOGIN, &cookie, &form).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.body.contains(FIELD), "{}", wrong.body);
    assert!(wrong.body.contains("name=\"code\""), "{}", wrong.body);

    // Both fields at once answer nothing, and count nothing: ten of them
    // suspend no code.
    let code = read_code_now(&started, &secret);
    for _ in 0..10 {
        let both = format!("request={request}&code={code}&recovery_code={}", codes[0]);
        let refused = post(&started.product, LOGIN, &cookie, &both).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        assert!(refused.body.contains("This sign-in has expired."));
        assert!(refused.cookies.is_empty());
    }
    let form = format!("request={request}&recovery_code={}", codes[0]);
    let signed_in = post(&started.product, LOGIN, &cookie, &form).await;
    assert_eq!(
        signed_in.status,
        StatusCode::SEE_OTHER,
        "{}",
        signed_in.body
    );
}

/// Guesses on the name from elsewhere keep nobody from a draw, nor from a
/// recovery code, in the browser they signed in from.
#[actix_web::test]
async fn a_browser_the_person_signed_in_from_draws_and_gives_a_code_under_a_lock() {
    let (started, _, session) = start_with_application().await;
    let codes = draw(&started, &session).await;
    let signed_in = answer_second_step(&started, &format!("recovery_code={}", codes[0])).await;
    let device = signed_in.read_cookie("__Host-saffui_mark_acme=");
    let device = device.expect("the mark of the browser");
    let (request, flow, _) = give_password_in_a_new_browser(&started).await;
    let ask = async |path: &str, cookies: &str, form: &str| {
        let cookie = [(COOKIE.as_str(), cookies)];
        post(&started.product, path, &cookie, form).await
    };
    for _ in 0..5 {
        let guess = "password=not+the+password&drawn=none";
        let refused = ask(RECOVERY_CODES, &session, guess).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    }

    let page = [(COOKIE.as_str(), session.as_str())];
    let shown = read_drawn(&get(&started.product, RECOVERY_CODES, &page).await);
    let form = format!("{DRAW}&drawn={shown}");
    let elsewhere = ask(RECOVERY_CODES, &session, &form).await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED, "locked");
    let drawn = ask(RECOVERY_CODES, &format!("{session}; {device}"), &form).await;
    assert_eq!(drawn.status, StatusCode::OK, "{}", drawn.body);

    let form = format!("request={request}&recovery_code={}", read_codes(&drawn)[0]);
    let elsewhere = ask(LOGIN, &flow, &form).await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED, "locked");
    let signed_in = ask(LOGIN, &format!("{flow}; {device}"), &form).await;
    let status = signed_in.status;
    assert_eq!(status, StatusCode::SEE_OTHER, "{}", signed_in.body);
}

#[actix_web::test]
async fn only_a_writer_of_people_voids_the_codes_of_a_person() {
    let (started, _, session) = start_with_application().await;
    let codes = draw(&started, &session).await;
    let cookie = [(COOKIE.as_str(), session.as_str())];
    let shown = read_drawn(&get(&started.product, RECOVERY_CODES, &cookie).await);
    let person = find_ada(&started).await;
    let mut tokens = Vec::new();
    for (name, capability) in [
        ("operator", Capability::UserWrite),
        ("auditor", Capability::UserRead),
    ] {
        let (product, scope) = (&started.product, started.scope);
        tokens.push(create_administrator(product, "acme", scope, name, &[capability]).await);
    }
    let void = async |token: &str, person: &str| {
        let bearer = format!("Bearer {token}");
        let sent = Sent {
            method: Method::DELETE,
            path: &format!("/admin/v1/realms/acme/users/{person}/recovery-codes"),
            head: &[(AUTHORIZATION.as_str(), bearer.as_str())],
            form: None,
        };
        let answer = send(&started.product, sent).await;
        let named = read_between(&answer.body, "\"code\":\"", "\"").map(str::to_owned);
        (answer.status, named.unwrap_or_default())
    };
    let nobody = uuid::Uuid::nil().to_string();

    let (refused, _) = void(&tokens[1], &person).await;
    assert_eq!(refused, StatusCode::FORBIDDEN);
    for (token, person, expected, code) in [
        (
            &tokens[0],
            "x",
            StatusCode::NOT_FOUND,
            "user.recovery_codes_not_found",
        ),
        (&tokens[0], &nobody, StatusCode::NOT_FOUND, "user.not_found"),
        (&tokens[0], &person, StatusCode::NO_CONTENT, ""),
        (
            &tokens[0],
            &person,
            StatusCode::NOT_FOUND,
            "user.recovery_codes_not_found",
        ),
    ] {
        let answered = void(token, person).await;
        assert_eq!(answered, (expected, code.to_owned()), "{person}");
    }

    let voided = answer_second_step(&started, &format!("recovery_code={}", codes[0])).await;
    assert_eq!(voided.status, StatusCode::UNAUTHORIZED);
    let form = format!("{DRAW}&drawn={shown}");
    let changed = post(&started.product, RECOVERY_CODES, &cookie, &form).await;
    assert_eq!(changed.status, StatusCode::CONFLICT, "{}", changed.body);
    assert!(changed.body.contains(CHANGED), "{}", changed.body);
    assert_eq!(read_drawn(&changed), "none", "no set is held any more");
}

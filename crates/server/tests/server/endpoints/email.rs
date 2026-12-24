//! The pages on which a person proves their address.

use std::sync::Arc;
use std::time::Duration;

use actix_web::http::StatusCode;
use actix_web::http::header::COOKIE;
use saffui_core::app::App;
use saffui_core::settings::MailService;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::{
    Application, create_person, create_realm, register_application,
};
use saffui_core::testkit::memory::MemoryStorage;

use super::login::{Answer, get, post};

const PAGE: &str = "/realms/acme/account/email";
const SEND: &str = "/realms/acme/account/email/code";
const CONFIRM: &str = "/realms/acme/account/email/confirm";
const EVIL: (&str, &str) = ("origin", "https://evil.example.test");
const OWN: (&str, &str) = ("origin", "https://id.example.test");

struct Scene {
    product: App,
    storage: Arc<MemoryStorage>,
    clock: Arc<FixedClock>,
    scope: RealmScope,
    mailer: RecordingMailer,
}

impl Scene {
    /// The realm `acme`, which sends mail, the person `ada` and the
    /// application `webapp`.
    async fn start() -> Self {
        let (mut product, storage, clock) = MemoryStorage::wire_with_clock();
        product.settings.mail = MailService::Served;
        let scope = create_realm(&product, "acme").await;
        let scene = Self {
            product,
            storage,
            clock,
            scope,
            mailer: RecordingMailer::default(),
        };
        scene.add_person(scope, "ada").await;
        let webapp = Application {
            client_id: "webapp",
            redirect_uri: "https://app.example.test/callback",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(&scene.product, scope, webapp).await;
        scene
    }

    async fn add_person(&self, scope: RealmScope, name: &str) {
        create_person(&self.product, scope, name, "correct horse battery").await;
    }

    /// Signs a person in, and returns the cookie of their session.
    async fn sign_in(&self, name: &str) -> String {
        let asked = "/realms/acme/oauth2/authorize?response_type=code&client_id=webapp\
                     &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid\
                     &state=xyz&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
                     &code_challenge_method=S256";
        let sent = get(&self.product, asked, &[]).await;
        let request = sent
            .read_location_parameter("request")
            .expect("a pending request");
        let flow = sent
            .read_cookie("__Host-saffui_flow_")
            .expect("a flow cookie");
        let form = format!("request={request}&username={name}&password=correct+horse+battery");
        let signed_in = post(
            &self.product,
            "/realms/acme/login",
            &[(COOKIE.as_str(), &flow)],
            &form,
        )
        .await;
        signed_in
            .read_cookie("__Host-saffui_session_acme=")
            .expect("a session cookie")
    }

    async fn show(&self, session: &str) -> Answer {
        get(&self.product, PAGE, &[(COOKIE.as_str(), session)]).await
    }

    async fn send(&self, session: &str) -> Answer {
        post(&self.product, SEND, &[(COOKIE.as_str(), session), OWN], "").await
    }

    async fn confirm(&self, session: &str, code: &str) -> Answer {
        let form = format!("code={code}");
        let head = [(COOKIE.as_str(), session), OWN];
        post(&self.product, CONFIRM, &head, &form).await
    }

    /// The text of each message that waits, as the relay hands it over.
    async fn relay(&self) -> Vec<String> {
        let known = self.mailer.read_handed().len();
        run_unhurried_pass(&self.product, self.storage.as_ref(), Some(&self.mailer))
            .await
            .expect("a pass");
        let handed = self.mailer.read_handed();
        handed[known..]
            .iter()
            .map(|mail| mail.body.text().to_owned())
            .collect()
    }

    /// The code of the one message that waits.
    async fn read_code(&self) -> String {
        let texts = self.relay().await;
        let [text] = texts.as_slice() else {
            panic!("one message: {}", texts.len());
        };
        let (_, rest) = text.split_once("Your code is ").expect("a code");
        rest.chars().take(8).collect()
    }
}

/// What holds of every answer of these pages: a page of this origin, kept by
/// no cache, that runs nothing and loads nothing.
fn assert_page(answer: &Answer, status: StatusCode) {
    assert_eq!(answer.status, status, "{}", answer.body);
    assert_eq!(answer.read_header("cache-control"), Some("no-store"));
    assert_eq!(
        answer.read_header("content-type"),
        Some("text/html; charset=utf-8")
    );
    let policy = answer
        .read_header("content-security-policy")
        .expect("a policy");
    assert!(policy.starts_with("default-src 'none';"), "{policy}");
    assert!(!policy.contains("script-src"), "{policy}");
    assert!(
        !answer.body.contains("<script"),
        "the page runs nothing: {}",
        answer.body
    );
}

#[actix_web::test]
async fn a_person_asks_for_a_code_types_it_back_and_is_told_their_address_is_verified() {
    let scene = Scene::start().await;
    let session = scene.sign_in("ada").await;

    let offered = scene.show(&session).await;
    assert_page(&offered, StatusCode::OK);
    assert!(
        offered.body.contains("ada@example.org is not verified."),
        "{}",
        offered.body
    );
    for action in [SEND, CONFIRM] {
        assert!(
            offered
                .body
                .contains(&format!("<form method=\"post\" action=\"{action}\">")),
            "{}",
            offered.body
        );
    }

    let asked = scene.send(&session).await;
    assert_page(&asked, StatusCode::OK);
    assert!(
        asked.body.contains("A code is on its way to your address."),
        "{}",
        asked.body
    );
    assert!(asked.body.contains("name=\"code\""), "{}", asked.body);
    let code = scene.read_code().await;
    assert!(!asked.body.contains(&code), "no page shows the code");

    let wrong = if code == "00000000" {
        "00000001"
    } else {
        "00000000"
    };
    let refused = scene.confirm(&session, wrong).await;
    assert_page(&refused, StatusCode::UNAUTHORIZED);
    assert!(
        refused.body.contains("The code is wrong, expired"),
        "{}",
        refused.body
    );
    assert!(!refused.body.contains(&code), "no page shows the code");

    let confirmed = scene.confirm(&session, &code).await;
    assert_page(&confirmed, StatusCode::OK);
    assert!(
        confirmed.body.contains("Your email address is verified."),
        "{}",
        confirmed.body
    );
    let shown = scene.show(&session).await;
    assert_page(&shown, StatusCode::OK);
    assert!(
        shown.body.contains("ada@example.org is verified."),
        "{}",
        shown.body
    );
    assert!(!shown.body.contains("<form"), "nothing is left to prove");
    let again = scene.send(&session).await;
    assert_page(&again, StatusCode::CONFLICT);
    assert!(
        again
            .body
            .contains("This email address is already verified."),
        "{}",
        again.body
    );
}

/// A post another site sends is refused before anything is done, even were
/// the session to come with it.
#[actix_web::test]
async fn a_post_from_another_site_sends_no_code_and_takes_none() {
    let scene = Scene::start().await;
    let session = scene.sign_in("ada").await;
    let cookie = (COOKIE.as_str(), session.as_str());

    for origin in [EVIL, ("origin", "null")] {
        let sent = post(&scene.product, SEND, &[cookie, origin], "").await;
        assert_page(&sent, StatusCode::UNAUTHORIZED);
        assert!(!sent.body.contains("<form"), "{}", sent.body);
    }
    assert!(scene.relay().await.is_empty(), "nothing was sent");

    assert_page(&scene.send(&session).await, StatusCode::OK);
    let code = scene.read_code().await;
    for _ in 0..6 {
        let taken = post(
            &scene.product,
            CONFIRM,
            &[cookie, EVIL],
            &format!("code={code}"),
        )
        .await;
        assert_page(&taken, StatusCode::UNAUTHORIZED);
    }
    assert_page(&scene.confirm(&session, &code).await, StatusCode::OK);
}

#[actix_web::test]
async fn without_a_session_these_pages_show_do_and_tell_nothing() {
    let scene = Scene::start().await;
    let forged = "__Host-saffui_session_acme=00000000-0000-0000-0000-000000000007.\
                  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for cookie in ["", forged, "__Host-saffui_session_acme=not-a-ticket"] {
        let head = [(COOKIE.as_str(), cookie), OWN];
        for answer in [
            get(&scene.product, PAGE, &head).await,
            post(&scene.product, SEND, &head, "").await,
            post(&scene.product, CONFIRM, &head, "code=12345678").await,
        ] {
            assert_page(&answer, StatusCode::UNAUTHORIZED);
            assert!(
                answer.body.contains("Sign in from an application first."),
                "{}",
                answer.body
            );
            assert!(!answer.body.contains("example.org"), "{}", answer.body);
            assert!(!answer.body.contains("<form"), "{}", answer.body);
        }
    }
    // Asked before the form is read: a form nobody reads is not judged.
    let unread = post(&scene.product, CONFIRM, &[OWN], "other=1").await;
    assert_page(&unread, StatusCode::UNAUTHORIZED);
    assert!(scene.relay().await.is_empty());
}

/// Two people of one realm, and one of another: no page shows the address of
/// somebody else, and no code proves it.
#[actix_web::test]
async fn no_page_of_one_person_shows_or_proves_the_address_of_another() {
    let scene = Scene::start().await;
    scene.add_person(scene.scope, "bob").await;
    let globex = create_realm(&scene.product, "globex").await;
    scene.add_person(globex, "ada").await;
    let (ada, bob) = (scene.sign_in("ada").await, scene.sign_in("bob").await);

    assert_page(&scene.send(&ada).await, StatusCode::OK);
    let code = scene.read_code().await;
    let of_bob = scene.show(&bob).await;
    assert!(
        of_bob.body.contains("bob@example.org is not verified."),
        "{}",
        of_bob.body
    );
    assert!(!of_bob.body.contains("ada@"), "{}", of_bob.body);
    let taken = scene.confirm(&bob, &code).await;
    assert_page(&taken, StatusCode::UNAUTHORIZED);
    let unchanged = scene.show(&bob).await;
    assert!(unchanged.body.contains("is not verified."));

    // The cookie of one realm, sent to the pages of another under its name.
    let moved = ada.replace("saffui_session_acme", "saffui_session_globex");
    for cookie in [&ada, &moved] {
        let head = [(COOKIE.as_str(), cookie.as_str()), OWN];
        let elsewhere = [
            get(&scene.product, "/realms/globex/account/email", &head).await,
            post(
                &scene.product,
                "/realms/globex/account/email/confirm",
                &head,
                &format!("code={code}"),
            )
            .await,
        ];
        for answer in elsewhere {
            assert_page(&answer, StatusCode::UNAUTHORIZED);
            assert!(!answer.body.contains("example.org"), "{}", answer.body);
        }
    }
    assert_page(&scene.confirm(&ada, &code).await, StatusCode::OK);
}

#[actix_web::test]
async fn a_code_asked_too_soon_or_once_too_often_is_refused_and_the_last_still_taken() {
    let scene = Scene::start().await;
    let session = scene.sign_in("ada").await;
    let refuse = async |session: &str, told: &str| {
        let refused = scene.send(session).await;
        assert_page(&refused, StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.body.contains(told), "{}", refused.body);
        assert!(refused.body.contains("name=\"code\""), "{}", refused.body);
    };
    let receive_codes = async |session: &str, codes: u32| {
        let mut code = String::new();
        for _ in 0..codes {
            assert_page(&scene.send(session).await, StatusCode::OK);
            // Told within the minute, at the last as before it.
            refuse(session, "A code was sent less than a minute ago.").await;
            code = scene.read_code().await;
            scene.clock.advance(Duration::from_mins(1));
        }
        code
    };
    let code = receive_codes(&session, 3).await;
    let spent = "This sign-in asked for as many codes as it may in a day.";
    refuse(&session, spent).await;

    // Other sign-ins of hers take the rest of her ten.
    for codes in [3, 3, 1] {
        let elsewhere = scene.sign_in("ada").await;
        receive_codes(&elsewhere, codes).await;
    }
    let elsewhere = scene.sign_in("ada").await;
    refuse(
        &elsewhere,
        "This account asked for as many codes as it may in a day.",
    )
    .await;
    assert_page(&scene.confirm(&session, &code).await, StatusCode::OK);
}

/// Two sign-ins of one person: a code is taken in the one that asked for it
/// alone, and refused in the other as a wrong one.
#[actix_web::test]
async fn a_code_is_taken_in_the_sign_in_that_asked_for_it_alone() {
    let scene = Scene::start().await;
    let (first, second) = (scene.sign_in("ada").await, scene.sign_in("ada").await);
    assert_page(&scene.send(&first).await, StatusCode::OK);
    let code = scene.read_code().await;

    let elsewhere = scene.confirm(&second, &code).await;

    assert_page(&elsewhere, StatusCode::UNAUTHORIZED);
    assert!(
        elsewhere.body.contains(
            "The code is wrong, expired, tried too often, or was asked for in another sign-in."
        ),
        "{}",
        elsewhere.body
    );
    assert!(
        elsewhere.body.contains("name=\"code\""),
        "{}",
        elsewhere.body
    );
    let unchanged = scene.show(&second).await;
    assert!(
        unchanged.body.contains("is not verified."),
        "{}",
        unchanged.body
    );
    assert_page(&scene.confirm(&first, &code).await, StatusCode::OK);
}

#[actix_web::test]
async fn a_code_its_realm_has_no_more_of_is_refused_and_the_last_still_taken() {
    let mut scene = Scene::start().await;
    scene.product.settings.email_codes_per_realm = 1;
    scene.add_person(scene.scope, "bob").await;
    let (ada, bob) = (scene.sign_in("ada").await, scene.sign_in("bob").await);
    assert_page(&scene.send(&ada).await, StatusCode::OK);
    let code = scene.read_code().await;
    scene.clock.advance(Duration::from_mins(1));

    for session in [&ada, &bob] {
        let refused = scene.send(session).await;
        assert_page(&refused, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            refused
                .body
                .contains("As many codes as may be in a day were asked for here."),
            "{}",
            refused.body
        );
        assert!(refused.body.contains("name=\"code\""), "{}", refused.body);
    }
    assert!(scene.relay().await.is_empty());
    assert_page(&scene.confirm(&ada, &code).await, StatusCode::OK);
}

/// A code that was copied comes with the spaces around it: the field takes
/// them, and nothing cuts it short.
#[actix_web::test]
async fn the_field_of_the_code_takes_eight_digits_and_the_spaces_around_them() {
    let scene = Scene::start().await;
    let session = scene.sign_in("ada").await;
    let asked = scene.send(&session).await;
    let code = scene.read_code().await;
    let (_, field) = asked
        .body
        .split_once("<input name=\"code\"")
        .expect("a field");
    let (field, _) = field.split_once('>').expect("its end");
    for kept in [
        "inputmode=\"numeric\"",
        "autocomplete=\"one-time-code\"",
        "pattern=\"\\s*[0-9]{8}\\s*\"",
        "required",
    ] {
        assert!(field.contains(kept), "{kept}: {field}");
    }
    assert!(!field.contains("maxlength"), "{field}");

    let pasted = scene.confirm(&session, &format!("%20{code}%20")).await;
    assert_page(&pasted, StatusCode::OK);
}

#[actix_web::test]
async fn each_reason_no_code_can_be_sent_has_its_status_and_its_words() {
    let mut scene = Scene::start().await;
    let session = scene.sign_in("ada").await;

    scene
        .storage
        .give_address("ada", Some("ad\u{e9}@example.org"));
    for answer in [scene.show(&session).await, scene.send(&session).await] {
        assert_page(&answer, StatusCode::CONFLICT);
        assert!(
            answer.body.contains("an address written that way yet"),
            "{}",
            answer.body
        );
    }
    scene.storage.give_address("ada", None);
    for answer in [
        scene.show(&session).await,
        scene.send(&session).await,
        scene.confirm(&session, "12345678").await,
    ] {
        assert_page(&answer, StatusCode::NOT_FOUND);
        assert!(
            answer.body.contains("This account has no email address."),
            "{}",
            answer.body
        );
    }
    scene.storage.give_address("ada", Some("ada@example.org"));
    scene.product.settings.mail = MailService::Off;
    for answer in [scene.show(&session).await, scene.send(&session).await] {
        assert_page(&answer, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            answer.body.contains("No message can be sent from here."),
            "{}",
            answer.body
        );
        assert!(!answer.body.contains("<form"), "{}", answer.body);
    }
    assert!(scene.relay().await.is_empty());
}

#[actix_web::test]
async fn an_address_that_holds_markup_is_shown_as_text() {
    let scene = Scene::start().await;
    let session = scene.sign_in("ada").await;
    scene
        .storage
        .give_address("ada", Some("o'hara&co@example.org"));

    let shown = scene.show(&session).await;

    assert_page(&shown, StatusCode::OK);
    assert!(
        shown
            .body
            .contains("o&#39;hara&#38;co@example.org is not verified."),
        "{}",
        shown.body
    );
}

#[actix_web::test]
async fn a_form_that_cannot_be_read_and_a_path_that_names_no_realm_are_refused() {
    let scene = Scene::start().await;
    let session = scene.sign_in("ada").await;
    let head = [(COOKIE.as_str(), session.as_str()), OWN];
    let long = format!("code={}", "1".repeat(64 * 1024));
    for form in ["", "other=1", "code=1&code=2", &long] {
        let answer = post(&scene.product, CONFIRM, &head, form).await;
        assert_page(&answer, StatusCode::BAD_REQUEST);
        assert!(
            answer
                .body
                .contains("<p class=\"error\">The request is missing a parameter or carries one it cannot.</p>"),
            "{}",
            answer.body
        );
        assert!(!answer.body.contains("on its way"), "{}", answer.body);
    }

    for (path, status) in [
        (
            "/realms/Not%20A%20Name/account/email",
            StatusCode::NOT_FOUND,
        ),
        ("/realms/nobody/account/email", StatusCode::UNAUTHORIZED),
    ] {
        let answer = get(&scene.product, path, &head).await;
        assert_page(&answer, status);
    }
    // Refused by the label, before what it names is looked for.
    let shouted = session.replace("session_acme=", "session_ACME=");
    let head = [(COOKIE.as_str(), shouted.as_str()), OWN];
    for path in [
        "/realms/ACME/account/email/code",
        "/realms/ACME/account/email/confirm",
    ] {
        let answer = post(&scene.product, path, &head, "code=12345678").await;
        assert_page(&answer, StatusCode::UNAUTHORIZED);
    }
}

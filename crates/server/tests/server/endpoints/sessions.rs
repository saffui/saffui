use std::sync::Arc;
use std::time::Duration;

use actix_web::http::header::COOKIE;
use actix_web::http::{Method, StatusCode};
use actix_web::rt::time::{sleep, timeout};
use saffui_core::authz::admin_brake::{AdminBounds, AdminBrake};
use saffui_core::authz::capability::Capability;
use saffui_core::login::session::SessionTicket;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{
    Application, create_administrator, create_person, create_realm, register_application,
};
use saffui_core::testkit::memory::MemoryStorage;
use uuid::Uuid;

use super::admin::call;
use super::login::{get, post};

const PASSWORD: &str = "correct horse battery";
const SESSIONS: &str = "/realms/acme/account/sessions";
const END: &str = "/realms/acme/account/sessions/end";
const EVIL: (&str, &str) = ("origin", "https://evil.example.test");

type Started = (
    saffui_core::app::App,
    Arc<MemoryStorage>,
    RealmScope,
    [(String, Uuid); 2],
);

/// The realm `acme`, the person `ada`, the application `portal`, and two
/// sessions of `ada`: their cookies and their identifiers.
async fn start() -> Started {
    let (product, storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    create_person(&product, scope, "ada", PASSWORD).await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: "https://app.example.test/callback",
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    register_application(&product, scope, portal).await;
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let sent = get(
            &product,
            "/realms/acme/oauth2/authorize?response_type=code&client_id=portal\
            &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid&state=xyz\
            &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
            &[],
        )
        .await;
        let request = sent.read_location_parameter("request").expect("a request");
        let flow = sent
            .read_cookie("__Host-saffui_flow_")
            .expect("a flow cookie");
        let form = format!("request={request}&username=ada&password=correct+horse+battery");
        let signed_in = post(
            &product,
            "/realms/acme/login",
            &[(COOKIE.as_str(), &flow)],
            &form,
        )
        .await;
        let cookie = signed_in
            .read_cookie("__Host-saffui_session_acme=")
            .expect("a session cookie");
        let ticket = cookie
            .split_once('=')
            .and_then(|(_, value)| SessionTicket::parse(value));
        sessions.push((cookie, ticket.expect("a ticket").session));
    }
    let second = sessions.pop().expect("a second session");
    let first = sessions.pop().expect("a first session");
    (product, storage, scope, [first, second])
}

/// Where an administrator reads the sessions of `ada`.
async fn locate_sessions(product: &saffui_core::app::App, scope: RealmScope) -> String {
    let mut work = product.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_person_by_username("ada").await.expect("a read");
    let ada = read.expect("ada").id;
    format!("/admin/v1/realms/acme/users/{ada}/sessions")
}

#[actix_web::test]
async fn a_person_ends_another_session_on_their_page_with_their_password() {
    let (product, _, _, [(kept, in_use), (ended, other)]) = start().await;
    let cookie = [(COOKIE.as_str(), kept.as_str())];

    let listed = get(&product, SESSIONS, &cookie).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(
        listed.body.matches("<strong>This browser</strong>").count(),
        1
    );
    assert!(
        listed.body.contains(&format!("value=\"{other}\"")),
        "{}",
        listed.body
    );
    assert!(
        !listed.body.contains(&format!("value=\"{in_use}\"")),
        "{}",
        listed.body
    );
    let asked = post(&product, END, &cookie, &format!("session={other}")).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(
        asked
            .body
            .contains("Enter your password to end this session.")
    );
    assert!(
        asked.body.contains("autocomplete=\"current-password\""),
        "{}",
        asked.body
    );
    let wrong = post(
        &product,
        END,
        &cookie,
        &format!("session={other}&password=wrong"),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{}", wrong.body);
    let current = post(&product, END, &cookie, &format!("session={in_use}")).await;
    assert_eq!(current.status, StatusCode::CONFLICT, "{}", current.body);

    let form = format!("session={other}&password=correct+horse+battery");
    let done = post(&product, END, &cookie, &form).await;

    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert_eq!(done.location.as_deref(), Some(SESSIONS));
    let gone = get(&product, SESSIONS, &[(COOKIE.as_str(), ended.as_str())]).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED, "{}", gone.body);
    let again = post(&product, END, &cookie, &form).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
}

#[actix_web::test]
async fn the_page_of_sessions_refuses_a_post_from_elsewhere_before_it_ends_anything() {
    let (product, storage, _, [(kept, _), (_, other)]) = start().await;
    let form = format!("session={other}&password=correct+horse+battery");
    let evil = [(COOKIE.as_str(), kept.as_str()), EVIL];

    let reads = storage.count_session_reads();
    for refused in [
        get(&product, SESSIONS, &[]).await,
        post(&product, END, &[], &form).await,
        post(&product, END, &evil, &form).await,
    ] {
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
        assert!(refused.body.contains("Sign in from an application first."));
    }
    let unread = post(
        &product,
        END,
        &[(COOKIE.as_str(), kept.as_str())],
        "session=none",
    )
    .await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST, "{}", unread.body);
    assert_eq!(storage.count_session_reads(), reads);
    let listed = get(&product, SESSIONS, &[(COOKIE.as_str(), kept.as_str())]).await;
    assert!(
        listed.body.contains(&format!("value=\"{other}\"")),
        "nothing ended: {}",
        listed.body
    );
}

#[actix_web::test]
async fn an_administrator_reads_the_sessions_of_a_person_and_a_writer_of_people_ends_one() {
    let (product, _, scope, [(_, first), (_, second)]) = start().await;
    let reader =
        create_administrator(&product, "acme", scope, "reader", &[Capability::UserRead]).await;
    let writer =
        create_administrator(&product, "acme", scope, "writer", &[Capability::UserWrite]).await;
    let listing = locate_sessions(&product, scope).await;
    let ending = format!("{listing}/{second}");

    let listed = call(&product, Method::GET, &listing, Some(&reader), None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let ids: Vec<_> = listed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["id"].clone())
        .collect();
    let mut opened = [first.to_string(), second.to_string()];
    opened.sort_unstable_by(|one, other| other.cmp(one));
    assert_eq!(
        ids, opened,
        "opened at the same instant: by identifier, last first"
    );
    assert_eq!(
        listed.body["items"][0]["methods"],
        serde_json::json!(["pwd"])
    );
    let unwritten = call(&product, Method::DELETE, &ending, Some(&reader), None).await;
    assert_eq!(unwritten.status, StatusCode::FORBIDDEN);

    let ended = call(&product, Method::DELETE, &ending, Some(&writer), None).await;

    assert_eq!(ended.status, StatusCode::NO_CONTENT, "{}", ended.body);
    let again = call(&product, Method::DELETE, &ending, Some(&writer), None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.body["code"], "auth.session_not_found");
    let nobody = format!(
        "/admin/v1/realms/acme/users/{}/sessions",
        Uuid::from_u128(1)
    );
    let absent = call(&product, Method::GET, &nobody, Some(&reader), None).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_eq!(absent.body["code"], "user.not_found");
}

/// A call cut while the end of its session waits: its places stay taken
/// until the session ends, and come back then.
#[actix_web::test]
async fn an_end_whose_call_is_cut_keeps_its_places_until_the_session_ends() {
    let (mut product, storage, scope, [_, (_, second)]) = start().await;
    product.admin_brake = Arc::new(AdminBrake::new(AdminBounds {
        calls_per_tenant: 1,
        ..AdminBounds::LOOSE
    }));
    let capabilities = [Capability::UserRead, Capability::UserWrite];
    let operator = create_administrator(&product, "acme", scope, "operator", &capabilities).await;
    let listing = locate_sessions(&product, scope).await;
    let ending = format!("{listing}/{second}");
    storage.hold_marked_endings();

    let asked = call(&product, Method::DELETE, &ending, Some(&operator), None);
    let cut = timeout(Duration::from_millis(50), asked).await;
    assert!(cut.is_err(), "the call was held, then cut");
    let held = call(&product, Method::GET, &listing, Some(&operator), None).await;
    assert_eq!(
        held.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        held.body
    );
    storage.let_reads_go();

    let mut listed = held;
    for _ in 0..200 {
        if listed.status != StatusCode::SERVICE_UNAVAILABLE {
            break;
        }
        sleep(Duration::from_millis(5)).await;
        listed = call(&product, Method::GET, &listing, Some(&operator), None).await;
    }
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let ids = listed.body["items"].as_array().expect("items").clone();
    assert!(
        !ids.iter().any(|item| item["id"] == second.to_string()),
        "{ids:?}"
    );
}

#[actix_web::test]
async fn a_persons_end_continues_after_the_call_is_cut() {
    let (product, storage, scope, [(kept, _), (ended, other)]) = start().await;
    let mut work = product.storage.begin(scope).await.expect("a unit");
    let person = work
        .read_person_by_username("ada")
        .await
        .expect("a read")
        .expect("ada")
        .id;
    drop(work);
    storage.hold_marked_endings();

    let form = format!("session={other}&password=correct+horse+battery");
    let cookie = [(COOKIE.as_str(), kept.as_str())];
    let cut = timeout(
        Duration::from_millis(50),
        post(&product, END, &cookie, &form),
    )
    .await;
    assert!(cut.is_err(), "the call was held, then cut");
    assert_eq!(storage.count_active_sessions(person), 2);
    let refused = get(&product, SESSIONS, &[(COOKIE.as_str(), ended.as_str())]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);

    storage.let_reads_go();
    timeout(Duration::from_secs(1), async {
        while storage.count_active_sessions(person) != 1 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session row ends");
}

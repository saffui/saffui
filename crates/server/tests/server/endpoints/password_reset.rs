//! The pages that set a new password by a mailed link, and the setting that
//! opens a realm to them.

use std::sync::Arc;
use std::time::Duration;

use actix_web::http::header::{COOKIE, ORIGIN};
use actix_web::http::{Method, StatusCode};
use actix_web::rt::time::{sleep, timeout};
use saffui_core::authz::capability::Capability;
use saffui_core::login::reset::RESET_LABEL;
use saffui_core::settings::{MailService, PasswordResets};
use saffui_core::testkit::crypto::HoldingHasher;
use saffui_core::testkit::fixtures::{create_administrator, prove_password_of};
use serde_json::json;
use uuid::Uuid;

use super::admin::call;
use super::login::{Answer, cut_once_held, get, post};
use super::sign_in_link::{ADA, LOGIN, NOBODY, Node, read_text};

const SETTINGS: &str = "/admin/v1/realms/acme/settings";
const FORGOT: &str = "/realms/acme/password/forgot";
const RESET: &str = "/realms/acme/password/reset";
const SET: &str = "/realms/acme/password/reset?set";
const NEXT: &str = "a+horse+with+another+battery";

/// `acme` open to new passwords on a node that is, where `ada` has one.
async fn open() -> Node {
    let mut node = Node::open().await;
    node.product.settings.password_resets = PasswordResets::Open;
    let begun = node.product.storage.begin(node.scope).await;
    let mut work = begun.expect("a unit of work");
    prove_password_of(&node.product, work.as_mut(), Uuid::from_u128(7)).await;
    work.commit().await.expect("a commit");
    let set = set(&node, &node.operator, r#"{"open":true}"#).await;
    assert_eq!(set.0, StatusCode::OK);
    node
}

async fn set(node: &Node, token: &str, body: &str) -> (StatusCode, serde_json::Value) {
    let path = format!("{SETTINGS}/password-reset");
    let set = call(&node.product, Method::PUT, &path, Some(token), Some(body)).await;
    (set.status, set.body)
}

/// The secret of a link mailed to `ada`.
async fn receive_link(node: &Node) -> String {
    let asked = post(&node.product, FORGOT, &[], &format!("email={ADA}")).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let link = node.read_link().await.expect("a link");
    let (path, secret) = link.split_once('#').expect("a secret");
    assert_eq!(path, RESET);
    secret.to_owned()
}

async fn reset(node: &Node, secret: &str, confirmation: &str) -> Answer {
    let form = format!("token={secret}&password={NEXT}&confirmation={confirmation}");
    post(&node.product, SET, &[], &form).await
}

#[actix_web::test]
async fn both_pages_read_nothing_and_the_first_answers_alike_whoever_has_the_address() {
    let node = open().await;
    let store = &node.storage;
    let count_reads = || (store.count_units_of_work(), store.count_realm_locations());
    let reads = count_reads();
    for path in [FORGOT, RESET, SET] {
        let page = get(&node.product, path, &[]).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert_eq!(page.read_header("cache-control"), Some("no-store"));
        assert_eq!(page.read_header("referrer-policy"), Some("same-origin"));
        let policy = page.read_header("content-security-policy").expect("one");
        assert!(policy.starts_with("default-src 'none'; "), "{policy}");
        assert!(!page.body.contains("src="), "{}", page.body);
        let script = include_str!("../../../templates/link_script.js");
        let (_, script) = script.split_once("-#}\n").expect("a script");
        let read_by_script = [
            script.trim_end(),
            "location.hash.slice(1) || field.value;",
            "<button type=\"submit\" disabled>",
            "<p id=\"link-note\" class=\"error\" hidden>",
            "<noscript>",
        ];
        let shown = read_by_script.map(|part| page.body.contains(part));
        assert_eq!(shown, [path != FORGOT; 5], "{}", page.body);
    }
    let token = "A".repeat(43);
    let form = format!("email={ADA}&token={token}&password={NEXT}&confirmation={NEXT}");
    let elsewhere = [(ORIGIN.as_str(), "https://elsewhere.example")];
    for path in [FORGOT, RESET] {
        for (head, form) in [(&elsewhere[..], form.as_str()), (&[], "unread")] {
            let refused = post(&node.product, path, head, form).await;
            assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{path}");
            assert!(refused.body.contains("The request is missing a parameter"));
        }
    }
    assert_eq!(count_reads(), reads);

    let (mut shown, events) = (Vec::new(), node.list_events().len());
    for address in [NOBODY, "bob%40example.org", ADA] {
        let page = post(&node.product, FORGOT, &[], &format!("email={address}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        // They come in no order.
        let mut names: Vec<_> = page.head.iter().map(|(name, _)| name.clone()).collect();
        names.sort();
        shown.push((names, read_text(&page)));
    }
    assert_eq!(shown, [&shown[0]; 3].map(Clone::clone));
    node.read_link().await.expect("a link");
    assert_eq!(node.mailer.read_handed().len(), 1);
    assert_eq!(node.list_events().len(), events, "nothing in the chain");
}

#[actix_web::test]
async fn the_page_of_a_link_gives_it_back_until_it_is_used_and_signs_nobody_in() {
    let node = open().await;
    let secret = receive_link(&node).await;
    let action = format!("action=\"{SET}\"");
    let differing = reset(&node, &secret, "another").await;
    assert_eq!(differing.status, StatusCode::BAD_REQUEST);
    let kept = format!("name=\"token\" value=\"{secret}\"");
    for shown in ["The two passwords differ.", &kept, &action] {
        assert!(differing.body.contains(shown), "{}", differing.body);
    }
    assert_eq!(differing.body.matches(&secret).count(), 1);
    let short = format!("token={secret}&password=x&confirmation=x");
    let short = post(&node.product, SET, &[], &short).await;
    assert!(short.body.contains(&kept), "{}", short.body);

    let used = reset(&node, &secret, NEXT).await;

    assert_eq!(used.status, StatusCode::OK, "{}", used.body);
    assert!(used.body.contains("Your password was changed."));
    assert!(used.cookies.is_empty(), "{:?}", used.cookies);
    let dead = reset(&node, &secret, NEXT).await;
    assert_eq!(dead.status, StatusCode::BAD_REQUEST);
    let shown = ["This link works no more.", FORGOT, "<form"].map(|part| dead.body.contains(part));
    assert_eq!(shown, [true, true, false], "{}", dead.body);
}

/// The hash was begun when the browser went away: the password it gave is
/// set, and the link it used is dead without another hash.
#[actix_web::test]
async fn a_new_password_is_set_after_the_call_is_cut() {
    let mut node = open().await;
    let hasher = Arc::new(HoldingHasher::default());
    node.product.hasher = hasher.clone();
    let secret = receive_link(&node).await;
    let events = node.list_events().len();
    hasher.hold_next();
    cut_once_held(reset(&node, &secret, NEXT), || hasher.is_reached()).await;
    assert_eq!(node.list_events().len(), events);

    hasher.resume_held();
    let set = async {
        while node.list_events().len() == events {
            sleep(Duration::from_millis(5)).await;
        }
    };
    let set = timeout(Duration::from_secs(10), set).await;
    set.expect("the password is set");
    let told = node.list_events().pop().expect("an event");
    assert_eq!(told["kind"], "person.password_reset");
    hasher.hold_next();
    let again = timeout(Duration::from_secs(10), reset(&node, &secret, NEXT)).await;
    let again = again.expect("it waits for no hash").body;
    assert!(again.contains("This link works no more."), "{again}");
}

#[actix_web::test]
async fn a_node_or_a_realm_that_is_closed_refuses_and_the_node_alone_says_so_before() {
    let mut node = open().await;
    let asked = node.ask_page().await;
    let offers = async |node: &Node| {
        let page = format!("{LOGIN}?request={}", asked.request);
        let cookie = [(COOKIE.as_str(), asked.cookie.as_str())];
        let page = get(&node.product, &page, &cookie).await;
        page.body.contains(&format!("{FORGOT}\">{RESET_LABEL}</a>"))
    };
    let refuses = |page: &Answer| {
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
        let told = "A new password cannot be set from here.";
        assert!(page.body.contains(told), "{}", page.body);
    };
    let units = node.storage.count_units_of_work();
    assert!(offers(&node).await);
    let after = node.storage.count_units_of_work();
    assert_eq!(after, units, "it reads nothing");
    let secret = receive_link(&node).await;
    set(&node, &node.operator, r#"{"open":false}"#).await;
    assert!(offers(&node).await, "the page does not know");
    let form = format!("email={ADA}");
    refuses(&post(&node.product, FORGOT, &[], &form).await);
    refuses(&reset(&node, &secret, NEXT).await);

    set(&node, &node.operator, r#"{"open":true}"#).await;
    node.product.settings.mail = MailService::Off;
    assert!(!offers(&node).await, "no mail leaves");
    let kept = reset(&node, &secret, NEXT).await.body;
    assert!(kept.contains(&secret), "{kept}");
    node.product.settings.mail = MailService::Served;
    node.product.settings.password_resets = PasswordResets::Closed;
    assert!(!offers(&node).await);
    refuses(&get(&node.product, FORGOT, &[]).await);
    refuses(&get(&node.product, RESET, &[]).await);
    refuses(&post(&node.product, FORGOT, &[], &form).await);
    refuses(&reset(&node, &secret, NEXT).await);
}

#[actix_web::test]
async fn whether_a_realm_sets_passwords_by_link_is_written_alone_by_whoever_writes_it() {
    let node = open().await;
    let reads = [Capability::RealmRead];
    let reader = create_administrator(&node.product, "acme", node.scope, "reader", &reads).await;
    let events = node.list_events().len();
    let refused = set(&node, &reader, r#"{"open":false}"#).await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN);
    for partial in ["{}", r#"{"open":true,"served":true}"#] {
        let refused = set(&node, &node.operator, partial).await;
        assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{partial}");
    }
    assert_eq!(node.list_events().len(), events);

    let (status, closed) = set(&node, &node.operator, r#"{"open":false}"#).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(closed["password_reset"], json!({ "open": false }));

    let told = node.list_events().pop().expect("an event");
    assert_eq!(told["kind"], "realm.settings_changed");
    assert_eq!(told["payload"]["part"], "password_reset");
}

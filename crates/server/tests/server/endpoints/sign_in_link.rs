use std::sync::Arc;
use std::time::Duration;

use actix_web::http::header::{COOKIE, ORIGIN};
use actix_web::http::{Method, StatusCode};
use saffui_core::audit::EventKind;
use saffui_core::authz::capability::Capability;
use saffui_core::directory::Person;
use saffui_core::features::Features;
use saffui_core::settings::MailService;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::{
    create_administrator, create_person, create_realm, serve_sign_in_links,
};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};
use uuid::Uuid;

use super::admin::call;
use super::login::{Answer, get, post, register_portal, write_authorize_path};

const SETTING: &str = "/admin/v1/realms/acme/settings/sign-in-link";
pub(super) const LOGIN: &str = "/realms/acme/login";
const LINK: &str = "/realms/acme/login/link";
pub(super) const ADA: &str = "ada%40example.org";
pub(super) const NOBODY: &str = "nobody%40example.org";
const OFFER: &str = "Send me a link";
const UNUSABLE: &str = "This link does not sign you in here.";

/// `acme`, open to links on a node that serves them, and `ada`, whose
/// address is verified.
pub(super) struct Node {
    pub(super) product: saffui_core::app::App,
    pub(super) storage: Arc<MemoryStorage>,
    clock: Arc<FixedClock>,
    pub(super) mailer: RecordingMailer,
    pub(super) scope: RealmScope,
    pub(super) operator: String,
}

/// A request, the cookie that binds it, and whether its page offers a link.
pub(super) struct Asked {
    pub(super) request: String,
    pub(super) cookie: String,
    offered: bool,
}

impl Node {
    pub(super) async fn open() -> Self {
        let (mut product, storage, clock) = MemoryStorage::wire_with_clock();
        product.settings.mail = MailService::Served;
        product.features = serve_sign_in_links();
        let scope = create_realm(&product, "acme").await;
        let ada = Person {
            id: Uuid::from_u128(7),
            username: "ada".to_owned(),
            email: Some("ada@example.org".to_owned()),
            email_verified: true,
            display_name: None,
            enabled: true,
            created_at: product.now(),
        };
        let mut work = product.storage.begin(scope).await.expect("a unit of work");
        work.insert_person(&ada).await.expect("a person");
        work.commit().await.expect("a commit");
        create_person(&product, scope, "bob", "correct horse battery").await;
        register_portal(&product, scope).await;
        let rights = [Capability::RealmRead, Capability::RealmWrite];
        let operator = create_administrator(&product, "acme", scope, "operator", &rights).await;
        let node = Self {
            product,
            storage,
            clock,
            mailer: RecordingMailer::default(),
            scope,
            operator,
        };
        assert_eq!(
            node.set(true).await,
            json!({ "open": true, "served": true })
        );
        node
    }

    async fn set(&self, open: bool) -> Value {
        let (token, body) = (self.operator.as_str(), json!({ "open": open }).to_string());
        let written = call(
            &self.product,
            Method::PUT,
            SETTING,
            Some(token),
            Some(&body),
        );
        written.await.body
    }

    pub(super) async fn ask_page(&self) -> Asked {
        let sent = get(&self.product, &write_authorize_path(&self.product, ""), &[]).await;
        let request = sent.read_location_parameter("request");
        Asked {
            request: request.expect("a pending request"),
            cookie: sent.read_cookie("__Host-saffui_flow_").expect("a cookie"),
            offered: sent.read_location_parameter("link").as_deref() == Some("1"),
        }
    }

    async fn submit(&self, path: &str, asked: &Asked, field: &str) -> Answer {
        let form = format!("request={}&{field}", asked.request);
        let cookie = [(COOKIE.as_str(), asked.cookie.as_str())];
        post(&self.product, path, &cookie, &form).await
    }

    async fn send(&self, asked: &Asked, address: &str) -> Answer {
        self.submit(LOGIN, asked, &format!("email={address}")).await
    }

    /// Relays what waits, and gives the address of the page of its link.
    pub(super) async fn read_link(&self) -> Option<String> {
        let (storage, mailer) = (self.storage.as_ref(), Some(&self.mailer as _));
        let relayed = run_unhurried_pass(&self.product, storage, mailer).await;
        relayed.expect("a pass");
        let mail = self.mailer.read_handed().pop()?;
        let (_, rest) = mail.body.text().split_once("https://id.example.test/r")?;
        let link = rest.split_whitespace().next()?;
        Some(format!("/r{link}"))
    }

    /// A request, and the secret of the link mailed for it.
    async fn ask_link(&self) -> (Asked, String) {
        let asked = self.ask_page().await;
        let sent = self.send(&asked, ADA).await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
        let link = self.read_link().await.expect("a link");
        let (_, secret) = link.split_once('#').expect("a secret");
        (asked, format!("token={secret}"))
    }

    pub(super) fn list_events(&self) -> Vec<Value> {
        self.storage.read_audit_envelopes(self.scope.realm())
    }
}

/// A page without what each one draws anew.
pub(super) fn read_text(page: &Answer) -> String {
    let nonce = page.body.split("nonce=\"").nth(1).unwrap_or_default();
    let nonce = nonce.split('"').next().unwrap_or_default();
    page.body.replace(nonce, "")
}

/// The first form again, with what is said; a refused password keeps what it
/// offers.
fn assert_form_again(page: &Answer, status: StatusCode, said: &str, offered: bool) {
    assert_eq!(page.status, status, "{}", page.body);
    assert!(page.body.contains(said), "{}", page.body);
    let offers = [OFFER, "name=\"link\" value=\"1\""].map(|part| page.body.contains(part));
    assert_eq!(offers, [offered; 2], "{}", page.body);
    assert_eq!(page.read_header("cache-control"), Some("no-store"));
}

#[actix_web::test]
async fn a_link_asked_on_the_page_signs_in_by_its_button_alone() {
    let node = Node::open().await;
    let asked = node.ask_page().await;
    assert!(asked.offered);
    let cookie = [(COOKIE.as_str(), asked.cookie.as_str())];
    let storage = &node.storage;
    let count_reads = || {
        (
            storage.count_units_of_work(),
            storage.count_realm_locations(),
        )
    };
    let reads = count_reads();
    let page = format!("{LOGIN}?request={}&link=1", asked.request);
    let page = get(&node.product, &page, &cookie).await;
    assert_form_again(&page, StatusCode::OK, "Password", true);
    assert_eq!(count_reads(), reads, "it reads nothing");
    let events = node.list_events().len();

    let sent = node.send(&asked, ADA).await;

    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert!(
        sent.body.contains("It works until 12:10 UTC"),
        "{}",
        sent.body
    );
    assert_eq!(node.list_events().len(), events, "nothing in the chain");
    let link = node.read_link().await.expect("a link");
    let (address, secret) = link.split_once('#').expect("a secret");
    let reads = count_reads();
    let opened = get(&node.product, address, &cookie).await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
    assert_eq!(opened.read_header("cache-control"), Some("no-store"));
    assert!(opened.body.contains("<button type=\"submit\" disabled>"));
    assert!(opened.body.contains("<noscript>"));
    let policy = opened.read_header("content-security-policy").expect("one");
    assert!(policy.starts_with("default-src 'none'; "), "{policy}");
    assert!(policy.contains("script-src 'nonce-"), "{policy}");
    assert!(!opened.body.contains("src="), "{}", opened.body);
    // The one script, word for word.
    let script = include_str!("../../../templates/link_script.js");
    let (_, script) = script.split_once("-#}\n").expect("a script");
    assert!(opened.body.contains(script.trim_end()), "{}", opened.body);
    let bare = get(&node.product, address, &[]).await;
    assert_eq!(count_reads(), reads, "they read nothing");

    let signed_in = node.submit(LINK, &asked, &format!("token={secret}")).await;

    assert_eq!(
        signed_in.status,
        StatusCode::SEE_OTHER,
        "{}",
        signed_in.body
    );
    assert!(signed_in.read_location_parameter("code").is_some());
    assert_eq!(signed_in.read_cookie("__Host-saffui_mark_"), None);
    let events = node.list_events();
    let opened = events
        .iter()
        .find(|event| event["kind"] == "session.opened");
    let methods = &opened.expect("the session")["payload"]["methods"];
    assert_eq!(methods, &json!(["email"]));
    let session = signed_in.read_cookie("__Host-saffui_session_acme=");
    let session = [(COOKIE.as_str(), &*session.expect("a session"))];
    let listed = get(&node.product, "/realms/acme/account/sessions", &session).await;
    assert!(listed.body.contains("email link"), "{}", listed.body);

    // Whatever keeps a link from signing in here says the same words.
    let again = node.submit(LINK, &asked, &format!("token={secret}")).await;
    let elsewhere = Asked {
        cookie: node.ask_page().await.cookie,
        ..node.ask_page().await
    };
    let stray = node
        .submit(LINK, &elsewhere, &format!("token={secret}"))
        .await;
    let wrong = node
        .submit(LINK, &node.ask_page().await, "token=nothing")
        .await;
    assert_eq!(bare.status, StatusCode::OK);
    for refused in [&again, &stray, &wrong] {
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        assert_eq!(read_text(refused), read_text(&bare));
    }
    assert!(bare.body.contains(UNUSABLE), "{}", bare.body);
    assert!(!bare.body.contains("<button"), "{}", bare.body);
}

#[actix_web::test]
async fn an_address_is_answered_alike_whoever_it_belongs_to() {
    let mut node = Node::open().await;
    node.product.settings.sign_in_links_per_realm = 1;
    for (mailed, status) in [(1, StatusCode::OK), (1, StatusCode::UNAUTHORIZED)] {
        let mut shown = Vec::new();
        // Nobody's, one not verified yet, then a verified one.
        for address in [NOBODY, "bob%40example.org", ADA] {
            let asked = node.ask_page().await;
            let page = node.send(&asked, address).await;
            assert_eq!(page.status, status, "{address}: {}", page.body);
            let typed = address.replace("%40", "@");
            let text = read_text(&page).replace(&typed, "");
            let mut names: Vec<_> = page.head.iter().map(|(name, _)| name.clone()).collect();
            names.sort_unstable();
            shown.push((names, text.replace(&asked.request, "")));
        }
        assert_eq!(shown, [&shown[0]; 3].map(Clone::clone));
        node.read_link().await;
        assert_eq!(node.mailer.read_handed().len(), mailed);
    }
}

#[actix_web::test]
async fn each_refusal_of_a_link_is_said_on_the_page_that_can_still_answer() {
    let node = Node::open().await;
    let asked = node.ask_page().await;
    let wrong = node.submit(LOGIN, &asked, "link=1&username=ada&password=x");
    assert_form_again(&wrong.await, StatusCode::UNAUTHORIZED, "is wrong", true);
    let strange = node.send(&asked, "ada").await;
    assert_form_again(&strange, StatusCode::UNAUTHORIZED, "address", true);
    node.ask_link().await;
    let first = node.send(&asked, ADA).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let soon = node.send(&asked, ADA).await;
    let said = "A link was sent less than a minute ago";
    assert_form_again(&soon, StatusCode::UNAUTHORIZED, said, true);
    let gone = Asked {
        request: Uuid::nil().to_string(),
        ..asked
    };
    let gone = node.send(&gone, ADA).await;
    assert_eq!(gone.status, StatusCode::BAD_REQUEST, "{}", gone.body);
    assert!(!gone.body.contains("<form"), "{}", gone.body);

    // A link that was used and led nowhere says that it may be spent.
    node.clock.advance(Duration::from_mins(1));
    let (asked, token) = node.ask_link().await;
    node.storage
        .refuse_commits_recording(EventKind::SessionOpened);
    let failed = node.submit(LINK, &asked, &token).await;
    let said = "If this link no longer works, sign in with your password";
    assert_form_again(&failed, StatusCode::SERVICE_UNAVAILABLE, said, true);
    let again = node.submit(LINK, &asked, &token).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.body.contains(UNUSABLE), "{}", again.body);
}

/// What the page is asked to show decides nothing: the realm does, and the
/// node.
#[actix_web::test]
async fn a_realm_closed_and_a_node_that_serves_none_offer_and_take_no_link() {
    let mut node = Node::open().await;
    let (asked, token) = node.ask_link().await;
    node.set(false).await;
    let said = "Sign-in by link is not offered here.";
    let refused = node.submit(LINK, &asked, &token).await;
    assert_form_again(&refused, StatusCode::UNAUTHORIZED, said, false);
    node.product.settings.mail = MailService::Off;
    assert_eq!(node.set(true).await["served"], false);
    assert!(!node.ask_page().await.offered, "no mail leaves");
    node.product.settings.mail = MailService::Served;
    node.product.features = Features::default();
    assert_eq!(
        node.set(true).await,
        json!({ "open": true, "served": false })
    );
    for open in [true, false] {
        let asked = node.ask_page().await;
        assert!(!asked.offered, "{open}");
        let refused = node.send(&asked, ADA).await;
        assert_form_again(&refused, StatusCode::UNAUTHORIZED, said, false);
        node.product.features = serve_sign_in_links();
        node.set(false).await;
    }
}

#[actix_web::test]
async fn a_form_posted_from_another_site_asks_for_no_link_and_uses_none() {
    let node = Node::open().await;
    let (asked, token) = node.ask_link().await;
    node.clock.advance(Duration::from_mins(1));
    let units = node.storage.count_units_of_work();
    for (path, field) in [(LOGIN, format!("email={ADA}")), (LINK, token.clone())] {
        let head = [
            (COOKIE.as_str(), asked.cookie.as_str()),
            (ORIGIN.as_str(), "https://elsewhere.example"),
        ];
        let form = format!("request={}&{field}", asked.request);
        let refused = post(&node.product, path, &head, &form).await;
        assert!(refused.status.is_client_error(), "{path}: {}", refused.body);
    }
    assert_eq!(
        node.storage.count_units_of_work(),
        units,
        "nothing was read"
    );
    let used = node.submit(LINK, &asked, &token).await;
    assert_eq!(used.status, StatusCode::SEE_OTHER, "{}", used.body);
}

#[actix_web::test]
async fn whether_links_sign_in_is_read_and_written_by_whoever_writes_the_realm() {
    let node = Node::open().await;
    let reads = [Capability::RealmRead];
    let reader = create_administrator(&node.product, "acme", node.scope, "reader", &reads).await;
    let ask = async |method, token: &str, body: Option<&str>| {
        call(&node.product, method, SETTING, Some(token), body).await
    };
    let read = ask(Method::GET, &reader, None).await;
    assert_eq!(read.body, json!({ "open": true, "served": true }));
    let events = node.list_events().len();
    let refused = ask(Method::PUT, &reader, Some(r#"{"open":false}"#)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    for partial in ["{}", r#"{"open":true,"served":true}"#] {
        let refused = ask(Method::PUT, &node.operator, Some(partial)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{partial}");
    }
    assert_eq!(node.list_events().len(), events);
    let read = ask(Method::GET, &reader, None).await;
    assert_eq!(read.body["open"], true);

    node.set(false).await;

    let told = node.list_events().pop().expect("an event");
    assert_eq!(told["kind"], "realm.settings_changed");
    assert_eq!(told["payload"]["part"], "sign_in_link");
    assert_eq!(told["payload"]["open"], false);
}

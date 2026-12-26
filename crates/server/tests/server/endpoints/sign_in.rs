use std::sync::Arc;

use actix_web::http::header::COOKIE;
use actix_web::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use saffui_core::authz::capability::Capability;
use saffui_core::settings::SignInPolicySwitch;
use saffui_core::testkit::fixtures::{
    create_administrator, create_application, create_person, create_realm,
};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};
use uuid::Uuid;

use super::admin::{Answer, call};
use super::login::{get, post};

const POLICY: &str = "/admin/v1/realms/acme/settings/sign-in";
const CALLBACK: &str = "https://app.example.test/callback";
const PASSWORD: &str = "correct horse battery";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct Node {
    product: saffui_core::app::App,
    storage: Arc<MemoryStorage>,
    scope: saffui_core::tenancy::RealmScope,
    operator: String,
}

impl Node {
    /// The realm `acme` on a node opened to sign-in policies, the person
    /// `ada`, the public client `portal`, and an operator that writes realms.
    async fn open() -> Self {
        let (mut product, storage) = MemoryStorage::wire();
        product.settings.sign_in_policy = SignInPolicySwitch::Open;
        let scope = create_realm(&product, "acme").await;
        create_person(&product, scope, "ada", PASSWORD).await;
        create_application(&product, scope, "portal", CALLBACK, true).await;
        let capabilities = [Capability::RealmRead, Capability::RealmWrite];
        let operator =
            create_administrator(&product, "acme", scope, "operator", &capabilities).await;
        Self {
            product,
            storage,
            scope,
            operator,
        }
    }

    async fn send(&self, method: Method, body: Option<&Value>) -> Answer {
        let body = body.map(Value::to_string);
        let token = Some(self.operator.as_str());
        call(&self.product, method, POLICY, token, body.as_deref()).await
    }

    fn count_events(&self) -> usize {
        self.storage.read_audit_envelopes(self.scope.realm()).len()
    }
}

#[actix_web::test]
async fn a_sign_in_policy_outside_its_bounds_is_refused() {
    let node = Node::open().await;

    for refused in [
        json!({ "second_factor": "optional", "max_authentication_age": 299 }),
        json!({ "second_factor": "optional", "max_authentication_age": 43_201 }),
        json!({ "second_factor": "always", "max_authentication_age": null }),
    ] {
        let answer = node.send(Method::PUT, Some(&refused)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(answer.body["code"], "realm.settings_invalid", "{refused}");
    }
    let unknown = json!({
        "second_factor": "optional",
        "max_authentication_age": null,
        "remember_device": true,
    });
    let below = json!({ "second_factor": "optional", "max_authentication_age": -1 });
    let spelled = json!({ "second_factor": "optional", "max_authentication_age": "300" });
    for unreadable in [unknown, below, spelled] {
        let answer = node.send(Method::PUT, Some(&unreadable)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{unreadable}");
        let code = &answer.body["code"];
        assert_eq!(code, "platform.request_invalid", "{unreadable}");
    }
}

#[actix_web::test]
async fn a_sign_in_policy_missing_a_field_is_refused_and_writes_nothing() {
    let node = Node::open().await;
    let asked = json!({ "second_factor": "required", "max_authentication_age": 3600 });
    let written = node.send(Method::PUT, Some(&asked)).await;
    assert_eq!(written.status, StatusCode::OK, "{}", written.body);
    let events = node.count_events();

    for partial in [
        json!({ "max_authentication_age": 3600 }),
        json!({ "second_factor": "required" }),
    ] {
        let answer = node.send(Method::PUT, Some(&partial)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{partial}");
        assert_eq!(answer.body["code"], "platform.request_invalid", "{partial}");
    }

    let read = node.send(Method::GET, None).await;
    assert_eq!(read.body, written.body);
    assert_eq!(node.count_events(), events);
}

#[actix_web::test]
async fn a_sign_in_policy_on_its_bounds_is_written() {
    let node = Node::open().await;

    for age in [json!(300), json!(43_200), Value::Null] {
        let asked = json!({ "second_factor": "optional", "max_authentication_age": age });
        let written = node.send(Method::PUT, Some(&asked)).await;
        assert_eq!(written.status, StatusCode::OK, "{}", written.body);
        let read = node.send(Method::GET, None).await;
        assert_eq!(read.body["max_authentication_age"], age);
        assert_eq!(read.body, written.body);
    }
}

#[actix_web::test]
async fn an_open_node_says_it_accepts_requirements() {
    let mut node = Node::open().await;
    let read = node.send(Method::GET, None).await;
    assert_eq!(
        read.body,
        json!({
            "second_factor": "optional",
            "max_authentication_age": null,
            "accepts_requirements": true,
        })
    );

    node.product.settings.sign_in_policy = SignInPolicySwitch::Closed;

    let read = node.send(Method::GET, None).await;
    assert_eq!(read.body["accepts_requirements"], false);
    let asked = json!({ "second_factor": "required", "max_authentication_age": null });
    let refused = node.send(Method::PUT, Some(&asked)).await;
    assert_eq!(refused.body["code"], "realm.settings_invalid");
}

/// A session opened by the password alone where the realm asks a second
/// factor serves to set one up, and answers for its person on no other
/// page of the account.
#[actix_web::test]
async fn a_session_held_to_setting_a_factor_up_answers_none_of_the_other_account_pages() {
    let node = Node::open().await;
    let asked = json!({ "second_factor": "required", "max_authentication_age": null });
    node.send(Method::PUT, Some(&asked)).await;
    let challenge = URL_SAFE_NO_PAD.encode(node.product.digester.sha256(VERIFIER.as_bytes()));
    let authorize = format!(
        "/realms/acme/oauth2/authorize?response_type=code&client_id=portal\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid\
         &state=xyz&code_challenge={challenge}&code_challenge_method=S256"
    );
    let sent_to_login = get(&node.product, &authorize, &[]).await;
    let request = sent_to_login
        .read_location_parameter("request")
        .expect("a pending request");
    let flow = sent_to_login
        .read_cookie("__Host-saffui_flow_")
        .expect("a flow cookie");

    let form = format!("request={request}&username=ada&password=correct+horse+battery");
    let cookie = [(COOKIE.as_str(), flow.as_str())];
    let page = post(&node.product, "/realms/acme/login", &cookie, &form).await;

    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("/realms/acme/account/authenticator"));
    let marked = page.read_cookie("__Host-saffui_mark_acme=");
    assert!(marked.is_some(), "the browser is marked as at any sign-in");
    let session = page
        .read_cookie("__Host-saffui_session_acme=")
        .expect("a session");
    let cookie = [(COOKIE.as_str(), session.as_str())];
    let set_up = get(&node.product, "/realms/acme/account/authenticator", &cookie).await;
    assert_eq!(set_up.status, StatusCode::OK, "{}", set_up.body);
    for elsewhere in [
        "/realms/acme/account/consents",
        "/realms/acme/account/email",
        "/realms/acme/account/sessions",
    ] {
        let held = get(&node.product, elsewhere, &cookie).await;
        let unknown = get(&node.product, elsewhere, &[]).await;
        assert_eq!(held.status, unknown.status, "{elsewhere}");
        assert_eq!(held.location, unknown.location, "{elsewhere}");
    }
    let end = "/realms/acme/account/sessions/end";
    let form = format!("session={}&password=correct+horse+battery", Uuid::nil());
    let held = post(&node.product, end, &cookie, &form).await;
    assert_eq!(held.status, StatusCode::UNAUTHORIZED, "{}", held.body);
}

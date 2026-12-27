//! Signing in by a link on the real binary: a person asks for one on the
//! hosted page, reads it in their mail and opens it in the browser that asked.

use std::sync::mpsc;
use std::time::Duration;

use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use serde_json::json;

use super::{
    FORM, ask_operator_token, exchange_code_of, make, prepare_realm_with_operator, send_json,
    set_up_authenticator_from, verify_with_published_keys, write_authorize_path,
};
use crate::directory::verify_address;
use crate::relay::write_relaying_command;
use crate::support::http::{read_cookie, read_header, read_parameter};
use crate::support::mail::{Recipients, TakenMail, start_mail_relay};
use crate::support::{database, http, node, read_json};

const SETTING: &str = "/admin/v1/realms/acme/settings/sign-in-link";
const LOGIN: &str = "/realms/acme/login";
const LINK: &str = "/realms/acme/login/link";
const ORIGIN: &str = "https://id.example.test";
const UNUSABLE: &str = "This link does not sign you in here.";

/// The realm `acme` open to links on a node that serves them, and `ada`, who
/// proved their address. Returns the bearer of the operator beside.
fn prepare_links(database: &TestDatabase) -> (node::Node, String, mpsc::Receiver<TakenMail>) {
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let plain = write_relaying_command(database, relay);
    let (node, operator) = prepare_realm_with_operator(database, plain);
    verify_address(&node, &mails);
    node.stop();
    let mut command = write_relaying_command(database, relay);
    command
        .env("SAFFUI_PUBLIC_ORIGIN", ORIGIN)
        .env("SAFFUI_FEATURES", "+email-sign-in")
        .env("SAFFUI_SIGN_IN_POLICY", "open");
    let node = node::Node::start(command, database);

    let closed = http::get(node.data, &write_authorize_path()).expect("an answer");
    let login = read_header(&closed, "location").expect("a location");
    assert_eq!(read_parameter(login, "link"), None, "closed: {login}");
    let bearer = ask_operator_token(&node, &operator);
    let opened = send_json(&node, "PUT", SETTING, &bearer, &json!({ "open": true }));
    assert_eq!(opened.status, 200, "{}", opened.body);
    let served = json!({ "open": true, "served": true });
    assert_eq!(read_json(&opened.body), served);
    (node, bearer, mails)
}

/// A browser on a request of `portal`.
struct Browser {
    request: String,
    flow: String,
}

impl Browser {
    /// Sent from `portal` to the page of sign-in, which offers a link.
    fn start(node: &node::Node) -> Self {
        let sent = http::get(node.data, &write_authorize_path()).expect("an answer");
        let login = read_header(&sent, "location").expect("a location");
        assert_eq!(read_parameter(login, "link").as_deref(), Some("1"));
        Self {
            request: read_parameter(login, "request").expect("a pending request"),
            flow: read_cookie(&sent, "__Host-saffui_flow_").expect("a flow cookie"),
        }
    }

    fn open(&self, node: &node::Node, path: &str) -> http::Answer {
        http::send_request(node.data, "GET", path, &[("Cookie", &self.flow)], "")
            .expect("an answer")
    }

    fn post(&self, node: &node::Node, path: &str, field: &str) -> http::Answer {
        let head = [FORM, ("Cookie", &self.flow), ("Origin", ORIGIN)];
        let form = format!("request={}&{field}", self.request);
        http::send_request(node.data, "POST", path, &head, &form).expect("an answer")
    }

    /// Asks for a link to the address of `ada`. Returns the address it opens,
    /// and what follows the hash.
    fn ask_for_link(
        &self,
        node: &node::Node,
        mails: &mpsc::Receiver<TakenMail>,
    ) -> (String, String) {
        let asked = self.post(node, LOGIN, "email=ada%40example.org");
        assert_eq!(asked.status, 200, "{}", asked.body);
        assert!(asked.body.contains("Check your mail"), "{}", asked.body);
        let mail = mails.recv_timeout(Duration::from_secs(10));
        let mail = mail.expect("the message, in time");
        assert_eq!(mail.read_header("To"), Some("<ada@example.org>"));
        let (_, link) = mail.text.rsplit_once(ORIGIN).expect("a link to the node");
        let (path, rest) = link.split_once('#').expect("what follows the hash");
        let token: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
        assert_eq!(token.len(), 43, "{}", mail.text);
        assert_eq!(path, format!("{LINK}?request={}", self.request));
        assert!(!asked.body.contains(&token), "in the message alone");
        (path.to_owned(), token)
    }
}

#[test]
fn a_person_signs_in_by_a_link_once_and_only_in_the_browser_that_asked() {
    let database = database::create_database(EMBEDDED);
    let (node, _, mails) = prepare_links(&database);
    let browser = Browser::start(&node);
    let (path, token) = browser.ask_for_link(&node, &mails);

    let elsewhere = http::get(node.data, &path).expect("an answer");
    assert_eq!(elsewhere.status, 200, "{}", elsewhere.body);
    assert!(elsewhere.body.contains(UNUSABLE), "{}", elsewhere.body);
    assert!(!elsewhere.body.contains("<button"), "{}", elsewhere.body);
    let opened = browser.open(&node, &path);
    assert_eq!(opened.status, 200, "{}", opened.body);
    assert!(opened.body.contains("<button type=\"submit\" disabled>"));

    let signed_in = browser.post(&node, LINK, &format!("token={token}"));
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let session = read_cookie(&signed_in, "__Host-saffui_session_acme=");
    assert!(session.is_some(), "{}", signed_in.head);
    let left = read_cookie(&signed_in, "__Host-saffui_flow_").expect("the flow cookie");
    assert!(left.ends_with('='), "taken back: {left}");
    let tokens = exchange_code_of(&node, &signed_in);
    let identity = tokens["id_token"].as_str().expect("an ID token");
    let (_, identity) = verify_with_published_keys(&node, identity);
    assert_eq!(identity["amr"], json!(["email"]));
    assert_eq!(identity["acr"], "1");
    assert_eq!(identity["email"], "ada@example.org");

    // The browser gave its cookie back: it reads what any other reads.
    let reopened = http::get(node.data, &path).expect("an answer");
    assert_eq!(reopened.body.matches("<button").count(), 0);
    let again = browser.post(&node, LINK, &format!("token={token}"));
    assert_eq!(again.status, 400, "{}", again.body);
    assert!(again.body.contains(UNUSABLE), "{}", again.body);
    for kept in [token.as_str(), "ada@example.org"] {
        assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
    }
}

#[test]
fn a_link_opens_no_session_in_a_request_another_person_answered() {
    let database = database::create_database(EMBEDDED);
    let (node, bearer, mails) = prepare_links(&database);
    let bob = json!({ "username": "bob", "email": "bob@example.org", "password": "a long phrase" });
    let bob = make(&node, "/admin/v1/realms/acme/users", &bearer, &bob);
    let browser = Browser::start(&node);
    let (_, token) = browser.ask_for_link(&node, &mails);

    let signed_in = browser.post(&node, LOGIN, "username=bob&password=a+long+phrase");
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let refused = browser.post(&node, LINK, &format!("token={token}"));
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_cookie(&refused, "__Host-saffui_session_acme="), None);

    let subject_of = |signed_in: &http::Answer| {
        let tokens = exchange_code_of(&node, signed_in);
        let identity = tokens["id_token"].as_str().expect("an ID token");
        verify_with_published_keys(&node, identity).1["sub"].clone()
    };
    let subject = subject_of(&signed_in);
    let browser = Browser::start(&node);
    let (_, token) = browser.ask_for_link(&node, &mails);
    let signed_in = browser.post(&node, LINK, &format!("token={token}"));
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    assert_eq!(subject, json!(bob));
    assert_ne!(subject_of(&signed_in), subject, "the person of the link");
}

#[test]
fn the_person_of_a_link_sets_up_the_factor_their_realm_asks_for_and_no_link_signs_them_in_after() {
    let database = database::create_database(EMBEDDED);
    let (node, bearer, mails) = prepare_links(&database);
    let policy = "/admin/v1/realms/acme/settings/sign-in";
    let required = json!({ "second_factor": "required", "max_authentication_age": null });
    let written = send_json(&node, "PUT", policy, &bearer, &required);
    assert_eq!(written.status, 200, "{}", written.body);

    let browser = Browser::start(&node);
    let (_, token) = browser.ask_for_link(&node, &mails);
    let owed = browser.post(&node, LINK, &format!("token={token}"));
    assert_eq!(owed.status, 200, "{}", owed.body);
    assert!(owed.body.contains("/realms/acme/account/authenticator"));
    let session = read_cookie(&owed, "__Host-saffui_session_acme=").expect("a session cookie");
    // The password of the person is asked there: without it, no factor is set up.
    set_up_authenticator_from(&node, ORIGIN, &session);

    let browser = Browser::start(&node);
    let (_, token) = browser.ask_for_link(&node, &mails);
    let refused = browser.post(&node, LINK, &format!("token={token}"));
    assert_eq!(refused.status, 401, "{}", refused.body);
    let said = "This account signs in with its password and its second factor.";
    let page = &refused.body;
    let shown = [said, "name=\"password\"", "Send me a link"].map(|part| page.contains(part));
    assert_eq!(shown, [true, true, false], "{page}");
}

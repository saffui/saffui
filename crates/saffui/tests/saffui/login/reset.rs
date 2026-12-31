//! A forgotten password on the real binary: a person asks for a link, reads
//! it in their mail and sets another, then signs in with it and the second
//! factor they had.

use std::time::Duration;

use pgcore::migrate::EMBEDDED;
use serde_json::json;

use super::{
    FORM, PASSWORD, ask_operator_token, assert_sent_to_sign_in, compute_code, give_code,
    give_password_then_owe_a_code, give_then_owe_a_code, prepare_realm_with_operator, send_json,
    set_up_authenticator, sign_in,
};
use crate::directory::verify_address;
use crate::relay::write_relaying_command;
use crate::support::http::read_cookie;
use crate::support::mail::{Recipients, start_mail_relay};
use crate::support::{database, http, node};

const SETTING: &str = "/admin/v1/realms/acme/settings/password-reset";
const FORGOT: &str = "/realms/acme/password/forgot";
const RESET: &str = "/realms/acme/password/reset";
const NEXT: &str = "a horse with another battery";

#[test]
fn a_person_who_forgot_their_password_sets_another_by_mail_and_still_owes_their_factor() {
    let database = database::create_database(EMBEDDED);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let mut command = write_relaying_command(&database, relay);
    command.env("SAFFUI_PASSWORD_RESETS", "open");
    let (node, operator) = prepare_realm_with_operator(&database, command);
    verify_address(&node, &mails);
    let bearer = ask_operator_token(&node, &operator);
    let opened = send_json(&node, "PUT", SETTING, &bearer, &json!({ "open": true }));
    assert_eq!(opened.status, 200, "{}", opened.body);
    let (secret, enrolled_at, before) = set_up_authenticator(&node);
    let enrolled = mails.recv_timeout(Duration::from_secs(10));
    enrolled.expect("the mail of the application, in time");
    let (request, flow) = give_password_then_owe_a_code(&node);
    let post = |path, form: &str| {
        let head = [FORM, ("Origin", node::PUBLIC_ORIGIN)];
        http::send_request(node.data, "POST", path, &head, form).expect("an answer")
    };
    let read_mail = || {
        let mail = mails.recv_timeout(Duration::from_secs(10));
        let mail = mail.expect("the message, in time");
        assert_eq!(mail.read_header("To"), Some("<ada@example.org>"));
        mail
    };

    let asked = post(FORGOT, "email=ada%40example.org");
    assert_eq!(asked.status, 200, "{}", asked.body);
    let mail = read_mail();
    let (_, link) = mail.text.rsplit_once(node::PUBLIC_ORIGIN).expect("a link");
    let (path, rest) = link.split_once('#').expect("what follows the hash");
    let token: String = rest.chars().take_while(|c| !c.is_whitespace()).collect();
    assert_eq!((path, token.len()), (RESET, 43), "{}", mail.text);
    let page = http::get(node.data, path).expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    let typed = NEXT.replace(' ', "+");
    let form = format!("token={token}&password={typed}&confirmation={typed}");
    let set = post(RESET, &form);
    assert_eq!(set.status, 200, "{}", set.body);
    let told = read_mail();
    let subject = told.read_header("Subject");
    assert_eq!(subject, Some("Your password was changed"));

    // What the password of before opened, and what it began, is refused.
    assert_sent_to_sign_in(&node, &before);
    let code = compute_code(&secret, enrolled_at + 30);
    let late = give_code(&node, &request, &flow, &code);
    assert_eq!(late.status, 401, "{}", late.body);
    for shown in ["Sign in with the new one.", "name=\"password\"", FORGOT] {
        assert!(late.body.contains(shown), "{}", late.body);
    }
    let (old, session) = sign_in(&node, PASSWORD);
    assert_eq!((old.status, session), (401, None), "{}", old.body);
    let (request, flow) = give_then_owe_a_code(&node, NEXT);
    let signed_in = give_code(&node, &request, &flow, &code);
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    assert!(read_cookie(&signed_in, "saffui_session_acme=").is_some());
    for kept in [token.as_str(), "ada@example.org", NEXT, &typed] {
        assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
    }
}

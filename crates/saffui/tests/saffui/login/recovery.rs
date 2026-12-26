//! Recovery codes on the real binary: a person draws them beside their
//! application, signs in with one, and an administrator voids the others. A
//! signal stream is told of both changes.

use pgcore::migrate::EMBEDDED;
use serde_json::json;

use super::backchannel::sign_out;
use super::signals::{AUDIENCE, read_signal};
use super::{
    FORM, JSON, ask_operator_token, assert_refresh_refused, assert_sent_to_sign_in, compute_code,
    exchange_code_of, find_only_person, give_code, give_password_then_owe_a_code,
    prepare_realm_with_operator, set_up_authenticator, verify_with_published_keys,
};
use crate::support::http::read_cookie;
use crate::support::{database, http, node};
use crate::webhook_delivery::{Operator, Receiver};

const RECOVERY_CODES: &str = "/realms/acme/account/recovery-codes";

/// Asks the page of the recovery codes from the browser of `session`: by
/// `form`, when there is one.
fn ask_page(node: &node::Node, session: &str, form: Option<&str>) -> http::Answer {
    let method = if form.is_some() { "POST" } else { "GET" };
    let browser = [FORM, ("Cookie", session), ("Origin", node::PUBLIC_ORIGIN)];
    http::send_request(
        node.data,
        method,
        RECOVERY_CODES,
        &browser,
        form.unwrap_or_default(),
    )
    .expect("an answer")
}

fn give_recovery_code(
    node: &node::Node,
    request: &str,
    flow: &str,
    recovery_code: &str,
) -> http::Answer {
    http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", flow), ("Origin", node::PUBLIC_ORIGIN)],
        &format!("request={request}&recovery_code={recovery_code}"),
    )
    .expect("an answer")
}

#[test]
fn a_recovery_code_signs_in_once_and_what_it_opened_ends_as_the_codes_are_voided() {
    let database = database::create_database(EMBEDDED);
    let receiver = Receiver::start();
    let (node, operator) =
        prepare_realm_with_operator(&database, receiver.write_command(&database));
    let (secret, enrolled_at, muted) = set_up_authenticator(&node);
    let refused = ask_page(&node, &muted, None);
    assert_eq!(refused.status, 401, "the password alone: {}", refused.body);
    let (request, flow) = give_password_then_owe_a_code(&node);
    let next_code = compute_code(&secret, enrolled_at + 30);
    let by_application = give_code(&node, &request, &flow, &next_code);
    let owner = read_cookie(&by_application, "saffui_session_acme=").expect("a session cookie");

    let bearer = ask_operator_token(&node, &operator);
    let admin = Operator {
        node: &node,
        realm: "acme",
        token: bearer.trim_start_matches("Bearer ").to_owned(),
    };
    let kinds = ["authenticator.enrolled", "authenticator.removed"];
    let url = receiver.write_url("/signals");
    let wanted = json!({ "url": url, "kinds": kinds, "audience": AUDIENCE });
    let opened = admin.ask("POST", "signal-streams", &wanted.to_string());
    assert_eq!(opened.status, 201, "{}", opened.body);
    assert_eq!(read_signal(&node, &receiver.take()).1, "verification");

    // Ten codes, shown once, for the password of the person.
    let form = "password=correct+horse+battery&drawn=none";
    let drawn = ask_page(&node, &owner, Some(form));
    assert_eq!(drawn.status, 200, "{}", drawn.body);
    let codes: Vec<&str> = drawn
        .body
        .split("<code>")
        .skip(1)
        .filter_map(|after| after.split_once("</code>"))
        .map(|(code, _)| code)
        .collect();
    assert_eq!(codes.len(), 10, "{}", drawn.body);
    let (_, name, change) = read_signal(&node, &receiver.take());
    assert_eq!(name, "credential-change");
    assert_eq!(change["change_type"], "create");
    assert_eq!(change["credential_type"], "recovery-code");
    let hint = exchange_code_of(&node, &by_application);
    let hint = hint["id_token"].as_str().expect("an ID token");
    sign_out(&node, &owner, hint);
    assert_sent_to_sign_in(&node, &owner);

    // After the password, one of them answers for the application, once.
    let (request, flow) = give_password_then_owe_a_code(&node);
    let signed_in = give_recovery_code(&node, &request, &flow, codes[0]);
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let proved = read_cookie(&signed_in, "saffui_session_acme=").expect("a session cookie");
    let tokens = exchange_code_of(&node, &signed_in);
    let identity = tokens["id_token"].as_str().expect("an ID token");
    let (_, identity) = verify_with_published_keys(&node, identity);
    assert_eq!(identity["amr"], json!(["pwd", "otp", "mfa"]));
    assert_eq!(identity["acr"], "2");
    let (request, flow) = give_password_then_owe_a_code(&node);
    let again = give_recovery_code(&node, &request, &flow, codes[0]);
    assert_eq!(again.status, 401, "spent: {}", again.body);
    let page = ask_page(&node, &proved, None);
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains(">9</strong>"), "{}", page.body);

    // An administrator voids them: what the code opened answers no more, and
    // no code of the set opens anything.
    let person = find_only_person(&node, &bearer);
    let voided = http::send_request(
        node.data,
        "DELETE",
        &format!("/admin/v1/realms/acme/users/{person}/recovery-codes"),
        &[JSON, ("Authorization", bearer.as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(voided.status, 204, "{}", voided.body);
    assert_sent_to_sign_in(&node, &proved);
    assert_refresh_refused(&node, &tokens);
    let next = give_recovery_code(&node, &request, &flow, codes[1]);
    assert_eq!(next.status, 401, "{}", next.body);
    let (_, name, change) = read_signal(&node, &receiver.take());
    assert_eq!(name, "credential-change");
    assert_eq!(change["change_type"], "revoke");
    assert_eq!(change["credential_type"], "recovery-code");
    let (ended, name, _) = read_signal(&node, &receiver.take());
    assert_eq!(name, "session-revoked");
    assert_eq!(ended["sub_id"]["session"]["id"], identity["sid"]);
    assert_eq!(admin.show()["failures"], 0);
}

//! A realm that asks a second factor at every sign-in, on a node opened to
//! it, then on a node that is not.

use pgcore::migrate::EMBEDDED;
use serde_json::{Value, json};

use super::{
    PASSWORD, VERIFIER, ask_operator_token, compute_code, exchange_code, give_code,
    give_password_then_owe_a_code, prepare_realm_with_operator, refresh, send_json,
    set_up_authenticator, sign_in, sign_in_for_tokens,
};
use crate::support::http::{read_header, read_parameter};
use crate::support::{self, database, http, node, read_json};

const POLICY: &str = "/admin/v1/realms/acme/settings/sign-in";

fn read_policy(node: &node::Node, bearer: &str) -> Value {
    let head = [("Authorization", bearer)];
    let read = http::send_request(node.data, "GET", POLICY, &head, "").expect("an answer");
    assert_eq!(read.status, 200, "{}", read.body);
    read_json(&read.body)
}

#[test]
fn a_realm_that_asks_a_second_factor_has_it_set_up_and_then_proved_at_each_sign_in() {
    let database = database::create_database(EMBEDDED);
    let mut opened = support::saffui_command();
    opened.env("SAFFUI_SIGN_IN_POLICY", "open");
    let (node, operator) = prepare_realm_with_operator(&database, opened);
    let bearer = ask_operator_token(&node, &operator);
    let (before, _) = sign_in_for_tokens(&node);
    let required = json!({ "second_factor": "required", "max_authentication_age": null });

    let written = send_json(&node, "PUT", POLICY, &bearer, &required);
    assert_eq!(written.status, 200, "{}", written.body);
    let mut served = required.clone();
    served["accepts_requirements"] = json!(true);
    assert_eq!(read_policy(&node, &bearer), served);
    let refresh_token = before["refresh_token"].as_str().expect("a refresh token");
    let refused = refresh(&node, refresh_token);
    assert_eq!(read_json(&refused.body)["error"], "invalid_grant");
    let (page, session) = sign_in(&node, PASSWORD);
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("/realms/acme/account/authenticator"));
    assert!(session.is_some(), "a session to set a factor up with");

    let (secret, enrolled_at, _) = set_up_authenticator(&node);
    let (request, flow) = give_password_then_owe_a_code(&node);
    let next_code = compute_code(&secret, enrolled_at + 30);
    let signed_in = give_code(&node, &request, &flow, &next_code);
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let location = read_header(&signed_in, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let tokens = exchange_code(&node, &code, VERIFIER);
    assert_eq!(tokens.status, 200, "{}", tokens.body);

    node.stop();
    let node = node::Node::start(support::saffui_command(), &database);
    let bearer = ask_operator_token(&node, &operator);
    served["accepts_requirements"] = json!(false);
    assert_eq!(read_policy(&node, &bearer), served, "served as written");
    let refused = send_json(&node, "PUT", POLICY, &bearer, &required);
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_json(&refused.body)["code"], "realm.settings_invalid");
}

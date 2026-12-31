//! A journey through the real binary: an administrator closes the account of
//! a person who is signed in, then opens it again.

use pgcore::migrate::EMBEDDED;
use serde_json::json;

use super::{
    PASSWORD, ask_operator_token, ask_user_info, assert_sent_to_sign_in, find_only_person,
    introspect, prepare_realm_with_operator, refresh, send_json, sign_in, sign_in_for_tokens,
};
use crate::support::{self, database, http, node};

#[test]
fn a_closed_account_answers_nothing_and_signs_in_again_once_reopened() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let account = format!(
        "/admin/v1/realms/acme/users/{}",
        find_only_person(&node, &bearer)
    );
    let (tokens, session) = sign_in_for_tokens(&node);
    let read = |name: &str| tokens[name].as_str().expect("a token").to_owned();
    let (access, renewing) = (read("access_token"), read("refresh_token"));
    assert_eq!(introspect(&node, &operator, &access)["active"], true);

    let head = [("Authorization", bearer.as_str())];
    let disable = format!("{account}/disable");
    let closed = http::send_request(node.data, "POST", &disable, &head, "");
    assert_eq!(closed.expect("an answer").status, 204);

    let refuses_what_was_given = |node: &node::Node| {
        let told = introspect(node, &operator, &access);
        assert_eq!(told, json!({ "active": false }));
        assert_eq!(ask_user_info(node, &access).status, 401);
        assert_eq!(refresh(node, &renewing).status, 400);
        assert_sent_to_sign_in(node, &session);
    };
    refuses_what_was_given(&node);
    let (refused, opened) = sign_in(&node, PASSWORD);
    assert_eq!((refused.status, opened), (401, None), "{}", refused.body);

    let enable = format!("{account}/enable");
    let reopened = send_json(&node, "POST", &enable, &bearer, &json!({}));
    assert_eq!(reopened.status, 204, "{}", reopened.body);

    refuses_what_was_given(&node);
    let (again, _) = sign_in_for_tokens(&node);
    let access = again["access_token"].as_str().expect("a token");
    assert_eq!(introspect(&node, &operator, access)["active"], true);
}

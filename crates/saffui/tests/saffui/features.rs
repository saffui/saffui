//! A journey through the real binary: a node told to serve less says so as
//! it starts, and the whole product is held to the list it read.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pgcore::migrate::EMBEDDED;
use serde_json::json;

use crate::support::{self, database, http, node, read_json};
use crate::webhooks::{bootstrap_realm, call, get_token_of};

const PATIENCE: Duration = Duration::from_secs(10);

/// The whole registry in one line, then what each stable capability turned
/// off costs this node.
fn assert_it_said_what_it_serves(node: &node::Node) {
    let said = node
        .wait_for_journal_line(&["features", "on=", "off="], PATIENCE)
        .expect("the node says which capabilities it serves");
    assert!(
        said.contains(r#"off="authorization,par"#),
        "the whole registry, in one line: {said}"
    );
    for name in ["authorization", "par", "hybrid-links"] {
        let warned = node.wait_for_journal_line(&[&format!("{name} is off:")], PATIENCE);
        assert!(
            warned.is_some_and(|line| line.contains("This node ")),
            "a stable capability turned off costs a line of its own: {name}"
        );
    }
}

#[test]
fn a_node_told_to_serve_less_says_so_and_refuses_what_it_no_longer_serves() {
    let database = database::create_database(EMBEDDED);
    let bootstrapped = bootstrap_realm(&database, "acme");
    let mut command = support::saffui_command();
    command.env("SAFFUI_FEATURES", "-authorization,-par,-hybrid-links");
    let node = node::Node::start(command, &database);

    assert_it_said_what_it_serves(&node);

    // The product, and not the journal alone, is held to that list.
    let document =
        http::get(node.data, "/realms/acme/.well-known/openid-configuration").expect("a document");
    assert_eq!(
        read_json(&document.body)["pushed_authorization_request_endpoint"],
        json!(null)
    );
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("operator:{}", bootstrapped.secret))
    );
    let pushed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/par",
        &[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        "response_type=code&client_id=operator&scope=openid",
    )
    .expect("an answer");
    assert_eq!(pushed.status, 404, "{}", pushed.body);
    assert_eq!(
        read_json(&pushed.body)["code"],
        json!("platform.route_unknown")
    );

    let question = json!({
        "subject_token": "not.a.token",
        "action": "approve",
        "resource": { "type": "invoice" },
    });
    let decided = http::send_request(
        node.data,
        "POST",
        "/realms/acme/authz/decide",
        &[
            ("Authorization", &basic),
            ("Content-Type", "application/json"),
        ],
        &question.to_string(),
    )
    .expect("an answer");
    assert_eq!(decided.status, 200, "{}", decided.body);
    assert_eq!(
        read_json(&decided.body),
        json!({ "decision": "deny", "reason": "not_served" }),
        "a node that decides nothing answers, and denies"
    );

    let token = get_token_of(&node, "acme", &bootstrapped.secret);
    let listed = call(&node, "GET", "/admin/v1/realms/acme/features", &token, "");
    assert_eq!(listed.status, 200, "{}", listed.body);
    assert_eq!(
        read_json(&listed.body)["items"]
            .as_array()
            .expect("the items")
            .iter()
            .map(|item| (item["name"].clone(), item["enabled"].clone()))
            .collect::<Vec<_>>(),
        [
            (json!("authorization"), json!(false)),
            (json!("par"), json!(false)),
            (json!("webhooks"), json!(true)),
            (json!("hybrid-links"), json!(false)),
            (json!("session-management"), json!(false)),
            (json!("email-sign-in"), json!(false)),
            (json!("double-signed-heads"), json!(false)),
        ]
    );

    // The line of the capability is the whole of what is said of its links.
    assert_eq!(node.count_journal_lines(&["hybrid"]), 2);

    let wanted = json!({
        "client_id": "bound",
        "redirect_uris": ["https://app.example.org/cb"],
        "require_pushed_authorization_requests": true,
    });
    let refused = call(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &token,
        &wanted.to_string(),
    );
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(
        read_json(&refused.body)["code"],
        json!("platform.feature_off")
    );
}

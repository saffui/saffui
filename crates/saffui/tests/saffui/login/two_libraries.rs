//! Two nodes on one database, one served by OpenSSL and the other by AWS-LC, as
//! when a deployment changes its library a node at a time.

use std::process::Command;
use std::time::Duration;

use super::*;

const KEYS: &str = "/admin/v1/realms/acme/keys";

fn serve_by(library: &str) -> Command {
    let mut command = support::saffui_command();
    command.env("SAFFUI_CRYPTO_PROVIDER", library);
    command
}

/// The node of `first` keeps a password, a signing key and the secret of an
/// authenticator application, and the node of `second` reads each of them; what
/// either signs, the other takes.
fn cross_the_two(first: &str, second: &str) {
    let database = database::create_database(EMBEDDED);
    let (keeps, operator) = prepare_realm_with_operator(&database, serve_by(first));
    let reads = node::Node::start(serve_by(second), &database);
    for (node, library) in [(&keeps, first), (&reads, second)] {
        let named = format!("cryptography library={library:?}");
        let told = node.wait_for_journal_line(&[&named], Duration::from_secs(10));
        let told = told.expect("the node names its library");
        assert_eq!(told.contains("left_to_openssl=[]"), library == "openssl");
    }

    let sign_in_then_present_to = |signs: &node::Node, takes: &node::Node| {
        let (tokens, _) = sign_in_for_tokens(signs);
        let token = tokens["access_token"].as_str().expect("a token");
        let person = ask_user_info(takes, token);
        assert_eq!(person.status, 200, "{first} first: {}", person.body);
        let told = introspect(takes, &operator, token);
        assert_eq!(told["active"], true, "{first} first: {told}");
        let (header, _) = verify_with_published_keys(takes, token);
        header["kid"].clone()
    };
    sign_in_then_present_to(&keeps, &reads);
    let before = sign_in_then_present_to(&reads, &keeps);

    let bearer = ask_operator_token(&keeps, &operator);
    let turned = send_json(&keeps, "POST", KEYS, &bearer, &json!({ "alg": "ES256" }));
    assert_eq!(turned.status, 201, "{}", turned.body);
    let after = sign_in_then_present_to(&reads, &keeps);
    assert_eq!(after, read_json(&turned.body)["kid"]);
    assert_ne!(after, before);

    let (secret, enrolled_at, _) = set_up_authenticator(&keeps);
    let (request, flow) = give_password_then_owe_a_code(&reads);
    let next_code = compute_code(&secret, enrolled_at + 30);
    let signed_in = give_code(&reads, &request, &flow, &next_code);
    assert_eq!(signed_in.status, 303, "{first} first: {}", signed_in.body);
}

#[test]
fn what_a_node_of_openssl_keeps_and_signs_a_node_of_aws_lc_reads() {
    cross_the_two("openssl", "aws-lc");
}

#[test]
fn what_a_node_of_aws_lc_keeps_and_signs_a_node_of_openssl_reads() {
    cross_the_two("aws-lc", "openssl");
}

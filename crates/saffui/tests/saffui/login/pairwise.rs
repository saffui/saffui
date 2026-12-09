//! A journey through the real binary: a node opened to pairwise subjects
//! tells a pairwise client its own subject of a person, and its own session
//! identifier.

use pgcore::migrate::EMBEDDED;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    FORM, PASSWORD, TOKEN, VERIFIER, ask_operator_token, ask_user_info, exchange_code,
    prepare_realm_with_operator, send_json, sign_in_through, verify_with_published_keys,
    write_authorize_path,
};
use crate::support::http::{read_header, read_parameter};
use crate::support::{self, database, http, node, read_json};

/// What the identity token of a code says, once the code is exchanged.
fn read_identity(node: &node::Node, granted: &http::Answer) -> (Value, String) {
    assert_eq!(granted.status, 200, "{}", granted.body);
    let tokens = read_json(&granted.body);
    let identity = tokens["id_token"].as_str().expect("an identity token");
    let access = tokens["access_token"].as_str().expect("an access token");
    (
        verify_with_published_keys(node, identity).1,
        access.to_owned(),
    )
}

/// Asks `north` for a code in the session `cookie`, which answers at once,
/// and exchanges it.
fn ask_in_session(node: &node::Node, cookie: &str) -> (Value, String) {
    // Of the verifier of these journeys (RFC 7636, appendix B).
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let callback = "https%3A%2F%2Fnorth.example.test%2Fcallback";
    let asking = format!(
        "/realms/acme/oauth2/authorize?response_type=code&client_id=north\
         &redirect_uri={callback}&scope=openid&state=xyz&nonce=n-1\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let answered = http::send_request(node.data, "GET", &asking, &[("Cookie", cookie)], "");
    let answered = answered.expect("an answer");
    assert_eq!(answered.status, 303, "{}", answered.body);
    let code = read_header(&answered, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");
    let form = format!(
        "grant_type=authorization_code&client_id=north&code={code}\
         &redirect_uri={callback}&code_verifier={VERIFIER}"
    );
    let granted = http::send_request(node.data, "POST", TOKEN, &[FORM], &form);
    read_identity(node, &granted.expect("an answer"))
}

fn read_uuid(value: &Value) -> Uuid {
    Uuid::parse_str(value.as_str().expect("a text")).expect("a UUID")
}

#[test]
fn a_node_opened_to_pairwise_subjects_tells_a_client_its_own_subject_and_sid() {
    let database = database::create_database(EMBEDDED);
    let mut command = support::saffui_command();
    command.env("SAFFUI_PAIRWISE_SUBJECTS", "open");
    let (node, operator) = prepare_realm_with_operator(&database, command);
    let discovered = http::get(node.data, "/realms/acme/.well-known/openid-configuration");
    let discovered = read_json(&discovered.expect("an answer").body);
    assert_eq!(
        discovered["subject_types_supported"],
        json!(["public", "pairwise"])
    );
    let bearer = ask_operator_token(&node, &operator);
    let wanted = json!({
        "client_id": "north",
        "scopes": ["openid"],
        "redirect_uris": ["https://north.example.test/callback"],
        "public": true,
        "subject_type": "pairwise",
    });
    let path = "/admin/v1/realms/acme/clients";
    let created = send_json(&node, "POST", path, &bearer, &wanted);
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(
        read_json(&created.body)["client"]["subject_type"],
        "pairwise"
    );

    // Signed in once, through the public application.
    let (answered, cookie) = sign_in_through(&node, PASSWORD, None, &write_authorize_path());
    assert_eq!(answered.status, 303, "{}", answered.body);
    let cookie = cookie.expect("a session");
    let code = read_header(&answered, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");
    let (public, _) = read_identity(&node, &exchange_code(&node, &code, VERIFIER));
    let (north, access) = ask_in_session(&node, &cookie);

    let (subject, sid) = (read_uuid(&north["sub"]), read_uuid(&north["sid"]));
    assert_eq!(subject.get_version_num(), 8, "never the person: {north}");
    assert_ne!(sid, read_uuid(&public["sid"]), "never the session");
    let info = ask_user_info(&node, &access);
    assert_eq!(info.status, 200, "{}", info.body);
    assert_eq!(read_json(&info.body)["sub"], north["sub"]);
}

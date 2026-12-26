//! Journeys through the real binary: the end of a browser session reaches
//! each client it served that registered a back-channel address, posted from
//! server to server over TLS a logout token the realm signed. A client that
//! refuses it is told once; one that does not answer is posted the same token
//! again. A node that sends no mail posts all the same. A session ended from
//! another, or by an administrator, is told as well.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crypto::adapters::soft_server::{Certified, SoftAuthority, Speech};
use pgcore::RELAY_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use serde_json::{Value, json};

use super::{
    FORM, PASSWORD, TOKEN, VERIFIER, ask_operator_token, ask_user_info, compute_code,
    find_only_person, give_code, give_password_then_owe_a_code, introspect,
    prepare_realm_with_operator, send_json, set_up_authenticator, sign_in_through,
    verify_with_published_keys, write_authorize_path_asking,
};
use crate::support::http::{read_cookie, read_header, read_parameter};
use crate::support::jws::decode_part;
use crate::support::mail::PrivateFile;
use crate::support::receiver::{TakenRequest, answer_status, start_receiver};
use crate::support::{self, database, http, node, read_json};

/// Longer than a node rests between two passes, and a call.
const PATIENCE: Duration = Duration::from_secs(20);

/// What a status of 0 has a receiver do: hold the call past the ten seconds
/// a node gives it, and answer nothing.
const MUTE: u16 = 0;

/// A client of the loopback that keeps what it is posted, behind an authority
/// the nodes trust.
struct Client {
    address: SocketAddr,
    requests: mpsc::Receiver<(Instant, TakenRequest)>,
    roots: PrivateFile,
}

impl Client {
    fn start(answer: u16) -> Self {
        let authority = SoftAuthority::make("the authority of the deployment");
        let own = ["127.0.0.1".parse().expect("an address")];
        let server = authority.certify(&Certified::by_addresses(&own), Speech::Tls13);
        let (heard, requests) = mpsc::channel();
        let heard = std::sync::Mutex::new(heard);
        let (address, taken) = start_receiver(server, move |request, stream| {
            let _ = heard
                .lock()
                .expect("who waits")
                .send((Instant::now(), request.clone()));
            match answer {
                MUTE => std::thread::sleep(Duration::from_secs(15)),
                status => answer_status(stream, status),
            }
        });
        // Kept here with the instant each came: its own list is not read.
        drop(taken);
        Self {
            address,
            requests,
            roots: PrivateFile::write(&authority.write_pem()),
        }
    }

    fn write_url(&self) -> String {
        format!("https://{}/backchannel?from=idp", self.address)
    }

    /// The command of a node that relays, and reaches this client.
    fn write_command(&self, database: &TestDatabase) -> Command {
        let mut command = support::saffui_command();
        command
            .env_remove("SAFFUI_RELAY")
            .env(
                "SAFFUI_RELAY_DATABASE_URL",
                database.connection_string(RELAY_ROLE),
            )
            .env("SAFFUI_EGRESS_PERMIT", "127.0.0.1/32")
            .env("SAFFUI_TRUST_ROOTS", self.roots.refer());
        command
    }

    fn take(&self) -> (Instant, TakenRequest) {
        self.requests.recv_timeout(PATIENCE).expect("a post")
    }

    fn take_nothing_for(&self, patience: Duration) {
        let taken = self.requests.recv_timeout(patience);
        assert!(taken.is_err(), "{:?}", taken.map(|(_, request)| request));
    }
}

/// Creates `posted`, a public application posted at `address`, and signs
/// `ada` in through it. Returns the session cookie and the identity token.
fn sign_in_posted(node: &node::Node, operator: &str, address: &str) -> (String, String) {
    let bearer = ask_operator_token(node, operator);
    let created = send_json(
        node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &bearer,
        &json!({
            "client_id": "posted",
            "scopes": ["openid"],
            "redirect_uris": ["https://app.example.test/callback"],
            "public": true,
            "backchannel_logout_uri": address,
        }),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(
        read_json(&created.body)["client"]["backchannel_logout_uri"],
        address
    );
    sign_in_again(node)
}

/// Signs `ada` in through `posted` once more, in a session of her own.
fn sign_in_again(node: &node::Node) -> (String, String) {
    let (session, granted) = sign_in_for_tokens(node);
    let identity = granted["id_token"].as_str().expect("an identity token");
    (session, identity.to_owned())
}

/// The same, with every token the code gave.
fn sign_in_for_tokens(node: &node::Node) -> (String, Value) {
    // Of the verifier of these journeys (RFC 7636, appendix B).
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let asking = format!(
        "/realms/acme/oauth2/authorize?response_type=code&client_id=posted\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid\
         &state=xyz&nonce=n-1&code_challenge={challenge}&code_challenge_method=S256"
    );
    let (answered, session) = sign_in_through(node, PASSWORD, None, &asking);
    assert_eq!(answered.status, 303, "{}", answered.body);
    let code = read_header(&answered, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=authorization_code&client_id=posted&code={code}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
        ),
    )
    .expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    (session.expect("a session"), read_json(&granted.body))
}

pub(super) fn sign_out(node: &node::Node, session: &str, identity: &str) {
    let out = http::send_request(
        node.data,
        "GET",
        &format!("/realms/acme/oauth2/logout?id_token_hint={identity}"),
        &[("Cookie", session)],
        "",
    )
    .expect("an answer");
    assert_eq!(out.status, 200, "{}", out.body);
}

/// The logout token a post carries, as the one parameter of its form.
fn read_logout_token(request: &TakenRequest) -> String {
    assert_eq!(
        request.read_header("content-type"),
        "application/x-www-form-urlencoded"
    );
    assert_eq!(request.read_header("user-agent"), "saffui");
    let token = request
        .body
        .strip_prefix("logout_token=")
        .expect("the parameter of the form");
    assert!(
        !token.contains('&') && !token.contains('='),
        "one parameter: {}",
        request.body
    );
    token.to_owned()
}

/// The session a client was told of in a logout token, and the person.
fn read_ended(node: &node::Node, request: &TakenRequest) -> (Value, Value) {
    let (header, claims) = verify_with_published_keys(node, &read_logout_token(request));
    assert_eq!(header["typ"], "logout+jwt");
    (claims["sid"].clone(), claims["sub"].clone())
}

#[test]
fn a_client_with_an_address_is_posted_a_logout_token_its_realm_signed_once_its_session_ends() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(200);
    // No mail relay: the notices go all the same.
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    let discovered = read_json(
        &http::get(node.data, "/realms/acme/.well-known/openid-configuration")
            .expect("an answer")
            .body,
    );
    assert_eq!(discovered["backchannel_logout_supported"], true);
    assert_eq!(discovered["backchannel_logout_session_supported"], true);
    let (session, identity) = sign_in_posted(&node, &operator, &client.write_url());
    let mut parts = identity.split('.').map(decode_part);
    let (signed, given) = (
        parts.next().expect("a header"),
        parts.next().expect("claims"),
    );
    client.take_nothing_for(Duration::from_secs(1));

    sign_out(&node, &session, &identity);

    let (_, request) = client.take();
    assert_eq!(
        request.line, "POST /backchannel?from=idp HTTP/1.1",
        "its query kept"
    );
    assert_eq!(request.version, "TLSv1.3");
    let (header, claims) = verify_with_published_keys(&node, &read_logout_token(&request));
    assert_eq!(header["typ"], "logout+jwt");
    assert_eq!(header["alg"], signed["alg"], "as its identity tokens");
    assert_eq!(claims["iss"], "http://localhost:8080/realms/acme");
    assert_eq!(claims["aud"], "posted");
    for claim in ["iss", "sub", "sid"] {
        assert_eq!(claims[claim], given[claim], "{claim} as its identity token");
    }
    assert_eq!(
        claims["events"],
        json!({ "http://schemas.openid.net/event/backchannel-logout": {} })
    );
    assert!(claims.get("nonce").is_none(), "{claims}");
    let lived = claims["exp"].as_i64().zip(claims["iat"].as_i64());
    assert_eq!(lived.map(|(exp, iat)| exp - iat), Some(120));
    assert!(claims["jti"].as_str().is_some_and(|jti| !jti.is_empty()));
    client.take_nothing_for(Duration::from_secs(8));
    let said = node.wait_for_journal_line(&["a client took a logout notice", "posted"], PATIENCE);
    let said = said.expect("the node says it");
    assert!(
        !said.contains("127.0.0.1") && !said.contains(&client.address.to_string()),
        "{said}"
    );
}

#[test]
fn a_client_that_refuses_its_logout_token_is_posted_it_once() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(400);
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    let (session, identity) = sign_in_posted(&node, &operator, &client.write_url());

    sign_out(&node, &session, &identity);

    client.take();
    // A fault would be tried again after five seconds and a rest of five.
    client.take_nothing_for(Duration::from_secs(11));
    let said = node.wait_for_journal_line(&["the client refused it, answering 400"], PATIENCE);
    assert!(said.is_some(), "the node says why");
}

/// A client that holds each call past its ten seconds is posted the same
/// token again, five seconds after the call gave up: the schedule past the
/// first wait, and that nothing goes once the token expired, are held where
/// the clock can be moved.
#[test]
fn a_client_that_does_not_answer_is_posted_the_same_token_again_after_the_first_wait() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(MUTE);
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    let (session, identity) = sign_in_posted(&node, &operator, &client.write_url());

    sign_out(&node, &session, &identity);

    let (first, posted) = client.take();
    let (again, posted_again) = client
        .requests
        .recv_timeout(Duration::from_secs(30))
        .expect("a second post");
    assert_eq!(read_logout_token(&posted_again), read_logout_token(&posted));
    // A call of ten seconds, then five of wait; a second less for what the
    // two handshakes may differ by.
    let gap = again.duration_since(first);
    assert!(gap >= Duration::from_secs(14), "{gap:?}");
    let said = node.wait_for_journal_line(&["waits for another attempt"], PATIENCE);
    assert!(said.is_some(), "the node says it waits");
}

/// A node whose operator closed the range of the client calls nobody there,
/// and says why without the address.
#[test]
fn a_node_that_closed_the_range_of_a_client_posts_it_nothing() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(200);
    let mut opening = support::saffui_command();
    opening.env("SAFFUI_EGRESS_PERMIT", "127.0.0.1/32");
    let (node, operator) = prepare_realm_with_operator(&database, opening);
    let (session, identity) = sign_in_posted(&node, &operator, &client.write_url());
    let mut closed = client.write_command(&database);
    closed.env_remove("SAFFUI_EGRESS_PERMIT");
    let relaying = node::Node::start(closed, &database);

    sign_out(&node, &session, &identity);

    let said = relaying.wait_for_journal_line(
        &[
            "a logout notice was not taken",
            "it leads where this deployment does not call",
        ],
        PATIENCE,
    );
    let said = said.expect("the node says why");
    assert!(!said.contains(&client.address.to_string()), "{said}");
    client.take_nothing_for(Duration::from_secs(5));
}

/// Setting up a second factor ends the sessions the password alone opened:
/// the clients each served are told, and not those of the session kept.
#[test]
fn a_factor_set_up_tells_the_clients_of_the_sessions_it_ends() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(204);
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    let (_, identity) = sign_in_posted(&node, &operator, &client.write_url());
    let given = decode_part(identity.split('.').nth(1).expect("claims"));

    set_up_authenticator(&node);

    let (_, request) = client.take();
    assert_eq!(
        read_ended(&node, &request),
        (given["sid"].clone(), given["sub"].clone())
    );
    client.take_nothing_for(Duration::from_secs(8));
}

/// An administrator takes the application of a person away: the client a
/// session it proved served is told of that session.
#[test]
fn a_factor_taken_away_tells_the_clients_of_the_sessions_it_proved() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(204);
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    sign_in_posted(&node, &operator, &client.write_url());
    let (secret, enrolled_at, _) = set_up_authenticator(&node);
    client.take();
    let (request, flow) = give_password_then_owe_a_code(&node);
    let next_code = compute_code(&secret, enrolled_at + 30);
    let signed_in = give_code(&node, &request, &flow, &next_code);
    let proved = read_cookie(&signed_in, "saffui_session_acme=").expect("a session cookie");
    let asking =
        write_authorize_path_asking("openid").replace("client_id=portal", "client_id=posted");
    let browser = [("Cookie", proved.as_str())];
    let served = http::send_request(node.data, "GET", &asking, &browser, "").expect("an answer");
    let code = read_header(&served, "location").and_then(|to| read_parameter(to, "code"));
    assert!(code.is_some(), "{}", served.body);

    let bearer = ask_operator_token(&node, &operator);
    let person = find_only_person(&node, &bearer);
    let path = format!("/admin/v1/realms/acme/users/{person}/authenticator");
    let removed = send_json(&node, "DELETE", &path, &bearer, &json!({}));

    assert_eq!(removed.status, 204, "{}", removed.body);
    let (_, request) = client.take();
    let (session, _) = read_ended(&node, &request);
    let session = session.as_str().expect("a session");
    assert!(proved.contains(&format!("={session}.")), "{session}");
}

/// Two nodes relay: the token is posted by one of them, once.
#[test]
fn two_nodes_that_relay_post_a_logout_token_once() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(200);
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    let _other = node::Node::start(client.write_command(&database), &database);
    let (session, identity) = sign_in_posted(&node, &operator, &client.write_url());
    let given = decode_part(identity.split('.').nth(1).expect("claims"));

    sign_out(&node, &session, &identity);

    let (_, request) = client.take();
    assert_eq!(
        read_ended(&node, &request),
        (given["sid"].clone(), given["sub"].clone())
    );
    client.take_nothing_for(Duration::from_secs(10));
}

/// Asks the page of the account, in the session `cookie`, to end another
/// session with `form`.
fn ask_end(node: &node::Node, cookie: &str, form: &str) -> http::Answer {
    let head = [FORM, ("Cookie", cookie), ("Origin", node::PUBLIC_ORIGIN)];
    let path = "/realms/acme/account/sessions/end";
    http::send_request(node.data, "POST", path, &head, form).expect("an answer")
}

/// Checks that the session `cookie`, which `posted` was granted `granted`
/// in, answers nothing: neither a silent sign-in, nor its tokens.
fn assert_answers_nothing(node: &node::Node, operator: &str, cookie: &str, granted: &Value) {
    let silent = http::send_request(
        node.data,
        "GET",
        "/realms/acme/oauth2/authorize?response_type=code&client_id=posted\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid&prompt=none\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        &[("Cookie", cookie)],
        "",
    )
    .expect("an answer");
    assert_eq!(
        read_header(&silent, "location").and_then(|location| read_parameter(location, "error")),
        Some("login_required".to_owned())
    );
    let access = granted["access_token"].as_str().expect("an access token");
    assert_eq!(introspect(node, operator, access)["active"], false);
    assert_eq!(ask_user_info(node, access).status, 401);
    let refresh = granted["refresh_token"].as_str().expect("a refresh token");
    let refused = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!("grant_type=refresh_token&client_id=posted&refresh_token={refresh}"),
    )
    .expect("an answer");
    assert_eq!(refused.status, 400, "{}", refused.body);
}

/// A person ends another of her sessions on the page of her account with
/// her password: it answers nothing from then on, and its client is told.
/// An administrator then ends the one in use.
#[test]
fn a_session_ended_from_another_or_by_an_administrator_answers_nothing_and_is_told() {
    let database = database::create_database(EMBEDDED);
    let client = Client::start(200);
    let (node, operator) = prepare_realm_with_operator(&database, client.write_command(&database));
    let (kept, _) = sign_in_posted(&node, &operator, &client.write_url());
    let (ended, granted) = sign_in_for_tokens(&node);
    let given = decode_part(
        granted["id_token"]
            .as_str()
            .expect("a token")
            .split('.')
            .nth(1)
            .expect("claims"),
    );
    let listed = http::send_request(
        node.data,
        "GET",
        "/realms/acme/account/sessions",
        &[("Cookie", &kept)],
        "",
    )
    .expect("an answer");
    assert_eq!(listed.status, 200, "{}", listed.body);
    let other = listed
        .body
        .split_once("name=\"session\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(id, _)| id.to_owned())
        .expect("the other session, to end");

    let password = PASSWORD.replace(' ', "+");
    let done = ask_end(
        &node,
        &kept,
        &format!("session={other}&password={password}"),
    );
    assert_eq!(done.status, 303, "{}", done.body);

    let (_, request) = client.take();
    assert_eq!(
        read_ended(&node, &request),
        (given["sid"].clone(), given["sub"].clone())
    );
    assert_answers_nothing(&node, &operator, &ended, &granted);

    let bearer = ask_operator_token(&node, &operator);
    let person = find_only_person(&node, &bearer);
    let sessions = format!("/admin/v1/realms/acme/users/{person}/sessions");
    let read = || {
        http::send_request(
            node.data,
            "GET",
            &sessions,
            &[("Authorization", bearer.as_str())],
            "",
        )
    };
    let left = read_json(&read().expect("an answer").body);
    let in_use = left["items"][0]["id"]
        .as_str()
        .expect("the session kept")
        .to_owned();
    assert_eq!(left["items"].as_array().map(Vec::len), Some(1), "{left}");
    let path = format!("{sessions}/{in_use}");
    let gone = http::send_request(
        node.data,
        "DELETE",
        &path,
        &[("Authorization", bearer.as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(gone.status, 204, "{}", gone.body);
    client.take();
    assert_eq!(
        read_json(&read().expect("an answer").body)["items"],
        json!([])
    );
}

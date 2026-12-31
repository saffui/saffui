//! Journeys through the real binary: an operator creates a person and an
//! application, the person signs in on the hosted page, and the application
//! exchanges its code for tokens anyone can verify, roles included; a
//! service asks the point of decision about the person; a client that
//! requires consent is allowed, then withdrawn; a client that shows nothing
//! is answered at once, and a grant allowed offline outlives the sign-out;
//! a sign-out loads in frames the clients the session served, and posts a
//! logout token to those that registered an address for it.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use crypto::adapters::soft_key::SoftKey;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use saffui_core::ports::crypto::{Digester, SignatureAlgorithm, Signer};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::directory::verify_address;
use crate::relay::write_relaying_command;
use crate::support::http::{read_cookie, read_header, read_parameter, read_shown};
use crate::support::jws::decode_part;
use crate::support::mail::{Recipients, start_mail_relay};
use crate::support::{self, database, http, node, read_json};
use crate::webhooks::{list_written_forms, run};

mod backchannel;
mod closing;
mod link;
mod pairwise;
mod policy;
mod recovery;
mod reset;
mod signals;
#[cfg(feature = "aws-lc")]
mod two_libraries;

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
const JSON: (&str, &str) = ("Content-Type", "application/json");
pub(crate) const PASSWORD: &str = "correct horse battery";
pub(crate) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const TOKEN: &str = "/realms/acme/oauth2/token";
const OWNER: &str = "saffui_owner";

/// The realm `acme`, an operator, the person `ada` and the public application
/// `portal`, the last two created through the administration plane.
fn prepare_realm(database: &TestDatabase, node_command: std::process::Command) -> node::Node {
    prepare_realm_with_operator(database, node_command).0
}

/// As [`prepare_realm`], and the `Authorization` header of the operator.
pub(crate) fn prepare_realm_with_operator(
    database: &TestDatabase,
    node_command: std::process::Command,
) -> (node::Node, String) {
    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let secret = String::from_utf8(created.stdout)
        .expect("text")
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is printed once")
        .to_owned();
    let node = node::Node::start(node_command, database);

    let basic = format!("Basic {}", STANDARD.encode(format!("operator:{secret}")));
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[("Authorization", basic.as_str()), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    let bearer = format!(
        "Bearer {}",
        read_json(&granted.body)["access_token"]
            .as_str()
            .expect("a token")
    );
    let head = [JSON, ("Authorization", bearer.as_str())];

    let person = json!({ "username": "ada", "email": "ada@example.org", "password": PASSWORD });
    let created = http::send_request(
        node.data,
        "POST",
        "/admin/v1/realms/acme/users",
        &head,
        &person.to_string(),
    )
    .expect("an answer");
    assert_eq!(created.status, 201, "{}", created.body);

    let application = json!({
        "client_id": "portal",
        "scopes": ["openid", "profile", "email", "roles"],
        "redirect_uris": ["https://app.example.test/callback"],
        "post_logout_redirect_uris": ["https://app.example.test/goodbye"],
        "public": true,
    });
    let created = http::send_request(
        node.data,
        "POST",
        "/admin/v1/realms/acme/clients",
        &head,
        &application.to_string(),
    )
    .expect("an answer");
    assert_eq!(created.status, 201, "{}", created.body);
    let created = read_json(&created.body);
    assert_eq!(created["client"]["public"], true);
    assert!(
        created.get("client_secret").is_none(),
        "a public client is given no secret: {created}"
    );
    (node, basic)
}

fn write_authorize_path() -> String {
    write_authorize_path_asking("openid%20email")
}

/// Where `portal` sends a browser to ask for `scope`, written for a query.
fn write_authorize_path_asking(scope: &str) -> String {
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let challenge = URL_SAFE_NO_PAD.encode(digester.sha256(VERIFIER.as_bytes()));
    format!(
        "/realms/acme/oauth2/authorize?response_type=code&client_id=portal\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope={scope}\
         &state=xyz&nonce=n-1&code_challenge={challenge}&code_challenge_method=S256"
    )
}

/// Signs `ada` in on the hosted page. Returns where the browser is sent
/// back, and the session cookie it was given.
pub(crate) fn sign_in(node: &node::Node, password: &str) -> (http::Answer, Option<String>) {
    sign_in_from(node, password, None)
}

/// As [`sign_in`], behind a proxy that says where the request comes from.
fn sign_in_from(
    node: &node::Node,
    password: &str,
    forwarded_for: Option<&str>,
) -> (http::Answer, Option<String>) {
    sign_in_through(node, password, forwarded_for, &write_authorize_path())
}

/// As [`sign_in_from`], sent to the hosted page from `authorize`.
fn sign_in_through(
    node: &node::Node,
    password: &str,
    forwarded_for: Option<&str>,
    authorize: &str,
) -> (http::Answer, Option<String>) {
    let sent_to_login = http::get(node.data, authorize).expect("an answer");
    assert_eq!(sent_to_login.status, 303, "{}", sent_to_login.body);
    let login = read_header(&sent_to_login, "location")
        .expect("a location")
        .to_owned();
    let request = read_parameter(&login, "request").expect("a pending request");
    let flow = read_cookie(&sent_to_login, "saffui_flow_").expect("a flow cookie");

    let page =
        http::send_request(node.data, "GET", &login, &[("Cookie", &flow)], "").expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("<form method=\"post\""), "{}", page.body);

    let form = format!(
        "request={request}&username=ada&password={}",
        password.replace(' ', "+")
    );
    let mut head = vec![
        FORM,
        ("Cookie", flow.as_str()),
        ("Origin", node::PUBLIC_ORIGIN),
    ];
    if let Some(address) = forwarded_for {
        head.push(("X-Forwarded-For", address));
    }
    let answer = http::send_request(node.data, "POST", "/realms/acme/login", &head, &form)
        .expect("an answer");
    let session = read_cookie(&answer, "saffui_session_acme=");
    (answer, session)
}

pub(crate) fn exchange_code(node: &node::Node, code: &str, verifier: &str) -> http::Answer {
    let form = format!(
        "grant_type=authorization_code&client_id=portal&code={code}\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={verifier}"
    );
    http::send_request(node.data, "POST", TOKEN, &[FORM], &form).expect("an answer")
}

/// Verifies a token in ES256 with the keys the realm publishes, and returns
/// its header and its claims.
pub(crate) fn verify_with_published_keys(node: &node::Node, token: &str) -> (Value, Value) {
    verify_as_published(node, token, SignatureAlgorithm::Es256)
}

/// As [`verify_with_published_keys`], in `algorithm`.
fn verify_as_published(
    node: &node::Node,
    token: &str,
    algorithm: SignatureAlgorithm,
) -> (Value, Value) {
    let key_set = read_json(
        &http::get(node.data, "/realms/acme/oauth2/jwks")
            .expect("an answer")
            .body,
    );
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header = decode_part(parts[0]);
    let key = key_set["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|key| key["kid"] == header["kid"]))
        .expect("the key the token names is published");
    let signed = format!("{}.{}", parts[0], parts[1]);
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("base64url");
    assert_eq!(
        JoseSigner::new(open_provider().expect("a provider")).verify(
            algorithm,
            key,
            signed.as_bytes(),
            &signature
        ),
        Ok(true),
        "the published key verifies the token"
    );
    (header, decode_part(parts[1]))
}

/// The stored passwords, read as the owner in the scope of `acme`, and the
/// kinds of the events of the chain, read as maintenance.
pub(crate) fn read_passwords_and_events(database: &TestDatabase) -> (Vec<String>, Vec<String>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async {
            let read_column = async |client: &tokio_postgres::Client, query: &str| {
                client
                    .query(query, &[])
                    .await
                    .expect("rows")
                    .iter()
                    .map(|row| row.get(0))
                    .collect::<Vec<String>>()
            };
            // The passwords under the owner, in the scope of the realm:
            // maintenance is never granted them.
            let mut owner = database
                .plan(OWNER)
                .connect_directly()
                .await
                .expect("a connection");
            let scoped = owner.transaction().await.expect("a transaction");
            scoped
                .batch_execute(
                    "SELECT set_config('saffui.tenant', tenant_id::text, true),
                            set_config('saffui.realm', realm_id::text, true)
                     FROM realm_directory WHERE name = 'acme'",
                )
                .await
                .expect("the scope of the realm");
            let passwords: Vec<String> = scoped
                .query("SELECT phc FROM password_credentials", &[])
                .await
                .expect("rows")
                .iter()
                .map(|row| row.get(0))
                .collect();
            scoped.rollback().await.expect("nothing to keep");
            let maintenance = database
                .plan(MAINTENANCE_ROLE)
                .connect_directly()
                .await
                .expect("a connection");
            (
                passwords,
                read_column(&maintenance, "SELECT kind FROM audit_events ORDER BY seq").await,
            )
        })
}

#[test]
fn a_person_signs_in_and_the_application_gets_tokens_the_published_key_verifies() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database, support::saffui_command());

    let (back, session) = sign_in(&node, PASSWORD);
    assert_eq!(back.status, 303, "{}", back.body);
    let location = read_header(&back, "location").expect("a location");
    assert!(
        location.starts_with("https://app.example.test/callback?code="),
        "{location}"
    );
    assert_eq!(read_parameter(location, "state").as_deref(), Some("xyz"));
    assert_eq!(
        read_parameter(location, "iss").as_deref(),
        Some("http%3A%2F%2Flocalhost%3A8080%2Frealms%2Facme")
    );
    let session = session.expect("a session cookie");
    // The origin of this node is not served over TLS: the cookie says so.
    assert!(
        !back.head.contains("; Secure"),
        "a Secure cookie would never come back over http: {}",
        back.head
    );

    let code = read_parameter(location, "code").expect("a code");
    let granted = exchange_code(&node, &code, VERIFIER);
    assert_eq!(granted.status, 200, "{}", granted.body);
    let granted = read_json(&granted.body);
    assert_eq!(granted["scope"], "openid email");

    let (header, identity) =
        verify_with_published_keys(&node, granted["id_token"].as_str().expect("an ID token"));
    assert_eq!(header["alg"], "ES256");
    assert_eq!(identity["iss"], "http://localhost:8080/realms/acme");
    assert_eq!(identity["aud"], "portal");
    assert_eq!(identity["nonce"], "n-1");
    assert_eq!(identity["email"], "ada@example.org");
    assert_eq!(identity["email_verified"], false);
    assert!(
        identity.get("preferred_username").is_none(),
        "the profile scope was not asked for: {identity}"
    );
    let (header, access) = verify_with_published_keys(
        &node,
        granted["access_token"].as_str().expect("an access token"),
    );
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(access["sub"], identity["sub"]);
    assert_eq!(access["sid"], identity["sid"]);
    assert_eq!(access["client_id"], "portal");

    // The code served once, and the session spares the person a second sign-in.
    assert_eq!(exchange_code(&node, &code, VERIFIER).status, 400);
    let straight_back = http::send_request(
        node.data,
        "GET",
        &write_authorize_path(),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");
    assert_eq!(straight_back.status, 303);
    assert!(
        read_header(&straight_back, "location")
            .is_some_and(|location| location.starts_with("https://app.example.test/callback?code=")),
        "{}",
        straight_back.head
    );
}

#[test]
fn a_code_is_worth_nothing_without_its_verifier_and_a_wrong_password_opens_no_session() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database, support::saffui_command());

    let (refused, session) = sign_in(&node, "not the password");
    assert_eq!(refused.status, 401, "{}", refused.body);
    assert_eq!(session, None);
    assert!(read_header(&refused, "location").is_none());
    let on_ops = http::get(node.ops, &write_authorize_path()).expect("an answer");
    assert_eq!(on_ops.status, 404, "the operations plane signs nobody in");

    // A byte no client writes names no client: it is refused like an unknown
    // one, and never sent to a database that would fail on it.
    let with_a_null = write_authorize_path().replace("client_id=portal", "client_id=portal%00");
    assert_eq!(
        http::get(node.data, &with_a_null)
            .expect("an answer")
            .status,
        404
    );
    let state_with_a_null = write_authorize_path().replace("state=xyz", "state=x%00z");
    let returned = http::get(node.data, &state_with_a_null).expect("an answer");
    assert_eq!(returned.status, 303, "{}", returned.body);
    let location = read_header(&returned, "location").expect("a location");
    assert_eq!(
        read_parameter(location, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(read_parameter(location, "state"), None, "{location}");
    let named_with_a_null = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        "grant_type=authorization_code&client_id=portal%00&code=x&redirect_uri=y&code_verifier=z",
    )
    .expect("an answer");
    assert_eq!(named_with_a_null.status, 401, "{}", named_with_a_null.body);

    let (back, _session) = sign_in(&node, PASSWORD);
    let location = read_header(&back, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let stolen = exchange_code(
        &node,
        &code,
        "a-verifier-the-thief-made-up-and-long-enough-to-pass",
    );
    assert_eq!(stolen.status, 400, "{}", stolen.body);
    assert_eq!(read_json(&stolen.body)["error"], "invalid_grant");
    // The attempt burned the code: its owner must start again.
    assert_eq!(exchange_code(&node, &code, VERIFIER).status, 400);

    let (stored_passwords, kinds) = read_passwords_and_events(&database);
    assert_eq!(stored_passwords.len(), 1);
    assert!(
        stored_passwords[0].starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "the password is kept as an Argon2id hash at the cost of the house: {}",
        stored_passwords[0]
    );
    assert_eq!(
        kinds,
        [
            "realm.created",
            "key.created",
            "key.created",
            "client.created",
            "token.issued",
            "person.created",
            "client.created",
            "session.opened",
        ],
        "one event per change, and none for the refusals"
    );
}

#[test]
fn guesses_lock_out_the_address_they_come_from_and_a_header_is_believed_from_a_named_proxy_only() {
    // Behind a proxy the deployment named: the address it reports is the caller.
    let database = database::create_database(EMBEDDED);
    let mut behind_a_proxy = support::saffui_command();
    behind_a_proxy.env("SAFFUI_TRUSTED_PROXIES", "127.0.0.0/8");
    let node = prepare_realm(&database, behind_a_proxy);
    for _ in 0..5 {
        let (refused, _) = sign_in_from(&node, "a guess", Some("203.0.113.7"));
        assert_eq!(refused.status, 401, "{}", refused.body);
    }
    let (still_refused, _) = sign_in_from(&node, PASSWORD, Some("203.0.113.7"));
    assert_eq!(
        still_refused.status, 401,
        "the address that guessed is locked out of the name"
    );
    let (welcomed, session) = sign_in_from(&node, PASSWORD, Some("198.51.100.9"));
    assert_eq!(welcomed.status, 303, "{}", welcomed.body);
    assert!(session.is_some(), "the person signs in from where they are");

    // Without a named proxy the header is words: every request is its peer's.
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database, support::saffui_command());
    for round in 0..5 {
        let claimed = format!("203.0.113.{round}");
        let (refused, _) = sign_in_from(&node, "a guess", Some(&claimed));
        assert_eq!(refused.status, 401, "{}", refused.body);
    }
    let (refused, _) = sign_in_from(&node, PASSWORD, Some("198.51.100.9"));
    assert_eq!(
        refused.status, 401,
        "five guesses from one peer lock it out, whatever addresses it claimed"
    );
}

#[test]
fn an_address_leaves_no_more_sign_ins_waiting_than_the_node_was_told() {
    let database = database::create_database(EMBEDDED);
    let mut held_to_one = support::saffui_command();
    held_to_one.env("SAFFUI_PENDING_SIGN_INS_PER_ADDRESS", "1");
    let node = prepare_realm(&database, held_to_one);

    let waiting = http::get(node.data, &write_authorize_path()).expect("an answer");
    assert_eq!(waiting.status, 303, "{}", waiting.body);
    let refused = http::get(node.data, &write_authorize_path()).expect("an answer");
    assert_eq!(refused.status, 503, "{}", refused.body);
    assert!(
        read_header(&refused, "location").is_none(),
        "a request turned away is sent nowhere: {}",
        refused.head
    );
}

/// Spends a refresh token of `portal` for the next one.
pub(crate) fn refresh(node: &node::Node, refresh_token: &str) -> http::Answer {
    let form = format!("grant_type=refresh_token&client_id=portal&refresh_token={refresh_token}");
    http::send_request(node.data, "POST", TOKEN, &[FORM], &form).expect("an answer")
}

/// Signs `ada` in and exchanges the code: the tokens, and the session cookie.
pub(crate) fn sign_in_for_tokens(node: &node::Node) -> (Value, String) {
    let (back, session) = sign_in(node, PASSWORD);
    assert_eq!(back.status, 303, "{}", back.body);
    let location = read_header(&back, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let tokens = exchange_code(node, &code, VERIFIER);
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    (read_json(&tokens.body), session.expect("a session cookie"))
}

fn ask_user_info(node: &node::Node, access_token: &str) -> http::Answer {
    let bearer = format!("Bearer {access_token}");
    http::send_request(
        node.data,
        "GET",
        "/realms/acme/oauth2/userinfo",
        &[("Authorization", bearer.as_str())],
        "",
    )
    .expect("an answer")
}

#[test]
fn a_session_is_kept_by_its_refresh_tokens_given_back_and_ended_on_the_real_binary() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database, support::saffui_command());

    // The access token says who signed in, as far as its scopes allow.
    let (first, _) = sign_in_for_tokens(&node);
    let told = ask_user_info(&node, first["access_token"].as_str().expect("a token"));
    assert_eq!(told.status, 200, "{}", told.body);
    assert_eq!(read_json(&told.body)["email"], "ada@example.org");

    // A refresh token is spent for the next one. Presented again, it takes
    // its whole family with it.
    let spent = first["refresh_token"].as_str().expect("a refresh token");
    let next = refresh(&node, spent);
    assert_eq!(next.status, 200, "{}", next.body);
    let next = read_json(&next.body)["refresh_token"]
        .as_str()
        .expect("the next refresh token")
        .to_owned();
    assert_ne!(next, spent);
    let replayed = refresh(&node, spent);
    assert_eq!(replayed.status, 400);
    assert_eq!(read_json(&replayed.body)["error"], "invalid_grant");
    assert_eq!(
        refresh(&node, &next).status,
        400,
        "the token that descends from the replayed one is gone too"
    );

    // Given back by its application, a refresh token is spent no more.
    let (second, session) = sign_in_for_tokens(&node);
    let given_back = format!(
        "client_id=portal&token={}",
        second["refresh_token"].as_str().expect("a refresh token")
    );
    let revoked = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/revoke",
        &[FORM],
        &given_back,
    )
    .expect("an answer");
    assert_eq!(revoked.status, 200, "{}", revoked.body);
    assert_eq!(
        refresh(
            &node,
            second["refresh_token"].as_str().expect("a refresh token")
        )
        .status,
        400
    );

    // The identity token of the session ends it at once, and the browser
    // goes back to the address the application registered.
    let path = format!(
        "/realms/acme/oauth2/logout?id_token_hint={}\
         &post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fgoodbye&state=bye",
        second["id_token"].as_str().expect("an identity token")
    );
    let out = http::send_request(node.data, "GET", &path, &[("Cookie", session.as_str())], "")
        .expect("an answer");
    assert_eq!(out.status, 303, "{}", out.body);
    assert_eq!(
        read_header(&out, "location"),
        Some("https://app.example.test/goodbye?state=bye")
    );
    let after = ask_user_info(&node, second["access_token"].as_str().expect("a token"));
    assert_eq!(
        after.status, 401,
        "the access token of an ended session tells nothing"
    );

    let (_, kinds) = read_passwords_and_events(&database);
    let counted = |kind: &str| kinds.iter().filter(|known| *known == kind).count();
    assert_eq!(
        counted("token.revoked"),
        2,
        "the replay and the giving back: {kinds:?}"
    );
    assert_eq!(counted("session.ended"), 1, "{kinds:?}");
}

/// The code an authenticator application shows for a secret at an instant:
/// the real one, of the real clock.
fn compute_code(typed_secret: &str, unix_seconds: u64) -> String {
    use crypto::otp::totp::{TotpParams, format_code, totp_at};
    use crypto::provider::HashAlg;
    use crypto::secrecy::SecretBox;

    let secret = data_encoding::BASE32_NOPAD
        .decode(typed_secret.as_bytes())
        .expect("a secret in base32");
    let provider = open_provider().expect("a provider");
    let code = totp_at(
        provider.hmac(),
        &SecretBox::new(Box::new(secret)),
        unix_seconds,
        TotpParams::new(HashAlg::Sha1),
    )
    .expect("a code");
    format_code(code, 6)
}

fn read_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}

/// Starts a sign-in in a browser that has no session and gives the password.
/// Returns the pending request and its cookie: a code is owed next.
fn give_password_then_owe_a_code(node: &node::Node) -> (String, String) {
    give_then_owe_a_code(node, PASSWORD)
}

/// As [`give_password_then_owe_a_code`], with the password they have now.
fn give_then_owe_a_code(node: &node::Node, password: &str) -> (String, String) {
    let typed = password.replace(' ', "+");
    let sent_to_login = http::get(node.data, &write_authorize_path()).expect("an answer");
    let login = read_header(&sent_to_login, "location")
        .expect("a location")
        .to_owned();
    let request = read_parameter(&login, "request").expect("a pending request");
    let flow = read_cookie(&sent_to_login, "saffui_flow_").expect("a flow cookie");
    let asked = http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", &flow), ("Origin", node::PUBLIC_ORIGIN)],
        &format!("request={request}&username=ada&password={typed}"),
    )
    .expect("an answer");
    assert_eq!(asked.status, 200, "{}", asked.body);
    assert!(asked.body.contains("name=\"code\""), "{}", asked.body);
    assert!(
        read_cookie(&asked, "saffui_session_acme=").is_none(),
        "no session before the code"
    );
    (request, flow)
}

fn give_code(node: &node::Node, request: &str, flow: &str, code: &str) -> http::Answer {
    give_code_from(node, request, flow, code, None)
}

/// As [`give_code`], behind a proxy that says where the request comes from.
fn give_code_from(
    node: &node::Node,
    request: &str,
    flow: &str,
    code: &str,
    forwarded_for: Option<&str>,
) -> http::Answer {
    let mut head = vec![FORM, ("Cookie", flow), ("Origin", node::PUBLIC_ORIGIN)];
    if let Some(address) = forwarded_for {
        head.push(("X-Forwarded-For", address));
    }
    let form = format!("request={request}&code={code}");
    http::send_request(node.data, "POST", "/realms/acme/login", &head, &form).expect("an answer")
}

/// Signs `ada` in and sets up her authenticator application: a secret shown
/// once, then her password and a first code. Returns the secret, when the
/// code that is spent was computed, and the cookie of the session.
fn set_up_authenticator(node: &node::Node) -> (String, u64, String) {
    let (_, session) = sign_in(node, PASSWORD);
    let session = session.expect("a session cookie");
    let (secret, enrolled_at) = set_up_authenticator_from(node, node::PUBLIC_ORIGIN, &session);
    (secret, enrolled_at, session)
}

/// As [`set_up_authenticator`], from the pages of `origin` and the session of
/// the cookie.
fn set_up_authenticator_from(node: &node::Node, origin: &str, session: &str) -> (String, u64) {
    let browser = [FORM, ("Cookie", session), ("Origin", origin)];
    let authenticator = "/realms/acme/account/authenticator";
    let offered =
        http::send_request(node.data, "POST", authenticator, &browser, "").expect("an answer");
    assert_eq!(offered.status, 200, "{}", offered.body);
    let secret = offered
        .body
        .split_once("<code id=\"secret\">")
        .and_then(|(_, rest)| rest.split_once("</code>"))
        .map(|(secret, _)| secret.to_owned())
        .expect("the secret is shown");
    let enrolled_at = read_unix_seconds();
    let first_code = compute_code(&secret, enrolled_at);
    let confirmed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/account/authenticator/confirm",
        &browser,
        &format!("password=correct+horse+battery&code={first_code}"),
    )
    .expect("an answer");
    assert_eq!(confirmed.status, 200, "{}", confirmed.body);
    (secret, enrolled_at)
}

const APPLICATION_DATE: (&str, &str) = ("totp_authenticators", "confirmed_at");
const KEY_DATE: (&str, &str) = ("security_keys", "created_at");

/// Moves the date of a factor back by hand: its page then says the one kept.
fn assert_page_says_what_is_kept(
    (database, node): (&TestDatabase, &node::Node),
    (page, session): (&str, &str),
    (table, column): (&str, &str),
) {
    let moved = format!(
        "UPDATE {table} SET {column} = {column} - interval '3 days'
         RETURNING to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD \"at\" HH24:MI:SS \"UTC\"')"
    );
    let kept: String = run(async {
        let owner = hold_chain_of_acme(database).await;
        let moved = owner.query_one(&moved, &[]).await.expect("one factor");
        owner.batch_execute("COMMIT").await.expect("a commit");
        moved.get(0)
    });
    let shown = http::send_request(node.data, "GET", page, &[("Cookie", session)], "");
    let shown = shown.expect("an answer").body;
    assert!(shown.contains(&format!("Set up on {kept}.")), "{shown}");
}

#[test]
fn a_person_sets_up_an_authenticator_owes_its_codes_and_what_it_proved_answers_while_it_is_held() {
    let database = database::create_database(EMBEDDED);
    let node = prepare_realm(&database, support::saffui_command());
    let (secret, enrolled_at, session) = set_up_authenticator(&node);
    let first_code = compute_code(&secret, enrolled_at);
    let page = ("/realms/acme/account/authenticator", session.as_str());
    assert_page_says_what_is_kept((&database, &node), page, APPLICATION_DATE);

    // Signing in now takes the password, then a code. The code that
    // confirmed is spent: whoever read it over a shoulder gets nothing.
    let (request, flow) = give_password_then_owe_a_code(&node);
    let replayed = give_code(&node, &request, &flow, &first_code);
    assert_eq!(replayed.status, 401, "{}", replayed.body);
    assert!(read_header(&replayed, "location").is_none());

    // The code of the next half minute is one the window allows already.
    let next_code = compute_code(&secret, enrolled_at + 30);
    let signed_in = give_code(&node, &request, &flow, &next_code);
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let location = read_header(&signed_in, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let tokens = read_json(&exchange_code(&node, &code, VERIFIER).body);
    let (_, identity) =
        verify_with_published_keys(&node, tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(identity["amr"], json!(["pwd", "otp", "mfa"]));
    let proved = read_cookie(&signed_in, "saffui_session_acme=").expect("a session cookie");

    // The application is erased, and the session it proved left as it was:
    // it answers no more, and its refresh token gives nothing.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async {
            let owner = hold_chain_of_acme(&database).await;
            let erasing = owner.batch_execute("DELETE FROM totp_authenticators; COMMIT");
            erasing.await.expect("the application erased");
        });
    assert_sent_to_sign_in(&node, &proved);
    assert_refresh_refused(&node, &tokens);

    let (back, _) = sign_in(&node, PASSWORD);
    assert_eq!(
        back.status, 303,
        "the password is enough again: {}",
        back.body
    );
    let location = read_header(&back, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let tokens = read_json(&exchange_code(&node, &code, VERIFIER).body);
    let (_, identity) =
        verify_with_published_keys(&node, tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(identity["amr"], json!(["pwd"]));
}

#[test]
fn a_person_who_sets_up_an_authenticator_is_told_by_the_mail_its_event_names() {
    let database = database::create_database(EMBEDDED);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let node = prepare_realm(&database, write_relaying_command(&database, relay));
    verify_address(&node, &mails);

    set_up_authenticator(&node);

    let mail = mails.recv_timeout(std::time::Duration::from_secs(10));
    let mail = mail.expect("the message, in time");
    assert_eq!(mail.read_header("To"), Some("<ada@example.org>"));
    let subject = "An authenticator application was added to your account";
    assert_eq!(mail.read_header("Subject"), Some(subject));
    let host = node::PUBLIC_ORIGIN.split_once("://").expect("a scheme").1;
    assert!(
        mail.text.contains(&format!("at acme ({host}) on ")),
        "{}",
        mail.text
    );
    let told = &read_last_event(&database, "authenticator.enrolled")["payload"];
    assert_eq!(told["notice_queued"], true, "{told}");
    let sent = mail.read_header("Message-ID").expect("an identifier");
    let (id, _) = sent[1..].split_once('@').expect("the host after it");
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let digest = list_written_forms(&digester.sha256(id.as_bytes())).remove(0);
    assert_eq!(told["notice_digest"], digest, "{sent}, {told}");
}

fn assert_refresh_refused(node: &node::Node, tokens: &Value) {
    let refresh_token = tokens["refresh_token"].as_str().expect("a refresh token");
    let refused = refresh(node, refresh_token);
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_json(&refused.body)["error"], "invalid_grant");
}

/// Asks for a code with the cookie of `session`: a session that ended, or
/// whose factor is gone, sends its browser to sign in again.
fn assert_sent_to_sign_in(node: &node::Node, session: &str) {
    let asked = http::send_request(
        node.data,
        "GET",
        &write_authorize_path(),
        &[("Cookie", session)],
        "",
    )
    .expect("an answer");
    assert_eq!(asked.status, 303, "{}", asked.body);
    let location = read_header(&asked, "location").expect("a location");
    assert!(location.starts_with("/realms/acme/login?"), "{location}");
}

/// Six digits that are the code of no step near `unix_seconds`.
fn find_wrong_code(typed_secret: &str, unix_seconds: u64) -> String {
    let near: Vec<String> = (0..20)
        .map(|step| compute_code(typed_secret, unix_seconds - 300 + step * 30))
        .collect();
    (0..=near.len())
        .map(|code| format!("{code:06}"))
        .find(|code| !near.contains(code))
        .expect("a code of no step")
}

/// Takes the head of the chain of `acme`, as whatever writes an event does,
/// and keeps it until the connection is told otherwise.
async fn hold_chain_of_acme(database: &TestDatabase) -> tokio_postgres::Client {
    let owner = database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(
            "BEGIN;
             SELECT set_config('saffui.tenant', tenant_id::text, true),
                    set_config('saffui.realm', realm_id::text, true)
             FROM realm_directory WHERE name = 'acme';
             SELECT 1 FROM audit_chain_heads FOR UPDATE",
        )
        .await
        .expect("the head of the chain");
    owner
}

#[test]
fn a_tenth_wrong_code_lost_while_it_waits_is_counted_and_the_right_code_after_it_comes_too_late() {
    let database = database::create_database(EMBEDDED);
    let mut behind_a_proxy = support::saffui_command();
    behind_a_proxy.env("SAFFUI_TRUSTED_PROXIES", "127.0.0.0/8");
    let node = prepare_realm(&database, behind_a_proxy);
    let (secret, enrolled_at, _) = set_up_authenticator(&node);
    let (request, flow) = give_password_then_owe_a_code(&node);
    let wrong_code = find_wrong_code(&secret, enrolled_at);
    // From an address of its own each time: the lock of the name refuses none.
    let give = |last: u8, code: &str| {
        let address = format!("203.0.113.{last}");
        give_code_from(&node, &request, &flow, code, Some(&address)).status
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let count_suspensions = || {
        let (_, kinds) = read_passwords_and_events(&database);
        kinds
            .iter()
            .filter(|kind| *kind == "authenticator.codes_suspended")
            .count()
    };

    let held = runtime.block_on(hold_chain_of_acme(&database));
    for last in 1..=9 {
        assert_eq!(
            give(last, &wrong_code),
            401,
            "code {last} waits for nothing"
        );
    }
    // Judged, it gives up waiting to say the suspension: what it wrote of the
    // judgment is lost, and what was counted before it stands.
    assert_eq!(give(10, &wrong_code), 503);
    runtime
        .block_on(held.batch_execute("ROLLBACK"))
        .expect("the head let go");
    assert_eq!(count_suspensions(), 0);

    let code_now = compute_code(&secret, read_unix_seconds() + 30);
    assert_eq!(give(11, &code_now), 401, "the right code comes too late");
    assert_eq!(count_suspensions(), 1, "and says the suspension");
}

const SECURITY_KEY: &str = "/realms/acme/account/security-key";
const CONFIRM_KEY: &str = "/realms/acme/account/security-key/confirm";
const LOGIN_PAGE: &str = "/realms/acme/login";
/// Where a page that imitates ours stands.
const LOOKALIKE: &str = "http://localhost.evil.example:8080";

/// Reads what a page hands to the browser for a key, out of its attribute.
fn read_key_options(page: &str) -> Value {
    let written = page
        .split_once("data-options=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(found, _)| found)
        .expect("the options of a key");
    let text = written
        .replace("&#34;", "\"")
        .replace("&#60;", "<")
        .replace("&#62;", ">")
        .replace("&#39;", "'")
        .replace("&#38;", "&");
    serde_json::from_str(&text).expect("options written as JSON")
}

/// The `Authorization` header of a token the operator asked for itself.
pub(crate) fn ask_operator_token(node: &node::Node, operator: &str) -> String {
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[("Authorization", operator), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    format!(
        "Bearer {}",
        read_json(&granted.body)["access_token"]
            .as_str()
            .expect("a token")
    )
}

/// The identifier of the one person of the realm, as the administration lists it.
fn find_only_person(node: &node::Node, bearer: &str) -> String {
    let listed = http::send_request(
        node.data,
        "GET",
        "/admin/v1/realms/acme/users",
        &[JSON, ("Authorization", bearer)],
        "",
    )
    .expect("an answer");
    read_json(&listed.body)["items"][0]["id"]
        .as_str()
        .expect("the identifier of ada")
        .to_owned()
}

/// Writes the answer of a key as its form carries it.
fn write_key_field(answer: &Value) -> String {
    let written: String = answer
        .to_string()
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    format!("key={written}")
}

/// Gives the password on the page that adds a key, and returns what the
/// key is asked.
fn ask_to_add_a_key(node: &node::Node, browser: &[(&str, &str)]) -> Value {
    let asked = http::send_request(
        node.data,
        "POST",
        SECURITY_KEY,
        browser,
        "password=correct+horse+battery",
    )
    .expect("an answer");
    assert_eq!(asked.status, 200, "{}", asked.body);
    assert!(asked.body.contains("data-ceremony=\"create\""));
    read_key_options(&asked.body)
}

/// Starts a sign-in in a browser that has no session, gives the password,
/// and returns the pending request, its cookie and what the key is asked.
fn give_password_then_owe_a_key(node: &node::Node) -> (String, String, Value) {
    let sent_to_login = http::get(node.data, &write_authorize_path()).expect("an answer");
    let login = read_header(&sent_to_login, "location")
        .expect("a location")
        .to_owned();
    let request = read_parameter(&login, "request").expect("a pending request");
    let flow = read_cookie(&sent_to_login, "saffui_flow_").expect("a flow cookie");
    let asked = http::send_request(
        node.data,
        "POST",
        LOGIN_PAGE,
        &[FORM, ("Cookie", &flow), ("Origin", node::PUBLIC_ORIGIN)],
        &format!("request={request}&username=ada&password=correct+horse+battery"),
    )
    .expect("an answer");
    assert_eq!(asked.status, 200, "{}", asked.body);
    assert!(
        asked.body.contains("data-ceremony=\"get\""),
        "{}",
        asked.body
    );
    assert!(
        read_cookie(&asked, "saffui_session_acme=").is_none(),
        "no session before the key"
    );
    let options = read_key_options(&asked.body);
    (request, flow, options)
}

fn give_key_answer(node: &node::Node, request: &str, flow: &str, answer: &Value) -> http::Answer {
    http::send_request(
        node.data,
        "POST",
        LOGIN_PAGE,
        &[FORM, ("Cookie", flow), ("Origin", node::PUBLIC_ORIGIN)],
        &format!("request={request}&{}", write_key_field(answer)),
    )
    .expect("an answer")
}

/// The tokens the client is given for the code of a sign-in.
fn exchange_code_of(node: &node::Node, signed_in: &http::Answer) -> Value {
    let location = read_header(signed_in, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    read_json(&exchange_code(node, &code, VERIFIER).body)
}

/// Reads how the person of an ID token signed in, once its code is exchanged.
fn read_methods(node: &node::Node, signed_in: &http::Answer) -> Value {
    let tokens = exchange_code_of(node, signed_in);
    let (_, identity) =
        verify_with_published_keys(node, tokens["id_token"].as_str().expect("an ID token"));
    identity["amr"].clone()
}

#[test]
fn a_person_adds_a_security_key_owes_its_answer_and_an_administrator_takes_it_away() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let session = sign_in(&node, PASSWORD).1.expect("a session cookie");
    let browser = [
        FORM,
        ("Cookie", session.as_str()),
        ("Origin", node::PUBLIC_ORIGIN),
    ];
    let mut key = SoftKey::make();

    // The person adds the key: their password, then the key answers. An
    // answer made for a page that imitates ours adds nothing, and spends
    // what was started.
    let options = ask_to_add_a_key(&node, &browser);
    assert_eq!(options["publicKey"]["rp"]["id"], "localhost");
    let imitated = http::send_request(
        node.data,
        "POST",
        CONFIRM_KEY,
        &browser,
        &write_key_field(&key.attest(&options, LOOKALIKE)),
    )
    .expect("an answer");
    assert_eq!(imitated.status, 400, "{}", imitated.body);
    let spent = http::send_request(
        node.data,
        "POST",
        CONFIRM_KEY,
        &browser,
        &write_key_field(&key.attest(&options, node::PUBLIC_ORIGIN)),
    )
    .expect("an answer");
    assert_eq!(spent.status, 400, "{}", spent.body);
    let options = ask_to_add_a_key(&node, &browser);
    let added = http::send_request(
        node.data,
        "POST",
        CONFIRM_KEY,
        &browser,
        &write_key_field(&key.attest(&options, node::PUBLIC_ORIGIN)),
    )
    .expect("an answer");
    assert_eq!(added.status, 200, "{}", added.body);
    assert_page_says_what_is_kept((&database, &node), (SECURITY_KEY, &session), KEY_DATE);

    // Signing in now takes the password, then the key. What the key signs
    // for a page that imitates ours serves nowhere.
    let (request, flow, options) = give_password_then_owe_a_key(&node);
    assert_eq!(
        options["publicKey"]["allowCredentials"][0]["id"],
        key.name_credential()
    );
    let imitated = give_key_answer(&node, &request, &flow, &key.answer(&options, LOOKALIKE));
    assert_eq!(imitated.status, 401, "{}", imitated.body);
    assert!(read_header(&imitated, "location").is_none());
    let signed_in = give_key_answer(
        &node,
        &request,
        &flow,
        &key.answer(&options, node::PUBLIC_ORIGIN),
    );
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    assert_eq!(
        read_methods(&node, &signed_in),
        json!(["pwd", "pop", "mfa"])
    );

    // A copy of the key that was used less than the key is told by its counter.
    let (request, flow, options) = give_password_then_owe_a_key(&node);
    let used = key.counter;
    key.counter = 0;
    let copied = give_key_answer(
        &node,
        &request,
        &flow,
        &key.answer(&options, node::PUBLIC_ORIGIN),
    );
    assert_eq!(copied.status, 401, "{}", copied.body);
    key.counter = used;
    let signed_in = give_key_answer(
        &node,
        &request,
        &flow,
        &key.answer(&options, node::PUBLIC_ORIGIN),
    );
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let proved = read_cookie(&signed_in, "saffui_session_acme=").expect("a session cookie");
    let tokens = exchange_code_of(&node, &signed_in);

    // The person lost the key: an administrator takes it away.
    let bearer = ask_operator_token(&node, &operator);
    let person = find_only_person(&node, &bearer);
    let removed = http::send_request(
        node.data,
        "DELETE",
        &format!("/admin/v1/realms/acme/users/{person}/security-keys"),
        &[JSON, ("Authorization", bearer.as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(removed.status, 204, "{}", removed.body);
    // Neither the session that set the key up nor the one it proved answers.
    assert_sent_to_sign_in(&node, &session);
    assert_sent_to_sign_in(&node, &proved);
    assert_refresh_refused(&node, &tokens);

    let (back, _) = sign_in(&node, PASSWORD);
    assert_eq!(
        back.status, 303,
        "the password is enough again: {}",
        back.body
    );
    assert_eq!(read_methods(&node, &back), json!(["pwd"]));
}

fn send_json(
    node: &node::Node,
    method: &str,
    path: &str,
    bearer: &str,
    body: &Value,
) -> http::Answer {
    http::send_request(
        node.data,
        method,
        path,
        &[JSON, ("Authorization", bearer)],
        &body.to_string(),
    )
    .expect("an answer")
}

fn make(node: &node::Node, path: &str, bearer: &str, body: &Value) -> String {
    let made = send_json(node, "POST", path, bearer, body);
    assert_eq!(made.status, 201, "{}", made.body);
    read_json(&made.body)["id"]
        .as_str()
        .expect("an identifier")
        .to_owned()
}

fn introspect(node: &node::Node, operator: &str, token: &str) -> Value {
    let told = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/introspect",
        &[("Authorization", operator), FORM],
        &format!("token={token}"),
    )
    .expect("an answer");
    assert_eq!(told.status, 200, "{}", told.body);
    read_json(&told.body)
}

/// A journey through the real binary: an administrator makes a role of the
/// realm and a role of an application, and gives them to a person, one
/// through a group and one for two minutes. The application reads both in
/// the access token, which lives no longer than the first to end. Once the
/// person leaves the group, a service that introspects learns it at once,
/// without being told the roles of the application, and the next refresh
/// says it too.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn a_person_carries_their_roles_into_the_tokens_of_an_application_for_as_long_as_they_hold_them() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let person = find_only_person(&node, &bearer);

    let admin = make(
        &node,
        "/admin/v1/realms/acme/roles",
        &bearer,
        &json!({ "name": "admin" }),
    );
    let editor = make(
        &node,
        "/admin/v1/realms/acme/roles",
        &bearer,
        &json!({ "name": "editor", "client_id": "portal" }),
    );
    let finance = make(
        &node,
        "/admin/v1/realms/acme/groups",
        &bearer,
        &json!({ "name": "finance" }),
    );
    let ends = (OffsetDateTime::now_utc() + Duration::minutes(2))
        .format(&Rfc3339)
        .expect("an instant");
    for (path, terms) in [
        (
            format!("/admin/v1/realms/acme/groups/{finance}/roles/{admin}"),
            json!({}),
        ),
        (
            format!("/admin/v1/realms/acme/groups/{finance}/members/{person}"),
            json!({ "reason": "joined the team" }),
        ),
        (
            format!("/admin/v1/realms/acme/users/{person}/roles/{editor}"),
            json!({ "valid_until": ends, "reason": "the review of this release" }),
        ),
    ] {
        let given = send_json(&node, "PUT", &path, &bearer, &terms);
        assert_eq!(given.status, 200, "{path}: {}", given.body);
    }

    let (signed_in, _) = sign_in_through(
        &node,
        PASSWORD,
        None,
        &write_authorize_path_asking("openid%20roles"),
    );
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let location = read_header(&signed_in, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let exchanged = exchange_code(&node, &code, VERIFIER);
    assert_eq!(exchanged.status, 200, "{}", exchanged.body);
    let tokens = read_json(&exchanged.body);
    let access_token = tokens["access_token"].as_str().expect("an access token");
    let (_, claims) = verify_with_published_keys(&node, access_token);
    assert_eq!(claims["realm_access"], json!({ "roles": ["admin"] }));
    assert_eq!(
        claims["resource_access"],
        json!({ "portal": { "roles": ["editor"] } })
    );
    let ends_at = OffsetDateTime::parse(&ends, &Rfc3339).expect("an instant");
    assert!(
        claims["exp"].as_i64().expect("an expiry") <= ends_at.unix_timestamp(),
        "the token lives no longer than the editor role: {claims}"
    );
    assert!(tokens["expires_in"].as_u64().expect("a lifetime") <= 120);

    let told = introspect(&node, &operator, access_token);
    assert_eq!(told["active"], true);
    assert_eq!(told["realm_access"], json!({ "roles": ["admin"] }));

    // The person leaves the group: admin is gone at once for whoever asks.
    let left = http::send_request(
        node.data,
        "DELETE",
        &format!("/admin/v1/realms/acme/groups/{finance}/members/{person}"),
        &[JSON, ("Authorization", bearer.as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(left.status, 204, "{}", left.body);
    let told = introspect(&node, &operator, access_token);
    assert_eq!(told["active"], true, "the token itself still stands");
    assert_eq!(told["realm_access"], json!({ "roles": [] }));
    assert_eq!(
        told["resource_access"],
        Value::Null,
        "the roles of portal are told to portal alone, not to the operator"
    );

    let refreshed = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=refresh_token&client_id=portal&refresh_token={}",
            tokens["refresh_token"].as_str().expect("a refresh token")
        ),
    )
    .expect("an answer");
    assert_eq!(refreshed.status, 200, "{}", refreshed.body);
    let refreshed = read_json(&refreshed.body);
    let (_, claims) = verify_with_published_keys(
        &node,
        refreshed["access_token"].as_str().expect("an access token"),
    );
    assert_eq!(claims["realm_access"], json!({ "roles": [] }));
    assert_eq!(
        claims["resource_access"],
        json!({ "portal": { "roles": ["editor"] } })
    );

    let held = http::send_request(
        node.data,
        "GET",
        &format!("/admin/v1/realms/acme/users/{person}/roles"),
        &[JSON, ("Authorization", bearer.as_str())],
        "",
    )
    .expect("an answer");
    assert_eq!(held.status, 200, "{}", held.body);
    let held = read_json(&held.body);
    assert_eq!(held["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(held["items"][0]["name"], "editor");
    assert_eq!(held["items"][0]["client_id"], "portal");
}

/// A journey through the real binary: an operator gives `portal` mappers and
/// `ada` attributes over the network, and the identity token, the access
/// token and the userinfo answer say them, read from the database.
#[test]
fn mappers_and_attributes_written_by_an_operator_reach_the_tokens_and_userinfo() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let person = find_only_person(&node, &bearer);
    let attributes = format!("/admin/v1/realms/acme/users/{person}/attributes");

    let written = send_json(
        &node,
        "PUT",
        &attributes,
        &bearer,
        &json!({ "attributes": { "department": "research", "given_name": "Ada" } }),
    );
    assert_eq!(written.status, 204, "{}", written.body);
    let refused = send_json(
        &node,
        "PUT",
        &attributes,
        &bearer,
        &json!({ "attributes": { "age": 36 } }),
    );
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_json(&refused.body)["code"], "user.attributes_invalid");
    for mapper in [
        json!({
            "name": "department",
            "definition": { "kind": "attribute", "attribute": "department" },
            "claim": "dept",
            "targets": ["id_token", "userinfo"],
            "scope": "profile",
        }),
        json!({
            "name": "api",
            "definition": { "kind": "audience", "audience": "https://api.example.test" },
            "targets": ["access_token"],
        }),
    ] {
        make(
            &node,
            "/admin/v1/realms/acme/clients/portal/mappers",
            &bearer,
            &mapper,
        );
    }
    let reserved = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients/portal/mappers",
        &bearer,
        &json!({
            "name": "sneaky",
            "definition": { "kind": "attribute", "attribute": "department" },
            "claim": "Email_verified",
            "targets": ["id_token"],
            "scope": "profile",
        }),
    );
    assert_eq!(
        reserved.status, 400,
        "a mapper never writes what the person alone says: {}",
        reserved.body
    );

    let (back, _session) = sign_in_through(
        &node,
        PASSWORD,
        None,
        &write_authorize_path_asking("openid%20profile"),
    );
    assert_eq!(back.status, 303, "{}", back.body);
    let code = read_parameter(read_header(&back, "location").expect("a location"), "code")
        .expect("a code");
    let exchanged = exchange_code(&node, &code, VERIFIER);
    assert_eq!(exchanged.status, 200, "{}", exchanged.body);
    let tokens = read_json(&exchanged.body);
    let (_, identity) = verify_with_published_keys(
        &node,
        tokens["id_token"].as_str().expect("an identity token"),
    );
    assert_eq!(identity["dept"], "research");
    assert_eq!(identity["given_name"], "Ada");
    let access = tokens["access_token"].as_str().expect("an access token");
    let (_, access_claims) = verify_with_published_keys(&node, access);
    assert_eq!(
        access_claims["aud"],
        json!([
            "http://localhost:8080/realms/acme",
            "https://api.example.test"
        ]),
        "the realm first, then the audience of the mapper"
    );
    assert!(access_claims.get("dept").is_none(), "{access_claims}");
    let told = ask_user_info(&node, access);
    assert_eq!(told.status, 200, "{}", told.body);
    let told = read_json(&told.body);
    assert_eq!(told["dept"], "research", "{told}");
    assert_eq!(told["given_name"], "Ada", "{told}");
}

/// The schema of relations of the decision journey: a person owns a document.
const DECISION_SCHEMA: &str = "definition user {}
definition document {
  relation owner: user
  permission read = owner
}";

/// Asks the point of decision as the service `basic` names.
fn ask_decision(node: &node::Node, basic: &str, question: &Value) -> Value {
    let answer = http::send_request(
        node.data,
        "POST",
        "/realms/acme/authz/decide",
        &[JSON, ("Authorization", basic)],
        &question.to_string(),
    )
    .expect("an answer");
    assert_eq!(answer.status, 200, "{}", answer.body);
    read_json(&answer.body)
}

/// Writes the schema of the documents, makes the person the owner of `q3`,
/// and `billing` the guard of the documents.
fn keep_documents(node: &node::Node, bearer: &str, person: &str) {
    let written = send_json(
        node,
        "PUT",
        "/admin/v1/realms/acme/relations/schema",
        bearer,
        &json!({ "source": DECISION_SCHEMA }),
    );
    assert_eq!(written.status, 200, "{}", written.body);
    let owned = send_json(
        node,
        "PUT",
        &format!("/admin/v1/realms/acme/relations/document:q3/owner/user:{person}"),
        bearer,
        &json!({}),
    );
    assert_eq!(owned.status, 204, "{}", owned.body);
    let guarded = send_json(
        node,
        "PUT",
        "/admin/v1/realms/acme/relations/types/document/guards/billing",
        bearer,
        &json!({}),
    );
    assert_eq!(guarded.status, 204, "{}", guarded.body);
}

/// A journey through the real binary: a service that guards documents and
/// invoices asks the point of decision about a person, with the token the
/// person presented to it. Documents are decided by the relations kept,
/// invoices by the policies of the service, and both read the realm as it
/// is at the instant of the question.
#[test]
fn a_service_asks_whether_a_person_may_read_a_document_or_approve_an_invoice() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let person = find_only_person(&node, &bearer);

    let created = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &bearer,
        &json!({ "client_id": "billing", "scopes": [] }),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let secret = read_json(&created.body)["client_secret"]
        .as_str()
        .expect("the secret is shown once")
        .to_owned();
    let billing = format!("Basic {}", STANDARD.encode(format!("billing:{secret}")));

    keep_documents(&node, &bearer, &person);
    let role = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/roles",
        &bearer,
        &json!({ "name": "approver" }),
    );
    assert_eq!(role.status, 201, "{}", role.body);
    let role = read_json(&role.body)["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    let policy = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients/billing/policies",
        &bearer,
        &json!({
            "name": "approvers",
            "resource_type": "invoice",
            "action": "approve",
            "effect": "permit",
            "conditions": [{ "role": role }],
        }),
    );
    assert_eq!(policy.status, 201, "{}", policy.body);

    let (signed_in, _) = sign_in(&node, PASSWORD);
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let location = read_header(&signed_in, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let tokens = read_json(&exchange_code(&node, &code, VERIFIER).body);
    let token = tokens["access_token"].as_str().expect("an access token");
    let question = |action: &str, resource: Value| json!({ "subject_token": token, "action": action, "resource": resource });

    assert_eq!(
        ask_decision(
            &node,
            &billing,
            &question("read", json!({ "type": "document", "id": "q3" }))
        ),
        json!({ "decision": "permit", "reason": "relation" })
    );
    assert_eq!(
        ask_decision(
            &node,
            &billing,
            &question("read", json!({ "type": "document", "id": "q4" }))
        )["decision"],
        "deny"
    );
    let invoice = json!({ "type": "invoice", "attributes": { "amount": 120 } });
    assert_eq!(
        ask_decision(&node, &billing, &question("approve", invoice.clone())),
        json!({ "decision": "deny", "reason": "no_policy" })
    );

    // The role is given after the token was made: the decision reads the
    // realm now, not the token.
    let granted = send_json(
        &node,
        "PUT",
        &format!("/admin/v1/realms/acme/users/{person}/roles/{role}"),
        &bearer,
        &json!({}),
    );
    assert_eq!(granted.status, 200, "{}", granted.body);
    assert_eq!(
        ask_decision(&node, &billing, &question("approve", invoice)),
        json!({ "decision": "permit", "reason": "policy", "policy": "approvers" })
    );
}

/// Where `partner` sends a browser to ask for `openid`, written for a query.
fn write_partner_path() -> String {
    write_authorize_path_asking("openid").replace("client_id=portal", "client_id=partner")
}

/// A journey through the real binary: a client that requires consent asks
/// the person once on a page and is let through after; once the person
/// withdraws what they allowed, its refresh tokens are taken back and it
/// asks again.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn a_client_that_requires_consent_asks_once_and_again_once_the_person_withdraws() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let partner = json!({
        "client_id": "partner",
        "name": "Partner <b>Inc</b>",
        "scopes": ["openid"],
        "redirect_uris": ["https://app.example.test/callback"],
        "public": true,
        "consent": true,
    });
    let created = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &bearer,
        &partner,
    );
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(read_json(&created.body)["client"]["consent"], true);

    // Signed in, the person is sent on to the consent page, with a session.
    let path = write_partner_path();
    let begun = http::get(node.data, &path).expect("an answer");
    let flow = read_cookie(&begun, "saffui_flow_").expect("a flow cookie");
    let login = read_header(&begun, "location").expect("a location");
    let request = read_parameter(login, "request").expect("a request");
    let form = format!(
        "request={request}&username=ada&password={}",
        PASSWORD.replace(' ', "+")
    );
    let origin = ("Origin", node::PUBLIC_ORIGIN);
    let signed_in = http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", &flow), origin],
        &form,
    )
    .expect("an answer");
    assert_eq!(signed_in.status, 303, "{}", signed_in.body);
    let consent_page = format!("/realms/acme/consent?request={request}");
    assert_eq!(
        read_header(&signed_in, "location"),
        Some(consent_page.as_str())
    );
    let session = read_cookie(&signed_in, "saffui_session_acme=").expect("a session");
    let both = format!("{flow}; {session}");
    let silent = http::send_request(
        node.data,
        "GET",
        &format!("{path}&prompt=none"),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");
    assert_eq!(
        read_header(&silent, "location").and_then(|location| read_parameter(location, "error")),
        Some("consent_required".to_owned()),
        "a session alone answers for no consent"
    );

    let page = http::send_request(node.data, "GET", &consent_page, &[("Cookie", &both)], "")
        .expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("Partner &#60;b&#62;Inc&#60;/b&#62;") && !page.body.contains("<b>Inc"),
        "the name is text: {}",
        page.body
    );
    let without_session =
        http::send_request(node.data, "GET", &consent_page, &[("Cookie", &flow)], "")
            .expect("an answer");
    assert_eq!(without_session.status, 400, "{}", without_session.body);

    let allowed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/consent",
        &[FORM, ("Cookie", &both), origin],
        &format!(
            "request={request}&decision=allow&shown={}",
            read_shown(&page.body)
        ),
    )
    .expect("an answer");
    assert_eq!(allowed.status, 303, "{}", allowed.body);
    let back = read_header(&allowed, "location").expect("a location");
    assert!(
        back.starts_with("https://app.example.test/callback?code="),
        "{back}"
    );
    let code = read_parameter(back, "code").expect("a code");
    let exchanged = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=authorization_code&client_id=partner&code={code}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
        ),
    )
    .expect("an answer");
    assert_eq!(exchanged.status, 200, "{}", exchanged.body);
    let refresh_token = read_json(&exchanged.body)["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();

    // Allowed once, the client is let through with the session.
    let again = http::send_request(node.data, "GET", &path, &[("Cookie", &session)], "")
        .expect("an answer");
    assert_eq!(again.status, 303, "{}", again.body);
    assert!(
        read_header(&again, "location")
            .is_some_and(|location| location.starts_with("https://app.example.test/callback?code=")),
        "{}",
        again.head
    );
    let kept_code = read_header(&again, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");

    let listed = http::send_request(
        node.data,
        "GET",
        "/realms/acme/account/consents",
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");
    assert_eq!(listed.status, 200, "{}", listed.body);
    assert!(listed.body.contains("value=\"partner\""), "{}", listed.body);
    let withdrawn = http::send_request(
        node.data,
        "POST",
        "/realms/acme/account/consents/withdraw",
        &[FORM, ("Cookie", &session), origin],
        "client_id=partner",
    )
    .expect("an answer");
    assert_eq!(withdrawn.status, 200, "{}", withdrawn.body);

    let refreshed = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!("grant_type=refresh_token&client_id=partner&refresh_token={refresh_token}"),
    )
    .expect("an answer");
    assert_eq!(refreshed.status, 400, "{}", refreshed.body);
    assert_eq!(read_json(&refreshed.body)["error"], "invalid_grant");
    let late = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=authorization_code&client_id=partner&code={kept_code}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
        ),
    )
    .expect("an answer");
    assert_eq!(late.status, 400, "{}", late.body);
    assert_eq!(
        read_json(&late.body)["error"],
        "invalid_grant",
        "a code kept across the withdrawal obtains nothing"
    );
    let asked_again = http::send_request(node.data, "GET", &path, &[("Cookie", &session)], "")
        .expect("an answer");
    assert_eq!(asked_again.status, 303, "{}", asked_again.body);
    assert!(
        read_header(&asked_again, "location")
            .is_some_and(|location| location.starts_with("/realms/acme/consent?request=")),
        "{}",
        asked_again.head
    );

    let (_, kinds) = read_passwords_and_events(&database);
    let withdrawal = kinds
        .iter()
        .position(|kind| kind == "consent.withdrawn")
        .expect("the withdrawal is in the chain");
    assert!(kinds.contains(&"consent.granted".to_owned()), "{kinds:?}");
    assert!(
        !kinds[withdrawal..].contains(&"token.revoked".to_owned()),
        "the family it ended is told in its own entry: {kinds:?}"
    );
    let told = read_last_event(&database, "consent.withdrawn");
    assert!(
        told["payload"]["refresh_families_revoked"]
            .as_u64()
            .is_some_and(|families| families >= 1),
        "{told}"
    );
}

/// The last event of `kind` the chain keeps, read as maintenance.
fn read_last_event(database: &TestDatabase, kind: &str) -> Value {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async {
            let maintenance = database
                .plan(MAINTENANCE_ROLE)
                .connect_directly()
                .await
                .expect("a connection");
            let envelope: String = maintenance
                .query_one(
                    "SELECT convert_from(envelope, 'UTF8') FROM audit_events
                     WHERE kind = $1 ORDER BY seq DESC LIMIT 1",
                    &[&kind],
                )
                .await
                .expect("the event")
                .get(0);
            serde_json::from_str(&envelope).expect("an envelope of JSON")
        })
}

/// Where a sign-out page loads frames, and where it then refreshes to, read
/// back from what the page writes.
fn read_sign_out_page(body: &str) -> (Vec<String>, Vec<String>) {
    let decode = |text: &str| text.replace("&#39;", "'").replace("&#38;", "&");
    let frames = body
        .split("<iframe ")
        .skip(1)
        .filter_map(|tag| tag.split_once(" src=\"")?.1.split('"').next().map(decode))
        .collect();
    let refreshes = body
        .split("<meta http-equiv=\"refresh\" content=\"")
        .skip(1)
        .filter_map(|after| after.split('"').next().map(decode))
        .collect();
    (frames, refreshes)
}

/// The issuer of `acme`, as a frame carries it.
const ISSUER_IN_A_QUERY: &str = "http%3A%2F%2Flocalhost%3A8080%2Frealms%2Facme";

/// A journey through the real binary: a client registers through the
/// protocol where a sign-out loads it, is given a code on the page of
/// consent, and its identity token signs the person out: the page loads its
/// frame with `iss` and `sid`, then leaves for the address it registered,
/// and the session asks a sign-in again.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn a_client_that_registered_itself_is_loaded_in_a_frame_when_its_session_ends() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let opened = send_json(
        &node,
        "PUT",
        "/admin/v1/realms/acme/settings/registration",
        &bearer,
        &json!({ "registration": "open" }),
    );
    assert_eq!(opened.status, 200, "{}", opened.body);
    let discovered = read_json(
        &http::get(node.data, "/realms/acme/.well-known/openid-configuration")
            .expect("an answer")
            .body,
    );
    assert_eq!(discovered["frontchannel_logout_supported"], true);
    assert_eq!(discovered["frontchannel_logout_session_supported"], true);
    let registered = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/register",
        &[JSON],
        &json!({
            "redirect_uris": ["https://app.example.test/callback"],
            "post_logout_redirect_uris": ["https://app.example.test/goodbye"],
            "token_endpoint_auth_method": "none",
            "frontchannel_logout_uri": "https://app.example.test/signed-out?from=idp",
            "frontchannel_logout_session_required": true,
        })
        .to_string(),
    )
    .expect("an answer");
    assert_eq!(registered.status, 201, "{}", registered.body);
    let registered = read_json(&registered.body);
    assert_eq!(registered["frontchannel_logout_session_required"], true);
    let client_id = registered["client_id"].as_str().expect("an identifier");

    // The person signs in, and allows the client on the page.
    let origin = ("Origin", node::PUBLIC_ORIGIN);
    let asking = write_authorize_path_asking("openid")
        .replace("client_id=portal", &format!("client_id={client_id}"));
    let begun = http::get(node.data, &asking).expect("an answer");
    let flow = read_cookie(&begun, "saffui_flow_").expect("a flow cookie");
    let login = read_header(&begun, "location").expect("a location");
    let request = read_parameter(login, "request").expect("a request");
    let form = format!(
        "request={request}&username=ada&password={}",
        PASSWORD.replace(' ', "+")
    );
    let signed_in = http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", &flow), origin],
        &form,
    )
    .expect("an answer");
    let session = read_cookie(&signed_in, "saffui_session_acme=").expect("a session");
    let both = format!("{flow}; {session}");
    let page = http::send_request(
        node.data,
        "GET",
        &format!("/realms/acme/consent?request={request}"),
        &[("Cookie", &both)],
        "",
    )
    .expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    let allowed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/consent",
        &[FORM, ("Cookie", &both), origin],
        &format!(
            "request={request}&decision=allow&shown={}",
            read_shown(&page.body)
        ),
    )
    .expect("an answer");
    assert_eq!(allowed.status, 303, "{}", allowed.body);
    let code = read_header(&allowed, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=authorization_code&client_id={client_id}&code={code}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
        ),
    )
    .expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    let identity = read_json(&granted.body)["id_token"]
        .as_str()
        .expect("an identity token")
        .to_owned();
    let claims = decode_part(identity.split('.').nth(1).expect("claims"));
    let sid = claims["sid"].as_str().expect("a session");

    let out = http::send_request(
        node.data,
        "GET",
        &format!(
            "/realms/acme/oauth2/logout?id_token_hint={identity}\
             &post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fgoodbye&state=bye"
        ),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");

    assert_eq!(out.status, 200, "{}", out.body);
    let (frames, refreshes) = read_sign_out_page(&out.body);
    assert_eq!(
        frames,
        [format!(
            "https://app.example.test/signed-out?from=idp&iss={ISSUER_IN_A_QUERY}&sid={sid}"
        )]
    );
    assert_eq!(
        refreshes,
        ["0; url=https://app.example.test/goodbye?state=%62%79%65"]
    );
    let policy = read_header(&out, "content-security-policy").unwrap_or_default();
    assert!(
        policy.contains(" frame-src https://app.example.test;"),
        "{policy}"
    );
    let silent = http::send_request(
        node.data,
        "GET",
        &format!("{}&prompt=none", write_authorize_path()),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");
    assert_eq!(
        read_header(&silent, "location").and_then(|location| read_parameter(location, "error")),
        Some("login_required".to_owned()),
        "the session the frame told of is over"
    );
}

/// The same journey for a client an administrator made, handed back an
/// identity token alone: the answer leaves no code and no refresh token,
/// and its client is still loaded in a frame when the session ends.
#[test]
fn a_client_answered_with_an_identity_token_alone_is_loaded_in_a_frame_too() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    let created = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &bearer,
        &json!({
            "client_id": "spa",
            "scopes": ["openid"],
            "redirect_uris": ["https://spa.example.test/callback"],
            "post_logout_redirect_uris": ["https://spa.example.test/goodbye"],
            "response_types": ["id_token"],
            "public": true,
            "frontchannel_logout_uri": "https://spa.example.test/signed-out",
        }),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(
        read_json(&created.body)["client"]["frontchannel_logout_uri"],
        "https://spa.example.test/signed-out"
    );
    let asking = "/realms/acme/oauth2/authorize?response_type=id_token&client_id=spa\
                  &redirect_uri=https%3A%2F%2Fspa.example.test%2Fcallback&scope=openid\
                  &state=xyz&nonce=n-1";

    let (answered, session) = sign_in_through(&node, PASSWORD, None, asking);

    assert_eq!(answered.status, 303, "{}", answered.body);
    let location = read_header(&answered, "location").expect("a location");
    let (_, fragment) = location.split_once('#').expect("an answer after the hash");
    let identity = fragment
        .split('&')
        .find_map(|pair| pair.strip_prefix("id_token="))
        .expect("an identity token");
    let (_, claims) = verify_with_published_keys(&node, identity);
    let sid = claims["sid"].as_str().expect("a session");
    let session = session.expect("a session");

    let out = http::send_request(
        node.data,
        "GET",
        &format!(
            "/realms/acme/oauth2/logout?id_token_hint={identity}\
             &post_logout_redirect_uri=https%3A%2F%2Fspa.example.test%2Fgoodbye"
        ),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");

    assert_eq!(out.status, 200, "{}", out.body);
    let (frames, refreshes) = read_sign_out_page(&out.body);
    assert_eq!(
        frames,
        [format!(
            "https://spa.example.test/signed-out?iss={ISSUER_IN_A_QUERY}&sid={sid}"
        )]
    );
    assert_eq!(refreshes, ["0; url=https://spa.example.test/goodbye"]);
    let silent = http::send_request(
        node.data,
        "GET",
        &format!("{}&prompt=none", write_authorize_path()),
        &[("Cookie", &session)],
        "",
    )
    .expect("an answer");
    assert_eq!(
        read_header(&silent, "location").and_then(|location| read_parameter(location, "error")),
        Some("login_required".to_owned())
    );
}

/// A journey through the real binary: a client that says to show nothing is
/// answered at once, with a code or with what it would need; a grant the
/// person allowed on the page to act while they are away outlives their
/// sign-out, under one session from its first token.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn prompt_none_is_answered_at_once_and_an_offline_grant_outlives_the_sign_out() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) = prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = ask_operator_token(&node, &operator);
    // A grant offline is given only to a client each person must allow.
    let partner = json!({
        "client_id": "partner",
        "scopes": ["openid", "offline_access"],
        "redirect_uris": ["https://app.example.test/callback"],
        "public": true,
        "consent": true,
    });
    let created = send_json(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &bearer,
        &partner,
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let origin = ("Origin", node::PUBLIC_ORIGIN);
    let error_of = |answer: &http::Answer| {
        read_header(answer, "location").and_then(|location| read_parameter(location, "error"))
    };

    // Nobody is signed in, and the client said to show nothing.
    let silent = format!("{}&prompt=none", write_authorize_path());
    let refused = http::get(node.data, &silent).expect("an answer");
    assert_eq!(refused.status, 303, "{}", refused.body);
    let location = read_header(&refused, "location").expect("a location");
    assert!(
        location
            .starts_with("https://app.example.test/callback?error=login_required&state=xyz&iss="),
        "{location}"
    );

    // The person allows on the page what is asked.
    let asking = write_authorize_path_asking("openid%20offline_access")
        .replace("client_id=portal", "client_id=partner");
    let begun = http::get(node.data, &asking).expect("an answer");
    let flow = read_cookie(&begun, "saffui_flow_").expect("a flow cookie");
    let login = read_header(&begun, "location").expect("a location");
    let request = read_parameter(login, "request").expect("a request");
    let form = format!(
        "request={request}&username=ada&password={}",
        PASSWORD.replace(' ', "+")
    );
    let signed_in = http::send_request(
        node.data,
        "POST",
        "/realms/acme/login",
        &[FORM, ("Cookie", &flow), origin],
        &form,
    )
    .expect("an answer");
    assert_eq!(
        read_header(&signed_in, "location"),
        Some(format!("/realms/acme/consent?request={request}").as_str()),
        "{}",
        signed_in.head
    );
    let session = read_cookie(&signed_in, "saffui_session_acme=").expect("a session");
    let both = format!("{flow}; {session}");
    let page = http::send_request(
        node.data,
        "GET",
        &format!("/realms/acme/consent?request={request}"),
        &[("Cookie", &both)],
        "",
    )
    .expect("an answer");
    assert_eq!(page.status, 200, "{}", page.body);
    let allowed = http::send_request(
        node.data,
        "POST",
        "/realms/acme/consent",
        &[FORM, ("Cookie", &both), origin],
        &format!(
            "request={request}&decision=allow&shown={}",
            read_shown(&page.body)
        ),
    )
    .expect("an answer");
    assert_eq!(allowed.status, 303, "{}", allowed.body);
    let code = read_header(&allowed, "location")
        .and_then(|location| read_parameter(location, "code"))
        .expect("a code");
    let granted = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!(
            "grant_type=authorization_code&client_id=partner&code={code}\
             &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
        ),
    )
    .expect("an answer");
    assert_eq!(granted.status, 200, "{}", granted.body);
    let granted = read_json(&granted.body);
    assert_eq!(granted["scope"], "openid offline_access");
    let identity = granted["id_token"].as_str().expect("an identity token");
    let (_, first) = verify_with_published_keys(&node, identity);
    assert_eq!(first["acr"], "1", "what the sign-in reached");
    let offline = granted["refresh_token"].as_str().expect("a refresh token");

    // Signed in, the person is shown nothing, unless the sign-in is too
    // old or a level named essential is out of their reach.
    let with_cookie = |path: &str| {
        http::send_request(node.data, "GET", path, &[("Cookie", &session)], "").expect("an answer")
    };
    let essential = |level: &str| {
        format!(
            "{silent}&claims=%7B%22id_token%22%3A%7B%22acr%22%3A%7B%22essential%22%3Atrue\
             %2C%22values%22%3A%5B%22{level}%22%5D%7D%7D%7D"
        )
    };
    for (path, error) in [
        (silent.clone(), None),
        (format!("{silent}&max_age=0"), Some("login_required")),
        (format!("{silent}&acr_values=2"), None),
        (essential("1"), None),
        (essential("2"), Some("login_required")),
    ] {
        let answered = with_cookie(&path);
        assert_eq!(answered.status, 303, "{}", answered.body);
        assert_eq!(error_of(&answered).as_deref(), error, "{path}");
        assert_eq!(
            read_header(&answered, "location").and_then(|location| read_parameter(location, "iss")),
            Some(ISSUER_IN_A_QUERY.to_owned()),
            "{path}"
        );
    }

    // The hint names the offline session, not this browser: the person is
    // asked, and confirms. The browser session ends; the grant stands.
    let asked = with_cookie(&format!(
        "/realms/acme/oauth2/logout?id_token_hint={identity}"
    ));
    assert_eq!(asked.status, 200, "{}", asked.body);
    assert!(
        asked.body.contains("Do you want to sign out?"),
        "{}",
        asked.body
    );
    let signed_out = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/logout/confirm",
        &[FORM, ("Cookie", &session), origin],
        "",
    )
    .expect("an answer");
    assert_eq!(signed_out.status, 200, "{}", signed_out.body);
    assert_eq!(
        error_of(&with_cookie(&silent)).as_deref(),
        Some("login_required"),
        "the browser session ended"
    );
    let refreshed = http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[FORM],
        &format!("grant_type=refresh_token&client_id=partner&refresh_token={offline}"),
    )
    .expect("an answer");
    assert_eq!(refreshed.status, 200, "{}", refreshed.body);
    let refreshed = read_json(&refreshed.body);
    assert_eq!(refreshed["scope"], "openid offline_access");
    let (_, after) = verify_with_published_keys(
        &node,
        refreshed["id_token"].as_str().expect("an identity token"),
    );
    assert_eq!(
        after["sid"], first["sid"],
        "one session for the whole grant"
    );
}

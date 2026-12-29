//! Journeys through the real binary: clients prove themselves with
//! assertions signed by their secret or by their key, once each, their keys
//! are read at registration as a verification reads them, or at the address
//! an administrator registered, and an administrator turns a secret over.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use crypto::jose::jwk::KeyPair as _;
use crypto::jose::jwk::alg::ed::{EdCurve, EdKeyPair};
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::ports::crypto::{Digester, GeneratedSigningKey, SignatureAlgorithm, Signer};
use saffui_core::secret::Secret;
use serde_json::{Value, json};

use crate::support::http::read_header;
use crate::support::jws::write_input;
use crate::support::mail::PrivateFile;
use crate::support::receiver::{
    TakenRequest, answer_document, answer_status, certify_loopback, start_receiver,
};
use crate::support::{self, database, http, node, read_json};

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
pub(super) const JSON: (&str, &str) = ("Content-Type", "application/json");
const TOKEN: &str = "/realms/acme/oauth2/token";
const CLIENTS: &str = "/admin/v1/realms/acme/clients";
const ASSERTION_TYPE: &str = "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer";
pub(super) const ISSUER: &str = "http://localhost:8080/realms/acme";

/// Creates the realm `acme` with an administrator `operator`, and returns its secret.
pub(super) fn bootstrap_with_administrator(database: &TestDatabase) -> String {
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
    String::from_utf8(created.stdout)
        .expect("text")
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is printed once")
        .to_owned()
}

pub(super) fn ask_in_basic(node: &node::Node, client_id: &str, secret: &str) -> http::Answer {
    let basic = format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")));
    http::send_request(
        node.data,
        "POST",
        TOKEN,
        &[("Authorization", &basic), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer")
}

/// The bearer of a token of the administrator.
pub(super) fn start_administering(node: &node::Node, secret: &str) -> String {
    let granted = ask_in_basic(node, "operator", secret);
    assert_eq!(granted.status, 200, "{}", granted.body);
    format!(
        "Bearer {}",
        read_json(&granted.body)["access_token"]
            .as_str()
            .expect("a token")
    )
}

pub(super) fn call(node: &node::Node, bearer: &str, path: &str, body: &str) -> http::Answer {
    http::send_request(
        node.data,
        "POST",
        path,
        &[JSON, ("Authorization", bearer)],
        body,
    )
    .expect("an answer")
}

pub(super) fn write_claims(client_id: &str, jti: &str, audience: &str) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": jti,
        "exp": now + 60,
        "iat": now,
    })
}

fn sign_with_secret(secret: &str, claims: &Value) -> String {
    let input = write_input(&json!({ "alg": "HS256" }), claims);
    let mac = ProviderDigester::new(open_provider().expect("a provider"))
        .hmac_sha256(&Secret::new(secret.as_bytes().to_vec()), input.as_bytes())
        .expect("a mac");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(mac))
}

pub(super) fn sign_with_key(
    signer: &JoseSigner,
    key: &GeneratedSigningKey,
    claims: &Value,
) -> String {
    let header = json!({ "alg": key.algorithm.name(), "kid": key.key_id });
    let input = write_input(&header, claims);
    let signature = signer
        .sign(key.algorithm, &key.private_key, input.as_bytes())
        .expect("a signature");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

pub(super) fn present(node: &node::Node, assertion: &str) -> http::Answer {
    let form = format!(
        "grant_type=client_credentials&client_assertion_type={ASSERTION_TYPE}\
         &client_assertion={assertion}"
    );
    http::send_request(node.data, "POST", TOKEN, &[FORM], &form).expect("an answer")
}

pub(super) fn make_key(signer: &JoseSigner, algorithm: SignatureAlgorithm) -> GeneratedSigningKey {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(signer.generate_key(algorithm, Box::new(())))
        .expect("a key")
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn clients_prove_themselves_with_assertions_signed_by_their_secret_or_their_key_once() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let bearer = start_administering(&node, &secret);
    let discovery = read_json(
        &http::get(node.data, "/realms/acme/.well-known/openid-configuration")
            .expect("an answer")
            .body,
    );
    assert_eq!(
        discovery["token_endpoint_auth_signing_alg_values_supported"][0],
        "HS256"
    );

    // By a secret the realm keeps sealed, to check the signature with.
    let created = call(
        &node,
        &bearer,
        CLIENTS,
        &json!({
            "client_id": "signer",
            "scopes": ["reports:read"],
            "token_endpoint_auth_method": "client_secret_jwt",
        })
        .to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let created = read_json(&created.body);
    assert_eq!(
        created["client"]["token_endpoint_auth_method"],
        "client_secret_jwt"
    );
    let signer_secret = created["client_secret"]
        .as_str()
        .expect("a secret, shown once");
    let assertion = sign_with_secret(signer_secret, &write_claims("signer", "s-1", ISSUER));
    let answered = present(&node, &assertion);
    assert_eq!(answered.status, 200, "{}", answered.body);
    assert_eq!(read_json(&answered.body)["scope"], "reports:read");
    let replayed = present(&node, &assertion);
    assert_eq!(replayed.status, 401, "an assertion serves once");
    assert_eq!(read_json(&replayed.body)["error"], "invalid_client");
    let to_the_endpoint = sign_with_secret(
        signer_secret,
        &write_claims("signer", "s-2", &format!("{ISSUER}/oauth2/token")),
    );
    assert_eq!(
        present(&node, &to_the_endpoint).status,
        401,
        "addressed to the token endpoint, not to the realm"
    );

    // By a key it registered: the realm keeps only its public half.
    let signer = JoseSigner::new(open_provider().expect("a provider"));
    let key = make_key(&signer, SignatureAlgorithm::Es256);
    let created = call(
        &node,
        &bearer,
        CLIENTS,
        &json!({
            "client_id": "keyed",
            "scopes": ["reports:read"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": { "keys": [key.public_jwk] },
        })
        .to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    assert!(
        read_json(&created.body).get("client_secret").is_none(),
        "{}",
        created.body
    );
    let answered = present(
        &node,
        &sign_with_key(&signer, &key, &write_claims("keyed", "k-1", ISSUER)),
    );
    assert_eq!(answered.status, 200, "{}", answered.body);

    // An RSA key that names no algorithm is given one: only an assertion
    // of it is verified by it.
    let rsa = make_key(&signer, SignatureAlgorithm::Rs256);
    let mut unnamed = rsa.public_jwk.clone();
    unnamed
        .as_object_mut()
        .expect("an object")
        .remove("alg")
        .expect("a named algorithm");
    let created = call(
        &node,
        &bearer,
        CLIENTS,
        &json!({
            "client_id": "unnamed",
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": { "keys": [unnamed] },
        })
        .to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let answered = present(
        &node,
        &sign_with_key(&signer, &rsa, &write_claims("unnamed", "r-1", ISSUER)),
    );
    assert_eq!(answered.status, 200, "{}", answered.body);

    // A key a verification would refuse is refused before it is kept.
    let mut modulus = vec![0_u8; 256];
    modulus[0] = 0x80;
    modulus[255] = 1;
    let costly = json!({
        "kty": "RSA",
        "n": URL_SAFE_NO_PAD.encode(&modulus),
        "e": "Aw",
        "alg": "RS256",
    });
    let mut on_ed448 = Value::Object(
        EdKeyPair::generate(EdCurve::Ed448)
            .expect("a pair")
            .to_jwk_public_key()
            .into(),
    );
    on_ed448["alg"] = json!("EdDSA");
    for (wanted, why) in [
        (
            json!({ "jwks": { "keys": [costly] } }),
            "an RSA key of the exponent 3",
        ),
        (
            json!({ "jwks": { "keys": [on_ed448] } }),
            "a key of EdDSA on Ed448",
        ),
        (
            json!({ "jwks_uri": "https://keys.example.org/jwks" }),
            "an address of keys that names no algorithm",
        ),
    ] {
        let mut wanted = wanted;
        wanted["client_id"] = json!("careless");
        wanted["token_endpoint_auth_method"] = json!("private_key_jwt");
        let refused = call(&node, &bearer, CLIENTS, &wanted.to_string());
        assert_eq!(refused.status, 400, "{why}: {}", refused.body);
        assert_eq!(
            read_json(&refused.body)["code"],
            "client.jwks_invalid",
            "{why}"
        );
    }

    // A secret turned over is shown once, kept by no cache, and the one it
    // replaces proves nothing from then on.
    let created = call(
        &node,
        &bearer,
        CLIENTS,
        &json!({ "client_id": "billing", "scopes": ["invoices:read"] }).to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let old = read_json(&created.body)["client_secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let rotated = call(&node, &bearer, &format!("{CLIENTS}/billing/secret"), "");
    assert_eq!(rotated.status, 200, "{}", rotated.body);
    let head = rotated.head.to_lowercase();
    assert!(
        head.contains("cache-control: no-store") && head.contains("pragma: no-cache"),
        "{}",
        rotated.head
    );
    let new = read_json(&rotated.body)["client_secret"]
        .as_str()
        .expect("the new secret, shown once")
        .to_owned();
    assert_eq!(ask_in_basic(&node, "billing", &new).status, 200);
    assert_eq!(
        ask_in_basic(&node, "billing", &old).status,
        401,
        "the old secret proves nothing"
    );
}

/// A client of the loopback that publishes documents by path, each with its
/// type, behind an authority the node trusts, and tells each path asked.
pub(super) struct Publisher {
    address: SocketAddr,
    requests: mpsc::Receiver<TakenRequest>,
    pub(super) roots: PrivateFile,
}

impl Publisher {
    pub(super) fn start(published: HashMap<&'static str, (&'static str, String)>) -> Self {
        let (server, authority) = certify_loopback();
        let (address, requests) = start_receiver(server, move |request, stream| {
            let path = request.line.split(' ').nth(1).unwrap_or_default();
            match published.get(path) {
                Some((media_type, body)) => answer_document(stream, media_type, body),
                None => answer_status(stream, 404),
            }
        });
        let roots = PrivateFile::write(&authority.write_pem());
        Self {
            address,
            requests,
            roots,
        }
    }

    pub(super) fn write_url(&self, path: &str) -> String {
        format!("https://{}{path}", self.address)
    }

    /// The lines of the requests it was sent, in their order: each is kept
    /// before it is answered, so before the node answers its own caller.
    pub(super) fn take_asked(&self) -> Vec<String> {
        self.requests
            .try_iter()
            .map(|request| request.line)
            .collect()
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn a_client_is_read_at_the_addresses_an_administrator_registered_once_for_many_uses() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let signer = JoseSigner::new(open_provider().expect("a provider"));
    let key = make_key(&signer, SignatureAlgorithm::Es256);
    let mut claims = write_claims("referenced", "unused", ISSUER);
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    for (name, value) in [
        ("client_id", "referenced"),
        ("response_type", "code"),
        ("redirect_uri", "https://app.example.test/callback"),
        ("scope", "openid"),
        ("nonce", "signed-nonce"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ] {
        claims[name] = json!(value);
    }
    for name in ["sub", "jti"] {
        claims.as_object_mut().expect("claims").remove(name);
    }
    let keys = json!({ "keys": [key.public_jwk] }).to_string();
    let request = sign_with_key(&signer, &key, &claims);
    let publisher = Publisher::start(HashMap::from([
        ("/jwks", ("application/json", keys)),
        ("/requests/one", ("application/jwt", request)),
    ]));
    // A node that relays nothing reads all the same.
    let mut command = support::saffui_command();
    command
        .env("SAFFUI_EGRESS_PERMIT", "127.0.0.1/32")
        .env("SAFFUI_TRUST_ROOTS", publisher.roots.refer());
    let node = node::Node::start(command, &database);
    let bearer = start_administering(&node, &secret);

    // Keys read at their address once, and for every assertion after.
    let jwks_uri = publisher.write_url("/jwks");
    let created = call(
        &node,
        &bearer,
        CLIENTS,
        &json!({
            "client_id": "published",
            "scopes": ["reports:read"],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_signing_alg": "ES256",
            "jwks_uri": jwks_uri,
        })
        .to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(read_json(&created.body)["client"]["jwks_uri"], jwks_uri);
    for jti in ["p-1", "p-2"] {
        let assertion = sign_with_key(&signer, &key, &write_claims("published", jti, ISSUER));
        let answered = present(&node, &assertion);
        assert_eq!(answered.status, 200, "{jti}: {}", answered.body);
    }
    assert_eq!(publisher.take_asked(), ["GET /jwks HTTP/1.1"], "read once");

    // A request read at an address the client registered, its keys too.
    let request_uri = publisher.write_url("/requests/one");
    let created = call(
        &node,
        &bearer,
        CLIENTS,
        &json!({
            "client_id": "referenced",
            "scopes": ["openid"],
            "redirect_uris": ["https://app.example.test/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_signing_alg": "ES256",
            "jwks_uri": jwks_uri,
            "request_object_signing_alg": "ES256",
            "request_uris": [request_uri],
        })
        .to_string(),
    );
    assert_eq!(created.status, 201, "{}", created.body);
    assert_eq!(
        read_json(&created.body)["client"]["request_uris"],
        json!([request_uri])
    );
    let escape = |text: &str| text.replace(':', "%3A").replace('/', "%2F");
    let asking = format!(
        "/realms/acme/oauth2/authorize?client_id=referenced&request_uri={}",
        escape(&request_uri)
    );
    let answered = http::get(node.data, &asking).expect("an answer");
    assert_eq!(answered.status, 303, "{}", answered.body);
    let location = read_header(&answered, "location").expect("a location");
    assert!(
        location.contains("/login"),
        "a sign-in is asked: {location}"
    );
    let asked = ["GET /requests/one HTTP/1.1", "GET /jwks HTTP/1.1"];
    assert_eq!(publisher.take_asked(), asked);

    // An address the client did not register is never read.
    let unregistered = format!(
        "/realms/acme/oauth2/authorize?client_id=referenced&request_uri={}\
         &redirect_uri={}&state=query-state",
        escape(&publisher.write_url("/requests/two")),
        escape("https://app.example.test/callback")
    );
    let answered = http::get(node.data, &unregistered).expect("an answer");
    assert_eq!(answered.status, 303, "{}", answered.body);
    let location = read_header(&answered, "location").expect("a location");
    assert!(
        location.starts_with("https://app.example.test/callback?error=invalid_request_uri"),
        "{location}"
    );
    assert_eq!(publisher.take_asked(), Vec::<String>::new());
}

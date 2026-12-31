use std::slice::from_ref;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use time::Duration;

use super::outbox::Passage;
use crate::app::App;
use crate::clients::disable::disable_client_as_operator;
use crate::clients::enable::{EnableRefusal, enable_client};
use crate::clients::{Client, ClientAuthMethod, KeptProof};
use crate::error::{ErrorCode, Failure};
use crate::ids::mint_id;
use crate::ports::storage::StorageError;
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::{create_realm, create_service_client};

const CLOSING: Duration = Duration::minutes(15);

/// Checks that a client comes back with keys none of which ever proved it,
/// however one is written or named.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
pub async fn check_reopenings_contract(app: &App, passage: &dyn Passage) {
    let scope = create_realm(app, "acme").await;
    create_service_client(app, scope, "reports", &["reports:read"]).await;
    check_that_no_key_comes_back(app, scope, passage).await;
    check_that_a_number_beside_a_key_is_not_its_own(app, scope, passage).await;
    check_that_a_hundred_keys_are_kept(app, scope, passage).await;
}

fn make_key(kty: &str, number: &[u8]) -> Value {
    let member = if kty == "RSA" { "n" } else { "x" };
    let number = URL_SAFE_NO_PAD.encode(number);
    let mut key = json!({ "kty": kty, "alg": "ES256", "x": "AQ", "e": "AQAB", "kid": number });
    key[member] = json!(number);
    key
}

/// `key`, one of its members written otherwise.
fn rewrite(key: &Value, member: &str, value: &str) -> Value {
    let mut key = key.clone();
    key[member] = json!(value);
    key
}

fn prove_by(keys: &[Value]) -> KeptProof {
    KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks: Some(json!({ "keys": keys })),
    }
}

/// Writes a client proved by `keys`, as `reports` is otherwise.
async fn write_keyed(app: &App, scope: RealmScope, client_id: &str, keys: &[Value]) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let reports = work.read_client("reports").await.expect("a read");
    let client = Client {
        id: mint_id(app).expect("an identifier"),
        client_id: client_id.to_owned(),
        auth_method: ClientAuthMethod::PrivateKeyJwt,
        ..reports.expect("the client made first")
    };
    let written = work.insert_client(&client, &prove_by(keys)).await;
    written.expect("a client with keys");
    work.commit().await.expect("a commit");
}

async fn turn_off(app: &App, passage: &dyn Passage, client_id: &str) {
    let left = disable_client_as_operator(app, "acme", client_id).await;
    left.expect("the client, turned off");
    passage.let_pass(CLOSING).await;
}

async fn give(app: &App, client_id: &str, keys: &[Value]) -> Result<(), EnableRefusal> {
    let jwks = json!({ "keys": keys });
    let enabled = enable_client(app, "acme", client_id, Some(&jwks)).await;
    enabled.map(|_| ())
}

async fn check_that_no_key_comes_back(app: &App, scope: RealmScope, passage: &dyn Passage) {
    let [first, second, third] = [1, 2, 3].map(|number| make_key("EC", &[number; 32]));
    let padded = |number: u8| make_key("EC", &[&[0, 0][..], &[number; 32]].concat());
    write_keyed(app, scope, "keyed", from_ref(&first)).await;
    turn_off(app, passage, "keyed").await;
    let held = prove_by(from_ref(&first));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.enable_client("nobody", &held).await, Ok(false));
    let written = work.enable_client("keyed", &held).await;
    assert_eq!(written, Err(StorageError::Failed), "the proof it had");
    drop(work);
    assert_eq!(give(app, "keyed", from_ref(&second)).await, Ok(()));
    turn_off(app, passage, "keyed").await;
    for (known, why) in [
        (second.clone(), "the one it had last"),
        (rewrite(&second, "kid", "another"), "under another name"),
        (rewrite(&second, "y", "Ag"), "with the other point"),
        (padded(2), "a zero in front"),
        (first.clone(), "the one before"),
        (padded(1), "the one before, a zero in front"),
    ] {
        let keys = [third.clone(), known];
        let given = give(app, "keyed", &keys).await;
        assert_eq!(given, Err(EnableRefusal::KeyReused), "{why}");
    }
    assert_eq!(give(app, "keyed", &[third]).await, Ok(()));
}

/// `n` makes an RSA key and `x` another: the member of the other type may
/// stand beside, as any may, and tells nothing of the key.
async fn check_that_a_number_beside_a_key_is_not_its_own(
    app: &App,
    scope: RealmScope,
    passage: &dyn Passage,
) {
    for (kty, beside) in [("EC", "n"), ("RSA", "x")] {
        let key = make_key(kty, &[4; 32]);
        let written = [rewrite(&key, beside, "c3RyYXk")];
        write_keyed(app, scope, kty, &written).await;
        turn_off(app, passage, kty).await;
        let known = rewrite(&key, "e", "Aw");
        let given = give(app, kty, from_ref(&known)).await;
        assert_eq!(given, Err(EnableRefusal::KeyReused), "{kty}, held");
        let next = rewrite(&make_key(kty, &[5; 32]), beside, "c3RyYXk");
        assert_eq!(give(app, kty, &[next]).await, Ok(()), "{kty}, another");
        turn_off(app, passage, kty).await;
        let given = give(app, kty, &[known]).await;
        assert_eq!(given, Err(EnableRefusal::KeyReused), "{kty}, replaced");
    }
    let renamed = rewrite(&make_key("RSA", &[4; 32]), "kty", "rsa");
    let unread = EnableRefusal::Failed(Failure::new(ErrorCode::ClientJwksInvalid));
    let given = give(app, "RSA", &[renamed]).await;
    assert_eq!(given, Err(unread), "a type no key has");
}

async fn check_that_a_hundred_keys_are_kept(app: &App, scope: RealmScope, passage: &dyn Passage) {
    let ten = |round: u8| -> Vec<Value> {
        let keys = 0..10;
        keys.map(|key| make_key("EC", &[round, key, 1])).collect()
    };
    write_keyed(app, scope, "worn", &ten(1)).await;
    for round in 2..=11 {
        turn_off(app, passage, "worn").await;
        let mut given = ten(round);
        given.truncate(if round == 11 { 1 } else { 10 });
        assert_eq!(give(app, "worn", &given).await, Ok(()), "{round}");
    }
    let left = disable_client_as_operator(app, "acme", "worn").await;
    left.expect("the client, turned off");
    let given = give(app, "worn", &ten(12)).await;
    assert_eq!(given, Err(EnableRefusal::TooManyKeys), "before any wait");
}

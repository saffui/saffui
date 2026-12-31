//! What turns a client on again: the operator alone, a quarter of an hour
//! after it was turned off, with a proof it never had if it proves itself.

use std::time::Duration;

use serde_json::{Value, json};

use super::assertion::{compute_key_thumbprint, decode_number, holds_key_in, list_key_numbers};
use super::disable::COMMAND_PATIENCE;
use super::manage::take_client;
use super::register::{ClientChecker, keep_client_keys, keep_client_secret, make_client_secret};
use super::{Client, ClientAuthMethod, KeptProof};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::roles::describe_operator;
use crate::error::{ErrorCode, Failure};
use crate::oidc::registration::revoke_client_grants;
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::secret::Secret;
use crate::tenancy::resolve::resolve_realm;

/// How long a client stays off at least, as the database holds it too: what
/// it had begun when it was turned off has expired by then.
pub const LEAST_CLOSING: Duration = Duration::from_mins(15);

/// The most numbers of replaced keys a client keeps, as the table bounds them.
const MOST_REPLACED_KEYS: usize = 100;

/// What a client that was turned on again proves itself with.
#[derive(Debug)]
pub enum NewProof {
    /// A secret: the one time it is shown.
    Secret(Secret),
    /// Keys, each by its RFC 7638 thumbprint.
    Keys(Vec<String>),
    /// Nothing: it is public, and came back as it was.
    Nothing,
}

/// Why a client was not turned on again.
#[derive(Debug, PartialEq, Eq)]
pub enum EnableRefusal {
    StillOn,
    /// Its registration ended for good.
    RegisteredItself,
    /// Its keys are read at an address, which could serve an old one.
    PublishesKeys,
    /// It signs with a key, and was given none.
    KeysMissing,
    /// It signs with no key, and was given some.
    KeysUnused,
    /// It would have replaced more keys than are kept.
    TooManyKeys,
    TooSoon,
    /// A key it is given is one it had, whatever it is named.
    KeyReused,
    Failed(Failure),
}

impl From<Failure> for EnableRefusal {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

impl From<StorageError> for EnableRefusal {
    fn from(error: StorageError) -> Self {
        Self::Failed(error.into())
    }
}

/// Turns a client of the realm of that name on again, as the operator asks,
/// proved by a new secret or by the keys of `jwks`. Its refresh tokens are
/// revoked, and the offline sessions they lived in end.
///
/// # Errors
///
/// Returns why the client stays off: among the failures, a realm or a client
/// that is not there, and a set no client could register.
pub async fn enable_client(
    app: &App,
    realm: &str,
    client_id: &str,
    jwks: Option<&Value>,
) -> Result<NewProof, EnableRefusal> {
    let (_name, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin(scope).await?;
    let client = take_client(work.as_mut(), client_id, COMMAND_PATIENCE).await?;
    let served = judge_closed_client(work.as_mut(), &client, jwks).await?;
    let (kept, proof) = make_proof(app, work.as_mut(), &client, jwks, &served).await?;
    let mut told = revoke_client_grants(app, work.as_mut(), client_id).await?;
    if !work.enable_client(client_id, &kept).await? {
        return Err(Failure::new(ErrorCode::ClientNotFound).into());
    }
    let (name, keys) = match &proof {
        NewProof::Secret(_) => ("secret", &[][..]),
        NewProof::Keys(keys) => ("keys", &keys[..]),
        NewProof::Nothing => ("none", &[][..]),
    };
    told["actor"] = describe_operator();
    told["client_id"] = json!(client_id);
    told["proof"] = json!(name);
    told["keys"] = json!(keys);
    record_event(app, work.as_mut(), EventKind::ClientEnabled, told).await?;
    work.commit().await?;
    Ok(proof)
}

/// Judges whether a client whose row is taken may come back with `jwks`, what
/// no wait mends first. Returns the number of each key it ever had.
async fn judge_closed_client(
    work: &mut dyn UnitOfWork,
    client: &Client,
    jwks: Option<&Value>,
) -> Result<Vec<Vec<u8>>, EnableRefusal> {
    if client.enabled {
        return Err(EnableRefusal::StillOn);
    }
    if client.self_registered {
        return Err(EnableRefusal::RegisteredItself);
    }
    if client.jwks_uri.is_some() {
        return Err(EnableRefusal::PublishesKeys);
    }
    let signs_with_key = client.auth_method == ClientAuthMethod::PrivateKeyJwt;
    if signs_with_key && jwks.is_none() {
        return Err(EnableRefusal::KeysMissing);
    }
    if !signs_with_key && jwks.is_some() {
        return Err(EnableRefusal::KeysUnused);
    }
    let closing = work
        .read_client_closing(&client.client_id, LEAST_CLOSING)
        .await?
        .ok_or_else(|| Failure::new(ErrorCode::ClientNotFound))?;
    let replaced = closing.replaced_keys.iter().map(|kept| decode_number(kept));
    let held = closing.jwks.iter().flat_map(list_key_numbers);
    let served: Vec<Vec<u8>> = replaced.chain(held).collect();
    if served.len() > MOST_REPLACED_KEYS {
        return Err(EnableRefusal::TooManyKeys);
    }
    if !closing.is_over {
        return Err(EnableRefusal::TooSoon);
    }
    Ok(served)
}

/// Makes what proves a client from now on, by its method: what the realm
/// keeps of it, and what the operator is told. `served` are the keys it had.
async fn make_proof(
    app: &App,
    work: &mut dyn UnitOfWork,
    client: &Client,
    jwks: Option<&Value>,
    served: &[Vec<u8>],
) -> Result<(KeptProof, NewProof), EnableRefusal> {
    let method = client.auth_method;
    if method.keeps_secret() {
        let secret = make_client_secret(app)?;
        let kept = keep_client_secret(app, work, client.id, method, &secret).await?;
        return Ok((kept, NewProof::Secret(secret)));
    }
    let checker = ClientChecker::Administrator(work.scope().tenant());
    let jwks = keep_client_keys(app, checker, method, jwks, client.auth_signing_alg).await?;
    let proof = match &jwks {
        Some(jwks) => NewProof::Keys(name_new_keys(app, client, jwks, served)?),
        None => NewProof::Nothing,
    };
    let kept = KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks,
    };
    Ok((kept, proof))
}

/// Refuses keys one of which is in `served`, or none of which verifies the
/// requests the client signs, and names each by its thumbprint.
fn name_new_keys(
    app: &App,
    client: &Client,
    jwks: &Value,
    served: &[Vec<u8>],
) -> Result<Vec<String>, EnableRefusal> {
    let invalid = || Failure::new(ErrorCode::ClientJwksInvalid);
    if list_key_numbers(jwks).any(|number| served.contains(&number)) {
        return Err(EnableRefusal::KeyReused);
    }
    let requests_in = client.request_object_signing_alg;
    if requests_in.is_some_and(|algorithm| !holds_key_in(jwks, algorithm)) {
        return Err(invalid().into());
    }
    let keys = jwks["keys"].as_array().into_iter().flatten();
    let named = keys.map(|key| compute_key_thumbprint(app.digester.as_ref(), key));
    Ok(named.collect::<Option<_>>().ok_or_else(invalid)?)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Value, json};

    use super::{EnableRefusal, LEAST_CLOSING, NewProof, enable_client};
    use crate::clients::authenticate::PresentedSecret;
    use crate::clients::authenticate::tests::{
        ask_as_service, claims, make_key, present, register, sign_with_key, sign_with_secret,
    };
    use crate::clients::disable::disable_client_as_operator;
    use crate::clients::{AssertionAlgorithm, Client, ClientAuthMethod};
    use crate::error::{ErrorCode, Failure};
    use crate::oidc::errors::OAuthError;
    use crate::oidc::scenario::{ISSUER, Scenario};
    use crate::ports::crypto::{GeneratedSigningKey, SignatureAlgorithm};
    use crate::secret::Secret;
    use crate::testkit::drive::complete;

    fn give(
        scenario: &Scenario,
        client_id: &str,
        jwks: Option<&Value>,
    ) -> Result<NewProof, EnableRefusal> {
        complete(enable_client(&scenario.app, "acme", client_id, jwks))
    }

    fn turn_off(scenario: &Scenario, client_id: &str) {
        let left = disable_client_as_operator(&scenario.app, "acme", client_id);
        complete(left).expect("the client, turned off");
    }

    fn list_public(keys: &[&GeneratedSigningKey]) -> Value {
        let keys: Vec<&Value> = keys.iter().map(|key| &key.public_jwk).collect();
        json!({ "keys": keys })
    }

    /// What the chain says of the one client that was turned on.
    fn read_told(scenario: &Scenario) -> Value {
        let realm = scenario.scope.realm();
        let mut chain = scenario.storage.read_audit_envelopes(realm).into_iter();
        let told = chain.find(|event| event["kind"] == "client.enabled");
        told.expect("its event")["payload"].clone()
    }

    #[test]
    fn a_client_comes_back_proved_by_a_new_secret_and_no_longer_by_the_one_it_had() {
        for method in [
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::ClientSecretPost,
            ClientAuthMethod::ClientSecretJwt,
        ] {
            let scenario = Scenario::start();
            let shown = register(&scenario, "reports", method, None, &[]).expect("a client");
            let prove = |secret: &Secret, jti: &str| {
                let copy = Secret::new(secret.expose().to_vec());
                let presented = match method {
                    ClientAuthMethod::ClientSecretBasic => PresentedSecret::Basic(copy),
                    ClientAuthMethod::ClientSecretPost => PresentedSecret::Posted(copy),
                    _ => {
                        let claims = claims(&scenario, "reports", jti, &json!(ISSUER), 60);
                        return present(&scenario, &sign_with_secret(&scenario, secret, &claims));
                    }
                };
                ask_as_service(&scenario, Some("reports"), Some(presented), None, None)
            };
            let old = shown.expect("a secret");
            assert!(prove(&old, "before").is_ok());
            turn_off(&scenario, "reports");
            scenario.clock.advance(LEAST_CLOSING);

            let proof = give(&scenario, "reports", None);

            let Ok(NewProof::Secret(new)) = proof else {
                panic!("a new secret: {proof:?}");
            };
            assert_eq!(prove(&old, "old"), Err(OAuthError::InvalidClient));
            assert!(prove(&new, "new").is_ok(), "{method:?}");
            let told = read_told(&scenario);
            assert_eq!(told["proof"], "secret");
            let new = String::from_utf8_lossy(new.expose());
            assert!(!told.to_string().contains(&*new));
        }
    }

    #[test]
    fn a_client_that_signs_with_a_key_comes_back_with_its_new_ones_alone() {
        let scenario = Scenario::start();
        let [old, new, spare] = [(); 3].map(|()| make_key(&scenario, SignatureAlgorithm::Es256));
        let method = ClientAuthMethod::PrivateKeyJwt;
        register(&scenario, "keyed", method, None, &[&old]).expect("a client");
        let prove = |key, jti| {
            let claims = claims(&scenario, "keyed", jti, &json!(ISSUER), 60);
            present(&scenario, &sign_with_key(&scenario, key, &claims))
        };
        turn_off(&scenario, "keyed");
        scenario.clock.advance(LEAST_CLOSING);

        let proof = give(&scenario, "keyed", Some(&list_public(&[&new, &spare])));

        let Ok(NewProof::Keys(named)) = proof else {
            panic!("its keys: {proof:?}");
        };
        assert_eq!(prove(&old, "old"), Err(OAuthError::InvalidClient));
        assert!(prove(&new, "new").is_ok());
        let told = read_told(&scenario);
        assert_eq!((&told["proof"], named.len()), (&json!("keys"), 2));
        assert_eq!(told["keys"], json!(named));
    }

    #[test]
    fn what_a_client_held_for_people_ends_as_it_comes_back() {
        let scenario = Scenario::start();
        scenario.register_asking("asking");
        let scope = "openid offline_access";
        let tokens = scenario.sign_in_and_consent("asking", scope).tokens;
        let refresh_token = tokens.refresh_token.expect("a refresh token");
        turn_off(&scenario, "asking");
        scenario.clock.advance(LEAST_CLOSING);

        let proof = give(&scenario, "asking", None);

        assert!(matches!(proof, Ok(NewProof::Nothing)), "{proof:?}");
        let refreshed = scenario.refresh_as("asking", &refresh_token, None);
        assert_eq!(refreshed.map(|_| ()), Err(OAuthError::InvalidGrant));
        let told = read_told(&scenario);
        let [session, family] =
            ["offline_sessions", "refresh_families"].map(|ended| &told[ended][0]);
        assert!(session.is_string() && family.is_string(), "{told}");
        let expected = json!({
            "actor": { "operator": "command line" },
            "client_id": "asking",
            "proof": "none",
            "keys": [],
            "offline_sessions": [session],
            "offline_sessions_ended": 1,
            "refresh_families": [family],
            "refresh_families_revoked": 1,
            "refresh_tokens_revoked": 1,
        });
        assert_eq!(told, expected);
    }

    #[test]
    fn a_client_stays_off_for_each_reason_and_nothing_is_written() {
        let scenario = Scenario::start();
        let [old, new] = [(); 2].map(|()| make_key(&scenario, SignatureAlgorithm::Es256));
        let still_on = give(&scenario, "billing", None).map(|_| ());
        assert_eq!(still_on, Err(EnableRefusal::StillOn));
        turn_off(&scenario, "billing");
        turn_off(&scenario, "webapp");
        let method = ClientAuthMethod::PrivateKeyJwt;
        let signing = AssertionAlgorithm::parse("ES256");
        for client_id in ["keyed", "asking", "published", "registered"] {
            register(&scenario, client_id, method, signing, &[&old]).expect("a client");
            turn_off(&scenario, client_id);
        }
        let rewrite = |client_id, rewrite: fn(&mut Client)| {
            scenario.storage.rewrite_client(client_id, rewrite);
        };
        rewrite("registered", |client| client.self_registered = true);
        rewrite("published", |client| {
            client.jwks_uri = Some("https://app.example.org/jwks".to_owned());
        });
        rewrite("asking", |client| {
            client.request_object_signing_alg = AssertionAlgorithm::parse("ES384");
        });
        let chain = scenario.read_event_kinds();
        let [old, new] = [old, new].map(|key| list_public(&[&key]));
        let refuse = |client_id, jwks: Option<&Value>, refused| {
            let given = give(&scenario, client_id, jwks).map(|_| ());
            assert_eq!(given, Err(refused), "{client_id} {jwks:?}");
        };
        let one_second = Duration::from_secs(1);
        let early = LEAST_CLOSING.saturating_sub(one_second);
        scenario.clock.advance(early);
        refuse("billing", None, EnableRefusal::TooSoon);
        refuse("keyed", Some(&new), EnableRefusal::TooSoon);
        scenario.clock.advance(one_second);

        let mut other = new.clone();
        other["keys"][0]["alg"] = json!("ES384");
        let mut private = new.clone();
        private["keys"][0]["d"] = json!("AQ");
        let failed = |code| EnableRefusal::Failed(Failure::new(code));
        let invalid = || failed(ErrorCode::ClientJwksInvalid);
        refuse("registered", Some(&new), EnableRefusal::RegisteredItself);
        refuse("published", Some(&new), EnableRefusal::PublishesKeys);
        refuse("keyed", None, EnableRefusal::KeysMissing);
        refuse("billing", Some(&new), EnableRefusal::KeysUnused);
        refuse("webapp", Some(&new), EnableRefusal::KeysUnused);
        refuse("keyed", Some(&old), EnableRefusal::KeyReused);
        for unfit in [&other, &private, &json!({ "keys": [] })] {
            refuse("keyed", Some(unfit), invalid());
        }
        refuse("asking", Some(&new), invalid());
        refuse("nobody", None, failed(ErrorCode::ClientNotFound));
        let elsewhere = complete(enable_client(&scenario.app, "globex", "billing", None));
        assert_eq!(elsewhere.map(|_| ()), Err(failed(ErrorCode::RealmNotFound)));
        assert_eq!(scenario.read_event_kinds(), chain, "nothing was written");
        let given = give(&scenario, "keyed", Some(&new));
        assert!(given.is_ok(), "and then it is on: {given:?}");
    }
}

//! The head of the chain, signed each time it is asked: what the database
//! shows then, and nothing of what was rewritten before.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::refuse_broken_chain;
use crate::app::App;
use crate::audit::hash_link;
use crate::audit::store::{ChainPosition, ChainedEvent};
use crate::error::{ErrorCode, Failure};
use crate::features::Feature;
use crate::keys::SigningKey;
use crate::keys::jwks::{DataKeyRead, KeyFault, open_signing_key, open_signing_keys_apart};
use crate::ports::crypto::{HeadAlgorithm, KeyAlgorithm, SignatureAlgorithm};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;
use crate::tokens::jws::sign_compact;

/// The `typ` of a signed head: read as no other token, and no other as it.
pub const AUDIT_HEAD_TYPE: &str = "audit-head+jwt";

/// The algorithm of every head, whatever that of the tokens.
pub(crate) const HEAD_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Es256;

/// The algorithm of the second signature of a head, where one is asked for.
const SECOND_ALGORITHM: HeadAlgorithm = HeadAlgorithm::MlDsa87;

/// A head under the signature of its realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHead {
    /// The compact JWS.
    pub token: String,
    /// The public half of the key that signed it.
    pub key: Value,
}

/// What a head says, in this order. It never expires, so it names no `iss`:
/// a server that looked at the issuer and the signature alone would take it
/// for a token of the realm.
#[derive(Serialize, Deserialize)]
pub(super) struct HeadClaims {
    pub(super) iat: i64,
    pub(super) tenant_id: String,
    pub(super) realm_id: String,
    pub(super) seq: i64,
    pub(super) hash: String,
}

/// What a head signed twice says under both signatures: the `kid` of the second
/// too, so that the first alone tells there was another.
#[derive(Serialize)]
struct TwiceSignedClaims {
    #[serde(flatten)]
    head: HeadClaims,
    pq_kid: String,
}

/// Signs the rank and the hash of the last event of the chain of `scope`,
/// with the active ES256 key of the realm. Writes nothing.
///
/// # Errors
///
/// Returns [`ErrorCode::AuditChainBroken`] when the last event is not the one
/// the head names, or no longer gives its hash,
/// [`ErrorCode::CryptoUnavailable`] when the key of the realm does not sign,
/// or the storage failure.
pub async fn sign_audit_head(app: &App, scope: RealmScope) -> Result<SignedHead, Failure> {
    let mut work = app.storage.begin_snapshot(scope).await?;
    let claims = read_confirmed_head(app, work.as_mut()).await?;
    let (key, private_key) = open_signing_key(app, work.as_mut(), HEAD_ALGORITHM).await?;
    // No connection waits for a signature.
    work.abandon().await;
    sign_claims(app, key, &private_key, &claims)
}

/// Signs what [`sign_audit_head`] signs, then the same with the ML-DSA-87 key
/// of the realm. Alone where this node signs none twice, or without that key.
///
/// # Errors
///
/// As [`sign_audit_head`], and [`ErrorCode::CryptoUnavailable`] when the second
/// key is there and does not sign: a head alone would hide it.
pub async fn sign_audit_head_twice(
    app: &App,
    scope: RealmScope,
) -> Result<(SignedHead, Option<SignedHead>), Failure> {
    if !app.features.enabled(Feature::DoubleSignedHeads) {
        return Ok((sign_audit_head(app, scope).await?, None));
    }
    let mut work = app.storage.begin_snapshot(scope).await?;
    let claims = read_confirmed_head(app, work.as_mut()).await?;
    let asked = [KeyAlgorithm::from(HEAD_ALGORITHM), SECOND_ALGORITHM.into()];
    let opened = open_signing_keys_apart(app, work.as_mut(), &asked, DataKeyRead::Alone).await?;
    work.abandon().await;

    let refuse = |name: &str, fault: KeyFault| {
        let realm = scope.realm().as_uuid();
        let told = format!("the {name} key of the heads of realm {realm}: {fault:?}");
        Failure::with_detail(ErrorCode::CryptoUnavailable, told)
    };
    let mut opened = opened.keys.into_iter().map(|(_, key)| key);
    let mut take = || opened.next().unwrap_or(Err(KeyFault::Missing));
    let (key, private_key) = take().map_err(|fault| refuse(HEAD_ALGORITHM.name(), fault))?;
    let (second_key, second_private_key) = match take() {
        Err(KeyFault::Missing) => {
            return Ok((sign_claims(app, key, &private_key, &claims)?, None));
        }
        second => second.map_err(|fault| refuse(SECOND_ALGORITHM.name(), fault))?,
    };
    let claims = TwiceSignedClaims {
        head: claims,
        pq_kid: second_key.key_id.clone(),
    };
    let first = sign_claims(app, key, &private_key, &claims)?;
    let second = sign_claims(app, second_key, &second_private_key, &claims)?;
    Ok((first, Some(second)))
}

/// What the head of the chain says now, once its last event confirms it.
async fn read_confirmed_head(app: &App, work: &mut dyn UnitOfWork) -> Result<HeadClaims, Failure> {
    let scope = work.scope();
    let head = work
        .read_audit_head()
        .await?
        .ok_or_else(|| refuse_broken_chain(scope, "the chain has no head"))?;
    // Two are asked for and one is due: a second says the head was moved back.
    let last = work
        .read_audit_events(head.seq.saturating_sub(1), 2)
        .await?;
    if !confirms_head(app, &head, &last) {
        let found = format!("the last event is not the one of the head, at {}", head.seq);
        return Err(refuse_broken_chain(scope, &found));
    }
    Ok(HeadClaims {
        iat: app.now().unix_timestamp(),
        tenant_id: scope.tenant().as_uuid().to_string(),
        realm_id: scope.realm().as_uuid().to_string(),
        seq: head.seq,
        hash: URL_SAFE_NO_PAD.encode(&head.hash),
    })
}

fn sign_claims(
    app: &App,
    key: SigningKey<impl Copy + Into<KeyAlgorithm>>,
    private_key: &Secret,
    claims: &impl Serialize,
) -> Result<SignedHead, Failure> {
    let signer = app.signer.as_ref();
    let token = sign_compact(signer, &key, private_key, AUDIT_HEAD_TYPE, claims);
    Ok(SignedHead {
        token: token.map_err(|_| {
            Failure::with_detail(ErrorCode::CryptoUnavailable, "a head cannot be signed")
        })?,
        key: key.public_jwk,
    })
}

/// Whether `last`, the events from the rank of `head` on, is the one event
/// it names, whose bytes still give its hash.
fn confirms_head(app: &App, head: &ChainPosition, last: &[ChainedEvent]) -> bool {
    let [event] = last else {
        return false;
    };
    let given = hash_link(
        app.digester.as_ref(),
        &event.previous_hash,
        event.seq,
        &event.envelope,
    );
    event.seq == head.seq && event.hash == head.hash && event.hash == given
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        AUDIT_HEAD_TYPE, HEAD_ALGORITHM, SECOND_ALGORITHM, SignedHead, sign_audit_head,
        sign_audit_head_twice,
    };
    use crate::app::App;
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::audit::store::ChainedEvent;
    use crate::authz::admin::AdminCaller;
    use crate::authz::capability::Capability;
    use crate::error::{ErrorCode, Failure};
    use crate::features::Features;
    use crate::keys::jwks::{DataKeyRead, open_signing_keys_apart};
    use crate::keys::rotate::{
        retire_active_key, rotate_signing_key, rotate_signing_key_as_operator,
    };
    use crate::keys::{KeyStatus, SigningKey};
    use crate::oidc::scenario::Scenario;
    use crate::ports::crypto::{
        CryptoFailure, GeneratedSigningKey, HeadAlgorithm, KeyAlgorithm, KeyCheckLane,
        KeyMakingFailure, KeyMakingGuard, SignatureAlgorithm, Signer,
    };
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::crypto::WeakSigner;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_realm, hold_data_key};
    use crate::testkit::memory::MemoryStorage;
    use crate::tokens::jws::{sign_compact, verify_compact};
    use crate::tokens::verify::{read_identity_hint, verify_access_token};
    use crate::tokens::{ACCESS_TOKEN_TYPE, IDENTITY_TOKEN_TYPE};

    fn read_chain(app: &App, scope: RealmScope) -> Vec<ChainedEvent> {
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        complete(work.read_audit_events(0, 500)).expect("the chain")
    }

    /// Verifies a head as its reader does, under `key` alone.
    fn verify_head(app: &App, signed: &SignedHead, key: &Value) -> Option<Value> {
        let trusted = SigningKey {
            id: Uuid::nil(),
            key_id: key["kid"].as_str().expect("a kid").to_owned(),
            algorithm: SignatureAlgorithm::Es256,
            status: KeyStatus::Active,
            public_jwk: key.clone(),
            created_at: OffsetDateTime::UNIX_EPOCH,
        };
        let verifier = app.signer.as_ref();
        verify_compact(verifier, &signed.token, &[trusted], "audit-head+jwt")
    }

    #[test]
    fn a_head_names_the_last_event_and_once_another_is_written_that_one() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));

        for rank in [3, 4] {
            let snapshots = storage.count_snapshots();
            let signed = complete(sign_audit_head(&app, scope)).expect("a head");
            // Read apart, a head and its event would contradict each other
            // whenever another is written between the two.
            assert_eq!(storage.count_snapshots(), snapshots + 1);

            let verified = verify_head(&app, &signed, &signed.key).expect("a head that verifies");
            let chain = read_chain(&app, scope);
            let last = chain.last().expect("an event");
            assert_eq!(last.seq, rank, "a head is written nowhere");
            // These and no other: neither an issuer, nor an expiry, nor an audience.
            assert_eq!(
                verified,
                json!({
                    "iat": app.now().unix_timestamp(),
                    "tenant_id": scope.tenant().as_uuid().to_string(),
                    "realm_id": scope.realm().as_uuid().to_string(),
                    "seq": rank,
                    "hash": URL_SAFE_NO_PAD.encode(&last.hash),
                })
            );

            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let recorded = record_event(&app, work.as_mut(), EventKind::RealmCreated, json!({}));
            complete(recorded).expect("an event");
            complete(work.commit()).expect("a commit");
        }
    }

    #[test]
    fn a_head_its_last_event_does_not_confirm_is_not_signed() {
        type Tamper = fn(&mut Vec<ChainedEvent>);
        let tampers: [(&str, Tamper); 3] = [
            ("its bytes changed", |chain| chain[2].envelope.push(b' ')),
            ("its hash changed", |chain| chain[2].hash[0] ^= 1),
            ("every event removed", Vec::clear),
        ];
        for (what, tamper) in tampers {
            let (app, storage) = MemoryStorage::wire();
            let scope = complete(create_realm(&app, "acme"));
            storage.tamper_with_audit_chain(scope.realm(), tamper);

            let failure = complete(sign_audit_head(&app, scope)).expect_err(what);

            assert_eq!(failure.code, ErrorCode::AuditChainBroken, "{what}");
            let told = failure.detail.unwrap_or_default();
            for named in [scope.tenant().as_uuid(), scope.realm().as_uuid()] {
                assert!(told.contains(&named.to_string()), "{what}: {told}");
            }
        }
    }

    #[test]
    fn neither_the_type_of_a_head_nor_its_second_key_makes_an_access_token_or_a_hint() {
        let (scenario, operator) = start_signing_twice();
        make_second_key(&scenario, &operator);
        let app = &scenario.app;
        let issuer = "https://id.example.test/realms/acme";
        let mut work = complete(app.storage.begin(scenario.scope)).expect("a unit of work");
        let algorithms = [KeyAlgorithm::from(HEAD_ALGORITHM), SECOND_ALGORITHM.into()];
        let opened = open_signing_keys_apart(app, work.as_mut(), &algorithms, DataKeyRead::Alone);
        let opened = complete(opened).expect("the keys").keys;
        let [(_, Ok(first)), (_, Ok(second))] = &opened[..] else {
            panic!("a key that opens for each");
        };
        let now = app.now().unix_timestamp();
        // All that both readers ask for: only the type is left to refuse it.
        let claims = json!({
            "iss": issuer, "sub": "ana", "aud": "billing", "client_id": "billing",
            "scope": "openid", "jti": "1", "iat": now, "exp": now + 60, "sid": Uuid::nil(),
        });

        for ((key, private_key), token_type, access, hint) in [
            (first, ACCESS_TOKEN_TYPE, true, false),
            (first, IDENTITY_TOKEN_TYPE, false, true),
            (first, AUDIT_HEAD_TYPE, false, false),
            (second, ACCESS_TOKEN_TYPE, false, false),
            (second, IDENTITY_TOKEN_TYPE, false, false),
            (second, AUDIT_HEAD_TYPE, false, false),
        ] {
            let signer = app.signer.as_ref();
            let token = sign_compact(signer, key, private_key, token_type, &claims);
            let token = token.expect("a token");
            let as_access = complete(verify_access_token(app, work.as_mut(), issuer, &token));
            let as_hint = complete(read_identity_hint(app, work.as_mut(), issuer, &token));
            assert_eq!(as_access.is_ok(), access, "{token_type}");
            assert_eq!(as_hint.expect("the keys").is_some(), hint, "{token_type}");
        }
    }

    /// A realm of a node that signs heads twice, and who makes its keys.
    fn start_signing_twice() -> (Scenario, AdminCaller) {
        let mut scenario = Scenario::start();
        let origin = &scenario.app.settings.public_origin;
        scenario.app.features = Features::read("+double-signed-heads", origin).expect("served");
        let operator = scenario.name_operator(&[Capability::KeyWrite]);
        (scenario, operator)
    }

    fn make_second_key(scenario: &Scenario, operator: &AdminCaller) -> String {
        let made = rotate_signing_key(&scenario.app, operator, HeadAlgorithm::MlDsa87);
        complete(made).expect("a key").key_id
    }

    /// The header and the claims of a compact token, as they were written.
    fn read_parts(token: &str) -> (Value, String) {
        let read = |part: &str| {
            let bytes = URL_SAFE_NO_PAD.decode(part).expect("base64url");
            String::from_utf8(bytes).expect("text")
        };
        let mut parts = token.split('.').map(read);
        let header = parts.next().expect("a header");
        let header = serde_json::from_str(&header).expect("a header in JSON");
        (header, parts.next().expect("the claims"))
    }

    #[test]
    fn a_head_signed_twice_says_the_same_under_both_keys_and_names_the_second() {
        let (mut scenario, operator) = start_signing_twice();
        let kid = make_second_key(&scenario, &operator);
        let alone = complete(sign_audit_head(&scenario.app, scenario.scope)).expect("a head");
        scenario.app.signer = Arc::new(WeakSigner::apart_from(Arc::clone(&scenario.storage)));
        let snapshots = scenario.storage.count_snapshots();
        let reads = scenario.storage.count_private_key_reads();

        let signed = complete(sign_audit_head_twice(&scenario.app, scenario.scope));
        let (first, second) = signed.expect("a head");

        assert_eq!(scenario.storage.count_snapshots(), snapshots + 1);
        assert_eq!(scenario.storage.count_private_key_reads(), reads + 2);
        let second = second.expect("signed twice");
        assert!(verify_head(&scenario.app, &first, &first.key).is_some());
        assert_eq!(first.key, alone.key);
        let (header, claims) = read_parts(&first.token);
        let (second_header, second_claims) = read_parts(&second.token);
        assert_eq!(claims, second_claims, "the same bytes");
        assert_eq!(header["alg"], "ES256");
        let expected = json!({ "alg": "ML-DSA-87", "kid": kid, "typ": "audit-head+jwt" });
        assert_eq!(second_header, expected);
        let (input, signature) = second.token.rsplit_once('.').expect("a signature");
        let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
        let heads = scenario.app.signer.heads().expect("a signer of heads");
        let algorithm = HeadAlgorithm::MlDsa87;
        let verified = heads.verify(algorithm, &second.key, input.as_bytes(), &signature);
        assert_eq!(verified, Ok(true));

        let (_, of_one) = read_parts(&alone.token);
        let named = format!(r#","pq_kid":"{kid}"}}"#);
        assert_eq!(claims, of_one.replace('}', &named), "one claim more");
    }

    #[test]
    fn a_head_comes_alone_until_the_realm_has_a_second_key_and_once_it_is_retired() {
        let (mut scenario, operator) = start_signing_twice();
        let ask = |scenario: &Scenario| {
            let signed = complete(sign_audit_head_twice(&scenario.app, scenario.scope));
            let (first, second) = signed.expect("a head");
            assert!(verify_head(&scenario.app, &first, &first.key).is_some());
            let named = read_parts(&first.token).1.contains("pq_kid");
            assert_eq!(named, second.is_some());
            second.is_some()
        };

        assert!(!ask(&scenario), "no second key");
        let kid = make_second_key(&scenario, &operator);
        assert!(ask(&scenario));
        let served = std::mem::take(&mut scenario.app.features);
        assert!(!ask(&scenario), "not served here");
        scenario.app.features = served;
        complete(retire_active_key(&scenario.app, &operator, &kid)).expect("retired");
        assert!(!ask(&scenario), "retired");
    }

    #[test]
    fn a_second_key_that_does_not_sign_refuses_the_head_asked_twice_and_not_the_other() {
        let (mut scenario, operator) = start_signing_twice();
        make_second_key(&scenario, &operator);
        let told = |scenario: &Scenario| {
            let alone = complete(sign_audit_head(&scenario.app, scenario.scope));
            let twice = complete(sign_audit_head_twice(&scenario.app, scenario.scope));
            let twice = twice.map(|_| ()).map_err(|failure| failure.to_string());
            (alone.is_ok(), twice)
        };
        assert_eq!(told(&scenario), (true, Ok(())));
        let realm = scenario.scope.realm().as_uuid();
        let refused = |fault: &str| {
            let told = format!("the ML-DSA-87 key of the heads of realm {realm}: {fault}");
            let refused = Failure::with_detail(ErrorCode::CryptoUnavailable, told);
            (true, Err(refused.to_string()))
        };

        // On a node whose library does not carry the algorithm.
        let lacking = Arc::new(WeakSigner::without_heads());
        let able = std::mem::replace(&mut scenario.app.signer, lacking);
        assert_eq!(told(&scenario), refused("Unserved"));
        scenario.app.signer = able;

        // Sealed under a generation the realm holds no more.
        complete(hold_data_key(&scenario.app, scenario.scope, 2));
        complete(rotate_signing_key(&scenario.app, &operator, HEAD_ALGORITHM)).expect("a key");
        scenario.storage.remove_data_key(realm, 1);
        assert_eq!(told(&scenario), refused("Unopenable"));
    }

    #[test]
    fn a_head_comes_with_the_key_that_signed_it_and_outlives_its_rotation() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let before = complete(sign_audit_head(&app, scope)).expect("a head");
        let rotated = rotate_signing_key_as_operator(&app, "acme", SignatureAlgorithm::Es256);
        let active = complete(rotated).expect("a key");

        let after = complete(sign_audit_head(&app, scope)).expect("a head");

        assert_eq!(after.key, active.public_jwk);
        assert!(verify_head(&app, &after, &after.key).is_some());
        assert!(verify_head(&app, &before, &before.key).is_some());
        assert!(
            verify_head(&app, &before, &after.key).is_none(),
            "the key a head comes with is the one it is verified under"
        );
    }

    /// A signer that notes how many units of work live while it signs.
    struct WatchingSigner {
        storage: Arc<MemoryStorage>,
        seen: Mutex<Vec<usize>>,
        signer: Arc<dyn Signer>,
    }

    #[async_trait]
    impl Signer for WatchingSigner {
        fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
            self.signer.signs_in(algorithm)
        }

        async fn generate_key(
            &self,
            algorithm: SignatureAlgorithm,
            guard: KeyMakingGuard,
        ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
            self.signer.generate_key(algorithm, guard).await
        }

        fn sign(
            &self,
            algorithm: SignatureAlgorithm,
            private_key: &Secret,
            message: &[u8],
        ) -> Result<Vec<u8>, CryptoFailure> {
            let live = self.storage.count_live_units_of_work();
            self.seen.lock().expect("the notes").push(live);
            self.signer.sign(algorithm, private_key, message)
        }

        async fn check_client_keys(
            &self,
            keys: Vec<(SignatureAlgorithm, Value)>,
            lane: KeyCheckLane,
            guard: KeyMakingGuard,
        ) -> Result<bool, KeyMakingFailure> {
            self.signer.check_client_keys(keys, lane, guard).await
        }

        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            public_jwk: &Value,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, CryptoFailure> {
            self.signer
                .verify(algorithm, public_jwk, message, signature)
        }
    }

    #[test]
    fn no_unit_of_work_lives_while_a_head_is_signed() {
        let (mut app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let watching = Arc::new(WatchingSigner {
            storage,
            seen: Mutex::default(),
            signer: Arc::clone(&app.signer),
        });
        app.signer = watching.clone();

        complete(sign_audit_head(&app, scope)).expect("a head");

        assert_eq!(*watching.seen.lock().expect("the notes"), [0]);
    }
}

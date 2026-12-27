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
use crate::keys::jwks::open_signing_key;
use crate::ports::crypto::SignatureAlgorithm;
use crate::tenancy::RealmScope;
use crate::tokens::jws::sign_compact;

/// The `typ` of a signed head: read as no other token, and no other as it.
pub const AUDIT_HEAD_TYPE: &str = "audit-head+jwt";

/// The algorithm of every head, whatever that of the tokens.
pub(crate) const HEAD_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::Es256;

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
    let (key, private_key) = open_signing_key(app, work.as_mut(), HEAD_ALGORITHM).await?;
    // No connection waits for a signature.
    work.abandon().await;

    let claims = HeadClaims {
        iat: app.now().unix_timestamp(),
        tenant_id: scope.tenant().as_uuid().to_string(),
        realm_id: scope.realm().as_uuid().to_string(),
        seq: head.seq,
        hash: URL_SAFE_NO_PAD.encode(&head.hash),
    };
    let token = sign_compact(
        app.signer.as_ref(),
        &key,
        &private_key,
        AUDIT_HEAD_TYPE,
        &claims,
    )
    .map_err(|_| Failure::with_detail(ErrorCode::CryptoUnavailable, "a head cannot be signed"))?;
    Ok(SignedHead {
        token,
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

    use super::{AUDIT_HEAD_TYPE, SignedHead, sign_audit_head};
    use crate::app::App;
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::audit::store::ChainedEvent;
    use crate::error::ErrorCode;
    use crate::keys::jwks::open_signing_key;
    use crate::keys::rotate::rotate_signing_key_as_operator;
    use crate::keys::{KeyStatus, SigningKey};
    use crate::ports::crypto::{
        CryptoFailure, GeneratedSigningKey, KeyCheckLane, KeyMakingFailure, KeyMakingGuard,
        SignatureAlgorithm, Signer,
    };
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;
    use crate::tokens::jws::{VerifiedToken, sign_compact, verify_compact};
    use crate::tokens::verify::{read_identity_hint, verify_access_token};
    use crate::tokens::{ACCESS_TOKEN_TYPE, IDENTITY_TOKEN_TYPE};

    fn read_chain(app: &App, scope: RealmScope) -> Vec<ChainedEvent> {
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        complete(work.read_audit_events(0, 500)).expect("the chain")
    }

    /// Verifies a head as its reader does, under `key` alone.
    fn verify_head(app: &App, signed: &SignedHead, key: &Value) -> Option<VerifiedToken> {
        let trusted = SigningKey {
            id: Uuid::nil(),
            key_id: key["kid"].as_str().expect("a kid").to_owned(),
            algorithm: SignatureAlgorithm::Es256,
            status: KeyStatus::Active,
            public_jwk: key.clone(),
            created_at: OffsetDateTime::UNIX_EPOCH,
        };
        verify_compact(app.signer.as_ref(), &signed.token, &[trusted])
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
            assert_eq!(verified.token_type.as_deref(), Some("audit-head+jwt"));
            // These and no other: neither an issuer, nor an expiry, nor an audience.
            assert_eq!(
                verified.claims,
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
    fn what_has_the_type_of_a_head_is_neither_an_access_token_nor_a_hint_of_who_signed_in() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let issuer = "https://id.example.test/realms/acme";
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let opened = open_signing_key(&app, work.as_mut(), SignatureAlgorithm::Es256);
        let (key, private_key) = complete(opened).expect("a key");
        let now = app.now().unix_timestamp();
        // All that both readers ask for: only the type is left to refuse it.
        let claims = json!({
            "iss": issuer, "sub": "ana", "aud": "billing", "client_id": "billing",
            "scope": "openid", "jti": "1", "iat": now, "exp": now + 60, "sid": Uuid::nil(),
        });

        for (token_type, access, hint) in [
            (ACCESS_TOKEN_TYPE, true, false),
            (IDENTITY_TOKEN_TYPE, false, true),
            (AUDIT_HEAD_TYPE, false, false),
        ] {
            let signer = app.signer.as_ref();
            let token = sign_compact(signer, &key, &private_key, token_type, &claims);
            let token = token.expect("a token");
            let as_access = complete(verify_access_token(&app, work.as_mut(), issuer, &token));
            let as_hint = complete(read_identity_hint(&app, work.as_mut(), issuer, &token));
            assert_eq!(as_access.is_ok(), access, "{token_type}");
            assert_eq!(as_hint.expect("the keys").is_some(), hint, "{token_type}");
        }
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

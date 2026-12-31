//! Doubles of the cryptographic ports. They hide nothing and prove nothing:
//! they keep the shape of the real ones so that the heart can be tested
//! without a cryptographic library.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;

use async_trait::async_trait;
use serde_json::{Value, json};
use uuid::Uuid;

use super::digest::WeakDigester;
use super::memory::MemoryStorage;
use crate::ports::crypto::{
    CryptoFailure, Digester, EnrolledKey, GeneratedSigningKey, HashingGuard, HeadAlgorithm,
    HeadSigner, KeyCeremony, KeyCheckLane, KeyMakingFailure, KeyMakingGuard, KeyProof, KeyRefusal,
    OneTimeCodes, PasswordHasher, PasswordHashingFailure, SealPlace, Sealer, SecurityKeys,
    SignatureAlgorithm, SignedSet, Signer, SigningSet, SigningTurn, TotpEnrollmentText,
    WrappedDataKey,
};
use crate::secret::Secret;
use crate::tenancy::TenantId;

/// A sealer that writes the generation of its key and the place in clear in
/// front of the value, and opens only where both match: a moved value, or
/// one opened under another generation, fails as it would for real.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransparentSealer;

/// Four bytes, as the mark of the envelope: the generation sits where it sits
/// in a real sealed value, and a test forges one header for both sealers.
const SEALED_MARK: &[u8; 4] = b"SEAL";

fn write_place(data_key: &WrappedDataKey, place: &SealPlace) -> Vec<u8> {
    let mut written = SEALED_MARK.to_vec();
    written.extend_from_slice(&data_key.generation.to_be_bytes());
    written.extend_from_slice(&data_key.wrapped);
    written.extend_from_slice(place.tenant.as_bytes());
    written.extend_from_slice(place.realm.as_bytes());
    written.extend_from_slice(place.purpose.as_bytes());
    written.extend_from_slice(place.row.as_bytes());
    written.push(b'|');
    written
}

impl Sealer for TransparentSealer {
    fn make_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<WrappedDataKey, CryptoFailure> {
        // Each generation is a key of its own, as unwrapped keys are: a
        // header rewritten to another does not open under it.
        let mut wrapped = b"data-key:".to_vec();
        wrapped.extend_from_slice(tenant.as_bytes());
        wrapped.extend_from_slice(realm.as_bytes());
        wrapped.extend_from_slice(&generation.to_be_bytes());
        Ok(WrappedDataKey {
            generation,
            wrapped,
        })
    }

    fn seal(
        &self,
        data_key: &WrappedDataKey,
        place: &SealPlace,
        plaintext: &Secret,
    ) -> Result<Vec<u8>, CryptoFailure> {
        let mut sealed = write_place(data_key, place);
        sealed.extend_from_slice(plaintext.expose());
        Ok(sealed)
    }

    fn open(
        &self,
        data_key: &WrappedDataKey,
        place: &SealPlace,
        sealed: &[u8],
    ) -> Result<Secret, CryptoFailure> {
        sealed
            .strip_prefix(write_place(data_key, place).as_slice())
            .map(|plaintext| Secret::new(plaintext.to_vec()))
            .ok_or(CryptoFailure)
    }

    fn read_generation(&self, sealed: &[u8]) -> Option<u32> {
        let written = sealed.strip_prefix(SEALED_MARK)?.get(..4)?;
        written.try_into().ok().map(u32::from_be_bytes)
    }

    fn digest_typed_name(
        &self,
        tenant: Uuid,
        realm: Uuid,
        typed: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        // 32 bytes, as a MAC is: what reads it may hold it to its length.
        let mut written = b"typed-name:".to_vec();
        written.extend_from_slice(tenant.as_bytes());
        written.extend_from_slice(realm.as_bytes());
        written.extend_from_slice(typed);
        Ok(WeakDigester.sha256(&written).to_vec())
    }

    fn digest_email_proof(
        &self,
        tenant: Uuid,
        realm: Uuid,
        proof: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        let mut written = b"email-proof:".to_vec();
        written.extend_from_slice(tenant.as_bytes());
        written.extend_from_slice(realm.as_bytes());
        written.extend_from_slice(proof);
        Ok(WeakDigester.sha256(&written).to_vec())
    }
}

/// What a [`FaultySealer`] is asked: to seal or to open for a purpose, or to
/// digest a typed name, whose first byte tells its kind.
pub enum SealerCall<'a> {
    Seal(&'a str),
    Open(&'a str),
    DigestName(&'a [u8]),
}

/// As [`TransparentSealer`], but each call it fails, as `0` tells.
pub struct FaultySealer(pub fn(&SealerCall<'_>) -> bool);

impl FaultySealer {
    fn admit(&self, call: &SealerCall<'_>) -> Result<(), CryptoFailure> {
        if self.0(call) {
            return Err(CryptoFailure);
        }
        Ok(())
    }
}

impl Sealer for FaultySealer {
    fn make_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<WrappedDataKey, CryptoFailure> {
        TransparentSealer.make_data_key(tenant, realm, generation)
    }

    fn seal(
        &self,
        data_key: &WrappedDataKey,
        place: &SealPlace,
        plaintext: &Secret,
    ) -> Result<Vec<u8>, CryptoFailure> {
        self.admit(&SealerCall::Seal(place.purpose))?;
        TransparentSealer.seal(data_key, place, plaintext)
    }

    fn open(
        &self,
        data_key: &WrappedDataKey,
        place: &SealPlace,
        sealed: &[u8],
    ) -> Result<Secret, CryptoFailure> {
        self.admit(&SealerCall::Open(place.purpose))?;
        TransparentSealer.open(data_key, place, sealed)
    }

    fn read_generation(&self, sealed: &[u8]) -> Option<u32> {
        TransparentSealer.read_generation(sealed)
    }

    fn digest_typed_name(
        &self,
        tenant: Uuid,
        realm: Uuid,
        typed: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        self.admit(&SealerCall::DigestName(typed))?;
        TransparentSealer.digest_typed_name(tenant, realm, typed)
    }

    fn digest_email_proof(
        &self,
        tenant: Uuid,
        realm: Uuid,
        proof: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        TransparentSealer.digest_email_proof(tenant, realm, proof)
    }
}

/// A signer whose public key is a digest of its private key, and whose
/// signature is a digest of that public key and the message: anyone can
/// forge it. It only keeps the shape of a signature.
#[derive(Default)]
pub struct WeakSigner {
    generated: AtomicU64,
    /// An algorithm it does not sign in, as a build that refuses one.
    refused: Option<SignatureAlgorithm>,
    /// Whether it signs no head a second time, as a library without it.
    lacks_heads: bool,
    /// How many turns it refuses before it signs, and checks of published
    /// keys before it checks: every place is taken, past any patience.
    busy_for: AtomicU32,
    /// A tenant whose turns fail so: those that wait for a place, then those
    /// that ask for one at once.
    refused_tenant: Option<(TenantId, KeyMakingFailure, KeyMakingFailure)>,
    /// A storage no unit of work of which may be alive while it signs.
    apart_from: Option<Arc<MemoryStorage>>,
    /// Each turn it was asked to sign in, in the order asked.
    turns: Mutex<Vec<SigningTurn>>,
    /// How many messages it signed in those turns.
    signed: AtomicUsize,
    /// The lane of each set of keys of a client it was asked to check.
    checks: Mutex<Vec<KeyCheckLane>>,
}

impl WeakSigner {
    /// A signer that neither makes, signs nor reads in `algorithm`, as a
    /// build that leaves it out.
    #[must_use]
    pub fn refusing(algorithm: SignatureAlgorithm) -> Self {
        Self {
            refused: Some(algorithm),
            ..Self::default()
        }
    }

    /// A signer whose library carries no algorithm of the heads.
    #[must_use]
    pub fn without_heads() -> Self {
        Self {
            lacks_heads: true,
            ..Self::default()
        }
    }

    /// A signer whose places to sign sets of tokens, or to check published
    /// keys, never come: it signs tokens on the thread of the request.
    #[must_use]
    pub fn busy() -> Self {
        Self::busy_for(u32::MAX)
    }

    /// A signer that refuses the first `turns` turns it is asked to sign in,
    /// or checks of published keys, as [`WeakSigner::busy`] does, then works.
    #[must_use]
    pub fn busy_for(turns: u32) -> Self {
        Self {
            busy_for: AtomicU32::new(turns),
            ..Self::default()
        }
    }

    /// A signer that fails each turn of one tenant, as `waited` when it waits
    /// for a place and as `at_once` otherwise, and signs for every other.
    #[must_use]
    pub fn refusing_tenant(
        tenant: TenantId,
        waited: KeyMakingFailure,
        at_once: KeyMakingFailure,
    ) -> Self {
        Self {
            refused_tenant: Some((tenant, waited, at_once)),
            ..Self::default()
        }
    }

    /// A signer that signs nothing while a unit of `storage` is alive.
    #[must_use]
    pub fn apart_from(storage: Arc<MemoryStorage>) -> Self {
        Self {
            apart_from: Some(storage),
            ..Self::default()
        }
    }

    fn sign_apart(&self, private_key: &Secret, message: &[u8]) -> Result<Vec<u8>, CryptoFailure> {
        let beside = self.apart_from.as_ref();
        if beside.is_some_and(|storage| storage.count_live_units_of_work() > 0) {
            return Err(CryptoFailure);
        }
        let public = to_hex(&WeakDigester.sha256(private_key.expose()));
        Ok(sign_weakly(&public, message))
    }

    /// How many messages it signed in the turns it was asked for.
    pub fn count_signed_in_turns(&self) -> usize {
        self.signed.load(Ordering::Relaxed)
    }

    /// Each turn it was asked to sign in, in the order asked.
    pub fn list_turns(&self) -> Vec<SigningTurn> {
        self.turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The lane of each set of keys of a client it was asked to check, in
    /// the order asked.
    pub fn list_checks(&self) -> Vec<KeyCheckLane> {
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn refuse_as_busy(&self) -> bool {
        let refusing = |left: u32| left.checked_sub(1);
        self.busy_for
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, refusing)
            .is_ok()
    }

    /// A private key never drawn before, and the public one that goes with it.
    fn draw_pair(&self) -> (Secret, String) {
        let serial = self.generated.fetch_add(1, Ordering::Relaxed);
        let private = format!("weak-private-{serial}").into_bytes();
        let public = to_hex(&WeakDigester.sha256(&private));
        (Secret::new(private), public)
    }

    fn admit(&self, algorithm: SignatureAlgorithm) -> Result<(), CryptoFailure> {
        if self.signs_in(algorithm) {
            Ok(())
        } else {
            Err(CryptoFailure)
        }
    }
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

fn sign_weakly(public: &str, message: &[u8]) -> Vec<u8> {
    let mut signed = public.as_bytes().to_vec();
    signed.push(0);
    signed.extend_from_slice(message);
    let half = WeakDigester.sha256(&signed);
    [half, half].concat()
}

#[async_trait]
impl HeadSigner for WeakSigner {
    async fn generate_key(
        &self,
        algorithm: HeadAlgorithm,
        _guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey<HeadAlgorithm>, KeyMakingFailure> {
        let (private_key, public) = self.draw_pair();
        Ok(GeneratedSigningKey {
            algorithm,
            key_id: public[..16].to_owned(),
            public_jwk: json!({
                "kty": "AKP", "pub": public, "kid": public[..16], "use": "sig",
                "alg": algorithm.name(),
            }),
            private_key,
        })
    }

    fn sign(
        &self,
        _algorithm: HeadAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        self.sign_apart(private_key, message)
    }

    fn verify(
        &self,
        _algorithm: HeadAlgorithm,
        public_jwk: &Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure> {
        let public = public_jwk["pub"].as_str().ok_or(CryptoFailure)?;
        Ok(sign_weakly(public, message) == signature)
    }
}

#[async_trait]
impl Signer for WeakSigner {
    fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
        self.refused != Some(algorithm)
    }

    fn heads(&self) -> Option<&dyn HeadSigner> {
        (!self.lacks_heads).then_some(self as &dyn HeadSigner)
    }

    async fn generate_key(
        &self,
        algorithm: SignatureAlgorithm,
        _guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
        self.admit(algorithm)
            .map_err(|_| KeyMakingFailure::Failed)?;
        let (private_key, public) = self.draw_pair();
        Ok(GeneratedSigningKey {
            algorithm,
            key_id: public[..16].to_owned(),
            public_jwk: json!({
                // Shaped as a public key: no member of it is one a private
                // key carries.
                "kty": "OKP",
                "crv": "weak",
                "x": public,
                "kid": public[..16],
                "use": "sig",
                "alg": algorithm.name(),
            }),
            private_key,
        })
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        self.admit(algorithm)?;
        self.sign_apart(private_key, message)
    }

    async fn sign_all(
        &self,
        sets: Vec<SigningSet<'_>>,
        turn: SigningTurn,
    ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        turns.push(turn);
        drop(turns);
        let beside = self.apart_from.as_ref();
        if beside.is_some_and(|storage| storage.count_live_units_of_work() > 0) {
            return Err(KeyMakingFailure::Failed);
        }
        if let Some((tenant, waited, at_once)) = self.refused_tenant
            && tenant == turn.tenant
        {
            let waits = turn.deadline > std::time::Instant::now();
            return Err(if waits { waited } else { at_once });
        }
        if self.refuse_as_busy() {
            return Err(KeyMakingFailure::Busy);
        }
        let messages = sets.iter().map(|set| set.messages.len()).sum();
        self.signed.fetch_add(messages, Ordering::Relaxed);
        let signed = sets.iter().map(|set| {
            set.messages
                .iter()
                .map(|message| Signer::sign(self, set.algorithm, set.private_key, message))
                .collect()
        });
        Ok(signed.collect())
    }

    /// Any key of its own shape, for any algorithm it signs in.
    async fn check_client_keys(
        &self,
        keys: Vec<(SignatureAlgorithm, Value)>,
        lane: KeyCheckLane,
        _guard: KeyMakingGuard,
    ) -> Result<bool, KeyMakingFailure> {
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(lane);
        if lane == KeyCheckLane::Published && self.refuse_as_busy() {
            return Err(KeyMakingFailure::Busy);
        }
        Ok(keys
            .iter()
            .all(|(algorithm, key)| self.signs_in(*algorithm) && key["x"].is_string()))
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_jwk: &serde_json::Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure> {
        self.admit(algorithm)?;
        let public = public_jwk["x"].as_str().ok_or(CryptoFailure)?;
        Ok(sign_weakly(public, message) == signature)
    }
}

/// A hasher that answers at once. What it stores is the password itself
/// behind a prefix: it exists so that a test of the login does not wait.
#[derive(Clone, Copy, Debug, Default)]
pub struct InstantHasher;

#[async_trait]
impl PasswordHasher for InstantHasher {
    async fn hash_password(
        &self,
        password: Secret,
        _guard: HashingGuard,
    ) -> Result<String, PasswordHashingFailure> {
        Ok(format!("$instant${}", to_hex(password.expose())))
    }

    async fn verify_password(
        &self,
        password: Secret,
        stored: String,
        _guard: HashingGuard,
    ) -> Result<bool, PasswordHashingFailure> {
        Ok(stored == format!("$instant${}", to_hex(password.expose())))
    }
}

/// A hasher that answers as [`InstantHasher`] until it is told to hold: it
/// then keeps the guard of the next hash and answers no sooner than told, as a
/// hasher still at work after its caller gave up.
#[derive(Default)]
pub struct HoldingHasher {
    holding: AtomicBool,
    resuming: AtomicBool,
    held: Mutex<Option<HashingGuard>>,
}

impl HoldingHasher {
    /// Holds the next hash asked for.
    pub fn hold_next(&self) {
        self.holding.store(true, Ordering::SeqCst);
    }

    /// Whether a call has reached the hash held here.
    #[must_use]
    pub fn is_reached(&self) -> bool {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.is_some()
    }

    /// Ends the hash held: its guard is dropped.
    pub fn finish_held(&self) {
        drop(
            self.held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Lets the hash held be done, and whoever waits for it be answered.
    pub fn resume_held(&self) {
        self.resuming.store(true, Ordering::SeqCst);
    }

    async fn hold_if_told(&self, guard: HashingGuard) -> HashingGuard {
        if !self.holding.swap(false, Ordering::SeqCst) {
            return guard;
        }
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(guard);
        std::future::poll_fn(|context| {
            context.waker().wake_by_ref();
            if !self.resuming.swap(false, Ordering::SeqCst) {
                return Poll::Pending;
            }
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            held.take().map_or(Poll::Pending, Poll::Ready)
        })
        .await
    }
}

#[async_trait]
impl PasswordHasher for HoldingHasher {
    async fn hash_password(
        &self,
        password: Secret,
        guard: HashingGuard,
    ) -> Result<String, PasswordHashingFailure> {
        let guard = self.hold_if_told(guard).await;
        InstantHasher.hash_password(password, guard).await
    }

    async fn verify_password(
        &self,
        password: Secret,
        stored: String,
        guard: HashingGuard,
    ) -> Result<bool, PasswordHashingFailure> {
        let guard = self.hold_if_told(guard).await;
        InstantHasher.verify_password(password, stored, guard).await
    }
}

/// One-time codes anyone can compute: a code is a sum of the secret and of
/// the time step. It keeps what matters of the real ones: a code belongs
/// to one secret and to one step of thirty seconds.
#[derive(Debug, Default)]
pub struct PredictableCodes {
    made: AtomicU64,
}

impl PredictableCodes {
    /// The code of a secret for a time step.
    #[must_use]
    pub fn compute(secret: &[u8], step: u64) -> String {
        let sum: u64 = secret.iter().map(|byte| u64::from(*byte)).sum();
        format!("{:06}", (sum * 7919 + step * 104_729) % 1_000_000)
    }

    /// The code an application holding `typed_secret` shows at `unix_seconds`.
    ///
    /// # Panics
    ///
    /// Panics when the text is not a secret this double wrote.
    #[must_use]
    pub fn compute_from_text(typed_secret: &str, unix_seconds: u64) -> String {
        let secret: Vec<u8> = (0..typed_secret.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&typed_secret[at..at + 2], 16).expect("hexadecimal"))
            .collect();
        Self::compute(&secret, unix_seconds / 30)
    }
}

impl OneTimeCodes for PredictableCodes {
    fn make_totp_secret(&self) -> Result<Secret, CryptoFailure> {
        // Each secret differs from the one before: two people never share one.
        let made = self.made.fetch_add(1, Ordering::Relaxed) + 1;
        let mut secret = vec![0x5a_u8; 12];
        secret.extend_from_slice(&made.to_be_bytes());
        Ok(Secret::new(secret))
    }

    fn find_totp_step(
        &self,
        secret: &Secret,
        code: &str,
        unix_seconds: u64,
    ) -> Result<Option<u64>, CryptoFailure> {
        let current = unix_seconds / 30;
        Ok((current.saturating_sub(1)..=current + 1)
            .find(|step| Self::compute(secret.expose(), *step) == code))
    }

    fn write_totp_enrollment(
        &self,
        issuer: &str,
        account: &str,
        secret: &Secret,
    ) -> Result<TotpEnrollmentText, CryptoFailure> {
        let typed_secret = to_hex(secret.expose());
        Ok(TotpEnrollmentText {
            uri: format!("otpauth://totp/{issuer}:{account}?secret={typed_secret}"),
            typed_secret,
        })
    }
}

/// Security keys that sign nothing: a key answers a challenge by repeating
/// it, with its name and a counter. It keeps what matters of the real ones:
/// an answer serves for one challenge, a key must be held to be believed,
/// and a counter that does not move forward tells a copy, unless the key
/// counts nothing.
#[derive(Debug, Default)]
pub struct TrustingKeys {
    started: AtomicU64,
}

impl TrustingKeys {
    fn draw_challenge(&self) -> String {
        format!("challenge-{}", self.started.fetch_add(1, Ordering::Relaxed))
    }

    fn write_record(credential_id: &str, counter: u64) -> Vec<u8> {
        format!("{credential_id}|{counter}").into_bytes()
    }

    fn read_record(record: &[u8]) -> Option<(String, u64)> {
        let text = std::str::from_utf8(record).ok()?;
        let (credential_id, counter) = text.split_once('|')?;
        Some((credential_id.to_owned(), counter.parse().ok()?))
    }

    /// What a key named `credential_id` hands back to enroll.
    #[must_use]
    pub fn answer_enrollment(options: &Value, credential_id: &str) -> Value {
        json!({ "challenge": options["challenge"], "credential_id": credential_id })
    }

    /// What a key named `credential_id` hands back to prove itself, its
    /// counter at `counter`.
    #[must_use]
    pub fn answer_proof(options: &Value, credential_id: &str, counter: u64) -> Value {
        json!({
            "challenge": options["challenge"],
            "counter": counter,
            "credential_id": credential_id,
        })
    }
}

impl SecurityKeys for TrustingKeys {
    fn are_served(&self) -> bool {
        true
    }

    fn start_enrollment(
        &self,
        _person: Uuid,
        username: &str,
        held: &[Vec<u8>],
    ) -> Result<KeyCeremony, CryptoFailure> {
        let challenge = self.draw_challenge();
        let excluded: Vec<String> = held
            .iter()
            .filter_map(|record| Self::read_record(record))
            .map(|(credential_id, _)| credential_id)
            .collect();
        Ok(KeyCeremony {
            options: json!({ "challenge": challenge, "excluded": excluded, "user": username }),
            state: challenge.into_bytes(),
        })
    }

    fn finish_enrollment(&self, state: &[u8], answer: &Value) -> Result<EnrolledKey, KeyRefusal> {
        let echoed = answer["challenge"].as_str().map(str::as_bytes);
        let credential_id = answer["credential_id"].as_str();
        match (echoed, credential_id) {
            (Some(echoed), Some(credential_id)) if echoed == state => Ok(EnrolledKey {
                credential_id: credential_id.as_bytes().to_vec(),
                record: Self::write_record(credential_id, 0),
            }),
            _ => Err(KeyRefusal::Refused),
        }
    }

    fn start_proof(&self, held: &[Vec<u8>]) -> Result<KeyCeremony, CryptoFailure> {
        let challenge = self.draw_challenge();
        let allowed: Vec<String> = held
            .iter()
            .filter_map(|record| Self::read_record(record))
            .map(|(credential_id, _)| credential_id)
            .collect();
        Ok(KeyCeremony {
            options: json!({ "allowed": allowed, "challenge": challenge }),
            state: challenge.into_bytes(),
        })
    }

    fn finish_proof(
        &self,
        state: &[u8],
        answer: &Value,
        held: &[Vec<u8>],
    ) -> Result<KeyProof, KeyRefusal> {
        let refused = KeyRefusal::Refused;
        if answer["challenge"].as_str().map(str::as_bytes) != Some(state) {
            return Err(refused);
        }
        let credential_id = answer["credential_id"].as_str().ok_or(refused)?;
        let counter = answer["counter"].as_u64().ok_or(refused)?;
        let (_, last) = held
            .iter()
            .filter_map(|record| Self::read_record(record))
            .find(|(known, _)| known == credential_id)
            .ok_or(refused)?;
        // As the adapter does: a key that counts nothing answers zero forever,
        // and its record does not move.
        if (counter > 0 || last > 0) && counter <= last {
            return Err(KeyRefusal::CopySuspected);
        }
        Ok(KeyProof {
            credential_id: credential_id.as_bytes().to_vec(),
            record: (counter > last).then(|| Self::write_record(credential_id, counter)),
        })
    }
}

/// Security keys a deployment does not serve, as a `fips-strict` build or an
/// origin named by an address: every ceremony fails.
#[derive(Debug, Default)]
pub struct UnservedKeys;

impl SecurityKeys for UnservedKeys {
    fn are_served(&self) -> bool {
        false
    }

    fn start_enrollment(
        &self,
        _person: Uuid,
        _username: &str,
        _held: &[Vec<u8>],
    ) -> Result<KeyCeremony, CryptoFailure> {
        Err(CryptoFailure)
    }

    fn finish_enrollment(&self, _state: &[u8], _answer: &Value) -> Result<EnrolledKey, KeyRefusal> {
        Err(KeyRefusal::Failed)
    }

    fn start_proof(&self, _held: &[Vec<u8>]) -> Result<KeyCeremony, CryptoFailure> {
        Err(CryptoFailure)
    }

    fn finish_proof(
        &self,
        _state: &[u8],
        _answer: &Value,
        _held: &[Vec<u8>],
    ) -> Result<KeyProof, KeyRefusal> {
        Err(KeyRefusal::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::forge_generation;

    #[test]
    fn a_value_opens_under_the_generation_it_was_sealed_under_alone() {
        let (tenant, realm, row) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let place = SealPlace {
            tenant,
            realm,
            purpose: "client-secret",
            row,
        };
        let first = TransparentSealer.make_data_key(tenant, realm, 1);
        let second = TransparentSealer.make_data_key(tenant, realm, 2);
        let (first, second) = (first.expect("a key"), second.expect("a key"));
        let sealed = TransparentSealer.seal(&first, &place, &Secret::new(b"s".to_vec()));
        let sealed = sealed.expect("a sealed value");

        assert_eq!(TransparentSealer.read_generation(&sealed), Some(1));
        assert!(TransparentSealer.open(&first, &place, &sealed).is_ok());
        for sealed in [sealed.clone(), forge_generation(&sealed, 2)] {
            let opened = TransparentSealer.open(&second, &place, &sealed);
            assert_eq!(opened.map(|_| ()), Err(CryptoFailure));
        }
        assert_eq!(TransparentSealer.read_generation(b"SEAL\0\0"), None);
    }
}

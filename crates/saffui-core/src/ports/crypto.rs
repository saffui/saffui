//! The cryptographic ports. The heart links no cryptographic library: it
//! says what must be done, and an adapter does it.

use async_trait::async_trait;
use uuid::Uuid;

use crate::secret::Secret;
use crate::tenancy::TenantId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a cryptographic operation failed")]
pub struct CryptoFailure;

/// The digests the heart computes. The adapter is the only one that knows
/// which library does it.
pub trait Digester: Send + Sync {
    /// SHA-256 of `data`. It does not fail: an adapter whose library stops
    /// answering abandons the request rather than return a value that is not
    /// the digest, since every link compared with it would then match.
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// SHA-384 of `data`.
    ///
    /// # Errors
    ///
    /// Fails when the library cannot compute it.
    fn sha384(&self, data: &[u8]) -> Result<[u8; 48], CryptoFailure>;

    /// SHA-512 of `data`.
    ///
    /// # Errors
    ///
    /// Fails when the library cannot compute it.
    fn sha512(&self, data: &[u8]) -> Result<[u8; 64], CryptoFailure>;

    /// HMAC-SHA-256 of `data` under `key`.
    ///
    /// # Errors
    ///
    /// Fails when the library cannot compute it.
    fn hmac_sha256(&self, key: &Secret, data: &[u8]) -> Result<[u8; 32], CryptoFailure>;

    /// Compares without telling, by the time it takes, where the two differ.
    fn equal_in_constant_time(&self, left: &[u8], right: &[u8]) -> bool;
}

/// Where a sealed value lives. The place is bound into the seal: a value
/// copied to another tenant, realm, purpose or row does not open there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealPlace {
    pub tenant: Uuid,
    pub realm: Uuid,
    pub purpose: &'static str,
    pub row: Uuid,
}

/// The data key of a realm, wrapped under the key of the deployment. It is
/// stored: rotating the deployment key rewrites one row per realm, and
/// destroying this row makes everything the realm sealed unreadable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedDataKey {
    pub generation: u32,
    pub wrapped: Vec<u8>,
}

pub trait Sealer: Send + Sync {
    /// Makes a fresh data key for a realm, wrapped under the deployment key.
    ///
    /// # Errors
    ///
    /// Fails when the library cannot draw or wrap the key.
    fn make_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<WrappedDataKey, CryptoFailure>;

    /// Seals a value for one place. The result carries the generation of the
    /// data key in its header.
    ///
    /// # Errors
    ///
    /// Fails when the data key does not unwrap under the deployment key.
    fn seal(
        &self,
        data_key: &WrappedDataKey,
        place: &SealPlace,
        plaintext: &Secret,
    ) -> Result<Vec<u8>, CryptoFailure>;

    /// Opens a value sealed for exactly this place under exactly this data key.
    ///
    /// # Errors
    ///
    /// Fails for any other place or key, and for a value that was altered.
    fn open(
        &self,
        data_key: &WrappedDataKey,
        place: &SealPlace,
        sealed: &[u8],
    ) -> Result<Secret, CryptoFailure>;

    /// The generation of the data key a value was sealed under, as its header
    /// writes it, read without any key. None for what is not a sealed value.
    fn read_generation(&self, sealed: &[u8]) -> Option<u32>;

    /// Digests what a person typed as their name, under a key derived from
    /// the root key and bound to the realm. People type passwords into the
    /// wrong field: whoever reads the table must not be able to try guesses.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot be used.
    fn digest_typed_name(
        &self,
        tenant: Uuid,
        realm: Uuid,
        typed: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure>;

    /// Digests a code sent to prove an address, or that address, under a key
    /// of its own derived from the root key, and bound to the realm: whoever
    /// reads the table must not be able to try the hundred million codes.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot be used.
    fn digest_email_proof(
        &self,
        tenant: Uuid,
        realm: Uuid,
        written: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure>;
}

/// The signature algorithms of the tokens. One is listed only once the
/// adapter generates, signs and verifies with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    Es256,
    Es384,
    Rs256,
    Ps256,
    /// On Ed25519.
    EdDsa,
}

impl SignatureAlgorithm {
    pub const ALL: [Self; 5] = [
        Self::Es256,
        Self::Es384,
        Self::Rs256,
        Self::Ps256,
        Self::EdDsa,
    ];

    /// The name the algorithm has in a token header and in a published key.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Rs256 => "RS256",
            Self::Ps256 => "PS256",
            Self::EdDsa => "EdDSA",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.name() == name)
    }
}

/// The algorithms that sign the head of an audit chain beside ES256, and
/// nothing else: no token is signed in one, and no client chooses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeadAlgorithm {
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl HeadAlgorithm {
    pub const ALL: [Self; 1] = [Self::MlDsa87];

    /// The name of the algorithm in a header and in a key (RFC 9964).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
        }
    }
}

/// The algorithm of a key a realm holds, by what the key signs. What reads
/// the keys of tokens reads a [`SignatureAlgorithm`], which names no head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    Token(SignatureAlgorithm),
    Head(HeadAlgorithm),
}

impl KeyAlgorithm {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Token(algorithm) => algorithm.name(),
            Self::Head(algorithm) => algorithm.name(),
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let head = HeadAlgorithm::ALL
            .into_iter()
            .find(|one| one.name() == name);
        let token = SignatureAlgorithm::parse(name).map(Self::Token);
        token.or(head.map(Self::Head))
    }
}

impl From<SignatureAlgorithm> for KeyAlgorithm {
    fn from(algorithm: SignatureAlgorithm) -> Self {
        Self::Token(algorithm)
    }
}

impl From<HeadAlgorithm> for KeyAlgorithm {
    fn from(algorithm: HeadAlgorithm) -> Self {
        Self::Head(algorithm)
    }
}

/// A key pair just made: the private half in clear, for as long as it takes
/// to seal it, and the public half as it is published.
pub struct GeneratedSigningKey<A = SignatureAlgorithm> {
    pub algorithm: A,
    /// The thumbprint of the public key (RFC 7638; RFC 9964, 6 for ML-DSA),
    /// in base64url without padding.
    pub key_id: String,
    /// The private key in DER: SEC 1 for an EC key, PKCS#8 for any other,
    /// around the seed alone for ML-DSA.
    pub private_key: Secret,
    /// The public key as a JWK carrying `kid`, `use` and `alg`.
    pub public_jwk: serde_json::Value,
}

impl<A: Into<KeyAlgorithm>> GeneratedSigningKey<A> {
    /// The same key, whatever it signs.
    pub(crate) fn into_any(self) -> GeneratedSigningKey<KeyAlgorithm> {
        GeneratedSigningKey {
            algorithm: self.algorithm.into(),
            key_id: self.key_id,
            private_key: self.private_key,
            public_jwk: self.public_jwk,
        }
    }
}

/// What the caller of a key holds while it is made or checked, such as the
/// share of its tenant: kept with the work and dropped when the work is done,
/// not when the caller gives up.
pub type KeyMakingGuard = Box<dyn Send>;

/// Who asks for sets of tokens to be signed, and until when it waits for
/// its places: a turn whose deadline has come takes them at once, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningTurn {
    pub tenant: TenantId,
    pub deadline: std::time::Instant,
}

/// The messages one key signs, among the sets of one turn.
pub struct SigningSet<'a> {
    pub algorithm: SignatureAlgorithm,
    pub private_key: &'a Secret,
    pub messages: Vec<Vec<u8>>,
}

/// The signatures of the messages of a set, in their order, or the failure
/// of its key.
pub type SignedSet = Result<Vec<Vec<u8>>, CryptoFailure>;

/// How many sets of tokens a node signs at once away from the threads that
/// serve requests, and how many of them one tenant may.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningPlaces {
    pub node: usize,
    pub tenant: usize,
}

/// Cuts the places to sign of a node of `cores` whose pool holds `pool`
/// connections: two at least, one core left to the rest, and a quarter of the
/// pool at most, since each set signed holds a connection; a tenant half of
/// them, and one at least, so that another always finds one.
#[must_use]
pub fn cut_signing_places(cores: usize, pool: usize) -> SigningPlaces {
    let node = cores.saturating_sub(1).min(pool / 4).max(2);
    SigningPlaces {
        node,
        tenant: (node / 2).max(1),
    }
}

/// Where the keys of a client are checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCheckLane {
    /// On the key makers of the node, as a key is made: for an
    /// administrator, who proved who they are.
    KeyMakers,
    /// On a lane of its own, which takes no key maker: for a client that
    /// registers itself, which nobody proved.
    Registration,
    /// On another lane of its own: for the keys a client publishes, read
    /// again as they change, which hold up neither of the others.
    Published,
    /// On a last lane: for the keys a client that registered itself
    /// publishes, which nobody proved and which hold up none of the others.
    SelfRegistered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyMakingFailure {
    /// Every key maker of the node is at work, making or checking keys, or
    /// no place to sign of the node came in time: a request is refused at
    /// once, instead of waiting behind other tenants.
    #[error("every key maker is at work")]
    Busy,
    /// The places to sign of its tenant are taken: another tenant may sign.
    #[error("the places of its tenant are taken")]
    TenantBusy,
    #[error("the key could not be made")]
    Failed,
}

/// The second signatures of the heads of audit chains, where the library of
/// the node carries their algorithms: apart from [`Signer`], which signs tokens.
#[expect(clippy::missing_errors_doc, reason = "each says whose errors it has")]
#[async_trait]
pub trait HeadSigner: Send + Sync {
    /// As [`Signer::generate_key`].
    async fn generate_key(
        &self,
        algorithm: HeadAlgorithm,
        guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey<HeadAlgorithm>, KeyMakingFailure>;

    /// As [`Signer::sign`], from the PKCS#8 of a seed alone.
    fn sign(
        &self,
        algorithm: HeadAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure>;

    /// As [`Signer::verify`]: a key that does not name `algorithm` is a failure.
    fn verify(
        &self,
        algorithm: HeadAlgorithm,
        public_jwk: &serde_json::Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure>;
}

#[async_trait]
pub trait Signer: Send + Sync {
    /// Whether this build signs in `algorithm`. One it does not is neither
    /// offered, made, published nor read.
    fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool;

    /// What signs heads a second time, or none where the library of this
    /// node carries no algorithm of theirs: it was asked as the node started.
    fn heads(&self) -> Option<&dyn HeadSigner> {
        None
    }

    /// Generates a key pair for `algorithm`, away from the threads that
    /// serve requests: an RSA key takes a while to find. `guard` is kept
    /// until the key is made.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMakingFailure::Busy`] when every maker is at work, and
    /// fails when the library cannot generate or encode the key, or for an
    /// algorithm this build does not sign in.
    async fn generate_key(
        &self,
        algorithm: SignatureAlgorithm,
        guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey, KeyMakingFailure>;

    /// Signs `message`. The signature is in the form a JWS carries: for
    /// ES256, the 64 bytes of `r` then `s`.
    ///
    /// # Errors
    ///
    /// Fails when the private key cannot be read or is not of this algorithm.
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure>;

    /// Signs the messages of each of `sets`, as [`Signer::sign`] does, away
    /// from the threads that serve requests: each key read once, every set
    /// on one place of the share of the tenant of `turn` and one of the node,
    /// taken once for them all and held until the last signature is made. A
    /// place is taken at once when the deadline of the turn has come, or
    /// waited for until it, in the order asked. A set whose key does not sign
    /// costs itself alone. A signer that signs at once may sign here.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMakingFailure::TenantBusy`] when no place of the share
    /// came in time, [`KeyMakingFailure::Busy`] when no place of the node
    /// did, and [`KeyMakingFailure::Failed`] when none can be signed.
    async fn sign_all(
        &self,
        sets: Vec<SigningSet<'_>>,
        turn: SigningTurn,
    ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
        let _ = turn;
        let signed = sets.iter().map(|set| {
            set.messages
                .iter()
                .map(|message| self.sign(set.algorithm, set.private_key, message))
                .collect()
        });
        Ok(signed.collect())
    }

    /// Tells whether this build reads each key of a client for its algorithm,
    /// away from the threads that serve requests, on the lane named. `guard`
    /// is kept until the check is done:
    /// - a key of another type or curve, of a size no signer makes, or of a
    ///   small order is refused here and by [`Signer::verify`] alike;
    /// - so is an RSA key of another exponent than 65537;
    /// - an RSA modulus is checked against cheap factoring here alone: the
    ///   work costs too much for an assertion anybody may send;
    /// - a key read from anywhere else passes here before it serves.
    ///
    /// # Errors
    ///
    /// Returns [`KeyMakingFailure::Busy`] when every place of the lane is
    /// at work, and fails when the check cannot be carried out.
    async fn check_client_keys(
        &self,
        keys: Vec<(SignatureAlgorithm, serde_json::Value)>,
        lane: KeyCheckLane,
        guard: KeyMakingGuard,
    ) -> Result<bool, KeyMakingFailure>;

    /// Tells whether `signature` is the one of `message` under the public
    /// key. A signature that does not verify is `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Fails for a key that cannot be read or that is not of this algorithm,
    /// and when the library cannot tell.
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_jwk: &serde_json::Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure>;
}

/// What a person's authenticator application needs to enroll a secret: a
/// URI to scan, and the same secret as text to type. Both carry the secret:
/// it is shown once, and never copied or printed.
pub struct TotpEnrollmentText {
    pub uri: String,
    pub typed_secret: String,
}

// Written by hand: both fields are the secret.
impl std::fmt::Debug for TotpEnrollmentText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TotpEnrollmentText")
            .field("uri", &"..")
            .field("typed_secret", &"..")
            .finish()
    }
}

/// The one-time codes of an authenticator application (RFC 6238).
pub trait OneTimeCodes: Send + Sync {
    /// Makes the secret a person's application and the realm will share.
    ///
    /// # Errors
    ///
    /// Fails when the random source does.
    fn make_totp_secret(&self) -> Result<Secret, CryptoFailure>;

    /// Tells which time step `code` is the code of, among the step of
    /// `unix_seconds` and the one on each side of it. A code that is the
    /// code of none of them, or that is not six digits, is `None`.
    ///
    /// # Errors
    ///
    /// Fails when the secret cannot be used.
    fn find_totp_step(
        &self,
        secret: &Secret,
        code: &str,
        unix_seconds: u64,
    ) -> Result<Option<u64>, CryptoFailure>;

    /// Writes what the application of `account` enrolls the secret from.
    ///
    /// # Errors
    ///
    /// Fails when the secret cannot be written.
    fn write_totp_enrollment(
        &self,
        issuer: &str,
        account: &str,
        secret: &Secret,
    ) -> Result<TotpEnrollmentText, CryptoFailure>;
}

/// A ceremony with a security key, between its two requests.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyCeremony {
    /// What the page hands to the browser, as the browser's interface takes it.
    pub options: serde_json::Value,
    /// What the realm keeps to finish the ceremony. Only the adapter reads it.
    pub state: Vec<u8>,
}

/// A key that finished its enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolledKey {
    pub credential_id: Vec<u8>,
    /// What the realm keeps of the key. Only the adapter reads it.
    pub record: Vec<u8>,
}

/// A key that proved itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyProof {
    pub credential_id: Vec<u8>,
    /// The record to keep in place of the one that was held, when the key
    /// moved its counter: a copy of the key is told by a counter that goes back.
    pub record: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyRefusal {
    /// The answer does not prove the key: wrong challenge, wrong origin,
    /// wrong signature, a key that is not held.
    #[error("the answer of the security key is refused")]
    Refused,
    /// The counter did not move forward: a copy of the key answered. A key
    /// that counts nothing answers zero forever, and is not suspected.
    #[error("the counter of the security key did not move forward")]
    CopySuspected,
    #[error("the ceremony cannot be carried out")]
    Failed,
}

/// Security keys (WebAuthn): a key proves itself by signing a challenge of
/// the realm, for the origin the browser stands on.
pub trait SecurityKeys: Send + Sync {
    /// Whether keys are served here. Where they are not, every ceremony fails.
    fn are_served(&self) -> bool;

    /// Starts the enrollment of a key for a person who holds `held` already.
    ///
    /// # Errors
    ///
    /// Fails when the ceremony cannot be started.
    fn start_enrollment(
        &self,
        person: Uuid,
        username: &str,
        held: &[Vec<u8>],
    ) -> Result<KeyCeremony, CryptoFailure>;

    /// Finishes an enrollment with what the browser handed back.
    ///
    /// # Errors
    ///
    /// Returns why the key is not enrolled.
    fn finish_enrollment(
        &self,
        state: &[u8],
        answer: &serde_json::Value,
    ) -> Result<EnrolledKey, KeyRefusal>;

    /// Starts a proof by one of the keys a person holds.
    ///
    /// # Errors
    ///
    /// Fails when the ceremony cannot be started.
    fn start_proof(&self, held: &[Vec<u8>]) -> Result<KeyCeremony, CryptoFailure>;

    /// Finishes a proof with what the browser handed back.
    ///
    /// # Errors
    ///
    /// Returns why the key proved nothing.
    fn finish_proof(
        &self,
        state: &[u8],
        answer: &serde_json::Value,
        held: &[Vec<u8>],
    ) -> Result<KeyProof, KeyRefusal>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordHashingFailure {
    /// Too many hashes are already running: the request is refused quickly
    /// instead of queueing memory-hard work without bound.
    #[error("too many passwords are being hashed")]
    Busy,
    #[error("the password could not be hashed")]
    Failed,
}

/// What the caller of a hash holds while it runs, such as the share of its
/// realm: kept with the work, not with the caller, and dropped only once the
/// worker that did the work is free again.
pub type HashingGuard = Box<dyn Send>;

/// Hashing is slow on purpose. An adapter runs it away from the threads that
/// serve requests, on a bounded number of workers.
#[async_trait]
pub trait PasswordHasher: Send + Sync {
    /// Returns the hash as a PHC string, which names its own parameters.
    /// `guard` is dropped once the worker that hashed is free again.
    async fn hash_password(
        &self,
        password: Secret,
        guard: HashingGuard,
    ) -> Result<String, PasswordHashingFailure>;

    /// Tells whether `password` is the one `stored` was made from. A stored
    /// value that is not a PHC string of a known algorithm is `Ok(false)`.
    /// `guard` is dropped once the worker that verified is free again.
    async fn verify_password(
        &self,
        password: Secret,
        stored: String,
        guard: HashingGuard,
    ) -> Result<bool, PasswordHashingFailure>;
}

#[cfg(test)]
mod tests {
    use super::{
        HeadAlgorithm, KeyAlgorithm, SignatureAlgorithm, SigningPlaces, cut_signing_places,
    };

    #[test]
    fn an_algorithm_of_a_head_is_one_of_a_key_and_none_of_a_token() {
        let head = HeadAlgorithm::MlDsa87.into();
        assert_eq!(KeyAlgorithm::parse("ML-DSA-87"), Some(head));
        assert_eq!(SignatureAlgorithm::parse("ML-DSA-87"), None);
        for algorithm in SignatureAlgorithm::ALL {
            let read = KeyAlgorithm::parse(algorithm.name());
            assert_eq!(read, Some(algorithm.into()));
        }
    }

    #[test]
    fn a_node_signs_on_two_places_at_least_one_core_left_and_a_quarter_of_its_pool_at_most() {
        let places = |node, tenant| SigningPlaces { node, tenant };
        for (cores, pool, cut) in [
            (1, 20, places(2, 1)),
            (2, 20, places(2, 1)),
            (3, 20, places(2, 1)),
            (4, 20, places(3, 1)),
            (12, 20, places(5, 2)),
            (12, 4, places(2, 1)),
            (12, 40, places(10, 5)),
            (64, 100, places(25, 12)),
        ] {
            assert_eq!(
                cut_signing_places(cores, pool),
                cut,
                "{cores} cores, pool {pool}"
            );
        }
    }
}

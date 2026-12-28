//! The signing keys of a realm. A private key exists in clear only while it
//! is used: at rest it is sealed under the data key of its realm, for its own
//! row and no other.

pub mod generate;
pub(crate) mod generations;
pub mod jwks;
pub mod rotate;
pub mod shares;
pub mod store;
pub mod subjects;

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::app::App;
use crate::features::Feature;
use crate::ports::crypto::{KeyAlgorithm, SignatureAlgorithm};

/// What a sealed private signing key is sealed for.
pub const SIGNING_KEY_PURPOSE: &str = "signing-key";

/// The most keys a realm holds, active and retired: those of tokens are
/// published to whoever asks, and read for each token verified.
pub const MAX_SIGNING_KEYS: usize = 20;

/// Whether a key still signs. A retired key verifies what it signed until it
/// is removed, and never signs again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Retired,
}

impl KeyStatus {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Active, Self::Retired]
            .into_iter()
            .find(|status| status.name() == name)
    }
}

/// Whether this node makes and signs with a key of `algorithm`: one of a head
/// also has to be a capability it was told to serve.
pub(crate) fn is_served(app: &App, algorithm: KeyAlgorithm) -> bool {
    match algorithm {
        KeyAlgorithm::Token(algorithm) => app.signer.signs_in(algorithm),
        KeyAlgorithm::Head(_) => {
            app.features.enabled(Feature::DoubleSignedHeads) && app.signer.heads().is_some()
        }
    }
}

/// A signing key as it is verified, published and listed: its public half.
/// One of tokens, unless another kind of algorithm is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningKey<A = SignatureAlgorithm> {
    pub id: Uuid,
    /// The `kid` of the key: the thumbprint of its public half.
    pub key_id: String,
    pub algorithm: A,
    pub status: KeyStatus,
    pub public_jwk: Value,
    pub created_at: OffsetDateTime,
}

impl<A> SigningKey<A> {
    /// The same key, once its algorithm is known to be `algorithm`.
    pub(crate) fn with_algorithm<B>(self, algorithm: B) -> SigningKey<B> {
        SigningKey {
            id: self.id,
            key_id: self.key_id,
            algorithm,
            status: self.status,
            public_jwk: self.public_jwk,
            created_at: self.created_at,
        }
    }
}

impl SigningKey<KeyAlgorithm> {
    /// The key as one of tokens, or none for a key of a head.
    #[must_use]
    pub fn into_token_key(self) -> Option<SigningKey> {
        match self.algorithm {
            KeyAlgorithm::Token(algorithm) => Some(self.with_algorithm(algorithm)),
            KeyAlgorithm::Head(_) => None,
        }
    }
}

/// A key with its private half sealed, whatever it signs: what is written
/// once, and read back only to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedSigningKey {
    pub key: SigningKey<KeyAlgorithm>,
    pub sealed_private_key: Vec<u8>,
}

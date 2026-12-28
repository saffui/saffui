use std::borrow::Cow;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use saffui_core::ports::crypto::{
    CryptoFailure, GeneratedSigningKey, HeadAlgorithm, HeadSigner, KeyMakingFailure, KeyMakingGuard,
};
use saffui_core::secret::Secret;
use serde_json::Value;
use tokio::sync::Semaphore;

use super::SharedProvider;
use super::self_test::check_new_key;
use super::sign::{find_provider_algorithm, is_meant_to_verify, make_key_apart};
use crate::jose::jwk::Jwk;
use crate::provider::{PrivateKey, PublicNumbers};

/// The second signatures of the heads of audit chains, by the library of the
/// provider: a private key is the PKCS#8 of its seed alone.
pub(super) struct JoseHeadSigner {
    provider: SharedProvider,
    makers: Arc<Semaphore>,
}

impl JoseHeadSigner {
    /// A signer of heads that makes its keys under `makers`, or none where the
    /// library carries no algorithm of theirs, or signs or verifies wrongly under
    /// a key it makes, dropped.
    pub(super) fn probe(provider: &SharedProvider, makers: &Arc<Semaphore>) -> Option<Self> {
        let serves = |algorithm: HeadAlgorithm| {
            let algorithm = find_provider_algorithm(algorithm);
            check_new_key(provider.signer(), algorithm, b"head").unwrap_or(false)
        };
        HeadAlgorithm::ALL.into_iter().all(serves).then(|| Self {
            provider: Arc::clone(provider),
            makers: Arc::clone(makers),
        })
    }
}

/// The numbers of a public key of `algorithm`. Its `alg` has to be there: the
/// type of a key names no set (RFC 9964, 3).
fn read_public_numbers(algorithm: HeadAlgorithm, jwk: &Value) -> Option<PublicNumbers<'static>> {
    let key = Jwk::from_map(jwk.as_object()?.clone()).ok()?;
    let named = key.algorithm() == Some(algorithm.name());
    if key.key_type() != "AKP" || !named || !is_meant_to_verify(algorithm.name(), &key) {
        return None;
    }
    let written = key.parameter("pub").and_then(Value::as_str)?;
    let public = Cow::Owned(URL_SAFE_NO_PAD.decode(written).ok()?);
    Some(PublicNumbers::MlDsa { public })
}

#[async_trait]
impl HeadSigner for JoseHeadSigner {
    async fn generate_key(
        &self,
        algorithm: HeadAlgorithm,
        guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey<HeadAlgorithm>, KeyMakingFailure> {
        make_key_apart(&self.provider, &self.makers, algorithm, guard).await
    }

    fn sign(
        &self,
        algorithm: HeadAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        let private_key = PrivateKey::from_der(private_key.expose());
        let algorithm = find_provider_algorithm(algorithm);
        let opened = self.provider.signer().open_private(algorithm, &private_key);
        let signature = opened.and_then(|key| key.sign(message));
        signature.map_err(|_| CryptoFailure)
    }

    fn verify(
        &self,
        algorithm: HeadAlgorithm,
        public_jwk: &Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure> {
        let numbers = read_public_numbers(algorithm, public_jwk).ok_or(CryptoFailure)?;
        let algorithm = find_provider_algorithm(algorithm);
        let opened = self.provider.signer().open_public(algorithm, &numbers);
        let verified = opened.and_then(|key| key.verify(message, signature));
        verified.map_err(|_| CryptoFailure)
    }
}

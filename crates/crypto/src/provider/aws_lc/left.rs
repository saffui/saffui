//! What AWS-LC leaves to OpenSSL.

use secrecy::SecretBox;

use crate::provider::openssl::OpenSslProvider;
use crate::provider::{
    CbcProvider, ConcatKdfInfo, CryptoConfig, CryptoProvider, HashAlg, KeyStoreProvider,
    KeyTransportProvider, LegacyDigestProvider, PqKemProvider, Result, XofAlg,
};

/// The provider of OpenSSL, reached through what `leave_to_openssl` writes alone.
pub(super) struct LeftToOpenSsl(OpenSslProvider);

impl LeftToOpenSsl {
    pub(super) fn new(config: &CryptoConfig) -> Result<Self> {
        OpenSslProvider::new(config).map(Self)
    }
}

/// Writes each call that OpenSSL answers and, from the same line, the name a node
/// tells it by.
macro_rules! leave_to_openssl {
    ($($told:literal: fn $call:ident(&$this:ident $(, $given:ident: $of:ty)*) -> $answer:ty {
        $asked:expr
    })+) => {
        impl LeftToOpenSsl {
            pub(super) const NAMES: &'static [&'static str] = &[$($told),+];

            $(pub(super) fn $call(&$this $(, $given: $of)*) -> $answer {
                $asked
            })+
        }
    };
}

leave_to_openssl! {
    "AES-CBC": fn cbc(&self) -> &dyn CbcProvider {
        self.0.cbc()
    }
    "RSA-OAEP": fn key_transport(&self) -> &dyn KeyTransportProvider {
        self.0.key_transport()
    }
    "ML-KEM": fn pq_kem(&self) -> &dyn PqKemProvider {
        self.0.pq_kem()
    }
    "SHAKE": fn xof(&self, alg: XofAlg, data: &[u8], len: usize) -> Result<Vec<u8>> {
        self.0.digest().xof(alg, data, len)
    }
    "the concatenation KDF": fn concat_kdf(
        &self,
        hash: HashAlg,
        z: &SecretBox<Vec<u8>>,
        info: ConcatKdfInfo<'_>,
        len: usize
    ) -> Result<SecretBox<Vec<u8>>> {
        self.0.kdf().concat_kdf(hash, z, info, len)
    }
    "the digests of imported passwords": fn legacy_digest(&self) -> &dyn LegacyDigestProvider {
        self.0.legacy_digest()
    }
    "the key store": fn key_store(&self) -> &dyn KeyStoreProvider {
        self.0.key_store()
    }
}

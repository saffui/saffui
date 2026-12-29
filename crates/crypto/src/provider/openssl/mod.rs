pub mod aead;
pub mod cbc;
pub mod digest;
pub(crate) mod fips;
pub mod hashing;
pub mod hmac;
pub mod kdf;
pub mod key_store;
pub mod key_transport;
pub mod legacy_digest;
pub mod password;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod pq;
pub mod rand;
pub mod signer;

use crate::provider::{
    AeadProvider, CbcProvider, CryptoConfig, CryptoError, CryptoProvider, DigestProvider,
    HmacProvider, KdfProvider, KeyStoreProvider, KeyTransportProvider, LegacyDigestProvider,
    PasswordProvider, RandProvider, Result, SignerProvider,
};

use aead::OpenSslAead;
use cbc::OpenSslCbc;
use hashing::OpenSslDigest;
use hmac::OpenSslHmac;
use kdf::OpenSslKdf;
use key_store::SoftwareKeyStore;
use key_transport::OpenSslKeyTransport;
use legacy_digest::OpenSslLegacyDigest;
use password::Argon2Passwords;
use pq::OpenSslMlKem;
use rand::OpenSslRand;
use signer::OpenSslSigner;

/// The backend behind the seam: every sub-provider, assembled once.
///
/// The composition root builds one of these and shares it; nothing else in the
/// workspace needs to name a sub-module again.
pub struct OpenSslProvider {
    hmac: OpenSslHmac,
    aead: OpenSslAead,
    cbc: OpenSslCbc,
    key_transport: OpenSslKeyTransport,
    signer: OpenSslSigner,
    kdf: OpenSslKdf,
    rand: OpenSslRand,
    password: Argon2Passwords,
    key_store: Box<dyn KeyStoreProvider>,
    legacy_digest: OpenSslLegacyDigest,
    digest: OpenSslDigest,
    pq_kem: OpenSslMlKem,
}

impl OpenSslProvider {
    /// Build a provider from configuration.
    ///
    /// With `fips_required` set, a process whose opening did not take the FIPS
    /// module is refused.
    pub(crate) fn new(config: &CryptoConfig) -> Result<Self> {
        if config.fips_required && !fips::is_module_taken() {
            return Err(CryptoError::FipsUnavailable);
        }

        Ok(Self {
            hmac: OpenSslHmac,
            aead: OpenSslAead,
            cbc: OpenSslCbc,
            key_transport: OpenSslKeyTransport,
            signer: OpenSslSigner,
            kdf: OpenSslKdf,
            rand: OpenSslRand,
            password: Argon2Passwords(&OpenSslRand),
            key_store: Self::key_store(config)?,
            legacy_digest: OpenSslLegacyDigest,
            digest: OpenSslDigest,
            pq_kem: OpenSslMlKem,
        })
    }

    /// The key store the configuration asks for.
    ///
    /// A token is used only when one is configured. There is no discovery and
    /// no fallback: a deployment that meant to hold its private keys in
    /// hardware and silently got the software store would believe something
    /// about those keys that is not true, and nothing later would say so.
    fn key_store(config: &CryptoConfig) -> Result<Box<dyn KeyStoreProvider>> {
        if let Some(token) = &config.pkcs11 {
            // A build without the backend cannot honour a configured token, and
            // quietly using the software store instead would put the private
            // keys in process memory for a deployment that asked for hardware.
            #[cfg(not(feature = "pkcs11"))]
            {
                let _ = token;
                return Err(CryptoError::UnsupportedAlgorithm);
            }

            #[cfg(feature = "pkcs11")]
            return Ok(Box::new(pkcs11::Pkcs11KeyStore::new(token)?));
        }

        Ok(Box::new(SoftwareKeyStore::new()))
    }
}

impl CryptoProvider for OpenSslProvider {
    fn name(&self) -> &str {
        "openssl"
    }

    fn version(&self) -> &str {
        openssl::version::version()
    }

    fn is_fips_enabled(&self) -> bool {
        fips::is_module_taken()
    }

    fn left_to_openssl(&self) -> &'static [&'static str] {
        &[]
    }

    fn hmac(&self) -> &dyn HmacProvider {
        &self.hmac
    }
    fn aead(&self) -> &dyn AeadProvider {
        &self.aead
    }
    fn cbc(&self) -> &dyn CbcProvider {
        &self.cbc
    }
    fn key_transport(&self) -> &dyn KeyTransportProvider {
        &self.key_transport
    }
    fn signer(&self) -> &dyn SignerProvider {
        &self.signer
    }
    fn kdf(&self) -> &dyn KdfProvider {
        &self.kdf
    }
    fn rand(&self) -> &dyn RandProvider {
        &self.rand
    }
    fn password(&self) -> &dyn PasswordProvider {
        &self.password
    }
    fn key_store(&self) -> &dyn KeyStoreProvider {
        self.key_store.as_ref()
    }
    fn legacy_digest(&self) -> &dyn LegacyDigestProvider {
        &self.legacy_digest
    }
    fn digest(&self) -> &dyn DigestProvider {
        &self.digest
    }

    fn pq_kem(&self) -> &dyn crate::provider::PqKemProvider {
        &self.pq_kem
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use secrecy::{ExposeSecret, SecretBox};

    use crate::provider::{AeadAlg, HashAlg, HmacAlg};

    /// One operation through every accessor, behind the trait object.
    ///
    /// The slices tested each sub-provider on its own type. This is the only
    /// test that exercises them the way callers will, through `&dyn
    /// CryptoProvider`, so a wiring mistake in an accessor shows here and
    /// nowhere else.
    #[test]
    fn every_accessor_reaches_a_working_provider() {
        let provider = OpenSslProvider::new(&CryptoConfig::default()).unwrap();
        let provider: &dyn CryptoProvider = &provider;

        assert_eq!(provider.name(), "openssl");
        assert!(!provider.is_fips_enabled());

        let key = SecretBox::new(Box::new(vec![0x5a; 32]));
        let tag = provider.hmac().hmac(HmacAlg::Hs256, &key, b"data").unwrap();
        assert!(
            provider
                .hmac()
                .verify(HmacAlg::Hs256, &key, b"data", &tag)
                .unwrap()
        );

        let nonce = [0x2b; 12];
        let sealed = provider
            .aead()
            .encrypt(AeadAlg::A256Gcm, &key, &nonce, b"", b"plain")
            .unwrap();
        assert_eq!(
            provider
                .aead()
                .decrypt(AeadAlg::A256Gcm, &key, &nonce, b"", &sealed)
                .unwrap(),
            b"plain"
        );

        let okm = provider
            .kdf()
            .hkdf(HashAlg::Sha256, &key, None, b"info", 32)
            .unwrap();
        assert_eq!(okm.expose_secret().len(), 32);

        let mut buf = [0u8; 16];
        provider.rand().fill(&mut buf).unwrap();

        let alg = crate::provider::SignAlg::Es256;
        let (private, public) = provider.signer().generate(alg).unwrap();
        let opened = provider.signer().open_private(alg, &private).unwrap();
        let signature = opened.sign(b"data").unwrap();
        let read = provider.signer().open_public(alg, &public).unwrap();
        assert!(read.verify(b"data", &signature).unwrap());

        assert_eq!(
            provider
                .legacy_digest()
                .digest(crate::provider::LegacyDigest::Sha256, b"")
                .unwrap()
                .len(),
            32
        );

        let password = SecretBox::new(Box::new("secret".to_string()));
        let stored = provider
            .password()
            .hash(&password, crate::provider::Argon2Params::default())
            .unwrap();
        assert!(provider.password().verify(&password, &stored).unwrap());
    }

    /// A token configured into a build that cannot honour it is refused.
    ///
    /// Falling back to the software store would put the private keys in process
    /// memory for a deployment that asked for hardware, and nothing later would
    /// say so.
    #[cfg(not(feature = "pkcs11"))]
    #[test]
    fn a_token_without_the_backend_is_refused() {
        use secrecy::SecretBox;

        let config = CryptoConfig {
            fips_required: false,
            pkcs11: Some(crate::provider::Pkcs11Config {
                module: "/opt/lib/token.so".to_string(),
                slot: None,
                pin: SecretBox::new(Box::new("1234".to_string())),
            }),
        };

        assert!(OpenSslProvider::new(&config).is_err());
    }
}

//! AWS-LC, linked into the binary, through `aws-lc-rs`.

pub(super) mod aead;
mod hashing;
pub(super) mod hmac;
mod kdf;
mod left;
pub(super) mod rand;
pub mod signer;

use aead::AwsLcAead;
use hmac::AwsLcHmac;
use left::LeftToOpenSsl;
use rand::AwsLcRand;
use signer::AwsLcSigner;

use crate::provider::openssl::password::Argon2Passwords;
use crate::provider::{
    AeadProvider, CbcProvider, CryptoConfig, CryptoProvider, DigestProvider, HmacProvider,
    KdfProvider, KeyStoreProvider, KeyTransportProvider, LegacyDigestProvider, PasswordProvider,
    PqKemProvider, RandProvider, Result, SignerProvider,
};

/// The AWS-LC that the `aws-lc-sys` of Cargo.lock carries.
pub(crate) const VERSION: &str = "5.16.0";

/// All that a node asks of the library it chose, answered by AWS-LC. What `left`
/// names goes to OpenSSL, and nothing AWS-LC refuses is asked again there.
pub struct AwsLcProvider {
    left: LeftToOpenSsl,
}

impl AwsLcProvider {
    pub(crate) fn new(config: &CryptoConfig) -> Result<Self> {
        let left = LeftToOpenSsl::new(config)?;
        Ok(Self { left })
    }
}

impl CryptoProvider for AwsLcProvider {
    fn name(&self) -> &str {
        "aws-lc"
    }
    fn version(&self) -> &str {
        aws_lc_rs::awslc_version()
    }
    fn is_fips_enabled(&self) -> bool {
        false
    }
    fn left_to_openssl(&self) -> &'static [&'static str] {
        LeftToOpenSsl::NAMES
    }

    fn hmac(&self) -> &dyn HmacProvider {
        &AwsLcHmac
    }
    fn aead(&self) -> &dyn AeadProvider {
        &AwsLcAead
    }
    fn signer(&self) -> &dyn SignerProvider {
        &AwsLcSigner
    }
    fn rand(&self) -> &dyn RandProvider {
        &AwsLcRand
    }
    fn password(&self) -> &dyn PasswordProvider {
        &Argon2Passwords(&AwsLcRand)
    }
    fn digest(&self) -> &dyn DigestProvider {
        self
    }
    fn kdf(&self) -> &dyn KdfProvider {
        self
    }

    fn cbc(&self) -> &dyn CbcProvider {
        self.left.cbc()
    }
    fn key_transport(&self) -> &dyn KeyTransportProvider {
        self.left.key_transport()
    }
    fn key_store(&self) -> &dyn KeyStoreProvider {
        self.left.key_store()
    }
    fn legacy_digest(&self) -> &dyn LegacyDigestProvider {
        self.left.legacy_digest()
    }
    fn pq_kem(&self) -> &dyn PqKemProvider {
        self.left.pq_kem()
    }
}

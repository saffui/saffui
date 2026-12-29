use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac::{
    HMAC_SHA1_FOR_LEGACY_USE_ONLY, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512, Key, sign_to_buffer,
};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::provider::{CryptoError, HashAlg, HmacAlg, HmacProvider, Result};

/// The HMAC of AWS-LC, over SHA-1 and SHA-2: it carries none over SHA-3.
pub struct AwsLcHmac;

impl HmacProvider for AwsLcHmac {
    fn hmac_with_hash(
        &self,
        hash: HashAlg,
        key: &SecretBox<Vec<u8>>,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let algorithm = match hash {
            HashAlg::Sha1 => HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            HashAlg::Sha256 => HMAC_SHA256,
            HashAlg::Sha384 => HMAC_SHA384,
            HashAlg::Sha512 => HMAC_SHA512,
            HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512 => {
                return Err(CryptoError::UnsupportedAlgorithm);
            }
        };
        // OpenSSL takes no empty key: neither does this.
        if key.expose_secret().is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        let mut tag = vec![0; hash.output_len()];
        sign_to_buffer(&Key::new(algorithm, key.expose_secret()), data, &mut tag)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(tag)
    }

    fn verify(
        &self,
        alg: HmacAlg,
        key: &SecretBox<Vec<u8>>,
        data: &[u8],
        tag: &[u8],
    ) -> Result<bool> {
        let expected = Zeroizing::new(self.hmac(alg, key, data)?);
        // The lengths first, then in constant time.
        Ok(verify_slices_are_equal(&expected, tag).is_ok())
    }
}

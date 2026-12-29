use std::num::NonZeroU32;

use aws_lc_rs::{hkdf, pbkdf2};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};

use super::AwsLcProvider;
use crate::provider::{ConcatKdfInfo, CryptoError, HashAlg, KdfProvider, Result};

/// The length of a derived key, as `aws-lc-rs` asks for it.
struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF and PBKDF2 of AWS-LC, over SHA-1 and SHA-2: it carries neither over SHA-3.
impl KdfProvider for AwsLcProvider {
    fn hkdf(
        &self,
        hash: HashAlg,
        ikm: &SecretBox<Vec<u8>>,
        salt: Option<&[u8]>,
        info: &[u8],
        len: usize,
    ) -> Result<SecretBox<Vec<u8>>> {
        let algorithm = match hash {
            HashAlg::Sha1 => hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY,
            HashAlg::Sha256 => hkdf::HKDF_SHA256,
            HashAlg::Sha384 => hkdf::HKDF_SHA384,
            HashAlg::Sha512 => hkdf::HKDF_SHA512,
            HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512 => {
                return Err(CryptoError::UnsupportedAlgorithm);
            }
        };
        // No salt is one of zeros (RFC 5869, 2.2), and so is an empty one: HMAC
        // pads its key with zeros.
        let salt = hkdf::Salt::new(algorithm, salt.unwrap_or_default());
        let key = salt.extract(ikm.expose_secret());
        // It refuses a length past the 255 blocks its counter tells apart.
        let info = [info];
        let expanded = key.expand(&info, Length(len));
        let expanded = expanded.map_err(|_| CryptoError::InvalidParams)?;
        let mut derived = SecretBox::new(Box::new(vec![0; len]));
        let filled = expanded.fill(derived.expose_secret_mut());
        filled.map_err(|_| CryptoError::OperationFailed)?;
        Ok(derived)
    }

    fn concat_kdf(
        &self,
        hash: HashAlg,
        z: &SecretBox<Vec<u8>>,
        info: ConcatKdfInfo<'_>,
        len: usize,
    ) -> Result<SecretBox<Vec<u8>>> {
        self.left.concat_kdf(hash, z, info, len)
    }

    fn pbkdf2_hmac(
        &self,
        hash: HashAlg,
        passphrase: &SecretBox<String>,
        salt: &[u8],
        iterations: u32,
        len: usize,
    ) -> Result<SecretBox<Vec<u8>>> {
        let iterations = NonZeroU32::new(iterations).ok_or(CryptoError::InvalidParams)?;
        let algorithm = match hash {
            HashAlg::Sha1 => pbkdf2::PBKDF2_HMAC_SHA1,
            HashAlg::Sha256 => pbkdf2::PBKDF2_HMAC_SHA256,
            HashAlg::Sha384 => pbkdf2::PBKDF2_HMAC_SHA384,
            HashAlg::Sha512 => pbkdf2::PBKDF2_HMAC_SHA512,
            HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512 => {
                return Err(CryptoError::UnsupportedAlgorithm);
            }
        };
        let mut derived = SecretBox::new(Box::new(vec![0; len]));
        let secret = passphrase.expose_secret().as_bytes();
        pbkdf2::derive(
            algorithm,
            iterations,
            salt,
            secret,
            derived.expose_secret_mut(),
        );
        Ok(derived)
    }
}

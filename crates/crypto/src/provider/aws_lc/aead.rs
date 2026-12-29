use std::mem;

#[cfg(feature = "chacha20")]
use aws_lc_rs::aead::CHACHA20_POLY1305;
use aws_lc_rs::aead::{
    AES_128_GCM, AES_192_GCM, AES_256_GCM, Aad, Algorithm, LessSafeKey, Nonce, UnboundKey,
};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::provider::{AeadAlg, AeadProvider, CryptoError, Result};

pub struct AwsLcAead;

fn find_cipher(alg: AeadAlg) -> &'static Algorithm {
    match alg {
        AeadAlg::A128Gcm => &AES_128_GCM,
        AeadAlg::A192Gcm => &AES_192_GCM,
        AeadAlg::A256Gcm => &AES_256_GCM,
        #[cfg(feature = "chacha20")]
        AeadAlg::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    }
}

/// The key, and the nonce it seals or opens under, which its caller chose. Each is
/// refused at any other length than its own.
fn open_key(alg: AeadAlg, key: &SecretBox<Vec<u8>>, nonce: &[u8]) -> Result<(LessSafeKey, Nonce)> {
    let key = UnboundKey::new(find_cipher(alg), key.expose_secret());
    let key = LessSafeKey::new(key.map_err(|_| CryptoError::InvalidKey)?);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::InvalidParams)?;
    Ok((key, nonce))
}

impl AeadProvider for AwsLcAead {
    fn encrypt(
        &self,
        alg: AeadAlg,
        key: &SecretBox<Vec<u8>>,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let (key, nonce) = open_key(alg, key, nonce)?;
        let mut sealed = Vec::with_capacity(plaintext.len() + alg.tag_len());
        // The ciphertext and its tag after it: the plaintext is never copied.
        key.seal_out_of_place_append(nonce, Aad::from(aad), plaintext, &[], &mut sealed)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(sealed)
    }

    fn decrypt(
        &self,
        alg: AeadAlg,
        key: &SecretBox<Vec<u8>>,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let (key, nonce) = open_key(alg, key, nonce)?;
        let body = ciphertext.len().checked_sub(alg.tag_len());
        let (body, tag) = ciphertext.split_at(body.ok_or(CryptoError::InvalidParams)?);
        // Erased where the tag is refused, which is known once all is decrypted.
        let mut opened = Zeroizing::new(vec![0; body.len()]);
        key.open_separate_gather(nonce, Aad::from(aad), body, tag, &mut opened)
            .map_err(|_| CryptoError::OperationFailed)?;
        Ok(mem::take(&mut *opened))
    }
}

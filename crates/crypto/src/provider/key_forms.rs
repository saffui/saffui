//! The forms a private key is kept in at rest, whichever library made it.

use crate::provider::{CryptoError, PrivateKey, Result};

/// The `AlgorithmIdentifier` of an RSA key held to PSS (RFC 4055, 3.1): its
/// digest, the same digest under MGF1, and a salt as long as the digest.
pub(super) fn write_pss_identifier(digest: u8, len: u8) -> Vec<u8> {
    let pkcs1 = |arc| [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, arc];
    let sha2 = [0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, digest];
    [
        &[0x30, 61][..],
        &pkcs1(10), // id-RSASSA-PSS
        &[0x30, 48, 0xa0, 13],
        &sha2,
        &[0xa1, 26, 0x30, 24],
        &pkcs1(8), // id-mgf1
        &sha2,
        &[0xa2, 3, 2, 1, len],
    ]
    .concat()
}

/// PKCS#8 version 0 around an `RSAPrivateKey`, whose lengths take two bytes from
/// 2048 bits on: in one buffer of its size, so that no copy is left behind.
pub(super) fn wrap_rsa_key(identifier: &[u8], rsa_key: &[u8]) -> Result<PrivateKey> {
    let write_len = |len: usize| {
        let len = u16::try_from(len).map_err(|_| CryptoError::OperationFailed)?;
        Ok::<_, CryptoError>(len.to_be_bytes())
    };
    let body = 3 + identifier.len() + 4 + rsa_key.len();
    let (outer, inner) = (write_len(body)?, write_len(rsa_key.len())?);
    let mut der = Vec::with_capacity(4 + body);
    der.extend_from_slice(&[0x30, 0x82, outer[0], outer[1], 2, 1, 0]);
    der.extend_from_slice(identifier);
    der.extend_from_slice(&[4, 0x82, inner[0], inner[1]]);
    der.extend_from_slice(rsa_key);
    Ok(PrivateKey::from_der(der))
}

/// The `RSAPrivateKey` in a PKCS#8 version 0 that names its algorithm by
/// `identifier`, to the byte, and holds nothing else.
#[cfg(feature = "aws-lc")]
pub(super) fn unwrap_rsa_key<'a>(identifier: &[u8], der: &'a [u8]) -> Option<&'a [u8]> {
    fn read_body(tag: u8, der: &[u8]) -> Option<&[u8]> {
        let (head, body) = der.split_first_chunk::<4>()?;
        let len = u16::try_from(body.len()).ok()?.to_be_bytes();
        (*head == [tag, 0x82, len[0], len[1]]).then_some(body)
    }
    let key = read_body(0x30, der)?.strip_prefix(&[2, 1, 0])?;
    read_body(4, key.strip_prefix(identifier)?)
}

/// The length of an ML-DSA seed, whatever the set (FIPS 204, 5.1).
pub(super) const SEED_LEN: usize = 32;

/// What stands before the seed in the PKCS#8 of a seed alone (RFC 9881, 6).
pub(super) fn write_seed_head(arc: u8) -> Vec<u8> {
    let identifier = [0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, arc];
    [&[0x30, 52, 2, 1, 0][..], &identifier, &[4, 34, 0x80, 32]].concat()
}

/// The seed of the PKCS#8 of a seed alone, of a key of the set `arc`.
pub(super) fn read_seed(arc: u8, der: &[u8]) -> Option<&[u8]> {
    let seed = der.strip_prefix(&write_seed_head(arc)[..])?;
    (seed.len() == SEED_LEN).then_some(seed)
}

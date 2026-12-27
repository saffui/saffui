use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;

use crate::provider::{CryptoError, Result};

/// A raw `r‖s` ECDSA signature re-encoded as the DER the signer verifies.
///
/// A JWS, a PKCS#11 token and an XML signature write the two halves side by
/// side, equal and fixed by the curve. An empty or odd length is no signature
/// from any curve, and is refused rather than split.
pub fn der_from_raw_signature(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(CryptoError::OperationFailed);
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let signature = EcdsaSig::from_private_components(
        BigNum::from_slice(r).map_err(|_| CryptoError::OperationFailed)?,
        BigNum::from_slice(s).map_err(|_| CryptoError::OperationFailed)?,
    )
    .map_err(|_| CryptoError::OperationFailed)?;
    signature.to_der().map_err(|_| CryptoError::OperationFailed)
}

/// The raw `r || s` a JWS carries, from the DER OpenSSL signs in: each half takes
/// `half_len` bytes, zeros in front.
pub fn raw_from_der_signature(der: &[u8], half_len: usize) -> Result<Vec<u8>> {
    let width = i32::try_from(half_len).map_err(|_| CryptoError::InvalidParams)?;
    let split = || {
        let signature = EcdsaSig::from_der(der)?;
        let mut raw = signature.r().to_vec_padded(width)?;
        raw.extend(signature.s().to_vec_padded(width)?);
        Ok::<_, ErrorStack>(raw)
    };
    split().map_err(|_| CryptoError::OperationFailed)
}

#[cfg(test)]
mod tests {
    use super::{der_from_raw_signature, raw_from_der_signature};

    /// Each half keeps its length whatever its first bytes, and a length no
    /// curve writes is refused both ways.
    #[test]
    fn a_signature_keeps_its_halves_from_one_form_to_the_other() {
        for short in [0, 32] {
            // One half starts with zeros, which DER drops; the other with a bit
            // that DER would read as a sign.
            let mut raw = [0x91_u8; 64];
            raw[short..short + 3].fill(0);

            let der = der_from_raw_signature(&raw).expect("DER");
            assert_eq!(der[0], 0x30, "a sequence");
            assert_eq!(raw_from_der_signature(&der, 32).expect("raw"), raw);
            assert!(raw_from_der_signature(&der, 31).is_err(), "halves too long");
            assert!(raw_from_der_signature(&raw, 32).is_err(), "not DER");
        }
        assert!(der_from_raw_signature(&[1; 63]).is_err());
        assert!(der_from_raw_signature(&[]).is_err());
    }
}

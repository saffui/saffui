use std::borrow::Cow;
use std::ops::RangeInclusive;

use aws_lc_rs::encoding::{AsDer, EcPrivateKeyRfc5915Der, Pkcs8V1Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    ECDSA_P521_SHA512_FIXED_SIGNING, ED25519, ED25519_PUBLIC_KEY_LEN, EcdsaKeyPair,
    EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
    ML_DSA_87_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384,
    RSA_PSS_SHA512, RsaKeyPair, RsaParameters, RsaPublicKeyComponents, RsaSignatureEncoding,
    VerificationAlgorithm,
};
use openssl::pkey::PKey;

use crate::provider::key_forms::{
    read_seed, unwrap_rsa_key, wrap_rsa_key, write_pss_identifier, write_seed_head,
};
use crate::provider::openssl::signer::{OpenSslSigner, write_public_numbers};
use crate::provider::{
    CryptoError, EcCurve, OpenedPrivate, OpenedPublic, OwnedPublicNumbers, PrivateKey,
    PublicNumbers, RSA_KEY_BITS, Result, SignAlg, SignerProvider,
};

/// The keys and signatures of AWS-LC. A private key is read in the form kept at
/// rest; an EC key in PKCS#8 version 0 too, with or without bytes after it.
///
/// A failure of the random generator stops the process: it is not returned.
pub struct AwsLcSigner;

/// `rsaEncryption`, its parameters null (RFC 8017, A.1).
const RSA_IDENTIFIER: [u8; 15] = [
    0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0,
];

/// What stands before the seed in the PKCS#8 version 0 of an Ed25519 key (RFC
/// 8410, 7).
const ED25519_HEAD: [u8; 16] = [
    0x30, 46, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 34, 4, 32,
];

/// The lengths of a modulus AWS-LC signs and verifies under, in bits.
const RSA_MODULUS_BITS: RangeInclusive<usize> = 2048..=8192;

// `make_private` and `read_modulus` name this length their own way.
const _: () = assert!(RSA_KEY_BITS == 3072);

/// What the two libraries sign for each other before a key is given out.
const PROBE: &[u8] = b"a key that two libraries read";

/// The type of key an algorithm signs with, and how it signs and verifies.
enum Family {
    /// Its private key is kept under `identifier`, which names the padding.
    Rsa {
        identifier: Vec<u8>,
        signs: &'static RsaSignatureEncoding,
        verifies: &'static RsaParameters,
    },
    Ec(EcCurve, &'static EcdsaSigningAlgorithm),
    Ed25519,
    /// And the last arc of the identifier of its set.
    MlDsa(&'static PqdsaSigningAlgorithm, u8),
}

fn find_family(alg: SignAlg) -> Family {
    let pkcs1 = |signs, verifies| Family::Rsa {
        identifier: RSA_IDENTIFIER.to_vec(),
        signs,
        verifies,
    };
    let pss = |digest, len, signs, verifies| Family::Rsa {
        identifier: write_pss_identifier(digest, len),
        signs,
        verifies,
    };
    match alg {
        SignAlg::Rs256 => pkcs1(&RSA_PKCS1_SHA256, &RSA_PKCS1_2048_8192_SHA256),
        SignAlg::Rs384 => pkcs1(&RSA_PKCS1_SHA384, &RSA_PKCS1_2048_8192_SHA384),
        SignAlg::Rs512 => pkcs1(&RSA_PKCS1_SHA512, &RSA_PKCS1_2048_8192_SHA512),
        SignAlg::Ps256 => pss(1, 32, &RSA_PSS_SHA256, &RSA_PSS_2048_8192_SHA256),
        SignAlg::Ps384 => pss(2, 48, &RSA_PSS_SHA384, &RSA_PSS_2048_8192_SHA384),
        SignAlg::Ps512 => pss(3, 64, &RSA_PSS_SHA512, &RSA_PSS_2048_8192_SHA512),
        SignAlg::Es256 => Family::Ec(EcCurve::P256, &ECDSA_P256_SHA256_FIXED_SIGNING),
        SignAlg::Es384 => Family::Ec(EcCurve::P384, &ECDSA_P384_SHA384_FIXED_SIGNING),
        SignAlg::Es512 => Family::Ec(EcCurve::P521, &ECDSA_P521_SHA512_FIXED_SIGNING),
        SignAlg::EdDsa => Family::Ed25519,
        SignAlg::MlDsa44 => Family::MlDsa(&ML_DSA_44_SIGNING, 17),
        SignAlg::MlDsa65 => Family::MlDsa(&ML_DSA_65_SIGNING, 18),
        SignAlg::MlDsa87 => Family::MlDsa(&ML_DSA_87_SIGNING, 19),
    }
}

enum HeldKey {
    Rsa(RsaKeyPair, &'static RsaSignatureEncoding),
    Ec(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    MlDsa(PqdsaKeyPair),
}

struct AwsLcPrivate {
    alg: SignAlg,
    key: HeldKey,
}

/// AWS-LC gives one answer to a signature that does not hold and to a failure of
/// its own: under a key that was read, both are a no here.
struct AwsLcPublic {
    alg: SignAlg,
    key: ParsedPublicKey,
}

/// Whether an EC key says the curve it is on. Where SEC 1 does not, AWS-LC takes
/// the one it is asked for, and OpenSSL refuses the key.
fn names_its_curve(curve: EcCurve, der: &[u8]) -> bool {
    let start = if der.get(1) == Some(&0x81) { 3 } else { 2 };
    // Version 0 is PKCS#8, whose identifier names it. In SEC 1 the parameters
    // follow a private number as long as a coordinate (RFC 5915, 3).
    der.get(start + 2) == Some(&0) || der.get(start + 5 + curve.coordinate_len()) == Some(&0xa0)
}

fn read_private(alg: SignAlg, der: &[u8]) -> Option<HeldKey> {
    Some(match find_family(alg) {
        Family::Rsa {
            identifier, signs, ..
        } => {
            let rsa_key = unwrap_rsa_key(&identifier, der)?;
            HeldKey::Rsa(RsaKeyPair::from_der(rsa_key).ok()?, signs)
        }
        Family::Ec(curve, signs) => {
            if !names_its_curve(curve, der) {
                return None;
            }
            HeldKey::Ec(EcdsaKeyPair::from_private_key_der(signs, der).ok()?)
        }
        Family::Ed25519 => {
            let seed = der.strip_prefix(&ED25519_HEAD)?;
            HeldKey::Ed25519(Ed25519KeyPair::from_seed_unchecked(seed).ok()?)
        }
        Family::MlDsa(signs, arc) => {
            HeldKey::MlDsa(PqdsaKeyPair::from_seed(signs, read_seed(arc, der)?).ok()?)
        }
    })
}

/// A fresh private key in the form kept at rest for `alg`: every buffer it goes
/// through is erased as it is dropped.
fn make_private(alg: SignAlg) -> Option<PrivateKey> {
    let der = match find_family(alg) {
        Family::Rsa { identifier, .. } => {
            let key = RsaKeyPair::generate(KeySize::Rsa3072).ok()?;
            let written: Pkcs8V1Der = key.as_der().ok()?;
            let rsa_key = unwrap_rsa_key(&RSA_IDENTIFIER, written.as_ref())?;
            return wrap_rsa_key(&identifier, rsa_key).ok();
        }
        Family::Ec(_, signs) => {
            let key = EcdsaKeyPair::generate(signs).ok()?;
            let written: EcPrivateKeyRfc5915Der = key.private_key().as_der().ok()?;
            written.as_ref().to_vec()
        }
        Family::Ed25519 => {
            let written: Pkcs8V1Der = Ed25519KeyPair::generate().ok()?.as_der().ok()?;
            written.as_ref().to_vec()
        }
        Family::MlDsa(signs, arc) => {
            let seed = PqdsaKeyPair::generate(signs).ok()?.seed().ok()?;
            [&write_seed_head(arc), seed.as_ref()].concat()
        }
    };
    Some(PrivateKey::from_der(der))
}

/// The modulus of the `RSAPublicKey` (RFC 8017, A.1.1) of a key `make_private`
/// made: 3072 bits, under the exponent 65537.
fn read_modulus(der: &[u8]) -> Option<&[u8]> {
    let modulus = der.strip_prefix(&[0x30, 0x82, 1, 0x8a, 2, 0x82, 1, 0x81, 0])?;
    let modulus = modulus.strip_suffix(&[2, 3, 1, 0, 1])?;
    (modulus.len() == 384).then_some(modulus)
}

/// The numbers of the public half of a key `make_private` made.
fn write_numbers(alg: SignAlg, key: &HeldKey) -> Option<OwnedPublicNumbers> {
    let own = |number: &[u8]| Cow::Owned(number.to_vec());
    Some(match key {
        HeldKey::Rsa(key, _) => PublicNumbers::Rsa {
            n: own(read_modulus(key.public_key().as_ref())?),
            e: own(&[1, 0, 1]),
        },
        HeldKey::Ec(key) => {
            let curve = alg.curve()?;
            let point = key.public_key().as_ref().strip_prefix(&[4])?;
            let (x, y) = point.split_at_checked(curve.coordinate_len())?;
            let (x, y) = (own(x), own(y));
            PublicNumbers::Ec { curve, x, y }
        }
        HeldKey::Ed25519(key) => PublicNumbers::Ed25519 {
            x: own(key.public_key().as_ref()),
        },
        HeldKey::MlDsa(key) => PublicNumbers::MlDsa {
            public: own(key.public_key().as_ref()),
        },
    })
}

/// The numbers OpenSSL finds in the public half of a private key.
fn read_in_openssl(alg: SignAlg, key: &PrivateKey) -> Option<OwnedPublicNumbers> {
    let key = PKey::private_key_from_der(key.der()).ok()?;
    write_public_numbers(alg, &key).ok()
}

/// Whether AWS-LC and `other` each verify what the other signs under a pair.
fn verify_across(
    alg: SignAlg,
    (private, public): (&PrivateKey, &OwnedPublicNumbers),
    other: &dyn SignerProvider,
) -> Result<bool> {
    let here: &dyn SignerProvider = &AwsLcSigner;
    for (signer, verifier) in [(here, other), (other, here)] {
        let signature = signer.open_private(alg, private)?.sign(PROBE)?;
        if !verifier
            .open_public(alg, public)?
            .verify(PROBE, &signature)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A pair both libraries read alike from the bytes of its private half: the
/// numbers `read` finds in it, and what `other` signs and verifies under it.
fn make_pair(
    alg: SignAlg,
    read: impl Fn(SignAlg, &PrivateKey) -> Option<OwnedPublicNumbers>,
    other: &dyn SignerProvider,
) -> Result<(PrivateKey, OwnedPublicNumbers)> {
    let make = || {
        let private = make_private(alg)?;
        let public = write_numbers(alg, &read_private(alg, private.der())?)?;
        Some((private, public))
    };
    let (private, public) = make().ok_or(CryptoError::OperationFailed)?;
    let there = read(alg, &private);
    // By its age or by a setting, an OpenSSL may read no key of ML-DSA: it serves none.
    if there.is_none() && alg.key_type() == "AKP" {
        return Err(CryptoError::UnsupportedAlgorithm);
    }
    let alike = there.as_ref() == Some(&public)
        && verify_across(alg, (&private, &public), other).unwrap_or(false);
    alike
        .then_some((private, public))
        .ok_or(CryptoError::OperationFailed)
}

/// Reads the numbers of an RSA key, the zeros in front of them aside: AWS-LC
/// refuses those zeros, and tells a length out of its bounds at each signature.
fn read_rsa_key(verifies: &'static RsaParameters, n: &[u8], e: &[u8]) -> Option<ParsedPublicKey> {
    let count_zeros = |number: &[u8]| number.iter().take_while(|byte| **byte == 0).count();
    let (n, e) = (&n[count_zeros(n)..], &e[count_zeros(e)..]);
    let bits = 8 * n.len() - n.first()?.leading_zeros() as usize;
    if !RSA_MODULUS_BITS.contains(&bits) {
        return None;
    }
    let key = RsaPublicKeyComponents { n, e };
    key.to_parsed_public_key(verifies).ok()
}

/// Reads a key from its raw form, of `len` bytes: in any other length AWS-LC
/// looks for a `SubjectPublicKeyInfo`.
fn read_raw_key(
    verifies: &'static dyn VerificationAlgorithm,
    len: usize,
    raw: &[u8],
) -> Option<ParsedPublicKey> {
    if raw.len() != len {
        return None;
    }
    ParsedPublicKey::new(verifies, raw).ok()
}

impl SignerProvider for AwsLcSigner {
    fn open_private(&self, alg: SignAlg, key: &PrivateKey) -> Result<Box<dyn OpenedPrivate>> {
        let key = read_private(alg, key.der()).ok_or(CryptoError::InvalidKey)?;
        Ok(Box::new(AwsLcPrivate { alg, key }))
    }

    fn open_public(&self, alg: SignAlg, key: &PublicNumbers<'_>) -> Result<Box<dyn OpenedPublic>> {
        let read = match (find_family(alg), key) {
            (Family::Rsa { verifies, .. }, PublicNumbers::Rsa { n, e }) => {
                read_rsa_key(verifies, n, e)
            }
            (Family::Ec(named, signs), PublicNumbers::Ec { curve, x, y }) if named == *curve => {
                let len = named.coordinate_len();
                if [x, y].iter().any(|one| one.len() != len) {
                    return Err(CryptoError::InvalidKey);
                }
                let point = [&[4], &x[..], y].concat();
                read_raw_key(signs.verification_algorithm(), 1 + 2 * len, &point)
            }
            (Family::Ed25519, PublicNumbers::Ed25519 { x }) => {
                read_raw_key(&ED25519, ED25519_PUBLIC_KEY_LEN, x)
            }
            (Family::MlDsa(signs, _), PublicNumbers::MlDsa { public }) => read_raw_key(
                signs.verification_algorithm(),
                signs.public_key_len(),
                public,
            ),
            _ => return Err(CryptoError::UnsupportedAlgorithm),
        };
        let key = read.ok_or(CryptoError::InvalidKey)?;
        Ok(Box::new(AwsLcPublic { alg, key }))
    }

    fn generate(&self, alg: SignAlg) -> Result<(PrivateKey, OwnedPublicNumbers)> {
        make_pair(alg, read_in_openssl, &OpenSslSigner)
    }
}

impl OpenedPrivate for AwsLcPrivate {
    fn algorithm(&self) -> SignAlg {
        self.alg
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        // It is ignored: the library draws its own numbers.
        let rng = SystemRandom::new();
        let signed = match &self.key {
            HeldKey::Rsa(key, padding) => {
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(*padding, &rng, data, &mut signature)
                    .map(|()| signature)
            }
            HeldKey::Ec(key) => key.sign(&rng, data).map(|signed| signed.as_ref().to_vec()),
            HeldKey::Ed25519(key) => key.try_sign(data).map(|signed| signed.as_ref().to_vec()),
            HeldKey::MlDsa(key) => {
                let mut signature = vec![0; key.algorithm().signature_len()];
                key.sign(data, &mut signature).map(|_| signature)
            }
        };
        signed.map_err(|_| CryptoError::OperationFailed)
    }
}

impl OpenedPublic for AwsLcPublic {
    fn algorithm(&self) -> SignAlg {
        self.alg
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<bool> {
        Ok(self.key.verify_sig(data, signature).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use openssl::error::ErrorStack;

    use super::*;
    use crate::provider::key_forms::SEED_LEN;
    use crate::provider::openssl::signer::tests::{
        KEYS_OF_ZEROS, assert_no_forgery_verifies, name_ml_dsa_key,
    };

    /// Whether the linked OpenSSL makes and reads the keys of `alg`: ML-DSA from
    /// 3.5 on. Told where it does not, for no pair is read by both then.
    fn is_read_by_both(alg: SignAlg) -> bool {
        let carried = alg.key_type() != "AKP" || openssl::version::number() >= 0x3050_0000;
        if !carried {
            println!("{alg} is not in {}", openssl::version::version());
            let refused = AwsLcSigner.generate(alg);
            assert!(matches!(refused, Err(CryptoError::UnsupportedAlgorithm)));
        }
        carried
    }

    #[test]
    fn both_libraries_find_the_same_numbers_in_a_key_of_either() {
        for alg in SignAlg::ALL.into_iter().filter(|alg| is_read_by_both(*alg)) {
            let makers: [&dyn SignerProvider; 2] = [&OpenSslSigner, &AwsLcSigner];
            for maker in makers {
                let (private, public) = maker.generate(alg).expect("a pair");
                let here = read_private(alg, private.der()).expect("a key");
                assert_eq!(write_numbers(alg, &here).as_ref(), Some(&public), "{alg}");
                assert_eq!(read_in_openssl(alg, &private), Some(public), "{alg}");
                assert!(ErrorStack::get().errors().is_empty(), "{alg}");
            }
        }
    }

    /// Of AWS-LC alone, whichever OpenSSL is linked.
    #[test]
    fn a_published_seed_gives_the_key_of_the_published_name() {
        let sets = [SignAlg::MlDsa44, SignAlg::MlDsa65, SignAlg::MlDsa87];
        for (alg, (arc, named)) in sets.into_iter().zip(KEYS_OF_ZEROS) {
            let der = [&write_seed_head(arc)[..], &[0; SEED_LEN]].concat();
            let key = read_private(alg, &der).expect("a key");
            let public = write_numbers(alg, &key).expect("its numbers");
            assert_eq!(name_ml_dsa_key(alg, &public), named, "{alg}");
            let signature = AwsLcPrivate { alg, key }.sign(PROBE).expect("a signature");
            let read = AwsLcSigner.open_public(alg, &public).expect("a key");
            assert!(read.verify(PROBE, &signature).expect("an answer"), "{alg}");
            assert!(!read.verify(b"other", &signature).expect("an answer"));
        }
    }

    /// OpenSSL, led to another key where one stands here.
    struct LedAstray {
        private: Option<PrivateKey>,
        public: Option<OwnedPublicNumbers>,
    }

    impl SignerProvider for LedAstray {
        fn open_private(&self, alg: SignAlg, key: &PrivateKey) -> Result<Box<dyn OpenedPrivate>> {
            OpenSslSigner.open_private(alg, self.private.as_ref().unwrap_or(key))
        }

        fn open_public(
            &self,
            alg: SignAlg,
            key: &PublicNumbers<'_>,
        ) -> Result<Box<dyn OpenedPublic>> {
            OpenSslSigner.open_public(alg, self.public.as_ref().unwrap_or(key))
        }

        fn generate(&self, alg: SignAlg) -> Result<(PrivateKey, OwnedPublicNumbers)> {
            OpenSslSigner.generate(alg)
        }
    }

    #[test]
    fn no_key_is_given_out_that_openssl_reads_another_way() {
        let algs = [SignAlg::Ps256, SignAlg::Es256, SignAlg::EdDsa];
        for alg in algs
            .into_iter()
            .chain([SignAlg::MlDsa44])
            .filter(|alg| is_read_by_both(*alg))
        {
            let (private, public) = OpenSslSigner.generate(alg).expect("a pair");
            let unread = make_pair(alg, |_, _| None, &OpenSslSigner);
            let of_others = make_pair(alg, |_, _| Some(public.clone()), &OpenSslSigner);
            let unserved = matches!(unread, Err(CryptoError::UnsupportedAlgorithm));
            assert_eq!(unserved, alg.key_type() == "AKP", "{alg}, unread");
            assert!(unserved || matches!(unread, Err(CryptoError::OperationFailed)));
            let failed = matches!(of_others, Err(CryptoError::OperationFailed));
            assert!(failed, "{alg}, of other numbers");

            let cross =
                |private, public| make_pair(alg, read_in_openssl, &LedAstray { private, public });
            assert!(cross(None, None).is_ok(), "{alg}");
            let no_key = PrivateKey::from_der([]);
            let no_numbers = PublicNumbers::Ed25519 { x: Cow::default() };
            for (why, made) in [
                ("signs under another key", cross(Some(private), None)),
                ("verifies under another key", cross(None, Some(public))),
                ("opens no private key", cross(Some(no_key), None)),
                ("opens no public key", cross(None, Some(no_numbers))),
            ] {
                let failed = matches!(made, Err(CryptoError::OperationFailed));
                assert!(failed, "{alg}, {why}");
            }
            assert!(ErrorStack::get().errors().is_empty(), "{alg}");
        }
    }

    #[test]
    fn whatever_is_no_signature_is_answered_no() {
        assert_no_forgery_verifies(&AwsLcSigner);
    }
}

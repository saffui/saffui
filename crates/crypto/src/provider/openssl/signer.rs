use std::borrow::Cow;

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::EcKey;
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::KeyType;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use zeroize::Zeroizing;

use crate::ecdsa::{der_from_raw_signature, raw_from_der_signature};
use crate::provider::openssl::digest::message_digest;
use crate::provider::{
    CryptoError, EcCurve, OpenedPrivate, OpenedPublic, OwnedPublicNumbers, PrivateKey,
    PublicNumbers, RSA_KEY_BITS, Result, SignAlg, SignerProvider,
};

/// What the library answers, its queue of errors emptied into the answer.
type Answer<T> = std::result::Result<T, ErrorStack>;

/// The shortest RSA modulus read (RFC 7518, 3.3 and 3.5).
const MIN_RSA_BITS: u32 = 2048;

pub struct OpenSslSigner;

struct OpenSslPrivate {
    alg: SignAlg,
    key: PKey<Private>,
}

struct OpenSslPublic {
    alg: SignAlg,
    key: PKey<Public>,
}

/// The type of key an algorithm signs with: exactly one, which OpenSSL does not
/// check. Asked for RS256 over an EC key, it signs in ECDSA.
#[derive(Clone, Copy)]
enum Family {
    Rsa,
    /// Held to PSS over one digest of the SHA-2 family: the last arc of its
    /// identifier, and its length.
    RsaPss {
        digest: u8,
        len: u8,
    },
    Ec(EcCurve),
    Ed25519,
    /// The name of the set, and the last arc of its identifier.
    MlDsa(KeyType, u8),
}

fn find_family(alg: SignAlg) -> Family {
    match alg {
        SignAlg::Rs256 | SignAlg::Rs384 | SignAlg::Rs512 => Family::Rsa,
        SignAlg::Ps256 => Family::RsaPss { digest: 1, len: 32 },
        SignAlg::Ps384 => Family::RsaPss { digest: 2, len: 48 },
        SignAlg::Ps512 => Family::RsaPss { digest: 3, len: 64 },
        SignAlg::Es256 => Family::Ec(EcCurve::P256),
        SignAlg::Es384 => Family::Ec(EcCurve::P384),
        SignAlg::Es512 => Family::Ec(EcCurve::P521),
        SignAlg::EdDsa => Family::Ed25519,
        SignAlg::MlDsa44 => Family::MlDsa(KeyType::ML_DSA_44, 17),
        SignAlg::MlDsa65 => Family::MlDsa(KeyType::ML_DSA_65, 18),
        SignAlg::MlDsa87 => Family::MlDsa(KeyType::ML_DSA_87, 19),
    }
}

fn find_nid(curve: EcCurve) -> Nid {
    match curve {
        EcCurve::P256 => Nid::X9_62_PRIME256V1,
        EcCurve::P384 => Nid::SECP384R1,
        EcCurve::P521 => Nid::SECP521R1,
    }
}

/// The `AlgorithmIdentifier` of an RSA key held to PSS (RFC 4055, 3.1): its
/// digest, the same digest under MGF1, and a salt as long as the digest.
fn write_pss_identifier(digest: u8, len: u8) -> Vec<u8> {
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
/// [`MIN_RSA_BITS`] on: in one buffer of its size, so that no copy is left behind.
fn wrap_pss_key(identifier: &[u8], rsa_key: &[u8]) -> Result<PrivateKey> {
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

/// The length of an ML-DSA seed, whatever the set (FIPS 204, 5.1).
const SEED_LEN: usize = 32;

/// What stands before the seed in the PKCS#8 of a seed alone (RFC 9881, 6).
fn write_seed_head(arc: u8) -> Vec<u8> {
    let identifier = [0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, arc];
    [&[0x30, 52, 2, 1, 0][..], &identifier, &[4, 34, 0x80, 32]].concat()
}

/// Whether `der` is the PKCS#8 of the seed alone of a key of the set `arc`.
fn holds_seed_alone(arc: u8, der: &[u8]) -> bool {
    let seed = der.strip_prefix(&write_seed_head(arc)[..]);
    seed.is_some_and(|seed| seed.len() == SEED_LEN)
}

/// Keeps the seed alone of a key the library wrote: as it is, where its
/// configuration has it write no more. Moved then, and not copied.
fn keep_seed(arc: u8, mut written: Zeroizing<Vec<u8>>) -> Option<PrivateKey> {
    if holds_seed_alone(arc, &written) {
        return Some(PrivateKey::from_der(std::mem::take(&mut *written)));
    }
    cut_to_seed(arc, &written)
}

/// Keeps the seed alone of a key the library wrote with what it expands into,
/// which the seed gives back. Any other form is none.
fn cut_to_seed(arc: u8, der: &[u8]) -> Option<PrivateKey> {
    let mut short = write_seed_head(arc);
    // The length written before `at`, of all that follows it.
    let len = |at| {
        let left = u16::try_from(der.len().checked_sub(at)?).ok()?;
        Some(left.to_be_bytes())
    };
    let (key, octets, both, expanded) = (len(4)?, len(24)?, len(28)?, len(66)?);
    let head = [&[0x30, 0x82][..], &key, &short[2..18]].concat();
    let inner = [&[4, 0x82][..], &octets, &[0x30, 0x82], &both, &[4, 32]].concat();
    let from_seed = der.strip_prefix(&head[..])?.strip_prefix(&inner[..])?;
    let (seed, rest) = from_seed.split_at_checked(SEED_LEN)?;
    rest.strip_prefix(&[4, 0x82])?.strip_prefix(&expanded)?;
    // Of its size at once, so that no copy of the seed is left behind.
    short.reserve_exact(SEED_LEN);
    short.extend_from_slice(seed);
    Some(PrivateKey::from_der(short))
}

/// Whether a private key is one that `generate` makes for its family. An RSA
/// key signs in PSS only if it says so, with the parameters of its algorithm.
fn is_of_family(family: Family, key: &PKeyRef<Private>, der: &[u8]) -> bool {
    match family {
        Family::Rsa => key.id() == Id::RSA,
        Family::RsaPss { digest, len } => der
            .get(7..)
            .is_some_and(|rest| rest.starts_with(&write_pss_identifier(digest, len))),
        Family::Ec(curve) => key
            .ec_key()
            .is_ok_and(|key| key.group().curve_name() == Some(find_nid(curve))),
        Family::Ed25519 => key.id() == Id::ED25519,
        Family::MlDsa(_, arc) => holds_seed_alone(arc, der),
    }
}

/// Refuses a key that was read, and empties the queue of errors of the thread:
/// what the library noted about it is no error of the next call.
fn refuse<T>(why: CryptoError) -> Result<T> {
    let _ = ErrorStack::get();
    Err(why)
}

/// Refuses an RSA key too short to sign or verify, whatever its padding.
fn check_length<T: HasPublic>(alg: SignAlg, key: &PKeyRef<T>) -> Result<()> {
    if alg.key_type() == "RSA" && key.bits() < MIN_RSA_BITS {
        return refuse(CryptoError::InvalidKey);
    }
    Ok(())
}

fn read_rsa_key(n: &[u8], e: &[u8]) -> Answer<PKey<Public>> {
    let (n, e) = (BigNum::from_slice(n)?, BigNum::from_slice(e)?);
    PKey::from_rsa(Rsa::from_public_components(n, e)?)
}

/// Reads the point of two whole coordinates, which has to be on the curve. As a
/// `SubjectPublicKeyInfo` it serves as read; an `EcKey` is converted at first use.
fn read_point(curve: EcCurve, x: &[u8], y: &[u8]) -> Answer<PKey<Public>> {
    // RFC 5480, 2: up to the byte of an uncompressed point (SEC 1, 2.3.4).
    let head: &[u8] = match curve {
        EcCurve::P256 => {
            b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
              \x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04"
        }
        EcCurve::P384 => {
            b"\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
              \x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00\x04"
        }
        EcCurve::P521 => {
            b"\x30\x81\x9b\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\
              \x06\x05\x2b\x81\x04\x00\x23\x03\x81\x86\x00\x04"
        }
    };
    PKey::public_key_from_der(&[head, x, y].concat())
}

/// The numbers of the public half of a key of `alg`.
pub(crate) fn write_public_numbers<T: HasPublic>(
    alg: SignAlg,
    key: &PKeyRef<T>,
) -> Answer<OwnedPublicNumbers> {
    Ok(match find_family(alg) {
        Family::Rsa | Family::RsaPss { .. } => {
            let key = key.rsa()?;
            PublicNumbers::Rsa {
                n: Cow::Owned(key.n().to_vec()),
                e: Cow::Owned(key.e().to_vec()),
            }
        }
        Family::Ec(curve) => {
            let key = key.ec_key()?;
            let (mut x, mut y, mut context) =
                (BigNum::new()?, BigNum::new()?, BigNumContext::new()?);
            key.public_key()
                .affine_coordinates(key.group(), &mut x, &mut y, &mut context)?;
            let width = curve.coordinate_len() as i32;
            PublicNumbers::Ec {
                curve,
                x: Cow::Owned(x.to_vec_padded(width)?),
                y: Cow::Owned(y.to_vec_padded(width)?),
            }
        }
        Family::Ed25519 => PublicNumbers::Ed25519 {
            x: Cow::Owned(key.raw_public_key()?),
        },
        Family::MlDsa(..) => PublicNumbers::MlDsa {
            public: Cow::Owned(key.raw_public_key()?),
        },
    })
}

/// Makes a key through the context of its type, set by `set`.
fn make_key(id: Id, set: impl FnOnce(&mut PkeyCtx<()>) -> Answer<()>) -> Result<PKey<Private>> {
    let make = || {
        let mut context = PkeyCtx::new_id(id)?;
        context.keygen_init()?;
        set(&mut context)?;
        context.keygen()
    };
    make().map_err(|_: ErrorStack| CryptoError::OperationFailed)
}

/// Signs `data`, hashed under the digest of `alg` unless it hashes itself.
fn sign_with(alg: SignAlg, key: &PKeyRef<Private>, data: &[u8]) -> Answer<Vec<u8>> {
    let Some(hash) = alg.hash() else {
        return Signer::new_without_digest(key)?.sign_oneshot_to_vec(data);
    };
    let mut signer = Signer::new(message_digest(hash), key)?;
    if alg.is_pss() {
        // RFC 7518, 3.5: MGF1 over the same digest, a salt as long as it.
        signer.set_rsa_padding(Padding::PKCS1_PSS)?;
        signer.set_rsa_mgf1_md(message_digest(hash))?;
        signer.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
    }
    signer.sign_oneshot_to_vec(data)
}

fn verify_with(alg: SignAlg, key: &PKeyRef<Public>, data: &[u8], signature: &[u8]) -> Answer<bool> {
    let Some(hash) = alg.hash() else {
        return Verifier::new_without_digest(key)?.verify_oneshot(signature, data);
    };
    let mut verifier = Verifier::new(message_digest(hash), key)?;
    if alg.is_pss() {
        verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
        verifier.set_rsa_mgf1_md(message_digest(hash))?;
        verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
    }
    verifier.verify_oneshot(signature, data)
}

/// Whether a verification stopped at the point at infinity, which is no `r`: who
/// writes a signature under their own key can lead it there.
fn is_at_infinity(error: &ErrorStack) -> bool {
    const POINT_AT_INFINITY: (i32, i32) = (16, 106); // ERR_LIB_EC, EC_R_POINT_AT_INFINITY
    let mut told = error.errors().iter();
    told.any(|error| (error.library_code(), error.reason_code()) == POINT_AT_INFINITY)
}

impl SignerProvider for OpenSslSigner {
    fn open_private(&self, alg: SignAlg, key: &PrivateKey) -> Result<Box<dyn OpenedPrivate>> {
        let der = key.der();
        let family = find_family(alg);
        let read = match family {
            // The reader of any key looks for SEC 1 last, and at a cost.
            Family::Ec(_) => EcKey::private_key_from_der(der)
                .and_then(PKey::from_ec_key)
                .or_else(|_| PKey::private_key_from_der(der)),
            _ => PKey::private_key_from_der(der),
        };
        let key = read.map_err(|_| CryptoError::InvalidKey)?;
        if !is_of_family(family, &key, der) {
            return refuse(CryptoError::UnsupportedAlgorithm);
        }
        check_length(alg, &key)?;
        Ok(Box::new(OpenSslPrivate { alg, key }))
    }

    fn open_public(&self, alg: SignAlg, key: &PublicNumbers<'_>) -> Result<Box<dyn OpenedPublic>> {
        let family = find_family(alg);
        let read = match (family, key) {
            (Family::Rsa | Family::RsaPss { .. }, PublicNumbers::Rsa { n, e }) => {
                read_rsa_key(n, e)
            }
            (Family::Ec(named), PublicNumbers::Ec { curve, x, y }) if named == *curve => {
                if [x, y].iter().any(|one| one.len() != named.coordinate_len()) {
                    return Err(CryptoError::InvalidKey);
                }
                read_point(named, x, y)
            }
            (Family::Ed25519, PublicNumbers::Ed25519 { x }) => {
                PKey::public_key_from_raw_bytes(x, Id::ED25519)
            }
            (Family::MlDsa(name, _), PublicNumbers::MlDsa { public }) => {
                PKey::public_key_from_raw_bytes_ex(None, name, None, public)
            }
            _ => return Err(CryptoError::UnsupportedAlgorithm),
        };
        let key = read.map_err(|_| CryptoError::InvalidKey)?;
        check_length(alg, &key)?;
        Ok(Box::new(OpenSslPublic { alg, key }))
    }

    fn generate(&self, alg: SignAlg) -> Result<(PrivateKey, OwnedPublicNumbers)> {
        let family = find_family(alg);
        let key = match family {
            Family::Rsa | Family::RsaPss { .. } => {
                make_key(Id::RSA, |context| context.set_rsa_keygen_bits(RSA_KEY_BITS))?
            }
            Family::Ec(curve) => make_key(Id::EC, |context| {
                context.set_ec_paramgen_curve_nid(find_nid(curve))
            })?,
            Family::Ed25519 => make_key(Id::ED25519, |_| Ok(()))?,
            Family::MlDsa(..) => super::pq::generate_named(alg.name())?,
        };
        let failed = |_: ErrorStack| CryptoError::OperationFailed;
        let private = match family {
            // PKCS#1 alone, which the envelope of PSS goes around.
            Family::RsaPss { digest, len } => {
                let rsa_key = Zeroizing::new(key.private_key_to_der().map_err(failed)?);
                wrap_pss_key(&write_pss_identifier(digest, len), &rsa_key)?
            }
            Family::MlDsa(_, arc) => {
                let written = Zeroizing::new(key.private_key_to_pkcs8().map_err(failed)?);
                keep_seed(arc, written).ok_or(CryptoError::OperationFailed)?
            }
            // SEC 1, `ECPrivateKey`: the form EC keys are kept in.
            Family::Ec(_) => PrivateKey::from_der(key.private_key_to_der().map_err(failed)?),
            _ => PrivateKey::from_der(key.private_key_to_pkcs8().map_err(failed)?),
        };
        Ok((private, write_public_numbers(alg, &key).map_err(failed)?))
    }
}

impl OpenedPrivate for OpenSslPrivate {
    fn algorithm(&self) -> SignAlg {
        self.alg
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let signature =
            sign_with(self.alg, &self.key, data).map_err(|_| CryptoError::OperationFailed)?;
        match self.alg.curve() {
            Some(curve) => raw_from_der_signature(&signature, curve.coordinate_len()),
            None => Ok(signature),
        }
    }
}

impl OpenedPublic for OpenSslPublic {
    fn algorithm(&self) -> SignAlg {
        self.alg
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<bool> {
        let signature = match self.alg.curve() {
            Some(curve) if signature.len() != 2 * curve.coordinate_len() => return Ok(false),
            Some(_) => Cow::Owned(der_from_raw_signature(signature)?),
            None => Cow::Borrowed(signature),
        };
        match verify_with(self.alg, &self.key, data, &signature) {
            Err(error) if is_at_infinity(&error) => Ok(false),
            answered => answered.map_err(|_| CryptoError::OperationFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64URL_NOPAD;
    use openssl::ec::{EcGroup, EcPoint};

    use super::*;

    type Pair = (PrivateKey, OwnedPublicNumbers);

    const DATA: &[u8] = b"the quick brown fox";

    fn sign(alg: SignAlg, key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
        OpenSslSigner.open_private(alg, key)?.sign(data)
    }

    fn verify(alg: SignAlg, key: &PublicNumbers<'_>, data: &[u8], signed: &[u8]) -> Result<bool> {
        OpenSslSigner.open_public(alg, key)?.verify(data, signed)
    }

    /// A key of every algorithm the library carries, each made for it: ML-DSA
    /// from OpenSSL 3.5 on, which refuses it by its name before.
    fn generate_all() -> Vec<(SignAlg, Pair)> {
        let make = |alg: SignAlg| match OpenSslSigner.generate(alg) {
            Err(CryptoError::UnsupportedAlgorithm) if alg.key_type() == "AKP" => {
                assert!(openssl::version::number() < 0x3050_0000, "{alg}");
                None
            }
            made => Some((alg, made.expect("a pair"))),
        };
        SignAlg::ALL.into_iter().filter_map(make).collect()
    }

    /// Nothing is left in the queue of errors of this thread: the next call to
    /// fail would report it as its own.
    fn assert_no_error_left(what: &str) {
        assert!(ErrorStack::get().errors().is_empty(), "{what}");
    }

    #[test]
    fn every_algorithm_signs_under_a_key_held_open_and_verifies_under_it_alone() {
        for (alg, (private, public)) in generate_all() {
            let opened = OpenSslSigner.open_private(alg, &private).expect("a key");
            let read = OpenSslSigner.open_public(alg, &public).expect("a key");
            assert_eq!((opened.algorithm(), read.algorithm()), (alg, alg));
            if let PublicNumbers::Rsa { n, .. } = &public {
                assert_eq!(n.len() * 8, 3072, "{alg}, the length of its modulus");
            }
            let (_, other) = OpenSslSigner.generate(alg).expect("a pair");
            for data in [DATA, b"", b"another"] {
                let signature = opened.sign(data).expect("a signature");
                if let Some(curve) = alg.curve() {
                    assert_eq!(signature.len(), 2 * curve.coordinate_len(), "{alg}");
                }
                assert!(read.verify(data, &signature).expect("an answer"), "{alg}");
                assert!(!read.verify(b"other", &signature).expect("an answer"));
                assert!(!verify(alg, &other, data, &signature).expect("an answer"));
            }
            assert_no_error_left(alg.name());
        }
    }

    /// The order of a curve, on the length of a half of a signature.
    fn write_order(curve: EcCurve) -> Vec<u8> {
        let group = EcGroup::from_curve_name(find_nid(curve)).expect("a curve");
        let (mut order, mut context) = (BigNum::new().unwrap(), BigNumContext::new().unwrap());
        group.order(&mut order, &mut context).expect("an order");
        order.to_vec_padded(curve.coordinate_len() as i32).unwrap()
    }

    /// The `r` that leads to the point at infinity, whatever `s` is: the opposite
    /// of the digest, over the private number, in the order of the curve.
    fn write_r_at_infinity(alg: SignAlg, curve: EcCurve, private: &PrivateKey) -> Vec<u8> {
        let key = EcKey::private_key_from_der(private.der()).expect("a key");
        let digest = alg.hash().map(message_digest).expect("a digest");
        let digest = openssl::hash::hash(digest, DATA).expect("a digest");
        let mut opposite = BigNum::from_slice(&digest).unwrap();
        opposite.set_negative(true);
        let order = BigNum::from_slice(&write_order(curve)).unwrap();
        let (mut inverse, mut r) = (BigNum::new().unwrap(), BigNum::new().unwrap());
        let ctx = &mut BigNumContext::new().unwrap();
        inverse.mod_inverse(key.private_key(), &order, ctx).unwrap();
        r.mod_mul(&opposite, &inverse, &order, ctx).unwrap();
        r.to_vec_padded(curve.coordinate_len() as i32).unwrap()
    }

    /// Each is an answer, not an error: whoever sends a signature chooses its
    /// bytes, and none of them may pass for a library that fails.
    #[test]
    fn whatever_is_no_signature_is_answered_no() {
        for (alg, (private, public)) in generate_all() {
            let signature = sign(alg, &private, DATA).expect("a signature");
            let len = signature.len();
            let mut moved = signature.clone();
            moved[len / 2] ^= 1;
            let mut shapes = vec![
                ("moved", moved),
                ("empty", Vec::new()),
                ("one byte", vec![0]),
                ("truncated", signature[..len - 1].to_vec()),
                ("a byte long", [&signature[..], &[0]].concat()),
                ("twice", [&signature[..], &signature].concat()),
                ("zeros", vec![0; len]),
                ("ones", vec![0xff; len]),
            ];
            if let Some(curve) = alg.curve() {
                let (r, s) = signature.split_at(len / 2);
                let (zero, order) = (vec![0; len / 2], write_order(curve));
                let infinite = write_r_at_infinity(alg, curve, &private);
                shapes.extend([
                    ("r null", [&zero, s].concat()),
                    ("s null", [r, &zero].concat()),
                    ("r of the order", [&order, s].concat()),
                    ("s of the order", [r, &order].concat()),
                    ("a point at infinity", [&infinite, s].concat()),
                    ("in DER", der_from_raw_signature(&signature).unwrap()),
                ]);
            }
            for (shape, forged) in shapes {
                let answered = verify(alg, &public, DATA, &forged);
                assert!(matches!(answered, Ok(false)), "{alg}, {shape}");
                assert_no_error_left(shape);
            }
        }
    }

    /// Under a key OpenSSL cannot verify with. The point at infinity alone, of all
    /// that its EC library tells, is an answer.
    #[test]
    fn a_library_that_fails_answers_neither_yes_nor_no() {
        let key = PKey::public_key_from_raw_bytes(&[9; 32], Id::X25519).expect("a key");
        let alg = SignAlg::Es256;
        let answered = OpenSslPublic { alg, key }.verify(DATA, &[1; 64]);
        assert!(matches!(answered, Err(CryptoError::OperationFailed)));
        assert_no_error_left("a failure");

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("a curve");
        let mut context = BigNumContext::new().expect("a context");
        let off_curve = EcPoint::from_bytes(&group, &[4; 65], &mut context);
        let told = off_curve.err().expect("a point off the curve");
        assert_eq!(told.errors()[0].library_code(), 16, "the EC library");
        assert!(!is_at_infinity(&told));
    }

    /// Which key reads for which algorithm: its own alone, but for RSA. A private
    /// key of PKCS#1 v1.5 signs over any digest; public numbers name no padding.
    #[test]
    fn a_key_reads_for_the_algorithm_of_its_family_alone() {
        let is_pkcs1 = |alg: SignAlg| alg.key_type() == "RSA" && !alg.is_pss();
        let keys = generate_all();
        for (made, (private, public)) in &keys {
            for alg in SignAlg::ALL {
                let signs = alg == *made || (is_pkcs1(alg) && is_pkcs1(*made));
                let reads = alg == *made || (alg.key_type() == "RSA" && made.key_type() == "RSA");
                let opened = OpenSslSigner.open_private(alg, private);
                assert_eq!(opened.is_ok(), signs, "{made}, private, for {alg}");
                assert_no_error_left("a private key");
                let read = OpenSslSigner.open_public(alg, public);
                assert_eq!(read.is_ok(), reads, "{made}, public, for {alg}");
                assert_no_error_left("a public key");
            }
        }
    }

    /// The keys of a seed of zeros, by the thumbprints of RFC 9964, A.1.
    #[test]
    fn an_ml_dsa_key_is_kept_as_its_seed_alone_which_gives_it_back() {
        let named = [
            "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
            "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM",
            "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU",
        ];
        let keys = generate_all().into_iter();
        let of_a_seed = keys.filter(|(alg, _)| alg.key_type() == "AKP");
        for ((alg, (private, public)), named) in of_a_seed.zip(named) {
            let der = private.der();
            assert_eq!(der.len(), 54, "{alg}");
            let read = PKey::private_key_from_der(der).expect("a key");
            assert_eq!(write_public_numbers(alg, &read).expect("numbers"), public);

            let zeros = [&der[..22], &[0; 32]].concat();
            let read = PKey::private_key_from_der(&zeros).expect("a key");
            let written = read.raw_public_key().expect("a public key");
            let written = BASE64URL_NOPAD.encode(&written);
            let hashed = format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{written}"}}"#);
            let kid = openssl::sha::sha256(hashed.as_bytes());
            assert_eq!(BASE64URL_NOPAD.encode(&kid), named);

            // The library reads the key it writes whole, and what a byte follows.
            let Family::MlDsa(_, arc) = find_family(alg) else {
                panic!("{alg} is of another family");
            };
            let whole = read.private_key_to_pkcs8().expect("a key");
            for written in [&whole, &zeros] {
                let kept = keep_seed(arc, Zeroizing::new(written.clone()));
                assert_eq!(kept.expect("a seed").der(), zeros, "{alg}");
            }
            for (other, why) in [(&whole, "whole"), (&[der, &[0]].concat(), "longer")] {
                assert!(PKey::private_key_from_der(other).is_ok(), "{alg}, {why}");
                let opened = OpenSslSigner.open_private(alg, &PrivateKey::from_der(&other[..]));
                assert!(opened.is_err(), "{alg}, {why}");
                assert_no_error_left(alg.name());
            }
            for at in (0..30).chain(62..66) {
                let mut other = whole.clone();
                other[at] ^= 1;
                assert!(
                    keep_seed(arc, Zeroizing::new(other)).is_none(),
                    "{alg}, at {at}"
                );
            }
            for other in [&whole[..whole.len() - 1], &[&whole[..], &[0]].concat()] {
                assert!(
                    keep_seed(arc, Zeroizing::new(other.to_vec())).is_none(),
                    "{alg}"
                );
            }
        }
    }

    /// PSS and PKCS#1 v1.5 are two paddings over one modulus: a signature under
    /// one verifies nothing under the other.
    #[test]
    fn a_signature_does_not_cross_from_one_padding_to_the_other() {
        for (alg, other) in [
            (SignAlg::Ps256, SignAlg::Rs256),
            (SignAlg::Rs256, SignAlg::Ps256),
        ] {
            let (private, public) = OpenSslSigner.generate(alg).expect("a pair");
            let signature = sign(alg, &private, DATA).expect("a signature");
            assert!(verify(alg, &public, DATA, &signature).expect("an answer"));
            assert!(!verify(other, &public, DATA, &signature).expect("an answer"));
        }
    }

    /// The salt is as long as the digest (RFC 7518, 3.5), and no other verifies.
    #[test]
    fn a_pss_signature_of_another_salt_is_answered_no() {
        let key = make_key(Id::RSA, |context| context.set_rsa_keygen_bits(2048)).expect("a key");
        let public = write_public_numbers(SignAlg::Ps256, &key).expect("its numbers");
        for (salt, verifies) in [(0, false), (20, false), (32, true), (64, false)] {
            let hash = SignAlg::Ps256.hash().map(message_digest).expect("a digest");
            let mut signer = Signer::new(hash, &key).unwrap();
            signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            let salt_len = RsaPssSaltlen::custom(salt);
            signer.set_rsa_pss_saltlen(salt_len).unwrap();
            let signature = signer.sign_oneshot_to_vec(DATA).expect("a signature");

            let answered = verify(SignAlg::Ps256, &public, DATA, &signature);

            assert_eq!(answered.expect("an answer"), verifies, "a salt of {salt}");
            assert_no_error_left("another salt");
        }
    }

    /// Its parameters are part of a PSS key: written for another salt, or for
    /// another digest, it signs in no algorithm of this seam.
    #[test]
    fn a_pss_key_of_other_parameters_is_refused() {
        let key = make_key(Id::RSA, |context| context.set_rsa_keygen_bits(2048)).expect("a key");
        let rsa_key = key.private_key_to_der().expect("PKCS#1");
        let wrap = |digest, len| wrap_pss_key(&write_pss_identifier(digest, len), &rsa_key);

        assert!(sign(SignAlg::Ps256, &wrap(1, 32).expect("a key"), DATA).is_ok());
        for (digest, len) in [(1, 20), (1, 0), (1, 48), (2, 32), (2, 48)] {
            let key = wrap(digest, len).expect("a key");
            let answered = sign(SignAlg::Ps256, &key, DATA);
            assert!(answered.is_err(), "digest {digest}, salt of {len}");
        }
    }

    /// EC keys are kept in SEC 1, and read in PKCS#8 too.
    #[test]
    fn an_ec_key_reads_in_either_of_its_two_forms() {
        let (kept, public) = OpenSslSigner.generate(SignAlg::Es256).expect("a pair");
        let key = PKey::private_key_from_der(kept.der()).expect("a key");
        let other = PrivateKey::from_der(key.private_key_to_pkcs8().expect("PKCS#8"));
        assert_ne!(kept.der(), other.der());

        for key in [&kept, &other] {
            let signature = sign(SignAlg::Es256, key, DATA).expect("a signature");
            assert!(verify(SignAlg::Es256, &public, DATA, &signature).expect("an answer"));
            assert!(sign(SignAlg::Es384, key, DATA).is_err(), "another curve");
        }
    }

    #[test]
    fn an_rsa_key_below_2048_bits_neither_signs_nor_verifies() {
        for (bits, reads) in [(1024, false), (2040, false), (2048, true)] {
            let key = make_key(Id::RSA, |context| context.set_rsa_keygen_bits(bits)).unwrap();
            let public = write_public_numbers(SignAlg::Rs256, &key).expect("its numbers");
            let plain = PrivateKey::from_der(key.private_key_to_pkcs8().expect("PKCS#8"));
            let rsa_key = key.private_key_to_der().expect("PKCS#1");
            let pss = wrap_pss_key(&write_pss_identifier(1, 32), &rsa_key).expect("a key");
            for (alg, private) in [(SignAlg::Rs256, &plain), (SignAlg::Ps256, &pss)] {
                let opened = OpenSslSigner.open_private(alg, private);
                assert_eq!(opened.is_ok(), reads, "{alg}, {bits} bits, to sign");
                let read = OpenSslSigner.open_public(alg, &public);
                assert_eq!(read.is_ok(), reads, "{alg}, {bits} bits, to verify");
            }
        }
    }

    /// `EdDSA` names Ed448 too (RFC 8037), and this seam does not.
    #[test]
    fn a_key_on_ed448_is_read_neither_to_sign_nor_to_verify() {
        let key = make_key(Id::ED448, |_| Ok(())).expect("a key");
        let private = PrivateKey::from_der(key.private_key_to_pkcs8().expect("PKCS#8"));
        let point = key.raw_public_key().expect("a point");
        let numbers = |x| PublicNumbers::Ed25519 {
            x: Cow::Borrowed(x),
        };

        assert!(sign(SignAlg::EdDsa, &private, DATA).is_err());
        for x in [&point[..], &point[..32]] {
            let answered = verify(SignAlg::EdDsa, &numbers(x), DATA, &[0; 114]);
            assert!(!answered.unwrap_or(false), "{} bytes", x.len());
        }
        let read = OpenSslSigner.open_public(SignAlg::EdDsa, &numbers(&point));
        assert!(matches!(read.err(), Some(CryptoError::InvalidKey)));
        assert_no_error_left("Ed448");
    }

    /// A point is on its curve and each coordinate whole, or no key is opened.
    #[test]
    fn a_point_off_its_curve_or_cut_elsewhere_is_refused() {
        for alg in [SignAlg::Es256, SignAlg::Es384, SignAlg::Es512] {
            let (_, numbers) = OpenSslSigner.generate(alg).expect("a pair");
            let PublicNumbers::Ec { curve, x, y } = numbers else {
                panic!("{alg}: another kind of key");
            };
            let (point, half) = ([&x[..], &y].concat(), x.len());
            let long = [&point[..], &[0]].concat();
            let mut moved = point.clone();
            moved[half + 7] ^= 1;
            for (written, cut, reads) in [
                (&point, half, true),
                (&point, half - 1, false),
                (&point, half + 1, false),
                (&long, half, false),
                (&moved, half, false),
            ] {
                let (x, y) = written.split_at(cut);
                let (x, y) = (x.into(), y.into());
                let read = OpenSslSigner.open_public(alg, &PublicNumbers::Ec { curve, x, y });
                assert_eq!(read.is_ok(), reads, "{alg}, cut at {cut}");
                assert_no_error_left(alg.name());
            }
        }
    }

    #[test]
    fn what_is_no_key_is_refused() {
        // SEC 1 without the curve of the key, which its reader has to be told.
        let of_no_curve = [&[0x30, 37, 2, 1, 1, 4, 32][..], &[1; 32]].concat();
        for alg in SignAlg::ALL {
            for garbage in [&b""[..], b"garbage", &[0x30, 0x82, 1, 0], &of_no_curve] {
                let refused = sign(alg, &PrivateKey::from_der(garbage), DATA);
                assert!(matches!(refused, Err(CryptoError::InvalidKey)), "{alg}");
                assert_no_error_left(alg.name());
            }
        }
        let empty = || Cow::Borrowed(&[][..]);
        let (n, e) = (empty(), empty());
        for (alg, numbers) in [
            (SignAlg::Rs256, PublicNumbers::Rsa { n, e }),
            (SignAlg::EdDsa, PublicNumbers::Ed25519 { x: empty() }),
        ] {
            let refused = verify(alg, &numbers, DATA, b"sig");
            assert!(matches!(refused, Err(CryptoError::InvalidKey)), "{alg}");
            assert_no_error_left(alg.name());
        }
    }
}

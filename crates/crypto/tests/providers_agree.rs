//! Two libraries behind one contract, over the same keys: what one writes the
//! other reads, and where they part is written down here.
#![cfg(feature = "aws-lc")]

use std::borrow::Cow;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crypto::adapters::{ProviderKind, SharedProvider, open_provider_of};
use crypto::envelope::{Envelope, MacPurpose, SecretScope};
use crypto::jose::jwk::KeyPair;
use crypto::jose::jwk::alg::ec::{EcCurve as LayerCurve, EcKeyPair};
use crypto::jose::jwk::alg::ed::EdKeyPair;
use crypto::jose::jwk::alg::rsa::RsaKeyPair;
use crypto::jose::jws::alg::rsassa_pss::RsassaPssJwsAlgorithm;
use crypto::provider::CryptoError::{InvalidKey, OperationFailed, UnsupportedAlgorithm};
use crypto::provider::aws_lc::signer::AwsLcSigner;
use crypto::provider::openssl::signer::OpenSslSigner;
use crypto::provider::{
    AeadAlg, Argon2Params, CryptoProvider, EcCurve, HashAlg, HmacAlg, OpenedPrivate,
    OwnedPublicNumbers, PrivateKey, PublicNumbers, SignAlg, SignerProvider,
};
use openssl::bn::BigNum;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};
use secrecy::{ExposeSecret, SecretBox};
use serde_json::json;

mod measure;

/// Each library by its name, OpenSSL first: a pair of answers below is in the
/// same order.
const SIDES: [(&str, &dyn SignerProvider); 2] =
    [("OpenSSL", &OpenSslSigner), ("AWS-LC", &AwsLcSigner)];

const DATA: &[u8] = b"header.payload";

struct MadeKey {
    alg: SignAlg,
    maker: &'static str,
    private: PrivateKey,
    public: OwnedPublicNumbers,
}

/// A key of every algorithm from each library. Before OpenSSL 3.5 neither gives
/// one out in ML-DSA, and the log says so.
static KEYS: LazyLock<Vec<MadeKey>> = LazyLock::new(|| {
    let mut keys = Vec::new();
    for alg in SignAlg::ALL {
        for (maker, signer) in SIDES {
            match signer.generate(alg) {
                Ok((private, public)) => keys.push(MadeKey {
                    alg,
                    maker,
                    private,
                    public,
                }),
                Err(error) => {
                    let version = openssl::version::version();
                    assert_eq!(alg.key_type(), "AKP", "{alg}, {maker}: {error}");
                    assert!(matches!(error, UnsupportedAlgorithm));
                    assert!(openssl::version::number() < 0x3050_0000, "{version}");
                    println!("no {alg} key from {maker}: {version} has none");
                }
            }
        }
    }
    keys
});

/// Whether `signature` is one of [`DATA`], or nothing where no key is opened.
/// OpenSSL is left without an error, whichever library was asked.
fn verify(
    signer: &dyn SignerProvider,
    alg: SignAlg,
    public: &PublicNumbers<'_>,
    signature: &[u8],
) -> Option<bool> {
    let read = signer.open_public(alg, public).ok();
    let answered = read.map(|key| key.verify(DATA, signature).expect("an answer"));
    assert!(ErrorStack::get().errors().is_empty(), "{alg}");
    answered
}

fn sign(signer: &dyn SignerProvider, alg: SignAlg, der: &[u8]) -> Option<Vec<u8>> {
    let opened = signer.open_private(alg, &PrivateKey::from_der(der)).ok();
    let signed = opened.map(|key| key.sign(DATA).expect("a signature"));
    assert!(ErrorStack::get().errors().is_empty(), "{alg}");
    signed
}

/// What each library answers, in the order of [`SIDES`].
fn ask_both<T>(ask: impl Fn(&dyn SignerProvider) -> T) -> [T; 2] {
    SIDES.map(|(_, signer)| ask(signer))
}

#[test]
fn each_verifies_what_the_other_signs_under_the_keys_of_both() {
    for key in KEYS.iter() {
        for (by, signer) in SIDES {
            let opened = signer.open_private(key.alg, &key.private).expect("a key");
            assert_eq!(opened.algorithm(), key.alg);
            for data in [DATA, b""] {
                let signature = opened.sign(data).expect("a signature");
                if let Some(curve) = key.alg.curve() {
                    assert_eq!(signature.len(), 2 * curve.coordinate_len());
                }
                for (reader, verifier) in SIDES {
                    let case = format!("{}, {} key, by {by}, read by {reader}", key.alg, key.maker);
                    let read = verifier.open_public(key.alg, &key.public).expect(&case);
                    assert_eq!(read.algorithm(), key.alg);
                    assert!(read.verify(data, &signature).expect(&case), "{case}");
                    assert!(!read.verify(b"other", &signature).expect(&case), "{case}");
                }
            }
        }
    }
}

/// The JOSE layer reads a key of any algorithm but ML-DSA, and writes it again.
fn read_in_layer(alg: SignAlg, der: &[u8]) -> Box<dyn KeyPair> {
    let ec = |curve| Box::new(EcKeyPair::from_der(der, Some(curve)).expect("a pair"));
    let pss = |alg: RsassaPssJwsAlgorithm| Box::new(alg.key_pair_from_der(der).expect("a pair"));
    match alg {
        SignAlg::Rs256 | SignAlg::Rs384 | SignAlg::Rs512 => {
            Box::new(RsaKeyPair::from_der(der).expect("a pair"))
        }
        SignAlg::Ps256 => pss(RsassaPssJwsAlgorithm::Ps256),
        SignAlg::Ps384 => pss(RsassaPssJwsAlgorithm::Ps384),
        SignAlg::Ps512 => pss(RsassaPssJwsAlgorithm::Ps512),
        SignAlg::Es256 => ec(LayerCurve::P256),
        SignAlg::Es384 => ec(LayerCurve::P384),
        SignAlg::Es512 => ec(LayerCurve::P521),
        SignAlg::EdDsa => Box::new(EdKeyPair::from_der(der).expect("a pair")),
        SignAlg::MlDsa44 | SignAlg::MlDsa65 | SignAlg::MlDsa87 => panic!("{alg} is not read"),
    }
}

/// The members are all that a thumbprint covers, beside the kind of the key.
#[test]
fn a_key_of_either_is_kept_in_the_same_bytes_and_published_in_the_same_members() {
    let keys = KEYS.iter().filter(|key| key.alg.key_type() != "AKP");
    for key in keys {
        let case = format!("{}, {} key", key.alg, key.maker);
        let read = read_in_layer(key.alg, key.private.der());
        assert!(read.to_der_private_key() == key.private.der(), "{case}");
        let members = match &key.public {
            PublicNumbers::Rsa { n, e } => vec![("n", n), ("e", e)],
            PublicNumbers::Ec { x, y, .. } => vec![("x", x), ("y", y)],
            PublicNumbers::Ed25519 { x } => vec![("x", x)],
            PublicNumbers::MlDsa { public } => vec![("pub", public)],
        };
        let published = read.to_jwk_public_key();
        for (name, number) in members {
            let written = json!(URL_SAFE_NO_PAD.encode(number));
            assert_eq!(published.parameter(name), Some(&written), "{case}, {name}");
        }
    }
}

/// An RSA key of PKCS#1 v1.5 signs over any digest, and its numbers name no
/// padding. Any other key serves the algorithm it was made for alone: OpenSSL
/// tells that it is of another, and AWS-LC that it is no key.
#[test]
fn a_key_reads_for_the_same_algorithms_in_both() {
    let is_pkcs1 = |alg: SignAlg| alg.key_type() == "RSA" && !alg.is_pss();
    for key in KEYS.iter() {
        for alg in SignAlg::ALL {
            let case = format!("{} key of {}, for {alg}", key.alg, key.maker);
            let signs = alg == key.alg || (is_pkcs1(alg) && is_pkcs1(key.alg));
            let reads = alg == key.alg || (alg.key_type() == "RSA" && key.alg.key_type() == "RSA");
            let signed = ask_both(|signer| sign(signer, alg, key.private.der()).is_some());
            assert_eq!(signed, [signs; 2], "{case}, to sign");
            let why = ask_both(|side| side.open_private(alg, &key.private).err());
            let told = matches!(why, [Some(UnsupportedAlgorithm), Some(InvalidKey)]);
            assert!(signs || told, "{case}: {why:?}");
            let read = ask_both(|signer| verify(signer, alg, &key.public, b"").is_some());
            assert_eq!(read, [reads; 2], "{case}, to verify");
        }
    }
}

/// The salt is as long as the digest (RFC 7518, 3.5), and no other verifies.
#[test]
fn a_pss_signature_of_another_salt_is_answered_no_by_both() {
    let key = Rsa::generate(2048).expect("a key");
    let (n, e) = (key.n().to_vec().into(), key.e().to_vec().into());
    let public = PublicNumbers::Rsa { n, e };
    let key = PKey::from_rsa(key).expect("a key");
    for salt in [0, 20, 32, 64, 222] {
        let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("a signer");
        signer.set_rsa_padding(Padding::PKCS1_PSS).expect("PSS");
        let len = RsaPssSaltlen::custom(salt);
        signer.set_rsa_pss_saltlen(len).expect("a salt");
        let signature = signer.sign_oneshot_to_vec(DATA).expect("a signature");
        let answered = ask_both(|side| verify(side, SignAlg::Ps256, &public, &signature));
        assert_eq!(answered, [Some(salt == 32); 2], "a salt of {salt}");
    }
}

/// `der` with the byte at `at` set to `value`.
fn replace_byte(der: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut der = der.to_vec();
    der[at] = value;
    der
}

/// Neither writes any of these forms. AWS-LC refuses more of them, and a key whose
/// numbers do not belong together.
#[test]
fn aws_lc_opens_no_form_of_a_private_key_that_openssl_refuses() {
    let list = |alg: SignAlg| {
        let keys = KEYS.iter().filter(move |key| key.alg == alg);
        keys.map(|key| key.private.der())
    };
    let find = |alg: SignAlg| list(alg).next().expect("a key");
    let write_pkcs8 = |der: &[u8]| {
        let key = PKey::private_key_from_der(der).expect("a key");
        key.private_key_to_pkcs8().expect("PKCS#8")
    };
    let make_rsa = |bits| {
        let key = Rsa::generate(bits).expect("a key");
        write_pkcs8(&key.private_key_to_der().expect("PKCS#1"))
    };
    let flip_bit = |der: &[u8], at: usize| replace_byte(der, at, der[at] ^ 2);
    let lengthen = |der: &[u8]| [der, &[0]].concat();
    let (rs256, ps256) = (find(SignAlg::Rs256), find(SignAlg::Ps256));
    let (es256, eddsa) = (find(SignAlg::Es256), find(SignAlg::EdDsa));
    let other = list(SignAlg::Es256).next_back().expect("another key");
    let of_two_keys = [&es256[..57], &other[57..]].concat();
    let es384 = find(SignAlg::Es384);
    let of_no_curve = [&[0x30, 107], &es256[2..39], &es256[51..]].concat();
    let of_no_long_curve = [&[0x30, 0x81, 155], &es384[3..56], &es384[65..]].concat();
    let private_alone = [&[0x30, 49], &es256[2..51]].concat();
    let change_pss = |at, value| replace_byte(ps256, at, value);
    let mut both = vec![
        (SignAlg::Rs256, "2048 bits", make_rsa(2048)),
        (SignAlg::Es256, "no public half", private_alone),
    ];
    for alg in [SignAlg::Es256, SignAlg::Es384, SignAlg::Es512] {
        let (der, pkcs8) = (find(alg), write_pkcs8(find(alg)));
        both.push((alg, "a byte long", lengthen(der)));
        both.push((alg, "in PKCS#8, a byte long", lengthen(&pkcs8)));
        both.push((alg, "in PKCS#8", pkcs8));
    }
    let last = rs256.len() - 1;
    let openssl_alone = vec![
        (SignAlg::Rs256, "in PKCS#1", rs256[26..].to_vec()),
        (SignAlg::Rs256, "a byte long", lengthen(rs256)),
        (SignAlg::Rs256, "another d", flip_bit(rs256, 500)),
        (SignAlg::Rs256, "another qInv", flip_bit(rs256, last)),
        (SignAlg::Ps256, "a byte long", lengthen(ps256)),
        (SignAlg::Es256, "halves of two keys", of_two_keys),
        (SignAlg::EdDsa, "version 1", replace_byte(eddsa, 4, 1)),
        (SignAlg::EdDsa, "a byte long", lengthen(eddsa)),
    ];
    let mut neither = vec![
        (SignAlg::Rs256, "2040 bits", make_rsa(2040)),
        (SignAlg::Ps256, "over SHA-384", change_pss(36, 2)),
        (SignAlg::Ps256, "MGF1 over SHA-384", change_pss(64, 2)),
        (SignAlg::Ps256, "a salt of 20", change_pss(69, 20)),
        (SignAlg::Es256, "of no curve", of_no_curve),
        (SignAlg::Es384, "of no curve", of_no_long_curve),
    ];
    if let Some(seed) = list(SignAlg::MlDsa65).next() {
        neither.extend([
            (SignAlg::MlDsa65, "written whole", write_pkcs8(seed)),
            (SignAlg::MlDsa65, "a byte long", lengthen(seed)),
            (SignAlg::MlDsa65, "another set", replace_byte(seed, 17, 19)),
        ]);
    }
    for alg in SignAlg::ALL {
        neither.push((alg, "empty", Vec::new()));
        neither.push((alg, "garbage", b"garbage".to_vec()));
    }
    for (opens, cases) in [
        ([true, true], both),
        ([true, false], openssl_alone),
        ([false, false], neither),
    ] {
        for (alg, case, der) in cases {
            let signed = ask_both(|signer| sign(signer, alg, &der).is_some());
            assert_eq!(signed, opens, "{alg}, {case}");
        }
    }
}

/// An odd modulus of `bits` bits, which no one holds the factors of.
fn write_modulus(bits: usize) -> Vec<u8> {
    let mut n = vec![0x5b; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    n
}

/// A modulus, an exponent, and whether each library reads them.
type RsaCase = (&'static str, Vec<u8>, &'static [u8], [bool; 2]);

/// Where they part, the caller refuses the key: for its length or its exponent as
/// it reads it, and for an even modulus as it takes the key of a client.
#[test]
fn the_numbers_of_an_rsa_key_are_read_within_the_bounds_of_each() {
    const F4: &[u8] = &[1, 0, 1];
    let modulus = write_modulus(2048);
    let even = replace_byte(&modulus, 255, 0x5a);
    let cases: [RsaCase; 14] = [
        ("2047 bits", write_modulus(2047), F4, [false; 2]),
        ("2048 bits", modulus.clone(), F4, [true; 2]),
        ("4096 bits", write_modulus(4096), F4, [true; 2]),
        ("8192 bits", write_modulus(8192), F4, [true; 2]),
        ("8193 bits", write_modulus(8193), F4, [true, false]),
        ("8200 bits", write_modulus(8200), F4, [true, false]),
        ("an even modulus", even, F4, [true, false]),
        ("no modulus", vec![0; 256], F4, [false; 2]),
        ("exponent 1", modulus.clone(), &[1], [true, false]),
        ("exponent 3", modulus.clone(), &[3], [true; 2]),
        ("exponent 65536", modulus.clone(), &[1, 0, 0], [true, false]),
        ("33 bits", modulus.clone(), &[1, 0, 0, 0, 1], [true; 2]),
        ("34 bits", modulus.clone(), &[2, 0, 0, 0, 1], [true, false]),
        ("no exponent", modulus, &[], [true, false]),
    ];
    for (case, n, e, reads) in cases {
        for alg in [SignAlg::Rs256, SignAlg::Ps256] {
            let (n, e) = (Cow::Borrowed(&n[..]), Cow::Borrowed(e));
            let numbers = PublicNumbers::Rsa { n, e };
            let answered = ask_both(|side| verify(side, alg, &numbers, &[1; 256]));
            let expected = reads.map(|read| read.then_some(false));
            assert_eq!(answered, expected, "{alg}, {case}");
        }
    }
}

#[test]
fn zeros_in_front_of_the_numbers_of_an_rsa_key_change_nothing_in_either() {
    let key = KEYS.iter().find(|key| key.alg == SignAlg::Rs256);
    let key = key.expect("a key");
    let signature = sign(&OpenSslSigner, key.alg, key.private.der()).expect("a signature");
    let PublicNumbers::Rsa { n, e } = &key.public else {
        panic!("another kind of key");
    };
    let lengthen = |number: &[u8]| [&[0, 0], number].concat().into();
    let (n, e) = (lengthen(n), lengthen(e));
    let numbers = PublicNumbers::Rsa { n, e };
    let answered = ask_both(|side| verify(side, key.alg, &numbers, &signature));
    assert_eq!(answered, [Some(true); 2]);
}

/// The public half of any other key is read in its raw form alone: a point on its
/// curve, or as many bytes as the algorithm gives it.
#[test]
fn a_public_key_of_another_length_or_off_its_curve_is_refused_by_both() {
    for key in KEYS.iter().filter(|key| key.alg.key_type() != "RSA") {
        let private = PKey::private_key_from_der(key.private.der()).expect("a key");
        let written = private.public_key_to_der().expect("an SPKI");
        let cut = |raw: &[u8]| [raw[1..].to_vec(), raw[..raw.len() - 1].to_vec()];
        let mut others = Vec::new();
        match &key.public {
            PublicNumbers::Rsa { .. } => panic!("an RSA key"),
            PublicNumbers::Ec { curve, x, y } => {
                let [late, short] = cut(x);
                let ec = |x: &[u8], y: &[u8]| PublicNumbers::Ec {
                    curve: *curve,
                    x: Cow::Owned(x.to_vec()),
                    y: Cow::Owned(y.to_vec()),
                };
                let long = [&x[x.len() - 1..], y].concat();
                others.extend([ec(y, x), ec(&late, y), ec(&short, &long), ec(&written, y)]);
                others.push(ec(&vec![0; x.len()], &vec![0; y.len()]));
                if *curve == EcCurve::P521 {
                    // The same number once the prime, 2^521 - 1, is taken off.
                    let mut past = BigNum::from_slice(x).expect("a number");
                    past.sub_word(1).expect("a number");
                    past.set_bit(521).expect("a number");
                    others.push(ec(&past.to_vec_padded(66).expect("66 bytes"), y));
                }
            }
            PublicNumbers::Ed25519 { x } => {
                let raw = cut(x).into_iter().chain([written, Vec::new()]);
                others.extend(raw.map(|x| PublicNumbers::Ed25519 { x: x.into() }));
            }
            PublicNumbers::MlDsa { public } => {
                let raw = cut(public).into_iter().chain([written, Vec::new()]);
                others.extend(raw.map(|raw| PublicNumbers::MlDsa { public: raw.into() }));
            }
        }
        for (at, other) in others.iter().enumerate() {
            let read = ask_both(|side| verify(side, key.alg, other, b""));
            assert_eq!(read, [None; 2], "{}, {} key, {at}", key.alg, key.maker);
        }
    }
}

/// Under a point of small order anyone signs, and the caller refuses them all
/// before. OpenSSL reads two encodings more of a key than AWS-LC: past the prime,
/// and of a zero with a sign. Neither takes the first for the `R` of a signature.
#[test]
fn a_point_of_small_order_is_read_in_its_one_encoding_by_aws_lc() {
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let mut past_the_prime = [0xff; 32];
    (past_the_prime[0], past_the_prime[31]) = (0xee, 0x7f);
    let mut signed = neutral;
    signed[31] = 0x80;
    for (x, r, verifies) in [
        (neutral, neutral, [true, true]),
        (past_the_prime, neutral, [true, false]),
        (signed, neutral, [true, false]),
        (neutral, past_the_prime, [false, false]),
    ] {
        let signature = [r, [0; 32]].concat();
        let numbers = PublicNumbers::Ed25519 {
            x: Cow::Borrowed(&x),
        };
        let answered = ask_both(|side| verify(side, SignAlg::EdDsa, &numbers, &signature));
        assert_eq!(answered, verifies.map(Some), "{x:02x?}, {r:02x?}");
    }
}

/// Each library whole, as a node opens it, in the order of [`SIDES`].
static LIBRARIES: LazyLock<[SharedProvider; 2]> =
    LazyLock::new(|| ProviderKind::ALL.map(|kind| open_provider_of(kind).expect("a library")));

const HASHES: [HashAlg; 7] = [
    HashAlg::Sha1,
    HashAlg::Sha256,
    HashAlg::Sha384,
    HashAlg::Sha512,
    HashAlg::Sha3_256,
    HashAlg::Sha3_384,
    HashAlg::Sha3_512,
];

fn ask_libraries<T>(ask: impl Fn(&dyn CryptoProvider) -> T) -> [T; 2] {
    LIBRARIES.each_ref().map(|library| ask(&**library))
}

fn keep(bytes: &[u8]) -> SecretBox<Vec<u8>> {
    SecretBox::new(Box::new(bytes.to_vec()))
}

/// The lengths stand on both sides of a block of each digest.
#[test]
fn both_digest_authenticate_and_derive_alike_and_aws_lc_keys_no_sha_3() {
    let long = [0x5b; 300];
    let passphrase = SecretBox::new(Box::new("a passphrase".to_owned()));
    for alg in HASHES {
        let keyed = !matches!(
            alg,
            HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512
        );
        for len in [0, 1, 55, 64, 111, 128, 136, 144, 300] {
            let (data, case) = (&long[..len], format!("{alg:?}, {len} bytes"));
            let [first, second] = ask_libraries(|side| side.digest().hash(alg, data).ok());
            assert!(first.is_some() && first == second, "{case}");
            // OpenSSL takes no empty key, and AWS-LC would.
            let key = keep(&long[..len.max(1)]);
            let expose = |key: SecretBox<Vec<u8>>| key.expose_secret().clone();
            let [first, second] = ask_libraries(|side| {
                let (kdf, salt) = (side.kdf(), (len > 0).then_some(data));
                let hkdf = kdf.hkdf(alg, &key, salt, data, 100);
                let pbkdf2 = kdf.pbkdf2_hmac(alg, &passphrase, data, 3, 100);
                let tag = side.hmac().hmac_with_hash(alg, &key, data);
                [tag, hkdf.map(expose), pbkdf2.map(expose)]
            });
            for (first, second) in first.into_iter().zip(second) {
                let first = first.expect(&case);
                match second {
                    Ok(second) => assert!(keyed && first == second, "{case}"),
                    Err(error) => assert!(!keyed && matches!(error, UnsupportedAlgorithm)),
                }
            }
        }
    }
    let empty = ask_libraries(|side| side.hmac().hmac(HmacAlg::Hs256, &keep(b""), b""));
    assert!(matches!(empty, [Err(InvalidKey), Err(InvalidKey)]));
}

#[test]
fn each_verifies_the_tag_of_the_other_and_no_part_of_it() {
    let key = keep(b"a key");
    for tag in ask_libraries(|side| side.hmac().hmac(HmacAlg::Hs256, &key, DATA)) {
        let tag = tag.expect("a tag");
        let longer = [&tag[..], &[0]].concat();
        for (told, verifies) in [
            (&tag[..], true),
            (&tag[..31], false),
            (&longer, false),
            (b"", false),
        ] {
            let read = |side: &dyn CryptoProvider| {
                let read = side.hmac().verify(HmacAlg::Hs256, &key, DATA, told);
                read.expect("an answer")
            };
            assert_eq!(ask_libraries(read), [verifies; 2]);
        }
    }
}

#[test]
fn each_opens_what_the_other_seals_with_the_tag_at_the_end() {
    for alg in [AeadAlg::A128Gcm, AeadAlg::A192Gcm, AeadAlg::A256Gcm] {
        let key = keep(&vec![7; alg.key_len()]);
        for len in [0, 1, 16, 1000] {
            let (text, case) = (vec![3; len], format!("{alg:?}, {len} bytes"));
            let seal = |side: &dyn CryptoProvider| {
                let sealed = side.aead().encrypt(alg, &key, &[1; 12], DATA, &text);
                sealed.expect("sealed")
            };
            let [first, second] = ask_libraries(seal);
            assert_eq!(first, second, "{case}");
            let open = |side: &dyn CryptoProvider, sealed: &[u8]| {
                side.aead().decrypt(alg, &key, &[1; 12], DATA, sealed)
            };
            let changed = replace_byte(&first, len, first[len] ^ 1);
            for library in LIBRARIES.iter() {
                assert_eq!(open(&**library, &first).expect(&case), text);
                let refused = open(&**library, &changed);
                assert!(matches!(refused, Err(OperationFailed)), "{case}");
            }
        }
    }
}

/// A database that nodes of both share: the key of a realm, a value under it, the
/// name of the root key, the keys of its digests, and a password.
#[test]
fn each_reads_what_the_other_keeps_under_the_same_root_key() {
    const SCOPE: SecretScope<'_> = SecretScope {
        tenant: "acme",
        realm_id: "main",
        purpose: "signing-key",
        id: "1",
    };
    let [openssl, aws_lc] = LIBRARIES.each_ref().map(|library| {
        let root_key = "a root key of a deployment";
        let envelope = Envelope::new(SharedProvider::clone(library), root_key);
        (library.password(), envelope.expect("an envelope"))
    });
    let password = SecretBox::new(Box::new("password".to_owned()));
    for ((hashes, writes), (verifies, reads)) in [(&openssl, &aws_lc), (&aws_lc, &openssl)] {
        let key = writes.generate_dek(1).expect("a key");
        let wrapped = writes.wrap_dek(&SCOPE, &key).expect("wrapped");
        let sealed = writes.seal(&key, &SCOPE, DATA).expect("sealed");
        let unwrapped = reads.unwrap_dek(&SCOPE, 1, &wrapped).expect("the key");
        assert!(unwrapped.key.expose() == key.key.expose());
        let opened = reads.open(&unwrapped, &SCOPE, &sealed).expect("a value");
        assert!(opened.expose_secret() == DATA);
        assert_eq!(writes.kek_id().ok(), reads.kek_id().ok());
        for purpose in [MacPurpose::TypedNames, MacPurpose::EmailProofs] {
            let derive = |side: &Envelope| side.derive_mac_key(purpose).expect("a key");
            assert!(derive(writes).expose() == derive(reads).expose());
        }
        let kept = hashes.hash(&password, Argon2Params::default());
        let kept = kept.expect("a hash");
        assert!(verifies.verify(&password, &kept).expect("an answer"));
        let other = SecretBox::new(Box::new("another".to_owned()));
        assert!(!verifies.verify(&other, &kept).expect("an answer"));
    }
}

/// `cargo test -p crypto --features aws-lc --release --test providers_agree --
/// --ignored --nocapture`: three minutes, and four lines for each algorithm.
#[test]
#[ignore = "a measure, run by hand in release"]
fn what_each_library_costs_is_printed() {
    println!("{:<28}{:>13}{:>14}", "", "OpenSSL", "AWS-LC");
    let [first, second] = LIBRARIES.each_ref().map(|library| &**library);
    let compare = |what: &str, run: &dyn Fn(&dyn CryptoProvider)| {
        measure::compare(what, || run(first), || run(second));
    };
    for len in [64, 4096] {
        let (key, data) = (keep(&[7; 32]), vec![3; len]);
        compare(&format!("SHA-256, {len} bytes"), &|side| {
            drop(
                side.digest()
                    .hash(HashAlg::Sha256, &data)
                    .expect("a digest"),
            );
        });
        compare(&format!("HMAC-SHA-256, {len} bytes"), &|side| {
            drop(
                side.hmac()
                    .hmac(HmacAlg::Hs256, &key, &data)
                    .expect("a tag"),
            );
        });
    }
    compare("seal and open 1 KB", &|side| {
        let (alg, key, nonce) = (AeadAlg::A256Gcm, keep(&[7; 32]), [1; 12]);
        let sealed = side.aead().encrypt(alg, &key, &nonce, DATA, &[3; 1024]);
        let sealed = sealed.expect("sealed");
        drop(
            side.aead()
                .decrypt(alg, &key, &nonce, DATA, &sealed)
                .expect("opened"),
        );
    });
    compare("draw 32 bytes", &|side| {
        side.rand().fill(&mut [0; 32]).expect("a draw");
    });
    for key in KEYS.iter().filter(|key| key.maker == "AWS-LC") {
        let alg = key.alg;
        let open = |side: &dyn SignerProvider| side.open_private(alg, &key.private).expect("a key");
        let read = |side: &dyn SignerProvider| side.open_public(alg, &key.public).expect("a key");
        let [openssl, aws_lc] = SIDES.map(|(_, side)| side);
        let (here, there) = (open(openssl), open(aws_lc));
        let signature = there.sign(DATA).expect("a signature");
        let verify = |side| assert!(read(side).verify(DATA, &signature).expect("an answer"));

        let what = |step: &str| format!("{alg} {step}");
        measure::compare(&what("open"), || drop(open(openssl)), || drop(open(aws_lc)));
        let sign = |key: &dyn OpenedPrivate| drop(key.sign(DATA).expect("a signature"));
        measure::compare(&what("sign"), || sign(&*here), || sign(&*there));
        measure::compare(
            &what("read and verify"),
            || verify(openssl),
            || verify(aws_lc),
        );
        let make = |side: &dyn SignerProvider| drop(side.generate(alg).expect("a pair"));
        measure::compare(&what("make"), || make(openssl), || make(aws_lc));
    }
}

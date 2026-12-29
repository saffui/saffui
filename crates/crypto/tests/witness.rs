//! What the crate writes, read by a witness written apart from it: `reader` holds
//! the RustCrypto packages and the formats, and calls nothing of the crate.

use std::io::Write as _;
use std::iter::repeat_with;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crypto::adapters::seal::EnvelopeSealer;
use crypto::adapters::sign::JoseSigner;
use crypto::adapters::{FIPS_STRICT, ProviderKind, SharedProvider, open_provider};
use crypto::envelope::Envelope;
use crypto::provider::{CryptoError, HashAlg, PublicNumbers, SignAlg};
use data_encoding::HEXLOWER;
use hkdf::HmacImpl;
use hmac::{EagerHash, Hmac, KeyInit, Mac};
use saffui_core::ports::crypto::{CryptoFailure, GeneratedSigningKey, HeadAlgorithm};
use saffui_core::ports::crypto::{SealPlace, Sealer, SignatureAlgorithm, Signer};
use saffui_core::secret::Secret;
use secrecy::{ExposeSecret, SecretBox};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::runtime::Runtime;
use uuid::Uuid;

const MESSAGE: &[u8] = b"header.payload";
/// A root key whose text in base64url has both letters that base64 has not.
const ROOT: [u8; 32] = [0xfb; 32];

/// A key as it is published, the same key as it is kept, and a signature of
/// `MESSAGE` made from the latter.
struct Written {
    /// None for a key that nothing publishes.
    key_id: Option<String>,
    jwk: Value,
    at_rest: Vec<u8>,
    signature: Vec<u8>,
}

/// One key per algorithm and per library, shared by the tests: an RSA key takes long.
static WRITTEN: LazyLock<Vec<Written>> =
    LazyLock::new(|| open_each().iter().flat_map(write_keys).collect());

fn open_each() -> Vec<SharedProvider> {
    let open = |kind| match kind {
        ProviderKind::OpenSsl => open_provider().expect("a provider"),
        #[cfg(feature = "aws-lc")]
        ProviderKind::AwsLc => crypto::adapters::open_provider_of(kind).expect("AWS-LC"),
    };
    ProviderKind::ALL.map(open).into()
}

fn write_keys(provider: &SharedProvider) -> Vec<Written> {
    let runtime = Runtime::new().expect("a runtime");
    let signer = JoseSigner::new(provider.clone());
    let mut written = Vec::new();
    for algorithm in SignatureAlgorithm::ALL {
        if signer.signs_in(algorithm) {
            let made = runtime.block_on(signer.generate_key(algorithm, Box::new(())));
            let sign = |key: &Secret| signer.sign(algorithm, key, MESSAGE);
            written.push(keep_key(made.expect("a key"), sign));
        } else {
            assert!(FIPS_STRICT && algorithm == SignatureAlgorithm::EdDsa);
        }
    }
    let Some(heads) = signer.heads() else {
        // One that carries it and fails at it is broken, and not without it.
        let made = provider.signer().generate(SignAlg::MlDsa87);
        assert!(matches!(made, Err(CryptoError::UnsupportedAlgorithm)));
        // Written past the harness, which shows nothing of a test that passes.
        let unread = "carries no ML-DSA, whose keys and signatures go unread";
        writeln!(std::io::stderr(), "witness: {} {unread}", provider.name()).expect("a line");
        return written;
    };
    for algorithm in HeadAlgorithm::ALL {
        let made = runtime.block_on(heads.generate_key(algorithm, Box::new(())));
        let sign = |key: &Secret| heads.sign(algorithm, key, MESSAGE);
        written.push(keep_key(made.expect("a key"), sign));
    }
    written.push(write_ml_dsa_65(provider));
    written
}

fn keep_key<A>(
    key: GeneratedSigningKey<A>,
    sign: impl Fn(&Secret) -> Result<Vec<u8>, CryptoFailure>,
) -> Written {
    Written {
        signature: sign(&key.private_key).expect("a signature"),
        at_rest: key.private_key.expose().to_vec(),
        key_id: Some(key.key_id),
        jwk: key.public_jwk,
    }
}

/// Nothing publishes a key in ML-DSA-65: the members of its JWK are written here.
fn write_ml_dsa_65(provider: &SharedProvider) -> Written {
    let algorithm = SignAlg::MlDsa65;
    let (key, numbers) = provider.signer().generate(algorithm).expect("a key");
    let PublicNumbers::MlDsa { public } = numbers else {
        panic!("not the numbers of ML-DSA");
    };
    let opened = provider.signer().open_private(algorithm, &key);
    let signature = opened.expect("the key opens").sign(MESSAGE);
    Written {
        key_id: None,
        jwk: json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": URL_SAFE_NO_PAD.encode(public)}),
        at_rest: key.der().to_vec(),
        signature: signature.expect("a signature"),
    }
}

fn flip_bit(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    flipped[at] ^= 1;
    flipped
}

fn draw_bytes(provider: &SharedProvider, length: usize) -> Vec<u8> {
    let mut drawn = vec![0; length];
    provider.rand().fill(&mut drawn).expect("random bytes");
    drawn
}

fn draw_id(provider: &SharedProvider) -> Uuid {
    Uuid::from_slice(&draw_bytes(provider, 16)).expect("16 bytes")
}

#[test]
fn a_signature_verifies_under_the_published_key_until_a_bit_changes() {
    for written in WRITTEN.iter() {
        let (jwk, signature) = (&written.jwk, &written.signature);
        let name = &jwk["alg"];
        assert!(reader::verifies(jwk, MESSAGE, signature), "{name}");
        let other = flip_bit(MESSAGE, 0);
        assert!(!reader::verifies(jwk, &other, signature), "{name}");
        for at in [0, signature.len() / 2, signature.len() - 1] {
            let other = flip_bit(signature, at);
            assert!(!reader::verifies(jwk, MESSAGE, &other), "{name} at {at}");
        }
    }
}

#[test]
fn a_private_key_at_rest_reads_in_its_one_form_and_gives_the_published_key() {
    for Written { jwk, at_rest, .. } in WRITTEN.iter() {
        println!("{}", jwk["alg"]);
        reader::check_private_key(jwk, at_rest);
    }
}

#[test]
fn a_published_key_is_named_by_its_thumbprint_and_serves_to_sign() {
    let find_name = |written: &'static Written| Some((&written.jwk, written.key_id.as_ref()?));
    for (jwk, key_id) in WRITTEN.iter().filter_map(find_name) {
        let name = reader::compute_thumbprint(jwk);
        assert_eq!((&jwk["kid"], &jwk["use"]), (&json!(name), &json!("sig")));
        assert_eq!(*key_id, name, "{jwk}");
    }
}

#[test]
fn a_number_that_starts_with_a_zero_byte_is_written_at_its_full_width() {
    let runtime = Runtime::new().expect("a runtime");
    for provider in open_each() {
        let signer = JoseSigner::new(provider);
        for (algorithm, width) in [
            (SignatureAlgorithm::Es256, 32),
            (SignatureAlgorithm::Es384, 48),
        ] {
            let make = || runtime.block_on(signer.generate_key(algorithm, Box::new(())));
            // The numbers are x and y, then r and s. One in 256 starts with a zero,
            // and a pair too short has lost it.
            for at in [0, width] {
                let is_low = |pair: &[u8]| pair.len() < 2 * width || pair[at] == 0;
                let key = repeat_with(|| make().expect("a key"))
                    .take(10_000)
                    .find(|key| is_low(&reader::read_coordinates(&key.public_jwk).concat()));
                let key = key.expect("a coordinate that starts with a zero");
                let sign = || signer.sign(algorithm, &key.private_key, MESSAGE);
                let signature = repeat_with(|| sign().expect("a signature"))
                    .take(10_000)
                    .find(|signature| is_low(signature));
                let signature = signature.expect("a signature that has such a number");
                assert!(reader::verifies(&key.public_jwk, MESSAGE, &signature));
            }
        }
    }
}

#[test]
fn a_sealed_value_opens_from_the_root_key_for_the_place_it_was_sealed_in() {
    for provider in open_each() {
        let sealer = EnvelopeSealer::new(provider.clone(), &Secret::new(ROOT.to_vec()));
        let sealer = sealer.expect("a sealer");
        let place = SealPlace {
            tenant: draw_id(&provider),
            realm: draw_id(&provider),
            purpose: "witness",
            row: draw_id(&provider),
        };
        let wrapped = sealer.make_data_key(place.tenant, place.realm, 258);
        let wrapped = wrapped.expect("a data key");

        // The root key counts as its text in base64url.
        let text = URL_SAFE_NO_PAD.encode(ROOT);
        let label = b"saffui/kek-wrap/v1";
        let wrapping = reader::derive::<Hmac<Sha256>>(text.as_bytes(), None, label, 32);
        let [tenant, realm, row] = [place.tenant, place.realm, place.row].map(|id| id.to_string());
        let bound = [&tenant, &realm, "realm-data-key", "258"];
        let data_key = reader::open_sealed(&wrapping, 258, bound, &wrapped.wrapped);
        for length in [0, 1, 15, 16, 17, 5000] {
            let value = draw_bytes(&provider, length);
            let sealed = sealer.seal(&wrapped, &place, &Secret::new(value.clone()));
            let sealed = sealed.expect("a sealed value");
            let bound = [&tenant, &realm, "witness", &row];
            let opened = reader::open_sealed(&data_key, 258, bound, &sealed);
            assert_eq!(opened, value, "{length} bytes");
        }
    }
}

#[test]
fn the_name_of_the_root_key_and_its_digests_are_those_of_its_labels() {
    for provider in open_each() {
        let text = URL_SAFE_NO_PAD.encode(ROOT);
        let envelope = Envelope::new(provider.clone(), &text).expect("an envelope");
        let name = reader::authenticate::<Hmac<Sha256>>(text.as_bytes(), b"saffui/kek-id/v1");
        let name = HEXLOWER.encode(&name[..16]);
        assert_eq!(envelope.kek_id().expect("a name"), name);

        let sealer = EnvelopeSealer::new(provider.clone(), &Secret::new(ROOT.to_vec()));
        let sealer = sealer.expect("a sealer");
        let (tenant, realm) = (draw_id(&provider), draw_id(&provider));
        let typed_name = sealer.digest_typed_name(tenant, realm, b"ama");
        let email_proof = sealer.digest_email_proof(tenant, realm, b"ama");
        for (label, digest) in [
            ("saffui/typed-names/v1", typed_name),
            ("saffui/email-proofs/v1", email_proof),
        ] {
            let key = reader::derive::<Hmac<Sha256>>(text.as_bytes(), None, label.as_bytes(), 32);
            let bound = [tenant.as_bytes(), realm.as_bytes(), &b"ama"[..]].concat();
            let expected = reader::authenticate::<Hmac<Sha256>>(&key, &bound);
            assert_eq!(digest.expect("a digest"), expected, "{label}");
        }
    }
}

#[test]
fn the_digests_the_macs_and_the_derived_keys_agree_around_the_size_of_a_block() {
    for provider in open_each() {
        compare_hash::<Sha256>(&provider, HashAlg::Sha256, 64);
        compare_hash::<Sha384>(&provider, HashAlg::Sha384, 128);
        compare_hash::<Sha512>(&provider, HashAlg::Sha512, 128);
    }
}

fn compare_hash<D>(provider: &SharedProvider, hash: HashAlg, block: usize)
where
    D: Digest + EagerHash,
    Hmac<D>: HmacImpl + KeyInit + Mac,
{
    let lengths = [0, 1, block - 1, block, block + 1, 5000];
    for of_data in lengths {
        let data = draw_bytes(provider, of_data);
        let digest = provider.digest().hash(hash, &data).expect("a digest");
        let expected = reader::digest::<D>(&data);
        assert_eq!(digest, expected, "{hash:?} of {of_data} bytes");
        for of_key in lengths {
            let key = draw_bytes(provider, of_key);
            let boxed = SecretBox::new(Box::new(key.clone()));
            let case = format!("{hash:?}, {of_data} bytes under a key of {of_key}");
            // The library takes no empty MAC key.
            if of_key > 0 {
                let mac = provider.hmac().hmac_with_hash(hash, &boxed, &data);
                let expected = reader::authenticate::<Hmac<D>>(&key, &data);
                assert_eq!(mac.expect("a MAC"), expected, "{case}");
            }
            // In one block, over two of them, and in as many as HKDF gives.
            for (salt, info, length) in [
                (None, &data[..], 1),
                (Some(&data[..]), &data, 2 * digest.len() + 1),
                (Some(&data), b"info", 255 * digest.len()),
            ] {
                let derived = provider.kdf().hkdf(hash, &boxed, salt, info, length);
                let expected = reader::derive::<Hmac<D>>(&key, salt, info, length);
                let derived = derived.expect("a derived key");
                assert_eq!(*derived.expose_secret(), expected, "{case}, {length}");
            }
        }
    }
}

/// The reading half. It starts from bytes and from the text of a published key.
mod reader {
    use aes_gcm::Aes256Gcm;
    use aes_gcm::aead::{Aead, Payload};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hkdf::{GenericHkdf, HmacImpl};
    use hmac::{KeyInit, Mac};
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams};
    use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey, RsaPssParams};
    use rsa::pkcs8::der::{Encode, asn1::AnyRef};
    use rsa::pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};
    use rsa::signature::Verifier;
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    fn read_member<'a>(jwk: &'a Value, name: &str) -> &'a str {
        let member = jwk[name].as_str();
        member.unwrap_or_else(|| panic!("no {name} in {jwk}"))
    }

    /// The algorithm of a key, whose type and curve are its own (RFC 7518, 6; RFC
    /// 8037, 2; RFC 9964, 3).
    fn read_algorithm(jwk: &Value) -> &str {
        let algorithm = read_member(jwk, "alg");
        let (kty, crv) = match algorithm {
            "ES256" => ("EC", Some("P-256")),
            "ES384" => ("EC", Some("P-384")),
            "RS256" | "PS256" => ("RSA", None),
            "EdDSA" => ("OKP", Some("Ed25519")),
            "ML-DSA-65" | "ML-DSA-87" => ("AKP", None),
            other => panic!("the witness reads no {other}"),
        };
        let written = ["kty", "crv"].map(|name| jwk[name].as_str());
        assert_eq!(written, [Some(kty), crv], "{jwk}");
        algorithm
    }

    fn read_number(jwk: &Value, name: &str) -> Vec<u8> {
        let number = URL_SAFE_NO_PAD.decode(read_member(jwk, name));
        number.unwrap_or_else(|refusal| panic!("{name} in {jwk}: {refusal}"))
    }

    pub fn read_coordinates(jwk: &Value) -> [Vec<u8>; 2] {
        ["x", "y"].map(|name| read_number(jwk, name))
    }

    /// The uncompressed point (SEC 1, 2.3.3) of coordinates at their full width
    /// (RFC 7518, 6.2.1.2).
    fn read_point(jwk: &Value, width: usize) -> Vec<u8> {
        let [x, y] = read_coordinates(jwk);
        assert_eq!((x.len(), y.len()), (width, width), "{jwk}");
        [&[4], &x[..], &y].concat()
    }

    /// The numbers of an RSA key, without a leading zero (RFC 7518, 6.3.1).
    fn read_rsa_key(jwk: &Value) -> rsa::PublicKey {
        let read = |name| {
            let number = read_number(jwk, name);
            assert_ne!(number[0], 0, "{name} in {jwk}");
            rsa::BoxedUint::from_be_slice_vartime(&number)
        };
        rsa::PublicKey::new(read("n"), read("e")).expect("an RSA key")
    }

    /// Whether `signature` is one of `message` under a key as it is published.
    pub fn verifies(jwk: &Value, message: &[u8], signature: &[u8]) -> bool {
        match read_algorithm(jwk) {
            "ES256" => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&read_point(jwk, 32));
                p256::ecdsa::Signature::from_slice(signature)
                    .and_then(|signature| key.expect("a point").verify(message, &signature))
                    .is_ok()
            }
            "ES384" => {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&read_point(jwk, 48));
                p384::ecdsa::Signature::from_slice(signature)
                    .and_then(|signature| key.expect("a point").verify(message, &signature))
                    .is_ok()
            }
            "RS256" => {
                let key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(read_rsa_key(jwk));
                rsa::pkcs1v15::Signature::try_from(signature)
                    .and_then(|signature| key.verify(message, &signature))
                    .is_ok()
            }
            "PS256" => {
                let key = rsa::pss::VerifyingKey::<Sha256>::new(read_rsa_key(jwk));
                rsa::pss::Signature::try_from(signature)
                    .and_then(|signature| key.verify(message, &signature))
                    .is_ok()
            }
            "EdDSA" => {
                let x = read_number(jwk, "x").try_into().expect("32 bytes");
                let key = ed25519_dalek::VerifyingKey::from_bytes(&x).expect("a point");
                ed25519_dalek::Signature::from_slice(signature)
                    .and_then(|signature| key.verify_strict(message, &signature))
                    .is_ok()
            }
            "ML-DSA-65" => verifies_ml_dsa::<MlDsa65>(jwk, message, signature),
            "ML-DSA-87" => verifies_ml_dsa::<MlDsa87>(jwk, message, signature),
            other => panic!("the witness reads no {other}"),
        }
    }

    fn verifies_ml_dsa<P: MlDsaParams>(jwk: &Value, message: &[u8], signature: &[u8]) -> bool {
        let public = read_number(jwk, "pub");
        let public = EncodedVerifyingKey::<P>::try_from(&public[..]).expect("a key of its length");
        ml_dsa::Signature::<P>::try_from(signature)
            .and_then(|signature| ml_dsa::VerifyingKey::decode(&public).verify(message, &signature))
            .is_ok()
    }

    /// The thumbprint of a published key (RFC 7638, 3.2; RFC 8037, 2; RFC 9964, 6).
    pub fn compute_thumbprint(jwk: &Value) -> String {
        let read = |name| read_member(jwk, name);
        let canonical = match read("kty") {
            "EC" => {
                let [crv, x, y] = ["crv", "x", "y"].map(read);
                format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            "RSA" => {
                let [e, n] = ["e", "n"].map(read);
                format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#)
            }
            "OKP" => {
                let [crv, x] = ["crv", "x"].map(read);
                format!(r#"{{"crv":"{crv}","kty":"OKP","x":"{x}"}}"#)
            }
            "AKP" => {
                let [alg, public] = ["alg", "pub"].map(read);
                format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{public}"}}"#)
            }
            other => panic!("the witness reads no {other}"),
        };
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical))
    }

    /// Reads a private key in the one form it is kept in, and finds the published
    /// key again. The seed of ML-DSA is read alone: no key is made from it.
    pub fn check_private_key(jwk: &Value, der: &[u8]) {
        match read_algorithm(jwk) {
            // SEC 1, C.4, with the name of the curve and the public point.
            "ES256" => {
                let key = p256::SecretKey::from_sec1_der(der).expect("an EC key");
                assert_eq!(key.to_sec1_der().expect("a key")[..], *der);
                assert_eq!(key.public_key().to_sec1_bytes()[..], read_point(jwk, 32));
            }
            "ES384" => {
                let key = p384::SecretKey::from_sec1_der(der).expect("an EC key");
                assert_eq!(key.to_sec1_der().expect("a key")[..], *der);
                assert_eq!(key.public_key().to_sec1_bytes()[..], read_point(jwk, 48));
            }
            // RFC 8017, A.1: the parameters are NULL.
            "RS256" => {
                let key = read_pkcs8(der, "1.2.840.113549.1.1.1", Some(vec![5, 0]));
                check_rsa_key(jwk, &key);
            }
            // RFC 8017, A.2.3: SHA-256, MGF1 over it, and a salt of its length. SHA-256
            // is named without its NULL, which RFC 4055, 2.1 has every reader accept.
            "PS256" => {
                let mut parameters = RsaPssParams::new::<Sha256>(32);
                parameters.hash.parameters = None;
                parameters.mask_gen.parameters = Some(parameters.hash);
                let parameters = parameters.to_der().expect("a DER");
                let key = read_pkcs8(der, "1.2.840.113549.1.1.10", Some(parameters));
                check_rsa_key(jwk, &key);
            }
            // RFC 8410, 7: an octet string of the seed inside the one of PKCS#8.
            "EdDSA" => {
                let key = read_pkcs8(der, "1.3.101.112", None);
                let seed = key.strip_prefix(&[4, 32]).expect("an octet string");
                let seed = seed.try_into().expect("32 bytes");
                let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
                assert_eq!(public.as_bytes()[..], read_number(jwk, "x"));
            }
            "ML-DSA-65" => check_seed(&read_pkcs8(der, "2.16.840.1.101.3.4.3.18", None)),
            "ML-DSA-87" => check_seed(&read_pkcs8(der, "2.16.840.1.101.3.4.3.19", None)),
            other => panic!("the witness reads no {other}"),
        }
    }

    /// Opens a PKCS#8 of version 0 without attributes, whose algorithm is
    /// `identifier` under `parameters`.
    fn read_pkcs8(der: &[u8], identifier: &str, parameters: Option<Vec<u8>>) -> Vec<u8> {
        let read = PrivateKeyInfoRef::try_from(der).expect("a PKCS#8");
        assert!(read.public_key.is_none(), "a version 1");
        assert_eq!(read.to_der().expect("a DER"), der);
        let write = |parameters: AnyRef<'_>| parameters.to_der().expect("a DER");
        assert_eq!(read.algorithm.oid, ObjectIdentifier::new_unwrap(identifier));
        assert_eq!(read.algorithm.parameters.map(write), parameters);
        read.private_key.as_bytes().to_vec()
    }

    fn check_rsa_key(jwk: &Value, der: &[u8]) {
        let key = rsa::PrivateKey::from_pkcs1_der(der).expect("an RSA key");
        assert_eq!(key.to_pkcs1_der().expect("a DER").as_bytes(), der);
        assert_eq!(*key.as_public_key(), read_rsa_key(jwk));
    }

    /// The seed alone, under the context tag 0 (RFC 9881, 6).
    fn check_seed(key: &[u8]) {
        let seed = key.strip_prefix(&[0x80, 32]).expect("a seed alone");
        assert_eq!(seed.len(), 32);
    }

    /// Opens `SAF1`, a generation, a nonce, a ciphertext and its tag, bound to the
    /// tenant, realm, purpose and row of `place`, each behind its length.
    pub fn open_sealed(key: &[u8], generation: u32, place: [&str; 4], sealed: &[u8]) -> Vec<u8> {
        let mut bound = b"SAF1".to_vec();
        for part in place {
            bound.extend(u32::try_from(part.len()).expect("a length").to_be_bytes());
            bound.extend(part.as_bytes());
        }
        let (magic, rest) = sealed.split_at(4);
        let (written_generation, rest) = rest.split_at(4);
        let (nonce, ciphertext) = rest.split_at(12);
        assert_eq!(magic, b"SAF1");
        assert_eq!(written_generation, generation.to_be_bytes());
        let (msg, aad) = (ciphertext, &bound[..]);
        let key = Aes256Gcm::new_from_slice(key).expect("a key of 32 bytes");
        let nonce = nonce.try_into().expect("12 bytes");
        let opened = key.decrypt(nonce, Payload { msg, aad });
        opened.expect("the sealed value opens")
    }

    pub fn digest<D: Digest>(data: &[u8]) -> Vec<u8> {
        D::digest(data).to_vec()
    }

    pub fn authenticate<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mac = <M as KeyInit>::new_from_slice(key).expect("a key of any length");
        mac.chain_update(data).finalize().into_bytes().to_vec()
    }

    pub fn derive<M: HmacImpl>(
        key: &[u8],
        salt: Option<&[u8]>,
        info: &[u8],
        length: usize,
    ) -> Vec<u8> {
        let mut derived = vec![0; length];
        let from = GenericHkdf::<M>::new(salt, key);
        from.expand(info, &mut derived).expect("a length it gives");
        derived
    }
}

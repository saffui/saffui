//! Keys and signatures of the provider against those of the JOSE layer, a witness
//! here: each reads what the other wrote.

use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use crypto::jose::jwk::alg::ec::{EcCurve, EcKeyPair};
use crypto::jose::jwk::alg::ed::{EdCurve, EdKeyPair};
use crypto::jose::jwk::alg::rsa::RsaKeyPair;
use crypto::jose::jwk::{Jwk, KeyPair};
use crypto::jose::jws::alg::ecdsa::EcdsaJwsAlgorithm;
use crypto::jose::jws::alg::eddsa::EddsaJwsAlgorithm;
use crypto::jose::jws::alg::rsassa::RsassaJwsAlgorithm;
use crypto::jose::jws::alg::rsassa_pss::RsassaPssJwsAlgorithm;
use crypto::jose::jws::{JwsSigner, JwsVerifier};
use crypto::provider::{PrivateKey, SignAlg};
use crypto::thumbprint::jwk_sha256_thumbprint;
use saffui_core::ports::crypto::{SignatureAlgorithm, Signer};
use saffui_core::secret::Secret;
use serde_json::Value;

use SignatureAlgorithm::{EdDsa, Es256, Es384, Ps256, Rs256};

/// The algorithms in the order of the columns of the tables below.
const ALGORITHMS: [SignatureAlgorithm; 5] = [Es256, Es384, Rs256, Ps256, EdDsa];
const MESSAGE: &[u8] = b"header.payload";

fn open_signer() -> JoseSigner {
    JoseSigner::new(open_provider().expect("a provider"))
}

/// The algorithms this build signs in.
fn list_served() -> impl Iterator<Item = SignatureAlgorithm> {
    let signer = open_signer();
    let served = move |algorithm: &SignatureAlgorithm| signer.signs_in(*algorithm);
    ALGORITHMS.into_iter().filter(served)
}

fn make_in_layer(algorithm: SignatureAlgorithm) -> Box<dyn KeyPair> {
    match algorithm {
        Es256 => Box::new(EcKeyPair::generate(EcCurve::P256).expect("a pair")),
        Es384 => Box::new(EcKeyPair::generate(EcCurve::P384).expect("a pair")),
        Rs256 => Box::new(RsaKeyPair::generate(3072).expect("a pair")),
        Ps256 => Box::new(
            RsassaPssJwsAlgorithm::Ps256
                .generate_key_pair(3072)
                .expect("a pair"),
        ),
        EdDsa => Box::new(EdKeyPair::generate(EdCurve::Ed25519).expect("a pair")),
    }
}

/// A private key read by the layer, to be written again.
fn read_pair_in_layer(algorithm: SignatureAlgorithm, der: &[u8]) -> Box<dyn KeyPair> {
    match algorithm {
        Es256 => Box::new(EcKeyPair::from_der(der, Some(EcCurve::P256)).expect("a pair")),
        Es384 => Box::new(EcKeyPair::from_der(der, Some(EcCurve::P384)).expect("a pair")),
        Rs256 => Box::new(RsaKeyPair::from_der(der).expect("a pair")),
        Ps256 => Box::new(
            RsassaPssJwsAlgorithm::Ps256
                .key_pair_from_der(der)
                .expect("a pair"),
        ),
        EdDsa => Box::new(EdKeyPair::from_der(der).expect("a pair")),
    }
}

fn read_signer_in_layer(algorithm: SignatureAlgorithm, der: &[u8]) -> Option<Box<dyn JwsSigner>> {
    Some(match algorithm {
        Es256 => Box::new(EcdsaJwsAlgorithm::Es256.signer_from_der(der).ok()?),
        Es384 => Box::new(EcdsaJwsAlgorithm::Es384.signer_from_der(der).ok()?),
        Rs256 => Box::new(RsassaJwsAlgorithm::Rs256.signer_from_der(der).ok()?),
        Ps256 => Box::new(RsassaPssJwsAlgorithm::Ps256.signer_from_der(der).ok()?),
        EdDsa => Box::new(EddsaJwsAlgorithm::Eddsa.signer_from_der(der).ok()?),
    })
}

fn read_verifier_in_layer(
    algorithm: SignatureAlgorithm,
    public_jwk: &Value,
) -> Option<Box<dyn JwsVerifier>> {
    let key = Jwk::from_map(public_jwk.as_object()?.clone()).ok()?;
    Some(match algorithm {
        Es256 => Box::new(EcdsaJwsAlgorithm::Es256.verifier_from_jwk(&key).ok()?),
        Es384 => Box::new(EcdsaJwsAlgorithm::Es384.verifier_from_jwk(&key).ok()?),
        Rs256 => Box::new(RsassaJwsAlgorithm::Rs256.verifier_from_jwk(&key).ok()?),
        Ps256 => Box::new(RsassaPssJwsAlgorithm::Ps256.verifier_from_jwk(&key).ok()?),
        EdDsa => Box::new(EddsaJwsAlgorithm::Eddsa.verifier_from_jwk(&key).ok()?),
    })
}

/// The JWK of a key the layer holds, named by its thumbprint as it is published.
fn publish_from_layer(algorithm: SignatureAlgorithm, pair: &dyn KeyPair) -> Value {
    let provider = open_provider().expect("a provider");
    let mut public = pair.to_jwk_public_key();
    let key_id = jwk_sha256_thumbprint(provider.as_ref(), &public).expect("a thumbprint");
    public.set_key_id(key_id);
    public.set_algorithm(algorithm.name());
    public.set_key_use("sig");
    Value::Object(public.into())
}

#[tokio::test]
async fn each_signs_under_the_keys_of_the_other_and_verifies_what_it_signed() {
    let signer = open_signer();
    for algorithm in list_served() {
        let made = signer.generate_key(algorithm, Box::new(())).await;
        let made = made.expect("a key");
        let of_layer = make_in_layer(algorithm);
        let public_of_layer = publish_from_layer(algorithm, of_layer.as_ref());
        let of_layer = Secret::new(of_layer.to_der_private_key());

        for (whose, private_key, public_jwk) in [
            ("provider", &made.private_key, &made.public_jwk),
            ("layer", &of_layer, &public_of_layer),
        ] {
            let signed = signer.sign(algorithm, private_key, MESSAGE);
            let signed_in_layer = read_signer_in_layer(algorithm, private_key.expose())
                .and_then(|key| key.sign(MESSAGE).ok());
            for (by, signature) in [("provider", signed.ok()), ("layer", signed_in_layer)] {
                let case = format!("{algorithm:?}, key of the {whose}, signed by the {by}");
                let signature = signature.expect(&case);
                for (message, verifies) in [(MESSAGE, true), (b"another", false)] {
                    let answered = signer.verify(algorithm, public_jwk, message, &signature);
                    assert_eq!(answered, Ok(verifies), "{case}");
                    let read = read_verifier_in_layer(algorithm, public_jwk).expect(&case);
                    let answered = read.verify(message, &signature).is_ok();
                    assert_eq!(answered, verifies, "{case}, read by the layer");
                }
            }
        }
    }
}

/// What follows the length of a private key at rest, up to its secret: SEC 1
/// for EC, PKCS#8 version 0 for the others.
fn write_header(algorithm: SignatureAlgorithm) -> &'static [u8] {
    match algorithm {
        // Version 1, then a private value of 32 or 48 bytes.
        Es256 => b"\x02\x01\x01\x04\x20",
        Es384 => b"\x02\x01\x01\x04\x30",
        // `rsaEncryption`, its parameters null.
        Rs256 => {
            b"\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x04\x82"
        }
        // `id-RSASSA-PSS`: SHA-256, MGF1 over SHA-256, a salt of 32 bytes.
        Ps256 => {
            b"\x02\x01\x00\x30\x3d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x30\
              \xa0\x0d\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\
              \xa1\x1a\x30\x18\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\
              \x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\
              \xa2\x03\x02\x01\x20\x04\x82"
        }
        // `id-Ed25519`, without parameters.
        EdDsa => b"\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20",
    }
}

#[tokio::test]
async fn both_keep_a_private_key_in_the_same_bytes() {
    let signer = open_signer();
    for algorithm in list_served() {
        let made = signer.generate_key(algorithm, Box::new(())).await;
        let made = made.expect("a key").private_key;
        let of_layer = make_in_layer(algorithm).to_der_private_key();

        for (whose, der) in [("provider", made.expose()), ("layer", &of_layer)] {
            let length = match der[1] {
                0x82 => 4,
                0x81 => 3,
                _ => 2,
            };
            assert!(
                der[length..].starts_with(write_header(algorithm)),
                "{algorithm:?}, key of the {whose}"
            );
        }
        let again = read_pair_in_layer(algorithm, made.expose()).to_der_private_key();
        assert!(again == made.expose(), "{algorithm:?}, written again");
    }
}

/// Whether a coordinate starts with a zero byte, which its JWK keeps (RFC 7518,
/// 6.2.1.2): one in 256 does.
fn starts_with_zero(coordinate: &Value) -> bool {
    let written = coordinate.as_str().expect("a coordinate");
    let decoded = URL_SAFE_NO_PAD.decode(written).expect("base64url");
    decoded[0] == 0
}

#[tokio::test]
async fn both_publish_a_key_in_the_same_bytes_under_the_same_name() {
    let signer = open_signer();
    for algorithm in list_served() {
        loop {
            let made = signer.generate_key(algorithm, Box::new(())).await;
            let made = made.expect("a key");
            let read = read_pair_in_layer(algorithm, made.private_key.expose());

            let expected = publish_from_layer(algorithm, read.as_ref());

            assert_eq!(made.public_jwk.to_string(), expected.to_string());
            assert_eq!(expected["kid"], made.key_id.as_str());
            if algorithm != Es256 || starts_with_zero(&expected["x"]) {
                break;
            }
        }
    }
}

/// Which key serves which algorithm: a row for each key and a column for each
/// algorithm, both in the order of [`ALGORITHMS`].
type Table = [&'static str; 5];

const SIGNS: Table = ["+....", ".+...", "..+..", "...+.", "....+"];

/// Without its `alg`, the JWK of an RSA key names no padding: it reads for both.
const VERIFIES: Table = ["+....", ".+...", "..++.", "..++.", "....+"];

#[test]
fn each_key_serves_the_algorithms_a_table_written_by_hand_gives_it() {
    let signer = open_signer();
    for ((made_for, signs), verifies) in ALGORITHMS.into_iter().zip(SIGNS).zip(VERIFIES) {
        let pair = make_in_layer(made_for);
        let private_key = Secret::new(pair.to_der_private_key());
        let mut public_jwk = Value::Object(pair.to_jwk_public_key().into());
        for told in ["alg", "use"] {
            public_jwk.as_object_mut().expect("a key").remove(told);
        }
        for (column, algorithm) in ALGORITHMS.into_iter().enumerate() {
            let serves = |row: &str| row.as_bytes()[column] == b'+' && signer.signs_in(algorithm);
            let case = format!("a key of {made_for:?} for {algorithm:?}");

            let signed = signer.sign(algorithm, &private_key, MESSAGE);
            assert_eq!(signed.is_ok(), serves(signs), "{case}, to sign");
            let read = signer.verify(algorithm, &public_jwk, MESSAGE, &[1; 64]);
            assert_eq!(read.is_ok(), serves(verifies), "{case}, to verify");
            if let Ok(signature) = signed {
                let read = read_verifier_in_layer(algorithm, &public_jwk).expect(&case);
                assert!(
                    read.verify(MESSAGE, &signature).is_ok(),
                    "{case}, by the layer"
                );
            }
        }
    }
}

/// Runs both in turn, in batches of some milliseconds, for three seconds, and
/// prints the median of each and the cost of the provider beside the layer.
fn compare(what: &str, mut layer: impl FnMut(), mut provider: impl FnMut()) {
    let started = Instant::now();
    layer();
    provider();
    let once = started.elapsed() / 2;
    let batch = (Duration::from_millis(4).as_nanos() / once.as_nanos().max(1)).clamp(1, 1000);
    let time = |run: &mut dyn FnMut()| {
        let started = Instant::now();
        (0..batch).for_each(|_| run());
        started.elapsed().as_secs_f64() * 1e6 / f64::from(u32::try_from(batch).expect("a count"))
    };
    let (mut of_layer, mut of_provider) = (Vec::new(), Vec::new());
    while started.elapsed() < Duration::from_secs(3) {
        of_layer.push(time(&mut layer));
        of_provider.push(time(&mut provider));
    }
    let find_median = |times: &mut Vec<f64>| {
        times.sort_by(f64::total_cmp);
        times[times.len() / 2]
    };
    let (layer, provider) = (find_median(&mut of_layer), find_median(&mut of_provider));
    let more = (provider / layer - 1.0) * 100.0;
    println!("{what:<28}{layer:>10.1} us {provider:>10.1} us {more:>+7.1} %");
}

/// `cargo test -p crypto --release --test signing_against_jose -- --ignored
/// --nocapture`: a minute, and one line for each comparison.
#[tokio::test]
#[ignore = "a measure, run by hand in release"]
async fn what_the_provider_and_the_layer_each_cost_is_printed() {
    let (signer, provider) = (open_signer(), open_provider().expect("a provider"));
    println!("{:<28}{:>13}{:>14}", "", "layer", "provider");
    for algorithm in list_served() {
        let made = signer.generate_key(algorithm, Box::new(())).await;
        let made = made.expect("a key");
        let der = made.private_key.expose();
        let alg: SignAlg = algorithm.name().parse().expect("an algorithm");
        let open = || {
            let key = PrivateKey::from_der(der);
            provider.signer().open_private(alg, &key).expect("a key")
        };
        let of_layer = read_signer_in_layer(algorithm, der).expect("a key");
        let of_provider = open();
        let signature = of_provider.sign(MESSAGE).expect("a signature");

        compare(
            &format!("{} open", algorithm.name()),
            || drop(read_signer_in_layer(algorithm, der)),
            || drop(open()),
        );
        compare(
            &format!("{} open and sign once", algorithm.name()),
            || {
                let key = read_signer_in_layer(algorithm, der).expect("a key");
                drop(key.sign(MESSAGE).expect("a signature"));
            },
            || drop(open().sign(MESSAGE).expect("a signature")),
        );
        compare(
            &format!("{} sign", algorithm.name()),
            || drop(of_layer.sign(MESSAGE).expect("a signature")),
            || drop(of_provider.sign(MESSAGE).expect("a signature")),
        );
        compare(
            &format!("{} read and verify", algorithm.name()),
            || {
                let read = read_verifier_in_layer(algorithm, &made.public_jwk).expect("a key");
                read.verify(MESSAGE, &signature).expect("verified");
            },
            || {
                let answered = signer.verify(algorithm, &made.public_jwk, MESSAGE, &signature);
                assert_eq!(answered, Ok(true));
            },
        );
        if algorithm == Es256 {
            compare(
                "ES256 open, sign 100",
                || {
                    let key = read_signer_in_layer(algorithm, der).expect("a key");
                    (0..100).for_each(|_| drop(key.sign(MESSAGE).expect("a signature")));
                },
                || {
                    let key = open();
                    (0..100).for_each(|_| drop(key.sign(MESSAGE).expect("a signature")));
                },
            );
        }
    }
}

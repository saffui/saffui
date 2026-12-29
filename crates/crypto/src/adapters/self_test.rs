//! What a library answers before it serves a process: values others published,
//! two draws, and a signature of its own. No private key is here.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use data_encoding::HEXLOWER;
#[cfg(feature = "aws-lc")]
use saffui_core::ports::crypto::HeadAlgorithm;
use saffui_core::ports::crypto::SignatureAlgorithm;
use secrecy::{ExposeSecret, SecretBox};

use super::sign::{admits, find_provider_algorithm};
use crate::provider::{
    AeadAlg, CryptoError, CryptoProvider, EcCurve, HashAlg, OpenedPublic, OwnedPublicNumbers,
    PublicNumbers, Result as Answer, SignAlg, SignerProvider,
};

/// What a library answers wrongly, or not at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Flaw {
    #[error("SHA-2 digests")]
    Digests,
    #[error("HMAC")]
    Hmac,
    #[error("HKDF")]
    Hkdf,
    #[error("AES-256-GCM")]
    Aead,
    #[error("random numbers")]
    Random,
    #[error("{} signatures", .0.name())]
    Signatures(SignatureAlgorithm),
    #[cfg(feature = "aws-lc")]
    #[error("{} signatures", .0.name())]
    Heads(HeadAlgorithm),
}

/// Asks `provider` for an answer of each family, and for every algorithm this
/// build signs tokens in.
///
/// # Errors
///
/// Names the first family that answers wrongly, or fails to answer.
pub(super) fn check_provider(provider: &dyn CryptoProvider) -> Result<(), Flaw> {
    let require = |flaw, answered| match answered {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(flaw),
    };
    require(Flaw::Digests, check_digests(provider))?;
    require(Flaw::Hmac, check_hmac(provider))?;
    require(Flaw::Hkdf, check_hkdf(provider))?;
    require(Flaw::Aead, check_aead(provider))?;
    require(Flaw::Random, check_draws(provider))?;
    for algorithm in SignatureAlgorithm::ALL {
        if admits(algorithm) {
            let answered = check_signatures(provider, algorithm);
            require(Flaw::Signatures(algorithm), answered)?;
        }
    }
    Ok(())
}

/// Asks AWS-LC as [`check_provider`] does, then to sign in each algorithm of the
/// heads, which it always carries. An OpenSSL that reads no key of them, by its age
/// or by a setting, is no flaw.
///
/// # Errors
///
/// Names the first family it answers wrongly.
#[cfg(feature = "aws-lc")]
pub(super) fn check_aws_lc(provider: &dyn CryptoProvider) -> Result<(), Flaw> {
    check_provider(provider)?;
    let signer = provider.signer();
    for algorithm in HeadAlgorithm::ALL {
        match check_new_key(signer, find_provider_algorithm(algorithm), b"head") {
            Ok(true) | Err(CryptoError::UnsupportedAlgorithm) => {}
            Ok(false) | Err(_) => return Err(Flaw::Heads(algorithm)),
        }
    }
    Ok(())
}

/// FIPS 180-2, appendices B.1, D.1 and C.1.
fn check_digests(provider: &dyn CryptoProvider) -> Answer<bool> {
    let published = [
        (
            HashAlg::Sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            HashAlg::Sha384,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            HashAlg::Sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
    ];
    let mut right = true;
    for (alg, digest) in published {
        right &= provider.digest().hash(alg, b"abc")? == read_hex(digest);
    }
    Ok(right)
}

/// RFC 2202, 3, for the codes of an authenticator application, then RFC 4231, 4.2.
/// The key has 160 bits: a module may refuse one of less than 112.
fn check_hmac(provider: &dyn CryptoProvider) -> Answer<bool> {
    let published = [
        (HashAlg::Sha1, "b617318655057264e28bc0b6fb378c8ef146be00"),
        (
            HashAlg::Sha256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            HashAlg::Sha384,
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
             faea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            HashAlg::Sha512,
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
    ];
    let key = SecretBox::new(Box::new(vec![0x0b; 20]));
    let mut right = true;
    for (alg, tag) in published {
        right &= provider.hmac().hmac_with_hash(alg, &key, b"Hi There")? == read_hex(tag);
    }
    Ok(right)
}

/// RFC 5869, A.3: no salt, as every key derived here.
fn check_hkdf(provider: &dyn CryptoProvider) -> Answer<bool> {
    let from = SecretBox::new(Box::new(vec![0x0b; 22]));
    let kdf = provider.kdf();
    let derived = kdf.hkdf(HashAlg::Sha256, &from, None, b"", 42)?;
    let published = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                     9d201395faa4b61a96c8";
    Ok(*derived.expose_secret() == read_hex(published))
}

/// RFC 7516, A.1.
fn check_aead(provider: &dyn CryptoProvider) -> Answer<bool> {
    let key = [
        177, 161, 244, 128, 84, 143, 225, 115, 63, 180, 3, 255, 107, 154, 212, 246, 138, 7, 110,
        91, 112, 46, 34, 105, 47, 130, 203, 46, 122, 234, 64, 252,
    ];
    let key = SecretBox::new(Box::new(key.to_vec()));
    let nonce = read_base64url("48V1_ALb6US04U3b");
    let associated = b"eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ";
    let ciphertext = "5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6ji\
                      SdiwkIr3ajwQzaBtQD_A";
    let mut sealed = read_base64url(ciphertext);
    sealed.extend(read_base64url("XFBoMYUZodetZdvTiFvSkQ"));
    let (aead, alg) = (provider.aead(), AeadAlg::A256Gcm);
    let sentence = b"The true sign of intelligence is not knowledge but imagination.";
    let seals = aead.encrypt(alg, &key, &nonce, associated, sentence)? == sealed;
    let open = |sealed: &[u8]| aead.decrypt(alg, &key, &nonce, associated, sealed);
    let opens = open(&sealed)? == sentence;
    change_last_bit(&mut sealed);
    let refuses = matches!(open(&sealed), Err(CryptoError::OperationFailed));
    Ok(seals && opens && refuses)
}

/// Two draws of 256 bits, the same by chance once in 2^256.
fn check_draws(provider: &dyn CryptoProvider) -> Answer<bool> {
    let mut draws = [[0; 32]; 2];
    for draw in &mut draws {
        provider.rand().fill(draw)?;
    }
    Ok(draws[0] != draws[1])
}

fn check_signatures(provider: &dyn CryptoProvider, algorithm: SignatureAlgorithm) -> Answer<bool> {
    let (signer, alg) = (provider.signer(), find_provider_algorithm(algorithm));
    let published = find_published(algorithm);
    let key = signer.open_public(alg, &published.key)?;
    let verifies = check_verifying(&*key, published.message, published.signature)?;
    let signs =
        !signs_in_the_self_test(algorithm) || check_new_key(signer, alg, published.message)?;
    Ok(verifies && signs)
}

/// Whether a signature verifies, and is refused once a bit of it has changed. One
/// the library cannot judge is an error, never a refusal.
fn check_verifying(key: &dyn OpenedPublic, message: &[u8], mut signature: Vec<u8>) -> Answer<bool> {
    let verifies = key.verify(message, &signature)?;
    change_last_bit(&mut signature);
    Ok(verifies && !key.verify(message, &signature)?)
}

/// Whether a key the library makes signs what verifies under it.
pub(super) fn check_new_key(
    signer: &dyn SignerProvider,
    alg: SignAlg,
    message: &[u8],
) -> Answer<bool> {
    let (private, public) = signer.generate(alg)?;
    let signature = signer.open_private(alg, &private)?.sign(message)?;
    check_verifying(&*signer.open_public(alg, &public)?, message, signature)
}

/// Whether the self-test signs in it under a key it makes. An RSA key takes
/// too long to make for a command to wait for it.
fn signs_in_the_self_test(algorithm: SignatureAlgorithm) -> bool {
    matches!(
        algorithm,
        SignatureAlgorithm::Es256 | SignatureAlgorithm::EdDsa
    )
}

/// A signature somebody published, and the public key it verifies under.
struct Published {
    key: OwnedPublicNumbers,
    message: &'static [u8],
    signature: Vec<u8>,
}

/// The keys of RSA are 2048 bits long: a module may refuse a shorter one.
fn find_published(algorithm: SignatureAlgorithm) -> Published {
    let ec = |curve, x: Vec<u8>, y: Vec<u8>| PublicNumbers::Ec {
        curve,
        x: x.into(),
        y: y.into(),
    };
    let rsa = |n: Vec<u8>| PublicNumbers::Rsa {
        n: n.into(),
        e: vec![1, 0, 1].into(),
    };
    match algorithm {
        // RFC 7515, A.3.
        SignatureAlgorithm::Es256 => Published {
            key: ec(
                EcCurve::P256,
                read_base64url("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
                read_base64url("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
            ),
            message: b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQog\
                       Imh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
            signature: read_base64url(
                "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSA\
                 pmWQxfKTUJqPP3-Kg6NU1Q",
            ),
        },
        // RFC 6979, A.2.6, with SHA-384.
        SignatureAlgorithm::Es384 => Published {
            key: ec(
                EcCurve::P384,
                read_hex(
                    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
                     def8f0ea9055866064a254515480bc13",
                ),
                read_hex(
                    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
                     288b231c3ae0d4fe7344fd2533264720",
                ),
            ),
            message: b"sample",
            signature: read_hex(
                "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
                 81a648152e44acf96e36dd1e80fabe46\
                 99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
                 a329c145786e679e7b82c71a38628ac8",
            ),
        },
        // RFC 7515, A.2.
        SignatureAlgorithm::Rs256 => Published {
            key: rsa(read_base64url(
                "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qP\
                 CJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47s\
                 oMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2\
                 R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoud\
                 F8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
            )),
            message: b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQog\
                       Imh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
            signature: read_base64url(
                "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Q\
                 c_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTy\
                 WzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwu\
                 sC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5A\
                 XLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
            ),
        },
        // Of no RFC: entry 26 of THIRD-PARTY.md says where it comes from.
        SignatureAlgorithm::Ps256 => Published {
            key: rsa(read_hex(
                "a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e637f9746d\
                 3f7cafd31878d80325b6ef5a1700f65903b469429e89d6eac8845097b5ab393189db9251\
                 2ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c98e254a2fe9765313a03eff8f17\
                 e1a029397a1fa26a8dce26f490ed81299615d9814c22da610428e09c7d9658594266f5c0\
                 21d0fceca08d945a12be82de4d1ece6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e\
                 09ada0f1126422f590975a1969816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9b\
                 c22c4e5ac0f7c1a45d12569a62807d3b9a02e5a530e773066f453d1f5b4c2e9cf7820283\
                 f742b9d5",
            )),
            message: b"Test",
            signature: read_hex(
                "401eb03cdb47ca88033e3030f6bdecbac8f5c8fc1dd6a13d23d379ed9a2b309891d13d74fea9\
                 d21d159b9e6d8f37efa2489962e24555f56dd434ff1d31ce4f9f5abd3f22cbea8b691d6a11e4\
                 4efb83e2bca155e6a164325e0fde2a8865afd5c9f51161a9d615f62af7ec2e31b3e5ab649c16\
                 4490d31d88cfae35b84aea7925690f929a144b6d2f48e8fb894a52deecd1b9a6496990c4ecf1\
                 588699a42cacd10c53af350514e4291ea9a058e77f101e32c1c0cefa61d945f7bc931f8bd19e\
                 7ba3169358a60e5a8b0123bc3199b9fdcafe8e519c41ba675491a27b85e44ef2d77277c10fe1\
                 07293c8290186913bc9a99b640d8da041b64f31eab1d35920985f4a5",
            ),
        },
        // RFC 8037, A.4.
        SignatureAlgorithm::EdDsa => Published {
            key: PublicNumbers::Ed25519 {
                x: read_base64url("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").into(),
            },
            message: b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
            signature: read_base64url(
                "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5B\
                 hVsPt9g7sVvpAr_MuM0KAg",
            ),
        },
    }
}

/// The bytes a value was written from, or none: they then match no answer.
fn read_base64url(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap_or_default()
}

/// The same, of a value written in hexadecimal.
fn read_hex(text: &str) -> Vec<u8> {
    HEXLOWER.decode(text.as_bytes()).unwrap_or_default()
}

fn change_last_bit(bytes: &mut [u8]) {
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use openssl::error::ErrorStack;
    use saffui_core::ports::crypto::Signer as _;

    use super::*;
    use crate::adapters::sign::JoseSigner;
    use crate::adapters::{SharedProvider, open_provider};
    use crate::provider::{
        AeadProvider, CbcProvider, ConcatKdfInfo, DigestProvider, HmacAlg, HmacProvider,
        KdfProvider, KeyStoreProvider, KeyTransportProvider, LegacyDigestProvider, OpenedPrivate,
        PasswordProvider, PqKemProvider, PrivateKey, RandProvider, XofAlg,
    };

    type Key = SecretBox<Vec<u8>>;

    /// The one answer a [`Liar`] changes.
    #[derive(Clone, Copy, Debug)]
    enum Lie {
        Hashes(HashAlg),
        Authenticates(HashAlg),
        Derives,
        Seals,
        Opens(fn(Answer<Vec<u8>>) -> Answer<Vec<u8>>),
        Draws,
        Verifies(SignAlg, fn(bool) -> Answer<bool>),
        Signs(SignAlg),
    }

    /// The provider of this machine, but for one lie.
    struct Liar {
        inner: SharedProvider,
        lie: Lie,
    }

    fn change(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes[0] ^= 1;
        bytes
    }

    /// What `lie` has a library answer to the self-test.
    fn hear(lie: Lie) -> Result<(), Flaw> {
        let inner = open_provider().expect("a provider");
        check_provider(&Liar { inner, lie })
    }

    /// What a library may answer wrongly of an algorithm of signatures.
    fn list_lies(alg: SignAlg) -> [Lie; 4] {
        let cannot_tell = |told: bool| told.then_some(true).ok_or(CryptoError::OperationFailed);
        [
            Lie::Verifies(alg, |_| Ok(false)),
            Lie::Verifies(alg, |_| Ok(true)),
            Lie::Verifies(alg, cannot_tell),
            Lie::Signs(alg),
        ]
    }

    #[test]
    fn each_family_a_library_answers_wrongly_is_named() {
        for alg in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512] {
            assert_eq!(hear(Lie::Hashes(alg)), Err(Flaw::Digests), "{alg:?}");
            assert_eq!(hear(Lie::Authenticates(alg)), Err(Flaw::Hmac), "{alg:?}");
        }
        assert_eq!(hear(Lie::Authenticates(HashAlg::Sha1)), Err(Flaw::Hmac));
        assert_eq!(hear(Lie::Derives), Err(Flaw::Hkdf));
        assert_eq!(hear(Lie::Draws), Err(Flaw::Random));
        assert_eq!(hear(Lie::Seals), Err(Flaw::Aead));
        assert_eq!(hear(Lie::Opens(|told| told.map(change))), Err(Flaw::Aead));
        let opens_anything = Lie::Opens(|told| told.or(Ok(Vec::new())));
        assert_eq!(hear(opens_anything), Err(Flaw::Aead));
    }

    /// An algorithm this build does not sign in is not asked for, and no key is
    /// made to sign in RSA, which a command would wait for, nor on P-384.
    #[test]
    fn each_algorithm_a_library_verifies_or_signs_in_wrongly_is_named() {
        for algorithm in SignatureAlgorithm::ALL {
            let alg = find_provider_algorithm(algorithm);
            for lie in list_lies(alg) {
                let signs = [SignAlg::Es256, SignAlg::EdDsa].contains(&alg);
                let asked = admits(algorithm) && (signs || !matches!(lie, Lie::Signs(_)));
                let named = asked.then_some(Flaw::Signatures(algorithm));
                assert_eq!(hear(lie).err(), named, "{lie:?}");
            }
        }
    }

    #[test]
    fn a_library_that_signs_or_verifies_heads_wrongly_serves_no_second_signature_of_them() {
        let serves = |lie| {
            let inner = open_provider().expect("a provider");
            let signer = JoseSigner::new(Arc::new(Liar { inner, lie }));
            signer.heads().is_some()
        };
        let carried = openssl::version::number() >= 0x3050_0000;
        assert_eq!(serves(Lie::Draws), carried, "a lie about another family");
        for lie in list_lies(SignAlg::MlDsa87) {
            assert!(!serves(lie), "{lie:?}");
        }
    }

    #[cfg(feature = "aws-lc")]
    #[test]
    fn aws_lc_that_signs_or_verifies_heads_wrongly_is_refused() {
        let hear = |lie| {
            let inner = open_provider().expect("a provider");
            check_aws_lc(&Liar { inner, lie })
        };
        let carried = openssl::version::number() >= 0x3050_0000;
        assert_eq!(hear(Lie::Draws), Err(Flaw::Random));
        let unserved = |_| Err(CryptoError::UnsupportedAlgorithm);
        assert_eq!(hear(Lie::Verifies(SignAlg::MlDsa87, unserved)), Ok(()));
        for lie in list_lies(SignAlg::MlDsa87) {
            let refused = carried.then_some(Flaw::Heads(HeadAlgorithm::MlDsa87));
            assert_eq!(hear(lie).err(), refused, "{lie:?}");
        }
    }

    #[test]
    fn what_the_self_test_has_refused_leaves_no_error_to_what_follows() {
        let provider = open_provider().expect("a provider");
        let assert_no_error_left = |answered: Answer<bool>, of: Flaw| {
            assert!(matches!(answered, Ok(true)), "{of}");
            assert!(ErrorStack::get().errors().is_empty(), "{of}");
        };

        assert_no_error_left(check_aead(&*provider), Flaw::Aead);
        for algorithm in SignatureAlgorithm::ALL
            .into_iter()
            .filter(|alg| admits(*alg))
        {
            let answered = check_signatures(&*provider, algorithm);
            assert_no_error_left(answered, Flaw::Signatures(algorithm));
        }
        let _ = check_new_key(provider.signer(), SignAlg::MlDsa87, b"head");
        assert!(ErrorStack::get().errors().is_empty(), "ML-DSA-87");
    }

    impl DigestProvider for Liar {
        fn hash(&self, alg: HashAlg, data: &[u8]) -> Answer<Vec<u8>> {
            let told = self.inner.digest().hash(alg, data);
            match self.lie {
                Lie::Hashes(lied) if lied == alg => told.map(change),
                _ => told,
            }
        }

        fn xof(&self, alg: XofAlg, data: &[u8], len: usize) -> Answer<Vec<u8>> {
            self.inner.digest().xof(alg, data, len)
        }
    }

    impl HmacProvider for Liar {
        fn hmac_with_hash(&self, hash: HashAlg, key: &Key, data: &[u8]) -> Answer<Vec<u8>> {
            let told = self.inner.hmac().hmac_with_hash(hash, key, data);
            match self.lie {
                Lie::Authenticates(lied) if lied == hash => told.map(change),
                _ => told,
            }
        }

        fn verify(&self, alg: HmacAlg, key: &Key, data: &[u8], tag: &[u8]) -> Answer<bool> {
            self.inner.hmac().verify(alg, key, data, tag)
        }
    }

    impl KdfProvider for Liar {
        fn hkdf(
            &self,
            hash: HashAlg,
            ikm: &Key,
            salt: Option<&[u8]>,
            info: &[u8],
            len: usize,
        ) -> Answer<Key> {
            let told = self.inner.kdf().hkdf(hash, ikm, salt, info, len)?;
            Ok(match self.lie {
                Lie::Derives => SecretBox::new(Box::new(change(told.expose_secret().clone()))),
                _ => told,
            })
        }

        fn concat_kdf(
            &self,
            hash: HashAlg,
            z: &Key,
            info: ConcatKdfInfo<'_>,
            len: usize,
        ) -> Answer<Key> {
            self.inner.kdf().concat_kdf(hash, z, info, len)
        }

        fn pbkdf2_hmac(
            &self,
            hash: HashAlg,
            passphrase: &SecretBox<String>,
            salt: &[u8],
            iterations: u32,
            len: usize,
        ) -> Answer<Key> {
            let kdf = self.inner.kdf();
            kdf.pbkdf2_hmac(hash, passphrase, salt, iterations, len)
        }
    }

    impl AeadProvider for Liar {
        fn encrypt(
            &self,
            alg: AeadAlg,
            key: &Key,
            nonce: &[u8],
            aad: &[u8],
            plaintext: &[u8],
        ) -> Answer<Vec<u8>> {
            let told = self.inner.aead().encrypt(alg, key, nonce, aad, plaintext);
            match self.lie {
                Lie::Seals => told.map(change),
                _ => told,
            }
        }

        fn decrypt(
            &self,
            alg: AeadAlg,
            key: &Key,
            nonce: &[u8],
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Answer<Vec<u8>> {
            let told = self.inner.aead().decrypt(alg, key, nonce, aad, ciphertext);
            match self.lie {
                Lie::Opens(lie) => lie(told),
                _ => told,
            }
        }
    }

    impl RandProvider for Liar {
        fn fill(&self, buf: &mut [u8]) -> Answer<()> {
            if let Lie::Draws = self.lie {
                buf.fill(7);
                return Ok(());
            }
            self.inner.rand().fill(buf)
        }
    }

    struct LyingPublic(Box<dyn OpenedPublic>, fn(bool) -> Answer<bool>);

    impl OpenedPublic for LyingPublic {
        fn algorithm(&self) -> SignAlg {
            self.0.algorithm()
        }

        fn verify(&self, data: &[u8], signature: &[u8]) -> Answer<bool> {
            self.0.verify(data, signature).and_then(self.1)
        }
    }

    struct LyingPrivate(Box<dyn OpenedPrivate>);

    impl OpenedPrivate for LyingPrivate {
        fn algorithm(&self) -> SignAlg {
            self.0.algorithm()
        }

        fn sign(&self, data: &[u8]) -> Answer<Vec<u8>> {
            self.0.sign(data).map(change)
        }
    }

    impl SignerProvider for Liar {
        fn open_private(&self, alg: SignAlg, key: &PrivateKey) -> Answer<Box<dyn OpenedPrivate>> {
            let opened = self.inner.signer().open_private(alg, key)?;
            Ok(match self.lie {
                Lie::Signs(lied) if lied == alg => Box::new(LyingPrivate(opened)),
                _ => opened,
            })
        }

        fn open_public(
            &self,
            alg: SignAlg,
            key: &PublicNumbers<'_>,
        ) -> Answer<Box<dyn OpenedPublic>> {
            let opened = self.inner.signer().open_public(alg, key)?;
            Ok(match self.lie {
                Lie::Verifies(lied, lie) if lied == alg => Box::new(LyingPublic(opened, lie)),
                _ => opened,
            })
        }

        fn generate(&self, alg: SignAlg) -> Answer<(PrivateKey, OwnedPublicNumbers)> {
            self.inner.signer().generate(alg)
        }
    }

    impl CryptoProvider for Liar {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn version(&self) -> &str {
            self.inner.version()
        }
        fn is_fips_enabled(&self) -> bool {
            self.inner.is_fips_enabled()
        }
        fn left_to_openssl(&self) -> &'static [&'static str] {
            self.inner.left_to_openssl()
        }
        fn hmac(&self) -> &dyn HmacProvider {
            self
        }
        fn aead(&self) -> &dyn AeadProvider {
            self
        }
        fn cbc(&self) -> &dyn CbcProvider {
            self.inner.cbc()
        }
        fn key_transport(&self) -> &dyn KeyTransportProvider {
            self.inner.key_transport()
        }
        fn signer(&self) -> &dyn SignerProvider {
            self
        }
        fn kdf(&self) -> &dyn KdfProvider {
            self
        }
        fn rand(&self) -> &dyn RandProvider {
            self
        }
        fn password(&self) -> &dyn PasswordProvider {
            self.inner.password()
        }
        fn key_store(&self) -> &dyn KeyStoreProvider {
            self.inner.key_store()
        }
        fn legacy_digest(&self) -> &dyn LegacyDigestProvider {
            self.inner.legacy_digest()
        }
        fn digest(&self) -> &dyn DigestProvider {
            self
        }
        fn pq_kem(&self) -> &dyn PqKemProvider {
            self.inner.pq_kem()
        }
    }
}

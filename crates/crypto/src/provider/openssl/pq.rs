// ML-DSA keys are made, and ML-KEM is reached, through EVP_PKEY contexts that
// the openssl crate does not wrap.
#![allow(unsafe_code)]

use std::ffi::CString;
use std::ptr;

use foreign_types::ForeignType;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Private, Public};

use secrecy::SecretBox;

use crate::provider::{
    CryptoError, Encapsulation, MlKemAlg, PqKemProvider, PrivateKey, PublicKey, Result,
};

pub struct OpenSslMlKem;

impl MlKemAlg {
    fn openssl_name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
}

/// Generate a key pair for an algorithm named at run time.
///
/// The only place in this crate that reaches past the safe API. It is here
/// because `EVP_PKEY_CTX_new_from_name` has no wrapper yet, and because a
/// fetch-by-name is how an algorithm the linked library may not have is asked
/// for: a libcrypto older than 3.5 returns null rather than failing to link.
pub(crate) fn generate_named(name: &str) -> Result<PKey<Private>> {
    let name = CString::new(name).map_err(|_| CryptoError::InvalidParams)?;

    // SAFETY: `name` is a valid NUL-terminated C string that outlives the call.
    // The context is freed on every path below, including the error ones. The
    // `EVP_PKEY` produced by a successful keygen is owned here and handed to
    // `PKey::from_ptr`, which takes that ownership; it is never freed twice
    // because the failure branches return before reaching it.
    unsafe {
        let ctx =
            openssl_sys::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), name.as_ptr(), ptr::null());
        if ctx.is_null() {
            // The algorithm is not in this libcrypto. Nothing to free, and
            // the reason it queued is no error of the next call.
            let _ = ErrorStack::get();
            return Err(CryptoError::UnsupportedAlgorithm);
        }

        let generated = (|| {
            if openssl_sys::EVP_PKEY_keygen_init(ctx) <= 0 {
                return Err(CryptoError::UnsupportedAlgorithm);
            }

            let mut pkey = ptr::null_mut();
            if openssl_sys::EVP_PKEY_keygen(ctx, &mut pkey) <= 0 || pkey.is_null() {
                return Err(CryptoError::OperationFailed);
            }

            Ok(PKey::from_ptr(pkey))
        })();

        openssl_sys::EVP_PKEY_CTX_free(ctx);
        if generated.is_err() {
            let _ = ErrorStack::get();
        }
        generated
    }
}

/// Run `operation` against a context bound to `pkey`, freeing the context
/// whichever way the operation goes.
///
/// The free lives here rather than in each caller so there is one place to get
/// it right instead of three. `EVP_PKEY_CTX_new` is used over
/// `EVP_PKEY_CTX_new_from_pkey` because the safe crate already binds it: a
/// hand-written `extern` declaration whose signature is subtly wrong is
/// undefined behaviour, and the two do the same job for a key that already
/// carries its own provider.
///
/// # Safety
///
/// `pkey` must be a valid, non-null `EVP_PKEY` that outlives the call. The
/// context handed to `operation` is valid only for its duration and must not
/// escape it.
unsafe fn with_key_context<T>(
    pkey: *mut openssl_sys::EVP_PKEY,
    operation: impl FnOnce(*mut openssl_sys::EVP_PKEY_CTX) -> Result<T>,
) -> Result<T> {
    // SAFETY: the caller guarantees `pkey`. A null context means the algorithm
    // is not available in this libcrypto, and there is nothing to free.
    unsafe {
        let ctx = openssl_sys::EVP_PKEY_CTX_new(pkey, ptr::null_mut());
        if ctx.is_null() {
            return Err(CryptoError::UnsupportedAlgorithm);
        }

        let outcome = operation(ctx);
        openssl_sys::EVP_PKEY_CTX_free(ctx);
        outcome
    }
}

impl PqKemProvider for OpenSslMlKem {
    fn generate(&self, alg: MlKemAlg) -> Result<(PrivateKey, PublicKey)> {
        let pkey = generate_named(alg.openssl_name())?;

        let private = pkey
            .private_key_to_pkcs8()
            .map_err(|_| CryptoError::OperationFailed)?;
        let public = pkey
            .public_key_to_der()
            .map_err(|_| CryptoError::OperationFailed)?;

        Ok((PrivateKey::from_der(private), PublicKey::from_der(public)))
    }

    fn encapsulate(&self, key: &PublicKey) -> Result<Encapsulation> {
        let pkey: PKey<Public> =
            PKey::public_key_from_der(key.der()).map_err(|_| CryptoError::InvalidKey)?;

        // SAFETY: `pkey` is live for the whole call and the context does not
        // escape the closure. Both output buffers are sized by the first call
        // and only then written by the second, which is the length-then-fill
        // contract these functions document.
        unsafe {
            with_key_context(pkey.as_ptr(), |ctx| {
                if openssl_sys::EVP_PKEY_encapsulate_init(ctx, ptr::null()) <= 0 {
                    return Err(CryptoError::UnsupportedAlgorithm);
                }

                let (mut ciphertext_len, mut secret_len) = (0usize, 0usize);
                if openssl_sys::EVP_PKEY_encapsulate(
                    ctx,
                    ptr::null_mut(),
                    &mut ciphertext_len,
                    ptr::null_mut(),
                    &mut secret_len,
                ) <= 0
                {
                    return Err(CryptoError::OperationFailed);
                }

                let mut ciphertext = vec![0u8; ciphertext_len];
                let mut secret = vec![0u8; secret_len];
                if openssl_sys::EVP_PKEY_encapsulate(
                    ctx,
                    ciphertext.as_mut_ptr(),
                    &mut ciphertext_len,
                    secret.as_mut_ptr(),
                    &mut secret_len,
                ) <= 0
                {
                    return Err(CryptoError::OperationFailed);
                }

                ciphertext.truncate(ciphertext_len);
                secret.truncate(secret_len);

                Ok(Encapsulation {
                    ciphertext,
                    shared_secret: SecretBox::new(Box::new(secret)),
                })
            })
        }
    }

    fn decapsulate(&self, key: &PrivateKey, ciphertext: &[u8]) -> Result<SecretBox<Vec<u8>>> {
        let pkey: PKey<Private> =
            PKey::private_key_from_pkcs8(key.der()).map_err(|_| CryptoError::InvalidKey)?;

        // SAFETY: as above. `ciphertext` is only read, and its length is passed
        // alongside it rather than inferred.
        unsafe {
            with_key_context(pkey.as_ptr(), |ctx| {
                if openssl_sys::EVP_PKEY_decapsulate_init(ctx, ptr::null()) <= 0 {
                    return Err(CryptoError::UnsupportedAlgorithm);
                }

                let mut secret_len = 0usize;
                if openssl_sys::EVP_PKEY_decapsulate(
                    ctx,
                    ptr::null_mut(),
                    &mut secret_len,
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                ) <= 0
                {
                    return Err(CryptoError::OperationFailed);
                }

                let mut secret = vec![0u8; secret_len];
                if openssl_sys::EVP_PKEY_decapsulate(
                    ctx,
                    secret.as_mut_ptr(),
                    &mut secret_len,
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                ) <= 0
                {
                    return Err(CryptoError::OperationFailed);
                }

                secret.truncate(secret_len);
                Ok(SecretBox::new(Box::new(secret)))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::provider::openssl::signer::OpenSslSigner;
    use crate::provider::{CryptoConfig, CryptoProvider, PublicNumbers, SignAlg, SignerProvider};

    /// The parameter sets of FIPS 204 and the lengths it gives a public key and
    /// a signature: making the same set three times would pass a round trip.
    const ML_DSA: [(SignAlg, usize, usize); 3] = [
        (SignAlg::MlDsa44, 1312, 2420),
        (SignAlg::MlDsa65, 1952, 3309),
        (SignAlg::MlDsa87, 2592, 4627),
    ];

    #[test]
    fn each_ml_dsa_set_has_the_sizes_the_standard_gives_it() {
        let true = is_carried() else { return };
        for (alg, public_len, signature_len) in ML_DSA {
            let (private, numbers) = OpenSslSigner.generate(alg).unwrap();
            let (again, _) = OpenSslSigner.generate(alg).unwrap();
            let opened = OpenSslSigner.open_private(alg, &private).unwrap();

            let PublicNumbers::MlDsa { public } = numbers else {
                panic!("{alg}: another kind of key");
            };
            assert_eq!(public.len(), public_len, "{alg}");
            assert_eq!(
                opened.sign(b"payload").unwrap().len(),
                signature_len,
                "{alg}"
            );
            assert_ne!(private.der(), again.der(), "{alg}: a fresh key each time");
        }
    }

    /// The bytes of a signature, or of a key, of one set are nothing under
    /// another, on either half.
    #[test]
    fn an_ml_dsa_key_and_its_signatures_stay_in_their_parameter_set() {
        let true = is_carried() else { return };
        for (alg, _, _) in ML_DSA {
            let (private, numbers) = OpenSslSigner.generate(alg).unwrap();
            let opened = OpenSslSigner.open_private(alg, &private).unwrap();
            let signature = opened.sign(b"payload").unwrap();
            for (other, _, _) in ML_DSA.into_iter().filter(|(other, _, _)| *other != alg) {
                let (_, public) = OpenSslSigner.generate(other).unwrap();
                let read = OpenSslSigner.open_public(other, &public).unwrap();
                assert!(!read.verify(b"payload", &signature).unwrap(), "{other}");
                assert!(OpenSslSigner.open_private(other, &private).is_err());
                assert!(OpenSslSigner.open_public(other, &numbers).is_err());
            }
        }
    }

    /// Whether the library carries these algorithms: one before OpenSSL 3.5
    /// refuses each by its name, and that is what a test holds there.
    fn is_carried() -> bool {
        let carried = openssl::version::number() >= 0x3050_0000;
        for name in ["ML-DSA-87", "ML-KEM-768"] {
            assert_eq!(generate_named(name).is_ok(), carried, "{name}");
        }
        carried
    }

    #[test]
    fn a_name_this_library_does_not_know_makes_no_key_and_leaves_no_error() {
        let refused = generate_named("ML-DSA-45").map(|_| ());

        assert!(matches!(refused, Err(CryptoError::UnsupportedAlgorithm)));
        assert!(ErrorStack::get().errors().is_empty());
    }

    use secrecy::ExposeSecret;

    const KEMS: [MlKemAlg; 3] = [MlKemAlg::MlKem512, MlKemAlg::MlKem768, MlKemAlg::MlKem1024];

    /// What one side encapsulates, the other side decapsulates to the same
    /// secret. That is the whole of what a KEM promises.
    #[test]
    fn both_sides_reach_the_same_secret() {
        let true = is_carried() else { return };
        for alg in KEMS {
            let (private, public) = OpenSslMlKem.generate(alg).unwrap();
            let sent = OpenSslMlKem.encapsulate(&public).unwrap();
            let received = OpenSslMlKem
                .decapsulate(&private, &sent.ciphertext)
                .unwrap();

            assert_eq!(
                received.expose_secret(),
                sent.shared_secret.expose_secret(),
                "{alg:?}"
            );
            assert!(!received.expose_secret().iter().all(|b| *b == 0), "{alg:?}");
        }
    }

    /// Each encapsulation draws a new secret, so one public key serves many
    /// exchanges without any of them sharing a key.
    #[test]
    fn every_encapsulation_draws_a_new_secret() {
        let true = is_carried() else { return };
        let (private, public) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();

        let first = OpenSslMlKem.encapsulate(&public).unwrap();
        let second = OpenSslMlKem.encapsulate(&public).unwrap();

        assert_ne!(first.ciphertext, second.ciphertext);
        assert_ne!(
            first.shared_secret.expose_secret(),
            second.shared_secret.expose_secret()
        );

        // And each ciphertext still opens to its own secret.
        for sent in [first, second] {
            assert_eq!(
                OpenSslMlKem
                    .decapsulate(&private, &sent.ciphertext)
                    .unwrap()
                    .expose_secret(),
                sent.shared_secret.expose_secret()
            );
        }
    }

    /// The sizes FIPS 203 fixes for each parameter set.
    ///
    /// A KEM round trip agrees with itself under any parameter set, so nothing
    /// above would notice a generate that produced ML-KEM-512 three times. The
    /// ciphertext sizes differ and the shared secret is 32 bytes throughout.
    #[test]
    fn each_parameter_set_has_the_sizes_the_standard_gives_it() {
        let true = is_carried() else { return };
        for (alg, ciphertext_len) in [
            (MlKemAlg::MlKem512, 768usize),
            (MlKemAlg::MlKem768, 1088),
            (MlKemAlg::MlKem1024, 1568),
        ] {
            let (_, public) = OpenSslMlKem.generate(alg).unwrap();
            let sent = OpenSslMlKem.encapsulate(&public).unwrap();

            assert_eq!(sent.ciphertext.len(), ciphertext_len, "{alg:?}");
            assert_eq!(sent.shared_secret.expose_secret().len(), 32, "{alg:?}");
        }
    }

    /// Another key does not open it, and neither does another parameter set.
    #[test]
    fn another_key_reaches_a_different_secret_or_none() {
        let true = is_carried() else { return };
        let (_, public) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();
        let sent = OpenSslMlKem.encapsulate(&public).unwrap();

        // ML-KEM decapsulation is designed not to fail on a wrong ciphertext:
        // it returns an unrelated secret rather than an error, which is what
        // stops a decapsulation oracle. So the assertion is that the secret
        // differs, not that the call fails.
        let (other_private, _) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();
        if let Ok(wrong) = OpenSslMlKem.decapsulate(&other_private, &sent.ciphertext) {
            assert_ne!(
                wrong.expose_secret(),
                sent.shared_secret.expose_secret(),
                "another private key recovered the secret"
            );
        }

        // A different parameter set cannot even take the ciphertext.
        let (small, _) = OpenSslMlKem.generate(MlKemAlg::MlKem512).unwrap();
        assert!(OpenSslMlKem.decapsulate(&small, &sent.ciphertext).is_err());
    }

    /// A ciphertext that moved gives a different secret, never the original.
    #[test]
    fn a_ciphertext_that_moved_does_not_recover_the_secret() {
        let true = is_carried() else { return };
        let (private, public) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();
        let sent = OpenSslMlKem.encapsulate(&public).unwrap();

        for position in [
            0usize,
            1,
            sent.ciphertext.len() / 2,
            sent.ciphertext.len() - 1,
        ] {
            let mut moved = sent.ciphertext.clone();
            moved[position] ^= 1;

            if let Ok(recovered) = OpenSslMlKem.decapsulate(&private, &moved) {
                assert_ne!(
                    recovered.expose_secret(),
                    sent.shared_secret.expose_secret(),
                    "byte {position} could change freely"
                );
            }
        }
    }

    /// A ciphertext of the wrong length is refused rather than indexed into.
    #[test]
    fn a_ciphertext_of_the_wrong_length_is_refused() {
        let true = is_carried() else { return };
        let (private, public) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();
        let sent = OpenSslMlKem.encapsulate(&public).unwrap();

        for broken in [
            Vec::new(),
            vec![0u8; 8],
            sent.ciphertext[..sent.ciphertext.len() - 1].to_vec(),
            [sent.ciphertext.clone(), vec![0]].concat(),
        ] {
            assert!(
                OpenSslMlKem.decapsulate(&private, &broken).is_err(),
                "a {}-byte ciphertext was accepted",
                broken.len()
            );
        }
    }

    /// The KEM does not take signature keys, nor the signer KEM keys.
    #[test]
    fn the_two_post_quantum_paths_do_not_share_keys() {
        let true = is_carried() else { return };
        let (kem_private, kem_public) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();
        let dsa = generate_named("ML-DSA-44").unwrap();
        let dsa_private = PrivateKey::from_der(dsa.private_key_to_pkcs8().unwrap());
        let dsa_public = PublicKey::from_der(dsa.public_key_to_der().unwrap());

        assert!(OpenSslMlKem.encapsulate(&dsa_public).is_err());
        assert!(
            OpenSslMlKem
                .decapsulate(&dsa_private, b"ciphertext")
                .is_err()
        );
        let numbers = PublicNumbers::MlDsa {
            public: kem_public.der().into(),
        };
        for (alg, _, _) in ML_DSA {
            assert!(OpenSslSigner.open_private(alg, &kem_private).is_err());
            assert!(OpenSslSigner.open_public(alg, &numbers).is_err());
        }
    }

    /// The secret does not reach a log through a formatter.
    #[test]
    fn an_encapsulation_does_not_render_its_secret() {
        let true = is_carried() else { return };
        let (_, public) = OpenSslMlKem.generate(MlKemAlg::MlKem768).unwrap();
        let sent = OpenSslMlKem.encapsulate(&public).unwrap();

        let rendered = format!("{sent:?}");
        let secret: String = sent
            .shared_secret
            .expose_secret()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        assert!(rendered.contains("ciphertext_len"));
        assert!(!rendered.contains(&secret));
    }

    /// The provider reaches the KEM too.
    #[test]
    fn the_provider_exposes_the_kem() {
        let true = is_carried() else { return };
        let provider =
            crate::provider::openssl::OpenSslProvider::new(&CryptoConfig::default()).unwrap();
        let provider: &dyn CryptoProvider = &provider;

        let (private, public) = provider.pq_kem().generate(MlKemAlg::MlKem768).unwrap();
        let sent = provider.pq_kem().encapsulate(&public).unwrap();

        assert_eq!(
            provider
                .pq_kem()
                .decapsulate(&private, &sent.ciphertext)
                .unwrap()
                .expose_secret(),
            sent.shared_secret.expose_secret()
        );
    }
}

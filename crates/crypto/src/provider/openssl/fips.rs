//! The FIPS module of the library, taken once for a whole process: it is loaded
//! and kept to by default, and some of what the library then gives is measured.

// What takes the module, and what measures it, is not in the openssl crate.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::OnceLock;
use std::{mem, ptr};

use foreign_types::ForeignTypeRef;
use openssl::bn::BigNum;
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::md::Md;
use openssl::md_ctx::MdCtx;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey};
use openssl::pkey_ctx::PkeyCtx;
use openssl::provider::Provider;
use openssl::rsa::Rsa;
use openssl_sys::{EVP_MD_CTX, EVP_PKEY_CTX, OSSL_LIB_CTX, OSSL_PROVIDER};

// SAFETY: each signature is that of provider.h, rand.h and evp.h, the same in
// OpenSSL 3.5 and 4.1. A `RAND_METHOD` is a `c_void` here, compared, never read.
unsafe extern "C" {
    fn OSSL_PROVIDER_do_all(
        library: *mut OSSL_LIB_CTX,
        visit: unsafe extern "C" fn(*mut OSSL_PROVIDER, *mut c_void) -> c_int,
        passed: *mut c_void,
    ) -> c_int;
    fn OSSL_PROVIDER_get0_name(provider: *const OSSL_PROVIDER) -> *const c_char;
    fn RAND_get_rand_method() -> *const c_void;
    fn RAND_OpenSSL() -> *mut c_void;
    fn EVP_MD_CTX_get0_md_data(digest: *const EVP_MD_CTX) -> *mut c_void;
    fn EVP_PKEY_CTX_get0_provider(key: *const EVP_PKEY_CTX) -> *const OSSL_PROVIDER;
}

/// Why the module does not serve this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ModuleRefusal {
    #[error(
        "the FIPS provider of OpenSSL cannot be loaded: install a FIPS provider this library can load, and have the file OPENSSL_CONF names include its fipsmodule.cnf"
    )]
    Unloaded,
    #[error(
        "OpenSSL does not keep to its FIPS provider: it refuses fips=yes as its default, or still gives ChaCha20"
    )]
    Unkept,
    #[error(
        "another provider of OpenSSL is loaded beside the FIPS one: have the file OPENSSL_CONF names activate fips and base alone"
    )]
    AnotherProvider,
    #[error(
        "OpenSSL takes a digest, a cipher, a key or its random numbers from something other than a provider: have the file OPENSSL_CONF names set no engine"
    )]
    Bypassed,
    #[error(
        "the FIPS provider of OpenSSL does not give SHA-2, AES, RSA, EC and HMAC: check the module the file OPENSSL_CONF names"
    )]
    Silent,
}

static TAKEN: OnceLock<Result<(), ModuleRefusal>> = OnceLock::new();

/// Takes the module for the life of the process: the first call decides, and
/// the next ones are told the same.
///
/// Call it before any thread, and before anything else uses the library: one
/// use loads the default provider, which then stays.
///
/// # Errors
///
/// Says why the module does not serve, the default provider given back.
pub(crate) fn take_module() -> Result<(), ModuleRefusal> {
    *TAKEN.get_or_init(|| take("fips"))
}

/// Whether this process took the module, as [`take_module`] was told.
pub(super) fn is_module_taken() -> bool {
    TAKEN.get().is_some_and(Result::is_ok)
}

fn take(module: &str) -> Result<(), ModuleRefusal> {
    let held = hold(module);
    if held.is_err() {
        // An explicit load, even one that fails, ends the implicit one.
        let _ = Provider::load(None, "default").map(mem::forget);
    }
    held
}

fn hold(module: &str) -> Result<(), ModuleRefusal> {
    let load = |name| Provider::load(None, name).map_err(|_| ModuleRefusal::Unloaded);
    let providers = [load(module)?, load("base")?];
    let measured = keep_to_module(true).and_then(|()| measure());
    if measured.is_err() {
        let _ = keep_to_module(false);
        return measured;
    }
    // Dropping a handle unloads its provider.
    mem::forget(providers);
    Ok(())
}

/// Has the library give what carries `fips=yes` alone to whoever names no
/// property, or anything again.
fn keep_to_module(alone: bool) -> Result<(), ModuleRefusal> {
    // SAFETY: a null context is the default one. The call is not thread safe
    // (EVP_set_default_properties(3)): the opening alone makes it, before threads.
    let taken = unsafe {
        openssl_sys::EVP_default_properties_enable_fips(ptr::null_mut(), c_int::from(alone))
    };
    if taken == 1 {
        Ok(())
    } else {
        Err(ModuleRefusal::Unkept)
    }
}

/// Refuses ChaCha20 given by default, a provider beside the module and `base`,
/// another method for the random numbers, and a call of [`reach_providers`] that
/// is not served.
fn measure() -> Result<(), ModuleRefusal> {
    if Cipher::fetch(None, "ChaCha20-Poly1305", None).is_ok() {
        return Err(ModuleRefusal::Unkept);
    }
    // SAFETY: a null context is the default one, and `admit_provider` reads
    // nothing of what is passed to it.
    let walked = unsafe { OSSL_PROVIDER_do_all(ptr::null_mut(), admit_provider, ptr::null_mut()) };
    if walked != 1 {
        return Err(ModuleRefusal::AnotherProvider);
    }
    // SAFETY: neither takes an argument, and only the addresses are compared.
    let own_random = unsafe { RAND_get_rand_method() == RAND_OpenSSL().cast_const() };
    if !own_random {
        return Err(ModuleRefusal::Bypassed);
    }
    match reach_providers("provider=fips") {
        Ok(true) => Ok(()),
        Ok(false) => Err(ModuleRefusal::Bypassed),
        Err(_) => Err(ModuleRefusal::Silent),
    }
}

/// Ends the walk, with a zero, at a provider that is neither.
unsafe extern "C" fn admit_provider(provider: *mut OSSL_PROVIDER, _: *mut c_void) -> c_int {
    // SAFETY: the library keeps the provider loaded while it calls this, and
    // its name is a C string that lives as long.
    let name = unsafe { CStr::from_ptr(OSSL_PROVIDER_get0_name(provider)) };
    c_int::from(name == c"fips" || name == c"base")
}

/// Whether a provider serves these digests, ciphers and keys, the ciphers under
/// `label`: the file gives a provider its name, and not its label.
fn reach_providers(label: &str) -> Result<bool, ErrorStack> {
    let mut provided = true;
    for asked in [Md::sha256(), Md::sha384(), Md::sha512()] {
        let mut digest = MdCtx::new()?;
        digest.digest_init(asked)?;
        // A digest that no provider serves has data in its context.
        // SAFETY: the context is alive, and the answer is not read.
        provided &= unsafe { EVP_MD_CTX_get0_md_data(digest.as_ptr()) }.is_null();
    }
    let ciphers = [
        (Cipher::aes_128_gcm(), "AES-128-GCM"),
        (Cipher::aes_256_gcm(), "AES-256-GCM"),
        (Cipher::aes_256_cbc(), "AES-256-CBC"),
    ];
    for (asked, name) in ciphers {
        let method = Cipher::fetch(None, name, Some(label))?;
        let mut cipher = CipherCtx::new()?;
        cipher.encrypt_init(Some(asked), None, None)?;
        // SAFETY: the context and the method are alive, and neither is read.
        let given = unsafe { openssl_sys::EVP_CIPHER_CTX_get0_cipher(cipher.as_ptr()) };
        provided &= given == method.as_ptr().cast_const();
    }
    // The signer reads keys through `EcKey` and `Rsa`: these are public ones.
    let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let point = curve.generator_opt().ok_or_else(ErrorStack::get)?;
    let ec_key = EcKey::from_public_key(&curve, point)?;
    let (modulus, exponent) = (BigNum::from_slice(&[0xff; 256])?, BigNum::from_u32(65_537)?);
    let rsa_key = Rsa::from_public_components(modulus, exponent)?;
    for key in [PKey::from_ec_key(ec_key)?, PKey::from_rsa(rsa_key)?] {
        let mut context = PkeyCtx::new(&key)?;
        context.verify_init()?;
        provided &= is_provided(&context);
    }
    for asked in [Id::RSA_PSS, Id::HMAC] {
        let mut context = PkeyCtx::new_id(asked)?;
        context.keygen_init()?;
        provided &= is_provided(&context);
    }
    Ok(provided)
}

fn is_provided<T>(key: &PkeyCtx<T>) -> bool {
    // SAFETY: the context is alive, and the answer is not read.
    !unsafe { EVP_PKEY_CTX_get0_provider(key.as_ptr()) }.is_null()
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::process::Command;

    use super::*;
    use crate::adapters::{LibraryRefusal, open_library, open_provider};
    use crate::provider::openssl::OpenSslProvider;
    use crate::provider::{CryptoConfig, CryptoError};

    const CASE: &str = "SAFFUI_TEST_MODULE";
    /// A `RAND_METHOD` is six functions, and this one has none.
    static NO_RANDOM: [usize; 6] = [0; 6];

    unsafe extern "C" {
        fn RAND_set_rand_method(method: *const c_void) -> c_int;
        fn EC_KEY_set_default_method(method: *const c_void);
        fn RSA_set_default_method(method: *const c_void);
    }

    /// Runs a test again for a case, in a process of its own: what the library
    /// loads is loaded for the whole process.
    fn run_again(test: &str, case: &str) {
        let mut again = Command::new(env::current_exe().expect("this process"));
        let test = format!("provider::openssl::fips::tests::{test}");
        let ran = again.args([&test, "--exact"]).env(CASE, case).output();
        let told = String::from_utf8_lossy(&ran.expect("this test, again").stdout).into_owned();
        assert!(told.contains("1 passed"), "{case}: {told}");
    }

    fn assert_the_library_is_given_back() {
        let given_back = Cipher::fetch(None, "ChaCha20-Poly1305", None);
        assert!(given_back.is_ok() && open_provider().is_ok());
    }

    /// Providers every library holds stand in for the module: `base` has no
    /// digest, and `null` nothing at all.
    #[test]
    fn a_module_that_does_not_give_the_digest_and_the_random_numbers_is_refused_by_its_reason() {
        const OWN: &str = "a_module_that_does_not_give_the_digest_and_the_random_numbers_is_refused_by_its_reason";
        let cases = [
            ("absent", "saffui-no-module", ModuleRefusal::Unloaded),
            ("used first", "base", ModuleRefusal::AnotherProvider),
            ("beside", "null", ModuleRefusal::AnotherProvider),
            ("random", "base", ModuleRefusal::Bypassed),
            ("silent", "base", ModuleRefusal::Silent),
        ];
        let Ok(case) = env::var(CASE) else {
            return cases.iter().for_each(|(case, ..)| run_again(OWN, case));
        };
        if case == "used first" {
            Md::fetch(None, "SHA2-256", None).expect("a digest");
        }
        if case == "random" {
            // SAFETY: the method lives as long as the process, and is laid out
            // as in rand.h.
            let replaced = unsafe { RAND_set_rand_method(NO_RANDOM.as_ptr().cast()) };
            assert_eq!(replaced, 1);
        }
        let mut told = cases.into_iter().filter(|(name, ..)| *name == case);
        let (_, module, refusal) = told.next().expect("a case");
        assert_eq!(take(module), Err(refusal));
        // SAFETY: the method is the library's own, which lives as long as it.
        let restored = unsafe { RAND_set_rand_method(RAND_OpenSSL().cast()) };
        assert_eq!(restored, 1);
        assert_the_library_is_given_back();
    }

    #[test]
    fn a_library_left_to_its_default_does_not_keep_to_the_module() {
        assert_eq!(measure(), Err(ModuleRefusal::Unkept));
    }

    #[test]
    fn a_provider_serves_digests_and_keys_and_ciphers_under_its_label() {
        assert!(reach_providers("provider=default").expect("every call is served"));
        assert!(reach_providers("provider=saffui").is_err());
    }

    /// OpenSSL 3 serves a key of another method through that method, and OpenSSL
    /// 4 through a provider.
    #[test]
    fn a_key_of_another_method_is_told_to_reach_no_provider_by_openssl_3() {
        const OWN: &str = "a_key_of_another_method_is_told_to_reach_no_provider_by_openssl_3";
        // Such a method is a table of functions, and this one has none.
        static NO_METHOD: [usize; 32] = [0; 32];
        let method = NO_METHOD.as_ptr().cast();
        // SAFETY: the method lives as long as the process, and is longer than
        // those of ec_local.h and rsa_local.h. What is called here looks for a
        // function before it calls it.
        match env::var(CASE).as_deref() {
            Ok("EC") => unsafe { EC_KEY_set_default_method(method) },
            Ok(_) => unsafe { RSA_set_default_method(method) },
            Err(_) => return ["EC", "RSA"].iter().for_each(|case| run_again(OWN, case)),
        }
        let reached = reach_providers("provider=default").expect("every call is served");
        assert_eq!(reached, openssl::version::number() >= 0x4000_0000);
    }

    #[test]
    fn the_first_take_decides_for_the_whole_process() {
        if env::var_os(CASE).is_none() {
            return run_again("the_first_take_decides_for_the_whole_process", "kept");
        }
        let provider = open_provider().expect("a library that answers");
        assert!(!provider.is_fips_enabled());
        TAKEN.set(Ok(())).expect("nothing took it yet");
        assert!(provider.is_fips_enabled() && take_module().is_ok());
        assert_the_library_is_given_back();
    }

    /// Which way it goes depends on the machine: a strict build opens on the
    /// module it admits, and is refused without one.
    #[test]
    fn a_strict_build_opens_on_the_module_of_the_machine_or_is_refused() {
        const OWN: &str = "a_strict_build_opens_on_the_module_of_the_machine_or_is_refused";
        if env::var_os(CASE).is_none() {
            return run_again(OWN, "machine");
        }
        let opened = open_library();
        let provider = open_provider().expect("a library that answers");
        let strict = cfg!(feature = "fips-strict");
        assert_eq!(provider.is_fips_enabled(), strict && opened.is_ok());
        let refused = matches!(opened, Err(LibraryRefusal::Module(_)));
        assert!(opened.is_ok() || strict && refused, "{opened:?}");
        let required = CryptoConfig {
            fips_required: true,
            pkcs11: None,
        };
        let refused = OpenSslProvider::new(&required).err();
        let refused = matches!(refused, Some(CryptoError::FipsUnavailable));
        assert_ne!(refused, provider.is_fips_enabled());
    }

    #[cfg(feature = "aws-lc")]
    mod aws_lc {
        use ::openssl::rsa::Padding;
        use HashAlg::{Sha1, Sha3_256, Sha256, Sha384, Sha512};
        use SignAlg::{EdDsa, Es256, Es384, Rs256};
        use saffui_core::ports::crypto::SignatureAlgorithm;
        use secrecy::SecretBox;

        use super::*;
        use crate::adapters::{Flaw, ProviderKind, open_provider_of};
        use crate::provider::aws_lc::AwsLcProvider;
        use crate::provider::*;

        /// Asks for each family once, as it has to be answered, and names those that
        /// are refused. The first key is one of RSA, which `wrapped` is wrapped for.
        async fn list_refused(
            library: &AwsLcProvider,
            keys: &[(SignAlg, PrivateKey, OwnedPublicNumbers)],
            wrapped: &[u8],
        ) -> Vec<&'static str> {
            let secret = |len| SecretBox::new(Box::new(vec![7; len]));
            let password = SecretBox::new(Box::new("password".to_owned()));
            let (key, nonce, zeros) = (secret(16), [1; 12], [0; 16]);
            let info = ConcatKdfInfo {
                alg_id: b"",
                party_u: b"",
                party_v: b"",
                supp_pub: b"",
            };
            let made = KeyGenSpec {
                alg: SignAlg::Es256,
                label: String::new(),
                extractable: false,
            };
            let (digest, hmac, aead) = (library.digest(), library.hmac(), library.aead());
            let (kdf, signer) = (library.kdf(), library.signer());
            let (passwords, inherited) = (library.password(), library.legacy_digest());
            let (cbc, transport) = (library.cbc(), library.key_transport());
            let digests = [Sha1, Sha256, Sha384, Sha512];
            let hashed = digests.map(|alg| digest.hash(alg, b"").is_ok());
            let macs = digests.map(|alg| hmac.hmac_with_hash(alg, &key, b"").is_ok());
            let sealed = [AeadAlg::A128Gcm, AeadAlg::A192Gcm, AeadAlg::A256Gcm].map(|alg| {
                let key = secret(alg.key_len());
                let sealed = aead.encrypt(alg, &key, &nonce, b"", b"text");
                sealed.and_then(|sealed| aead.decrypt(alg, &key, &nonce, b"", &sealed))
            });
            let signed = keys.iter().all(|(alg, private, public)| {
                let signature = signer.open_private(*alg, private);
                let signature = signature.and_then(|key| key.sign(b"text"));
                let opened = signer.open_public(*alg, public);
                let verified = opened.and_then(|key| key.verify(b"text", &signature?));
                verified.is_ok_and(|verified| verified)
            });
            let derived = kdf.pbkdf2_hmac(Sha256, &password, b"salt", 1, 32);
            let kept = passwords.hash(&password, Argon2Params::default());
            let decrypted = cbc.decrypt_without_padding(CbcAlg::A128Cbc, &key, &zeros, &zeros);
            let unwrapped = transport.unwrap_rsa_oaep(&keys[0].1, Sha1, Sha1, wrapped);
            let encapsulates = library.pq_kem().generate(MlKemAlg::MlKem768);
            let agreed = kdf.concat_kdf(Sha256, &key, info, 32);
            let inherited = inherited.digest(LegacyDigest::Sha256, b"");
            let stored = library.key_store().create_key(made).await;
            let answered = [
                ("SHA-2", hashed == [true; 4]),
                ("SHA-3", digest.hash(Sha3_256, b"").is_ok()),
                ("HMAC", macs == [true; 4]),
                ("AES-GCM", sealed.iter().all(Result::is_ok)),
                ("HKDF", kdf.hkdf(Sha256, &key, None, b"", 32).is_ok()),
                ("PBKDF2", derived.is_ok()),
                ("passwords", kept.is_ok()),
                ("random numbers", library.rand().fill(&mut [0; 32]).is_ok()),
                ("signatures", signed),
                ("AES-CBC", decrypted.is_ok()),
                ("RSA-OAEP", unwrapped.is_ok()),
                ("ML-KEM", encapsulates.is_ok()),
                ("SHAKE", digest.xof(XofAlg::Shake128, b"", 32).is_ok()),
                ("the concatenation KDF", agreed.is_ok()),
                ("the digests of imported passwords", inherited.is_ok()),
                ("the key store", stored.is_ok()),
            ];
            let refused = answered.into_iter().filter(|(_, answered)| !answered);
            refused.map(|(name, _)| name).collect()
        }

        /// Held to a module it did not load, and without random numbers, OpenSSL serves
        /// no algorithm: what is refused then, and answered otherwise, was asked of it.
        #[tokio::test]
        async fn openssl_is_asked_what_aws_lc_names_and_each_is_tested_on_its_own() {
            const OWN: &str =
                "aws_lc::openssl_is_asked_what_aws_lc_names_and_each_is_tested_on_its_own";
            let Ok(case) = env::var(CASE) else {
                let cases = ["answering", "held"].into_iter();
                return cases.for_each(|case| run_again(OWN, case));
            };
            let library = AwsLcProvider::new(&CryptoConfig::default()).expect("a provider");
            let carried = ::openssl::version::number() >= 0x3050_0000;
            let keys = [Rs256, Es256, Es384, EdDsa]
                .into_iter()
                .chain(carried.then_some(SignAlg::MlDsa87))
                .map(|alg| {
                    let (private, public) = library.signer().generate(alg).expect("a key");
                    (alg, private, public)
                });
            let keys: Vec<_> = keys.collect();
            let mut wrapped = [0; 384];
            PKey::private_key_from_der(keys[0].1.der())
                .and_then(|key| key.rsa())
                .and_then(|key| key.public_encrypt(b"key", &mut wrapped, Padding::PKCS1_OAEP))
                .expect("a wrapped key");
            if case == "answering" {
                let refused = list_refused(&library, &keys, &wrapped).await;
                let missing: &[&str] = if carried { &[] } else { &["ML-KEM"] };
                return assert_eq!(refused, missing);
            }

            keep_to_module(true).expect("a default");
            // SAFETY: the method lives as long as the process.
            let replaced = unsafe { RAND_set_rand_method(NO_RANDOM.as_ptr().cast()) };
            assert_eq!(replaced, 1);
            let refused = list_refused(&library, &keys, &wrapped).await;
            assert_eq!(refused, library.left_to_openssl());

            // It reads each key AWS-LC makes, which the self-test of AWS-LC asks for.
            let refused = |kind| open_provider_of(kind).err();
            let of_aws_lc = Flaw::Signatures(SignatureAlgorithm::Es256);
            let of_aws_lc = LibraryRefusal::AwsLcUnfit(of_aws_lc);
            assert_eq!(refused(ProviderKind::AwsLc), Some(of_aws_lc));
            let of_openssl = LibraryRefusal::Unfit(Flaw::Digests);
            assert_eq!(refused(ProviderKind::OpenSsl), Some(of_openssl));
        }
    }
}

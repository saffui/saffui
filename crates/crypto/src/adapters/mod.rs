//! The ports of the core, served by this crate. New code, kept apart from
//! the JOSE layer and from the provider: it binds them to the core and adds
//! no cryptography of its own.

pub mod digest;
mod heads;
pub mod otp;
pub mod password;
pub mod random;
pub mod seal;
pub mod sealing_refused;
pub mod sign;
#[cfg(feature = "testkit")]
pub mod soft_key;
#[cfg(feature = "testkit")]
pub mod soft_server;
pub mod tls;
pub mod webauthn;

use std::sync::Arc;

use saffui_core::ports::crypto::CryptoFailure;

use crate::provider::openssl::OpenSslProvider;
use crate::provider::openssl::fips::{ModuleRefusal, take_module};
use crate::provider::{CryptoConfig, CryptoProvider, HashAlg};

/// The provider every adapter of a process shares.
pub type SharedProvider = Arc<dyn CryptoProvider>;

/// SHA-256 of `abc` (FIPS 180-2, appendix B.1).
pub(crate) const DIGEST_OF_ABC: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

/// Why the library cannot serve this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LibraryRefusal {
    #[error("the cryptographic library failed its self-test")]
    Unfit,
    #[error(transparent)]
    Module(#[from] ModuleRefusal),
}

/// Whether this build is `fips-strict`.
pub const FIPS_STRICT: bool = cfg!(feature = "fips-strict");

/// Opens the library for a whole process, before any thread and before anything
/// else in it uses the library. A `fips-strict` build asks it for the FIPS
/// module first.
///
/// # Errors
///
/// Says why the module that is asked for is refused, or that the library fails
/// its self-test.
pub fn open_library() -> Result<(), LibraryRefusal> {
    if FIPS_STRICT {
        take_module()?;
    }
    open_provider().map(drop).map_err(|_| LibraryRefusal::Unfit)
}

/// Opens the provider, and refuses one that does not answer a known digest:
/// a library that fails its own vector signs and seals nothing.
///
/// # Errors
///
/// Fails when the library cannot be loaded or answers wrongly.
pub fn open_provider() -> Result<SharedProvider, CryptoFailure> {
    let provider = OpenSslProvider::new(&CryptoConfig::default()).map_err(|_| CryptoFailure)?;
    let answered = provider
        .digest()
        .hash(HashAlg::Sha256, b"abc")
        .map_err(|_| CryptoFailure)?;
    if answered != DIGEST_OF_ABC {
        return Err(CryptoFailure);
    }
    Ok(Arc::new(provider))
}

/// Whether this machine has a provider of that name, for tests.
#[cfg(feature = "testkit")]
#[must_use]
pub fn has_library_provider(name: &str) -> bool {
    openssl::provider::Provider::try_load(None, name, true).is_ok()
}

#[cfg(test)]
mod tests {
    use super::open_provider;

    #[test]
    fn the_provider_of_this_machine_opens_and_passes_its_vector() {
        assert!(open_provider().is_ok());
    }
}

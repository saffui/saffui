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
mod self_test;
pub mod sign;
#[cfg(feature = "testkit")]
pub mod soft_key;
#[cfg(feature = "testkit")]
pub mod soft_server;
pub mod tls;
pub mod webauthn;

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

pub use self_test::Flaw;

use self_test::check_provider;

use crate::provider::openssl::OpenSslProvider;
use crate::provider::openssl::fips::{ModuleRefusal, take_module};
use crate::provider::{CryptoConfig, CryptoProvider};

/// The provider every adapter of a process shares.
pub type SharedProvider = Arc<dyn CryptoProvider>;

/// A library this binary carries. A process is served by exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    OpenSsl,
}

impl ProviderKind {
    pub const ALL: [Self; 1] = [Self::OpenSsl];

    /// The name a deployment chooses it by.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::OpenSsl => "openssl",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("this binary carries no cryptographic library of that name")]
pub struct UnknownProvider;

impl FromStr for ProviderKind {
    type Err = UnknownProvider;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let mut carried = Self::ALL.into_iter();
        carried
            .find(|kind| kind.name() == name)
            .ok_or(UnknownProvider)
    }
}

/// Why the library cannot serve this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LibraryRefusal {
    #[error("the cryptographic library failed its self-test on {0}")]
    Unfit(#[from] Flaw),
    #[error("this process did not open the cryptographic library on its FIPS module")]
    Unopened,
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
/// Says why the module that is asked for is refused, or what the library
/// answers wrongly.
pub fn open_library() -> Result<(), LibraryRefusal> {
    if FIPS_STRICT {
        take_module()?;
    }
    open_provider_of(ProviderKind::OpenSsl).map(drop)
}

/// Opens the provider of `kind`: under `fips-strict`, only in a process whose
/// library [`open_library`] opened.
///
/// # Errors
///
/// Says what the library answers wrongly, or that the process did not open it.
pub fn open_provider_of(kind: ProviderKind) -> Result<SharedProvider, LibraryRefusal> {
    match kind {
        ProviderKind::OpenSsl => open_openssl(FIPS_STRICT),
    }
}

/// Opens the provider whether or not the process opened the library, for tests.
///
/// # Errors
///
/// Fails when the library fails its self-test.
#[cfg(any(test, feature = "testkit"))]
pub fn open_provider() -> Result<SharedProvider, saffui_core::ports::crypto::CryptoFailure> {
    open_openssl(false).map_err(|_| saffui_core::ports::crypto::CryptoFailure)
}

fn open_openssl(fips_required: bool) -> Result<SharedProvider, LibraryRefusal> {
    // One library serves a process: it is tested once, whoever opens it first.
    static TESTED: OnceLock<Result<(), Flaw>> = OnceLock::new();
    let config = CryptoConfig {
        fips_required,
        ..CryptoConfig::default()
    };
    let provider = OpenSslProvider::new(&config).map_err(|_| LibraryRefusal::Unopened)?;
    (*TESTED.get_or_init(|| check_provider(&provider)))?;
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
    use super::{FIPS_STRICT, LibraryRefusal, ProviderKind, open_provider, open_provider_of};

    #[test]
    fn the_provider_of_this_machine_opens_and_passes_its_self_test() {
        assert!(open_provider().is_ok());
    }

    /// This process did not call `open_library`.
    #[test]
    fn a_strict_build_opens_a_chosen_provider_on_a_library_it_opened_alone() {
        for kind in ProviderKind::ALL {
            let opened = open_provider_of(kind);
            let served = opened.as_ref().map(|provider| provider.name());
            if FIPS_STRICT {
                assert_eq!(served.err(), Some(&LibraryRefusal::Unopened));
            } else {
                assert_eq!(served.ok(), Some(kind.name()));
            }
        }
    }

    #[test]
    fn a_provider_is_chosen_by_its_name_alone() {
        for kind in ProviderKind::ALL {
            assert_eq!(kind.to_string().parse(), Ok(kind));
        }
        for unknown in ["", "OpenSSL", "openssl ", "none"] {
            assert!(unknown.parse::<ProviderKind>().is_err(), "{unknown:?}");
        }
    }
}

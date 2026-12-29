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

#[cfg(feature = "aws-lc")]
use self_test::check_aws_lc;
use self_test::check_provider;

#[cfg(feature = "aws-lc")]
use crate::provider::aws_lc::{self, AwsLcProvider};
use crate::provider::openssl::OpenSslProvider;
use crate::provider::openssl::fips::{ModuleRefusal, take_module};
use crate::provider::{CryptoConfig, CryptoProvider};

/// The provider every adapter of a process shares.
pub type SharedProvider = Arc<dyn CryptoProvider>;

/// A library this binary carries. A process is served by exactly one; the links
/// are of OpenSSL whichever it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    OpenSsl,
    #[cfg(feature = "aws-lc")]
    AwsLc,
}

impl ProviderKind {
    pub const ALL: [Self; 1 + cfg!(feature = "aws-lc") as usize] = [
        Self::OpenSsl,
        #[cfg(feature = "aws-lc")]
        Self::AwsLc,
    ];

    /// The name a deployment chooses it by.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::OpenSsl => "openssl",
            #[cfg(feature = "aws-lc")]
            Self::AwsLc => "aws-lc",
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
    #[error("saffui runs on OpenSSL 3.0 or later, and this process loaded {0:?}")]
    NotOpenSsl(&'static str),
    #[cfg(feature = "aws-lc")]
    #[error("AWS-LC failed its self-test on {0}")]
    AwsLcUnfit(Flaw),
    #[cfg(feature = "aws-lc")]
    #[error("this binary was written for AWS-LC {expected}, and carries {0:?}", expected = aws_lc::VERSION)]
    OtherAwsLc(&'static str),
    #[error("this process did not open the cryptographic library on its FIPS module")]
    Unopened,
    #[error(transparent)]
    Module(#[from] ModuleRefusal),
}

/// Whether this build is `fips-strict`.
pub const FIPS_STRICT: bool = cfg!(feature = "fips-strict");

/// Opens OpenSSL for a whole process, before any thread and before anything else
/// in it uses the library. A `fips-strict` build asks it for the FIPS module
/// first.
///
/// # Errors
///
/// Says that the library is another, why the module that is asked for is
/// refused, or what the library answers wrongly.
pub fn open_library() -> Result<(), LibraryRefusal> {
    judge_openssl(openssl::version::version(), openssl::version::number())?;
    if FIPS_STRICT {
        take_module()?;
    }
    open_provider_of(ProviderKind::OpenSsl).map(drop)
}

/// The name and the version of the library of the links, OpenSSL whatever serves.
#[must_use]
pub fn name_link_library() -> &'static str {
    openssl::version::version()
}

/// Refuses, by the name and the number it gives itself, a library that stands in
/// for OpenSSL: those give another name, or the number of OpenSSL 1.1.1.
fn judge_openssl(told: &'static str, number: i64) -> Result<(), LibraryRefusal> {
    if told.starts_with("OpenSSL ") && number >= 0x3000_0000 {
        Ok(())
    } else {
        Err(LibraryRefusal::NotOpenSsl(told))
    }
}

/// Opens the provider of `kind`: under `fips-strict`, only in a process whose
/// library [`open_library`] opened.
///
/// # Errors
///
/// Says what the library answers wrongly, that it is of another version, or that
/// the process did not open it.
pub fn open_provider_of(kind: ProviderKind) -> Result<SharedProvider, LibraryRefusal> {
    match kind {
        ProviderKind::OpenSsl => open_openssl(FIPS_STRICT),
        #[cfg(feature = "aws-lc")]
        ProviderKind::AwsLc => open_aws_lc(aws_lc_rs::awslc_version()),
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
    // Tested once for the process, whoever opens it first.
    static TESTED: OnceLock<Result<(), Flaw>> = OnceLock::new();
    let config = CryptoConfig {
        fips_required,
        ..CryptoConfig::default()
    };
    let provider = OpenSslProvider::new(&config).map_err(|_| LibraryRefusal::Unopened)?;
    (*TESTED.get_or_init(|| check_provider(&provider)))?;
    Ok(Arc::new(provider))
}

/// Opens the AWS-LC of this binary, which says it is `version`. The first number
/// it draws seeds its generator, for some 25 ms: here, before a node listens.
#[cfg(feature = "aws-lc")]
fn open_aws_lc(version: &'static str) -> Result<SharedProvider, LibraryRefusal> {
    // Its own: what OpenSSL answered says nothing of AWS-LC.
    static TESTED: OnceLock<Result<(), Flaw>> = OnceLock::new();
    if version != aws_lc::VERSION {
        return Err(LibraryRefusal::OtherAwsLc(version));
    }
    let provider = AwsLcProvider::new(&CryptoConfig::default());
    let provider = provider.map_err(|_| LibraryRefusal::Unopened)?;
    let tested = TESTED.get_or_init(|| check_aws_lc(&provider));
    (*tested).map_err(LibraryRefusal::AwsLcUnfit)?;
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
    use super::*;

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
    fn a_library_that_stands_in_for_openssl_is_refused_by_its_name_or_its_number() {
        for (told, number, admitted) in [
            ("OpenSSL 3.0.0 7 sep 2021", 0x3000_0000, true),
            ("OpenSSL 4.1.1 27 Oct 2026", 0x4010_0010, true),
            ("OpenSSL 1.1.1w  11 Sep 2023", 0x1010_117f, false),
            ("OpenSSL 1.1.1 (compatible; other)", 0x1010_107f, false),
            ("AWS-LC 5.16.0", 0x1010_107f, false),
            ("Other 3.5.0", 0x3050_0000, false),
            ("OpenSSLike 3.5.0", 0x3050_0000, false),
        ] {
            let refused = (!admitted).then_some(LibraryRefusal::NotOpenSsl(told));
            assert_eq!(judge_openssl(told, number).err(), refused, "{told}");
        }
    }

    #[cfg(feature = "aws-lc")]
    #[test]
    fn the_aws_lc_of_this_binary_is_the_one_it_was_written_for_and_no_other_opens() {
        let carried = aws_lc_rs::awslc_version();
        assert_eq!(
            carried,
            aws_lc::VERSION,
            "aws-lc-sys moved: read what it changes, then write {carried} in aws_lc::VERSION"
        );
        for other in ["5.16.1", "5.16", "5.16.0-dev", ""] {
            let refused = open_aws_lc(other).err();
            assert_eq!(refused, Some(LibraryRefusal::OtherAwsLc(other)));
        }
    }

    #[test]
    fn a_provider_is_chosen_by_its_name_alone() {
        for kind in ProviderKind::ALL {
            assert_eq!(kind.to_string().parse(), Ok(kind));
        }
        for unknown in ["", "OpenSSL", "openssl ", "AWS-LC", "none"] {
            assert!(unknown.parse::<ProviderKind>().is_err(), "{unknown:?}");
        }
    }
}

//! The cryptographic library that seals, signs and draws for a deployment:
//! one, among those this binary carries.

use crypto::adapters::ProviderKind;

use crate::config::serving::{Setting, Unreadable, resolve_setting};

pub(crate) const CRYPTO_PROVIDER: Setting<ProviderKind> = Setting {
    option: "--crypto-provider",
    variable: "SAFFUI_CRYPTO_PROVIDER",
    default: ProviderKind::OpenSsl,
};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "{}: {:?} is no cryptographic library this binary carries: expected {}",
    .0.setting, .0.value, ProviderKind::ALL.map(ProviderKind::name).join(" or ")
)]
pub(crate) struct CryptoProviderError(Unreadable);

/// Reads which library serves. A name this binary does not carry is refused:
/// no other library is taken in its place.
pub(crate) fn resolve_crypto_provider(
    option_value: Option<&str>,
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<ProviderKind, CryptoProviderError> {
    resolve_setting(&CRYPTO_PROVIDER, option_value, &read_variable).map_err(CryptoProviderError)
}

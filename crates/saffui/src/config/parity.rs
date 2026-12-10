//! Whether this node lets a client that registers itself go past the
//! defaults of its realm.

use saffui_core::settings::RegistrationParity;

pub(crate) const REGISTRATION_PARITY: &str = "SAFFUI_REGISTRATION_PARITY";

#[derive(Debug, thiserror::Error)]
pub(crate) enum ParitySettingError {
    #[error("{REGISTRATION_PARITY}: expected open or closed")]
    Unreadable,
}

/// Reads whether a client that registers itself is judged by its realm.
/// Unsaid, it is not: a node of a version before that still serves would
/// write such a client a row it does not judge. Opened once no such node
/// runs, the same on every node.
pub(crate) fn resolve_registration_parity(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<RegistrationParity, ParitySettingError> {
    match read_variable(REGISTRATION_PARITY).as_deref() {
        None | Some("closed") => Ok(RegistrationParity::Closed),
        Some("open") => Ok(RegistrationParity::Open),
        Some(_) => Err(ParitySettingError::Unreadable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_parity_is_closed_unless_opened_in_so_many_words() {
        let read = |value: Option<&'static str>| {
            resolve_registration_parity(move |name| {
                assert_eq!(name, REGISTRATION_PARITY);
                value.map(str::to_owned)
            })
        };
        assert!(matches!(read(None), Ok(RegistrationParity::Closed)));
        assert!(matches!(
            read(Some("closed")),
            Ok(RegistrationParity::Closed)
        ));
        assert!(matches!(read(Some("open")), Ok(RegistrationParity::Open)));
        for unreadable in ["Open", "on", ""] {
            assert!(
                matches!(read(Some(unreadable)), Err(ParitySettingError::Unreadable)),
                "{unreadable:?}"
            );
        }
    }
}

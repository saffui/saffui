//! Whether this node sets passwords through a link mailed to their person.

use saffui_core::settings::PasswordResets;

pub(crate) const PASSWORD_RESETS: &str = "SAFFUI_PASSWORD_RESETS";

#[derive(Debug, thiserror::Error)]
pub(crate) enum ResetsSettingError {
    #[error("{PASSWORD_RESETS}: expected open or closed")]
    Unreadable,
}

/// Reads whether a person may set a new password by a link. Unsaid, they may
/// not: a node of a version before that still serves would let the sessions
/// opened with the password of before answer. Opened once no such node runs,
/// the same on every node.
pub(crate) fn resolve_password_resets(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<PasswordResets, ResetsSettingError> {
    match read_variable(PASSWORD_RESETS).as_deref() {
        None | Some("closed") => Ok(PasswordResets::Closed),
        Some("open") => Ok(PasswordResets::Open),
        Some(_) => Err(ResetsSettingError::Unreadable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_resets_are_closed_unless_opened_in_so_many_words() {
        let read = |value: Option<&'static str>| {
            let read = resolve_password_resets(move |name| {
                assert_eq!(name, PASSWORD_RESETS);
                value.map(str::to_owned)
            });
            read.map_err(|refused| refused.to_string())
        };
        assert_eq!(read(None), Ok(PasswordResets::Closed));
        assert_eq!(read(Some("closed")), Ok(PasswordResets::Closed));
        assert_eq!(read(Some("open")), Ok(PasswordResets::Open));
        for unreadable in ["Open", "on", ""] {
            let told = "SAFFUI_PASSWORD_RESETS: expected open or closed";
            assert_eq!(read(Some(unreadable)), Err(told.to_owned()));
        }
    }
}

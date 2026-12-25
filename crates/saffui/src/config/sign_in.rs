//! Whether this node lets a realm ask more of a sign-in than the defaults.

use saffui_core::settings::SignInPolicySwitch;

pub(crate) const SIGN_IN_POLICY: &str = "SAFFUI_SIGN_IN_POLICY";

#[derive(Debug, thiserror::Error)]
pub(crate) enum SignInPolicySettingError {
    #[error("{SIGN_IN_POLICY}: expected open or closed")]
    Unreadable,
}

pub(crate) fn resolve_sign_in_policy(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<SignInPolicySwitch, SignInPolicySettingError> {
    match read_variable(SIGN_IN_POLICY).as_deref() {
        None | Some("closed") => Ok(SignInPolicySwitch::Closed),
        Some("open") => Ok(SignInPolicySwitch::Open),
        Some(_) => Err(SignInPolicySettingError::Unreadable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sign_in_policy_is_closed_unless_opened_in_so_many_words() {
        let read = |value: Option<&'static str>| {
            resolve_sign_in_policy(move |name| {
                assert_eq!(name, SIGN_IN_POLICY);
                value.map(str::to_owned)
            })
        };
        assert!(matches!(read(None), Ok(SignInPolicySwitch::Closed)));
        assert!(matches!(
            read(Some("closed")),
            Ok(SignInPolicySwitch::Closed)
        ));
        assert!(matches!(read(Some("open")), Ok(SignInPolicySwitch::Open)));
        for unreadable in ["Open", "on", ""] {
            assert!(
                matches!(
                    read(Some(unreadable)),
                    Err(SignInPolicySettingError::Unreadable)
                ),
                "{unreadable:?}"
            );
        }
    }
}

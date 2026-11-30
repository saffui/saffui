//! What one address may do in a realm in the window of the brake, and how
//! many codes a realm may be sent in a day. Read from the process alone,
//! never from an option nor from a realm: the bound holds for every realm of
//! the node, and the node pays for each hash it lets in and each message.

use saffui_core::login::throttle::MAX_DAILY_EMAIL_CODES_PER_REALM;
use saffui_core::settings::AddressBounds;

pub(crate) const SIGN_IN_ATTEMPTS_PER_ADDRESS: &str = "SAFFUI_SIGN_IN_ATTEMPTS_PER_ADDRESS";
pub(crate) const PENDING_SIGN_INS_PER_ADDRESS: &str = "SAFFUI_PENDING_SIGN_INS_PER_ADDRESS";
pub(crate) const REGISTRATIONS_PER_ADDRESS: &str = "SAFFUI_REGISTRATIONS_PER_ADDRESS";
pub(crate) const EMAIL_CODES_PER_REALM: &str = "SAFFUI_EMAIL_CODES_PER_REALM";

/// The highest bound: a run of the conformance suite from one address needs
/// a few hundred, and past it the brake no longer holds the hashing back.
const MOST_PER_ADDRESS: u32 = 1_000;

/// The highest bound: twenty times the default, a realm that proves the
/// addresses of a hundred thousand people in a day.
const MOST_EMAIL_CODES: u32 = 100_000;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{variable}: {written:?} is not a whole number from 1 to {most}")]
pub(crate) struct BoundError {
    variable: &'static str,
    written: String,
    most: u32,
}

/// Reads a bound, its default when its variable is unset.
fn resolve_bound(
    read_variable: impl Fn(&str) -> Option<String>,
    variable: &'static str,
    default: u32,
    most: u32,
) -> Result<u32, BoundError> {
    let Some(written) = read_variable(variable) else {
        return Ok(default);
    };
    // Digits alone: `u32::from_str` also takes a sign.
    written
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| written.parse::<u32>().ok())
        .flatten()
        .filter(|bound| (1..=most).contains(bound))
        .ok_or(BoundError {
            variable,
            written,
            most,
        })
}

/// Reads the bounds of an address.
pub(crate) fn resolve_address_bounds(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<AddressBounds, BoundError> {
    let defaults = AddressBounds::default();
    let read =
        |variable, default| resolve_bound(&read_variable, variable, default, MOST_PER_ADDRESS);
    Ok(AddressBounds {
        sign_in_attempts: read(SIGN_IN_ATTEMPTS_PER_ADDRESS, defaults.sign_in_attempts)?,
        pending_sign_ins: read(PENDING_SIGN_INS_PER_ADDRESS, defaults.pending_sign_ins)?,
        registrations: read(REGISTRATIONS_PER_ADDRESS, defaults.registrations)?,
    })
}

/// Reads how many codes a realm may be sent in a day to prove addresses.
pub(crate) fn resolve_email_codes_per_realm(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<u32, BoundError> {
    resolve_bound(
        read_variable,
        EMAIL_CODES_PER_REALM,
        MAX_DAILY_EMAIL_CODES_PER_REALM,
        MOST_EMAIL_CODES,
    )
}

/// Each bound that is not its default, by the variable that set it, for the
/// journal to say once at start.
pub(crate) fn list_changed_bounds(
    bounds: AddressBounds,
    email_codes_per_realm: u32,
) -> Vec<(&'static str, u32, u32)> {
    let defaults = AddressBounds::default();
    [
        (
            SIGN_IN_ATTEMPTS_PER_ADDRESS,
            bounds.sign_in_attempts,
            defaults.sign_in_attempts,
        ),
        (
            PENDING_SIGN_INS_PER_ADDRESS,
            bounds.pending_sign_ins,
            defaults.pending_sign_ins,
        ),
        (
            REGISTRATIONS_PER_ADDRESS,
            bounds.registrations,
            defaults.registrations,
        ),
        (
            EMAIL_CODES_PER_REALM,
            email_codes_per_realm,
            MAX_DAILY_EMAIL_CODES_PER_REALM,
        ),
    ]
    .into_iter()
    .filter(|(_, bound, default)| bound != default)
    .collect()
}

#[cfg(test)]
mod tests {
    use saffui_core::settings::AddressBounds;

    use super::{
        EMAIL_CODES_PER_REALM, PENDING_SIGN_INS_PER_ADDRESS, REGISTRATIONS_PER_ADDRESS,
        SIGN_IN_ATTEMPTS_PER_ADDRESS, list_changed_bounds, resolve_address_bounds,
        resolve_email_codes_per_realm,
    };

    #[test]
    fn each_bound_is_its_default_unless_its_variable_says_a_number_from_1_to_1000() {
        let defaults = AddressBounds::default();
        let read = |named: &'static str, written: &'static str| {
            resolve_address_bounds(move |name| (name == named).then(|| written.to_owned()))
        };

        assert_eq!(
            resolve_address_bounds(|_| None),
            Ok(defaults),
            "no variable set"
        );
        for (variable, raised) in [
            (
                SIGN_IN_ATTEMPTS_PER_ADDRESS,
                AddressBounds {
                    sign_in_attempts: 1_000,
                    ..defaults
                },
            ),
            (
                PENDING_SIGN_INS_PER_ADDRESS,
                AddressBounds {
                    pending_sign_ins: 1_000,
                    ..defaults
                },
            ),
            (
                REGISTRATIONS_PER_ADDRESS,
                AddressBounds {
                    registrations: 1_000,
                    ..defaults
                },
            ),
        ] {
            assert_eq!(read(variable, "1000"), Ok(raised), "{variable}");
            assert_eq!(
                read(variable, "1").map(|bounds| list_changed_bounds(bounds, 5_000).len()),
                Ok(1),
                "{variable}"
            );
            for refused in ["0", "1001", "many", "-1", "+5", ""] {
                let told = read(variable, refused).expect_err("a refusal").to_string();
                assert!(told.starts_with(&format!("{variable}:")), "{told}");
            }
        }
    }

    #[test]
    fn only_a_bound_that_is_not_its_default_is_listed() {
        let defaults = AddressBounds::default();

        assert!(
            list_changed_bounds(defaults, 5_000).is_empty(),
            "a node at the defaults"
        );
        assert_eq!(
            list_changed_bounds(
                AddressBounds {
                    pending_sign_ins: 400,
                    ..defaults
                },
                5_000
            ),
            vec![(PENDING_SIGN_INS_PER_ADDRESS, 400, defaults.pending_sign_ins)],
            "the bound raised, with its default"
        );
        assert_eq!(
            list_changed_bounds(defaults, 4_999),
            vec![(EMAIL_CODES_PER_REALM, 4_999, 5_000)]
        );
    }

    #[test]
    fn a_realm_is_sent_5000_codes_a_day_unless_its_variable_says_a_number_from_1_to_100000() {
        let read = |written: Option<&'static str>| {
            resolve_email_codes_per_realm(move |name| {
                written
                    .filter(|_| name == EMAIL_CODES_PER_REALM)
                    .map(str::to_owned)
            })
        };

        assert_eq!(read(None), Ok(5_000));
        assert_eq!(read(Some("1")), Ok(1));
        assert_eq!(read(Some("100000")), Ok(100_000));
        for refused in ["0", "100001", "many", "-1", "+5", ""] {
            let told = read(Some(refused)).expect_err("a refusal").to_string();
            assert!(told.starts_with("SAFFUI_EMAIL_CODES_PER_REALM:"), "{told}");
            assert!(told.ends_with("from 1 to 100000"), "{told}");
        }
    }
}

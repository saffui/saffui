//! What one address may do in a realm in the window of the brake, how many
//! codes, links to sign in and links to set a password a realm may be sent in
//! a day, and what the brake of the administration plane lets through. Read
//! from the process alone, never from an option nor from a realm: the bound
//! holds for every realm of the node, and the node pays for each hash it lets
//! in, each message and each connection.

use saffui_core::authz::admin_brake::{AdminBounds, Pace};
use saffui_core::login::throttle::{
    MAX_DAILY_EMAIL_CODES_PER_REALM, MAX_DAILY_PASSWORD_RESETS_PER_REALM,
    MAX_DAILY_SIGN_IN_LINKS_PER_REALM, MAX_RECENT_PUSHES_PER_CLIENT,
};
use saffui_core::oidc::push_pace::REALM_PUSH_PACE;
use saffui_core::settings::AddressBounds;

pub(crate) const SIGN_IN_ATTEMPTS_PER_ADDRESS: &str = "SAFFUI_SIGN_IN_ATTEMPTS_PER_ADDRESS";
pub(crate) const PENDING_SIGN_INS_PER_ADDRESS: &str = "SAFFUI_PENDING_SIGN_INS_PER_ADDRESS";
pub(crate) const REGISTRATIONS_PER_ADDRESS: &str = "SAFFUI_REGISTRATIONS_PER_ADDRESS";
pub(crate) const EMAIL_CODES_PER_REALM: &str = "SAFFUI_EMAIL_CODES_PER_REALM";
pub(crate) const SIGN_IN_LINKS_PER_REALM: &str = "SAFFUI_SIGN_IN_LINKS_PER_REALM";
pub(crate) const PASSWORD_RESETS_PER_REALM: &str = "SAFFUI_PASSWORD_RESETS_PER_REALM";
pub(crate) const PUSHES_PER_CLIENT: &str = "SAFFUI_PUSHES_PER_CLIENT";
pub(crate) const PUSHES_PER_REALM: &str = "SAFFUI_PUSHES_PER_REALM";

pub(crate) const ADMIN_CALLS: &str = "SAFFUI_ADMIN_CALLS";
pub(crate) const ADMIN_UNAUTHENTICATED: &str = "SAFFUI_ADMIN_UNAUTHENTICATED";
pub(crate) const ADMIN_CALLS_PER_TENANT: &str = "SAFFUI_ADMIN_CALLS_PER_TENANT";
pub(crate) const ADMIN_ADDRESS_RATE: &str = "SAFFUI_ADMIN_ADDRESS_RATE";
pub(crate) const ADMIN_ADDRESS_BURST: &str = "SAFFUI_ADMIN_ADDRESS_BURST";
pub(crate) const ADMIN_REALM_RATE: &str = "SAFFUI_ADMIN_REALM_RATE";
pub(crate) const ADMIN_REALM_BURST: &str = "SAFFUI_ADMIN_REALM_BURST";

/// The highest bound of the brake of the plane, a share, a rate or a burst.
const MOST_ADMIN_BOUND: u32 = 1_000;

/// The highest bound: a run of the conformance suite from one address needs
/// a few hundred, and past it the brake no longer holds the hashing back.
const MOST_PER_ADDRESS: u32 = 1_000;

/// The highest bound: twenty times the default, a realm that proves the
/// addresses of a hundred thousand people in a day.
const MOST_EMAIL_CODES: u32 = 100_000;

/// The highest bound: a realm where a million sign-ins a day go by a link.
const MOST_SIGN_IN_LINKS: u32 = 1_000_000;

/// The highest bound: a realm where a million people a day set a password.
const MOST_PASSWORD_RESETS: u32 = 1_000_000;

/// The highest bound of the pushes of a client in ten minutes.
const MOST_PUSHES_PER_CLIENT: u32 = 100_000;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{variable}: {written:?} is not a whole number from 1 to {most}")]
pub(crate) struct BoundError {
    variable: &'static str,
    written: String,
    most: u32,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AdminBoundsError {
    #[error(transparent)]
    Unreadable(#[from] BoundError),
    #[error("{variable} is {bound}, at most {ceiling}, {most} on this node")]
    AboveCeiling {
        variable: &'static str,
        bound: u32,
        ceiling: &'static str,
        most: u32,
    },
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

/// Reads what the brake of the administration plane lets through, its
/// defaults those of a pool of `connections`, none above the highest bound.
/// A share above what holds it is refused: the plane above half the pool,
/// the calls not yet authenticated or those of one tenant above the plane,
/// the burst of an address above what its network may hold. A default above
/// what an operator set is lowered to it.
pub(crate) fn resolve_admin_bounds(
    read_variable: impl Fn(&str) -> Option<String>,
    connections: usize,
) -> Result<AdminBounds, AdminBoundsError> {
    let defaults = AdminBounds::for_pool(connections);
    let read_paced =
        |variable, default| resolve_bound(&read_variable, variable, default, MOST_ADMIN_BOUND);
    let read_share =
        |variable, default: u32, ceiling, most: u32| -> Result<u32, AdminBoundsError> {
            let bound = read_paced(variable, default.min(most))?;
            if bound > most {
                return Err(AdminBoundsError::AboveCeiling {
                    variable,
                    bound,
                    ceiling,
                    most,
                });
            }
            Ok(bound)
        };
    let calls = read_share(
        ADMIN_CALLS,
        defaults.calls,
        "half of the database pool and one at least",
        defaults.calls.min(MOST_ADMIN_BOUND),
    )?;
    let unauthenticated = read_share(
        ADMIN_UNAUTHENTICATED,
        defaults.unauthenticated,
        ADMIN_CALLS,
        calls,
    )?;
    let calls_per_tenant = read_share(
        ADMIN_CALLS_PER_TENANT,
        defaults.calls_per_tenant,
        ADMIN_CALLS,
        calls,
    )?;
    let shares = AdminBounds {
        unauthenticated,
        calls,
        calls_per_tenant,
        ..defaults
    };
    let address_burst = read_share(
        ADMIN_ADDRESS_BURST,
        defaults.address.burst,
        "half of SAFFUI_ADMIN_UNAUTHENTICATED rounded up",
        shares.places_per_network(),
    )?;
    Ok(AdminBounds {
        address: Pace {
            per_second: read_paced(ADMIN_ADDRESS_RATE, defaults.address.per_second)?,
            burst: address_burst,
        },
        realm: Pace {
            per_second: read_paced(ADMIN_REALM_RATE, defaults.realm.per_second)?,
            burst: read_paced(ADMIN_REALM_BURST, defaults.realm.burst)?,
        },
        ..shares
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

/// Reads how many links to sign in a realm may be mailed in a day.
pub(crate) fn resolve_sign_in_links_per_realm(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<u32, BoundError> {
    resolve_bound(
        read_variable,
        SIGN_IN_LINKS_PER_REALM,
        MAX_DAILY_SIGN_IN_LINKS_PER_REALM,
        MOST_SIGN_IN_LINKS,
    )
}

/// Reads how many links to set a password a realm may be mailed in a day.
/// The lower the bound, the fewer known addresses use it up.
pub(crate) fn resolve_password_resets_per_realm(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<u32, BoundError> {
    resolve_bound(
        read_variable,
        PASSWORD_RESETS_PER_REALM,
        MAX_DAILY_PASSWORD_RESETS_PER_REALM,
        MOST_PASSWORD_RESETS,
    )
}

/// Reads how many requests a client may push in ten minutes, and the pace,
/// in a second, of the pushes of a realm on this node: its burst is twice
/// its rate.
pub(crate) fn resolve_push_bounds(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<(u32, Pace), BoundError> {
    let per_client = resolve_bound(
        &read_variable,
        PUSHES_PER_CLIENT,
        MAX_RECENT_PUSHES_PER_CLIENT,
        MOST_PUSHES_PER_CLIENT,
    )?;
    let per_second = resolve_bound(
        &read_variable,
        PUSHES_PER_REALM,
        REALM_PUSH_PACE.per_second,
        MOST_ADMIN_BOUND,
    )?;
    let burst = per_second * 2;
    Ok((per_client, Pace { per_second, burst }))
}

/// Each bound that is not its default, by the variable that set it, for the
/// journal to say once at start.
pub(crate) fn list_changed_bounds(
    bounds: AddressBounds,
    email_codes_per_realm: u32,
    sign_in_links_per_realm: u32,
    password_resets_per_realm: u32,
    pushes_per_client: u32,
    push_pace: Pace,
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
        (
            SIGN_IN_LINKS_PER_REALM,
            sign_in_links_per_realm,
            MAX_DAILY_SIGN_IN_LINKS_PER_REALM,
        ),
        (
            PASSWORD_RESETS_PER_REALM,
            password_resets_per_realm,
            MAX_DAILY_PASSWORD_RESETS_PER_REALM,
        ),
        (
            PUSHES_PER_CLIENT,
            pushes_per_client,
            MAX_RECENT_PUSHES_PER_CLIENT,
        ),
        (
            PUSHES_PER_REALM,
            push_pace.per_second,
            REALM_PUSH_PACE.per_second,
        ),
    ]
    .into_iter()
    .filter(|(_, bound, default)| bound != default)
    .collect()
}

#[cfg(test)]
mod tests {
    use saffui_core::authz::admin_brake::{AdminBounds, Pace};
    use saffui_core::settings::AddressBounds;

    use super::{
        ADMIN_ADDRESS_BURST, ADMIN_ADDRESS_RATE, ADMIN_CALLS, ADMIN_CALLS_PER_TENANT,
        ADMIN_REALM_BURST, ADMIN_REALM_RATE, ADMIN_UNAUTHENTICATED, EMAIL_CODES_PER_REALM,
        PASSWORD_RESETS_PER_REALM, PENDING_SIGN_INS_PER_ADDRESS, PUSHES_PER_CLIENT,
        PUSHES_PER_REALM, REALM_PUSH_PACE, REGISTRATIONS_PER_ADDRESS, SIGN_IN_ATTEMPTS_PER_ADDRESS,
        SIGN_IN_LINKS_PER_REALM, list_changed_bounds, resolve_address_bounds, resolve_admin_bounds,
        resolve_email_codes_per_realm, resolve_password_resets_per_realm, resolve_push_bounds,
        resolve_sign_in_links_per_realm,
    };

    fn read_admin_bounds(
        connections: usize,
        set: &[(&'static str, &'static str)],
    ) -> Result<AdminBounds, super::AdminBoundsError> {
        resolve_admin_bounds(
            |name| {
                set.iter()
                    .find(|(variable, _)| *variable == name)
                    .map(|(_, written)| (*written).to_owned())
            },
            connections,
        )
    }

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
                read(variable, "1").map(|bounds| list_changed_bounds(
                    bounds,
                    5_000,
                    1_000,
                    5_000,
                    1_200,
                    REALM_PUSH_PACE
                )
                .len()),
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
            list_changed_bounds(defaults, 5_000, 1_000, 5_000, 1_200, REALM_PUSH_PACE).is_empty(),
            "a node at the defaults"
        );
        assert_eq!(
            list_changed_bounds(
                AddressBounds {
                    pending_sign_ins: 400,
                    ..defaults
                },
                5_000,
                1_000,
                5_000,
                1_200,
                REALM_PUSH_PACE
            ),
            vec![(PENDING_SIGN_INS_PER_ADDRESS, 400, defaults.pending_sign_ins)],
            "the bound raised, with its default"
        );
        assert_eq!(
            list_changed_bounds(defaults, 4_999, 999, 50, 1_200, REALM_PUSH_PACE),
            vec![
                (EMAIL_CODES_PER_REALM, 4_999, 5_000),
                (SIGN_IN_LINKS_PER_REALM, 999, 1_000),
                (PASSWORD_RESETS_PER_REALM, 50, 5_000)
            ]
        );
        let paced = Pace {
            per_second: 1,
            burst: 2,
        };
        assert_eq!(
            list_changed_bounds(defaults, 5_000, 1_000, 5_000, 1_201, paced),
            vec![(PUSHES_PER_CLIENT, 1_201, 1_200), (PUSHES_PER_REALM, 1, 10)]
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

    #[test]
    fn a_realm_is_sent_1000_links_a_day_unless_its_variable_says_a_number_from_1_to_1000000() {
        let read = |written: Option<&'static str>| {
            resolve_sign_in_links_per_realm(move |name| {
                written
                    .filter(|_| name == SIGN_IN_LINKS_PER_REALM)
                    .map(str::to_owned)
            })
        };

        assert_eq!(read(None), Ok(1_000));
        assert_eq!(read(Some("1")), Ok(1));
        assert_eq!(read(Some("1000000")), Ok(1_000_000));
        for refused in ["0", "1000001", "many", "+5", ""] {
            let told = read(Some(refused)).expect_err("a refusal").to_string();
            assert!(
                told.starts_with("SAFFUI_SIGN_IN_LINKS_PER_REALM:"),
                "{told}"
            );
            assert!(told.ends_with("from 1 to 1000000"), "{told}");
        }
    }

    #[test]
    fn a_realm_is_mailed_5000_links_to_set_a_password_unless_its_variable_says_otherwise() {
        let read = |written: Option<&'static str>| {
            resolve_password_resets_per_realm(move |name| {
                assert_eq!(name, "SAFFUI_PASSWORD_RESETS_PER_REALM");
                written.map(str::to_owned)
            })
        };

        assert_eq!(read(None), Ok(5_000));
        assert_eq!(read(Some("1")), Ok(1));
        assert_eq!(read(Some("1000000")), Ok(1_000_000));
        for refused in ["0", "1000001"] {
            let told = read(Some(refused)).expect_err("a refusal").to_string();
            assert!(told.ends_with("from 1 to 1000000"), "{told}");
        }
    }

    #[test]
    fn the_pushes_of_a_client_and_the_pace_of_a_realm_are_their_defaults_unless_set_in_bounds() {
        let read = |set: &'static [(&'static str, &'static str)]| {
            resolve_push_bounds(|name| {
                set.iter()
                    .find(|(variable, _)| *variable == name)
                    .map(|(_, written)| (*written).to_owned())
            })
        };
        let pace = |per_second, burst| Pace { per_second, burst };

        assert_eq!(read(&[]), Ok((1_200, pace(10, 20))));
        assert_eq!(
            read(&[(PUSHES_PER_CLIENT, "100000"), (PUSHES_PER_REALM, "1")]),
            Ok((100_000, pace(1, 2)))
        );
        assert_eq!(
            read(&[(PUSHES_PER_REALM, "1000")]),
            Ok((1_200, pace(1_000, 2_000)))
        );
        for (variable, refused) in [
            (PUSHES_PER_CLIENT, "0"),
            (PUSHES_PER_CLIENT, "100001"),
            (PUSHES_PER_REALM, "0"),
            (PUSHES_PER_REALM, "1001"),
            (PUSHES_PER_REALM, "+5"),
        ] {
            let told = resolve_push_bounds(|name| (name == variable).then(|| refused.to_owned()))
                .expect_err("a refusal")
                .to_string();
            assert!(told.starts_with(&format!("{variable}:")), "{told}");
        }
    }

    #[test]
    fn the_brake_of_the_plane_follows_the_pool_unless_a_variable_says_otherwise() {
        assert_eq!(read_admin_bounds(20, &[]), Ok(AdminBounds::for_pool(20)));
        assert_eq!(read_admin_bounds(1, &[]), Ok(AdminBounds::for_pool(1)));
        let large = read_admin_bounds(5_000, &[]).expect("the defaults of a large pool");
        assert_eq!(
            (large.calls, large.unauthenticated, large.calls_per_tenant),
            (1_000, 1_000, 1_000),
            "no default above the highest bound"
        );
        assert_eq!(
            read_admin_bounds(
                20,
                &[
                    (ADMIN_CALLS, "6"),
                    (ADMIN_UNAUTHENTICATED, "2"),
                    (ADMIN_CALLS_PER_TENANT, "3"),
                    (ADMIN_ADDRESS_RATE, "1000"),
                    (ADMIN_ADDRESS_BURST, "1"),
                    (ADMIN_REALM_RATE, "1"),
                    (ADMIN_REALM_BURST, "1000"),
                ]
            ),
            Ok(AdminBounds {
                address: Pace {
                    per_second: 1_000,
                    burst: 1,
                },
                unauthenticated: 2,
                calls: 6,
                calls_per_tenant: 3,
                realm: Pace {
                    per_second: 1,
                    burst: 1_000,
                },
                ..AdminBounds::for_pool(20)
            })
        );
        let lowered =
            read_admin_bounds(20, &[(ADMIN_CALLS, "2")]).expect("a share below the defaults");
        assert_eq!(
            (
                lowered.unauthenticated,
                lowered.calls_per_tenant,
                lowered.address.burst
            ),
            (2, 2, 1),
            "a default above what holds it is lowered to it"
        );
    }

    #[test]
    fn a_share_of_the_plane_above_what_holds_it_stops_the_node() {
        let refuse = |connections, set: &[(&'static str, &'static str)]| {
            read_admin_bounds(connections, set)
                .expect_err("a refusal")
                .to_string()
        };

        assert_eq!(
            refuse(20, &[(ADMIN_CALLS, "11")]),
            "SAFFUI_ADMIN_CALLS is 11, at most half of the database pool and one at least, \
             10 on this node"
        );
        assert_eq!(
            refuse(20, &[(ADMIN_CALLS, "4"), (ADMIN_UNAUTHENTICATED, "5")]),
            "SAFFUI_ADMIN_UNAUTHENTICATED is 5, at most SAFFUI_ADMIN_CALLS, 4 on this node"
        );
        assert_eq!(
            refuse(20, &[(ADMIN_CALLS_PER_TENANT, "11")]),
            "SAFFUI_ADMIN_CALLS_PER_TENANT is 11, at most SAFFUI_ADMIN_CALLS, 10 on this node"
        );
        assert_eq!(
            refuse(
                20,
                &[(ADMIN_UNAUTHENTICATED, "3"), (ADMIN_ADDRESS_BURST, "3")]
            ),
            "SAFFUI_ADMIN_ADDRESS_BURST is 3, at most half of SAFFUI_ADMIN_UNAUTHENTICATED \
             rounded up, 2 on this node"
        );
        assert_eq!(
            refuse(1, &[(ADMIN_CALLS, "2")]),
            "SAFFUI_ADMIN_CALLS is 2, at most half of the database pool and one at least, \
             1 on this node"
        );
        for variable in [
            ADMIN_ADDRESS_RATE,
            ADMIN_REALM_RATE,
            ADMIN_REALM_BURST,
            ADMIN_CALLS,
        ] {
            for written in ["0", "1001", "many", ""] {
                let told = refuse(20, &[(variable, written)]);
                assert!(told.starts_with(&format!("{variable}:")), "{told}");
            }
        }
    }
}

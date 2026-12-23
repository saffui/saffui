//! The ranges this deployment may be told to call beside the public
//! addresses, and those it may not. They open and close addresses, and never
//! lift the scheme.

use saffui_core::egress::{EgressRanges, MOST_NAT64_PREFIXES, Nat64Prefix, Nat64PrefixError};
use saffui_core::settings::AddressRange;

use super::ranges::{RangesError, resolve_ranges};

pub(crate) const EGRESS_PERMIT: &str = "SAFFUI_EGRESS_PERMIT";
pub(crate) const EGRESS_REFUSE: &str = "SAFFUI_EGRESS_REFUSE";
pub(crate) const EGRESS_NAT64: &str = "SAFFUI_EGRESS_NAT64";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EgressError {
    #[error(transparent)]
    Ranges(#[from] RangesError),
    #[error(transparent)]
    Nat64(#[from] Nat64Error),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Nat64Error {
    #[error(
        "{EGRESS_NAT64}: {written:?}: {reason}. Write prefixes and their lengths (64:ff9b:1::/96) separated by commas"
    )]
    Unreadable {
        written: String,
        reason: Nat64PrefixError,
    },
    #[error("{EGRESS_NAT64}: {written:?} and {other}: one holds the other")]
    Overlapping { written: String, other: Nat64Prefix },
    #[error("{EGRESS_NAT64}: more than {MOST_NAT64_PREFIXES} prefixes")]
    TooMany,
}

/// Reads the ranges the operator opens, those they close, and the prefixes
/// of the gateways of the network. Unset, none is.
pub(crate) fn resolve_egress(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<EgressRanges, EgressError> {
    Ok(EgressRanges {
        permit: resolve_ranges(EGRESS_PERMIT, &read_variable)?,
        refuse: resolve_ranges(EGRESS_REFUSE, &read_variable)?,
        nat64: resolve_nat64(&read_variable)?,
    })
}

/// Reads the prefixes, separated by commas as ranges are.
fn resolve_nat64(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<Vec<Nat64Prefix>, Nat64Error> {
    let told = read_variable(EGRESS_NAT64).unwrap_or_default();
    let mut prefixes: Vec<Nat64Prefix> = Vec::new();
    for written in told
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let prefix = Nat64Prefix::parse(written).map_err(|reason| Nat64Error::Unreadable {
            written: written.to_owned(),
            reason,
        })?;
        if let Some(other) = prefixes.iter().find(|other| other.overlaps(&prefix)) {
            let (written, other) = (written.to_owned(), *other);
            return Err(Nat64Error::Overlapping { written, other });
        }
        if prefixes.len() == MOST_NAT64_PREFIXES {
            return Err(Nat64Error::TooMany);
        }
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

fn list_ranges(ranges: &[AddressRange]) -> String {
    let ranges: Vec<String> = ranges.iter().map(ToString::to_string).collect();
    ranges.join(", ")
}

/// What the journal says once at start of the ranges that are open, when one
/// is, and of those that are closed.
pub(crate) fn describe_egress(egress: &EgressRanges) -> Vec<String> {
    let mut said = Vec::new();
    if !egress.permit.is_empty() {
        said.push(format!(
            "{EGRESS_PERMIT} opens {} to what an administrator of any realm of this node names: the public addresses stay open, and the names that lead inside are read",
            list_ranges(&egress.permit)
        ));
    }
    if !egress.refuse.is_empty() {
        said.push(format!(
            "{EGRESS_REFUSE} closes {} to what an administrator of any realm of this node names, public or opened",
            list_ranges(&egress.refuse)
        ));
    }
    if !egress.nat64.is_empty() {
        let prefixes: Vec<String> = egress.nat64.iter().map(ToString::to_string).collect();
        said.push(format!(
            "{EGRESS_NAT64} declares the prefixes of gateways {}: an address in one that an administrator of any realm of this node names is judged by the IPv4 address it carries",
            prefixes.join(", ")
        ));
    }
    said
}

#[cfg(test)]
mod tests {
    use saffui_core::egress::{EgressRanges, Nat64Prefix};
    use saffui_core::settings::AddressRange;

    use super::{EGRESS_NAT64, EGRESS_PERMIT, EGRESS_REFUSE, describe_egress, resolve_egress};

    #[test]
    fn the_ranges_opened_and_closed_are_those_of_their_variables() {
        let read = |named: &'static str| {
            resolve_egress(move |name| (name == named).then(|| "10.1.0.0/16,::1".to_owned()))
                .expect("ranges")
        };
        let ranges =
            || ["10.1.0.0/16", "::1"].map(|written| AddressRange::parse(written).expect("a range"));

        assert_eq!(
            read(EGRESS_PERMIT),
            EgressRanges {
                permit: ranges().to_vec(),
                refuse: Vec::new(),
                nat64: Vec::new(),
            }
        );
        assert_eq!(
            read(EGRESS_REFUSE),
            EgressRanges {
                permit: Vec::new(),
                refuse: ranges().to_vec(),
                nat64: Vec::new(),
            }
        );
        assert_eq!(read("SAFFUI_TRUSTED_PROXIES"), EgressRanges::default());
        for variable in [EGRESS_PERMIT, EGRESS_REFUSE] {
            let refused = resolve_egress(|name| (name == variable).then(|| "0.0.0.0/0".to_owned()))
                .expect_err("too wide");
            assert!(
                refused.to_string().starts_with(&format!("{variable}: ")),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_ranges_opened_and_closed_are_said_each_when_there_is_one() {
        let read = |written: &str| AddressRange::parse(written).expect("a range");
        let opened = "SAFFUI_EGRESS_PERMIT opens 10.1.0.0/16, ::1/128 to what an administrator of any realm of this node names: the public addresses stay open, and the names that lead inside are read";
        let closed = "SAFFUI_EGRESS_REFUSE closes 8.8.8.0/24 to what an administrator of any realm of this node names, public or opened";
        let both = EgressRanges {
            permit: vec![read("10.1.0.0/16"), read("::1")],
            refuse: vec![read("8.8.8.0/24")],
            nat64: Vec::new(),
        };

        assert_eq!(describe_egress(&both), [opened, closed]);
        let refuse = Vec::new();
        assert_eq!(
            describe_egress(&EgressRanges {
                refuse,
                ..both.clone()
            }),
            [opened]
        );
        let permit = Vec::new();
        assert_eq!(describe_egress(&EgressRanges { permit, ..both }), [closed]);
        assert_eq!(
            describe_egress(&EgressRanges::default()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_prefixes_of_gateways_are_those_of_their_variable_one_for_each_gateway() {
        let read = |written: String| {
            let told = move |name: &str| (name == EGRESS_NAT64).then(|| written.clone());
            resolve_egress(told).map(|ranges| ranges.nat64)
        };
        let prefix = |written: &str| Nat64Prefix::parse(written).expect("a prefix");

        let both = vec![prefix("2001:db8:122::/48"), prefix("64:ff9b:1::/48")];
        assert_eq!(
            read(" 2001:db8:122::/48 , ,64:ff9b:1::/48".to_owned()),
            Ok(both)
        );
        assert_eq!(read(String::new()), Ok(Vec::new()));
        let sixteen: Vec<String> = (0..16).map(|at| format!("2001:db8:{at:x}::/48")).collect();
        assert_eq!(read(sixteen.join(",")).map(|read| read.len()), Ok(16));
        for (written, said) in [
            (
                "2001:db8::/33",
                "\"2001:db8::/33\": a gateway carries an IPv4 address after 32, 40, 48, 56, 64 or 96 bits. Write",
            ),
            ("64:ff9b::/64", "\"64:ff9b::/64\": it holds 64:ff9b::/96"),
            (
                "2001:db8::/32, 2001:db8:122::/48",
                "\"2001:db8:122::/48\" and 2001:db8::/32: one holds the other",
            ),
            (
                "2001:db8:122::/48, 2001:db8::/32",
                "\"2001:db8::/32\" and 2001:db8:122::/48: one holds",
            ),
            (
                "2001:db8::/48,2001:DB8::/48",
                "\"2001:DB8::/48\" and 2001:db8::/48: one holds",
            ),
        ] {
            let refused = read(written.to_owned()).expect_err(written).to_string();
            assert!(
                refused.starts_with(&format!("{EGRESS_NAT64}: {said}")),
                "{refused}"
            );
        }
        let seventeen = read(format!("{},2001:db8:10::/48", sixteen.join(",")));
        let refused = seventeen.expect_err("seventeen").to_string();
        assert_eq!(refused, "SAFFUI_EGRESS_NAT64: more than 16 prefixes");
    }

    #[test]
    fn the_prefixes_of_gateways_are_said_when_one_is_declared() {
        let written = ["64:ff9b:1::/48", "2001:db8:122:344::/96"];
        let declared = EgressRanges {
            nat64: written
                .map(|written| Nat64Prefix::parse(written).expect("a prefix"))
                .to_vec(),
            ..EgressRanges::default()
        };
        let said = "SAFFUI_EGRESS_NAT64 declares the prefixes of gateways 64:ff9b:1::/48, 2001:db8:122:344::/96: an address in one that an administrator of any realm of this node names is judged by the IPv4 address it carries";
        assert_eq!(describe_egress(&declared), [said]);
    }
}

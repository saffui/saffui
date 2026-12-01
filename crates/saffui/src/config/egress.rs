//! The ranges this deployment may be told to call beside the public
//! addresses, and those it may not. They open and close addresses, and never
//! lift the scheme.

use saffui_core::egress::EgressRanges;
use saffui_core::settings::AddressRange;

use super::ranges::{RangesError, resolve_ranges};

pub(crate) const EGRESS_PERMIT: &str = "SAFFUI_EGRESS_PERMIT";
pub(crate) const EGRESS_REFUSE: &str = "SAFFUI_EGRESS_REFUSE";

/// Reads the ranges the operator opens, and those they close. Unset, none is.
pub(crate) fn resolve_egress(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<EgressRanges, RangesError> {
    Ok(EgressRanges {
        permit: resolve_ranges(EGRESS_PERMIT, &read_variable)?,
        refuse: resolve_ranges(EGRESS_REFUSE, &read_variable)?,
    })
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
    said
}

#[cfg(test)]
mod tests {
    use saffui_core::egress::EgressRanges;
    use saffui_core::settings::AddressRange;

    use super::{EGRESS_PERMIT, EGRESS_REFUSE, describe_egress, resolve_egress};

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
            }
        );
        assert_eq!(
            read(EGRESS_REFUSE),
            EgressRanges {
                permit: Vec::new(),
                refuse: ranges().to_vec(),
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
}

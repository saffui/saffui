//! The proxies in front of the deployment. Only a peer in one of these
//! ranges is believed when it says who a request comes from.

use saffui_core::settings::AddressRange;

use super::ranges::{RangesError, resolve_ranges};

pub(crate) const TRUSTED_PROXIES: &str = "SAFFUI_TRUSTED_PROXIES";

/// Reads the proxies whose word on the caller is believed. Unset, none is:
/// the peer of a connection is then the caller.
pub(crate) fn resolve_trusted_proxies(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<Vec<AddressRange>, RangesError> {
    resolve_ranges(TRUSTED_PROXIES, read_variable)
}

#[cfg(test)]
mod tests {
    use saffui_core::settings::AddressRange;

    use super::{TRUSTED_PROXIES, resolve_trusted_proxies};

    #[test]
    fn the_trusted_proxies_are_those_of_their_variable_and_nothing_is_trusted_unsaid() {
        let read = |named: &'static str| {
            resolve_trusted_proxies(move |name| (name == named).then(|| "10.0.0.1".to_owned()))
        };
        let proxy = AddressRange::parse("10.0.0.1").expect("an address");

        assert_eq!(read(TRUSTED_PROXIES), Ok(vec![proxy]));
        assert_eq!(read("SAFFUI_EGRESS_PERMIT"), Ok(Vec::new()));
        let refused = resolve_trusted_proxies(|_| Some("0.0.0.0/0".to_owned()))
            .expect_err("a range too wide");
        assert!(
            refused.to_string().contains("SAFFUI_TRUSTED_PROXIES"),
            "{refused}"
        );
    }
}

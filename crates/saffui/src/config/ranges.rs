//! A setting that is a list of ranges of addresses, separated by commas.

use saffui_core::settings::{AddressRange, AddressRangeError};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "{variable}: {written:?}: {reason}. Write addresses or ranges (10.0.0.0/8) separated by commas"
)]
pub(crate) struct RangesError {
    variable: &'static str,
    written: String,
    reason: AddressRangeError,
}

/// Reads the ranges of a setting: none when its variable is unset.
pub(crate) fn resolve_ranges(
    variable: &'static str,
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<Vec<AddressRange>, RangesError> {
    let Some(written) = read_variable(variable) else {
        return Ok(Vec::new());
    };
    written
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            AddressRange::parse(entry).map_err(|reason| RangesError {
                variable,
                written: entry.to_owned(),
                reason,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use saffui_core::settings::{AddressRange, AddressRangeError};

    use super::{RangesError, resolve_ranges};

    #[test]
    fn a_setting_of_ranges_is_addresses_or_ranges_and_none_unsaid() {
        let read = |written: Option<&'static str>| {
            resolve_ranges("SAFFUI_RANGES", move |name| {
                (name == "SAFFUI_RANGES")
                    .then_some(written)
                    .flatten()
                    .map(str::to_owned)
            })
        };
        let range = |written: &str| AddressRange::parse(written).expect("a range");

        for nothing in [None, Some(""), Some(" , ,")] {
            assert_eq!(read(nothing), Ok(Vec::new()), "{nothing:?}");
        }
        assert_eq!(
            read(Some("10.0.0.1, ::1, 172.16.0.0/12")),
            Ok(vec![
                range("10.0.0.1"),
                range("::1"),
                range("172.16.0.0/12")
            ])
        );
        let refused = read(Some("10.0.0.1, 0.0.0.0/0")).expect_err("a range too wide");
        assert_eq!(
            refused,
            RangesError {
                variable: "SAFFUI_RANGES",
                written: "0.0.0.0/0".to_owned(),
                reason: AddressRangeError::TooWide,
            }
        );
        assert!(refused.to_string().contains("SAFFUI_RANGES"), "{refused}");
    }
}

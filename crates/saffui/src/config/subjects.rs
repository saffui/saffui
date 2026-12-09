//! Whether this node lets a client be made pairwise.

use saffui_core::settings::PairwiseSubjects;

pub(crate) const PAIRWISE_SUBJECTS: &str = "SAFFUI_PAIRWISE_SUBJECTS";

#[derive(Debug, thiserror::Error)]
pub(crate) enum PairwiseSettingError {
    #[error("{PAIRWISE_SUBJECTS}: expected open or closed")]
    Unreadable,
}

/// Reads whether a client may be made pairwise. Unsaid, it may not: a node
/// of a version before that still serves would tell such a client the
/// person. Opened once no such node runs, the same on every node.
pub(crate) fn resolve_pairwise_subjects(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<PairwiseSubjects, PairwiseSettingError> {
    match read_variable(PAIRWISE_SUBJECTS).as_deref() {
        None | Some("closed") => Ok(PairwiseSubjects::Closed),
        Some("open") => Ok(PairwiseSubjects::Open),
        Some(_) => Err(PairwiseSettingError::Unreadable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairwise_subjects_are_closed_unless_opened_in_so_many_words() {
        let read = |value: Option<&'static str>| {
            resolve_pairwise_subjects(move |name| {
                assert_eq!(name, PAIRWISE_SUBJECTS);
                value.map(str::to_owned)
            })
        };
        assert!(matches!(read(None), Ok(PairwiseSubjects::Closed)));
        assert!(matches!(read(Some("closed")), Ok(PairwiseSubjects::Closed)));
        assert!(matches!(read(Some("open")), Ok(PairwiseSubjects::Open)));
        assert!(matches!(
            read(Some("on")),
            Err(PairwiseSettingError::Unreadable)
        ));
    }
}

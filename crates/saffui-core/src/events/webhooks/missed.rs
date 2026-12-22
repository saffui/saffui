//! The webhooks a node found due and could not claim, and since when. One not
//! claimed for long is said once for the whole node, and again an hour later
//! at the soonest. What a node keeps of them is its own, and bounded.

use std::collections::HashMap;

use time::{Duration, OffsetDateTime};

use super::turns::{DueWebhook, WebhookKey};

/// How many webhooks a node keeps that it could not claim: past them, it
/// keeps no other, and a warning says so.
pub const MOST_MISSED: usize = 10_000;

/// How long the claims of a webhook take nothing, its cursor where it was,
/// before it is said.
pub const MISSED_BEFORE_WARNING: Duration = Duration::minutes(10);

/// How long after a warning the next one comes, at the soonest.
pub const MISSED_WARNING_PERIOD: Duration = Duration::hours(1);

/// How many examples a warning names, the oldest first.
const MOST_EXAMPLES: usize = 3;

/// A webhook that was not claimed: since when, until when, at which cursor.
#[derive(Clone, Copy, Debug)]
struct Missed {
    since: OffsetDateTime,
    last: OffsetDateTime,
    cursor: i64,
    /// Found due by a look, or missed, since the round started.
    noted: bool,
}

impl Missed {
    fn is_long(&self) -> bool {
        self.last - self.since >= MISSED_BEFORE_WARNING
    }
}

/// What a node could not claim of what it found due.
#[derive(Debug, Default)]
pub struct MissedClaims {
    missed: HashMap<WebhookKey, Missed>,
    warned_at: Option<OffsetDateTime>,
}

/// What a warning says: how many were not claimed for long, since when, a
/// few of them, and whether the node keeps as many as it may.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissedReport {
    pub count: usize,
    pub since: OffsetDateTime,
    pub examples: Vec<WebhookKey>,
    pub full: bool,
}

impl MissedClaims {
    /// Keeps a webhook a claim found nothing of, since the first time at the
    /// cursor it was looked at with.
    pub fn record_missed_claim(&mut self, due: DueWebhook, now: OffsetDateTime) {
        let fresh = Missed {
            since: now,
            last: now,
            cursor: due.cursor,
            noted: true,
        };
        if let Some(missed) = self.missed.get_mut(&due.key) {
            if missed.cursor != due.cursor {
                *missed = fresh;
            }
            missed.last = now;
            missed.noted = true;
        } else if self.missed.len() < MOST_MISSED {
            self.missed.insert(due.key, fresh);
        }
    }

    /// Forgets a webhook a claim took.
    pub fn forget_missed_claim(&mut self, key: WebhookKey) {
        self.missed.remove(&key);
    }

    /// A look found a webhook due at `cursor`: one whose cursor moved since,
    /// another node sends to, and is forgotten.
    pub fn note_looked_cursor(&mut self, key: WebhookKey, cursor: i64) {
        if let Some(missed) = self.missed.get_mut(&key) {
            if missed.cursor == cursor {
                missed.noted = true;
            } else {
                self.missed.remove(&key);
            }
        }
    }

    /// As a round starts, forgets what no look of the last found due: its realm
    /// turned off or not looked at, it was removed, or it is no longer due.
    pub fn forget_claims_not_noted(&mut self) {
        self.missed.retain(|_, missed| missed.noted);
        for missed in self.missed.values_mut() {
            missed.noted = false;
        }
    }

    /// How many were not claimed for long.
    #[must_use]
    pub fn count_long_missed(&self) -> usize {
        self.missed.values().filter(|it| it.is_long()).count()
    }

    /// What to warn of, when some were not claimed for long and the last
    /// warning, if any, is a period old. The warning is taken as said.
    pub fn find_long_missed(&mut self, now: OffsetDateTime) -> Option<MissedReport> {
        let recent = self
            .warned_at
            .is_some_and(|at| now - at < MISSED_WARNING_PERIOD);
        if recent {
            return None;
        }
        let mut long: Vec<(OffsetDateTime, WebhookKey)> = self
            .missed
            .iter()
            .filter(|(_, missed)| missed.is_long())
            .map(|(key, missed)| (missed.since, *key))
            .collect();
        long.sort_unstable();
        let (since, _) = *long.first()?;
        self.warned_at = Some(now);
        let examples = long.iter().take(MOST_EXAMPLES);
        Some(MissedReport {
            count: long.len(),
            since,
            examples: examples.map(|(_, key)| *key).collect(),
            full: self.missed.len() >= MOST_MISSED,
        })
    }
}

#[cfg(test)]
mod tests {
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{
        MISSED_BEFORE_WARNING, MISSED_WARNING_PERIOD, MOST_MISSED, MissedClaims, MissedReport,
    };
    use crate::events::webhooks::turns::{DueWebhook, WebhookKey};

    const START: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn due(webhook: u128, cursor: i64) -> DueWebhook {
        DueWebhook {
            key: WebhookKey {
                tenant: Uuid::from_u128(1),
                realm: Uuid::from_u128(2),
                webhook: Uuid::from_u128(webhook),
            },
            failing: false,
            due_at: START,
            cursor,
        }
    }

    #[test]
    fn webhooks_missed_for_ten_minutes_are_said_once_for_all_then_once_an_hour() {
        let mut missed = MissedClaims::default();
        missed.record_missed_claim(due(1, 5), START);
        missed.record_missed_claim(due(2, 5), START + Duration::MINUTE);
        let ten = START + MISSED_BEFORE_WARNING;

        missed.record_missed_claim(due(1, 5), ten - Duration::SECOND);
        assert_eq!(missed.find_long_missed(ten + Duration::HOUR), None);
        missed.record_missed_claim(due(1, 5), ten);
        missed.record_missed_claim(due(2, 5), ten + Duration::MINUTE);
        let said = missed.find_long_missed(ten + Duration::MINUTE);
        let expected = MissedReport {
            count: 2,
            since: START,
            examples: vec![due(1, 5).key, due(2, 5).key],
            full: false,
        };
        assert_eq!(said, Some(expected));
        assert_eq!(missed.count_long_missed(), 2);
        let hour = ten + Duration::MINUTE + MISSED_WARNING_PERIOD;
        assert_eq!(missed.find_long_missed(ten + Duration::MINUTE), None);
        assert_eq!(missed.find_long_missed(hour - Duration::SECOND), None);
        assert!(missed.find_long_missed(hour).is_some(), "an hour later");
    }

    #[test]
    fn a_claim_that_takes_it_a_look_at_another_cursor_or_a_round_without_it_forgets_it() {
        let mut missed = MissedClaims::default();
        let later = START + MISSED_BEFORE_WARNING;
        for webhook in 1..=4 {
            missed.record_missed_claim(due(webhook, 5), START);
            missed.record_missed_claim(due(webhook, 5), later);
        }

        missed.forget_missed_claim(due(1, 5).key);
        assert_eq!(missed.count_long_missed(), 3);
        missed.note_looked_cursor(due(2, 5).key, 6);
        assert_eq!(missed.count_long_missed(), 2);
        missed.note_looked_cursor(due(3, 5).key, 5);
        missed.forget_claims_not_noted();
        missed.note_looked_cursor(due(3, 5).key, 5);
        missed.forget_claims_not_noted();

        let said = missed.find_long_missed(later).expect("one left");
        assert_eq!((said.count, said.examples), (1, vec![due(3, 5).key]));
    }

    #[test]
    fn a_webhook_another_node_sends_to_is_never_said() {
        let mut missed = MissedClaims::default();
        let later = START + MISSED_BEFORE_WARNING;
        missed.record_missed_claim(due(1, 5), START);
        missed.note_looked_cursor(due(1, 6).key, 6);
        missed.record_missed_claim(due(1, 6), later);
        missed.record_missed_claim(due(2, 5), START);
        missed.record_missed_claim(due(2, 6), later);

        assert_eq!(missed.find_long_missed(later), None);
    }

    #[test]
    fn a_webhook_missed_once_and_not_tried_again_is_never_said() {
        let mut missed = MissedClaims::default();
        missed.record_missed_claim(due(1, 5), START);

        assert_eq!(missed.find_long_missed(START + MISSED_BEFORE_WARNING), None);
        assert_eq!(missed.count_long_missed(), 0);
    }

    #[test]
    fn past_the_most_a_node_keeps_nothing_more_and_says_so() {
        let mut missed = MissedClaims::default();
        let most = u128::try_from(MOST_MISSED).expect("a count");
        let later = START + MISSED_BEFORE_WARNING;
        for now in [START, later] {
            for webhook in 0..=most {
                missed.record_missed_claim(due(webhook, 5), now);
            }
        }

        assert_eq!(missed.count_long_missed(), MOST_MISSED);
        let said = missed.find_long_missed(later).expect("a warning");
        assert_eq!((said.count, said.full), (MOST_MISSED, true));
        assert_eq!(said.examples.len(), 3);
    }
}

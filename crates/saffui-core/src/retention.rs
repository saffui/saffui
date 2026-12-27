//! Retention: what has no use left is removed. A pending request past its
//! expiry can never be finished, a session past its expiry answers nothing,
//! nor do its refresh tokens, and no client it served is told it ended, a
//! browser kept past its mark proves nothing, the enrollment of a key
//! nobody finished in time finishes nothing, a message of the outbox past its
//! expiry is sent by no relay, the identifier of an assertion past its expiry
//! guards nothing, a link past its expiry sets no password, and a counter of
//! the brake older than every window that reads it counts for nothing. A code
//! sent to an address goes with the session that asked for it.
//! A spent code is kept while what it obtained could still be taken back.
//! A client whose registration ended goes a month later, with what its keys
//! take along: until then it counts against the bound of its realm.
//!
//! This is one of the rare works across tenants. It runs under a role of
//! its own, never the one that serves, and one node at a time.

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};

use crate::login::session::SESSION_LIFETIME;
use crate::ports::storage::StorageError;

/// How long a counter of the brake is kept after its bucket started: twice
/// the longest window that reads it, the day, so that a purge never frees a
/// name that is still locked.
pub const FAILURE_COUNTERS_KEPT: Duration = Duration::days(2);

/// How long a code is kept after it expired. Presented again, a spent code
/// takes back the refresh tokens it obtained, for as long as the session it
/// was issued in may last. An offline grant outlives that session: a code
/// presented later still obtains nothing, and takes nothing back.
pub const CODES_KEPT: Duration = SESSION_LIFETIME;

/// How long a message of the outbox is kept after it expired: a relay removes
/// it first, and says so. What is left then was relayed by no node.
pub const EXPIRED_MESSAGES_KEPT: Duration = Duration::hours(1);

/// How long a client that registered itself is kept after its registration
/// ended: disabled, it counts against the bound of its realm, so that ending
/// a registration frees no place for a while.
pub const ENDED_REGISTRATIONS_KEPT: Duration = Duration::days(30);

/// Where each table of a pass stops: rows older than these go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgeCutoffs {
    /// Pending requests, sessions, refresh tokens, known browsers,
    /// enrollments of keys, identifiers of assertions and links to set a
    /// password that expired before this.
    pub expired_before: OffsetDateTime,
    /// Codes that expired before this.
    pub codes_before: OffsetDateTime,
    /// Messages of the outbox that expired before this.
    pub messages_before: OffsetDateTime,
    /// Counters of the brake whose bucket started before this.
    pub counters_before: OffsetDateTime,
    /// Clients whose registration ended before this.
    pub registrations_ended_before: OffsetDateTime,
}

impl PurgeCutoffs {
    #[must_use]
    pub fn at(now: OffsetDateTime) -> Self {
        Self {
            expired_before: now,
            codes_before: now - CODES_KEPT,
            messages_before: now - EXPIRED_MESSAGES_KEPT,
            counters_before: now - FAILURE_COUNTERS_KEPT,
            registrations_ended_before: now - ENDED_REGISTRATIONS_KEPT,
        }
    }
}

/// How a table came out of a pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PurgeOutcome {
    /// Its last batch came back short: what the pass may remove is gone.
    #[default]
    Done,
    /// It spent its part of the pass with rows left: the next pass goes on.
    RowsLeft,
    /// A batch failed. The batches before it stay removed.
    Failed,
}

/// What a pass did to one table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TablePurge {
    pub removed: u64,
    pub outcome: PurgeOutcome,
}

/// What one pass did, table by table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PurgeReport {
    pub pending_requests: TablePurge,
    pub codes: TablePurge,
    pub refresh_tokens: TablePurge,
    /// The clients each session that expired served.
    pub served_clients: TablePurge,
    pub sessions: TablePurge,
    pub known_browsers: TablePurge,
    pub failure_counters: TablePurge,
    pub key_enrollments: TablePurge,
    /// Messages no relay removed.
    pub outbox_messages: TablePurge,
    pub client_assertions: TablePurge,
    /// Clients that registered themselves, with their registration.
    pub registered_clients: TablePurge,
    /// Requests clients pushed and no browser took.
    pub pushed_requests: TablePurge,
    /// Links to set a password, used or not.
    pub password_resets: TablePurge,
}

impl PurgeReport {
    /// Each table under the name the journal gives it, in the order of a pass.
    #[must_use]
    pub fn list_tables(&self) -> [(&'static str, TablePurge); 13] {
        [
            ("pending_requests", self.pending_requests),
            ("codes", self.codes),
            ("refresh_tokens", self.refresh_tokens),
            ("served_clients", self.served_clients),
            ("sessions", self.sessions),
            ("known_browsers", self.known_browsers),
            ("failure_counters", self.failure_counters),
            ("key_enrollments", self.key_enrollments),
            ("outbox_messages", self.outbox_messages),
            ("client_assertions", self.client_assertions),
            ("registered_clients", self.registered_clients),
            ("pushed_requests", self.pushed_requests),
            ("password_resets", self.password_resets),
        ]
    }
}

#[async_trait]
pub trait Retention: Send + Sync {
    /// Removes, in every realm, what is older than `cutoffs` says, in
    /// bounded batches, as long as they come back full and `budget` is not
    /// spent: what one pass leaves, the next removes. A table that fails or
    /// is left with rows is said in the report. Returns `None` when another
    /// node is doing it: the work is done once.
    async fn purge_expired(
        &self,
        cutoffs: PurgeCutoffs,
        budget: std::time::Duration,
    ) -> Result<Option<PurgeReport>, StorageError>;
}

/// Runs one pass of retention at `now`, given `budget` to remove in.
///
/// # Errors
///
/// Returns the storage failure when the pass cannot start, when its link
/// closes on the way, or when every table fails. The batches removed before
/// stay removed: each was of no use, and the next pass goes on from there.
pub async fn run_retention_pass(
    retention: &dyn Retention,
    now: OffsetDateTime,
    budget: std::time::Duration,
) -> Result<Option<PurgeReport>, StorageError> {
    retention.purge_expired(PurgeCutoffs::at(now), budget).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use time::{Duration, OffsetDateTime};

    use super::{PurgeCutoffs, PurgeReport, Retention, run_retention_pass};
    use crate::ports::storage::StorageError;
    use crate::testkit::drive::complete;

    #[derive(Default)]
    struct Recorded(Mutex<Vec<PurgeCutoffs>>);

    #[async_trait]
    impl Retention for Recorded {
        async fn purge_expired(
            &self,
            cutoffs: PurgeCutoffs,
            _budget: std::time::Duration,
        ) -> Result<Option<PurgeReport>, StorageError> {
            self.0.lock().expect("a lock nobody poisoned").push(cutoffs);
            Ok(Some(PurgeReport::default()))
        }
    }

    #[test]
    fn a_pass_removes_what_expired_keeps_messages_an_hour_codes_a_session_long_counters_two_days_and_ended_registrations_a_month()
     {
        let retention = Recorded::default();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("an instant");

        let report = complete(run_retention_pass(
            &retention,
            now,
            std::time::Duration::from_secs(1),
        ));

        assert_eq!(report, Ok(Some(PurgeReport::default())));
        assert_eq!(
            *retention.0.lock().expect("a lock nobody poisoned"),
            [PurgeCutoffs {
                expired_before: now,
                codes_before: now - Duration::hours(12),
                messages_before: now - Duration::hours(1),
                counters_before: now - Duration::days(2),
                registrations_ended_before: now - Duration::days(30),
            }]
        );
    }
}

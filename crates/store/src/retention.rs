//! Retention, on Postgres. The one place of this crate that removes across
//! tenants: it connects under the retention role, which row security does
//! not bind and which may do nothing else, never under the role that serves.

use std::time::{Duration, Instant};

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use pgcore::lock::{LockError, SessionLock};
use pgcore::probe::describe_driver_error;
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use saffui_core::retention::{PurgeCutoffs, PurgeOutcome, PurgeReport, Retention, TablePurge};
use time::OffsetDateTime;
use tokio_postgres::Client;

use crate::fitness::{WorkRights, read_fitness};

/// The lock of the pass, held by one node at a time until its pass ends: it
/// spares the others the same work, and guards nothing.
pub const RETENTION_LOCK: i64 = 0x7361_6666_7569_0003;

/// What a pass takes: to read and remove the rows of each table it purges,
/// and of the outbox, the pushed requests and the links to set a password,
/// whose content it has no business with, to read when a row expired and where
/// it is; to lock the sessions, the refresh tokens and the counters it may
/// remove, by a column that can take no other value; and to read which sessions
/// keep notices for their clients, and until when.
const RETENTION_RIGHTS: WorkRights = WorkRights {
    tables: &[
        ("authorization_requests", "SELECT"),
        ("authorization_requests", "DELETE"),
        ("authorization_codes", "SELECT"),
        ("authorization_codes", "DELETE"),
        ("refresh_tokens", "SELECT"),
        ("refresh_tokens", "DELETE"),
        ("session_clients", "SELECT"),
        ("session_clients", "DELETE"),
        ("sessions", "SELECT"),
        ("sessions", "DELETE"),
        ("known_browsers", "SELECT"),
        ("known_browsers", "DELETE"),
        ("login_failures", "SELECT"),
        ("login_failures", "DELETE"),
        ("key_enrollments", "SELECT"),
        ("key_enrollments", "DELETE"),
        ("client_assertions", "SELECT"),
        ("client_assertions", "DELETE"),
        ("client_registrations", "SELECT"),
        ("client_registrations", "DELETE"),
        ("clients", "SELECT"),
        ("clients", "DELETE"),
        ("outbox_messages", "DELETE"),
        ("pushed_requests", "DELETE"),
        ("password_resets", "DELETE"),
    ],
    columns: &[
        ("outbox_messages", "ctid", "SELECT"),
        ("outbox_messages", "expires_at", "SELECT"),
        ("pushed_requests", "ctid", "SELECT"),
        ("pushed_requests", "expires_at", "SELECT"),
        ("password_resets", "ctid", "SELECT"),
        ("password_resets", "expires_at", "SELECT"),
        ("sessions", "tenant_id", "UPDATE"),
        ("refresh_tokens", "tenant_id", "UPDATE"),
        ("login_failures", "tenant_id", "UPDATE"),
        ("backchannel_deferred", "tenant_id", "SELECT"),
        ("backchannel_deferred", "realm_id", "SELECT"),
        ("backchannel_deferred", "session_id", "SELECT"),
        ("backchannel_deferred", "expires_at", "SELECT"),
    ],
};

pub struct PgRetention {
    plan: ConnectionPlan,
}

impl PgRetention {
    /// A connection is opened for each pass and closed after it: a pass
    /// runs every few minutes, and keeps nothing between two.
    #[must_use]
    pub fn new(plan: ConnectionPlan) -> Self {
        Self {
            plan: plan.named("saffui-retention"),
        }
    }
}

impl PgRetention {
    /// Opens the link and refuses it unless its role is the retention one.
    async fn connect_as_retention(&self) -> Result<Client, StorageError> {
        let mut client = self.plan.connect_directly().await.map_err(|error| {
            tracing::error!(%error, "the retention link cannot reach the database");
            StorageError::Unavailable(StorageUnavailable::Unreachable)
        })?;
        let (role, fits) = read_fitness(&mut client, &RETENTION_RIGHTS)
            .await
            .map_err(|error| report_failure(&error))?;
        if !fits {
            tracing::error!(%role, "the role of the retention link cannot purge, or may do something else");
            return Err(StorageError::Failed);
        }
        Ok(client)
    }

    /// Checks, before a node serves, that the link can purge and do nothing
    /// else: a node told to purge never serves under a link that cannot.
    ///
    /// # Errors
    ///
    /// Returns the failure of the link, or `Failed` for a role that is not
    /// the retention one.
    pub async fn verify_role(&self) -> Result<(), StorageError> {
        self.connect_as_retention().await.map(drop)
    }
}

fn report_failure(error: &tokio_postgres::Error) -> StorageError {
    // The text of the database goes to the journal and stops there.
    tracing::error!(%error, "a retention pass failed");
    StorageError::Failed
}

/// How many rows one statement removes: a statement holds its locks for the
/// time of a thousand rows, never of a table.
const BATCH_ROWS: i64 = 1_000;

/// Constant SQL, across realms on purpose, one statement for each purge and
/// in its order: under the name the report gives it, each names what has no
/// use left, and nothing else, finds it by an index, and asks again of each
/// row it removes whether it still has none: a row made to live longer
/// meanwhile stays. Names are qualified: no search path decides them.
///
/// Retention passes over a session, a refresh token or a counter of the
/// brake another transaction holds, and removes it at a later pass; what goes
/// with a session it removes, it waits for. Those rows are locked FOR UPDATE,
/// not FOR NO KEY UPDATE: the row goes, and a key share taken meanwhile would
/// make its removal wait.
pub(crate) const PURGES: [(&str, &str); 13] = [
    (
        "authorization_requests",
        "DELETE FROM public.authorization_requests
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.authorization_requests
                                 WHERE expires_at < $1 LIMIT $2))
           AND expires_at < $1",
    ),
    (
        "authorization_codes",
        "DELETE FROM public.authorization_codes
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.authorization_codes
                                 WHERE expires_at < $1 LIMIT $2))
           AND expires_at < $1",
    ),
    (
        "refresh_tokens",
        "DELETE FROM public.refresh_tokens
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.refresh_tokens
                                 WHERE expires_at < $1 LIMIT $2
                                 FOR UPDATE SKIP LOCKED))
           AND expires_at < $1",
    ),
    // A line keeps the expiry of its session: the lines go in the order
    // their sessions expired, those of the first sessions first, by the index
    // of that expiry in any plan. Without the order, a plan may read the
    // table from its start, past the lines still of use.
    (
        "session_clients",
        "DELETE FROM public.session_clients
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.session_clients
                                 WHERE expires_at < $1
                                 ORDER BY expires_at
                                 LIMIT $2))
           AND expires_at < $1",
    ),
    // A session takes its refresh tokens and the clients it served along in
    // the statement that removes it: one that still has some waits for them
    // to go, so that no batch removes more than its rows. A batch is chosen
    // first, in the order sessions expired, and only those sessions are
    // asked: one that still has some keeps its place, and a batch that comes
    // back short ends the table for this pass, the next one going on from
    // there. The lines go in that same order, the first sessions first.
    // The expired sessions a batch may remove are held, never waited for,
    // until it ends, those it keeps for their tokens or clients included.
    // One whose clients may still be told of its end, by a pair live or
    // expired less than an hour ago, is left for a later pass, so that its
    // removal takes no notice still to tell with it, and does not count in
    // the batch: each batch reads such sessions again, and costs more the
    // more of them there are.
    (
        "sessions",
        "DELETE FROM public.sessions AS session
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.sessions AS candidate
                                 WHERE expires_at < $1
                                   AND NOT EXISTS (
                                       SELECT 1 FROM public.backchannel_deferred AS pair
                                       WHERE pair.tenant_id = candidate.tenant_id
                                         AND pair.realm_id = candidate.realm_id
                                         AND pair.session_id = candidate.session_id
                                         AND pair.expires_at > $1 - interval '1 hour')
                                 ORDER BY expires_at
                                 LIMIT $2
                                 FOR UPDATE SKIP LOCKED))
           AND expires_at < $1
           AND NOT EXISTS (SELECT 1 FROM public.refresh_tokens AS token
                           WHERE token.tenant_id = session.tenant_id
                             AND token.realm_id = session.realm_id
                             AND token.session_id = session.session_id)
           AND NOT EXISTS (SELECT 1 FROM public.session_clients AS served
                           WHERE served.tenant_id = session.tenant_id
                             AND served.realm_id = session.realm_id
                             AND served.session_id = session.session_id)",
    ),
    (
        "known_browsers",
        "DELETE FROM public.known_browsers
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.known_browsers
                                 WHERE expires_at < $1 LIMIT $2))
           AND expires_at < $1",
    ),
    (
        "login_failures",
        "DELETE FROM public.login_failures
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.login_failures
                                 WHERE bucket_start < $1 LIMIT $2
                                 FOR UPDATE SKIP LOCKED))
           AND bucket_start < $1",
    ),
    (
        "key_enrollments",
        "DELETE FROM public.key_enrollments
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.key_enrollments
                                 WHERE expires_at < $1 LIMIT $2))
           AND expires_at < $1",
    ),
    // The relay removes them first, and says each: these are those no relay
    // removed, where none runs. They expire by the clock of the database, and
    // by it they did, whatever hour this node reads. The order is the one of
    // the index, which any plan then follows: none reads past those that wait.
    (
        "outbox_messages",
        "DELETE FROM public.outbox_messages
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.outbox_messages
                                 WHERE expires_at < LEAST($1, now())
                                 ORDER BY expires_at
                                 LIMIT $2))
           AND expires_at < LEAST($1, now())",
    ),
    (
        "client_assertions",
        "DELETE FROM public.client_assertions
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.client_assertions
                                 WHERE kept_until < $1 LIMIT $2))
           AND kept_until < $1",
    ),
    // A client goes with its registration, in one statement: what else of
    // it hangs on its keys (consents, roles, mappers, policies) goes by them,
    // and its tokens and sessions, ended with the registration, expire. Only
    // a client the table lets go is chosen, that registered itself and was
    // turned off: another would fail its whole batch.
    (
        "registered_clients",
        "WITH ended AS (
             DELETE FROM public.client_registrations
             WHERE ctid = ANY (ARRAY(
                       SELECT registration.ctid
                       FROM public.client_registrations AS registration
                       JOIN public.clients AS client
                         ON client.tenant_id = registration.tenant_id
                        AND client.realm_id = registration.realm_id
                        AND client.client_id = registration.client_id
                       WHERE registration.ended_at < $1
                         AND client.self_registered AND NOT client.enabled
                       LIMIT $2))
               AND ended_at < $1
             RETURNING tenant_id, realm_id, client_id)
         DELETE FROM public.clients AS client USING ended
         WHERE client.tenant_id = ended.tenant_id AND client.realm_id = ended.realm_id
           AND client.client_id = ended.client_id",
    ),
    // A realm that pushes removes its own as it goes, and what is left here
    // is of realms that stopped. In the words of its index, on an expression
    // no push writes: written otherwise, the whole table is read. So is the
    // one of the links to set a password, after it.
    (
        "pushed_requests",
        "DELETE FROM public.pushed_requests
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.pushed_requests
                                 WHERE (expires_at AT TIME ZONE 'UTC')
                                       < ($1::timestamptz AT TIME ZONE 'UTC')
                                 ORDER BY expires_at AT TIME ZONE 'UTC'
                                 LIMIT $2))
           AND expires_at < $1",
    ),
    (
        "password_resets",
        "DELETE FROM public.password_resets
         WHERE ctid = ANY (ARRAY(SELECT ctid FROM public.password_resets
                                 WHERE (expires_at AT TIME ZONE 'UTC')
                                       < ($1::timestamptz AT TIME ZONE 'UTC')
                                 ORDER BY expires_at AT TIME ZONE 'UTC'
                                 LIMIT $2))
           AND expires_at < $1",
    ),
];

/// Removes the rows a statement finds, a batch at a time, as long as the
/// batches come back full and `share` is not spent. Each batch is a
/// transaction of its own: a batch that fails keeps what the others removed.
async fn purge_table(
    client: &Client,
    table: &str,
    statement: &str,
    before: OffsetDateTime,
    share: Duration,
) -> TablePurge {
    let started = Instant::now();
    let failed = |removed| TablePurge {
        removed,
        outcome: PurgeOutcome::Failed,
    };
    // The text of the database goes to the journal and stops there.
    let statement = match client.prepare(statement).await {
        Ok(statement) => statement,
        Err(error) => {
            tracing::error!(%error, table, "a retention statement cannot be prepared");
            return failed(0);
        }
    };
    let mut removed = 0;
    loop {
        match client.execute(&statement, &[&before, &BATCH_ROWS]).await {
            Ok(batch) if batch < BATCH_ROWS.unsigned_abs() => {
                return TablePurge {
                    removed: removed + batch,
                    outcome: PurgeOutcome::Done,
                };
            }
            Ok(batch) => removed += batch,
            Err(error) => {
                tracing::error!(%error, table, "a retention batch failed");
                return failed(removed);
            }
        }
        if started.elapsed() >= share {
            return TablePurge {
                removed,
                outcome: PurgeOutcome::RowsLeft,
            };
        }
    }
}

#[async_trait]
impl Retention for PgRetention {
    async fn purge_expired(
        &self,
        cutoffs: PurgeCutoffs,
        budget: Duration,
    ) -> Result<Option<PurgeReport>, StorageError> {
        let client = self.connect_as_retention().await?;
        // A statement that runs longer than this is given up: its table
        // waits for the next pass, and serving never waits on it. A batch
        // asks again of a row it waited for whether it expired, which read
        // committed alone does: under another level, it fails on the row.
        // Every name is qualified: nothing is found by a path an operator set.
        client
            .batch_execute(
                "SET statement_timeout = '10s'; \
                 SET default_transaction_isolation = 'read committed'; \
                 SET search_path = pg_catalog",
            )
            .await
            .map_err(|error| report_failure(&error))?;
        let lock = match SessionLock::try_acquire(client, RETENTION_LOCK).await {
            Ok(lock) => lock,
            Err(LockError::Held) => return Ok(None),
            Err(LockError::Database(error)) => return Err(report_failure(&error)),
        };
        let report = Self::purge_tables(lock.client(), cutoffs, budget).await;
        // Given back here: the server sees a link close some time after its
        // pass answered, and the next pass would find the lock still taken.
        if let Err(error) = lock.release().await {
            tracing::warn!(
                cause = %describe_driver_error(&error),
                "the lock of a retention pass is left to the end of its link"
            );
        }
        report.map(Some)
    }
}

impl PgRetention {
    /// Removes what expired from every table, over the link that holds the
    /// lock of the pass.
    async fn purge_tables(
        client: &Client,
        cutoffs: PurgeCutoffs,
        budget: Duration,
    ) -> Result<PurgeReport, StorageError> {
        let cutoff_of_each = [
            cutoffs.expired_before,
            cutoffs.codes_before,
            cutoffs.expired_before,
            cutoffs.expired_before,
            cutoffs.expired_before,
            cutoffs.expired_before,
            cutoffs.counters_before,
            cutoffs.expired_before,
            cutoffs.messages_before,
            cutoffs.expired_before,
            cutoffs.registrations_ended_before,
            cutoffs.expired_before,
            cutoffs.expired_before,
        ];
        let started = Instant::now();
        let mut purged = [TablePurge::default(); 13];
        // Each table is given an equal part of what is left: one that anybody
        // can fill spends its own part only, and one done early leaves its
        // part to the tables after it. Each gets a batch at least.
        let mut tables_left = 13_u32;
        let tables = PURGES.into_iter().zip(cutoff_of_each);
        for (slot, ((table, statement), before)) in purged.iter_mut().zip(tables) {
            let share = budget.saturating_sub(started.elapsed()) / tables_left;
            tables_left -= 1;
            *slot = purge_table(client, table, statement, before, share).await;
            if slot.outcome == PurgeOutcome::Failed && client.is_closed() {
                tracing::error!(table, "the retention link closed during a pass");
                return Err(StorageError::Unavailable(StorageUnavailable::Unreachable));
            }
        }
        if purged
            .iter()
            .all(|table| table.outcome == PurgeOutcome::Failed)
        {
            return Err(StorageError::Failed);
        }
        let [
            pending_requests,
            codes,
            refresh_tokens,
            served_clients,
            sessions,
            known_browsers,
            failure_counters,
            key_enrollments,
            outbox_messages,
            client_assertions,
            registered_clients,
            pushed_requests,
            password_resets,
        ] = purged;
        Ok(PurgeReport {
            pending_requests,
            codes,
            refresh_tokens,
            served_clients,
            sessions,
            known_browsers,
            failure_counters,
            key_enrollments,
            outbox_messages,
            client_assertions,
            registered_clients,
            pushed_requests,
            password_resets,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::PURGES;

    /// The statement that purges `table`, its words one space apart.
    fn read_purge(table: &str) -> String {
        let (_, statement) = PURGES
            .iter()
            .find(|(name, _)| *name == table)
            .expect("a purge");
        statement.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn the_purges_of_sessions_tokens_and_counters_pass_over_a_row_held() {
        for table in ["sessions", "refresh_tokens", "login_failures"] {
            let statement = read_purge(table);
            assert!(
                statement.contains("FOR UPDATE SKIP LOCKED))"),
                "{table}: {statement}"
            );
        }
    }

    /// Left out before the batch is cut: such sessions do not shorten it.
    #[test]
    fn a_session_whose_clients_may_still_be_told_is_left_out_of_its_batch() {
        let chosen = "AND NOT EXISTS ( SELECT 1 FROM public.backchannel_deferred AS pair \
             WHERE pair.tenant_id = candidate.tenant_id AND pair.realm_id = candidate.realm_id \
             AND pair.session_id = candidate.session_id \
             AND pair.expires_at > $1 - interval '1 hour') \
             ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED))";
        let statement = read_purge("sessions");
        assert!(statement.contains(chosen), "{statement}");
    }
}

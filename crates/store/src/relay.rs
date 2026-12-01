//! The relay, on Postgres. With retention, the one place of this crate that
//! works across tenants: it connects under the role of the relay, which row
//! security does not bind and which may do nothing else, never under the
//! role that serves.

use std::time::Duration;

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use pgcore::probe::describe_driver_error;
use saffui_core::events::relay::{
    Claim, Claimed, ClaimedMessage, ExpiredMessage, Relay, Settled, Settlement,
};
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use tokio::sync::{Mutex, MutexGuard};
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row};
use uuid::Uuid;

use crate::fitness::{WorkRights, read_fitness};

/// What the outbox calls a message by mail. A relay takes the rows of the
/// channels it knows and no other: one written by a later node waits for it.
pub(crate) const MAIL_CHANNEL: &str = "email";

/// What the relay takes: the rows of the outbox, what a claim and a
/// settlement change of them, and the data keys that open them.
const RELAY_RIGHTS: WorkRights = WorkRights {
    tables: &[
        ("outbox_messages", "SELECT"),
        ("outbox_messages", "DELETE"),
        ("realm_data_keys", "SELECT"),
    ],
    columns: &[
        ("outbox_messages", "attempts", "UPDATE"),
        ("outbox_messages", "next_attempt_at", "UPDATE"),
        ("outbox_messages", "claimed_until", "UPDATE"),
        ("outbox_messages", "claim_token", "UPDATE"),
    ],
};

/// Takes the row due longest that nobody holds, of no realm of `$4`. The
/// rows another node is taking are passed over, not waited for, and one it
/// took meanwhile is asked again and no longer found. What is due, held or
/// expired is told by the clock of the database: the one every node agrees
/// on. The expiry is written so that no index serves it, and the realm so
/// that no statistics do: under those of another hour, or of an outbox one
/// realm fills, the whole table would be read, then sorted, for one row.
const CLAIM_MESSAGE: &str = "
    WITH due AS MATERIALIZED (
        SELECT tenant_id, realm_id, message_id FROM public.outbox_messages
        WHERE next_attempt_at <= now() AND expires_at - interval '0' > now() AND channel = $3
          AND (claimed_until IS NULL OR claimed_until <= now())
          AND COALESCE(realm_id, tenant_id) <> ALL ($4::uuid[])
        ORDER BY next_attempt_at
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    )
    UPDATE public.outbox_messages AS message
    SET attempts = LEAST(message.attempts, 999) + 1,
        claimed_until = now() + make_interval(secs => $1), claim_token = $2
    FROM due
    WHERE message.tenant_id = due.tenant_id AND message.realm_id = due.realm_id
      AND message.message_id = due.message_id
    RETURNING message.tenant_id, message.realm_id, message.message_id, message.sealed_content,
              message.attempts, message.created_at";

/// Each settles a row as long as it is held under the token of the claim.
const REMOVE_MESSAGE: &str = "
    DELETE FROM public.outbox_messages
    WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
    RETURNING 1";

/// One statement judges the wait and settles the row, one way or the other:
/// the two halves keep apart rows that no instant puts in both. The expiry is
/// written so that no index serves it: the row is found by its key.
const DELAY_MESSAGE: &str = "
    WITH delayed AS (
        UPDATE public.outbox_messages
        SET next_attempt_at = now() + make_interval(secs => $5),
            claimed_until = NULL, claim_token = NULL
        WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
          AND expires_at - make_interval(secs => $5) > now()
        RETURNING 1
    ), removed AS (
        DELETE FROM public.outbox_messages
        WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
          AND expires_at - make_interval(secs => $5) <= now()
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM delayed), EXISTS (SELECT 1 FROM removed)";

/// Due at once, and behind what already was.
const RETURN_MESSAGE: &str = "
    UPDATE public.outbox_messages
    SET next_attempt_at = now(), claimed_until = NULL, claim_token = NULL,
        attempts = GREATEST(attempts, 1) - 1
    WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
    RETURNING 1";

const REMOVE_EXPIRED: &str = "
    WITH expired AS MATERIALIZED (
        SELECT tenant_id, realm_id, message_id FROM public.outbox_messages
        WHERE expires_at <= now() AND channel = $2
          AND (claimed_until IS NULL OR claimed_until <= now())
        ORDER BY expires_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM public.outbox_messages AS message USING expired
    WHERE message.tenant_id = expired.tenant_id AND message.realm_id = expired.realm_id
      AND message.message_id = expired.message_id
    RETURNING message.realm_id, message.message_id";

/// As the rule of the table, which a hand in the database may lift: a larger
/// one is none, told by its length alone and never unfolded, and the key
/// before it is read.
const WRAPPED_KEY_MAX_BYTES: i32 = 1_024;

const READ_DATA_KEY: &str = "
    SELECT generation, wrapped FROM public.realm_data_keys
    WHERE tenant_id = $1 AND realm_id = $2 AND octet_length(wrapped) <= $3
    ORDER BY generation DESC
    LIMIT 1";

pub struct PgRelay {
    plan: ConnectionPlan,
    /// How long the link is waited for: to open, and at each statement.
    patience: Duration,
    /// One link, kept between passes and opened again once it failed. It is
    /// apart from the pool that serves, and holds no transaction: each
    /// statement is one.
    link: Mutex<Option<Client>>,
}

impl PgRelay {
    /// A relay that reaches the database by `plan`, and waits for it for
    /// `patience`: longer than the ten seconds the server gives a statement,
    /// which a server that went away bounds by nothing. No link is opened yet.
    #[must_use]
    pub fn new(plan: ConnectionPlan, patience: Duration) -> Self {
        Self {
            plan: plan.named("saffui-relay"),
            patience,
            link: Mutex::new(None),
        }
    }

    /// Checks, before a node serves, that the link may relay and do nothing
    /// else: a node told to relay never serves under a link that cannot.
    ///
    /// # Errors
    ///
    /// Returns the failure of the link, or `Failed` for a role that is not
    /// the one of the relay.
    pub async fn verify_role(&self) -> Result<(), StorageError> {
        *self.link.lock().await = None;
        self.take_link().await.map(drop)
    }

    /// The link, opened and its role checked when there is none.
    async fn take_link(&self) -> Result<MutexGuard<'_, Option<Client>>, StorageError> {
        let mut link = self.link.lock().await;
        if link.as_ref().is_none_or(Client::is_closed) {
            *link = None;
            let opened = tokio::time::timeout(self.patience, self.connect_as_relay()).await;
            *link = Some(opened.map_err(|_| report_silence("the link does not open"))??);
        }
        Ok(link)
    }

    async fn connect_as_relay(&self) -> Result<Client, StorageError> {
        let mut client = self.plan.connect_directly().await.map_err(|error| {
            tracing::error!(%error, "the relay cannot reach the database");
            StorageError::Unavailable(StorageUnavailable::Unreachable)
        })?;
        let (role, fits) = read_fitness(&mut client, &RELAY_RIGHTS)
            .await
            .map_err(|error| report_failure(&error))?;
        if !fits {
            tracing::error!(%role, "the role of the relay link cannot relay, or may do something else");
            return Err(StorageError::Failed);
        }
        // A statement that runs longer is given up, and the next pass tries
        // again. A claim asks again of a row it locked whether it is still
        // to take, which read committed alone does. Every name is qualified:
        // nothing is found by a path an operator set.
        client
            .batch_execute(
                "SET statement_timeout = '10s'; \
                 SET default_transaction_isolation = 'read committed'; \
                 SET search_path = pg_catalog",
            )
            .await
            .map_err(|error| report_failure(&error))?;
        Ok(client)
    }

    /// Runs a statement and reads its rows. A link that failed or does not
    /// answer is dropped: the next statement opens another, and checks its role.
    async fn read_rows(
        &self,
        statement: &str,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StorageError> {
        let mut link = self.take_link().await?;
        let client = link.as_ref().ok_or(StorageError::Failed)?;
        match tokio::time::timeout(self.patience, client.query(statement, values)).await {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(error)) => {
                *link = None;
                Err(report_failure(&error))
            }
            Err(_) => {
                *link = None;
                Err(report_silence("a statement is not answered"))
            }
        }
    }

    /// Runs a statement that settles one row, and tells whether it did.
    async fn settle_row(
        &self,
        statement: &str,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Settled, StorageError> {
        let settled = self.read_rows(statement, values).await?;
        Ok(if settled.is_empty() {
            Settled::ClaimLost
        } else {
            Settled::Written
        })
    }
}

/// A server that went away answers nothing: the link to it is given up.
fn report_silence(what: &'static str) -> StorageError {
    tracing::error!(what, "the relay gave its link to the database up");
    StorageError::Unavailable(StorageUnavailable::TimedOut)
}

fn report_failure(error: &tokio_postgres::Error) -> StorageError {
    // Not the detail: it quotes the values of the row.
    tracing::error!(
        cause = %describe_driver_error(error),
        "a statement of the relay failed"
    );
    StorageError::Failed
}

/// Reads the row a claim took. Every column is read as what it may hold, not
/// as what it should.
fn decode_claimed(row: &Row, token: Uuid) -> Result<ClaimedMessage, tokio_postgres::Error> {
    let attempts: i32 = row.try_get(4)?;
    Ok(ClaimedMessage {
        tenant: row.try_get(0)?,
        realm: row.try_get(1)?,
        id: row.try_get(2)?,
        token,
        sealed_content: row.try_get(3)?,
        attempts: u32::try_from(attempts).unwrap_or_default(),
        created_at: row.try_get(5)?,
    })
}

#[async_trait]
impl Relay for PgRelay {
    async fn claim_message(&self, claim: &Claim) -> Result<Claimed, StorageError> {
        let held_for = claim.held_for.as_seconds_f64();
        let claimed = self
            .read_rows(
                CLAIM_MESSAGE,
                &[&held_for, &claim.token, &MAIL_CHANNEL, &claim.passed_over],
            )
            .await?;
        let Some(row) = claimed.first() else {
            return Ok(Claimed::Nothing);
        };
        Ok(match decode_claimed(row, claim.token) {
            Ok(claimed) => Claimed::Message(claimed),
            Err(error) => {
                let id: Option<Uuid> = row.try_get(2).ok();
                tracing::error!(
                    message_id = id.map(tracing::field::display),
                    cause = %describe_driver_error(&error),
                    "a message of the outbox cannot be read"
                );
                Claimed::Undecodable
            }
        })
    }

    async fn settle_message(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
    ) -> Result<Settled, StorageError> {
        let (tenant, realm, id, token) = (claimed.tenant, claimed.realm, claimed.id, claimed.token);
        match settlement {
            Settlement::Removed => {
                self.settle_row(REMOVE_MESSAGE, &[&tenant, &realm, &id, &token])
                    .await
            }
            Settlement::Delayed { wait } => {
                let wait = wait.as_seconds_f64();
                let settled = self
                    .read_rows(DELAY_MESSAGE, &[&tenant, &realm, &id, &token, &wait])
                    .await?;
                let settled = settled.first().ok_or(StorageError::Failed)?;
                let (delayed, removed): (bool, bool) = (
                    settled.try_get(0).map_err(|error| report_failure(&error))?,
                    settled.try_get(1).map_err(|error| report_failure(&error))?,
                );
                Ok(match (delayed, removed) {
                    (true, _) => Settled::Written,
                    (_, true) => Settled::NoTimeLeft,
                    (false, false) => Settled::ClaimLost,
                })
            }
            Settlement::Returned => {
                self.settle_row(RETURN_MESSAGE, &[&tenant, &realm, &id, &token])
                    .await
            }
        }
    }

    async fn remove_expired_messages(
        &self,
        most: u32,
    ) -> Result<Vec<ExpiredMessage>, StorageError> {
        let most = i64::from(most);
        let removed = self
            .read_rows(REMOVE_EXPIRED, &[&most, &MAIL_CHANNEL])
            .await?;
        removed
            .iter()
            .map(|row| {
                Ok(ExpiredMessage {
                    realm: row.try_get(0)?,
                    id: row.try_get(1)?,
                })
            })
            .collect::<Result<_, tokio_postgres::Error>>()
            .map_err(|error| report_failure(&error))
    }

    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        let read = self
            .read_rows(READ_DATA_KEY, &[&tenant, &realm, &WRAPPED_KEY_MAX_BYTES])
            .await?;
        let decode = |row: &Row| -> Result<(i32, Vec<u8>), tokio_postgres::Error> {
            Ok((row.try_get(0)?, row.try_get(1)?))
        };
        read.first()
            .map(|row| {
                let (generation, wrapped) = decode(row).map_err(|error| report_failure(&error))?;
                Ok(WrappedDataKey {
                    generation: u32::try_from(generation).map_err(|_| StorageError::Failed)?,
                    wrapped,
                })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use tokio_postgres::types::ToSql;
    use uuid::Uuid;

    use super::{
        CLAIM_MESSAGE, DELAY_MESSAGE, MAIL_CHANNEL, READ_DATA_KEY, REMOVE_EXPIRED,
        WRAPPED_KEY_MAX_BYTES,
    };

    /// An outbox of ten thousand messages due a second ago, that expire over
    /// the ten minutes to come, with the statistics of `known`: one whose
    /// messages expired `known` from now.
    async fn fill_outbox(known: &str) -> TestDatabase {
        let database = TestDatabase::create(EMBEDDED).await;
        let mut owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let fill = |messages: u32, expires: &str| {
            format!(
                "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel,
                                              sealed_content, next_attempt_at, expires_at,
                                              created_at)
                     SELECT '{tenant}', '{realm}', gen_random_uuid(), 'email',
                            decode(repeat('00', 400), 'hex'), now() - interval '1 second',
                            message.expires, message.expires - interval '1 hour'
                     FROM (SELECT {expires} AS expires FROM generate_series(1, {messages}))
                         AS message"
            )
        };
        let planting = owner.transaction().await.expect("a transaction");
        planting
            .batch_execute(&format!(
                "SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 ALTER TABLE outbox_messages SET (autovacuum_enabled = off);
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
                 {};
                 ANALYZE outbox_messages;
                 DELETE FROM outbox_messages;
                 {};",
                fill(1_000, &format!("now() + interval '{known}'")),
                fill(10_000, "now() + random() * interval '10 minutes'")
            ))
            .await
            .expect("an outbox");
        planting.commit().await.expect("a commit");
        database
    }

    /// The plan of a statement the relay runs, as its role is given it.
    async fn explain(
        database: &TestDatabase,
        statement: &str,
        values: &[&(dyn ToSql + Sync)],
    ) -> Vec<String> {
        let relay = database
            .plan("saffui_relay")
            .connect_directly()
            .await
            .expect("a connection");
        relay
            .query(&format!("EXPLAIN {statement}"), values)
            .await
            .expect("the plan of a statement")
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    /// A node asks for these every few seconds, and at each message: each is
    /// found by its index, whatever the outbox held when it was last analyzed
    /// and whichever realms a claim passes over, the one that fills it too.
    #[tokio::test]
    async fn every_statement_of_the_relay_finds_its_rows_by_an_index_whatever_the_statistics() {
        for known in ["-2 hours", "1 hour", "5 minutes"] {
            let database = fill_outbox(known).await;
            let (token, id) = (Uuid::from_u128(3), Uuid::from_u128(4));
            let (held_for, most, wait) = (180_f64, 1_000_i64, 300_f64);
            let others: Vec<Uuid> = (100..200).map(Uuid::from_u128).collect();
            let full = vec![Uuid::from_u128(2)];
            for passed_over in [Vec::new(), full.clone(), [full, others].concat()] {
                let plan = explain(
                    &database,
                    CLAIM_MESSAGE,
                    &[&held_for, &token, &MAIL_CHANNEL, &passed_over],
                )
                .await;
                let told = plan.join("\n");
                let case = format!("{known}, {} passed over: {told}", passed_over.len());
                assert!(told.contains("outbox_messages_due"), "{case}");
                let bound = "Index Cond: (next_attempt_at <= now())";
                assert!(told.contains(bound), "{case}");
                assert!(!told.contains("outbox_messages_expiry"), "{case}");
                assert!(!told.contains("Sort"), "{case}");
                assert!(!told.contains("Seq Scan"), "{case}");
            }

            let plan = explain(&database, REMOVE_EXPIRED, &[&most, &MAIL_CHANNEL]).await;
            let told = plan.join("\n");
            assert!(told.contains("outbox_messages_expiry"), "{known}: {told}");
            let bound = "Index Cond: (expires_at <= now())";
            assert!(told.contains(bound), "{known}: {told}");

            let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
            let plan = explain(
                &database,
                DELAY_MESSAGE,
                &[&tenant, &realm, &id, &token, &wait],
            )
            .await;
            let told = plan.join("\n");
            assert_eq!(told.matches("outbox_messages_pkey").count(), 2, "{told}");
            assert!(!told.contains("outbox_messages_expiry"), "{known}: {told}");
        }
    }

    /// A key is taken for one by its length, which is read where the row is:
    /// one that is too long is never unfolded.
    #[tokio::test]
    async fn a_key_too_long_to_be_one_is_passed_over_without_being_read() {
        let database = TestDatabase::create(EMBEDDED).await;
        let mut owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let planting = owner.transaction().await.expect("a transaction");
        // Stored as it is: compressed, nothing would tell its pages apart.
        planting
            .batch_execute(&format!(
                "SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
                 ALTER TABLE realm_data_keys
                     DROP CONSTRAINT realm_data_keys_wrapped_bounded,
                     ALTER COLUMN wrapped SET STORAGE EXTERNAL;
                 INSERT INTO realm_data_keys VALUES
                     ('{tenant}', '{realm}', 1, decode(repeat('00', 1024), 'hex')),
                     ('{tenant}', '{realm}', 2, decode(repeat('00', 1025), 'hex')),
                     ('{tenant}', '{realm}', 3, decode(repeat('00', 20000000), 'hex'));"
            ))
            .await
            .expect("the keys of a realm");
        planting.commit().await.expect("a commit");
        let relay = database
            .plan("saffui_relay")
            .connect_directly()
            .await
            .expect("a connection");
        let values: [&(dyn ToSql + Sync); 3] = [&tenant, &realm, &WRAPPED_KEY_MAX_BYTES];

        let read = relay.query(READ_DATA_KEY, &values).await.expect("a read");
        let generations: Vec<i32> = read.iter().map(|row| row.get(0)).collect();
        assert_eq!(generations, [1], "to the byte");

        let told: Vec<String> = relay
            .query(
                &format!("EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) {READ_DATA_KEY}"),
                &values,
            )
            .await
            .expect("a plan")
            .iter()
            .map(|row| row.get(0))
            .collect();
        // The twenty megabytes are 2 500 pages.
        let pages: u32 = told
            .iter()
            .filter(|line| !line.contains("Planning"))
            .filter_map(|line| line.split_once("Buffers: shared "))
            .flat_map(|(_, counts)| counts.split(' '))
            .filter_map(|count| count.split_once('=')?.1.parse::<u32>().ok())
            .max()
            .expect("the pages that were read");
        assert!(pages < 50, "{pages} pages: {told:#?}");
    }
}

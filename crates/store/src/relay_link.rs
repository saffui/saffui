//! The link of a work that relays. With retention, the one place of this crate
//! that works across tenants: it connects under the role of the relay, which
//! row security does not bind and which may do nothing else, never under the
//! role that serves.

use std::time::{Duration, Instant};

use pgcore::connect::ConnectionPlan;
use pgcore::probe::describe_driver_error;
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use tokio::sync::{Mutex, MutexGuard};
use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::{Client, Row};
use uuid::Uuid;

use crate::fitness::{WorkRights, read_fitness};

/// What the relay takes: the rows of the outbox and the deliveries of the
/// webhooks, what a claim and a settlement change of them, a replay and a
/// resume they apply, the bound of a replay, when a cursor moved, the rank
/// that fails and the signals taken included, the data keys that open both, of
/// every realm, the events a webhook is sent, and which realms keep pairs of a
/// session and its client to be signed later.
const RELAY_RIGHTS: WorkRights = WorkRights {
    tables: &[
        ("outbox_messages", "SELECT"),
        ("outbox_messages", "DELETE"),
        ("realm_data_keys", "SELECT"),
        ("webhook_deliveries", "SELECT"),
        ("webhook_requests", "DELETE"),
    ],
    columns: &[
        ("outbox_messages", "attempts", "UPDATE"),
        ("outbox_messages", "next_attempt_at", "UPDATE"),
        ("outbox_messages", "claimed_until", "UPDATE"),
        ("outbox_messages", "claim_token", "UPDATE"),
        ("webhook_deliveries", "cursor", "UPDATE"),
        ("webhook_deliveries", "failures", "UPDATE"),
        ("webhook_deliveries", "due_at", "UPDATE"),
        ("webhook_deliveries", "claimed_until", "UPDATE"),
        ("webhook_deliveries", "claim_token", "UPDATE"),
        ("webhook_deliveries", "last_status", "UPDATE"),
        ("webhook_deliveries", "disabled_because", "UPDATE"),
        ("webhook_deliveries", "replay_after", "UPDATE"),
        ("webhook_deliveries", "stepped_at", "UPDATE"),
        ("webhook_deliveries", "replay_until", "UPDATE"),
        ("webhook_deliveries", "failing_rank", "UPDATE"),
        ("webhook_deliveries", "signals_taken", "UPDATE"),
        ("webhook_requests", "tenant_id", "SELECT"),
        ("webhook_requests", "realm_id", "SELECT"),
        ("webhook_requests", "webhook_id", "SELECT"),
        ("webhook_requests", "seq", "SELECT"),
        ("webhook_requests", "kind", "SELECT"),
        ("webhook_requests", "rank", "SELECT"),
        ("webhooks", "tenant_id", "SELECT"),
        ("webhooks", "realm_id", "SELECT"),
        ("webhooks", "webhook_id", "SELECT"),
        ("webhooks", "sealed_target", "SELECT"),
        ("webhooks", "kinds", "SELECT"),
        ("webhooks", "audience", "SELECT"),
        ("audit_chain_heads", "tenant_id", "SELECT"),
        ("audit_chain_heads", "realm_id", "SELECT"),
        ("audit_chain_heads", "seq", "SELECT"),
        ("audit_events", "tenant_id", "SELECT"),
        ("audit_events", "realm_id", "SELECT"),
        ("audit_events", "seq", "SELECT"),
        ("audit_events", "kind", "SELECT"),
        ("audit_events", "envelope", "SELECT"),
        ("realms", "tenant_id", "SELECT"),
        ("realms", "realm_id", "SELECT"),
        ("realms", "name", "SELECT"),
        ("realms", "enabled", "SELECT"),
        ("backchannel_deferred", "tenant_id", "SELECT"),
        ("backchannel_deferred", "realm_id", "SELECT"),
    ],
};

/// As the rule of the table, which a hand in the database may lift: a larger
/// one is none, told by its length alone and never unfolded, and no other
/// generation is tried in its place.
pub(crate) const WRAPPED_KEY_MAX_BYTES: i32 = 1_024;

/// A statement of the relay, with the type of each of its values from `$1`
/// on: it is sent whole in one exchange, unnamed, and the server keeps none.
pub(crate) struct Statement {
    pub(crate) text: &'static str,
    pub(crate) types: &'static [Type],
}

const READ_DATA_KEY: Statement = Statement {
    text: "
    SELECT generation, wrapped FROM public.realm_data_keys
    WHERE tenant_id = $1 AND realm_id = $2 AND generation = $3
      AND octet_length(wrapped) <= $4",
    types: &[Type::UUID, Type::UUID, Type::INT4, Type::INT4],
};

pub(crate) struct RelayLink {
    plan: ConnectionPlan,
    /// How long the link is waited for: to open, and at each statement.
    patience: Duration,
    /// One link, kept between passes and opened again once it failed. It is
    /// apart from the pool that serves, and holds no transaction: each
    /// statement is one.
    link: Mutex<Option<Client>>,
}

impl RelayLink {
    /// A link to the database by `plan`, under a name of its own, waited for
    /// as long as `patience`. It is not opened yet.
    pub(crate) fn new(plan: ConnectionPlan, name: &str, patience: Duration) -> Self {
        Self {
            plan: plan.named(name),
            patience,
            link: Mutex::new(None),
        }
    }

    /// Checks, before a node serves, that the link may relay and do nothing
    /// else: a node told to relay never serves under a link that cannot.
    pub(crate) async fn verify_role(&self) -> Result<(), StorageError> {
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
        // again; one that waits a second for a row another transaction holds,
        // too: what is sent does not wait on it. A claim asks again of a row
        // it locked whether it is still to take, which read committed alone
        // does. Every name is qualified: nothing is found by a path an
        // operator set. Each holds for the session, from one transaction to
        // the next: this link is not to go through a pooler in transaction mode.
        client
            .batch_execute(
                "SET statement_timeout = '10s'; \
                 SET lock_timeout = '1s'; \
                 SET default_transaction_isolation = 'read committed'; \
                 SET search_path = pg_catalog",
            )
            .await
            .map_err(|error| report_failure(&error))?;
        Ok(client)
    }

    /// Runs a statement and reads its rows. A link that failed or does not
    /// answer is dropped: the next statement opens another, and checks its role.
    pub(crate) async fn read_rows(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StorageError> {
        self.read_rows_timed(statement, values)
            .await
            .map(|(rows, _)| rows)
    }

    /// As [`Self::read_rows`], and tells how long the statement took, from
    /// when the link was at hand: neither what it waited for the link nor
    /// what opening one took.
    pub(crate) async fn read_rows_timed(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<(Vec<Row>, Duration), StorageError> {
        // `zip` stops at the shorter and the driver counts nothing: a value
        // more would be dropped unseen, one fewer would cost the link.
        if values.len() != statement.types.len() {
            tracing::error!(
                given = values.len(),
                declared = statement.types.len(),
                "a statement of the relay is given another number of values than it declares"
            );
            return Err(StorageError::Failed);
        }
        let typed: Vec<(&(dyn ToSql + Sync), Type)> = values
            .iter()
            .copied()
            .zip(statement.types.iter().cloned())
            .collect();
        let mut link = self.take_link().await?;
        let client = link.as_ref().ok_or(StorageError::Failed)?;
        let started = Instant::now();
        let answered = client.query_typed(statement.text, &typed);
        match tokio::time::timeout(self.patience, answered).await {
            Ok(Ok(rows)) => Ok((rows, started.elapsed())),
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

    /// The data key of a realm at `generation`, when it holds it.
    pub(crate) async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        // Unreachable from the product, which names 1000 at most: no row holds it.
        let Ok(generation) = i32::try_from(generation) else {
            return Ok(None);
        };
        let read = self
            .read_rows(
                &READ_DATA_KEY,
                &[&tenant, &realm, &generation, &WRAPPED_KEY_MAX_BYTES],
            )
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

/// A server that went away answers nothing: the link to it is given up.
fn report_silence(what: &'static str) -> StorageError {
    tracing::error!(what, "the relay gave its link to the database up");
    StorageError::Unavailable(StorageUnavailable::TimedOut)
}

pub(crate) fn report_failure(error: &tokio_postgres::Error) -> StorageError {
    // Not the detail: it quotes the values of the row.
    tracing::error!(
        cause = %describe_driver_error(error),
        "a statement of the relay failed"
    );
    StorageError::Failed
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::Path;

    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use tokio_postgres::types::ToSql;
    use uuid::Uuid;

    use super::{READ_DATA_KEY, RELAY_RIGHTS, RelayLink, Statement, WRAPPED_KEY_MAX_BYTES};
    use crate::fitness::{WorkRights, read_fitness};
    use crate::{notice_relay, relay, webhook_relay};

    /// Every statement written for the link, each once.
    const RELAY_STATEMENTS: &[Statement] = &[
        relay::CLAIM_CODE,
        relay::CLAIM_SECURITY_NOTICE,
        relay::REMOVE_MESSAGE,
        relay::DELAY_MESSAGE,
        relay::RETURN_MESSAGE,
        relay::REMOVE_EXPIRED,
        notice_relay::CLAIM_NOTICE,
        notice_relay::CLAIM_NOTICE_BY_AGE,
        notice_relay::DELAY_NOTICE,
        notice_relay::REMOVE_UNCLAIMABLE,
        notice_relay::LIST_DEFERRING_REALMS,
        webhook_relay::FIND_HEADS,
        webhook_relay::EXAMINE,
        webhook_relay::CLAIM,
        webhook_relay::READ_EVENTS,
        webhook_relay::TAKE_AND_HOLD,
        webhook_relay::TAKE_AND_LET_GO,
        webhook_relay::SKIP,
        webhook_relay::PUT_OFF,
        webhook_relay::RETURN,
        READ_DATA_KEY,
    ];

    /// Each statement declares the types the server would give its values:
    /// sent with its text, they are the types its values are read as.
    #[tokio::test]
    async fn every_statement_declares_the_types_the_server_gives_its_values() {
        let database = TestDatabase::create(EMBEDDED).await;
        let relay = database
            .plan("saffui_relay")
            .connect_directly()
            .await
            .expect("a connection");
        for statement in RELAY_STATEMENTS {
            let prepared = relay.prepare(statement.text).await.expect("a statement");
            assert_eq!(prepared.params(), statement.types, "{}", statement.text);
        }
    }

    /// A statement left out of the list would escape the test of its types,
    /// and a `Statement {` written in the list is refused.
    #[test]
    fn every_statement_written_for_the_link_is_in_the_list() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let own = std::fs::read_to_string(source.join("relay_link.rs")).expect("a source");
        let (_, list) = own.split_once("const RELAY_STATEMENTS").expect("the list");
        let (list, _) = list.split_once("];").expect("its end");
        assert!(
            !list.contains("Statement {"),
            "a statement written in the list"
        );
        let texts: HashSet<&str> = RELAY_STATEMENTS.iter().map(|listed| listed.text).collect();
        assert_eq!(
            (count_written_statements(&source), texts.len()),
            (RELAY_STATEMENTS.len(), RELAY_STATEMENTS.len()),
            "the statements written, and those of the list told apart by their text"
        );
    }

    /// How many statements the code below `directory` writes before the module
    /// of tests of each file, which is to hold all that is for tests.
    fn count_written_statements(directory: &Path) -> usize {
        let mut written = 0;
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                written += count_written_statements(&path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("a source");
                let code = if let Some((code, _)) = text.split_once("\n#[cfg(test)]\nmod tests {") {
                    let place = path.display();
                    assert!(
                        !code.contains("cfg(test)]"),
                        "{place}: code for tests outside its module"
                    );
                    code
                } else {
                    &text
                };
                written += code.matches("Statement {").count();
                written -= code.matches("struct Statement {").count();
            }
        }
        written
    }

    /// A statement of the relay waits a second for a row another holds, and
    /// no longer.
    #[tokio::test]
    async fn the_link_waits_a_second_for_a_row_and_no_longer() {
        let database = TestDatabase::create(EMBEDDED).await;
        let plan = database.plan(pgcore::RELAY_ROLE);
        let link = RelayLink::new(plan, "saffui-test", std::time::Duration::from_secs(15));
        let show = Statement {
            text: "SHOW lock_timeout",
            types: &[],
        };
        let said = link.read_rows(&show, &[]).await;
        let said: String = said.expect("an answer")[0].get(0);
        assert_eq!(said, "1s");
    }

    /// A relay of a version before finds the role holds rights it does not
    /// ask for, or lacks one it asks for, and relays nothing: one that
    /// forgets a resume and reads no request, one that does not say when a
    /// cursor moved and how far a replay goes, one that does not keep the rank
    /// that fails, or one that reads a column of the requests less.
    #[tokio::test]
    async fn a_relay_of_a_version_before_finds_a_right_more_and_is_refused() {
        let database = TestDatabase::create(EMBEDDED).await;
        let mut link = database
            .plan(pgcore::RELAY_ROLE)
            .connect_directly()
            .await
            .expect("a connection");
        let without = |unasked: &dyn Fn(&str, &str) -> bool| -> Vec<_> {
            let kept = RELAY_RIGHTS.columns.iter().copied();
            kept.filter(|(table, column, _)| !unasked(table, column))
                .collect()
        };
        let mut in_a_column = without(&|table, _| table == "webhook_requests");
        in_a_column.push(("webhook_deliveries", "resume_asked", "UPDATE"));
        let tables = RELAY_RIGHTS.tables.iter().copied();
        let tables = tables.filter(|(table, _)| *table != "webhook_requests");
        let requests_in_a_column = WorkRights {
            tables: tables.collect::<Vec<_>>().leak(),
            columns: in_a_column.leak(),
        };
        let before_progress = WorkRights {
            tables: RELAY_RIGHTS.tables,
            columns: without(&|_, column| ["stepped_at", "replay_until"].contains(&column)).leak(),
        };
        let before_passes = WorkRights {
            tables: RELAY_RIGHTS.tables,
            columns: without(&|_, column| column == "failing_rank").leak(),
        };
        let before_places = WorkRights {
            tables: RELAY_RIGHTS.tables,
            columns: without(&|_, column| column == "signals_taken").leak(),
        };
        let a_column_less = WorkRights {
            tables: RELAY_RIGHTS.tables,
            columns: without(&|table, column| table == "webhook_requests" && column == "rank")
                .leak(),
        };
        for (told, before) in [
            ("a resume in a column", &requests_in_a_column),
            ("before the progress", &before_progress),
            ("before the passes", &before_passes),
            ("before the signals taken", &before_places),
            ("a column of the requests less", &a_column_less),
        ] {
            let (_, fits) = read_fitness(&mut link, before).await.expect("a check");
            assert!(!fits, "{told}");
        }
        let (_, fits) = read_fitness(&mut link, &RELAY_RIGHTS)
            .await
            .expect("a check");
        assert!(fits, "the relay of this version");
    }

    /// A key is taken for one by its length, which is read where the row is:
    /// one that is too long is never unfolded, nor replaced by another.
    #[tokio::test]
    async fn a_key_too_long_to_be_one_is_refused_without_being_read() {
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
        for (asked, found) in [(1, &[1][..]), (2, &[][..]), (3, &[][..])] {
            let values: [&(dyn ToSql + Sync); 4] =
                [&tenant, &realm, &asked, &WRAPPED_KEY_MAX_BYTES];
            let read = relay.query(READ_DATA_KEY.text, &values).await;
            let generations: Vec<i32> =
                read.expect("a read").iter().map(|row| row.get(0)).collect();
            assert_eq!(generations, found, "to the byte: {asked}");
        }
        let values: [&(dyn ToSql + Sync); 4] = [&tenant, &realm, &3_i32, &WRAPPED_KEY_MAX_BYTES];

        let told: Vec<String> = relay
            .query(
                &format!(
                    "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF) {}",
                    READ_DATA_KEY.text
                ),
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

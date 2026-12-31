//! The relay, on Postgres, over a link of its own.

use std::time::Duration;

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use pgcore::probe::describe_driver_error;
use saffui_core::events::relay::{
    Claim, Claimed, ClaimedMessage, ExpiredMessage, Relay, Settled, Settlement, Share,
};
use saffui_core::events::{Channel, MailPurpose};
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::StorageError;
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};
use uuid::Uuid;

use crate::relay_link::{RelayLink, Statement, report_failure};

/// What the outbox calls a message by mail. A relay takes the rows of the
/// channels it knows and no other: one written by a later node waits for it.
pub(crate) const MAIL_CHANNEL: &str = Channel::Email.name();

/// Takes the row due longest that nobody holds, of one share and of no realm
/// of `$3`. The rows another node is taking are passed over, not waited for,
/// and one it took meanwhile is asked again and no longer found. What is due,
/// held or expired is told by the clock of the database: the one every node
/// agrees on. The expiry is written so that no index serves it, and the realm
/// so that no statistics do: under those of another hour, or of an outbox one
/// realm fills, the whole table would be read, then sorted, for one row. The
/// row is then found by three values, not joined to `due`: under statistics of
/// an empty table, a join may read every key there is.
macro_rules! claim_message {
    ($share:literal) => {
        concat!(
            "
    WITH due AS MATERIALIZED (
        SELECT tenant_id, realm_id, message_id FROM public.outbox_messages
        WHERE next_attempt_at <= now() AND expires_at - interval '0' > now()
          AND ",
            $share,
            "
          AND (claimed_until IS NULL OR claimed_until <= now())
          AND COALESCE(realm_id, tenant_id) <> ALL ($3::uuid[])
        ORDER BY next_attempt_at
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    )
    UPDATE public.outbox_messages AS message
    SET attempts = LEAST(message.attempts, 999) + 1,
        claimed_until = now() + make_interval(secs => $1), claim_token = $2
    WHERE message.tenant_id = (SELECT tenant_id FROM due)
      AND message.realm_id = (SELECT realm_id FROM due)
      AND message.message_id = (SELECT message_id FROM due)
    RETURNING message.tenant_id, message.realm_id, message.message_id, message.sealed_content,
              message.attempts, message.created_at"
        )
    };
}

const CLAIM_TYPES: &[Type] = &[Type::FLOAT8, Type::UUID, Type::UUID_ARRAY];

/// The channel is compared as in `outbox_codes_due`. With `=`, the indexes that
/// lead with it could serve this claim, and it would read the notices through.
pub(crate) const CLAIM_CODE: Statement = Statement {
    text: claim_message!(
        "channel IS NOT DISTINCT FROM 'email' AND purpose IS DISTINCT FROM 'security_notice'"
    ),
    types: CLAIM_TYPES,
};

/// The channel is not named, for the same reason: a rule of the table says
/// that a notice is a mail.
pub(crate) const CLAIM_SECURITY_NOTICE: Statement = Statement {
    text: claim_message!("purpose = 'security_notice'"),
    types: CLAIM_TYPES,
};

/// Each settles a row as long as it is held under the token of the claim.
pub(crate) const REMOVE_MESSAGE: Statement = Statement {
    text: "
    DELETE FROM public.outbox_messages
    WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
    RETURNING 1",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID],
};

/// One statement judges the wait and settles the row, one way or the other:
/// the two halves keep apart rows that no instant puts in both. The expiry is
/// written so that no index serves it: the row is found by its key.
pub(crate) const DELAY_MESSAGE: Statement = Statement {
    text: "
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
    SELECT EXISTS (SELECT 1 FROM delayed), EXISTS (SELECT 1 FROM removed)",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID, Type::FLOAT8],
};

/// Due at once, and behind what already was.
pub(crate) const RETURN_MESSAGE: Statement = Statement {
    text: "
    UPDATE public.outbox_messages
    SET next_attempt_at = now(), claimed_until = NULL, claim_token = NULL,
        attempts = GREATEST(attempts, 1) - 1
    WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
    RETURNING 1",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID],
};

/// What expired of a channel and nobody holds, `$1` at most.
pub(crate) const REMOVE_EXPIRED: Statement = Statement {
    text: "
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
    RETURNING message.realm_id, message.message_id, message.purpose",
    types: &[Type::INT8, Type::TEXT],
};

pub struct PgRelay {
    link: RelayLink,
}

impl PgRelay {
    /// A relay that reaches the database by `plan`, and waits for it for
    /// `patience`: longer than the ten seconds the server gives a statement,
    /// which a server that went away bounds by nothing. No link is opened yet.
    #[must_use]
    pub fn new(plan: ConnectionPlan, patience: Duration) -> Self {
        Self {
            link: RelayLink::new(plan, "saffui-relay", patience),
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
        self.link.verify_role().await
    }
}

/// Runs a statement that settles one row, and tells whether it did.
pub(crate) async fn settle_row(
    link: &RelayLink,
    statement: &Statement,
    values: &[&(dyn ToSql + Sync)],
) -> Result<Settled, StorageError> {
    let settled = link.read_rows(statement, values).await?;
    Ok(if settled.is_empty() {
        Settled::ClaimLost
    } else {
        Settled::Written
    })
}

/// Reads the row a claim took. Every column is read as what it may hold, not
/// as what it should.
pub(crate) fn decode_claimed(
    row: &Row,
    token: Uuid,
) -> Result<ClaimedMessage, tokio_postgres::Error> {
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
    async fn claim_message(&self, share: Share, claim: &Claim) -> Result<Claimed, StorageError> {
        let statement = match share {
            Share::Codes => &CLAIM_CODE,
            Share::Notices => &CLAIM_SECURITY_NOTICE,
        };
        let held_for = claim.held_for.as_seconds_f64();
        let claimed = self
            .link
            .read_rows(statement, &[&held_for, &claim.token, &claim.passed_over])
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
                settle_row(&self.link, &REMOVE_MESSAGE, &[&tenant, &realm, &id, &token]).await
            }
            Settlement::Delayed { wait } => {
                let wait = wait.as_seconds_f64();
                let settled = self
                    .link
                    .read_rows(&DELAY_MESSAGE, &[&tenant, &realm, &id, &token, &wait])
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
                settle_row(&self.link, &RETURN_MESSAGE, &[&tenant, &realm, &id, &token]).await
            }
        }
    }

    async fn remove_expired_messages(
        &self,
        most: u32,
    ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError> {
        let most = i64::from(most);
        let removed = self
            .link
            .read_rows(&REMOVE_EXPIRED, &[&most, &MAIL_CHANNEL])
            .await?;
        removed
            .iter()
            .map(|row| {
                let purpose: Option<&str> = row.try_get(2)?;
                let share = if purpose == Some(MailPurpose::SecurityNotice.name()) {
                    Share::Notices
                } else {
                    Share::Codes
                };
                let (realm, id) = (row.try_get(0)?, row.try_get(1)?);
                Ok((share, ExpiredMessage { realm, id }))
            })
            .collect::<Result<_, tokio_postgres::Error>>()
            .map_err(|error| report_failure(&error))
    }

    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        self.link.read_data_key(tenant, realm, generation).await
    }
}

#[cfg(test)]
mod tests {
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use tokio_postgres::types::ToSql;
    use uuid::Uuid;

    use super::{
        CLAIM_CODE, CLAIM_SECURITY_NOTICE, DELAY_MESSAGE, MAIL_CHANNEL, MailPurpose,
        REMOVE_EXPIRED, Statement,
    };
    use crate::notice_relay::{
        CLAIM_NOTICE, CLAIM_NOTICE_BY_AGE, DELAY_NOTICE, NOTICE_CHANNEL, REMOVE_UNCLAIMABLE,
    };
    use crate::relay_link::WRAPPED_KEY_MAX_BYTES;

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

    /// The plan of a statement the relay runs, as its link sends it.
    async fn explain(
        database: &TestDatabase,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Vec<String> {
        explain_with(database, "", statement, values).await
    }

    async fn explain_with(
        database: &TestDatabase,
        options: &str,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Vec<String> {
        let relay = database
            .plan("saffui_relay")
            .connect_directly()
            .await
            .expect("a connection");
        let typed: Vec<_> = values
            .iter()
            .copied()
            .zip(statement.types.iter().cloned())
            .collect();
        relay
            .query_typed(&format!("EXPLAIN {options} {}", statement.text), &typed)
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
    #[expect(clippy::too_many_lines, reason = "each statement, one after another")]
    async fn every_statement_of_the_relay_finds_its_rows_by_an_index_whatever_the_statistics() {
        for known in ["-2 hours", "1 hour", "5 minutes"] {
            let database = fill_outbox(known).await;
            let (token, id) = (Uuid::from_u128(3), Uuid::from_u128(4));
            let (held_for, most, wait) = (180_f64, 1_000_i64, 300_f64);
            let others: Vec<Uuid> = (100..200).map(Uuid::from_u128).collect();
            let full = vec![Uuid::from_u128(2)];
            let left = 15_f64;
            let (none, quick): (Option<Vec<Uuid>>, Option<Vec<&str>>) = (None, None);
            let (realms, clients) = (Some(vec![Uuid::from_u128(2)]), Some(vec!["quick"]));
            let (among, none_of) = (true, false);
            let crowded = vec![Uuid::from_u128(2)];
            for passed_over in [Vec::new(), full.clone(), [full, others].concat()] {
                let mail: [&(dyn ToSql + Sync); 3] = [&held_for, &token, &passed_over];
                let notices: [&(dyn ToSql + Sync); 13] = [
                    &held_for,
                    &token,
                    &NOTICE_CHANNEL,
                    &passed_over,
                    &left,
                    &none,
                    &quick,
                    &WRAPPED_KEY_MAX_BYTES,
                    &none_of,
                    &crowded,
                    &crowded,
                    &crowded,
                    &crowded,
                ];
                let mut named: [&(dyn ToSql + Sync); 13] = [
                    &held_for,
                    &token,
                    &NOTICE_CHANNEL,
                    &passed_over,
                    &left,
                    &realms,
                    &clients,
                    &WRAPPED_KEY_MAX_BYTES,
                    &among,
                    &crowded,
                    &crowded,
                    &crowded,
                    &crowded,
                ];
                let mut not_named = named;
                not_named[8] = &none_of;
                // Each share by the index of its own rows alone.
                for (statement, index) in [
                    (CLAIM_CODE, "outbox_codes_due"),
                    (CLAIM_SECURITY_NOTICE, "outbox_security_notices_due"),
                ] {
                    let told = explain(&database, &statement, &mail).await.join("\n");
                    let case = format!("{known}, {} passed over: {told}", passed_over.len());
                    assert!(told.contains(index), "{case}");
                    assert!(told.contains("(next_attempt_at <= now())"), "{case}");
                    for unread in ["outbox_messages_expiry", "Sort", "Seq Scan"] {
                        assert!(!told.contains(unread), "{case}");
                    }
                }
                // The notices by their own index, whose rows the mail has none of,
                // in the order they are claimed.
                named[8] = &among;
                for values in [&notices[..], &named[..], &not_named[..]] {
                    let told = explain(&database, &CLAIM_NOTICE, values).await.join("\n");
                    let case = format!("{known}, {} passed over: {told}", passed_over.len());
                    assert!(told.contains("outbox_notices_due"), "{case}");
                    assert!(told.contains("(next_attempt_at <= now())"), "{case}");
                    for unread in ["outbox_messages_expiry", "Sort", "Seq Scan"] {
                        assert!(!told.contains(unread), "{case}");
                    }
                }
                // The one due longest, whatever its client, by the index of
                // the rows due of its channel, which the mail shares.
                let told = explain(&database, &CLAIM_NOTICE_BY_AGE, &notices).await;
                let told = told.join("\n");
                let case = format!("{known}, {} passed over: {told}", passed_over.len());
                let bound = format!(
                    "Index Cond: ((channel = '{NOTICE_CHANNEL}'::text) AND (next_attempt_at <= now()))"
                );
                assert!(told.contains(&bound), "{case}");
                for unread in ["outbox_notices_due", "Sort", "Seq Scan"] {
                    assert!(!told.contains(unread), "{case}");
                }
            }

            // By the expiry, of this channel or of all: never by a sort of all
            // the rows of one channel.
            for (statement, values, bound) in [
                (
                    REMOVE_EXPIRED,
                    &[&most as &(dyn ToSql + Sync), &MAIL_CHANNEL][..],
                    "expires_at <= now()",
                ),
                (
                    REMOVE_UNCLAIMABLE,
                    &[&most as &(dyn ToSql + Sync), &NOTICE_CHANNEL, &left][..],
                    "expires_at < (now() + ",
                ),
            ] {
                let plan = explain(&database, &statement, values).await;
                let told = plan.join("\n");
                let bounded = plan
                    .iter()
                    .any(|line| line.contains("Index Cond: ") && line.contains(bound));
                assert!(bounded, "{known}: {told}");
                assert!(!told.contains("Sort"), "{known}: {told}");
            }

            let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
            let mail: [&(dyn ToSql + Sync); 5] = [&tenant, &realm, &id, &token, &wait];
            let notices: [&(dyn ToSql + Sync); 6] = [&tenant, &realm, &id, &token, &wait, &wait];
            for (statement, values) in [(DELAY_MESSAGE, &mail[..]), (DELAY_NOTICE, &notices[..])] {
                let told = explain(&database, &statement, values).await.join("\n");
                assert_eq!(told.matches("outbox_messages_pkey").count(), 2, "{told}");
                assert!(!told.contains("outbox_messages_expiry"), "{known}: {told}");
            }
        }
    }

    /// Mails of one purpose, due one after the other since `since`.
    fn write_mails(messages: u32, purpose: MailPurpose, since: &str) -> String {
        format!(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, purpose,
                                          sealed_content, next_attempt_at, expires_at)
                 SELECT '{}', '{}', gen_random_uuid(), 'email', '{}',
                        decode(repeat('00', 1500), 'hex'),
                        now() - interval '{since}' + number * interval '1 millisecond',
                        now() + interval '10 minutes'
                 FROM generate_series(1, {messages}) AS number",
            Uuid::from_u128(1),
            Uuid::from_u128(2),
            purpose.name()
        )
    }

    /// How many pages a claim reads of an outbox written by these `steps`.
    async fn count_pages(steps: &[&str], claim: &Statement) -> u32 {
        let database = TestDatabase::create(EMBEDDED).await;
        let superuser = database.plan("postgres").connect_directly().await;
        let superuser = superuser.expect("a connection");
        let prepared = "ALTER TABLE outbox_messages SET (autovacuum_enabled = off);
                        SET session_replication_role = replica";
        for step in std::iter::once(&prepared).chain(steps) {
            superuser.batch_execute(step).await.expect("an outbox");
        }
        let (held_for, token, none) = (180_f64, Uuid::from_u128(3), Vec::<Uuid>::new());
        let options = "(ANALYZE, BUFFERS)";
        let told = explain_with(&database, options, claim, &[&held_for, &token, &none]).await;
        // The first line of pages is the one of the whole statement.
        let pages = told.iter().find(|line| line.contains("Buffers: shared"));
        let pages = pages.expect("the pages read").split_whitespace();
        pages
            .filter_map(|part| part.strip_prefix("hit=").or(part.strip_prefix("read=")))
            .map(|count| count.parse::<u32>().expect("a number"))
            .sum()
    }

    /// However many mails wait of one share, whatever the statistics say and
    /// whatever pages the rows that are gone left.
    #[tokio::test]
    async fn a_claim_of_a_share_reads_few_pages_whatever_waits_of_the_other() {
        let (link, notice) = (MailPurpose::SignInLink, MailPurpose::SecurityNotice);
        let codes = write_mails(1_000, link, "1 hour");
        let (codes, gone) = (codes.as_str(), "DELETE FROM outbox_messages");
        let analyzed = "ANALYZE outbox_messages";
        let rebuilt = "REINDEX INDEX outbox_messages_due";
        let [notices_wait, links_wait] = [(notice, link), (link, notice)].map(|(many, one)| {
            [
                write_mails(3_000, many, "1 hour"),
                write_mails(1, one, "1 minute"),
            ]
        });
        for (state, worlds) in [
            (&[][..], &[&notices_wait, &links_wait][..]),
            (&[analyzed], &[&notices_wait, &links_wait]),
            (&[codes, gone, analyzed], &[&notices_wait, &links_wait]),
            // A claim of a code sorts its own share there.
            (&[codes, analyzed, gone, rebuilt], &[&notices_wait]),
        ] {
            for rows in worlds {
                let steps = [state, &rows.each_ref().map(String::as_str)].concat();
                for (share, claim) in [("codes", CLAIM_CODE), ("notices", CLAIM_SECURITY_NOTICE)] {
                    let pages = count_pages(&steps, &claim).await;
                    assert!(pages < 700, "{share}: {pages} pages after {steps:?}");
                }
            }
        }
    }
}

//! The notices of back-channel logout, on Postgres, over a link of its own:
//! the one of the mail is not waited for. They are rows of the outbox, of
//! their own channel, taken and settled as messages are, under the same
//! role: a claim takes one only while it lives as long as a call needs, and
//! reads with it the latest data key of its realm that fits its bound.

use std::time::Duration;

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use pgcore::probe::describe_driver_error;
use saffui_core::events::Channel;
use saffui_core::events::backchannel::{
    CatchUpClient, CatchUpRoom, ClaimedNotice, DeferringRealm, NoticeChoice, NoticeClaim,
    NoticeClaimed, NoticeRelay,
};
use saffui_core::events::relay::{ClaimedMessage, ExpiredMessage, Settled, Settlement};
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};
use uuid::Uuid;

use crate::relay::{REMOVE_MESSAGE, RETURN_MESSAGE, decode_claimed, settle_row};
use crate::relay_link::{RelayLink, Statement, WRAPPED_KEY_MAX_BYTES, report_failure};

/// What the outbox calls a notice of back-channel logout.
pub(crate) const NOTICE_CHANNEL: &str = Channel::BackchannelLogout.name();

/// As the claim of a message, and only while the row lives `$5` seconds
/// longer: a call that starts within its grace ends before it expires. Of the
/// rows `$rows` names, in the order it is given. With clients named (`$6` and
/// `$7`), only a notice of a client an administrator made, among them when
/// `$9` says so and none of them otherwise. Of the realms of `$10` and the
/// tenants of `$11`, the notices of clients an administrator made wait; of
/// those of `$12` and `$13`, those of clients that registered themselves. The
/// latest data key of its realm comes back with it, bounded as the relay
/// reads any: the relay reads that table already. The expiry is written so
/// that no index serves it.
macro_rules! claim_notice {
    ($rows:literal, $order:literal) => {
        concat!(
            "
    WITH due AS MATERIALIZED (
        SELECT tenant_id, realm_id, message_id FROM public.outbox_messages
        WHERE ",
            $rows,
            " next_attempt_at <= now()
          AND expires_at - make_interval(secs => $5) >= now()
          AND channel = $3
          AND (claimed_until IS NULL OR claimed_until <= now())
          AND COALESCE(realm_id, tenant_id) <> ALL ($4::uuid[])
          AND CASE WHEN self_registered
                   THEN realm_id <> ALL ($12::uuid[]) AND tenant_id <> ALL ($13::uuid[])
                   ELSE realm_id <> ALL ($10::uuid[]) AND tenant_id <> ALL ($11::uuid[]) END
          AND ($6::uuid[] IS NULL
               OR NOT self_registered
                  AND ((realm_id, client_id) IN (SELECT * FROM unnest($6::uuid[], $7::text[])))
                      = $9)
        ORDER BY ",
            $order,
            "
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    ), claimed AS (
        UPDATE public.outbox_messages AS message
        SET attempts = LEAST(message.attempts, 999) + 1,
            claimed_until = now() + make_interval(secs => $1), claim_token = $2
        FROM due
        WHERE message.tenant_id = due.tenant_id AND message.realm_id = due.realm_id
          AND message.message_id = due.message_id
        RETURNING message.tenant_id, message.realm_id, message.message_id,
                  message.sealed_content, message.attempts, message.created_at,
                  message.client_id
    )
    SELECT claimed.tenant_id, claimed.realm_id, claimed.message_id, claimed.sealed_content,
           claimed.attempts, claimed.created_at, claimed.client_id, key.generation, key.wrapped
    FROM claimed
    LEFT JOIN LATERAL (
        SELECT generation, wrapped FROM public.realm_data_keys
        WHERE tenant_id = claimed.tenant_id AND realm_id = claimed.realm_id
          AND octet_length(wrapped) <= $8
        ORDER BY generation DESC
        LIMIT 1
    ) AS key ON true"
        )
    };
}

/// The claim of the notices, those of clients an administrator made first, by
/// an index of the notices alone, in that order.
pub(crate) const CLAIM_NOTICE: Statement = Statement {
    text: claim_notice!(
        "self_registered IS NOT NULL AND",
        "self_registered, next_attempt_at"
    ),
    types: CLAIM_NOTICE_TYPES,
};

/// The claim of the notice due longest, whatever its client, by the index of
/// the rows due of its channel, in that order: every notice names whether its
/// client registered itself, which a rule of the table holds.
pub(crate) const CLAIM_NOTICE_BY_AGE: Statement = Statement {
    text: claim_notice!("", "next_attempt_at"),
    types: CLAIM_NOTICE_TYPES,
};

/// What both claims are given, `$1` to `$13`.
const CLAIM_NOTICE_TYPES: &[Type] = &[
    Type::FLOAT8,
    Type::UUID,
    Type::TEXT,
    Type::UUID_ARRAY,
    Type::FLOAT8,
    Type::UUID_ARRAY,
    Type::TEXT_ARRAY,
    Type::INT4,
    Type::BOOL,
    Type::UUID_ARRAY,
    Type::UUID_ARRAY,
    Type::UUID_ARRAY,
    Type::UUID_ARRAY,
];

/// As the delay of a message, and the row leaves when it would not live `$6`
/// seconds longer than the wait: no claim would take it again.
pub(crate) const DELAY_NOTICE: Statement = Statement {
    text: "
    WITH delayed AS (
        UPDATE public.outbox_messages
        SET next_attempt_at = now() + make_interval(secs => $5),
            claimed_until = NULL, claim_token = NULL
        WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
          AND expires_at - make_interval(secs => $6) >= now()
        RETURNING 1
    ), removed AS (
        DELETE FROM public.outbox_messages
        WHERE tenant_id = $1 AND realm_id = $2 AND message_id = $3 AND claim_token = $4
          AND expires_at - make_interval(secs => $6) < now()
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM delayed), EXISTS (SELECT 1 FROM removed)",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::FLOAT8,
        Type::FLOAT8,
    ],
};

/// Removes the notices no claim holds that do not live `$3` seconds longer:
/// no claim would take them any more, and a claim would read them through.
pub(crate) const REMOVE_UNCLAIMABLE: Statement = Statement {
    text: "
    WITH unclaimable AS MATERIALIZED (
        SELECT tenant_id, realm_id, message_id FROM public.outbox_messages
        WHERE expires_at < now() + make_interval(secs => $3) AND channel = $2
          AND (claimed_until IS NULL OR claimed_until <= now())
        ORDER BY expires_at
        LIMIT $1
        FOR UPDATE SKIP LOCKED
    )
    DELETE FROM public.outbox_messages AS message USING unclaimable
    WHERE message.tenant_id = unclaimable.tenant_id
      AND message.realm_id = unclaimable.realm_id
      AND message.message_id = unclaimable.message_id
    RETURNING message.realm_id, message.message_id",
    types: &[Type::INT8, Type::TEXT, Type::FLOAT8],
};

/// The enabled realms that keep pairs to be signed later, `$1` at most: the
/// relay reads no more of those pairs than their keys. Each realm that keeps
/// some is found by one step down the key of the pairs, from the last one
/// found, whatever it keeps, then read by its own key; a realm that keeps
/// none costs nothing. Each comes with the tokens the catch-up wrote for its
/// tenant still in the outbox that take its room of `$2`: those of clients
/// an administrator made, counted to the first that leaves no room for `$4`
/// more, and those of clients that registered themselves, `$3` at most, each
/// counted once a tenant by the index of those tokens: its predicate is
/// written as the index says it, never as a value bound, which a plan made
/// for any value would not read by that index. Those of tenants with room
/// come first, then the first realm of each tenant, then the second, each
/// rank by name. Of the tenants listed alone, the same rows are read again,
/// by the same predicate, counted by the tenant, the realm and the client
/// they name, and joined to each realm by both its keys: a realm named in
/// that predicate, the plan would read them by the key of the outbox.
/// Measured over a thousand tenants whose room is full, fifteen clients
/// each, with the visibility map of the outbox cleared, as a busy outbox
/// leaves it: some 40 ms in the shared buffers of the database, the counts
/// by client some 4 ms of it, and some 49 ms once those buffers held other
/// pages; with each of their tokens delayed three times under a snapshot
/// held open, every entry of the index read through, some 130 ms.
pub(crate) const LIST_DEFERRING_REALMS: Statement = Statement {
    text: "
    WITH RECURSIVE keeping AS (
        (SELECT tenant_id, realm_id FROM public.backchannel_deferred
         ORDER BY tenant_id, realm_id
         LIMIT 1)
        UNION ALL
        SELECT next.tenant_id, next.realm_id
        FROM keeping
        CROSS JOIN LATERAL (
            SELECT pair.tenant_id, pair.realm_id FROM public.backchannel_deferred AS pair
            WHERE (pair.tenant_id, pair.realm_id) > (keeping.tenant_id, keeping.realm_id)
            ORDER BY pair.tenant_id, pair.realm_id
            LIMIT 1) AS next),
    listed AS MATERIALIZED (
        SELECT realm.name, keeping.tenant_id, keeping.realm_id FROM keeping
        CROSS JOIN LATERAL (
            SELECT name FROM public.realms AS realm
            WHERE realm.tenant_id = keeping.tenant_id AND realm.realm_id = keeping.realm_id
              AND realm.enabled
            LIMIT 1) AS realm),
    unposted AS MATERIALIZED (
        SELECT tenant.tenant_id,
               (SELECT count(*) FROM (
                    SELECT 1 FROM public.outbox_messages AS message
                    WHERE message.tenant_id = tenant.tenant_id AND message.deferred
                      AND NOT message.self_registered
                    LIMIT $2::bigint - $4::bigint + 1) AS held) AS held_admin_made,
               (SELECT count(*) FROM (
                    SELECT 1 FROM public.outbox_messages AS message
                    WHERE message.tenant_id = tenant.tenant_id AND message.deferred
                      AND message.self_registered
                    LIMIT $3) AS held) AS held_self_registered
        FROM (SELECT DISTINCT tenant_id FROM listed) AS tenant),
    chosen AS MATERIALIZED (
        SELECT listed.name, listed.tenant_id, listed.realm_id,
               unposted.held_admin_made + unposted.held_self_registered AS held,
               unposted.held_self_registered,
               row_number() OVER (PARTITION BY listed.tenant_id ORDER BY listed.name) AS rank
        FROM listed
        JOIN unposted ON unposted.tenant_id = listed.tenant_id
        ORDER BY unposted.held_admin_made + unposted.held_self_registered > $2 - $4,
                 row_number() OVER (PARTITION BY listed.tenant_id ORDER BY listed.name),
                 listed.name
        LIMIT $1),
    by_client AS MATERIALIZED (
        SELECT tenant.tenant_id, counted.realm_id, counted.client_id,
               bool_or(counted.self_registered) AS self_registered, count(*) AS held
        FROM (SELECT DISTINCT tenant_id FROM chosen) AS tenant
        CROSS JOIN LATERAL (
            (SELECT message.realm_id, message.client_id, message.self_registered
             FROM public.outbox_messages AS message
             WHERE message.tenant_id = tenant.tenant_id AND message.deferred
               AND NOT message.self_registered
             LIMIT $2::bigint - $4::bigint + 1)
            UNION ALL
            (SELECT message.realm_id, message.client_id, message.self_registered
             FROM public.outbox_messages AS message
             WHERE message.tenant_id = tenant.tenant_id AND message.deferred
               AND message.self_registered
             LIMIT $3)) AS counted
        GROUP BY tenant.tenant_id, counted.realm_id, counted.client_id),
    of_realm AS (
        SELECT by_client.tenant_id, by_client.realm_id,
               array_agg(by_client.client_id ORDER BY by_client.client_id) AS client_ids,
               array_agg(by_client.self_registered ORDER BY by_client.client_id)
                   AS self_registered,
               array_agg(by_client.held ORDER BY by_client.client_id) AS held
        FROM by_client
        GROUP BY by_client.tenant_id, by_client.realm_id)
    SELECT chosen.name, chosen.tenant_id, chosen.held, chosen.held_self_registered,
           COALESCE(of_realm.client_ids, '{}'), COALESCE(of_realm.self_registered, '{}'),
           COALESCE(of_realm.held, '{}')
    FROM chosen
    LEFT JOIN of_realm
      ON of_realm.tenant_id = chosen.tenant_id AND of_realm.realm_id = chosen.realm_id
    ORDER BY chosen.held > $2 - $4, chosen.rank, chosen.name",
    types: &[Type::INT8, Type::INT8, Type::INT8, Type::INT8],
};

pub struct PgNoticeRelay {
    link: RelayLink,
    /// How long a settlement waits for the link, everything included.
    patience: Duration,
}

impl PgNoticeRelay {
    /// The notices of a node, reached by `plan` and waited for `patience`,
    /// as the relay of the mail. No link is opened yet.
    #[must_use]
    pub fn new(plan: ConnectionPlan, patience: Duration) -> Self {
        Self {
            link: RelayLink::new(plan, "saffui-notices", patience),
            patience,
        }
    }

    /// Checks, before a node serves, that the link may relay and do nothing
    /// else.
    ///
    /// # Errors
    ///
    /// Returns the failure of the link, or `Failed` for a role that is not
    /// the one of the relay.
    pub async fn verify_role(&self) -> Result<(), StorageError> {
        self.link.verify_role().await
    }

    async fn settle_held(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
        left: time::Duration,
    ) -> Result<Settled, StorageError> {
        let (tenant, realm, id, token) = (claimed.tenant, claimed.realm, claimed.id, claimed.token);
        match settlement {
            Settlement::Removed => {
                settle_row(&self.link, &REMOVE_MESSAGE, &[&tenant, &realm, &id, &token]).await
            }
            Settlement::Delayed { wait } => {
                let (wait, left) = (wait.as_seconds_f64(), (wait + left).as_seconds_f64());
                let values: [&(dyn ToSql + Sync); 6] = [&tenant, &realm, &id, &token, &wait, &left];
                let settled = self.link.read_rows(&DELAY_NOTICE, &values).await?;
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
}

/// Reads a notice a claim took, with its client and the data key of its
/// realm. Every column is read as what it may hold, not as what it should.
fn decode_notice(row: &Row, token: Uuid) -> Result<ClaimedNotice, tokio_postgres::Error> {
    let generation: Option<i32> = row.try_get(7)?;
    let wrapped: Option<Vec<u8>> = row.try_get(8)?;
    let data_key = generation.zip(wrapped).and_then(|(generation, wrapped)| {
        let generation = u32::try_from(generation).ok()?;
        Some(WrappedDataKey {
            generation,
            wrapped,
        })
    });
    Ok(ClaimedNotice {
        message: decode_claimed(row, token)?,
        client_id: row.try_get(6)?,
        data_key,
    })
}

/// Reads a realm a round lists. A count is no more than its bound: one that
/// does not fit is a failure of the statement, never a room.
fn decode_deferring_realm(row: &Row) -> Result<DeferringRealm, StorageError> {
    let read_count = |at: usize| -> Result<u32, StorageError> {
        let held: i64 = row.try_get(at).map_err(|error| report_failure(&error))?;
        u32::try_from(held).map_err(|_| StorageError::Failed)
    };
    let client_ids: Vec<String> = row.try_get(4).map_err(|error| report_failure(&error))?;
    let kinds: Vec<bool> = row.try_get(5).map_err(|error| report_failure(&error))?;
    let held: Vec<i64> = row.try_get(6).map_err(|error| report_failure(&error))?;
    if kinds.len() != client_ids.len() || held.len() != client_ids.len() {
        return Err(StorageError::Failed);
    }
    let clients = client_ids.into_iter().zip(kinds).zip(held);
    let clients = clients
        .map(|((client_id, self_registered), held)| {
            Ok(CatchUpClient {
                client_id,
                self_registered,
                unposted: u32::try_from(held).map_err(|_| StorageError::Failed)?,
            })
        })
        .collect::<Result<_, StorageError>>()?;
    Ok(DeferringRealm {
        name: row.try_get(0).map_err(|error| report_failure(&error))?,
        tenant: row.try_get(1).map_err(|error| report_failure(&error))?,
        unposted: read_count(2)?,
        unposted_self_registered: read_count(3)?,
        clients,
    })
}

#[async_trait]
impl NoticeRelay for PgNoticeRelay {
    async fn claim_notice(&self, asked: &NoticeClaim<'_>) -> Result<NoticeClaimed, StorageError> {
        let claim = asked.claim;
        let held_for = claim.held_for.as_seconds_f64();
        let left = asked.left.as_seconds_f64();
        let (statement, named, among) = match asked.choice {
            NoticeChoice::AdminsFirst => (&CLAIM_NOTICE, None, false),
            NoticeChoice::ByAge => (&CLAIM_NOTICE_BY_AGE, None, false),
            NoticeChoice::AmongThese(named) => (&CLAIM_NOTICE, Some(named), true),
            NoticeChoice::NoneOfThese(named) => (&CLAIM_NOTICE, Some(named), false),
        };
        let (realms, clients): (Option<Vec<Uuid>>, Option<Vec<&str>>) = named
            .map(|named| {
                let realms = named.iter().map(|client| client.realm).collect();
                let clients = named.iter().map(|client| client.client_id.as_str());
                (realms, clients.collect())
            })
            .unzip();
        let crowded = asked.crowded;
        let values: [&(dyn ToSql + Sync); 13] = [
            &held_for,
            &claim.token,
            &NOTICE_CHANNEL,
            &claim.passed_over,
            &left,
            &realms,
            &clients,
            &WRAPPED_KEY_MAX_BYTES,
            &among,
            &crowded.realms,
            &crowded.tenants,
            &crowded.self_registered_realms,
            &crowded.self_registered_tenants,
        ];
        let claimed = self.link.read_rows(statement, &values).await?;
        let Some(row) = claimed.first() else {
            return Ok(NoticeClaimed::Nothing);
        };
        Ok(match decode_notice(row, claim.token) {
            Ok(claimed) => NoticeClaimed::Notice(claimed),
            Err(error) => {
                let id: Option<Uuid> = row.try_get(2).ok();
                tracing::error!(
                    message_id = id.map(tracing::field::display),
                    cause = %describe_driver_error(&error),
                    "a notice of the outbox cannot be read"
                );
                NoticeClaimed::Undecodable
            }
        })
    }

    /// The link is waited for no longer than its patience, everything
    /// included: the margin of a claim counts on it.
    async fn settle_notice(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
        left: time::Duration,
    ) -> Result<Settled, StorageError> {
        let settling = self.settle_held(claimed, settlement, left);
        tokio::time::timeout(self.patience, settling)
            .await
            .unwrap_or_else(|_| {
                tracing::error!("a notice was not settled within the patience of its link");
                Err(StorageError::Unavailable(StorageUnavailable::TimedOut))
            })
    }

    async fn remove_expired_notices(
        &self,
        most: u32,
        left: time::Duration,
    ) -> Result<Vec<ExpiredMessage>, StorageError> {
        let (most, left) = (i64::from(most), left.as_seconds_f64());
        let removed = self
            .link
            .read_rows(&REMOVE_UNCLAIMABLE, &[&most, &NOTICE_CHANNEL, &left])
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
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        self.link.read_data_key(tenant, realm, generation).await
    }

    async fn list_deferring_realms(
        &self,
        most: u32,
        room: CatchUpRoom,
    ) -> Result<Vec<DeferringRealm>, StorageError> {
        let (most, tokens) = (i64::from(most), i64::from(room.tokens));
        let (self_registered, set) = (i64::from(room.self_registered), i64::from(room.set));
        let values: [&(dyn ToSql + Sync); 4] = [&most, &tokens, &self_registered, &set];
        let listed = self.link.read_rows(&LIST_DEFERRING_REALMS, &values).await?;
        listed.iter().map(decode_deferring_realm).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::LIST_DEFERRING_REALMS;

    fn read(statement: &str) -> String {
        statement.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The tokens of the catch-up are counted once a tenant, never once a
    /// realm, and by the predicate of their index as it is written; those of
    /// the tenants listed alone again, by the same predicate and the same
    /// bounds, grouped by the tenant, the realm and the client they name, and
    /// given to a realm by both its keys.
    #[test]
    fn the_list_counts_each_tenant_once_by_the_index_of_the_catch_up() {
        let list = read(LIST_DEFERRING_REALMS.text);
        for counted in ["unposted AS MATERIALIZED", "by_client AS MATERIALIZED"] {
            assert!(list.contains(counted), "{list}");
        }
        assert!(
            list.contains("FROM (SELECT DISTINCT tenant_id FROM listed)"),
            "{list}"
        );
        assert!(
            list.contains("FROM (SELECT DISTINCT tenant_id FROM chosen)"),
            "{list}"
        );
        let counted = "WHERE message.tenant_id = tenant.tenant_id AND message.deferred";
        assert_eq!(list.matches(counted).count(), 4, "{list}");
        assert_eq!(list.matches("LIMIT $2::bigint - $4::bigint + 1").count(), 2);
        for keyed in [
            "GROUP BY tenant.tenant_id, counted.realm_id, counted.client_id",
            "GROUP BY by_client.tenant_id, by_client.realm_id",
            "ON of_realm.tenant_id = chosen.tenant_id AND of_realm.realm_id = chosen.realm_id",
        ] {
            assert!(list.contains(keyed), "{list}");
        }
        assert!(!list.contains("deferred ="), "{list}");
        assert!(!list.contains("message.realm_id ="), "{list}");
    }
}

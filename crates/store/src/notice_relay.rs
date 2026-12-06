//! The notices of back-channel logout, on Postgres, over a link of its own:
//! the one of the mail is not waited for. They are rows of the outbox, of
//! their own channel, taken and settled as messages are, under the same
//! role: a claim takes one only while it lives as long as a call needs, and
//! reads with it the data key that opens it.

use std::time::Duration;

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use pgcore::probe::describe_driver_error;
use saffui_core::events::Channel;
use saffui_core::events::backchannel::{
    ClaimedNotice, NoticeChoice, NoticeClaim, NoticeClaimed, NoticeRelay,
};
use saffui_core::events::relay::{ClaimedMessage, ExpiredMessage, Settled, Settlement};
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::relay::{REMOVE_MESSAGE, RETURN_MESSAGE, decode_claimed, settle_row};
use crate::relay_link::{RelayLink, WRAPPED_KEY_MAX_BYTES, report_failure};

/// What the outbox calls a notice of back-channel logout.
pub(crate) const NOTICE_CHANNEL: &str = Channel::BackchannelLogout.name();

/// As the claim of a message, and only while the row lives `$5` seconds
/// longer: a call that starts within its grace ends before it expires. Of the
/// rows `$rows` names, in the order it is given. With clients named (`$6` and
/// `$7`), only a notice of a client an administrator made, among them when
/// `$9` says so and none of them otherwise. Of the realms of `$10`, those of
/// clients that registered themselves wait. The latest data key of its realm
/// comes back with it, bounded as the relay reads any: the relay reads that
/// table already. The expiry is written so that no index serves it.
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
          AND NOT (self_registered AND realm_id = ANY ($10::uuid[]))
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
pub(crate) const CLAIM_NOTICE: &str = claim_notice!(
    "self_registered IS NOT NULL AND",
    "self_registered, next_attempt_at"
);

/// The claim of the notice due longest, whatever its client, by the index of
/// the rows due of its channel, in that order: every notice names whether its
/// client registered itself, which a rule of the table holds.
pub(crate) const CLAIM_NOTICE_BY_AGE: &str = claim_notice!("", "next_attempt_at");

/// As the delay of a message, and the row leaves when it would not live `$6`
/// seconds longer than the wait: no claim would take it again.
pub(crate) const DELAY_NOTICE: &str = "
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
    SELECT EXISTS (SELECT 1 FROM delayed), EXISTS (SELECT 1 FROM removed)";

/// Removes the notices no claim holds that do not live `$3` seconds longer:
/// no claim would take them any more, and a claim would read them through.
pub(crate) const REMOVE_UNCLAIMABLE: &str = "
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
    RETURNING message.realm_id, message.message_id";

/// The enabled realms that keep pairs to be signed later, `$1` at most, by
/// their name: the relay reads no more of those pairs than their keys. Each
/// realm that keeps some is found by one step down the key of the pairs, from
/// the last one found, whatever it keeps, then read by its own key; a realm
/// that keeps none costs nothing.
pub(crate) const LIST_DEFERRING_REALMS: &str = "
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
            LIMIT 1) AS next)
    SELECT realm.name FROM keeping
    CROSS JOIN LATERAL (
        SELECT name FROM public.realms AS realm
        WHERE realm.tenant_id = keeping.tenant_id AND realm.realm_id = keeping.realm_id
          AND realm.enabled
        LIMIT 1) AS realm
    ORDER BY realm.name
    LIMIT $1";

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
                settle_row(&self.link, REMOVE_MESSAGE, &[&tenant, &realm, &id, &token]).await
            }
            Settlement::Delayed { wait } => {
                let (wait, left) = (wait.as_seconds_f64(), (wait + left).as_seconds_f64());
                let values: [&(dyn ToSql + Sync); 6] = [&tenant, &realm, &id, &token, &wait, &left];
                let settled = self.link.read_rows(DELAY_NOTICE, &values).await?;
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
                settle_row(&self.link, RETURN_MESSAGE, &[&tenant, &realm, &id, &token]).await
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

#[async_trait]
impl NoticeRelay for PgNoticeRelay {
    async fn claim_notice(&self, asked: &NoticeClaim<'_>) -> Result<NoticeClaimed, StorageError> {
        let claim = asked.claim;
        let held_for = claim.held_for.as_seconds_f64();
        let left = asked.left.as_seconds_f64();
        let (statement, named, among) = match asked.choice {
            NoticeChoice::AdminsFirst => (CLAIM_NOTICE, None, false),
            NoticeChoice::ByAge => (CLAIM_NOTICE_BY_AGE, None, false),
            NoticeChoice::AmongThese(named) => (CLAIM_NOTICE, Some(named), true),
            NoticeChoice::NoneOfThese(named) => (CLAIM_NOTICE, Some(named), false),
        };
        let (realms, clients): (Option<Vec<Uuid>>, Option<Vec<&str>>) = named
            .map(|named| {
                let realms = named.iter().map(|client| client.realm).collect();
                let clients = named.iter().map(|client| client.client_id.as_str());
                (realms, clients.collect())
            })
            .unzip();
        let values: [&(dyn ToSql + Sync); 10] = [
            &held_for,
            &claim.token,
            &NOTICE_CHANNEL,
            &claim.passed_over,
            &left,
            &realms,
            &clients,
            &WRAPPED_KEY_MAX_BYTES,
            &among,
            &asked.crowded,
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
            .read_rows(REMOVE_UNCLAIMABLE, &[&most, &NOTICE_CHANNEL, &left])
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

    async fn list_deferring_realms(&self, most: u32) -> Result<Vec<String>, StorageError> {
        let most = i64::from(most);
        let listed = self.link.read_rows(LIST_DEFERRING_REALMS, &[&most]).await?;
        listed
            .iter()
            .map(|row| row.try_get(0))
            .collect::<Result<_, tokio_postgres::Error>>()
            .map_err(|error| report_failure(&error))
    }
}

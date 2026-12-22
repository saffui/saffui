//! The webhooks of a realm, as the role that serves keeps them: what is
//! sealed of one is written, and no statement here reads it back.

use std::ops::RangeInclusive;

use async_trait::async_trait;
use saffui_core::events::store::WebhookStore;
use saffui_core::events::webhooks::{
    DeliveryProgress, DeliveryState, Enabled, ListedWebhook, MOST_WEBHOOKS, NewWebhook, StopReason,
    Webhook,
};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::list_query::ListQuery;
use crate::schema::webhooks;
use crate::work::PgUnitOfWork;

/// Constant SQL: the lowest place this statement sees free. Of two that aim
/// at one, the second waits for the first, and writes nothing if it is kept.
/// The instant is the one of the database, told back.
const INSERT_WEBHOOK: &str = "
    INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target, kinds,
        created_by)
    SELECT $1, $2, $3, free.place, $4, $5, $6, $7
    FROM generate_series(1, $8::bigint) AS free (place)
    WHERE NOT EXISTS (
        SELECT FROM webhooks AS taken
        WHERE taken.tenant_id = $1 AND taken.realm_id = $2 AND taken.place = free.place
    )
    ORDER BY free.place
    LIMIT 1
    ON CONFLICT ON CONSTRAINT webhooks_place_taken DO NOTHING
    RETURNING created_at";

/// Constant SQL: the head this statement sees is the one its own unit of work
/// wrote last, and holds. The sending starts after it, and so does a replay;
/// the rank is told back.
const START_DELIVERY: &str = "
    INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank)
    SELECT $1, $2, $3, head.seq, head.seq
    FROM audit_chain_heads AS head
    WHERE head.tenant_id = $1 AND head.realm_id = $2
    RETURNING cursor";

/// Constant SQL: what failed, waits or was stopped is asked once, and the
/// relay applies it. Of two that ask at once, the second waits for the first,
/// then finds it asked.
const REQUEST_RESUME: &str = "
    UPDATE webhook_deliveries AS delivery
    SET resume_asked = true
    FROM webhooks AS webhook
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
      AND (delivery.failures > 0 OR delivery.disabled_because IS NOT NULL
           OR delivery.due_at > now())
      AND NOT delivery.resume_asked
    RETURNING webhook.host";

/// Constant SQL: from where the sending started to the head, in one read.
const READ_REPLAY_SPAN: &str = "
    SELECT delivery.start_rank, head.seq
    FROM webhook_deliveries AS delivery, audit_chain_heads AS head
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND head.tenant_id = $1 AND head.realm_id = $2";

/// Constant SQL: a rank before its start breaks the rule of the table. Of two
/// that wait, the one that goes back further stays: `least` passes over none.
/// The cursor, the claim and what the attempts left are the relay's: a claim
/// takes the replay; the resume, the claim under way or the next one.
const REQUEST_REPLAY: &str = "
    UPDATE webhook_deliveries AS delivery
    SET replay_after = least(delivery.replay_after, $4), resume_asked = true
    FROM webhooks AS webhook
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
    RETURNING webhook.host";

/// Constant SQL: asked after the other, so that one closed meanwhile is not
/// there for either.
const FIND_WEBHOOK: &str = "
    SELECT FROM webhooks WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3";

/// Constant SQL: a realm holds twenty at most, by the rules of the table, and
/// each has its delivery, by a rule as well. Whether one is due is judged by
/// the instant of the snapshot. The head is read once, by its key: a realm
/// without one is at 0, and none of its webhooks is left out.
const LIST_WEBHOOKS: &str = "
    SELECT webhook.webhook_id, webhook.host, webhook.kinds, webhook.created_by,
        webhook.created_at, delivery.failures, delivery.due_at, delivery.due_at > now(),
        delivery.last_status, delivery.disabled_because, delivery.start_rank, delivery.cursor,
        coalesce((SELECT head.seq FROM audit_chain_heads AS head
                  WHERE head.tenant_id = $1 AND head.realm_id = $2), 0),
        delivery.stepped_at, delivery.replay_after, delivery.replay_until, delivery.resume_asked
    FROM webhooks AS webhook
    JOIN webhook_deliveries AS delivery
        ON delivery.tenant_id = $1 AND delivery.realm_id = $2
        AND delivery.webhook_id = webhook.webhook_id
    WHERE webhook.tenant_id = $1 AND webhook.realm_id = $2
    ORDER BY webhook.created_at, webhook.webhook_id";

/// Constant SQL: of two that remove one webhook, the second waits for the
/// first, then finds none.
const DELETE_WEBHOOK: &str = "
    DELETE FROM webhooks
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3
    RETURNING host";

/// A row the product did not write may hold what does not decode: it fails
/// the list of its realm, and nothing else.
fn read_webhook(row: &Row) -> Result<ListedWebhook, StorageError> {
    let unreadable = |_| StorageError::Failed;
    let failures: i16 = row.try_get(5).map_err(unreadable)?;
    let due_at: OffsetDateTime = row.try_get(6).map_err(unreadable)?;
    let waits: bool = row.try_get(7).map_err(unreadable)?;
    let status: Option<i16> = row.try_get(8).map_err(unreadable)?;
    let stopped: Option<&str> = row.try_get(9).map_err(unreadable)?;
    let known = |name| StopReason::parse(name).ok_or(StorageError::Failed);
    let stopped = stopped.map(known).transpose()?;
    let reached_rank: i64 = row.try_get(11).map_err(unreadable)?;
    let replay_until: Option<i64> = row.try_get(15).map_err(unreadable)?;
    let webhook = Webhook {
        id: row.try_get(0).map_err(unreadable)?,
        host: row.try_get(1).map_err(unreadable)?,
        kinds: row.try_get(2).map_err(unreadable)?,
        created_by: row.try_get(3).map_err(unreadable)?,
        created_at: row.try_get(4).map_err(unreadable)?,
        delivery: DeliveryState {
            stopped,
            failures: u8::try_from(failures).map_err(|_| StorageError::Failed)?,
            last_status: status.and_then(|status| u16::try_from(status).ok()),
            next_attempt_at: (waits && stopped.is_none()).then_some(due_at),
        },
        progress: None,
    };
    let progress = DeliveryProgress {
        start_rank: row.try_get(10).map_err(unreadable)?,
        reached_rank,
        head_rank: row.try_get(12).map_err(unreadable)?,
        stepped_at: row.try_get(13).map_err(unreadable)?,
        replay_after: row.try_get(14).map_err(unreadable)?,
        replaying_until: DeliveryProgress::find_replaying_until(reached_rank, replay_until),
        resume_asked: row.try_get(16).map_err(unreadable)?,
    };
    Ok(ListedWebhook { webhook, progress })
}

#[async_trait]
impl WebhookStore for PgUnitOfWork {
    async fn insert_webhook(
        &mut self,
        webhook: &NewWebhook<'_>,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let places = i64::try_from(MOST_WEBHOOKS).map_err(|_| StorageError::Failed)?;
        let written = self
            .read_raw(
                INSERT_WEBHOOK,
                &[
                    &tenant,
                    &realm,
                    &webhook.id,
                    &webhook.host,
                    &webhook.sealed_target,
                    &webhook.kinds,
                    &webhook.created_by,
                    &places,
                ],
            )
            .await?;
        written
            .first()
            .map(|row| row.try_get(0).map_err(|_| StorageError::Failed))
            .transpose()
    }

    async fn start_webhook_delivery(&mut self, webhook: Uuid) -> Result<i64, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let written = self
            .read_raw(START_DELIVERY, &[&tenant, &realm, &webhook])
            .await?;
        match written.as_slice() {
            [row] => row.try_get(0).map_err(|_| StorageError::Failed),
            _ => Err(StorageError::Failed),
        }
    }

    async fn enable_webhook(&mut self, webhook: Uuid) -> Result<Option<Enabled>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let asked = self
            .read_raw(REQUEST_RESUME, &[&tenant, &realm, &webhook])
            .await?;
        if let Some(row) = asked.first() {
            let host = row.try_get(0).map_err(|_| StorageError::Failed)?;
            return Ok(Some(Enabled::Asked(host)));
        }
        let there = self
            .read_raw(FIND_WEBHOOK, &[&tenant, &realm, &webhook])
            .await?;
        Ok((!there.is_empty()).then_some(Enabled::Unchanged))
    }

    async fn read_replay_span(
        &mut self,
        webhook: Uuid,
    ) -> Result<Option<RangeInclusive<i64>>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = |row: &Row| -> Result<RangeInclusive<i64>, tokio_postgres::Error> {
            Ok(row.try_get(0)?..=row.try_get(1)?)
        };
        self.read_raw(READ_REPLAY_SPAN, &[&tenant, &realm, &webhook])
            .await?
            .first()
            .map(|row| read(row).map_err(|_| StorageError::Failed))
            .transpose()
    }

    async fn request_replay(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<Option<String>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.read_raw(REQUEST_REPLAY, &[&tenant, &realm, &webhook, &after])
            .await?
            .first()
            .map(|row| row.try_get(0).map_err(|_| StorageError::Failed))
            .transpose()
    }

    async fn list_webhooks(&mut self) -> Result<Vec<ListedWebhook>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.read_raw(LIST_WEBHOOKS, &[&tenant, &realm])
            .await?
            .iter()
            .map(read_webhook)
            .collect()
    }

    async fn count_webhooks(&mut self) -> Result<u64, StorageError> {
        self.read_total(&ListQuery::count(webhooks::TABLE)).await
    }

    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        Ok(self
            .read_raw(DELETE_WEBHOOK, &[&tenant, &realm, &webhook])
            .await?
            .first()
            .map(|row| row.get(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DELETE_WEBHOOK, FIND_WEBHOOK, INSERT_WEBHOOK, LIST_WEBHOOKS, READ_REPLAY_SPAN,
        REQUEST_REPLAY, REQUEST_RESUME, START_DELIVERY,
    };

    fn read(statement: &str) -> String {
        statement.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Whole: the security of rows would hide a scope left out.
    #[test]
    fn a_webhook_is_written_started_listed_resumed_replayed_and_removed_inside_the_scope() {
        assert_eq!(
            read(INSERT_WEBHOOK),
            "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target, \
             kinds, created_by) \
             SELECT $1, $2, $3, free.place, $4, $5, $6, $7 \
             FROM generate_series(1, $8::bigint) AS free (place) \
             WHERE NOT EXISTS ( SELECT FROM webhooks AS taken \
             WHERE taken.tenant_id = $1 AND taken.realm_id = $2 AND taken.place = free.place ) \
             ORDER BY free.place LIMIT 1 \
             ON CONFLICT ON CONSTRAINT webhooks_place_taken DO NOTHING \
             RETURNING created_at"
        );
        assert_eq!(
            read(LIST_WEBHOOKS),
            "SELECT webhook.webhook_id, webhook.host, webhook.kinds, webhook.created_by, \
             webhook.created_at, delivery.failures, delivery.due_at, delivery.due_at > now(), \
             delivery.last_status, delivery.disabled_because, delivery.start_rank, \
             delivery.cursor, coalesce((SELECT head.seq FROM audit_chain_heads AS head \
             WHERE head.tenant_id = $1 AND head.realm_id = $2), 0), delivery.stepped_at, \
             delivery.replay_after, delivery.replay_until, delivery.resume_asked \
             FROM webhooks AS webhook \
             JOIN webhook_deliveries AS delivery \
             ON delivery.tenant_id = $1 AND delivery.realm_id = $2 \
             AND delivery.webhook_id = webhook.webhook_id \
             WHERE webhook.tenant_id = $1 AND webhook.realm_id = $2 \
             ORDER BY webhook.created_at, webhook.webhook_id"
        );
        assert_eq!(
            read(START_DELIVERY),
            "INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank) \
             SELECT $1, $2, $3, head.seq, head.seq FROM audit_chain_heads AS head \
             WHERE head.tenant_id = $1 AND head.realm_id = $2 RETURNING cursor"
        );
        assert_eq!(
            read(REQUEST_RESUME),
            "UPDATE webhook_deliveries AS delivery \
             SET resume_asked = true FROM webhooks AS webhook \
             WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3 \
             AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3 \
             AND (delivery.failures > 0 OR delivery.disabled_because IS NOT NULL \
             OR delivery.due_at > now()) \
             AND NOT delivery.resume_asked \
             RETURNING webhook.host"
        );
        assert_eq!(
            read(READ_REPLAY_SPAN),
            "SELECT delivery.start_rank, head.seq \
             FROM webhook_deliveries AS delivery, audit_chain_heads AS head \
             WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3 \
             AND head.tenant_id = $1 AND head.realm_id = $2"
        );
        assert_eq!(
            read(REQUEST_REPLAY),
            "UPDATE webhook_deliveries AS delivery \
             SET replay_after = least(delivery.replay_after, $4), resume_asked = true \
             FROM webhooks AS webhook \
             WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3 \
             AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3 \
             RETURNING webhook.host"
        );
        assert_eq!(
            read(FIND_WEBHOOK),
            "SELECT FROM webhooks WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3"
        );
        assert_eq!(
            read(DELETE_WEBHOOK),
            "DELETE FROM webhooks \
             WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 RETURNING host"
        );
    }
}

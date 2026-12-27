//! The webhooks of a realm, as the role that serves keeps them: what is
//! sealed of one is written, and no statement here reads it back.

use async_trait::async_trait;
use saffui_core::events::store::WebhookStore;
use saffui_core::events::webhooks::{
    DeliveryProgress, DeliveryState, Enabled, ListedWebhook, MOST_WEBHOOKS, NewWebhook, PassFound,
    PassState, ReplaySpan, RequestFound, StopReason, Webhook,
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
        audience, created_by)
    SELECT $1, $2, $3, free.place, $4, $5, $6, $7, $8
    FROM generate_series(1, $9::bigint) AS free (place)
    WHERE NOT EXISTS (
        SELECT FROM webhooks AS taken
        WHERE taken.tenant_id = $1 AND taken.realm_id = $2 AND taken.place = free.place
    )
    ORDER BY free.place
    LIMIT 1
    ON CONFLICT ON CONSTRAINT webhooks_place_taken DO NOTHING
    RETURNING created_at";

/// Constant SQL: the head this statement sees is the one its own unit of work
/// wrote last, and holds. The sending starts after it, and so does a replay,
/// or with it for a webhook that has an audience: which one it is, is read here
/// from its row. The rank it starts at and the head are told back.
const START_DELIVERY: &str = "
    WITH start AS (
        SELECT head.seq AS head,
            head.seq - CASE WHEN webhook.audience IS NULL THEN 0 ELSE 1 END AS rank
        FROM audit_chain_heads AS head, webhooks AS webhook
        WHERE head.tenant_id = $1 AND head.realm_id = $2
          AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
    )
    INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank)
    SELECT $1, $2, $3, start.rank, start.rank FROM start
    RETURNING cursor, (SELECT start.head FROM start)";

/// Constant SQL: its host, whether it failed, waits or was stopped, whether a
/// request waits for it and whether it has an audience, in one read.
pub(crate) const READ_ENABLE: &str = "
    SELECT webhook.host,
        delivery.failures > 0 OR delivery.disabled_because IS NOT NULL OR delivery.due_at > now(),
        EXISTS (SELECT FROM public.webhook_requests AS waiting
                WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3
                  AND waiting.kind IN ('resume', 'replay')),
        webhook.audience IS NOT NULL
    FROM public.webhook_deliveries AS delivery, public.webhooks AS webhook
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3";

/// Constant SQL: written at the head, which this unit of work holds, unless
/// a request waits; what decides the answer is read with it, on the same
/// snapshot. Of two that ask at once, the second waits for the head the
/// first holds, then finds the request of the first.
pub(crate) const REQUEST_RESUME: &str = "
    WITH ins AS (
        INSERT INTO public.webhook_requests (tenant_id, realm_id, webhook_id, seq, kind)
        SELECT $1, $2, $3, head.seq, 'resume' FROM public.audit_chain_heads AS head
        WHERE head.tenant_id = $1 AND head.realm_id = $2
          AND EXISTS (SELECT FROM public.webhook_deliveries AS delivery
                      WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
                        AND delivery.webhook_id = $3)
          AND NOT EXISTS (SELECT FROM public.webhook_requests AS waiting
                          WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2
                            AND waiting.webhook_id = $3 AND waiting.kind IN ('resume', 'replay'))
        ON CONFLICT (tenant_id, realm_id, webhook_id) WHERE kind = 'resume' DO NOTHING
        RETURNING seq
    )
    SELECT (SELECT ins.seq FROM ins) AS written,
        EXISTS (SELECT FROM public.webhook_deliveries AS delivery
                WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
                  AND delivery.webhook_id = $3) AS present";

/// Constant SQL: from where the sending started to the head, with the host
/// and whether it has an audience, in one read; and whether every place in
/// wait is taken by replays that do not cover this one, read without a lock.
pub(crate) const READ_REPLAY_SPAN: &str = "
    SELECT delivery.start_rank, head.seq, webhook.host, webhook.audience IS NOT NULL,
        (SELECT pg_catalog.count(*) FROM (
             SELECT FROM public.webhook_requests AS waiting
             WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3
               AND waiting.kind = 'replay'
             LIMIT 64) AS kept) >= 64
        AND NOT EXISTS (SELECT FROM public.webhook_requests AS covering
                        WHERE covering.tenant_id = $1 AND covering.realm_id = $2
                          AND covering.webhook_id = $3
                          AND covering.kind = 'replay' AND covering.rank <= $4) AS full
    FROM public.webhook_deliveries AS delivery, public.audit_chain_heads AS head,
        public.webhooks AS webhook
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND head.tenant_id = $1 AND head.realm_id = $2
      AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3";

/// Constant SQL: written at the head, which this unit of work holds, unless
/// a replay that waits after a rank no higher covers it, or every place in
/// wait is taken; what decides the answer is read with it, on the same
/// snapshot. A rank before its start breaks the rule of the table.
pub(crate) const REQUEST_REPLAY: &str = "
    WITH ins AS (
        INSERT INTO public.webhook_requests (tenant_id, realm_id, webhook_id, seq, kind, rank)
        SELECT $1, $2, $3, head.seq, 'replay', $4 FROM public.audit_chain_heads AS head
        WHERE head.tenant_id = $1 AND head.realm_id = $2
          AND EXISTS (SELECT FROM public.webhook_deliveries AS delivery
                      WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
                        AND delivery.webhook_id = $3)
          AND NOT EXISTS (SELECT FROM public.webhook_requests AS waiting
                          WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2
                            AND waiting.webhook_id = $3
                            AND waiting.kind = 'replay' AND waiting.rank <= $4)
          AND (SELECT pg_catalog.count(*) FROM (
                  SELECT FROM public.webhook_requests AS waiting
                  WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2
                    AND waiting.webhook_id = $3 AND waiting.kind = 'replay'
                  LIMIT 64) AS kept) < 64
        RETURNING seq
    )
    SELECT (SELECT ins.seq FROM ins) AS written,
        EXISTS (SELECT FROM public.webhook_deliveries AS delivery
                WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
                  AND delivery.webhook_id = $3) AS present,
        EXISTS (SELECT FROM public.webhook_requests AS waiting
                WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2
                  AND waiting.webhook_id = $3
                  AND waiting.kind = 'replay' AND waiting.rank <= $4) AS covered,
        (SELECT pg_catalog.count(*) FROM (
            SELECT FROM public.webhook_requests AS waiting
            WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2
              AND waiting.webhook_id = $3 AND waiting.kind = 'replay'
            LIMIT 64) AS kept) >= 64 AS capped";

/// Constant SQL: its host, whether it fails at the rank and may pass it, the
/// place of the signal that fails, for a signal stream, the pass that waits
/// and whether it has an audience, in one read.
pub(crate) const READ_PASS: &str = "
    SELECT webhook.host,
        coalesce(delivery.failing_rank = $4, false) AND delivery.cursor < $4
            AND delivery.disabled_because IS DISTINCT FROM 'gone',
        CASE WHEN webhook.audience IS NOT NULL THEN delivery.signals_taken END,
        (SELECT waiting.rank FROM public.webhook_requests AS waiting
         WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3
           AND waiting.kind = 'pass'),
        webhook.audience IS NOT NULL
    FROM public.webhook_deliveries AS delivery, public.webhooks AS webhook
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3";

/// Constant SQL: written at the head, which this unit of work holds, when the
/// webhook fails at the rank still and no pass waits. The index alone would let
/// in one asked while a claim removes the pass before it, and the trigger,
/// which runs before the index, would answer with a failure.
pub(crate) const REQUEST_PASS: &str = "
    WITH ins AS (
        INSERT INTO public.webhook_requests (tenant_id, realm_id, webhook_id, seq, kind, rank)
        SELECT $1, $2, $3, head.seq, 'pass', $4 FROM public.audit_chain_heads AS head
        WHERE head.tenant_id = $1 AND head.realm_id = $2
          AND EXISTS (SELECT FROM public.webhook_deliveries AS delivery
                      WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
                        AND delivery.webhook_id = $3
                        AND delivery.failing_rank = $4 AND delivery.cursor < $4
                        AND delivery.disabled_because IS DISTINCT FROM 'gone')
          AND NOT EXISTS (SELECT FROM public.webhook_requests AS waiting
                          WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2
                            AND waiting.webhook_id = $3 AND waiting.kind = 'pass')
        ON CONFLICT (tenant_id, realm_id, webhook_id) WHERE kind = 'pass' DO NOTHING
        RETURNING seq
    )
    SELECT (SELECT ins.seq FROM ins) AS written,
        EXISTS (SELECT FROM public.webhook_deliveries AS delivery
                WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
                  AND delivery.webhook_id = $3) AS present,
        (SELECT waiting.rank FROM public.webhook_requests AS waiting
         WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3
           AND waiting.kind = 'pass') AS waiting";

/// Constant SQL: a realm holds twenty at most, by the rules of the table, and
/// each has its delivery, by a rule as well. Whether one is due is judged by
/// the instant of the snapshot. The head is read once, by its key: a realm
/// without one is at 0, and none of its webhooks is left out. The requests
/// that wait for each are read by its key, one row at a time: the lowest
/// replay, whether any replay or resume waits, and whether a pass does.
pub(crate) const LIST_WEBHOOKS: &str = "
    SELECT webhook.webhook_id, webhook.host, webhook.kinds, webhook.created_by,
        webhook.created_at, delivery.failures, delivery.due_at, delivery.due_at > now(),
        delivery.last_status, delivery.disabled_because, delivery.start_rank, delivery.cursor,
        coalesce((SELECT head.seq FROM audit_chain_heads AS head
                  WHERE head.tenant_id = $1 AND head.realm_id = $2), 0),
        delivery.stepped_at, LEAST(delivery.replay_after, lowest.lowest), delivery.replay_until,
        coalesce(asked.waiting, false), delivery.failing_rank,
        coalesce((SELECT true FROM public.webhook_requests AS pass
                  WHERE pass.tenant_id = $1 AND pass.realm_id = $2
                    AND pass.webhook_id = webhook.webhook_id AND pass.kind = 'pass'), false),
        webhook.audience
    FROM webhooks AS webhook
    JOIN webhook_deliveries AS delivery
        ON delivery.tenant_id = $1 AND delivery.realm_id = $2
        AND delivery.webhook_id = webhook.webhook_id
    LEFT JOIN LATERAL (
        SELECT replay.rank AS lowest FROM public.webhook_requests AS replay
        WHERE replay.tenant_id = $1 AND replay.realm_id = $2
          AND replay.webhook_id = webhook.webhook_id AND replay.kind = 'replay'
        ORDER BY replay.rank, replay.seq LIMIT 1
    ) AS lowest ON true
    LEFT JOIN LATERAL (
        SELECT true AS waiting FROM public.webhook_requests AS request
        WHERE request.tenant_id = $1 AND request.realm_id = $2
          AND request.webhook_id = webhook.webhook_id AND request.kind IN ('resume', 'replay')
        ORDER BY request.seq LIMIT 1
    ) AS asked ON true
    WHERE webhook.tenant_id = $1 AND webhook.realm_id = $2
    ORDER BY webhook.created_at, webhook.webhook_id";

/// Constant SQL: read without a lock.
const READ_WEBHOOK_HOST: &str = "
    SELECT host FROM public.webhooks
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3";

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
        audience: row.try_get(19).map_err(unreadable)?,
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
        failing_rank: row.try_get(17).map_err(unreadable)?,
        pass_asked: row.try_get(18).map_err(unreadable)?,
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
                    &webhook.audience,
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

    async fn start_webhook_delivery(
        &mut self,
        webhook: Uuid,
    ) -> Result<DeliveryProgress, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = |row: &Row| -> Result<(i64, i64), tokio_postgres::Error> {
            Ok((row.try_get(0)?, row.try_get(1)?))
        };
        let written = self
            .read_raw(START_DELIVERY, &[&tenant, &realm, &webhook])
            .await?;
        match written.as_slice() {
            [row] => {
                let (rank, head) = read(row).map_err(|_| StorageError::Failed)?;
                Ok(DeliveryProgress::start_at(rank, head))
            }
            _ => Err(StorageError::Failed),
        }
    }

    async fn read_enable(&mut self, webhook: Uuid) -> Result<Option<Enabled>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = |row: &Row| -> Result<(String, bool, bool, bool), tokio_postgres::Error> {
            Ok((
                row.try_get(0)?,
                row.try_get(1)?,
                row.try_get(2)?,
                row.try_get(3)?,
            ))
        };
        let found = self
            .read_raw(READ_ENABLE, &[&tenant, &realm, &webhook])
            .await?;
        let Some(row) = found.first() else {
            return Ok(None);
        };
        Ok(Some(match read(row).map_err(|_| StorageError::Failed)? {
            (host, true, false, signal_stream) => Enabled::Asked {
                host,
                signal_stream,
            },
            (_, false, _, signal_stream) | (_, true, true, signal_stream) => {
                Enabled::Unchanged { signal_stream }
            }
        }))
    }

    async fn request_resume(&mut self, webhook: Uuid) -> Result<RequestFound, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let found = self
            .read_raw(REQUEST_RESUME, &[&tenant, &realm, &webhook])
            .await?;
        let read = |row: &Row| -> Result<RequestFound, tokio_postgres::Error> {
            Ok(RequestFound {
                written: row.try_get(0)?,
                present: row.try_get(1)?,
                covered: false,
                capped: false,
            })
        };
        let row = found.first().ok_or(StorageError::Failed)?;
        read(row).map_err(|_| StorageError::Failed)
    }

    async fn read_replay_span(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<Option<ReplaySpan>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = |row: &Row| -> Result<ReplaySpan, tokio_postgres::Error> {
            Ok(ReplaySpan {
                ranks: row.try_get(0)?..=row.try_get(1)?,
                host: row.try_get(2)?,
                signal_stream: row.try_get(3)?,
                full: row.try_get(4)?,
            })
        };
        self.read_raw(READ_REPLAY_SPAN, &[&tenant, &realm, &webhook, &after])
            .await?
            .first()
            .map(|row| read(row).map_err(|_| StorageError::Failed))
            .transpose()
    }

    async fn request_replay(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<RequestFound, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let found = self
            .read_raw(REQUEST_REPLAY, &[&tenant, &realm, &webhook, &after])
            .await?;
        let read = |row: &Row| -> Result<RequestFound, tokio_postgres::Error> {
            Ok(RequestFound {
                written: row.try_get(0)?,
                present: row.try_get(1)?,
                covered: row.try_get(2)?,
                capped: row.try_get(3)?,
            })
        };
        let row = found.first().ok_or(StorageError::Failed)?;
        read(row).map_err(|_| StorageError::Failed)
    }

    async fn read_pass(
        &mut self,
        webhook: Uuid,
        rank: i64,
    ) -> Result<Option<PassState>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = |row: &Row| -> Result<PassState, tokio_postgres::Error> {
            let signal: Option<i32> = row.try_get(2)?;
            Ok(PassState {
                host: row.try_get(0)?,
                admitted: row.try_get(1)?,
                signal: signal.and_then(|signal| u32::try_from(signal).ok()),
                waiting: row.try_get(3)?,
                signal_stream: row.try_get(4)?,
            })
        };
        self.read_raw(READ_PASS, &[&tenant, &realm, &webhook, &rank])
            .await?
            .first()
            .map(|row| read(row).map_err(|_| StorageError::Failed))
            .transpose()
    }

    async fn request_pass(&mut self, webhook: Uuid, rank: i64) -> Result<PassFound, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let found = self
            .read_raw(REQUEST_PASS, &[&tenant, &realm, &webhook, &rank])
            .await?;
        let read = |row: &Row| -> Result<PassFound, tokio_postgres::Error> {
            Ok(PassFound {
                written: row.try_get(0)?,
                present: row.try_get(1)?,
                waiting: row.try_get(2)?,
            })
        };
        let row = found.first().ok_or(StorageError::Failed)?;
        read(row).map_err(|_| StorageError::Failed)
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

    async fn read_webhook_host(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        Ok(self
            .read_raw(READ_WEBHOOK_HOST, &[&tenant, &realm, &webhook])
            .await?
            .first()
            .map(|row| row.get(0)))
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
        DELETE_WEBHOOK, INSERT_WEBHOOK, LIST_WEBHOOKS, READ_ENABLE, READ_PASS, READ_REPLAY_SPAN,
        READ_WEBHOOK_HOST, REQUEST_PASS, REQUEST_REPLAY, REQUEST_RESUME, START_DELIVERY,
    };

    fn read(statement: &str) -> String {
        statement.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Whole: the security of rows would hide a scope left out.
    #[test]
    #[expect(clippy::too_many_lines, reason = "each statement, as it is sent")]
    fn a_webhook_is_written_started_listed_resumed_replayed_passed_and_removed_inside_the_scope() {
        assert_eq!(
            read(INSERT_WEBHOOK),
            "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target, \
             kinds, audience, created_by) \
             SELECT $1, $2, $3, free.place, $4, $5, $6, $7, $8 \
             FROM generate_series(1, $9::bigint) AS free (place) \
             WHERE NOT EXISTS ( SELECT FROM webhooks AS taken \
             WHERE taken.tenant_id = $1 AND taken.realm_id = $2 AND taken.place = free.place ) \
             ORDER BY free.place LIMIT 1 \
             ON CONFLICT ON CONSTRAINT webhooks_place_taken DO NOTHING \
             RETURNING created_at"
        );
        assert_eq!(
            read(LIST_WEBHOOKS),
            "SELECT webhook.webhook_id, webhook.host, webhook.kinds, webhook.created_by, \
             webhook.created_at, delivery.failures, delivery.due_at, delivery.due_at > \
             now(), delivery.last_status, delivery.disabled_because, delivery.start_rank, \
             delivery.cursor, coalesce((SELECT head.seq FROM audit_chain_heads AS head \
             WHERE head.tenant_id = $1 AND head.realm_id = $2), 0), delivery.stepped_at, \
             LEAST(delivery.replay_after, lowest.lowest), delivery.replay_until, \
             coalesce(asked.waiting, false), delivery.failing_rank, coalesce((SELECT true \
             FROM public.webhook_requests AS pass WHERE pass.tenant_id = $1 AND \
             pass.realm_id = $2 AND pass.webhook_id = webhook.webhook_id AND pass.kind = \
             'pass'), false), webhook.audience FROM webhooks AS webhook JOIN \
             webhook_deliveries AS delivery ON delivery.tenant_id = $1 AND \
             delivery.realm_id = $2 AND delivery.webhook_id = webhook.webhook_id LEFT JOIN \
             LATERAL ( SELECT replay.rank AS lowest FROM public.webhook_requests AS replay \
             WHERE replay.tenant_id = $1 AND replay.realm_id = $2 AND replay.webhook_id = \
             webhook.webhook_id AND replay.kind = 'replay' ORDER BY replay.rank, replay.seq \
             LIMIT 1 ) AS lowest ON true LEFT JOIN LATERAL ( SELECT true AS waiting FROM \
             public.webhook_requests AS request WHERE request.tenant_id = $1 AND \
             request.realm_id = $2 AND request.webhook_id = webhook.webhook_id AND \
             request.kind IN ('resume', 'replay') ORDER BY request.seq LIMIT 1 ) AS asked \
             ON true WHERE webhook.tenant_id = $1 AND webhook.realm_id = $2 ORDER BY \
             webhook.created_at, webhook.webhook_id"
        );
        assert_eq!(
            read(START_DELIVERY),
            "WITH start AS ( SELECT head.seq AS head, \
             head.seq - CASE WHEN webhook.audience IS NULL THEN 0 ELSE 1 END AS rank \
             FROM audit_chain_heads AS head, webhooks AS webhook \
             WHERE head.tenant_id = $1 AND head.realm_id = $2 AND webhook.tenant_id = $1 \
             AND webhook.realm_id = $2 AND webhook.webhook_id = $3 ) \
             INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor, start_rank) \
             SELECT $1, $2, $3, start.rank, start.rank FROM start \
             RETURNING cursor, (SELECT start.head FROM start)"
        );
        assert_eq!(
            read(REQUEST_RESUME),
            "WITH ins AS ( INSERT INTO public.webhook_requests (tenant_id, realm_id, \
             webhook_id, seq, kind) SELECT $1, $2, $3, head.seq, 'resume' FROM \
             public.audit_chain_heads AS head WHERE head.tenant_id = $1 AND head.realm_id = \
             $2 AND EXISTS (SELECT FROM public.webhook_deliveries AS delivery WHERE \
             delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = \
             $3) AND NOT EXISTS (SELECT FROM public.webhook_requests AS waiting WHERE \
             waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3 \
             AND waiting.kind IN ('resume', 'replay')) ON CONFLICT (tenant_id, realm_id, \
             webhook_id) WHERE kind = 'resume' DO NOTHING RETURNING seq ) SELECT (SELECT \
             ins.seq FROM ins) AS written, EXISTS (SELECT FROM public.webhook_deliveries AS \
             delivery WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND \
             delivery.webhook_id = $3) AS present"
        );
        assert_eq!(
            read(READ_REPLAY_SPAN),
            "SELECT delivery.start_rank, head.seq, webhook.host, webhook.audience IS NOT NULL, \
             (SELECT pg_catalog.count(*) FROM ( SELECT FROM public.webhook_requests AS waiting \
             WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3 \
             AND waiting.kind = 'replay' LIMIT 64) AS kept) >= 64 AND NOT EXISTS (SELECT FROM \
             public.webhook_requests AS covering WHERE covering.tenant_id = $1 AND \
             covering.realm_id = $2 AND covering.webhook_id = $3 AND covering.kind = 'replay' AND \
             covering.rank <= $4) AS full FROM public.webhook_deliveries AS delivery, \
             public.audit_chain_heads AS head, public.webhooks AS webhook WHERE delivery.tenant_id \
             = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3 AND head.tenant_id = $1 \
             AND head.realm_id = $2 AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND \
             webhook.webhook_id = $3"
        );
        assert_eq!(
            read(REQUEST_REPLAY),
            "WITH ins AS ( INSERT INTO public.webhook_requests (tenant_id, realm_id, \
             webhook_id, seq, kind, rank) SELECT $1, $2, $3, head.seq, 'replay', $4 FROM \
             public.audit_chain_heads AS head WHERE head.tenant_id = $1 AND head.realm_id = \
             $2 AND EXISTS (SELECT FROM public.webhook_deliveries AS delivery WHERE \
             delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = \
             $3) AND NOT EXISTS (SELECT FROM public.webhook_requests AS waiting WHERE \
             waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3 \
             AND waiting.kind = 'replay' AND waiting.rank <= $4) AND (SELECT \
             pg_catalog.count(*) FROM ( SELECT FROM public.webhook_requests AS waiting \
             WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id \
             = $3 AND waiting.kind = 'replay' LIMIT 64) AS kept) < 64 RETURNING seq ) \
             SELECT (SELECT ins.seq FROM ins) AS written, EXISTS (SELECT FROM \
             public.webhook_deliveries AS delivery WHERE delivery.tenant_id = $1 AND \
             delivery.realm_id = $2 AND delivery.webhook_id = $3) AS present, EXISTS \
             (SELECT FROM public.webhook_requests AS waiting WHERE waiting.tenant_id = $1 \
             AND waiting.realm_id = $2 AND waiting.webhook_id = $3 AND waiting.kind = \
             'replay' AND waiting.rank <= $4) AS covered, (SELECT pg_catalog.count(*) FROM \
             ( SELECT FROM public.webhook_requests AS waiting WHERE waiting.tenant_id = $1 \
             AND waiting.realm_id = $2 AND waiting.webhook_id = $3 AND waiting.kind = \
             'replay' LIMIT 64) AS kept) >= 64 AS capped"
        );
        assert_eq!(
            read(READ_ENABLE),
            "SELECT webhook.host, delivery.failures > 0 OR delivery.disabled_because IS NOT NULL \
             OR delivery.due_at > now(), EXISTS (SELECT FROM public.webhook_requests AS waiting \
             WHERE waiting.tenant_id = $1 AND waiting.realm_id = $2 AND waiting.webhook_id = $3 \
             AND waiting.kind IN ('resume', 'replay')), webhook.audience IS NOT NULL FROM \
             public.webhook_deliveries AS delivery, public.webhooks AS webhook WHERE \
             delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3 AND \
             webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3"
        );
        assert_eq!(
            read(READ_PASS),
            "SELECT webhook.host, coalesce(delivery.failing_rank = $4, false) AND delivery.cursor \
             < $4 AND delivery.disabled_because IS DISTINCT FROM 'gone', CASE WHEN \
             webhook.audience IS NOT NULL THEN delivery.signals_taken END, (SELECT waiting.rank \
             FROM public.webhook_requests AS waiting WHERE waiting.tenant_id = $1 AND \
             waiting.realm_id = $2 AND waiting.webhook_id = $3 AND waiting.kind = 'pass'), \
             webhook.audience IS NOT NULL FROM public.webhook_deliveries AS delivery, \
             public.webhooks AS webhook WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 \
             AND delivery.webhook_id = $3 AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND \
             webhook.webhook_id = $3"
        );
        assert_eq!(
            read(REQUEST_PASS),
            "WITH ins AS ( INSERT INTO public.webhook_requests (tenant_id, realm_id, \
             webhook_id, seq, kind, rank) SELECT $1, $2, $3, head.seq, 'pass', $4 FROM \
             public.audit_chain_heads AS head WHERE head.tenant_id = $1 AND head.realm_id = $2 \
             AND EXISTS (SELECT FROM public.webhook_deliveries AS delivery WHERE \
             delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3 \
             AND delivery.failing_rank = $4 AND delivery.cursor < $4 AND \
             delivery.disabled_because IS DISTINCT FROM 'gone') AND NOT EXISTS (SELECT FROM \
             public.webhook_requests AS waiting WHERE waiting.tenant_id = $1 AND \
             waiting.realm_id = $2 AND waiting.webhook_id = $3 AND waiting.kind = 'pass') ON \
             CONFLICT (tenant_id, realm_id, webhook_id) WHERE kind = 'pass' DO NOTHING \
             RETURNING seq ) SELECT (SELECT ins.seq FROM ins) AS written, EXISTS (SELECT FROM \
             public.webhook_deliveries AS delivery WHERE delivery.tenant_id = $1 AND \
             delivery.realm_id = $2 AND delivery.webhook_id = $3) AS present, (SELECT \
             waiting.rank FROM public.webhook_requests AS waiting WHERE waiting.tenant_id = $1 \
             AND waiting.realm_id = $2 AND waiting.webhook_id = $3 AND waiting.kind = 'pass') \
             AS waiting"
        );
        assert_eq!(
            read(READ_WEBHOOK_HOST),
            "SELECT host FROM public.webhooks \
             WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3"
        );
        assert_eq!(
            read(DELETE_WEBHOOK),
            "DELETE FROM webhooks \
             WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 RETURNING host"
        );
    }
}

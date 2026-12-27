//! The sending to webhooks, on Postgres, over a link of its own: the one of
//! the outbox is not waited for. Its SQL is constant, and whatever it reads of
//! a realm it reads by the tenant and the realm of the claim: row security
//! does not bind the role, and these are all that keep two realms apart.

use std::time::Duration;

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use saffui_core::events::webhooks::StopReason;
use saffui_core::events::webhooks::deliver::{
    ChainEvent, Claimed, ClaimedWebhook, Examined, Heads, RealmHead, RealmKey, Sent, Settled,
    Settlement, WINDOW_RANKS, WebhookClaim, WebhookRelay,
};
use saffui_core::events::webhooks::turns::{DueWebhook, WebhookKey};
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::StorageError;
use saffui_core::tenancy::RealmName;
use time::OffsetDateTime;
use tokio_postgres::Row;
use tokio_postgres::types::{ToSql, Type};
use uuid::Uuid;

use crate::relay_link::{RelayLink, Statement, report_failure};

/// The realms that have webhooks, after one of them, `$3` at most: each found
/// by one step down the key of the deliveries, from the one before, and
/// neither table read whole. Its head and whether it is enabled are asked
/// for by its key. A realm without a head, or disabled, is told all the same:
/// where the next look starts is the last one gone over.
pub(crate) const FIND_HEADS: Statement = Statement {
    text: "
    WITH RECURSIVE found AS (
        (SELECT delivery.tenant_id, delivery.realm_id FROM public.webhook_deliveries AS delivery
         WHERE (delivery.tenant_id, delivery.realm_id) > ($1, $2)
         ORDER BY delivery.tenant_id, delivery.realm_id LIMIT 1)
        UNION ALL
        SELECT next.tenant_id, next.realm_id FROM found CROSS JOIN LATERAL (
            SELECT delivery.tenant_id, delivery.realm_id
            FROM public.webhook_deliveries AS delivery
            WHERE (delivery.tenant_id, delivery.realm_id) > (found.tenant_id, found.realm_id)
            ORDER BY delivery.tenant_id, delivery.realm_id LIMIT 1
        ) AS next
    ), seen AS (SELECT tenant_id, realm_id FROM found LIMIT $3)
    SELECT seen.tenant_id, seen.realm_id,
        (SELECT head.seq FROM public.audit_chain_heads AS head
         WHERE head.tenant_id = seen.tenant_id AND head.realm_id = seen.realm_id),
        coalesce((SELECT realm.enabled FROM public.realms AS realm
                  WHERE realm.tenant_id = seen.tenant_id AND realm.realm_id = seen.realm_id), false)
    FROM seen",
    types: &[Type::UUID, Type::UUID, Type::INT8],
};

/// Looks at the deliveries of a realm, twenty at most, by the prefix of their
/// key, in one statement. Those held by nobody, not stopped and behind the
/// head share `$3` ranks, a rank each at least: the window of each is read
/// apart, up to the first event it asks for, and a look reads `$3` ranks at
/// most wherever the cursors are. Each moves less a look the more there are;
/// one moved and still behind is told, and its claim goes on window after
/// window. Each whose window holds none moves to the end of it, unless it is
/// stopped, even asked to go on, or its lock finds it taken, stopped or moved
/// since it was read, the rows locked in the order of their webhook; a row
/// another transaction holds is passed over, and looked at again by the next
/// look. What a window adds is bounded by the head before it is added. A
/// request that waits for one has it due, and not stopped, whatever its wait:
/// each is read by the key of its webhook, one row at most, and which it is
/// only when there is one. A pass alone starts nothing: `passing` says that it
/// is to be judged, and whether it applies. Each row is told as it is after,
/// with the requests that wait for it; none of a realm that is not enabled. A
/// row moved says when, and keeps the rank that fails while it is short of it.
/// With `$4`, every row without an audience is left out: it takes no share of
/// `$3`, asks for nothing, is locked and moved by nothing, and is told all the
/// same, so that a realm holding none but those is read as it stands.
pub(crate) const EXAMINE: Statement = Statement {
    text: "
    WITH realm AS (
        SELECT head.seq AS head FROM public.audit_chain_heads AS head
        WHERE head.tenant_id = $1 AND head.realm_id = $2
          AND (SELECT realm.enabled FROM public.realms AS realm
               WHERE realm.tenant_id = $1 AND realm.realm_id = $2)
    ), delivery AS MATERIALIZED (
        SELECT delivery.webhook_id, delivery.cursor, delivery.failures, delivery.due_at,
            delivery.due_at <= now() OR coalesce(told.starting, false) AS due,
            delivery.claim_token IS NOT NULL AS claimed,
            coalesce(delivery.claimed_until > now(), false) AS held,
            delivery.disabled_because IS NOT NULL AND NOT coalesce(told.starting, false)
                AS stopped,
            delivery.replay_after, coalesce(told.starting, false) AS waiting,
            CASE WHEN told.pass IS NOT NULL
                      AND delivery.disabled_because IS DISTINCT FROM 'gone'
                THEN coalesce(told.pass = delivery.failing_rank, false)
                     AND delivery.cursor < told.pass
            END AS passing,
            count(*) FILTER (WHERE delivery.claim_token IS NULL
                AND (delivery.disabled_because IS NULL OR coalesce(told.starting, false))
                AND delivery.cursor < realm.head
                AND NOT ($4 AND webhook.audience IS NULL)) OVER ()
                AS behind,
            webhook.kinds, realm.head, $4 AND webhook.audience IS NULL AS left_out
        FROM realm, public.webhook_deliveries AS delivery, public.webhooks AS webhook
        LEFT JOIN LATERAL (
            SELECT true AS waiting FROM public.webhook_requests AS request
            WHERE request.tenant_id = $1 AND request.realm_id = $2
              AND request.webhook_id = webhook.webhook_id
            ORDER BY request.seq LIMIT 1
        ) AS requested ON true
        LEFT JOIN LATERAL (
            SELECT EXISTS (SELECT FROM public.webhook_requests AS resume
                           WHERE resume.tenant_id = $1 AND resume.realm_id = $2
                             AND resume.webhook_id = webhook.webhook_id
                             AND resume.kind = 'resume')
                OR coalesce((SELECT true FROM public.webhook_requests AS replay
                             WHERE replay.tenant_id = $1 AND replay.realm_id = $2
                               AND replay.webhook_id = webhook.webhook_id
                               AND replay.kind = 'replay'
                             ORDER BY replay.rank, replay.seq LIMIT 1), false) AS starting,
                (SELECT pass.rank FROM public.webhook_requests AS pass
                 WHERE pass.tenant_id = $1 AND pass.realm_id = $2
                   AND pass.webhook_id = webhook.webhook_id AND pass.kind = 'pass') AS pass
            WHERE requested.waiting
            LIMIT 1
        ) AS told ON true
        WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2
          AND webhook.tenant_id = $1 AND webhook.realm_id = $2
          AND webhook.webhook_id = delivery.webhook_id
    ), windowed AS (
        SELECT delivery.*, CASE WHEN delivery.cursor < delivery.head
            THEN delivery.cursor + least(
                greatest($3 / greatest(delivery.behind, 1), 1), delivery.head - delivery.cursor)
            ELSE delivery.head
        END AS window_end
        FROM delivery
    ), judged AS (
        SELECT windowed.*,
            CASE WHEN NOT windowed.stopped AND NOT windowed.claimed AND NOT windowed.left_out
                      AND windowed.cursor < windowed.head
                THEN EXISTS (
                    SELECT FROM public.audit_events AS event
                    WHERE event.tenant_id = $1 AND event.realm_id = $2
                      AND event.seq > windowed.cursor AND event.seq <= windowed.window_end
                      AND event.kind = ANY (windowed.kinds))
                ELSE false
            END AS asks
        FROM windowed
    ), locked AS MATERIALIZED (
        SELECT free.webhook_id FROM public.webhook_deliveries AS free, judged
        WHERE free.tenant_id = $1 AND free.realm_id = $2 AND free.webhook_id = judged.webhook_id
          AND NOT judged.asks AND NOT judged.left_out AND judged.cursor < judged.window_end
          AND free.claim_token IS NULL AND free.disabled_because IS NULL
          AND free.cursor = judged.cursor
        ORDER BY free.webhook_id
        FOR NO KEY UPDATE OF free SKIP LOCKED
    ), moved AS (
        UPDATE public.webhook_deliveries AS row
        SET cursor = judged.window_end, stepped_at = now(),
            failing_rank = CASE WHEN row.failing_rank > judged.window_end
                THEN row.failing_rank END
        FROM locked, judged
        WHERE row.tenant_id = $1 AND row.realm_id = $2 AND row.webhook_id = locked.webhook_id
          AND judged.webhook_id = locked.webhook_id
        RETURNING row.webhook_id, row.cursor
    )
    SELECT judged.webhook_id, coalesce(moved.cursor, judged.cursor), moved.cursor IS NOT NULL,
        judged.head, judged.failures,
        CASE WHEN judged.waiting OR judged.passing IS NOT NULL THEN now() ELSE judged.due_at END,
        judged.due OR judged.passing IS NOT NULL,
        judged.claimed, judged.held, judged.stopped, judged.asks, judged.replay_after,
        judged.waiting, judged.passing, judged.left_out
    FROM judged LEFT JOIN moved ON moved.webhook_id = judged.webhook_id",
    types: &[Type::UUID, Type::UUID, Type::INT8, Type::BOOL],
};

/// Takes a webhook that is due, by its key, or that a request waits for,
/// even stopped. A row another transaction holds, the claim of another node
/// or a change an administrator has not committed, is passed over at once and
/// taken at a later pass: the link, which every realm shares, waits for none.
/// The head is the one this statement sees: every rank up to it committed.
/// The requests of the webhook are read by its key, the resume, the pass and
/// the 64 lowest replays, and each is judged against the event at its rank. A
/// claim removes every request it sees, and applies only those that are tied
/// to their event and that it removed itself: one another claim removed first
/// is not applied twice. One it does not take removes only those it read
/// that are not tied, and a pass alone stays while a 410 stops its webhook. A
/// request applied forgets the failures, the stop and the wait. A replay moves
/// the cursor back to the lowest rank asked, never forward, says when, and is
/// bound by the head read here; it waits in the column, alone, while one under
/// way has not reached the head it read. One that moves nothing back is
/// forgotten at once, the bound left as it was. A pass moves the cursor to the
/// rank that fails, and says when: neither past what a replay sends again, nor
/// past an event it asks for that is before the rank, which a relay that does
/// not keep it up can leave. That is read only for a pass just removed, `$7`
/// ranks at most. Of a signal stream, one that has an audience, a pass lets go
/// of one signal: the one its event names, as long as it is the one at hand.
/// Its cursor goes just before the rank and its place one further, and only a
/// replay from no later than the cursor brings that place back to 0. The rank
/// that fails goes with a place left so: the signal refused is no more the one
/// at hand, which nobody refused and no pass may let go of.
/// The one row it returns tells how many requests were removed to no effect.
pub(crate) const CLAIM: Statement = Statement {
    text: "
    WITH head AS (
        SELECT chain.seq FROM public.audit_chain_heads AS chain
        WHERE chain.tenant_id = $1 AND chain.realm_id = $2
    ), realm AS (
        SELECT realm.enabled, realm.name FROM public.realms AS realm
        WHERE realm.tenant_id = $1 AND realm.realm_id = $2
    ), free AS (
        SELECT delivery.* FROM public.webhook_deliveries AS delivery
        WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
        FOR NO KEY UPDATE SKIP LOCKED
    ), read AS MATERIALIZED (
        (SELECT resume.seq, resume.kind, resume.rank FROM public.webhook_requests AS resume
         WHERE resume.tenant_id = $1 AND resume.realm_id = $2 AND resume.webhook_id = $3
           AND resume.kind = 'resume'
         LIMIT 1)
        UNION ALL
        (SELECT replay.seq, replay.kind, replay.rank FROM public.webhook_requests AS replay
         WHERE replay.tenant_id = $1 AND replay.realm_id = $2 AND replay.webhook_id = $3
           AND replay.kind = 'replay'
         ORDER BY replay.rank, replay.seq LIMIT $6)
        UNION ALL
        (SELECT pass.seq, pass.kind, pass.rank FROM public.webhook_requests AS pass
         WHERE pass.tenant_id = $1 AND pass.realm_id = $2 AND pass.webhook_id = $3
           AND pass.kind = 'pass'
         LIMIT 1)
    ), judged AS (
        SELECT read.*, CASE WHEN read.seq <= free.start_rank THEN false ELSE coalesce((
            SELECT event.kind = (CASE read.kind WHEN 'resume' THEN 'webhook.enabled'
                                                WHEN 'replay' THEN 'webhook.replayed'
                                                WHEN 'pass' THEN 'webhook.passed' END)
               AND body.payload ->> 'webhook_id' = $3::text
               AND (read.kind = 'resume'
                    OR (read.rank >= free.start_rank
                        AND body.payload -> (CASE read.kind WHEN 'pass' THEN 'rank'
                                                            ELSE 'after' END)
                            = pg_catalog.to_jsonb(read.rank)))
            FROM public.audit_events AS event
            CROSS JOIN LATERAL (
                SELECT CASE WHEN pg_catalog.octet_length(event.envelope) <= 4096
                    THEN pg_catalog.convert_from(event.envelope, 'UTF8')::jsonb -> 'payload'
                END AS payload
            ) AS body
            WHERE event.tenant_id = $1 AND event.realm_id = $2 AND event.seq = read.seq
        ), false) END AS tied
        FROM read CROSS JOIN free
    ), open AS (
        SELECT FROM free, realm, head
        WHERE realm.enabled AND free.start_rank BETWEEN 0 AND head.seq
          AND (free.claimed_until IS NULL OR free.claimed_until <= pg_catalog.now())
    ), done AS (
        DELETE FROM public.webhook_requests AS request
        WHERE request.tenant_id = $1 AND request.realm_id = $2 AND request.webhook_id = $3
          AND EXISTS (SELECT FROM free)
          AND (EXISTS (SELECT FROM open)
                   AND (request.kind <> 'pass'
                        OR (SELECT free.disabled_because FROM free) IS DISTINCT FROM 'gone'
                        OR EXISTS (SELECT FROM judged WHERE judged.tied AND judged.kind <> 'pass'))
               OR request.seq IN (SELECT judged.seq FROM judged WHERE NOT judged.tied))
        RETURNING request.seq
    ), applied AS (
        SELECT judged.* FROM judged JOIN done USING (seq) WHERE judged.tied
    ), asked AS (
        SELECT pg_catalog.bool_or(applied.kind <> 'pass') IS TRUE AS fresh,
               pg_catalog.min(applied.rank) FILTER (WHERE applied.kind = 'replay') AS lowest,
               pg_catalog.min(applied.rank) FILTER (WHERE applied.kind = 'pass') AS pass,
               pg_catalog.min(applied.seq) FILTER (WHERE applied.kind = 'pass') AS pass_seq
        FROM applied
    ), turn AS MATERIALIZED (
        SELECT free.*, head.seq AS head, asked.fresh, asked.lowest, asked.pass, asked.pass_seq,
            least(free.replay_after, asked.lowest) AS after,
            coalesce(least(free.replay_after, asked.lowest) < free.cursor
                     AND free.cursor < free.replay_until, false) AS waits,
            coalesce(least(free.replay_after, asked.lowest) < free.cursor
                     AND (free.replay_until IS NULL OR free.cursor >= free.replay_until), false)
                AS back
        FROM free, head, asked
    ), passed AS MATERIALIZED (
        SELECT turn.pass AS rank FROM turn
        WHERE turn.pass = turn.failing_rank AND turn.disabled_because IS DISTINCT FROM 'gone'
          AND turn.pass > turn.cursor AND turn.pass <= least(turn.head, turn.cursor + $7)
          AND (turn.after IS NULL OR turn.after >= turn.pass OR turn.waits)
          AND CASE WHEN turn.pass IS NOT NULL THEN NOT EXISTS (
                  SELECT FROM public.audit_events AS event
                  WHERE event.tenant_id = $1 AND event.realm_id = $2
                    AND event.seq > turn.cursor AND event.seq < turn.pass
                    AND event.kind = ANY ((
                        SELECT asking.kinds FROM public.webhooks AS asking
                        WHERE asking.tenant_id = $1 AND asking.realm_id = $2
                          AND asking.webhook_id = $3)::text[]))
                  AND EXISTS (
                  SELECT FROM public.webhooks AS stream, public.audit_events AS naming
                  WHERE stream.tenant_id = $1 AND stream.realm_id = $2 AND stream.webhook_id = $3
                    AND naming.tenant_id = $1 AND naming.realm_id = $2
                    AND naming.seq = turn.pass_seq
                    AND (stream.audience IS NULL
                         OR pg_catalog.convert_from(naming.envelope, 'UTF8')::jsonb
                            #> '{payload,signal}' = pg_catalog.to_jsonb(turn.signals_taken)))
              END
    ), claimed AS (
        UPDATE public.webhook_deliveries AS delivery
        SET claimed_until = pg_catalog.now() + pg_catalog.make_interval(secs => $5),
            claim_token = $4,
            cursor = CASE WHEN turn.back THEN turn.after
                          ELSE coalesce((SELECT passed.rank FROM passed)
                              - CASE WHEN webhook.audience IS NULL THEN 0 ELSE 1 END,
                              turn.cursor) END,
            signals_taken = CASE
                WHEN EXISTS (SELECT FROM passed) AND webhook.audience IS NOT NULL
                    THEN turn.signals_taken + 1
                WHEN EXISTS (SELECT FROM passed) OR (turn.after <= turn.cursor AND NOT turn.waits)
                    THEN 0
                ELSE turn.signals_taken END,
            replay_until = CASE WHEN turn.back THEN turn.head ELSE turn.replay_until END,
            stepped_at = CASE WHEN turn.back OR EXISTS (SELECT FROM passed)
                THEN pg_catalog.now() ELSE turn.stepped_at END,
            replay_after = CASE WHEN turn.waits THEN turn.after END,
            failing_rank = CASE WHEN NOT turn.back AND NOT EXISTS (SELECT FROM passed)
                    AND (turn.signals_taken = 0 OR turn.after IS DISTINCT FROM turn.cursor)
                THEN turn.failing_rank END,
            failures = CASE WHEN turn.fresh OR EXISTS (SELECT FROM passed)
                THEN 0 ELSE turn.failures END,
            due_at = least(turn.due_at, pg_catalog.now()), disabled_because = NULL
        FROM turn, realm, public.webhooks AS webhook
        WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
          AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
          AND EXISTS (SELECT FROM open)
          AND (turn.fresh OR EXISTS (SELECT FROM passed)
               OR (turn.disabled_because IS NULL AND turn.due_at <= pg_catalog.now()))
          AND (turn.cursor < turn.head OR turn.replay_after IS NOT NULL
               OR turn.lowest IS NOT NULL OR turn.fresh)
        RETURNING delivery.cursor, turn.head, realm.name, webhook.sealed_target, webhook.kinds,
            webhook.audience, delivery.signals_taken
    )
    SELECT (SELECT pg_catalog.count(*) FROM done)
            - (SELECT pg_catalog.count(*) FROM applied WHERE applied.kind <> 'pass')
            - (SELECT pg_catalog.count(*) FROM passed),
        claimed.*
    FROM (SELECT 1) AS one LEFT JOIN claimed ON true",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::FLOAT8,
        Type::INT8,
        Type::INT8,
    ],
};

/// The replays a claim reads, as many as a webhook holds in wait.
const MOST_REPLAYS_READ: i64 = 64;

/// An envelope longer than any the product writes is told by its length, and
/// never unfolded.
const ENVELOPE_MAX_BYTES: i32 = 1_048_576;

pub(crate) const READ_EVENTS: Statement = Statement {
    text: "
    SELECT seq, CASE WHEN octet_length(envelope) <= $7 THEN envelope END
    FROM public.audit_events
    WHERE tenant_id = $1 AND realm_id = $2 AND seq > $3 AND seq <= $4 AND kind = ANY ($5::text[])
    ORDER BY seq
    LIMIT $6",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::INT8,
        Type::INT8,
        Type::TEXT_ARRAY,
        Type::INT8,
        Type::INT4,
    ],
};

/// Each settles a delivery as long as it is held under the token of the claim,
/// whether or not it ran out: a request asked since waits for the next claim,
/// and a replay that waits in the column is kept for it. A cursor that goes to
/// another rank says when. The rank that fails is told by the attempt that is
/// settled: none once an event is taken or gone past, that of a failure when
/// it has one, and the one of before for a webhook given back untried. What is
/// taken or gone past moves the signals taken with the cursor, in one row.
pub(crate) const TAKE_AND_HOLD: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET cursor = $5, signals_taken = $7,
        stepped_at = CASE WHEN ($5, $7) <> (cursor, signals_taken) THEN now() ELSE stepped_at END,
        failures = 0, last_status = $6, failing_rank = NULL,
        claimed_until = now() + make_interval(secs => $8)
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::INT8,
        Type::INT2,
        Type::INT4,
        Type::FLOAT8,
    ],
};

pub(crate) const TAKE_AND_LET_GO: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET cursor = $5, signals_taken = $7,
        stepped_at = CASE WHEN ($5, $7) <> (cursor, signals_taken) THEN now() ELSE stepped_at END,
        failures = 0, last_status = $6, failing_rank = NULL, due_at = now(),
        claimed_until = NULL, claim_token = NULL
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::INT8,
        Type::INT2,
        Type::INT4,
    ],
};

pub(crate) const SKIP: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET cursor = $5, stepped_at = CASE WHEN $5 <> cursor THEN now() ELSE stepped_at END,
        signals_taken = 0, failing_rank = NULL, due_at = now(), claimed_until = NULL,
        claim_token = NULL
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID, Type::INT8],
};

/// The row tells which failure this is, and so how long it waits. Past the
/// last wait, it is stopped.
pub(crate) const PUT_OFF: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET failures = LEAST(failures, 9) + 1,
        last_status = $5, failing_rank = $8,
        due_at = now() + make_interval(secs => COALESCE(($6::float8[])[failures + 1], 0)),
        disabled_because = CASE WHEN $7 THEN 'gone' WHEN failures >= 9 THEN 'failures' END,
        claimed_until = NULL, claim_token = NULL
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::INT2,
        Type::FLOAT8_ARRAY,
        Type::BOOL,
        Type::INT8,
    ],
};

pub(crate) const RETURN: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET due_at = now(), claimed_until = NULL, claim_token = NULL
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID],
};

pub struct PgWebhookRelay {
    link: RelayLink,
}

impl PgWebhookRelay {
    /// One that reaches the database by `plan`, and waits for it for
    /// `patience`, as the relay does. No link is opened yet.
    #[must_use]
    pub fn new(plan: ConnectionPlan, patience: Duration) -> Self {
        Self {
            link: RelayLink::new(plan, "saffui-webhooks", patience),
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

    /// Settles what was taken: where the cursor goes, and how many signals of
    /// the event after it were taken.
    async fn settle_taken(
        &self,
        held: [&(dyn ToSql + Sync); 4],
        (cursor, signals_taken): (i64, u32),
        status: u16,
        held_for: Option<time::Duration>,
    ) -> Result<Settled, StorageError> {
        let status = store_status(status)?;
        let taken = i32::try_from(signals_taken).map_err(|_| StorageError::Failed)?;
        let values = [&held[..], &[&cursor, &status, &taken]].concat();
        match held_for.map(time::Duration::as_seconds_f64) {
            Some(held_for) => {
                let values = [&values[..], &[&held_for]].concat();
                self.settle_row(&TAKE_AND_HOLD, &values).await
            }
            None => self.settle_row(&TAKE_AND_LET_GO, &values).await,
        }
    }

    /// Runs a statement that settles one delivery, and tells how it stands.
    async fn settle_row(
        &self,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Settled, StorageError> {
        let settled = self.link.read_rows(statement, values).await?;
        let Some(row) = settled.first() else {
            return Ok(Settled::ClaimLost);
        };
        let decode =
            |row: &Row| -> Result<(OffsetDateTime, Option<String>), tokio_postgres::Error> {
                Ok((row.try_get(0)?, row.try_get(1)?))
            };
        let (due_at, stopped) = decode(row).map_err(|error| report_failure(&error))?;
        match stopped {
            None => Ok(Settled::Written { due_at }),
            Some(name) => StopReason::parse(&name)
                .map(Settled::Stopped)
                .ok_or(StorageError::Failed),
        }
    }
}

fn store_status(status: u16) -> Result<i16, StorageError> {
    i16::try_from(status).map_err(|_| StorageError::Failed)
}

/// Reads the heads a look found. Every column is read as what it may hold,
/// not as what it should.
fn decode_heads(rows: &[Row], most: u32) -> Result<Heads, tokio_postgres::Error> {
    let mut seen = Vec::with_capacity(rows.len());
    for row in rows {
        let key = RealmKey {
            tenant: row.try_get(0)?,
            realm: row.try_get(1)?,
        };
        let head: Option<i64> = row.try_get(2)?;
        let enabled: bool = row.try_get(3)?;
        seen.push((key, head.filter(|_| enabled)));
    }
    seen.sort_unstable_by_key(|(key, _)| *key);
    let whole = usize::try_from(most).is_ok_and(|most| seen.len() >= most);
    let next = seen.last().map(|(key, _)| *key).filter(|_| whole);
    let heads = seen.into_iter().filter_map(|(key, head)| {
        let head = head?;
        Some(RealmHead { key, head })
    });
    Ok(Heads {
        heads: heads.collect(),
        next,
        spent: Duration::ZERO,
    })
}

/// Who holds a delivery, as a look found it, or that the look left it out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// Left out, having no audience: nothing is sent to it and nothing of it
    /// is waited for.
    LeftOut,
    Stopped,
    Free,
    Held,
    /// Held by a claim that ran out, its node maybe gone.
    RanOut,
}

/// What waits for the next claim of a delivery.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Nothing,
    /// A replay alone.
    Replay,
    /// A resume or a replay asked, with a pass or without.
    Resume,
    /// A pass that applies, alone.
    Pass,
    /// A pass alone that applies no more, for the claim to remove.
    StalePass,
}

/// A delivery as a look left it.
struct Looked {
    webhook: Uuid,
    cursor: i64,
    moved: bool,
    head: i64,
    failures: i16,
    due_at: OffsetDateTime,
    due: bool,
    hold: Hold,
    asks: bool,
    asked: Asked,
}

fn decode_looked(row: &Row) -> Result<Looked, tokio_postgres::Error> {
    let found: (bool, bool, bool, bool) = (
        row.try_get(14)?,
        row.try_get(9)?,
        row.try_get(7)?,
        row.try_get(8)?,
    );
    let hold = match found {
        (true, ..) => Hold::LeftOut,
        (false, true, _, _) => Hold::Stopped,
        (false, false, false, _) => Hold::Free,
        (false, false, true, true) => Hold::Held,
        (false, false, true, false) => Hold::RanOut,
    };
    let requests: (Option<i64>, bool, Option<bool>) =
        (row.try_get(11)?, row.try_get(12)?, row.try_get(13)?);
    let asked = match requests {
        (_, true, _) => Asked::Resume,
        (_, false, Some(true)) => Asked::Pass,
        (_, false, Some(false)) => Asked::StalePass,
        (Some(_), false, None) => Asked::Replay,
        (None, false, None) => Asked::Nothing,
    };
    Ok(Looked {
        webhook: row.try_get(0)?,
        cursor: row.try_get(1)?,
        moved: row.try_get(2)?,
        head: row.try_get(3)?,
        failures: row.try_get(4)?,
        due_at: row.try_get(5)?,
        due: row.try_get(6)?,
        hold,
        asks: row.try_get(10)?,
        asked,
    })
}

/// What a look at a realm found: those held by nobody that have an event to
/// send, were just moved and are still behind, or have a request waiting, and
/// those whose claim ran out, when they are due; and whether every one that is
/// not stopped is at the head, held by nobody and has no request waiting. One
/// a resume was asked of goes as the claim leaves it: failing no more, and
/// due now. So does one a pass applies to, even stopped, while a pass that
/// applies no more is due now to be removed alone. A row the look left out is
/// neither due nor counted against the realm being clean: a request that
/// waits for it, or a claim of it that ran out, would otherwise put it among
/// those a sender takes, and a sender would call it.
fn judge_realm(realm: RealmKey, rows: &[Looked]) -> Examined {
    let Some(head) = rows.first().map(|row| row.head) else {
        return Examined::default();
    };
    let judges_a_pass = |row: &Looked| matches!(row.asked, Asked::Pass | Asked::StalePass);
    let due = rows.iter().filter(|row| {
        let to_send = match row.hold {
            // One left out is sent to no more than one another node holds.
            Hold::LeftOut | Hold::Held => false,
            Hold::Stopped => judges_a_pass(row),
            // Moved and still behind: its claim goes on, window after window.
            Hold::Free => row.asks || row.moved || row.asked != Asked::Nothing,
            // A claim takes it again, and moves past what is not asked for.
            Hold::RanOut => true,
        };
        to_send && (row.cursor < head || row.asked != Asked::Nothing) && row.due
    });
    let mut due: Vec<DueWebhook> = due
        .map(|row| DueWebhook {
            key: WebhookKey {
                tenant: realm.tenant,
                realm: realm.realm,
                webhook: row.webhook,
            },
            failing: row.failures > 0 && !matches!(row.asked, Asked::Resume | Asked::Pass),
            due_at: row.due_at,
            cursor: row.cursor,
        })
        .collect();
    due.sort_unstable_by_key(|due| due.key);
    let clean = rows.iter().all(|row| {
        let free = row.hold == Hold::Free && row.asked == Asked::Nothing;
        let stopped = row.hold == Hold::Stopped && !judges_a_pass(row);
        row.hold == Hold::LeftOut || stopped || (free && row.cursor == head)
    });
    let moved = rows.iter().filter(|row| row.moved).count();
    Examined {
        head: Some(head),
        clean,
        due,
        moved: u32::try_from(moved).unwrap_or(u32::MAX),
        spent: Duration::ZERO,
    }
}

/// Reads the webhook a claim took, unless it holds what does not decode.
fn decode_claimed(row: &Row, claim: &WebhookClaim) -> Result<ClaimedWebhook, &'static str> {
    let read = |row: &Row| -> Result<_, tokio_postgres::Error> {
        let name: String = row.try_get(3)?;
        let claimed = (row.try_get(1)?, row.try_get(2)?, row.try_get::<_, i32>(7)?);
        let sent = (row.try_get(4)?, row.try_get(5)?, row.try_get(6)?);
        Ok((claimed, name, sent))
    };
    let ((cursor, head, taken), name, (sealed_target, kinds, audience)) =
        read(row).map_err(|_| "a column that does not decode")?;
    Ok(ClaimedWebhook {
        key: claim.key,
        token: claim.token,
        cursor,
        signals_taken: u32::try_from(taken).map_err(|_| "the signals it took")?,
        head,
        realm_name: RealmName::parse(&name).map_err(|_| "the name of its realm")?,
        sealed_target,
        kinds,
        audience,
    })
}

#[async_trait]
impl WebhookRelay for PgWebhookRelay {
    async fn find_heads(&self, after: Option<RealmKey>, most: u32) -> Result<Heads, StorageError> {
        // No realm has an identifier of nothing but zeros.
        let after = after.unwrap_or(RealmKey {
            tenant: Uuid::nil(),
            realm: Uuid::nil(),
        });
        let limit = i64::from(most);
        let (rows, spent) = self
            .link
            .read_rows_timed(&FIND_HEADS, &[&after.tenant, &after.realm, &limit])
            .await?;
        let heads = decode_heads(&rows, most).map_err(|error| report_failure(&error))?;
        Ok(Heads { spent, ..heads })
    }

    async fn examine_realm(&self, realm: RealmKey, wanted: Sent) -> Result<Examined, StorageError> {
        let streams_alone = wanted == Sent::StreamsAlone;
        let (rows, spent) = self
            .link
            .read_rows_timed(
                &EXAMINE,
                &[&realm.tenant, &realm.realm, &WINDOW_RANKS, &streams_alone],
            )
            .await?;
        let looked: Vec<Looked> = rows
            .iter()
            .map(decode_looked)
            .collect::<Result<_, _>>()
            .map_err(|error| report_failure(&error))?;
        Ok(Examined {
            spent,
            ..judge_realm(realm, &looked)
        })
    }

    async fn claim_webhook(&self, claim: &WebhookClaim) -> Result<Claimed, StorageError> {
        let key = claim.key;
        let held_for = claim.held_for.as_seconds_f64();
        let claimed = self
            .link
            .read_rows(
                &CLAIM,
                &[
                    &key.tenant,
                    &key.realm,
                    &key.webhook,
                    &claim.token,
                    &held_for,
                    &MOST_REPLAYS_READ,
                    &WINDOW_RANKS,
                ],
            )
            .await?;
        let row = claimed.first().ok_or(StorageError::Failed)?;
        let removed = |row: &Row| -> Result<(i64, Option<i64>), tokio_postgres::Error> {
            Ok((row.try_get(0)?, row.try_get(1)?))
        };
        match removed(row).map_err(|error| report_failure(&error))? {
            (_, Some(_)) => {}
            (0, None) => return Ok(Claimed::Nothing),
            (_, None) => return Ok(Claimed::Cancelled),
        }
        Ok(match decode_claimed(row, claim) {
            Ok(claimed) => Claimed::Webhook(claimed),
            Err(what) => {
                tracing::error!(
                    realm = %key.realm,
                    webhook = %key.webhook,
                    what,
                    "a webhook cannot be read: it is left held"
                );
                Claimed::Undecodable
            }
        })
    }

    async fn read_events(
        &self,
        claimed: &ClaimedWebhook,
        last: i64,
        most: u32,
    ) -> Result<Vec<ChainEvent>, StorageError> {
        let (key, most) = (claimed.key, i64::from(most));
        let rows = self
            .link
            .read_rows(
                &READ_EVENTS,
                &[
                    &key.tenant,
                    &key.realm,
                    &claimed.cursor,
                    &last,
                    &claimed.kinds,
                    &most,
                    &ENVELOPE_MAX_BYTES,
                ],
            )
            .await?;
        let decode = |row: &Row| -> Result<ChainEvent, tokio_postgres::Error> {
            Ok(ChainEvent {
                seq: row.try_get(0)?,
                envelope: row.try_get(1)?,
            })
        };
        rows.iter()
            .map(decode)
            .collect::<Result<_, _>>()
            .map_err(|error| report_failure(&error))
    }

    async fn settle_webhook(
        &self,
        claimed: &ClaimedWebhook,
        settlement: Settlement,
    ) -> Result<Settled, StorageError> {
        let WebhookKey {
            tenant,
            realm,
            webhook,
        } = claimed.key;
        let held: [&(dyn ToSql + Sync); 4] = [&tenant, &realm, &webhook, &claimed.token];
        match settlement {
            Settlement::Taken {
                cursor,
                status,
                held_for,
            } => self.settle_taken(held, (cursor, 0), status, held_for).await,
            Settlement::PartlyTaken {
                cursor,
                signals_taken,
                status,
                held_for,
            } => {
                let place = (cursor, signals_taken);
                self.settle_taken(held, place, status, held_for).await
            }
            Settlement::Skipped { cursor } => {
                let values = [&held[..], &[&cursor]].concat();
                self.settle_row(&SKIP, &values).await
            }
            Settlement::PutOff {
                status,
                waits,
                gone,
                rank,
            } => {
                let status = status.map(store_status).transpose()?;
                let waits = waits.map(time::Duration::as_seconds_f64).to_vec();
                let values = [&held[..], &[&status, &waits, &gone, &rank]].concat();
                self.settle_row(&PUT_OFF, &values).await
            }
            Settlement::Returned => self.settle_row(&RETURN, &held).await,
        }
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
    use std::io::ErrorKind;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use pgcore::connect::{ConnectionPlan, TlsMode, plan_connection};
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio_postgres::types::{ToSql, Type};
    use tokio_postgres::{Client, SimpleQueryMessage};
    use uuid::Uuid;

    use crate::stores::events::webhooks::{
        LIST_WEBHOOKS, READ_ENABLE, READ_PASS, READ_REPLAY_SPAN, REQUEST_PASS, REQUEST_REPLAY,
        REQUEST_RESUME,
    };

    use super::{
        CLAIM, Claimed, ENVELOPE_MAX_BYTES, EXAMINE, FIND_HEADS, MOST_REPLAYS_READ, PUT_OFF,
        PgWebhookRelay, READ_EVENTS, RETURN, RealmKey, RelayLink, SKIP, Settled, Settlement,
        Statement, StorageError, TAKE_AND_HOLD, TAKE_AND_LET_GO, WINDOW_RANKS, WebhookClaim,
        WebhookKey, WebhookRelay,
    };

    fn read(statement: &Statement) -> String {
        statement
            .text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Row security binds none of them: each names the tenant and the realm,
    /// and each settlement the token.
    #[test]
    fn every_statement_on_one_webhook_names_its_tenant_its_realm_and_every_table_whole() {
        for statement in [
            CLAIM,
            TAKE_AND_HOLD,
            TAKE_AND_LET_GO,
            SKIP,
            PUT_OFF,
            RETURN,
            READ_EVENTS,
            EXAMINE,
        ] {
            let statement = read(&statement);
            assert!(statement.contains("tenant_id = $1"), "{statement}");
            assert!(statement.contains("realm_id = $2"), "{statement}");
        }
        for statement in [TAKE_AND_HOLD, TAKE_AND_LET_GO, SKIP, PUT_OFF, RETURN] {
            let key = "WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 \
                       AND claim_token = $4 RETURNING due_at, disabled_because";
            let statement = read(&statement);
            assert!(statement.ends_with(key), "{statement}");
        }
        // Each alias of a table is bound to both keys as many times as it is
        // given.
        for statement in [CLAIM, EXAMINE] {
            let statement = read(&statement);
            let words: Vec<&str> = statement.split(' ').collect();
            let aliases: Vec<&str> = words
                .windows(3)
                .filter(|found| found[0].starts_with("public.") && found[1] == "AS")
                .map(|found| found[2].trim_end_matches([',', ')']))
                .collect();
            assert!(aliases.len() >= 2, "{statement}");
            for alias in &aliases {
                let given = aliases.iter().filter(|other| *other == alias).count();
                for key in ["tenant_id = $1", "realm_id = $2"] {
                    let bound = statement.matches(&format!(" {alias}.{key}")).count();
                    assert!(bound >= given, "{alias}: {given} {key}: {statement}");
                }
            }
        }
        for statement in [FIND_HEADS, EXAMINE, CLAIM, READ_EVENTS, PUT_OFF] {
            let statement = read(&statement);
            for word in statement.split(' ') {
                for table in [
                    "webhooks",
                    "webhook_deliveries",
                    "webhook_requests",
                    "realms",
                    "audit_events",
                ] {
                    assert_ne!(word, table, "{statement}");
                }
            }
        }
    }

    /// What is read comes in the order of the chain, and the realms one after
    /// the other: no plan is trusted with it.
    #[test]
    fn what_is_read_in_an_order_says_which() {
        assert!(read(&READ_EVENTS).contains("ORDER BY seq LIMIT $6"));
        let look = read(&FIND_HEADS);
        let steps = look.matches("ORDER BY delivery.tenant_id, delivery.realm_id LIMIT 1");
        assert_eq!(steps.count(), 2, "the first and each next");
        // The rows a look moves are locked in the order of their webhook, and
        // one another holds is passed over.
        let sorted = "ORDER BY free.webhook_id FOR NO KEY UPDATE OF free SKIP LOCKED";
        assert!(read(&EXAMINE).contains(sorted));
    }

    /// Ten thousand webhooks of five hundred realms, a replay asked of each,
    /// and the events of some of them, with statistics or without.
    async fn fill(analyzed: bool) -> TestDatabase {
        let database = TestDatabase::create(EMBEDDED).await;
        let superuser = database
            .plan("postgres")
            .connect_directly()
            .await
            .expect("a connection");
        let analyze = if analyzed { "ANALYZE" } else { "SELECT 1" };
        superuser
            .batch_execute(&format!(
                "SET session_replication_role = replica;
                 ALTER TABLE webhook_deliveries SET (autovacuum_enabled = off);
                 ALTER TABLE audit_events SET (autovacuum_enabled = off);
                 ALTER TABLE audit_chain_heads SET (autovacuum_enabled = off);
                 ALTER TABLE realms SET (autovacuum_enabled = off);
                 ALTER TABLE webhooks SET (autovacuum_enabled = off);
                 ALTER TABLE webhook_requests SET (autovacuum_enabled = off);
                 INSERT INTO realms SELECT '00000000-0000-0000-0000-000000000001',
                     ('00000000-0000-0000-0001-' || lpad(n::text, 12, '0'))::uuid, 'r-' || n, true,
                     now() FROM generate_series(1, 500) AS n;
                 INSERT INTO audit_chain_heads
                     SELECT tenant_id, realm_id, 10000, sha256('') FROM realms;
                 INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                       kinds, created_by)
                     SELECT tenant_id, realm_id, gen_random_uuid(), n, 'h', '', '{{a.b}}', 'o'
                     FROM realms, generate_series(1, 20) AS n;
                 INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor,
                                                 start_rank)
                     SELECT tenant_id, realm_id, webhook_id, 10000, 0 FROM webhooks;
                 INSERT INTO webhook_requests (tenant_id, realm_id, webhook_id, seq, kind, rank)
                     SELECT tenant_id, realm_id, webhook_id, 1, 'replay', 0 FROM webhooks;
                 INSERT INTO audit_events (tenant_id, realm_id, seq, prev_hash, hash, envelope)
                     SELECT tenant_id, realm_id, n, '', '', convert_to(
                         '{{\"id\":\"00000000-0000-0000-0000-000000000000\",\"kind\":\"token.issued\",'
                         || '\"ts\":\"2026-01-01T00:00:00Z\"}}', 'UTF8')
                     FROM realms, generate_series(1, 400) AS n WHERE name < 'r-2';
                 {analyze};"
            ))
            .await
            .expect("webhooks, and a chain");
        drop(superuser);
        database
    }

    /// The plan of a statement, as the link of the relay sends it.
    async fn explain(
        database: &TestDatabase,
        statement: &Statement,
        values: &[&(dyn ToSql + Sync)],
    ) -> String {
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
        let rows = relay
            .query_typed(&format!("EXPLAIN {}", statement.text), &typed)
            .await
            .expect("the plan of a statement");
        let lines: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
        lines.join("\n")
    }

    /// A node asks for these at each event, or at each webhook: each is found
    /// by its key, whatever is known of the tables.
    #[tokio::test]
    async fn every_statement_on_one_webhook_finds_its_rows_by_their_key() {
        for analyzed in [true, false] {
            let database = fill(analyzed).await;
            let (tenant, id) = (Uuid::from_u128(1), Uuid::from_u128(9));
            let realm: Uuid = "00000000-0000-0000-0001-000000000017"
                .parse()
                .expect("a realm");
            let (hold, cursor, status, taken) = (75_f64, 5_i64, 204_i16, 3_i32);
            let (none, gone, waits) = (None::<i16>, false, vec![1_f64; 9]);
            let owned: [&(dyn ToSql + Sync); 4] = [&tenant, &realm, &id, &id];
            let (most, window) = (MOST_REPLAYS_READ, WINDOW_RANKS);
            let claim: [&(dyn ToSql + Sync); 7] =
                [&tenant, &realm, &id, &id, &hold, &most, &window];
            for (statement, more) in [
                (
                    TAKE_AND_HOLD,
                    &[&cursor as &(dyn ToSql + Sync), &status, &taken, &hold][..],
                ),
                (TAKE_AND_LET_GO, &[&cursor, &status, &taken]),
                (SKIP, &[&cursor]),
                (PUT_OFF, &[&none, &waits, &gone, &cursor]),
                (RETURN, &[]),
            ] {
                let plan = explain(&database, &statement, &[&owned[..], more].concat()).await;
                assert!(plan.contains("webhook_deliveries_pkey"), "{plan}");
                assert!(!plan.contains("Seq Scan"), "{plan}");
            }
            let plan = explain(&database, &CLAIM, &claim).await;
            for key in ["webhook_deliveries_pkey", "audit_chain_heads_pkey"] {
                assert!(plan.contains(key), "{analyzed}: {plan}");
            }
            assert!(!plan.contains("Seq Scan"), "{analyzed}: {plan}");
            let kinds = vec!["person.created".to_owned()];
            let (last, most) = (cursor + 10_000, 10_i64);
            let plan = explain(
                &database,
                &READ_EVENTS,
                &[
                    &tenant,
                    &realm,
                    &cursor,
                    &last,
                    &kinds,
                    &most,
                    &ENVELOPE_MAX_BYTES,
                ],
            )
            .await;
            assert!(plan.contains("audit_events_pkey"), "{analyzed}: {plan}");
            assert!(plan.contains("seq > "), "{analyzed}: {plan}");
            assert!(!plan.contains("Seq Scan"), "{analyzed}: {plan}");
        }
    }

    /// The rows of a table a plan read, those it kept and those its filters
    /// let go, in every loop.
    fn count_rows_read(node: &serde_json::Value, table: &str) -> f64 {
        let own = if node["Relation Name"] == table {
            let kept = node["Actual Rows"].as_f64().unwrap_or_default();
            let dropped = node["Rows Removed by Filter"].as_f64().unwrap_or_default();
            (kept + dropped) * node["Actual Loops"].as_f64().unwrap_or_default()
        } else {
            0.0
        };
        let plans = node["Plans"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        own + plans
            .iter()
            .map(|plan| count_rows_read(plan, table))
            .sum::<f64>()
    }

    const TENANT: &str = "00000000-0000-0000-0000-000000000001";
    const REALM: &str = "00000000-0000-0000-0001-000000000001";

    /// A realm whose chain is `head` long, all `token.issued` but the second,
    /// a `person.created`; a webhook asks for that at each of `cursors`, in
    /// places from 1; `change` is done after.
    async fn fill_realm(head: i64, cursors: &[i64], change: &str) -> TestDatabase {
        let database = TestDatabase::create(EMBEDDED).await;
        let superuser = database
            .plan("postgres")
            .connect_directly()
            .await
            .expect("a connection");
        let written: Vec<String> = cursors.iter().map(i64::to_string).collect();
        superuser
            .batch_execute(&format!(
                "SET session_replication_role = replica;
                 INSERT INTO realms VALUES ('{TENANT}', '{REALM}', 'r', true, now());
                 INSERT INTO audit_chain_heads
                     SELECT tenant_id, realm_id, {head}, sha256('') FROM realms;
                 INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target,
                                       kinds, created_by)
                     SELECT tenant_id, realm_id, gen_random_uuid(), n, 'h', '',
                         '{{person.created}}', 'o'
                     FROM realms, generate_series(1, {count}) AS n;
                 INSERT INTO webhook_deliveries (tenant_id, realm_id, webhook_id, cursor,
                                                 start_rank)
                     SELECT tenant_id, realm_id, webhook_id, (ARRAY[{cursors}])[place], 0
                     FROM webhooks;
                 INSERT INTO audit_events (tenant_id, realm_id, seq, prev_hash, hash, envelope)
                     SELECT tenant_id, realm_id, n, '', '', convert_to(
                         '{{\"id\":\"00000000-0000-0000-0000-000000000000\",\"kind\":\"'
                         || CASE n WHEN 2 THEN 'person.created' ELSE 'token.issued' END
                         || '\",\"ts\":\"2026-01-01T00:00:00Z\"}}', 'UTF8')
                     FROM realms, generate_series(1, {head}) AS n;
                 {change};
                 ANALYZE;",
                count = cursors.len(),
                cursors = written.join(", "),
            ))
            .await
            .expect("webhooks, and a chain");
        drop(superuser);
        database
    }

    /// How many events a look at the realm `fill_realm` writes reads, for
    /// every row of it or for the signal streams alone.
    async fn count_events_a_look_reads(
        head: i64,
        cursors: &[i64],
        change: &str,
        streams_alone: bool,
    ) -> f64 {
        let database = fill_realm(head, cursors, change).await;
        let relay = database
            .plan("saffui_relay")
            .connect_directly()
            .await
            .expect("a connection");
        let examine = EXAMINE
            .text
            .replace("$1", &format!("'{TENANT}'::uuid"))
            .replace("$2", &format!("'{REALM}'::uuid"))
            .replace("$3", &format!("{WINDOW_RANKS}::int8"))
            .replace("$4", &format!("{streams_alone}"));
        let said = relay
            .simple_query(&format!(
                "BEGIN; EXPLAIN (ANALYZE, FORMAT JSON) {examine}; ROLLBACK"
            ))
            .await
            .expect("the plan of a look");
        let plan = said.iter().find_map(|message| match message {
            SimpleQueryMessage::Row(row) => row.get(0),
            _ => None,
        });
        let plan: serde_json::Value =
            serde_json::from_str(plan.expect("a plan")).expect("a plan in JSON");
        count_rows_read(&plan[0]["Plan"], "audit_events")
    }

    /// The first webhook stopped by a 410, and asked to go on.
    const STOPPED_FIRST: &str = "UPDATE webhook_deliveries SET disabled_because = 'gone'
        FROM webhooks AS webhook
        WHERE webhook.webhook_id = webhook_deliveries.webhook_id AND webhook.place = 1";
    const RESUME_FIRST: &str =
        "INSERT INTO webhook_requests (tenant_id, realm_id, webhook_id, seq, kind)
        SELECT tenant_id, realm_id, webhook_id, 2, 'resume' FROM webhooks WHERE place = 1";

    /// The place of a webhook, in a change of its delivery.
    const AT_PLACE: &str = "FROM webhooks AS webhook
        WHERE webhook.webhook_id = webhook_deliveries.webhook_id AND webhook.place";

    /// One webhook far behind, failing, whose next event is one it asks for,
    /// and another near a head two hundred thousand ranks on: a look reads
    /// the events of each window apart, and none of those between them.
    #[tokio::test]
    async fn a_look_reads_the_window_of_each_webhook_apart() {
        let failing = format!(
            "UPDATE webhook_deliveries SET failures = 1, due_at = now() + interval '1 hour'
             {AT_PLACE} = 1"
        );
        let read = count_events_a_look_reads(200_010, &[1, 190_010], &failing, false).await;
        // The first event of one, the window of ten thousand of the other.
        assert!(read <= 20_000.0, "{read}");
        assert!(read >= 1.0, "{read}");
    }

    /// Twenty webhooks whose cursors lie ten thousand ranks apart, none
    /// asking for anything there: a look reads `WINDOW_RANKS` ranks in all, a
    /// row more for each webhook at most, as the plan tells what it read per
    /// loop rounded.
    #[tokio::test]
    async fn a_look_reads_as_many_ranks_whatever_its_webhooks() {
        let cursors: Vec<i64> = (1..=20).map(|place| 10_000 * place).collect();
        let read = count_events_a_look_reads(210_000, &cursors, "SELECT 1", false).await;
        let most = i32::try_from(WINDOW_RANKS + 20).map(f64::from);
        assert!(read <= most.expect("a few"), "{read}");
        assert!(read >= 1.0, "{read}");
    }

    /// The key of the lock a look waits for in a race: no lock of the product
    /// takes it.
    const PAUSE: i64 = 0x7361_6666_7569_0100;

    /// Waits until the look of `pid` waits for the lock that holds it, or is
    /// done.
    async fn wait_for_the_pause<T>(observer: &Client, pid: i32, look: &JoinHandle<T>) -> bool {
        while !look.is_finished() {
            let waits: bool = observer
                .query_one(
                    "SELECT count(*) > 0 FROM pg_stat_activity
                     WHERE pid = $1 AND wait_event_type = 'Lock' AND wait_event = 'advisory'",
                    &[&pid],
                )
                .await
                .expect("an answer")
                .get(0);
            if waits {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// A look whose snapshot is taken before `change` to the one delivery
    /// commits, and whose lock comes after: a lock put in its text, which
    /// `observer` holds until the change commits, keeps it between the two.
    /// Whether it moved the row, and the cursor after both.
    async fn race_a_look(change: &str) -> (Vec<bool>, i64) {
        let database = fill_realm(20_010, &[10], "SELECT 1").await;
        let plan = database.plan("saffui_relay");
        let mut other_node = plan.connect_directly().await.expect("a connection");
        let unsettled = other_node.transaction().await.expect("a transaction");
        unsettled
            .batch_execute(change)
            .await
            .expect("a row changed, and not yet for good");
        let observer = plan.connect_directly().await.expect("a connection");
        observer
            .execute("SELECT pg_advisory_lock($1)", &[&PAUSE])
            .await
            .expect("the lock that holds the look");
        let read = "FROM realm, public.webhook_deliveries AS delivery";
        let pause = format!(
            "FROM realm, pg_catalog.pg_advisory_xact_lock_shared({PAUSE}), \
             public.webhook_deliveries AS delivery"
        );
        let paused_look = EXAMINE.text.replace(read, &pause);
        assert_ne!(
            paused_look, EXAMINE.text,
            "a lock where the look reads the rows"
        );
        let looker = plan.connect_directly().await.expect("a connection");
        // If `observer` never sees it wait, the look fails instead of hanging.
        looker
            .batch_execute("SET lock_timeout = '30s'")
            .await
            .expect("a bound on the look");
        let pid: i32 = looker
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .expect("a session")
            .get(0);
        let looking = tokio::spawn(async move {
            let tenant: Uuid = TENANT.parse().expect("a tenant");
            let realm: Uuid = REALM.parse().expect("a realm");
            let rows = looker
                .query(&paused_look, &[&tenant, &realm, &WINDOW_RANKS, &false])
                .await;
            let rows = rows.expect("a look");
            rows.iter()
                .map(|row| row.get::<_, bool>(2))
                .collect::<Vec<bool>>()
        });
        let paused = wait_for_the_pause(&observer, pid, &looking).await;
        assert!(paused, "the look waits");
        unsettled.commit().await.expect("the change");
        observer
            .execute("SELECT pg_advisory_unlock($1)", &[&PAUSE])
            .await
            .expect("the look let go");

        let moved = looking.await.expect("a look");
        let cursor = observer
            .query_one("SELECT cursor FROM public.webhook_deliveries", &[])
            .await
            .expect("a delivery")
            .get(0);
        (moved, cursor)
    }

    /// A row another node settles, sends back to a replay, claims or stops
    /// after a look read it, and before the look locks it to move it ten
    /// thousand ranks, is not moved: what was written since stands.
    #[tokio::test]
    async fn a_look_moves_no_row_settled_claimed_or_stopped_since_it_read_it() {
        let claimed = "claim_token = gen_random_uuid(),
            claimed_until = now() + interval '75 seconds'";
        for (set, cursor) in [
            ("cursor = 20010", 20_010),
            ("cursor = 5", 5),
            (claimed, 10),
            ("disabled_because = 'failures'", 10),
        ] {
            let change = format!("UPDATE public.webhook_deliveries SET {set}");
            let moved = race_a_look(&change).await;
            assert_eq!(moved, (vec![false], cursor), "{change}");
        }
    }

    /// A look locks no row it may not move: one stopped and asked to go on is
    /// left to its claim, and whoever changes it waits for no look.
    #[tokio::test]
    async fn a_look_locks_no_row_of_a_webhook_stopped_and_asked_to_go_on() {
        let asked = format!("{STOPPED_FIRST}; {RESUME_FIRST}");
        let database = fill_realm(10_010, &[10, 10], &asked).await;
        let plan = database.plan("saffui_relay");
        let looker = plan.connect_directly().await.expect("a connection");
        let tenant: Uuid = TENANT.parse().expect("a tenant");
        let realm: Uuid = REALM.parse().expect("a realm");
        looker.batch_execute("BEGIN").await.expect("a transaction");
        let rows = looker
            .query(EXAMINE.text, &[&tenant, &realm, &WINDOW_RANKS, &false])
            .await;
        let moved = rows
            .expect("a look")
            .iter()
            .filter(|row| row.get(2))
            .count();
        assert_eq!(moved, 1, "the other, locked till the look commits");

        let other_node = plan.connect_directly().await.expect("a connection");
        let free: Vec<bool> = other_node
            .query(
                "SELECT disabled_because IS NOT NULL FROM public.webhook_deliveries
                 FOR NO KEY UPDATE SKIP LOCKED",
                &[],
            )
            .await
            .expect("the rows no session holds")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(free, [true], "the stopped one alone");
    }

    /// One behind with others stopped, held or at the head takes the whole
    /// window: they take no share of it.
    #[tokio::test]
    async fn a_look_shares_its_window_among_those_behind_alone() {
        let change = format!(
            "UPDATE webhook_deliveries SET disabled_because = 'failures' {AT_PLACE} = 1;
             UPDATE webhook_deliveries SET claim_token = gen_random_uuid(),
                 claimed_until = now() + interval '1 minute' {AT_PLACE} = 2;
             UPDATE webhook_deliveries SET claim_token = gen_random_uuid(),
                 claimed_until = now() - interval '1 minute' {AT_PLACE} = 3"
        );
        let cursors = [1, 1, 1, 30_003, 3];
        let read = count_events_a_look_reads(30_003, &cursors, &change, false).await;
        let window = i32::try_from(WINDOW_RANKS).map(f64::from);
        assert!((read - window.expect("a few")).abs() < 1.0, "{read}");
    }

    /// One stopped and asked to go on is behind as the others are: it takes
    /// its share of the window.
    #[tokio::test]
    async fn a_look_shares_its_window_with_one_stopped_and_asked_to_go_on() {
        let asked = format!("{STOPPED_FIRST}; {RESUME_FIRST}");
        let read = count_events_a_look_reads(20_003, &[3, 3], &asked, false).await;
        let window = i32::try_from(WINDOW_RANKS).map(f64::from);
        assert!((read - window.expect("a few")).abs() < 1.0, "{read}");
    }

    /// A webhook that is stopped, or held, is sent nothing by a look: its
    /// window is not read.
    #[tokio::test]
    async fn a_look_reads_no_window_of_a_webhook_stopped_or_held() {
        let change = format!(
            "UPDATE webhook_deliveries SET disabled_because = 'failures' {AT_PLACE} = 1;
             UPDATE webhook_deliveries SET claim_token = gen_random_uuid(),
                 claimed_until = now() + interval '1 minute' {AT_PLACE} = 2;
             UPDATE webhook_deliveries SET claim_token = gen_random_uuid(),
                 claimed_until = now() - interval '1 minute' {AT_PLACE} = 3"
        );
        let read = count_events_a_look_reads(10_001, &[1, 1, 1, 10_001], &change, false).await;
        assert!(read < 1.0, "{read}");
    }

    /// The second webhook is a signal stream: it alone is looked at for the
    /// streams.
    const AUDIENCE_SECOND: &str = "UPDATE webhooks SET audience = 'a-receiver' WHERE place = 2";

    /// A look for the signal streams alone reads no window of a webhook it
    /// leaves out, moves it nowhere, and shares none of its ranks with it: the
    /// stream beside it takes the whole window.
    #[tokio::test]
    async fn a_look_reads_no_window_of_a_webhook_left_out_and_shares_none_with_it() {
        let read = count_events_a_look_reads(10_001, &[1, 1], "SELECT 1", true).await;
        assert!(read < 1.0, "{read}");

        let database = fill_realm(30_003, &[3, 3], AUDIENCE_SECOND).await;
        let relay = PgWebhookRelay::new(database.plan("saffui_relay"), Duration::from_secs(15));
        let realm = RealmKey {
            tenant: TENANT.parse().expect("a tenant"),
            realm: REALM.parse().expect("a realm"),
        };

        let examined = relay.examine_realm(realm, super::Sent::StreamsAlone).await;

        let examined = examined.expect("a look");
        assert_eq!((examined.head, examined.moved), (Some(30_003), 1));
        let observer = database
            .plan("postgres")
            .connect_directly()
            .await
            .expect("a connection");
        let rows = observer
            .query(
                "SELECT webhook.webhook_id, delivery.cursor
                 FROM public.webhook_deliveries AS delivery, public.webhooks AS webhook
                 WHERE webhook.tenant_id = delivery.tenant_id
                   AND webhook.realm_id = delivery.realm_id
                   AND webhook.webhook_id = delivery.webhook_id
                 ORDER BY webhook.place",
                &[],
            )
            .await
            .expect("the deliveries");
        let found: Vec<(Uuid, i64)> = rows.iter().map(|row| (row.get(0), row.get(1))).collect();
        assert_eq!(found[0].1, 3, "the webhook left out keeps its place");
        assert_eq!(
            found[1].1,
            3 + WINDOW_RANKS,
            "the whole window went to the stream"
        );
        let due: Vec<Uuid> = examined.due.iter().map(|due| due.key.webhook).collect();
        assert_eq!(due, [found[1].0], "the stream alone goes on");
    }

    /// The rules of the table let a hand write a cursor at the last rank a
    /// bigint holds, or a head there: a look at its realm adds nothing to a
    /// cursor that overflows, whether it is past the head or just behind it.
    #[tokio::test]
    async fn a_look_at_a_cursor_at_the_last_rank_there_is_fails_nothing() {
        let to_the_last = "UPDATE audit_chain_heads SET seq = 9223372036854775807";
        for (cursor, change, head, moved) in [
            (i64::MAX, "SELECT 1", 10, 0),
            (i64::MAX - 5, to_the_last, i64::MAX, 1),
        ] {
            let database = fill_realm(10, &[cursor], change).await;
            let plan = database.plan("saffui_relay");
            let relay = PgWebhookRelay::new(plan.clone(), Duration::from_secs(15));
            let realm = RealmKey {
                tenant: TENANT.parse().expect("a tenant"),
                realm: REALM.parse().expect("a realm"),
            };

            let examined = relay.examine_realm(realm, super::Sent::Everything).await;

            let examined = examined.expect("a look");
            let told = (examined.head, examined.due.len(), examined.moved);
            assert_eq!(told, (Some(head), 0, moved), "{cursor}");
            let observer = plan.connect_directly().await.expect("a connection");
            let after: i64 = observer
                .query_one("SELECT cursor FROM public.webhook_deliveries", &[])
                .await
                .expect("a delivery")
                .get(0);
            assert_eq!(after, cursor.max(head), "{cursor}: as far as the head");
        }
    }

    /// A look goes down the key of the deliveries from a realm to the next,
    /// and asks for each head and realm by its key: no table is read whole.
    #[tokio::test]
    async fn a_look_reads_no_table_whole() {
        for analyzed in [true, false] {
            let database = fill(analyzed).await;
            let (nil, most) = (Uuid::nil(), 1_000_i64);
            let plan = explain(&database, &FIND_HEADS, &[&nil, &nil, &most]).await;
            assert!(!plan.contains("Seq Scan"), "{analyzed}: {plan}");
            assert!(!plan.contains("Hash Join"), "{analyzed}: {plan}");
            for key in ["webhook_deliveries_pkey", "audit_chain_heads_pkey"] {
                assert!(plan.contains(key), "{analyzed}: {plan}");
            }
            let tenant = Uuid::from_u128(1);
            let realm: Uuid = "00000000-0000-0000-0001-000000000017"
                .parse()
                .expect("a realm");
            for alone in [&false, &true] {
                let plan = explain(
                    &database,
                    &EXAMINE,
                    &[&tenant, &realm, &WINDOW_RANKS, alone],
                )
                .await;
                assert!(!plan.contains("Seq Scan"), "{analyzed} {alone}: {plan}");
                for key in [
                    "webhook_deliveries_pkey",
                    "audit_chain_heads_pkey",
                    "audit_events_pkey",
                    "webhooks_pkey",
                ] {
                    assert!(plan.contains(key), "{analyzed} {alone}: {plan}");
                }
            }
        }
    }

    /// Each message the link sent, by its type, 0 for the first, which has
    /// none, and, for a Parse, whether it names its statement.
    type Sent = Arc<Mutex<Vec<(u8, bool)>>>;

    /// A plan of the relay to `database` by a port that leads to the cluster
    /// of the tests, and tells what the one link it takes sends.
    async fn start_counting_proxy(database: &TestDatabase, sent: Sent) -> ConnectionPlan {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let cluster: tokio_postgres::Config = std::env::var("SAFFUI_TEST_PG")
            .expect("a cluster")
            .parse()
            .expect("a connection string");
        let behind = cluster.get_ports().first().copied().unwrap_or(5432);
        tokio::spawn(async move {
            let (near, _) = listener.accept().await.expect("the link");
            let far = TcpStream::connect(("127.0.0.1", behind))
                .await
                .expect("the cluster");
            let ((near_read, near_write), (far_read, far_write)) =
                (near.into_split(), far.into_split());
            tokio::spawn(forward_counting_messages(far_read, near_write, None));
            forward_counting_messages(near_read, far_write, Some(sent)).await;
        });
        let link = format!(
            "host=127.0.0.1 port={port} user=saffui_relay dbname={}",
            database.name()
        );
        plan_connection(&link, Some(TlsMode::Disable), None).expect("a plan")
    }

    /// Hands on what it reads, after it tells each whole message: past the
    /// first, a byte of its type, then a length that counts itself.
    async fn forward_counting_messages(
        from: OwnedReadHalf,
        to: OwnedWriteHalf,
        sent: Option<Sent>,
    ) {
        let (mut piece, mut pending, mut started) = ([0_u8; 4_096], Vec::new(), false);
        loop {
            from.readable().await.expect("a socket");
            let read = match from.try_read(&mut piece) {
                Ok(0) => return,
                Ok(read) => read,
                Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                Err(_) => return,
            };
            if let Some(sent) = &sent {
                pending.extend_from_slice(&piece[..read]);
                loop {
                    let typed = usize::from(started);
                    let Some(length) = pending.get(typed..typed + 4) else {
                        break;
                    };
                    let length = u32::from_be_bytes(length.try_into().expect("four bytes"));
                    let whole = typed + usize::try_from(length).expect("a length");
                    if pending.len() < whole {
                        break;
                    }
                    let kind = if started { pending[0] } else { 0 };
                    let named = kind == b'P' && pending.get(5).is_some_and(|byte| *byte != 0);
                    sent.lock().expect("the messages").push((kind, named));
                    pending.drain(..whole);
                    started = true;
                }
            }
            let mut written = 0;
            while written < read {
                if to.writable().await.is_err() {
                    return;
                }
                match to.try_write(&piece[written..read]) {
                    Ok(wrote) => written += wrote,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
        }
    }

    /// A round of the relay sends each statement whole and unnamed, in one
    /// exchange, and leaves no statement prepared on its link.
    #[tokio::test]
    async fn a_round_sends_each_statement_in_one_exchange_and_leaves_none_prepared() {
        let database = fill_realm(3, &[0], "SELECT 1").await;
        let sent = Sent::default();
        let plan = start_counting_proxy(&database, Arc::clone(&sent)).await;
        let relay = PgWebhookRelay::new(plan, Duration::from_secs(15));
        relay.verify_role().await.expect("a link that relays");
        sent.lock().expect("the messages").clear();

        let heads = relay.find_heads(None, 1_000).await.expect("the heads");
        let realm = heads.heads.first().expect("a realm").key;
        let examined = relay.examine_realm(realm, super::Sent::Everything).await;
        let examined = examined.expect("a look");
        let claim = WebhookClaim {
            key: examined.due.first().expect("a webhook due").key,
            token: Uuid::from_u128(7),
            held_for: time::Duration::seconds(75),
        };
        let Ok(Claimed::Webhook(claimed)) = relay.claim_webhook(&claim).await else {
            panic!("a webhook claimed");
        };
        let events = relay.read_events(&claimed, claimed.head, 10).await;
        assert_eq!(events.map(|events| events.len()), Ok(1));
        let key = relay.read_data_key(realm.tenant, realm.realm, 1).await;
        assert!(key.is_ok_and(|key| key.is_none()));
        let settled = relay.settle_webhook(&claimed, Settlement::Returned).await;
        settled.expect("a settlement");
        let prepared = Statement {
            text: "SELECT statement FROM pg_catalog.pg_prepared_statements",
            types: &[],
        };
        let kept = relay.link.read_rows(&prepared, &[]).await;
        let kept: Vec<String> = kept
            .expect("those kept")
            .iter()
            .map(|row| row.get(0))
            .collect();

        assert!(kept.is_empty(), "{kept:?}");
        let sent = sent.lock().expect("the messages").clone();
        let count = |kind: u8| sent.iter().filter(|message| message.0 == kind).count();
        assert_eq!(
            (count(b'B'), count(b'S'), count(b'C')),
            (7, 7, 0),
            "{sent:?}"
        );
        assert!(!sent.contains(&(b'P', true)), "{sent:?}");
    }

    /// A statement given more values than it declares types, or fewer, is
    /// refused before the link is taken: none is started, an open one is kept.
    #[tokio::test]
    async fn a_statement_given_another_number_of_values_than_of_types_sends_nothing() {
        let database = TestDatabase::create(EMBEDDED).await;
        let sent = Sent::default();
        let plan = start_counting_proxy(&database, Arc::clone(&sent)).await;
        let link = RelayLink::new(plan, "saffui-test", Duration::from_secs(15));
        let sum = Statement {
            text: "SELECT $1::int8 + $2::int8",
            types: &[Type::INT8, Type::INT8],
        };

        let fewer = link.read_rows(&sum, &[&1_i64]).await.err();
        let more = link.read_rows(&sum, &[&1_i64, &2_i64, &3_i64]).await.err();
        let told = sent.lock().expect("the messages").clone();
        let opened = link.verify_role().await;
        let again = link.read_rows(&sum, &[&1_i64]).await.err();
        let kept = link.read_rows(&sum, &[&1_i64, &2_i64]).await;
        let sent = sent.lock().expect("the messages").clone();

        let refused = Some(StorageError::Failed);
        assert!(told.is_empty(), "{told:?}");
        assert_eq!((&fewer, &more, &again), (&refused, &refused, &refused));
        assert_eq!(opened, Ok(()), "a link that relays");
        assert_eq!(kept.map(|rows| rows.len()), Ok(1), "kept by a refusal");
        let starts = sent.iter().filter(|message| message.0 == 0).count();
        assert_eq!((sent.first(), starts), (Some(&(0, false)), 1), "{sent:?}");
    }

    /// `text` with each of `values` in the place of its number, from the last.
    fn bind(text: &str, values: &[String]) -> String {
        let mut bound = text.to_owned();
        for (number, value) in values.iter().enumerate().rev() {
            bound = bound.replace(&format!("${}", number + 1), value);
        }
        bound
    }

    /// What a statement of `role` returns, under the scope of the realm of
    /// `fill_realm`, in a transaction that keeps nothing, row by row.
    async fn run_kept_nowhere(database: &TestDatabase, role: &str, statement: &str) -> Vec<String> {
        let session = database
            .plan(role)
            .connect_directly()
            .await
            .expect("a connection");
        let said = session
            .simple_query(&format!(
                "BEGIN; SET LOCAL saffui.tenant = '{TENANT}'; SET LOCAL saffui.realm = '{REALM}';
                 {statement}; ROLLBACK"
            ))
            .await
            .expect("an answer");
        said.iter()
            .filter_map(|message| match message {
                SimpleQueryMessage::Row(row) => Some(
                    (0..row.len())
                        .map(|at| row.get(at).unwrap_or("-"))
                        .collect(),
                ),
                _ => None,
            })
            .map(|row: Vec<&str>| row.join("|"))
            .collect()
    }

    /// Every node of a plan, those under it included.
    fn find_nodes<'a>(node: &'a serde_json::Value, found: &mut Vec<&'a serde_json::Value>) {
        found.push(node);
        for plan in node["Plans"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            find_nodes(plan, found);
        }
    }

    /// The nodes of the plan of `statement` that read the requests.
    async fn find_request_reads(
        database: &TestDatabase,
        role: &str,
        statement: &str,
    ) -> Vec<serde_json::Value> {
        let explained = format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {statement}");
        let plan = run_kept_nowhere(database, role, &explained).await;
        let plan: serde_json::Value = serde_json::from_str(&plan[0]).expect("a plan in JSON");
        let mut found = Vec::new();
        find_nodes(&plan[0]["Plan"], &mut found);
        found
            .into_iter()
            .filter(|node| {
                let index = node["Index Name"].as_str().unwrap_or_default();
                node["Relation Name"] == "webhook_requests" || index.starts_with("webhook_requests")
            })
            .cloned()
            .collect()
    }

    /// Ten thousand requests of no delivery of the realm, as a hand may plant
    /// them, by twenty deliveries, one of which a resume waits for and one a
    /// pass: a look and the list read the requests of each delivery by its
    /// key, a row or two at most, and tell what they tell without them.
    #[tokio::test]
    async fn every_read_of_the_requests_goes_by_the_key_of_its_webhook() {
        // On as many webhooks, then all on one, where a row of any webhook
        // may seem to the planner as good as the one looked for.
        for webhook in [
            "gen_random_uuid()",
            "'00000000-0000-0000-0002-000000000001'",
        ] {
            let planted = format!(
                "INSERT INTO webhook_requests
                    SELECT tenant_id, realm_id, {webhook}, n, 'replay', 0
                    FROM realms, generate_series(1, 10000) AS n;
                INSERT INTO webhook_requests
                    SELECT tenant_id, realm_id, webhook_id, 3,
                        CASE place WHEN 1 THEN 'resume' ELSE 'pass' END,
                        CASE place WHEN 2 THEN 4 END
                    FROM webhooks WHERE place <= 2"
            );
            check_that_a_look_reads_by_key(&planted).await;
        }
    }

    async fn check_that_a_look_reads_by_key(planted: &str) {
        let database = fill_realm(20_003, &[3; 20], planted).await;
        let keys = [format!("'{TENANT}'::uuid"), format!("'{REALM}'::uuid")];
        let examine = bind(
            EXAMINE.text,
            &[
                &keys[..],
                &[format!("{WINDOW_RANKS}::int8"), "false".to_owned()],
            ]
            .concat(),
        );
        let list = bind(LIST_WEBHOOKS, &keys);
        // A look asks which requests wait only of the two that have one, and
        // for a replay only of the one no resume waits for.
        for (role, statement, loops) in [
            ("saffui_relay", &examine, &[20, 2, 2, 1][..]),
            ("saffui_app", &list, &[20, 20, 20]),
        ] {
            let nodes = find_request_reads(&database, role, statement).await;
            let mut looped: Vec<u64> = nodes
                .iter()
                .filter_map(|node| node["Actual Loops"].as_u64())
                .collect();
            looped.sort_unstable_by(|a, b| b.cmp(a));
            assert_eq!(looped, loops, "{role}: {nodes:?}");
            for node in nodes {
                let kind = node["Node Type"].as_str().unwrap_or_default();
                assert!(["Index Scan", "Index Only Scan"].contains(&kind), "{node}");
                let by = node["Index Cond"].as_str().unwrap_or_default();
                assert!(by.contains("webhook_id"), "{node}");
                // The planner may look for a replay by the key of every request
                // instead of theirs: it then meets the pass that waits there.
                let most = u64::from(node["Alias"] == "replay");
                for (removed, most) in [
                    ("Rows Removed by Filter", most),
                    ("Rows Removed by Index Recheck", 0),
                ] {
                    let removed = node[removed].as_u64().unwrap_or_default();
                    assert!(removed <= most, "{node}");
                }
            }
        }
        // So does each statement of the role that serves on one webhook,
        // planned for its values, as a cached statement is for its first five
        // calls: no generic plan is checked here.
        let webhook = "SELECT webhook_id FROM webhooks WHERE place = 2";
        let webhook = &run_kept_nowhere(&database, "saffui_app", webhook).await[0];
        let values = format!("{}, {}, '{webhook}', 5", keys[0], keys[1]);
        let serving = [
            (READ_ENABLE, 1),
            (REQUEST_RESUME, 1),
            (READ_REPLAY_SPAN, 2),
            (REQUEST_REPLAY, 4),
            (READ_PASS, 1),
            (REQUEST_PASS, 2),
        ];
        for (statement, reads) in serving {
            let prepared = format!(
                "PREPARE typed (uuid, uuid, uuid, int8) AS {statement};
                 EXPLAIN (FORMAT JSON) EXECUTE typed({values})"
            );
            let plan = run_kept_nowhere(&database, "saffui_app", &prepared).await;
            let plan: serde_json::Value = serde_json::from_str(&plan[0]).expect("a plan in JSON");
            let mut nodes = Vec::new();
            find_nodes(&plan[0]["Plan"], &mut nodes);
            nodes.retain(|node| node["Relation Name"] == "webhook_requests");
            nodes.retain(|node| node["Node Type"] != "ModifyTable");
            assert_eq!(nodes.len(), reads, "{plan}");
            for node in nodes {
                let index = node["Index Name"].as_str().unwrap_or_default();
                let by = node["Index Cond"].as_str().unwrap_or_default();
                assert!(index.starts_with("webhook_requests"), "{node}");
                assert!(by.contains("webhook_id"), "{node}");
            }
        }
        // A look tells the instant of its transaction: both are in one.
        let planted = "DELETE FROM public.webhook_requests WHERE kind = 'replay'";
        let both = format!("SAVEPOINT a; {examine}; ROLLBACK TO a; {planted}; {examine}");
        let told = run_kept_nowhere(&database, "saffui_relay", &both).await;
        let (with, without) = told.split_at(told.len() / 2);
        assert!(!with.is_empty());
        assert_eq!(with, without);
        let before = run_kept_nowhere(&database, "saffui_app", &list).await;
        let superuser = database.plan("postgres").connect_directly().await;
        let superuser = superuser.expect("a connection");
        let deleted = superuser.execute(planted, &[]).await;
        assert_eq!(deleted.expect("the planted requests"), 10_000);
        drop(superuser);
        assert_eq!(
            run_kept_nowhere(&database, "saffui_app", &list).await,
            before
        );
    }

    /// Ten thousand replays wait for a webhook, with a resume and a pass: a
    /// claim reads those two and 64 replays, the lowest first, removes them
    /// all, and goes back once, not past the rank the replays send again.
    #[tokio::test]
    async fn a_claim_reads_as_many_requests_as_it_may_apply() {
        let asked = "UPDATE audit_events SET envelope = convert_to(
                '{\"id\":\"00000000-0000-0000-0000-000000000000\",\"kind\":\"webhook.'
                || CASE seq WHEN 11 THEN 'enabled' WHEN 12 THEN 'passed' ELSE 'replayed' END
                || '\",\"ts\":\"2026-01-01T00:00:00Z\",\"payload\":{\"after\":0,\"rank\":7,'
                || '\"webhook_id\":\"' || (SELECT webhook_id FROM webhooks) || '\"}}', 'UTF8')
                WHERE seq > 10;
            INSERT INTO webhook_requests SELECT tenant_id, realm_id, webhook_id, n,
                    CASE n WHEN 11 THEN 'resume' WHEN 12 THEN 'pass' ELSE 'replay' END,
                    CASE n WHEN 11 THEN NULL WHEN 12 THEN 7 ELSE 0 END
                FROM webhooks, generate_series(11, 10012) AS n;
            UPDATE webhook_deliveries SET failing_rank = 7";
        let database = fill_realm(10_012, &[6], asked).await;
        let plan = database.plan("saffui_relay");
        let observer = plan.connect_directly().await.expect("a connection");
        let webhook: Uuid = observer
            .query_one("SELECT webhook_id FROM public.webhooks", &[])
            .await
            .expect("a webhook")
            .get(0);
        let values = [
            format!("'{TENANT}'::uuid"),
            format!("'{REALM}'::uuid"),
            format!("'{webhook}'::uuid"),
            format!("'{}'::uuid", Uuid::nil()),
            "75::float8".to_owned(),
            format!("{MOST_REPLAYS_READ}::int8"),
            format!("{WINDOW_RANKS}::int8"),
        ];
        let explained = format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            bind(CLAIM.text, &values)
        );
        let plan_of = run_kept_nowhere(&database, "saffui_relay", &explained).await;
        let plan_of: serde_json::Value = serde_json::from_str(&plan_of[0]).expect("a plan");
        let mut found = Vec::new();
        find_nodes(&plan_of[0]["Plan"], &mut found);
        for (kind, most) in [("resume", 1.0), ("pass", 1.0), ("replay", 64.0)] {
            let read: Vec<_> = found
                .iter()
                .filter(|node| node["Alias"] == kind)
                .map(|node| ["Actual Rows", "Actual Loops"].map(|name| node[name].as_f64()))
                .collect();
            assert_eq!(read, [[Some(most), Some(1.0)]], "{kind}");
        }

        let relay = PgWebhookRelay::new(plan, Duration::from_secs(15));
        let claimed = relay.claim_webhook(&hold(webhook)).await;
        let Ok(Claimed::Webhook(claimed)) = claimed else {
            panic!("a webhook sent back");
        };
        assert_eq!((claimed.cursor, claimed.head), (0, 10_012));
        let left = observer.query_one("SELECT count(seq) FROM public.webhook_requests", &[]);
        assert_eq!(left.await.expect("a count").get::<_, i64>(0), 0);
    }

    /// The claim of a webhook of the realm `fill_realm` writes.
    fn hold(webhook: Uuid) -> WebhookClaim {
        WebhookClaim {
            key: WebhookKey {
                tenant: TENANT.parse().expect("a tenant"),
                realm: REALM.parse().expect("a realm"),
                webhook,
            },
            token: Uuid::from_u128(1),
            held_for: time::Duration::seconds(75),
        }
    }

    /// A relay of the version before moves a cursor, back or forth, and leaves
    /// the rank: its pass goes forward, and by the window a claim reads at
    /// most, though no event asked for is before it. A pass a hand wrote, whose
    /// event names another rank, moves nothing.
    #[tokio::test]
    async fn a_pass_goes_forward_and_by_a_window_at_most() {
        let asked = "UPDATE audit_events SET envelope = convert_to(
                '{\"id\":\"00000000-0000-0000-0000-000000000000\",\"kind\":\"webhook.passed\",'
                || '\"ts\":\"2026-01-01T00:00:00Z\",\"payload\":{\"rank\":'
                || CASE place WHEN 4 THEN 10002 ELSE 10003 END || ',\"webhook_id\":\"'
                || webhook_id || '\"}}', 'UTF8') FROM webhooks WHERE seq = 10004 + place;
            INSERT INTO webhook_requests
                SELECT tenant_id, realm_id, webhook_id, 10004 + place, 'pass', 10003 FROM webhooks;
            UPDATE webhook_deliveries SET failing_rank = 10003";
        let database = fill_realm(10_008, &[2, 3, 10_004, 3], asked).await;
        let superuser = database.plan("postgres").connect_directly().await;
        let webhooks = superuser
            .expect("a connection")
            .query("SELECT webhook_id FROM webhooks ORDER BY place", &[])
            .await
            .expect("the webhooks");
        let relay = PgWebhookRelay::new(database.plan("saffui_relay"), Duration::from_secs(15));

        for (webhook, to) in webhooks.iter().zip([2, 10_003, 10_004, 3]) {
            let claimed = relay.claim_webhook(&hold(webhook.get(0))).await;
            let Ok(Claimed::Webhook(claimed)) = claimed else {
                panic!("a webhook, for {to}");
            };
            assert_eq!(claimed.cursor, to);
        }
    }

    /// The cursor, failures, stop, rank that fails and signals taken of the one
    /// delivery after two claims: one that took its snapshot first and waits before it
    /// locks the row, as `claim` is, and one that takes the webhook meanwhile
    /// and settles it as `settled`. `asked` plants the requests, by the events
    /// at 19 and 20, of `kinds`.
    async fn race_two_claims(
        claim: &str,
        (kinds, cursor): ([&str; 2], i64),
        asked: &str,
        settled: &[Settlement],
    ) -> (i64, i16, Option<String>, Option<i64>, i32) {
        let [first, second] = kinds;
        let asked = format!(
            "UPDATE audit_events SET envelope = convert_to(
                '{{\"id\":\"00000000-0000-0000-0000-000000000000\",\"kind\":\"'
                || CASE seq WHEN 19 THEN '{first}' ELSE '{second}' END
                || '\",\"ts\":\"2026-01-01T00:00:00Z\",\"payload\":{{'
                || '\"after\":3,\"rank\":7,\"webhook_id\":\"'
                || (SELECT webhook_id FROM webhooks) || '\"}}}}', 'UTF8') WHERE seq > 18;
            {asked}"
        );
        let database = fill_realm(20, &[cursor], &asked).await;
        let plan = database.plan("saffui_relay");
        let observer = plan.connect_directly().await.expect("a connection");
        observer
            .execute("SELECT pg_advisory_lock($1)", &[&PAUSE])
            .await
            .expect("the lock that holds the claim");
        let webhook: Uuid = observer
            .query_one("SELECT webhook_id FROM public.webhooks", &[])
            .await
            .expect("a webhook")
            .get(0);
        let first = hold(webhook);
        let key = first.key;
        let late = plan.connect_directly().await.expect("a connection");
        let pid: i32 = late
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .expect("a session")
            .get(0);
        let claim = claim.to_owned();
        let claiming = tokio::spawn(async move {
            let (token, hold) = (Uuid::from_u128(2), 75_f64);
            let values: [&(dyn ToSql + Sync); 7] = [
                &key.tenant,
                &key.realm,
                &key.webhook,
                &token,
                &hold,
                &MOST_REPLAYS_READ,
                &WINDOW_RANKS,
            ];
            let typed: Vec<_> = values
                .into_iter()
                .zip(CLAIM.types.iter().cloned())
                .collect();
            late.query_typed(&claim, &typed)
                .await
                .expect("a claim")
                .len()
        });
        assert!(
            wait_for_the_pause(&observer, pid, &claiming).await,
            "the claim waits"
        );
        let relay = PgWebhookRelay::new(plan.clone(), Duration::from_secs(15));
        let Ok(Claimed::Webhook(claimed)) = relay.claim_webhook(&first).await else {
            panic!("a webhook");
        };
        for settlement in settled {
            let settled = relay.settle_webhook(&claimed, *settlement).await;
            let held = !matches!(settled, Err(_) | Ok(Settled::ClaimLost));
            assert!(held, "{settled:?}");
        }
        observer
            .execute("SELECT pg_advisory_unlock($1)", &[&PAUSE])
            .await
            .expect("the claim let go");
        assert_eq!(claiming.await.expect("the late claim"), 1);
        let row = observer
            .query_one(
                "SELECT cursor, failures, disabled_because, failing_rank, signals_taken
                 FROM public.webhook_deliveries",
                &[],
            )
            .await
            .expect("the delivery");
        (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4))
    }

    /// The claim, held between its snapshot and its lock on the row, then the
    /// same that applies what it read, whether it removed it or not.
    fn pause_the_claim(read: &str) -> [String; 2] {
        let anchor = "FOR NO KEY UPDATE SKIP LOCKED";
        assert_eq!(
            CLAIM.text.matches(anchor).count(),
            1,
            "where the row is locked"
        );
        let pause =
            format!("AND EXISTS (SELECT FROM pg_catalog.pg_advisory_xact_lock_shared({PAUSE}))");
        let paused = CLAIM.text.replace(anchor, &format!("{pause} {anchor}"));
        let removed = "FROM judged JOIN done USING (seq) WHERE judged.tied";
        let read = paused.replace(removed, read);
        assert_ne!(read, paused, "the claim applies what it removed");
        [paused, read]
    }

    /// A claim that waits from its snapshot until another took the webhook,
    /// called it and was answered 410 applies nothing of what the other
    /// removed: the cursor went back once, the failures were forgotten once,
    /// and the stop stands. Applied from what it read, it would apply them
    /// again.
    #[tokio::test]
    async fn each_request_is_applied_once_by_the_claim_that_removes_it() {
        let asked = "INSERT INTO webhook_requests
                SELECT tenant_id, realm_id, webhook_id, 19, 'resume', NULL FROM webhooks
                UNION ALL SELECT tenant_id, realm_id, webhook_id, 20, 'replay', 3 FROM webhooks;
            UPDATE webhook_deliveries SET failures = 3, disabled_because = 'failures'";
        let settled = [
            Settlement::Taken {
                cursor: 4,
                status: 204,
                held_for: Some(time::Duration::seconds(75)),
            },
            Settlement::PutOff {
                status: Some(410),
                waits: [time::Duration::ZERO; 9],
                gone: true,
                rank: None,
            },
        ];
        let race = async |claim: &str| {
            let of = (["webhook.enabled", "webhook.replayed"], 20);
            race_two_claims(claim, of, asked, &settled).await
        };
        let [paused, read] = pause_the_claim("FROM judged WHERE judged.tied");
        let once = (4, 1, Some("gone".to_owned()), None, 0);
        assert_eq!(race(&paused).await, once);
        assert_ne!(race(&read).await, once, "applied twice");
    }

    /// A pass a replay covers is removed with it by the claim that applies the
    /// replay, which then gives the webhook back: a claim whose snapshot had
    /// both passes nothing. From what it read, it would pass the rank alone.
    #[tokio::test]
    async fn a_pass_another_claim_removed_passes_nothing() {
        let asked = "UPDATE audit_events SET envelope = convert_to(replace(
                convert_from(envelope, 'UTF8'), '\"after\":3', '\"after\":6'), 'UTF8')
                WHERE seq = 19;
            INSERT INTO webhook_requests
                SELECT tenant_id, realm_id, webhook_id, 19, 'replay', 6 FROM webhooks
                UNION ALL SELECT tenant_id, realm_id, webhook_id, 20, 'pass', 7 FROM webhooks;
            UPDATE webhook_deliveries SET failures = 3, failing_rank = 7";
        let race = async |claim: &str| {
            let of = (["webhook.replayed", "webhook.passed"], 5);
            race_two_claims(claim, of, asked, &[Settlement::Returned]).await
        };
        let [paused, read] = pause_the_claim(
            "FROM judged LEFT JOIN done USING (seq)
             WHERE judged.tied AND (done.seq IS NOT NULL OR judged.kind = 'pass')",
        );
        assert_eq!(race(&paused).await, (5, 0, None, Some(7), 0));
        assert_eq!(race(&read).await, (7, 0, None, None, 0), "the pass alone");
    }

    /// Two nodes read the pass of the third signal of an event: one lets go of
    /// it and has the fourth taken, and the other goes on from the fifth.
    #[tokio::test]
    async fn a_signal_is_passed_once_by_the_claim_that_removes_its_pass() {
        let asked = "UPDATE audit_events SET envelope = convert_to(replace(
                convert_from(envelope, 'UTF8'), '\"rank\":7', '\"rank\":7,\"signal\":2'), 'UTF8')
                WHERE seq = 20;
            INSERT INTO webhook_requests
                SELECT tenant_id, realm_id, webhook_id, 20, 'pass', 7 FROM webhooks;
            UPDATE webhooks SET audience = 'a-receiver';
            UPDATE webhook_deliveries SET failures = 3, failing_rank = 7, signals_taken = 2";
        let settled = [Settlement::PartlyTaken {
            cursor: 6,
            signals_taken: 4,
            status: 202,
            held_for: None,
        }];
        let [paused, _] = pause_the_claim("FROM judged");
        let of = (["token.issued", "webhook.passed"], 6);
        let left = race_two_claims(&paused, of, asked, &settled).await;
        assert_eq!(left, (6, 0, None, None, 4));
    }
}

//! The sending to webhooks, on Postgres, over a link of its own: the one of
//! the outbox is not waited for. Its SQL is constant, and whatever it reads of
//! a realm it reads by the tenant and the realm of the claim: row security
//! does not bind the role, and these are all that keep two realms apart.

use std::time::Duration;

use async_trait::async_trait;
use pgcore::connect::ConnectionPlan;
use saffui_core::events::webhooks::StopReason;
use saffui_core::events::webhooks::deliver::{
    ChainEvent, Claimed, ClaimedWebhook, Examined, Heads, RealmHead, RealmKey, Settled, Settlement,
    WINDOW_RANKS, WebhookClaim, WebhookRelay,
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
/// resume asked of one has it due, and not stopped, whatever its wait. Each
/// row is told as it is after, with the requests that wait for it; none of a
/// realm that is not enabled. A row moved says when.
pub(crate) const EXAMINE: Statement = Statement {
    text: "
    WITH realm AS (
        SELECT head.seq AS head FROM public.audit_chain_heads AS head
        WHERE head.tenant_id = $1 AND head.realm_id = $2
          AND (SELECT realm.enabled FROM public.realms AS realm
               WHERE realm.tenant_id = $1 AND realm.realm_id = $2)
    ), delivery AS MATERIALIZED (
        SELECT delivery.webhook_id, delivery.cursor, delivery.failures, delivery.due_at,
            delivery.due_at <= now() OR delivery.resume_asked AS due,
            delivery.claim_token IS NOT NULL AS claimed,
            coalesce(delivery.claimed_until > now(), false) AS held,
            delivery.disabled_because IS NOT NULL AND NOT delivery.resume_asked AS stopped,
            delivery.replay_after, delivery.resume_asked,
            count(*) FILTER (WHERE delivery.claim_token IS NULL
                AND (delivery.disabled_because IS NULL OR delivery.resume_asked)
                AND delivery.cursor < realm.head) OVER ()
                AS behind,
            webhook.kinds, realm.head
        FROM realm, public.webhook_deliveries AS delivery, public.webhooks AS webhook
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
            CASE WHEN NOT windowed.stopped AND NOT windowed.claimed AND windowed.cursor < windowed.head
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
          AND NOT judged.asks AND judged.cursor < judged.window_end
          AND free.claim_token IS NULL AND free.disabled_because IS NULL
          AND free.cursor = judged.cursor
        ORDER BY free.webhook_id
        FOR NO KEY UPDATE OF free SKIP LOCKED
    ), moved AS (
        UPDATE public.webhook_deliveries AS row SET cursor = judged.window_end, stepped_at = now()
        FROM locked, judged
        WHERE row.tenant_id = $1 AND row.realm_id = $2 AND row.webhook_id = locked.webhook_id
          AND judged.webhook_id = locked.webhook_id
        RETURNING row.webhook_id, row.cursor
    )
    SELECT judged.webhook_id, coalesce(moved.cursor, judged.cursor), moved.cursor IS NOT NULL,
        judged.head, judged.failures,
        CASE WHEN judged.resume_asked THEN now() ELSE judged.due_at END, judged.due,
        judged.claimed, judged.held, judged.stopped, judged.asks, judged.replay_after,
        judged.resume_asked
    FROM judged LEFT JOIN moved ON moved.webhook_id = judged.webhook_id",
    types: &[Type::UUID, Type::UUID, Type::INT8],
};

/// Takes a webhook that is due, by its key, or that a resume was asked of,
/// even stopped. A row another transaction holds, the claim of another node
/// or a change an administrator has not committed, is passed over at once and
/// taken at a later pass: the link, which every realm shares, waits for none.
/// The head is the one this statement sees: every rank up to it committed.
/// A resume asked is applied and forgotten: it forgets the failures, the stop
/// and the wait. A replay asked moves the cursor back to it, never forward,
/// says when, and is bound by the head read here; it waits, alone, while one
/// under way has not reached the head it read. One that moves nothing back is
/// forgotten at once, the bound left as it was. A replay alone takes no
/// webhook that is stopped.
pub(crate) const CLAIM: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries AS delivery
    SET claimed_until = now() + make_interval(secs => $5), claim_token = $4,
        cursor = CASE WHEN delivery.replay_after < delivery.cursor
                           AND (delivery.replay_until IS NULL
                                OR delivery.cursor >= delivery.replay_until)
            THEN delivery.replay_after ELSE delivery.cursor END,
        replay_until = CASE WHEN delivery.replay_after < delivery.cursor
                                 AND (delivery.replay_until IS NULL
                                      OR delivery.cursor >= delivery.replay_until)
            THEN head.seq ELSE delivery.replay_until END,
        stepped_at = CASE WHEN delivery.replay_after < delivery.cursor
                               AND (delivery.replay_until IS NULL
                                    OR delivery.cursor >= delivery.replay_until)
            THEN now() ELSE delivery.stepped_at END,
        replay_after = CASE WHEN delivery.replay_after < delivery.cursor
                                 AND delivery.cursor < delivery.replay_until
            THEN delivery.replay_after END,
        failures = CASE WHEN delivery.resume_asked THEN 0 ELSE delivery.failures END,
        due_at = least(delivery.due_at, now()), disabled_because = NULL, resume_asked = false
    FROM public.audit_chain_heads AS head, public.webhooks AS webhook, public.realms AS realm
    WHERE delivery.tenant_id = $1 AND delivery.realm_id = $2 AND delivery.webhook_id = $3
      AND head.tenant_id = $1 AND head.realm_id = $2
      AND webhook.tenant_id = $1 AND webhook.realm_id = $2 AND webhook.webhook_id = $3
      AND realm.tenant_id = $1 AND realm.realm_id = $2 AND realm.enabled
      AND delivery.start_rank BETWEEN 0 AND head.seq
      AND (delivery.resume_asked
           OR (delivery.disabled_because IS NULL AND delivery.due_at <= now()))
      AND (delivery.claimed_until IS NULL OR delivery.claimed_until <= now())
      AND (delivery.cursor < head.seq OR delivery.replay_after IS NOT NULL
           OR delivery.resume_asked)
      AND delivery.webhook_id = (
          SELECT free.webhook_id FROM public.webhook_deliveries AS free
          WHERE free.tenant_id = $1 AND free.realm_id = $2 AND free.webhook_id = $3
          FOR NO KEY UPDATE SKIP LOCKED)
    RETURNING delivery.cursor, head.seq, realm.name, webhook.sealed_target, webhook.kinds",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID, Type::FLOAT8],
};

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
/// whether or not it ran out, and applies a resume asked since the claim: no
/// failure is left of it, and a replay that waits is kept for the next claim.
/// A cursor that goes to another rank says when.
pub(crate) const TAKE_AND_HOLD: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET cursor = $5, stepped_at = CASE WHEN $5 <> cursor THEN now() ELSE stepped_at END,
        failures = 0, last_status = $6, resume_asked = false,
        claimed_until = now() + make_interval(secs => $7)
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::UUID,
        Type::INT8,
        Type::INT2,
        Type::FLOAT8,
    ],
};

pub(crate) const TAKE_AND_LET_GO: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET cursor = $5, stepped_at = CASE WHEN $5 <> cursor THEN now() ELSE stepped_at END,
        failures = 0, last_status = $6, due_at = now(), resume_asked = false,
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
    ],
};

pub(crate) const SKIP: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET cursor = $5, stepped_at = CASE WHEN $5 <> cursor THEN now() ELSE stepped_at END,
        failures = CASE WHEN resume_asked THEN 0 ELSE failures END,
        due_at = now(), resume_asked = false, claimed_until = NULL, claim_token = NULL
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 AND claim_token = $4
    RETURNING due_at, disabled_because",
    types: &[Type::UUID, Type::UUID, Type::UUID, Type::UUID, Type::INT8],
};

/// The row tells which failure this is, and so how long it waits: a resume
/// asked meanwhile has it count from the first, and only a 410 stops it then.
/// Past the last wait, it is stopped.
pub(crate) const PUT_OFF: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET failures = CASE WHEN resume_asked THEN 1 ELSE LEAST(failures, 9) + 1 END,
        last_status = $5,
        due_at = now() + make_interval(secs => COALESCE(
            ($6::float8[])[CASE WHEN resume_asked THEN 1 ELSE failures + 1 END], 0)),
        disabled_because = CASE WHEN $7 THEN 'gone'
            WHEN failures >= 9 AND NOT resume_asked THEN 'failures' END,
        resume_asked = false, claimed_until = NULL, claim_token = NULL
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
    ],
};

pub(crate) const RETURN: Statement = Statement {
    text: "
    UPDATE public.webhook_deliveries
    SET failures = CASE WHEN resume_asked THEN 0 ELSE failures END, due_at = now(),
        resume_asked = false, claimed_until = NULL, claim_token = NULL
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

/// Who holds a delivery, as a look found it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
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
    /// A resume, with a replay or without.
    Resume,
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
    let found: (bool, bool, bool) = (row.try_get(9)?, row.try_get(7)?, row.try_get(8)?);
    let hold = match found {
        (true, _, _) => Hold::Stopped,
        (false, false, _) => Hold::Free,
        (false, true, true) => Hold::Held,
        (false, true, false) => Hold::RanOut,
    };
    let requests: (Option<i64>, bool) = (row.try_get(11)?, row.try_get(12)?);
    let asked = match requests {
        (_, true) => Asked::Resume,
        (Some(_), false) => Asked::Replay,
        (None, false) => Asked::Nothing,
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
/// due now.
fn judge_realm(realm: RealmKey, rows: &[Looked]) -> Examined {
    let Some(head) = rows.first().map(|row| row.head) else {
        return Examined::default();
    };
    let due = rows.iter().filter(|row| {
        let to_send = match row.hold {
            Hold::Stopped | Hold::Held => false,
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
            failing: row.failures > 0 && row.asked != Asked::Resume,
            due_at: row.due_at,
            cursor: row.cursor,
        })
        .collect();
    due.sort_unstable_by_key(|due| due.key);
    let clean = rows.iter().all(|row| {
        let free = row.hold == Hold::Free && row.asked == Asked::Nothing;
        row.hold == Hold::Stopped || (free && row.cursor == head)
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
        let name: String = row.try_get(2)?;
        let claimed = (row.try_get(0)?, row.try_get(1)?);
        Ok((claimed, name, row.try_get(3)?, row.try_get(4)?))
    };
    let ((cursor, head), name, sealed_target, kinds) =
        read(row).map_err(|_| "a column that does not decode")?;
    Ok(ClaimedWebhook {
        key: claim.key,
        token: claim.token,
        cursor,
        head,
        realm_name: RealmName::parse(&name).map_err(|_| "the name of its realm")?,
        sealed_target,
        kinds,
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

    async fn examine_realm(&self, realm: RealmKey) -> Result<Examined, StorageError> {
        let (rows, spent) = self
            .link
            .read_rows_timed(&EXAMINE, &[&realm.tenant, &realm.realm, &WINDOW_RANKS])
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
                ],
            )
            .await?;
        let Some(row) = claimed.first() else {
            return Ok(Claimed::Nothing);
        };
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
        let store = |status: u16| i16::try_from(status).map_err(|_| StorageError::Failed);
        match settlement {
            Settlement::Taken {
                cursor,
                status,
                held_for: Some(held_for),
            } => {
                let (status, held_for) = (store(status)?, held_for.as_seconds_f64());
                let values = [&held[..], &[&cursor, &status, &held_for]].concat();
                self.settle_row(&TAKE_AND_HOLD, &values).await
            }
            Settlement::Taken {
                cursor,
                status,
                held_for: None,
            } => {
                let status = store(status)?;
                let values = [&held[..], &[&cursor, &status]].concat();
                self.settle_row(&TAKE_AND_LET_GO, &values).await
            }
            Settlement::Skipped { cursor } => {
                let values = [&held[..], &[&cursor]].concat();
                self.settle_row(&SKIP, &values).await
            }
            Settlement::PutOff {
                status,
                waits,
                gone,
            } => {
                let status = status.map(store).transpose()?;
                let waits = waits.map(time::Duration::as_seconds_f64).to_vec();
                let values = [&held[..], &[&status, &waits, &gone]].concat();
                self.settle_row(&PUT_OFF, &values).await
            }
            Settlement::Returned => self.settle_row(&RETURN, &held).await,
        }
    }

    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        self.link.read_data_key(tenant, realm).await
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

    use super::{
        CLAIM, Claimed, ENVELOPE_MAX_BYTES, EXAMINE, FIND_HEADS, PUT_OFF, PgWebhookRelay,
        READ_EVENTS, RETURN, RealmKey, RelayLink, SKIP, Settlement, Statement, StorageError,
        TAKE_AND_HOLD, TAKE_AND_LET_GO, WINDOW_RANKS, WebhookClaim, WebhookRelay,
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
        let claim = read(&CLAIM);
        for table in ["head", "webhook", "realm", "delivery", "free"] {
            let named = format!("{table}.tenant_id = $1 AND {table}.realm_id = $2");
            assert!(claim.contains(&named), "{table}: {claim}");
        }
        let examine = read(&EXAMINE);
        for table in [
            "head", "realm", "delivery", "webhook", "event", "free", "row",
        ] {
            let named = format!("{table}.tenant_id = $1 AND {table}.realm_id = $2");
            assert!(examine.contains(&named), "{table}: {examine}");
        }
        for statement in [FIND_HEADS, EXAMINE, CLAIM, READ_EVENTS, PUT_OFF] {
            let statement = read(&statement);
            for word in statement.split(' ') {
                for table in ["webhooks", "webhook_deliveries", "realms", "audit_events"] {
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

    /// Ten thousand webhooks of five hundred realms, and the events of some of
    /// them, with statistics or without.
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
            let (hold, cursor, status) = (75_f64, 5_i64, 204_i16);
            let (none, gone, waits) = (None::<i16>, false, vec![1_f64; 9]);
            let owned: [&(dyn ToSql + Sync); 4] = [&tenant, &realm, &id, &id];
            let claim: [&(dyn ToSql + Sync); 5] = [&tenant, &realm, &id, &id, &hold];
            for (statement, more) in [
                (
                    TAKE_AND_HOLD,
                    &[&cursor as &(dyn ToSql + Sync), &status, &hold][..],
                ),
                (TAKE_AND_LET_GO, &[&cursor, &status]),
                (SKIP, &[&cursor]),
                (PUT_OFF, &[&none, &waits, &gone]),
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

    /// How many events a look at the realm `fill_realm` writes reads.
    async fn count_events_a_look_reads(head: i64, cursors: &[i64], change: &str) -> f64 {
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
            .replace("$3", &format!("{WINDOW_RANKS}::int8"));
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
        let read = count_events_a_look_reads(200_010, &[1, 190_010], &failing).await;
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
        let read = count_events_a_look_reads(210_000, &cursors, "SELECT 1").await;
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
                .query(&paused_look, &[&tenant, &realm, &WINDOW_RANKS])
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
        let asked = format!(
            "UPDATE webhook_deliveries SET disabled_because = 'gone', resume_asked = true
             {AT_PLACE} = 1"
        );
        let database = fill_realm(10_010, &[10, 10], &asked).await;
        let plan = database.plan("saffui_relay");
        let looker = plan.connect_directly().await.expect("a connection");
        let tenant: Uuid = TENANT.parse().expect("a tenant");
        let realm: Uuid = REALM.parse().expect("a realm");
        looker.batch_execute("BEGIN").await.expect("a transaction");
        let rows = looker
            .query(EXAMINE.text, &[&tenant, &realm, &WINDOW_RANKS])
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
        let read = count_events_a_look_reads(30_003, &cursors, &change).await;
        let window = i32::try_from(WINDOW_RANKS).map(f64::from);
        assert!((read - window.expect("a few")).abs() < 1.0, "{read}");
    }

    /// One stopped and asked to go on is behind as the others are: it takes
    /// its share of the window.
    #[tokio::test]
    async fn a_look_shares_its_window_with_one_stopped_and_asked_to_go_on() {
        let asked = format!(
            "UPDATE webhook_deliveries SET disabled_because = 'gone', resume_asked = true
             {AT_PLACE} = 1"
        );
        let read = count_events_a_look_reads(20_003, &[3, 3], &asked).await;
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
        let read = count_events_a_look_reads(10_001, &[1, 1, 1, 10_001], &change).await;
        assert!(read < 1.0, "{read}");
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

            let examined = relay.examine_realm(realm).await;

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
            let plan = explain(&database, &EXAMINE, &[&tenant, &realm, &WINDOW_RANKS]).await;
            assert!(!plan.contains("Seq Scan"), "{analyzed}: {plan}");
            for key in [
                "webhook_deliveries_pkey",
                "audit_chain_heads_pkey",
                "audit_events_pkey",
                "webhooks_pkey",
            ] {
                assert!(plan.contains(key), "{analyzed}: {plan}");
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
        let examined = relay.examine_realm(realm).await.expect("a look");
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
        let key = relay.read_data_key(realm.tenant, realm.realm).await;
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
}

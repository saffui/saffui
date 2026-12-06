use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::outbox::read_clock;
use super::{MemoryStorage, State, lock};
use crate::events::relay::Relay;
use crate::events::webhooks::deliver::{
    ChainEvent, Claimed, ClaimedWebhook, Examined, Heads, RealmHead, RealmKey, Settled, Settlement,
    WINDOW_RANKS, WebhookClaim, WebhookRelay,
};
use crate::events::webhooks::turns::{DueWebhook, WebhookKey};
use crate::events::webhooks::{DeliveryState, MOST_FAILURES, StopReason};
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::StorageError;
use crate::testkit::contract::deliveries::{DeliveryRow, Ledger};

/// How the sending to a webhook goes, as the double keeps it.
#[derive(Clone, Debug)]
pub(crate) struct KeptDelivery {
    pub(crate) tenant: Uuid,
    pub(crate) cursor: i64,
    /// Where its cursor started, which it never goes back past.
    pub(crate) start_rank: i64,
    /// A replay asked for, until a claim takes it.
    pub(crate) replay_after: Option<i64>,
    pub(crate) failures: u8,
    pub(crate) due_at: OffsetDateTime,
    /// Until when, and under which token.
    pub(crate) claim: Option<(OffsetDateTime, Uuid)>,
    pub(crate) last_status: Option<u16>,
    pub(crate) stopped: Option<StopReason>,
}

impl KeptDelivery {
    pub(crate) fn start(tenant: Uuid, cursor: i64, now: OffsetDateTime) -> Self {
        Self {
            tenant,
            cursor,
            start_rank: cursor,
            replay_after: None,
            failures: 0,
            due_at: now,
            claim: None,
            last_status: None,
            stopped: None,
        }
    }

    pub(crate) fn show(&self) -> DeliveryState {
        let waits = self.failures > 0 && self.stopped.is_none();
        DeliveryState {
            stopped: self.stopped,
            failures: self.failures,
            last_status: self.last_status,
            next_attempt_at: waits.then_some(self.due_at),
        }
    }

    fn is_due(&self, now: OffsetDateTime) -> bool {
        let held = self.claim.is_some_and(|(until, _)| until > now);
        self.stopped.is_none() && self.due_at <= now && !held
    }

    fn settle(&mut self, settlement: Settlement, now: OffsetDateTime) -> Settled {
        match settlement {
            Settlement::Taken {
                cursor,
                status,
                held_for,
            } => {
                self.cursor = cursor;
                self.failures = 0;
                self.last_status = Some(status);
                match (held_for, &mut self.claim) {
                    (Some(held_for), Some((until, _))) => *until = now + held_for,
                    _ => self.let_go(now),
                }
            }
            Settlement::Skipped { cursor } => {
                self.cursor = cursor;
                self.let_go(now);
            }
            Settlement::PutOff {
                status,
                waits,
                gone,
            } => {
                let wait = waits.get(usize::from(self.failures)).copied();
                self.failures = self.failures.saturating_add(1).min(MOST_FAILURES);
                self.last_status = status;
                self.let_go(now + wait.unwrap_or_default());
                let failed_enough = wait.is_none().then_some(StopReason::Failures);
                self.stopped = gone.then_some(StopReason::Gone).or(failed_enough);
            }
            Settlement::Returned => self.let_go(now),
        }
        match self.stopped {
            Some(reason) => Settled::Stopped(reason),
            None => Settled::Written {
                due_at: self.due_at,
            },
        }
    }

    fn let_go(&mut self, due_at: OffsetDateTime) {
        self.claim = None;
        self.due_at = due_at;
    }
}

impl State {
    /// The last rank of the chain of a realm, or none for one without events.
    pub(super) fn find_head(&self, realm: Uuid) -> Option<i64> {
        self.audit
            .get(&realm)
            .and_then(|chain| chain.last())
            .map(|last| last.seq)
    }

    /// Whether more was written in the chain of an enabled realm than what a
    /// webhook of it was sent, or a replay of it waits.
    fn has_more(&self, key: WebhookKey, kept: &KeptDelivery) -> bool {
        let enabled = self
            .realms
            .get(&key.realm)
            .is_some_and(|realm| realm.enabled);
        enabled
            && self
                .find_head(key.realm)
                .is_some_and(|head| kept.cursor < head || kept.replay_after.is_some())
    }

    /// The delivery of a webhook, as long as its token is this one.
    fn find_held(&mut self, claimed: &ClaimedWebhook) -> Option<&mut KeptDelivery> {
        let key = claimed.key;
        self.webhook_deliveries
            .get_mut(&(key.realm, key.webhook))
            .filter(|kept| kept.tenant == key.tenant)
            .filter(|kept| kept.claim.is_some_and(|(_, token)| token == claimed.token))
    }
}

impl MemoryStorage {
    /// Lets the claim of one webhook run out now, as time passing would, and
    /// no other: for a test that plays a model step by step.
    pub fn run_out_claim(&self, webhook: Uuid) {
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let kept = state.webhook_deliveries.iter_mut();
        for (_, kept) in kept.filter(|((_, known), _)| *known == webhook) {
            if let Some((until, _)) = kept.claim.as_mut() {
                *until = now;
            }
        }
    }

    /// Makes one webhook due now, and no other.
    pub fn make_due(&self, webhook: Uuid) {
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let kept = state.webhook_deliveries.iter_mut();
        for (_, kept) in kept.filter(|((_, known), _)| *known == webhook) {
            kept.due_at = now;
        }
    }

    /// Whether a webhook is due later than now.
    #[must_use]
    pub fn is_waiting(&self, webhook: Uuid) -> bool {
        let now = read_clock(&self.clock);
        let state = lock(&self.state);
        let mut kept = state.webhook_deliveries.iter();
        kept.any(|((_, known), kept)| *known == webhook && kept.due_at > now)
    }

    /// The last rank of the chain of a realm.
    #[must_use]
    pub fn read_head(&self, realm: Uuid) -> Option<i64> {
        lock(&self.state).find_head(realm)
    }

    /// The webhooks of a realm that are not stopped and are behind its head,
    /// in the order of their identifiers.
    #[must_use]
    pub fn list_behind(&self, realm: Uuid) -> Vec<Uuid> {
        let state = lock(&self.state);
        let head = state.find_head(realm).unwrap_or(0);
        let behind = state
            .webhook_deliveries
            .iter()
            .filter(|((of, _), kept)| *of == realm && kept.stopped.is_none() && kept.cursor < head);
        let mut behind: Vec<Uuid> = behind.map(|((_, webhook), _)| *webhook).collect();
        behind.sort_unstable();
        behind
    }

    /// How the sending to a webhook goes, in whichever realm.
    #[must_use]
    pub fn read_delivery(&self, webhook: Uuid) -> Option<DeliveryRow> {
        let now = read_clock(&self.clock);
        lock(&self.state)
            .webhook_deliveries
            .iter()
            .find(|((_, known), _)| *known == webhook)
            .map(|(_, kept)| DeliveryRow {
                cursor: kept.cursor,
                failures: kept.failures,
                token: kept.claim.map(|(_, token)| token),
                held: kept.claim.is_some_and(|(until, _)| until > now),
                stopped: kept.stopped,
                replay_after: kept.replay_after,
            })
    }
}

#[async_trait]
impl Ledger for MemoryStorage {
    async fn read_row(&self, webhook: Uuid) -> Option<DeliveryRow> {
        self.read_delivery(webhook)
    }

    async fn disable_realm(&self, realm: Uuid) {
        if let Some(kept) = lock(&self.state).realms.get_mut(&realm) {
            kept.enabled = false;
        }
    }
}

/// The sending works on what committed: the state the units of work share.
#[async_trait]
impl WebhookRelay for MemoryStorage {
    async fn find_heads(&self, after: Option<RealmKey>, most: u32) -> Result<Heads, StorageError> {
        self.check_reachable()?;
        let state = lock(&self.state);
        let mut keys: Vec<RealmKey> = state
            .webhook_deliveries
            .iter()
            .map(|((realm, _), kept)| RealmKey {
                tenant: kept.tenant,
                realm: *realm,
            })
            .filter(|key| after.is_none_or(|after| *key > after))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        // As Postgres does: one disabled, or without a head, counts.
        keys.truncate(usize::try_from(most).unwrap_or(usize::MAX));
        let next = (keys.len() == usize::try_from(most).unwrap_or(usize::MAX))
            .then(|| keys.last().copied())
            .flatten();
        let enabled = |key: &RealmKey| {
            let realm = state.realms.get(&key.realm);
            realm.is_some_and(|realm| realm.enabled && realm.tenant.as_uuid() == key.tenant)
        };
        let heads: Vec<RealmHead> = keys
            .into_iter()
            .filter(enabled)
            .filter_map(|key| {
                let head = state.find_head(key.realm)?;
                Some(RealmHead { key, head })
            })
            .collect();
        Ok(Heads {
            heads,
            next,
            spent: std::time::Duration::ZERO,
        })
    }

    async fn examine_realm(&self, key: RealmKey) -> Result<Examined, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let enabled = state
            .realms
            .get(&key.realm)
            .is_some_and(|realm| realm.enabled && realm.tenant.as_uuid() == key.tenant);
        let Some(head) = state.find_head(key.realm).filter(|_| enabled) else {
            return Ok(Examined::default());
        };
        let of_realm = |(realm, _): &(Uuid, Uuid), kept: &KeptDelivery| {
            *realm == key.realm && kept.tenant == key.tenant
        };
        let behind = state
            .webhook_deliveries
            .iter()
            .filter(|(id, kept)| of_realm(id, kept))
            .filter(|(_, kept)| {
                kept.claim.is_none() && kept.stopped.is_none() && kept.cursor < head
            })
            .count();
        if !state
            .webhook_deliveries
            .iter()
            .any(|(id, kept)| of_realm(id, kept))
        {
            return Ok(Examined::default());
        }
        // Those behind share the ranks of a look, a rank each at least.
        let share = (WINDOW_RANKS / i64::try_from(behind.max(1)).unwrap_or(i64::MAX)).max(1);
        let kinds_of: Vec<(i64, String)> = state
            .audit
            .get(&key.realm)
            .into_iter()
            .flatten()
            .filter_map(|event| {
                let read = serde_json::from_slice::<serde_json::Value>(&event.envelope).ok()?;
                Some((event.seq, read["kind"].as_str()?.to_owned()))
            })
            .collect();
        let asks: Vec<(Uuid, Vec<String>)> = state
            .webhooks
            .get(&key.realm)
            .into_iter()
            .flat_map(std::collections::BTreeMap::values)
            .map(|(webhook, _)| (webhook.id, webhook.kinds.clone()))
            .collect();
        let mut examined = Examined {
            head: Some(head),
            ..Examined::default()
        };
        for ((realm, webhook), kept) in &mut state.webhook_deliveries {
            if *realm != key.realm || kept.tenant != key.tenant {
                continue;
            }
            let replaying = kept.replay_after.is_some();
            if kept.stopped.is_some() || (kept.cursor >= head && !replaying) {
                continue;
            }
            let end = kept.cursor.saturating_add(share).min(head);
            let kinds = asks
                .iter()
                .find(|(id, _)| id == webhook)
                .map(|(_, kinds)| kinds);
            let asked = kinds_of.iter().any(|(seq, kind)| {
                *seq > kept.cursor && *seq <= end && kinds.is_some_and(|kinds| kinds.contains(kind))
            });
            let due = kept.due_at <= now;
            let told = DueWebhook {
                key: WebhookKey {
                    tenant: key.tenant,
                    realm: key.realm,
                    webhook: *webhook,
                },
                failing: kept.failures > 0,
                due_at: kept.due_at,
            };
            match kept.claim {
                None if !asked => {
                    examined.moved += u32::from(kept.cursor < end);
                    kept.cursor = kept.cursor.max(end);
                    // Still behind, its claim goes on window after window; at
                    // the head, a replay waits for one.
                    if (end < head || replaying) && due {
                        examined.due.push(told);
                    }
                }
                Some((until, _)) if until > now => {}
                _ if due => examined.due.push(told),
                _ => {}
            }
        }
        examined.clean = state
            .webhook_deliveries
            .iter()
            .filter(|((realm, _), kept)| *realm == key.realm && kept.tenant == key.tenant)
            .all(|(_, kept)| {
                let free = kept.claim.is_none() && kept.replay_after.is_none();
                kept.stopped.is_some() || (kept.cursor == head && free)
            });
        examined.due.sort_by_key(|due| due.key);
        Ok(examined)
    }

    async fn claim_webhook(&self, claim: &WebhookClaim) -> Result<Claimed, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let key = claim.key;
        let Some(kept) = state
            .webhook_deliveries
            .get(&(key.realm, key.webhook))
            .filter(|kept| kept.tenant == key.tenant)
            .filter(|kept| kept.is_due(now) && state.has_more(key, kept))
        else {
            return Ok(Claimed::Nothing);
        };
        let webhooks = state.webhooks.get(&key.realm);
        let webhook = webhooks
            .into_iter()
            .flat_map(std::collections::BTreeMap::values)
            .find(|(webhook, _)| webhook.id == key.webhook);
        let (Some((webhook, sealed)), Some(realm), Some(head)) = (
            webhook,
            state.realms.get(&key.realm),
            state.find_head(key.realm),
        ) else {
            return Ok(Claimed::Nothing);
        };
        // Back to a replay that waits, never forward, and it is taken.
        let cursor = kept
            .replay_after
            .map_or(kept.cursor, |after| after.min(kept.cursor));
        let claimed = ClaimedWebhook {
            key,
            token: claim.token,
            cursor,
            head,
            realm_name: realm.name.clone(),
            sealed_target: sealed.clone(),
            kinds: webhook.kinds.clone(),
        };
        if let Some(kept) = state.webhook_deliveries.get_mut(&(key.realm, key.webhook)) {
            kept.claim = Some((now + claim.held_for, claim.token));
            kept.cursor = cursor;
            kept.replay_after = None;
        }
        Ok(Claimed::Webhook(claimed))
    }

    async fn read_events(
        &self,
        claimed: &ClaimedWebhook,
        last: i64,
        most: u32,
    ) -> Result<Vec<ChainEvent>, StorageError> {
        self.check_reachable()?;
        let state = lock(&self.state);
        let of_its_tenant = state
            .realms
            .get(&claimed.key.realm)
            .is_some_and(|realm| realm.tenant.as_uuid() == claimed.key.tenant);
        let chain = state
            .audit
            .get(&claimed.key.realm)
            .filter(|_| of_its_tenant);
        let is_asked_for = |envelope: &[u8]| {
            serde_json::from_slice::<serde_json::Value>(envelope).is_ok_and(|read| {
                claimed
                    .kinds
                    .iter()
                    .any(|kind| read["kind"] == kind.as_str())
            })
        };
        Ok(chain
            .into_iter()
            .flatten()
            .filter(|event| event.seq > claimed.cursor && event.seq <= last)
            .filter(|event| is_asked_for(&event.envelope))
            .take(usize::try_from(most).unwrap_or(usize::MAX))
            .map(|event| ChainEvent {
                seq: event.seq,
                envelope: Some(event.envelope.clone()),
            })
            .collect())
    }

    async fn settle_webhook(
        &self,
        claimed: &ClaimedWebhook,
        settlement: Settlement,
    ) -> Result<Settled, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        Ok(match state.find_held(claimed) {
            Some(kept) => kept.settle(settlement, now),
            None => Settled::ClaimLost,
        })
    }

    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        Relay::read_data_key(self, tenant, realm).await
    }
}

use std::collections::HashMap;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::outbox::read_clock;
use super::{MemoryStorage, State, lock};
use crate::events::relay::Relay;
use crate::events::webhooks::deliver::{
    ChainEvent, Claimed, ClaimedWebhook, Examined, Heads, RealmHead, RealmKey, Sent, Settled,
    Settlement, WINDOW_RANKS, WebhookClaim, WebhookRelay,
};
use crate::events::webhooks::turns::{DueWebhook, WebhookKey};
use crate::events::webhooks::{DeliveryProgress, DeliveryState, MOST_FAILURES, StopReason};
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::StorageError;
use crate::testkit::contract::deliveries::{DeliveryRow, Ledger};

/// How the sending to a webhook goes, as the double keeps it.
#[derive(Clone, Debug)]
pub(crate) struct KeptDelivery {
    pub(crate) tenant: Uuid,
    pub(crate) cursor: i64,
    /// The signals taken or passed of the first event it asks for after it.
    pub(crate) signals_taken: u32,
    /// Where its cursor started, which it never goes back past.
    pub(crate) start_rank: i64,
    /// A replay that waits for the one under way, until a claim takes it.
    pub(crate) replay_after: Option<i64>,
    /// The head the last replay that moved the cursor back read.
    pub(crate) replay_until: Option<i64>,
    /// When the cursor last went to another rank.
    pub(crate) stepped_at: Option<OffsetDateTime>,
    pub(crate) failures: u8,
    pub(crate) due_at: OffsetDateTime,
    /// Until when, and under which token.
    pub(crate) claim: Option<(OffsetDateTime, Uuid)>,
    pub(crate) last_status: Option<u16>,
    pub(crate) stopped: Option<StopReason>,
    /// The rank its receiver refused last, until an attempt settles it.
    pub(crate) failing_rank: Option<i64>,
}

impl KeptDelivery {
    pub(crate) fn start(tenant: Uuid, cursor: i64, now: OffsetDateTime) -> Self {
        Self {
            tenant,
            cursor,
            signals_taken: 0,
            start_rank: cursor,
            replay_after: None,
            replay_until: None,
            stepped_at: None,
            failures: 0,
            due_at: now,
            claim: None,
            last_status: None,
            stopped: None,
            failing_rank: None,
        }
    }

    /// Whether it fails at `rank`, and may pass it as it is now.
    pub(crate) fn admits_pass(&self, rank: i64) -> bool {
        self.failing_rank == Some(rank)
            && self.cursor < rank
            && self.stopped != Some(StopReason::Gone)
    }

    /// Whether the claim that takes a replay after `after` passes `rank`: not
    /// when that replay sends it again. What a relay of the version before
    /// leaves is not judged: the double never holds it.
    fn passes(&self, rank: i64, after: Option<i64>) -> bool {
        let waits = self.replay_until.is_some_and(|until| self.cursor < until)
            && after.is_some_and(|after| after < self.cursor);
        let covered = after.is_some_and(|after| after < rank) && !waits;
        self.admits_pass(rank) && !covered
    }

    pub(crate) fn show(&self, now: OffsetDateTime) -> DeliveryState {
        let waits = self.due_at > now && self.stopped.is_none();
        DeliveryState {
            stopped: self.stopped,
            failures: self.failures,
            last_status: self.last_status,
            next_attempt_at: waits.then_some(self.due_at),
        }
    }

    /// As the list reads it: the lowest replay of the column and of the
    /// requests, and whether a request waits.
    pub(crate) fn show_progress(&self, head: i64, asked: &[KeptAsk]) -> DeliveryProgress {
        DeliveryProgress {
            start_rank: self.start_rank,
            reached_rank: self.cursor,
            head_rank: head,
            stepped_at: self.stepped_at,
            replay_after: find_lowest(self.replay_after, asked),
            replaying_until: DeliveryProgress::find_replaying_until(self.cursor, self.replay_until),
            resume_asked: starts_again(asked),
            failing_rank: self.failing_rank,
            pass_asked: find_pass(asked).is_some(),
        }
    }

    /// Moves the cursor and the signals taken after it, and says when if one
    /// of the two changed.
    fn step(&mut self, cursor: i64, signals_taken: u32, now: OffsetDateTime) {
        if (cursor, signals_taken) != (self.cursor, self.signals_taken) {
            self.stepped_at = Some(now);
        }
        (self.cursor, self.signals_taken) = (cursor, signals_taken);
    }

    fn is_claimed(&self, now: OffsetDateTime) -> bool {
        self.claim.is_some_and(|(until, _)| until > now)
    }

    fn take(&mut self, status: u16, held_for: Option<time::Duration>, now: OffsetDateTime) {
        self.failing_rank = None;
        self.failures = 0;
        self.last_status = Some(status);
        match (held_for, &mut self.claim) {
            (Some(held_for), Some((until, _))) => *until = now + held_for,
            _ => self.let_go(now),
        }
    }

    fn settle(&mut self, settlement: Settlement, now: OffsetDateTime) -> Settled {
        match settlement {
            Settlement::Taken {
                cursor,
                status,
                held_for,
            } => {
                self.step(cursor, 0, now);
                self.take(status, held_for, now);
            }
            Settlement::PartlyTaken {
                cursor,
                signals_taken,
                status,
                held_for,
            } => {
                self.step(cursor, signals_taken, now);
                self.take(status, held_for, now);
            }
            Settlement::Skipped { cursor } => {
                self.step(cursor, 0, now);
                self.failing_rank = None;
                self.let_go(now);
            }
            Settlement::PutOff {
                status,
                waits,
                gone,
                rank,
            } => {
                self.failing_rank = rank;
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

/// A request that waits for the next claim of a webhook, as the double keeps
/// it: at the rank of the event that asked for it.
#[derive(Clone, Debug)]
pub(crate) struct KeptRequest {
    pub(crate) realm: Uuid,
    pub(crate) webhook: Uuid,
    pub(crate) seq: i64,
    pub(crate) ask: KeptAsk,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeptAsk {
    Resume,
    /// From after this rank.
    Replay(i64),
    /// Of this rank alone.
    Pass(i64),
}

/// The lowest of a replay in the column and of those asked.
fn find_lowest(column: Option<i64>, asked: &[KeptAsk]) -> Option<i64> {
    let replays = asked.iter().filter_map(|ask| match ask {
        KeptAsk::Resume | KeptAsk::Pass(_) => None,
        KeptAsk::Replay(after) => Some(*after),
    });
    replays.chain(column).min()
}

pub(crate) fn find_pass(asked: &[KeptAsk]) -> Option<i64> {
    asked.iter().find_map(|ask| match ask {
        KeptAsk::Pass(rank) => Some(*rank),
        KeptAsk::Resume | KeptAsk::Replay(_) => None,
    })
}

/// Whether one of these has a stopped webhook go on: a resume or a replay.
pub(crate) fn starts_again(asked: &[KeptAsk]) -> bool {
    let is_pass = |ask: &KeptAsk| matches!(ask, KeptAsk::Pass(_));
    asked.iter().any(|ask| !is_pass(ask))
}

impl State {
    /// What waits for the next claim of a webhook.
    pub(super) fn list_asked(&self, realm: Uuid, webhook: Uuid) -> Vec<KeptAsk> {
        let of_it = |kept: &&KeptRequest| kept.realm == realm && kept.webhook == webhook;
        let asked = self.webhook_requests.iter().filter(of_it);
        asked.map(|kept| kept.ask).collect()
    }

    /// The deliveries a resume or a replay waits for.
    fn list_requested(&self) -> Vec<(Uuid, Uuid)> {
        self.webhook_deliveries
            .keys()
            .filter(|(realm, webhook)| starts_again(&self.list_asked(*realm, *webhook)))
            .copied()
            .collect()
    }

    /// The deliveries a pass to judge waits for, and whether each applies:
    /// none that a 410 stopped.
    fn list_passes(&self) -> HashMap<(Uuid, Uuid), bool> {
        let judged = self.webhook_deliveries.iter().filter_map(|(id, kept)| {
            let rank = find_pass(&self.list_asked(id.0, id.1))?;
            let judged = kept.stopped != Some(StopReason::Gone);
            judged.then(|| (*id, kept.admits_pass(rank)))
        });
        judged.collect()
    }

    /// The webhooks of a realm a look for `sent` leaves out: those without an
    /// audience, when nothing is sent to the webhooks.
    fn list_left_out(&self, realm: Uuid, sent: Sent) -> Vec<Uuid> {
        if sent == Sent::Everything {
            return Vec::new();
        }
        self.webhooks
            .get(&realm)
            .into_iter()
            .flat_map(std::collections::BTreeMap::values)
            .filter(|(webhook, _)| webhook.audience.is_none())
            .map(|(webhook, _)| webhook.id)
            .collect()
    }

    /// Whether every delivery of a realm that is not stopped or left out is
    /// at `head`, held by nobody, with nothing waiting for it.
    fn judge_realm_clean(&self, key: RealmKey, head: i64, left_out: &[Uuid]) -> bool {
        let (requested, passes) = (self.list_requested(), self.list_passes());
        self.webhook_deliveries
            .iter()
            .filter(|((realm, _), kept)| *realm == key.realm && kept.tenant == key.tenant)
            .all(|(id, kept)| {
                let waits = requested.contains(id) || passes.contains_key(id);
                let free = kept.claim.is_none() && kept.replay_after.is_none() && !waits;
                left_out.contains(&id.1)
                    || (kept.stopped.is_some() && !waits)
                    || (kept.cursor == head && free)
            })
    }

    /// The kind of each event of the chain of a realm, by its rank.
    fn list_kinds(&self, realm: Uuid) -> Vec<(i64, String)> {
        let chain = self.audit.get(&realm).into_iter().flatten();
        let read = chain.filter_map(|event| {
            let read = serde_json::from_slice::<serde_json::Value>(&event.envelope).ok()?;
            Some((event.seq, read["kind"].as_str()?.to_owned()))
        });
        read.collect()
    }

    /// The signal the pass that waits for a webhook names, as the event that
    /// asks for it says: none of a webhook that is no signal stream.
    fn find_passed_signal(&self, key: WebhookKey) -> Option<u64> {
        let of_it = |kept: &&KeptRequest| {
            (kept.realm, kept.webhook) == (key.realm, key.webhook)
                && matches!(kept.ask, KeptAsk::Pass(_))
        };
        let seq = self.webhook_requests.iter().find(of_it)?.seq;
        let chain = self.audit.get(&key.realm)?;
        let event = chain.iter().find(|event| event.seq == seq)?;
        let read = serde_json::from_slice::<serde_json::Value>(&event.envelope).ok()?;
        read["payload"]["signal"].as_u64()
    }

    /// The last rank of the chain of a realm, or none for one without events.
    pub(super) fn find_head(&self, realm: Uuid) -> Option<i64> {
        self.audit
            .get(&realm)
            .and_then(|chain| chain.last())
            .map(|last| last.seq)
    }

    /// Whether a claim of a webhook of an enabled realm may take it: its
    /// start within the chain, and claimed by nobody.
    fn is_open(&self, key: WebhookKey, kept: &KeptDelivery, now: OffsetDateTime) -> bool {
        let enabled = self
            .realms
            .get(&key.realm)
            .is_some_and(|realm| realm.enabled);
        let head = self.find_head(key.realm);
        enabled
            && head.is_some_and(|head| (0..=head).contains(&kept.start_rank))
            && !kept.is_claimed(now)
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
        let state = lock(&self.state);
        state
            .webhook_deliveries
            .iter()
            .find(|((_, known), _)| *known == webhook)
            .map(|((realm, _), kept)| {
                let asked = state.list_asked(*realm, webhook);
                DeliveryRow {
                    cursor: kept.cursor,
                    failures: kept.failures,
                    token: kept.claim.map(|(_, token)| token),
                    held: kept.is_claimed(now),
                    stopped: kept.stopped,
                    replay_after: find_lowest(kept.replay_after, &asked),
                    replay_until: kept.replay_until,
                    stepped_at: kept.stepped_at,
                    resume_asked: starts_again(&asked),
                    failing_rank: kept.failing_rank,
                    pass_asked: find_pass(&asked).is_some(),
                }
            })
    }
}

#[async_trait]
impl Ledger for MemoryStorage {
    async fn read_row(&self, webhook: Uuid) -> Option<DeliveryRow> {
        self.read_delivery(webhook)
    }

    async fn put_off_row(&self, webhook: Uuid, wait: time::Duration) {
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let kept = state.webhook_deliveries.iter_mut();
        for (_, kept) in kept.filter(|((_, known), _)| *known == webhook) {
            kept.due_at = now + wait;
        }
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

    async fn examine_realm(&self, key: RealmKey, sent: Sent) -> Result<Examined, StorageError> {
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
        let (requested, passes) = (state.list_requested(), state.list_passes());
        let stopped = |id: &(Uuid, Uuid), kept: &KeptDelivery| {
            kept.stopped.is_some() && !requested.contains(id)
        };
        let out = state.list_left_out(key.realm, sent);
        let left_out = |webhook: Uuid| out.contains(&webhook);
        let behind = state
            .webhook_deliveries
            .iter()
            .filter(|(id, kept)| of_realm(id, kept) && !left_out(id.1))
            .filter(|(id, kept)| kept.claim.is_none() && !stopped(id, kept) && kept.cursor < head)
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
        let kinds_of = state.list_kinds(key.realm);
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
            if *realm != key.realm || kept.tenant != key.tenant || left_out(*webhook) {
                continue;
            }
            let starts = requested.contains(&(*realm, *webhook));
            let pass = passes.get(&(*realm, *webhook)).copied();
            let waits = starts || pass.is_some();
            let asked_for = kept.replay_after.is_some() || waits;
            if (kept.stopped.is_some() && !waits) || (kept.cursor >= head && !asked_for) {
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
            let due = kept.due_at <= now || waits;
            // As the claim that applies a request leaves it.
            let told = DueWebhook {
                key: WebhookKey {
                    tenant: key.tenant,
                    realm: key.realm,
                    webhook: *webhook,
                },
                failing: kept.failures > 0 && !starts && pass != Some(true),
                due_at: if waits { now } else { kept.due_at },
                cursor: kept.cursor,
            };
            match kept.claim {
                None if !asked => {
                    // A webhook stopped and asked to go on is moved by its claim.
                    if kept.stopped.is_none() {
                        examined.moved += u32::from(kept.cursor < end);
                        kept.step(kept.cursor.max(end), kept.signals_taken, now);
                        kept.failing_rank = kept.failing_rank.filter(|rank| *rank > end);
                    }
                    // Still behind, its claim goes on window after window; at
                    // the head, a request waits for one.
                    if (end < head || asked_for) && due {
                        examined.due.push(told);
                    }
                }
                Some((until, _)) if until > now => {}
                _ if due => examined.due.push(told),
                _ => {}
            }
        }
        examined.clean = state.judge_realm_clean(key, head, &out);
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
        else {
            return Ok(Claimed::Nothing);
        };
        if !state.is_open(key, kept, now) {
            return Ok(Claimed::Nothing);
        }
        // Each request it sees, it removes and judges; the double writes none
        // that is not tied to its event.
        let asked = state.list_asked(key.realm, key.webhook);
        let fresh = starts_again(&asked);
        let after = find_lowest(kept.replay_after, &asked);
        let passed = find_pass(&asked).filter(|rank| kept.passes(*rank, after));
        let signal = state.find_passed_signal(key);
        // A pass alone waits through the stop of a 410.
        let parked = kept.stopped == Some(StopReason::Gone) && !fresh;
        let (Some(head), Some(realm)) = (state.find_head(key.realm), state.realms.get(&key.realm))
        else {
            return Ok(Claimed::Nothing);
        };
        let due = kept.stopped.is_none() && kept.due_at <= now;
        let to_send = kept.cursor < head || kept.replay_after.is_some();
        let webhooks = state.webhooks.get(&key.realm);
        let webhook = webhooks
            .into_iter()
            .flat_map(std::collections::BTreeMap::values)
            .find(|(webhook, _)| webhook.id == key.webhook);
        let Some((webhook, sealed)) = webhook else {
            return Ok(Claimed::Nothing);
        };
        let (realm_name, sealed_target, kinds, audience) = (
            realm.name.clone(),
            sealed.clone(),
            webhook.kinds.clone(),
            webhook.audience.clone(),
        );
        let at_hand = Some(u64::from(kept.signals_taken));
        let passed = passed.filter(|_| audience.is_none() || signal == at_hand);
        let taken = fresh || passed.is_some() || (due && to_send);
        if !parked {
            let requests = &mut state.webhook_requests;
            requests.retain(|kept| (kept.realm, kept.webhook) != (key.realm, key.webhook));
        }
        if !taken {
            let removed = !parked && !asked.is_empty();
            return Ok(if removed {
                Claimed::Cancelled
            } else {
                Claimed::Nothing
            });
        }
        let Some(kept) = state.webhook_deliveries.get_mut(&(key.realm, key.webhook)) else {
            return Ok(Claimed::Nothing);
        };
        // A replay is taken once the one under way reached the head it read,
        // or at once if it moves nothing back: back to it, never forward.
        let over = kept.replay_until.is_none_or(|until| kept.cursor >= until);
        kept.replay_after = None;
        // One from the very rank of the cursor asks for the event after it, and
        // the signal refused there is no more the one at hand.
        if after == Some(kept.cursor) && kept.signals_taken > 0 {
            kept.signals_taken = 0;
            kept.failing_rank = None;
        }
        if let Some(after) = after.filter(|after| *after < kept.cursor) {
            if over {
                kept.replay_until = Some(head);
                kept.failing_rank = None;
                kept.step(after, 0, now);
            } else {
                kept.replay_after = Some(after);
            }
        }
        if let Some(rank) = passed {
            if audience.is_some() {
                kept.step(rank - 1, kept.signals_taken + 1, now);
            } else {
                kept.step(rank, 0, now);
            }
            kept.failing_rank = None;
        }
        // A request forgets the failures, the stop and the wait.
        if fresh || passed.is_some() {
            kept.failures = 0;
        }
        kept.stopped = None;
        kept.due_at = kept.due_at.min(now);
        kept.claim = Some((now + claim.held_for, claim.token));
        Ok(Claimed::Webhook(ClaimedWebhook {
            key,
            token: claim.token,
            cursor: kept.cursor,
            signals_taken: kept.signals_taken,
            head,
            realm_name,
            sealed_target,
            kinds,
            audience,
        }))
    }

    async fn read_events(
        &self,
        claimed: &ClaimedWebhook,
        last: i64,
        most: u32,
    ) -> Result<Vec<ChainEvent>, StorageError> {
        self.check_reachable()?;
        lock(&self.event_reads).push(most);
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
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        Relay::read_data_key(self, tenant, realm, generation).await
    }
}

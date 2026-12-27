use std::sync::atomic::Ordering;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::MemoryUnitOfWork;
use super::deliveries::{KeptAsk, KeptDelivery, KeptRequest, find_pass, starts_again};
use super::outbox::read_clock;
use crate::clients::check_client_identifier;
use crate::events::signals::is_audience;
use crate::events::store::WebhookStore;
use crate::events::webhooks::{
    DeliveryProgress, DeliveryState, Enabled, ListedWebhook, MOST_REPLAYS_IN_WAIT, MOST_WEBHOOKS,
    NewWebhook, PassFound, PassState, ReplaySpan, RequestFound, Webhook,
};
use crate::ports::storage::StorageError;

/// As the rules of the table: each text within its bound, and the kinds
/// within theirs, taken together.
fn fits_the_table(webhook: &NewWebhook<'_>) -> bool {
    let is_of_a_host =
        |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b':' | b'[' | b']' | b'-');
    (1..=270).contains(&webhook.host.len())
        && webhook.host.bytes().all(is_of_a_host)
        && webhook.sealed_target.len() <= 4096
        && (1..=128).contains(&webhook.kinds.len())
        && !webhook.kinds.contains(&"")
        && webhook.kinds.concat().len() <= 8192
        && webhook.audience.is_none_or(is_audience)
        && check_client_identifier(webhook.created_by).is_ok()
}

impl MemoryUnitOfWork {
    fn list_kept_webhooks(&self) -> Vec<Webhook> {
        self.working
            .webhooks
            .get(&self.scope.realm().as_uuid())
            .map(|webhooks| {
                webhooks
                    .values()
                    .map(|(webhook, _)| Webhook {
                        delivery: self.show_delivery(webhook.id),
                        ..webhook.clone()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// As the list joins them: none for a webhook without its delivery.
    fn show_progress(&self, webhook: Uuid) -> Option<DeliveryProgress> {
        let realm = self.scope.realm().as_uuid();
        let head = self.working.find_head(realm).unwrap_or(0);
        let kept = self.working.webhook_deliveries.get(&(realm, webhook))?;
        Some(kept.show_progress(head, &self.working.list_asked(realm, webhook)))
    }

    /// The rank of the event this unit wrote last, as long as it is the head
    /// of its realm: as the trigger of the table, which refuses any other.
    fn find_fresh_event(&mut self) -> Result<i64, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let head = self.working.find_head(self.scope.realm().as_uuid());
        match self.last_event.filter(|seq| Some(*seq) == head) {
            Some(seq) => Ok(seq),
            None => self.record_refusal(Err(StorageError::Failed)),
        }
    }

    /// How many replays wait for a webhook, and whether one of them is after
    /// a rank no higher than `after`.
    fn count_replays(&self, webhook: Uuid, after: i64) -> (usize, bool) {
        let asked = self
            .working
            .list_asked(self.scope.realm().as_uuid(), webhook);
        let replays: Vec<i64> = asked
            .iter()
            .filter_map(|ask| match ask {
                KeptAsk::Resume | KeptAsk::Pass(_) => None,
                KeptAsk::Replay(rank) => Some(*rank),
            })
            .collect();
        let covered = replays.iter().any(|rank| *rank <= after);
        (replays.len(), covered)
    }

    fn keep_request(&mut self, webhook: Uuid, seq: i64, ask: KeptAsk) {
        let realm = self.scope.realm().as_uuid();
        self.working.webhook_requests.push(KeptRequest {
            realm,
            webhook,
            seq,
            ask,
        });
    }

    fn show_delivery(&self, webhook: Uuid) -> DeliveryState {
        let now = read_clock(&self.clock);
        self.working
            .webhook_deliveries
            .get(&(self.scope.realm().as_uuid(), webhook))
            .map(|kept| kept.show(now))
            .unwrap_or_default()
    }

    /// As the rule of the table that is checked at the commit: a webhook of
    /// the realm is there with its delivery.
    pub(super) fn lacks_a_delivery(&self) -> bool {
        let realm = self.scope.realm().as_uuid();
        let deliveries = &self.working.webhook_deliveries;
        self.list_kept_webhooks()
            .iter()
            .any(|webhook| !deliveries.contains_key(&(realm, webhook.id)))
    }

    /// Whether a place the test gave to another is lost to this unit of work.
    fn loses_its_place(&self) -> bool {
        let one_less = |left: usize| left.checked_sub(1);
        self.lost_places
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_less)
            .is_ok()
    }
}

#[async_trait]
impl WebhookStore for MemoryUnitOfWork {
    async fn insert_webhook(
        &mut self,
        webhook: &NewWebhook<'_>,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let lost = self.loses_its_place();
        let kept = self
            .working
            .webhooks
            .entry(self.scope.realm().as_uuid())
            .or_default();
        // As the key of the table: an identifier once in its realm.
        let known = kept.values().any(|(other, _)| other.id == webhook.id);
        let free = (1..=MOST_WEBHOOKS).find(|place| !kept.contains_key(place));
        let Some(place) = free.filter(|_| !lost) else {
            return Ok(None);
        };
        if known || !fits_the_table(webhook) {
            return self.record_refusal(Err(StorageError::Failed));
        }
        let created_at = read_clock(&self.clock);
        let written = Webhook {
            id: webhook.id,
            host: webhook.host.to_owned(),
            kinds: webhook.kinds.iter().map(|&kind| kind.to_owned()).collect(),
            audience: webhook.audience.map(str::to_owned),
            created_by: webhook.created_by.to_owned(),
            created_at,
            delivery: DeliveryState::default(),
            progress: None,
        };
        kept.insert(place, (written, webhook.sealed_target.to_vec()));
        Ok(Some(created_at))
    }

    async fn start_webhook_delivery(
        &mut self,
        webhook: Uuid,
    ) -> Result<DeliveryProgress, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let (tenant, realm) = (self.scope.tenant().as_uuid(), self.scope.realm().as_uuid());
        let known = self
            .working
            .webhook_deliveries
            .contains_key(&(realm, webhook));
        let there = self
            .list_kept_webhooks()
            .into_iter()
            .find(|kept| kept.id == webhook);
        let (Some(head), Some(there), false) = (self.working.find_head(realm), there, known) else {
            return self.record_refusal(Err(StorageError::Failed));
        };
        let cursor = head - i64::from(there.audience.is_some());
        let started = KeptDelivery::start(tenant, cursor, read_clock(&self.clock));
        self.working
            .webhook_deliveries
            .insert((realm, webhook), started);
        Ok(DeliveryProgress::start_at(cursor, head))
    }

    async fn read_enable(&mut self, webhook: Uuid) -> Result<Option<Enabled>, StorageError> {
        let webhooks = self.list_kept_webhooks();
        let Some(kept) = webhooks.into_iter().find(|kept| kept.id == webhook) else {
            return Ok(None);
        };
        let now = read_clock(&self.clock);
        let realm = self.scope.realm().as_uuid();
        let waits = starts_again(&self.working.list_asked(realm, webhook));
        let delivery = self.working.webhook_deliveries.get(&(realm, webhook));
        let signal_stream = kept.audience.is_some();
        Ok(Some(match delivery {
            Some(held)
                if !waits && (held.failures > 0 || held.stopped.is_some() || held.due_at > now) =>
            {
                Enabled::Asked {
                    host: kept.host,
                    signal_stream,
                }
            }
            _ => Enabled::Unchanged { signal_stream },
        }))
    }

    async fn request_resume(&mut self, webhook: Uuid) -> Result<RequestFound, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let present = self
            .working
            .webhook_deliveries
            .contains_key(&(realm, webhook));
        let waits = starts_again(&self.working.list_asked(realm, webhook));
        let mut written = None;
        if present && !waits {
            let seq = self.find_fresh_event()?;
            self.keep_request(webhook, seq, KeptAsk::Resume);
            written = Some(seq);
        }
        Ok(RequestFound {
            written,
            present,
            covered: false,
            capped: false,
        })
    }

    async fn read_replay_span(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<Option<ReplaySpan>, StorageError> {
        let realm = self.scope.realm().as_uuid();
        let webhooks = self.list_kept_webhooks();
        let host = webhooks.into_iter().find(|kept| kept.id == webhook);
        let delivery = self.working.webhook_deliveries.get(&(realm, webhook));
        let (Some(host), Some(delivery), Some(head)) =
            (host, delivery, self.working.find_head(realm))
        else {
            return Ok(None);
        };
        let (replays, covered) = self.count_replays(webhook, after);
        Ok(Some(ReplaySpan {
            ranks: delivery.start_rank..=head,
            signal_stream: host.audience.is_some(),
            host: host.host,
            full: replays >= usize::from(MOST_REPLAYS_IN_WAIT) && !covered,
        }))
    }

    async fn request_replay(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<RequestFound, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let start = self
            .working
            .webhook_deliveries
            .get(&(realm, webhook))
            .map(|kept| kept.start_rank);
        let (replays, covered) = self.count_replays(webhook, after);
        let capped = replays >= usize::from(MOST_REPLAYS_IN_WAIT);
        let mut written = None;
        if let Some(start) = start.filter(|_| !covered && !capped) {
            // As the rule of the table, for the row it writes: none before
            // its start, and none without its event.
            if after < start {
                return self.record_refusal(Err(StorageError::Failed));
            }
            let seq = self.find_fresh_event()?;
            self.keep_request(webhook, seq, KeptAsk::Replay(after));
            written = Some(seq);
        }
        Ok(RequestFound {
            written,
            present: start.is_some(),
            covered,
            capped,
        })
    }

    async fn read_pass(
        &mut self,
        webhook: Uuid,
        rank: i64,
    ) -> Result<Option<PassState>, StorageError> {
        let realm = self.scope.realm().as_uuid();
        let mut webhooks = self.list_kept_webhooks().into_iter();
        let of_it = webhooks.find(|kept| kept.id == webhook);
        let delivery = self.working.webhook_deliveries.get(&(realm, webhook));
        Ok(of_it.zip(delivery).map(|(of_it, kept)| PassState {
            host: of_it.host,
            admitted: kept.admits_pass(rank),
            signal_stream: of_it.audience.is_some(),
            signal: of_it.audience.map(|_| kept.signals_taken),
            waiting: find_pass(&self.working.list_asked(realm, webhook)),
        }))
    }

    async fn request_pass(&mut self, webhook: Uuid, rank: i64) -> Result<PassFound, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let waiting = find_pass(&self.working.list_asked(realm, webhook));
        let delivery = self.working.webhook_deliveries.get(&(realm, webhook));
        let admitted = delivery.map(|kept| kept.admits_pass(rank));
        let mut written = None;
        if admitted == Some(true) && waiting.is_none() {
            let seq = self.find_fresh_event()?;
            self.keep_request(webhook, seq, KeptAsk::Pass(rank));
            written = Some(seq);
        }
        Ok(PassFound {
            written,
            present: admitted.is_some(),
            waiting,
        })
    }

    async fn list_webhooks(&mut self) -> Result<Vec<ListedWebhook>, StorageError> {
        let mut webhooks = self.list_kept_webhooks();
        webhooks.sort_by_key(|webhook| (webhook.created_at, webhook.id));
        let listed = webhooks.into_iter().filter_map(|webhook| {
            let progress = self.show_progress(webhook.id)?;
            Some(ListedWebhook { webhook, progress })
        });
        Ok(listed.collect())
    }

    async fn count_webhooks(&mut self) -> Result<u64, StorageError> {
        u64::try_from(self.list_kept_webhooks().len()).map_err(|_| StorageError::Failed)
    }

    async fn read_webhook_host(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError> {
        let mut webhooks = self.list_kept_webhooks().into_iter();
        let found = webhooks.find(|kept| kept.id == webhook);
        Ok(found.map(|kept| kept.host))
    }

    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(kept) = self.working.webhooks.get_mut(&self.scope.realm().as_uuid()) else {
            return Ok(None);
        };
        let held = kept.iter().find(|(_, (other, _))| other.id == webhook);
        let place = held.map(|(place, _)| *place);
        let realm = self.scope.realm().as_uuid();
        if self
            .working
            .webhook_deliveries
            .remove(&(realm, webhook))
            .is_some()
        {
            // The requests of a delivery go with it.
            let requests = &mut self.working.webhook_requests;
            requests.retain(|kept| (kept.realm, kept.webhook) != (realm, webhook));
        }
        Ok(place
            .and_then(|place| kept.remove(&place))
            .map(|(removed, _)| removed.host))
    }
}

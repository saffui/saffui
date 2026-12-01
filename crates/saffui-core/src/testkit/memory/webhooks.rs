use std::sync::atomic::Ordering;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::MemoryUnitOfWork;
use super::outbox::read_clock;
use crate::clients::check_client_identifier;
use crate::events::store::WebhookStore;
use crate::events::webhooks::{MOST_WEBHOOKS, NewWebhook, Webhook};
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
                    .map(|(webhook, _)| webhook.clone())
                    .collect()
            })
            .unwrap_or_default()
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
            created_by: webhook.created_by.to_owned(),
            created_at,
        };
        kept.insert(place, (written, webhook.sealed_target.to_vec()));
        Ok(Some(created_at))
    }

    async fn list_webhooks(&mut self) -> Result<Vec<Webhook>, StorageError> {
        let mut webhooks = self.list_kept_webhooks();
        webhooks.sort_by_key(|webhook| (webhook.created_at, webhook.id));
        Ok(webhooks)
    }

    async fn count_webhooks(&mut self) -> Result<u64, StorageError> {
        u64::try_from(self.list_kept_webhooks().len()).map_err(|_| StorageError::Failed)
    }

    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let Some(kept) = self.working.webhooks.get_mut(&self.scope.realm().as_uuid()) else {
            return Ok(None);
        };
        let held = kept.iter().find(|(_, (other, _))| other.id == webhook);
        let place = held.map(|(place, _)| *place);
        Ok(place
            .and_then(|place| kept.remove(&place))
            .map(|(removed, _)| removed.host))
    }
}

use std::ops::RangeInclusive;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::OutboxMessage;
use super::webhooks::{Enabled, NewWebhook, Webhook};
use crate::ports::storage::StorageError;

#[async_trait]
pub trait OutboxStore {
    /// Writes messages in the outbox of the realm, each on its channel, in
    /// one statement: they are there once the unit of work commits, and never
    /// without it.
    async fn insert_outbox_messages(
        &mut self,
        messages: &[OutboxMessage],
    ) -> Result<(), StorageError>;

    /// Writes one message, as [`Self::insert_outbox_messages`] does.
    async fn insert_outbox_message(&mut self, message: &OutboxMessage) -> Result<(), StorageError> {
        self.insert_outbox_messages(std::slice::from_ref(message))
            .await
    }
}

/// The webhooks of the realm. What is sealed of one is written and never
/// read back here.
#[async_trait]
pub trait WebhookStore {
    /// Writes a webhook at the lowest place of the realm that is free, and
    /// returns when, by the clock of the storage. Writes nothing when none is
    /// free, or when the one it aimed at was taken meanwhile.
    async fn insert_webhook(
        &mut self,
        webhook: &NewWebhook<'_>,
    ) -> Result<Option<OffsetDateTime>, StorageError>;

    /// Writes where the sending to a webhook of the realm starts: after the
    /// head of its chain, as this unit of work sees it. No unit commits a
    /// webhook without it.
    async fn start_webhook_delivery(&mut self, webhook: Uuid) -> Result<(), StorageError>;

    /// Forgets what failed at a webhook and what stopped it, and makes it due
    /// at once, from the event it was at or a replay that waits. `None` when
    /// there is no such one.
    async fn enable_webhook(&mut self, webhook: Uuid) -> Result<Option<Enabled>, StorageError>;

    /// Where a replay of a webhook of the realm may start: from where its
    /// sending started to the head of the chain. `None` when there is none.
    async fn read_replay_span(
        &mut self,
        webhook: Uuid,
    ) -> Result<Option<RangeInclusive<i64>>, StorageError>;

    /// Asks the next claim to move the cursor of a webhook back to `after`,
    /// never forward, in place of a replay that waits, and enables it at once.
    /// Refuses a rank before its start. Answers its host, `None` for none.
    async fn request_replay(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<Option<String>, StorageError>;

    /// Every webhook of the realm, the oldest first, then by identifier.
    async fn list_webhooks(&mut self) -> Result<Vec<Webhook>, StorageError>;

    /// How many webhooks the realm holds, without waiting for those that
    /// write one.
    async fn count_webhooks(&mut self) -> Result<u64, StorageError>;

    /// Removes a webhook. Answers the host it led to, when there was one.
    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError>;
}

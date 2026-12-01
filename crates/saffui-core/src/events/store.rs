use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::OutboxMessage;
use super::webhooks::{NewWebhook, Webhook};
use crate::ports::storage::StorageError;

#[async_trait]
pub trait OutboxStore {
    /// Writes a message by mail in the outbox of the realm: it is there once
    /// the unit of work commits, and never without it.
    async fn insert_outbox_message(&mut self, message: &OutboxMessage) -> Result<(), StorageError>;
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

    /// Every webhook of the realm, the oldest first, then by identifier.
    async fn list_webhooks(&mut self) -> Result<Vec<Webhook>, StorageError>;

    /// How many webhooks the realm holds, without waiting for those that
    /// write one.
    async fn count_webhooks(&mut self) -> Result<u64, StorageError>;

    /// Removes a webhook. Answers the host it led to, when there was one.
    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError>;
}

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::OutboxMessage;
use super::webhooks::{
    DeliveryProgress, Enabled, ListedWebhook, NewWebhook, PassFound, PassState, ReplaySpan,
    RequestFound,
};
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
    /// head of its chain, as this unit of work sees it, or one rank before for
    /// one that has an audience, which is sent the event that opened it. Tells
    /// both ranks. No unit commits a webhook without it.
    async fn start_webhook_delivery(
        &mut self,
        webhook: Uuid,
    ) -> Result<DeliveryProgress, StorageError>;

    /// Whether an enable of a webhook of the realm asks anything: its host
    /// when it failed, waits or was stopped and neither a resume nor a replay
    /// waits for it. `None` when there is none.
    async fn read_enable(&mut self, webhook: Uuid) -> Result<Option<Enabled>, StorageError>;

    /// Writes an enable of a webhook at the head of the chain, which is the
    /// event this unit of work wrote last, unless a resume or a replay waits
    /// for it. The next claim of a node applies it, once.
    async fn request_resume(&mut self, webhook: Uuid) -> Result<RequestFound, StorageError>;

    /// Where a replay of a webhook of the realm after `after` may start: from
    /// where its sending started to the head of the chain, with its host, and
    /// whether every place in wait is taken by replays that do not cover it.
    /// `None` when there is none.
    async fn read_replay_span(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<Option<ReplaySpan>, StorageError>;

    /// Writes a replay of a webhook after `after` at the head of the chain,
    /// which is the event this unit of work wrote last, unless one that waits
    /// after a rank no higher covers it, or as many wait as it holds; refuses
    /// a rank before its start. The next claim of a node moves it back to the
    /// lowest rank asked, never forward, and enables it.
    async fn request_replay(
        &mut self,
        webhook: Uuid,
        after: i64,
    ) -> Result<RequestFound, StorageError>;

    /// Whether a webhook of the realm fails at `rank` and may pass it, with
    /// its host and the pass that waits. `None` when there is none.
    async fn read_pass(
        &mut self,
        webhook: Uuid,
        rank: i64,
    ) -> Result<Option<PassState>, StorageError>;

    /// Writes that a webhook is to pass `rank` at the head of the chain, which
    /// is the event this unit of work wrote last, unless a pass waits already,
    /// it does not fail there any more or a 410 stopped it. The next claim of
    /// a node judges it again, once.
    async fn request_pass(&mut self, webhook: Uuid, rank: i64) -> Result<PassFound, StorageError>;

    /// Every webhook of the realm, the oldest first, then by identifier, each
    /// with its progress read in the same operation.
    async fn list_webhooks(&mut self) -> Result<Vec<ListedWebhook>, StorageError>;

    /// How many webhooks the realm holds, without waiting for those that
    /// write one.
    async fn count_webhooks(&mut self) -> Result<u64, StorageError>;

    /// The host a webhook of the realm leads to, read without a lock. `None`
    /// when there is none.
    async fn read_webhook_host(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError>;

    /// Removes a webhook, after the event that says so. Answers the host it
    /// led to, when there was one.
    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError>;
}

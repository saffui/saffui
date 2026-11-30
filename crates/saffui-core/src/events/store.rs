use async_trait::async_trait;

use super::OutboxMessage;
use crate::ports::storage::StorageError;

#[async_trait]
pub trait OutboxStore {
    /// Writes a message by mail in the outbox of the realm: it is there once
    /// the unit of work commits, and never without it.
    async fn insert_outbox_message(&mut self, message: &OutboxMessage) -> Result<(), StorageError>;
}

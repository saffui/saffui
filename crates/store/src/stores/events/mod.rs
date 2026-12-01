//! The outbox, as the role that serves writes it: it may do nothing more.

mod webhooks;

use async_trait::async_trait;
use saffui_core::events::OutboxMessage;
use saffui_core::events::store::OutboxStore;
use saffui_core::ports::storage::StorageError;

use crate::relay::MAIL_CHANNEL;
use crate::work::PgUnitOfWork;

#[async_trait]
impl OutboxStore for PgUnitOfWork {
    async fn insert_outbox_message(&mut self, message: &OutboxMessage) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let lifetime = message.lifetime.as_seconds_f64();
        // The instants are the database's own: the hour of a node decides
        // neither when a message is due nor when it expires.
        self.execute_raw(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel,
                                          sealed_content, expires_at)
             VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
            &[
                &tenant,
                &realm,
                &message.id,
                &MAIL_CHANNEL,
                &message.sealed_content,
                &lifetime,
            ],
        )
        .await
        .map(|_| ())
    }
}

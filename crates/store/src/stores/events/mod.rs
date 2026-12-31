//! The outbox, as the role that serves writes it: it may do nothing more.

pub(crate) mod webhooks;

use async_trait::async_trait;
use saffui_core::events::store::OutboxStore;
use saffui_core::events::{MailPurpose, NoticeSource, OutboxMessage};
use saffui_core::ports::storage::StorageError;
use uuid::Uuid;

use crate::work::PgUnitOfWork;

#[async_trait]
impl OutboxStore for PgUnitOfWork {
    async fn insert_outbox_messages(
        &mut self,
        messages: &[OutboxMessage],
    ) -> Result<(), StorageError> {
        if messages.is_empty() {
            return Ok(());
        }
        let (tenant, realm) = self.scope_keys();
        let ids: Vec<Uuid> = messages.iter().map(|message| message.id).collect();
        let channels: Vec<&str> = messages
            .iter()
            .map(|message| message.channel.name())
            .collect();
        let purposes: Vec<Option<&str>> = messages
            .iter()
            .map(|message| message.purpose.map(MailPurpose::name))
            .collect();
        let recipients = messages.iter().map(|message| message.recipient.as_ref());
        let clients: Vec<Option<&str>> = recipients
            .clone()
            .map(|recipient| recipient.map(|recipient| recipient.client_id.as_str()))
            .collect();
        let self_registered: Vec<Option<bool>> = recipients
            .clone()
            .map(|recipient| recipient.map(|recipient| recipient.self_registered))
            .collect();
        let deferred: Vec<bool> = recipients
            .map(|recipient| {
                recipient.is_some_and(|recipient| match recipient.source {
                    NoticeSource::Ending => false,
                    NoticeSource::Deferred => true,
                })
            })
            .collect();
        let contents: Vec<&[u8]> = messages
            .iter()
            .map(|message| message.sealed_content.as_slice())
            .collect();
        let lifetimes: Vec<f64> = messages
            .iter()
            .map(|message| message.lifetime.as_seconds_f64())
            .collect();
        // The instants are the database's own: the hour of a node decides
        // neither when a message is due nor when it expires.
        self.execute_raw(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                          self_registered, sealed_content, expires_at,
                                          deferred, purpose)
             SELECT $1, $2, message.id, message.channel, message.client_id,
                    message.self_registered, message.content,
                    now() + make_interval(secs => message.lifetime), message.deferred,
                    message.purpose
             FROM unnest($3::uuid[], $4::text[], $5::text[], $6::bool[], $7::bytea[],
                         $8::float8[], $9::bool[], $10::text[])
                 AS message (id, channel, client_id, self_registered, content, lifetime,
                             deferred, purpose)",
            &[
                &tenant,
                &realm,
                &ids,
                &channels,
                &clients,
                &self_registered,
                &contents,
                &lifetimes,
                &deferred,
                &purposes,
            ],
        )
        .await
        .map(|_| ())
    }
}

//! The webhooks of a realm, as the role that serves keeps them: what is
//! sealed of one is written, and no statement here reads it back.

use async_trait::async_trait;
use saffui_core::events::store::WebhookStore;
use saffui_core::events::webhooks::{MOST_WEBHOOKS, NewWebhook, Webhook};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::list_query::ListQuery;
use crate::schema::webhooks;
use crate::work::PgUnitOfWork;

/// Constant SQL: the lowest place this statement sees free. Of two that aim
/// at one, the second waits for the first, and writes nothing if it is kept.
/// The instant is the one of the database, told back.
const INSERT_WEBHOOK: &str = "
    INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target, kinds,
        created_by)
    SELECT $1, $2, $3, free.place, $4, $5, $6, $7
    FROM generate_series(1, $8::bigint) AS free (place)
    WHERE NOT EXISTS (
        SELECT FROM webhooks AS taken
        WHERE taken.tenant_id = $1 AND taken.realm_id = $2 AND taken.place = free.place
    )
    ORDER BY free.place
    LIMIT 1
    ON CONFLICT ON CONSTRAINT webhooks_place_taken DO NOTHING
    RETURNING created_at";

/// Constant SQL: a realm holds twenty at most, by the rules of the table.
const LIST_WEBHOOKS: &str = "
    SELECT webhook_id, host, kinds, created_by, created_at
    FROM webhooks
    WHERE tenant_id = $1 AND realm_id = $2
    ORDER BY created_at, webhook_id";

/// Constant SQL: of two that remove one webhook, the second waits for the
/// first, then finds none.
const DELETE_WEBHOOK: &str = "
    DELETE FROM webhooks
    WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3
    RETURNING host";

/// A row the product did not write may hold what does not decode: it fails
/// the list of its realm, and nothing else.
fn read_webhook(row: &Row) -> Result<Webhook, StorageError> {
    let unreadable = |_| StorageError::Failed;
    Ok(Webhook {
        id: row.try_get(0).map_err(unreadable)?,
        host: row.try_get(1).map_err(unreadable)?,
        kinds: row.try_get(2).map_err(unreadable)?,
        created_by: row.try_get(3).map_err(unreadable)?,
        created_at: row.try_get(4).map_err(unreadable)?,
    })
}

#[async_trait]
impl WebhookStore for PgUnitOfWork {
    async fn insert_webhook(
        &mut self,
        webhook: &NewWebhook<'_>,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let places = i64::try_from(MOST_WEBHOOKS).map_err(|_| StorageError::Failed)?;
        let written = self
            .read_raw(
                INSERT_WEBHOOK,
                &[
                    &tenant,
                    &realm,
                    &webhook.id,
                    &webhook.host,
                    &webhook.sealed_target,
                    &webhook.kinds,
                    &webhook.created_by,
                    &places,
                ],
            )
            .await?;
        written
            .first()
            .map(|row| row.try_get(0).map_err(|_| StorageError::Failed))
            .transpose()
    }

    async fn list_webhooks(&mut self) -> Result<Vec<Webhook>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.read_raw(LIST_WEBHOOKS, &[&tenant, &realm])
            .await?
            .iter()
            .map(read_webhook)
            .collect()
    }

    async fn count_webhooks(&mut self) -> Result<u64, StorageError> {
        self.read_total(&ListQuery::count(webhooks::TABLE)).await
    }

    async fn delete_webhook(&mut self, webhook: Uuid) -> Result<Option<String>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        Ok(self
            .read_raw(DELETE_WEBHOOK, &[&tenant, &realm, &webhook])
            .await?
            .first()
            .map(|row| row.get(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::{DELETE_WEBHOOK, INSERT_WEBHOOK, LIST_WEBHOOKS};

    fn read(statement: &str) -> String {
        statement.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Whole: the security of rows would hide a scope left out.
    #[test]
    fn a_webhook_is_written_listed_and_removed_by_one_statement_inside_the_scope() {
        assert_eq!(
            read(INSERT_WEBHOOK),
            "INSERT INTO webhooks (tenant_id, realm_id, webhook_id, place, host, sealed_target, \
             kinds, created_by) \
             SELECT $1, $2, $3, free.place, $4, $5, $6, $7 \
             FROM generate_series(1, $8::bigint) AS free (place) \
             WHERE NOT EXISTS ( SELECT FROM webhooks AS taken \
             WHERE taken.tenant_id = $1 AND taken.realm_id = $2 AND taken.place = free.place ) \
             ORDER BY free.place LIMIT 1 \
             ON CONFLICT ON CONSTRAINT webhooks_place_taken DO NOTHING \
             RETURNING created_at"
        );
        assert_eq!(
            read(LIST_WEBHOOKS),
            "SELECT webhook_id, host, kinds, created_by, created_at FROM webhooks \
             WHERE tenant_id = $1 AND realm_id = $2 ORDER BY created_at, webhook_id"
        );
        assert_eq!(
            read(DELETE_WEBHOOK),
            "DELETE FROM webhooks \
             WHERE tenant_id = $1 AND realm_id = $2 AND webhook_id = $3 RETURNING host"
        );
    }
}

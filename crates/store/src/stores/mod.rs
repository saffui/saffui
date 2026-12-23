//! One folder per domain of the core, and in it one file per storage
//! interface.

mod audit;
mod authz;
mod claims;
mod clients;
mod consent;
mod directory;
pub(crate) mod events;
mod keys;
mod login;
mod oidc;
mod tenancy;
mod tokens;

use saffui_core::clients::store::ListDirection;
use saffui_core::ports::storage::StorageError;
use tokio_postgres::Row;

use crate::query::bind::Built;
use crate::query::select::SortDirection;
use crate::work::PgUnitOfWork;

/// The way a list runs, as a statement sorts it.
fn translate_direction(direction: ListDirection) -> SortDirection {
    match direction {
        ListDirection::Ascending => SortDirection::Ascending,
        ListDirection::Descending => SortDirection::Descending,
    }
}

/// The count a statement written by hand read in `column` of its one row.
fn read_count(rows: &[Row], column: usize) -> Result<u64, StorageError> {
    let counted: i64 = rows.first().ok_or(StorageError::Failed)?.get(column);
    u64::try_from(counted).map_err(|_| StorageError::Failed)
}

impl PgUnitOfWork {
    /// The count a statement of the builder read.
    async fn read_total(&mut self, total: &Built<'_>) -> Result<u64, StorageError> {
        let counted: i64 = self
            .read_one(total)
            .await?
            .ok_or(StorageError::Failed)?
            .get(0);
        u64::try_from(counted).map_err(|_| StorageError::Failed)
    }
}

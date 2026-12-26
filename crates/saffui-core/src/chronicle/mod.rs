//! The audit chain of a realm, for whoever keeps a copy of it out of the
//! reach of the database: its head, signed, and its events as they were
//! hashed.

pub mod head;
pub mod page;
pub mod record;
pub mod walk;

use crate::error::{ErrorCode, Failure};
use crate::tenancy::RealmScope;

/// Refuses a chain that does not hold where it was read, `found` saying how.
/// The detail names the realm: whoever runs the node reads it in the journal.
fn refuse_broken_chain(scope: RealmScope, found: &str) -> Failure {
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let detail = format!("{found}: realm {realm} of tenant {tenant}");
    Failure::with_detail(ErrorCode::AuditChainBroken, detail)
}

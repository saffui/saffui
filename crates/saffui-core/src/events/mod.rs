//! What a realm says to the outside. A use case writes a message in the
//! outbox, in the unit of work of the change that decided it, sealed; the
//! relay sends it after. Nothing leaves for a change that did not commit, and
//! no connection of the database waits on the network. Beside them, the
//! webhooks of a realm, which its administrators keep.

pub mod outbox;
pub mod relay;
pub mod store;
pub mod webhooks;

use serde::{Deserialize, Serialize};
use time::Duration;
use uuid::Uuid;

use crate::ports::crypto::SealPlace;

/// What the content of a message is sealed for.
pub const OUTBOX_MESSAGE_PURPOSE: &str = "outbox-message";

/// Where the content of a message is sealed: in its realm, for its own row.
fn locate_content(tenant: Uuid, realm: Uuid, message: Uuid) -> SealPlace {
    SealPlace {
        tenant,
        realm,
        purpose: OUTBOX_MESSAGE_PURPOSE,
        row: message,
    }
}

/// What a message by mail says. It is kept sealed: it carries the address of
/// a person, and a code that stands for them.
// No `Debug`, for the same reason.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MailContent {
    pub to: String,
    pub subject: String,
    pub text: String,
}

/// A message as it is written in the outbox: due at once, and of no use once
/// it lived that long. The instants are the storage's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxMessage {
    pub id: Uuid,
    pub sealed_content: Vec<u8>,
    pub lifetime: Duration,
}

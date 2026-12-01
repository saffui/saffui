//! The webhooks of a realm: where its administrators ask that its events be
//! sent. The URL and the secret that will sign what goes there are sealed
//! together, since a URL often carries a token of its own; the host alone is
//! shown and audited.

pub mod kinds;
pub mod manage;
pub mod target;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ports::crypto::SealPlace;

/// What the target of a webhook is sealed for.
pub const WEBHOOK_TARGET_PURPOSE: &str = "webhook-target";

/// How many webhooks a realm holds at once, each at a place of its own: each
/// is to be sent every event of the kinds it names.
pub const MOST_WEBHOOKS: u64 = 20;

/// Where the target of a webhook is sealed: in its realm, for its own row.
fn locate_target(tenant: Uuid, realm: Uuid, webhook: Uuid) -> SealPlace {
    SealPlace {
        tenant,
        realm,
        purpose: WEBHOOK_TARGET_PURPOSE,
        row: webhook,
    }
}

/// What is kept sealed of a webhook. Neither member needs an escape in JSON,
/// so that each is read in place.
// No `Debug`: it would print both.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookTarget<'a> {
    pub url: &'a str,
    pub secret: &'a str,
}

/// A webhook as an administrator sees it: neither its URL nor its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Webhook {
    pub id: Uuid,
    pub host: String,
    /// The names of the kinds it asked for, sorted.
    pub kinds: Vec<String>,
    /// The client of the administration plane that made it.
    pub created_by: String,
    pub created_at: OffsetDateTime,
}

/// A webhook as it is written. Its instant is the storage's own.
pub struct NewWebhook<'a> {
    pub id: Uuid,
    pub host: &'a str,
    pub sealed_target: &'a [u8],
    pub kinds: &'a [&'static str],
    pub created_by: &'a str,
}

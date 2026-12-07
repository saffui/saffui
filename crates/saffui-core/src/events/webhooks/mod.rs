//! The webhooks of a realm: where its administrators ask that its events be
//! sent. The URL and the secret that sign what goes there are sealed together,
//! since a URL often carries a token of its own; the host alone is shown and
//! audited. Each event of a kind a webhook asks for is posted to it, signed,
//! in the order of the chain, until it is taken: at least once, under one
//! identifier.

pub mod deliver;
pub mod kinds;
pub mod manage;
pub mod request;
pub mod target;
pub mod turns;
pub mod verdict;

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

/// How many attempts in a row may fail: at the last of them, nothing more is
/// sent to the webhook until an administrator asks for it.
pub const MOST_FAILURES: u8 = 10;

/// Why nothing more is sent to a webhook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Its receiver said that it is gone for good.
    Gone,
    /// As many attempts in a row failed as may.
    Failures,
}

impl StopReason {
    pub const ALL: [Self; 2] = [Self::Gone, Self::Failures];

    /// As it is stored, shown and written in the journal.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Gone => "gone",
            Self::Failures => "failures",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.name() == name)
    }
}

/// How the sending to a webhook goes, as far as an administrator is told:
/// why an attempt failed short of an answer is nobody's outside the node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryState {
    pub stopped: Option<StopReason>,
    /// The attempts that failed since one last did not.
    pub failures: u8,
    /// The status the last attempt was answered, when it was.
    pub last_status: Option<u16>,
    /// When the next attempt starts, while it is not due yet and not stopped.
    pub next_attempt_at: Option<OffsetDateTime>,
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
    pub delivery: DeliveryState,
}

/// What came of asking that a webhook be sent to again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Enabled {
    /// It failed, waits or was stopped: the next claim has it due at once; a
    /// settlement under way counts its failure as the first. Where it leads.
    Asked(String),
    /// Nothing held it, or it was asked already.
    Unchanged,
}

/// A webhook as it is written. Its instant is the storage's own.
pub struct NewWebhook<'a> {
    pub id: Uuid,
    pub host: &'a str,
    pub sealed_target: &'a [u8],
    pub kinds: &'a [&'static str],
    pub created_by: &'a str,
}

#[cfg(test)]
mod tests {
    use super::StopReason;

    /// As each is stored, shown and written in the journal: a node of another
    /// version reads it as this one wrote it.
    #[test]
    fn a_reason_to_stop_is_named_as_every_reader_reads_it() {
        assert_eq!(StopReason::ALL.map(StopReason::name), ["gone", "failures"]);
        for reason in StopReason::ALL {
            assert_eq!(StopReason::parse(reason.name()), Some(reason));
        }
        for unknown in ["Gone", "failed", ""] {
            assert_eq!(StopReason::parse(unknown), None);
        }
    }
}

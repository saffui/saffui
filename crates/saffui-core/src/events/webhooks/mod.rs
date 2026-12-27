//! The webhooks of a realm: where its administrators ask that its events be
//! sent. The URL and the secret that sign what goes there are sealed together,
//! since a URL often carries a token of its own; the host alone is shown and
//! audited. Each event of a kind a webhook asks for is posted to it, signed,
//! in the order of the chain, under one identifier, until it is taken, at
//! least once, or passed as an administrator asks.

pub mod deliver;
pub mod kinds;
pub mod manage;
pub mod missed;
pub mod request;
pub mod target;
pub mod turns;
pub mod verdict;

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::authz::capability::Capability;
use crate::ports::crypto::SealPlace;

/// What the target of a webhook is sealed for.
pub const WEBHOOK_TARGET_PURPOSE: &str = "webhook-target";

/// How many webhooks a realm holds at once, each at a place of its own: each
/// is to be sent every event of the kinds it names.
pub const MOST_WEBHOOKS: u64 = 20;

/// How many replays wait for a claim of one webhook at most, by the rule of
/// the table: one more is refused until a node has taken them.
pub const MOST_REPLAYS_IN_WAIT: u8 = 64;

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
    /// Whom the tokens it is sent name as their audience, when it is a signal
    /// stream: a webhook that is none is sent the events themselves.
    pub audience: Option<String>,
    /// The client of the administration plane that made it.
    pub created_by: String,
    pub created_at: OffsetDateTime,
    pub delivery: DeliveryState,
    /// How far its sending went, for a caller who reads the chain it sends.
    pub progress: Option<DeliveryProgress>,
}

/// How far the sending to a webhook went, as it is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryProgress {
    /// Where its sending started: no replay goes before it.
    pub start_rank: i64,
    /// Every event it asks for up to this rank was sent, or let go.
    pub reached_rank: i64,
    /// The head of the chain of its realm, read with the rest.
    pub head_rank: i64,
    /// When the cursor last moved to another rank, or a signal after it was
    /// taken, since the upgrade that tells it.
    pub stepped_at: Option<OffsetDateTime>,
    /// A replay that no claim took yet.
    pub replay_after: Option<i64>,
    /// The rank a replay under way goes to, while the cursor is short of it.
    pub replaying_until: Option<i64>,
    pub resume_asked: bool,
    /// The rank its last attempt was refused for, or could not read.
    pub failing_rank: Option<i64>,
    pub pass_asked: bool,
}

impl DeliveryProgress {
    /// Of a delivery that starts at `rank`, its chain being at `head`.
    #[must_use]
    pub fn start_at(rank: i64, head: i64) -> Self {
        Self {
            start_rank: rank,
            reached_rank: rank,
            head_rank: head,
            stepped_at: None,
            replay_after: None,
            replaying_until: None,
            resume_asked: false,
            failing_rank: None,
            pass_asked: false,
        }
    }

    /// The rank a replay goes to, while a cursor at `reached_rank` is short of
    /// it: once there, the replay is over.
    #[must_use]
    pub fn find_replaying_until(reached_rank: i64, replay_until: Option<i64>) -> Option<i64> {
        replay_until.filter(|until| reached_rank < *until)
    }
}

/// A webhook as the storage lists it, its progress apart: only
/// [`ProgressReach`] puts that in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedWebhook {
    pub webhook: Webhook,
    pub progress: DeliveryProgress,
}

/// Whether a caller is shown how far the sending to a webhook went: a rank
/// of the chain tells how many events its realm wrote, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressReach {
    Hidden,
    Shown,
}

impl ProgressReach {
    /// What a caller with these capabilities reads: the progress, to whoever
    /// reads the chain.
    #[must_use]
    pub fn read_by(capabilities: &[Capability]) -> Self {
        if capabilities.contains(&Capability::AuditRead) {
            Self::Shown
        } else {
            Self::Hidden
        }
    }

    #[must_use]
    pub fn keep(self, progress: DeliveryProgress) -> Option<DeliveryProgress> {
        match self {
            Self::Hidden => None,
            Self::Shown => Some(progress),
        }
    }
}

/// What an enable of a webhook asks, and whether the row is a signal stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Enabled {
    /// It failed, waits or was stopped: the next claim of a node applies it;
    /// an attempt under way is counted as it ends. Where it leads.
    Asked { host: String, signal_stream: bool },
    /// Nothing kept it back, or a request waits for it already.
    Unchanged { signal_stream: bool },
}

impl Enabled {
    /// Whether the row has an audience, whatever the enable asks of it.
    #[must_use]
    pub const fn streams_signals(&self) -> bool {
        match self {
            Self::Asked { signal_stream, .. } | Self::Unchanged { signal_stream } => *signal_stream,
        }
    }
}

/// What the writing of a request found, read in the statement that writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestFound {
    /// The rank of the event it was written at, when it was written.
    pub written: Option<i64>,
    /// Whether the webhook is there with its delivery.
    pub present: bool,
    /// Whether a replay that waits, after a rank no higher, covers it.
    pub covered: bool,
    /// Whether as many replays wait as the webhook holds.
    pub capped: bool,
}

/// Where a replay of a webhook may start, as one read found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplaySpan {
    /// From where its sending started to the head of the chain.
    pub ranks: RangeInclusive<i64>,
    pub host: String,
    /// Whether as many replays wait as the webhook holds, none of them
    /// covering this one.
    pub full: bool,
    /// Whether the row has an audience.
    pub signal_stream: bool,
}

/// Whether a rank of a webhook may be passed, as one read found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassState {
    pub host: String,
    /// Whether the webhook fails at that rank, and no 410 stopped it.
    pub admitted: bool,
    /// The place of the signal that fails among those of its event, for a
    /// signal stream: it alone is passed.
    pub signal: Option<u32>,
    /// The rank of the pass that waits, whatever its webhook became since.
    pub waiting: Option<i64>,
    /// Whether the row has an audience.
    pub signal_stream: bool,
}

/// What the writing of a pass found, read in the statement that writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassFound {
    /// The rank of the event it was written at, when it was written.
    pub written: Option<i64>,
    /// Whether the webhook is there with its delivery.
    pub present: bool,
    /// The rank of the pass that waited already.
    pub waiting: Option<i64>,
}

/// A webhook as it is written. Its instant is the storage's own.
pub struct NewWebhook<'a> {
    pub id: Uuid,
    pub host: &'a str,
    pub sealed_target: &'a [u8],
    pub kinds: &'a [&'static str],
    /// A signal stream has one.
    pub audience: Option<&'a str>,
    pub created_by: &'a str,
}

#[cfg(test)]
mod tests {
    use super::{DeliveryProgress, ProgressReach, StopReason};
    use crate::authz::capability::Capability;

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

    #[test]
    fn the_progress_is_kept_for_a_caller_who_reads_the_chain_alone() {
        let progress = DeliveryProgress::start_at(7, 7);
        for (capabilities, kept) in [
            (&[Capability::EgressWrite][..], None),
            (
                &[Capability::EgressWrite, Capability::AuditRead],
                Some(progress),
            ),
            (&[Capability::AuditRead], Some(progress)),
        ] {
            let reach = ProgressReach::read_by(capabilities);
            assert_eq!(reach.keep(progress), kept, "{capabilities:?}");
        }
    }

    #[test]
    fn a_replay_is_under_way_while_the_cursor_is_short_of_its_rank() {
        assert_eq!(
            DeliveryProgress::find_replaying_until(9, Some(10)),
            Some(10)
        );
        assert_eq!(DeliveryProgress::find_replaying_until(10, Some(10)), None);
        assert_eq!(DeliveryProgress::find_replaying_until(11, Some(10)), None);
        assert_eq!(DeliveryProgress::find_replaying_until(9, None), None);
    }
}

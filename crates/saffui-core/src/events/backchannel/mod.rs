//! Back-channel logout (OpenID Connect Back-Channel Logout 1.0, errata 1): a
//! client a browser session served, and that registered an address for it, is
//! posted a logout token from server to server once the session ends. The
//! token is minted and written in the outbox by the unit of work that ends the
//! session, and lives two minutes; a pass of its own posts it, apart from the
//! mail. A notice is claimed only while a call that starts soon after still
//! ends before its row expires, and its call starts only while it ends before
//! the token expires by the clock of the node: nothing is posted after that.
//! It is never posted again once the client answered it and the answer was
//! settled.

pub mod deferred;
pub mod enqueue;
pub mod pace;
pub mod send;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::Duration;
use uuid::Uuid;

use super::relay::{Claim, ClaimedMessage, ExpiredMessage, Settled, Settlement};
use super::webhooks::turns::Lane;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::StorageError;

/// Which notices a sender of a node takes: two of any client, those an
/// administrator made first, so that clients that registered themselves never
/// hold them up; one of any client by age, so that a client an administrator
/// made that stops answering never holds up the others; and the quick one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeLane {
    AdminsFirst,
    ByAge,
    /// Of clients an administrator made that the node heard answer in time,
    /// then of those it never heard.
    Quick,
}

/// The senders of a node, and which notices each takes: a client that holds a
/// call for its ten seconds keeps one sender, and the others go on.
pub const NODE_SENDERS: [NoticeLane; 4] = [
    NoticeLane::AdminsFirst,
    NoticeLane::AdminsFirst,
    NoticeLane::ByAge,
    NoticeLane::Quick,
];

impl NoticeLane {
    /// The places its names are asked on: those of the quick sender are its own.
    #[must_use]
    pub fn places(self) -> Lane {
        match self {
            Self::AdminsFirst | Self::ByAge => Lane::Any,
            Self::Quick => Lane::Quick,
        }
    }
}

/// What a notice says, kept sealed for its row: the client it is for, where it
/// is posted, its logout token and when that expires. No `Debug`: it carries
/// the token.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogoutNotice {
    pub client_id: String,
    pub address: String,
    pub token: String,
    /// The `exp` of the token, in seconds since the epoch.
    pub expires_at: i64,
    /// The client registered itself: it is posted on the public network alone.
    pub public_only: bool,
}

/// A client of a realm, as the outbox names the one a notice is for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NoticeClient {
    pub realm: Uuid,
    pub client_id: String,
}

/// How a notice is claimed: under which claim, how much must be left of its
/// life, of which clients, and whose notices wait.
pub struct NoticeClaim<'a> {
    pub claim: &'a Claim,
    pub left: Duration,
    pub choice: NoticeChoice<'a>,
    pub crowded: &'a NoticeCrowds,
}

/// The realms and the tenants that ask as many names as they may, of clients
/// an administrator made and, apart, of clients that registered themselves:
/// of each, the notices of that sort of client wait.
#[derive(Debug, Default)]
pub struct NoticeCrowds {
    pub realms: Vec<Uuid>,
    pub tenants: Vec<Uuid>,
    pub self_registered_realms: Vec<Uuid>,
    pub self_registered_tenants: Vec<Uuid>,
}

/// Of which clients a claim takes a notice.
#[derive(Clone, Copy, Debug)]
pub enum NoticeChoice<'a> {
    /// Of any client, those an administrator made before those that
    /// registered themselves.
    AdminsFirst,
    /// Of any client, the one due longest.
    ByAge,
    /// Of a client an administrator made, among these.
    AmongThese(&'a [NoticeClient]),
    /// Of a client an administrator made, none of these.
    NoneOfThese(&'a [NoticeClient]),
}

/// A notice claimed, with the client it is for and the latest data key of its
/// realm, read by the claim itself: nothing more is read between the claim
/// and the call of a notice sealed under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedNotice {
    pub message: ClaimedMessage,
    pub client_id: String,
    pub data_key: Option<WrappedDataKey>,
}

/// What a claim of a notice found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeClaimed {
    Notice(ClaimedNotice),
    /// A row the storage holds and cannot decode, left held.
    Undecodable,
    /// No notice is due, of those the claim may take.
    Nothing,
}

/// How much of the outbox the catch-up of a tenant takes at most: `tokens`
/// in all, `self_registered` of them for clients that registered themselves.
/// A tenant has room once `set` more fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatchUpRoom {
    pub tokens: u32,
    pub self_registered: u32,
    pub set: u32,
}

impl CatchUpRoom {
    /// Whether a tenant whose tokens of the catch-up are `unposted` has no
    /// room for a whole set.
    #[must_use]
    pub fn holds_back(self, unposted: u32) -> bool {
        self.tokens.saturating_sub(unposted) < self.set
    }
}

/// A realm that keeps pairs to be signed later, and what the catch-up of its
/// tenant holds in the outbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferringRealm {
    pub name: String,
    pub tenant: Uuid,
    /// The tokens of its tenant that take its room: of clients an administrator
    /// made, counted to one past room for a set, and the share of the others.
    pub unposted: u32,
    /// Of them, those of clients that registered themselves, counted to
    /// their share at most.
    pub unposted_self_registered: u32,
    /// Of the tokens counted for its tenant, those of each client of this
    /// realm that has some, in the order of their identifiers.
    pub clients: Vec<CatchUpClient>,
}

/// A client of a realm a round lists, and its tokens of the catch-up that
/// wait in the outbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUpClient {
    pub client_id: String,
    /// One of those tokens says it registered itself.
    pub self_registered: bool,
    pub unposted: u32,
}

/// What the passes of the notices read and write across realms.
#[async_trait]
pub trait NoticeRelay: Send + Sync {
    /// Claims the notice due longest, of a client an administrator made
    /// first, among those that are due, are of no realm it passes over, are
    /// of the clients it chooses, that no claim still holds, and that live
    /// `left` longer, and counts the attempt. One operation: no two claims
    /// take one row.
    async fn claim_notice(&self, claim: &NoticeClaim<'_>) -> Result<NoticeClaimed, StorageError>;

    /// Settles a claimed notice, as long as its row is still held under the
    /// token it was claimed with. One to wait leaves the outbox instead when
    /// it would not live `left` longer than the wait.
    async fn settle_notice(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
        left: Duration,
    ) -> Result<Settled, StorageError>;

    /// Removes the notices that no claim holds and that do not live `left`
    /// longer: no claim would take them any more. At most `most` of them.
    async fn remove_expired_notices(
        &self,
        most: u32,
        left: Duration,
    ) -> Result<Vec<ExpiredMessage>, StorageError>;

    /// The data key of a realm at `generation`, when it holds it: that of a
    /// notice sealed under another generation than its claim read. A relay
    /// that does not read it fails, and says so: it never gives a key.
    async fn read_data_key(
        &self,
        _tenant: Uuid,
        _realm: Uuid,
        _generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        tracing::error!("this relay reads no data key of a generation");
        Err(StorageError::Failed)
    }

    /// The enabled realms that keep pairs of a session and its client to be
    /// signed later, `most` at most, each with what the catch-up of its
    /// tenant holds in the outbox, counted once a tenant, and of it what each
    /// client of the realm holds: those of tenants with room for a set first,
    /// then the first realm of each tenant before its second, then by name.
    async fn list_deferring_realms(
        &self,
        most: u32,
        room: CatchUpRoom,
    ) -> Result<Vec<DeferringRealm>, StorageError>;
}

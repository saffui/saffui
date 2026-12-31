//! What a realm says to the outside. A use case writes a message in the
//! outbox, in the unit of work of the change that decided it, sealed; the
//! relay sends it after. Nothing leaves for a change that did not commit, and
//! no connection of the database waits on the network. Beside them, the
//! webhooks of a realm, which its administrators keep.

pub mod backchannel;
pub(crate) mod mail;
pub mod outbox;
pub mod relay;
pub mod signals;
pub mod store;
pub mod webhooks;

#[cfg(feature = "testkit")]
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
#[cfg(feature = "testkit")]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MailContent {
    pub to: String,
    pub subject: String,
    pub text: String,
}

/// What sends a message of the outbox. A relay takes the rows of the
/// channels it knows, and no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// Handed to the mail relay of the deployment.
    Email,
    /// Posted to a client, from server to server, when a session it served
    /// ended.
    BackchannelLogout,
}

impl Channel {
    /// The name the outbox writes it by.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::BackchannelLogout => "backchannel-logout",
        }
    }
}

/// What a mail is for, as its row says it in the clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailPurpose {
    VerificationCode,
    SignInLink,
    PasswordResetLink,
    /// Tells a person of a change of their account. It may wait for a day, the
    /// others for an hour, and has turns of its own.
    SecurityNotice,
}

impl MailPurpose {
    /// The name the outbox writes it by.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerificationCode => "verification_code",
            Self::SignInLink => "sign_in_link",
            Self::PasswordResetLink => "password_reset_link",
            Self::SecurityNotice => "security_notice",
        }
    }
}

/// A message as it is written in the outbox: due at once, and of no use once
/// it lived that long. The instants are the storage's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxMessage {
    pub id: Uuid,
    pub channel: Channel,
    /// None for a logout notice, and for a mail of a version before.
    pub purpose: Option<MailPurpose>,
    /// The client a logout notice is for, named in the clear: the senders
    /// take the notices of clients by it. None for a mail.
    pub recipient: Option<NoticeRecipient>,
    pub sealed_content: Vec<u8>,
    pub lifetime: Duration,
}

/// The client a logout notice is for, as its row names it in the clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeRecipient {
    pub client_id: String,
    /// It registered itself: no sender takes it before one an administrator
    /// made, and the quick one never.
    pub self_registered: bool,
    pub source: NoticeSource,
}

/// What wrote a logout notice. The catch-up keeps no more than its room of
/// the notices it wrote for a tenant in the outbox; those a request wrote
/// count for none of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeSource {
    /// The request that ended its session.
    Ending,
    /// A round of the catch-up, from a pair kept past what a request signs.
    Deferred,
}

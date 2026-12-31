//! The mails that tell a person of a change of their second factors: who is
//! written to, and what the event of the change says of it.

#[cfg(test)]
pub(crate) mod tests;
mod texts;

use std::fmt::Write as _;

use serde_json::{Value, json};
use time::Duration;
use uuid::Uuid;

use self::texts::render_notice;
use crate::app::App;
use crate::error::Failure;
use crate::events::MailPurpose;
use crate::events::outbox::seal_rendered_mail;
use crate::login::throttle::{DigestKind, count_one_more_in_day, digest_notice_counter};
use crate::ports::delivery::MailAddress;
use crate::ports::storage::UnitOfWork;
use crate::settings::MailService;

/// How long a mail that tells a person of a change of their account waits to
/// be sent: as long as any may.
pub(crate) const NOTICE_LIFETIME: Duration = Duration::DAY;

/// How many mails of a day tell one person that a key of theirs answered as a
/// copy would, and how many of codes drawn and codes used, counted together.
const MAX_DAILY_KEY_COPY_NOTICES: u32 = 1;
const MAX_DAILY_RECOVERY_CODE_NOTICES: u32 = 20;

/// What a person is told of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    ApplicationAdded,
    KeyAdded,
    CodesDrawn,
    /// A sign-in by a recovery code.
    CodeSpent,
    CodesSuspended,
    KeyCopySuspected,
    /// By an administrator, as the two below: `codes_voided` when the recovery
    /// codes went with it.
    ApplicationRemoved {
        codes_voided: bool,
    },
    KeysRemoved {
        codes_voided: bool,
    },
    CodesVoided,
}

impl Change {
    /// Whether it gives a way in: it is refused while its notice cannot be
    /// sealed. What takes one away never waits for a mail.
    const fn gives_a_way_in(self) -> bool {
        matches!(
            self,
            Self::ApplicationAdded | Self::KeyAdded | Self::CodesDrawn
        )
    }

    /// What its notices are counted under, and how many a day sends, for those
    /// that have a bound.
    const fn bound_in_day(self) -> Option<(DigestKind, u32)> {
        match self {
            Self::KeyCopySuspected => {
                Some((DigestKind::KeyCopyNotices, MAX_DAILY_KEY_COPY_NOTICES))
            }
            Self::CodesDrawn | Self::CodeSpent => Some((
                DigestKind::RecoveryCodeNotices,
                MAX_DAILY_RECOVERY_CODE_NOTICES,
            )),
            Self::ApplicationAdded
            | Self::KeyAdded
            | Self::CodesSuspended
            | Self::ApplicationRemoved { .. }
            | Self::KeysRemoved { .. }
            | Self::CodesVoided => None,
        }
    }

    /// Whether an administrator made it: the account may be closed by then.
    const fn is_made_by_an_administrator(self) -> bool {
        matches!(
            self,
            Self::ApplicationRemoved { .. } | Self::KeysRemoved { .. } | Self::CodesVoided
        )
    }

    /// Whether the recovery codes went with the factor taken away.
    const fn voided_codes(self) -> bool {
        matches!(
            self,
            Self::ApplicationRemoved { codes_voided: true }
                | Self::KeysRemoved { codes_voided: true }
        )
    }
}

/// Why a person is not written to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Withheld {
    MailOff,
    NoAddress,
    AddressUnverified,
    AddressUnsupported,
    /// Enough mails of the day told them already.
    ToldToday,
    /// The journal of the node says why.
    NotSealed,
}

impl Withheld {
    /// The name an event says it by.
    const fn name(self) -> &'static str {
        match self {
            Self::MailOff => "mail_off",
            Self::NoAddress => "no_address",
            Self::AddressUnverified => "address_unverified",
            Self::AddressUnsupported => "address_unsupported",
            Self::ToldToday => "told_today",
            Self::NotSealed => "not_sealed",
        }
    }
}

/// What became of a notice: the message that waits in the outbox, by the digest
/// of its identifier, or why none does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Notice {
    Queued([u8; 32]),
    Withheld(Withheld),
}

impl Notice {
    /// Names `message` by the SHA-256 of its identifier, as the journal and the
    /// `Message-ID` write it. The event is read before the mail leaves: it does
    /// not name what the mail will carry.
    pub(crate) fn digest_queued(app: &App, message: Uuid) -> Self {
        Self::Queued(app.digester.sha256(message.to_string().as_bytes()))
    }

    /// Says it in the event of the change.
    pub(crate) fn describe_in(self, event: &mut Value) {
        match self {
            Self::Queued(digest) => {
                let mut written = String::with_capacity(64);
                for byte in digest {
                    let _ = write!(written, "{byte:02x}");
                }
                event["notice_queued"] = json!(true);
                event["notice_digest"] = json!(written);
            }
            Self::Withheld(why) => {
                event["notice_queued"] = json!(false);
                event["notice_withheld"] = json!(why.name());
            }
        }
    }
}

/// Where a notice for a person is sent, when they proved an address mail can
/// be sent to.
pub(crate) fn judge_address(
    address: Option<&str>,
    verified: bool,
) -> Result<MailAddress, Withheld> {
    let address = address.ok_or(Withheld::NoAddress)?;
    if !verified {
        return Err(Withheld::AddressUnverified);
    }
    MailAddress::parse(address).ok_or(Withheld::AddressUnsupported)
}

/// Writes to a person of `change`, in the unit of work that makes it, just
/// before its event. What keeps them from being written to is answered and
/// refuses nothing, but a change that gives a way in is refused while its
/// notice cannot be sealed.
///
/// # Errors
///
/// Returns the failure to seal for such a change, or the storage failure.
pub(crate) async fn tell_person(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    change: Change,
) -> Result<Notice, Failure> {
    if app.settings.mail == MailService::Off {
        return Ok(Notice::Withheld(Withheld::MailOff));
    }
    let known = work.read_person_to_tell(person).await?;
    let mailbox = match judge_address(known.address.as_deref(), known.verified) {
        Ok(mailbox) => mailbox,
        Err(why) => return Ok(Notice::Withheld(why)),
    };
    let (scope, now) = (work.scope(), app.now());
    let mail = render_notice(&known, &app.settings.public_origin, change, now);
    let (mail, purpose) = ((&mailbox, &mail), MailPurpose::SecurityNotice);
    let data_key = known.data_key.as_ref();
    let sealed = seal_rendered_mail(app, scope, data_key, mail, purpose, NOTICE_LIFETIME);
    let bound = change.bound_in_day().map(|(kind, most)| {
        digest_notice_counter(app, scope, kind, person).map(|counter| (counter, most))
    });
    let (message, bound) = match sealed.and_then(|message| Ok((message, bound.transpose()?))) {
        Ok(sealed) => sealed,
        Err(failure) if change.gives_a_way_in() => return Err(failure),
        Err(failure) => {
            tracing::error!(
                realm = %scope.realm().as_uuid(),
                code = failure.code.slug(),
                detail = failure.detail.as_deref(),
                "a notice could not be sealed: its change is made, and the person is not told"
            );
            return Ok(Notice::Withheld(Withheld::NotSealed));
        }
    };
    // Last before the message: one that cannot be written counts for none.
    if let Some((counter, most)) = bound
        && !count_one_more_in_day(work, &counter, now, most).await?
    {
        return Ok(Notice::Withheld(Withheld::ToldToday));
    }
    work.insert_outbox_message(&message).await?;
    Ok(Notice::digest_queued(app, message.id))
}

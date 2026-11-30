//! What leaves the deployment for a person. No use case calls it: one writes
//! a row in the outbox, in its unit of work, and the relay sends it after.

use std::fmt;
use std::io;
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

/// The longest local part and the longest label (RFC 5321, section 4.5.3.1.1,
/// and RFC 1035, section 2.3.4), and the longest address that fits a path.
const LOCAL_PART_MAX_BYTES: usize = 64;
const LABEL_MAX_BYTES: usize = 63;
const ADDRESS_MAX_BYTES: usize = 254;

/// An address mail is sent to or from: a dot-atom, an at sign, a domain of
/// labels, in ASCII. Nothing that ends a line, a header or a command fits
/// in one.
#[derive(Clone, PartialEq, Eq)]
pub struct MailAddress(String);

impl MailAddress {
    /// Reads an address. A quoted local part, an address literal and an
    /// address beyond ASCII name no mailbox this deployment writes to. Nor
    /// does what a relay may read as a route (RFC 5321, section 3.6.1 and
    /// appendices C and F.2): `%` in the local part (RFC 1123, section
    /// 5.2.16), `!` as well, and a domain that ends as an IPv4 address does.
    /// The code would reach another domain than the one it proves.
    #[must_use]
    pub fn parse(written: &str) -> Option<Self> {
        let (local, domain) = written.split_once('@')?;
        let atom = |part: &str| !part.is_empty() && part.bytes().all(is_atom_byte);
        let label = |part: &str| {
            (1..=LABEL_MAX_BYTES).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        };
        let top = domain.rsplit('.').next().unwrap_or_default();
        let readable = written.len() <= ADDRESS_MAX_BYTES
            && local.len() <= LOCAL_PART_MAX_BYTES
            && local.split('.').all(atom)
            && domain.contains('.')
            && domain.split('.').all(label)
            && !top.bytes().all(|byte| byte.is_ascii_digit());
        readable.then(|| Self(written.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn domain(&self) -> &str {
        self.0.split_once('@').map_or("", |(_, domain)| domain)
    }
}

// Written by hand: a journal never says the address of a person.
impl fmt::Debug for MailAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MailAddress(..)")
    }
}

/// The characters of an atom (RFC 5322, section 3.2.3), but the two a relay
/// may route by.
fn is_atom_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"#$&'*+-/=?^_`{|}~".contains(&byte)
}

/// A message to one person, the same at each attempt: its identifier and its
/// date are those of its row.
#[derive(Clone)]
pub struct Mail {
    pub id: Uuid,
    pub created_at: OffsetDateTime,
    pub to: MailAddress,
    pub subject: String,
    pub text: String,
}

// Written by hand: the text carries a code, and the address is a person's.
impl fmt::Debug for Mail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Mail")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The steps of a submission, in their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryStep {
    Connection,
    Greeting,
    Hello,
    Sender,
    Recipient,
    Data,
    Message,
}

impl DeliveryStep {
    /// Whether the relay was told nothing of the message yet: the sender is
    /// the one of the deployment, the same for all.
    fn precedes_the_message(self) -> bool {
        match self {
            Self::Connection | Self::Greeting | Self::Hello | Self::Sender => true,
            Self::Recipient | Self::Data | Self::Message => false,
        }
    }
}

impl fmt::Display for DeliveryStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Connection => "the connection",
            Self::Greeting => "the greeting",
            Self::Hello => "EHLO",
            Self::Sender => "MAIL FROM",
            Self::Recipient => "RCPT TO",
            Self::Data => "DATA",
            Self::Message => "the message",
        })
    }
}

/// Why a message was not taken. It carries the step and the code, never the
/// text of the other end, which quotes the address it was sent to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeliveryFailure {
    #[error("{step} was refused with {code}")]
    Refused { step: DeliveryStep, code: u16 },
    #[error("{step} was put off with {code}")]
    PutOff { step: DeliveryStep, code: u16 },
    #[error("the link failed at {step}: {kind}")]
    Link {
        step: DeliveryStep,
        kind: io::ErrorKind,
    },
    #[error("the answer to {step} cannot be read")]
    Unreadable { step: DeliveryStep },
    #[error("the message cannot be written")]
    Unwritable,
    #[error("the message was not handed over to its end")]
    Abandoned,
}

/// What a failure says of the attempts to come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryVerdict {
    /// The relay is at fault, whatever the message and whatever the code:
    /// every message would fare as this one.
    Outage,
    /// Another attempt of this message may be taken.
    Passing,
    /// Every attempt of this message would be answered alike.
    Final,
}

impl DeliveryFailure {
    #[must_use]
    pub fn judge(self) -> DeliveryVerdict {
        match self {
            Self::Refused { step, .. }
            | Self::PutOff { step, .. }
            | Self::Link { step, .. }
            | Self::Unreadable { step }
                if step.precedes_the_message() =>
            {
                DeliveryVerdict::Outage
            }
            Self::Refused { .. } | Self::Unwritable => DeliveryVerdict::Final,
            Self::PutOff { .. } | Self::Link { .. } | Self::Unreadable { .. } | Self::Abandoned => {
                DeliveryVerdict::Passing
            }
        }
    }
}

#[async_trait]
pub trait Mailer: Send + Sync {
    /// The longest one message takes, from its connection to its answer. A
    /// claim of the outbox holds for longer: no other node sends it meanwhile.
    fn budget(&self) -> Duration;

    /// Hands one message over within its budget, away from the threads that
    /// serve requests.
    ///
    /// # Errors
    ///
    /// Returns why it was not taken.
    async fn send_mail(&self, mail: Mail) -> Result<(), DeliveryFailure>;
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{DeliveryFailure, DeliveryStep, DeliveryVerdict, Mail, MailAddress};

    #[test]
    fn an_address_is_a_dot_atom_at_a_domain_of_labels() {
        for written in [
            "ada@example.org",
            "ada.lovelace+saffui@mail.example.org",
            "o'hara@example.org",
            "a@xn--bcher-kva.example",
            "ada@example.4ever",
            // To the byte: a local part, a label and an address of the longest.
            &format!("{}@example.org", "a".repeat(64)),
            &format!("ada@{}.org", "a".repeat(63)),
            &write_address_of(254),
        ] {
            let read = MailAddress::parse(written).expect("an address");
            assert_eq!(read.as_str(), written);
        }
        assert_eq!(
            MailAddress::parse("ada@mail.example.org")
                .as_ref()
                .map(MailAddress::domain),
            Some("mail.example.org")
        );
    }

    #[test]
    fn nothing_that_could_end_a_header_or_a_command_is_an_address() {
        for written in [
            "",
            "ada",
            "@example.org",
            "ada@",
            "ada@localhost",
            "ada@example.org\r\nRCPT TO:<eve@example.org>",
            "ada@example.org\nBcc: eve@example.org",
            "ada\r@example.org",
            "ada@example.org> SIZE=1",
            "<ada@example.org>",
            "ada @example.org",
            "ada@exa mple.org",
            "\"ada\"@example.org",
            "ada,eve@example.org",
            "ada@eve@example.org",
            "ada@[127.0.0.1]",
            ".ada@example.org",
            "ada..lovelace@example.org",
            "ada@example..org",
            "ada@-example.org",
            "ad\u{e9}@example.org",
            "ada@ex\u{e9}mple.org",
            "ada\0@example.org",
            &format!("{}@example.org", "a".repeat(65)),
            &format!("ada@{}.org", "a".repeat(64)),
            &write_address_of(255),
        ] {
            assert!(MailAddress::parse(written).is_none(), "{written:?}");
        }
    }

    /// An address of that many bytes, each of its parts within its own bound.
    fn write_address_of(bytes: usize) -> String {
        let labels = [50, 50, 50, 50, bytes - 212].map(|length| "a".repeat(length));
        let address = format!("ada@{}.org", labels.join("."));
        assert_eq!(address.len(), bytes);
        address
    }

    /// A relay that trusts its own machine rewrites these, and hands the
    /// message over to the domain they hide.
    #[test]
    fn nothing_a_relay_may_read_as_a_route_is_an_address() {
        for written in [
            "eve%evil.example@corp.example",
            "evil.example!eve@corp.example",
            "eve@127.0.0.1",
            "eve@10.0.0.1",
            "eve@corp.1",
        ] {
            assert!(MailAddress::parse(written).is_none(), "{written:?}");
        }
    }

    #[test]
    fn neither_the_address_nor_the_text_is_told_by_a_debug_form() {
        let mail = Mail {
            id: Uuid::from_u128(7),
            created_at: OffsetDateTime::UNIX_EPOCH,
            to: MailAddress::parse("ada@example.org").expect("an address"),
            subject: "Your code".to_owned(),
            text: "123456".to_owned(),
        };

        let told = format!("{mail:?} {:?}", mail.to);

        for kept in ["ada", "123456", "Your code"] {
            assert!(!told.contains(kept), "{told}");
        }
    }

    /// Every failure a step can end in.
    fn list_failures_at(step: DeliveryStep) -> [DeliveryFailure; 4] {
        [
            DeliveryFailure::Refused { step, code: 554 },
            DeliveryFailure::PutOff { step, code: 421 },
            DeliveryFailure::Link {
                step,
                kind: std::io::ErrorKind::TimedOut,
            },
            DeliveryFailure::Unreadable { step },
        ]
    }

    #[test]
    fn what_fails_before_the_message_is_named_is_the_fault_of_the_relay_whatever_it_answers() {
        for (step, told) in [
            (DeliveryStep::Connection, "the connection"),
            (DeliveryStep::Greeting, "the greeting"),
            (DeliveryStep::Hello, "EHLO"),
            (DeliveryStep::Sender, "MAIL FROM"),
        ] {
            assert_eq!(step.to_string(), told);
            for failure in list_failures_at(step) {
                assert_eq!(failure.judge(), DeliveryVerdict::Outage, "{failure}");
            }
        }
    }

    #[test]
    fn of_what_fails_after_only_a_refusal_is_final() {
        for (step, told) in [
            (DeliveryStep::Recipient, "RCPT TO"),
            (DeliveryStep::Data, "DATA"),
            (DeliveryStep::Message, "the message"),
        ] {
            assert_eq!(step.to_string(), told);
            let [refused, put_off, link, unreadable] = list_failures_at(step);
            assert_eq!(refused.judge(), DeliveryVerdict::Final, "{refused}");
            for failure in [put_off, link, unreadable] {
                assert_eq!(failure.judge(), DeliveryVerdict::Passing, "{failure}");
            }
        }
        let written = DeliveryFailure::Unwritable.judge();
        assert_eq!(written, DeliveryVerdict::Final);
        let abandoned = DeliveryFailure::Abandoned.judge();
        assert_eq!(abandoned, DeliveryVerdict::Passing);
    }
}

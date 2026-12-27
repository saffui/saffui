//! What leaves the deployment, for a person or for the receiver of a webhook.
//! No use case calls it: one writes a row in the outbox or an event in the
//! chain, in its unit of work, and the relay sends it after.

use std::fmt;
use std::io;
use std::time::Duration;

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::transport::{HandshakeFailure, is_label};
use crate::events::webhooks::turns::Lane;
use crate::secret::Secret;
use crate::tenancy::{RealmId, TenantId};

/// The longest local part (RFC 5321, section 4.5.3.1.1), and the longest
/// address that fits a path.
const LOCAL_PART_MAX_BYTES: usize = 64;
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
        let top = domain.rsplit('.').next().unwrap_or_default();
        let readable = written.len() <= ADDRESS_MAX_BYTES
            && local.len() <= LOCAL_PART_MAX_BYTES
            && local.split('.').all(atom)
            && domain.contains('.')
            && domain.split('.').all(is_label)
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

/// A language in the compiled mail catalog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MailLanguage {
    #[default]
    En,
    Fr,
}

impl MailLanguage {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Fr => "fr",
        }
    }

    #[must_use]
    pub fn read(tag: &str) -> Option<Self> {
        match tag {
            "en" => Some(Self::En),
            "fr" => Some(Self::Fr),
            _ => None,
        }
    }
}

/// The markup of a mail: the compiled layout writes it, and a relay reads it
/// back from the outbox.
pub use crate::events::mail::MailHtml;

#[derive(Clone)]
pub enum MailBody {
    Text(String),
    Alternative {
        text: String,
        html: MailHtml,
        language: MailLanguage,
    },
}

impl MailBody {
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Text(text) | Self::Alternative { text, .. } => text,
        }
    }
}

/// A message to one person, the same at each attempt: its identifier and its
/// date are those of its row.
#[derive(Clone)]
pub struct Mail {
    pub id: Uuid,
    pub created_at: OffsetDateTime,
    pub to: MailAddress,
    pub subject: String,
    pub body: MailBody,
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

/// The steps of a submission, in their order. TLS may also start after EHLO,
/// which is then said again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryStep {
    Connection,
    /// Until the other end proved who it is: STARTTLS, if any, and the handshake.
    Upgrade,
    Greeting,
    Hello,
    Authentication,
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
            Self::Connection
            | Self::Upgrade
            | Self::Greeting
            | Self::Hello
            | Self::Authentication
            | Self::Sender => true,
            Self::Recipient | Self::Data | Self::Message => false,
        }
    }
}

impl fmt::Display for DeliveryStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Connection => "the connection",
            Self::Upgrade => "the start of TLS",
            Self::Greeting => "the greeting",
            Self::Hello => "EHLO",
            Self::Authentication => "AUTH",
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
    /// As `Link`, where the relay answered nothing to a hybrid key exchange.
    #[error(
        "the link failed at {step}: {0}, after a hybrid key exchange was offered (hybrid-links)",
        step = DeliveryStep::Upgrade
    )]
    HybridLink(io::ErrorKind),
    #[error("the answer to {step} cannot be read")]
    Unreadable { step: DeliveryStep },
    #[error("the relay offers no STARTTLS, and is told nothing in clear")]
    TlsNotOffered,
    #[error("the relay did not prove who it is: {0}")]
    Handshake(HandshakeFailure),
    #[error("the relay offers no way to authenticate that this node knows")]
    MechanismNotOffered,
    /// Told apart from any other refusal (RFC 4954, section 6, code 535).
    #[error("the relay refused the credentials of this node")]
    CredentialsRefused,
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
            Self::TlsNotOffered
            | Self::HybridLink(_)
            | Self::Handshake(_)
            | Self::MechanismNotOffered
            | Self::CredentialsRefused => DeliveryVerdict::Outage,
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

/// What one attempt posts to a webhook, whole. No `Debug`: the body of a
/// signal stream is a signed token.
pub struct WebhookRequest {
    /// It often carries a token of its own.
    pub url: Secret,
    /// Every header but those of the protocol itself, each once.
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// Whose webhook it is: each counts its names from when they are asked
    /// until they are answered.
    pub tenant: TenantId,
    pub realm: RealmId,
}

/// What the receiver of a webhook answered: nothing of its body is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookAnswer {
    pub status: u16,
    /// As it was written, whatever it holds.
    pub retry_after: Option<String>,
}

/// Why a call was not answered. It is written in the journal, and nothing of
/// it names a host, an address or a URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CallFailure {
    #[error("its URL is not one this node reads")]
    Unreadable,
    #[error("it leads where this deployment does not call")]
    AddressRefused,
    #[error("its name leads nowhere")]
    NameUnknown,
    #[error("it is not reached: {0}")]
    Link(io::ErrorKind),
    /// As `Link`, then as `TimedOut`, where nothing was answered to a hybrid
    /// key exchange.
    #[error("it is not reached: {0}, after a hybrid key exchange was offered (hybrid-links)")]
    HybridLink(io::ErrorKind),
    #[error("it did not answer in time, after a hybrid key exchange was offered (hybrid-links)")]
    HybridTimedOut,
    #[error("it did not prove who it is: {0}")]
    Handshake(HandshakeFailure),
    #[error("what it answered is no answer this node reads")]
    Protocol,
    #[error("it did not answer in time")]
    TimedOut,
    #[error("this node asks as many names as it may already")]
    Busy,
    #[error("this node gave the call up")]
    Abandoned,
    /// This node asks as many names of the realm or of the tenant as it may:
    /// which of the two.
    #[error("this node asks as many names of the same crowd as it may already")]
    Crowded(CrowdKind),
}

/// Whose names a node asks together, each counted apart from the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CrowdKind {
    Realm,
    Tenant,
}

/// Who posts to webhooks.
#[async_trait]
pub trait WebhookCaller: Send + Sync {
    /// How long a call may take, from its name to the head of its answer.
    fn budget(&self) -> Duration;

    /// Posts a request, once and to nobody else: no redirection is followed.
    async fn post_webhook(&self, request: WebhookRequest) -> Result<WebhookAnswer, CallFailure>;
}

/// What one attempt posts to the back-channel logout address of a client,
/// whole: a form that carries its logout token alone. No `Debug`: the body
/// is the token.
pub struct LogoutRequest {
    /// Where it is posted, held as the call of a webhook holds its own.
    pub url: Secret,
    /// Every header but those of the protocol itself, each once.
    pub headers: [(&'static str, String); 2],
    pub body: Vec<u8>,
    /// It goes to the public network alone, whatever ranges the operator
    /// opened: the client registered itself.
    pub public_only: bool,
    /// The places its names are asked on: those of the quick sender are its
    /// own.
    pub lane: Lane,
    /// Whose client it is: each counts its names from when they are asked
    /// until they are answered.
    pub tenant: TenantId,
    pub realm: RealmId,
}

/// Who posts logout tokens to the clients a session served. A port apart
/// from that of the webhooks: its requests have other headers and a shorter
/// budget, and it goes out the same way.
#[async_trait]
pub trait LogoutCaller: Send + Sync {
    /// How long a call may take, from its name to the head of its answer.
    fn budget(&self) -> Duration;

    /// Posts a request, once and to nobody else, and tells the status it
    /// was answered: no redirection is followed, and no body is read.
    async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure>;
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        CallFailure, DeliveryFailure, DeliveryStep, DeliveryVerdict, Mail, MailAddress, MailBody,
    };
    use crate::features::Feature;
    use crate::ports::transport::HandshakeFailure;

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
            body: MailBody::Text("123456".to_owned()),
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
            (DeliveryStep::Upgrade, "the start of TLS"),
            (DeliveryStep::Greeting, "the greeting"),
            (DeliveryStep::Hello, "EHLO"),
            (DeliveryStep::Authentication, "AUTH"),
            (DeliveryStep::Sender, "MAIL FROM"),
        ] {
            assert_eq!(step.to_string(), told);
            for failure in list_failures_at(step) {
                assert_eq!(failure.judge(), DeliveryVerdict::Outage, "{failure}");
            }
        }
    }

    /// The code of a person is not spent on what the operator must mend.
    #[test]
    fn a_relay_that_does_not_prove_itself_or_takes_no_credentials_is_at_fault_and_says_why() {
        for (failure, told) in [
            (DeliveryFailure::TlsNotOffered, "offers no STARTTLS"),
            (
                DeliveryFailure::Handshake(HandshakeFailure::Untrusted),
                "no authority this node trusts",
            ),
            (
                DeliveryFailure::Handshake(HandshakeFailure::AnotherName),
                "its certificate is for another name",
            ),
            (
                DeliveryFailure::Handshake(HandshakeFailure::Version),
                "no version of TLS this node accepts",
            ),
            (
                DeliveryFailure::MechanismNotOffered,
                "no way to authenticate that this node knows",
            ),
            (
                DeliveryFailure::CredentialsRefused,
                "refused the credentials",
            ),
        ] {
            assert_eq!(failure.judge(), DeliveryVerdict::Outage, "{failure}");
            assert!(failure.to_string().contains(told), "{failure}");
        }
    }

    #[test]
    fn a_link_cut_on_a_hybrid_offer_is_told_as_any_other_with_the_name_of_the_capability() {
        let kind = std::io::ErrorKind::TimedOut;
        let step = DeliveryStep::Upgrade;
        let mail = DeliveryFailure::HybridLink(kind);
        for (told, ordinary) in [
            (
                mail.to_string(),
                DeliveryFailure::Link { step, kind }.to_string(),
            ),
            (
                CallFailure::HybridLink(kind).to_string(),
                CallFailure::Link(kind).to_string(),
            ),
            (
                CallFailure::HybridTimedOut.to_string(),
                CallFailure::TimedOut.to_string(),
            ),
        ] {
            let offered = "after a hybrid key exchange was offered";
            let name = Feature::HybridLinks.slug();
            assert_eq!(told, format!("{ordinary}, {offered} ({name})"));
        }
        assert_eq!(mail.judge(), DeliveryVerdict::Outage);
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

//! Mail, handed over to the relay the operator names: one of this machine in
//! clear over its loopback and without credentials, or any other over TLS,
//! once it proved to be the one that was named. No relay chooses for itself
//! whether its link is encrypted.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use saffui_core::ports::delivery::{DeliveryFailure, Mail, MailAddress, Mailer};
use saffui_core::ports::transport::{HostName, SecureTransport, ServerName};

use crate::auth::SmtpCredentials;
use crate::message::write_message;
use crate::resolve::Resolver;
use crate::smtp::{Envelope, Route, SecuredRoute, submit_message};

/// How long a relay is waited for: at each command, from what it is sent to
/// its answer, and for the whole message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailPatience {
    pub command: Duration,
    pub message: Duration,
}

impl Default for MailPatience {
    fn default() -> Self {
        Self {
            command: Duration::from_mins(1),
            message: Duration::from_mins(2),
        }
    }
}

/// Why what an operator wrote names no relay. What was written is not
/// repeated: it may carry a user and a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailRelayError {
    #[error("a mail relay is named without credentials: they are settings of their own")]
    Credentials,
    #[error(
        "a mail relay is named without parameters: smtps:// starts TLS at once, and smtp:// requires STARTTLS"
    )]
    Parameters,
    #[error(
        "expected smtps://host:port (TLS at once) or smtp://host:port (STARTTLS required, or in clear to a loopback address written in digits), the port written and nothing after it"
    )]
    Unreadable,
}

/// When the link to a relay is secured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsStart {
    /// Before anything is said (RFC 8314, section 3).
    Implicit,
    /// Once it is asked for, and it must be granted (RFC 3207).
    Required,
}

/// A mail relay of this machine: an address of its loopback, and a port. No
/// name is kept, so none ever reaches the resolver of the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackRelay(SocketAddr);

/// A mail relay that must prove who it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecuredRelay {
    server: ServerName,
    port: u16,
    start: TlsStart,
}

/// The mail relay an operator names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailRelay {
    Loopback(LoopbackRelay),
    Secured(SecuredRelay),
}

impl MailRelay {
    /// Reads where the relay is, and how the link to it is protected.
    ///
    /// # Errors
    ///
    /// Returns why it is no relay this build reaches.
    pub fn parse(written: &str) -> Result<Self, MailRelayError> {
        let (scheme, authority) = written
            .split_once("://")
            .ok_or(MailRelayError::Unreadable)?;
        if authority.contains('@') {
            return Err(MailRelayError::Credentials);
        }
        if authority.contains('?') {
            return Err(MailRelayError::Parameters);
        }
        let start = match scheme {
            "smtps" => TlsStart::Implicit,
            "smtp" => TlsStart::Required,
            _ => return Err(MailRelayError::Unreadable),
        };
        let (server, port) = read_authority(authority).ok_or(MailRelayError::Unreadable)?;
        Ok(match (server, start) {
            // In digits alone: a name may lead to any address.
            (ServerName::Address(address), TlsStart::Required) if address.is_loopback() => {
                Self::Loopback(LoopbackRelay(SocketAddr::new(address, port)))
            }
            (server, start) => Self::Secured(SecuredRelay {
                server,
                port,
                start,
            }),
        })
    }
}

/// Reads a host and its port, which is always written.
fn read_authority(written: &str) -> Option<(ServerName, u16)> {
    let (host, port) = written.rsplit_once(':')?;
    // Digits alone: `u16::from_str` also takes a sign.
    let digits = port.bytes().all(|byte| byte.is_ascii_digit());
    let port = port.parse().ok().filter(|port| digits && *port != 0)?;
    let bracketed = host
        .strip_prefix('[')
        .map(|rest| rest.strip_suffix(']').unwrap_or_default());
    let address = match bracketed {
        Some(inside) => Some(IpAddr::V6(inside.parse().ok()?)),
        None => host.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
    };
    let Some(address) = address else {
        return HostName::parse(host).map(|name| (ServerName::Name(name), port));
    };
    // An IPv4 address has one form, and a relay is one machine.
    let is_one = address.to_canonical() == address
        && !address.is_unspecified()
        && !address.is_multicast()
        && address != IpAddr::V4(Ipv4Addr::BROADCAST);
    is_one.then_some((ServerName::Address(address), port))
}

impl fmt::Display for MailRelay {
    /// Where it is, and how the link to it is protected.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relay = match self {
            Self::Loopback(LoopbackRelay(address)) => {
                return write!(formatter, "{address}, in clear over the loopback");
            }
            Self::Secured(relay) => relay,
        };
        match &relay.server {
            ServerName::Name(name) => write!(formatter, "{}:{}", name.as_str(), relay.port)?,
            ServerName::Address(address) => {
                write!(formatter, "{}", SocketAddr::new(*address, relay.port))?;
            }
        }
        formatter.write_str(match relay.start {
            TlsStart::Implicit => ", TLS at once",
            TlsStart::Required => ", STARTTLS required",
        })
    }
}

/// Hands mail over by SMTP, from one sender for the whole deployment.
pub struct SmtpMailer {
    route: Arc<Route>,
    from: MailAddress,
    patience: MailPatience,
}

impl SmtpMailer {
    /// One that hands it over to a relay of this machine.
    #[must_use]
    pub fn over_loopback(relay: LoopbackRelay, from: MailAddress, patience: MailPatience) -> Self {
        Self {
            route: Arc::new(Route::Clear(relay.0)),
            from,
            patience,
        }
    }

    /// One that hands it over to a relay `transport` has prove who it is,
    /// which is told the credentials of the deployment if it has any.
    #[must_use]
    pub fn over_tls(
        relay: SecuredRelay,
        transport: Arc<dyn SecureTransport>,
        credentials: Option<SmtpCredentials>,
        from: MailAddress,
        patience: MailPatience,
    ) -> Self {
        let route = SecuredRoute {
            server: relay.server,
            port: relay.port,
            client: from.domain().to_owned(),
            start: relay.start,
            transport,
            credentials,
            resolver: Resolver::of_the_system(),
        };
        Self {
            route: Arc::new(Route::Secured(Box::new(route))),
            from,
            patience,
        }
    }
}

/// Tells the thread that hands a message over that nobody waits for it any
/// more, when the one that did goes: a node that stops does not wait for a
/// relay that does not answer.
struct Waiting(Arc<AtomicBool>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    fn budget(&self) -> Duration {
        self.patience.message
    }

    async fn send_mail(&self, mail: Mail) -> Result<(), DeliveryFailure> {
        let message = write_message(&self.from, &mail)?;
        let dropped = Arc::new(AtomicBool::new(false));
        let waiting = Waiting(Arc::clone(&dropped));
        let (route, from, patience) = (Arc::clone(&self.route), self.from.clone(), self.patience);
        let handed = tokio::task::spawn_blocking(move || {
            let envelope = Envelope {
                from: &from,
                to: &mail.to,
                message: &message,
            };
            submit_message(&route, &envelope, patience, &dropped)
        })
        .await;
        drop(waiting);
        handed.unwrap_or(Err(DeliveryFailure::Abandoned))
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use saffui_core::ports::delivery::{DeliveryFailure, DeliveryStep, Mail, MailAddress, Mailer};
    use saffui_core::ports::transport::{HostName, ServerName};
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        LoopbackRelay, MailPatience, MailRelay, MailRelayError, SecuredRelay, SmtpMailer, TlsStart,
    };
    use crate::testing::{Script, Veil, start_relay};

    fn mailer(relay: SocketAddr) -> SmtpMailer {
        SmtpMailer::over_loopback(
            LoopbackRelay(relay),
            MailAddress::parse("no-reply@id.example.test").expect("an address"),
            MailPatience::default(),
        )
    }

    fn mail(subject: &str) -> Mail {
        Mail {
            id: Uuid::from_u128(7),
            created_at: OffsetDateTime::UNIX_EPOCH,
            to: MailAddress::parse("ada@example.org").expect("an address"),
            subject: subject.to_owned(),
            body: saffui_core::ports::delivery::MailBody::Text("Your code is 123456.\n".to_owned()),
        }
    }

    #[test]
    fn a_relay_is_reached_in_clear_at_a_loopback_address_written_in_digits_alone() {
        for (written, kept) in [
            ("smtp://127.0.0.1:25", "127.0.0.1:25"),
            ("smtp://127.0.0.2:1025", "127.0.0.2:1025"),
            ("smtp://127.0.0.1:587", "127.0.0.1:587"),
            ("smtp://[::1]:25", "[::1]:25"),
        ] {
            let relay = LoopbackRelay(kept.parse().expect("an address"));
            assert_eq!(
                MailRelay::parse(written),
                Ok(MailRelay::Loopback(relay)),
                "{written}"
            );
            let told = MailRelay::Loopback(relay).to_string();
            assert_eq!(told, format!("{kept}, in clear over the loopback"));
        }
    }

    #[test]
    fn any_other_relay_is_secured_at_once_or_by_starttls_as_its_scheme_says() {
        let name = |written| ServerName::Name(HostName::parse(written).expect("a name"));
        let at = |written: &str| ServerName::Address(written.parse().expect("an address"));
        for (written, server, port, start, told) in [
            (
                "smtps://mail.example.org:465",
                name("mail.example.org"),
                465,
                TlsStart::Implicit,
                "mail.example.org:465, TLS at once",
            ),
            (
                "smtp://mail.example.org:587",
                name("mail.example.org"),
                587,
                TlsStart::Required,
                "mail.example.org:587, STARTTLS required",
            ),
            (
                "smtp://xn--bcher-kva.example:25",
                name("xn--bcher-kva.example"),
                25,
                TlsStart::Required,
                "xn--bcher-kva.example:25, STARTTLS required",
            ),
            (
                "smtp://localhost:25",
                name("localhost"),
                25,
                TlsStart::Required,
                "localhost:25, STARTTLS required",
            ),
            (
                "smtps://localhost:465",
                name("localhost"),
                465,
                TlsStart::Implicit,
                "localhost:465, TLS at once",
            ),
            (
                "smtps://127.0.0.1:465",
                at("127.0.0.1"),
                465,
                TlsStart::Implicit,
                "127.0.0.1:465, TLS at once",
            ),
            (
                "smtp://192.168.1.1:25",
                at("192.168.1.1"),
                25,
                TlsStart::Required,
                "192.168.1.1:25, STARTTLS required",
            ),
            (
                "smtp://[2001:db8::1]:587",
                at("2001:db8::1"),
                587,
                TlsStart::Required,
                "[2001:db8::1]:587, STARTTLS required",
            ),
            (
                "smtps://[::1]:65535",
                at("::1"),
                65_535,
                TlsStart::Implicit,
                "[::1]:65535, TLS at once",
            ),
        ] {
            let relay = MailRelay::Secured(SecuredRelay {
                server,
                port,
                start,
            });
            assert_eq!(relay.to_string(), told);
            assert_eq!(MailRelay::parse(written), Ok(relay), "{written}");
        }
    }

    #[test]
    fn what_names_no_relay_is_refused() {
        for rest in [
            "",
            "127.0.0.1",
            "mail.example.org",
            "mail.example.org:",
            "mail.example.org:0",
            "mail.example.org:65536",
            "mail.example.org:+25",
            "mail.example.org:smtp",
            "mail.example.org:25/",
            "mail.example.org:25/x",
            "mail.example.org:25#x",
            "mail.example.org:25 ",
            "mail.example.org.:25",
            "mail_1.example.org:25",
            "m\u{e9}l.example.org:25",
            ":25",
            "127.0.0.1:+25",
            "127.0.0.1:0",
            "0.0.0.0:25",
            "255.255.255.255:25",
            "224.0.0.1:25",
            "2130706433:25",
            "0x7f.1:25",
            "0x7f000001:25",
            "127.1:25",
            "127.0.0.01:25",
            "[::]:25",
            "[ff02::1]:25",
            "[::ffff:127.0.0.1]:25",
            "[::ffff:192.0.2.1]:25",
            "[::1%1]:25",
            "[localhost]:25",
            "[127.0.0.1]:25",
            "[::1:25",
            "::1:25",
        ] {
            for scheme in ["smtp://", "smtps://"] {
                assert_eq!(
                    MailRelay::parse(&format!("{scheme}{rest}")),
                    Err(MailRelayError::Unreadable),
                    "{scheme}{rest}"
                );
            }
        }
        for written in [
            "",
            "127.0.0.1:25",
            "mail.example.org:465",
            "http://127.0.0.1:25",
            "SMTP://127.0.0.1:25",
            "SMTPS://mail.example.org:465",
            "smtp+starttls://mail.example.org:587",
            "smtptls://mail.example.org:587",
            "smtp:mail.example.org:25",
        ] {
            let refused = MailRelay::parse(written);
            assert_eq!(refused, Err(MailRelayError::Unreadable), "{written}");
        }
    }

    #[test]
    fn a_relay_named_with_credentials_or_parameters_is_refused_by_what_it_holds() {
        for written in [
            "smtp://ada:hunter2@127.0.0.1:25",
            "smtps://ada:hunter2@mail.example.org:465",
            "smtp://ada@mail.example.org:587",
            "smtp://ada:hunter2@mail.example.org:587?tls=required",
        ] {
            let refused = MailRelay::parse(written).expect_err("credentials");
            assert_eq!(refused, MailRelayError::Credentials, "{written}");
            assert!(!refused.to_string().contains("hunter2"));
        }
        for written in [
            "smtp://mail.example.org:587?tls=required",
            "smtp://127.0.0.1:25?tls=opportunistic",
            "smtps://mail.example.org:465?tls=",
            "smtps://mail.example.org:465?x=1",
        ] {
            let refused = MailRelay::parse(written);
            assert_eq!(refused, Err(MailRelayError::Parameters), "{written}");
        }
    }

    /// The relay is asked for under the name that was written, and reached
    /// where the resolver of the system says it is.
    #[tokio::test]
    async fn a_message_is_handed_over_to_a_relay_that_proved_who_it_is() {
        for start in [TlsStart::Implicit, TlsStart::Required] {
            let script = Script {
                veiled: start == TlsStart::Implicit,
                ..Script::default()
            };
            let (relay, heard) = start_relay(script);
            let name = ServerName::Name(HostName::parse("localhost").expect("a name"));
            let named = SecuredRelay {
                server: name.clone(),
                port: relay.port(),
                start,
            };
            let veil = Arc::new(Veil::default());
            let from = MailAddress::parse("no-reply@id.example.test").expect("an address");
            let patience = MailPatience::default();
            let mailer = SmtpMailer::over_tls(named, veil.clone(), None, from, patience);

            let started = Instant::now();
            assert_eq!(mailer.send_mail(mail("Your code")).await, Ok(()));
            // Nothing is waited for in clear where TLS starts at once.
            assert!(started.elapsed() < Duration::from_secs(20));

            let heard = heard.join().expect("a relay");
            assert!(heard.iter().any(|line| line == "~EHLO id.example.test"));
            assert!(heard.iter().any(|line| line == "~Subject: Your code"));
            assert!(!heard.iter().any(|line| line == "Subject: Your code"));
            assert_eq!(*veil.asked.lock().expect("the names"), [name]);
        }
    }

    #[tokio::test]
    async fn a_message_of_the_core_is_handed_over_whole() {
        let (relay, heard) = start_relay(Script::default());

        assert_eq!(mailer(relay).send_mail(mail("Your code")).await, Ok(()));

        let heard = heard.join().expect("a relay");
        for line in [
            "MAIL FROM:<no-reply@id.example.test>",
            "RCPT TO:<ada@example.org>",
            "From: <no-reply@id.example.test>",
            "To: <ada@example.org>",
            "Subject: Your code",
            "Message-ID: <00000000-0000-0000-0000-000000000007@id.example.test>",
            "WW91ciBjb2RlIGlzIDEyMzQ1Ni4NCg==",
        ] {
            assert!(
                heard.iter().any(|said| said == line),
                "{line} is not in {heard:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_message_that_cannot_be_written_is_handed_to_no_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        listener.set_nonblocking(true).expect("a setting");
        let relay = listener.local_addr().expect("an address");

        let outcome = mailer(relay)
            .send_mail(mail("Code\r\nBcc: eve@example.org"))
            .await;

        assert_eq!(outcome, Err(DeliveryFailure::Unwritable));
        assert_eq!(
            listener.accept().map(|_| ()).map_err(|error| error.kind()),
            Err(ErrorKind::WouldBlock),
            "no connection was opened"
        );
    }

    /// A node that stops drops its tasks, then waits for its threads: it does
    /// not wait as long as a relay may be silent.
    #[test]
    fn a_runtime_that_goes_waits_for_no_relay_that_does_not_answer() {
        let (relay, heard) = start_relay(Script::answering("EHLO", b""));
        let mailer = Arc::new(mailer(relay));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");

        runtime.block_on(async {
            let sending = tokio::spawn(async move { mailer.send_mail(mail("Your code")).await });
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!sending.is_finished(), "the relay says nothing");
        });
        let stopping = Instant::now();
        drop(runtime);

        assert!(
            stopping.elapsed() < Duration::from_secs(3),
            "waited {:?} where a command may take a minute",
            stopping.elapsed()
        );
        heard.join().expect("a relay");
    }

    /// What the core holds a claim by: never less than what a message may take.
    #[test]
    fn the_budget_of_a_mailer_is_what_it_was_given_for_a_message() {
        let mut mailer = mailer("127.0.0.1:25".parse().expect("an address"));
        assert_eq!(mailer.budget(), Duration::from_mins(2));

        mailer.patience.message = Duration::from_mins(5);
        assert_eq!(mailer.budget(), Duration::from_mins(5));
    }

    #[tokio::test]
    async fn a_relay_is_waited_for_no_longer_than_the_mailer_was_given() {
        let (short, long) = (Duration::from_secs(1), Duration::from_mins(2));
        for (command, message) in [(short, long), (long, short)] {
            let (relay, heard) = start_relay(Script::answering("RCPT", b""));
            let mut mailer = mailer(relay);
            mailer.patience = MailPatience { command, message };
            let started = Instant::now();

            let outcome = mailer.send_mail(mail("Your code")).await;

            assert_eq!(
                outcome,
                Err(DeliveryFailure::Link {
                    step: DeliveryStep::Recipient,
                    kind: ErrorKind::TimedOut
                })
            );
            assert!(started.elapsed() < Duration::from_secs(20));
            heard.join().expect("a relay");
        }
    }
}

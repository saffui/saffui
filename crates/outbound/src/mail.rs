//! Mail, handed over to the relay the operator names: a server of this
//! machine, reached in clear over its loopback and without credentials. A
//! relay anywhere else is reached by no mode of this build: its link would
//! be read by whoever stands on the way, and it carries the codes of people.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use saffui_core::ports::delivery::{DeliveryFailure, Mail, MailAddress, Mailer};

use crate::message::write_message;
use crate::smtp::submit_message;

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
    #[error(
        "smtps:// and STARTTLS are not served yet: name a mail relay of this machine, as smtp://127.0.0.1:25"
    )]
    TlsNotServed,
    #[error("a mail relay is sent no credentials: the link to it is in clear")]
    Credentials,
    #[error(
        "a mail relay is reached in clear, on this machine alone: expected smtp:// and a loopback address written in digits, with its port and nothing after it (smtp://127.0.0.1:25 or smtp://[::1]:25)"
    )]
    NotOfThisMachine,
}

/// A mail relay of this machine: an address of its loopback, and a port. No
/// name is kept, so none ever reaches the resolver of the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailRelay(SocketAddr);

impl MailRelay {
    /// Reads where the relay is.
    ///
    /// # Errors
    ///
    /// Returns why it is no relay of this machine.
    pub fn parse(written: &str) -> Result<Self, MailRelayError> {
        let (scheme, authority) = written
            .split_once("://")
            .ok_or(MailRelayError::NotOfThisMachine)?;
        if scheme.to_ascii_lowercase().contains("tls")
            || scheme.eq_ignore_ascii_case("smtps")
            || authority.to_ascii_lowercase().contains("tls=")
        {
            return Err(MailRelayError::TlsNotServed);
        }
        if authority.contains('@') {
            return Err(MailRelayError::Credentials);
        }
        // An address, never a name: the resolver may answer with any address.
        let address = authority
            .parse()
            .ok()
            .filter(|_| scheme == "smtp")
            .ok_or(MailRelayError::NotOfThisMachine)?;
        let zoned = matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0);
        if !address.ip().is_loopback() || address.port() == 0 || zoned {
            return Err(MailRelayError::NotOfThisMachine);
        }
        Ok(Self(address))
    }
}

/// Hands mail over by SMTP, from one sender for the whole deployment.
pub struct SmtpMailer {
    relay: MailRelay,
    from: MailAddress,
    patience: MailPatience,
}

impl SmtpMailer {
    #[must_use]
    pub fn new(relay: MailRelay, from: MailAddress, patience: MailPatience) -> Self {
        Self {
            relay,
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
        let (relay, from, patience) = (self.relay.0, self.from.clone(), self.patience);
        let handed = tokio::task::spawn_blocking(move || {
            submit_message(relay, &from, &mail.to, &message, patience, &dropped)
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
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{MailPatience, MailRelay, MailRelayError, SmtpMailer};
    use crate::testing::{Script, start_relay};

    fn mailer(relay: SocketAddr) -> SmtpMailer {
        SmtpMailer::new(
            MailRelay::parse(&format!("smtp://{relay}")).expect("a relay of this machine"),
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
            text: "Your code is 123456.\n".to_owned(),
        }
    }

    #[test]
    fn a_relay_is_an_address_of_the_loopback_of_this_machine_written_in_digits() {
        for (written, kept) in [
            ("smtp://127.0.0.1:25", "127.0.0.1:25"),
            ("smtp://127.0.0.2:1025", "127.0.0.2:1025"),
            ("smtp://127.0.0.1:587", "127.0.0.1:587"),
            ("smtp://[::1]:25", "[::1]:25"),
        ] {
            assert_eq!(
                MailRelay::parse(written).map(|relay| relay.0.to_string()),
                Ok(kept.to_owned()),
                "{written}"
            );
        }
        for written in [
            "",
            "127.0.0.1:25",
            "smtp://",
            "smtp://127.0.0.1",
            "smtp://127.0.0.1:0",
            "smtp://127.0.0.1:25/",
            "smtp://127.0.0.1:25?x=1",
            "smtp://127.0.0.1:+25",
            "smtp://localhost:25",
            "smtp://[localhost]:25",
            "smtp://mail.example.org:25",
            "smtp://mail.example.org:587",
            "smtp://10.0.0.1:25",
            "smtp://192.168.1.1:25",
            "smtp://169.254.169.254:25",
            "smtp://0.0.0.0:25",
            "smtp://2130706433:25",
            "smtp://0x7f.1:25",
            "smtp://127.1:25",
            "smtp://[::]:25",
            "smtp://[::ffff:127.0.0.1]:25",
            "smtp://[::1%1]:25",
            "http://127.0.0.1:25",
            "SMTP://127.0.0.1:25",
        ] {
            assert_eq!(
                MailRelay::parse(written),
                Err(MailRelayError::NotOfThisMachine),
                "{written}"
            );
        }
    }

    #[test]
    fn a_relay_that_asks_tls_or_credentials_is_refused_by_what_it_asks() {
        for written in [
            "smtps://127.0.0.1:465",
            "smtps://mail.example.org:465",
            "SMTPS://mail.example.org:465",
            "smtp+starttls://mail.example.org:587",
            "smtp://mail.example.org:587?tls=required",
            "smtp://127.0.0.1:25?tls=opportunistic",
        ] {
            assert_eq!(
                MailRelay::parse(written),
                Err(MailRelayError::TlsNotServed),
                "{written}"
            );
        }
        for written in ["smtp://ada:hunter2@127.0.0.1:25", "smtp://ada@127.0.0.1:25"] {
            let refused = MailRelay::parse(written).expect_err("credentials");
            assert_eq!(refused, MailRelayError::Credentials, "{written}");
            assert!(!refused.to_string().contains("hunter2"));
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
        let (short, long) = (Duration::from_millis(300), Duration::from_mins(2));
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
            assert!(started.elapsed() < Duration::from_secs(5));
            heard.join().expect("a relay");
        }
    }
}

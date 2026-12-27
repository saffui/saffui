//! The client side of a submission (RFC 5321, RFC 6409): one connection, one
//! message, one recipient. Only lines ended by CRLF are read and written. A
//! command is sent only once the answer to the one before is read whole, and
//! what came with that answer, past its end, is believed for none. An answer
//! sent ahead that arrives later is not told from one that was asked for: the
//! relay is of this machine or proved who it is, and takes what it says it did.
//!
//! What is said in clear to a relay of another machine ends before anything
//! is told: EHLO, STARTTLS (RFC 3207), and QUIT where that is not granted.
//! Nothing of what it answered is kept past the handshake. Only a
//! conversation over a secured link has a way to authenticate.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use saffui_core::ports::delivery::{DeliveryFailure, DeliveryStep, DeliveryVerdict, MailAddress};
use saffui_core::ports::transport::{
    Connection, HandshakeFailure, SecureStream, SecureTransport, ServerName,
};

use crate::auth::{Capabilities, Mechanism, SmtpCredentials, is_readable_challenge};
use crate::link::{TcpLink, Waits};
use crate::mail::{MailPatience, TlsStart};
use crate::resolve::{Attempt, Fate, Resolver};

/// The longest line of an answer: four times what RFC 5321, section
/// 4.5.3.1.5, lets one be. And the most lines one is read for.
const ANSWER_LINE_MAX_BYTES: usize = 2_048;
const ANSWER_MAX_LINES: usize = 128;

/// How long the relay is given to say goodbye: what became of the message is
/// known by then, and whoever asked for it still waits.
const GOODBYE_PATIENCE: Duration = Duration::from_millis(250);

/// The codes of an authentication (RFC 4954): a challenge, the end, and the
/// refusal of what was told.
const CHALLENGED: u16 = 334;
const AUTHENTICATED: u16 = 235;
const CREDENTIALS_REFUSED: u16 = 535;

/// How the relay is reached.
pub(crate) enum Route {
    /// In clear, for a relay of this machine, which is told no credentials.
    Clear(SocketAddr),
    Secured(Box<SecuredRoute>),
}

pub(crate) struct SecuredRoute {
    pub(crate) server: ServerName,
    pub(crate) port: u16,
    /// The domain EHLO says. A relay writes the address it is spoken to from by
    /// itself (RFC 5321, section 4.4): this hides that of the node in its network.
    pub(crate) client: String,
    pub(crate) start: TlsStart,
    pub(crate) transport: Arc<dyn SecureTransport>,
    pub(crate) credentials: Option<SmtpCredentials>,
    pub(crate) resolver: Resolver,
}

/// What is handed over, from whom and to whom.
pub(crate) struct Envelope<'a> {
    pub(crate) from: &'a MailAddress,
    pub(crate) to: &'a MailAddress,
    pub(crate) message: &'a str,
}

/// Hands a message over to the relay, from its connection to the answer that
/// takes it. `dropped` is set once nobody waits for it any more.
///
/// # Errors
///
/// Returns the step that failed, and how.
pub(crate) fn submit_message(
    route: &Route,
    envelope: &Envelope<'_>,
    patience: MailPatience,
    dropped: &Arc<AtomicBool>,
) -> Result<(), DeliveryFailure> {
    let started = Instant::now();
    let (tried, opened) = Conversation::open(route, patience, started, dropped);
    match route {
        Route::Clear(_) => {
            let mut opened = opened?;
            let outcome = opened.submit_in_clear(envelope);
            opened.close(outcome)
        }
        Route::Secured(secured) => {
            let outcome = opened.and_then(|opened| submit_over_tls(opened, secured, envelope));
            let fate = if dropped.load(Ordering::Relaxed) {
                Fate::Dropped
            } else {
                judge_outcome(outcome)
            };
            let now = Instant::now();
            let attempt = Attempt {
                tried: &tried,
                fate,
                cut_short: is_cut_short(outcome, started + patience.message, now),
            };
            secured.resolver.learn(attempt, now);
            outcome
        }
    }
}

/// What became of a message, as far as the next must know.
fn judge_outcome(outcome: Result<(), DeliveryFailure>) -> Fate {
    match outcome.map_err(DeliveryFailure::judge) {
        Ok(()) => Fate::Taken,
        Err(DeliveryVerdict::Passing | DeliveryVerdict::Final) => Fate::Refused,
        Err(DeliveryVerdict::Outage) => Fate::Failed,
    }
}

/// Whether the time of a message ran out, `now`, on the link to an address
/// that had accepted it: not that of a command alone.
fn is_cut_short(outcome: Result<(), DeliveryFailure>, ends_at: Instant, now: Instant) -> bool {
    let on_the_link = match outcome {
        Err(DeliveryFailure::Link { step, .. }) => step != DeliveryStep::Connection,
        Err(DeliveryFailure::HybridLink(_)) => true,
        _ => false,
    };
    on_the_link && now >= ends_at
}

/// The whole of a submission to a relay that has to prove who it is.
fn submit_over_tls(
    mut opened: Conversation<TcpLink>,
    secured: &SecuredRoute,
    envelope: &Envelope<'_>,
) -> Result<(), DeliveryFailure> {
    let mut conversation = match secured.start {
        TlsStart::Implicit => {
            let mut conversation = opened.secure(secured)?;
            let greeted = conversation.read_greeting();
            if greeted.is_err() {
                return conversation.close(greeted);
            }
            conversation
        }
        TlsStart::Required => {
            let asked = opened.ask_for_tls();
            if asked.is_err() {
                return opened.close(asked);
            }
            opened.secure(secured)?
        }
    };
    let outcome = conversation.submit_as(secured.credentials.as_ref(), envelope);
    conversation.close(outcome)
}

/// Names this client by its address, to a relay of this machine: it may have
/// no name (RFC 5321, section 4.1.3).
fn write_client_address(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => format!("EHLO [{address}]\r\n"),
        IpAddr::V6(address) => format!("EHLO [IPv6:{address}]\r\n"),
    }
}

/// Writes the content of a message as DATA takes it: a line that starts with
/// a dot is given another (RFC 5321, section 4.5.2), so that none of its
/// lines ends it, and the line that does comes last.
fn end_content(message: &str) -> String {
    let mut content = String::with_capacity(message.len() + 8);
    for line in message.trim_end_matches("\r\n").split("\r\n") {
        if line.starts_with('.') {
            content.push('.');
        }
        content.push_str(line);
        content.push_str("\r\n");
    }
    content.push_str(".\r\n");
    content
}

/// What a relay answers a command: a code, and what each of its lines says.
struct Answer {
    code: u16,
    lines: Vec<Vec<u8>>,
}

/// What an answer that is not the one that was waited for says of `step`.
fn judge_answer(step: DeliveryStep, code: u16) -> DeliveryFailure {
    match code / 100 {
        5 if step == DeliveryStep::Authentication && code == CREDENTIALS_REFUSED => {
            DeliveryFailure::CredentialsRefused
        }
        4 => DeliveryFailure::PutOff { step, code },
        5 => DeliveryFailure::Refused { step, code },
        _ => DeliveryFailure::Unreadable { step },
    }
}

/// One conversation with a relay.
struct Conversation<L> {
    link: L,
    /// What was read and not yet taken as a line.
    unread: Vec<u8>,
    hello: String,
    command: Duration,
    ends_at: Instant,
}

impl Conversation<TcpLink> {
    /// Connects to the relay, for a message whose budget runs since `started`.
    /// Says which addresses were tried, in their order, whatever came of it.
    fn open(
        route: &Route,
        patience: MailPatience,
        started: Instant,
        dropped: &Arc<AtomicBool>,
    ) -> (Vec<SocketAddr>, Result<Self, DeliveryFailure>) {
        let ends_at = started + patience.message;
        let wait_until = |deadline: Instant| Waits {
            deadline,
            dropped: Arc::clone(dropped),
        };
        let mut tried = Vec::new();
        let mut connect = || {
            tried = match route {
                Route::Clear(address) => vec![*address],
                Route::Secured(secured) => match &secured.server {
                    ServerName::Address(address) => vec![SocketAddr::new(*address, secured.port)],
                    ServerName::Name(name) => {
                        let waits = wait_until(ends_at.min(started + patience.command));
                        secured
                            .resolver
                            .find_addresses(name, secured.port, &waits)?
                    }
                },
            };
            let (count, link) = TcpLink::connect(&tried, patience.command, wait_until(ends_at));
            tried.truncate(count);
            let link = link?;
            let hello = match route {
                Route::Clear(_) => write_client_address(link.read_local_address()?),
                Route::Secured(secured) => format!("EHLO {}\r\n", secured.client),
            };
            Ok((link, hello))
        };
        let connected = connect().map_err(|error: io::Error| DeliveryFailure::Link {
            step: DeliveryStep::Connection,
            kind: error.kind(),
        });
        let opened = connected.map(|(link, hello)| Self {
            link,
            unread: Vec::new(),
            hello,
            command: patience.command,
            ends_at,
        });
        (tried, opened)
    }

    /// The whole of a submission to a relay of this machine.
    fn submit_in_clear(&mut self, envelope: &Envelope<'_>) -> Result<(), DeliveryFailure> {
        self.read_greeting()?;
        self.say_hello()?;
        self.hand_over(envelope)
    }

    /// All that is said in clear to a relay of another machine, but QUIT
    /// where it does not grant TLS.
    fn ask_for_tls(&mut self) -> Result<(), DeliveryFailure> {
        self.read_greeting()?;
        if !self.say_hello()?.starts_tls {
            return Err(DeliveryFailure::TlsNotOffered);
        }
        self.expect(DeliveryStep::Upgrade, b"STARTTLS\r\n", 2)
            .map(drop)
    }

    /// Has the relay prove who it is, and starts again over what it proved
    /// it on. What is already there was sent in clear, by anyone: kept, it
    /// would be read as said under TLS.
    fn secure(
        mut self,
        route: &SecuredRoute,
    ) -> Result<Conversation<Box<dyn SecureStream>>, DeliveryFailure> {
        let step = DeliveryStep::Upgrade;
        if !self.unread.is_empty() {
            return Err(DeliveryFailure::Unreadable { step });
        }
        self.bound_waits(self.command);
        let secured = route
            .transport
            .shake_hands(Box::new(self.link), &route.server);
        let link = secured.map_err(|failure| match failure {
            HandshakeFailure::Link(kind) => DeliveryFailure::Link { step, kind },
            HandshakeFailure::HybridLink(kind) => DeliveryFailure::HybridLink(kind),
            unproved => DeliveryFailure::Handshake(unproved),
        })?;
        Ok(Conversation {
            link,
            unread: Vec::new(),
            hello: self.hello,
            command: self.command,
            ends_at: self.ends_at,
        })
    }
}

impl Conversation<Box<dyn SecureStream>> {
    /// The rest of a submission, from EHLO, to a relay that proved who it is.
    fn submit_as(
        &mut self,
        credentials: Option<&SmtpCredentials>,
        envelope: &Envelope<'_>,
    ) -> Result<(), DeliveryFailure> {
        let offered = self.say_hello()?;
        if let Some(credentials) = credentials {
            let mechanism = offered.mechanism;
            self.authenticate(
                credentials,
                mechanism.ok_or(DeliveryFailure::MechanismNotOffered)?,
            )?;
        }
        self.hand_over(envelope)
    }

    /// Tells the credentials. No response is sent along with the command: a
    /// long one would not fit its line (RFC 4954, section 4).
    fn authenticate(
        &mut self,
        credentials: &SmtpCredentials,
        mechanism: Mechanism,
    ) -> Result<(), DeliveryFailure> {
        let step = DeliveryStep::Authentication;
        let mut answer = self.exchange(step, mechanism.write_command())?;
        for response in credentials.write_responses(mechanism) {
            if answer.code != CHALLENGED {
                return Err(judge_answer(step, answer.code));
            }
            if !is_readable_challenge(&answer.lines) {
                return Err(self.cancel_authentication());
            }
            answer = self.exchange(step, response.expose())?;
        }
        match answer.code {
            AUTHENTICATED => Ok(()),
            // All there is to tell was told.
            CHALLENGED => Err(self.cancel_authentication()),
            code => Err(judge_answer(step, code)),
        }
    }

    /// Ends an exchange this client cannot go on with, as it must (RFC 4954,
    /// section 4), whatever that is answered.
    fn cancel_authentication(&mut self) -> DeliveryFailure {
        let step = DeliveryStep::Authentication;
        let _ = self.exchange(step, b"*\r\n");
        DeliveryFailure::Unreadable { step }
    }
}

impl<L: Connection> Conversation<L> {
    fn read_greeting(&mut self) -> Result<(), DeliveryFailure> {
        self.expect(DeliveryStep::Greeting, b"", 2).map(drop)
    }

    fn say_hello(&mut self) -> Result<Capabilities, DeliveryFailure> {
        let hello = self.hello.clone();
        let answer = self.expect(DeliveryStep::Hello, hello.as_bytes(), 2)?;
        Ok(Capabilities::read(&answer.lines))
    }

    /// The commands that hand one message over, in their order.
    fn hand_over(&mut self, envelope: &Envelope<'_>) -> Result<(), DeliveryFailure> {
        let (sender, recipient) = (envelope.from.as_str(), envelope.to.as_str());
        for (step, command, class) in [
            (DeliveryStep::Sender, format!("MAIL FROM:<{sender}>\r\n"), 2),
            (
                DeliveryStep::Recipient,
                format!("RCPT TO:<{recipient}>\r\n"),
                2,
            ),
            (DeliveryStep::Data, "DATA\r\n".to_owned(), 3),
            (DeliveryStep::Message, end_content(envelope.message), 2),
        ] {
            self.expect(step, command.as_bytes(), class)?;
        }
        Ok(())
    }

    /// Ends the conversation. A relay that answered is told goodbye, whatever
    /// it answered, and however that goes changes nothing of what became of
    /// the message.
    fn close(mut self, outcome: Result<(), DeliveryFailure>) -> Result<(), DeliveryFailure> {
        if !matches!(
            outcome,
            Err(DeliveryFailure::Link { .. } | DeliveryFailure::Unreadable { .. })
        ) {
            self.bound_waits(GOODBYE_PATIENCE);
            let said = self.link.write_all(b"QUIT\r\n");
            let _ = said.and_then(|()| self.read_answer());
        }
        outcome
    }

    /// Gives the relay as long, of what the message is given.
    fn bound_waits(&mut self, patience: Duration) {
        let deadline = self.ends_at.min(Instant::now() + patience);
        self.link.bound_waits(deadline);
    }

    /// Sends `bytes` and reads the answer, which must be of `class`: a code
    /// in the hundreds it names.
    fn expect(
        &mut self,
        step: DeliveryStep,
        bytes: &[u8],
        class: u16,
    ) -> Result<Answer, DeliveryFailure> {
        let answer = self.exchange(step, bytes)?;
        if answer.code / 100 == class {
            Ok(answer)
        } else {
            Err(judge_answer(step, answer.code))
        }
    }

    /// Sends `bytes` and reads the answer, whatever it is.
    fn exchange(&mut self, step: DeliveryStep, bytes: &[u8]) -> Result<Answer, DeliveryFailure> {
        // An answer already there answers nothing that was asked: the two
        // ends no longer speak of the same command.
        if !self.unread.is_empty() {
            return Err(DeliveryFailure::Unreadable { step });
        }
        self.bound_waits(self.command);
        let written = self.link.write_all(bytes);
        let answered = written.and_then(|()| self.read_answer());
        answered.map_err(|error| match error.kind() {
            io::ErrorKind::InvalidData => DeliveryFailure::Unreadable { step },
            kind => DeliveryFailure::Link { step, kind },
        })
    }

    /// Reads a whole answer, however many lines it takes.
    fn read_answer(&mut self) -> io::Result<Answer> {
        let mut lines = Vec::new();
        let mut known: Option<u16> = None;
        for _ in 0..ANSWER_MAX_LINES {
            let line = self.read_line()?;
            let (code, last, text) = read_answer_line(&line).ok_or(io::ErrorKind::InvalidData)?;
            if known.is_some_and(|known| known != code) {
                break;
            }
            lines.push(text.to_vec());
            if last {
                return Ok(Answer { code, lines });
            }
            known = Some(code);
        }
        Err(io::ErrorKind::InvalidData.into())
    }

    /// Reads a line, without its CRLF.
    fn read_line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(end) = self.unread.windows(2).position(|pair| pair == b"\r\n") {
                let rest = self.unread.split_off(end + 2);
                let mut line = std::mem::replace(&mut self.unread, rest);
                line.truncate(end);
                return Ok(line);
            }
            if self.unread.len() > ANSWER_LINE_MAX_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut piece = [0_u8; 512];
            match self.link.read(&mut piece)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                read => self.unread.extend_from_slice(&piece[..read]),
            }
        }
    }
}

/// Reads a line of an answer (RFC 5321, section 4.2): its code, whether it is
/// the last, and what it says.
fn read_answer_line(line: &[u8]) -> Option<(u16, bool, &[u8])> {
    let (digits, rest) = line.split_at_checked(3)?;
    if !digits.iter().all(u8::is_ascii_digit) || !(b'2'..=b'5').contains(&digits[0]) {
        return None;
    }
    let code = digits
        .iter()
        .fold(0, |code, digit| code * 10 + u16::from(digit - b'0'));
    match rest {
        [] => Some((code, true, rest)),
        [b' ', text @ ..] => Some((code, true, text)),
        [b'-', text @ ..] => Some((code, false, text)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use saffui_core::ports::delivery::{DeliveryFailure, DeliveryStep, MailAddress};
    use saffui_core::ports::transport::{HandshakeFailure, HostName, ServerName};
    use saffui_core::secret::Secret;
    use tokio::net::TcpSocket;

    use super::{
        Envelope, Route, SecuredRoute, end_content, is_cut_short, judge_outcome, read_answer_line,
        submit_message, write_client_address,
    };
    use crate::auth::SmtpCredentials;
    use crate::mail::{MailPatience, TlsStart};
    use crate::resolve::{Fate, Resolver};
    use crate::testing::{Script, Veil, serve_one, start_relay, start_relay_in_turn};

    const PATIENT: MailPatience = MailPatience {
        command: Duration::from_secs(5),
        message: Duration::from_secs(10),
    };
    const HURRIED: MailPatience = MailPatience {
        command: Duration::from_secs(1),
        message: Duration::from_secs(10),
    };
    const MESSAGE: &str = "Subject: x\r\n\r\nhello\r\n";

    fn submit_by(
        route: &Route,
        patience: MailPatience,
        dropped: &Arc<AtomicBool>,
    ) -> Result<(), DeliveryFailure> {
        let address = |written| MailAddress::parse(written).expect("an address");
        let envelope = Envelope {
            from: &address("no-reply@id.example.test"),
            to: &address("ada@example.org"),
            message: MESSAGE,
        };
        submit_message(route, &envelope, patience, dropped)
    }

    fn submit(relay: SocketAddr, patience: MailPatience) -> Result<(), DeliveryFailure> {
        submit_by(&Route::Clear(relay), patience, &Arc::default())
    }

    /// What an attempt leads to, and whether the content of the message left.
    fn play(script: Script) -> (Result<(), DeliveryFailure>, bool) {
        let (relay, heard) = start_relay(script);
        let outcome = submit(relay, PATIENT);
        let heard = heard.join().expect("a relay");
        (outcome, heard.iter().any(|line| line == "hello"))
    }

    #[test]
    fn a_message_is_handed_over_command_by_command() {
        let (relay, heard) = start_relay(Script::default());

        assert_eq!(submit(relay, PATIENT), Ok(()));

        assert_eq!(
            heard.join().expect("a relay"),
            [
                "EHLO [127.0.0.1]",
                "MAIL FROM:<no-reply@id.example.test>",
                "RCPT TO:<ada@example.org>",
                "DATA",
                "Subject: x",
                "",
                "hello",
                ".",
                "QUIT",
            ]
        );
    }

    #[test]
    fn a_refusal_for_good_and_one_for_now_are_told_apart_at_each_step() {
        for (step, verb, content_left) in [
            (DeliveryStep::Greeting, "", false),
            (DeliveryStep::Hello, "EHLO", false),
            (DeliveryStep::Sender, "MAIL", false),
            (DeliveryStep::Recipient, "RCPT", false),
            (DeliveryStep::Data, "DATA", false),
            (DeliveryStep::Message, ".", true),
        ] {
            assert_eq!(
                play(Script::answering(verb, b"554-no\r\n554 never\r\n")),
                (
                    Err(DeliveryFailure::Refused { step, code: 554 }),
                    content_left
                )
            );
            assert_eq!(
                play(Script::answering(verb, b"421 later\r\n")),
                (
                    Err(DeliveryFailure::PutOff { step, code: 421 }),
                    content_left
                )
            );
        }
    }

    #[test]
    fn an_answer_that_is_not_one_is_not_believed() {
        for answer in [
            &b"hello\r\n"[..],
            b"25\r\n",
            b"250+ok\r\n",
            b"250-ok\r\n550 no\r\n",
            b"354 go on\r\n",
            b"650 ok\r\n",
            b"\xff50 ok\r\n",
        ] {
            assert_eq!(
                play(Script::answering("RCPT", answer)),
                (
                    Err(DeliveryFailure::Unreadable {
                        step: DeliveryStep::Recipient
                    }),
                    false
                ),
                "{answer:?}"
            );
        }
        assert_eq!(
            play(Script::answering("DATA", b"250 ok\r\n")),
            (
                Err(DeliveryFailure::Unreadable {
                    step: DeliveryStep::Data
                }),
                false
            ),
            "taken before it was sent"
        );
    }

    /// A relay that answers a command before it is sent would have the answer
    /// to one believed for the next: a message taken that was not.
    #[test]
    fn what_comes_with_an_answer_past_its_end_is_believed_for_no_command() {
        let ahead = Script::answering("RCPT", b"250 ok\r\n354 go on\r\n250 taken\r\n");

        assert_eq!(
            play(ahead),
            (
                Err(DeliveryFailure::Unreadable {
                    step: DeliveryStep::Data
                }),
                false
            )
        );
    }

    #[test]
    fn an_answer_without_an_end_is_read_no_further_than_its_bounds() {
        for endless in [vec![b'2'; 8_192], b"250-more\r\n".repeat(400)] {
            assert_eq!(
                play(Script::answering("EHLO", endless.leak())),
                (
                    Err(DeliveryFailure::Unreadable {
                        step: DeliveryStep::Hello
                    }),
                    false
                )
            );
        }
    }

    #[test]
    fn a_relay_that_stops_answering_is_waited_for_no_longer_than_each_command_may_take() {
        let (relay, heard) = start_relay(Script::answering("RCPT", b""));
        let started = Instant::now();

        assert_eq!(
            submit(relay, HURRIED),
            Err(DeliveryFailure::Link {
                step: DeliveryStep::Recipient,
                kind: ErrorKind::TimedOut
            })
        );

        let waited = started.elapsed();
        assert!(waited >= HURRIED.command, "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        heard.join().expect("a relay");
    }

    /// A byte at a time, each in time, would make one answer last for ever.
    #[test]
    fn a_relay_that_answers_a_byte_at_a_time_is_given_the_time_of_one_command() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let relay = listener.local_addr().expect("an address");
        let dripping = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            while stream.write_all(b"2").is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();

        assert_eq!(
            submit(relay, HURRIED),
            Err(DeliveryFailure::Link {
                step: DeliveryStep::Greeting,
                kind: ErrorKind::TimedOut
            })
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        dripping.join().expect("a relay");
    }

    #[test]
    fn a_message_is_given_no_longer_than_its_budget_whatever_its_commands_may_take() {
        let slow = Script {
            pause: Duration::from_millis(150),
            ..Script::default()
        };
        let (relay, heard) = start_relay(slow);
        let started = Instant::now();

        let outcome = submit(
            relay,
            MailPatience {
                command: Duration::from_secs(5),
                message: Duration::from_millis(400),
            },
        );

        assert!(
            matches!(
                outcome,
                Err(DeliveryFailure::Link {
                    kind: ErrorKind::TimedOut,
                    ..
                })
            ),
            "{outcome:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        heard.join().expect("a relay");
    }

    /// A relay whose queue of connections is full answers none: it is given
    /// up as a connection is, not as a command.
    #[test]
    fn a_relay_that_accepts_no_connection_is_not_waited_for_as_one_that_answers_none() {
        let listener = listen_shortly();
        let relay = listener.local_addr().expect("an address");
        let _waiting = clog(&listener);
        let long = Duration::from_mins(1);
        let patience = MailPatience {
            command: long,
            message: long,
        };
        let started = Instant::now();

        assert_eq!(
            submit(relay, patience),
            Err(DeliveryFailure::Link {
                step: DeliveryStep::Connection,
                kind: ErrorKind::TimedOut
            })
        );
        // Some systems give a connection up of themselves, seconds later.
        assert!(
            started.elapsed() < Duration::from_secs(7),
            "{:?}",
            started.elapsed()
        );
    }

    /// A socket bound to a port of this machine, where nobody listens yet. It
    /// shares the port with whoever asks to share it.
    fn hold_port(port: u16) -> TcpSocket {
        let socket = TcpSocket::new_v4().expect("a socket");
        socket.set_reuseport(true).expect("a setting");
        socket
            .bind(SocketAddr::from(([127, 0, 0, 1], port)))
            .expect("a port");
        socket
    }

    /// Listens at a port that was held, to as long a queue.
    fn listen_at(held: TcpSocket, queue: u32) -> TcpListener {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let listener = runtime.block_on(async {
            let listener = held.listen(queue).expect("a listener");
            listener.into_std().expect("a listener")
        });
        listener.set_nonblocking(false).expect("a setting");
        listener
    }

    /// A listener whose queue is as short as it gets.
    fn listen_shortly() -> TcpListener {
        listen_at(hold_port(0), 1)
    }

    /// Fills the queue of a listener: whoever connects from then on, and as
    /// long as these are kept, is answered nothing.
    fn clog(listener: &TcpListener) -> Vec<TcpStream> {
        let relay = listener.local_addr().expect("an address");
        let mut waiting = Vec::new();
        while let Ok(stream) = TcpStream::connect_timeout(&relay, Duration::from_millis(200)) {
            waiting.push(stream);
            assert!(waiting.len() < 64, "its queue is never full");
        }
        waiting
    }

    #[test]
    fn a_relay_that_hangs_up_or_that_is_not_there_fails_the_link() {
        let gone = TcpListener::bind("127.0.0.1:0").expect("a port");
        let nobody = gone.local_addr().expect("an address");
        drop(gone);
        assert_eq!(
            submit(nobody, PATIENT),
            Err(DeliveryFailure::Link {
                step: DeliveryStep::Connection,
                kind: ErrorKind::ConnectionRefused
            })
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let relay = listener.local_addr().expect("an address");
        let hanging_up = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let _ = stream.write_all(b"220 relay\r\n");
            let mut reader = BufReader::new(stream);
            let _ = reader.read_line(&mut String::new());
        });
        assert!(
            matches!(
                submit(relay, PATIENT),
                Err(DeliveryFailure::Link {
                    step: DeliveryStep::Hello,
                    ..
                })
            ),
            "hung up in the middle"
        );
        hanging_up.join().expect("a relay");
    }

    #[test]
    fn a_relay_that_refused_the_message_is_told_goodbye_all_the_same() {
        let (relay, heard) = start_relay(Script::answering("RCPT", b"550 no\r\n"));

        assert!(submit(relay, PATIENT).is_err());

        let heard = heard.join().expect("a relay");
        assert_eq!(heard[2..], ["RCPT TO:<ada@example.org>", "QUIT"]);
    }

    #[test]
    fn a_message_taken_stays_taken_however_the_goodbye_goes() {
        let rude = Script::answering("QUIT", b"500 what\r\n");
        assert_eq!(play(rude), (Ok(()), true));

        let long = Duration::from_mins(1);
        let patience = MailPatience {
            command: long,
            message: long,
        };
        let (relay, heard) = start_relay(Script::answering("QUIT", b""));
        let started = Instant::now();
        assert_eq!(submit(relay, patience), Ok(()));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "whoever asked is told before the relay says goodbye: {:?}",
            started.elapsed()
        );
        heard.join().expect("a relay");
    }

    #[test]
    fn a_message_dropped_meanwhile_is_given_up_at_the_next_slice() {
        let (relay, silent) = start_silent_relay();
        let outcome = submit_and_drop(&Route::Clear(relay), &silent);

        let (step, kind) = (DeliveryStep::Greeting, ErrorKind::ConnectionAborted);
        assert_eq!(outcome, Err(DeliveryFailure::Link { step, kind }));
        silent.join();
    }

    /// A message nobody waits for any more, a moment after the relay was
    /// reached. It is given up long before any of its commands is.
    fn submit_and_drop(route: &Route, relay: &Silent) -> Result<(), DeliveryFailure> {
        let long = Duration::from_mins(1);
        let patience = MailPatience {
            command: long,
            message: long,
        };
        let dropped = Arc::default();
        let started = Instant::now();
        let outcome = thread::scope(|scope| {
            let submitting = scope.spawn(|| submit_by(route, patience, &dropped));
            relay.accepted.recv().expect("a connection");
            thread::sleep(Duration::from_millis(100));
            dropped.store(true, Ordering::Relaxed);
            submitting.join().expect("an outcome")
        });
        let took = started.elapsed();
        assert!(took < Duration::from_secs(20), "{took:?}");
        outcome
    }

    #[test]
    fn no_line_of_a_message_ends_it_but_the_last() {
        assert_eq!(
            end_content("a\r\n.\r\n.b\r\n..\r\n"),
            "a\r\n..\r\n..b\r\n...\r\n.\r\n"
        );
        assert_eq!(end_content(".\r\n"), "..\r\n.\r\n");
        assert_eq!(end_content("a"), "a\r\n.\r\n");
    }

    #[test]
    fn this_client_is_named_by_its_address_to_a_relay_of_this_machine() {
        assert_eq!(
            write_client_address("127.0.0.1".parse().expect("an address")),
            "EHLO [127.0.0.1]\r\n"
        );
        assert_eq!(
            write_client_address("::1".parse().expect("an address")),
            "EHLO [IPv6:::1]\r\n"
        );
    }

    #[test]
    fn a_line_of_an_answer_is_three_digits_then_whether_more_follow() {
        assert_eq!(read_answer_line(b"250 ok"), Some((250, true, &b"ok"[..])));
        assert_eq!(
            read_answer_line(b"250-o k"),
            Some((250, false, &b"o k"[..]))
        );
        assert_eq!(read_answer_line(b"354"), Some((354, true, &b""[..])));
        assert_eq!(read_answer_line(b"334 "), Some((334, true, &b""[..])));
        for line in [&b""[..], b"25", b"2 0 ok", b"150 ok", b"600 ok", b"250\tok"] {
            assert_eq!(read_answer_line(line), None, "{line:?}");
        }
    }

    const USER: &str = "saffui@example.org";
    const PASSWORD: &str = "correct horse";
    /// What PLAIN tells of them, and LOGIN.
    const BOTH: &str = "AHNhZmZ1aUBleGFtcGxlLm9yZwBjb3JyZWN0IGhvcnNl";
    const USER_ALONE: &str = "c2FmZnVpQGV4YW1wbGUub3Jn";
    const PASSWORD_ALONE: &str = "Y29ycmVjdCBob3JzZQ==";

    /// A relay named by a name, at `relay`, and the credentials it is told.
    fn secured(relay: SocketAddr, start: TlsStart, veil: &Arc<Veil>) -> SecuredRoute {
        let secret = |written: &str| Secret::new(written.as_bytes().to_vec());
        SecuredRoute {
            server: ServerName::Name(HostName::parse("mail.example.test").expect("a name")),
            port: 587,
            client: "id.example.test".to_owned(),
            start,
            transport: veil.clone(),
            credentials: SmtpCredentials::new(secret(USER), secret(PASSWORD)).ok(),
            resolver: Resolver::asking(move |name, port| {
                assert_eq!((name, port), ("mail.example.test", 587));
                Ok(vec![relay])
            }),
        }
    }

    /// Starts a relay that plays `script`, and the route that leads to it.
    fn start_secured(
        mut script: Script,
        start: TlsStart,
    ) -> (SecuredRoute, JoinHandle<Vec<String>>) {
        script.veiled = start == TlsStart::Implicit;
        let (relay, heard) = start_relay(script);
        (secured(relay, start, &Arc::default()), heard)
    }

    /// What an attempt at a relay that plays `script` leads to, and all that
    /// the relay was told.
    fn play_secured(script: Script, start: TlsStart) -> (Result<(), DeliveryFailure>, Vec<String>) {
        let (route, heard) = start_secured(script, start);
        let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());
        (outcome, heard.join().expect("a relay"))
    }

    const CONTENT: [&str; 7] = [
        "~MAIL FROM:<no-reply@id.example.test>",
        "~RCPT TO:<ada@example.org>",
        "~DATA",
        "~Subject: x",
        "~",
        "~hello",
        "~.",
    ];

    /// What was told before the veil, and what was told under it, the
    /// handshake between the two left out.
    fn split_at_the_veil(heard: &[String]) -> (Vec<&str>, Vec<&str>) {
        let shaken = heard.iter().position(|line| line == "VEIL");
        let (clear, rest) = heard.split_at(shaken.unwrap_or(heard.len()));
        let under = rest.iter().skip(1).map(String::as_str).collect();
        (clear.iter().map(String::as_str).collect(), under)
    }

    #[test]
    fn a_relay_that_proved_who_it_is_is_told_who_this_is_then_the_message() {
        for (start, clear) in [
            (TlsStart::Implicit, &[][..]),
            (TlsStart::Required, &["EHLO id.example.test", "STARTTLS"]),
        ] {
            let (outcome, heard) = play_secured(Script::default(), start);

            assert_eq!(outcome, Ok(()), "{start:?}");
            let (before, under) = split_at_the_veil(&heard);
            assert_eq!(before, clear, "all that is told in clear");
            let both = format!("~{BOTH}");
            let mut expected = vec!["~EHLO id.example.test", "~AUTH PLAIN", &both];
            expected.extend(CONTENT);
            expected.push("~QUIT");
            assert_eq!(under, expected, "{start:?}");
            // It would end in the trace every recipient reads.
            let told = heard.iter().any(|line| line.contains("127.0.0.1"));
            assert!(!told, "where the node is: {heard:?}");
        }
    }

    #[test]
    fn a_relay_that_takes_login_alone_is_told_the_user_then_the_password() {
        let script = Script::answering("~EHLO", b"250-relay\r\n250 AUTH XOAUTH2 LOGIN\r\n")
            .and("~AUTH", b"334 VXNlcm5hbWU6\r\n");
        // The answer to the user asks for the password, and to it, nothing.
        let (relay, heard) = start_login_relay(script);
        let route = secured(relay, TlsStart::Required, &Arc::default());

        let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());

        assert_eq!(outcome, Ok(()));
        let heard = heard.join().expect("a relay");
        let (_, under) = split_at_the_veil(&heard);
        let (user, password) = (format!("~{USER_ALONE}"), format!("~{PASSWORD_ALONE}"));
        assert_eq!(under[1..4], ["~AUTH LOGIN", &user, &password]);
        assert_eq!(under[4..11], CONTENT);
    }

    /// A relay whose second challenge follows the first response.
    fn start_login_relay(script: Script) -> (SocketAddr, JoinHandle<Vec<String>>) {
        start_relay(
            script
                .and("~334", b"334 UGFzc3dvcmQ6\r\n")
                .and("~334 334", b"235 ok\r\n"),
        )
    }

    #[test]
    fn a_relay_is_told_no_credentials_where_the_deployment_has_none() {
        for start in [TlsStart::Implicit, TlsStart::Required] {
            let (mut route, heard) = start_secured(Script::default(), start);
            route.credentials = None;

            let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());

            assert_eq!(outcome, Ok(()));
            let heard = heard.join().expect("a relay");
            let (_, under) = split_at_the_veil(&heard);
            assert_eq!(under[0], "~EHLO id.example.test");
            assert_eq!(under[1..8], CONTENT, "{start:?}");
        }
    }

    #[test]
    fn a_relay_that_refuses_from_its_greeting_is_told_goodbye_and_nothing_else() {
        let script = Script::answering("~", b"554 no\r\n");

        let (outcome, heard) = play_secured(script, TlsStart::Implicit);

        let (step, code) = (DeliveryStep::Greeting, 554);
        assert_eq!(outcome, Err(DeliveryFailure::Refused { step, code }));
        assert_eq!(heard, ["VEIL", "~QUIT"]);
    }

    /// Whatever it answers: the link is never used in clear.
    #[test]
    fn a_relay_that_does_not_start_tls_is_told_nothing_more() {
        let step = DeliveryStep::Upgrade;
        for (script, failure, asked) in [
            (
                Script::answering("EHLO", b"250-relay\r\n250 AUTH PLAIN\r\n"),
                DeliveryFailure::TlsNotOffered,
                false,
            ),
            (
                Script::answering("EHLO", b"250 STARTTLS\r\n"),
                DeliveryFailure::TlsNotOffered,
                false,
            ),
            (
                Script::answering("STARTTLS", b"454 not now\r\n"),
                DeliveryFailure::PutOff { step, code: 454 },
                true,
            ),
            (
                Script::answering("STARTTLS", b"502 no\r\n"),
                DeliveryFailure::Refused { step, code: 502 },
                true,
            ),
            (
                Script::answering("STARTTLS", b"334 \r\n"),
                DeliveryFailure::Unreadable { step },
                true,
            ),
        ] {
            let (outcome, heard) = play_secured(script, TlsStart::Required);

            assert_eq!(outcome, Err(failure));
            let mut told = vec!["EHLO id.example.test"];
            if asked {
                told.push("STARTTLS");
            }
            if !matches!(failure, DeliveryFailure::Unreadable { .. }) {
                told.push("QUIT");
            }
            assert_eq!(heard, told, "{failure}");
        }
    }

    /// Whoever stands on the way may write them: read past the handshake,
    /// they would be the answers of the relay.
    #[test]
    fn what_comes_with_the_grant_of_starttls_ends_the_attempt_before_the_handshake() {
        for injected in [
            &b"220 go on\r\n250 injected\r\n"[..],
            b"220 go on\r\n2",
            b"220 go on\r\n250-relay\r\n250 AUTH PLAIN\r\n",
        ] {
            let script = Script::answering("STARTTLS", injected);
            let (relay, heard) = start_relay(script);
            let veil = Arc::new(Veil::default());
            let route = secured(relay, TlsStart::Required, &veil);

            let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());

            let step = DeliveryStep::Upgrade;
            assert_eq!(outcome, Err(DeliveryFailure::Unreadable { step }));
            assert_eq!(
                heard.join().expect("a relay"),
                ["EHLO id.example.test", "STARTTLS"]
            );
            assert!(veil.asked.lock().expect("the names").is_empty());
        }
    }

    /// Offered in clear, by whoever stands on the way.
    #[test]
    fn what_was_offered_before_the_handshake_is_asked_again_after_it() {
        let script = Script::answering(
            "EHLO",
            b"250-relay\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n",
        )
        .and("~EHLO", b"250-relay\r\n250 SIZE 1000\r\n");

        let (outcome, heard) = play_secured(script, TlsStart::Required);

        assert_eq!(outcome, Err(DeliveryFailure::MechanismNotOffered));
        let (_, under) = split_at_the_veil(&heard);
        assert_eq!(under, ["~EHLO id.example.test", "~QUIT"]);
    }

    #[test]
    fn a_relay_that_does_not_prove_who_it_is_is_told_nothing_and_the_reason_is_kept() {
        for start in [TlsStart::Implicit, TlsStart::Required] {
            for (failure, expected) in [
                (
                    HandshakeFailure::Untrusted,
                    DeliveryFailure::Handshake(HandshakeFailure::Untrusted),
                ),
                (
                    HandshakeFailure::AnotherName,
                    DeliveryFailure::Handshake(HandshakeFailure::AnotherName),
                ),
                (
                    HandshakeFailure::Link(ErrorKind::TimedOut),
                    DeliveryFailure::Link {
                        step: DeliveryStep::Upgrade,
                        kind: ErrorKind::TimedOut,
                    },
                ),
                (
                    HandshakeFailure::HybridLink(ErrorKind::TimedOut),
                    DeliveryFailure::HybridLink(ErrorKind::TimedOut),
                ),
            ] {
                let script = Script {
                    veiled: start == TlsStart::Implicit,
                    ..Script::default()
                };
                let (relay, heard) = start_relay(script);
                let veil = Arc::new(Veil {
                    fails: Some(failure),
                    ..Veil::default()
                });
                let route = secured(relay, start, &veil);
                let server = route.server.clone();

                let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());

                assert_eq!(outcome, Err(expected));
                let heard = heard.join().expect("a relay");
                let told: &[&str] = match start {
                    TlsStart::Implicit => &[],
                    TlsStart::Required => &["EHLO id.example.test", "STARTTLS"],
                };
                assert_eq!(heard, told);
                let asked = veil.asked.lock().expect("the names");
                assert_eq!(*asked, [server], "the one that was named");
            }
        }
    }

    /// The relay is at fault, whatever it refuses of who this is: nothing of
    /// the message was told.
    #[test]
    fn credentials_that_are_not_taken_end_the_attempt_before_the_message() {
        let step = DeliveryStep::Authentication;
        let refused = DeliveryFailure::CredentialsRefused;
        for (verb, answer, failure) in [
            (
                "~334",
                &b"535 5.7.8 saffui@example.org is wrong\r\n"[..],
                refused,
            ),
            ("~AUTH", b"535 5.7.8 no\r\n", refused),
            (
                "~334",
                b"454 4.7.0 later\r\n",
                DeliveryFailure::PutOff { step, code: 454 },
            ),
            (
                "~AUTH",
                b"504 5.5.4 no\r\n",
                DeliveryFailure::Refused { step, code: 504 },
            ),
            (
                "~334",
                b"534 5.7.9 no\r\n",
                DeliveryFailure::Refused { step, code: 534 },
            ),
            ("~334", b"250 ok\r\n", DeliveryFailure::Unreadable { step }),
            ("~AUTH", b"235 ok\r\n", DeliveryFailure::Unreadable { step }),
            ("~AUTH", b"250 ok\r\n", DeliveryFailure::Unreadable { step }),
        ] {
            for start in [TlsStart::Implicit, TlsStart::Required] {
                let (outcome, heard) = play_secured(Script::answering(verb, answer), start);

                assert_eq!(outcome, Err(failure), "{verb} {answer:?}");
                assert!(!heard.iter().any(|line| line.starts_with("~MAIL")));
                let told = heard.iter().any(|line| *line == format!("~{BOTH}"));
                assert_eq!(told, verb == "~334", "told only where it is asked");
            }
        }
        // Out of an authentication, the same code is a refusal like another.
        let script = Script::answering("~MAIL", b"535 no\r\n");
        let (outcome, _) = play_secured(script, TlsStart::Implicit);
        let step = DeliveryStep::Sender;
        assert_eq!(outcome, Err(DeliveryFailure::Refused { step, code: 535 }));
    }

    #[test]
    fn an_exchange_that_cannot_go_on_is_cancelled_and_nothing_more_is_told() {
        for (script, told) in [
            (Script::answering("~AUTH", b"334 what?\r\n"), None),
            (
                Script::answering("~AUTH", b"334-VXNl\r\n334 cm5hbWU6\r\n"),
                None,
            ),
            (
                Script::answering("~334", b"334 bW9yZQ==\r\n").and("~334 334", b"501 no\r\n"),
                Some(BOTH),
            ),
        ] {
            let (outcome, heard) = play_secured(script, TlsStart::Implicit);

            let step = DeliveryStep::Authentication;
            assert_eq!(outcome, Err(DeliveryFailure::Unreadable { step }));
            let (_, under) = split_at_the_veil(&heard);
            let mut expected = vec!["~EHLO id.example.test".to_owned(), "~AUTH PLAIN".to_owned()];
            expected.extend(told.map(|told| format!("~{told}")));
            expected.push("~*".to_owned());
            assert_eq!(under, expected);
        }
    }

    #[test]
    fn a_relay_that_hangs_up_or_falls_silent_fails_at_the_step_it_was_at() {
        for (verb, step) in [
            ("~", DeliveryStep::Greeting),
            ("~EHLO", DeliveryStep::Hello),
            ("~AUTH", DeliveryStep::Authentication),
            ("~334", DeliveryStep::Authentication),
        ] {
            let (route, heard) = start_secured(Script::answering(verb, b""), TlsStart::Implicit);
            let started = Instant::now();

            let outcome = submit_by(&Route::Secured(Box::new(route)), HURRIED, &Arc::default());

            let kind = ErrorKind::TimedOut;
            assert_eq!(outcome, Err(DeliveryFailure::Link { step, kind }));
            assert!(started.elapsed() < Duration::from_secs(5));
            heard.join().expect("a relay");
        }
        for start in [TlsStart::Implicit, TlsStart::Required] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
            let relay = listener.local_addr().expect("an address");
            let hanging_up = thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("a connection");
                if start == TlsStart::Required {
                    let _ = stream.write_all(b"220 relay\r\n");
                    let mut reader = BufReader::new(stream.try_clone().expect("a handle"));
                    for answer in [&b"250-relay\r\n250 STARTTLS\r\n"[..], b"220 go on\r\n"] {
                        let _ = reader.read_line(&mut String::new());
                        let _ = stream.write_all(answer);
                    }
                }
            });
            let route = secured(relay, start, &Arc::default());

            let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());

            let step = DeliveryStep::Upgrade;
            let failed =
                matches!(outcome, Err(DeliveryFailure::Link { step: at, .. }) if at == step);
            assert!(failed, "{start:?}: {outcome:?}");
            hanging_up.join().expect("a relay");
        }
    }

    /// The handshake is given the time of a command, within what is left of
    /// the message, and is dropped with it.
    #[test]
    fn a_handshake_that_hangs_is_waited_for_no_longer_than_a_command_nor_the_message() {
        let long = Duration::from_mins(1);
        let short = Duration::from_secs(1);
        let step = DeliveryStep::Upgrade;
        for (command, message) in [(short, long), (long, short)] {
            let (relay, silent) = start_silent_relay();
            let route = secured(relay, TlsStart::Implicit, &Arc::default());
            let patience = MailPatience { command, message };
            let started = Instant::now();

            let outcome = submit_by(&Route::Secured(Box::new(route)), patience, &Arc::default());

            let kind = ErrorKind::TimedOut;
            assert_eq!(outcome, Err(DeliveryFailure::Link { step, kind }));
            let waited = started.elapsed();
            assert!(
                waited >= short && waited < Duration::from_secs(20),
                "{waited:?}"
            );
            silent.join();
        }

        let (relay, silent) = start_silent_relay();
        let route = secured(relay, TlsStart::Implicit, &Arc::default());
        let outcome = submit_and_drop(&Route::Secured(Box::new(route)), &silent);
        let kind = ErrorKind::ConnectionAborted;
        assert_eq!(outcome, Err(DeliveryFailure::Link { step, kind }));
        silent.join();
    }

    /// A relay that says nothing, until whoever connected leaves.
    struct Silent {
        accepted: mpsc::Receiver<()>,
        hanging: JoinHandle<TcpListener>,
    }

    impl Silent {
        /// Waits until whoever connected left. The relay may be served again.
        fn join(self) -> TcpListener {
            self.hanging.join().expect("a relay")
        }
    }

    fn start_silent_relay() -> (SocketAddr, Silent) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let relay = listener.local_addr().expect("an address");
        let (accept, accepted) = mpsc::channel();
        let hanging = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let _ = accept.send(());
            let mut reader = BufReader::new(stream);
            while reader
                .read_line(&mut String::new())
                .is_ok_and(|read| read > 0)
            {}
            listener
        });
        (relay, Silent { accepted, hanging })
    }

    /// Nothing is asked of a resolver that is stuck, nor waited for: the pass
    /// of the relay ends there.
    #[test]
    fn a_name_that_is_not_found_in_the_time_of_a_command_fails_the_connection_and_the_next_at_once()
    {
        let mut route = secured(
            "127.0.0.1:1".parse().expect("an address"),
            TlsStart::Implicit,
            &Arc::default(),
        );
        route.resolver = Resolver::asking(|_, _| {
            thread::sleep(Duration::from_secs(30));
            Ok(Vec::new())
        });
        let route = Route::Secured(Box::new(route));
        let step = DeliveryStep::Connection;
        let started = Instant::now();
        for kind in [ErrorKind::TimedOut, ErrorKind::ResourceBusy] {
            let outcome = submit_by(&route, HURRIED, &Arc::default());
            assert_eq!(outcome, Err(DeliveryFailure::Link { step, kind }));
        }
        assert!(started.elapsed() < Duration::from_secs(8));
    }

    /// Its budget runs from before its relay is looked for.
    #[test]
    fn the_time_a_name_takes_to_be_found_is_of_what_the_message_is_given() {
        let seconds = Duration::from_secs;
        // Found past the budget, then within it: the rest is for the relay.
        for (found_after, message, longest) in [(30, 1, 10), (3, 4, 6)] {
            let (relay, _silent) = start_silent_relay();
            let mut route = secured(relay, TlsStart::Implicit, &Arc::default());
            route.resolver = Resolver::asking(move |_, _| {
                thread::sleep(seconds(found_after));
                Ok(vec![relay])
            });
            let patience = MailPatience {
                command: seconds(60),
                message: seconds(message),
            };
            let started = Instant::now();

            let outcome = submit_by(&Route::Secured(Box::new(route)), patience, &Arc::default());

            let failed = matches!(
                outcome,
                Err(DeliveryFailure::Link {
                    kind: ErrorKind::TimedOut,
                    ..
                })
            );
            assert!(failed, "{outcome:?}");
            let waited = started.elapsed();
            assert!(
                waited >= seconds(message) && waited < seconds(longest),
                "{waited:?}"
            );
        }
    }

    /// The addresses a relay is found at, as a test has them.
    type Found = Arc<Mutex<Vec<SocketAddr>>>;

    fn secured_at(found: &Found) -> Route {
        let nowhere = "127.0.0.1:1".parse().expect("an address");
        let mut route = secured(nowhere, TlsStart::Implicit, &Arc::default());
        let found = Arc::clone(found);
        route.resolver =
            Resolver::asking(move |_, _| Ok(found.lock().expect("the addresses").clone()));
        Route::Secured(Box::new(route))
    }

    fn submit_at(
        route: &Route,
        found: &Found,
        addresses: &[SocketAddr],
    ) -> Result<(), DeliveryFailure> {
        *found.lock().expect("the addresses") = addresses.to_vec();
        submit_by(route, PATIENT, &Arc::default())
    }

    fn veiled(script: Script) -> Script {
        Script {
            veiled: true,
            ..script
        }
    }

    /// Waits until a relay served another connection.
    fn wait_for_service(served: &mpsc::Receiver<Vec<String>>) -> bool {
        served.recv_timeout(Duration::from_secs(10)).is_ok()
    }

    /// Nobody listens at the first of them, whatever this machine has of IPv6.
    #[test]
    fn a_relay_that_accepts_behind_four_addresses_of_the_other_family_is_reached() {
        let mut addresses: Vec<SocketAddr> = (1..=4)
            .map(|port| SocketAddr::new("::1".parse().expect("an address"), port))
            .collect();
        addresses.push("127.0.0.1:1".parse().expect("an address"));
        let (relay, served) = start_relay_in_turn(vec![veiled(Script::default())]);
        addresses.push(relay);
        let found = Found::default();

        let outcome = submit_at(&secured_at(&found), &found, &addresses);

        assert_eq!(outcome, Ok(()));
        assert!(wait_for_service(&served));
    }

    /// The one that took the last message is the first the next is handed to,
    /// and any other that was tried is the last.
    #[test]
    fn the_address_a_message_was_handed_to_is_tried_by_whether_it_was_taken() {
        let sound = || veiled(Script::default());
        for (script, next) in [
            (sound(), "known"),
            (veiled(Script::answering("~RCPT", b"550 no\r\n")), "other"),
            (
                veiled(Script::answering("~RCPT", b"451 later\r\n")),
                "other",
            ),
            // In clear where a handshake is due.
            (Script::default(), "other"),
            (veiled(Script::answering("~", b"421 later\r\n")), "other"),
            (veiled(Script::answering("~EHLO", b"554 no\r\n")), "other"),
            (veiled(Script::answering("~334", b"535 no\r\n")), "other"),
            (veiled(Script::answering("~MAIL", b"550 no\r\n")), "other"),
            (veiled(Script::answering("~RCPT", b"hello\r\n")), "other"),
        ] {
            let (known, at_known) = start_relay_in_turn(vec![script, sound()]);
            let (other, at_other) = start_relay_in_turn(vec![sound()]);
            let found = Found::default();
            let route = secured_at(&found);

            let first = submit_at(&route, &found, &[known]);
            assert!(wait_for_service(&at_known));
            let order = match next {
                "known" => [other, known],
                _ => [known, other],
            };
            assert_eq!(submit_at(&route, &found, &order), Ok(()));

            let (served, left) = match next {
                "known" => (&at_known, &at_other),
                _ => (&at_other, &at_known),
            };
            assert!(wait_for_service(served), "{first:?}, then {next}");
            assert!(left.try_recv().is_err(), "{first:?}, then {next} alone");
        }
    }

    /// The resolver answers the two in one order: what came of the first is
    /// all that keeps the next message from it.
    #[test]
    fn an_address_that_accepts_and_fails_is_tried_after_those_that_do_not_and_still_is() {
        let sound = || veiled(Script::default());
        for fails in [
            Script::default(),
            veiled(Script::answering("~", b"421 later\r\n")),
            veiled(Script::answering("~EHLO", b"554 no\r\n")),
            veiled(Script::answering("~334", b"535 no\r\n")),
        ] {
            let (known, at_known) = start_relay_in_turn(vec![fails.clone(), sound()]);
            let (other, at_other) = start_relay_in_turn(vec![sound(), fails]);
            let (found, addresses) = (Found::default(), [known, other]);
            let route = secured_at(&found);
            let hand = |served: &mpsc::Receiver<Vec<String>>, taken: bool| {
                let outcome = submit_at(&route, &found, &addresses);
                assert_eq!(outcome.is_ok(), taken, "{outcome:?}");
                assert!(wait_for_service(served), "{outcome:?}");
            };

            hand(&at_known, false);
            hand(&at_other, true);
            hand(&at_other, false);
            hand(&at_known, true);
        }
    }

    /// Two that fail before a third that does not, in one order, then in one
    /// that moves on at each question: they do not lead in turn.
    #[test]
    fn a_relay_that_is_sound_is_reached_behind_as_many_addresses_as_accept_and_fail() {
        for step in [0, 1] {
            let refusing = veiled(Script::answering("~", b"421 later\r\n"));
            let in_clear = Script::default();
            let (a, at_a) = start_relay_in_turn(vec![refusing.clone(), refusing]);
            let (b, at_b) = start_relay_in_turn(vec![in_clear.clone(), in_clear]);
            let (c, at_c) = start_relay_in_turn(vec![veiled(Script::default()); 2]);
            let found = Found::default();
            let route = secured_at(&found);

            let expected = [(&at_a, false), (&at_b, false), (&at_c, true), (&at_c, true)];
            for (message, (served, taken)) in expected.into_iter().enumerate() {
                let mut addresses = [a, b, c];
                addresses.rotate_left(message * step % 3);
                let outcome = submit_at(&route, &found, &addresses);
                assert_eq!(outcome.is_ok(), taken, "{outcome:?}");
                assert!(wait_for_service(served), "{outcome:?}");
            }
            assert!(at_a.try_recv().is_err() && at_b.try_recv().is_err());
        }
    }

    /// As a relay that only takes mail for those it knows does: where another
    /// is back, the messages are for it.
    #[test]
    fn a_relay_that_refuses_every_recipient_is_left_for_one_that_comes_back() {
        let refusing = || veiled(Script::answering("~RCPT", b"554 no\r\n"));
        let (a, at_a) = start_relay_in_turn(vec![refusing(), refusing(), refusing()]);
        let held = hold_port(0);
        let b = held.local_addr().expect("an address");
        let (found, addresses) = (Found::default(), [a, b]);
        let route = secured_at(&found);
        for _ in 0..2 {
            assert!(submit_at(&route, &found, &addresses).is_err());
            assert!(wait_for_service(&at_a));
        }
        let back = listen_at(held, 8);
        let (tell, at_b) = mpsc::channel();
        thread::spawn(move || tell.send(serve_one(&back, veiled(Script::default()))));

        assert_eq!(submit_at(&route, &found, &addresses), Ok(()));

        assert!(wait_for_service(&at_b));
        assert!(at_a.try_recv().is_err());
    }

    /// A person whose mailbox is full, or is none, says nothing of the relay.
    #[test]
    fn a_message_refused_where_the_last_was_taken_leaves_the_next_to_the_same_address() {
        for answer in [&b"451 later\r\n"[..], b"550 no\r\n"] {
            let refusing = veiled(Script::answering("~RCPT", answer));
            let sound = || veiled(Script::default());
            let (known, at_known) = start_relay_in_turn(vec![sound(), refusing, sound()]);
            let (other, at_other) = start_relay_in_turn(vec![sound()]);
            let found = Found::default();
            let route = secured_at(&found);

            for (addresses, taken) in [
                ([known, other], true),
                ([known, other], false),
                ([other, known], true),
            ] {
                let outcome = submit_at(&route, &found, &addresses);
                assert_eq!(outcome.is_ok(), taken, "{outcome:?}");
                assert!(wait_for_service(&at_known), "{outcome:?}");
            }
            assert!(at_other.try_recv().is_err());
        }
    }

    /// A person whose domain makes the relay wait says nothing of it either.
    #[test]
    fn a_relay_that_falls_silent_once_the_recipient_is_named_is_kept_for_the_next() {
        let silent = veiled(Script::answering("~RCPT", b""));
        let sound = || veiled(Script::default());
        let (known, at_known) = start_relay_in_turn(vec![sound(), silent, sound()]);
        let (other, at_other) = start_relay_in_turn(vec![sound()]);
        let found = Found::default();
        let route = secured_at(&found);

        assert_eq!(submit_at(&route, &found, &[known, other]), Ok(()));
        let (step, kind) = (DeliveryStep::Recipient, ErrorKind::TimedOut);
        let second = submit_by(&route, HURRIED, &Arc::default());
        assert_eq!(second, Err(DeliveryFailure::Link { step, kind }));
        assert_eq!(submit_at(&route, &found, &[other, known]), Ok(()));

        for _ in 0..3 {
            assert!(wait_for_service(&at_known));
        }
        assert!(at_other.try_recv().is_err());
    }

    /// Behind a mute one, it has too little of the time of a message: the
    /// next message is for it alone.
    #[test]
    fn an_address_that_is_slow_is_handed_a_message_with_all_the_time_it_has() {
        let listener = listen_shortly();
        let mute = listener.local_addr().expect("an address");
        let _waiting = clog(&listener);
        // A fifth of a second before each of ten answers.
        let slow = || Script {
            pause: Duration::from_millis(200),
            ..veiled(Script::default())
        };
        let (slow, at_slow) = start_relay_in_turn(vec![slow(), slow()]);
        let found = Arc::new(Mutex::new(vec![mute, slow]));
        let route = secured_at(&found);
        let patience = MailPatience {
            command: Duration::from_secs(6),
            message: Duration::from_secs(6),
        };

        assert!(submit_by(&route, patience, &Arc::default()).is_err());
        assert_eq!(submit_by(&route, patience, &Arc::default()), Ok(()));

        assert!(wait_for_service(&at_slow) && wait_for_service(&at_slow));
    }

    /// The time of the message did not run out: it is held against it.
    #[test]
    fn an_address_that_does_not_answer_a_command_in_time_is_left_by_the_next_message() {
        let held = hold_port(0);
        let closed = held.local_addr().expect("an address");
        let silent = veiled(Script::answering("~", b""));
        let sound = || veiled(Script::default());
        let (silent, at_silent) = start_relay_in_turn(vec![silent, sound()]);
        let (other, at_other) = start_relay_in_turn(vec![sound()]);
        let found = Arc::new(Mutex::new(vec![closed, silent, other]));
        let route = secured_at(&found);

        let (step, kind) = (DeliveryStep::Greeting, ErrorKind::TimedOut);
        let first = submit_by(&route, HURRIED, &Arc::default());
        assert_eq!(first, Err(DeliveryFailure::Link { step, kind }));
        assert!(wait_for_service(&at_silent));
        assert_eq!(submit_by(&route, PATIENT, &Arc::default()), Ok(()));

        assert!(wait_for_service(&at_other));
        assert!(at_silent.try_recv().is_err());
        drop(held);
    }

    /// Less than an address that is mute takes of it.
    const SHORT: MailPatience = MailPatience {
        command: Duration::from_secs(4),
        message: Duration::from_secs(4),
    };
    const OUT_OF_TIME: DeliveryFailure = DeliveryFailure::Link {
        step: DeliveryStep::Connection,
        kind: ErrorKind::TimedOut,
    };

    /// It takes all the time a message is given: the next starts elsewhere.
    #[test]
    fn an_address_that_is_mute_is_not_what_every_message_is_spent_on() {
        let listener = listen_shortly();
        let mute = listener.local_addr().expect("an address");
        let _waiting = clog(&listener);
        let (other, at_other) = start_relay_in_turn(vec![veiled(Script::default())]);
        let found = Arc::new(Mutex::new(vec![mute, other]));
        let route = secured_at(&found);

        for expected in [Err(OUT_OF_TIME), Ok(())] {
            let outcome = submit_by(&route, SHORT, &Arc::default());
            assert_eq!(outcome, expected);
        }

        assert!(wait_for_service(&at_other));
    }

    #[test]
    fn an_address_that_took_a_message_and_went_mute_is_left_by_the_next() {
        let listener = listen_shortly();
        let known = listener.local_addr().expect("an address");
        let serving = thread::spawn(move || {
            serve_one(&listener, veiled(Script::default()));
            listener
        });
        let (other, at_other) = start_relay_in_turn(vec![veiled(Script::default())]);
        let found = Found::default();
        let route = secured_at(&found);
        assert_eq!(submit_at(&route, &found, &[known, other]), Ok(()));
        let listener = serving.join().expect("a relay");
        let _waiting = clog(&listener);

        for expected in [Err(OUT_OF_TIME), Ok(())] {
            let outcome = submit_by(&route, SHORT, &Arc::default());
            assert_eq!(outcome, expected);
        }

        assert!(wait_for_service(&at_other));
    }

    #[test]
    fn a_message_nobody_waits_for_any_more_says_nothing_of_the_address_it_was_handed_to() {
        let (known, silent) = start_silent_relay();
        let (other, at_other) = start_relay_in_turn(vec![veiled(Script::default())]);
        let found = Arc::new(Mutex::new(vec![known, other]));
        let route = secured_at(&found);
        assert!(submit_and_drop(&route, &silent).is_err());
        let (listener, (tell, at_known)) = (silent.join(), mpsc::channel());
        thread::spawn(move || tell.send(serve_one(&listener, veiled(Script::default()))));

        assert_eq!(submit_at(&route, &found, &[known, other]), Ok(()));

        assert!(wait_for_service(&at_known));
        assert!(at_other.try_recv().is_err());
    }

    const TICK: Duration = Duration::from_millis(1);

    #[test]
    fn a_message_is_refused_from_its_recipient_on_and_its_relay_fails_before() {
        let kind = ErrorKind::TimedOut;
        assert_eq!(judge_outcome(Ok(())), Fate::Taken);
        let before = Instant::now();
        let [ends_at, after] = [1, 2].map(|ticks| before + TICK * ticks);
        assert!(!is_cut_short(Ok(()), ends_at, after));
        for (step, fate) in [
            (DeliveryStep::Connection, Fate::Failed),
            (DeliveryStep::Upgrade, Fate::Failed),
            (DeliveryStep::Greeting, Fate::Failed),
            (DeliveryStep::Hello, Fate::Failed),
            (DeliveryStep::Authentication, Fate::Failed),
            (DeliveryStep::Sender, Fate::Failed),
            (DeliveryStep::Recipient, Fate::Refused),
            (DeliveryStep::Data, Fate::Refused),
            (DeliveryStep::Message, Fate::Refused),
        ] {
            for (failure, of_the_link) in [
                (DeliveryFailure::Refused { step, code: 554 }, false),
                (DeliveryFailure::PutOff { step, code: 421 }, false),
                (DeliveryFailure::Unreadable { step }, false),
                (
                    DeliveryFailure::Link { step, kind },
                    step != DeliveryStep::Connection,
                ),
            ] {
                assert_eq!(judge_outcome(Err(failure)), fate, "{failure}");
                for (now, is_over) in [(ends_at, true), (after, true), (before, false)] {
                    let cut_short = is_cut_short(Err(failure), ends_at, now);
                    assert_eq!(cut_short, of_the_link && is_over, "{failure}");
                }
            }
        }
        let hybrid = DeliveryFailure::HybridLink(kind);
        for failure in [
            DeliveryFailure::TlsNotOffered,
            DeliveryFailure::Handshake(HandshakeFailure::Untrusted),
            DeliveryFailure::MechanismNotOffered,
            DeliveryFailure::CredentialsRefused,
            hybrid,
        ] {
            assert_eq!(judge_outcome(Err(failure)), Fate::Failed, "{failure}");
            let cut_short = is_cut_short(Err(failure), ends_at, after);
            assert_eq!(cut_short, failure == hybrid, "{failure}");
            assert!(!is_cut_short(Err(failure), ends_at, before), "{failure}");
        }
    }

    /// No longer found, it is tried no more, whatever came of it.
    #[test]
    fn an_address_the_name_leads_to_no_more_is_not_tried() {
        for script in [Script::default(), veiled(Script::default())] {
            let (known, at_known) = start_relay_in_turn(vec![script, Script::default()]);
            let (other, at_other) = start_relay_in_turn(vec![veiled(Script::default())]);
            let found = Found::default();
            let route = secured_at(&found);

            let _ = submit_at(&route, &found, &[known]);
            assert!(wait_for_service(&at_known));
            assert_eq!(submit_at(&route, &found, &[other]), Ok(()));
            assert!(wait_for_service(&at_other));
            assert!(at_known.try_recv().is_err());
        }
    }

    /// It would be waited for by each message, before any that accepts.
    #[test]
    fn an_address_that_accepts_no_more_is_tried_first_no_more() {
        let held = hold_port(0);
        let known = held.local_addr().expect("an address");
        let listener = listen_at(hold_port(known.port()), 8);
        let (other, at_other) = start_relay_in_turn(vec![veiled(Script::default())]);
        let found = Found::default();
        let route = secured_at(&found);
        let serving = thread::spawn(move || serve_one(&listener, veiled(Script::default())));
        assert_eq!(submit_at(&route, &found, &[known]), Ok(()));
        serving.join().expect("a relay");
        assert!(
            submit_at(&route, &found, &[known]).is_err(),
            "nobody listens there any more"
        );
        let back = listen_at(held, 8);
        back.set_nonblocking(true).expect("a setting");

        assert_eq!(submit_at(&route, &found, &[other, known]), Ok(()));

        assert!(wait_for_service(&at_other));
        assert!(back.accept().is_err(), "it was tried first");
    }

    /// Written in digits, a relay is asked of no resolver.
    #[test]
    fn a_relay_named_by_its_address_is_reached_at_that_address() {
        let script = Script {
            veiled: true,
            ..Script::default()
        };
        let (relay, heard) = start_relay(script);
        let mut route = secured(relay, TlsStart::Implicit, &Arc::default());
        route.server = ServerName::Address(relay.ip());
        route.port = relay.port();
        route.resolver = Resolver::asking(|_, _| unreachable!("it was asked"));

        let outcome = submit_by(&Route::Secured(Box::new(route)), PATIENT, &Arc::default());

        assert_eq!(outcome, Ok(()));
        heard.join().expect("a relay");
    }
}

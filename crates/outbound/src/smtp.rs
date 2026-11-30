//! The client side of a submission (RFC 5321, RFC 6409), in clear: one
//! connection, one message, one recipient. Only lines ended by CRLF are read
//! and written. A command is sent only once the answer to the one before is
//! read whole, and what came with that answer, past its end, is believed for
//! none. An answer sent ahead that arrives later is not told from one that
//! was asked for: the relay is of this machine, and takes what it says it did.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use saffui_core::ports::delivery::{DeliveryFailure, DeliveryStep, MailAddress};

use crate::mail::MailPatience;

/// How long a connection is waited for: the relay is of this machine, and one
/// that does not accept is stuck. Nothing hears of a node that stops meanwhile.
const CONNECTION_PATIENCE: Duration = Duration::from_secs(5);

/// The longest line of an answer: four times what RFC 5321, section
/// 4.5.3.1.5, lets one be. And the most lines one is read for.
const ANSWER_LINE_MAX_BYTES: usize = 2_048;
const ANSWER_MAX_LINES: usize = 128;

/// How long the relay is given to say goodbye: what became of the message is
/// known by then, and whoever asked for it still waits.
const GOODBYE_PATIENCE: Duration = Duration::from_millis(250);

/// How long a wait for the other end goes on before it looks at whether the
/// message was dropped meanwhile.
const WAIT_SLICE: Duration = Duration::from_millis(200);

/// One conversation with a relay.
struct Conversation<'a> {
    stream: TcpStream,
    /// What was read and not yet taken as a line.
    unread: Vec<u8>,
    patience: MailPatience,
    ends_at: Instant,
    /// Set once whoever asked for the message no longer waits for it.
    dropped: &'a AtomicBool,
}

/// Hands a message over to the relay at `relay`, from its connection to the
/// answer that takes it.
///
/// # Errors
///
/// Returns the step that failed, and how.
pub(crate) fn submit_message(
    relay: SocketAddr,
    from: &MailAddress,
    to: &MailAddress,
    message: &str,
    patience: MailPatience,
    dropped: &AtomicBool,
) -> Result<(), DeliveryFailure> {
    let link = |error: io::Error| DeliveryFailure::Link {
        step: DeliveryStep::Connection,
        kind: error.kind(),
    };
    let (connection, ends_at) = plan_waits(Instant::now(), patience);
    let stream = TcpStream::connect_timeout(&relay, connection).map_err(link)?;
    stream.set_nodelay(true).map_err(link)?;
    let name = write_client_name(stream.local_addr().map_err(link)?.ip());
    let mut conversation = Conversation {
        stream,
        unread: Vec::new(),
        patience,
        ends_at,
        dropped,
    };
    let outcome = conversation.hand_over(&name, from, to, message);
    // A relay that answered is told goodbye, whatever it answered, and
    // however that goes changes nothing of what became of the message.
    if !matches!(
        outcome,
        Err(DeliveryFailure::Link { .. } | DeliveryFailure::Unreadable { .. })
    ) {
        let _ = conversation.say_goodbye();
    }
    outcome
}

/// How long the connection is waited for, and when the message is given up:
/// its budget runs from before it connects.
fn plan_waits(started: Instant, patience: MailPatience) -> (Duration, Instant) {
    let connection = CONNECTION_PATIENCE
        .min(patience.command)
        .min(patience.message);
    (connection, started + patience.message)
}

/// Names this client by its address: it may have no name (RFC 5321, section
/// 4.1.3).
fn write_client_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => format!("EHLO [{address}]"),
        IpAddr::V6(address) => format!("EHLO [IPv6:{address}]"),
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

impl Conversation<'_> {
    /// The commands that hand one message over, in their order.
    fn hand_over(
        &mut self,
        name: &str,
        from: &MailAddress,
        to: &MailAddress,
        message: &str,
    ) -> Result<(), DeliveryFailure> {
        let (sender, recipient) = (from.as_str(), to.as_str());
        self.expect(DeliveryStep::Greeting, b"", 2)?;
        self.command(DeliveryStep::Hello, name, 2)?;
        self.command(DeliveryStep::Sender, &format!("MAIL FROM:<{sender}>"), 2)?;
        self.command(
            DeliveryStep::Recipient,
            &format!("RCPT TO:<{recipient}>"),
            2,
        )?;
        self.command(DeliveryStep::Data, "DATA", 3)?;
        self.expect(DeliveryStep::Message, end_content(message).as_bytes(), 2)
    }

    /// Ends the conversation as it should be, whatever it is answered.
    fn say_goodbye(&mut self) -> io::Result<()> {
        let deadline = self.ends_at.min(Instant::now() + GOODBYE_PATIENCE);
        self.write(b"QUIT\r\n", deadline)?;
        self.read_answer(deadline).map(drop)
    }

    /// Sends a command on a line of its own and reads the answer to it.
    fn command(
        &mut self,
        step: DeliveryStep,
        line: &str,
        class: u16,
    ) -> Result<(), DeliveryFailure> {
        self.expect(step, format!("{line}\r\n").as_bytes(), class)
    }

    /// Sends `bytes` and reads the answer, which must be of `class`: a code
    /// in the hundreds it names.
    fn expect(
        &mut self,
        step: DeliveryStep,
        bytes: &[u8],
        class: u16,
    ) -> Result<(), DeliveryFailure> {
        let deadline = self.ends_at.min(Instant::now() + self.patience.command);
        // An answer already there answers nothing that was asked: the two
        // ends no longer speak of the same command.
        if !self.unread.is_empty() {
            return Err(DeliveryFailure::Unreadable { step });
        }
        let link = |error: io::Error| DeliveryFailure::Link {
            step,
            kind: error.kind(),
        };
        self.write(bytes, deadline).map_err(link)?;
        let code = self.read_answer(deadline).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                DeliveryFailure::Unreadable { step }
            } else {
                link(error)
            }
        })?;
        match code / 100 {
            answered if answered == class => Ok(()),
            4 => Err(DeliveryFailure::PutOff { step, code }),
            5 => Err(DeliveryFailure::Refused { step, code }),
            _ => Err(DeliveryFailure::Unreadable { step }),
        }
    }

    /// How long the next wait may last: a slice of what is left.
    fn slice_wait(&self, deadline: Instant) -> io::Result<Duration> {
        if self.dropped.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(WAIT_SLICE))
    }

    fn write(&mut self, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
        while !bytes.is_empty() {
            let wait = self.slice_wait(deadline)?;
            self.stream.set_write_timeout(Some(wait))?;
            match self.stream.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if is_slice_over(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Reads a whole answer, however many lines it takes, and its code.
    fn read_answer(&mut self, deadline: Instant) -> io::Result<u16> {
        let mut known: Option<u16> = None;
        for _ in 0..ANSWER_MAX_LINES {
            let line = self.read_line(deadline)?;
            let (code, last) = read_answer_line(&line).ok_or(io::ErrorKind::InvalidData)?;
            if known.is_some_and(|known| known != code) {
                break;
            }
            if last {
                return Ok(code);
            }
            known = Some(code);
        }
        Err(io::ErrorKind::InvalidData.into())
    }

    /// Reads a line, without its CRLF.
    fn read_line(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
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
            let wait = self.slice_wait(deadline)?;
            self.stream.set_read_timeout(Some(wait))?;
            let mut piece = [0_u8; 512];
            match self.stream.read(&mut piece) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => self.unread.extend_from_slice(&piece[..read]),
                Err(error) if is_slice_over(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Whether a wait ended because its slice did, or a signal arrived.
fn is_slice_over(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Reads a line of an answer (RFC 5321, section 4.2): its code, and whether
/// it is the last.
fn read_answer_line(line: &[u8]) -> Option<(u16, bool)> {
    let (digits, rest) = line.split_at_checked(3)?;
    if !digits.iter().all(u8::is_ascii_digit) || !(b'2'..=b'5').contains(&digits[0]) {
        return None;
    }
    let code = digits
        .iter()
        .fold(0, |code, digit| code * 10 + u16::from(digit - b'0'));
    match rest.first() {
        None | Some(b' ') => Some((code, true)),
        Some(b'-') => Some((code, false)),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, ErrorKind, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use saffui_core::ports::delivery::{DeliveryFailure, DeliveryStep, MailAddress};

    use super::{end_content, plan_waits, read_answer_line, submit_message, write_client_name};
    use crate::mail::MailPatience;
    use crate::testing::{Script, start_relay};

    const PATIENT: MailPatience = MailPatience {
        command: Duration::from_secs(5),
        message: Duration::from_secs(10),
    };
    const HURRIED: MailPatience = MailPatience {
        command: Duration::from_millis(300),
        message: Duration::from_secs(10),
    };
    const MESSAGE: &str = "Subject: x\r\n\r\nhello\r\n";

    fn submit_until(
        relay: SocketAddr,
        patience: MailPatience,
        dropped: &AtomicBool,
    ) -> Result<(), DeliveryFailure> {
        let address = |written| MailAddress::parse(written).expect("an address");
        submit_message(
            relay,
            &address("no-reply@id.example.test"),
            &address("ada@example.org"),
            MESSAGE,
            patience,
            dropped,
        )
    }

    fn submit(relay: SocketAddr, patience: MailPatience) -> Result<(), DeliveryFailure> {
        submit_until(relay, patience, &AtomicBool::new(false))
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

    /// Its budget runs from before it connects, and a connection of this
    /// machine is waited for as one is.
    #[test]
    fn the_connection_is_waited_for_a_few_seconds_of_what_the_message_is_given() {
        let wait = |command, message| MailPatience {
            command: Duration::from_secs(command),
            message: Duration::from_secs(message),
        };
        let started = Instant::now();
        for (patience, connection) in [
            (wait(60, 120), 5),
            (wait(300, 300), 5),
            (wait(5, 5), 5),
            (wait(4, 120), 4),
            (wait(1, 1), 1),
        ] {
            assert_eq!(
                plan_waits(started, patience),
                (Duration::from_secs(connection), started + patience.message)
            );
        }
        let tighter = MailPatience {
            command: Duration::from_secs(3),
            message: Duration::from_secs(2),
        };
        assert_eq!(plan_waits(started, tighter).0, Duration::from_secs(2));
    }

    /// A relay whose queue of connections is full answers none: it is given
    /// up as a connection is, not as a command.
    #[test]
    fn a_relay_that_accepts_no_connection_is_not_waited_for_as_one_that_answers_none() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let listener = runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
            socket
                .bind("127.0.0.1:0".parse().expect("an address"))
                .expect("a port");
            socket.listen(1).expect("a listener that accepts nobody")
        });
        let relay = listener.local_addr().expect("an address");
        let mut waiting = Vec::new();
        while let Ok(stream) = TcpStream::connect_timeout(&relay, Duration::from_millis(200)) {
            waiting.push(stream);
            assert!(waiting.len() < 64, "its queue is never full");
        }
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
            started.elapsed() < Duration::from_secs(1),
            "whoever asked is told before the relay says goodbye: {:?}",
            started.elapsed()
        );
        heard.join().expect("a relay");
    }

    #[test]
    fn a_message_dropped_meanwhile_is_given_up_at_the_next_slice() {
        let (relay, heard) = start_relay(Script::answering("EHLO", b""));
        let dropped = AtomicBool::new(false);
        let started = Instant::now();

        let outcome = thread::scope(|scope| {
            let submitting = scope.spawn(|| submit_until(relay, PATIENT, &dropped));
            thread::sleep(Duration::from_millis(100));
            dropped.store(true, Ordering::Relaxed);
            submitting.join().expect("an outcome")
        });

        assert!(outcome.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "nobody waits for it any more"
        );
        heard.join().expect("a relay");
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
    fn this_client_is_named_by_its_address() {
        assert_eq!(
            write_client_name("127.0.0.1".parse().expect("an address")),
            "EHLO [127.0.0.1]"
        );
        assert_eq!(
            write_client_name("::1".parse().expect("an address")),
            "EHLO [IPv6:::1]"
        );
    }

    #[test]
    fn a_line_of_an_answer_is_three_digits_then_whether_more_follow() {
        assert_eq!(read_answer_line(b"250 ok"), Some((250, true)));
        assert_eq!(read_answer_line(b"250-ok"), Some((250, false)));
        assert_eq!(read_answer_line(b"354"), Some((354, true)));
        for line in [&b""[..], b"25", b"2 0 ok", b"150 ok", b"600 ok", b"250\tok"] {
            assert_eq!(read_answer_line(line), None, "{line:?}");
        }
    }
}

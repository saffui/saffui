//! A mail relay of the loopback, which keeps what it is handed.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// A message a relay took.
pub struct TakenMail {
    /// The commands it was handed over with, from EHLO to DATA.
    pub commands: Vec<String>,
    /// Its headers, as they were written.
    pub head: String,
    /// Its text, decoded.
    pub text: String,
}

impl TakenMail {
    pub fn read_header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(written, _)| *written == name)
            .map(|(_, value)| value)
    }
}

/// How long a slow relay makes the command that names the recipient wait.
pub const SLOW_ANSWER: Duration = Duration::from_secs(3);

/// How a relay answers the command that names the recipient.
#[derive(Clone, Copy)]
pub enum Recipients {
    Taken,
    /// Refused for good, with an answer that quotes the address.
    Refused,
    /// Taken, after [`SLOW_ANSWER`].
    TakenSlowly,
    /// Refused for now.
    PutOff,
    /// Never answered.
    Ignored,
}

/// Starts a relay, which serves until the test ends, and returns where it
/// listens and the messages it takes.
pub fn start_mail_relay(recipients: Recipients) -> (SocketAddr, mpsc::Receiver<TakenMail>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let (taken, mails) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let taken = taken.clone();
            thread::spawn(move || converse(stream, recipients, &taken));
        }
    });
    (address, mails)
}

fn converse(mut stream: TcpStream, recipients: Recipients, taken: &mpsc::Sender<TakenMail>) {
    let mut reader = BufReader::new(stream.try_clone().expect("a second handle"));
    let _ = stream.write_all(b"220 relay.test\r\n");
    let (mut commands, mut content) = (Vec::new(), None::<String>);
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|read| read > 0) {
        let written = std::mem::take(&mut line);
        let answer = match &mut content {
            Some(kept) if written == ".\r\n" => {
                let _ = taken.send(read_mail(std::mem::take(&mut commands), kept));
                content = None;
                "250 taken\r\n".to_owned()
            }
            Some(kept) => {
                kept.push_str(&written);
                continue;
            }
            None => {
                commands.push(written.trim_end().to_owned());
                match (written.get(..4).unwrap_or_default(), recipients) {
                    ("EHLO", _) => "250-relay.test\r\n250 8BITMIME\r\n".to_owned(),
                    ("RCPT", Recipients::Refused) => {
                        format!("550 5.1.1 no such mailbox: {written}")
                    }
                    ("RCPT", Recipients::TakenSlowly) => {
                        thread::sleep(SLOW_ANSWER);
                        "250 ok\r\n".to_owned()
                    }
                    ("RCPT", Recipients::PutOff) => "451 4.7.1 later\r\n".to_owned(),
                    ("RCPT", Recipients::Ignored) => continue,
                    ("DATA", _) => {
                        content = Some(String::new());
                        "354 go on\r\n".to_owned()
                    }
                    ("QUIT", _) => "221 bye\r\n".to_owned(),
                    _ => "250 ok\r\n".to_owned(),
                }
            }
        };
        let _ = stream.write_all(answer.as_bytes());
    }
}

fn read_mail(commands: Vec<String>, content: &str) -> TakenMail {
    let (head, body) = content.split_once("\r\n\r\n").expect("a head and a body");
    let body = STANDARD
        .decode(body.replace("\r\n", ""))
        .expect("a body in base64");
    TakenMail {
        commands,
        head: head.to_owned(),
        text: String::from_utf8(body).expect("text"),
    }
}

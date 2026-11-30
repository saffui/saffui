//! A relay that takes one message, for the tests of this crate.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// How a relay answers: as one that takes every message, but for one verb,
/// answered with these lines as they are. The greeting answers no verb, the
/// content of a message answers as ".", and an empty answer is none.
#[derive(Clone, Copy, Default)]
pub(crate) struct Script {
    pub(crate) odd: Option<(&'static str, &'static [u8])>,
    /// Waited before each answer.
    pub(crate) pause: Duration,
}

impl Script {
    pub(crate) fn answering(verb: &'static str, with: &'static [u8]) -> Self {
        Self {
            odd: Some((verb, with)),
            ..Self::default()
        }
    }

    fn answer(self, verb: &str) -> &'static [u8] {
        thread::sleep(self.pause);
        match (verb, self.odd) {
            (_, Some((odd, with))) if odd == verb => with,
            ("", _) => b"220 relay\r\n",
            ("EHLO", _) => b"250-relay greets you\r\n250-8BITMIME\r\n250 SIZE 1000\r\n",
            ("DATA", _) => b"354 go on\r\n",
            ("QUIT", _) => b"221 bye\r\n",
            _ => b"250 ok\r\n",
        }
    }
}

/// A relay that serves one connection, and returns each line it was sent.
pub(crate) fn start_relay(script: Script) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let heard = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a connection");
        converse(stream, script)
    });
    (address, heard)
}

fn converse(mut stream: TcpStream, script: Script) -> Vec<String> {
    let mut reader = BufReader::new(stream.try_clone().expect("a second handle"));
    let _ = stream.write_all(script.answer(""));
    let (mut heard, mut in_content) = (Vec::new(), false);
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|read| read > 0) {
        let written = line.strip_suffix("\r\n").expect("a line ended by CRLF");
        heard.push(written.to_owned());
        let verb = match written {
            "." if in_content => Some("."),
            _ if in_content => None,
            _ => written.split([' ', ':']).next(),
        };
        if let Some(verb) = verb {
            let answer = script.answer(verb);
            in_content = verb == "DATA" && answer.starts_with(b"3");
            let _ = stream.write_all(answer);
        }
        line.clear();
    }
    heard
}

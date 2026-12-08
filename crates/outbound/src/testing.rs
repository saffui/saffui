//! A relay that takes one message and a receiver of webhooks, for the tests of
//! this crate, and the veil they speak under in place of TLS, which no crate
//! but one links.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use saffui_core::ports::transport::{
    Connection, HandshakeFailure, SecureStream, SecureTransport, ServerName,
};

/// The handshake of the veil: a line each way, in clear.
const VEIL_HELLO: &str = "VEIL";
const VEIL_ANSWER: &[u8] = b"VEILED\r\n";
/// What every byte under it is changed by: no line of one is a line of the other.
const VEIL: u8 = 0x80;

/// How a relay answers: as one that takes every message, but for some verbs,
/// answered with these lines as they are. The greeting answers no verb, the
/// content of a message answers as ".", and an empty answer is none. A
/// response to a challenge answers as "334", the second as "334 334". Under
/// the veil, a verb is written after "~".
#[derive(Clone, Default)]
pub(crate) struct Script {
    pub(crate) odd: Vec<(&'static str, &'static [u8])>,
    /// Waited before each answer.
    pub(crate) pause: Duration,
    /// Whether the veil is drawn before anything is said.
    pub(crate) veiled: bool,
}

impl Script {
    pub(crate) fn answering(verb: &'static str, with: &'static [u8]) -> Self {
        Self::default().and(verb, with)
    }

    pub(crate) fn and(mut self, verb: &'static str, with: &'static [u8]) -> Self {
        self.odd.push((verb, with));
        self
    }

    fn answer(&self, verb: &str) -> &'static [u8] {
        thread::sleep(self.pause);
        if let Some((_, with)) = self.odd.iter().find(|(odd, _)| *odd == verb) {
            return with;
        }
        match verb {
            "" | "~" => b"220 relay\r\n",
            "EHLO" => b"250-relay greets you\r\n250-STARTTLS\r\n250 SIZE 1000\r\n",
            "~EHLO" => b"250-relay greets you\r\n250-AUTH LOGIN PLAIN\r\n250 SIZE 1000\r\n",
            "DATA" | "~DATA" => b"354 go on\r\n",
            "QUIT" | "~QUIT" => b"221 bye\r\n",
            "~AUTH" => b"334 \r\n",
            "~334" | "~334 334" => b"235 welcome\r\n",
            _ => b"250 ok\r\n",
        }
    }
}

/// A relay that serves one connection, and returns each line it was sent,
/// those it was sent under the veil after "~".
pub(crate) fn start_relay(script: Script) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let heard = thread::spawn(move || serve_one(&listener, script));
    (address, heard)
}

/// As [`start_relay`], one that serves as many connections as it has scripts,
/// and tells each as it ends. It is gone after the last.
pub(crate) fn start_relay_in_turn(scripts: Vec<Script>) -> (SocketAddr, Receiver<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let (tell, served) = mpsc::channel();
    thread::spawn(move || {
        for script in scripts {
            let _ = tell.send(serve_one(&listener, script));
        }
        // Before it is told that none is left to come.
        drop(listener);
    });
    (address, served)
}

pub(crate) fn serve_one(listener: &TcpListener, script: Script) -> Vec<String> {
    let (stream, _) = listener.accept().expect("a connection");
    let served = Served {
        stream,
        script,
        veiled: false,
    };
    served.converse()
}

struct Served {
    stream: TcpStream,
    script: Script,
    veiled: bool,
}

impl Served {
    fn converse(mut self) -> Vec<String> {
        if !self.script.veiled {
            self.send(self.script.answer(""));
        }
        let (mut heard, mut in_content, mut challenges) = (Vec::new(), false, 0);
        while let Some(line) = self.read_line() {
            let mark = if self.veiled { "~" } else { "" };
            heard.push(format!("{mark}{line}"));
            if line == VEIL_HELLO && !self.veiled {
                let _ = self.stream.write_all(VEIL_ANSWER);
                self.veiled = true;
                if self.script.veiled {
                    self.send(self.script.answer("~"));
                }
                continue;
            }
            let verb = match line.as_str() {
                "." if in_content => ".",
                _ if in_content => continue,
                _ if challenges == 1 => "334",
                _ if challenges > 1 => "334 334",
                _ => line.split([' ', ':']).next().unwrap_or_default(),
            };
            let verb = format!("{mark}{verb}");
            let answer = self.script.answer(&verb);
            in_content = verb.ends_with("DATA") && answer.starts_with(b"3");
            challenges = if answer.starts_with(b"334") {
                challenges + 1
            } else {
                0
            };
            self.send(answer);
        }
        heard
    }

    fn send(&mut self, answer: &[u8]) {
        let mask = if self.veiled { VEIL } else { 0 };
        let sent: Vec<u8> = answer.iter().map(|byte| byte ^ mask).collect();
        let _ = self.stream.write_all(&sent);
    }

    /// Reads a line, or what came before the end of the link.
    fn read_line(&mut self) -> Option<String> {
        let mut line = Vec::new();
        let mut byte = [0];
        while self.stream.read(&mut byte).is_ok_and(|read| read == 1) {
            line.push(if self.veiled { byte[0] ^ VEIL } else { byte[0] });
            if let Some(whole) = line.strip_suffix(b"\r\n") {
                return Some(String::from_utf8_lossy(whole).into_owned());
            }
        }
        assert!(
            line.is_empty(),
            "a line ended otherwise than by CRLF: {line:?}"
        );
        None
    }
}

/// What a receiver of webhooks says and hears under the veil.
pub(crate) struct VeiledEnd(TcpStream);

impl VeiledEnd {
    /// Shakes hands with whoever connected, or not.
    fn accept(mut stream: TcpStream) -> Option<Self> {
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("a setting");
        let mut hello = [0; VEIL_HELLO.len() + 2];
        stream.read_exact(&mut hello).ok()?;
        (hello == *format!("{VEIL_HELLO}\r\n").as_bytes()).then_some(())?;
        stream.write_all(VEIL_ANSWER).ok()?;
        Some(Self(stream))
    }

    /// Says as much, or tells that nobody hears any more.
    pub(crate) fn say(&mut self, bytes: &[u8]) -> io::Result<()> {
        let veiled: Vec<u8> = bytes.iter().map(|byte| byte ^ VEIL).collect();
        self.0.write_all(&veiled)
    }

    /// Reads a request whole: its head, then as many bytes as it says.
    pub(crate) fn hear_request(&mut self) -> String {
        let mut heard = Vec::new();
        let mut piece = [0; 4_096];
        while !is_whole(&heard) {
            match self.0.read(&mut piece) {
                Ok(read) if read > 0 => heard.extend(piece[..read].iter().map(|byte| byte ^ VEIL)),
                _ => break,
            }
        }
        String::from_utf8_lossy(&heard).into_owned()
    }

    /// Waits until the other end leaves.
    pub(crate) fn wait_for_the_end(&mut self) {
        let _ = self.0.read_to_end(&mut Vec::new());
    }
}

fn is_whole(request: &[u8]) -> bool {
    let request = String::from_utf8_lossy(request);
    let Some((head, body)) = request.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "));
    // A request that says no length, as a GET, has no body.
    length.map_or(Some(0), |length| length.parse().ok()) == Some(body.len())
}

/// A receiver that treats each who connects and shakes hands as it is told,
/// and how many connected.
pub(crate) fn start_receiver(
    treat: impl Fn(VeiledEnd) + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let connected = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connected);
    let treat = Arc::new(treat);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            counted.fetch_add(1, Ordering::SeqCst);
            let treat = Arc::clone(&treat);
            thread::spawn(move || VeiledEnd::accept(stream).map(|end| treat(end)));
        }
    });
    (address, connected)
}

/// Shakes hands as the relay of these tests does, or fails as it is told.
/// It keeps who it was asked for.
#[derive(Default)]
pub(crate) struct Veil {
    pub(crate) fails: Option<HandshakeFailure>,
    pub(crate) asked: Mutex<Vec<ServerName>>,
}

impl SecureTransport for Veil {
    fn shake_hands(
        &self,
        mut connection: Box<dyn Connection>,
        server: &ServerName,
    ) -> Result<Box<dyn SecureStream>, HandshakeFailure> {
        self.asked.lock().expect("the names").push(server.clone());
        if let Some(failure) = self.fails {
            return Err(failure);
        }
        let mut answer = [0; VEIL_ANSWER.len()];
        let shaken = write!(connection, "{VEIL_HELLO}\r\n")
            .and_then(|()| connection.read_exact(&mut answer));
        shaken.map_err(|error| HandshakeFailure::Link(error.kind()))?;
        if answer != VEIL_ANSWER {
            return Err(HandshakeFailure::Refused);
        }
        Ok(Box::new(Veiled(connection)))
    }
}

struct Veiled(Box<dyn Connection>);

impl Read for Veiled {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read(buffer)?;
        buffer[..read].iter_mut().for_each(|byte| *byte ^= VEIL);
        Ok(read)
    }
}

impl Write for Veiled {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let veiled: Vec<u8> = bytes.iter().map(|byte| byte ^ VEIL).collect();
        self.0.write(&veiled)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Connection for Veiled {
    fn bound_waits(&mut self, deadline: Instant) {
        self.0.bound_waits(deadline);
    }
}

impl SecureStream for Veiled {}

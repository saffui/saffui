//! A mail relay of this machine, in clear or over TLS, which keeps what it
//! is told.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crypto::adapters::soft_server::{SoftServer, SoftStream};

/// A message a relay took.
pub struct TakenMail {
    /// The commands it was handed over with, from EHLO to DATA.
    pub commands: Vec<String>,
    /// Its headers, as they were written.
    pub head: String,
    /// The lines of its body, as they were written.
    pub body: Vec<String>,
    /// Its text, decoded.
    pub text: String,
    pub html: Option<String>,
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

/// The user a relay over TLS takes, and the password: it starts and ends with
/// a space, which is of it.
pub const SMTP_USER: &str = "saffui@relay.test";
pub const SMTP_PASSWORD: &str = " a passphrase of the relay ";

/// The user and `password` as they are written: in settings, and in the lines
/// that tell them to a relay.
pub fn list_written_forms(password: &str) -> [String; 5] {
    [
        SMTP_USER.to_owned(),
        password.to_owned(),
        STANDARD.encode(SMTP_USER),
        STANDARD.encode(password),
        STANDARD.encode(format!("\0{SMTP_USER}\0{password}")),
    ]
}

/// When a relay shakes hands.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Start {
    AtOnce,
    WhenAsked,
}

/// A relay over TLS, and what it offers to authenticate by.
#[derive(Clone)]
pub struct Secured {
    pub server: SoftServer,
    pub start: Start,
    pub mechanisms: &'static str,
}

/// All that a relay over TLS was told, in clear and under TLS, and the
/// versions it was spoken to in.
#[derive(Default)]
pub struct Told {
    pub in_clear: Vec<String>,
    pub under_tls: Vec<String>,
    pub versions: Vec<&'static str>,
}

/// Starts a relay, which serves until the test ends, and returns where it
/// listens and the messages it takes.
pub fn start_mail_relay(recipients: Recipients) -> (SocketAddr, mpsc::Receiver<TakenMail>) {
    let (address, mails, _) = start_relay(recipients, None);
    (address, mails)
}

/// As [`start_mail_relay`], one over TLS, which takes the messages of whoever
/// told it the user and the password, and keeps all it was told.
pub fn start_secured_relay(
    recipients: Recipients,
    secured: Secured,
) -> (SocketAddr, mpsc::Receiver<TakenMail>, Arc<Mutex<Told>>) {
    start_relay(recipients, Some(secured))
}

fn start_relay(
    recipients: Recipients,
    secured: Option<Secured>,
) -> (SocketAddr, mpsc::Receiver<TakenMail>, Arc<Mutex<Told>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let (taken, mails) = mpsc::channel();
    let told = Arc::<Mutex<Told>>::default();
    let kept = Arc::clone(&told);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (taken, told, secured) = (taken.clone(), Arc::clone(&kept), secured.clone());
            thread::spawn(move || {
                let served = Served {
                    wire: Wire::Clear(stream),
                    recipients,
                    secured,
                    told,
                };
                served.converse(&taken);
            });
        }
    });
    (address, mails, told)
}

enum Wire {
    Clear(TcpStream),
    Secured(Box<SoftStream>),
}

impl Wire {
    fn read_line(&mut self) -> Option<String> {
        let (mut line, mut byte) = (Vec::new(), [0]);
        loop {
            let read = match self {
                Self::Clear(stream) => stream.read(&mut byte),
                Self::Secured(stream) => stream.read(&mut byte),
            };
            if !read.is_ok_and(|read| read == 1) {
                // What came before the end of the link was told all the same.
                return (!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned());
            }
            line.push(byte[0]);
            if byte == *b"\n" {
                return Some(String::from_utf8_lossy(&line).into_owned());
            }
        }
    }

    fn write(&mut self, answer: &str) {
        let _ = match self {
            Self::Clear(stream) => stream.write_all(answer.as_bytes()),
            Self::Secured(stream) => stream.write_all(answer.as_bytes()),
        };
    }
}

struct Served {
    wire: Wire,
    recipients: Recipients,
    secured: Option<Secured>,
    told: Arc<Mutex<Told>>,
}

impl Served {
    fn converse(mut self, taken: &mpsc::Sender<TakenMail>) {
        if self.shakes_hands(Start::AtOnce) && !self.shake_hands() {
            return;
        }
        self.wire.write("220 relay.test\r\n");
        let (mut commands, mut content) = (Vec::new(), None::<String>);
        while let Some(written) = self.read_line() {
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
                    match (written.get(..4).unwrap_or_default(), self.recipients) {
                        ("EHLO", _) => self.offer(),
                        ("STAR", _) if self.shakes_hands(Start::WhenAsked) => {
                            self.wire.write("220 go on\r\n");
                            if !self.shake_hands() {
                                return;
                            }
                            commands.clear();
                            continue;
                        }
                        ("AUTH", _) => {
                            let verdict = self.judge_credentials(written.trim_end());
                            verdict.to_owned()
                        }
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
            self.wire.write(&answer);
        }
    }

    fn read_line(&mut self) -> Option<String> {
        let line = self.wire.read_line()?;
        let mut told = self.told.lock().expect("what it was told");
        match self.wire {
            Wire::Clear(_) => told.in_clear.push(line.clone()),
            Wire::Secured(_) => told.under_tls.push(line.clone()),
        }
        Some(line)
    }

    /// Whether it shakes hands then, and did not yet.
    fn shakes_hands(&self, when: Start) -> bool {
        let starts = self.secured.as_ref().is_some_and(|tls| tls.start == when);
        starts && matches!(self.wire, Wire::Clear(_))
    }

    fn shake_hands(&mut self) -> bool {
        let (Wire::Clear(stream), Some(secured)) = (&self.wire, &self.secured) else {
            return false;
        };
        let stream = stream.try_clone().expect("a second handle");
        let Ok(stream) = secured.server.accept(stream) else {
            return false;
        };
        let version = stream.version();
        self.told
            .lock()
            .expect("what it was told")
            .versions
            .push(version);
        self.wire = Wire::Secured(Box::new(stream));
        true
    }

    fn offer(&self) -> String {
        let offered = match &self.secured {
            Some(secured) if self.shakes_hands(Start::WhenAsked) => {
                // Offered in clear, it must not be believed.
                format!("250-STARTTLS\r\n250-AUTH {}\r\n", secured.mechanisms)
            }
            Some(secured) if !secured.mechanisms.is_empty() => {
                format!("250-AUTH {}\r\n", secured.mechanisms)
            }
            _ => String::new(),
        };
        format!("250-relay.test\r\n{offered}250 8BITMIME\r\n")
    }

    /// Has the user and the password told, by the mechanism it is asked for.
    fn judge_credentials(&mut self, command: &str) -> &'static str {
        let mut ask = |challenge: &str| {
            self.wire.write(challenge);
            let response = self.read_line().unwrap_or_default();
            STANDARD.decode(response.trim_end()).unwrap_or_default()
        };
        let taken = match command {
            "AUTH PLAIN" => ask("334 \r\n") == format!("\0{SMTP_USER}\0{SMTP_PASSWORD}").as_bytes(),
            "AUTH LOGIN" => {
                let user = ask("334 VXNlcm5hbWU6\r\n");
                let password = ask("334 UGFzc3dvcmQ6\r\n");
                user == SMTP_USER.as_bytes() && password == SMTP_PASSWORD.as_bytes()
            }
            _ => return "504 5.5.4 unknown\r\n",
        };
        if taken {
            "235 2.7.0 welcome\r\n"
        } else {
            "535 5.7.8 not who you say\r\n"
        }
    }
}

fn read_mail(commands: Vec<String>, content: &str) -> TakenMail {
    let (head, body) = content.split_once("\r\n\r\n").expect("a head and a body");
    let decode = |lines: &[String]| {
        let bytes = STANDARD.decode(lines.concat()).expect("a body in base64");
        String::from_utf8(bytes).expect("a UTF-8 part")
    };
    let mut html = None;
    let mut base64 = Vec::new();
    let text = if let Some(boundary) = head.lines().find_map(|line| {
        line.strip_prefix("Content-Type: multipart/alternative; boundary=\"")
            .and_then(|written| written.strip_suffix('"'))
    }) {
        let separator = format!("--{boundary}\r\n");
        let closing = format!("--{boundary}--\r\n");
        assert!(body.starts_with(&separator), "{body:?}");
        let parts: Vec<_> = body
            .strip_suffix(&closing)
            .expect("a closing boundary")
            .strip_prefix(&separator)
            .expect("an opening boundary")
            .split(&separator)
            .collect();
        let [plain, rich] = parts.as_slice() else {
            panic!("exactly two parts")
        };
        let mut decode_part = |part: &str, media_type: &str| {
            let (headers, lines) = part.split_once("\r\n\r\n").expect("part headers");
            assert_eq!(
                headers,
                format!(
                    "Content-Type: {media_type}; charset=utf-8\r\nContent-Transfer-Encoding: base64"
                )
            );
            let lines: Vec<_> = lines.lines().map(str::to_owned).collect();
            assert!(
                lines
                    .iter()
                    .all(|line| !line.is_empty() && line.len() <= 76)
            );
            let text = decode(&lines);
            base64.extend(lines);
            text
        };
        let text = decode_part(plain, "text/plain");
        html = Some(decode_part(rich, "text/html"));
        text
    } else {
        base64.extend(body.lines().map(str::to_owned));
        decode(&base64)
    };
    TakenMail {
        commands,
        head: head.to_owned(),
        body: base64,
        text,
        html,
    }
}

/// A file of a test that its owner alone reads, removed with it.
pub struct PrivateFile(PathBuf);

impl PrivateFile {
    pub fn write(content: &[u8]) -> Self {
        static WRITTEN: AtomicU32 = AtomicU32::new(0);
        let number = WRITTEN.fetch_add(1, Ordering::Relaxed);
        let name = format!("saffui-journey-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::write(&path, content).expect("a file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("a mode");
        Self(path)
    }

    /// What refers to it in a setting.
    pub fn refer(&self) -> String {
        format!("file://{}", self.0.display())
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for PrivateFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

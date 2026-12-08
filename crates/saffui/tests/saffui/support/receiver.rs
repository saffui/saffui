//! A receiver of webhooks, or a client that publishes documents, on this
//! machine, over TLS, which keeps what it is asked.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crypto::adapters::soft_server::{Certified, SoftAuthority, SoftServer, SoftStream, Speech};

/// A request, as it was written.
#[derive(Clone, Debug)]
pub struct TakenRequest {
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub version: &'static str,
    /// Who was asked for before the handshake ended, in clear.
    pub server_name: Option<String>,
}

impl TakenRequest {
    pub fn read_header(&self, name: &str) -> &str {
        let mut headers = self.headers.iter();
        let found = headers.find(|(written, _)| written == name);
        found.map_or("", |(_, value)| value)
    }
}

/// Starts a receiver, which serves until the test ends and answers each
/// request as it is told, once the request is kept.
pub fn start_receiver(
    server: SoftServer,
    answer: impl Fn(&TakenRequest, &mut SoftStream) + Send + Sync + 'static,
) -> (SocketAddr, mpsc::Receiver<TakenRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let (taken, requests) = mpsc::channel();
    let answer = Arc::new(answer);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (server, taken) = (server.clone(), taken.clone());
            let answer = Arc::clone(&answer);
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let Ok(mut stream) = server.accept(stream) else {
                    return;
                };
                let Some(request) = read_request(&mut stream) else {
                    return;
                };
                let _ = taken.send(request.clone());
                answer(&request, &mut stream);
            });
        }
    });
    (address, requests)
}

/// A server of the loopback over TLS 1.3, and the authority a node trusts it by.
pub fn certify_loopback() -> (SoftServer, SoftAuthority) {
    let authority = SoftAuthority::make("the authority of the deployment");
    let own = ["127.0.0.1".parse().expect("an address")];
    let server = authority.certify(&Certified::by_addresses(&own), Speech::Tls13);
    (server, authority)
}

/// Answers 200 with `body`, of `media_type`.
pub fn answer_document(stream: &mut SoftStream, media_type: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {media_type}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}

/// Answers with a status alone.
pub fn answer_status(stream: &mut SoftStream, status: u16) {
    let answer = format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\n\r\n");
    let _ = stream.write_all(answer.as_bytes());
}

fn read_request(stream: &mut SoftStream) -> Option<TakenRequest> {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let mut lines = head.trim_end().split("\r\n");
    let line = lines.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    // A request that says no length, as a GET, has no body.
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .map_or(Some(0), |(_, length)| length.parse().ok())?;
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some(TakenRequest {
        line,
        headers,
        body: String::from_utf8(body).ok()?,
        version: stream.version(),
        server_name: stream.read_server_name(),
    })
}

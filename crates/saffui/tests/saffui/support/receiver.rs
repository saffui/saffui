//! A receiver of webhooks on this machine, over TLS, which keeps what it is
//! posted.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crypto::adapters::soft_server::{SoftServer, SoftStream};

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
    let length = headers.iter().find(|(name, _)| name == "content-length")?;
    let mut body = vec![0; length.1.parse().ok()?];
    stream.read_exact(&mut body).ok()?;
    Some(TakenRequest {
        line,
        headers,
        body: String::from_utf8(body).ok()?,
        version: stream.version(),
        server_name: stream.read_server_name(),
    })
}

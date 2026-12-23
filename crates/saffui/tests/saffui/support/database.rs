//! A database of its own for one journey.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use crypto::adapters::soft_server::{Certified, SoftAuthority, Speech};
use pgcore::migrate::Migration;
use pgcore::testkit::TestDatabase;

/// Creates a database with `migrations` applied, from a test that has no runtime.
pub fn create_database(migrations: &[Migration]) -> TestDatabase {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime to create the test database")
        .block_on(TestDatabase::create(migrations))
}

/// Answers one link as a database that speaks TLS does, under a certificate
/// for `localhost` that `authority` issued, and tells whether its handshake ended.
pub fn answer_as_a_database(authority: &SoftAuthority) -> (u16, Receiver<bool>) {
    let server = authority.certify(&Certified::by_names(&["localhost"]), Speech::Tls13);
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("an address").port();
    let (tell, told) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a link");
        // The request for TLS takes eight bytes, and `S` accepts it.
        let mut request = [0; 8];
        stream.read_exact(&mut request).expect("a request for TLS");
        stream.write_all(b"S").expect("an answer");
        let _ = tell.send(server.accept(stream).is_ok());
    });
    (port, told)
}

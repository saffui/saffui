//! Links to servers outside the deployment, encrypted by the library. A
//! server is always verified: no setting, no build and no caller turns it
//! off. Nothing of a link is kept for the next, so none is ever resumed.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use openssl::error::{Error, ErrorStack};
use openssl::ssl::{
    ErrorCode, HandshakeError, MidHandshakeSslStream, Ssl, SslAlert, SslContext, SslContextBuilder,
    SslMethod, SslOptions, SslRef, SslStream, SslVerifyMode, SslVersion,
};
use openssl::x509::verify::X509CheckFlags;
use openssl::x509::{X509, X509Ref, X509VerifyResult};
use saffui_core::ports::crypto::CryptoFailure;
use saffui_core::ports::transport::{
    Connection, HandshakeFailure, SecureStream, SecureTransport, ServerName,
};

use crate::x509::read_certificate_facts;

/// What a link may be made of: forward secrecy and authenticated encryption
/// alone. A `fips-strict` build keeps to AES-GCM and to the curves of NIST, and
/// takes X25519 beside ML-KEM alone. The link to the database then takes the
/// same suites and groups, copied in `restrict_link` (`pgcore/src/connect.rs`).
const ADMITTED: Admitted = if cfg!(feature = "fips-strict") {
    Admitted {
        tls12_suites: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
                       ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
        tls13_suites: "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
        hybrid_groups: "*X25519MLKEM768:SecP256r1MLKEM768:*P-256:P-384:P-521",
        groups: "P-256:P-384:P-521",
        signatures: "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
                     rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
                     rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
    }
} else {
    Admitted {
        tls12_suites: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
                       ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
                       ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        tls13_suites: "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:\
                       TLS_CHACHA20_POLY1305_SHA256",
        hybrid_groups: "*X25519MLKEM768:*X25519:P-256:P-384:P-521",
        groups: "X25519:P-256:P-384:P-521",
        signatures: "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
                     ed25519:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
                     rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
    }
};

struct Admitted {
    tls12_suites: &'static str,
    tls13_suites: &'static str,
    /// The groups the keys of a link are agreed in, a hybrid one first. A key
    /// goes at once in each starred: whoever knows one answers in one round.
    hybrid_groups: &'static str,
    /// The same without a hybrid one.
    groups: &'static str,
    /// The algorithms the other end signs the handshake with.
    signatures: &'static str,
}

/// 112 bits: no RSA key under 2048 bits, no curve under 224, no SHA-1.
const SECURITY_LEVEL: u32 = 2;

/// What a policy of the system may let in for servers of another age: one
/// that does not bind the handshakes of a link together (RFC 5746).
const LEGACY: SslOptions = SslOptions::ALLOW_UNSAFE_LEGACY_RENEGOTIATION.union(
    SslOptions::from_bits_retain(openssl_sys::SSL_OP_LEGACY_SERVER_CONNECT),
);

/// Nothing a server sends before it proved who it is gets decompressed. The
/// Rust binding does not name it, and before OpenSSL 3.2 it changes nothing.
const NO_RX_CERTIFICATE_COMPRESSION: SslOptions = SslOptions::from_bits_retain(1 << 33);

/// How long the end of a link may take to be written. It is not answered.
const CLOSE_PATIENCE: Duration = Duration::from_millis(250);

/// The reasons the library gives for what is told apart, which its Rust
/// binding does not name (`openssl/sslerr.h`).
const UNSUPPORTED_PROTOCOL: i32 = 258;
const WRONG_SSL_VERSION: i32 = 266;
const WRONG_VERSION_NUMBER: i32 = 267;

/// TLS 1.2 at least, on the authorities of the system and those a deployment
/// adds to them.
pub struct OpensslTransport {
    context: SslContext,
    offers_hybrid: bool,
}

impl OpensslTransport {
    /// Trusts `authorities`, each a certificate in DER, beside those of the
    /// system, and offers a hybrid key exchange first when it is asked for and
    /// the library knows one.
    ///
    /// # Errors
    ///
    /// Fails when the library refuses a setting, or what is given as an
    /// authority is no certificate.
    pub fn trusting(authorities: &[Vec<u8>], hybrid: bool) -> Result<Self, CryptoFailure> {
        let hybrid_groups = hybrid.then_some(ADMITTED.hybrid_groups);
        let (context, offers_hybrid) =
            prepare_context(authorities, hybrid_groups).map_err(|_| CryptoFailure)?;
        Ok(Self {
            context: context.build(),
            offers_hybrid,
        })
    }

    /// Whether its links offer a hybrid key exchange first.
    #[must_use]
    pub fn offers_hybrid(&self) -> bool {
        self.offers_hybrid
    }
}

/// Prepares every link, and tells whether `hybrid_groups` are what it offers.
fn prepare_context(
    authorities: &[Vec<u8>],
    hybrid_groups: Option<&str>,
) -> Result<(SslContextBuilder, bool), ErrorStack> {
    let mut context = SslContext::builder(SslMethod::tls_client())?;
    // The level and the version of the policy of the system stay where they
    // are stricter. What a link is made of is said here alone.
    let policy = SslContext::builder(SslMethod::tls_client())?.build();
    let level = policy.security_level().max(SECURITY_LEVEL);
    context.set_security_level(level);
    if context.min_proto_version() != Some(SslVersion::TLS1_3) {
        context.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    }
    context.set_cipher_list(ADMITTED.tls12_suites)?;
    context.set_ciphersuites(ADMITTED.tls13_suites)?;
    let hybrid_groups = hybrid_groups.filter(|_| admits_hybrid(&mut context, level));
    let offers_hybrid = set_groups(&mut context, hybrid_groups)?;
    context.set_sigalgs_list(ADMITTED.signatures)?;
    context.clear_options(LEGACY);
    context.set_options(
        SslOptions::NO_COMPRESSION
            | SslOptions::NO_RENEGOTIATION
            | SslOptions::NO_TICKET
            | NO_RX_CERTIFICATE_COMPRESSION,
    );
    context.set_verify(SslVerifyMode::PEER);
    context.set_default_verify_paths()?;
    for authority in authorities {
        context
            .cert_store_mut()
            .add_cert(X509::from_der(authority)?)?;
    }
    Ok((context, offers_hybrid))
}

/// Sets what the keys of a link are agreed in: `hybrid_groups`, or the curves
/// alone where the library refuses that list, as one that knows none does.
fn set_groups(
    context: &mut SslContextBuilder,
    hybrid_groups: Option<&str>,
) -> Result<bool, ErrorStack> {
    if hybrid_groups.is_some_and(|groups| context.set_groups_list(groups).is_ok()) {
        return Ok(true);
    }
    context.set_groups_list(ADMITTED.groups)?;
    Ok(false)
}

/// Whether the policy of the system admits the hybrid groups offered: each is
/// of TLS 1.3, which a last version or an option may close, and under level 5.
fn admits_hybrid(context: &mut SslContextBuilder, level: u32) -> bool {
    let last = context.max_proto_version();
    level < 5
        && !context.options().contains(SslOptions::NO_TLSV1_3)
        && last.is_none_or(|last| last == SslVersion::TLS1_3)
}

/// One session, which accepts `server` and no other.
fn prepare_session(context: &SslContext, server: &ServerName) -> Result<Ssl, ErrorStack> {
    let mut session = Ssl::new(context)?;
    // The common name is never read (RFC 9525, section 2), and a wildcard is
    // a whole label or nothing.
    session
        .param_mut()
        .set_hostflags(X509CheckFlags::NEVER_CHECK_SUBJECT | X509CheckFlags::NO_PARTIAL_WILDCARDS);
    match server {
        ServerName::Name(name) => {
            session.set_hostname(name.as_str())?;
            session.param_mut().set_host(name.as_str())?;
        }
        // An address is not indicated (RFC 6066, section 3), and is proved
        // by an address alone.
        ServerName::Address(address) => session.param_mut().set_ip(*address)?,
    }
    Ok(session)
}

/// The connection below, whether the other end answered on it, and how it
/// failed: the library does not always say.
struct Below {
    connection: Box<dyn Connection>,
    answered: bool,
    failed: Option<io::ErrorKind>,
}

impl Below {
    fn keep_failure<T>(&mut self, moved: io::Result<T>) -> io::Result<T> {
        if let Err(error) = &moved {
            self.failed = Some(error.kind());
        }
        moved
    }
}

impl Read for Below {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.connection.read(buffer);
        self.answered |= matches!(read, Ok(1..));
        if matches!(read, Ok(0)) {
            self.failed = Some(io::ErrorKind::UnexpectedEof);
        }
        self.keep_failure(read)
    }
}

impl Write for Below {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.connection.write(bytes);
        self.keep_failure(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let flushed = self.connection.flush();
        self.keep_failure(flushed)
    }
}

impl SecureTransport for OpensslTransport {
    fn shake_hands(
        &self,
        connection: Box<dyn Connection>,
        server: &ServerName,
    ) -> Result<Box<dyn SecureStream>, HandshakeFailure> {
        let session =
            prepare_session(&self.context, server).map_err(|_| HandshakeFailure::Refused)?;
        let below = Below {
            connection,
            answered: false,
            failed: None,
        };
        match session.connect(below) {
            Ok(stream) if !admits_chain(stream.ssl()) => Err(HandshakeFailure::Unfit),
            Ok(stream) => Ok(Box::new(OpensslStream {
                stream,
                usable: true,
            })),
            Err(HandshakeError::Failure(failed) | HandshakeError::WouldBlock(failed)) => {
                Err(judge_failure(&failed, self.offers_hybrid))
            }
            Err(HandshakeError::SetupFailure(_)) => Err(HandshakeFailure::Refused),
        }
    }
}

/// Whether this build admits every key of the chain that was verified. A
/// `fips-strict` one keeps to RSA and to the curves of NIST, up to the root.
fn admits_chain(session: &SslRef) -> bool {
    let admits = |certificate: &X509Ref| {
        let facts = certificate.to_der().ok();
        let facts = facts.and_then(|der| read_certificate_facts(&der));
        facts.is_some_and(|facts| facts.key.weakness().is_none())
    };
    let chain = session.verified_chain();
    !cfg!(feature = "fips-strict") || chain.is_some_and(|chain| chain.iter().all(admits))
}

/// Why a handshake failed, by what the library concluded of it, then by how
/// the connection did.
fn judge_failure(failed: &MidHandshakeSslStream<Below>, offers_hybrid: bool) -> HandshakeFailure {
    let verified = failed.ssl().verify_result();
    if verified != X509VerifyResult::OK {
        return judge_certificate(verified.as_raw());
    }
    let reasons = failed.error().ssl_error().map(ErrorStack::errors);
    let reason = reasons.and_then(<[_]>::first).map(Error::reason_code);
    let alert = reason.and_then(SslAlert::from_reason_code);
    let blame_link = if offers_hybrid && !failed.get_ref().answered {
        HandshakeFailure::HybridLink
    } else {
        HandshakeFailure::Link
    };
    match reason {
        Some(UNSUPPORTED_PROTOCOL | WRONG_SSL_VERSION | WRONG_VERSION_NUMBER) => {
            HandshakeFailure::Version
        }
        _ if alert == Some(SslAlert::PROTOCOL_VERSION) => HandshakeFailure::Version,
        _ => failed
            .get_ref()
            .failed
            .map_or(HandshakeFailure::Refused, blame_link),
    }
}

/// What the code a chain was refused with says of it.
fn judge_certificate(code: i32) -> HandshakeFailure {
    match code {
        openssl_sys::X509_V_ERR_HOSTNAME_MISMATCH | openssl_sys::X509_V_ERR_IP_ADDRESS_MISMATCH => {
            HandshakeFailure::AnotherName
        }
        openssl_sys::X509_V_ERR_CERT_NOT_YET_VALID | openssl_sys::X509_V_ERR_CERT_HAS_EXPIRED => {
            HandshakeFailure::OutOfValidity
        }
        openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
        | openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | openssl_sys::X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
        | openssl_sys::X509_V_ERR_CERT_SIGNATURE_FAILURE
        | openssl_sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
        | openssl_sys::X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN => HandshakeFailure::Untrusted,
        _ => HandshakeFailure::Unfit,
    }
}

struct OpensslStream {
    stream: SslStream<Below>,
    /// Until an operation fails: the session is neither used nor ended after.
    usable: bool,
}

impl OpensslStream {
    /// What an operation that moved no byte means: the end the other end
    /// said, or a link that failed.
    fn settle(&mut self, moved: Result<usize, openssl::ssl::Error>) -> io::Result<usize> {
        match moved {
            Ok(moved) => Ok(moved),
            Err(error) if error.code() == ErrorCode::ZERO_RETURN => Ok(0),
            Err(_) => {
                self.usable = false;
                let failed = self.stream.get_ref().failed;
                Err(failed.unwrap_or(io::ErrorKind::Other).into())
            }
        }
    }
}

impl Read for OpensslStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // An error this thread was left with would hide the end of the link.
        drop(ErrorStack::get());
        let read = self.stream.ssl_read(buffer);
        self.settle(read)
    }
}

impl Write for OpensslStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.stream.ssl_write(bytes);
        self.settle(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.get_mut().flush()
    }
}

impl Connection for OpensslStream {
    fn bound_waits(&mut self, deadline: Instant) {
        self.stream.get_mut().connection.bound_waits(deadline);
    }
}

impl SecureStream for OpensslStream {}

impl Drop for OpensslStream {
    /// Tells the other end that what it read is all there was (RFC 8446,
    /// section 6.1).
    fn drop(&mut self) {
        if self.usable {
            self.bound_waits(Instant::now() + CLOSE_PATIENCE);
            let _ = self.stream.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use openssl::error::Error;
    use openssl::ssl::{Ssl, SslContext, SslMethod, SslOptions, SslVersion};
    use openssl::x509::X509;
    use saffui_core::ports::transport::{
        Connection, HandshakeFailure, HostName, SecureStream, SecureTransport, ServerName,
    };

    use super::{
        CLOSE_PATIENCE, LEGACY, NO_RX_CERTIFICATE_COMPRESSION, OpensslTransport, admits_chain,
        judge_certificate, prepare_context, set_groups,
    };
    use crate::adapters::soft_server::{
        Certified, Forger, Intermediate, KeyKind, Purpose, Sent, SoftAuthority, SoftServer, Speech,
    };

    const NAME: &str = "mail.example.test";
    const PATIENCE: Duration = Duration::from_secs(10);

    /// A connection that looks at its deadline before each wait.
    struct Bounded {
        stream: TcpStream,
        deadline: Instant,
    }

    impl Bounded {
        fn open(address: SocketAddr, patience: Duration) -> Box<dyn Connection> {
            Box::new(Self {
                stream: TcpStream::connect(address).expect("a connection"),
                deadline: Instant::now() + patience,
            })
        }

        fn wait(&self) -> io::Result<Option<Duration>> {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            Ok(Some(left.min(Duration::from_millis(20))))
        }
    }

    fn is_wait_over(outcome: &io::Result<usize>) -> bool {
        outcome
            .as_ref()
            .is_err_and(|error| matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
    }

    impl Read for Bounded {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            loop {
                self.stream.set_read_timeout(self.wait()?)?;
                let read = self.stream.read(buffer);
                if !is_wait_over(&read) {
                    return read;
                }
            }
        }
    }

    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            loop {
                self.stream.set_write_timeout(self.wait()?)?;
                let written = self.stream.write(bytes);
                if !is_wait_over(&written) {
                    return written;
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    impl Connection for Bounded {
        fn bound_waits(&mut self, deadline: Instant) {
            self.deadline = deadline;
        }
    }

    /// What a server that shook hands heard.
    struct Heard {
        version: &'static str,
        server_name: Option<String>,
        resumed: bool,
        bytes: Vec<u8>,
        told_the_end: bool,
    }

    /// A server that shakes hands once, greets, and keeps what it is told.
    fn start(server: SoftServer) -> (SocketAddr, JoinHandle<Option<Heard>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let heard = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let mut stream = server.accept(stream).ok()?;
            let _ = stream.write_all(b"hello");
            let mut bytes = Vec::new();
            let _ = stream.read_to_end(&mut bytes);
            Some(Heard {
                version: stream.version(),
                server_name: stream.read_server_name(),
                resumed: stream.was_resumed(),
                bytes,
                told_the_end: stream.was_told_the_end(),
            })
        });
        (address, heard)
    }

    fn named(name: &str) -> ServerName {
        ServerName::Name(HostName::parse(name).expect("a name"))
    }

    fn at(address: &str) -> ServerName {
        ServerName::Address(address.parse().expect("an address"))
    }

    /// Shakes hands with a server `authority` certified, as whoever trusts
    /// `trusted`, and tells it one thing if it is the one that was asked for.
    fn meet(
        trusted: &SoftAuthority,
        server: SoftServer,
        asked: &ServerName,
    ) -> (Result<Vec<u8>, HandshakeFailure>, Option<Heard>) {
        let transport =
            OpensslTransport::trusting(&[trusted.write_der()], true).expect("a transport");
        let (address, heard) = start(server);
        let met = transport
            .shake_hands(Bounded::open(address, PATIENCE), asked)
            .map(|mut stream| {
                let mut greeting = [0; 5];
                stream.read_exact(&mut greeting).expect("a greeting");
                stream.write_all(b"a secret").expect("a link");
                greeting.to_vec()
            });
        (met, heard.join().expect("a server"))
    }

    /// How a server that is certified so, and speaks so, is met by name.
    fn meet_by_name(
        certified: &Certified<'_>,
        speech: Speech,
    ) -> (Result<Vec<u8>, HandshakeFailure>, Option<Heard>) {
        let authority = SoftAuthority::make("an authority");
        let server = authority.certify(certified, speech);
        meet(&authority, server, &named(NAME))
    }

    /// Whether a server that speaks so is met, told a secret, and told the end.
    fn is_met(certified: &Certified<'_>, speech: Speech) -> bool {
        let (met, heard) = meet_by_name(certified, speech);
        match met {
            Ok(greeting) => {
                let heard = heard.expect("a server that was met");
                assert_eq!(greeting, b"hello");
                assert_eq!(heard.bytes, b"a secret");
                assert!(heard.told_the_end, "the link was cut where it ended");
                true
            }
            Err(failure) => {
                assert_eq!(failure, HandshakeFailure::Refused);
                assert!(heard.is_none());
                false
            }
        }
    }

    const STRICT: bool = cfg!(feature = "fips-strict");

    #[test]
    fn a_verified_server_is_told_and_heard_in_tls_1_2_and_1_3_the_newest_first() {
        let certified = Certified::by_names(&[NAME]);
        for (speech, version) in [
            (Speech::Tls12, "TLSv1.2"),
            (Speech::Tls13, "TLSv1.3"),
            (Speech::Group("P-256"), "TLSv1.3"),
        ] {
            let (met, heard) = meet_by_name(&certified, speech);
            assert_eq!(met.as_deref(), Ok(&b"hello"[..]), "{version}");
            let heard = heard.expect("a server that was met");
            assert_eq!(heard.version, version);
            assert_eq!(heard.bytes, b"a secret", "{version}");
        }
    }

    #[test]
    fn a_server_whose_key_is_rsa_is_told_and_heard_in_either_version() {
        let certified = Certified {
            key: KeyKind::Rsa2048,
            ..Certified::by_names(&[NAME])
        };
        for speech in [Speech::Tls12, Speech::Tls13] {
            assert!(is_met(&certified, speech));
        }
    }

    #[test]
    fn a_server_of_tls_1_1_is_refused_by_its_version() {
        let (met, heard) = meet_by_name(&Certified::by_names(&[NAME]), Speech::Tls11);
        assert_eq!(met, Err(HandshakeFailure::Version));
        assert!(heard.is_none());
    }

    #[test]
    fn no_suite_is_taken_without_forward_secrecy_and_authenticated_encryption() {
        let certified = Certified::by_names(&[NAME]);
        assert!(!is_met(&certified, Speech::Tls12Rsa));
        assert!(!is_met(&certified, Speech::Tls12Cbc));
        for speech in [Speech::Tls12ChaCha, Speech::Tls13ChaCha] {
            assert_eq!(is_met(&certified, speech), !STRICT);
        }
    }

    /// Whether the library of this machine knows a hybrid group. One that
    /// should and does not would leave nothing to these tests.
    fn knows_hybrid() -> bool {
        let transport = OpensslTransport::trusting(&[], true).expect("a transport");
        let is_old = openssl::version::number() < 0x3050_0000;
        assert!(transport.offers_hybrid() || is_old, "no hybrid group");
        transport.offers_hybrid()
    }

    #[test]
    fn a_strict_build_agrees_on_the_curves_of_nist_and_on_x25519_beside_ml_kem_alone() {
        let certified = Certified::by_names(&[NAME]);
        let hybrids = [("X25519MLKEM768", true), ("SecP256r1MLKEM768", STRICT)];
        let known = if knows_hybrid() { 2 } else { 0 };
        for (group, admitted) in [
            ("P-256", true),
            ("P-384", true),
            ("P-521", true),
            ("X25519", !STRICT),
            ("X448", false),
            ("ffdhe2048", false),
        ]
        .into_iter()
        .chain(hybrids.into_iter().take(known))
        {
            assert_eq!(
                is_met(&certified, Speech::Group(group)),
                admitted,
                "{group}"
            );
        }
        let edwards = Certified {
            key: KeyKind::Ed25519,
            ..certified
        };
        for speech in [Speech::Tls12, Speech::Tls13] {
            assert_eq!(is_met(&edwards, speech), !STRICT);
        }
    }

    /// The groups a first message names, then those it sends a key in (RFC
    /// 8446, sections 4.2.7 and 4.2.8).
    fn read_first_message(stream: &mut TcpStream) -> [Vec<u16>; 2] {
        let mut head = [0; 5];
        stream.read_exact(&mut head).expect("a record");
        let mut hello = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        stream.read_exact(&mut hello).expect("a first message");
        let read = |at: usize| u16::from_be_bytes([hello[at], hello[at + 1]]);
        // Past what is of a fixed length, the session, the suites, the
        // compressions and the length of the extensions.
        let mut at = 38;
        at += 1 + usize::from(hello[at]);
        at += 2 + usize::from(read(at));
        at += 1 + usize::from(hello[at]) + 2;
        let [mut groups, mut keys] = [Vec::new(), Vec::new()];
        while at < hello.len() {
            let (kind, mut inside) = (read(at), at + 6);
            at += 4 + usize::from(read(at + 2));
            while inside < at && [10, 51].contains(&kind) {
                let named = if kind == 10 { &mut groups } else { &mut keys };
                named.push(read(inside));
                inside += 2;
                if kind == 51 {
                    inside += 2 + usize::from(read(inside));
                }
            }
        }
        [groups, keys]
    }

    /// What a link says first to a server that answers this and hangs up, and
    /// how it fails.
    fn hang_up_on(
        transport: &OpensslTransport,
        answer: &'static [u8],
    ) -> ([Vec<u16>; 2], HandshakeFailure) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let reading = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let read = read_first_message(&mut stream);
            stream.write_all(answer).expect("an answer");
            read
        });
        let met = transport.shake_hands(Bounded::open(address, PATIENCE), &named(NAME));
        let failure = met.map(|_| ()).expect_err("no server");
        (reading.join().expect("a first message"), failure)
    }

    const CUT: ErrorKind = ErrorKind::UnexpectedEof;
    /// The curves of a link that offers no hybrid exchange, by their numbers.
    const CURVES: &[u16] = if STRICT {
        &[0x17, 0x18, 0x19]
    } else {
        &[0x1d, 0x17, 0x18, 0x19]
    };

    #[test]
    fn the_first_message_holds_a_hybrid_key_and_that_of_a_curve_and_is_named_if_none_answers() {
        if !knows_hybrid() {
            return;
        }
        let transport = OpensslTransport::trusting(&[], true).expect("a transport");
        let hybrids: &[u16] = if STRICT { &[0x11ec, 0x11eb] } else { &[0x11ec] };
        let first = [[hybrids, CURVES].concat(), vec![0x11ec, CURVES[0]]];
        for (answer, failure) in [
            (&b""[..], HandshakeFailure::HybridLink(CUT)),
            (&[22], HandshakeFailure::Link(CUT)),
        ] {
            let met = hang_up_on(&transport, answer);
            assert_eq!(met, (first.clone(), failure), "{answer:?}");
        }
    }

    /// Refused as by a library before OpenSSL 3.5, which knows none of it.
    #[test]
    fn a_hybrid_list_that_is_not_asked_for_or_is_refused_leaves_the_curves_alone() {
        for asked in [Some("*NOSUCHGROUP"), None] {
            let mut bare = SslContext::builder(SslMethod::tls_client()).expect("a context");
            assert_eq!(set_groups(&mut bare, asked).ok(), Some(false));
            assert!(Error::get().is_none(), "{asked:?}: an error is left");
            let (context, offers_hybrid) = prepare_context(&[], asked).expect("a node that starts");
            assert!(!offers_hybrid, "{asked:?}");
            let transport = OpensslTransport {
                context: context.build(),
                offers_hybrid,
            };
            let first = [CURVES.to_vec(), vec![CURVES[0]]];
            let failure = HandshakeFailure::Link(CUT);
            assert_eq!(hang_up_on(&transport, b""), (first, failure), "{asked:?}");
        }
        let unasked = OpensslTransport::trusting(&[], false).expect("a transport");
        assert!(!unasked.offers_hybrid());
    }

    /// The name is asked for, and a wildcard stands for one whole label.
    #[test]
    fn a_server_is_met_by_a_name_of_its_certificate_whatever_its_common_name() {
        for names in [
            &["other.example.test", NAME][..],
            &["MAIL.example.test"],
            &["*.example.test"],
        ] {
            let (met, heard) = meet_by_name(&Certified::by_names(names), Speech::Tls13);
            assert!(met.is_ok(), "{names:?}: {met:?}");
            let asked = heard.expect("a server that was met").server_name;
            assert_eq!(asked.as_deref(), Some(NAME));
        }
    }

    #[test]
    fn a_server_whose_certificate_names_another_is_refused_and_told_nothing() {
        let common_name_alone = Certified {
            common_name: NAME,
            ..Certified::by_names(&[])
        };
        let common_name_beside_an_address = Certified {
            common_name: NAME,
            addresses: &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            ..Certified::by_names(&[])
        };
        for certified in [
            common_name_alone,
            common_name_beside_an_address,
            Certified::by_names(&["other.example.test"]),
            Certified::by_names(&["example.test"]),
            Certified::by_names(&["m*.example.test"]),
            Certified::by_names(&["*l.example.test"]),
            Certified::by_names(&["*.test"]),
            Certified::by_names(&["*"]),
        ] {
            let (met, heard) = meet_by_name(&certified, Speech::Tls13);
            assert_eq!(
                met,
                Err(HandshakeFailure::AnotherName),
                "{:?}",
                certified.names
            );
            assert!(heard.is_none_or(|heard| heard.bytes.is_empty()));
        }
    }

    /// Written in digits, a server proves its address by an address, and is
    /// asked for by no name.
    #[test]
    fn a_server_named_by_its_address_is_met_by_that_address_alone() {
        let authority = SoftAuthority::make("an authority");
        for address in ["127.0.0.1", "::1"] {
            let asked = at(address);
            let own: IpAddr = address.parse().expect("an address");
            let other: IpAddr = "127.0.0.2".parse().expect("an address");

            let server = authority.certify(&Certified::by_addresses(&[other, own]), Speech::Tls13);
            let (met, heard) = meet(&authority, server, &asked);
            assert!(met.is_ok(), "{address}: {met:?}");
            let heard = heard.expect("a server that was met");
            assert_eq!(heard.server_name, None, "{address}");

            let written = [address];
            let written = Certified {
                common_name: address,
                ..Certified::by_names(&written)
            };
            for certified in [
                Certified::by_addresses(&[other]),
                Certified::by_names(&[NAME]),
                written,
            ] {
                let server = authority.certify(&certified, Speech::Tls13);
                let (met, _) = meet(&authority, server, &asked);
                assert_eq!(met, Err(HandshakeFailure::AnotherName), "{address}");
            }
        }
    }

    #[test]
    fn a_server_no_trusted_authority_vouches_for_now_is_refused_and_told_nothing() {
        let (trusted, stranger) = (
            SoftAuthority::make("an authority"),
            SoftAuthority::make("another authority"),
        );
        let sound = Certified::by_names(&[NAME]);
        let expired = Certified {
            lives: (-7_200, -60),
            ..sound
        };
        let early = Certified {
            lives: (3_600, 7_200),
            ..sound
        };
        let short = Certified {
            key: KeyKind::Rsa1024,
            ..sound
        };
        let of_a_client = Certified {
            purpose: Purpose::Client,
            ..sound
        };
        for (authority, certified, failure) in [
            (&stranger, sound, HandshakeFailure::Untrusted),
            (&trusted, expired, HandshakeFailure::OutOfValidity),
            (&trusted, early, HandshakeFailure::OutOfValidity),
            (&trusted, short, HandshakeFailure::Unfit),
            (&trusted, of_a_client, HandshakeFailure::Unfit),
        ] {
            for speech in [Speech::Tls12, Speech::Tls13] {
                let server = authority.certify(&certified, speech);
                let (met, heard) = meet(&trusted, server, &named(NAME));
                assert_eq!(met, Err(failure));
                assert!(heard.is_none_or(|heard| heard.bytes.is_empty()));
            }
        }
    }

    /// As hosted relays are: its chain is sent, and its root alone is known.
    #[test]
    fn a_server_under_other_authorities_is_met_by_whoever_trusts_their_root() {
        let root = SoftAuthority::make("a root");
        let middle = root.certify_authority("a middle", Intermediate::Sound);
        let lowest = middle.certify_authority("the lowest", Intermediate::Sound);
        for (issuer, sent) in [
            (&root, Sent::Nothing),
            (&root, Sent::ChainAndRoot),
            (&middle, Sent::Chain),
            (&middle, Sent::ChainAndRoot),
            (&lowest, Sent::Chain),
        ] {
            let certified = Certified {
                sent,
                ..Certified::by_names(&[NAME])
            };
            for speech in [Speech::Tls12, Speech::Tls13] {
                let (met, heard) = meet(&root, issuer.certify(&certified, speech), &named(NAME));
                assert_eq!(met.as_deref(), Ok(&b"hello"[..]));
                assert_eq!(heard.expect("a server that was met").bytes, b"a secret");
            }
        }
    }

    #[test]
    fn a_server_whose_chain_does_not_lead_to_a_trusted_authority_is_refused_and_told_nothing() {
        let root = SoftAuthority::make("a root");
        let under = |intermediate| root.certify_authority("a middle", intermediate);
        let sound = under(Intermediate::Sound);
        let expired = under(Intermediate::Expired);
        let no_authority = under(Intermediate::NoAuthority);
        let stranger = SoftAuthority::make("another root");
        let past = SoftAuthority::make_expired("a root of the past");
        for (issuer, trusted, sent, failure) in [
            (&sound, &root, Sent::Nothing, HandshakeFailure::Untrusted),
            (&root, &sound, Sent::Chain, HandshakeFailure::Untrusted),
            // One that is no root vouches for nobody, named or not.
            (&sound, &sound, Sent::Nothing, HandshakeFailure::Untrusted),
            (&sound, &sound, Sent::Chain, HandshakeFailure::Untrusted),
            (
                &stranger,
                &root,
                Sent::ChainAndRoot,
                HandshakeFailure::Untrusted,
            ),
            (&no_authority, &root, Sent::Chain, HandshakeFailure::Unfit),
            (
                &expired,
                &root,
                Sent::Chain,
                HandshakeFailure::OutOfValidity,
            ),
            (&past, &past, Sent::Nothing, HandshakeFailure::OutOfValidity),
        ] {
            let certified = Certified {
                sent,
                ..Certified::by_names(&[NAME])
            };
            for speech in [Speech::Tls12, Speech::Tls13] {
                let server = issuer.certify(&certified, speech);
                let (met, heard) = meet(trusted, server, &named(NAME));
                assert_eq!(met, Err(failure));
                assert!(heard.is_none_or(|heard| heard.bytes.is_empty()));
            }
        }
        let itself = SoftServer::vouch_for_itself(&Certified::by_names(&[NAME]), Speech::Tls13);
        let (met, heard) = meet(&root, itself, &named(NAME));
        assert_eq!(met, Err(HandshakeFailure::Untrusted));
        assert!(heard.is_none_or(|heard| heard.bytes.is_empty()));
    }

    /// What no exchange reaches as well: the library gives some of these to
    /// other settings than those of this context.
    #[test]
    fn each_code_a_chain_is_refused_with_is_told_by_its_reason() {
        for (codes, failure) in [
            (
                &[
                    openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT,
                    openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
                    openssl_sys::X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,
                    openssl_sys::X509_V_ERR_CERT_SIGNATURE_FAILURE,
                    openssl_sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
                    openssl_sys::X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN,
                ][..],
                HandshakeFailure::Untrusted,
            ),
            (
                &[
                    openssl_sys::X509_V_ERR_CERT_NOT_YET_VALID,
                    openssl_sys::X509_V_ERR_CERT_HAS_EXPIRED,
                ],
                HandshakeFailure::OutOfValidity,
            ),
            (
                &[
                    openssl_sys::X509_V_ERR_HOSTNAME_MISMATCH,
                    openssl_sys::X509_V_ERR_IP_ADDRESS_MISMATCH,
                ],
                HandshakeFailure::AnotherName,
            ),
            (
                &[
                    openssl_sys::X509_V_ERR_INVALID_CA,
                    openssl_sys::X509_V_ERR_PATH_LENGTH_EXCEEDED,
                    openssl_sys::X509_V_ERR_CERT_CHAIN_TOO_LONG,
                    openssl_sys::X509_V_ERR_INVALID_PURPOSE,
                    openssl_sys::X509_V_ERR_EE_KEY_TOO_SMALL,
                ],
                HandshakeFailure::Unfit,
            ),
        ] {
            for code in codes {
                assert_eq!(judge_certificate(*code), failure, "{code}");
            }
        }
    }

    /// A build that signs with no such key believes none either, wherever in
    /// the chain it is.
    #[test]
    fn a_strict_build_admits_no_key_it_would_not_make_anywhere_in_a_chain() {
        for (key, admitted) in [
            (KeyKind::P256, true),
            (KeyKind::Rsa2048, true),
            (KeyKind::Ed25519, !STRICT),
            (KeyKind::Brainpool, !STRICT),
        ] {
            let root = SoftAuthority::make_with_key("a root", key);
            let middle = root.certify_authority("a middle", Intermediate::Sound);
            for authority in [&root, &middle] {
                for speech in [Speech::Tls12, Speech::Tls13] {
                    let server = authority.certify(&Certified::by_names(&[NAME]), speech);
                    let (met, heard) = meet(&root, server, &named(NAME));
                    if admitted {
                        assert_eq!(met.as_deref(), Ok(&b"hello"[..]));
                    } else {
                        assert_eq!(met, Err(HandshakeFailure::Unfit));
                        assert!(heard.is_none_or(|heard| heard.bytes.is_empty()));
                    }
                }
            }
        }
    }

    /// One that was not verified, or whose chain the library did not keep.
    #[test]
    fn a_strict_build_admits_no_session_without_a_chain() {
        let context = prepare_context(&[], None).expect("a context").0.build();
        let session = Ssl::new(&context).expect("a session");
        assert!(session.verified_chain().is_none());
        assert_eq!(admits_chain(&session), !STRICT);
    }

    /// Two authorities of one name are told apart by their keys.
    #[test]
    fn an_authority_is_known_by_its_key_and_not_by_its_name() {
        let trusted = SoftAuthority::make("an authority");
        let homonym = SoftAuthority::make("an authority");
        let server = homonym.certify(&Certified::by_names(&[NAME]), Speech::Tls13);

        let (met, heard) = meet(&trusted, server, &named(NAME));

        assert_eq!(met, Err(HandshakeFailure::Untrusted));
        assert!(heard.is_none_or(|heard| heard.bytes.is_empty()));
    }

    #[test]
    fn each_authority_that_is_added_is_trusted() {
        let authorities = ["one", "two"].map(SoftAuthority::make);
        let added: Vec<_> = authorities.iter().map(SoftAuthority::write_der).collect();
        let transport = OpensslTransport::trusting(&added, true).expect("a transport");
        for authority in &authorities {
            let server = authority.certify(&Certified::by_names(&[NAME]), Speech::Tls13);
            let (address, heard) = start(server);
            let met = transport.shake_hands(Bounded::open(address, PATIENCE), &named(NAME));
            assert!(met.is_ok());
            drop(met);
            assert!(heard.join().expect("a server").is_some());
        }
        assert!(OpensslTransport::trusting(&[b"no certificate".to_vec()], true).is_err());
    }

    const POLICY: &str = "SAFFUI_TEST_POLICY";

    /// Runs a test again, in a process of its own where the system has that
    /// policy: the library reads it once. Nothing is set but what it says.
    fn run_again_under(policy: &str, test: &str) {
        let name = format!("saffui-{}-{test}-{}", std::process::id(), policy.len());
        let path = std::env::temp_dir().join(name);
        let sections = "openssl_conf = library\n[library]\nssl_conf = links\n[links]\n\
                        system_default = policy\n[policy]\n";
        std::fs::write(&path, format!("{sections}{policy}")).expect("a policy");
        let own = std::env::current_exe().expect("this process");
        let ran = std::process::Command::new(own)
            .args([&format!("adapters::tls::tests::{test}"), "--exact"])
            .env("OPENSSL_CONF", &path)
            .env(POLICY, policy)
            .output();
        let _ = std::fs::remove_file(&path);
        let told = String::from_utf8_lossy(&ran.expect("this test, again").stdout).into_owned();
        assert!(told.contains("1 passed"), "{policy}{told}");
    }

    /// What no exchange shows: the library refuses as much by itself at this
    /// level, and nothing of what is off is asked for.
    #[test]
    fn a_link_starts_at_tls_1_2_and_is_neither_compressed_renegotiated_nor_resumed() {
        const OWN: &str =
            "a_link_starts_at_tls_1_2_and_is_neither_compressed_renegotiated_nor_resumed";
        if std::env::var_os(POLICY).is_none() {
            return run_again_under("", OWN);
        }
        let (mut context, _) = prepare_context(&[], None).expect("a context");
        assert_eq!(context.min_proto_version(), Some(SslVersion::TLS1_2));
        assert_eq!(context.max_proto_version(), None);
        let off = SslOptions::NO_COMPRESSION
            | SslOptions::NO_RENEGOTIATION
            | SslOptions::NO_TICKET
            | NO_RX_CERTIFICATE_COMPRESSION;
        assert!(context.options().contains(off));
        assert!(!context.options().intersects(LEGACY));
        assert_eq!(context.build().security_level(), 2);
    }

    /// A receiver could tell by a session taken up that two webhooks of two
    /// realms come from one node, and one would be vouched for by the other.
    #[test]
    fn the_links_of_one_transport_to_one_server_resume_nothing() {
        for speech in [Speech::Tls12, Speech::Tls13] {
            let authority = SoftAuthority::make("an authority");
            let server = authority.certify(&Certified::by_names(&[NAME]), speech);
            let transport = OpensslTransport::trusting(&[authority.write_der()], true);
            let transport = transport.expect("a transport");
            for _ in 0..3 {
                let (address, heard) = start(server.clone());
                let met = transport.shake_hands(Bounded::open(address, PATIENCE), &named(NAME));
                let mut stream = met.expect("a link");
                stream.read_exact(&mut [0; 5]).expect("a greeting");
                drop(stream);
                let heard = heard.join().expect("a server").expect("a link");
                assert!(!heard.resumed, "{}", heard.version);
            }
        }
    }

    #[test]
    fn the_version_and_the_level_of_the_system_are_kept_where_they_are_stricter_alone() {
        const OWN: &str =
            "the_version_and_the_level_of_the_system_are_kept_where_they_are_stricter_alone";
        const LET_IN: &str = "Options = UnsafeLegacyRenegotiation,UnsafeLegacyServerConnect\n";
        let strict = format!("{LET_IN}MinProtocol = TLSv1.3\nCipherString = DEFAULT@SECLEVEL=4\n");
        let loose = format!("{LET_IN}MinProtocol = TLSv1\nCipherString = DEFAULT@SECLEVEL=0\n");
        let Ok(policy) = std::env::var(POLICY) else {
            run_again_under(&strict, OWN);
            return run_again_under(&loose, OWN);
        };
        let unset = SslContext::builder(SslMethod::tls_client()).expect("a context");
        assert!(unset.options().contains(LEGACY), "the policy is not read");

        let (mut context, _) = prepare_context(&[], None).expect("a context");

        let (version, level) = if policy == strict {
            (SslVersion::TLS1_3, 4)
        } else {
            (SslVersion::TLS1_2, 2)
        };
        assert_eq!(context.min_proto_version(), Some(version));
        assert!(!context.options().intersects(LEGACY));
        assert_eq!(context.build().security_level(), level);
        assert!(knows_hybrid() || openssl::version::number() < 0x3050_0000);
    }

    /// None is of TLS 1.2, nor of the 256 bits of level 5.
    #[test]
    fn a_system_that_admits_no_hybrid_group_leaves_none_to_offer() {
        const OWN: &str = "a_system_that_admits_no_hybrid_group_leaves_none_to_offer";
        const LEVEL_5: &str = "CipherString = DEFAULT@SECLEVEL=5\n";
        let Ok(policy) = std::env::var(POLICY) else {
            run_again_under("MaxProtocol = TLSv1.2\n", OWN);
            run_again_under("Protocol = ALL,-TLSv1.3\n", OWN);
            return run_again_under(LEVEL_5, OWN);
        };
        let transport = OpensslTransport::trusting(&[], true).expect("a transport");
        // Each policy is read: P-521 and its key alone, or no key at all.
        let first = if policy == LEVEL_5 {
            [vec![0x19], vec![0x19]]
        } else {
            [CURVES.to_vec(), Vec::new()]
        };
        assert_eq!(hang_up_on(&transport, b"").0, first);
        assert!(!transport.offers_hybrid());
    }

    /// A listener that does with the one who connects as it is told, and
    /// what comes of shaking hands with it within `patience`.
    fn meet_odd(
        patience: Duration,
        treat: impl FnOnce(TcpStream) + Send + 'static,
    ) -> (HandshakeFailure, Duration) {
        let transport = OpensslTransport::trusting(&[], true).expect("a transport");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let treating = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            treat(stream);
        });
        let started = Instant::now();
        let met = transport.shake_hands(Bounded::open(address, patience), &named(NAME));
        let took = started.elapsed();
        treating.join().expect("a listener");
        (met.map(|_| ()).expect_err("no server"), took)
    }

    /// Reads until whoever connected leaves.
    fn wait_for_the_end(mut stream: TcpStream) {
        let _ = stream.read_to_end(&mut Vec::new());
    }

    const SHORT: Duration = Duration::from_millis(300);
    const TIMED_OUT: HandshakeFailure = HandshakeFailure::Link(ErrorKind::TimedOut);

    #[test]
    fn a_handshake_that_hangs_is_waited_for_no_longer_than_its_connection() {
        leave_an_error();
        let (failure, took) = meet_odd(SHORT, wait_for_the_end);

        let hybrid = HandshakeFailure::HybridLink(ErrorKind::TimedOut);
        assert_eq!(failure, if knows_hybrid() { hybrid } else { TIMED_OUT });
        assert!(took >= SHORT && took < Duration::from_secs(5), "{took:?}");
    }

    /// A byte at a time, each in time, would make one record last for ever.
    #[test]
    fn a_handshake_that_comes_a_byte_at_a_time_is_waited_for_no_longer() {
        let (failure, took) = meet_odd(SHORT, |mut stream| {
            // The head of a record of sixteen thousand bytes, then its body.
            let _ = stream.write_all(&[22, 3, 3, 0x3e, 0x80]);
            while stream.write_all(&[2]).is_ok() {
                thread::sleep(Duration::from_millis(5));
            }
        });

        assert_eq!(failure, TIMED_OUT);
        assert!(took >= SHORT && took < Duration::from_secs(5), "{took:?}");
    }

    /// Each is read whole and passed over: the next comes before any wait.
    #[test]
    fn a_server_that_asks_to_start_over_without_end_is_waited_for_no_longer() {
        let (failure, took) = meet_odd(SHORT, |mut stream| {
            while stream.write_all(&[22, 3, 3, 0, 4, 0, 0, 0, 0]).is_ok() {}
        });

        // Some versions of the library hear the first as a refusal.
        let ended = [TIMED_OUT, HandshakeFailure::Refused].contains(&failure);
        assert!(ended, "{failure:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn a_server_that_hangs_up_or_speaks_no_tls_is_told_apart() {
        use HandshakeFailure::{HybridLink, Link};
        let (failure, _) = meet_odd(PATIENCE, drop);
        assert!(matches!(failure, Link(_) | HybridLink(_)), "{failure:?}");
        let (failure, _) = meet_odd(PATIENCE, |mut stream| {
            let _ = stream.read(&mut [0; 5]);
        });
        assert!(matches!(failure, Link(_) | HybridLink(_)), "{failure:?}");
        let (failure, _) = meet_odd(PATIENCE, |mut stream| {
            let _ = stream.write_all(b"220 relay.test says hello\r\n");
            wait_for_the_end(stream);
        });
        assert_eq!(failure, HandshakeFailure::Version);
    }

    /// A connection that fails as none may: the library would try again.
    struct Unready(ErrorKind);

    impl Read for Unready {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }

    impl Write for Unready {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Connection for Unready {
        fn bound_waits(&mut self, _deadline: Instant) {}
    }

    #[test]
    fn a_connection_that_says_it_would_wait_fails_the_handshake_by_what_it_said() {
        let transport = OpensslTransport::trusting(&[], false).expect("a transport");
        for kind in [ErrorKind::WouldBlock, ErrorKind::NotConnected] {
            let met = transport.shake_hands(Box::new(Unready(kind)), &named(NAME));
            let failure = met.map(|_| ()).expect_err("no server");
            assert_eq!(failure, HandshakeFailure::Link(kind));
        }
    }

    #[test]
    fn a_link_that_failed_is_not_ended() {
        let authority = SoftAuthority::make("an authority");
        let server = authority.certify(&Certified::by_names(&[NAME]), Speech::Tls13);
        let transport =
            OpensslTransport::trusting(&[authority.write_der()], true).expect("a transport");
        let (address, heard) = start(server);
        let mut stream = transport
            .shake_hands(Bounded::open(address, PATIENCE), &named(NAME))
            .expect("a server");
        stream.read_exact(&mut [0; 5]).expect("a greeting");
        stream.bound_waits(Instant::now() + SHORT);

        let read = stream.read(&mut [0; 5]).expect_err("nothing more is said");

        assert_eq!(read.kind(), ErrorKind::TimedOut);
        drop(stream);
        let heard = heard.join().expect("a server").expect("a handshake");
        assert!(!heard.told_the_end);
    }

    /// Errors are kept by the thread, whatever left them there.
    fn leave_an_error() {
        X509::from_der(b"no certificate").expect_err("no").put();
    }

    #[test]
    fn a_server_that_reads_nothing_is_waited_for_no_longer_than_its_connection() {
        let authority = SoftAuthority::make("an authority");
        let server = authority.certify(&Certified::by_names(&[NAME]), Speech::Tls13);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let (leave, left) = std::sync::mpsc::channel::<()>();
        let holding = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a connection");
            let held = server.accept(stream);
            let _ = left.recv();
            drop(held);
        });
        let transport =
            OpensslTransport::trusting(&[authority.write_der()], true).expect("a transport");
        let mut stream = transport
            .shake_hands(Bounded::open(address, PATIENCE), &named(NAME))
            .expect("a server");
        let started = Instant::now();
        stream.bound_waits(started + SHORT);

        let failure = loop {
            leave_an_error();
            match stream.write(&[0; 16_384]) {
                Ok(written) => assert!(written > 0, "nothing was written, nor failed"),
                Err(error) => break error,
            }
        };

        assert_eq!(failure.kind(), ErrorKind::TimedOut);
        let took = started.elapsed();
        assert!(took >= SHORT && took < Duration::from_secs(5), "{took:?}");
        drop(leave);
        holding.join().expect("a server");
    }

    /// Nothing the library reads of these is anything to whoever reads.
    #[test]
    fn a_server_that_says_nothing_without_end_is_waited_for_no_longer_than_its_connection() {
        for forge in [Forger::say_nothing, Forger::change_keys] {
            let authority = SoftAuthority::make("an authority");
            let server = authority.certify(&Certified::by_names(&[NAME]), Speech::Tls13);
            let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
            let address = listener.local_addr().expect("an address");
            let forging = thread::spawn(move || {
                let (stream, _) = listener.accept().expect("a connection");
                let mut forger = server.accept_to_forge(stream).expect("a handshake");
                forger.say(b"hello").expect("a link");
                forge(&mut forger).expect("a link");
                forger.say(b"again").expect("a link");
                while forge(&mut forger).is_ok() {}
            });
            let transport =
                OpensslTransport::trusting(&[authority.write_der()], true).expect("a transport");
            let mut stream = transport
                .shake_hands(Bounded::open(address, PATIENCE), &named(NAME))
                .expect("a server");
            let mut told = [0; 10];
            stream.read_exact(&mut told).expect("what it says");
            assert_eq!(&told, b"helloagain");
            let started = Instant::now();
            stream.bound_waits(started + SHORT);

            let read = stream.read(&mut [0; 5]);

            assert!(read.is_err(), "{read:?}");
            let took = started.elapsed();
            assert!(took < Duration::from_secs(5), "{took:?}");
            drop(stream);
            forging.join().expect("a server");
        }
    }

    /// A connection whose other end stops reading when a test says so: what
    /// is written waits from then on for as long as it may.
    struct Clogged {
        below: Box<dyn Connection>,
        deadline: Instant,
        unread: Arc<AtomicBool>,
    }

    impl Read for Clogged {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.below.read(buffer)
        }
    }

    impl Write for Clogged {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.unread.load(Ordering::SeqCst) {
                thread::sleep(self.deadline.saturating_duration_since(Instant::now()));
                return Err(ErrorKind::TimedOut.into());
            }
            self.below.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.below.flush()
        }
    }

    impl Connection for Clogged {
        fn bound_waits(&mut self, deadline: Instant) {
            self.deadline = deadline;
            self.below.bound_waits(deadline);
        }
    }

    /// Nothing of the link failed: it is ended, and the end has its own time.
    #[test]
    fn a_link_nobody_reads_is_ended_in_a_moment_however_long_its_connection_waits() {
        let authority = SoftAuthority::make("an authority");
        let server = authority.certify(&Certified::by_names(&[NAME]), Speech::Tls13);
        let transport =
            OpensslTransport::trusting(&[authority.write_der()], true).expect("a transport");
        let (address, heard) = start(server);
        let unread = Arc::new(AtomicBool::new(false));
        let connection = Clogged {
            below: Bounded::open(address, PATIENCE),
            deadline: Instant::now() + Duration::from_mins(1),
            unread: Arc::clone(&unread),
        };
        let stream = transport
            .shake_hands(Box::new(connection), &named(NAME))
            .expect("a server");
        unread.store(true, Ordering::SeqCst);
        let started = Instant::now();

        drop(stream);

        let took = started.elapsed();
        assert!(
            took >= CLOSE_PATIENCE && took < Duration::from_secs(20),
            "{took:?}"
        );
        assert!(heard.join().expect("a server").is_some());
    }

    /// Cut, what was read so far is not taken for all there was.
    #[test]
    fn a_link_cut_without_a_word_is_told_from_one_that_ended() {
        for ended in [true, false] {
            let authority = SoftAuthority::make("an authority");
            let server = authority.certify(&Certified::by_names(&[NAME]), Speech::Tls13);
            let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
            let address = listener.local_addr().expect("an address");
            let serving = thread::spawn(move || {
                let (stream, _) = listener.accept().expect("a connection");
                let below = stream.try_clone().expect("a second handle");
                let mut stream = server.accept(stream).expect("a handshake");
                stream.write_all(b"hello").expect("a link");
                if ended {
                    stream.end();
                }
                below.shutdown(std::net::Shutdown::Write).expect("a cut");
                let _ = stream.read_to_end(&mut Vec::new());
            });
            let transport =
                OpensslTransport::trusting(&[authority.write_der()], true).expect("a transport");
            let mut stream = transport
                .shake_hands(Bounded::open(address, PATIENCE), &named(NAME))
                .expect("a server");
            stream.read_exact(&mut [0; 5]).expect("a greeting");
            leave_an_error();

            let read = stream.read(&mut [0; 5]).map_err(|error| error.kind());

            let expected = if ended {
                Ok(0)
            } else {
                Err(ErrorKind::UnexpectedEof)
            };
            assert_eq!(read, expected);
            drop::<Box<dyn SecureStream>>(stream);
            serving.join().expect("a server");
        }
    }
}

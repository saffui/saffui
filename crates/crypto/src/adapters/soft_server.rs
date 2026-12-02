//! A server in software, for tests: an authority that certifies it as a test
//! wants it, and the other side of a handshake, strong or weak. Every key and
//! every certificate is made when the test runs.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER_PERMISSIVE;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::pkey_ctx::{HkdfMode, PkeyCtx};
use openssl::rsa::Rsa;
use openssl::ssl::{
    NameType, ShutdownState, Ssl, SslAcceptor, SslAcceptorBuilder, SslMethod, SslOptions,
    SslStream, SslVersion,
};
use openssl::symm::{Cipher, encrypt_aead};
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};

/// What a certificate says of the server that holds it.
#[derive(Clone, Copy)]
pub struct Certified<'a> {
    pub common_name: &'a str,
    pub names: &'a [&'a str],
    pub addresses: &'a [IpAddr],
    /// When it starts and ends, in seconds from now.
    pub lives: (i64, i64),
    pub key: KeyKind,
    pub purpose: Purpose,
    pub sent: Sent,
}

impl<'a> Certified<'a> {
    /// A server named by `names`, as an authority certifies one.
    #[must_use]
    pub fn by_names(names: &'a [&'a str]) -> Self {
        Self {
            common_name: "a server",
            names,
            addresses: &[],
            lives: (-60, 3_600),
            key: KeyKind::P256,
            purpose: Purpose::Server,
            sent: Sent::Chain,
        }
    }

    /// A server named by its addresses.
    #[must_use]
    pub fn by_addresses(addresses: &'a [IpAddr]) -> Self {
        Self {
            addresses,
            ..Self::by_names(&[])
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    P256,
    /// On a curve that is none of NIST's.
    Brainpool,
    Ed25519,
    Rsa2048,
    /// Too short to be trusted.
    Rsa1024,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Server,
    Client,
}

/// What a server sends beside its own certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    Nothing,
    /// What leads to its root, as a relay that is well set up does.
    Chain,
    ChainAndRoot,
}

/// What an authority makes of one it certifies.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Intermediate {
    Sound,
    Expired,
    NoAuthority,
}

/// How a server speaks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Speech {
    Tls11,
    Tls12,
    Tls13,
    /// In either version, with no suite but ChaCha20-Poly1305.
    Tls12ChaCha,
    Tls13ChaCha,
    /// No forward secrecy, or no authenticated encryption.
    Tls12Rsa,
    Tls12Cbc,
    /// Keys agreed in this one group.
    Group(&'static str),
}

/// An authority, and what it certifies.
pub struct SoftAuthority {
    key: PKey<Private>,
    certificate: X509,
    /// The authorities above it, up to its root.
    above: Vec<X509>,
}

impl SoftAuthority {
    /// Makes an authority nobody knows yet.
    ///
    /// # Panics
    ///
    /// Panics, as everything here does, when the library of this machine
    /// makes no key or no certificate: a test has nothing to go on with.
    #[must_use]
    pub fn make(name: &str) -> Self {
        Self::make_with_key(name, KeyKind::P256)
    }

    /// As [`Self::make`], one that signs with a key of that kind.
    ///
    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn make_with_key(name: &str, kind: KeyKind) -> Self {
        Self::make_root(name, kind, (-60, 3_600))
    }

    /// As [`Self::make`], one whose time is past.
    ///
    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn make_expired(name: &str) -> Self {
        Self::make_root(name, KeyKind::P256, (-7_200, -60))
    }

    fn make_root(name: &str, kind: KeyKind, lives: (i64, i64)) -> Self {
        let key = make_key(kind);
        let mut builder = start_certificate(name, name, &key, lives);
        mark_authority(&mut builder);
        Self {
            certificate: sign_certificate(builder, &key),
            key,
            above: Vec::new(),
        }
    }

    /// Certifies an authority under this one.
    ///
    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn certify_authority(&self, name: &str, intermediate: Intermediate) -> Self {
        let key = make_key(KeyKind::P256);
        let lives = match intermediate {
            Intermediate::Expired => (-7_200, -60),
            Intermediate::Sound | Intermediate::NoAuthority => (-60, 3_600),
        };
        let mut builder = start_certificate(name, &self.read_name(), &key, lives);
        if intermediate != Intermediate::NoAuthority {
            mark_authority(&mut builder);
        }
        let mut above = vec![self.certificate.clone()];
        above.extend_from_slice(&self.above);
        Self {
            certificate: sign_certificate(builder, &self.key),
            key,
            above,
        }
    }

    fn read_name(&self) -> String {
        let name = self.certificate.subject_name().entries().next();
        let name = name.expect("a name").data().as_slice().to_vec();
        String::from_utf8(name).expect("a name in text")
    }

    /// Its certificate, as a deployment is given it.
    ///
    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn write_pem(&self) -> Vec<u8> {
        self.certificate.to_pem().expect("a certificate")
    }

    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn write_der(&self) -> Vec<u8> {
        self.certificate.to_der().expect("a certificate")
    }

    /// Its key, as whoever mixes one with certificates writes it.
    ///
    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn write_key_pem(&self) -> Vec<u8> {
        self.key.private_key_to_pem_pkcs8().expect("a key")
    }

    /// Certifies a server, which speaks as it is told.
    ///
    /// # Panics
    ///
    /// As [`Self::make`].
    #[must_use]
    pub fn certify(&self, certified: &Certified<'_>, speech: Speech) -> SoftServer {
        let key = make_server_key(certified, speech);
        let builder = start_server_certificate(certified, &self.read_name(), &key);
        let certificate = sign_certificate(builder, &self.key);
        // The last of them is the root.
        let mut chain = vec![self.certificate.clone()];
        chain.extend_from_slice(&self.above);
        match certified.sent {
            Sent::Nothing => chain.clear(),
            Sent::Chain => chain.truncate(self.above.len()),
            Sent::ChainAndRoot => {}
        }
        SoftServer::prepare(certificate, &key, &chain, speech)
    }
}

/// Lets what is certified certify in turn.
fn mark_authority(builder: &mut X509Builder) {
    let constraints = BasicConstraints::new().critical().ca().build();
    builder
        .append_extension(constraints.expect("an extension"))
        .expect("an authority");
}

fn sign_certificate(mut builder: X509Builder, key: &PKey<Private>) -> X509 {
    // It digests what it signs by itself.
    let digest = match key.id() {
        Id::ED25519 => MessageDigest::null(),
        _ => MessageDigest::sha256(),
    };
    builder.sign(key, digest).expect("a signature");
    builder.build()
}

fn make_server_key(certified: &Certified<'_>, speech: Speech) -> PKey<Private> {
    make_key(match speech {
        Speech::Tls12Rsa => KeyKind::Rsa2048,
        _ => certified.key,
    })
}

fn start_server_certificate(
    certified: &Certified<'_>,
    issuer: &str,
    key: &PKey<Private>,
) -> X509Builder {
    let mut builder = start_certificate(certified.common_name, issuer, key, certified.lives);
    if !certified.names.is_empty() || !certified.addresses.is_empty() {
        let mut alternatives = SubjectAlternativeName::new();
        for name in certified.names {
            alternatives.dns(name);
        }
        for address in certified.addresses {
            alternatives.ip(&address.to_string());
        }
        let alternatives = alternatives.build(&builder.x509v3_context(None, None));
        builder
            .append_extension(alternatives.expect("an extension"))
            .expect("a named server");
    }
    let mut purpose = ExtendedKeyUsage::new();
    match certified.purpose {
        Purpose::Server => purpose.server_auth(),
        Purpose::Client => purpose.client_auth(),
    };
    builder
        .append_extension(purpose.build().expect("an extension"))
        .expect("a purpose");
    builder
}

fn make_key(kind: KeyKind) -> PKey<Private> {
    let make_on = |curve| {
        let group = EcGroup::from_curve_name(curve).expect("a curve");
        PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a key")
    };
    match kind {
        KeyKind::P256 => make_on(Nid::X9_62_PRIME256V1),
        KeyKind::Brainpool => make_on(Nid::BRAINPOOL_P256R1),
        KeyKind::Ed25519 => PKey::generate_ed25519().expect("a key"),
        KeyKind::Rsa2048 => PKey::from_rsa(Rsa::generate(2_048).expect("a key")).expect("a key"),
        KeyKind::Rsa1024 => PKey::from_rsa(Rsa::generate(1_024).expect("a key")).expect("a key"),
    }
}

fn start_certificate(
    subject: &str,
    issuer: &str,
    key: &PKey<Private>,
    lives: (i64, i64),
) -> X509Builder {
    let name = |written: &str| {
        let mut name = X509NameBuilder::new().expect("a name");
        name.append_entry_by_nid(Nid::COMMONNAME, written)
            .expect("a common name");
        name.build()
    };
    let instant = |seconds: i64| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("a clock");
        let now = i64::try_from(now.as_secs()).expect("a date");
        Asn1Time::from_unix(now + seconds).expect("an instant")
    };
    let mut serial = BigNum::new().expect("a number");
    serial
        .rand(128, MsbOption::MAYBE_ZERO, false)
        .expect("a number");
    let mut builder = X509Builder::new().expect("a certificate");
    builder.set_version(2).expect("version 3");
    builder
        .set_serial_number(&serial.to_asn1_integer().expect("a number"))
        .expect("a serial");
    builder.set_subject_name(&name(subject)).expect("a subject");
    builder.set_issuer_name(&name(issuer)).expect("an issuer");
    builder.set_pubkey(key).expect("a key");
    builder.set_not_before(&instant(lives.0)).expect("a start");
    builder.set_not_after(&instant(lives.1)).expect("an end");
    builder
}

fn prepare_acceptor(
    certificate: &X509,
    key: &PKey<Private>,
    chain: &[X509],
    speech: Speech,
) -> SslAcceptorBuilder {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("a server");
    // The weak is the point of some of these: it must reach the other end.
    acceptor.clear_options(SslOptions::NO_TLSV1_1);
    acceptor.set_security_level(0);
    acceptor
        .set_certificate(certificate)
        .expect("a certificate");
    acceptor.set_private_key(key).expect("a key");
    for above in chain {
        acceptor
            .add_extra_chain_cert(above.clone())
            .expect("a chain");
    }
    let speak = |acceptor: &mut SslAcceptorBuilder, version, suites: Option<&str>| {
        acceptor
            .set_min_proto_version(Some(version))
            .expect("a version");
        acceptor
            .set_max_proto_version(Some(version))
            .expect("a version");
        if let Some(suites) = suites {
            acceptor.set_cipher_list(suites).expect("suites");
        }
    };
    let acceptor_ref = &mut acceptor;
    match speech {
        Speech::Tls11 => speak(acceptor_ref, SslVersion::TLS1_1, Some("ALL:@SECLEVEL=0")),
        Speech::Tls12 => speak(acceptor_ref, SslVersion::TLS1_2, None),
        Speech::Tls13 => speak(acceptor_ref, SslVersion::TLS1_3, None),
        Speech::Tls12ChaCha => speak(
            acceptor_ref,
            SslVersion::TLS1_2,
            Some("ECDHE-ECDSA-CHACHA20-POLY1305"),
        ),
        Speech::Tls13ChaCha => {
            speak(acceptor_ref, SslVersion::TLS1_3, None);
            acceptor_ref
                .set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256")
                .expect("suites");
        }
        Speech::Tls12Rsa => speak(
            acceptor_ref,
            SslVersion::TLS1_2,
            Some("AES256-GCM-SHA384:@SECLEVEL=0"),
        ),
        Speech::Tls12Cbc => speak(
            acceptor_ref,
            SslVersion::TLS1_2,
            Some("ECDHE-ECDSA-AES256-SHA384:@SECLEVEL=0"),
        ),
        Speech::Group(group) => acceptor_ref.set_groups_list(group).expect("a group"),
    }
    acceptor
}

/// The other side of a handshake.
#[derive(Clone)]
pub struct SoftServer {
    acceptor: SslAcceptor,
    certificate: X509,
    /// The secrets of its links, as the library logs them.
    secrets: Arc<Mutex<String>>,
}

impl SoftServer {
    /// A server nobody vouches for but itself.
    ///
    /// # Panics
    ///
    /// As [`SoftAuthority::make`].
    #[must_use]
    pub fn vouch_for_itself(certified: &Certified<'_>, speech: Speech) -> Self {
        let key = make_server_key(certified, speech);
        let builder = start_server_certificate(certified, certified.common_name, &key);
        let certificate = sign_certificate(builder, &key);
        Self::prepare(certificate, &key, &[], speech)
    }

    fn prepare(certificate: X509, key: &PKey<Private>, chain: &[X509], speech: Speech) -> Self {
        let mut acceptor = prepare_acceptor(&certificate, key, chain, speech);
        let secrets = Arc::<Mutex<String>>::default();
        let kept = Arc::clone(&secrets);
        acceptor.set_keylog_callback(move |_, line| {
            let mut kept = kept.lock().expect("the secrets");
            kept.push_str(line);
            kept.push('\n');
        });
        Self {
            acceptor: acceptor.build(),
            certificate,
            secrets,
        }
    }

    /// Its certificate, which is no authority's.
    ///
    /// # Panics
    ///
    /// As [`SoftAuthority::make`].
    #[must_use]
    pub fn write_pem(&self) -> Vec<u8> {
        self.certificate.to_pem().expect("a certificate")
    }

    /// Shakes hands with whoever connected.
    ///
    /// # Errors
    ///
    /// Fails when the two ends do not agree.
    pub fn accept(&self, stream: TcpStream) -> io::Result<SoftStream> {
        let accepted = self.acceptor.accept(stream).map(SoftStream);
        accepted.map_err(|_| io::ErrorKind::ConnectionAborted.into())
    }

    /// Shakes hands with whoever connected, in TLS 1.3, and leaves what is
    /// said under it to a forger.
    ///
    /// # Errors
    ///
    /// As [`Self::accept`].
    ///
    /// # Panics
    ///
    /// As [`SoftAuthority::make`].
    pub fn accept_to_forge(&self, stream: TcpStream) -> io::Result<Forger> {
        let below = stream.try_clone()?;
        let mut session = Ssl::new(self.acceptor.context()).expect("a session");
        // Nothing of its own is numbered before what is forged.
        session.set_num_tickets(0).expect("a setting");
        session
            .accept(stream)
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionAborted))?;
        let secrets = self.secrets.lock().expect("the secrets");
        let secret = secrets
            .lines()
            .rev()
            .find(|line| line.starts_with("SERVER_TRAFFIC_SECRET_0 "))
            .and_then(|line| line.rsplit(' ').next())
            .map(|written| HEXLOWER_PERMISSIVE.decode(written.as_bytes()));
        Ok(Forger {
            stream: below,
            secret: secret.expect("a secret").expect("hexadecimal"),
            sequence: 0,
        })
    }
}

/// What a server says under TLS 1.3 that the library would not.
pub struct Forger {
    stream: TcpStream,
    secret: Vec<u8>,
    sequence: u64,
}

impl Forger {
    /// Says as much, as any server does.
    ///
    /// # Errors
    ///
    /// Fails when the other end is gone.
    pub fn say(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_record(23, bytes)
    }

    /// Says nothing, in a record all the same.
    ///
    /// # Errors
    ///
    /// Fails when the other end is gone.
    pub fn say_nothing(&mut self) -> io::Result<()> {
        self.write_record(23, b"")
    }

    /// Changes the keys of the link, and asks the other end to change its own
    /// (RFC 8446, section 4.6.3).
    ///
    /// # Errors
    ///
    /// Fails when the other end is gone.
    pub fn change_keys(&mut self) -> io::Result<()> {
        self.write_record(22, &[24, 0, 0, 1, 1])?;
        self.secret = self.derive("traffic upd", 48);
        self.sequence = 0;
        Ok(())
    }

    /// Writes a record of a kind (RFC 8446, section 5.2).
    fn write_record(&mut self, kind: u8, content: &[u8]) -> io::Result<()> {
        let (key, mut nonce) = (self.derive("key", 32), self.derive("iv", 12));
        for (byte, of_the_number) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= of_the_number;
        }
        self.sequence += 1;
        let plain = [content, &[kind]].concat();
        let mut tag = [0; 16];
        let length = u8::try_from(plain.len() + tag.len()).expect("a short record");
        let head = [23, 3, 3, 0, length];
        let cipher = Cipher::aes_256_gcm();
        let sealed = encrypt_aead(cipher, &key, Some(&nonce), &head, &plain, &mut tag)?;
        self.stream.write_all(&[&head[..], &sealed, &tag].concat())
    }

    /// Derives from the secret of the link (RFC 8446, section 7.1).
    fn derive(&self, label: &str, length: usize) -> Vec<u8> {
        let label = format!("tls13 {label}");
        let sizes = [length, label.len()].map(|size| u8::try_from(size).expect("a short one"));
        let info = [&[0, sizes[0], sizes[1]], label.as_bytes(), &[0]].concat();
        let mut derived = vec![0; length];
        let mut context = PkeyCtx::new_id(Id::HKDF).expect("a derivation");
        context
            .derive_init()
            .and_then(|()| context.set_hkdf_mode(HkdfMode::EXPAND_ONLY))
            .and_then(|()| context.set_hkdf_md(Md::sha384()))
            .and_then(|()| context.set_hkdf_key(&self.secret))
            .and_then(|()| context.add_hkdf_info(&info))
            .and_then(|()| context.derive(Some(&mut derived)))
            .expect("a derived key");
        derived
    }
}

/// What the two ends say under TLS.
pub struct SoftStream(SslStream<TcpStream>);

impl SoftStream {
    /// The version spoken, as `TLSv1.3`.
    #[must_use]
    pub fn version(&self) -> &'static str {
        self.0.ssl().version_str()
    }

    /// The name the other end asked for, if it asked for one.
    #[must_use]
    pub fn read_server_name(&self) -> Option<String> {
        let name = self.0.ssl().servername(NameType::HOST_NAME);
        name.map(str::to_owned)
    }

    /// Whether the other end took up a session it kept of another link.
    #[must_use]
    pub fn was_resumed(&self) -> bool {
        self.0.ssl().session_reused()
    }

    /// Says that nothing more comes.
    pub fn end(&mut self) {
        let _ = self.0.shutdown();
    }

    /// Whether the other end said that it ended, rather than just left.
    #[must_use]
    pub fn was_told_the_end(&mut self) -> bool {
        self.0.get_shutdown().contains(ShutdownState::RECEIVED)
    }
}

impl Read for SoftStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for SoftStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

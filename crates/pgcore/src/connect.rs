//! The one connection policy. Whether the link is encrypted is written by the
//! operator, never negotiated: left unsaid, a clear link is accepted only
//! when every host is this machine.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use openssl::error::ErrorStack;
use openssl::ssl::{SslConnector, SslContext, SslContextBuilder, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use openssl::x509::store::X509StoreBuilder;
use postgres_openssl::MakeTlsConnector;
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::{Client, Config, NoTls};

/// How the link to the database is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    /// A clear link, written on purpose.
    Disable,
    /// Encrypted, the server certificate not verified.
    Require,
    /// Encrypted, the certificate chain and the host name verified.
    VerifyFull,
}

impl FromStr for TlsMode {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "disable" => Ok(TlsMode::Disable),
            "require" => Ok(TlsMode::Require),
            "verify-full" => Ok(TlsMode::VerifyFull),
            _ => Err(()),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectionPolicyError {
    #[error("the database connection string cannot be read")]
    UnreadableConnectionString,
    #[error("the database connection string names no host")]
    NoHost,
    #[error("the TLS mode is a setting of its own: remove sslmode from the connection string")]
    TlsModeInConnectionString,
    #[error(
        "a database host is not this machine: say the TLS mode (disable, require or verify-full)"
    )]
    TlsModeRequired,
    #[error("a CA file is only used by the verify-full TLS mode")]
    CaFileWithoutVerification,
    #[error("the TLS settings of the database link cannot be loaded")]
    TlsSetup,
}

/// A connection the policy has accepted: where to, how the link is protected,
/// and the TLS settings every link of the plan shares.
#[derive(Clone)]
pub struct ConnectionPlan {
    pub(crate) config: Config,
    pub(crate) tls: LinkProtection,
    pub(crate) connector: Option<MakeTlsConnector>,
}

impl fmt::Debug for ConnectionPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionPlan")
            .field("config", &self.config)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkProtection {
    Clear,
    Encrypted,
    Verified { authorities: Option<Authorities> },
}

/// The authorities of the CA file, in DER: all that a verified link trusts.
#[derive(Clone, PartialEq, Eq)]
pub struct Authorities(Arc<[Vec<u8>]>);

impl Authorities {
    #[must_use]
    pub fn new(certificates: Vec<Vec<u8>>) -> Self {
        Self(certificates.into())
    }
}

impl fmt::Debug for Authorities {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Authorities({})", self.0.len())
    }
}

/// Applies the policy to what the operator wrote, and builds the TLS settings
/// every link of the plan shares: call it when the command starts, off any
/// thread that serves.
///
/// # Errors
///
/// Returns why the connection is refused before anything is dialled.
pub fn plan_connection(
    connection: &str,
    tls_mode: Option<TlsMode>,
    authorities: Option<Authorities>,
) -> Result<ConnectionPlan, ConnectionPolicyError> {
    // Two places to say the mode are two answers: the driver's own default would
    // also fall back to a clear link without a word.
    if connection.contains("sslmode") {
        return Err(ConnectionPolicyError::TlsModeInConnectionString);
    }
    let mut config: Config = connection
        .parse()
        .map_err(|_| ConnectionPolicyError::UnreadableConnectionString)?;
    if config.get_hosts().is_empty() {
        return Err(ConnectionPolicyError::NoHost);
    }
    let tls = match tls_mode {
        Some(TlsMode::Disable) => LinkProtection::Clear,
        Some(TlsMode::Require) => LinkProtection::Encrypted,
        Some(TlsMode::VerifyFull) => LinkProtection::Verified { authorities: None },
        // The driver dials a `hostaddr` in place of its host.
        None if config.get_hosts().iter().all(is_this_machine)
            && config.get_hostaddrs().iter().all(IpAddr::is_loopback) =>
        {
            LinkProtection::Clear
        }
        None => return Err(ConnectionPolicyError::TlsModeRequired),
    };
    let tls = match (tls, authorities) {
        (LinkProtection::Verified { .. }, authorities) => LinkProtection::Verified { authorities },
        (_, Some(_)) => return Err(ConnectionPolicyError::CaFileWithoutVerification),
        (unverified, None) => unverified,
    };
    config.ssl_mode(if tls == LinkProtection::Clear {
        SslMode::Disable
    } else {
        SslMode::Require
    });
    let connector = ConnectionPlan::build_tls_connector(&tls)?;
    Ok(ConnectionPlan {
        config,
        tls,
        connector,
    })
}

fn is_this_machine(host: &Host) -> bool {
    match host {
        Host::Tcp(name) => {
            name == "localhost" || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        }
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

impl ConnectionPlan {
    /// Names the session for whoever reads `pg_stat_activity`.
    #[must_use]
    pub fn named(mut self, application: &str) -> Self {
        self.config.application_name(application);
        self
    }

    /// Adds a server setting to every session of this plan.
    #[must_use]
    pub(crate) fn with_session_setting(mut self, name: &str, value: &str) -> Self {
        let mut options = self.config.get_options().unwrap_or_default().to_owned();
        if !options.is_empty() {
            options.push(' ');
        }
        options.push_str("-c");
        options.push_str(name);
        options.push('=');
        options.push_str(value);
        self.config.options(&options);
        self
    }

    fn build_tls_connector(
        tls: &LinkProtection,
    ) -> Result<Option<MakeTlsConnector>, ConnectionPolicyError> {
        let authorities = match tls {
            LinkProtection::Clear => return Ok(None),
            LinkProtection::Encrypted => None,
            LinkProtection::Verified { authorities } => authorities.as_ref(),
        };
        let verified = matches!(tls, LinkProtection::Verified { .. });

        let mut builder =
            SslConnector::builder(SslMethod::tls()).map_err(|_| ConnectionPolicyError::TlsSetup)?;
        if FIPS_STRICT {
            restrict_link(&mut builder).map_err(|_| ConnectionPolicyError::TlsSetup)?;
        }
        if let Some(authorities) = authorities {
            let mut store = X509StoreBuilder::new().map_err(|_| ConnectionPolicyError::TlsSetup)?;
            for der in &*authorities.0 {
                X509::from_der(der)
                    .and_then(|authority| store.add_cert(authority))
                    .map_err(|_| ConnectionPolicyError::TlsSetup)?;
            }
            builder.set_cert_store(store.build());
        }
        if !verified {
            builder.set_verify(SslVerifyMode::NONE);
        }
        let mut connector = MakeTlsConnector::new(builder.build());
        if !verified {
            connector.set_callback(|configuration, _domain| {
                configuration.set_verify_hostname(false);
                Ok(())
            });
        }
        Ok(Some(connector))
    }

    /// Opens one connection outside any pool, for what must keep its session:
    /// a session lock is lost the moment a pooler hands the session to another.
    ///
    /// # Errors
    ///
    /// Returns the driver's error when the server cannot be reached.
    pub async fn connect_directly(&self) -> Result<Client, DirectConnectionError> {
        let client = match &self.connector {
            None => {
                let (client, connection) = self.config.connect(NoTls).await?;
                tokio::spawn(connection);
                client
            }
            Some(connector) => {
                let (client, connection) = self.config.connect(connector.clone()).await?;
                tokio::spawn(connection);
                client
            }
        };
        Ok(client)
    }
}

/// Whether this build is `fips-strict`.
pub const FIPS_STRICT: bool = cfg!(feature = "fips-strict");

/// Sets the suites and the groups a link offers. They are those `crypto` sets
/// under `fips-strict`, in `ADMITTED` (`crypto/src/adapters/tls.rs`).
fn restrict_link(link: &mut SslContextBuilder) -> Result<(), ErrorStack> {
    link.set_cipher_list(
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
    )?;
    link.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256")?;
    // A hybrid list sends no key at level 5, and a library before OpenSSL 3.5
    // refuses it.
    let policy = SslContext::builder(SslMethod::tls_client())?.build();
    let hybrid = "*X25519MLKEM768:SecP256r1MLKEM768:*P-256:P-384:P-521";
    if policy.security_level() < 5 && link.set_groups_list(hybrid).is_ok() {
        return Ok(());
    }
    link.set_groups_list("P-256:P-384:P-521")
}

#[derive(Debug, thiserror::Error)]
pub enum DirectConnectionError {
    #[error("the database cannot be reached")]
    Unreachable(#[from] tokio_postgres::Error),
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::{self, JoinHandle};

    use openssl::ssl::{SslConnector, SslMethod};

    use super::{
        Authorities, ConnectionPolicyError, FIPS_STRICT, LinkProtection, TlsMode, plan_connection,
    };

    #[test]
    fn a_loopback_host_without_a_mode_gets_a_clear_link() {
        for connection in [
            "host=127.0.0.1 user=saffui_app dbname=saffui",
            "host=localhost user=saffui_app dbname=saffui",
            "postgres://saffui_app@[::1]:5432/saffui",
        ] {
            let plan = plan_connection(connection, None, None).expect("a loopback plan");
            assert_eq!(plan.tls, LinkProtection::Clear, "{connection}");
        }
    }

    #[test]
    fn a_remote_host_without_a_mode_is_refused() {
        let refused = plan_connection("host=db.internal user=saffui_app", None, None);
        assert!(matches!(
            refused,
            Err(ConnectionPolicyError::TlsModeRequired)
        ));
    }

    #[test]
    fn a_remote_address_behind_a_loopback_host_without_a_mode_is_refused() {
        let refused = plan_connection(
            "host=localhost hostaddr=203.0.113.7 user=saffui_app",
            None,
            None,
        );
        assert!(matches!(
            refused,
            Err(ConnectionPolicyError::TlsModeRequired)
        ));
        let plan = plan_connection(
            "host=localhost hostaddr=127.0.0.1 user=saffui_app",
            None,
            None,
        )
        .expect("a loopback plan");
        assert_eq!(plan.tls, LinkProtection::Clear);
    }

    #[test]
    fn one_remote_host_among_loopback_hosts_is_enough_to_refuse() {
        let refused = plan_connection("host=127.0.0.1,db.internal user=saffui_app", None, None);
        assert!(matches!(
            refused,
            Err(ConnectionPolicyError::TlsModeRequired)
        ));
    }

    #[test]
    fn a_clear_link_to_a_remote_host_is_accepted_when_written() {
        let plan = plan_connection(
            "host=db.internal user=saffui_app",
            Some(TlsMode::Disable),
            None,
        )
        .expect("a written choice");
        assert_eq!(plan.tls, LinkProtection::Clear);
    }

    #[test]
    fn the_mode_cannot_be_said_in_the_connection_string() {
        let refused = plan_connection("host=127.0.0.1 sslmode=disable", None, None);
        assert!(matches!(
            refused,
            Err(ConnectionPolicyError::TlsModeInConnectionString)
        ));
    }

    #[test]
    fn a_ca_file_without_verification_is_refused() {
        let refused = plan_connection(
            "host=db.internal user=saffui_app",
            Some(TlsMode::Require),
            Some(Authorities::new(vec![Vec::new()])),
        );
        assert!(matches!(
            refused,
            Err(ConnectionPolicyError::CaFileWithoutVerification)
        ));
    }

    #[test]
    fn each_written_mode_is_read() {
        assert_eq!("disable".parse(), Ok(TlsMode::Disable));
        assert_eq!("require".parse(), Ok(TlsMode::Require));
        assert_eq!("verify-full".parse(), Ok(TlsMode::VerifyFull));
        assert_eq!("prefer".parse::<TlsMode>(), Err(()));
    }

    /// What a first message offers: suites, groups, and the groups it sends a
    /// key in (RFC 8446, sections 4.1.2, 4.2.7 and 4.2.8).
    type Offer = [Vec<u16>; 3];

    fn read_offer(stream: &mut TcpStream) -> Offer {
        let mut head = [0; 5];
        stream.read_exact(&mut head).expect("a record");
        let mut hello = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        stream.read_exact(&mut hello).expect("a first message");
        let read = |at: usize| u16::from_be_bytes([hello[at], hello[at + 1]]);
        // Past what is of a fixed length, and the session.
        let mut at = 39 + usize::from(hello[38]);
        let suites_end = at + 2 + usize::from(read(at));
        // What says that a link may be renegotiated is no suite (RFC 5746).
        let suites = (at + 2..suites_end).step_by(2).map(read);
        let suites = suites.filter(|suite| *suite != 0xff).collect();
        at = suites_end + 1 + usize::from(hello[suites_end]) + 2;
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
        [suites, groups, keys]
    }

    /// Hears one first message and hangs up, once it accepted TLS as a
    /// database does when it is asked to.
    fn hear(as_database: bool) -> (u16, JoinHandle<Offer>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let heard = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a link");
            if as_database {
                stream.read_exact(&mut [0; 8]).expect("a request for TLS");
                stream.write_all(b"S").expect("an answer");
            }
            read_offer(&mut stream)
        });
        (port, heard)
    }

    /// What a link says first to a database.
    async fn offer_in(mode: TlsMode) -> Offer {
        let (port, heard) = hear(true);
        let link = format!("host=localhost hostaddr=127.0.0.1 port={port} user=saffui_app");
        let plan = plan_connection(&link, Some(mode), None).expect("a plan");
        assert!(plan.connect_directly().await.is_err(), "nothing answers");
        heard.join().expect("a first message")
    }

    /// What the library says first when nothing is asked of it.
    fn offer_unasked() -> Offer {
        let (port, heard) = hear(false);
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a link");
        let unasked = SslConnector::builder(SslMethod::tls()).expect("a connector");
        let met = unasked.build().connect("localhost", stream);
        assert!(met.is_err(), "nothing answers");
        heard.join().expect("a first message")
    }

    const SUITES: [u16; 6] = [0x1302, 0x1301, 0xc02c, 0xc030, 0xc02b, 0xc02f];
    const CURVES: [u16; 3] = [0x17, 0x18, 0x19];

    /// Before OpenSSL 3.5, the library knows no hybrid group.
    fn knows_hybrid() -> bool {
        openssl::version::number() >= 0x3050_0000
    }

    #[tokio::test]
    async fn a_strict_build_names_what_it_offers_a_database_and_another_leaves_it_to_the_library() {
        let expected = if !FIPS_STRICT {
            offer_unasked()
        } else if knows_hybrid() {
            let groups = [&[0x11ec, 0x11eb][..], &CURVES].concat();
            [SUITES.to_vec(), groups, vec![0x11ec, CURVES[0]]]
        } else {
            [SUITES.to_vec(), CURVES.to_vec(), vec![CURVES[0]]]
        };
        for mode in [TlsMode::Require, TlsMode::VerifyFull] {
            assert_eq!(offer_in(mode).await, expected, "{mode:?}");
        }
    }

    /// None is of TLS 1.2, nor of the 256 bits of level 5. The library reads
    /// the policy of the system once: each is tried in a process of its own.
    #[cfg(feature = "fips-strict")]
    #[tokio::test]
    async fn a_hybrid_group_is_offered_a_database_where_the_policy_of_the_system_admits_one() {
        const OWN: &str = "connect::tests::a_hybrid_group_is_offered_a_database_where_the_policy_of_the_system_admits_one";
        const POLICY: &str = "SAFFUI_TEST_POLICY";
        const LEVEL_4: &str = "CipherString = DEFAULT@SECLEVEL=4";
        const LEVEL_5: &str = "CipherString = DEFAULT@SECLEVEL=5";
        let Ok(policy) = std::env::var(POLICY) else {
            let path = std::env::temp_dir().join(format!("saffui-link-{}", std::process::id()));
            let closed = ["MaxProtocol = TLSv1.2", "Protocol = ALL,-TLSv1.3"];
            for policy in [closed[0], closed[1], LEVEL_4, LEVEL_5] {
                let sections = "openssl_conf = library\n[library]\nssl_conf = links\n[links]\n\
                                system_default = policy\n[policy]\n";
                std::fs::write(&path, format!("{sections}{policy}\n")).expect("a policy");
                let own = std::env::current_exe().expect("this process");
                let mut again = std::process::Command::new(own);
                again.args([OWN, "--exact"]).env(POLICY, policy);
                let ran = again.env("OPENSSL_CONF", &path).output();
                let told = String::from_utf8_lossy(&ran.expect("this test").stdout).into_owned();
                assert!(told.contains("1 passed"), "{policy}: {told}");
            }
            let _ = std::fs::remove_file(path);
            return;
        };
        let [_, groups, keys] = offer_in(TlsMode::Require).await;
        // Each policy is read: the groups its level leaves, or no key at all.
        let expected = match policy.as_str() {
            LEVEL_4 if knows_hybrid() => [vec![0x11ec, 0x11eb, 0x18, 0x19], vec![0x11ec]],
            LEVEL_4 => [vec![0x18, 0x19], vec![0x18]],
            LEVEL_5 => [vec![0x19], vec![0x19]],
            _ => [CURVES.to_vec(), Vec::new()],
        };
        assert_eq!([groups, keys], expected, "{policy}");
    }
}

//! How the database is reached. The connection string may carry a password:
//! it is read from the environment only, never from an option, and no error
//! here repeats it.

use std::path::Path;

use crypto::x509::{is_root, read_pem_certificates};
use pgcore::connect::{
    Authorities, ConnectionPlan, ConnectionPolicyError, TlsMode, plan_connection,
};
use pgcore::pool::PoolSettings;

use crate::config::files::{CERTIFICATES, CheckedFile, FileRefusal, open_checked};
use crate::config::serving::{Setting, Unreadable, resolve_setting};
use crate::config::trust::{MOST_CERTIFICATES, holds_certificates_alone};

/// The connection string of the role a node serves under.
pub(crate) const DATABASE_URL: &str = "SAFFUI_DATABASE_URL";
/// The connection string of the role that owns the schema, for `migrate`.
pub(crate) const MIGRATION_DATABASE_URL: &str = "SAFFUI_MIGRATION_DATABASE_URL";
/// The connection of the retention role, which purges what expired across
/// tenants and may do nothing else.
pub(crate) const RETENTION_DATABASE_URL: &str = "SAFFUI_RETENTION_DATABASE_URL";
/// `off` to serve without purging, said once and on purpose.
pub(crate) const RETENTION: &str = "SAFFUI_RETENTION";
/// The connection of the relay role, which sends what waits in the outbox
/// across tenants and may do nothing else.
pub(crate) const RELAY_DATABASE_URL: &str = "SAFFUI_RELAY_DATABASE_URL";
/// `off` to serve without relaying, said once and on purpose.
pub(crate) const RELAY: &str = "SAFFUI_RELAY";
pub(crate) const DATABASE_TLS_OPTION: &str = "--database-tls";
pub(crate) const DATABASE_TLS: &str = "SAFFUI_DATABASE_TLS";
/// Every authority a verified link to the database trusts.
pub(crate) const DATABASE_CA_FILE: &str = "SAFFUI_DATABASE_CA_FILE";

pub(crate) const DATABASE_POOL_SIZE: Setting<usize> = Setting {
    option: "--database-pool-size",
    variable: "SAFFUI_DATABASE_POOL_SIZE",
    default: 20,
};

#[derive(Debug, thiserror::Error)]
pub(crate) enum DatabaseSettingsError {
    #[error("{0} is required: the connection string of the database")]
    Missing(&'static str),
    #[error("{}: {:?} is not a TLS mode, expected disable, require or verify-full", .0.setting, .0.value)]
    UnreadableTlsMode(Unreadable),
    #[error("{}: {:?} is not a number of connections above zero", .0.setting, .0.value)]
    UnreadablePoolSize(Unreadable),
    #[error("{DATABASE_CA_FILE}: {0}")]
    CaFile(FileRefusal),
    #[error(
        "{DATABASE_CA_FILE}: the file it names holds no certificate, or one that cannot be read"
    )]
    NoCertificate,
    #[error("{DATABASE_CA_FILE}: the file it names holds something else than certificates")]
    NotCertificatesAlone,
    #[error(
        "{DATABASE_CA_FILE}: the file it names holds more than {MOST_CERTIFICATES} certificates"
    )]
    TooManyCertificates,
    #[error("{DATABASE_CA_FILE}: the file it names holds no root, a certificate issued by itself")]
    NoRoot,
    #[error("{variable}: {source}")]
    Policy {
        variable: &'static str,
        source: ConnectionPolicyError,
    },
}

/// Reads the authorities the CA file holds.
pub(crate) fn resolve_database_authorities(
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<Option<Authorities>, DatabaseSettingsError> {
    let Some(path) = read_variable(DATABASE_CA_FILE) else {
        return Ok(None);
    };
    let pem = open_checked(Path::new(&path), &CERTIFICATES)
        .and_then(CheckedFile::read_bounded)
        .map_err(DatabaseSettingsError::CaFile)?;
    let certificates = read_pem_certificates(&pem).ok_or(DatabaseSettingsError::NoCertificate)?;
    if !holds_certificates_alone(&pem, &certificates) {
        return Err(DatabaseSettingsError::NotCertificatesAlone);
    }
    if certificates.len() > MOST_CERTIFICATES {
        return Err(DatabaseSettingsError::TooManyCertificates);
    }
    // Without a root no chain ends there: every link would fail at its handshake.
    if !certificates.iter().any(|der| is_root(der)) {
        return Err(DatabaseSettingsError::NoRoot);
    }
    Ok(Some(Authorities::new(certificates)))
}

/// Resolves the connection named by `url_variable` under the one policy.
pub(crate) fn resolve_connection(
    url_variable: &'static str,
    tls_option: Option<&str>,
    authorities: Option<&Authorities>,
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<ConnectionPlan, DatabaseSettingsError> {
    let url = read_variable(url_variable).ok_or(DatabaseSettingsError::Missing(url_variable))?;
    let tls_mode = match tls_option {
        Some(value) => Some((DATABASE_TLS_OPTION, value.to_owned())),
        None => read_variable(DATABASE_TLS).map(|value| (DATABASE_TLS, value)),
    }
    .map(|(setting, value)| {
        value
            .parse::<TlsMode>()
            .map_err(|()| DatabaseSettingsError::UnreadableTlsMode(Unreadable { setting, value }))
    })
    .transpose()?;
    plan_connection(&url, tls_mode, authorities.cloned())
        .map(|plan| plan.named("saffui"))
        .map_err(|source| DatabaseSettingsError::Policy {
            variable: url_variable,
            source,
        })
}

pub(crate) fn resolve_pool_settings(
    pool_size_option: Option<&str>,
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<PoolSettings, DatabaseSettingsError> {
    let max_size = resolve_setting(&DATABASE_POOL_SIZE, pool_size_option, read_variable)
        .map_err(DatabaseSettingsError::UnreadablePoolSize)?;
    if max_size == 0 {
        return Err(DatabaseSettingsError::UnreadablePoolSize(Unreadable {
            setting: DATABASE_POOL_SIZE.variable,
            value: "0".to_owned(),
        }));
    }
    Ok(PoolSettings {
        max_size,
        ..PoolSettings::default()
    })
}

/// Whether a node purges what expired, and under which link.
#[derive(Debug)]
pub(crate) enum RetentionPlan {
    Purge(Box<ConnectionPlan>),
    Off,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum RetentionSettingError {
    #[error(
        "{RETENTION_DATABASE_URL} is required: a node purges what expired under the retention role. {RETENTION}=off serves without purging"
    )]
    Missing,
    #[error("{RETENTION}: expected on or off")]
    Unreadable,
    #[error(transparent)]
    Database(DatabaseSettingsError),
}

/// Reads whether a node purges. Unsaid, it must: a node that purges nothing
/// lets anyone fill the database with requests that never go. Off is said
/// in so many words, and wins over a link that is also given.
pub(crate) fn resolve_retention(
    tls_option: Option<&str>,
    authorities: Option<&Authorities>,
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<RetentionPlan, RetentionSettingError> {
    match read_variable(RETENTION).as_deref() {
        Some("off") => Ok(RetentionPlan::Off),
        Some("on") | None => {
            if read_variable(RETENTION_DATABASE_URL).is_none() {
                return Err(RetentionSettingError::Missing);
            }
            resolve_connection(
                RETENTION_DATABASE_URL,
                tls_option,
                authorities,
                read_variable,
            )
            .map(|plan| RetentionPlan::Purge(Box::new(plan)))
            .map_err(RetentionSettingError::Database)
        }
        Some(_) => Err(RetentionSettingError::Unreadable),
    }
}

/// Whether a node sends what waits in the outbox and to webhooks, and under
/// which link.
#[derive(Debug)]
pub(crate) enum RelayPlan {
    Relay(Box<ConnectionPlan>),
    Off,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum RelaySettingError {
    #[error(
        "{RELAY_DATABASE_URL} is required: a node sends what waits in the outbox, and to webhooks, under the relay role. {RELAY}=off serves without relaying"
    )]
    Missing,
    #[error("{RELAY}: expected on or off")]
    Unreadable,
    #[error(transparent)]
    Database(DatabaseSettingsError),
}

/// Reads whether a node relays. Unsaid, it must: a node that does not leaves
/// every message to the others, and nobody tells when there is none. Off is
/// said in so many words, and wins over a link that is also given.
pub(crate) fn resolve_relay(
    tls_option: Option<&str>,
    authorities: Option<&Authorities>,
    read_variable: impl Fn(&str) -> Option<String>,
) -> Result<RelayPlan, RelaySettingError> {
    match read_variable(RELAY).as_deref() {
        Some("off") => Ok(RelayPlan::Off),
        Some("on") | None => {
            if read_variable(RELAY_DATABASE_URL).is_none() {
                return Err(RelaySettingError::Missing);
            }
            resolve_connection(RELAY_DATABASE_URL, tls_option, authorities, read_variable)
                .map(|plan| RelayPlan::Relay(Box::new(plan)))
                .map_err(RelaySettingError::Database)
        }
        Some(_) => Err(RelaySettingError::Unreadable),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::thread;
    use std::time::{Duration, Instant};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use crypto::adapters::soft_server::{Certified, Intermediate, SoftAuthority, Speech};
    use crypto::jose::jwk::alg::ec::EcKeyPair;
    use crypto::jose::jwk::{KeyPair, P_256};
    use crypto::provider::{PrivateKey, PublicKey};
    use crypto::x509::{Certifying, certify_key};
    use pgcore::connect::ConnectionPlan;

    use super::{
        DATABASE_CA_FILE, DATABASE_URL, DatabaseSettingsError, resolve_connection,
        resolve_database_authorities, resolve_pool_settings,
    };
    use crate::config::files::{FileRefusal, Flaw};

    /// Longer than a handshake on this machine takes, so that a hang fails.
    pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

    fn only(name: &'static str, value: &'static str) -> impl Fn(&str) -> Option<String> {
        move |asked| (asked == name).then(|| value.to_owned())
    }

    #[test]
    fn a_missing_connection_string_is_named_by_its_variable() {
        let missing = resolve_connection(DATABASE_URL, None, None, |_| None);
        assert!(matches!(
            missing,
            Err(DatabaseSettingsError::Missing("SAFFUI_DATABASE_URL"))
        ));
    }

    #[test]
    fn a_refusal_of_the_policy_never_repeats_the_connection_string() {
        let secret = "host=db.internal user=saffui_app password=hunter2";
        let refused = resolve_connection(DATABASE_URL, None, None, only(DATABASE_URL, secret))
            .expect_err("a remote host without a TLS mode");

        let told = refused.to_string();
        assert!(told.contains("SAFFUI_DATABASE_URL"), "{told}");
        assert!(!told.contains("hunter2"), "{told}");
    }

    #[test]
    fn an_unknown_tls_mode_is_named_with_where_it_was_read() {
        let refused = resolve_connection(
            DATABASE_URL,
            Some("prefer"),
            None,
            only(DATABASE_URL, "host=127.0.0.1"),
        )
        .expect_err("a mode that is not one of the three");

        assert_eq!(
            refused.to_string(),
            "--database-tls: \"prefer\" is not a TLS mode, expected disable, require or verify-full"
        );
    }

    #[test]
    fn a_pool_of_zero_connections_is_refused() {
        assert!(resolve_pool_settings(Some("0"), |_| None).is_err());
        assert_eq!(
            resolve_pool_settings(None, |_| None)
                .map(|pool| pool.max_size)
                .ok(),
            Some(20)
        );
    }

    #[test]
    fn a_node_purges_unless_told_off_in_so_many_words() {
        use super::{
            RETENTION, RETENTION_DATABASE_URL, RetentionPlan, RetentionSettingError,
            resolve_retention,
        };

        let read = |retention: Option<&'static str>, link: Option<&'static str>| {
            resolve_retention(None, None, move |name| match name {
                RETENTION => retention.map(str::to_owned),
                RETENTION_DATABASE_URL => link.map(str::to_owned),
                _ => None,
            })
        };
        let link = Some("host=127.0.0.1 user=saffui_retention dbname=saffui");

        assert!(matches!(
            read(None, None),
            Err(RetentionSettingError::Missing)
        ));
        assert!(matches!(
            read(Some("on"), None),
            Err(RetentionSettingError::Missing)
        ));
        assert!(matches!(read(None, link), Ok(RetentionPlan::Purge(_))));
        assert!(matches!(read(Some("off"), None), Ok(RetentionPlan::Off)));
        assert!(matches!(read(Some("off"), link), Ok(RetentionPlan::Off)));
        assert!(matches!(
            read(Some("no"), link),
            Err(RetentionSettingError::Unreadable)
        ));
    }

    #[test]
    fn a_node_relays_unless_told_off_in_so_many_words() {
        use super::{RELAY, RELAY_DATABASE_URL, RelayPlan, RelaySettingError, resolve_relay};

        let read = |relay: Option<&'static str>, link: Option<&'static str>| {
            resolve_relay(None, None, move |name| match name {
                RELAY => relay.map(str::to_owned),
                RELAY_DATABASE_URL => link.map(str::to_owned),
                _ => None,
            })
        };
        let link = Some("host=127.0.0.1 user=saffui_relay dbname=saffui");

        assert!(matches!(read(None, None), Err(RelaySettingError::Missing)));
        assert!(matches!(
            read(Some("on"), None),
            Err(RelaySettingError::Missing)
        ));
        assert!(matches!(read(None, link), Ok(RelayPlan::Relay(_))));
        assert!(matches!(read(Some("on"), link), Ok(RelayPlan::Relay(_))));
        assert!(matches!(read(Some("off"), None), Ok(RelayPlan::Off)));
        assert!(matches!(read(Some("off"), link), Ok(RelayPlan::Off)));
        for unreadable in ["no", "OFF", ""] {
            assert!(
                matches!(
                    read(Some(unreadable), link),
                    Err(RelaySettingError::Unreadable)
                ),
                "{unreadable:?}"
            );
        }
        let refused = read(None, Some("host=db.internal password=hunter2"))
            .expect_err("a remote host without a TLS mode");
        let told = refused.to_string();
        assert!(told.contains("SAFFUI_RELAY_DATABASE_URL"), "{told}");
        assert!(!told.contains("hunter2"), "{told}");
    }

    /// A CA file of a test, removed with it.
    pub(crate) struct CaFile(pub(crate) PathBuf);

    impl CaFile {
        pub(crate) fn write(content: &[u8], mode: u32) -> Self {
            static WRITTEN: AtomicU32 = AtomicU32::new(0);
            let number = WRITTEN.fetch_add(1, Ordering::Relaxed);
            let name = format!("saffui-database-ca-{}-{number}.pem", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::write(&path, content).expect("a file");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("a mode");
            Self(path)
        }

        /// The authorities it holds, and a verified link to a database on `port`.
        fn resolve(&self, port: u16) -> Result<ConnectionPlan, DatabaseSettingsError> {
            let link = format!("host=localhost hostaddr=127.0.0.1 port={port} user=saffui");
            let read = |name: &str| match name {
                DATABASE_URL => Some(link.clone()),
                DATABASE_CA_FILE => Some(self.0.display().to_string()),
                _ => None,
            };
            let authorities = resolve_database_authorities(read)?;
            resolve_connection(
                DATABASE_URL,
                Some("verify-full"),
                authorities.as_ref(),
                read,
            )
        }
    }

    impl Drop for CaFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    /// Answers `links` links as a database that speaks TLS does, under a
    /// certificate `authority` issued, and tells of each whether its handshake ended.
    pub(crate) fn answer_as_a_database(
        authority: &SoftAuthority,
        links: usize,
    ) -> (u16, Receiver<bool>) {
        let server = authority.certify(&Certified::by_names(&["localhost"]), Speech::Tls13);
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("an address").port();
        let (tell, told) = mpsc::channel();
        thread::spawn(move || {
            for stream in listener.incoming().take(links) {
                let mut stream = stream.expect("a link");
                // The request for TLS takes eight bytes, and `S` accepts it.
                let mut request = [0; 8];
                stream.read_exact(&mut request).expect("a request for TLS");
                stream.write_all(b"S").expect("an answer");
                let _ = tell.send(server.accept(stream).is_ok());
            }
        });
        (port, told)
    }

    #[tokio::test]
    async fn a_verified_link_trusts_the_authorities_of_the_ca_file_it_names() {
        let [named, other] = ["named", "other"].map(SoftAuthority::make);
        let ca_file = CaFile::write(&named.write_pem(), 0o644);
        for (serving, ended) in [(&named, true), (&other, false)] {
            let (port, told) = answer_as_a_database(serving, 1);
            let plan = ca_file.resolve(port).expect("a plan");

            let _ = plan.connect_directly().await;

            assert_eq!(told.recv_timeout(PATIENCE), Ok(ended));
        }
    }

    #[tokio::test]
    async fn retention_and_relay_trust_the_authorities_of_the_ca_file() {
        use super::{
            RELAY_DATABASE_URL, RETENTION_DATABASE_URL, RelayPlan, RetentionPlan, resolve_relay,
            resolve_retention,
        };

        let named = SoftAuthority::make("named");
        let ca_file = CaFile::write(&named.write_pem(), 0o644);
        let (port, told) = answer_as_a_database(&named, 2);
        let link = format!("host=localhost hostaddr=127.0.0.1 port={port} user=saffui");
        let read = |name: &str| match name {
            DATABASE_CA_FILE => Some(ca_file.0.display().to_string()),
            RETENTION_DATABASE_URL | RELAY_DATABASE_URL => Some(link.clone()),
            _ => None,
        };
        let authorities = resolve_database_authorities(read).expect("the authorities");
        let (tls, authorities) = (Some("verify-full"), authorities.as_ref());

        let retention = resolve_retention(tls, authorities, read);
        let relay = resolve_relay(tls, authorities, read);

        let (Ok(RetentionPlan::Purge(retention)), Ok(RelayPlan::Relay(relay))) = (retention, relay)
        else {
            panic!("a link to purge under and one to relay under");
        };
        for (plan, what) in [(retention, "retention"), (relay, "relay")] {
            let _ = plan.connect_directly().await;
            assert_eq!(told.recv_timeout(PATIENCE), Ok(true), "{what}");
        }
    }

    #[tokio::test]
    async fn the_ca_file_is_judged_with_the_plan() {
        let named = SoftAuthority::make("named");
        let ca_file = CaFile::write(&named.write_pem(), 0o644);
        let (port, told) = answer_as_a_database(&named, 2);
        let plan = ca_file.resolve(port).expect("a plan");

        drop(ca_file);

        for _ in 0..2 {
            let _ = plan.connect_directly().await;
            assert_eq!(told.recv_timeout(PATIENCE), Ok(true));
        }
    }

    /// Set in the process a test runs again in, to the file its `SSL_CERT_FILE` names.
    const AGAIN: &str = "SAFFUI_TEST_CERTIFICATE_FILE";

    /// Runs a test again, in a process of its own whose `SSL_CERT_FILE` names a
    /// file the test writes: the library reads the variable of its process.
    fn run_again_with_a_certificate_file(test: &str) {
        let name = format!("saffui-database-library-{}.pem", std::process::id());
        let path = std::env::temp_dir().join(name);
        let own = std::env::current_exe().expect("this process");
        let mut again = Command::new(own)
            .args([test, "--exact"])
            .env("SSL_CERT_FILE", &path)
            .env(AGAIN, &path)
            .stdout(Stdio::piped())
            .spawn()
            .expect("this test, again");
        let deadline = Instant::now() + 3 * PATIENCE;
        while again.try_wait().expect("a process").is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let _ = again.kill();
        let ran = again.wait_with_output().expect("what it said");
        let _ = fs::remove_file(&path);
        let told = String::from_utf8_lossy(&ran.stdout).into_owned();
        assert!(told.contains("1 passed"), "{told}");
    }

    #[tokio::test]
    async fn the_links_of_a_plan_keep_their_authorities_when_the_file_goes() {
        const OWN: &str = "config::database::tests::the_links_of_a_plan_keep_their_authorities_when_the_file_goes";
        let Some(path) = std::env::var_os(AGAIN).map(PathBuf::from) else {
            return run_again_with_a_certificate_file(OWN);
        };
        assert_eq!(std::env::var_os("SSL_CERT_FILE"), Some(path.clone().into()));
        let told_of = SoftAuthority::make("told of");
        fs::write(&path, told_of.write_pem()).expect("a file of authorities");
        let (port, told) = answer_as_a_database(&told_of, 2);
        let link = format!("host=localhost hostaddr=127.0.0.1 port={port} user=saffui");
        let read = |name: &str| (name == DATABASE_URL).then(|| link.clone());
        let plan = resolve_connection(DATABASE_URL, Some("verify-full"), None, read);
        let plan = plan.expect("a plan");

        fs::remove_file(&path).expect("the file goes");
        let _ = plan.connect_directly().await;
        assert_eq!(told.recv_timeout(PATIENCE), Ok(true), "the file gone");

        let made = Command::new("mkfifo").arg(&path).status();
        assert!(made.is_ok_and(|made| made.success()), "a pipe");
        let _ = plan.connect_directly().await;
        let _ = fs::remove_file(&path);
        assert_eq!(told.recv_timeout(PATIENCE), Ok(true), "a pipe in its place");
    }

    #[test]
    fn a_ca_file_others_may_write_or_that_holds_other_than_certificates_or_no_root_is_refused() {
        let named = SoftAuthority::make("named");
        let pem = named.write_pem();
        let writable = CaFile::write(&pem, 0o664);
        let told = writable.0.display().to_string();
        let flaw = Flaw::Writable;
        assert!(matches!(
            writable.resolve(5432),
            Err(DatabaseSettingsError::CaFile(refusal)) if refusal == FileRefusal::Judged { told, flaw }
        ));
        let empty = CaFile::write(b"", 0o644);
        assert!(matches!(
            empty.resolve(5432),
            Err(DatabaseSettingsError::NoCertificate)
        ));
        let many = CaFile::write(&pem.repeat(101), 0o644);
        assert!(matches!(
            many.resolve(5432),
            Err(DatabaseSettingsError::TooManyCertificates)
        ));
        let key = named.write_key_pem();
        for content in [[&pem[..], &key].concat(), [&key[..], &pem].concat()] {
            assert!(matches!(
                CaFile::write(&content, 0o644).resolve(5432),
                Err(DatabaseSettingsError::NotCertificatesAlone)
            ));
        }
        let under = named
            .certify_authority("under", Intermediate::Sound)
            .write_pem();
        assert!(matches!(
            CaFile::write(&under, 0o644).resolve(5432),
            Err(DatabaseSettingsError::NoRoot)
        ));
        let chain = CaFile::write(&[&under[..], &pem].concat(), 0o644);
        assert!(chain.resolve(5432).is_ok(), "a root among them");
    }

    /// A certificate as a PEM file holds it, in lines of 64 characters.
    fn write_pem(der: &[u8]) -> Vec<u8> {
        let encoded = STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).expect("base64"));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem.into_bytes()
    }

    #[tokio::test]
    async fn a_root_whose_own_signature_does_not_hold_is_admitted_and_ends_a_chain() {
        let named = SoftAuthority::make("named");
        let mut der = named.write_der();
        *der.last_mut().expect("a signature") ^= 1;
        let ca_file = CaFile::write(&write_pem(&der), 0o644);
        let (port, told) = answer_as_a_database(&named, 1);
        let plan = ca_file.resolve(port).expect("a root among them");

        let _ = plan.connect_directly().await;

        assert_eq!(
            told.recv_timeout(PATIENCE),
            Ok(true),
            "the chain ends at it"
        );
    }

    #[test]
    fn a_certificate_in_its_own_name_whose_identifiers_name_another_key_is_no_root() {
        let certify = |pair: &EcKeyPair, under: Option<&[u8]>| {
            let subject_key = PublicKey::from_der(pair.to_der_public_key());
            let issuer_key = PrivateKey::from_der(pair.to_der_private_key());
            certify_key(&Certifying {
                subject_key: &subject_key,
                subject_name: "root",
                issuer_certificate: under,
                issuer_key: &issuer_key,
                serial: &[1],
                not_before: 1_789_372_800,
                not_after: 2_104_992_000,
                authority: true,
                revocation_list: None,
            })
            .expect("a certificate")
        };
        let [own, other] = [(); 2].map(|()| EcKeyPair::generate(P_256).expect("a key"));
        let named_by_other = certify(&own, Some(&certify(&other, None)));
        assert!(matches!(
            CaFile::write(&write_pem(&named_by_other), 0o644).resolve(5432),
            Err(DatabaseSettingsError::NoRoot)
        ));
    }
}

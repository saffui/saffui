//! What a client is told of a person: who they are, and which of their
//! sessions a token comes from. A public client is told the person and the
//! session themselves. A pairwise client is told a subject of its sector
//! alone (OpenID Connect Core 1.0, section 8), and a session identifier of
//! its own, so that two clients cannot match the person they serve.

use serde_json::Value;
use uuid::{Builder, Uuid};

use super::{is_loopback_host, read_redirect_host};
use crate::error::{ErrorCode, Failure};
use crate::events::webhooks::target::Destination;
use crate::login::session::{Session, SessionKind};
use crate::ports::crypto::Digester;
use crate::ports::transport::ServerName;
use crate::secret::Secret;
use crate::settings::PublicOrigin;
use crate::tenancy::RealmScope;

/// What sets the input of a subject apart from any other the secret of the
/// realm would ever key.
const PAIRWISE_SUBJECT_USE: u8 = 0x01;

/// The longest sector: a name of the DNS, as the schema bounds it.
const LONGEST_SECTOR: usize = 253;

/// The most addresses the document of a sector may list.
const MOST_SECTOR_REDIRECTS: usize = 500;

/// The host a pairwise client is given its subjects in: in lower case and
/// without a final dot, neither an address nor a name of this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sector(String);

impl Sector {
    /// Reads a host as a sector, as the schema checks it. A host whose last
    /// label is a number, in decimal or in hexadecimal, is read by a browser
    /// as an address (URL Standard, section 3.5): it is never a sector.
    #[must_use]
    pub fn read_host(host: &str) -> Option<Self> {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let named = (1..=LONGEST_SECTOR).contains(&host.len())
            && host.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
            && !host.starts_with(['.', '-'])
            && !host.ends_with(['.', '-']);
        let last = host.rsplit('.').next().unwrap_or_default();
        let address = last.bytes().all(|byte| byte.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        (named && !address && !is_loopback_host(&host)).then_some(Self(host))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How a client is told who a person is. Chosen when the client is made,
/// and never changed: another subject would lose it every account it keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectType {
    /// The identifier of the person, the same for every client.
    Public,
    /// A subject of its sector alone.
    Pairwise(Sector),
}

impl SubjectType {
    /// The name OpenID Connect gives it.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Pairwise(_) => "pairwise",
        }
    }

    /// The type a sector kept for a client says: none, a public client.
    #[must_use]
    pub fn read_kept(sector: Option<&str>) -> Option<Self> {
        match sector {
            None => Some(Self::Public),
            Some(sector) => Sector::read_host(sector)
                .filter(|read| read.as_str() == sector)
                .map(Self::Pairwise),
        }
    }

    #[must_use]
    pub fn sector(&self) -> Option<&Sector> {
        match self {
            Self::Public => None,
            Self::Pairwise(sector) => Some(sector),
        }
    }
}

/// What a client asks of its subjects when it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WantedSubject<'a> {
    Public,
    /// Its sector is the host of the document at `sector_identifier_uri`,
    /// or else the one host of its redirect URIs.
    Pairwise {
        sector_identifier_uri: Option<&'a str>,
    },
}

impl<'a> WantedSubject<'a> {
    /// The document of its sector a pairwise client names, if any.
    #[must_use]
    pub fn read_document(self) -> Option<&'a str> {
        match self {
            Self::Public => None,
            Self::Pairwise {
                sector_identifier_uri,
            } => sector_identifier_uri,
        }
    }
}

/// Reads what a client asks of its subjects, by the names of OpenID Connect
/// Registration 1.0, section 2: public unless it says pairwise, and the
/// document of a sector for a pairwise client alone.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`] naming the member at fault.
pub fn read_wanted_subject<'a>(
    subject_type: Option<&str>,
    sector_identifier_uri: Option<&'a str>,
) -> Result<WantedSubject<'a>, Failure> {
    let refuse = |member| Failure::with_detail(ErrorCode::ClientMetadataInvalid, member);
    match (subject_type, sector_identifier_uri) {
        (None | Some("public"), None) => Ok(WantedSubject::Public),
        (Some("pairwise"), sector_identifier_uri) => Ok(WantedSubject::Pairwise {
            sector_identifier_uri,
        }),
        (None | Some("public"), Some(_)) => Err(refuse("sector_identifier_uri")),
        (Some(_), _) => Err(refuse("subject_type")),
    }
}

/// Chooses the subjects of a client that signs people in, from what it asked
/// (OpenID Connect Core 1.0, section 8.1). Its sector is the host of its
/// document when it names one, as the reader of the document reaches it;
/// else the one host its redirect URIs share. Several hosts without a
/// document, an address, a name of this machine, and the host of this
/// deployment, whose pages every client sends people to, are refused.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`], naming `subject_type` for a
/// client that signs nobody in, `sector_identifier_uri` otherwise.
pub(crate) fn choose_subject_type(
    wanted: WantedSubject<'_>,
    redirect_uris: &[String],
    origin: &PublicOrigin,
) -> Result<SubjectType, Failure> {
    let WantedSubject::Pairwise {
        sector_identifier_uri,
    } = wanted
    else {
        return Ok(SubjectType::Public);
    };
    if redirect_uris.is_empty() {
        return Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "subject_type",
        ));
    }
    let refused =
        || Failure::with_detail(ErrorCode::ClientMetadataInvalid, "sector_identifier_uri");
    let sector = if let Some(uri) = sector_identifier_uri {
        match Destination::parse(uri).map(|destination| destination.host) {
            Some(ServerName::Name(name)) => Sector::read_host(name.as_str()),
            _ => None,
        }
    } else {
        let mut hosts = redirect_uris
            .iter()
            .map(|uri| Sector::read_host(read_redirect_host(uri)));
        let first = hosts.next().flatten();
        if hosts.all(|host| host == first) {
            first
        } else {
            None
        }
    }
    .ok_or_else(refused)?;
    if Sector::read_host(read_redirect_host(origin.as_str())).as_ref() == Some(&sector) {
        return Err(refused());
    }
    Ok(SubjectType::Pairwise(sector))
}

/// Whether the document of a sector lists each of `redirect_uris`, written
/// byte for byte: a JSON array of 1 to [`MOST_SECTOR_REDIRECTS`] strings.
#[must_use]
pub(crate) fn check_sector_redirects(document: &[u8], redirect_uris: &[String]) -> bool {
    let Ok(Value::Array(listed)) = serde_json::from_slice::<Value>(document) else {
        return false;
    };
    let listed: Option<Vec<&str>> = listed.iter().map(Value::as_str).collect();
    listed.is_some_and(|listed| {
        (1..=MOST_SECTOR_REDIRECTS).contains(&listed.len())
            && redirect_uris
                .iter()
                .all(|uri| listed.contains(&uri.as_str()))
    })
}

/// The subject a pairwise client of `sector` is told of `person`: the first
/// 16 bytes of an HMAC-SHA-256 under the secret of the realm, written as a
/// UUID of version 8 (RFC 9562, section 5.8). Never the identifier of a
/// person, which is of version 7, nor that of a client, which is never
/// written as a UUID. The sector is preceded by its length: no two inputs
/// run together.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the digester fails.
pub fn name_pairwise_subject(
    digester: &dyn Digester,
    secret: &Secret,
    scope: RealmScope,
    sector: &Sector,
    person: Uuid,
) -> Result<Uuid, Failure> {
    let length = u8::try_from(sector.0.len()).map_err(|_| Failure::new(ErrorCode::Internal))?;
    let mut input = Vec::with_capacity(50 + sector.0.len());
    input.push(PAIRWISE_SUBJECT_USE);
    input.extend_from_slice(scope.tenant().as_uuid().as_bytes());
    input.extend_from_slice(scope.realm().as_uuid().as_bytes());
    input.push(length);
    input.extend_from_slice(sector.0.as_bytes());
    input.extend_from_slice(person.as_bytes());
    let tag = digester.hmac_sha256(secret, &input).map_err(|_| {
        Failure::with_detail(
            ErrorCode::CryptoUnavailable,
            "a pairwise subject cannot be made",
        )
    })?;
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&tag[..16]);
    Ok(Builder::from_custom_bytes(bytes).into_uuid())
}

/// Who a person is to one client, and which session a token comes from, as
/// the client is told. Only [`name_seen_by`] makes one: no token of a person
/// is written from anything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenBy {
    subject: String,
    sid: Uuid,
}

impl SeenBy {
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    #[must_use]
    pub fn sid(&self) -> Uuid {
        self.sid
    }
}

/// The session identifier a client keeps of `session`: its own for a
/// browser session, as `kept` reads it; an offline session, which serves the
/// grant of one client, keeps its own for every client.
#[must_use]
pub(crate) fn choose_client_sid(session: &Session, kept: Option<Uuid>) -> Option<Uuid> {
    match session.kind {
        SessionKind::Browser => kept,
        SessionKind::Offline => Some(session.id),
    }
}

/// The session identifier a client of `subject_type` is told of `session`:
/// the session itself for a public client, its own for a pairwise one, and
/// none when the session kept none for it.
#[must_use]
pub(crate) fn name_sid_seen_by(
    subject_type: &SubjectType,
    session: Uuid,
    client_sid: Option<Uuid>,
) -> Option<Uuid> {
    match subject_type {
        SubjectType::Public => Some(session),
        SubjectType::Pairwise(_) => client_sid,
    }
}

/// Names `person` and the session `session` for a client of `subject_type`:
/// the two themselves for a public client; for a pairwise one, its subject
/// under `secret` and `client_sid`. Never the person nor the session in
/// place of what a pairwise client is to be told.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] for a pairwise client of a realm
/// whose secret is not opened, [`ErrorCode::SessionRequired`] for one the
/// session kept no identifier for.
pub(crate) fn name_seen_by(
    digester: &dyn Digester,
    secret: Option<&Secret>,
    scope: RealmScope,
    subject_type: &SubjectType,
    person: Uuid,
    session: Uuid,
    client_sid: Option<Uuid>,
) -> Result<SeenBy, Failure> {
    match subject_type {
        SubjectType::Public => Ok(SeenBy {
            subject: person.to_string(),
            sid: session,
        }),
        SubjectType::Pairwise(sector) => {
            let secret = secret.ok_or_else(|| {
                Failure::with_detail(
                    ErrorCode::CryptoUnavailable,
                    "the realm cannot name pairwise subjects",
                )
            })?;
            let sid = name_sid_seen_by(subject_type, session, client_sid)
                .ok_or(Failure::new(ErrorCode::SessionRequired))?;
            let subject = name_pairwise_subject(digester, secret, scope, sector, person)?;
            Ok(SeenBy {
                subject: subject.to_string(),
                sid,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenancy::{RealmId, TenantId};
    use crate::testkit::digest::WeakDigester;

    impl SeenBy {
        /// A subject and a session as a test names them.
        pub(crate) fn named(subject: Uuid, sid: Uuid) -> Self {
            Self {
                subject: subject.to_string(),
                sid,
            }
        }
    }

    fn scope(tenant: u128, realm: u128) -> RealmScope {
        RealmScope::bind(
            TenantId::from_uuid(Uuid::from_u128(tenant)),
            RealmId::from_uuid(Uuid::from_u128(realm)),
        )
    }

    fn sector(host: &str) -> Sector {
        Sector::read_host(host).expect("a sector")
    }

    fn name(secret: &[u8], scope: RealmScope, host: &str, person: u128) -> Uuid {
        let secret = Secret::new(secret.to_vec());
        name_pairwise_subject(
            &WeakDigester,
            &secret,
            scope,
            &sector(host),
            Uuid::from_u128(person),
        )
        .expect("a subject")
    }

    #[test]
    fn a_pairwise_subject_depends_on_each_of_its_inputs_and_nothing_else() {
        let one = name(b"secret", scope(1, 2), "app.example", 7);
        assert_eq!(one, name(b"secret", scope(1, 2), "app.example", 7));
        assert_eq!(one.get_version_num(), 8);
        assert_eq!(one.get_variant(), uuid::Variant::RFC4122);
        assert_ne!(one, Uuid::from_u128(7));
        for other in [
            name(b"another", scope(1, 2), "app.example", 7),
            name(b"secret", scope(3, 2), "app.example", 7),
            name(b"secret", scope(1, 3), "app.example", 7),
            name(b"secret", scope(1, 2), "other.example", 7),
            name(b"secret", scope(1, 2), "app.example", 8),
        ] {
            assert_ne!(one, other);
        }
    }

    fn origin() -> PublicOrigin {
        PublicOrigin::parse("https://id.example").expect("an origin")
    }

    fn uris(all: &[&str]) -> Vec<String> {
        all.iter().map(|uri| (*uri).to_owned()).collect()
    }

    fn choose(wanted: WantedSubject<'_>, redirect_uris: &[&str]) -> Result<SubjectType, Failure> {
        choose_subject_type(wanted, &uris(redirect_uris), &origin())
    }

    const PAIRWISE: WantedSubject<'static> = WantedSubject::Pairwise {
        sector_identifier_uri: None,
    };

    fn refused_naming(member: &str) -> Result<SubjectType, Failure> {
        Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            member,
        ))
    }

    #[test]
    fn the_sector_is_the_one_host_of_the_redirect_uris_in_one_spelling() {
        let chosen = choose(
            PAIRWISE,
            &["https://App.Example./a", "https://app.example:8443/b"],
        );
        assert_eq!(chosen, Ok(SubjectType::Pairwise(sector("app.example"))));
        assert_eq!(
            choose(WantedSubject::Public, &["https://a.example/"]),
            Ok(SubjectType::Public)
        );
    }

    #[test]
    fn a_sector_is_refused_where_it_would_be_shared() {
        let refused = refused_naming("sector_identifier_uri");
        for redirect_uris in [
            &["https://a.example/", "https://b.example/"][..],
            &["http://127.0.0.1:8080/cb"],
            &["http://localhost:8080/cb"],
            &["https://192.0.2.7/cb"],
            &["https://[2001:db8::1]/cb"],
            &["https://id.example/elsewhere"],
        ] {
            assert_eq!(
                choose(PAIRWISE, redirect_uris),
                refused,
                "{redirect_uris:?}"
            );
        }
        assert_eq!(choose(PAIRWISE, &[]), refused_naming("subject_type"));
        // The rule on its own: a URI with such a host is refused before.
        for host in ["0xc0000207", "docs.example.42"] {
            assert_eq!(Sector::read_host(host), None, "{host}");
        }
    }

    #[test]
    fn a_document_names_the_sector_by_the_host_it_is_read_from() {
        let documented = |uri| WantedSubject::Pairwise {
            sector_identifier_uri: Some(uri),
        };
        // Addresses of this machine, and of two hosts: the document says
        // they are of one sector.
        let redirect_uris = &["http://127.0.0.1:8080/cb", "https://b.example/cb"][..];
        assert_eq!(
            choose(
                documented("https://Docs.Example:8443/s.json"),
                redirect_uris
            ),
            Ok(SubjectType::Pairwise(sector("docs.example")))
        );
        let refused = refused_naming("sector_identifier_uri");
        for uri in [
            "http://docs.example/s.json",
            "https://192.0.2.7/s.json",
            "https://localhost/s.json",
            "https://ID.example/s.json",
            "not a url",
        ] {
            assert_eq!(choose(documented(uri), redirect_uris), refused, "{uri}");
        }
    }

    #[test]
    fn a_document_lists_each_redirect_uri_as_it_is_written() {
        let redirect_uris = uris(&["https://a.example/cb", "https://b.example/cb"]);
        let check = |document: &str| check_sector_redirects(document.as_bytes(), &redirect_uris);
        assert!(check(
            r#"["https://b.example/cb", "https://c.example/", "https://a.example/cb"]"#
        ));
        for refused in [
            r#"["https://a.example/cb"]"#,
            r#"["https://A.example/cb", "https://b.example/cb"]"#,
            r#"{"redirect_uris": ["https://a.example/cb", "https://b.example/cb"]}"#,
            r#"["https://a.example/cb", "https://b.example/cb", 7]"#,
            "[]",
            "",
        ] {
            assert!(!check(refused), "{refused}");
        }
        let mut long: Vec<String> = (0..499)
            .map(|at| format!("https://x.example/{at}"))
            .collect();
        long.extend(redirect_uris.iter().cloned());
        let too_long = serde_json::to_string(&long).expect("a document");
        assert!(!check(&too_long));
        long.remove(0);
        assert!(check(&serde_json::to_string(&long).expect("a document")));
    }

    #[test]
    fn nothing_is_named_for_a_pairwise_client_without_its_secret_or_its_sid() {
        let secret = Secret::new(b"secret".to_vec());
        let pairwise = SubjectType::Pairwise(sector("app.example"));
        let (person, session, at) = (Uuid::from_u128(7), Uuid::from_u128(70), scope(1, 2));
        let seen = |secret, sid| {
            let named = name_seen_by(&WeakDigester, secret, at, &pairwise, person, session, sid);
            named.map(|_| ()).map_err(|failure| failure.code)
        };
        let own = Some(Uuid::from_u128(700));
        assert_eq!(seen(Some(&secret), own), Ok(()));
        assert_eq!(seen(None, own), Err(ErrorCode::CryptoUnavailable));
        assert_eq!(seen(Some(&secret), None), Err(ErrorCode::SessionRequired));
    }
}

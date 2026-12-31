//! The clients of a realm: the applications and services allowed to ask it
//! for tokens.

pub mod assertion;
pub mod authenticate;
pub mod disable;
pub mod enable;
pub mod manage;
pub mod metadata;
pub mod published;
pub mod register;
pub mod registration;
pub mod store;
pub mod subject;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use time::OffsetDateTime;
use uuid::Uuid;

use self::subject::SubjectType;

use crate::authz::capability::Capability;
use crate::egress::admits_host;
use crate::error::{ErrorCode, Failure};
use crate::events::webhooks::target::Destination;
use crate::oidc::response::{ResponseType, write_frame_source};
use crate::ports::crypto::SignatureAlgorithm;
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::settings::{PublicOrigin, Settings};

/// How a client proves itself where it asks about tokens. The method it
/// registered is the only one it may prove itself with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthMethod {
    /// Its secret, in the Basic scheme of the `Authorization` header.
    ClientSecretBasic,
    /// Its secret, in the body of the form.
    ClientSecretPost,
    /// An assertion signed with its secret (RFC 7523).
    ClientSecretJwt,
    /// An assertion signed with a key it registered (RFC 7523).
    PrivateKeyJwt,
    /// Nothing: a public client only names itself.
    None,
}

impl ClientAuthMethod {
    pub const ALL: [Self; 5] = [
        Self::ClientSecretBasic,
        Self::ClientSecretPost,
        Self::ClientSecretJwt,
        Self::PrivateKeyJwt,
        Self::None,
    ];

    /// The name RFC 7591 gives it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::ClientSecretJwt => "client_secret_jwt",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::None => "none",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.name() == name)
    }

    /// Whether a client of this method keeps a secret: the two that present
    /// it, and the one that signs with it. Only they are given one, or a new
    /// one. Named one by one: a method added later keeps none until it says.
    #[must_use]
    pub fn keeps_secret(self) -> bool {
        match self {
            Self::ClientSecretBasic | Self::ClientSecretPost | Self::ClientSecretJwt => true,
            Self::PrivateKeyJwt | Self::None => false,
        }
    }
}

/// What signs an assertion or a request object of a client: its secret, or
/// one of its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssertionAlgorithm {
    /// HMAC with SHA-256, keyed by the secret.
    Hs256,
    Signed(SignatureAlgorithm),
}

impl AssertionAlgorithm {
    /// The name it has in the header of an assertion.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Signed(algorithm) => algorithm.name(),
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        if name == Self::Hs256.name() {
            return Some(Self::Hs256);
        }
        SignatureAlgorithm::parse(name).map(Self::Signed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a column of its own: a grant refused, a consent not asked, unless written"
)]
pub struct Client {
    /// The origins the frame of its realm answers it at, read from its
    /// redirect URIs when an administrator opted it in. None: never watched.
    pub session_origins: Option<Vec<String>>,
    pub id: Uuid,
    /// The public identifier, unique in its realm.
    pub client_id: String,
    pub name: String,
    /// How it proves itself. What it proves itself with is kept apart.
    pub auth_method: ClientAuthMethod,
    /// The one algorithm its assertions may be signed in, when it named one.
    pub auth_signing_alg: Option<AssertionAlgorithm>,
    /// A grant that is not written here is refused.
    pub allows_client_credentials: bool,
    pub allows_authorization_code: bool,
    /// Where a person may be sent back. Compared by exact equality: an empty
    /// list sends nobody anywhere.
    pub redirect_uris: Vec<String>,
    /// What it may ask the authorization endpoint to hand back, each named
    /// once. A client made before they were declared asks for a code alone.
    pub response_types: Vec<ResponseType>,
    /// Where a person may be sent after signing out, by exact equality too.
    pub post_logout_redirect_uris: Vec<String>,
    /// Where a browser loads it in a frame when a session it served ends.
    pub frontchannel_logout_uri: Option<String>,
    /// Where this server posts it a logout token when a session it served
    /// ends.
    pub backchannel_logout_uri: Option<String>,
    /// Where it publishes the keys it signs with, read by this node in place
    /// of keys the realm keeps.
    pub jwks_uri: Option<String>,
    /// Where it publishes request objects, each read only when a request
    /// names it exactly.
    pub request_uris: Vec<String>,
    /// Where another party may start a sign-in at the client (OpenID
    /// Connect Core 1.0, section 4). Kept and said back, never called.
    pub initiate_login_uri: Option<String>,
    /// How it is told who a person is. Written when it is made, never after.
    pub subject_type: SubjectType,
    /// Where the document of its sector was read when it was made.
    pub sector_identifier_uri: Option<String>,
    /// Each person is asked before the client gets a code in their name, and
    /// asked again for a scope they did not allow it.
    pub requires_consent: bool,
    /// The scopes the client may be given.
    pub scopes: Vec<String>,
    /// What the client may do on the administration plane of its realm.
    pub capabilities: Vec<Capability>,
    /// The algorithm of its identity tokens. None: the default of the realm.
    pub id_token_signed_response_alg: Option<SignatureAlgorithm>,
    /// The one algorithm its request objects are read in. None: it sends none.
    pub request_object_signing_alg: Option<AssertionAlgorithm>,
    /// Every request of the client is a request object (RFC 9101, 10.5).
    pub require_signed_request_object: bool,
    /// Every code of the client is bound to a verifier. Off for a
    /// confidential client alone, which answers for its `nonce` instead.
    pub require_pkce: bool,
    /// Every request of the client is one it pushed first (RFC 9126, 5).
    pub require_pushed_authorization_requests: bool,
    pub enabled: bool,
    /// Registered by itself through the protocol, vetted by nobody of the
    /// realm. Written when it is made, never after.
    pub self_registered: bool,
    pub created_at: OffsetDateTime,
}

impl Client {
    /// A public client keeps no secret and holds no key: it proves nothing.
    #[must_use]
    pub fn is_public(&self) -> bool {
        self.auth_method == ClientAuthMethod::None
    }

    /// Whether each code of the client is bound to a verifier. Read from its
    /// method too, whatever the column says: a client that proves nothing is
    /// never let off. One that registered itself is let off as its realm said.
    #[must_use]
    pub fn is_pkce_required(&self) -> bool {
        self.require_pkce || self.is_public()
    }
}

/// What a token of a client is worth now, read alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientStanding {
    pub enabled: bool,
    /// Registered by itself: nobody of the realm vetted it.
    pub self_registered: bool,
    /// How its tokens name a person and a session.
    pub subject_type: SubjectType,
}

/// What the realm keeps to check that a client is who it says, in the form
/// its method needs. It is read with the client by the one statement that
/// identifies it, and by no other, but for the public keys of one that is to
/// come back: a client read for anything else carries none of it.
// No `Debug` and no `Clone`: it is what a client proves itself with.
pub struct KeptProof {
    /// The digest of a secret the client presents. The secret itself is
    /// shown once, when it is made.
    pub secret_digest: Option<Vec<u8>>,
    /// A secret the client signs its assertions with, sealed for its row.
    pub sealed_secret: Option<Vec<u8>>,
    /// The public keys of a client that signs with a key, each written with
    /// the one algorithm it verifies in: for one that publishes them, the
    /// key read for the request at hand alone.
    pub jwks: Option<serde_json::Value>,
}

/// Checks a client identifier: 1 to 64 letters, digits, hyphens, dots or
/// underscores. No colon, so that it survives the Basic scheme unescaped.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientIdentifierInvalid`].
pub fn check_client_identifier(text: &str) -> Result<(), Failure> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
    // A token issued to a service names it as its subject. An identifier in
    // the shape of a person's would let a service be taken for that person.
    let shaped_as_a_person = Uuid::parse_str(text).is_ok();
    if (1..=64).contains(&text.len()) && text.bytes().all(allowed) && !shaped_as_a_person {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::ClientIdentifierInvalid))
    }
}

/// Checks a scope token as RFC 6749 writes it: printable ASCII, no space, no
/// quote, no backslash.
///
/// # Errors
///
/// Returns [`ErrorCode::ScopeInvalid`].
pub fn check_scope_token(text: &str) -> Result<(), Failure> {
    let allowed = |byte: u8| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e);
    if (1..=64).contains(&text.len()) && text.bytes().all(allowed) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::ScopeInvalid))
    }
}

/// An address a person is sent back to, as a browser reads it.
struct ReturnAddress<'a> {
    secure: bool,
    /// An IPv6 address without its brackets.
    host: &'a str,
    /// None when the address names none: the port of its scheme.
    port: Option<u16>,
    /// What follows the authority, up to the query.
    path: &'a str,
}

/// Reads an address a person is sent back to, or nothing for one a browser
/// could read otherwise than as it is written: ASCII as RFC 3986 writes it,
/// a host of letters, digits, dots, hyphens and underscores or an IPv6
/// address in brackets, and a port of digits. A backslash ends an authority
/// for a browser and for nothing else here, a percent sign in one is decoded
/// by a browser alone, and a name outside ASCII is written as its `xn--` form.
fn read_return_address(text: &str) -> Option<ReturnAddress<'_>> {
    let written_as_rfc_3986 =
        |byte: u8| byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte);
    if !text.bytes().all(written_as_rfc_3986) {
        return None;
    }
    let (secure, rest) = match text.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix("http://")?),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let path = rest[authority.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or_default();
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let (address, after) = literal.split_once(']')?;
        address.parse::<Ipv6Addr>().ok()?;
        (
            address,
            after.strip_prefix(':').or(after.is_empty().then_some(""))?,
        )
    } else {
        let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
        let named = |byte: u8| byte.is_ascii_alphanumeric() || b".-_".contains(&byte);
        if host.is_empty() || !host.bytes().all(named) || is_ipv4_written_otherwise(host) {
            return None;
        }
        (host, port)
    };
    let port = if port.is_empty() {
        None
    } else if port.bytes().all(|byte| byte.is_ascii_digit()) {
        Some(port.parse::<u16>().ok()?)
    } else {
        return None;
    };
    Some(ReturnAddress {
        secure,
        host,
        port,
        path,
    })
}

/// Whether a browser would read a host as an IPv4 address written otherwise
/// than with four decimal numbers: one whose last label is a number, as
/// `0x7f.1` or `2130706433`, is read as an address.
fn is_ipv4_written_otherwise(host: &str) -> bool {
    let last = host
        .strip_suffix('.')
        .unwrap_or(host)
        .rsplit('.')
        .next()
        .unwrap_or_default();
    let numeric = last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .get(..2)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x"));
    numeric && host.parse::<Ipv4Addr>().is_err()
}

/// The host of an address a person is sent back to, as
/// [`check_redirect_uri`] reads it: an IPv6 address without its brackets.
/// Empty for what it refuses.
#[must_use]
pub fn read_redirect_host(uri: &str) -> &str {
    read_return_address(uri).map_or("", |address| address.host)
}

/// Whether a host is this machine: an address sent back there reaches
/// whatever listens on it (RFC 8252, section 8.6). An address of loopback
/// however it is written, `127.0.0.0/8` whole, and `localhost` and every
/// name under it (RFC 6761, section 6.3), in any case and with or without
/// a final dot.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    if let Ok(address) = host.parse::<IpAddr>() {
        return address.to_canonical().is_loopback();
    }
    host.strip_suffix('.')
        .unwrap_or(host)
        .rsplit('.')
        .next()
        .is_some_and(|last| last.eq_ignore_ascii_case("localhost"))
}

/// Whether an address a person is sent back to is on `origin`: the same
/// scheme and host, on any port over https, since neither the cookies of
/// the deployment nor its check of `Origin` name one. Over http the origin
/// is this machine, where each port is an application of its own: the port
/// counts, a port left out being that of the scheme. A host is read in any
/// case, and with or without a final dot. What cannot be read is on no
/// origin.
#[must_use]
pub fn is_on_origin(uri: &str, origin: &PublicOrigin) -> bool {
    read_return_address(uri).is_some_and(|address| address.is_on(origin))
}

impl ReturnAddress<'_> {
    /// As [`is_on_origin`] tells.
    fn is_on(&self, origin: &PublicOrigin) -> bool {
        // Every public origin reads as an address: its grammar is narrower.
        let Some(ours) = read_return_address(origin.as_str()) else {
            return false;
        };
        let port =
            |read: &ReturnAddress<'_>| read.port.unwrap_or(if read.secure { 443 } else { 80 });
        let same_host = match (self.host.parse::<Ipv6Addr>(), ours.host.parse::<Ipv6Addr>()) {
            (Ok(one), Ok(other)) => one == other,
            _ => self
                .host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(ours.host.trim_end_matches('.')),
        };
        let same_port = ours.secure || port(self) == port(&ours);
        self.secure == ours.secure && same_port && same_host
    }

    /// Whether two addresses share their scheme, their host and their port,
    /// over https as over http: a port left out is that of the scheme. A
    /// host is read in any case and with or without a final dot, an IPv6
    /// address as an address.
    fn is_same_origin_as(&self, other: &ReturnAddress<'_>) -> bool {
        let port =
            |read: &ReturnAddress<'_>| read.port.unwrap_or(if read.secure { 443 } else { 80 });
        let same_host = match (
            self.host.parse::<Ipv6Addr>(),
            other.host.parse::<Ipv6Addr>(),
        ) {
            (Ok(one), Ok(another)) => one == another,
            _ => self
                .host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(other.host.trim_end_matches('.')),
        };
        self.secure == other.secure && port(self) == port(other) && same_host
    }
}

/// Whether an address leads to a page this deployment serves itself: on
/// `origin`, under `/realms/` or `/admin/`. A path that holds an escape or a
/// dot segment is counted as one: a browser resolves the segment, and the
/// router decodes the escape, before either reads the path.
#[must_use]
pub fn is_deployment_page(uri: &str, origin: &PublicOrigin) -> bool {
    let Some(address) = read_return_address(uri).filter(|address| address.is_on(origin)) else {
        return false;
    };
    let resolved_elsewhere = address.path.contains('%')
        || address
            .path
            .split('/')
            .any(|segment| matches!(segment, "." | ".."));
    let first = address.path.split('/').nth(1).unwrap_or_default();
    resolved_elsewhere
        || first.eq_ignore_ascii_case("realms")
        || first.eq_ignore_ascii_case("admin")
}

/// Checks a redirect URI at registration: an https URL, or an http URL of
/// this machine, without a fragment or credentials, whose host is the one
/// a browser reads. An address kept before this check is not judged again.
///
/// # Errors
///
/// Returns [`ErrorCode::RedirectUriInvalid`].
pub fn check_redirect_uri(text: &str) -> Result<(), Failure> {
    let fits = text.len() <= 2000
        && !text.contains('#')
        && read_return_address(text)
            .is_some_and(|address| address.secure || is_loopback_host(address.host));
    if fits {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RedirectUriInvalid))
    }
}

/// Checks where a client is loaded in a frame when a session it served ends
/// (OpenID Connect Front-Channel Logout 1.0, section 2): an address
/// [`check_redirect_uri`] takes, over http for a client that is not
/// `public` alone, on the scheme, the host and the port of one of its
/// `redirect_uris`, never on `origin`, that a `frame-src` names as it is
/// written and in no more than [`LONGEST_FRAME_SOURCE`] bytes, on a host the
/// DNS could hold, and whose query reads as a form that names neither `iss`
/// nor `sid`, which the frame adds.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`], naming the member.
pub fn check_frontchannel_logout_uri(
    text: &str,
    redirect_uris: &[String],
    public: bool,
    origin: &PublicOrigin,
) -> Result<(), Failure> {
    let refused =
        || Failure::with_detail(ErrorCode::ClientMetadataInvalid, "frontchannel_logout_uri");
    check_redirect_uri(text).map_err(|_| refused())?;
    let address = read_return_address(text).ok_or_else(refused)?;
    // The frame keeps its origin and runs scripts: on the origin of the page
    // that loads it, it could lift its own sandbox and act as the deployment.
    let fits = (address.secure || !public)
        && !address.is_on(origin)
        && write_frame_source(text).is_some_and(|source| is_frame_source_bounded(&source))
        && is_within_dns_lengths(address.host)
        && redirect_uris
            .iter()
            .filter_map(|uri| read_return_address(uri))
            .any(|registered| address.is_same_origin_as(&registered))
        && text
            .split_once('?')
            .is_none_or(|(_, query)| is_frontchannel_query(query));
    if fits { Ok(()) } else { Err(refused()) }
}

/// Checks where this server posts a client a logout token when a session it
/// served ends (OpenID Connect Back-Channel Logout 1.0, section 2.2), as the
/// URL of a webhook is checked: absolute, `https` alone, without a fragment
/// or credentials, its query kept as it is written, leading where this
/// deployment calls and never to its public origin. No name is resolved: what
/// a name leads to is judged at each call.
///
/// With `public_only`, for a client that registers itself, it is judged on
/// the public network alone, whatever ranges the operator opened: neither a
/// name inside, nor a name of one label, nor an address of an opened range,
/// and a refusal tells nothing of what is opened.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`], naming the member.
pub fn check_backchannel_logout_uri(
    text: &str,
    settings: &Settings,
    public_only: bool,
) -> Result<(), Failure> {
    check_called_address(text, settings, public_only, "backchannel_logout_uri")
}

/// Checks an address this server calls for a client as
/// [`check_backchannel_logout_uri`] does, and refuses it naming `member`.
pub(crate) fn check_called_address(
    text: &str,
    settings: &Settings,
    public_only: bool,
    member: &'static str,
) -> Result<(), Failure> {
    let refused = || Failure::with_detail(ErrorCode::ClientMetadataInvalid, member);
    let destination = Destination::parse(text).ok_or_else(refused)?;
    let public;
    let ranges = if public_only {
        public = settings.egress.restrict_to_public_network();
        &public
    } else {
        &settings.egress
    };
    if admits_host(&destination.host, ranges) && !destination.is_of_origin(&settings.public_origin)
    {
        Ok(())
    } else {
        Err(refused())
    }
}

/// The longest origin a policy names for a frame: `https://`, a host of 253
/// bytes, and a colon before a port of five digits.
const LONGEST_FRAME_SOURCE: usize = 8 + 253 + 6;

/// Whether a policy names the origin of a frame in no more than
/// [`LONGEST_FRAME_SOURCE`] bytes, a port it writes without a leading zero:
/// a browser never writes `:0443` for `:443`, and zeros only make an origin
/// longer.
pub(crate) fn is_frame_source_bounded(source: &str) -> bool {
    let leading_zero = source
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.starts_with('0'));
    source.len() <= LONGEST_FRAME_SOURCE && !leading_zero
}

/// Whether a host keeps to the lengths of a name in the DNS: 253 bytes as
/// it is written, and 63 a label (RFC 1035, section 2.3.4). A longer one
/// resolves nowhere, and only fills the policy of the page that frames it.
/// A final dot needs no allowance: no `frame-src` names a host that ends
/// with one.
pub(crate) fn is_within_dns_lengths(host: &str) -> bool {
    host.len() <= 253 && host.split('.').all(|label| label.len() <= 63)
}

/// Whether a query reads as `application/x-www-form-urlencoded` writes it:
/// pairs between `&`, a name before the first `=`, `+` for a space, and `%`
/// before two hexadecimal digits for a byte, the bytes of each name and value
/// UTF-8. A `%` before anything else is refused, as is a name that reads as
/// `iss` or `sid`: the frame would carry two.
fn is_frontchannel_query(query: &str) -> bool {
    query.split('&').all(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        match (decode_form_text(name), decode_form_text(value)) {
            (Some(name), Some(_)) => name != "iss" && name != "sid",
            _ => false,
        }
    })
}

/// Decodes a name or a value of a form, or nothing when it is not one.
fn decode_form_text(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        match byte {
            b'+' => bytes.push(b' '),
            b'%' => {
                let high = char::from(rest.next()?).to_digit(16)?;
                let low = char::from(rest.next()?).to_digit(16)?;
                bytes.push(u8::try_from(high * 16 + low).ok()?);
            }
            other => bytes.push(other),
        }
    }
    String::from_utf8(bytes).ok()
}

/// Whether a page cannot show a character as it is: a control, a format
/// character of Unicode 16 and 17 (category Cf, which reorders or hides what
/// is around it), a line or paragraph separator, or a character Unicode
/// lets a page draw as nothing (`Default_Ignorable_Code_Point`, those not
/// yet assigned included). A name that holds one could be read as another.
#[must_use]
pub fn is_unshowable(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{34f}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Writes a text a page shows with each character it cannot show as it is
/// replaced by U+FFFD: a name written by whoever registered a client never
/// reorders or hides what is around it.
#[must_use]
pub fn neutralize_unshowable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if is_unshowable(character) {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

/// Reads the client a caller names. What is not written as a client
/// identifier names no client, and is never sent to the storage.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_named_client(
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<Option<Client>, StorageError> {
    if check_client_identifier(client_id).is_err() {
        return Ok(None);
    }
    work.read_client(client_id).await
}

/// Reads the client a caller names with what proves it, for a request it
/// signed. What is not written as a client identifier names no client.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_named_client_with_proof(
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<Option<(Client, KeptProof)>, StorageError> {
    if check_client_identifier(client_id).is_err() {
        return Ok(None);
    }
    work.read_client_with_proof(client_id).await
}

/// What the realm says now of the client a token names, read alone. What is
/// not written as a client identifier names no client.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_named_client_standing(
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<Option<ClientStanding>, StorageError> {
    if check_client_identifier(client_id).is_err() {
        return Ok(None);
    }
    work.read_client_standing(client_id).await
}

/// What the realm says now of a client a token names, when it may still use
/// what it was issued: it exists and is enabled. A token outlives neither.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_enabled_client_standing(
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<Option<ClientStanding>, StorageError> {
    Ok(read_named_client_standing(work, client_id)
        .await?
        .filter(|standing| standing.enabled))
}

/// The keys a client of a key proves itself with. Such a client keeps no
/// secret: what is read with them is public.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_client_keys(
    work: &mut dyn UnitOfWork,
    client: &Client,
) -> Result<Option<serde_json::Value>, StorageError> {
    if client.auth_method != ClientAuthMethod::PrivateKeyJwt {
        return Ok(None);
    }
    Ok(work
        .read_client_with_proof(&client.client_id)
        .await?
        .and_then(|(_, proof)| proof.jwks))
}

#[cfg(test)]
mod tests {
    use super::{
        Client, ClientAuthMethod, check_backchannel_logout_uri, check_client_identifier,
        check_frontchannel_logout_uri, check_redirect_uri, check_scope_token, is_deployment_page,
        is_loopback_host, is_on_origin, is_unshowable, neutralize_unshowable, read_redirect_host,
    };
    use crate::clients::subject::SubjectType;
    use crate::egress::Nat64Prefix;
    use crate::error::{ErrorCode, Failure};
    use crate::oidc::response::ResponseType;
    use crate::settings::{AddressRange, PublicOrigin, Settings};

    /// A deployment that opened `permit` and closed `refuse` to its calls.
    fn reach(permit: &[&str], refuse: &[&str]) -> Settings {
        let read = |ranges: &[&str]| -> Vec<AddressRange> {
            ranges
                .iter()
                .map(|range| AddressRange::parse(range).expect("a range"))
                .collect()
        };
        let mut settings = Settings::reached_directly(
            PublicOrigin::parse("https://id.saffui.github.io").expect("an origin"),
        );
        settings.egress.permit = read(permit);
        settings.egress.refuse = read(refuse);
        settings
    }

    #[test]
    fn a_logout_token_is_posted_over_https_where_a_webhook_may_lead_its_query_kept() {
        let public = reach(&[], &[]);
        for uri in [
            "https://rp.saffui.github.io/backchannel",
            "https://RP.saffui.github.io:8443/out?token=T0KEN&from=idp",
            "https://rp.saffui.github.io",
            "https://93.184.215.14/out",
            "https://[2606:2800:21f:cb07:6820:80da:af6b:8b2c]/out",
        ] {
            assert_eq!(
                check_backchannel_logout_uri(uri, &public, false),
                Ok(()),
                "{uri}"
            );
        }
        let opened = reach(&["127.0.0.1/32", "10.0.0.0/8"], &[]);
        for uri in ["https://127.0.0.1:8443/out", "https://10.1.2.3/out"] {
            assert_eq!(
                check_backchannel_logout_uri(uri, &opened, false),
                Ok(()),
                "{uri}: a range the operator opened"
            );
        }
    }

    #[test]
    fn a_logout_address_is_refused_for_each_rule_and_names_its_member() {
        let refused = Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "backchannel_logout_uri",
        ));
        let public = reach(&[], &[]);
        let long = format!("https://rp.saffui.github.io/{}", "a".repeat(2000));
        for (uri, why) in [
            (
                "http://rp.saffui.github.io/out",
                "in clear, whoever the client",
            ),
            ("http://127.0.0.1:8080/out", "in clear on this machine"),
            ("https://rp.saffui.github.io/out#here", "a fragment"),
            ("https://ada:pass@rp.saffui.github.io/out", "credentials"),
            ("/out", "relative"),
            ("rp.saffui.github.io/out", "no scheme"),
            ("https://127.0.0.1/out", "this machine, not opened"),
            ("https://10.1.2.3/out", "a private address, not opened"),
            ("https://localhost/out", "a name of this machine"),
            ("https://rp.internal/out", "a name of the inside"),
            ("https://rp.example.org/out", "a name that leads nowhere"),
            (
                "https://id.saffui.github.io/realms/acme/x",
                "the deployment itself",
            ),
            ("https://rp.saffui.github.io/a/../out", "a dot segment"),
            ("https://rp.saffui.github.io/out?a b", "a space"),
            (long.as_str(), "longer than a URL is read"),
            ("", "nothing"),
        ] {
            assert_eq!(
                check_backchannel_logout_uri(uri, &public, false),
                refused,
                "{why}"
            );
        }
        let closed = reach(&["10.0.0.0/8"], &["10.1.0.0/16"]);
        assert_eq!(
            check_backchannel_logout_uri("https://10.1.2.3/out", &closed, false),
            refused,
            "a range the operator closed, though another opens it"
        );
        assert_eq!(
            check_backchannel_logout_uri("https://10.2.3.4/out", &closed, false),
            Ok(()),
            "the rest of the range opened"
        );
    }

    /// What a client that registers itself names is judged on the public
    /// network alone: what the operator opened is opened to its
    /// administrators, and a refusal tells the client nothing of it.
    #[test]
    fn a_client_that_registers_itself_names_an_address_of_the_public_network_alone() {
        let refused = Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "backchannel_logout_uri",
        ));
        let opened = reach(&["10.0.0.0/8", "127.0.0.1/32"], &["93.184.215.0/24"]);
        for uri in [
            "https://10.1.2.3/out",
            "https://127.0.0.1:8443/out",
            "https://vault/out",
            "https://rp.internal/out",
            "https://localhost/out",
        ] {
            assert_eq!(
                check_backchannel_logout_uri(uri, &opened, true),
                refused,
                "{uri}"
            );
            assert_eq!(
                check_backchannel_logout_uri(uri, &opened, false),
                Ok(()),
                "{uri}: for an administrator"
            );
        }
        assert_eq!(
            check_backchannel_logout_uri("https://rp.saffui.github.io/out", &opened, true),
            Ok(())
        );
        assert_eq!(
            check_backchannel_logout_uri("https://93.184.215.14/out", &opened, true),
            refused,
            "what the operator closed stays closed"
        );
    }

    /// Where a gateway the operator declares carries a call, the public
    /// network alone admits what it carries as any call does.
    #[test]
    fn a_client_that_registers_itself_names_an_address_a_gateway_carries_by_what_it_carries() {
        let refused = Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "backchannel_logout_uri",
        ));
        let mut declared = reach(&[], &[]);
        let prefix = Nat64Prefix::parse("2a00:1450:122::/48").expect("a prefix");
        declared.egress.nat64 = vec![prefix];
        // 10.1.2.3, then 8.8.8.8.
        for (uri, checked) in [
            ("https://[2a00:1450:122:a01:2:300::]/out", refused),
            ("https://[2a00:1450:122:808:8:800::]/out", Ok(())),
        ] {
            for public_only in [true, false] {
                let told = check_backchannel_logout_uri(uri, &declared, public_only);
                assert_eq!(told, checked, "{uri}, {public_only}");
            }
        }
    }

    #[test]
    fn a_client_that_proves_nothing_is_held_to_its_verifier_whatever_its_column_says() {
        let let_off = Client {
            session_origins: None,
            id: uuid::Uuid::nil(),
            client_id: "portal".to_owned(),
            name: "Portal".to_owned(),
            auth_method: ClientAuthMethod::ClientSecretBasic,
            auth_signing_alg: None,
            allows_client_credentials: false,
            allows_authorization_code: true,
            redirect_uris: vec!["https://app.example.org/cb".to_owned()],
            response_types: vec![ResponseType::Code],
            post_logout_redirect_uris: Vec::new(),
            frontchannel_logout_uri: None,
            backchannel_logout_uri: None,
            jwks_uri: None,
            request_uris: Vec::new(),
            initiate_login_uri: None,
            requires_consent: false,
            scopes: Vec::new(),
            capabilities: Vec::new(),
            id_token_signed_response_alg: None,
            request_object_signing_alg: None,
            require_signed_request_object: false,
            require_pkce: false,
            require_pushed_authorization_requests: false,
            enabled: true,
            self_registered: false,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            sector_identifier_uri: None,
            subject_type: SubjectType::Public,
        };

        let registered = Client {
            self_registered: true,
            ..let_off.clone()
        };
        assert!(
            !let_off.is_pkce_required() && !registered.is_pkce_required(),
            "a confidential client its administrator, or its realm, let off"
        );
        for held in [
            Client {
                require_pkce: true,
                require_pushed_authorization_requests: false,
                ..let_off.clone()
            },
            Client {
                auth_method: ClientAuthMethod::None,
                ..registered
            },
        ] {
            assert!(held.is_pkce_required(), "{held:?}");
        }
    }

    /// Where the clients of the tests of frames send people back: one
    /// origin for each rule, so that each address is refused by one alone.
    const RETURNS: [&str; 9] = [
        "https://app.example.org/callback",
        "http://127.0.0.1:8080/cb",
        "http://app.example.org/cb",
        "https://id.example.test/app/cb",
        "https://[::1]/cb",
        "https://app_x.example.org/cb",
        "https://app..example.org/cb",
        "https://other.example.org:8443/cb",
        "com.example.app:/cb",
    ];

    fn check_frame(uri: &str, public: bool) -> Result<(), Failure> {
        let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
        let returns: Vec<String> = RETURNS.iter().map(|uri| (*uri).to_owned()).collect();
        check_frontchannel_logout_uri(uri, &returns, public, &origin)
    }

    #[test]
    fn the_address_of_a_frame_is_on_the_origin_of_a_redirect_uri_with_a_query_kept_as_written() {
        for uri in [
            "https://app.example.org/out",
            "https://APP.example.org/out?from=idp",
            "https://app.example.org:443/out?a=1&&b=%20+c",
            "https://app.example.org/out?",
            "https://app.example.org/out?issuer=x&sids=y&ISS=z",
        ] {
            assert_eq!(check_frame(uri, true), Ok(()), "{uri}");
        }
        assert_eq!(
            check_frame("http://127.0.0.1:8080/out", false),
            Ok(()),
            "a confidential client loaded on this machine"
        );
    }

    #[test]
    fn an_address_of_a_frame_is_refused_for_each_rule_and_names_its_member() {
        let refused = Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "frontchannel_logout_uri",
        ));
        let long = format!("https://app.example.org/{}", "a".repeat(2000));
        for (uri, public, why) in [
            ("https://elsewhere.example.org/out", false, "another host"),
            (
                "https://other.example.org/out",
                false,
                "another port over https",
            ),
            ("http://127.0.0.1:9090/out", false, "another port over http"),
            (
                "http://127.0.0.1/out",
                false,
                "the port of the scheme over http",
            ),
            ("https://127.0.0.1:8080/out", false, "another scheme"),
            ("https://app.example.org/out#top", false, "a fragment"),
            ("https://ada:pw@app.example.org/out", false, "credentials"),
            ("/out", false, "a relative address"),
            (
                "com.example.app:/out",
                false,
                "the scheme of an application",
            ),
            (
                "https://id.example.test/app/out",
                false,
                "the public origin",
            ),
            (
                "https://id.example.test/realms/acme/oauth2/logout",
                false,
                "a page of the deployment",
            ),
            ("https://[::1]/out", false, "an IPv6 address"),
            (
                "https://app_x.example.org/out",
                false,
                "a name with an underscore",
            ),
            ("https://app..example.org/out", false, "an empty label"),
            ("https://app.example.org:/out", false, "a port left empty"),
            (
                "http://127.0.0.1:8080/out",
                true,
                "http for a public client",
            ),
            (
                "http://app.example.org/out",
                false,
                "http elsewhere than this machine",
            ),
            ("https://app.example.org/out?iss=x", false, "a key iss"),
            (
                "https://app.example.org/out?a=1&sid",
                false,
                "a key sid without a value",
            ),
            ("https://app.example.org/out?%69ss=x", false, "iss encoded"),
            ("https://app.example.org/out?s%69d=1", false, "sid encoded"),
            (
                "https://app.example.org/out?x=%zz",
                false,
                "a percent sign before no digits",
            ),
            (
                "https://app.example.org/out?x=%2",
                false,
                "a percent sign cut short",
            ),
            (
                "https://app.example.org/out?x=%C3%28",
                false,
                "bytes that are not UTF-8",
            ),
            (&long, false, "longer than an address is kept"),
        ] {
            assert_eq!(check_frame(uri, public), refused, "{why}: {uri}");
        }
        let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
        assert_eq!(
            check_frontchannel_logout_uri("https://app.example.org/out", &[], false, &origin),
            refused,
            "a client that sends nobody back is loaded nowhere"
        );
    }

    #[test]
    fn the_host_of_a_frame_keeps_to_the_lengths_the_dns_holds() {
        let origin = PublicOrigin::parse("https://id.example.test").expect("an origin");
        let check = |authority: &str| {
            let returns = [format!("https://{authority}/cb")];
            check_frontchannel_logout_uri(
                &format!("https://{authority}/out"),
                &returns,
                false,
                &origin,
            )
        };
        let label = |length: usize| "a".repeat(length);
        let name = |last: usize| format!("{0}.{0}.{0}.{1}", label(63), label(last));
        let refused = Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "frontchannel_logout_uri",
        ));

        assert_eq!(name(61).len(), 253);
        assert_eq!(check(&name(61)), Ok(()), "253 bytes");
        assert_eq!(check(&name(62)), refused, "254 bytes");
        assert_eq!(
            check(&format!("{}.example.org", label(63))),
            Ok(()),
            "a label of 63 bytes"
        );
        assert_eq!(
            check(&format!("{}.example.org", label(64))),
            refused,
            "a label of 64 bytes"
        );
        let longest = format!("{}:65535", name(61));
        assert_eq!(format!("https://{longest}").len(), 267);
        assert_eq!(check(&longest), Ok(()), "the longest origin");
        assert_eq!(
            check("app.example.org:0443"),
            refused,
            "a port with a leading zero"
        );
        assert_eq!(
            check(&format!("app.example.org:{}443", "0".repeat(300))),
            refused,
            "a port of three hundred zeros"
        );
    }

    #[test]
    fn an_https_url_and_an_http_url_of_this_machine_may_be_registered() {
        for uri in [
            "https://app.example.org/callback",
            "https://app.example.org/callback?tenant=a",
            "http://localhost:3000/callback",
            "http://127.0.0.1/callback",
            "http://[::1]:8080/cb",
            "http://127.0.0.2:8443/cb",
            "http://[0:0:0:0:0:0:0:1]/cb",
            "http://localhost./cb",
            "http://app.localhost/cb",
            "https://xn--bcher-kva.example/cb",
            "https://app.example.org:8443/a%20b?c=%C3%A9",
            "https://203.0.113.7/cb",
            "https://auth_proxy.internal/cb",
        ] {
            assert!(check_redirect_uri(uri).is_ok(), "{uri}");
        }
    }

    #[test]
    fn an_address_a_browser_could_read_otherwise_than_as_written_is_refused() {
        for uri in [
            // Its first letter is Cyrillic.
            "https://\u{430}pp.example.org/cb",
            "https://b\u{fc}cher.example/cb",
            "https://app.example.org\u{202e}gro.example/cb",
            "https://app.example.org/\u{202e}cb",
            "https://evil.example\\.bank.example.org/cb",
            "https://localhost\\x/",
            "https://app.example.org/cb\\x",
            "https://app.example.org/a|b",
            "https://evil%2Eexample.org/cb",
            "https://app.example.org%40evil.example/cb",
            "https://[::1%25lo0]/cb",
            "https://[evil.example]/cb",
            "https://[::1]x/cb",
            "https://app.example.org:99999/cb",
            "https://app.example.org:+80/cb",
            "https://0x7f.1/cb",
            "https://0x7f000001/cb",
            "https://1.2.3.0x4/cb",
            "https://2130706433/cb",
            "https://127.1/cb",
            "https://127.0.0.1./cb",
        ] {
            assert!(check_redirect_uri(uri).is_err(), "{uri:?}");
        }
    }

    #[test]
    fn a_fragment_a_clear_remote_host_another_scheme_or_credentials_are_refused() {
        for uri in [
            "https://app.example.org/callback#fragment",
            "http://app.example.org/callback",
            "http://localhost.example.org/callback",
            "myapp://callback",
            "https://user@app.example.org/callback",
            "https:///callback",
            "https://app.example.org/a b",
            "",
        ] {
            assert!(check_redirect_uri(uri).is_err(), "{uri:?}");
        }
    }

    #[test]
    fn a_name_that_holds_a_control_a_change_of_direction_or_an_invisible_character_is_unshowable() {
        for refused in [
            '\u{1b}',
            '\u{202e}',
            '\u{200b}',
            '\u{2028}',
            '\u{feff}',
            '\u{e0041}',
        ] {
            assert!(is_unshowable(refused), "{refused:?}");
        }
        for shown in [
            'a', '\u{e9}', ' ', '\u{2713}', '\u{4e2d}', '\u{1161}', '\u{ac00}',
        ] {
            assert!(!is_unshowable(shown), "{shown:?}");
        }
    }

    #[test]
    fn a_character_unicode_lets_a_page_draw_as_nothing_is_unshowable() {
        for ignorable in [
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180f}',
            '\u{2065}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{e0000}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            assert!(is_unshowable(ignorable), "{ignorable:?}");
        }
        assert!(!is_unshowable('\u{fffc}'), "an object replacement is drawn");
        assert!(!is_unshowable('\u{e1000}'), "past the ignorable block");
    }

    #[test]
    fn the_host_of_an_address_is_read_as_its_check_reads_it() {
        for (uri, host, loopback) in [
            (
                "https://app.example.org:8443/cb?x=1",
                "app.example.org",
                false,
            ),
            ("http://127.0.0.1:5000/cb", "127.0.0.1", true),
            ("http://[::1]/cb", "::1", true),
            ("http://localhost/cb", "localhost", true),
            ("https://LocalHost:8443/cb", "LocalHost", true),
            ("https://[::1]:8443/cb", "::1", true),
            ("https://127.0.0.2:8443/cb", "127.0.0.2", true),
            ("https://[0:0:0:0:0:0:0:1]/cb", "0:0:0:0:0:0:0:1", true),
            ("https://[::ffff:127.0.0.1]/cb", "::ffff:127.0.0.1", true),
            ("https://localhost./cb", "localhost.", true),
            ("https://app.localhost/cb", "app.localhost", true),
            ("https://128.0.0.1/cb", "128.0.0.1", false),
            ("https://[::2]/cb", "::2", false),
            (
                "https://localhost.example.org/cb",
                "localhost.example.org",
                false,
            ),
            ("https://applocalhost/cb", "applocalhost", false),
            (
                "https://xn--bcher-kva.example/cb",
                "xn--bcher-kva.example",
                false,
            ),
            ("myapp://cb", "", false),
            ("https://evil.example\\.bank.example.org/cb", "", false),
        ] {
            assert_eq!(read_redirect_host(uri), host, "{uri}");
            assert_eq!(is_loopback_host(read_redirect_host(uri)), loopback, "{uri}");
        }
    }

    #[test]
    fn an_address_is_on_the_public_origin_as_a_browser_compares_origins() {
        let origin = |text| PublicOrigin::parse(text).expect("an origin");
        let ours = origin("https://id.example.org");
        for (uri, on) in [
            ("https://id.example.org/realms/a/oauth2/logout", true),
            ("https://ID.Example.org/cb", true),
            ("https://id.example.org./cb", true),
            ("https://id.example.org:443/cb", true),
            ("https://id.example.org", true),
            ("https://id.example.org:8443/cb", true),
            ("http://id.example.org/cb", false),
            ("http://id.example.org:443/cb", false),
            ("https://app.id.example.org/cb", false),
            ("https://id.example.org.evil.example/cb", false),
            ("myapp://id.example.org/cb", false),
        ] {
            assert_eq!(is_on_origin(uri, &ours), on, "{uri}");
        }
        let this_machine = origin("http://localhost");
        for (uri, on) in [
            ("http://localhost/cb", true),
            ("http://localhost:80/cb", true),
            ("http://localhost:3000/cb", false),
            ("https://localhost/cb", false),
        ] {
            assert_eq!(is_on_origin(uri, &this_machine), on, "{uri}");
        }
        for (uri, text) in [
            ("http://localhost:8080/cb", "http://localhost:8080"),
            ("http://127.0.0.1:8080/cb", "http://127.0.0.1:8080"),
            ("http://[0:0::1]:8080/cb", "http://[::1]:8080"),
            (
                "https://[2001:db8::1]:8443/cb",
                "https://[2001:db8::1]:8443",
            ),
        ] {
            assert!(is_on_origin(text, &origin(text)), "{text}");
            assert!(is_on_origin(uri, &origin(text)), "{uri}");
        }
    }

    #[test]
    fn an_address_on_the_public_origin_under_its_realms_or_its_administration_is_one_of_its_pages()
    {
        let ours = PublicOrigin::parse("https://id.example.org").expect("an origin");
        for (uri, page) in [
            ("https://id.example.org/realms/a/oauth2/logout", true),
            ("https://id.example.org/admin/v1/realms/a", true),
            ("https://id.example.org/realms", true),
            ("https://id.example.org/Realms/a/login", true),
            ("https://id.example.org:443/realms/a/login?x=1", true),
            ("https://id.example.org/%72ealms/a/oauth2/logout", true),
            ("https://id.example.org/app/../realms/a/login", true),
            ("https://id.example.org/./admin/v1", true),
            ("https://id.example.org/app/callback", false),
            ("https://id.example.org/realmsx/a", false),
            ("https://id.example.org", false),
            ("https://id.example.org/?next=/realms/a", false),
            ("https://app.example.org/realms/a/oauth2/logout", false),
            ("https://id.example.org:8443/realms/a/oauth2/logout", true),
        ] {
            assert_eq!(is_deployment_page(uri, &ours), page, "{uri}");
        }
    }

    #[test]
    fn a_shown_name_keeps_what_it_can_show_and_replaces_each_character_it_cannot() {
        assert_eq!(
            neutralize_unshowable("Pay\u{202e}lap\u{2066}Inc\u{200b}."),
            "Pay\u{fffd}lap\u{fffd}Inc\u{fffd}."
        );
        assert_eq!(neutralize_unshowable("Caf\u{e9} <b>"), "Caf\u{e9} <b>");
    }

    #[test]
    fn an_identifier_in_the_shape_of_a_person_or_with_a_byte_no_client_writes_is_refused() {
        for refused in [
            "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69",
            "0198C2F47A3E7C119B6E2F1D3C4B5A69",
            "portal\0",
            "por tal",
            "billing:admin",
            "",
        ] {
            assert!(check_client_identifier(refused).is_err(), "{refused:?}");
        }
        assert!(check_client_identifier("portal-2.web_app").is_ok());
    }

    #[test]
    fn a_scope_is_printable_without_a_space_a_quote_or_a_backslash() {
        for refused in ["", "a b", "a\"b", "a\\b", "é"] {
            assert!(check_scope_token(refused).is_err(), "{refused:?}");
        }
        for accepted in ["invoices:read", "openid", "a!#[]~"] {
            assert!(check_scope_token(accepted).is_ok(), "{accepted:?}");
        }
    }
}

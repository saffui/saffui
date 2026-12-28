//! The metadata a client sends to register itself (RFC 7591, section 2, and
//! OpenID Connect Dynamic Client Registration, section 2), read against the
//! settings of the realm. A member this version does not know is passed
//! over. A member it knows and does not honor is refused when it asks for
//! something: a client that expects its tokens bound to a key, encrypted or
//! signed again, would be served less than it asked. Keys a client that
//! proves itself otherwise sends, and addresses of requests it signs none
//! of, are passed over as they are read: nothing would read them.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::subject::{WantedSubject, read_wanted_subject};
use super::{AssertionAlgorithm, ClientAuthMethod, check_scope_token};
use crate::error::{ErrorCode, Failure};
use crate::oidc::response::ResponseType;
use crate::ports::crypto::SignatureAlgorithm;
use crate::secret::Secret;
use crate::settings::RegistrationParity;
use crate::tenancy::settings::RealmSettings;

/// Known, and not honored. Each asks for a safeguard or a path this realm
/// does not hold, or holds for an administrator alone.
pub const UNHONORED_MEMBERS: [&str; 25] = [
    // The frame that watches sessions, granted by an administrator alone.
    "session_management_enabled",
    // Sign-ins a client bounds by default.
    "default_max_age",
    "default_acr_values",
    // Identity tokens and answers encrypted, or signed again.
    "id_token_encrypted_response_alg",
    "id_token_encrypted_response_enc",
    "userinfo_signed_response_alg",
    "userinfo_encrypted_response_alg",
    "userinfo_encrypted_response_enc",
    "authorization_signed_response_alg",
    "authorization_encrypted_response_alg",
    "authorization_encrypted_response_enc",
    "introspection_signed_response_alg",
    "introspection_encrypted_response_alg",
    "introspection_encrypted_response_enc",
    // Requests encrypted, required signed, or pushed first (RFC 9101, RFC 9126).
    "request_object_encryption_alg",
    "request_object_encryption_enc",
    "require_signed_request_object",
    "require_pushed_authorization_requests",
    // Tokens bound to a key or a certificate (RFC 9449, RFC 8705).
    "dpop_bound_access_tokens",
    "tls_client_certificate_bound_access_tokens",
    "tls_client_auth_subject_dn",
    "tls_client_auth_san_dns",
    "tls_client_auth_san_uri",
    "tls_client_auth_san_ip",
    "tls_client_auth_san_email",
];

/// Known, and read for a client only where the node judges what a client
/// that registers itself names: elsewhere refused by name when they ask for
/// something.
const UNJUDGED_MEMBERS: [&str; 2] = ["request_uris", "request_object_signing_alg"];

/// A grant a client that registers itself may name (OpenID Connect Dynamic
/// Client Registration, section 2): it asks for no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisteredGrant {
    AuthorizationCode,
    Implicit,
    RefreshToken,
}

impl RegisteredGrant {
    pub const ALL: [Self; 3] = [Self::AuthorizationCode, Self::Implicit, Self::RefreshToken];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::Implicit => "implicit",
            Self::RefreshToken => "refresh_token",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|grant| grant.name() == name)
    }
}

/// The grants a client handed back `kind` uses (OpenID Connect Dynamic
/// Client Registration, section 2): a code is spent at the token endpoint,
/// and a token signed at the authorization endpoint is the implicit grant.
fn list_needed_grants(kind: ResponseType) -> &'static [RegisteredGrant] {
    use RegisteredGrant::{AuthorizationCode, Implicit};
    match kind {
        ResponseType::Code => &[AuthorizationCode],
        ResponseType::IdToken | ResponseType::IdTokenToken => &[Implicit],
        ResponseType::CodeIdToken | ResponseType::CodeToken | ResponseType::CodeIdTokenToken => {
            &[AuthorizationCode, Implicit]
        }
    }
}

/// The grants said of a client handed back `types`: those it uses, and a
/// refresh token with a code.
#[must_use]
pub fn list_registered_grant_types(types: &[ResponseType]) -> Vec<&'static str> {
    let refreshed = types.iter().any(|kind| kind.issues_code());
    RegisteredGrant::ALL
        .into_iter()
        .filter(|grant| {
            types
                .iter()
                .any(|kind| list_needed_grants(*kind).contains(grant))
                || (*grant == RegisteredGrant::RefreshToken && refreshed)
        })
        .map(RegisteredGrant::name)
        .collect()
}

/// The grants a client handed back `types` uses, and those it may: a
/// refresh token comes with a code, and with nothing else. Each it names is
/// one of them, and it names each it uses.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`] naming `grant_types`.
pub fn check_grant_types(
    types: &[ResponseType],
    grants: &[RegisteredGrant],
) -> Result<(), Failure> {
    let needed: Vec<RegisteredGrant> = types
        .iter()
        .flat_map(|kind| list_needed_grants(*kind).iter().copied())
        .collect();
    let refreshed = types.iter().any(|kind| kind.issues_code());
    let allowed = |grant: &RegisteredGrant| {
        needed.contains(grant) || (*grant == RegisteredGrant::RefreshToken && refreshed)
    };
    if needed.iter().all(|grant| grants.contains(grant)) && grants.iter().all(allowed) {
        Ok(())
    } else {
        Err(refuse("grant_types"))
    }
}

/// What the metadata of a client asks, once read. Its name is the
/// identifier of the client when it gives none (RFC 7591, section 2).
// No `Debug`: it carries the secret a change presents.
pub struct WantedMetadata {
    pub name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    /// `frontchannel_logout_session_required` is read and kept nowhere: the
    /// frame always carries `iss` and `sid`.
    pub frontchannel_logout_uri: Option<String>,
    /// `backchannel_logout_session_required` is read and kept nowhere: the
    /// logout token always carries `sid`.
    pub backchannel_logout_uri: Option<String>,
    pub method: ClientAuthMethod,
    pub signing: Option<AssertionAlgorithm>,
    /// RS256 when it names none (OpenID Connect Dynamic Client
    /// Registration, section 2).
    pub id_token_alg: SignatureAlgorithm,
    /// The scopes it asks for, each written as a scope, once. None asked:
    /// all those its realm lets a registered client have.
    pub scopes: Option<Vec<String>>,
    pub jwks: Option<Value>,
    /// What it asks to be handed back, each type once. Left out: a code at
    /// a registration, and what is kept at a change.
    pub response_types: Option<Vec<ResponseType>>,
    /// The grants it names, each once. Left out: the code at a registration,
    /// and nothing to judge at a change.
    pub grant_types: Option<Vec<RegisteredGrant>>,
    /// Where it publishes its keys, read by a client of a key alone.
    pub jwks_uri: Option<String>,
    /// Where it publishes its requests, each without its fragment and once,
    /// read by a client that signs them alone.
    pub request_uris: Vec<String>,
    pub request_object_signing_alg: Option<AssertionAlgorithm>,
    /// Where another party starts a sign-in at the client: kept and said
    /// back, never called.
    pub initiate_login_uri: Option<String>,
    /// What a request to change a registration says it is (RFC 7592,
    /// section 2.2). Passed over at a registration.
    pub client_id: Option<String>,
    pub client_secret: Option<Secret>,
    /// Whether it asks for subjects of its sector alone, when it says.
    pub pairwise: Option<bool>,
    /// The document of its sector, named by a pairwise client alone.
    pub sector_identifier_uri: Option<String>,
}

impl WantedMetadata {
    /// The subjects it asks for.
    #[must_use]
    pub fn subject(&self) -> WantedSubject<'_> {
        if self.pairwise == Some(true) {
            WantedSubject::Pairwise {
                sector_identifier_uri: self.sector_identifier_uri.as_deref(),
            }
        } else {
            WantedSubject::Public
        }
    }
}

fn refuse(member: &str) -> Failure {
    Failure::with_detail(ErrorCode::ClientMetadataInvalid, member.to_owned())
}

/// Whether a member asks for anything: null and false ask for nothing.
fn asks_for_something(value: &Value) -> bool {
    !matches!(value, Value::Null | Value::Bool(false))
}

fn read_text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, Failure> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(refuse(name)),
    }
}

/// Reads a member that was once passed over when it asked for nothing, and
/// still is: false names nothing.
fn read_asked_text<'a>(
    members: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, Failure> {
    match members.get(name) {
        Some(Value::Bool(false)) => Ok(None),
        _ => read_text(members, name),
    }
}

/// Checks that a member is a boolean, or null, which is no member.
fn check_flag(members: &Map<String, Value>, name: &str) -> Result<(), Failure> {
    match members.get(name) {
        None | Some(Value::Null | Value::Bool(_)) => Ok(()),
        Some(_) => Err(refuse(name)),
    }
}

fn read_texts(members: &Map<String, Value>, name: &str) -> Result<Option<Vec<String>>, Failure> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| refuse(name))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(refuse(name)),
    }
}

/// Reads the types a client asks to be handed back, each once, in any order
/// of its words. Named, they are at least one.
fn read_response_types(members: &Map<String, Value>) -> Result<Option<Vec<ResponseType>>, Failure> {
    let Some(named) = read_texts(members, "response_types")? else {
        return Ok(None);
    };
    let mut types: Vec<ResponseType> = Vec::new();
    for kind in named {
        let kind = ResponseType::read(&kind).ok_or_else(|| refuse("response_types"))?;
        if !types.contains(&kind) {
            types.push(kind);
        }
    }
    if types.is_empty() {
        return Err(refuse("response_types"));
    }
    Ok(Some(types))
}

/// Reads the grants a client names, each once.
fn read_grant_types(members: &Map<String, Value>) -> Result<Option<Vec<RegisteredGrant>>, Failure> {
    let Some(named) = read_texts(members, "grant_types")? else {
        return Ok(None);
    };
    let mut grants: Vec<RegisteredGrant> = Vec::new();
    for grant in named {
        let grant = RegisteredGrant::parse(&grant).ok_or_else(|| refuse("grant_types"))?;
        if !grants.contains(&grant) {
            grants.push(grant);
        }
    }
    Ok(Some(grants))
}

/// Reads the addresses of the requests of a client, each without the
/// fragment that may carry a digest of what is there (OpenID Connect Dynamic
/// Client Registration, section 2): a request names one as it is kept. Two
/// that are one without it are refused, each looked up once.
fn read_request_uris(members: &Map<String, Value>) -> Result<Vec<String>, Failure> {
    let listed = match members.get("request_uris") {
        Some(Value::Bool(false)) => Vec::new(),
        _ => read_texts(members, "request_uris")?.unwrap_or_default(),
    };
    let mut seen: HashSet<&str> = HashSet::with_capacity(listed.len());
    let mut uris: Vec<String> = Vec::with_capacity(listed.len());
    for uri in &listed {
        let kept = uri.split_once('#').map_or(uri.as_str(), |(kept, _)| kept);
        if !seen.insert(kept) {
            return Err(refuse("request_uris"));
        }
        uris.push(kept.to_owned());
    }
    Ok(uris)
}

/// Passes over the keys a client that does not prove itself with a key
/// sends, before anything reads them: nothing would.
fn drop_unused_keys(wanted: &mut WantedMetadata) {
    if wanted.method != ClientAuthMethod::PrivateKeyJwt {
        wanted.jwks = None;
        wanted.jwks_uri = None;
    }
}

/// Passes over the addresses of requests of a client that names no
/// algorithm to sign them in. A request that names one is refused as
/// unknown.
fn drop_unsigned_request_uris(wanted: &mut WantedMetadata) {
    if wanted.request_object_signing_alg.is_none() {
        wanted.request_uris.clear();
    }
}

/// Reads the scopes a client asks for, each written as a scope, once.
fn read_requested_scopes(asked: Option<&str>) -> Result<Option<Vec<String>>, Failure> {
    let Some(text) = asked else {
        return Ok(None);
    };
    let mut seen: HashSet<&str> = HashSet::new();
    let mut scopes: Vec<String> = Vec::new();
    for token in text.split(' ').filter(|token| !token.is_empty()) {
        check_scope_token(token)?;
        if seen.insert(token) {
            scopes.push(token.to_owned());
        }
    }
    Ok(Some(scopes))
}

/// Judges what a client asks against the settings of its realm, and returns
/// the scopes it is allowed: each it asks among those the realm lets a
/// registered client have, all of those when it asks none, and at most as
/// many addresses of each kind as the realm lets it give. The one rule of a
/// registration and of a change, judged on the settings held.
///
/// # Errors
///
/// Returns [`ErrorCode::ScopeNotAllowed`], or
/// [`ErrorCode::ClientMetadataInvalid`] with the member that gives too many
/// addresses.
pub fn judge_wanted_metadata(
    wanted: &WantedMetadata,
    settings: &RealmSettings,
) -> Result<Vec<String>, Failure> {
    let most = usize::try_from(settings.max_redirect_uris).unwrap_or(usize::MAX);
    for (member, addresses) in [
        ("redirect_uris", &wanted.redirect_uris),
        (
            "post_logout_redirect_uris",
            &wanted.post_logout_redirect_uris,
        ),
    ] {
        if addresses.len() > most {
            return Err(refuse(member));
        }
    }
    let Some(asked) = &wanted.scopes else {
        return Ok(settings.registrable_scopes.clone());
    };
    if asked
        .iter()
        .all(|scope| settings.registrable_scopes.contains(scope))
    {
        Ok(asked.clone())
    } else {
        Err(Failure::new(ErrorCode::ScopeNotAllowed))
    }
}

/// Judges the types a client registers with against the settings of its
/// realm, and returns them: a code when it names none, each it names among
/// those the realm lets a registered client ask for, with the grants they
/// use, and nothing beyond a code for a client sent back to this machine.
/// The rule of a registration alone: a change keeps the types.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`] naming `response_types` or
/// `grant_types`.
pub fn judge_registered_types(
    wanted: &WantedMetadata,
    settings: &RealmSettings,
) -> Result<Vec<ResponseType>, Failure> {
    let types = wanted
        .response_types
        .clone()
        .unwrap_or_else(|| vec![ResponseType::Code]);
    if !types
        .iter()
        .all(|kind| settings.registrable_response_types.contains(kind))
    {
        return Err(refuse("response_types"));
    }
    let grants = wanted
        .grant_types
        .as_deref()
        .unwrap_or(&[RegisteredGrant::AuthorizationCode]);
    check_grant_types(&types, grants)?;
    check_native_types(&types, &wanted.redirect_uris)?;
    Ok(types)
}

/// Refuses more than a code to a client that registered itself and is sent
/// back to this machine: whatever listens there reads what comes back, and
/// only a code is bound to its verifier (RFC 8252, section 8.2).
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`] naming `response_types`.
pub fn check_native_types(types: &[ResponseType], redirect_uris: &[String]) -> Result<(), Failure> {
    let native = redirect_uris
        .iter()
        .any(|uri| super::is_loopback_host(super::read_redirect_host(uri)));
    if native && types != [ResponseType::Code] {
        Err(refuse("response_types"))
    } else {
        Ok(())
    }
}

/// Reads the metadata a client sent to register itself, or to change its
/// registration, as far as it is read without the settings of its realm:
/// [`judge_wanted_metadata`] judges the rest. A registered client signs
/// people in through the authorization endpoint: it gives addresses to send
/// them back to. Under `parity` closed, it names nothing this node would
/// read for it.
///
/// # Errors
///
/// Returns [`ErrorCode::SoftwareStatementRefused`],
/// [`ErrorCode::RedirectUriInvalid`] without an address to send people
/// back to, [`ErrorCode::ScopeInvalid`] for a scope, and
/// [`ErrorCode::ClientMetadataInvalid`] with the member it refused for
/// anything else.
pub fn read_client_metadata(
    document: &Value,
    parity: RegistrationParity,
) -> Result<WantedMetadata, Failure> {
    let members = document
        .as_object()
        .ok_or_else(|| refuse("not an object"))?;
    if members
        .get("software_statement")
        .is_some_and(asks_for_something)
    {
        return Err(Failure::new(ErrorCode::SoftwareStatementRefused));
    }
    let unjudged: &[&str] = match parity {
        RegistrationParity::Closed => &UNJUDGED_MEMBERS,
        RegistrationParity::Open => &[],
    };
    if let Some(member) = UNHONORED_MEMBERS
        .iter()
        .chain(unjudged)
        .find(|name| members.get(**name).is_some_and(asks_for_something))
    {
        return Err(refuse(member));
    }
    let subject_type = read_text(members, "subject_type")?;
    let sector_identifier_uri = read_text(members, "sector_identifier_uri")?;
    let wanted = read_wanted_subject(subject_type, sector_identifier_uri)?;
    let pairwise = subject_type.map(|_| matches!(wanted, WantedSubject::Pairwise { .. }));
    let sector_identifier_uri = sector_identifier_uri.map(str::to_owned);
    let redirect_uris = read_texts(members, "redirect_uris")?.unwrap_or_default();
    if redirect_uris.is_empty() {
        return Err(Failure::with_detail(
            ErrorCode::RedirectUriInvalid,
            "redirect_uris",
        ));
    }
    let post_logout_redirect_uris =
        read_texts(members, "post_logout_redirect_uris")?.unwrap_or_default();
    check_flag(members, "frontchannel_logout_session_required")?;
    check_flag(members, "backchannel_logout_session_required")?;
    let method = match read_text(members, "token_endpoint_auth_method")? {
        None => ClientAuthMethod::ClientSecretBasic,
        Some(name) => {
            ClientAuthMethod::parse(name).ok_or_else(|| refuse("token_endpoint_auth_method"))?
        }
    };
    let signing = read_text(members, "token_endpoint_auth_signing_alg")?
        .map(|name| {
            AssertionAlgorithm::parse(name).ok_or_else(|| refuse("token_endpoint_auth_signing_alg"))
        })
        .transpose()?;
    let id_token_alg = match read_text(members, "id_token_signed_response_alg")? {
        None => SignatureAlgorithm::Rs256,
        Some(name) => {
            SignatureAlgorithm::parse(name).ok_or_else(|| refuse("id_token_signed_response_alg"))?
        }
    };
    let jwks = match members.get("jwks") {
        None | Some(Value::Null) => None,
        Some(jwks @ Value::Object(_)) => Some(jwks.clone()),
        Some(_) => return Err(refuse("jwks")),
    };
    let request_object_signing_alg = read_asked_text(members, "request_object_signing_alg")?
        .map(|name| {
            AssertionAlgorithm::parse(name).ok_or_else(|| refuse("request_object_signing_alg"))
        })
        .transpose()?;
    let mut wanted = WantedMetadata {
        name: read_text(members, "client_name")?.map(str::to_owned),
        redirect_uris,
        post_logout_redirect_uris,
        frontchannel_logout_uri: read_text(members, "frontchannel_logout_uri")?.map(str::to_owned),
        backchannel_logout_uri: read_text(members, "backchannel_logout_uri")?.map(str::to_owned),
        method,
        signing,
        id_token_alg,
        scopes: read_requested_scopes(read_text(members, "scope")?)?,
        jwks,
        response_types: read_response_types(members)?,
        grant_types: read_grant_types(members)?,
        jwks_uri: read_asked_text(members, "jwks_uri")?.map(str::to_owned),
        request_uris: read_request_uris(members)?,
        request_object_signing_alg,
        initiate_login_uri: read_text(members, "initiate_login_uri")?.map(str::to_owned),
        client_id: read_text(members, "client_id")?.map(str::to_owned),
        client_secret: read_text(members, "client_secret")?
            .map(|secret| Secret::new(secret.as_bytes().to_vec())),
        pairwise,
        sector_identifier_uri,
    };
    drop_unused_keys(&mut wanted);
    // An address of keys is unjudged too, once those of a client that does
    // not prove itself with a key were passed over.
    if parity == RegistrationParity::Closed && wanted.jwks_uri.is_some() {
        return Err(refuse("jwks_uri"));
    }
    drop_unsigned_request_uris(&mut wanted);
    Ok(wanted)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        RegisteredGrant, UNHONORED_MEMBERS, WantedMetadata, check_grant_types,
        judge_registered_types, judge_wanted_metadata, list_registered_grant_types,
    };
    use crate::clients::{AssertionAlgorithm, ClientAuthMethod};
    use crate::error::{ErrorCode, Failure};
    use crate::oidc::response::ResponseType;
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::secret::Secret;
    use crate::settings::RegistrationParity;
    use crate::tenancy::settings::RealmSettings;

    const CALLBACK: &str = "https://registered.example.org/cb";

    /// Reads as a node that judges the defaults alone.
    fn read_client_metadata(document: &Value) -> Result<WantedMetadata, Failure> {
        super::read_client_metadata(document, RegistrationParity::Closed)
    }

    fn read(document: &Value) -> Result<WantedMetadata, ErrorCode> {
        read_client_metadata(document).map_err(|failure| failure.code)
    }

    fn read_open(document: &Value) -> Result<WantedMetadata, Option<String>> {
        super::read_client_metadata(document, RegistrationParity::Open)
            .map_err(|failure| failure.detail)
    }

    fn with(member: &str, value: Value) -> Value {
        let mut document = json!({ "redirect_uris": [CALLBACK] });
        document[member] = value;
        document
    }

    #[test]
    fn a_client_that_says_only_where_to_send_people_back_is_read_with_the_defaults() {
        let read = read(&json!({ "redirect_uris": [CALLBACK] })).expect("metadata");

        assert_eq!(read.name, None);
        assert_eq!(read.redirect_uris, [CALLBACK]);
        assert!(read.post_logout_redirect_uris.is_empty());
        assert_eq!(read.method, ClientAuthMethod::ClientSecretBasic);
        assert_eq!(read.signing, None);
        assert_eq!(read.id_token_alg, SignatureAlgorithm::Rs256);
        assert_eq!(read.scopes, None, "all the realm lets it have");
        assert_eq!(read.jwks, None);
        assert_eq!(read.client_id, None);
        assert!(read.client_secret.is_none());
        assert_eq!(
            judge_wanted_metadata(&read, &RealmSettings::default()),
            Ok(vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned()
            ])
        );
    }

    #[test]
    fn each_member_known_and_not_honored_is_refused_and_named_when_it_asks_for_something() {
        for member in UNHONORED_MEMBERS {
            for asking in [
                json!(true),
                json!("https://registered.example.org/x"),
                json!(60),
            ] {
                let refused = read_client_metadata(&with(member, asking.clone()));
                assert_eq!(
                    refused.as_ref().map(|_| ()).map_err(|failure| failure.code),
                    Err(ErrorCode::ClientMetadataInvalid),
                    "{member}: {asking}"
                );
                assert_eq!(
                    refused.err().and_then(|failure| failure.detail).as_deref(),
                    Some(member),
                    "the refusal names {member}"
                );
            }
            for asking_nothing in [Value::Null, json!(false)] {
                assert!(
                    read(&with(member, asking_nothing.clone())).is_ok(),
                    "{member}: {asking_nothing} asks for nothing"
                );
            }
        }
    }

    #[test]
    fn a_client_that_registers_itself_is_refused_the_session_frame_and_may_ask_for_none() {
        let asked = read_client_metadata(&with("session_management_enabled", json!(true)));
        assert_eq!(
            asked.err().and_then(|failure| failure.detail).as_deref(),
            Some("session_management_enabled")
        );
        for unasked in [json!(false), Value::Null] {
            assert!(
                read(&with("session_management_enabled", unasked.clone())).is_ok(),
                "{unasked} asks for nothing, as a node that does not know the member reads it"
            );
        }
    }

    #[test]
    fn the_address_of_a_frame_or_of_a_post_is_text_and_whether_it_wants_the_session_a_boolean() {
        let read_addresses = |member: &str, value: Value| {
            read(&with(member, value))
                .map(|read| (read.frontchannel_logout_uri, read.backchannel_logout_uri))
        };
        let address = || "https://registered.example.org/out".to_owned();
        assert_eq!(
            read_addresses("frontchannel_logout_uri", json!(address())),
            Ok((Some(address()), None))
        );
        assert_eq!(
            read_addresses("backchannel_logout_uri", json!(address())),
            Ok((None, Some(address())))
        );
        for channel in ["frontchannel", "backchannel"] {
            let (uri, required) = (
                format!("{channel}_logout_uri"),
                format!("{channel}_logout_session_required"),
            );
            assert_eq!(
                read_addresses(&uri, Value::Null),
                Ok((None, None)),
                "null is no member"
            );
            for flag in [json!(true), json!(false), Value::Null] {
                assert!(read(&with(&required, flag.clone())).is_ok(), "{flag}");
            }
            for (member, value) in [
                (&uri, json!(60)),
                (&uri, json!(true)),
                (&uri, json!(["https://registered.example.org/out"])),
                (&required, json!("yes")),
                (&required, json!("true")),
                (&required, json!(60)),
            ] {
                let refused = read_client_metadata(&with(member, value.clone()));
                assert_eq!(
                    refused.as_ref().map(|_| ()).map_err(|failure| failure.code),
                    Err(ErrorCode::ClientMetadataInvalid),
                    "{member}: {value}"
                );
                assert_eq!(
                    refused.err().and_then(|failure| failure.detail).as_deref(),
                    Some(member.as_str()),
                    "the refusal names {member}"
                );
            }
            assert!(!UNHONORED_MEMBERS.contains(&uri.as_str()), "{uri}");
            assert!(
                !UNHONORED_MEMBERS.contains(&required.as_str()),
                "{required}"
            );
        }
    }

    #[test]
    fn a_software_statement_is_refused_in_its_own_words() {
        assert_eq!(
            read(&with(
                "software_statement",
                json!("eyJhbGciOiJSUzI1NiJ9.e30.c2ln")
            ))
            .map(|_| ()),
            Err(ErrorCode::SoftwareStatementRefused)
        );
    }

    #[test]
    fn a_member_this_version_does_not_know_or_that_asks_for_no_safeguard_is_passed_over() {
        for (member, value) in [
            ("logo_uri", json!("https://registered.example.org/logo.png")),
            ("contacts", json!(["ops@example.org"])),
            ("software_id", json!("4NRB1-0XZABZI9E6-5SM3R")),
            ("require_auth_time", json!(true)),
            ("application_type", json!("web")),
            ("a_member_from_later", json!({ "deep": [1, 2] })),
        ] {
            assert!(read(&with(member, value)).is_ok(), "{member}");
        }
    }

    #[test]
    fn a_registered_client_signs_people_in_and_asks_no_grant_beyond_the_endpoint() {
        for (document, why) in [
            (json!({}), "no address to send people back to"),
            (json!({ "redirect_uris": [] }), "an empty list of addresses"),
            (
                with(
                    "grant_types",
                    json!(["authorization_code", "client_credentials"]),
                ),
                "a client registered by anyone never acts as itself",
            ),
            (
                with(
                    "grant_types",
                    json!(["urn:ietf:params:oauth:grant-type:device_code"]),
                ),
                "a grant beyond the authorization endpoint",
            ),
            (
                with("response_types", json!(["code", "none"])),
                "an unknown type",
            ),
            (with("response_types", json!([])), "no answer at all"),
            (
                with("subject_type", json!("ephemeral")),
                "a subject of an unknown type",
            ),
            (
                with("sector_identifier_uri", json!("https://s.example/s.json")),
                "a sector for public subjects",
            ),
            (
                with("token_endpoint_auth_method", json!("tls_client_auth")),
                "a certificate",
            ),
            (
                with(
                    "token_endpoint_auth_method",
                    json!("self_signed_tls_client_auth"),
                ),
                "a certificate of its own",
            ),
            (
                with("id_token_signed_response_alg", json!("none")),
                "an unsigned token",
            ),
            (
                with("token_endpoint_auth_signing_alg", json!("none")),
                "an unsigned assertion",
            ),
            (
                with("id_token_signed_response_alg", json!("ML-DSA-87")),
                "a token signed as a head is",
            ),
            (
                with("token_endpoint_auth_signing_alg", json!("ML-DSA-87")),
                "an assertion signed as a head is",
            ),
            (with("jwks", json!(["a list"])), "keys that are no set"),
            (with("client_name", json!(42)), "a name that is no text"),
            (json!(["not", "an", "object"]), "no object"),
        ] {
            assert!(
                matches!(
                    read(&document),
                    Err(ErrorCode::ClientMetadataInvalid | ErrorCode::RedirectUriInvalid)
                ),
                "{why}"
            );
        }
        assert_eq!(
            read(&json!({})).map(|_| ()),
            Err(ErrorCode::RedirectUriInvalid)
        );
        let both = read(&with(
            "grant_types",
            json!(["authorization_code", "refresh_token", "refresh_token"]),
        ))
        .expect("a code and its refresh");
        assert_eq!(both.method, ClientAuthMethod::ClientSecretBasic);
        assert_eq!(
            both.grant_types,
            Some(vec![
                RegisteredGrant::AuthorizationCode,
                RegisteredGrant::RefreshToken
            ])
        );
        let twice = read(&with("response_types", json!(["code", "code"]))).expect("a code");
        assert_eq!(twice.response_types, Some(vec![ResponseType::Code]));
    }

    #[test]
    fn each_type_is_registered_with_the_grants_it_uses_and_none_beyond() {
        use RegisteredGrant::{AuthorizationCode, Implicit, RefreshToken};
        let refused = Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "grant_types",
        ));
        for (kind, grants) in [
            (ResponseType::Code, &[AuthorizationCode][..]),
            (ResponseType::IdToken, &[Implicit]),
            (ResponseType::IdTokenToken, &[Implicit]),
            (ResponseType::CodeIdToken, &[AuthorizationCode, Implicit]),
            (ResponseType::CodeToken, &[AuthorizationCode, Implicit]),
            (
                ResponseType::CodeIdTokenToken,
                &[AuthorizationCode, Implicit],
            ),
        ] {
            assert_eq!(check_grant_types(&[kind], grants), Ok(()), "{kind:?}");
            let refreshed = [grants, &[RefreshToken]].concat();
            let said: Vec<&str> = refreshed
                .iter()
                .filter(|grant| kind.issues_code() || **grant != RefreshToken)
                .map(|grant| grant.name())
                .collect();
            assert_eq!(list_registered_grant_types(&[kind]), said, "{kind:?}");
            let expected = if kind.issues_code() {
                Ok(())
            } else {
                refused.clone()
            };
            assert_eq!(check_grant_types(&[kind], &refreshed), expected, "{kind:?}");
            for missing in grants {
                let fewer: Vec<RegisteredGrant> = grants
                    .iter()
                    .copied()
                    .filter(|grant| grant != missing)
                    .collect();
                assert_eq!(check_grant_types(&[kind], &fewer), refused, "{kind:?}");
            }
            for beyond in [AuthorizationCode, Implicit] {
                if !grants.contains(&beyond) {
                    let more = [grants, &[beyond]].concat();
                    assert_eq!(check_grant_types(&[kind], &more), refused, "{kind:?}");
                }
            }
        }
        assert_eq!(
            check_grant_types(
                &[ResponseType::Code, ResponseType::IdToken],
                &[AuthorizationCode]
            ),
            refused,
            "each type named uses its grants"
        );
    }

    #[test]
    fn a_client_is_handed_back_only_what_its_realm_lists_and_a_code_when_it_names_nothing() {
        let judged = |document: Value, settings: &RealmSettings| {
            read_open(&document).and_then(|wanted| {
                judge_registered_types(&wanted, settings).map_err(|failure| failure.detail)
            })
        };
        let defaults = RealmSettings::default();
        let implicit = RealmSettings {
            registrable_response_types: vec![ResponseType::Code, ResponseType::IdToken],
            ..RealmSettings::default()
        };
        let id_token = || {
            let mut document = with("response_types", json!(["id_token"]));
            document["grant_types"] = json!(["implicit"]);
            document
        };
        assert_eq!(
            judged(with("scope", json!("openid")), &defaults),
            Ok(vec![ResponseType::Code])
        );
        assert_eq!(
            judged(id_token(), &defaults),
            Err(Some("response_types".to_owned()))
        );
        assert_eq!(
            judged(id_token(), &implicit),
            Ok(vec![ResponseType::IdToken])
        );
        assert_eq!(
            judged(with("response_types", json!(["id_token"])), &implicit),
            Err(Some("grant_types".to_owned())),
            "a code is the grant a client names none of"
        );
        let mut hybrid = with("response_types", json!(["code id_token"]));
        hybrid["grant_types"] = json!(["authorization_code", "implicit"]);
        assert_eq!(
            judged(hybrid, &implicit),
            Err(Some("response_types".to_owned())),
            "a type the realm does not list"
        );
        let mut native = id_token();
        native["redirect_uris"] = json!(["http://127.0.0.1:8080/cb"]);
        assert_eq!(
            judged(native, &implicit),
            Err(Some("response_types".to_owned())),
            "more than a code to this machine"
        );
    }

    /// As many distinct addresses of requests as a body of 32 KiB holds.
    fn list_many_addresses() -> Vec<String> {
        (0..6_400)
            .map(|at| format!("https://requests.example.org/{at}"))
            .collect()
    }

    #[test]
    fn keys_and_addresses_nothing_would_read_are_passed_over_before_they_are_checked() {
        let keys = json!({ "keys": [{ "kty": "oct", "k": "not a key of a client" }] });
        let mut basic = with("jwks", keys.clone());
        basic["jwks_uri"] = json!("https://keys.example.org/jwks");
        basic["request_uris"] = json!(list_many_addresses());
        let passed = read_open(&basic).expect("metadata");
        assert_eq!(passed.method, ClientAuthMethod::ClientSecretBasic);
        assert_eq!((passed.jwks, passed.jwks_uri), (None, None));
        assert!(
            passed.request_uris.is_empty(),
            "signed by no algorithm, however many"
        );
        let mut closed = with("jwks", keys.clone());
        closed["token_endpoint_auth_method"] = json!("client_secret_post");
        assert_eq!(
            read_client_metadata(&closed).map(|read| read.jwks).ok(),
            Some(None)
        );
        assert_eq!(
            read(&with("jwks", json!("not a set"))).map(|_| ()),
            Err(ErrorCode::ClientMetadataInvalid),
            "keys passed over are still a set"
        );

        let mut signed = with("token_endpoint_auth_method", json!("private_key_jwt"));
        signed["jwks"] = keys;
        signed["request_object_signing_alg"] = json!("RS256");
        signed["request_uris"] = json!([
            "https://requests.example.org/r#digest",
            "https://requests.example.org/s"
        ]);
        let signing = read_open(&signed).expect("metadata");
        assert!(signing.jwks.is_some());
        assert_eq!(
            signing.request_uris,
            [
                "https://requests.example.org/r",
                "https://requests.example.org/s"
            ]
        );
        signed["request_uris"] = json!([
            "https://requests.example.org/r#one",
            "https://requests.example.org/r#two"
        ]);
        assert_eq!(
            read_open(&signed).map(|_| ()),
            Err(Some("request_uris".to_owned()))
        );
        signed["request_object_signing_alg"] = json!("none");
        assert_eq!(
            read_open(&signed).map(|_| ()),
            Err(Some("request_object_signing_alg".to_owned()))
        );
    }

    #[test]
    fn what_a_node_reads_for_a_client_is_refused_by_name_until_the_node_judges_it() {
        for member in ["jwks_uri", "request_uris", "request_object_signing_alg"] {
            let asking = match member {
                "request_uris" => json!(["https://requests.example.org/r"]),
                "request_object_signing_alg" => json!("RS256"),
                _ => json!("https://keys.example.org/jwks"),
            };
            let mut document = with(member, asking);
            document["token_endpoint_auth_method"] = json!("private_key_jwt");
            let refused = read_client_metadata(&document).map(|_| ());
            assert_eq!(
                refused.map_err(|failure| failure.detail),
                Err(Some(member.to_owned())),
                "{member}"
            );
            assert!(read_open(&document).is_ok(), "{member}");
            assert!(!UNHONORED_MEMBERS.contains(&member), "{member}");
        }
        let mut unused = with("jwks_uri", json!("https://keys.example.org/jwks"));
        unused["token_endpoint_auth_method"] = json!("client_secret_basic");
        let passed = read_client_metadata(&unused).expect("keys nothing reads");
        assert_eq!(passed.jwks_uri, None, "passed over first");
        for (member, asking) in [
            ("request_uris", json!(list_many_addresses())),
            ("request_object_signing_alg", json!("RS256")),
        ] {
            let mut first = with(member, asking);
            first["client_name"] = json!(42);
            let refused = read_client_metadata(&first).map(|_| ());
            assert_eq!(
                refused.map_err(|failure| failure.detail),
                Err(Some(member.to_owned())),
                "{member}: before anything else is read"
            );
        }
    }

    #[test]
    fn what_a_node_reads_for_a_client_is_absent_when_false_on_any_node() {
        for member in ["jwks_uri", "request_uris", "request_object_signing_alg"] {
            let mut unasked = with(member, json!(false));
            unasked["token_endpoint_auth_method"] = json!("private_key_jwt");
            let closed = read_client_metadata(&unasked).expect("false asks for nothing");
            let open = read_open(&unasked).expect("false asks for nothing");
            for read in [closed, open] {
                let named = (read.jwks_uri, read.request_object_signing_alg);
                assert_eq!(named, (None, None), "{member}");
                assert!(read.request_uris.is_empty(), "{member}");
            }
        }
    }

    #[test]
    fn a_method_an_algorithm_and_keys_are_read_as_named() {
        let read = read(&json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_signing_alg": "ES256",
            "id_token_signed_response_alg": "ES256",
            "jwks": { "keys": [] },
            "client_name": "Registered",
        }))
        .expect("metadata");

        assert_eq!(read.method, ClientAuthMethod::PrivateKeyJwt);
        assert_eq!(read.signing, AssertionAlgorithm::parse("ES256"));
        assert_eq!(read.id_token_alg, SignatureAlgorithm::Es256);
        assert_eq!(read.jwks, Some(json!({ "keys": [] })));
        assert_eq!(read.name.as_deref(), Some("Registered"));
    }

    #[test]
    fn a_client_is_allowed_only_scopes_the_realm_lets_a_registered_client_have() {
        let settings = RealmSettings {
            registrable_scopes: vec!["openid".to_owned(), "email".to_owned()],
            ..RealmSettings::default()
        };
        let scoped = |scope: &str| {
            read_client_metadata(&with("scope", json!(scope)))
                .and_then(|read| judge_wanted_metadata(&read, &settings))
                .map_err(|failure| failure.code)
        };

        assert_eq!(
            scoped("openid email openid"),
            Ok(vec!["openid".to_owned(), "email".to_owned()])
        );
        for refused in ["openid offline_access", "admin", "openid roles"] {
            assert_eq!(
                scoped(refused),
                Err(ErrorCode::ScopeNotAllowed),
                "{refused}"
            );
        }
        assert_eq!(scoped("open\"id"), Err(ErrorCode::ScopeInvalid));
        assert_eq!(
            read_client_metadata(&json!({ "redirect_uris": [CALLBACK] }))
                .and_then(|read| judge_wanted_metadata(&read, &settings)),
            Ok(settings.registrable_scopes.clone()),
            "none named: all the realm allows"
        );
    }

    #[test]
    fn a_client_gives_at_most_as_many_addresses_of_each_kind_as_the_realm_lets_it() {
        let settings = RealmSettings {
            max_redirect_uris: 2,
            ..RealmSettings::default()
        };
        let addresses = |count: usize| -> Vec<String> {
            (0..count)
                .map(|index| format!("https://registered.example.org/{index}"))
                .collect()
        };
        let read = |redirects: usize, goodbyes: usize| {
            let document = json!({
                "redirect_uris": addresses(redirects),
                "post_logout_redirect_uris": addresses(goodbyes),
            });
            read_client_metadata(&document)
                .and_then(|read| judge_wanted_metadata(&read, &settings))
                .map(|_| ())
                .map_err(|failure| failure.detail)
        };

        assert_eq!(read(2, 2), Ok(()));
        assert_eq!(read(3, 0), Err(Some("redirect_uris".to_owned())));
        assert_eq!(
            read(1, 3),
            Err(Some("post_logout_redirect_uris".to_owned()))
        );
    }

    #[test]
    fn a_request_to_change_a_registration_says_which_client_and_secret_it_holds() {
        let read = read(&json!({
            "redirect_uris": [CALLBACK],
            "client_id": "registered",
            "client_secret": "the secret",
            "registration_access_token": "passed over",
        }))
        .expect("metadata");

        assert_eq!(read.client_id.as_deref(), Some("registered"));
        assert_eq!(
            read.client_secret.as_ref().map(Secret::expose),
            Some(&b"the secret"[..])
        );
    }
}

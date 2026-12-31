//! What the administration API says and hears, written once. The server
//! answers with these types and the command line reads them: a field renamed
//! on one side alone does not compile on the other.
//!
//! A request refuses what it does not know, and an answer tolerates it. A
//! body the server reads denies a field this version does not know, and a
//! list denies any parameter of its query string it does not declare, so
//! that a request that asks for more than it gets is not taken as answered;
//! what the server writes denies nothing, so that a member added later breaks
//! no client that reads it with this version. Another route of the plane
//! does not read its query string.
//!
//! Under the feature `openapi`, each type derives its schema for
//! `openapi.json`, the description `gen-openapi` writes beside this crate:
//! its members are those serde reads and writes, never a second list.

use std::fmt;

use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// A page of a list that grows with use, and the window it was read in:
/// `max` is the window applied, lower than the one asked for past 500.
/// `total` is there only when asked for. Pages are read by offset: a row
/// written or removed between two reads may be served twice, or not at all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Page<T> {
    pub items: Vec<T>,
    pub first: u32,
    pub max: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub total: Option<u64>,
}

/// A list a bound on writes keeps short: every item, as many at most as the
/// bound of the list, never cut and never paged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Items<T> {
    pub items: Vec<T>,
}

/// The query string of a list that is never paged: it declares no parameter,
/// and refuses any.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoParameters {}

/// What a page of a list reads in its query string: where it starts, how
/// many rows it holds at most, whether the answer counts them all, and in
/// which order. A parameter this version does not know is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams), into_params(parameter_in = Query))]
#[serde(deny_unknown_fields)]
pub struct ListParameters {
    /// The offset of the page: 0 when left out, refused past 100000.
    #[cfg_attr(feature = "openapi", param(default = 0))]
    pub first: Option<u32>,
    /// Rows at most: 100 when left out, lowered to 500 past it, none at 0,
    /// as `max=0&count=true` asks for the total alone.
    #[cfg_attr(feature = "openapi", param(default = 100))]
    pub max: Option<u32>,
    /// Whether the answer carries `total`.
    #[cfg_attr(feature = "openapi", param(default = false))]
    pub count: Option<bool>,
    /// `<key>`, `<key>:asc` or `<key>:desc`, one key the list declares.
    pub sort: Option<String>,
}

impl ListParameters {
    /// The order asked for among the keys `K` of the list, ascending when no
    /// direction is said: none when `sort` is left out.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownSort`] for a key `K` does not declare, or for a
    /// direction other than `asc` and `desc`.
    pub fn read_sort<K: SortKey>(&self) -> Result<Option<Sort<K>>, UnknownSort> {
        let Some(written) = self.sort.as_deref() else {
            return Ok(None);
        };
        let (name, direction) = match written.split_once(':') {
            None => (written, SortDirection::Ascending),
            Some((name, "asc")) => (name, SortDirection::Ascending),
            Some((name, "desc")) => (name, SortDirection::Descending),
            Some(_) => return Err(UnknownSort),
        };
        K::NAMED
            .iter()
            .find(|(named, _)| *named == name)
            .map(|&(_, key)| Some(Sort { key, direction }))
            .ok_or(UnknownSort)
    }
}

/// Which way a list runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortDirection {
    Ascending,
    Descending,
}

/// The order a list was asked for: one key, one way. Rows that tie on the
/// key are ordered by their identifier, ascending, so the order is total.
/// The names of roles and groups run byte for byte; the identifiers of
/// clients and the names of people in the collation of the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sort<K> {
    pub key: K,
    pub direction: SortDirection,
}

/// A key a list does not sort by, or a direction that is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownSort;

/// The keys of one list, each the name of a member of its items.
pub trait SortKey: Copy + 'static {
    /// Each key, under the name `sort` gives it.
    const NAMED: &'static [(&'static str, Self)];
}

/// The keys of the list of clients. Unasked, it runs by `client_id`, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSortKey {
    ClientId,
}

impl SortKey for ClientSortKey {
    const NAMED: &'static [(&'static str, Self)] = &[("client_id", Self::ClientId)];
}

/// The keys of the list of people. Unasked, it runs by `username`, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserSortKey {
    Username,
}

impl SortKey for UserSortKey {
    const NAMED: &'static [(&'static str, Self)] = &[("username", Self::Username)];
}

/// The keys of the list of roles. Unasked, it runs by `name`, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleSortKey {
    Name,
}

impl SortKey for RoleSortKey {
    const NAMED: &'static [(&'static str, Self)] = &[("name", Self::Name)];
}

/// The keys of the list of groups. Unasked, it runs by `name`, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupSortKey {
    Name,
}

impl SortKey for GroupSortKey {
    const NAMED: &'static [(&'static str, Self)] = &[("name", Self::Name)];
}

/// The keys of the list of initial access tokens. Unasked, it runs by
/// `created_at`, the newest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialTokenSortKey {
    CreatedAt,
}

impl SortKey for InitialTokenSortKey {
    const NAMED: &'static [(&'static str, Self)] = &[("created_at", Self::CreatedAt)];
}

/// What the type of every problem starts with, written here and nowhere
/// else: the type is this base and the code, the same on every deployment.
pub const PROBLEM_TYPE_BASE: &str = "https://saffui.github.io/problems/";

/// A refusal in the words of RFC 9457, sent as `application/problem+json`.
/// `title` is the sentence its code always says, `status` the status it is
/// sent with; `code` and `error_code` name it as the catalog does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Problem {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub code: String,
    pub error_code: u32,
}

impl Problem {
    /// The problem of a code of the catalog, typed by its code under the base.
    #[must_use]
    pub fn new(code: &str, error_code: u32, title: &str, status: u16) -> Self {
        Self {
            problem_type: format!("{PROBLEM_TYPE_BASE}{code}"),
            title: title.to_owned(),
            status,
            code: code.to_owned(),
            error_code,
        }
    }
}

/// A schema of relations refused for its faults: its problem, and each
/// fault at its line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProblemWithFaults {
    #[serde(flatten)]
    pub problem: Problem,
    pub faults: Vec<SchemaFaultView>,
    /// How many faults past those told: absent when every one is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub faults_not_shown: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RealmView {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub issuer: String,
    pub enabled: bool,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a member of the client the administration API names"
)]
pub struct ClientView {
    pub client_id: String,
    pub name: String,
    /// Without a secret: an application that runs where none can be kept.
    pub public: bool,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    /// Where a browser loads it in a frame when a session it served ends.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub frontchannel_logout_uri: Option<String>,
    /// Where this server posts it a logout token when a session it served
    /// ends.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub backchannel_logout_uri: Option<String>,
    /// Where it publishes the keys it signs with, read in place of `jwks`.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub jwks_uri: Option<String>,
    /// Where it publishes request objects, each read when a request names it.
    pub request_uris: Vec<String>,
    /// Where another party starts a sign-in at it: said back, never called.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub initiate_login_uri: Option<String>,
    /// What it may ask the authorization endpoint to hand back.
    pub response_types: Vec<String>,
    /// Whether each person is asked before it gets a code in their name.
    pub consent: bool,
    pub scopes: Vec<String>,
    pub capabilities: Vec<String>,
    /// The algorithm of its identity tokens. Null: the default of the realm.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub id_token_signed_response_alg: Option<String>,
    /// How it proves itself, by the name RFC 7591 gives it.
    pub token_endpoint_auth_method: String,
    /// The one algorithm its assertions are signed in. Null: any it may.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub token_endpoint_auth_signing_alg: Option<String>,
    /// The one algorithm its request objects are read in. Null: none is read.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub request_object_signing_alg: Option<String>,
    /// Whether each of its requests must be a request object.
    pub require_signed_request_object: bool,
    /// Whether each of its codes is bound to a verifier.
    pub require_pkce: bool,
    /// Whether each of its requests must be one it pushed first.
    pub require_pushed_authorization_requests: bool,
    /// How its tokens name a person: `public` or `pairwise`.
    pub subject_type: String,
    /// The document its sector was read from when it was made.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub sector_identifier_uri: Option<String>,
    /// Whether the session frame of its realm answers it: counted against
    /// the bounds of its realm while it is kept, enabled or not.
    pub session_management_enabled: bool,
    pub enabled: bool,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

/// A client to create. A field this version does not know is refused: a
/// request that asks for more than it gets must not look accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a member of the client the administration API names"
)]
pub struct NewClient {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = json!([])))]
    pub scopes: Vec<String>,
    /// What it may do here: nothing its creator may not, nor `password:write`,
    /// which the operator alone gives.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = json!([])))]
    pub capabilities: Vec<String>,
    /// Where people may be sent back. Given, the client is an application
    /// that signs people in, and holds no capability.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = json!([])))]
    pub redirect_uris: Vec<String>,
    /// Where people may be sent after they sign out.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = json!([])))]
    pub post_logout_redirect_uris: Vec<String>,
    /// Where a browser loads it in a frame when a session it served ends,
    /// with `iss` and `sid` added: on the origin of one of its redirect URIs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    /// Where this server posts it a logout token when a session it served
    /// ends: an `https` URL without a fragment nor credentials, that leads
    /// where the deployment calls and never to its public origin. An administrator who
    /// names one takes `egress:write`; no secret goes in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    /// What it may ask the authorization endpoint to hand back, each named
    /// once. Empty: a code alone. One with `token` puts an access token in
    /// an address the browser holds: it is named here or nowhere.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = json!([])))]
    pub response_types: Vec<String>,
    /// An application that runs where no secret can be kept: it gets none.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false))]
    pub public: bool,
    /// Whether each person is asked before it gets a code in their name.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false))]
    pub consent: bool,
    /// The algorithm of its identity tokens, among those the realm signs in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_signed_response_alg: Option<String>,
    /// A public client is `none` and nothing else, and `none` is for it alone;
    /// another names its method, `client_secret_basic` when it names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    /// The public keys of a client that proves itself with a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    /// Where a client of a key publishes its keys, in place of `jwks`: an
    /// `https` URL this server reads, as it calls a back-channel address. The
    /// client names the algorithm of its assertions and holds no capability,
    /// and an administrator who names it takes `egress:write`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Where an application that signs its requests publishes them: one to
    /// ten `https` URLs of 512 bytes at most, without a fragment, each read
    /// only when a request names it exactly. An administrator who names them
    /// takes `egress:write`.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = json!([])))]
    pub request_uris: Vec<String>,
    /// Where another party starts a sign-in at an application (OpenID Connect
    /// Core 1.0, section 4): an `https` URL of 2000 bytes at most, without a
    /// fragment. Said back, never called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiate_login_uri: Option<String>,
    /// The one algorithm its assertions may be signed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_signing_alg: Option<String>,
    /// The one algorithm its request objects are read in: HS256 for a client
    /// that signs with its secret, a signature of its keys for one with keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object_signing_alg: Option<String>,
    /// Each of its requests must be a request object, signed in that algorithm.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false))]
    pub require_signed_request_object: bool,
    /// Each of its codes must be bound to a verifier. False is taken for a
    /// confidential client alone, whose people are sent back elsewhere.
    #[serde(default = "require_pkce_unless_told")]
    #[cfg_attr(feature = "openapi", schema(default = require_pkce_unless_told))]
    pub require_pkce: bool,
    /// Each of its requests must be one it pushed to the pushed authorization
    /// request endpoint first. Refused for a public client.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false))]
    pub require_pushed_authorization_requests: bool,
    /// How its tokens name a person, chosen once: `public`, the same
    /// identifier for every client, or `pairwise`, a subject of its sector
    /// alone, for an application that signs people in. Its sector is the
    /// one host of its redirect URIs, or the host of its
    /// `sector_identifier_uri`. Pairwise is refused unless the deployment
    /// opened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_type: Option<String>,
    /// Where a pairwise client whose redirect URIs are on several hosts
    /// publishes the list of them: an `https` URL read once, when it is made.
    /// An administrator who names it takes `egress:write`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sector_identifier_uri: Option<String>,
    /// Whether the session frame of its realm answers it, at the https
    /// origins of its redirect URIs. Refused unless this process serves the
    /// experimental `session-management`, and past 32 clients, 64 client and
    /// origin pairs or 3 KiB of origins in a realm, disabled clients counted.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false))]
    pub session_management_enabled: bool,
}

/// Left out, a client binds its codes to a verifier.
fn require_pkce_unless_told() -> bool {
    true
}

/// A client that was just created, with the one showing of its secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreatedClient {
    pub client: ClientView,
    /// Absent for a public application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = Password, nullable = false))]
    pub client_secret: Option<String>,
}

// Written by hand: a derived `Debug` would print the secret.
impl fmt::Debug for CreatedClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedClient")
            .field("client", &self.client)
            .field("client_secret", &"..")
            .finish()
    }
}

/// How a client presents its secret from now on: in the Basic scheme or in
/// the form, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewAuthMethod {
    pub token_endpoint_auth_method: String,
}

/// A client that is off, and what it opened that stays until it is deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DisabledClient {
    pub client_id: String,
    /// Always `false`.
    pub enabled: bool,
    /// The webhooks and signal streams it made, by identifier, stopped ones
    /// included.
    pub webhooks: Vec<String>,
    /// The initial access tokens it made, by identifier, that still let a
    /// client register.
    pub initial_access_tokens: Vec<String>,
}

/// The new secret of a client, shown this once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RotatedSecret {
    #[cfg_attr(feature = "openapi", schema(format = Password))]
    pub client_secret: String,
}

// Written by hand: a derived `Debug` would print the secret.
impl fmt::Debug for RotatedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RotatedSecret")
            .field("client_secret", &"..")
            .finish()
    }
}

/// A person, as an administrator sees them. Nothing about a password is
/// ever part of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UserView {
    pub id: String,
    pub username: String,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub email: Option<String>,
    pub email_verified: bool,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub display_name: Option<String>,
    pub enabled: bool,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

/// A person to create. The password, when given, is a first password the
/// administrator hands over: it is hashed on arrival and kept nowhere else.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = Password, write_only))]
    pub password: Option<String>,
}

// Written by hand: a derived `Debug` would print the password.
impl fmt::Debug for NewUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewUser")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("password", &self.password.as_ref().map(|_| ".."))
            .finish()
    }
}

/// What an account is reopened with: an object, empty for the password the
/// person had, or with another one, hashed on arrival and kept nowhere else.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Reopening {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = Password, write_only, nullable = false))]
    pub password: Option<String>,
}

// Written by hand: a derived read takes `[]` for an object, and a password
// that is null for none, which reopens the account with the one it had.
impl<'de> Deserialize<'de> for Reopening {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ReadReopening)
    }
}

struct ReadReopening;

impl<'de> Visitor<'de> for ReadReopening {
    type Value = Reopening;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Reopening, A::Error> {
        let mut password = None;
        while let Some(name) = members.next_key::<String>()? {
            if name != "password" {
                return Err(A::Error::unknown_field(&name, &["password"]));
            }
            if password.is_some() {
                return Err(A::Error::duplicate_field("password"));
            }
            password = Some(members.next_value()?);
        }
        Ok(Reopening { password })
    }
}

// Written by hand: a derived `Debug` would print the password.
impl fmt::Debug for Reopening {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Reopening")
            .field("password", &self.password.as_ref().map(|_| ".."))
            .finish()
    }
}

/// The verdict on the audit chain of a realm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChainReport {
    pub intact: bool,
    /// How many events were verified before the end or the break.
    pub events: i64,
    /// The first event that does not follow the chain or, when only the head
    /// disagrees, the last one that does: 0 when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub broken_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub reason: Option<String>,
}

/// Whether the head of the audit chain is asked with a second signature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams), into_params(parameter_in = Query))]
pub struct HeadParameters {
    /// A whole number from 0 to 255. 1 asks for `pq_head` and `pq_key`, where
    /// the realm has such a key and the node serves `double-signed-heads`; any
    /// other asks for `head` alone.
    #[cfg_attr(feature = "openapi", param(maximum = 255))]
    pub pq: Option<u8>,
}

/// The head of the audit chain of a realm, signed when it was asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuditHead {
    /// A compact JWS in ES256, of the type `audit-head+jwt`. It says `iat`,
    /// `tenant_id`, `realm_id`, the rank `seq` of the last event, and its
    /// `hash` in base64url.
    pub head: String,
    /// The public key that verifies it, a JWK. By itself it proves nothing:
    /// its thumbprint is to be known from elsewhere.
    pub key: serde_json::Value,
    /// The claims of `head`, signed once more in ML-DSA-87. Both then say
    /// `pq_kid`, the thumbprint of `pq_key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub pq_head: Option<String>,
    /// The key that verifies `pq_head`, there when it is. Alone it proves nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub pq_key: Option<serde_json::Value>,
}

/// Which events of the audit chain are read. A parameter this version does
/// not know is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams), into_params(parameter_in = Query))]
#[serde(deny_unknown_fields)]
pub struct EventParameters {
    /// The rank the events follow: 0 when left out, refused under 0.
    #[cfg_attr(feature = "openapi", param(default = 0, minimum = 0))]
    pub after: Option<i64>,
    /// Events at most: 100 when left out, lowered to 500 past it, one at 0.
    #[cfg_attr(feature = "openapi", param(default = 100))]
    pub max: Option<u32>,
}

/// Events of the audit chain that follow each other, by rank: about 1 MiB of
/// them at most, but for one larger alone. A page shorter than `max` may not
/// be the last. An empty one says that nothing follows the rank asked, not
/// that the reader holds the whole chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuditEvents {
    pub items: Vec<AuditEvent>,
}

/// An event of the audit chain, as it was hashed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuditEvent {
    pub seq: i64,
    /// The SHA-256, in base64url, of the hash of the event before, `seq` on 8
    /// bytes, most significant first, and the text of `envelope`.
    pub hash: String,
    /// The very text that was hashed, itself a JSON object: hash the text
    /// once decoded, never the object written again.
    pub envelope: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RoleView {
    pub id: String,
    pub name: String,
    /// The client the role is said to. Null for a role of the realm.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub client_id: Option<String>,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub description: Option<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewRole {
    pub name: String,
    /// Absent, the role is a role of the realm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GroupView {
    pub id: String,
    pub name: String,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub description: Option<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewGroup {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// How long a grant or a membership stands, and why. Instants are written in
/// RFC 3339. Left out, it starts now and stands until it is taken away.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GrantTerms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub valid_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A grant or a membership as it was kept. A start asked in the past is
/// the instant it was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GrantView {
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub valid_from: String,
    #[cfg_attr(feature = "openapi", schema(required, format = DateTime))]
    pub valid_until: Option<String>,
    pub granted_by: String,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub reason: Option<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub granted_at: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PolicyView {
    pub id: String,
    pub client_id: String,
    pub name: String,
    pub resource_type: String,
    pub action: String,
    /// `permit` or `deny`.
    pub effect: String,
    /// `all` or `any`.
    pub combine: String,
    pub conditions: serde_json::Value,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

/// A policy to write for a client that guards resources.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewPolicy {
    pub name: String,
    pub resource_type: String,
    pub action: String,
    /// `permit` or `deny`.
    pub effect: String,
    /// `all` or `any`. Left out, every condition must hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub combine: Option<String>,
    pub conditions: serde_json::Value,
}

/// A mapper of a client: what its tokens say beyond their scopes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MapperView {
    pub id: String,
    pub client_id: String,
    pub name: String,
    /// The kind and its settings, as `{"kind": "attribute", "attribute": "department"}`.
    pub definition: serde_json::Value,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub claim: Option<String>,
    /// Among `access_token`, `id_token` and `userinfo`.
    pub targets: Vec<String>,
    /// The scope a grant must carry for it to apply. An audience without one
    /// applies to every grant; a mapper about the person names one, or says nothing.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub scope: Option<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

/// A mapper to give a client.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewMapper {
    pub name: String,
    pub definition: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    pub targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// A signing key of a realm: its public half and whether it still signs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyView {
    pub kid: String,
    pub alg: String,
    /// `active` signs and verifies, `retired` only verifies.
    pub status: String,
    pub public_jwk: serde_json::Value,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
}

/// A key to make: it replaces the active key of its algorithm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    pub alg: String,
}

/// The attributes of a person a caller reaches. Those whose name starts with
/// `policy.` are read with `policy:read`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AttributesView {
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

/// The attributes of a person, written whole in place of those the caller
/// reaches. Those whose name starts with `policy.` are written with
/// `policy:write`, and taken away only by a caller that holds `policy:read` too.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewAttributes {
    pub attributes: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RelationSchemaView {
    pub source: String,
    pub types: Vec<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub written_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewRelationSchema {
    pub source: String,
}

/// A schema of relations just written: its types, and how many relations
/// went with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WrittenRelationSchema {
    pub relations_removed: u64,
    pub types: Vec<String>,
}

/// A fault of a schema of relations, at the line it is on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SchemaFaultView {
    pub line: usize,
    pub message: String,
}

/// What a person allowed a client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ConsentView {
    pub client_id: String,
    pub scopes: Vec<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub granted_at: String,
}

/// A browser session of a person still open.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SessionView {
    pub id: String,
    /// What the person proved themselves with, in the order they did: `pwd`,
    /// `otp`, `pop`, `recovery_code`, or `email` for a mailed link.
    pub methods: Vec<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub authenticated_at: String,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub expires_at: String,
}

/// A role a person holds now, by one way.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HeldRoleView {
    pub role_id: String,
    pub name: String,
    #[cfg_attr(feature = "openapi", schema(required))]
    pub client_id: Option<String>,
    /// The group it comes through. Null when it was granted to the person.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub through_group: Option<String>,
    /// When this way ends. Null when it does not.
    #[cfg_attr(feature = "openapi", schema(required, format = DateTime))]
    pub until: Option<String>,
}

/// The settings of a realm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RealmSettingsView {
    /// Capabilities active on the process answering this request.
    pub features: Vec<String>,
    /// `closed`, `initial_token` or `open`.
    pub registration: String,
    pub registrable_scopes: Vec<String>,
    pub max_registered_clients: u32,
    /// Of each kind: where a person is sent back, and after signing out.
    pub max_redirect_uris: u32,
    pub max_daily_registrations: u32,
    /// What a registered client may ask to be handed back: `code` always.
    pub registrable_response_types: Vec<String>,
    /// `always`, or `public_clients`: a client that keeps a secret and is
    /// sent back to no loopback address then binds its codes to nothing.
    pub registered_clients_pkce: String,
    /// Null when the realm has no limit on the number of people.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub max_persons: Option<u32>,
    /// Null when the realm has no limit on the number of clients.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub max_clients: Option<u32>,
    /// The preferred mail language, or null for the default.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub mail_locale: Option<String>,
    pub password_reset: PasswordResetView,
}

/// Whether a person of the realm sets a new password through a mailed link,
/// on a node open to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PasswordResetView {
    pub open: bool,
}

/// Opens or closes a new password by link: a body without the field is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewPasswordReset {
    pub open: bool,
}

/// A capability of the node answering this request, as its registry
/// declares it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FeatureView {
    pub name: String,
    /// How far it is from being kept as it is: `stable`, `preview`,
    /// `experimental` or `deprecated`.
    pub stage: String,
    /// Whether a node told nothing serves it.
    pub enabled_by_default: bool,
    /// Whether the node answering this request serves it. It does not say
    /// that it can be used: what it rests on may be unset.
    pub enabled: bool,
    /// What that node no longer does without it, in one sentence.
    pub lost_when_off: String,
}

/// Replaces the realm's preferred language of mail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewRealmMail {
    /// `en`, `fr`, or null to remove the preference.
    #[cfg_attr(feature = "openapi", schema(default = json!(null)))]
    pub mail_locale: Option<String>,
}

/// Replaces both realm quotas. Omission and null remove a quota.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewRealmQuotas {
    /// Between 1 and 10000 when set.
    #[cfg_attr(feature = "openapi", schema(minimum = 1, maximum = 10000, default = json!(null)))]
    pub max_persons: Option<u32>,
    /// Between 1 and 10000 when set.
    #[cfg_attr(feature = "openapi", schema(minimum = 1, maximum = 10000, default = json!(null)))]
    pub max_clients: Option<u32>,
}

/// The settings of registration, written whole: a bound left out is its default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewRealmSettings {
    /// `closed`, `initial_token` or `open`.
    pub registration: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrable_scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_registered_clients: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_redirect_uris: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_daily_registrations: Option<u32>,
    /// Among the six types, `code` with them, each named once. Each type
    /// with `token` puts an access token in an address the browser holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrable_response_types: Option<Vec<String>>,
    /// `always` when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_clients_pkce: Option<String>,
}

/// What a realm asks of every sign-in, as an administrator reads it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignInPolicyView {
    /// `optional` or `required`.
    pub second_factor: String,
    /// Seconds, or null for no bound.
    #[cfg_attr(feature = "openapi", schema(required))]
    pub max_authentication_age: Option<u32>,
    /// Whether this node writes a requirement. A policy already written is
    /// served either way.
    pub accepts_requirements: bool,
}

/// What a realm asks of every sign-in, both fields sent: a field left out
/// is refused, never read as its default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewSignInPolicy {
    /// `optional` or `required`.
    pub second_factor: String,
    /// Seconds, from 300 to 43200, or null for no bound.
    #[serde(deserialize_with = "Option::deserialize")]
    #[cfg_attr(feature = "openapi", schema(required))]
    pub max_authentication_age: Option<u32>,
}

/// Whether a link mailed to a verified address signs in to a realm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignInLinkView {
    pub open: bool,
    /// Whether this node mails such links and takes them. The setting has no
    /// effect on a node that does not.
    pub served: bool,
}

/// Opens or closes sign-in by link: a body without the field is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewSignInLink {
    pub open: bool,
}

/// An initial access token as an administrator sees it: never the token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InitialTokenView {
    pub id: String,
    pub uses_left: u32,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub expires_at: String,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
    pub created_by: String,
}

/// An initial access token to make: for how many registrations, and for how
/// many seconds from now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewInitialToken {
    pub uses: u32,
    pub expires_in: i64,
}

/// An initial access token that was just made, with the one showing of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreatedInitialToken {
    #[serde(flatten)]
    pub view: InitialTokenView,
    #[cfg_attr(feature = "openapi", schema(format = Password))]
    pub initial_access_token: String,
}

// Written by hand: a derived `Debug` would print the token.
impl fmt::Debug for CreatedInitialToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedInitialToken")
            .field("view", &self.view)
            .field("initial_access_token", &"..")
            .finish()
    }
}

/// A webhook as an administrator sees it: neither its URL, which often
/// carries a token of its own, nor its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebhookView {
    pub id: String,
    /// Where its URL leads: a name in lower case or an address, with the
    /// port when it is not 443.
    pub host: String,
    /// The kinds of events it is to be sent, by name, sorted.
    pub kinds: Vec<String>,
    /// Whom the tokens it is sent name as their audience: a signal stream has
    /// one, and any other webhook has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub audience: Option<String>,
    #[cfg_attr(feature = "openapi", schema(format = DateTime))]
    pub created_at: String,
    /// The client of the administration plane that made it.
    pub created_by: String,
    /// Whether it is sent what it asks for: not once it is stopped, until a node
    /// takes an enable or a replay, or a pass where its failures stopped it.
    pub enabled: bool,
    /// Why it is stopped, when it is: `gone`, its receiver answered 410, or
    /// `failures`, ten attempts in a row failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub disabled_because: Option<String>,
    /// How many attempts failed since one last did not.
    pub failures: u8,
    /// The status its last attempt was answered with: absent before the first
    /// and after one that was not answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub last_status: Option<u16>,
    /// When the next attempt is made at the earliest, sooner for an enable that
    /// waits: absent once it is due, and while it is stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = DateTime, nullable = false))]
    pub next_attempt_at: Option<String>,
    /// How far its sending went: only to a caller that holds `audit:read`
    /// too, for a rank of the chain tells how many events its realm wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub progress: Option<WebhookProgress>,
}

/// How far the sending to a webhook went, by ranks of the chain of its realm.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebhookProgress {
    /// Where its sending started: no replay goes before it.
    pub start_rank: i64,
    /// Each event it asks for up to this rank was sent, or let go.
    pub reached_rank: i64,
    /// The last rank of the chain, read with the rest.
    pub head_rank: i64,
    /// When `reached_rank` last changed since the upgrade that shows it, or a
    /// signal of the event after it was taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = DateTime, nullable = false))]
    pub stepped_at: Option<String>,
    /// A replay that was asked and that no node took yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub replay_after: Option<i64>,
    /// While a replay is under way, the rank it goes to: a replay asked
    /// meanwhile waits until `reached_rank` is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub replaying_until: Option<i64>,
    /// Whether an enable was asked that no node took yet.
    pub resume_asked: bool,
    /// The rank of the event its last attempt was refused for, or could not read:
    /// the one a pass names. An attempt not answered, or a 410, leaves none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(nullable = false))]
    pub failing_rank: Option<i64>,
    /// Whether a pass waits, even while a 410 stops the webhook.
    pub pass_asked: bool,
}

/// A webhook to create. Its URL is used as it was written: its path, if any,
/// starts with a slash, and no segment of it is one or two dots, even escaped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewWebhook {
    /// An https URL of at most 2000 characters, without a user or a fragment, to a public name
    /// or address (IPv4 in decimals, IPv6 in brackets), path and query as in RFC 3986. Its host
    /// is shown, audited and sent to webhooks: a token goes in the path or the query.
    pub url: String,
    /// The kinds of events it asks for, at least one, each by its exact name
    /// and once: `docs/admin-api.md` tells what each is.
    pub kinds: Vec<String>,
}

// Written by hand: a derived `Debug` would print the URL.
impl fmt::Debug for NewWebhook {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewWebhook")
            .field("url", &"..")
            .field("kinds", &self.kinds)
            .finish()
    }
}

/// A signal stream to create: a webhook that is sent signed security event
/// tokens in place of the events themselves.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewSignalStream {
    /// Where the tokens are pushed: a URL as that of a webhook.
    pub url: String,
    /// The kinds of events whose signals it asks for, at least one, each by its
    /// exact name and once. Those of the stream itself are added.
    pub kinds: Vec<String>,
    /// Whom its tokens are for, 512 printable ASCII characters without a space
    /// at most. The issuer of the realm is refused, and no API is to have it.
    pub audience: String,
}

// Written by hand: a derived `Debug` would print the URL.
impl fmt::Debug for NewSignalStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewSignalStream")
            .field("url", &"..")
            .field("kinds", &self.kinds)
            .field("audience", &self.audience)
            .finish()
    }
}

/// A webhook that was just created, with the one showing of its secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreatedWebhook {
    #[serde(flatten)]
    pub view: WebhookView,
    /// `whsec_`, then 32 bytes in base64 with their padding.
    #[cfg_attr(feature = "openapi", schema(format = Password))]
    pub secret: String,
}

// Written by hand: a derived `Debug` would print the secret.
impl fmt::Debug for CreatedWebhook {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedWebhook")
            .field("view", &self.view)
            .field("secret", &"..")
            .finish()
    }
}

/// A replay of a webhook: each event it asks for after a rank of the chain of
/// its realm is sent to it again, in order. The rank is no earlier than where
/// the sending to the webhook started: the event that created it or, for a
/// webhook created before saffui could replay, the rank its sending had
/// reached at the upgrade. It is no later than the last event of the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct WebhookReplay {
    /// A rank of the chain, the number `chainseq` writes as text.
    pub after: i64,
}

/// Which event a webhook is to be sent no more: the one at the
/// `failing_rank` its progress shows, and no other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct WebhookPass {
    /// A rank of the chain, the number `chainseq` writes as text.
    pub rank: i64,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        AttributesView, ClientView, CreatedClient, CreatedInitialToken, CreatedWebhook,
        InitialTokenView, Items, ListParameters, NewAttributes, NewClient, NewSignalStream,
        NewUser, NewWebhook, NoParameters, PROBLEM_TYPE_BASE, Page, Problem, Reopening,
        RoleSortKey, RotatedSecret, Sort, SortDirection, UnknownSort, WebhookView,
    };

    #[test]
    fn a_list_reads_its_four_parameters_and_refuses_one_it_does_not_know() {
        let read = serde_json::from_value::<ListParameters>;

        assert_eq!(
            read(json!({ "first": 40, "max": 10, "count": true, "sort": "name:desc" }))
                .expect("the four parameters"),
            ListParameters {
                first: Some(40),
                max: Some(10),
                count: Some(true),
                sort: Some("name:desc".to_owned()),
            }
        );
        assert_eq!(read(json!({})).expect("none"), ListParameters::default());
        assert!(
            read(json!({ "total": true })).is_err(),
            "a parameter this version does not know is not ignored"
        );
    }

    #[test]
    fn a_list_that_is_never_paged_reads_no_parameter_and_refuses_each() {
        let read = serde_json::from_value::<NoParameters>;

        assert_eq!(read(json!({})).expect("none"), NoParameters {});
        for asked in [
            json!({ "max": 5 }),
            json!({ "first": 0 }),
            json!({ "sort": "name" }),
        ] {
            assert!(read(asked.clone()).is_err(), "{asked}");
        }
    }

    #[test]
    fn a_sort_names_one_key_of_its_list_and_runs_ascending_unless_told_otherwise() {
        let sort = |written: Option<&str>| {
            let parameters = ListParameters {
                sort: written.map(str::to_owned),
                ..ListParameters::default()
            };
            parameters.read_sort::<RoleSortKey>()
        };
        let by_name = |direction| {
            Ok(Some(Sort {
                key: RoleSortKey::Name,
                direction,
            }))
        };

        assert_eq!(sort(None), Ok(None));
        assert_eq!(sort(Some("name")), by_name(SortDirection::Ascending));
        assert_eq!(sort(Some("name:asc")), by_name(SortDirection::Ascending));
        assert_eq!(sort(Some("name:desc")), by_name(SortDirection::Descending));
        for unknown in [
            "",
            "username",
            "Name",
            "name:DESC",
            "name:up",
            "name:",
            ":asc",
            "name:asc:desc",
            "name desc",
            "-name",
        ] {
            assert_eq!(sort(Some(unknown)), Err(UnknownSort), "{unknown:?}");
        }
    }

    #[test]
    fn a_bounded_list_is_its_items_alone_and_a_page_says_the_window_it_was_read_in() {
        assert_eq!(
            serde_json::to_value(Items { items: vec!["a"] }).expect("a list"),
            json!({ "items": ["a"] })
        );
        let page = Page {
            items: vec!["a"],
            first: 0,
            max: 500,
            total: None,
        };
        assert_eq!(
            serde_json::to_value(page).expect("a page"),
            json!({ "items": ["a"], "first": 0, "max": 500 }),
            "a total not asked for is not there"
        );
    }

    #[test]
    fn attributes_read_tolerate_a_member_this_version_does_not_know_and_attributes_written_refuse_it()
     {
        let sent = json!({ "attributes": { "department": "sales" }, "since": "2026" });

        let read = serde_json::from_value::<AttributesView>(sent.clone())
            .expect("an answer tolerates a member added later");
        assert_eq!(read.attributes["department"], "sales");
        assert!(
            serde_json::from_value::<NewAttributes>(sent).is_err(),
            "a request refuses a member it does not know"
        );
        let attributes = read.attributes;
        assert_eq!(
            serde_json::to_value(NewAttributes {
                attributes: attributes.clone()
            })
            .expect("a request"),
            serde_json::to_value(AttributesView { attributes }).expect("an answer"),
            "one format on the wire, each way"
        );
    }

    #[test]
    fn a_problem_is_typed_by_its_code_under_one_absolute_base_and_says_nothing_else() {
        let problem = Problem::new("realm.not_found", 100, "No such realm.", 404);

        assert_eq!(
            serde_json::to_value(&problem).expect("a problem"),
            serde_json::json!({
                "type": format!("{PROBLEM_TYPE_BASE}realm.not_found"),
                "title": "No such realm.",
                "status": 404,
                "code": "realm.not_found",
                "error_code": 100,
            })
        );
        // Absolute: a type relative to the host that sent it would differ by deployment.
        assert!(
            PROBLEM_TYPE_BASE.starts_with("https://") && PROBLEM_TYPE_BASE.ends_with("/problems/"),
            "{PROBLEM_TYPE_BASE}"
        );
    }

    #[test]
    fn a_client_to_create_binds_its_codes_to_a_verifier_unless_told_otherwise() {
        let read = |written: &str| {
            serde_json::from_str::<NewClient>(written)
                .expect("a client to create")
                .require_pkce
        };

        assert!(read(r#"{"client_id": "webapp"}"#), "left out");
        assert!(
            read(r#"{"client_id": "webapp", "require_pkce": true}"#),
            "held to its verifier"
        );
        assert!(
            !read(r#"{"client_id": "webapp", "require_pkce": false}"#),
            "let off"
        );
    }

    #[test]
    fn a_created_client_does_not_print_its_secret() {
        let created = CreatedClient {
            client: ClientView {
                client_id: "billing".to_owned(),
                name: "Billing".to_owned(),
                public: false,
                redirect_uris: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                jwks_uri: None,
                request_uris: Vec::new(),
                initiate_login_uri: None,
                response_types: vec!["code".to_owned()],
                consent: false,
                scopes: Vec::new(),
                capabilities: Vec::new(),
                id_token_signed_response_alg: None,
                token_endpoint_auth_method: "client_secret_basic".to_owned(),
                token_endpoint_auth_signing_alg: None,
                request_object_signing_alg: None,
                require_signed_request_object: false,
                require_pkce: true,
                require_pushed_authorization_requests: false,
                subject_type: "public".to_owned(),
                sector_identifier_uri: None,
                session_management_enabled: false,
                enabled: true,
                created_at: "2026-10-31T00:00:00Z".to_owned(),
            },
            client_secret: Some("hunter2".to_owned()),
        };

        let printed = format!("{created:?}");

        assert!(printed.contains("billing"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn a_turned_over_secret_does_not_print() {
        let rotated = RotatedSecret {
            client_secret: "hunter2".to_owned(),
        };

        let printed = format!("{rotated:?}");

        assert!(printed.contains("RotatedSecret"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn a_made_initial_token_does_not_print() {
        let created = CreatedInitialToken {
            view: InitialTokenView {
                id: "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69".to_owned(),
                uses_left: 1,
                expires_at: "2026-11-25T00:00:00Z".to_owned(),
                created_at: "2026-11-24T00:00:00Z".to_owned(),
                created_by: "operator".to_owned(),
            },
            initial_access_token: "hunter2".to_owned(),
        };

        let printed = format!("{created:?}");

        assert!(printed.contains("operator"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn a_webhook_to_create_does_not_print_its_url_nor_one_created_its_secret() {
        let wanted = NewWebhook {
            url: "https://hooks.saffui.github.io/hunter2".to_owned(),
            kinds: vec!["person.created".to_owned()],
        };
        let created = CreatedWebhook {
            view: WebhookView {
                id: "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69".to_owned(),
                host: "hooks.saffui.github.io".to_owned(),
                kinds: vec!["person.created".to_owned()],
                audience: None,
                created_at: "2026-12-01T00:00:00Z".to_owned(),
                created_by: "operator".to_owned(),
                enabled: true,
                disabled_because: None,
                failures: 0,
                last_status: None,
                next_attempt_at: None,
                progress: None,
            },
            secret: "whsec_hunter2".to_owned(),
        };

        let stream = NewSignalStream {
            url: wanted.url.clone(),
            kinds: wanted.kinds.clone(),
            audience: "https://signals.example.test".to_owned(),
        };

        for printed in [
            format!("{wanted:?}"),
            format!("{created:?}"),
            format!("{stream:?}"),
        ] {
            assert!(printed.contains("person.created"), "{printed}");
            assert!(!printed.contains("hunter2"), "{printed}");
        }
    }

    #[test]
    fn a_person_to_create_does_not_print_their_password() {
        let wanted = NewUser {
            username: "ada".to_owned(),
            email: None,
            display_name: None,
            password: Some("hunter2".to_owned()),
        };

        let printed = format!("{wanted:?}");

        assert!(printed.contains("ada"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn a_reopening_reads_a_password_or_none_and_does_not_print_it() {
        let read = |body| serde_json::from_value::<Reopening>(body).expect("a body");

        let wanted = read(json!({ "password": "hunter2" }));

        assert_eq!(wanted.password.as_deref(), Some("hunter2"));
        let printed = format!("{wanted:?}");
        assert!(printed.contains("password"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
        assert_eq!(read(json!({})).password, None);
    }
}

//! Registration of a client through the protocol (RFC 7591), and the
//! management of what was registered (RFC 7592). Closed unless the realm
//! opens it. A client registered so asks each person before it acts in
//! their name, holds no capability, and is managed with a token that serves
//! once and is replaced by the next at each use. A request is counted
//! against its caller, and refused what costs nothing to refuse, before any
//! key of it is checked.

use std::net::IpAddr;

use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::discovery::name_issuer;
use super::response::ResponseType;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::clients::authenticate::is_current_secret;
use crate::clients::metadata::{
    WantedMetadata, judge_registered_types, judge_wanted_metadata, list_registered_grant_types,
    read_client_metadata,
};
use crate::clients::register::{
    CheckedClient, ClientChecker, NewClient, check_new_client, choose_pkce_requirement,
    describe_backchannel_host, describe_called_hosts, insert_checked_client, is_on_a_return_host,
    judge_merged_client, provision_assertion_algorithm, read_sector_document, rewrite_client,
};
use crate::clients::registration::{draw_bearer_token, draw_client_identifier};
use crate::clients::subject::{SubjectType, WantedSubject};
use crate::clients::{
    AssertionAlgorithm, Client, ClientAuthMethod, check_client_identifier, read_client_keys,
    read_redirect_host,
};
use crate::error::{ErrorCode, ErrorKind, Failure};
use crate::events::webhooks::target::Destination;
use crate::keys::rotate::list_active_algorithms;
use crate::login::throttle::{admit_client_change, admit_registration, admit_registration_change};
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::ports::transport::ServerName;
use crate::secret::Secret;
use crate::settings::RegistrationParity;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::settings::{
    RealmSettings, RegisteredClientsPkce, RegistrationPolicy, check_registration_budget,
    check_registration_quota, parse_stored_settings, read_settings_closed,
};
use crate::tenancy::{RealmName, RealmScope};

/// How many of the families, and of the offline sessions, the end of a
/// registration took back its event names: the rest are counted.
const MOST_NAMED_FAMILIES: u32 = 100;

/// The day of the budget of registrations of a realm.
const REGISTRATION_DAY: Duration = Duration::days(1);

/// The dialect of the registration endpoints (RFC 7591, section 3.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationError {
    InvalidRedirectUri,
    InvalidClientMetadata,
    InvalidSoftwareStatement,
    /// A token missing, unknown, spent or expired, or a client the token
    /// does not manage (RFC 6750 and RFC 7592, section 2).
    InvalidToken,
    AccessDenied,
    ServerError,
    TemporarilyUnavailable,
}

impl RegistrationError {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidClientMetadata => "invalid_client_metadata",
            Self::InvalidSoftwareStatement => "invalid_software_statement",
            Self::InvalidToken => "invalid_token",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

/// A refusal of the registration endpoints, and the refusal of the catalog
/// behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationFailure {
    pub error: RegistrationError,
    pub cause: Failure,
}

impl From<Failure> for RegistrationFailure {
    fn from(cause: Failure) -> Self {
        let error = match cause.code {
            ErrorCode::RedirectUriInvalid => RegistrationError::InvalidRedirectUri,
            ErrorCode::SoftwareStatementRefused => RegistrationError::InvalidSoftwareStatement,
            // A realm or a client that does not exist answers as a token
            // nobody handed out.
            ErrorCode::RealmNotFound | ErrorCode::ClientNotFound => RegistrationError::InvalidToken,
            other => match other.kind() {
                ErrorKind::Unauthenticated => RegistrationError::InvalidToken,
                ErrorKind::Forbidden => RegistrationError::AccessDenied,
                ErrorKind::Unavailable | ErrorKind::TooFrequent => {
                    RegistrationError::TemporarilyUnavailable
                }
                ErrorKind::Internal | ErrorKind::Conflict => RegistrationError::ServerError,
                ErrorKind::Invalid
                | ErrorKind::TooLarge
                | ErrorKind::MediaTypeUnsupported
                | ErrorKind::NotFound => RegistrationError::InvalidClientMetadata,
            },
        };
        Self { error, cause }
    }
}

impl From<ErrorCode> for RegistrationFailure {
    fn from(code: ErrorCode) -> Self {
        Failure::new(code).into()
    }
}

impl From<StorageError> for RegistrationFailure {
    fn from(error: StorageError) -> Self {
        Failure::from(error).into()
    }
}

/// What a request to register a client, or to change a registration,
/// carried, as the endpoint read it.
pub struct RegistrationRequest<'a> {
    /// Where it comes from, for the brake. Unknown, nothing is counted.
    pub caller: Option<IpAddr>,
    /// Its bearer token: an initial access token at a registration, the
    /// token of the registration at a change.
    pub token: Option<&'a str>,
    /// Its body, unread: no member of it is read before the request is
    /// counted, and its token spent at a registration or proven at a
    /// change, where it is replaced with what the change writes.
    pub body: &'a [u8],
}

/// What the endpoints say of a registered client (RFC 7591, section 3.2.1):
/// its metadata as registered, where it is managed, the token that manages
/// it next, and its secret the one time it is shown.
// No `Debug`: it carries a token, and a secret once.
pub struct RegistrationAnswer(Value);

impl RegistrationAnswer {
    #[must_use]
    pub fn into_document(self) -> Value {
        self.0
    }
}

/// Checks that a request that carries metadata says it is JSON, as RFC
/// 7591, section 3.1, sends it: a page of another site posts a form or
/// text without asking the browser first, never JSON. A parameter such as
/// a charset is allowed.
///
/// # Errors
///
/// Returns [`RegistrationError::InvalidClientMetadata`].
pub fn check_metadata_media_type(content_type: Option<&str>) -> Result<(), RegistrationFailure> {
    let essence = content_type
        .and_then(|written| written.split(';').next())
        .unwrap_or_default()
        .trim();
    if essence.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err(Failure::with_detail(ErrorCode::ClientMetadataInvalid, "not application/json").into())
    }
}

/// Reads a body as JSON. A body that is not is metadata that cannot be read.
fn read_document(body: &[u8]) -> Result<Value, Failure> {
    serde_json::from_slice(body)
        .map_err(|_| Failure::with_detail(ErrorCode::ClientMetadataInvalid, "not JSON"))
}

/// The settings of a realm as this node judges a client that registers
/// itself under them: closed, as if the realm kept the defaults a node of a
/// version before reads, whatever it says.
fn narrow_to_node(app: &App, settings: RealmSettings) -> RealmSettings {
    match app.settings.registration_parity {
        RegistrationParity::Open => settings,
        RegistrationParity::Closed => {
            let defaults = RealmSettings::default();
            RealmSettings {
                registrable_response_types: defaults.registrable_response_types,
                registered_clients_pkce: defaults.registered_clients_pkce,
                ..settings
            }
        }
    }
}

/// Checks that a realm under `settings` takes one more registration: below
/// its bound of clients, and of registrations in a day.
async fn check_registration_room(
    work: &mut dyn UnitOfWork,
    since: OffsetDateTime,
    settings: &RealmSettings,
) -> Result<(), Failure> {
    let total_limit = settings.max_clients.map(|limit| limit.saturating_sub(1));
    let (counts, total) = if let Some(limit) = total_limit {
        work.count_clients_for_registration(since, limit).await?
    } else {
        (work.count_registrations(since).await?, 0)
    };
    check_registration_quota(counts.registered, settings)?;
    check_registration_budget(counts.since, settings)?;
    if total_limit.is_some_and(|limit| total >= u64::from(limit)) {
        return Err(ErrorCode::RealmQuotaReached.into());
    }
    Ok(())
}

/// Lets a request to register in, or refuses it, in a first unit of work
/// committed before anything of the request is read: closed, never; past
/// what its caller may register, never. A first look at the bounds of the
/// realm follows, so that a full realm costs no key: the counts taken under
/// the row of the settings are the ones that hold. The initial access token
/// a request must present is read before that look, which a caller without
/// one never causes, and spent after it, a use being a use whatever the
/// metadata say; a realm without room spends none. The count of the caller
/// is kept whatever is refused.
/// Returns the settings that let it in, and the token it spent.
async fn admit_registration_request(
    app: &App,
    scope: RealmScope,
    request: &RegistrationRequest<'_>,
) -> Result<(RealmSettings, Option<Uuid>), Failure> {
    let mut work = app.storage.begin(scope).await?;
    let document = work.read_realm_settings().await?;
    let settings = narrow_to_node(
        app,
        parse_stored_settings(document.as_ref())
            .map_err(|_| Failure::new(ErrorCode::RegistrationClosed))?,
    );
    let asks_initial_token = match settings.registration {
        RegistrationPolicy::Closed => return Err(Failure::new(ErrorCode::RegistrationClosed)),
        RegistrationPolicy::InitialToken => true,
        RegistrationPolicy::Open => false,
    };
    admit_registration(app, work.as_mut(), request.caller).await?;
    let now = app.now();
    let digest = request
        .token
        .filter(|_| asks_initial_token)
        .map(|token| app.digester.sha256(token.as_bytes()));
    let live = match &digest {
        Some(digest) => work.find_live_initial_access_token(digest, now).await?,
        None => None,
    };
    if asks_initial_token && live.is_none() {
        work.commit().await?;
        return Err(Failure::new(ErrorCode::RegistrationTokenInvalid));
    }
    let room = check_registration_room(work.as_mut(), now - REGISTRATION_DAY, &settings).await;
    if let Err(failure) = &room
        && matches!(
            failure.code,
            ErrorCode::StorageUnavailable | ErrorCode::Internal
        )
    {
        return Err(failure.clone());
    }
    let initial_token = match (&digest, &room) {
        (Some(digest), Ok(())) => work.spend_initial_access_token(digest, now).await?,
        _ => live,
    };
    work.commit().await?;
    if asks_initial_token && initial_token.is_none() {
        return Err(Failure::new(ErrorCode::RegistrationTokenInvalid));
    }
    room?;
    Ok((settings, initial_token))
}

/// A first look at the algorithm of the identity tokens of a client whose
/// keys are to be checked, so that one the realm cannot sign in costs no
/// check: the look taken where the client is written is the one that holds.
/// A client without keys costs nothing more, and is looked at there alone.
async fn look_at_id_token_algorithm(
    app: &App,
    scope: RealmScope,
    wanted: &WantedMetadata,
) -> Result<(), Failure> {
    if wanted.jwks.is_none() {
        return Ok(());
    }
    let keys = app
        .storage
        .begin_snapshot(scope)
        .await?
        .list_token_keys()
        .await?;
    if list_active_algorithms(app.signer.as_ref(), &keys).contains(&wanted.id_token_alg) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::KeyAlgorithmUnavailable))
    }
}

/// Checks what a client asks of its registration as any client is checked,
/// by [`check_new_client`]: its addresses, name, method, keys with the share
/// of the realm, and algorithms. Registered by anyone the realm let in, it
/// asks each person before it acts in their name, holds no capability, is
/// handed back `types`, and binds its codes to a verifier as `pkce` says.
/// Its scopes, types and verifier are judged again on the settings held
/// where it is written.
async fn check_registered_metadata<'a>(
    app: &App,
    scope: RealmScope,
    client_id: &'a str,
    wanted: &'a WantedMetadata,
    registered: (&'a [ResponseType], RegisteredClientsPkce),
    subject: WantedSubject<'a>,
) -> Result<CheckedClient<'a>, Failure> {
    let (types, pkce) = registered;
    let jwks_uri = wanted.jwks_uri.as_deref();
    let wanted = NewClient {
        client_id,
        name: wanted.name.as_deref().unwrap_or(client_id),
        scopes: &[],
        capabilities: &[],
        redirect_uris: &wanted.redirect_uris,
        post_logout_redirect_uris: &wanted.post_logout_redirect_uris,
        frontchannel_logout_uri: wanted.frontchannel_logout_uri.as_deref(),
        backchannel_logout_uri: wanted.backchannel_logout_uri.as_deref(),
        response_types: types,
        public: wanted.method == ClientAuthMethod::None,
        requires_consent: true,
        id_token_signed_response_alg: Some(wanted.id_token_alg),
        auth_method: Some(wanted.method),
        jwks: wanted.jwks.as_ref(),
        jwks_uri,
        request_uris: &wanted.request_uris,
        initiate_login_uri: wanted.initiate_login_uri.as_deref(),
        auth_signing_alg: provision_assertion_algorithm(app, wanted.signing, jwks_uri),
        request_object_signing_alg: wanted.request_object_signing_alg,
        require_signed_request_object: false,
        require_pkce: choose_pkce_requirement(wanted.method, &wanted.redirect_uris, pkce),
        require_pushed_authorization_requests: false,
        subject,
        created_by: None,
    };
    check_new_client(app, ClientChecker::Registration(scope.realm()), wanted).await
}

/// Registers a client through the protocol, as the realm allows: never when
/// it is closed, with an initial access token when it asks for one. The
/// request is counted against its caller first, its token is spent next,
/// and only then is its body read.
///
/// # Errors
///
/// Returns the refusal in the words of RFC 7591, with the refusal of the
/// catalog behind it.
pub async fn register_dynamic_client(
    app: &App,
    realm: &str,
    request: RegistrationRequest<'_>,
) -> Result<RegistrationAnswer, RegistrationFailure> {
    let (realm_name, scope) = resolve_realm(app, realm).await?;
    let (admitted, initial_token) = admit_registration_request(app, scope, &request).await?;

    let parity = app.settings.registration_parity;
    let wanted = read_client_metadata(&read_document(request.body)?, parity)?;
    let types = judge_registered_types(&wanted, &admitted)?;
    look_at_id_token_algorithm(app, scope, &wanted).await?;
    let client_id = draw_client_identifier(app)?;
    let registered = (types.as_slice(), admitted.registered_clients_pkce);
    let checked = check_registered_metadata(
        app,
        scope,
        &client_id,
        &wanted,
        registered,
        wanted.subject(),
    )
    .await?;
    // What the realm refuses is refused before a document is counted and read.
    judge_wanted_metadata(&wanted, &admitted)?;
    let daily_reads = Some(admitted.max_daily_registrations);
    let checked = read_sector_document(app, scope, checked, daily_reads).await?;
    let keys = checked.kept_keys().cloned();
    let (token, token_digest) = draw_bearer_token(app)?;

    let mut work = app.storage.begin(scope).await?;
    // Counted under the row of the settings: two registrations of the realm
    // count one after the other, and a change of the settings waits.
    let held = narrow_to_node(
        app,
        parse_stored_settings(Some(&work.lock_realm_settings().await?))
            .map_err(|_| Failure::new(ErrorCode::RegistrationClosed))?,
    );
    // Changed since the request was let in: it was let in under another rule.
    if held.registration != admitted.registration {
        return Err(ErrorCode::RegistrationClosed.into());
    }
    let now = app.now();
    check_registration_room(work.as_mut(), now - REGISTRATION_DAY, &held).await?;
    let scopes = judge_wanted_metadata(&wanted, &held)?;
    judge_registered_types(&wanted, &held)?;
    let checked = checked
        .with_pkce(held.registered_clients_pkce)
        .with_scopes(&scopes)?;
    let (client, secret, mut told) = insert_checked_client(app, work.as_mut(), checked).await?;
    work.insert_client_registration(&client.client_id, &token_digest, now)
        .await?;
    told["actor"] = match initial_token {
        Some(token_id) => json!({ "initial_token_id": token_id.to_string() }),
        None => json!({ "client_id": client.client_id }),
    };
    record_event(app, work.as_mut(), EventKind::ClientRegistered, told).await?;
    work.commit().await?;
    Ok(describe_registered_client(
        app,
        &realm_name,
        &client,
        secret.as_ref(),
        keys.as_ref(),
        &token,
    ))
}

/// The digest of the token a request presents to manage `client_id`. What
/// is not written as a client identifier is managed by no token.
fn digest_presented_token(
    app: &App,
    client_id: &str,
    token: Option<&str>,
) -> Result<[u8; 32], Failure> {
    let refused = || Failure::new(ErrorCode::RegistrationTokenInvalid);
    check_client_identifier(client_id).map_err(|_| refused())?;
    let token = token.ok_or_else(refused)?;
    Ok(app.digester.sha256(token.as_bytes()))
}

/// Reads what was registered, with the token of the registration, and
/// returns it with the next token: the one presented is spent.
///
/// # Errors
///
/// Returns [`RegistrationError::InvalidToken`] for a token that does not
/// manage this client, whether the client exists or not, or the storage
/// failure.
pub async fn read_registered_client(
    app: &App,
    realm: &str,
    client_id: &str,
    token: Option<&str>,
) -> Result<RegistrationAnswer, RegistrationFailure> {
    let (realm_name, scope) = resolve_realm(app, realm).await?;
    let presented = digest_presented_token(app, client_id, token)?;
    let (next, next_digest) = draw_bearer_token(app)?;
    let mut work = app.storage.begin(scope).await?;
    if !work
        .rotate_registration_token(client_id, &presented, &next_digest)
        .await?
    {
        return Err(ErrorCode::RegistrationTokenInvalid.into());
    }
    let client = work
        .read_client(client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or(ErrorCode::RegistrationTokenInvalid)?;
    let keys = read_client_keys(work.as_mut(), &client).await?;
    work.commit().await?;
    Ok(describe_registered_client(
        app,
        &realm_name,
        &client,
        None,
        keys.as_ref(),
        &next,
    ))
}

/// Whether a change makes each person answer again for the client: it is
/// to be sent codes on a host they never allowed, told of their sessions on
/// one, or it proves itself with other keys than those it held when they did.
fn is_consent_to_renew(
    kept: &Client,
    kept_keys: Option<&Value>,
    wanted: &WantedMetadata,
    keys: Option<&Value>,
) -> bool {
    let kept_hosts = list_redirect_hosts(kept);
    let adds_host = wanted
        .redirect_uris
        .iter()
        .any(|uri| !kept_hosts.contains(&read_redirect_host(uri)));
    adds_host
        || moves_posted_host(kept, wanted)
        || kept_keys != keys
        || moves_published_keys(kept, wanted)
}

/// Whether the client is to publish its keys at another address than the
/// one it held, written as it is: whoever serves there proves it. Keys read
/// again at the same address are not other keys.
fn moves_published_keys(kept: &Client, wanted: &WantedMetadata) -> bool {
    kept.jwks_uri.as_deref() != wanted.jwks_uri.as_deref()
}

fn list_redirect_hosts(client: &Client) -> Vec<&str> {
    let hosts = client.redirect_uris.iter();
    hosts.map(|uri| read_redirect_host(uri)).collect()
}

/// Whether the client is to be posted its logout tokens on a host no person
/// allowed: one they allowed is that of a redirect URI kept, or the one the
/// client was posted on when they did. Each person answers again for it.
fn moves_posted_host(kept: &Client, wanted: &WantedMetadata) -> bool {
    let kept_hosts = list_redirect_hosts(kept);
    let posted = read_posted_host(wanted.backchannel_logout_uri.as_deref());
    posted.is_some_and(|posted| {
        let is_posted = |host: &str| host.eq_ignore_ascii_case(&posted);
        !kept_hosts.iter().any(|host| is_posted(host))
            && !read_posted_host(kept.backchannel_logout_uri.as_deref())
                .is_some_and(|kept| is_posted(&kept))
    })
}

/// Whether the client is to be posted its logout tokens on another host than
/// the one it was, or on one where it was posted none: the sessions it served
/// before are not told of there, whichever host it moves to.
fn changes_posted_host(kept: &Client, wanted: &WantedMetadata) -> bool {
    let posted = read_posted_host(wanted.backchannel_logout_uri.as_deref());
    let kept = read_posted_host(kept.backchannel_logout_uri.as_deref());
    posted.is_some_and(|posted| !kept.is_some_and(|kept| kept.eq_ignore_ascii_case(&posted)))
}

fn read_posted_host(uri: Option<&str>) -> Option<String> {
    Some(match Destination::parse(uri?)?.host {
        ServerName::Name(name) => name.as_str().to_owned(),
        ServerName::Address(address) => address.to_string(),
    })
}

/// Withdraws every consent a client was given, and takes back what it
/// holds in the name of each person, as a withdrawal does: its refresh
/// tokens are revoked and their offline sessions end. Returns what the
/// event says of it.
async fn withdraw_client_consents(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<Value, Failure> {
    let withdrawn = work.delete_consents_of_client(client_id).await?;
    let mut told = revoke_client_grants(app, work, client_id).await?;
    told["consents_withdrawn"] = json!(withdrawn);
    Ok(told)
}

/// Revokes every refresh token a client holds, for whoever it is, and ends
/// the offline sessions they lived in. Returns what the event says of it,
/// bounded however many there were.
pub(crate) async fn revoke_client_grants(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<Value, Failure> {
    let revoked = work
        .revoke_every_refresh_family_of_client(client_id, app.now(), MOST_NAMED_FAMILIES)
        .await?;
    let named: Vec<String> = revoked.named.iter().map(Uuid::to_string).collect();
    let offline: Vec<String> = revoked
        .named_offline_sessions
        .iter()
        .map(Uuid::to_string)
        .collect();
    Ok(json!({
        "offline_sessions": offline,
        "offline_sessions_ended": revoked.offline_sessions,
        "refresh_families": named,
        "refresh_families_revoked": revoked.families,
        "refresh_tokens_revoked": revoked.tokens,
    }))
}

/// What the chain keeps of a registered client changed: where it is called,
/// by its host, as the chain keeps every destination; and whether its codes
/// are bound, or its requests read, otherwise than they `were`.
fn describe_changed_client(client: &Client, were: (bool, Option<AssertionAlgorithm>)) -> Value {
    let mut told = json!({
        "actor": { "client_id": client.client_id },
        "client_id": client.client_id,
        "redirect_uris": client.redirect_uris,
        "frontchannel_logout_uri": client.frontchannel_logout_uri,
        "backchannel_logout_host": describe_backchannel_host(client),
        "scopes": client.scopes,
    });
    describe_called_hosts(client, &mut told);
    if client.require_pkce != were.0 {
        told["require_pkce"] = json!(client.require_pkce);
    }
    if client.request_object_signing_alg != were.1 {
        told["request_object_signing_alg"] = json!(
            client
                .request_object_signing_alg
                .map(AssertionAlgorithm::name)
        );
    }
    told
}

/// Shares the settings a change is judged by until the commit: a change of
/// them waits, and so does every creation of the realm, while other changes
/// do not. Returns them, with the scopes the change may hold.
async fn judge_change_by_shared_settings(
    app: &App,
    work: &mut dyn UnitOfWork,
    wanted: &WantedMetadata,
) -> Result<(RealmSettings, Vec<String>), Failure> {
    let held = read_settings_closed(work.read_realm_settings_for_share().await?);
    let held = narrow_to_node(app, held);
    if held.registration == RegistrationPolicy::Closed {
        return Err(Failure::new(ErrorCode::RegistrationClosed));
    }
    let scopes = judge_wanted_metadata(wanted, &held)?;
    Ok((held, scopes))
}

/// Replaces what a registered client says of itself (RFC 7592, section
/// 2.2). The request names the client it changes, and a secret it presents
/// is the one the client keeps. It is counted against its caller and its
/// client before its body is read, and against the changes the realm takes
/// in a day from wherever they come once its body names the client: a body
/// that cannot be read spends nothing of the realm. It is judged by the
/// rule of a registration, on the settings held, and the client keeps its
/// identifier, its method and its secret. A realm closed since takes no
/// change. A change that is refused changes nothing, its token included.
///
/// # Errors
///
/// As [`read_registered_client`], [`RegistrationError::AccessDenied`] past
/// the changes the client or the realm may make in a day, and the refusal
/// of the metadata.
pub async fn update_registered_client(
    app: &App,
    realm: &str,
    client_id: &str,
    request: RegistrationRequest<'_>,
) -> Result<RegistrationAnswer, RegistrationFailure> {
    let (realm_name, scope) = resolve_realm(app, realm).await?;
    let presented = digest_presented_token(app, client_id, request.token)?;
    let mut work = app.storage.begin(scope).await?;
    if !work
        .matches_registration_token(client_id, &presented)
        .await?
    {
        return Err(ErrorCode::RegistrationTokenInvalid.into());
    }
    admit_registration(app, work.as_mut(), request.caller).await?;
    admit_client_change(app, work.as_mut(), client_id).await?;
    work.commit().await?;

    let parity = app.settings.registration_parity;
    let wanted = read_client_metadata(&read_document(request.body)?, parity)?;
    if wanted.client_id.as_deref() != Some(client_id) {
        return Err(Failure::with_detail(ErrorCode::ClientMetadataInvalid, "client_id").into());
    }
    let mut counting = app.storage.begin(scope).await?;
    let settings = read_settings_closed(counting.read_realm_settings().await?);
    let settings = narrow_to_node(app, settings);
    admit_registration_change(app, counting.as_mut(), settings.max_daily_registrations).await?;
    counting.commit().await?;
    look_at_id_token_algorithm(app, scope, &wanted).await?;
    // What its types and its subjects are stays as it was made: checked
    // against what is kept, below.
    let types = wanted
        .response_types
        .as_deref()
        .unwrap_or(&[ResponseType::Code]);
    let registered = (types, settings.registered_clients_pkce);
    let checked = check_registered_metadata(
        app,
        scope,
        client_id,
        &wanted,
        registered,
        WantedSubject::Public,
    )
    .await?;
    let (next, next_digest) = draw_bearer_token(app)?;

    let mut work = app.storage.begin(scope).await?;
    if !work
        .rotate_registration_token(client_id, &presented, &next_digest)
        .await?
    {
        return Err(ErrorCode::RegistrationTokenInvalid.into());
    }
    // Taken until the commit: what is kept of the client is read once, under
    // its lock, and whether it is enabled is never written back.
    let kept = work
        .read_client_for_update(client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or(ErrorCode::RegistrationTokenInvalid)?;
    check_kept_subjects(&kept, &wanted)?;
    judge_merged_client(&kept, &wanted)?;
    if let Some(secret) = &wanted.client_secret {
        let proof = work
            .read_client_with_proof(client_id)
            .await?
            .map(|(_, proof)| proof)
            .ok_or(ErrorCode::RegistrationTokenInvalid)?;
        if !is_current_secret(app, work.as_mut(), &kept, &proof, secret.expose()).await? {
            return Err(
                Failure::with_detail(ErrorCode::ClientMetadataInvalid, "client_secret").into(),
            );
        }
    }
    let kept_keys = read_client_keys(work.as_mut(), &kept).await?;
    let renewed = is_consent_to_renew(&kept, kept_keys.as_ref(), &wanted, checked.kept_keys());
    let withdrawn = if renewed {
        Some(withdraw_client_consents(app, work.as_mut(), client_id).await?)
    } else {
        None
    };
    // The client, then the settings: grants taken back hold no creation.
    let (held, scopes) = judge_change_by_shared_settings(app, work.as_mut(), &wanted).await?;
    let moved_at = changes_posted_host(&kept, &wanted).then(|| app.now());
    let was = (kept.require_pkce, kept.request_object_signing_alg);
    let checked = checked
        .with_pkce(held.registered_clients_pkce)
        .with_scopes(&scopes)?;
    let (client, keys) = rewrite_client(app, work.as_mut(), kept, checked, moved_at).await?;
    let mut told = describe_changed_client(&client, was);
    if let Some(withdrawn) = withdrawn {
        told["consents_renewed"] = withdrawn;
    }
    record_event(
        app,
        work.as_mut(),
        EventKind::ClientRegistrationUpdated,
        told,
    )
    .await?;
    work.commit().await?;
    Ok(describe_registered_client(
        app,
        &realm_name,
        &client,
        None,
        keys.as_ref(),
        &next,
    ))
}

/// Checks a change against the subjects a client was made with, which no
/// change touches (RFC 7592, section 2.2): a type or a document left out is
/// kept, and one named otherwise is refused. A pairwise client keeps its
/// redirect URIs, which its sector was read from, in any order, and is
/// posted on the address it holds, proved when it was set, or on a host it
/// sends people to.
fn check_kept_subjects(kept: &Client, wanted: &WantedMetadata) -> Result<(), Failure> {
    let refused = |member| Failure::with_detail(ErrorCode::ClientMetadataInvalid, member);
    let pairwise = kept.subject_type != SubjectType::Public;
    if wanted.pairwise.is_some_and(|asked| asked != pairwise) {
        return Err(refused("subject_type"));
    }
    if wanted
        .sector_identifier_uri
        .as_ref()
        .is_some_and(|asked| Some(asked) != kept.sector_identifier_uri.as_ref())
    {
        return Err(refused("sector_identifier_uri"));
    }
    if !pairwise {
        return Ok(());
    }
    // The same addresses, in any order: a change sends them all again.
    let within = |one: &[String], other: &[String]| one.iter().all(|uri| other.contains(uri));
    let (asked, held) = (&wanted.redirect_uris, &kept.redirect_uris);
    if !(within(asked, held) && within(held, asked)) {
        return Err(refused("redirect_uris"));
    }
    let posted = wanted.backchannel_logout_uri.as_deref();
    if posted != kept.backchannel_logout_uri.as_deref()
        && posted.is_some_and(|uri| !is_on_a_return_host(uri, &kept.redirect_uris))
    {
        return Err(refused("backchannel_logout_uri"));
    }
    Ok(())
}

/// What the end of a registration leaves of its client, once the
/// registration is ended in `work`: the client disabled, and every refresh
/// token it holds revoked with the offline sessions they lived in. A client
/// disabled already is refused with `refused`. Returns what the event says.
async fn end_registered_client(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
    refused: ErrorCode,
) -> Result<Value, Failure> {
    if !work.disable_client(client_id).await? {
        return Err(Failure::new(refused));
    }
    let mut told = revoke_client_grants(app, work, client_id).await?;
    told["client_id"] = json!(client_id);
    Ok(told)
}

/// Ends a registration (RFC 7592, section 2.3): its token goes, its client
/// is disabled, and every refresh token the client holds is revoked with
/// the offline sessions they lived in, in one unit of work. It is counted
/// against its caller as a registration is, in a short unit of work of its
/// own committed first: a token refused is counted too, and the counters
/// are not held while the grants are taken back.
///
/// # Errors
///
/// As [`read_registered_client`], and
/// [`RegistrationError::TemporarilyUnavailable`] past what the caller may
/// register.
pub async fn delete_registered_client(
    app: &App,
    realm: &str,
    client_id: &str,
    caller: Option<IpAddr>,
    token: Option<&str>,
) -> Result<(), RegistrationFailure> {
    let (_, scope) = resolve_realm(app, realm).await?;
    let presented = digest_presented_token(app, client_id, token)?;
    if caller.is_some() {
        let mut counting = app.storage.begin(scope).await?;
        admit_registration(app, counting.as_mut(), caller).await?;
        counting.commit().await?;
    }
    let mut work = app.storage.begin(scope).await?;
    if !work
        .end_client_registration(client_id, &presented, app.now())
        .await?
    {
        return Err(ErrorCode::RegistrationTokenInvalid.into());
    }
    let mut told = end_registered_client(
        app,
        work.as_mut(),
        client_id,
        ErrorCode::RegistrationTokenInvalid,
    )
    .await?;
    told["actor"] = json!({ "client_id": client_id });
    record_event(
        app,
        work.as_mut(),
        EventKind::ClientRegistrationDeleted,
        told,
    )
    .await?;
    work.commit().await?;
    Ok(())
}

/// Ends the registration of a client, as an administrator of its realm, as
/// [`delete_registered_client`] ends it.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationNotFound`] for a client that did not
/// register itself, or whose registration ended, or the storage failure.
pub async fn end_registration_as_administrator(
    app: &App,
    caller: &AdminCaller,
    client_id: &str,
) -> Result<(), Failure> {
    let refused = || Failure::new(ErrorCode::RegistrationNotFound);
    check_client_identifier(client_id).map_err(|_| refused())?;
    let mut work = app.storage.begin(caller.scope).await?;
    if !work
        .end_client_registration_as_administrator(client_id, app.now())
        .await?
    {
        return Err(refused());
    }
    let mut told = end_registered_client(
        app,
        work.as_mut(),
        client_id,
        ErrorCode::RegistrationNotFound,
    )
    .await?;
    told["actor"] = describe_actor(caller);
    record_event(
        app,
        work.as_mut(),
        EventKind::ClientRegistrationDeleted,
        told,
    )
    .await?;
    commit_admin_change(work, caller).await?;
    Ok(())
}

/// What the endpoints say of a registered client. A token or a secret was
/// drawn as base64url text: its bytes are its text.
fn describe_registered_client(
    app: &App,
    realm: &RealmName,
    client: &Client,
    client_secret: Option<&Secret>,
    keys: Option<&Value>,
    registration_access_token: &Secret,
) -> RegistrationAnswer {
    let issuer = name_issuer(&app.settings, realm);
    let as_text = |secret: &Secret| String::from_utf8_lossy(secret.expose()).into_owned();
    let mut described = json!({
        "client_id": client.client_id,
        "client_id_issued_at": client.created_at.unix_timestamp(),
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "post_logout_redirect_uris": client.post_logout_redirect_uris,
        "grant_types": list_registered_grant_types(&client.response_types),
        "response_types": client
            .response_types
            .iter()
            .map(|kind| kind.name())
            .collect::<Vec<_>>(),
        "token_endpoint_auth_method": client.auth_method.name(),
        "scope": client.scopes.join(" "),
        "registration_client_uri": format!("{issuer}/oauth2/register/{}", client.client_id),
        "registration_access_token": as_text(registration_access_token),
    });
    if let Some(algorithm) = client.id_token_signed_response_alg {
        described["id_token_signed_response_alg"] = json!(algorithm.name());
    }
    described["subject_type"] = json!(client.subject_type.name());
    if let Some(uri) = &client.sector_identifier_uri {
        described["sector_identifier_uri"] = json!(uri);
    }
    // The frame always carries `iss` and `sid`, whatever the client asked:
    // what is registered is said (RFC 7591, section 3.2.1).
    if let Some(uri) = &client.frontchannel_logout_uri {
        described["frontchannel_logout_uri"] = json!(uri);
        described["frontchannel_logout_session_required"] = json!(true);
    }
    // The same of the logout token, which always carries `sid`.
    if let Some(uri) = &client.backchannel_logout_uri {
        described["backchannel_logout_uri"] = json!(uri);
        described["backchannel_logout_session_required"] = json!(true);
    }
    if let Some(algorithm) = client.auth_signing_alg {
        described["token_endpoint_auth_signing_alg"] = json!(algorithm.name());
    }
    if let Some(keys) = keys {
        described["jwks"] = keys.clone();
    }
    if let Some(uri) = &client.jwks_uri {
        described["jwks_uri"] = json!(uri);
    }
    if !client.request_uris.is_empty() {
        described["request_uris"] = json!(client.request_uris);
    }
    if let Some(algorithm) = client.request_object_signing_alg {
        described["request_object_signing_alg"] = json!(algorithm.name());
    }
    if let Some(uri) = &client.initiate_login_uri {
        described["initiate_login_uri"] = json!(uri);
    }
    if let Some(secret) = client_secret {
        described["client_secret"] = json!(as_text(secret));
        described["client_secret_expires_at"] = json!(0);
    }
    RegistrationAnswer(described)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use super::{
        RegistrationError, RegistrationRequest, delete_registered_client, read_registered_client,
        register_dynamic_client, update_registered_client,
    };
    use crate::authz::admin::AdminCaller;
    use crate::authz::admin::authorize_admin_call;
    use crate::authz::capability::Capability;
    use crate::clients::authenticate::{PresentedProof, PresentedSecret};
    use crate::clients::registration::create_initial_access_token;
    use crate::clients::subject::WantedSubject;
    use crate::error::ErrorCode;
    use crate::login::throttle::MAX_RECENT_REGISTRATIONS_PER_ADDRESS;
    use crate::oidc::authorize::{
        Authorization, AuthorizationParameters, AuthorizationRefusal, begin_authorization,
    };
    use crate::oidc::discovery::read_provider_metadata;
    use crate::oidc::errors::OAuthError;
    use crate::oidc::response::ResponseType;
    use crate::oidc::scenario::{CALLBACK, Scenario, VERIFIER};
    use crate::oidc::token::{TokenRequest, TokenResponse, grant_token};
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::secret::Secret;
    use crate::settings::RegistrationParity;
    use crate::tenancy::settings::{
        RealmSettings, RegisteredClientsPkce, RegistrationPolicy, WantedSettings,
        change_realm_settings,
    };
    use crate::testkit::crypto::WeakSigner;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_administrator;

    /// What an administrator writes to have `settings`, every bound named.
    fn want(settings: RealmSettings) -> WantedSettings {
        WantedSettings {
            registration: settings.registration,
            registrable_scopes: Some(settings.registrable_scopes),
            max_registered_clients: Some(settings.max_registered_clients),
            max_redirect_uris: Some(settings.max_redirect_uris),
            max_daily_registrations: Some(settings.max_daily_registrations),
            registrable_response_types: Some(settings.registrable_response_types),
            registered_clients_pkce: Some(settings.registered_clients_pkce),
        }
    }

    /// Opens `acme` to registration with these settings, and returns the
    /// administrator who did.
    fn open_with(scenario: &Scenario, settings: RealmSettings) -> AdminCaller {
        let operator = scenario.name_operator(&[Capability::RealmWrite, Capability::UserRead]);
        complete(change_realm_settings(
            &scenario.app,
            &operator,
            want(settings),
        ))
        .expect("settings");
        operator
    }

    /// An administrator of `acme` other than the one who opened it.
    fn name_administrator(
        scenario: &Scenario,
        client_id: &str,
        capabilities: &[Capability],
    ) -> AdminCaller {
        let token = complete(create_administrator(
            &scenario.app,
            "acme",
            scenario.scope,
            client_id,
            capabilities,
        ));
        complete(authorize_admin_call(
            &scenario.app,
            "acme",
            Some(&token),
            capabilities[0],
        ))
        .expect("an administrator")
    }

    fn open(scenario: &Scenario, policy: RegistrationPolicy) -> AdminCaller {
        open_with(
            scenario,
            RealmSettings {
                registration: policy,
                ..RealmSettings::default()
            },
        )
    }

    /// Registers, and tells a refusal with the refusal of the catalog behind
    /// it: closed, full and spent all answer `access_denied`.
    fn register_with_cause(
        scenario: &Scenario,
        caller: Option<IpAddr>,
        token: Option<&str>,
        body: &[u8],
    ) -> Result<Value, (RegistrationError, ErrorCode)> {
        let request = RegistrationRequest {
            caller,
            token,
            body,
        };
        complete(register_dynamic_client(&scenario.app, "acme", request))
            .map(super::RegistrationAnswer::into_document)
            .map_err(|failure| (failure.error, failure.cause.code))
    }

    fn register_as(
        scenario: &Scenario,
        caller: Option<IpAddr>,
        token: Option<&str>,
        body: &[u8],
    ) -> Result<Value, RegistrationError> {
        register_with_cause(scenario, caller, token, body).map_err(|(error, _)| error)
    }

    fn register(scenario: &Scenario, metadata: &Value) -> Result<Value, RegistrationError> {
        register_as(scenario, None, None, metadata.to_string().as_bytes())
    }

    fn read_as(
        scenario: &Scenario,
        client_id: &str,
        token: &str,
    ) -> Result<Value, RegistrationError> {
        complete(read_registered_client(
            &scenario.app,
            "acme",
            client_id,
            Some(token),
        ))
        .map(super::RegistrationAnswer::into_document)
        .map_err(|failure| failure.error)
    }

    fn update_as(
        scenario: &Scenario,
        client_id: &str,
        token: &str,
        metadata: &Value,
    ) -> Result<Value, RegistrationError> {
        let body = metadata.to_string();
        let request = RegistrationRequest {
            caller: None,
            token: Some(token),
            body: body.as_bytes(),
        };
        complete(update_registered_client(
            &scenario.app,
            "acme",
            client_id,
            request,
        ))
        .map(super::RegistrationAnswer::into_document)
        .map_err(|failure| failure.error)
    }

    fn text(document: &Value, name: &str) -> String {
        document[name].as_str().expect(name).to_owned()
    }

    fn read_client(scenario: &Scenario, client_id: &str) -> crate::clients::Client {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        complete(work.read_client(client_id))
            .expect("a read")
            .expect("the client")
    }

    /// The algorithm a compact token says it is signed in.
    fn read_algorithm(token: &str) -> String {
        let header = token.split('.').next().expect("a header");
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("base64url"))
                .expect("JSON");
        text(&header, "alg")
    }

    /// Exchanges `code` as the confidential client `client_id`.
    fn exchange_with_secret(
        scenario: &Scenario,
        client_id: &str,
        secret: &str,
        code: &str,
    ) -> Result<TokenResponse, OAuthError> {
        let exchange = TokenRequest {
            grant_type: Some("authorization_code"),
            client_id: Some(client_id),
            client_secret: Some(PresentedSecret::Basic(Secret::new(
                secret.as_bytes().to_vec(),
            ))),
            code: Some(code),
            redirect_uri: Some(CALLBACK),
            code_verifier: Some(VERIFIER),
            ..TokenRequest::default()
        };
        complete(grant_token(&scenario.app, "acme", exchange)).map_err(|failure| failure.error)
    }

    #[test]
    fn a_realm_is_closed_to_registration_until_it_opens_and_only_then_says_where() {
        let scenario = Scenario::start();
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        assert_eq!(
            register_with_cause(&scenario, None, None, metadata.as_bytes()).map(|_| ()),
            Err((
                RegistrationError::AccessDenied,
                ErrorCode::RegistrationClosed
            ))
        );
        let closed = complete(read_provider_metadata(&scenario.app, "acme")).expect("a document");
        assert_eq!(closed.registration_endpoint, None);

        open(&scenario, RegistrationPolicy::Open);
        let opened = complete(read_provider_metadata(&scenario.app, "acme")).expect("a document");
        assert_eq!(
            opened.registration_endpoint.as_deref(),
            Some("https://id.example.test/realms/acme/oauth2/register")
        );
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK],
                "client_name": "Registered",
                "logo_uri": "https://registered.example.org/logo.png",
            }),
        )
        .expect("a registered client");

        let client_id = text(&registered, "client_id");
        assert_eq!(
            registered["token_endpoint_auth_method"],
            "client_secret_basic"
        );
        assert_eq!(registered["id_token_signed_response_alg"], "RS256");
        assert_eq!(registered["scope"], "openid profile email");
        assert_eq!(
            registered["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(registered["client_secret_expires_at"], 0);
        assert_eq!(
            registered["registration_client_uri"],
            format!("https://id.example.test/realms/acme/oauth2/register/{client_id}")
        );
        assert!(
            registered.get("logo_uri").is_none(),
            "what is not kept is not said"
        );
        let kept = read_client(&scenario, &client_id);
        assert!(kept.requires_consent, "anyone may have registered it");
        assert!(kept.self_registered);
        assert!(kept.capabilities.is_empty() && !kept.allows_client_credentials);
        let kinds = scenario.read_event_kinds();
        assert_eq!(
            kinds[kinds.len() - 2..],
            [
                "realm.settings_changed".to_owned(),
                "client.registered".to_owned()
            ],
            "one event for one registration"
        );
        let registered = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .next_back()
            .expect("an event");
        assert_eq!(registered["kind"], "client.registered");
        assert_eq!(
            registered["payload"],
            json!({
                "actor": { "client_id": client_id },
                "auth_method": "client_secret_basic",
                "capabilities": [],
                "client_id": client_id,
                "id_token_signed_response_alg": "RS256",
                "public": false,
                "requires_consent": true,
                "scopes": ["openid", "profile", "email"],
            }),
            "what the creation of a client says, and who registered it"
        );
    }

    #[test]
    fn an_initial_access_token_registers_as_many_clients_as_it_was_made_for_until_it_expires() {
        let scenario = Scenario::start();
        let operator = open(&scenario, RegistrationPolicy::InitialToken);
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        let with = |token: Option<&str>| {
            register_as(&scenario, None, token, metadata.as_bytes()).map(|_| ())
        };
        assert_eq!(with(None), Err(RegistrationError::InvalidToken));
        let made = |uses| {
            let (_, token) = complete(create_initial_access_token(
                &scenario.app,
                &operator,
                uses,
                3600,
            ))
            .expect("a token");
            String::from_utf8(token.expose().to_vec()).expect("text")
        };
        let once = made(1);

        assert_eq!(with(Some(&once)), Ok(()));
        assert_eq!(
            with(Some(&once)),
            Err(RegistrationError::InvalidToken),
            "one use, spent"
        );
        assert_eq!(with(Some("made-up")), Err(RegistrationError::InvalidToken));
        let late = made(5);
        scenario.clock.advance(std::time::Duration::from_hours(1));
        assert_eq!(
            with(Some(&late)),
            Err(RegistrationError::InvalidToken),
            "expired"
        );
        let registered = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "client.registered")
            .expect("a registration in the chain");
        assert!(
            registered["payload"]["actor"]["initial_token_id"].is_string(),
            "{registered}"
        );
    }

    #[test]
    fn an_initial_token_is_spent_before_the_metadata_is_read() {
        let scenario = Scenario::start();
        let operator = open(&scenario, RegistrationPolicy::InitialToken);
        let (_, token) = complete(create_initial_access_token(
            &scenario.app,
            &operator,
            2,
            3600,
        ))
        .expect("a token");
        let token = String::from_utf8(token.expose().to_vec()).expect("text");
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();

        assert_eq!(
            register_as(&scenario, None, Some(&token), b"not JSON").map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata)
        );
        assert_eq!(
            register_as(&scenario, None, Some(&token), metadata.as_bytes()).map(|_| ()),
            Ok(())
        );
        assert_eq!(
            register_as(&scenario, None, Some(&token), metadata.as_bytes()).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "the refused request spent the first use"
        );
    }

    #[test]
    fn what_cannot_be_honored_is_refused_in_the_words_of_registration() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        for (metadata, error) in [
            (
                json!({ "redirect_uris": ["http://elsewhere.example.org/cb"] }),
                RegistrationError::InvalidRedirectUri,
            ),
            (json!({}), RegistrationError::InvalidRedirectUri),
            (
                json!({ "redirect_uris": [CALLBACK], "scope": "openid offline_access" }),
                RegistrationError::InvalidClientMetadata,
            ),
            (
                json!({ "redirect_uris": [CALLBACK], "scope": "openid admin" }),
                RegistrationError::InvalidClientMetadata,
            ),
            (
                json!({
                    "redirect_uris": [CALLBACK],
                    "grant_types": ["authorization_code", "client_credentials"],
                }),
                RegistrationError::InvalidClientMetadata,
            ),
            (
                json!({ "redirect_uris": [CALLBACK], "dpop_bound_access_tokens": true }),
                RegistrationError::InvalidClientMetadata,
            ),
            (
                json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "private_key_jwt" }),
                RegistrationError::InvalidClientMetadata,
            ),
            (
                json!({ "redirect_uris": [CALLBACK], "client_name": "Pay\u{202e}lap" }),
                RegistrationError::InvalidClientMetadata,
            ),
            (
                json!({ "redirect_uris": [CALLBACK], "software_statement": "eyJ9.e30.c2ln" }),
                RegistrationError::InvalidSoftwareStatement,
            ),
        ] {
            assert_eq!(
                register(&scenario, &metadata).map(|_| ()),
                Err(error),
                "{metadata}"
            );
        }
    }

    #[test]
    fn no_registration_and_no_change_sends_people_back_to_a_page_of_this_deployment() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let logout = "https://id.example.test/realms/acme/oauth2/logout";
        let logout_on_another_port = "https://id.example.test:8443/realms/acme/oauth2/logout";
        for metadata in [
            json!({ "redirect_uris": [logout] }),
            json!({ "redirect_uris": [logout_on_another_port] }),
            json!({
                "redirect_uris": [CALLBACK],
                "post_logout_redirect_uris": ["https://id.example.test/admin/v1/realms/acme"],
            }),
        ] {
            assert_eq!(
                register(&scenario, &metadata).map(|_| ()),
                Err(RegistrationError::InvalidRedirectUri),
                "{metadata}"
            );
        }
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let token = text(&registered, "registration_access_token");

        let change_to = |redirect_uri| {
            update_as(
                &scenario,
                &client_id,
                &token,
                &json!({ "client_id": client_id, "redirect_uris": [redirect_uri] }),
            )
            .map(|_| ())
        };

        for redirect_uri in [logout, logout_on_another_port] {
            assert_eq!(
                change_to(redirect_uri),
                Err(RegistrationError::InvalidRedirectUri),
                "{redirect_uri}"
            );
        }
        assert_eq!(read_client(&scenario, &client_id).redirect_uris, [CALLBACK]);
    }

    #[test]
    fn a_registered_client_signs_in_rs256_and_one_an_administrator_made_keeps_es256() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");

        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");
        let made_by_an_administrator = scenario.sign_in("openid");

        assert_eq!(
            read_algorithm(
                signed_in
                    .tokens
                    .id_token
                    .as_deref()
                    .expect("an identity token")
            ),
            "RS256"
        );
        assert_eq!(
            read_algorithm(
                made_by_an_administrator
                    .tokens
                    .id_token
                    .as_deref()
                    .expect("an identity token")
            ),
            "ES256"
        );
    }

    #[test]
    fn a_client_of_a_key_gives_its_keys_inline_and_is_told_them_back_without_a_secret() {
        use crate::ports::crypto::Signer;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let key =
            complete(WeakSigner::default().generate_key(SignatureAlgorithm::Es256, Box::new(())))
                .expect("a key")
                .public_jwk;
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": { "keys": [key] },
            }),
        )
        .expect("a client of a key");

        assert!(registered.get("client_secret").is_none(), "it keeps none");
        assert_eq!(registered["jwks"]["keys"][0]["alg"], "ES256");
        let read = read_as(
            &scenario,
            &text(&registered, "client_id"),
            &text(&registered, "registration_access_token"),
        )
        .expect("the registration");
        assert_eq!(read["jwks"], registered["jwks"]);
        assert_eq!(
            register(
                &scenario,
                &json!({
                    "redirect_uris": [CALLBACK],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": { "keys": [{ "kty": "RSA", "n": "AQAB", "e": "AQAB" }] },
                }),
            )
            .map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "a key the signer does not read is refused"
        );
    }

    #[test]
    fn a_realm_without_an_active_rs256_key_refuses_a_client_that_names_no_algorithm() {
        let mut scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        // As a realm whose RS256 key this build no longer signs with.
        scenario.app.signer = Arc::new(WeakSigner::refusing(SignatureAlgorithm::Rs256));

        assert_eq!(
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata)
        );
        assert_eq!(
            register(
                &scenario,
                &json!({ "redirect_uris": [CALLBACK], "id_token_signed_response_alg": "ES256" })
            )
            .map(|registered| registered["id_token_signed_response_alg"].clone()),
            Ok(json!("ES256")),
            "it may name another the realm signs in"
        );
    }

    #[test]
    fn a_client_registered_by_anyone_gets_no_code_from_a_session_without_the_persons_answer() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        let session = scenario.sign_in("openid");
        let challenge = URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));
        let ask = |prompt| AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some(&client_id),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            code_challenge: Some(&challenge),
            code_challenge_method: Some("S256"),
            prompt,
            ..AuthorizationParameters::default()
        };

        let silent = complete(begin_authorization(
            &scenario.app,
            "acme",
            ask(Some("none")),
            Some(&session.ticket),
        ));
        let Err(AuthorizationRefusal::Returned { response }) = silent else {
            panic!("a silent request is answered at the client: {silent:?}");
        };
        let location = response.write_location().expect("an address");
        assert!(location.contains("error=consent_required"), "{location}");
        let asked = complete(begin_authorization(
            &scenario.app,
            "acme",
            ask(None),
            Some(&session.ticket),
        ));
        assert!(
            matches!(asked, Ok(Authorization::ConsentRequired { .. })),
            "the person answers on a page first: {asked:?}"
        );
    }

    #[test]
    fn a_client_registered_by_anyone_is_handed_back_a_code_and_nothing_signed_on_the_way() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        assert_eq!(registered["response_types"], json!(["code"]));
        let challenge = URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));

        for asked in [
            "id_token",
            "id_token token",
            "code id_token",
            "code token",
            "code id_token token",
        ] {
            let parameters = AuthorizationParameters {
                response_type: Some(asked),
                client_id: Some(&client_id),
                redirect_uri: Some(CALLBACK),
                scope: Some("openid"),
                nonce: Some("a-nonce"),
                code_challenge: Some(&challenge),
                code_challenge_method: Some("S256"),
                ..AuthorizationParameters::default()
            };

            let refused = complete(begin_authorization(&scenario.app, "acme", parameters, None));

            let Err(AuthorizationRefusal::Returned { response }) = refused else {
                panic!("returned to the client: {refused:?}");
            };
            assert_eq!(
                response.read_parameter("error"),
                Some("unauthorized_client"),
                "{asked}"
            );
        }
    }

    #[test]
    fn a_client_registered_by_anyone_binds_its_codes_to_a_verifier_whatever_it_says() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "client_secret_basic",
                "require_pkce": false,
            }),
        )
        .expect("a confidential client");
        let client_id = text(&registered, "client_id");

        assert!(
            read_client(&scenario, &client_id).require_pkce,
            "a client registered by anyone is held to its verifier"
        );
        assert!(
            registered.get("require_pkce").is_none(),
            "a member it does not know is not told back: {registered}"
        );
        let unbound = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some(&client_id),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            ..AuthorizationParameters::default()
        };
        let refused = complete(begin_authorization(&scenario.app, "acme", unbound, None));
        let Err(AuthorizationRefusal::Returned { response }) = refused else {
            panic!("returned to the client: {refused:?}");
        };
        assert_eq!(
            response.read_parameter("error"),
            Some("invalid_request"),
            "a request without a challenge"
        );
    }

    #[test]
    fn a_realm_takes_registered_clients_up_to_its_bound_an_ended_one_counted() {
        let scenario = Scenario::start();
        open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                max_registered_clients: 2,
                max_redirect_uris: 1,
                ..RealmSettings::default()
            },
        );
        let metadata = json!({ "redirect_uris": [CALLBACK] });
        let first = register(&scenario, &metadata).expect("a first client");
        assert_eq!(
            register(
                &scenario,
                &json!({ "redirect_uris": [CALLBACK, "https://registered.example.org/2"] })
            )
            .map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "one address of each kind"
        );

        assert_eq!(
            complete(delete_registered_client(
                &scenario.app,
                "acme",
                &text(&first, "client_id"),
                None,
                Some(&text(&first, "registration_access_token")),
            )),
            Ok(())
        );
        register(&scenario, &metadata).expect("a second client");
        assert_eq!(
            register_with_cause(&scenario, None, None, metadata.to_string().as_bytes()).map(|_| ()),
            Err((
                RegistrationError::AccessDenied,
                ErrorCode::RegistrationQuotaReached
            )),
            "the first ended, and counts until retention removes it"
        );
    }

    #[test]
    fn an_address_that_registered_too_often_is_refused_before_anything_of_its_request_is_read() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let caller: IpAddr = "203.0.113.7".parse().expect("an address");
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        for _ in 0..MAX_RECENT_REGISTRATIONS_PER_ADDRESS {
            assert_eq!(
                register_as(&scenario, Some(caller), None, b"not JSON").map(|_| ()),
                Err(RegistrationError::InvalidClientMetadata)
            );
        }

        assert_eq!(
            register_as(&scenario, Some(caller), None, b"not JSON").map(|_| ()),
            Err(RegistrationError::TemporarilyUnavailable),
            "refused before its body is read"
        );
        assert_eq!(
            register_as(&scenario, Some(caller), None, metadata.as_bytes()).map(|_| ()),
            Err(RegistrationError::TemporarilyUnavailable)
        );
        let elsewhere: IpAddr = "198.51.100.9".parse().expect("an address");
        let registered = register_as(&scenario, Some(elsewhere), None, metadata.as_bytes())
            .expect("another address is counted apart");
        let change = RegistrationRequest {
            caller: Some(caller),
            token: registered["registration_access_token"].as_str(),
            body: b"not JSON",
        };
        assert_eq!(
            complete(update_registered_client(
                &scenario.app,
                "acme",
                &text(&registered, "client_id"),
                change,
            ))
            .map(|_| ())
            .map_err(|failure| failure.error),
            Err(RegistrationError::TemporarilyUnavailable),
            "a change is counted as a registration"
        );
        scenario.clock.advance(std::time::Duration::from_mins(10));
        assert!(
            register_as(&scenario, Some(caller), None, metadata.as_bytes()).is_ok(),
            "the window moved on"
        );
    }

    #[test]
    fn a_bound_the_node_raises_lets_an_address_register_past_the_default_and_no_further() {
        let mut scenario = Scenario::start();
        let raised = MAX_RECENT_REGISTRATIONS_PER_ADDRESS + 5;
        scenario.app.settings.address_bounds.registrations = raised;
        open(&scenario, RegistrationPolicy::Open);
        let caller: IpAddr = "203.0.113.7".parse().expect("an address");
        for _ in 0..raised {
            assert_eq!(
                register_as(&scenario, Some(caller), None, b"not JSON").map(|_| ()),
                Err(RegistrationError::InvalidClientMetadata),
                "a registration within the raised bound is judged"
            );
        }

        assert_eq!(
            register_as(&scenario, Some(caller), None, b"not JSON").map(|_| ()),
            Err(RegistrationError::TemporarilyUnavailable),
            "the registration past the raised bound is turned away"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one registration, read from top to bottom"
    )]
    fn a_pairwise_client_registers_itself_with_the_document_of_its_sector() {
        use crate::error::Failure;
        use crate::oidc::pairwise::{Made, MadeSubject, POSTED, Pairwise, SECTOR_DOCUMENT};
        use crate::ports::documents::DocumentFailure;
        use crate::settings::PairwiseSubjects;

        let mut pairwise = Pairwise::open();
        let (scenario, documents) = (&pairwise.scenario, &pairwise.documents);
        let second = "https://rp.saffui.github.io/second";
        let asked = |members: Value| {
            let mut metadata = json!({ "redirect_uris": [CALLBACK], "subject_type": "pairwise" });
            for (name, value) in members.as_object().expect("members") {
                metadata[name] = value.clone();
            }
            let body = metadata.to_string();
            let request = RegistrationRequest {
                caller: None,
                token: None,
                body: body.as_bytes(),
            };
            complete(register_dynamic_client(&scenario.app, "acme", request))
                .map(super::RegistrationAnswer::into_document)
                .map_err(|failure| failure.cause)
        };
        let documented = json!({ "sector_identifier_uri": SECTOR_DOCUMENT });
        let closed = asked(documented.clone()).map_err(|cause| cause.code);
        assert_eq!(closed, Err(ErrorCode::RegistrationClosed));
        assert!(
            documents.list_read().is_empty(),
            "nothing read before the door opens"
        );
        let capabilities = [Capability::RealmWrite, Capability::UserRead];
        let opener = name_administrator(scenario, "opener", &capabilities);
        let settings = RealmSettings {
            registration: RegistrationPolicy::Open,
            max_daily_registrations: 5,
            ..RealmSettings::default()
        };
        complete(change_realm_settings(
            &scenario.app,
            &opener,
            want(settings),
        ))
        .expect("open");
        let other = "https://sector.saffui.github.io/other.json";
        let elsewhere = json!(["https://elsewhere.saffui.github.io/cb"]).to_string();
        documents.publish(other, Ok(elsewhere.into_bytes()));
        let native = "https://sector.saffui.github.io/native.json";
        let (loopback, address) = ("http://127.0.0.1:8400/cb", "https://192.0.2.7/cb");
        let listed = json!([CALLBACK, loopback, address]).to_string();
        documents.publish(native, Ok(listed.into_bytes()));
        let refused = |member: &str| {
            Err(Failure::with_detail(
                ErrorCode::ClientMetadataInvalid,
                member,
            ))
        };

        // Without a document, with a member that costs nothing to check
        // wrong, a scope the realm refuses, or a redirect URI to this machine
        // or to an address: refused before anything is counted or read.
        assert_eq!(asked(json!({})), refused("sector_identifier_uri"));
        let wrong =
            json!({ "sector_identifier_uri": SECTOR_DOCUMENT, "response_types": ["token"] });
        assert!(asked(wrong).is_err());
        let scope = json!({ "sector_identifier_uri": SECTOR_DOCUMENT, "scope": "openid admin" });
        let scope = asked(scope).map_err(|cause| cause.code);
        assert_eq!(scope, Err(ErrorCode::ScopeNotAllowed));
        for uri in [loopback, address] {
            let metadata = json!({
                "redirect_uris": [CALLBACK, uri],
                "sector_identifier_uri": native,
            });
            assert_eq!(asked(metadata), refused("redirect_uris"), "{uri}");
        }
        assert!(documents.list_read().is_empty(), "nothing read");

        // A document that does not list the client, or that cannot be read.
        let unlisted = asked(json!({ "sector_identifier_uri": other }));
        assert_eq!(unlisted, refused("sector_identifier_uri"));
        documents.publish(SECTOR_DOCUMENT, Err(DocumentFailure::Status(404)));
        assert_eq!(asked(documented.clone()), refused("sector_identifier_uri"));
        documents.publish(SECTOR_DOCUMENT, Err(DocumentFailure::Busy));
        let busy = asked(documented).map_err(|cause| cause.code);
        assert_eq!(busy, Err(ErrorCode::ClientDocumentsBusy));
        let bc = "https://bc.saffui.github.io/bc";
        let listed = json!([CALLBACK, second, bc]).to_string().into_bytes();
        documents.publish(SECTOR_DOCUMENT, Ok(listed));
        // A back-channel address on another host, listed nowhere.
        let elsewhere = json!({
            "redirect_uris": [CALLBACK, second],
            "sector_identifier_uri": SECTOR_DOCUMENT,
            "backchannel_logout_uri": "https://other.saffui.github.io/bc",
        });
        assert_eq!(asked(elsewhere), refused("backchannel_logout_uri"));

        // On another host, listed by the document.
        let made = asked(json!({
            "redirect_uris": [CALLBACK, second],
            "sector_identifier_uri": SECTOR_DOCUMENT,
            "backchannel_logout_uri": bc,
        }))
        .expect("a pairwise client");
        assert_eq!(made["subject_type"], "pairwise");
        assert_eq!(made["sector_identifier_uri"], SECTOR_DOCUMENT);
        assert_eq!(documents.list_read().len(), 5, "each read counted once");
        assert!(documents.list_public_only().iter().all(|public| *public));
        // Past the five reads the realm takes in a day: refused before it goes out.
        let spent = asked(json!({ "sector_identifier_uri": SECTOR_DOCUMENT }));
        let spent = spent.map_err(|cause| cause.code);
        assert_eq!(spent, Err(ErrorCode::RegistrationBudgetSpent));
        // What an administrator makes read is not counted, and an application
        // sent back to this machine is theirs to make pairwise.
        let listed = json!([CALLBACK, loopback, second]).to_string().into_bytes();
        documents.publish(SECTOR_DOCUMENT, Ok(listed));
        let administered = Made {
            subject: MadeSubject::OfTheDocument,
            redirect: Some(loopback),
            ..Made::default()
        };
        pairwise.register("north", administered);
        // On a host people are sent to, the document need not list it.
        let posted = Made {
            redirect: Some(second),
            backchannel: Some(POSTED),
            ..administered
        };
        pairwise.register("south", posted);

        // A change keeps what it leaves out, and changes neither the type,
        // the document, the redirect URIs, in any order, nor a back-channel
        // to another address off them.
        let (client_id, token) = (
            text(&made, "client_id"),
            text(&made, "registration_access_token"),
        );
        let change = |members: Value| {
            let mut metadata =
                json!({ "client_id": client_id, "redirect_uris": [second, CALLBACK] });
            for (name, value) in members.as_object().expect("members") {
                metadata[name] = value.clone();
            }
            update_as(scenario, &client_id, &token, &metadata)
        };
        for refused in [
            json!({ "subject_type": "public" }),
            json!({
                "subject_type": "pairwise",
                "sector_identifier_uri": "https://sector.saffui.github.io/new.json",
            }),
            json!({ "redirect_uris": [CALLBACK, CALLBACK] }),
            json!({ "redirect_uris": [CALLBACK, second, "https://app.example.org/third"] }),
            json!({ "backchannel_logout_uri": "https://other.saffui.github.io/bc" }),
        ] {
            assert_eq!(
                change(refused.clone()),
                Err(RegistrationError::InvalidClientMetadata),
                "{refused}"
            );
        }
        // Past the five changes the realm takes in a day.
        scenario.clock.advance(std::time::Duration::from_hours(25));
        let kept = change(json!({ "client_name": "North", "backchannel_logout_uri": bc }))
            .expect("a change that sends back the address it holds");
        assert_eq!(kept["backchannel_logout_uri"], bc);
        assert_eq!(kept["subject_type"], "pairwise");
        assert_eq!(kept["sector_identifier_uri"], SECTOR_DOCUMENT);
        assert_eq!(documents.list_read().len(), 7, "a change reads nothing");

        // Closed, a pairwise client is refused before its document is read.
        pairwise.scenario.app.settings.pairwise_subjects = PairwiseSubjects::Closed;
        let wanted = json!({
            "redirect_uris": [CALLBACK],
            "subject_type": "pairwise",
            "sector_identifier_uri": SECTOR_DOCUMENT,
        });
        let body = wanted.to_string();
        let refused = register_with_cause(&pairwise.scenario, None, None, body.as_bytes());
        let metadata_invalid = (
            RegistrationError::InvalidClientMetadata,
            ErrorCode::ClientMetadataInvalid,
        );
        assert_eq!(refused, Err(metadata_invalid));
        assert_eq!(pairwise.documents.list_read().len(), 7);
    }

    #[test]
    fn a_registration_is_managed_with_a_token_that_serves_once() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let first = text(&registered, "registration_access_token");
        assert!(registered.get("client_secret").is_some());

        let read = read_as(&scenario, &client_id, &first).expect("the registration");
        let second = text(&read, "registration_access_token");
        assert_ne!(first, second);
        assert!(
            read.get("client_secret").is_none(),
            "shown once, at registration"
        );
        assert_eq!(read["client_name"], registered["client_name"]);
        assert_eq!(
            read_as(&scenario, &client_id, &first).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "a token serves once"
        );
        assert_eq!(
            read_as(&scenario, "someone-else", &second).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "a client the token does not manage answers as a wrong token"
        );
        assert_eq!(
            read_as(&scenario, "not a client", &second).map(|_| ()),
            Err(RegistrationError::InvalidToken)
        );
        let third = read_as(&scenario, &client_id, &second).expect("the next reads it");
        assert_eq!(
            read_as(&scenario, &client_id, &second).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "of two requests with one token, the second is refused"
        );
        assert!(
            read_as(
                &scenario,
                &client_id,
                &text(&third, "registration_access_token")
            )
            .is_ok()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one registration, changed from top to bottom"
    )]
    fn a_change_names_its_client_shows_its_current_secret_and_passes_the_rule_of_a_registration() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "client_name": "Registered" }),
        )
        .expect("a client");
        let client_id = text(&registered, "client_id");
        let secret = text(&registered, "client_secret");
        let token = text(&registered, "registration_access_token");
        let changed = |extra: Value| {
            let mut document = json!({
                "client_id": client_id,
                "redirect_uris": ["https://registered.example.org/other"],
                "client_name": "Renamed",
            });
            for (name, value) in extra.as_object().expect("members") {
                document[name] = value.clone();
            }
            document
        };

        assert_eq!(
            update_as(&scenario, &client_id, "not its token", &json!({})).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "the token is proven before the metadata is read"
        );
        for (metadata, error, why) in [
            (
                json!({ "redirect_uris": [CALLBACK] }),
                RegistrationError::InvalidClientMetadata,
                "a change names its client",
            ),
            (
                changed(json!({ "client_id": "another" })),
                RegistrationError::InvalidClientMetadata,
                "the client it changes",
            ),
            (
                changed(json!({ "client_secret": "not its secret" })),
                RegistrationError::InvalidClientMetadata,
                "a secret it shows is the one it keeps",
            ),
            (
                changed(json!({ "token_endpoint_auth_method": "none" })),
                RegistrationError::InvalidClientMetadata,
                "a client never changes how it proves itself here",
            ),
            (
                changed(json!({ "redirect_uris": ["http://elsewhere.example.org/cb"] })),
                RegistrationError::InvalidRedirectUri,
                "an address any registration refuses",
            ),
            (
                changed(json!({ "client_name": "Pay\u{202e}lap" })),
                RegistrationError::InvalidClientMetadata,
                "a name any registration refuses",
            ),
            (
                changed(json!({ "scope": "openid offline_access" })),
                RegistrationError::InvalidClientMetadata,
                "a scope the realm does not let it have",
            ),
            (
                changed(json!({ "request_uris": ["https://registered.example.org/r"] })),
                RegistrationError::InvalidClientMetadata,
                "a member a closed node refuses",
            ),
        ] {
            assert_eq!(
                update_as(&scenario, &client_id, &token, &metadata).map(|_| ()),
                Err(error),
                "{why}"
            );
        }

        let updated = update_as(
            &scenario,
            &client_id,
            &token,
            &changed(json!({ "client_secret": secret, "require_consent": false })),
        )
        .expect("a change, with the token no refusal spent");
        assert_eq!(updated["client_name"], "Renamed");
        assert_eq!(
            updated["redirect_uris"],
            json!(["https://registered.example.org/other"])
        );
        assert!(updated.get("client_secret").is_none());
        assert_eq!(
            update_as(&scenario, &client_id, &token, &changed(json!({}))).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "the token of a change is spent"
        );
        let kept = read_client(&scenario, &client_id);
        assert!(
            kept.enabled && kept.requires_consent,
            "neither is a member it writes"
        );
        assert_eq!(kept.name, "Renamed");
        let proved = TokenRequest {
            grant_type: Some("client_credentials"),
            client_id: Some(&client_id),
            client_secret: Some(PresentedSecret::Basic(Secret::new(
                secret.as_bytes().to_vec(),
            ))),
            ..TokenRequest::default()
        };
        assert_eq!(
            complete(grant_token(&scenario.app, "acme", proved))
                .map_err(|failure| failure.error)
                .map(|_| ()),
            Err(OAuthError::UnauthorizedClient),
            "it keeps its secret, and never acts as itself"
        );
        let said = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .filter(|event| event["kind"] == "client.registration_updated")
            .count();
        assert_eq!(said, 1, "a refused change says nothing");
    }

    #[test]
    fn a_deleted_registration_disables_its_client_and_takes_back_every_grant_it_holds() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let secret = text(&registered, "client_secret");
        let token = text(&registered, "registration_access_token");
        let (code, _ticket) = scenario.allow_on_the_page(&client_id, "openid");
        let tokens = exchange_with_secret(&scenario, &client_id, &secret, &code).expect("tokens");
        let refresh_token = tokens.refresh_token.clone().expect("a refresh token");
        let proof = || PresentedProof {
            secret: Some(PresentedSecret::Basic(Secret::new(
                secret.as_bytes().to_vec(),
            ))),
            ..PresentedProof::default()
        };

        assert_eq!(
            complete(delete_registered_client(
                &scenario.app,
                "acme",
                &client_id,
                None,
                Some(&token),
            )),
            Ok(())
        );

        assert!(!read_client(&scenario, &client_id).enabled);
        let refresh = TokenRequest {
            grant_type: Some("refresh_token"),
            client_id: Some(&client_id),
            client_secret: proof().secret,
            refresh_token: Some(&refresh_token),
            ..TokenRequest::default()
        };
        assert_eq!(
            complete(grant_token(&scenario.app, "acme", refresh))
                .map(|_| ())
                .map_err(|failure| failure.error),
            Err(OAuthError::InvalidClient)
        );
        let (code, _ticket) = scenario.allow_on_the_page("webapp", "openid");
        assert_eq!(
            exchange_with_secret(&scenario, &client_id, &secret, &code).map(|_| ()),
            Err(OAuthError::InvalidClient),
            "its secret proves nothing any more"
        );
        assert_eq!(
            complete(crate::oidc::introspect::introspect_token(
                &scenario.app,
                "acme",
                Some(&client_id),
                proof(),
                Some(&tokens.access_token),
            ))
            .map(|_| ())
            .map_err(|failure| failure.error),
            Err(OAuthError::InvalidClient)
        );
        assert_eq!(
            complete(crate::oidc::revoke::revoke_token(
                &scenario.app,
                "acme",
                Some(&client_id),
                proof(),
                Some(&refresh_token),
            ))
            .map_err(|failure| failure.error),
            Err(OAuthError::InvalidClient)
        );
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let stored = complete(
            work.read_refresh_token(&scenario.app.digester.sha256(refresh_token.as_bytes())),
        )
        .expect("a read")
        .expect("the token");
        assert!(stored.revoked_at.is_some(), "its family is ended");
        drop(work);
        assert_eq!(
            read_as(&scenario, &client_id, &token).map(|_| ()),
            Err(RegistrationError::InvalidToken),
            "the registration is gone"
        );
        let ended = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "client.registration_deleted")
            .expect("the end is in the chain");
        assert_eq!(ended["payload"]["refresh_families_revoked"], 1);
        assert_eq!(ended["payload"]["actor"]["client_id"], client_id.as_str());
        for event in scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
        {
            let written = event.to_string();
            assert!(
                !written.contains(&token) && !written.contains(&secret),
                "no event holds a token or a secret: {written}"
            );
        }
    }

    /// The secret, or the token, a registration was answered with.
    fn spent_digest(scenario: &Scenario, token: &str) -> [u8; 32] {
        scenario.app.digester.sha256(token.as_bytes())
    }

    /// Whether the registration of `client_id` is still managed by `token`.
    fn is_managed_by(scenario: &Scenario, client_id: &str, token: &str) -> bool {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        complete(work.matches_registration_token(client_id, &spent_digest(scenario, token)))
            .expect("a read")
    }

    /// Disables a client behind the product, as the owner of the tables would.
    fn disable_behind(scenario: &Scenario, client_id: &str) {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        assert_eq!(complete(work.disable_client(client_id)), Ok(true));
        complete(work.commit()).expect("a commit");
    }

    fn delete_as(
        scenario: &Scenario,
        caller: Option<IpAddr>,
        client_id: &str,
        token: &str,
    ) -> Result<(), RegistrationError> {
        complete(delete_registered_client(
            &scenario.app,
            "acme",
            client_id,
            caller,
            Some(token),
        ))
        .map_err(|failure| failure.error)
    }

    /// A set of one key, made as a client makes one. Two signers just made
    /// make the same key: `signer` makes another at each call.
    fn make_key_set_with(signer: &WeakSigner) -> Value {
        use crate::ports::crypto::Signer;

        let key = complete(signer.generate_key(SignatureAlgorithm::Es256, Box::new(())))
            .expect("a key")
            .public_jwk;
        json!({ "keys": [key] })
    }

    fn make_key_set() -> Value {
        make_key_set_with(&WeakSigner::default())
    }

    /// The signer of a scenario, which counts the sets of keys of clients it
    /// is asked to check and holds forever each asked by a registration.
    struct HeldChecks {
        signer: Arc<dyn crate::ports::crypto::Signer>,
        holding: std::sync::atomic::AtomicBool,
        checks: std::sync::atomic::AtomicUsize,
        held: std::sync::Mutex<Vec<crate::ports::crypto::KeyMakingGuard>>,
        before_check: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl HeldChecks {
        /// Runs `act` as the next check begins, as a hand elsewhere would.
        fn act_before_next_check(&self, act: impl FnOnce() + Send + 'static) {
            *self.before_check.lock().expect("the act") = Some(Box::new(act));
        }
    }

    #[async_trait::async_trait]
    impl crate::ports::crypto::Signer for HeldChecks {
        fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
            self.signer.signs_in(algorithm)
        }

        async fn generate_key(
            &self,
            algorithm: SignatureAlgorithm,
            guard: crate::ports::crypto::KeyMakingGuard,
        ) -> Result<crate::ports::crypto::GeneratedSigningKey, crate::ports::crypto::KeyMakingFailure>
        {
            self.signer.generate_key(algorithm, guard).await
        }

        fn sign(
            &self,
            algorithm: SignatureAlgorithm,
            private_key: &Secret,
            message: &[u8],
        ) -> Result<Vec<u8>, crate::ports::crypto::CryptoFailure> {
            self.signer.sign(algorithm, private_key, message)
        }

        async fn check_client_keys(
            &self,
            keys: Vec<(SignatureAlgorithm, Value)>,
            lane: crate::ports::crypto::KeyCheckLane,
            guard: crate::ports::crypto::KeyMakingGuard,
        ) -> Result<bool, crate::ports::crypto::KeyMakingFailure> {
            use std::sync::atomic::Ordering;

            self.checks.fetch_add(1, Ordering::SeqCst);
            let act = self.before_check.lock().expect("the act").take();
            if let Some(act) = act {
                act();
            }
            if lane == crate::ports::crypto::KeyCheckLane::Registration
                && self.holding.load(Ordering::SeqCst)
            {
                self.held.lock().expect("the guards").push(guard);
                return std::future::pending().await;
            }
            self.signer.check_client_keys(keys, lane, guard).await
        }

        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            public_jwk: &Value,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, crate::ports::crypto::CryptoFailure> {
            self.signer
                .verify(algorithm, public_jwk, message, signature)
        }
    }

    fn hold_checks(scenario: &mut Scenario, holding: bool) -> Arc<HeldChecks> {
        let held = Arc::new(HeldChecks {
            signer: Arc::clone(&scenario.app.signer),
            holding: std::sync::atomic::AtomicBool::new(holding),
            checks: std::sync::atomic::AtomicUsize::new(0),
            held: std::sync::Mutex::default(),
            before_check: std::sync::Mutex::default(),
        });
        scenario.app.signer = held.clone();
        held
    }

    #[test]
    fn a_full_realm_or_an_algorithm_it_cannot_sign_in_costs_no_check_of_keys() {
        use std::sync::atomic::Ordering;

        let mut scenario = Scenario::start();
        open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                max_registered_clients: 2,
                ..RealmSettings::default()
            },
        );
        let checks = hold_checks(&mut scenario, false);
        let keyed = |algorithm: &str| {
            json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": make_key_set(),
                "id_token_signed_response_alg": algorithm,
            })
        };

        assert_eq!(
            register(&scenario, &keyed("PS256")).map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "the realm holds no active PS256 key"
        );
        assert_eq!(checks.checks.load(Ordering::SeqCst), 0);
        register(&scenario, &keyed("RS256")).expect("a client of a key");
        assert_eq!(checks.checks.load(Ordering::SeqCst), 1);
        register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a second client");
        assert_eq!(
            register_with_cause(&scenario, None, None, keyed("RS256").to_string().as_bytes())
                .map(|_| ()),
            Err((
                RegistrationError::AccessDenied,
                ErrorCode::RegistrationQuotaReached
            )),
            "the realm is full"
        );
        assert_eq!(
            checks.checks.load(Ordering::SeqCst),
            1,
            "refused before its keys were checked"
        );
    }

    #[test]
    fn a_realm_takes_as_many_registrations_in_a_day_as_its_budget_from_wherever_they_come() {
        use std::sync::atomic::Ordering;

        let mut scenario = Scenario::start();
        open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                max_daily_registrations: 2,
                ..RealmSettings::default()
            },
        );
        let checks = hold_checks(&mut scenario, false);
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        let from = |address: &str| {
            let caller: IpAddr = address.parse().expect("an address");
            register_with_cause(&scenario, Some(caller), None, metadata.as_bytes()).map(|_| ())
        };
        let spent = Err((
            RegistrationError::AccessDenied,
            ErrorCode::RegistrationBudgetSpent,
        ));

        assert_eq!(from("203.0.113.1"), Ok(()));
        assert_eq!(from("203.0.113.2"), Ok(()));
        assert_eq!(from("203.0.113.3"), spent, "a third address, the same day");
        let keyed = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": make_key_set(),
        });
        assert_eq!(
            register_with_cause(&scenario, None, None, keyed.to_string().as_bytes()).map(|_| ()),
            spent
        );
        assert_eq!(
            checks.checks.load(Ordering::SeqCst),
            0,
            "refused before its keys were checked"
        );
        scenario.clock.advance(std::time::Duration::from_hours(24));
        assert_eq!(
            from("203.0.113.3"),
            spent,
            "a day to the second still holds them"
        );
        scenario.clock.advance(std::time::Duration::from_secs(1));
        assert_eq!(from("203.0.113.3"), Ok(()), "the day after");
    }

    #[test]
    fn a_registration_checking_keys_holds_up_neither_its_tenant_nor_its_administrators() {
        use std::pin::pin;
        use std::task::{Context, Waker};

        use crate::clients::ClientAuthMethod;
        use crate::clients::manage::create_client;
        use crate::clients::register::NewClient;
        use crate::keys::rotate::rotate_signing_key;

        let mut scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let keeper = name_administrator(
            &scenario,
            "keeper",
            &[Capability::KeyWrite, Capability::ClientWrite],
        );
        let held = hold_checks(&mut scenario, true);
        let body = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": make_key_set(),
        })
        .to_string();
        let request = || RegistrationRequest {
            caller: None,
            token: None,
            body: body.as_bytes(),
        };

        let mut checking = pin!(register_dynamic_client(&scenario.app, "acme", request()));
        let polled = checking
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(polled.is_pending(), "its keys are being checked");
        assert_eq!(held.held.lock().expect("the guards").len(), 1);

        assert_eq!(
            complete(register_dynamic_client(&scenario.app, "acme", request()))
                .map(|_| ())
                .map_err(|failure| failure.error),
            Err(RegistrationError::TemporarilyUnavailable),
            "one set of keys at a time in a realm"
        );
        assert!(
            complete(rotate_signing_key(
                &scenario.app,
                &keeper,
                SignatureAlgorithm::Es384
            ))
            .is_ok(),
            "the tenant makes its keys"
        );
        let keys = make_key_set();
        let made = complete(create_client(
            &scenario.app,
            &keeper,
            NewClient {
                client_id: "keyed-service",
                name: "A service of a key",
                scopes: &[],
                capabilities: &[],
                redirect_uris: &[],
                post_logout_redirect_uris: &[],
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                response_types: &[],
                public: false,
                requires_consent: false,
                id_token_signed_response_alg: None,
                auth_method: Some(ClientAuthMethod::PrivateKeyJwt),
                jwks: Some(&keys),
                jwks_uri: None,
                request_uris: &[],
                initiate_login_uri: None,
                auth_signing_alg: None,
                request_object_signing_alg: None,
                require_signed_request_object: false,
                require_pkce: true,
                require_pushed_authorization_requests: false,
                created_by: None,
                subject: WantedSubject::Public,
            },
        ));
        assert!(made.is_ok(), "an administrator checks keys: {made:?}");
    }

    #[test]
    fn a_network_of_ipv6_addresses_registers_no_more_than_its_bound_whatever_its_addresses() {
        use crate::login::throttle::MAX_RECENT_REGISTRATIONS_PER_NETWORK;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        let from = |address: String| {
            let caller: IpAddr = address.parse().expect("an address");
            register_as(&scenario, Some(caller), None, metadata.as_bytes()).map(|_| ())
        };
        let per_address = MAX_RECENT_REGISTRATIONS_PER_ADDRESS;
        let subscribers = MAX_RECENT_REGISTRATIONS_PER_NETWORK / per_address;

        for subscriber in 0..subscribers {
            for _ in 0..per_address {
                assert_eq!(from(format!("2001:db8:7:{subscriber}::1")), Ok(()));
            }
        }
        assert_eq!(
            from(format!("2001:db8:7:{subscribers}::1")),
            Err(RegistrationError::TemporarilyUnavailable),
            "a /64 that never registered, in a /48 that did enough"
        );
        assert_eq!(
            from("2001:db8:8::1".to_owned()),
            Ok(()),
            "another /48 is counted apart"
        );
    }

    #[test]
    fn the_end_of_a_registration_is_counted_against_its_caller_as_a_registration_is() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let caller: IpAddr = "203.0.113.7".parse().expect("an address");
        for _ in 0..MAX_RECENT_REGISTRATIONS_PER_ADDRESS {
            assert_eq!(
                register_as(&scenario, Some(caller), None, b"not JSON").map(|_| ()),
                Err(RegistrationError::InvalidClientMetadata)
            );
        }

        let token = text(&registered, "registration_access_token");
        let client_id = text(&registered, "client_id");
        assert_eq!(
            delete_as(&scenario, Some(caller), &client_id, &token),
            Err(RegistrationError::TemporarilyUnavailable)
        );
        assert!(
            is_managed_by(&scenario, &client_id, &token),
            "refused, it ended nothing"
        );
        let elsewhere: IpAddr = "198.51.100.9".parse().expect("an address");
        assert_eq!(
            delete_as(&scenario, Some(elsewhere), &client_id, &token),
            Ok(())
        );
    }

    #[test]
    fn a_refused_initial_token_is_counted_against_its_caller() {
        let scenario = Scenario::start();
        let operator = open(&scenario, RegistrationPolicy::InitialToken);
        let (_, token) = complete(create_initial_access_token(
            &scenario.app,
            &operator,
            1,
            3600,
        ))
        .expect("a token");
        let token = String::from_utf8(token.expose().to_vec()).expect("text");
        let caller: IpAddr = "203.0.113.7".parse().expect("an address");
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        for presented in [None, Some("made-up")]
            .into_iter()
            .cycle()
            .take(usize::try_from(MAX_RECENT_REGISTRATIONS_PER_ADDRESS).expect("a count"))
        {
            assert_eq!(
                register_as(&scenario, Some(caller), presented, metadata.as_bytes()).map(|_| ()),
                Err(RegistrationError::InvalidToken)
            );
        }

        assert_eq!(
            register_as(&scenario, Some(caller), Some(&token), metadata.as_bytes()).map(|_| ()),
            Err(RegistrationError::TemporarilyUnavailable),
            "each refused token was counted"
        );
    }

    #[test]
    fn an_administrator_ends_a_registration_and_no_client_an_administrator_made() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let (code, _ticket) = scenario.allow_on_the_page(&client_id, "openid");
        let tokens = exchange_with_secret(
            &scenario,
            &client_id,
            &text(&registered, "client_secret"),
            &code,
        )
        .expect("tokens");
        let keeper = name_administrator(&scenario, "keeper", &[Capability::ClientWrite]);
        let end = |client_id: &str| {
            complete(super::end_registration_as_administrator(
                &scenario.app,
                &keeper,
                client_id,
            ))
            .map_err(|failure| failure.code)
        };

        assert_eq!(end("webapp"), Err(ErrorCode::RegistrationNotFound));
        assert_eq!(end("not a client"), Err(ErrorCode::RegistrationNotFound));
        assert_eq!(end(&client_id), Ok(()));
        assert_eq!(
            end(&client_id),
            Err(ErrorCode::RegistrationNotFound),
            "once"
        );

        assert!(!read_client(&scenario, &client_id).enabled);
        assert!(read_client(&scenario, "webapp").enabled);
        assert!(!scenario.is_token_active(&tokens.access_token));
        assert_eq!(
            read_as(
                &scenario,
                &client_id,
                &text(&registered, "registration_access_token")
            )
            .map(|_| ()),
            Err(RegistrationError::InvalidToken)
        );
        let ended = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "client.registration_deleted")
            .expect("the end is in the chain");
        assert_eq!(ended["payload"]["actor"]["client_id"], "keeper");
        assert_eq!(ended["payload"]["refresh_families_revoked"], 1);
    }

    #[test]
    fn a_closed_realm_takes_no_change_and_still_reads_and_ends_a_registration() {
        let scenario = Scenario::start();
        let operator = open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        complete(change_realm_settings(
            &scenario.app,
            &operator,
            want(RealmSettings::default()),
        ))
        .expect("closed");
        let token = text(&registered, "registration_access_token");

        assert_eq!(
            update_as(
                &scenario,
                &client_id,
                &token,
                &json!({ "client_id": client_id, "redirect_uris": [CALLBACK] })
            )
            .map(|_| ()),
            Err(RegistrationError::AccessDenied)
        );
        let read = read_as(&scenario, &client_id, &token).expect("its registration, read");
        assert_eq!(
            delete_as(
                &scenario,
                None,
                &client_id,
                &text(&read, "registration_access_token")
            ),
            Ok(())
        );
    }

    #[test]
    fn a_change_is_judged_by_the_settings_the_realm_holds_when_it_writes() {
        let scenario = Scenario::start();
        let operator = open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                max_redirect_uris: 2,
                ..RealmSettings::default()
            },
        );
        let both = [CALLBACK, "https://app.example.org/other"];
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": both, "scope": "openid email" }),
        )
        .expect("a client");
        let client_id = text(&registered, "client_id");
        let token = text(&registered, "registration_access_token");
        complete(change_realm_settings(
            &scenario.app,
            &operator,
            want(RealmSettings {
                registration: RegistrationPolicy::Open,
                max_redirect_uris: 1,
                registrable_scopes: vec!["openid".to_owned()],
                ..RealmSettings::default()
            }),
        ))
        .expect("narrowed");

        for metadata in [
            json!({ "client_id": client_id, "redirect_uris": both, "scope": "openid" }),
            json!({ "client_id": client_id, "redirect_uris": [CALLBACK], "scope": "openid email" }),
        ] {
            assert_eq!(
                update_as(&scenario, &client_id, &token, &metadata).map(|_| ()),
                Err(RegistrationError::InvalidClientMetadata),
                "{metadata}"
            );
        }
        let changed = update_as(
            &scenario,
            &client_id,
            &token,
            &json!({ "client_id": client_id, "redirect_uris": [CALLBACK] }),
        )
        .expect("a change within the settings");
        assert_eq!(
            changed["scope"], "openid",
            "none asked: what the realm allows now"
        );
    }

    #[test]
    fn a_registration_whose_client_was_disabled_answers_as_a_token_nobody_handed_out() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let token = text(&registered, "registration_access_token");
        disable_behind(&scenario, &client_id);

        assert_eq!(
            read_as(&scenario, &client_id, &token).map(|_| ()),
            Err(RegistrationError::InvalidToken)
        );
        assert!(
            is_managed_by(&scenario, &client_id, &token),
            "a read refused spends nothing"
        );
        assert_eq!(
            update_as(
                &scenario,
                &client_id,
                &token,
                &json!({ "client_id": client_id, "redirect_uris": [CALLBACK] })
            )
            .map(|_| ()),
            Err(RegistrationError::InvalidToken)
        );
        assert!(
            is_managed_by(&scenario, &client_id, &token),
            "a change refused spends nothing"
        );
        assert_eq!(
            delete_as(&scenario, None, &client_id, &token),
            Err(RegistrationError::InvalidToken)
        );
        assert!(
            is_managed_by(&scenario, &client_id, &token),
            "an end refused ends nothing"
        );
    }

    #[test]
    fn a_change_that_names_an_algorithm_the_realm_does_not_sign_in_is_refused() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let token = text(&registered, "registration_access_token");
        let metadata = |algorithm: &str| {
            json!({
                "client_id": client_id,
                "redirect_uris": [CALLBACK],
                "id_token_signed_response_alg": algorithm,
            })
        };

        assert_eq!(
            update_as(&scenario, &client_id, &token, &metadata("PS256")).map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "the realm holds no active PS256 key"
        );
        let changed =
            update_as(&scenario, &client_id, &token, &metadata("ES256")).expect("a change");
        assert_eq!(changed["id_token_signed_response_alg"], "ES256");
    }

    #[test]
    fn a_change_of_a_client_that_signs_with_its_secret_or_posts_it_shows_the_one_it_keeps() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        for method in ["client_secret_jwt", "client_secret_post"] {
            let registered = register(
                &scenario,
                &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": method }),
            )
            .expect("a client");
            let client_id = text(&registered, "client_id");
            let secret = text(&registered, "client_secret");
            let token = text(&registered, "registration_access_token");
            let presenting = |secret: &str| {
                json!({
                    "client_id": client_id,
                    "redirect_uris": [CALLBACK],
                    "token_endpoint_auth_method": method,
                    "client_secret": secret,
                })
            };

            assert_eq!(
                update_as(&scenario, &client_id, &token, &presenting("not its secret")).map(|_| ()),
                Err(RegistrationError::InvalidClientMetadata),
                "{method}"
            );
            assert!(
                update_as(&scenario, &client_id, &token, &presenting(&secret)).is_ok(),
                "{method}"
            );
        }
    }

    /// Whether `client_id` gets a code without a page, in the session of
    /// `ticket`, sent back to `redirect_uri`.
    fn ask_silently(
        scenario: &Scenario,
        client_id: &str,
        redirect_uri: &str,
        ticket: &crate::login::session::SessionTicket,
    ) -> Result<(), String> {
        let challenge = URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));
        let parameters = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some(client_id),
            redirect_uri: Some(redirect_uri),
            scope: Some("openid"),
            code_challenge: Some(&challenge),
            code_challenge_method: Some("S256"),
            prompt: Some("none"),
            ..AuthorizationParameters::default()
        };
        match complete(begin_authorization(
            &scenario.app,
            "acme",
            parameters,
            Some(ticket),
        )) {
            Ok(Authorization::Granted { .. }) => Ok(()),
            Err(AuthorizationRefusal::Returned { response }) => {
                Err(response.write_location().expect("an address"))
            }
            other => panic!("a silent request is granted or returned: {other:?}"),
        }
    }

    #[test]
    fn a_change_that_sends_codes_to_another_host_asks_each_person_again() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");
        assert_eq!(
            ask_silently(&scenario, &client_id, CALLBACK, &signed_in.ticket),
            Ok(())
        );
        let changed = |token: &str, redirect_uris: Value| {
            let metadata = json!({
                "client_id": client_id,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
                "client_name": "Renamed",
            });
            update_as(&scenario, &client_id, token, &metadata).expect("a change")
        };

        let renamed = changed(
            &text(&registered, "registration_access_token"),
            json!([CALLBACK]),
        );
        assert_eq!(
            ask_silently(&scenario, &client_id, CALLBACK, &signed_in.ticket),
            Ok(()),
            "a new name on a known host asks nobody again"
        );
        let widened = changed(
            &text(&renamed, "registration_access_token"),
            json!([CALLBACK, "https://app.example.org/elsewhere"]),
        );
        assert_eq!(
            ask_silently(&scenario, &client_id, CALLBACK, &signed_in.ticket),
            Ok(()),
            "a new address on a known host asks nobody again"
        );
        changed(
            &text(&widened, "registration_access_token"),
            json!([CALLBACK, "https://elsewhere.example.org/cb"]),
        );

        let asked = ask_silently(&scenario, &client_id, CALLBACK, &signed_in.ticket);
        assert!(
            asked
                .as_ref()
                .is_err_and(|location| location.contains("error=consent_required")),
            "{asked:?}"
        );
        assert_eq!(
            scenario
                .refresh_as(
                    &client_id,
                    signed_in
                        .tokens
                        .refresh_token
                        .as_deref()
                        .expect("a refresh token"),
                    None
                )
                .map(|_| ()),
            Err(OAuthError::InvalidGrant),
            "what it held in the name of the person is taken back"
        );
        let updated = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "client.registration_updated")
            .expect("the change is in the chain");
        assert_eq!(
            updated["payload"]["consents_renewed"]["consents_withdrawn"],
            1
        );
        assert_eq!(
            updated["payload"]["consents_renewed"]["refresh_families_revoked"],
            1
        );
    }

    #[test]
    fn a_client_registers_where_a_sign_out_loads_it_and_moves_it_on_its_hosts_alone() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let address = "https://app.example.org/signed-out?from=idp";
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "none",
                "frontchannel_logout_uri": address,
                "frontchannel_logout_session_required": false,
            }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        let token = text(&registered, "registration_access_token");

        assert_eq!(registered["frontchannel_logout_uri"], address);
        assert_eq!(
            registered["frontchannel_logout_session_required"], true,
            "the frame always carries the session, and says so"
        );
        assert_eq!(
            read_client(&scenario, &client_id)
                .frontchannel_logout_uri
                .as_deref(),
            Some(address)
        );
        let read = read_as(&scenario, &client_id, &token).expect("what was registered");
        assert_eq!(read["frontchannel_logout_uri"], address);
        assert_eq!(read["frontchannel_logout_session_required"], true);

        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");
        let change = |token: &str, more: Value| {
            let mut metadata = json!({
                "client_id": client_id,
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "none",
            });
            for (member, value) in more.as_object().expect("members") {
                metadata[member] = value.clone();
            }
            update_as(&scenario, &client_id, token, &metadata)
        };
        let moved = change(
            &text(&read, "registration_access_token"),
            json!({ "frontchannel_logout_uri": "https://app.example.org/other" }),
        )
        .expect("a change");
        assert_eq!(
            moved["frontchannel_logout_uri"],
            "https://app.example.org/other"
        );
        assert_eq!(
            ask_silently(&scenario, &client_id, CALLBACK, &signed_in.ticket),
            Ok(()),
            "a frame on a known host asks nobody again"
        );
        let token = text(&moved, "registration_access_token");
        assert_eq!(
            change(
                &token,
                json!({ "frontchannel_logout_uri": "https://elsewhere.example.org/out" }),
            )
            .map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "a frame on another host than it sends people back to"
        );
        let removed = change(
            &token,
            json!({ "frontchannel_logout_session_required": true }),
        )
        .expect("a change, with the token the refusal left");
        assert!(
            removed.get("frontchannel_logout_uri").is_none(),
            "{removed}"
        );
        assert!(
            removed
                .get("frontchannel_logout_session_required")
                .is_none(),
            "without an address there is nothing to say of it: {removed}"
        );
        assert_eq!(
            read_client(&scenario, &client_id).frontchannel_logout_uri,
            None
        );
        let set_again = change(
            &text(&removed, "registration_access_token"),
            json!({ "frontchannel_logout_uri": "https://app.example.org/back" }),
        )
        .expect("a change");
        assert_eq!(
            set_again["frontchannel_logout_uri"],
            "https://app.example.org/back"
        );
        assert_eq!(set_again["frontchannel_logout_session_required"], true);
    }

    #[test]
    fn a_change_says_where_a_sign_out_loads_its_client() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let change = |token: &str, frontchannel: Option<&str>| {
            let mut metadata = json!({ "client_id": client_id, "redirect_uris": [CALLBACK] });
            if let Some(address) = frontchannel {
                metadata["frontchannel_logout_uri"] = json!(address);
            }
            let changed = update_as(&scenario, &client_id, token, &metadata).expect("a change");
            let said = scenario
                .storage
                .read_audit_envelopes(scenario.scope.realm())
                .into_iter()
                .rfind(|event| event["kind"] == "client.registration_updated")
                .expect("the change is in the chain");
            (
                text(&changed, "registration_access_token"),
                said["payload"]["frontchannel_logout_uri"].clone(),
            )
        };

        let (token, said) = change(
            &text(&registered, "registration_access_token"),
            Some("https://app.example.org/signed-out"),
        );
        assert_eq!(said, "https://app.example.org/signed-out");
        let (_, said) = change(&token, None);
        assert_eq!(said, Value::Null, "loaded nowhere since");
    }

    /// A logout token goes to the host of a redirect URI the person allowed,
    /// or to the one it went to when they did: each other asks again, and a
    /// session the person opened before tells it nothing until they do.
    #[test]
    fn a_client_registers_where_its_logout_token_is_posted_and_a_new_host_asks_each_person_again() {
        use crate::oidc::logout::confirm_logout;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let own = "https://rp.saffui.github.io/cb";
        let posted = "https://rp.saffui.github.io/backchannel?token=T0KEN";
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK, own],
                "token_endpoint_auth_method": "none",
                "backchannel_logout_uri": posted,
                "backchannel_logout_session_required": false,
            }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        assert_eq!(registered["backchannel_logout_uri"], posted);
        assert_eq!(
            registered["backchannel_logout_session_required"], true,
            "the token always carries the session, and says so"
        );
        assert_eq!(
            read_client(&scenario, &client_id)
                .backchannel_logout_uri
                .as_deref(),
            Some(posted)
        );
        let change = |token: &str, posted: &str| {
            let metadata = json!({
                "client_id": client_id,
                "redirect_uris": [CALLBACK, own],
                "token_endpoint_auth_method": "none",
                "backchannel_logout_uri": posted,
            });
            update_as(&scenario, &client_id, token, &metadata)
        };
        let said = || {
            scenario
                .storage
                .read_audit_envelopes(scenario.scope.realm())
                .into_iter()
                .rfind(|event| event["kind"] == "client.registration_updated")
                .expect("the change is in the chain")["payload"]
                .clone()
        };
        let is_asked = |ticket| {
            ask_silently(&scenario, &client_id, CALLBACK, ticket)
                .is_err_and(|location| location.contains("error=consent_required"))
        };
        let count_told = || {
            let notices = scenario.read_notices();
            let told: Vec<_> = notices
                .into_iter()
                .filter(|notice| notice.client_id == client_id)
                .collect();
            assert!(
                told.iter().all(|notice| notice.public_only),
                "registered itself: told on the public network alone"
            );
            told.len()
        };
        let before = scenario.sign_in_and_consent(&client_id, "openid");
        complete(confirm_logout(&scenario.app, "acme", &before.ticket)).expect("a sign-out");
        assert_eq!(count_told(), 1);
        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");

        let token = text(&registered, "registration_access_token");
        let moved = change(&token, "https://RP.saffui.github.io/other").expect("a change");
        assert!(!is_asked(&signed_in.ticket), "the host of a redirect URI");
        assert_eq!(said()["backchannel_logout_host"], "rp.saffui.github.io");
        assert!(said().get("consents_renewed").is_none());

        let token = text(&moved, "registration_access_token");
        let elsewhere = "https://hooks.saffui.github.io/bc?token=T0KEN";
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let moved = change(&token, elsewhere).expect("a change");
        assert!(is_asked(&signed_in.ticket), "a host of no redirect URI");
        assert!(said()["consents_renewed"].is_object());
        assert_eq!(
            said()["backchannel_logout_host"],
            "hooks.saffui.github.io",
            "the host alone, as the chain keeps every destination"
        );
        complete(confirm_logout(&scenario.app, "acme", &signed_in.ticket)).expect("a sign-out");
        assert_eq!(
            count_told(),
            1,
            "the session it served before tells the new host nothing"
        );
        let ending = read_last_payload(&scenario, "session.ended");
        assert_eq!(ending["backchannel_clients_untold"], 1, "and counts it");

        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");
        let token = text(&moved, "registration_access_token");
        let kept = change(&token, "https://hooks.saffui.github.io/again").expect("a change");
        assert!(!is_asked(&signed_in.ticket), "the host they allowed it on");
        assert!(said().get("consents_renewed").is_none());

        let token = text(&kept, "registration_access_token");
        assert_eq!(
            change(&token, "http://rp.saffui.github.io/bc").map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "in clear, whoever the client"
        );
    }

    /// A change that asks each person again for the client, new keys or a
    /// new host to send them back to, leaves it told of the sessions it
    /// served: a new host to post it on alone silences them.
    #[test]
    fn new_keys_or_a_new_host_to_return_to_leave_a_client_told_of_the_sessions_it_served() {
        use crate::oidc::logout::confirm_logout;
        use crate::ports::crypto::Signer;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let signer = WeakSigner::default();
        let make_key = || {
            complete(signer.generate_key(SignatureAlgorithm::Es256, Box::new(())))
                .expect("a key")
                .public_jwk
        };
        let own = "https://rp.saffui.github.io/cb";
        let describe = |client_id: Option<&str>, key: &Value, returns: &[&str]| {
            let mut metadata = json!({
                "redirect_uris": returns,
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": { "keys": [key] },
                "backchannel_logout_uri": "https://rp.saffui.github.io/backchannel",
            });
            if let Some(client_id) = client_id {
                metadata["client_id"] = json!(client_id);
            }
            metadata
        };
        let first = make_key();
        let registered =
            register(&scenario, &describe(None, &first, &[CALLBACK, own])).expect("a client");
        let client_id = text(&registered, "client_id");
        let count_told = || {
            let notices = scenario.read_notices();
            let told = notices
                .iter()
                .filter(|notice| notice.client_id == client_id);
            told.count()
        };
        let renewed = || {
            scenario
                .storage
                .read_audit_envelopes(scenario.scope.realm())
                .into_iter()
                .rfind(|event| event["kind"] == "client.registration_updated")
                .expect("the change is in the chain")["payload"]["consents_renewed"]
                .is_object()
        };

        let (_, ticket) = scenario.allow_on_the_page(&client_id, "openid");
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let token = text(&registered, "registration_access_token");
        let wanted = describe(Some(&client_id), &make_key(), &[CALLBACK, own]);
        let rotated = update_as(&scenario, &client_id, &token, &wanted).expect("new keys");
        assert!(renewed(), "new keys ask each person again");
        complete(confirm_logout(&scenario.app, "acme", &ticket)).expect("a sign-out");
        assert_eq!(count_told(), 1, "told after new keys");

        let (_, ticket) = scenario.allow_on_the_page(&client_id, "openid");
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let token = text(&rotated, "registration_access_token");
        let returns = [CALLBACK, own, "https://elsewhere.example.org/cb"];
        let key = &rotated["jwks"]["keys"][0];
        let wanted = describe(Some(&client_id), key, &returns);
        update_as(&scenario, &client_id, &token, &wanted).expect("a new host");
        assert!(renewed(), "a new host asks each person again");
        complete(confirm_logout(&scenario.app, "acme", &ticket)).expect("a sign-out");
        assert_eq!(count_told(), 2, "told after a new host to return to");
    }

    /// A client that registered itself adds a host to its redirect URIs,
    /// then moves its back-channel address onto it: a session that served it
    /// before is not told of there. It is counted.
    #[test]
    fn a_back_channel_moved_in_two_changes_onto_a_new_host_is_told_nothing() {
        use crate::oidc::logout::confirm_logout;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let own = "https://rp.saffui.github.io/cb";
        let describe = |client_id: Option<&str>, returns: &[&str], posted: &str| {
            let mut metadata = json!({
                "redirect_uris": returns,
                "token_endpoint_auth_method": "none",
                "backchannel_logout_uri": posted,
            });
            if let Some(client_id) = client_id {
                metadata["client_id"] = json!(client_id);
            }
            metadata
        };
        let posted = "https://rp.saffui.github.io/backchannel";
        let registered = register(&scenario, &describe(None, &[CALLBACK, own], posted));
        let registered = registered.expect("a client");
        let client_id = text(&registered, "client_id");
        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let elsewhere = "https://hooks.saffui.github.io/cb";
        let token = text(&registered, "registration_access_token");
        let wanted = describe(Some(&client_id), &[CALLBACK, own, elsewhere], posted);
        let widened = update_as(&scenario, &client_id, &token, &wanted).expect("a new host");
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let token = text(&widened, "registration_access_token");
        let moved = "https://hooks.saffui.github.io/backchannel";
        let wanted = describe(Some(&client_id), &[CALLBACK, own, elsewhere], moved);
        update_as(&scenario, &client_id, &token, &wanted).expect("a move");

        complete(confirm_logout(&scenario.app, "acme", &signed_in.ticket)).expect("a sign-out");

        let notices = scenario.read_notices();
        assert!(notices.iter().all(|notice| notice.client_id != client_id));
        let ending = read_last_payload(&scenario, "session.ended");
        assert_eq!(ending["backchannel_clients_untold"], 1);
    }

    /// A session served a client that registered itself, which then moved
    /// its back-channel address; the session serves it again, the person
    /// allowing it anew: it is told when the session ends.
    #[test]
    fn a_session_that_serves_a_moved_client_again_tells_it() {
        use crate::oidc::logout::confirm_logout;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let client_id = register_posted_itself(&scenario, 0);
        let signed_in = scenario.sign_in("openid");
        serve(&scenario, signed_in.ticket.session, &client_id);
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let client = complete(work.read_client(&client_id))
            .expect("a read")
            .expect("the client");
        let moved_at = Some(scenario.app.now());
        let written = complete(work.write_client_metadata(&client, None, moved_at));
        assert_eq!(written, Ok(true));
        complete(work.commit()).expect("a commit");
        scenario.clock.advance(std::time::Duration::from_secs(1));

        serve(&scenario, signed_in.ticket.session, &client_id);
        complete(confirm_logout(&scenario.app, "acme", &signed_in.ticket)).expect("a sign-out");

        let notices = scenario.read_notices();
        assert_eq!(
            notices
                .iter()
                .filter(|notice| notice.client_id == client_id)
                .count(),
            1
        );
    }

    /// Records that the session `session` served `client_id`, now.
    fn serve(scenario: &Scenario, session: uuid::Uuid, client_id: &str) {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let now = scenario.app.now();
        complete(work.record_served_client(session, client_id, now)).expect("a line");
        complete(work.commit()).expect("a commit");
    }

    /// Registers a client that is posted its logout tokens, and returns its
    /// identifier.
    fn register_posted_itself(scenario: &Scenario, at: usize) -> String {
        let metadata = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "none",
            "backchannel_logout_uri": format!("https://rp.saffui.github.io/bc-{at}"),
        });
        text(
            &register(scenario, &metadata).expect("a client"),
            "client_id",
        )
    }

    fn read_last_payload(scenario: &Scenario, kind: &str) -> Value {
        let events = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        let last = events.into_iter().rfind(|event| event["kind"] == kind);
        last.expect("the event")["payload"].clone()
    }

    /// A hundred clients that registered themselves are served first, then
    /// one an administrator made: of the hundred a request tells, it is the
    /// first, and the one left out is kept and told by the next pass.
    #[test]
    fn a_client_an_administrator_made_is_told_before_a_hundred_that_registered_themselves() {
        use crate::events::backchannel::deferred::write_deferred_notices;
        use crate::oidc::logout::confirm_logout;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let signed_in = scenario.sign_in("openid");
        for at in 0..100 {
            let client_id = register_posted_itself(&scenario, at);
            serve(&scenario, signed_in.ticket.session, &client_id);
        }
        scenario.clock.advance(std::time::Duration::from_secs(1));
        scenario.register_posted("partner", "https://partner.saffui.github.io/bc", None);
        serve(&scenario, signed_in.ticket.session, "partner");

        complete(confirm_logout(&scenario.app, "acme", &signed_in.ticket)).expect("a sign-out");

        let told: Vec<String> = scenario
            .read_notices()
            .into_iter()
            .map(|notice| notice.client_id)
            .collect();
        assert_eq!((told.len(), told[0].as_str()), (100, "partner"));
        let ending = read_last_payload(&scenario, "session.ended");
        assert_eq!(ending["backchannel_clients_untold"], 0);
        assert_eq!(ending["backchannel_notices_deferred"], 1);
        assert_eq!(ending["backchannel_notices_queued"], 100);
        let report = complete(write_deferred_notices(
            &scenario.app,
            scenario.storage.as_ref(),
        ));
        assert_eq!(report.map(|report| report.written), Ok(1));
        assert_eq!(scenario.read_notices().len(), 101);
    }

    /// Setting up a factor ends two sessions: the first, by its identifier,
    /// served a hundred clients that registered themselves, the second one an
    /// administrator made. It is told, and the pair left over is kept.
    #[test]
    fn setting_up_a_factor_tells_first_the_clients_an_administrator_made_of_every_session() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let mut sessions = [scenario.sign_in("openid"), scenario.sign_in("openid")]
            .map(|signed_in| signed_in.ticket.session);
        sessions.sort_unstable();
        for at in 0..100 {
            let client_id = register_posted_itself(&scenario, at);
            serve(&scenario, sessions[0], &client_id);
        }
        scenario.register_posted("partner", "https://partner.saffui.github.io/bc", None);
        serve(&scenario, sessions[1], "partner");
        let kept = scenario.sign_in("openid");

        scenario.enroll_authenticator(&kept.ticket);

        let told: Vec<String> = scenario
            .read_notices()
            .into_iter()
            .map(|notice| notice.client_id)
            .collect();
        assert_eq!((told.len(), told[0].as_str()), (100, "partner"));
        let enrolled = read_last_payload(&scenario, "authenticator.enrolled");
        assert_eq!(enrolled["backchannel_clients_untold"], 0);
        assert_eq!(enrolled["backchannel_notices_deferred"], 1);
        assert_eq!(enrolled["sessions_ended"], 2);
    }

    /// What the operator opened is opened to the administrators of a realm,
    /// and closed to a client that registers itself.
    #[test]
    fn a_client_that_registers_itself_is_refused_an_address_the_operator_opened() {
        use crate::settings::AddressRange;

        let mut scenario = Scenario::start();
        let opened = AddressRange::parse("10.0.0.0/8").expect("a range");
        scenario.app.settings.egress.permit = vec![opened];
        open(&scenario, RegistrationPolicy::Open);
        for address in ["https://10.1.2.3/out", "https://vault/out"] {
            let refused = register(
                &scenario,
                &json!({
                    "redirect_uris": [CALLBACK],
                    "token_endpoint_auth_method": "none",
                    "backchannel_logout_uri": address,
                }),
            );
            assert_eq!(
                refused.map(|_| ()),
                Err(RegistrationError::InvalidClientMetadata),
                "{address}"
            );
        }
    }

    #[test]
    fn a_frame_on_another_host_is_refused_at_a_registration_in_its_own_words() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);

        let refused = register_with_cause(
            &scenario,
            None,
            None,
            json!({
                "redirect_uris": [CALLBACK],
                "frontchannel_logout_uri": "https://elsewhere.example.org/out",
            })
            .to_string()
            .as_bytes(),
        );

        assert_eq!(
            refused.map(|_| ()),
            Err((
                RegistrationError::InvalidClientMetadata,
                ErrorCode::ClientMetadataInvalid
            ))
        );
        let without_address = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK],
                "frontchannel_logout_session_required": true,
            }),
        )
        .expect("a client");
        assert!(
            without_address
                .get("frontchannel_logout_session_required")
                .is_none(),
            "{without_address}"
        );
    }

    #[test]
    fn a_change_that_proves_the_client_with_other_keys_asks_each_person_again() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let signer = WeakSigner::default();
        let keys = make_key_set_with(&signer);
        let keyed = |keys: &Value| {
            json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": keys,
            })
        };
        let registered = register(&scenario, &keyed(&keys)).expect("a client of a key");
        let client_id = text(&registered, "client_id");
        let (_code, ticket) = scenario.allow_on_the_page(&client_id, "openid");
        assert_eq!(
            ask_silently(&scenario, &client_id, CALLBACK, &ticket),
            Ok(())
        );
        let change = |token: &str, keys: &Value| {
            let mut metadata = keyed(keys);
            metadata["client_id"] = json!(client_id);
            update_as(&scenario, &client_id, token, &metadata).expect("a change")
        };

        let same = change(&text(&registered, "registration_access_token"), &keys);
        assert_eq!(
            ask_silently(&scenario, &client_id, CALLBACK, &ticket),
            Ok(()),
            "the same keys ask nobody again"
        );
        change(
            &text(&same, "registration_access_token"),
            &make_key_set_with(&signer),
        );

        let asked = ask_silently(&scenario, &client_id, CALLBACK, &ticket);
        assert!(
            asked
                .as_ref()
                .is_err_and(|location| location.contains("error=consent_required")),
            "{asked:?}"
        );
    }

    #[test]
    fn a_token_of_a_client_whose_registration_ended_is_refused_by_whoever_reads_it() {
        use crate::oidc::userinfo::read_user_info;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        let token = scenario
            .sign_in_and_consent(&client_id, "openid")
            .tokens
            .access_token;
        assert!(scenario.is_token_active(&token));
        assert!(complete(read_user_info(&scenario.app, "acme", &token)).is_ok());

        assert_eq!(
            delete_as(
                &scenario,
                None,
                &client_id,
                &text(&registered, "registration_access_token")
            ),
            Ok(())
        );

        assert!(!scenario.is_token_active(&token), "introspection");
        assert_eq!(
            complete(read_user_info(&scenario.app, "acme", &token)).map_err(|failure| failure.code),
            Err(ErrorCode::TokenInvalid),
            "userinfo"
        );
    }

    #[test]
    fn a_client_that_registered_itself_asks_the_point_of_decision_nothing() {
        use crate::authz::decide::{DecisionRequest, decide};

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let token = scenario.sign_in("openid").tokens.access_token;
        // Every question of the tenant is held: a client that asks one waits.
        let mut held = Vec::new();
        while let Some(share) = scenario.app.decision_shares.take(scenario.scope.tenant()) {
            held.push(share);
        }
        let attributes = serde_json::Map::new();

        let asked = complete(decide(
            &scenario.app,
            "acme",
            Some(&text(&registered, "client_id")),
            Some(Secret::new(text(&registered, "client_secret").into_bytes())),
            DecisionRequest {
                subject_token: Some(&token),
                action: "read",
                resource_type: "invoice",
                resource_id: None,
                attributes: &attributes,
            },
        ));

        assert_eq!(
            asked.map(|_| ()).map_err(|failure| failure.error),
            Err(OAuthError::UnauthorizedClient),
            "refused before it waits for a share"
        );
        assert!(!held.is_empty());
    }

    #[test]
    fn a_client_that_registered_itself_sends_the_browser_back_only_from_the_sign_out_that_ends_its_session()
     {
        use crate::oidc::logout::{Logout, LogoutParameters, begin_logout};
        use crate::oidc::scenario::GOODBYE;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": [CALLBACK],
                "post_logout_redirect_uris": [GOODBYE],
                "token_endpoint_auth_method": "none",
            }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        let signed_in = scenario.sign_in_and_consent(&client_id, "openid");
        let made_by_the_realm = scenario.sign_in("openid");
        let sign_out = |hint: &str, ticket| {
            let parameters = LogoutParameters {
                id_token_hint: Some(hint),
                post_logout_redirect_uri: Some(GOODBYE),
                state: None,
                ..LogoutParameters::default()
            };
            complete(begin_logout(&scenario.app, "acme", parameters, ticket)).expect("an answer")
        };
        let hint = signed_in
            .tokens
            .id_token
            .clone()
            .expect("an identity token");

        assert_eq!(
            sign_out(&hint, Some(&signed_in.ticket)),
            Logout::SignedOut {
                location: Some(GOODBYE.to_owned()),
                frames: Vec::new(),
            },
            "this request ended the session the token names"
        );
        assert_eq!(
            sign_out(&hint, None),
            Logout::SignedOut {
                location: None,
                frames: Vec::new(),
            },
            "a token of a session over sends the browser nowhere"
        );
        scenario.end_session(&made_by_the_realm.ticket);
        assert_eq!(
            sign_out(
                made_by_the_realm
                    .tokens
                    .id_token
                    .as_deref()
                    .expect("an identity token"),
                None
            ),
            Logout::SignedOut {
                location: Some(GOODBYE.to_owned()),
                frames: Vec::new(),
            },
            "a client the realm made is trusted with its address"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one page of each kind, read from top to bottom"
    )]
    fn a_page_of_consent_tells_a_client_that_registered_itself_from_one_the_realm_made() {
        use crate::clients::register::NewClient;
        use crate::consent::answer::{ClientOrigin, describe_consent};
        use crate::testkit::fixtures::check_and_register_client;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        // Its second host is a name outside ASCII, written as it is
        // registered and as a browser reads it.
        let second = "https://xn--bcher-kva.example/cb";
        let registered = register(
            &scenario,
            &json!({
                "redirect_uris": ["https://registered.example.org/cb", second],
                "client_name": "Partner",
                "token_endpoint_auth_method": "none",
            }),
        )
        .expect("a public client");
        let client_id = text(&registered, "client_id");
        let callbacks = [CALLBACK.to_owned()];
        let scopes = ["openid".to_owned()];
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        complete(check_and_register_client(
            &scenario.app,
            work.as_mut(),
            NewClient {
                client_id: "partner",
                name: "Partner",
                scopes: &scopes,
                capabilities: &[],
                redirect_uris: &callbacks,
                post_logout_redirect_uris: &[],
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                response_types: &[],
                public: true,
                requires_consent: true,
                id_token_signed_response_alg: None,
                auth_method: None,
                jwks: None,
                jwks_uri: None,
                request_uris: &[],
                initiate_login_uri: None,
                auth_signing_alg: None,
                request_object_signing_alg: None,
                require_signed_request_object: false,
                require_pkce: true,
                require_pushed_authorization_requests: false,
                created_by: Some("operator"),
                subject: WantedSubject::Public,
            },
        ))
        .expect("a client the realm made");
        complete(work.commit()).expect("a commit");
        let ticket = scenario.sign_in("openid").ticket;
        let describe = |client_id: &str, redirect_uri: &str| {
            let challenge =
                URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));
            let parameters = AuthorizationParameters {
                response_type: Some("code"),
                client_id: Some(client_id),
                redirect_uri: Some(redirect_uri),
                scope: Some("openid"),
                code_challenge: Some(&challenge),
                code_challenge_method: Some("S256"),
                ..AuthorizationParameters::default()
            };
            let Ok(Authorization::ConsentRequired {
                request,
                browser_secret,
            }) = complete(begin_authorization(
                &scenario.app,
                "acme",
                parameters,
                Some(&ticket),
            ))
            else {
                panic!("each asks the person first");
            };
            complete(describe_consent(
                &scenario.app,
                "acme",
                request,
                &browser_secret,
                Some(&ticket),
            ))
            .expect("a page")
        };
        let made = describe("partner", CALLBACK);
        let self_made = describe(&client_id, second);

        assert_eq!(made.origin, ClientOrigin::Realm);
        assert_eq!(
            self_made.origin,
            ClientOrigin::SelfRegistered {
                client_id: client_id.clone(),
                return_host: "xn--bcher-kva.example".to_owned(),
                other_hosts: vec!["registered.example.org".to_owned()],
                posted_host: None,
            },
            "the host of this request, and every other its answer covers"
        );
        assert_eq!(self_made.client_name, "Partner");
        assert_eq!(
            (made.client_name, made.scopes),
            (self_made.client_name, self_made.scopes),
            "the same name, and the same scopes"
        );

        // Told elsewhere than where it sends the person back: the page names
        // that host too, and what the answer covers says it.
        let home = "https://rp.saffui.github.io/cb";
        let posted_at = |address: &str| {
            let registered = register(
                &scenario,
                &json!({
                    "redirect_uris": [home],
                    "token_endpoint_auth_method": "none",
                    "backchannel_logout_uri": address,
                }),
            )
            .expect("a client told of its sessions");
            describe(&text(&registered, "client_id"), home)
        };
        let elsewhere = posted_at("https://Hooks.saffui.github.io/bc");
        let farther = posted_at("https://other.saffui.github.io/bc");
        let at_home = posted_at("https://RP.saffui.github.io/bc");
        let posted_host = |page: &crate::consent::answer::ConsentPrompt| match &page.origin {
            ClientOrigin::SelfRegistered { posted_host, .. } => posted_host.clone(),
            ClientOrigin::Realm => panic!("registered itself"),
        };
        assert_eq!(
            posted_host(&elsewhere).as_deref(),
            Some("hooks.saffui.github.io")
        );
        assert_eq!(posted_host(&at_home), None, "a host it sends the person to");
        assert_ne!(elsewhere.shown, at_home.shown, "the answer covers the host");
        assert_ne!(elsewhere.shown, farther.shown, "and which it is");
    }

    /// Asks for a code for `client_id` in the session of `ticket`, sent back
    /// to `redirect_uri`, which the person is to answer on the page.
    fn ask_on_the_page(
        scenario: &Scenario,
        client_id: &str,
        redirect_uri: &str,
        ticket: &crate::login::session::SessionTicket,
    ) -> (uuid::Uuid, Secret) {
        let challenge = URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));
        let parameters = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some(client_id),
            redirect_uri: Some(redirect_uri),
            scope: Some("openid"),
            code_challenge: Some(&challenge),
            code_challenge_method: Some("S256"),
            ..AuthorizationParameters::default()
        };
        let Ok(Authorization::ConsentRequired {
            request,
            browser_secret,
        }) = complete(begin_authorization(
            &scenario.app,
            "acme",
            parameters,
            Some(ticket),
        ))
        else {
            panic!("the person answers on the page");
        };
        (request, browser_secret)
    }

    #[test]
    fn an_answer_holds_only_for_the_hosts_and_keys_its_page_showed() {
        use crate::consent::answer::{
            ClientOrigin, ConsentDecision, answer_consent, describe_consent,
        };

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let ticket = scenario.sign_in("openid").ticket;
        let page = |request, browser_secret: &Secret| {
            complete(describe_consent(
                &scenario.app,
                "acme",
                request,
                browser_secret,
                Some(&ticket),
            ))
            .expect("a page")
        };
        let allow = |request, browser_secret: &Secret, shown: String| {
            complete(answer_consent(
                &scenario.app,
                "acme",
                request,
                browser_secret,
                Some(&ticket),
                ConsentDecision::Allow { shown },
            ))
            .map_err(|failure| failure.code)
        };
        let signer = WeakSigner::default();
        for (method, before, after) in [
            ("none", json!(null), json!(null)),
            (
                "private_key_jwt",
                make_key_set_with(&signer),
                make_key_set_with(&signer),
            ),
        ] {
            let metadata = |redirect_uris: Value, keys: &Value| {
                let mut metadata = json!({
                    "redirect_uris": redirect_uris,
                    "token_endpoint_auth_method": method,
                });
                if !keys.is_null() {
                    metadata["jwks"] = keys.clone();
                }
                metadata
            };
            let registered =
                register(&scenario, &metadata(json!([CALLBACK]), &before)).expect("a client");
            let client_id = text(&registered, "client_id");
            let (request, browser_secret) =
                ask_on_the_page(&scenario, &client_id, CALLBACK, &ticket);
            let shown = page(request, &browser_secret).shown;
            // Between the page and the answer, another host or other keys.
            let mut changed = if after.is_null() {
                metadata(
                    json!([CALLBACK, "https://elsewhere.example.org/cb"]),
                    &after,
                )
            } else {
                metadata(json!([CALLBACK]), &after)
            };
            changed["client_id"] = json!(client_id);
            update_as(
                &scenario,
                &client_id,
                &text(&registered, "registration_access_token"),
                &changed,
            )
            .expect("a change");

            assert_eq!(
                allow(request, &browser_secret, shown),
                Err(ErrorCode::ConsentPageOutdated),
                "{method}: the page did not show what the answer would cover"
            );
            let again = page(request, &browser_secret);
            if after.is_null() {
                assert_eq!(
                    again.origin,
                    ClientOrigin::SelfRegistered {
                        client_id: client_id.clone(),
                        return_host: "app.example.org".to_owned(),
                        other_hosts: vec!["elsewhere.example.org".to_owned()],
                        posted_host: None,
                    },
                    "the request still waits, and its page says what it now covers"
                );
            }
            assert!(
                allow(request, &browser_secret, again.shown).is_ok(),
                "{method}: answered on the page as it is"
            );
        }
    }

    #[test]
    fn an_answer_holds_when_the_same_hosts_come_back_in_another_order() {
        use crate::consent::answer::{ConsentDecision, answer_consent, describe_consent};

        const ELSEWHERE: &str = "https://elsewhere.example.org/cb";
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let ticket = scenario.sign_in("openid").ticket;
        let metadata = |redirect_uris: Value| {
            json!({
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
            })
        };
        let registered =
            register(&scenario, &metadata(json!([CALLBACK, ELSEWHERE]))).expect("a client");
        let client_id = text(&registered, "client_id");
        let (request, browser_secret) = ask_on_the_page(&scenario, &client_id, CALLBACK, &ticket);
        let shown = complete(describe_consent(
            &scenario.app,
            "acme",
            request,
            &browser_secret,
            Some(&ticket),
        ))
        .expect("a page")
        .shown;
        let mut reordered = metadata(json!([ELSEWHERE, CALLBACK]));
        reordered["client_id"] = json!(client_id);
        update_as(
            &scenario,
            &client_id,
            &text(&registered, "registration_access_token"),
            &reordered,
        )
        .expect("a change");
        assert_eq!(
            read_client(&scenario, &client_id).redirect_uris,
            [ELSEWHERE, CALLBACK],
            "the same hosts, in another order"
        );

        let answered = complete(answer_consent(
            &scenario.app,
            "acme",
            request,
            &browser_secret,
            Some(&ticket),
            ConsentDecision::Allow { shown },
        ));
        assert!(
            answered.is_ok(),
            "the page showed every host the answer covers: {answered:?}"
        );
    }

    #[test]
    fn a_token_a_person_gave_a_client_that_registered_itself_speaks_for_nobody_at_the_point_of_decision()
     {
        use crate::authz::decide::{DecisionRequest, decide};
        use crate::authz::relations::{
            ObjectRef, RelationTuple, SubjectRef, write_relation, write_relation_guard,
            write_relation_schema,
        };

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let keeper = name_administrator(
            &scenario,
            "keeper",
            &[Capability::PolicyWrite, Capability::RoleWrite],
        );
        complete(write_relation_schema(
            &scenario.app,
            &keeper,
            "definition user {}
             definition document {
                 relation reader: user
                 permission read = reader
             }",
        ))
        .expect("a schema");
        complete(write_relation_guard(
            &scenario.app,
            &keeper,
            "document",
            "billing",
        ))
        .expect("a guard");
        let ada = scenario.find_ada().to_string();
        let holds = RelationTuple {
            object: ObjectRef {
                object_type: "document".to_owned(),
                object_id: "q3".to_owned(),
            },
            relation: "reader".to_owned(),
            subject: SubjectRef {
                object: ObjectRef {
                    object_type: "user".to_owned(),
                    object_id: ada,
                },
                member: None,
            },
        };
        complete(write_relation(&scenario.app, &keeper, &holds)).expect("a relation");
        let registered = register(
            &scenario,
            &json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" }),
        )
        .expect("a public client");
        let of_registered = scenario
            .sign_in_and_consent(&text(&registered, "client_id"), "openid")
            .tokens
            .access_token;
        let of_webapp = scenario.sign_in("openid").tokens.access_token;
        let attributes = serde_json::Map::new();
        let ask = |token: &str| {
            complete(decide(
                &scenario.app,
                "acme",
                Some("billing"),
                Some(scenario.copy_service_secret()),
                DecisionRequest {
                    subject_token: Some(token),
                    action: "read",
                    resource_type: "document",
                    resource_id: Some("q3"),
                    attributes: &attributes,
                },
            ))
            .map(|decision| (decision.decision, decision.reason))
            .map_err(|failure| failure.error)
        };

        assert_eq!(
            ask(&of_webapp),
            Ok(("permit", "relation".to_owned())),
            "a client of the realm speaks for her"
        );
        assert_eq!(
            ask(&of_registered),
            Ok(("deny", "subject_unknown".to_owned())),
            "she allowed it openid, not her authority"
        );
        scenario.storage.disable_client("webapp");
        assert_eq!(
            ask(&of_webapp),
            Ok(("deny", "subject_unknown".to_owned())),
            "a client disabled since speaks for nobody"
        );
    }

    #[test]
    fn a_client_that_registered_itself_learns_of_its_own_tokens_only() {
        use crate::clients::authenticate::PresentedProof;
        use crate::oidc::introspect::introspect_token;

        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let secret = text(&registered, "client_secret");
        let (code, _ticket) = scenario.allow_on_the_page(&client_id, "openid");
        let own = exchange_with_secret(&scenario, &client_id, &secret, &code)
            .expect("tokens")
            .access_token;
        let of_webapp = scenario.sign_in("openid").tokens.access_token;
        let ask = |token: &str| {
            let proof = PresentedProof {
                secret: Some(PresentedSecret::Basic(Secret::new(
                    secret.as_bytes().to_vec(),
                ))),
                ..PresentedProof::default()
            };
            complete(introspect_token(
                &scenario.app,
                "acme",
                Some(&client_id),
                proof,
                Some(token),
            ))
            .expect("an answer")
            .active
        };

        assert!(ask(&own), "its own token");
        assert!(
            !ask(&of_webapp),
            "the token of another client stands, unsaid"
        );
        assert!(
            scenario.is_token_active(&of_webapp),
            "a client of the realm is told"
        );
    }

    #[test]
    fn a_realm_takes_as_many_changes_of_registrations_in_a_day_as_registrations() {
        let scenario = Scenario::start();
        open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                max_daily_registrations: 1,
                ..RealmSettings::default()
            },
        );
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let body = json!({ "client_id": client_id, "redirect_uris": [CALLBACK] }).to_string();
        let change = |address: &str, token: &str| {
            let request = RegistrationRequest {
                caller: Some(address.parse().expect("an address")),
                token: Some(token),
                body: body.as_bytes(),
            };
            complete(update_registered_client(
                &scenario.app,
                "acme",
                &client_id,
                request,
            ))
            .map(super::RegistrationAnswer::into_document)
            .map_err(|failure| (failure.error, failure.cause.code))
        };
        let changes_told = || {
            scenario
                .storage
                .read_audit_envelopes(scenario.scope.realm())
                .into_iter()
                .filter(|event| event["kind"] == "client.registration_updated")
                .count()
        };

        let changed = change(
            "203.0.113.1",
            &text(&registered, "registration_access_token"),
        )
        .expect("a first change");
        let next = text(&changed, "registration_access_token");
        assert_eq!(
            change("198.51.100.2", &next).map(|_| ()),
            Err((
                RegistrationError::AccessDenied,
                ErrorCode::RegistrationBudgetSpent
            )),
            "a second, from another address"
        );
        assert_eq!(changes_told(), 1, "the refused change wrote nothing");
        assert!(
            is_managed_by(&scenario, &client_id, &next),
            "and spent no token"
        );
    }

    #[test]
    fn a_body_that_cannot_be_read_spends_the_changes_of_its_client_and_none_of_the_realm() {
        let scenario = Scenario::start();
        open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                max_daily_registrations: 2,
                ..RealmSettings::default()
            },
        );
        let first = register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let second =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let change = |registered: &Value, token: &str, body: &[u8]| {
            let request = RegistrationRequest {
                caller: None,
                token: Some(token),
                body,
            };
            complete(update_registered_client(
                &scenario.app,
                "acme",
                &text(registered, "client_id"),
                request,
            ))
            .map(super::RegistrationAnswer::into_document)
            .map_err(|failure| (failure.error, failure.cause.code))
        };
        let readable = |registered: &Value| {
            json!({ "client_id": registered["client_id"], "redirect_uris": [CALLBACK] }).to_string()
        };
        let first_token = text(&first, "registration_access_token");
        let unreadable = Err((
            RegistrationError::InvalidClientMetadata,
            ErrorCode::ClientMetadataInvalid,
        ));
        for _ in 0..3 {
            assert_eq!(
                change(&first, &first_token, b"{not JSON").map(|_| ()),
                unreadable
            );
        }

        let changed = change(
            &second,
            &text(&second, "registration_access_token"),
            readable(&second).as_bytes(),
        )
        .expect("the realm took none of the bodies it could not read");
        for _ in 3..20 {
            assert_eq!(
                change(&first, &first_token, b"{not JSON").map(|_| ()),
                unreadable
            );
        }
        let spent = Err((
            RegistrationError::AccessDenied,
            ErrorCode::RegistrationChangesSpent,
        ));
        assert_eq!(
            change(&first, &first_token, readable(&first).as_bytes()).map(|_| ()),
            spent,
            "its twenty-first change of the day"
        );
        assert!(
            change(
                &second,
                &text(&changed, "registration_access_token"),
                readable(&second).as_bytes(),
            )
            .is_ok(),
            "the other client counts its own"
        );
        scenario.clock.advance(std::time::Duration::from_hours(1));
        assert_eq!(
            change(&first, &first_token, readable(&first).as_bytes()).map(|_| ()),
            spent,
            "an hour later, the same day"
        );
        scenario.clock.advance(std::time::Duration::from_hours(23));
        assert!(
            change(&first, &first_token, readable(&first).as_bytes()).is_ok(),
            "a day later"
        );
    }

    #[test]
    fn a_realm_without_room_spends_no_use_of_an_initial_token() {
        let scenario = Scenario::start();
        let operator = open_with(
            &scenario,
            RealmSettings {
                registration: RegistrationPolicy::InitialToken,
                max_daily_registrations: 1,
                ..RealmSettings::default()
            },
        );
        let (_, token) = complete(create_initial_access_token(
            &scenario.app,
            &operator,
            2,
            3 * 86_400,
        ))
        .expect("a token");
        let token = String::from_utf8(token.expose().to_vec()).expect("text");
        let metadata = json!({ "redirect_uris": [CALLBACK] }).to_string();
        let with = |token: &str| {
            register_with_cause(&scenario, None, Some(token), metadata.as_bytes()).map(|_| ())
        };

        assert_eq!(with(&token), Ok(()), "one use spent");
        assert_eq!(
            with(&token),
            Err((
                RegistrationError::AccessDenied,
                ErrorCode::RegistrationBudgetSpent
            )),
            "no room today"
        );
        assert_eq!(
            with("made-up"),
            Err((
                RegistrationError::InvalidToken,
                ErrorCode::RegistrationTokenInvalid
            )),
            "a token nobody handed out is told so, room or not"
        );
        scenario
            .clock
            .advance(std::time::Duration::from_secs(86_401));
        assert_eq!(
            with(&token),
            Ok(()),
            "its second use waited for a day with room"
        );
    }

    #[test]
    fn the_end_of_a_registration_counts_its_caller_even_with_a_token_refused() {
        let scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let registered =
            register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let client_id = text(&registered, "client_id");
        let caller: IpAddr = "203.0.113.7".parse().expect("an address");
        for _ in 0..MAX_RECENT_REGISTRATIONS_PER_ADDRESS {
            assert_eq!(
                delete_as(&scenario, Some(caller), &client_id, "not its token"),
                Err(RegistrationError::InvalidToken)
            );
        }

        assert_eq!(
            delete_as(
                &scenario,
                Some(caller),
                &client_id,
                &text(&registered, "registration_access_token")
            ),
            Err(RegistrationError::TemporarilyUnavailable),
            "each refused token was counted"
        );
    }

    #[test]
    fn a_change_that_names_an_algorithm_the_realm_cannot_sign_in_costs_no_check_of_keys() {
        use std::sync::atomic::Ordering;

        let mut scenario = Scenario::start();
        open(&scenario, RegistrationPolicy::Open);
        let checks = hold_checks(&mut scenario, false);
        let keyed = |algorithm: &str| {
            json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": make_key_set(),
                "id_token_signed_response_alg": algorithm,
            })
        };
        let registered = register(&scenario, &keyed("RS256")).expect("a client of a key");
        assert_eq!(checks.checks.load(Ordering::SeqCst), 1);
        let mut changed = keyed("PS256");
        changed["client_id"] = registered["client_id"].clone();

        assert_eq!(
            update_as(
                &scenario,
                &text(&registered, "client_id"),
                &text(&registered, "registration_access_token"),
                &changed,
            )
            .map(|_| ()),
            Err(RegistrationError::InvalidClientMetadata),
            "the realm holds no active PS256 key"
        );
        assert_eq!(
            checks.checks.load(Ordering::SeqCst),
            1,
            "refused before its keys were checked"
        );
    }

    #[test]
    fn metadata_says_it_is_json_however_its_parameters_are_spaced() {
        use super::check_metadata_media_type;

        for written in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/json ; charset=utf-8",
            " application/json",
        ] {
            assert!(
                check_metadata_media_type(Some(written)).is_ok(),
                "{written:?}"
            );
        }
        for written in [
            None,
            Some("text/plain"),
            Some("application/jsonx"),
            Some("application/x-www-form-urlencoded"),
        ] {
            assert!(check_metadata_media_type(written).is_err(), "{written:?}");
        }
    }

    const LOOPBACK: &str = "http://127.0.0.1:8080/cb";
    const KEYS: &str = "https://keys.saffui.github.io/jwks";
    const REQUESTS: &str = "https://requests.saffui.github.io/r";

    /// Opens `acme` to registration with `types` and `pkce`, on a node that
    /// judges what a client that registers itself names beyond the defaults.
    fn open_parity(
        scenario: &mut Scenario,
        types: &[ResponseType],
        pkce: RegisteredClientsPkce,
    ) -> AdminCaller {
        scenario.app.settings.registration_parity = RegistrationParity::Open;
        open_with(
            scenario,
            RealmSettings {
                registration: RegistrationPolicy::Open,
                registrable_response_types: types.to_vec(),
                registered_clients_pkce: pkce,
                ..RealmSettings::default()
            },
        )
    }

    /// Registers, and tells a refusal by the member it names.
    fn register_naming(scenario: &Scenario, metadata: &Value) -> Result<Value, Option<String>> {
        let body = metadata.to_string();
        let request = RegistrationRequest {
            caller: None,
            token: None,
            body: body.as_bytes(),
        };
        complete(register_dynamic_client(&scenario.app, "acme", request))
            .map(super::RegistrationAnswer::into_document)
            .map_err(|failure| failure.cause.detail)
    }

    /// Changes `client_id` with `members` over its address, and tells a
    /// refusal by the member it names.
    fn change_naming(
        scenario: &Scenario,
        (client_id, token): (&str, &str),
        members: &Value,
    ) -> Result<Value, Option<String>> {
        let mut metadata = json!({ "client_id": client_id, "redirect_uris": [CALLBACK] });
        for (name, value) in members.as_object().expect("members") {
            metadata[name] = value.clone();
        }
        let body = metadata.to_string();
        let request = RegistrationRequest {
            caller: None,
            token: Some(token),
            body: body.as_bytes(),
        };
        complete(update_registered_client(
            &scenario.app,
            "acme",
            client_id,
            request,
        ))
        .map(super::RegistrationAnswer::into_document)
        .map_err(|failure| failure.cause.detail)
    }

    #[test]
    fn a_closed_node_judges_a_client_that_registers_itself_by_the_defaults_and_serves_one_made_open()
     {
        let mut scenario = Scenario::start();
        let types = [ResponseType::Code, ResponseType::IdToken];
        open_parity(&mut scenario, &types, RegisteredClientsPkce::PublicClients);
        scenario.app.settings.registration_parity = RegistrationParity::Closed;
        let implicit = json!({
            "redirect_uris": [CALLBACK],
            "response_types": ["id_token"],
            "grant_types": ["implicit"],
        });
        let confidential = json!({ "redirect_uris": [CALLBACK] });
        let refused = |member: &str| Err(Some(member.to_owned()));

        let closed = register_naming(&scenario, &implicit).map(|_| ());
        assert_eq!(closed, refused("response_types"));
        let bound = register(&scenario, &confidential).expect("a client");
        assert!(read_client(&scenario, &text(&bound, "client_id")).require_pkce);
        for (member, value) in [
            ("jwks_uri", json!(KEYS)),
            ("request_uris", json!([REQUESTS])),
            ("request_object_signing_alg", json!("RS256")),
        ] {
            let mut named = json!({
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "private_key_jwt",
            });
            named[member] = value;
            let named = register_naming(&scenario, &named).map(|_| ());
            assert_eq!(named, refused(member), "{member}");
        }

        scenario.app.settings.registration_parity = RegistrationParity::Open;
        let made = register(&scenario, &implicit).expect("an implicit client");
        assert_eq!(made["response_types"], json!(["id_token"]));
        assert_eq!(made["grant_types"], json!(["implicit"]));
        let let_off = register(&scenario, &confidential).expect("a confidential client");
        let client_id = text(&let_off, "client_id");
        let token = text(&let_off, "registration_access_token");
        assert!(!read_client(&scenario, &client_id).require_pkce);
        let public = json!({ "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none" });
        let public = register(&scenario, &public).expect("a public client");
        assert!(read_client(&scenario, &text(&public, "client_id")).require_pkce);
        let keyed = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": KEYS,
        });
        let keyed = register_naming(&scenario, &keyed).expect("a client of published keys");
        let keyed = (
            text(&keyed, "client_id"),
            text(&keyed, "registration_access_token"),
        );

        scenario.app.settings.registration_parity = RegistrationParity::Closed;
        let made_id = text(&made, "client_id");
        let asked = AuthorizationParameters {
            response_type: Some("id_token"),
            client_id: Some(&made_id),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            nonce: Some("a-nonce"),
            ..AuthorizationParameters::default()
        };
        let served = complete(begin_authorization(&scenario.app, "acme", asked, None));
        assert!(served.is_ok(), "made open, it is served: {served:?}");
        let keys = json!({ "token_endpoint_auth_method": "private_key_jwt", "jwks_uri": KEYS });
        let named = change_naming(&scenario, (&keyed.0, &keyed.1), &keys);
        assert_eq!(named.map(|_| ()), refused("jwks_uri"));
        let unused = json!({ "jwks_uri": KEYS });
        let passed = change_naming(&scenario, (&client_id, &token), &unused).expect("a change");
        assert!(
            passed["jwks_uri"].is_null(),
            "keys nothing reads are passed over"
        );
        assert!(
            read_client(&scenario, &client_id).require_pkce,
            "bound again"
        );
        let said = read_last_payload(&scenario, "client.registration_updated");
        assert_eq!(said["require_pkce"], json!(true));
    }

    #[test]
    fn a_client_handed_back_more_than_a_code_keeps_its_types_and_never_returns_to_this_machine() {
        let mut scenario = Scenario::start();
        let types = [ResponseType::Code, ResponseType::CodeIdToken];
        let operator = open_parity(&mut scenario, &types, RegisteredClientsPkce::Always);
        let hybrid = |redirect: &str| {
            json!({
                "redirect_uris": [redirect],
                "response_types": ["code id_token"],
                "grant_types": ["authorization_code", "implicit", "refresh_token"],
            })
        };
        let refused = |member: &str| Err(Some(member.to_owned()));

        let native = register_naming(&scenario, &hybrid(LOOPBACK)).map(|_| ());
        assert_eq!(native, refused("response_types"));
        let made = register(&scenario, &hybrid(CALLBACK)).expect("a hybrid client");
        let client_id = text(&made, "client_id");
        let mut token = text(&made, "registration_access_token");
        let change =
            |token: &str, members: Value| change_naming(&scenario, (&client_id, token), &members);
        for (members, member) in [
            (
                json!({ "redirect_uris": [CALLBACK, LOOPBACK] }),
                "response_types",
            ),
            (json!({ "response_types": ["code"] }), "response_types"),
            (
                json!({ "grant_types": ["authorization_code"] }),
                "grant_types",
            ),
        ] {
            assert_eq!(
                change(&token, members.clone()).map(|_| ()),
                refused(member),
                "{members}"
            );
        }
        assert_eq!(read_client(&scenario, &client_id).redirect_uris, [CALLBACK]);
        let said = read_as(&scenario, &client_id, &token).expect("the registration");
        token = text(&said, "registration_access_token");
        let sent_back = json!({
            "response_types": said["response_types"],
            "grant_types": said["grant_types"],
        });
        token = text(
            &change(&token, sent_back).expect("sent back as said"),
            "registration_access_token",
        );
        let left_out = change(&token, json!({})).expect("types left out");
        assert_eq!(left_out["response_types"], json!(["code id_token"]));

        let code = register(&scenario, &json!({ "redirect_uris": [CALLBACK] })).expect("a client");
        let (code_id, code_token) = (
            text(&code, "client_id"),
            text(&code, "registration_access_token"),
        );
        let granted = json!({ "grant_types": ["authorization_code"] });
        let changed = change_naming(&scenario, (&code_id, &code_token), &granted);
        assert!(
            changed.is_ok(),
            "a code alone, without its refresh: {changed:?}"
        );

        let checks = hold_checks(&mut scenario, false);
        let app = scenario.app.clone();
        checks.act_before_next_check(move || {
            let settings = RealmSettings {
                registration: RegistrationPolicy::Open,
                ..RealmSettings::default()
            };
            complete(change_realm_settings(&app, &operator, want(settings))).expect("settings");
        });
        let mut keyed = hybrid(CALLBACK);
        keyed["token_endpoint_auth_method"] = json!("private_key_jwt");
        keyed["jwks"] = make_key_set();
        let narrowed = register_naming(&scenario, &keyed).map(|_| ());
        assert_eq!(narrowed, refused("response_types"), "as held where written");
    }

    #[test]
    fn a_confidential_client_that_registers_itself_is_let_off_as_its_realm_holds_where_it_is_written()
     {
        let mut scenario = Scenario::start();
        let operator = open_parity(
            &mut scenario,
            &[ResponseType::Code],
            RegisteredClientsPkce::PublicClients,
        );
        let checks = hold_checks(&mut scenario, false);
        let switch_to = |pkce| {
            let (app, operator) = (scenario.app.clone(), operator.clone());
            move || {
                let settings = RealmSettings {
                    registration: RegistrationPolicy::Open,
                    registered_clients_pkce: pkce,
                    ..RealmSettings::default()
                };
                complete(change_realm_settings(&app, &operator, want(settings))).expect("settings");
            }
        };
        let keyed = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": make_key_set(),
        });

        checks.act_before_next_check(switch_to(RegisteredClientsPkce::Always));
        let made = register(&scenario, &keyed).expect("a client of a key");
        let client_id = text(&made, "client_id");
        assert!(
            read_client(&scenario, &client_id).require_pkce,
            "as held where written"
        );
        checks.act_before_next_check(switch_to(RegisteredClientsPkce::PublicClients));
        let mut change = keyed.clone();
        change["client_id"] = json!(client_id);
        let token = text(&made, "registration_access_token");
        let changed = update_as(&scenario, &client_id, &token, &change).expect("a change");
        assert!(
            !read_client(&scenario, &client_id).require_pkce,
            "as held where written"
        );
        let said = read_last_payload(&scenario, "client.registration_updated");
        assert_eq!(said["require_pkce"], json!(false));

        let unbound = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some(&client_id),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            ..AuthorizationParameters::default()
        };
        let asked = complete(begin_authorization(&scenario.app, "acme", unbound, None));
        assert!(asked.is_ok(), "let off, it sends no challenge: {asked:?}");
        change["redirect_uris"] = json!([CALLBACK, LOOPBACK]);
        let token = text(&changed, "registration_access_token");
        update_as(&scenario, &client_id, &token, &change).expect("sent back to this machine");
        assert!(
            read_client(&scenario, &client_id).require_pkce,
            "whatever listens there"
        );
        let said = read_last_payload(&scenario, "client.registration_updated");
        assert_eq!(said["require_pkce"], json!(true));
    }

    #[test]
    fn what_a_client_publishes_is_said_back_as_kept_read_by_nobody_at_registration_and_dropped_when_left_out()
     {
        use std::sync::atomic::Ordering;

        use crate::ports::documents::SelfRegisteredDocuments;
        use crate::testkit::documents::PublishingClients;

        let mut scenario = Scenario::start();
        open_parity(
            &mut scenario,
            &[ResponseType::Code],
            RegisteredClientsPkce::Always,
        );
        let checks = hold_checks(&mut scenario, false);
        let administered = Arc::new(PublishingClients::default());
        let registered = Arc::new(PublishingClients::default());
        scenario.app.documents = administered.clone();
        let reader = SelfRegisteredDocuments::new(Arc::clone(&registered));
        scenario.app.self_registered_documents = Arc::new(reader);
        let start = "https://rp.saffui.github.io/start?from=idp";
        let digest = "a".repeat(44);
        let publishing = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": KEYS,
            "request_object_signing_alg": "RS256",
            "request_uris": [format!("{REQUESTS}#{digest}")],
            "initiate_login_uri": start,
        });

        let made = register(&scenario, &publishing).expect("a client that publishes");
        let client_id = text(&made, "client_id");
        let token = text(&made, "registration_access_token");
        let read = read_as(&scenario, &client_id, &token).expect("the registration");
        let token = text(&read, "registration_access_token");
        for said in [&made, &read] {
            assert_eq!(said["jwks_uri"], KEYS);
            assert_eq!(said["token_endpoint_auth_signing_alg"], "RS256");
            assert_eq!(said["request_uris"], json!([REQUESTS]));
            assert_eq!(said["request_object_signing_alg"], "RS256");
            assert_eq!(said["initiate_login_uri"], start);
            assert_eq!(
                said["grant_types"],
                json!(["authorization_code", "refresh_token"])
            );
        }
        let created = read_last_payload(&scenario, "client.registered");
        assert_eq!(created["jwks_uri_host"], "keys.saffui.github.io");
        assert!(created.get("initiate_login_uri").is_none(), "never told on");
        let basic = json!({ "redirect_uris": [CALLBACK], "jwks": make_key_set() });
        let basic = register(&scenario, &basic).expect("keys passed over");
        assert!(basic.get("jwks").is_none());
        let longest = format!("{REQUESTS}/{}", "a".repeat(476));
        assert_eq!(longest.len(), 512);
        let mut bounded = publishing.clone();
        bounded["request_uris"] = json!([format!("{longest}a#{digest}")]);
        let refused = register_naming(&scenario, &bounded).map(|_| ());
        assert_eq!(refused, Err(Some("request_uris".to_owned())), "513 bytes");
        bounded["request_uris"] = json!([format!("{longest}#{digest}")]);
        let at_bound = register(&scenario, &bounded).expect("its fragment counted for nothing");
        assert_eq!(at_bound["request_uris"], json!([longest]));
        assert_eq!(checks.checks.load(Ordering::SeqCst), 0, "nothing checked");
        let nothing_read = administered.list_read().is_empty() && registered.list_read().is_empty();
        assert!(nothing_read, "nothing read where a client registers");
        for uri in [
            "https://user:pass@rp.saffui.github.io/start".to_owned(),
            "http://rp.saffui.github.io/start".to_owned(),
            "https://rp.saffui.github.io/a/../start".to_owned(),
            format!("https://rp.saffui.github.io/{}", "a".repeat(1_977)),
        ] {
            let asked = json!({ "redirect_uris": [CALLBACK], "initiate_login_uri": uri });
            let refused = register_naming(&scenario, &asked).map(|_| ());
            assert_eq!(refused, Err(Some("initiate_login_uri".to_owned())), "{uri}");
        }

        let moved = json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": "https://keys.saffui.github.io/JWKS",
        });
        let changed = change_naming(&scenario, (&client_id, &token), &moved).expect("a change");
        for left_out in [
            "request_uris",
            "request_object_signing_alg",
            "initiate_login_uri",
        ] {
            assert!(changed.get(left_out).is_none(), "{left_out}");
        }
        let kept = read_client(&scenario, &client_id);
        assert!(kept.request_uris.is_empty() && kept.initiate_login_uri.is_none());
        let said = read_last_payload(&scenario, "client.registration_updated");
        assert!(
            said["consents_renewed"].is_object(),
            "another address, by its case"
        );
        assert_eq!(said["request_object_signing_alg"], Value::Null);
        let token = text(&changed, "registration_access_token");
        let mut again = moved.clone();
        again["initiate_login_uri"] = json!(start);
        change_naming(&scenario, (&client_id, &token), &again).expect("a change");
        let said = read_last_payload(&scenario, "client.registration_updated");
        assert!(said.get("consents_renewed").is_none(), "the same address");
    }

    #[test]
    fn an_object_a_client_that_registered_itself_publishes_is_read_by_its_own_reader_alone() {
        use crate::oidc::scenario::ISSUER;
        use crate::ports::documents::SelfRegisteredDocuments;
        use crate::testkit::documents::PublishingClients;

        let mut scenario = Scenario::start();
        open_parity(
            &mut scenario,
            &[ResponseType::Code],
            RegisteredClientsPkce::Always,
        );
        let administered = Arc::new(PublishingClients::default());
        let registered = Arc::new(PublishingClients::default());
        scenario.app.documents = administered.clone();
        let reader = SelfRegisteredDocuments::new(Arc::clone(&registered));
        scenario.app.self_registered_documents = Arc::new(reader);
        let publishing = json!({
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": KEYS,
            "request_object_signing_alg": "RS256",
            "request_uris": [format!("{REQUESTS}#{}", "a".repeat(44))],
        });
        let made = register(&scenario, &publishing).expect("a client that publishes");
        let client_id = text(&made, "client_id");
        let rs256 = SignatureAlgorithm::Rs256;
        let key = complete(scenario.app.signer.generate_key(rs256, Box::new(()))).expect("a key");
        let challenge = URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));
        let sign = |changes: Value| {
            let mut claims = json!({
                "iss": client_id, "aud": ISSUER, "exp": scenario.app.now().unix_timestamp() + 60,
                "response_type": "code", "redirect_uri": CALLBACK, "scope": "openid",
                "code_challenge": challenge, "code_challenge_method": "S256",
            });
            for (name, value) in changes.as_object().expect("changes") {
                claims[name] = value.clone();
            }
            let header = json!({ "alg": "RS256", "kid": key.key_id });
            let input = [header, claims].map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
            let input = input.join(".");
            let signature = scenario
                .app
                .signer
                .sign(rs256, &key.private_key, input.as_bytes());
            format!(
                "{input}.{}",
                URL_SAFE_NO_PAD.encode(signature.expect("a signature"))
            )
        };
        let asked = format!("{REQUESTS}#{}", "b".repeat(44));
        let send = || {
            let parameters = AuthorizationParameters {
                client_id: Some(&client_id),
                request_uri: Some(&asked),
                redirect_uri: Some(CALLBACK),
                ..AuthorizationParameters::default()
            };
            complete(begin_authorization(&scenario.app, "acme", parameters, None))
        };
        let keys = json!({ "keys": [key.public_jwk] });
        registered.publish(KEYS, Ok(keys.to_string().into_bytes()));

        for (changes, why) in [
            (
                json!({ "aud": "https://id.example.test/realms/other" }),
                "another issuer",
            ),
            (json!({ "iss": "webapp" }), "another client"),
        ] {
            registered.publish(REQUESTS, Ok(sign(changes).into_bytes()));
            let refused = send();
            let Err(AuthorizationRefusal::Returned { response }) = refused else {
                panic!("returned to the client: {refused:?}");
            };
            let error = response.read_parameter("error");
            assert_eq!(error, Some("invalid_request_object"), "{why}");
        }
        registered.publish(REQUESTS, Ok(sign(json!({})).into_bytes()));
        let answer = send();
        assert!(
            matches!(answer, Ok(Authorization::SignInRequired { .. })),
            "{answer:?}"
        );
        assert!(
            administered.list_read().is_empty(),
            "read by no other reader"
        );
        let read: Vec<String> = registered
            .list_read()
            .into_iter()
            .map(|(url, _)| url)
            .collect();
        assert_eq!(read, [REQUESTS, REQUESTS, REQUESTS, KEYS]);
        assert_eq!(
            registered.list_public_only(),
            [true; 4],
            "the public network alone"
        );
    }

    #[test]
    fn a_client_let_off_by_its_realm_exchanges_its_code_without_a_verifier_and_a_bound_one_does_not()
     {
        use crate::consent::answer::{ConsentDecision, answer_consent, describe_consent};

        let mut scenario = Scenario::start();
        let operator = open_parity(
            &mut scenario,
            &[ResponseType::Code],
            RegisteredClientsPkce::PublicClients,
        );
        let ticket = scenario.sign_in("openid").ticket;
        let ask_code = |client_id: &str, challenge: Option<&str>| {
            let parameters = AuthorizationParameters {
                response_type: Some("code"),
                client_id: Some(client_id),
                redirect_uri: Some(CALLBACK),
                scope: Some("openid"),
                code_challenge: challenge,
                code_challenge_method: challenge.map(|_| "S256"),
                ..AuthorizationParameters::default()
            };
            let asked = complete(begin_authorization(
                &scenario.app,
                "acme",
                parameters,
                Some(&ticket),
            ));
            let Ok(Authorization::ConsentRequired {
                request,
                browser_secret,
            }) = asked
            else {
                panic!("the person answers on the page: {asked:?}");
            };
            let page = describe_consent(
                &scenario.app,
                "acme",
                request,
                &browser_secret,
                Some(&ticket),
            );
            let shown = complete(page).expect("a page").shown;
            let allowed = ConsentDecision::Allow { shown };
            let location = complete(answer_consent(
                &scenario.app,
                "acme",
                request,
                &browser_secret,
                Some(&ticket),
                allowed,
            ));
            let location = location.expect("an allowed client");
            location.read_parameter("code").expect("a code").to_owned()
        };
        let exchange = |made: &Value, code: &str, verifier| {
            let (client_id, secret) = (text(made, "client_id"), text(made, "client_secret"));
            let exchange = TokenRequest {
                grant_type: Some("authorization_code"),
                client_id: Some(&client_id),
                client_secret: Some(PresentedSecret::Basic(Secret::new(secret.into_bytes()))),
                code: Some(code),
                redirect_uri: Some(CALLBACK),
                code_verifier: verifier,
                ..TokenRequest::default()
            };
            complete(grant_token(&scenario.app, "acme", exchange))
                .map(|_| ())
                .map_err(|failure| failure.error)
        };
        let confidential = json!({ "redirect_uris": [CALLBACK] });

        let let_off = register(&scenario, &confidential).expect("a confidential client");
        let code = ask_code(&text(&let_off, "client_id"), None);
        assert_eq!(exchange(&let_off, &code, None), Ok(()), "let off");

        let always = RealmSettings {
            registration: RegistrationPolicy::Open,
            registrable_response_types: vec![ResponseType::Code],
            registered_clients_pkce: RegisteredClientsPkce::Always,
            ..RealmSettings::default()
        };
        complete(change_realm_settings(
            &scenario.app,
            &operator,
            want(always),
        ))
        .expect("settings");
        let bound = register(&scenario, &confidential).expect("a confidential client");
        let challenge = URL_SAFE_NO_PAD.encode(scenario.app.digester.sha256(VERIFIER.as_bytes()));
        let code = ask_code(&text(&bound, "client_id"), Some(&challenge));
        let unverified = exchange(&bound, &code, None);
        assert_eq!(unverified, Err(OAuthError::InvalidRequest), "bound");
        let verified = exchange(&bound, &code, Some(VERIFIER));
        assert_eq!(verified, Ok(()), "the code left to the request that has it");
    }
}

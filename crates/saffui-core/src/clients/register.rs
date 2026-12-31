use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::assertion::{holds_key_in, read_key_set};
use super::authenticate::CLIENT_SECRET_PURPOSE;
use super::metadata::{WantedMetadata, check_grant_types, check_native_types};
use super::subject::{
    Sector, SubjectType, WantedSubject, check_sector_redirects, choose_subject_type,
};
use super::{
    AssertionAlgorithm, Client, ClientAuthMethod, KeptProof, check_backchannel_logout_uri,
    check_called_address, check_client_identifier, check_frontchannel_logout_uri,
    check_redirect_uri, check_scope_token, is_deployment_page, is_loopback_host, is_unshowable,
    read_redirect_host,
};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::capability::Capability;
use crate::error::{ErrorCode, Failure};
use crate::events::webhooks::target::Destination;
use crate::features::Feature;
use crate::ids::mint_id;
use crate::keys::rotate::list_active_algorithms;
use crate::keys::subjects::keep_subject_secret;
use crate::login::throttle::admit_sector_read;
use crate::oidc::response::ResponseType;
use crate::oidc::session_management::{admit_session_client, list_session_origins};
use crate::ports::crypto::{
    KeyCheckLane, KeyMakingFailure, KeyMakingGuard, SealPlace, SignatureAlgorithm,
};
use crate::ports::documents::{DocumentKind, DocumentRequest};
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::ports::transport::ServerName;
use crate::secret::Secret;
use crate::settings::{PairwiseSubjects, RegistrationParity};
use crate::tenancy::settings::RegisteredClientsPkce;
use crate::tenancy::settings::{admit_client, read_stored_settings};
use crate::tenancy::{RealmId, RealmScope, TenantId};

/// Who asks for a client to be checked, and so on whose share its keys are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientChecker {
    /// An administrator of a realm of this tenant, who proved who they are:
    /// the share of the tenant, on the key makers of the node.
    Administrator(TenantId),
    /// The client itself, registering in this realm through the protocol:
    /// the share of the realm, on a lane that takes no key maker.
    Registration(RealmId),
}

/// A client to register. With redirect URIs it sends people through the
/// authorization endpoint; without, it asks for tokens as itself.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a member of the client its administrator names"
)]
pub struct NewClient<'a> {
    pub client_id: &'a str,
    pub name: &'a str,
    pub scopes: &'a [String],
    pub capabilities: &'a [Capability],
    pub redirect_uris: &'a [String],
    pub post_logout_redirect_uris: &'a [String],
    /// Where a browser loads it in a frame when a session it served ends.
    pub frontchannel_logout_uri: Option<&'a str>,
    /// Where this server posts it a logout token when a session it served
    /// ends: an `https` URL without a fragment nor credentials. Named by an
    /// administrator who may send to the outside, or by the client itself.
    pub backchannel_logout_uri: Option<&'a str>,
    /// What it may ask the authorization endpoint to hand back. Empty: a
    /// code alone, the one way a client that names none is answered.
    pub response_types: &'a [ResponseType],
    /// A public application runs where no secret can be kept: it gets none.
    pub public: bool,
    /// Each person is asked before the client gets a code in their name.
    pub requires_consent: bool,
    /// The algorithm of its identity tokens. The realm must have a key of it.
    pub id_token_signed_response_alg: Option<SignatureAlgorithm>,
    /// How it proves itself. None: by a secret in the Basic scheme, unless
    /// it is public.
    pub auth_method: Option<ClientAuthMethod>,
    /// The public keys of a client that proves itself with a key.
    pub jwks: Option<&'a Value>,
    /// Where it publishes the keys it signs with, in place of `jwks`: an
    /// address this server reads.
    pub jwks_uri: Option<&'a str>,
    /// Where it publishes request objects: addresses this server reads,
    /// each only when a request names it exactly.
    pub request_uris: &'a [String],
    /// Where another party starts a sign-in at it, for a client that signs
    /// people in: kept and said back, never called.
    pub initiate_login_uri: Option<&'a str>,
    /// The one algorithm its assertions may be signed in.
    pub auth_signing_alg: Option<AssertionAlgorithm>,
    /// The one algorithm its request objects are read in.
    pub request_object_signing_alg: Option<AssertionAlgorithm>,
    /// Each of its requests is to be a request object.
    pub require_signed_request_object: bool,
    /// Each of its codes is to be bound to a verifier. Off, the client keeps
    /// a secret and sends people back elsewhere than this machine.
    pub require_pkce: bool,
    /// Each of its requests is to be one it pushed first.
    pub require_pushed_authorization_requests: bool,
    /// How it is to be told who a person is.
    pub subject: WantedSubject<'a>,
    /// The client of the administration plane that asks, when one does.
    pub created_by: Option<&'a str>,
}

pub struct NewServiceClient<'a> {
    pub client_id: &'a str,
    pub name: &'a str,
    pub scopes: &'a [String],
    pub capabilities: &'a [Capability],
}

/// The most addresses of request objects a client registers, and the
/// longest: a request names one as it is written (RFC 9101, section 10.4.2).
const MOST_REQUEST_URIS: usize = 10;
const LONGEST_REQUEST_URI: usize = 512;

/// Chooses how a client proves itself, from what it asked: a public client
/// proves nothing, and a confidential one presents a secret in the Basic
/// scheme unless it named another way.
fn choose_auth_method(wanted: &NewClient<'_>) -> Result<ClientAuthMethod, Failure> {
    match (wanted.public, wanted.auth_method) {
        (true, None | Some(ClientAuthMethod::None)) => Ok(ClientAuthMethod::None),
        (false, None) => Ok(ClientAuthMethod::ClientSecretBasic),
        (false, Some(method)) if method != ClientAuthMethod::None => Ok(method),
        _ => Err(Failure::new(ErrorCode::AuthMethodInvalid)),
    }
}

/// Checks the one algorithm a client signs its assertions in: the secret
/// signs in HS256, a key in a signature this build serves, and a client that
/// signs nothing names none.
fn check_assertion_algorithm(
    app: &App,
    method: ClientAuthMethod,
    algorithm: Option<AssertionAlgorithm>,
) -> Result<(), Failure> {
    match (method, algorithm) {
        (_, None) | (ClientAuthMethod::ClientSecretJwt, Some(AssertionAlgorithm::Hs256)) => Ok(()),
        (ClientAuthMethod::PrivateKeyJwt, Some(AssertionAlgorithm::Signed(signed))) => {
            if app.signer.signs_in(signed) {
                Ok(())
            } else {
                Err(Failure::new(ErrorCode::AlgorithmUnknown))
            }
        }
        _ => Err(Failure::new(ErrorCode::AuthMethodInvalid)),
    }
}

/// Checks how a client signs its request objects (RFC 9101), for a client
/// that sends people through the authorization endpoint: with its secret in
/// HS256, or in a signature this build serves that one of its keys verifies
/// in. A client that registers itself signs them only where the node judges
/// what it names, and requires none; one that requires them names the
/// algorithm.
fn check_request_object_signing(
    app: &App,
    wanted: &NewClient<'_>,
    method: ClientAuthMethod,
    jwks: Option<&Value>,
    checker: ClientChecker,
) -> Result<(), Failure> {
    let algorithm = wanted.request_object_signing_alg;
    if matches!(checker, ClientChecker::Registration(_))
        && ((algorithm.is_some() && app.settings.registration_parity == RegistrationParity::Closed)
            || wanted.require_signed_request_object)
    {
        return Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "request_object_signing_alg",
        ));
    }
    let Some(algorithm) = algorithm else {
        return if wanted.require_signed_request_object {
            Err(Failure::new(ErrorCode::RequestInvalid))
        } else {
            Ok(())
        };
    };
    if wanted.redirect_uris.is_empty() {
        return Err(Failure::new(ErrorCode::RequestInvalid));
    }
    match (method, algorithm) {
        (ClientAuthMethod::ClientSecretJwt, AssertionAlgorithm::Hs256) => Ok(()),
        (ClientAuthMethod::PrivateKeyJwt, AssertionAlgorithm::Signed(signed)) => {
            if !app.signer.signs_in(signed) {
                return Err(Failure::new(ErrorCode::AlgorithmUnknown));
            }
            // Keys it publishes are judged for the algorithm as they are read.
            let kept =
                wanted.jwks_uri.is_some() || jwks.is_some_and(|jwks| holds_key_in(jwks, algorithm));
            if kept {
                Ok(())
            } else {
                Err(Failure::new(ErrorCode::ClientJwksInvalid))
            }
        }
        _ => Err(Failure::new(ErrorCode::AuthMethodInvalid)),
    }
}

/// Checks where a client publishes what this server reads: keys in place of
/// `jwks`, for a client of a key that names the algorithm of its assertions
/// and holds no capability, which whoever serves at the address would hold;
/// request objects for a client that sends people through the authorization
/// endpoint and names how it signs them. Each address leads where this
/// deployment calls, as a back-channel address does, on the public network
/// alone for a client that registers itself, which names them only where
/// the node judges it; and nothing is read here.
fn check_published_documents(
    app: &App,
    wanted: &NewClient<'_>,
    method: ClientAuthMethod,
    checker: ClientChecker,
) -> Result<(), Failure> {
    let (named, public_only) = match checker {
        ClientChecker::Administrator(_) => (true, false),
        ClientChecker::Registration(_) => (
            app.settings.registration_parity == RegistrationParity::Open,
            true,
        ),
    };
    if let Some(uri) = wanted.jwks_uri {
        let fits = named
            && method == ClientAuthMethod::PrivateKeyJwt
            && wanted.jwks.is_none()
            && wanted.capabilities.is_empty()
            && matches!(wanted.auth_signing_alg, Some(AssertionAlgorithm::Signed(_)));
        if !fits {
            return Err(Failure::with_detail(
                ErrorCode::ClientJwksInvalid,
                "jwks_uri",
            ));
        }
        check_called_address(uri, &app.settings, public_only, "jwks_uri")?;
    }
    if wanted.request_uris.is_empty() {
        return Ok(());
    }
    let refused = || Failure::with_detail(ErrorCode::ClientMetadataInvalid, "request_uris");
    let fits = named
        && !wanted.redirect_uris.is_empty()
        && wanted.request_object_signing_alg.is_some()
        && wanted.request_uris.len() <= MOST_REQUEST_URIS;
    if !fits {
        return Err(refused());
    }
    for uri in wanted.request_uris {
        if uri.len() > LONGEST_REQUEST_URI {
            return Err(refused());
        }
        check_called_address(uri, &app.settings, public_only, "request_uris")?;
    }
    Ok(())
}

/// Checks where another party starts a sign-in at a client (OpenID Connect
/// Core 1.0, section 4): an `https` URL read as a destination is, for a
/// client that signs people in. Nothing calls it.
fn check_initiate_login_uri(wanted: &NewClient<'_>) -> Result<(), Failure> {
    let Some(uri) = wanted.initiate_login_uri else {
        return Ok(());
    };
    if wanted.redirect_uris.is_empty() || Destination::parse(uri).is_none() {
        return Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "initiate_login_uri",
        ));
    }
    Ok(())
}

/// Whether each code of a client that registers itself is bound to a
/// verifier, on the row that is written: under `pkce` of its realm, always
/// for one that proves nothing or that is sent back to this machine.
#[must_use]
pub fn choose_pkce_requirement(
    method: ClientAuthMethod,
    redirect_uris: &[String],
    pkce: RegisteredClientsPkce,
) -> bool {
    let native = redirect_uris
        .iter()
        .any(|uri| is_loopback_host(read_redirect_host(uri)));
    match pkce {
        RegisteredClientsPkce::Always => true,
        RegisteredClientsPkce::PublicClients => method == ClientAuthMethod::None || native,
    }
}

/// The algorithm a client that publishes its keys and names none signs its
/// assertions in: RS256 (OpenID Connect Dynamic Client Registration, section
/// 2), when this node verifies it. Otherwise the one it names.
#[must_use]
pub fn provision_assertion_algorithm(
    app: &App,
    named: Option<AssertionAlgorithm>,
    jwks_uri: Option<&str>,
) -> Option<AssertionAlgorithm> {
    let rs256 = SignatureAlgorithm::Rs256;
    match named {
        None if jwks_uri.is_some() && app.signer.signs_in(rs256) => {
            Some(AssertionAlgorithm::Signed(rs256))
        }
        named => named,
    }
}

/// Judges the row a change of a registration writes, where it is taken: the
/// method and the types kept, the addresses and the rest wanted. Types named
/// are the same set as kept; grants named are those the kept types use;
/// nothing beyond a code is sent back to this machine.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`] naming the member.
pub fn judge_merged_client(kept: &Client, wanted: &WantedMetadata) -> Result<(), Failure> {
    let refused = |member| Failure::with_detail(ErrorCode::ClientMetadataInvalid, member);
    if let Some(named) = &wanted.response_types {
        let within = |one: &[ResponseType], other: &[ResponseType]| {
            one.iter().all(|kind| other.contains(kind))
        };
        if !(within(named, &kept.response_types) && within(&kept.response_types, named)) {
            return Err(refused("response_types"));
        }
    }
    if let Some(grants) = &wanted.grant_types {
        check_grant_types(&kept.response_types, grants)?;
    }
    check_native_types(&kept.response_types, &wanted.redirect_uris)
}

/// The key set a client is kept with: given inline, by a client that proves
/// itself with a key and by no other. Each key is read by the rules, then
/// checked by the signer for its algorithm, on the share and the lane of
/// whoever asks. Nothing is read from storage.
pub(super) async fn keep_client_keys(
    app: &App,
    checker: ClientChecker,
    method: ClientAuthMethod,
    jwks: Option<&Value>,
    registered: Option<AssertionAlgorithm>,
) -> Result<Option<Value>, Failure> {
    let invalid = || Failure::new(ErrorCode::ClientJwksInvalid);
    match (method, jwks) {
        (ClientAuthMethod::PrivateKeyJwt, Some(jwks)) => {
            let keys = read_key_set(jwks, registered).ok_or_else(invalid)?;
            // A set an assertion could not choose in is of no use: of the one
            // algorithm registered, and each key named once when there are several.
            let mut named: Vec<&str> = keys
                .iter()
                .filter_map(|(_, key)| key.get("kid").and_then(Value::as_str))
                .collect();
            named.sort_unstable();
            named.dedup();
            let usable = keys.iter().all(|(algorithm, _)| {
                registered.is_none_or(|wanted| wanted == AssertionAlgorithm::Signed(*algorithm))
            }) && (keys.len() == 1 || named.len() == keys.len());
            if !usable {
                return Err(invalid());
            }
            let busy = || Failure::new(ErrorCode::KeyMakingBusy);
            let (lane, share): (KeyCheckLane, KeyMakingGuard) = match checker {
                ClientChecker::Administrator(tenant) => (
                    KeyCheckLane::KeyMakers,
                    Box::new(app.key_shares.take(tenant).ok_or_else(busy)?),
                ),
                ClientChecker::Registration(realm) => (
                    KeyCheckLane::Registration,
                    Box::new(app.registration_key_shares.take(realm).ok_or_else(busy)?),
                ),
            };
            match app
                .signer
                .check_client_keys(keys.clone(), lane, share)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(invalid()),
                Err(KeyMakingFailure::Busy | KeyMakingFailure::TenantBusy) => {
                    return Err(Failure::new(ErrorCode::KeyMakingBusy));
                }
                Err(KeyMakingFailure::Failed) => {
                    return Err(Failure::with_detail(
                        ErrorCode::CryptoUnavailable,
                        "the keys of a client cannot be checked",
                    ));
                }
            }
            let keys: Vec<Value> = keys.into_iter().map(|(_, key)| key).collect();
            Ok(Some(json!({ "keys": keys })))
        }
        (ClientAuthMethod::PrivateKeyJwt, None) | (_, Some(_)) => Err(invalid()),
        (_, None) => Ok(None),
    }
}

/// 256 bits from the generator: nothing a client chose.
pub(crate) fn make_client_secret(app: &App) -> Result<Secret, Failure> {
    let mut random = [0_u8; 32];
    app.random
        .fill(&mut random)
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    Ok(Secret::new(URL_SAFE_NO_PAD.encode(random).into_bytes()))
}

/// Keeps a secret as its method needs it: its digest when the client
/// presents it, sealed for the row of the client when the realm checks a
/// signature with it.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientHasNoSecret`] for a method that keeps none,
/// [`ErrorCode::CryptoUnavailable`] when the secret cannot be sealed, or the
/// storage failure.
pub(crate) async fn keep_client_secret(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_row: Uuid,
    method: ClientAuthMethod,
    secret: &Secret,
) -> Result<KeptProof, Failure> {
    match method {
        // Drawn by the realm, never chosen: a plain digest is enough to keep
        // it, and checking it costs one hash.
        ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => Ok(KeptProof {
            secret_digest: Some(app.digester.sha256(secret.expose()).to_vec()),
            sealed_secret: None,
            jwks: None,
        }),
        ClientAuthMethod::ClientSecretJwt => {
            let unavailable = |detail| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
            let scope = work.scope();
            let data_key = work
                .read_data_key()
                .await?
                .ok_or_else(|| unavailable("the realm has no data key"))?;
            let place = SealPlace {
                tenant: scope.tenant().as_uuid(),
                realm: scope.realm().as_uuid(),
                purpose: CLIENT_SECRET_PURPOSE,
                row: client_row,
            };
            let sealed = app
                .sealer
                .seal(&data_key, &place, secret)
                .map_err(|_| unavailable("a client secret cannot be sealed"))?;
            Ok(KeptProof {
                secret_digest: None,
                sealed_secret: Some(sealed),
                jwks: None,
            })
        }
        ClientAuthMethod::PrivateKeyJwt | ClientAuthMethod::None => {
            Err(Failure::new(ErrorCode::ClientHasNoSecret))
        }
    }
}

/// A client to register that passed every check needing no unit of work,
/// its keys among them. Only [`check_new_client`] makes one, and a pairwise
/// one that names the document of its sector is written only once
/// [`read_sector_document`] read it.
pub struct CheckedClient<'a> {
    wanted: NewClient<'a>,
    name: &'a str,
    method: ClientAuthMethod,
    jwks: Option<Value>,
    checker: ClientChecker,
    subject_type: SubjectType,
    /// The document of its sector, while it is still to be read.
    unread_sector: Option<&'a str>,
    /// The origins the session frame of its realm answers it at, when an
    /// administrator opted it in.
    session_origins: Option<Vec<String>>,
}

impl<'a> CheckedClient<'a> {
    /// The keys the client will be kept with, as the rules wrote them.
    #[must_use]
    pub fn kept_keys(&self) -> Option<&Value> {
        self.jwks.as_ref()
    }

    /// The client as checked, its codes bound to a verifier as `pkce` of its
    /// realm says on the row that is written.
    #[must_use]
    pub fn with_pkce(self, pkce: RegisteredClientsPkce) -> Self {
        let require_pkce = choose_pkce_requirement(self.method, self.wanted.redirect_uris, pkce);
        Self {
            wanted: NewClient {
                require_pkce,
                ..self.wanted
            },
            ..self
        }
    }

    /// The client as checked, with the scopes its realm lets it have when it
    /// is written, each checked as a scope.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ScopeInvalid`].
    pub fn with_scopes<'b>(self, scopes: &'b [String]) -> Result<CheckedClient<'b>, Failure>
    where
        'a: 'b,
    {
        for scope in scopes {
            check_scope_token(scope)?;
        }
        Ok(CheckedClient {
            wanted: NewClient {
                scopes,
                ..self.wanted
            },
            name: self.name,
            method: self.method,
            jwks: self.jwks,
            checker: self.checker,
            subject_type: self.subject_type,
            unread_sector: self.unread_sector,
            session_origins: self.session_origins,
        })
    }

    /// The client as checked, watched by the session frame of its realm at
    /// the origins of its redirect URIs.
    ///
    /// # Errors
    ///
    /// As [`list_session_origins`].
    pub(crate) fn with_session_origins(self, app: &App) -> Result<Self, Failure> {
        let origins = list_session_origins(app, self.wanted.redirect_uris)?;
        Ok(Self {
            session_origins: Some(origins),
            ..self
        })
    }
}

/// Checks a client to register as far as it can be checked without a unit
/// of work. It runs before one opens: an RSA key costs a core for a while
/// to check, and no connection waits in a transaction meanwhile.
///
/// # Errors
///
/// Returns the code of what is refused, [`ErrorCode::FeatureOff`] for a
/// client bound to push on a node that takes no push,
/// [`ErrorCode::KeyMakingBusy`] while the share of `checker` makes or
/// checks other keys or every place of its lane is at work, or
/// [`ErrorCode::CryptoUnavailable`].
pub async fn check_new_client<'a>(
    app: &App,
    checker: ClientChecker,
    wanted: NewClient<'a>,
) -> Result<CheckedClient<'a>, Failure> {
    check_client_identifier(wanted.client_id)?;
    for scope in wanted.scopes {
        check_scope_token(scope)?;
    }
    for uri in wanted
        .redirect_uris
        .iter()
        .chain(wanted.post_logout_redirect_uris)
    {
        check_redirect_uri(uri)?;
        // A browser sent there carries the cookies of the person to a page of
        // their realm, or of another, as if it came from that page itself.
        if is_deployment_page(uri, &app.settings.public_origin) {
            return Err(Failure::new(ErrorCode::RedirectUriInvalid));
        }
    }
    // Only a client that signs people in has anyone to send back after they
    // sign out, anyone to ask, a code to bind, or a session to be told of.
    if wanted.redirect_uris.is_empty()
        && (!wanted.post_logout_redirect_uris.is_empty()
            || wanted.requires_consent
            || !wanted.require_pkce
            || wanted.backchannel_logout_uri.is_some())
    {
        return Err(Failure::new(ErrorCode::RequestInvalid));
    }
    let name = wanted.name.trim();
    if !(1..=120).contains(&name.chars().count()) || name.chars().any(is_unshowable) {
        return Err(Failure::new(ErrorCode::ClientNameInvalid));
    }
    // A client without a secret proves nothing about itself: it only takes
    // part in a flow that returns to an address it registered.
    if wanted.public && wanted.redirect_uris.is_empty() {
        return Err(Failure::new(ErrorCode::RequestInvalid));
    }
    check_response_types(&wanted)?;
    check_initiate_login_uri(&wanted)?;
    // A capability is held by a client that acts as itself. An application
    // gets tokens in the name of people: granted one, it would lend it to
    // every person of the realm.
    if !wanted.redirect_uris.is_empty() && !wanted.capabilities.is_empty() {
        return Err(Failure::new(ErrorCode::RequestInvalid));
    }
    let method = choose_auth_method(&wanted)?;
    check_published_documents(app, &wanted, method, checker)?;
    // A client that proves nothing, or whatever listens on this machine,
    // holds a code that only its verifier binds to the request (RFC 9700,
    // section 2.1.1; RFC 8252, section 8.1).
    let native = wanted
        .redirect_uris
        .iter()
        .any(|uri| is_loopback_host(read_redirect_host(uri)));
    if !wanted.require_pkce && (method == ClientAuthMethod::None || native) {
        return Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "require_pkce",
        ));
    }
    // No client is bound to push where no push is taken: the refusal says
    // what this node does not serve, since no route lifts the requirement
    // from a client once it is made.
    if wanted.require_pushed_authorization_requests {
        app.features.require(Feature::Par)?;
    }
    // Only a client that authenticates pushes (RFC 9126, section 2).
    if wanted.require_pushed_authorization_requests && method == ClientAuthMethod::None {
        return Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "require_pushed_authorization_requests",
        ));
    }
    if let Some(uri) = wanted.frontchannel_logout_uri {
        let public = method == ClientAuthMethod::None;
        let origin = &app.settings.public_origin;
        check_frontchannel_logout_uri(uri, wanted.redirect_uris, public, origin)?;
    }
    if let Some(uri) = wanted.backchannel_logout_uri {
        let public_only = matches!(checker, ClientChecker::Registration(_));
        check_backchannel_logout_uri(uri, &app.settings, public_only)?;
    }
    let (subject_type, unread_sector) = check_wanted_subject(app, &wanted, checker)?;
    check_assertion_algorithm(app, method, wanted.auth_signing_alg)?;
    // Keys published are read, and checked, as they serve.
    let jwks = match wanted.jwks_uri {
        Some(_) => None,
        None => {
            keep_client_keys(app, checker, method, wanted.jwks, wanted.auth_signing_alg).await?
        }
    };
    check_request_object_signing(app, &wanted, method, jwks.as_ref(), checker)?;
    Ok(CheckedClient {
        wanted,
        name,
        method,
        jwks,
        checker,
        subject_type,
        unread_sector,
        session_origins: None,
    })
}

/// Checks how a client is to be told who a person is, and returns the
/// document of its sector still to read. A pairwise client is made only
/// where the node lets one be, with a sector it may hold: one that registers
/// itself names the document of its sector, read on the public network
/// alone, since a host it merely sends people to may be another's, and
/// sends people to names alone, never to this machine nor to an address. Its
/// back-channel address is on a host it sends people to, or listed in that
/// document, so that it is never posted the subjects of another sector.
fn check_wanted_subject<'a>(
    app: &App,
    wanted: &NewClient<'a>,
    checker: ClientChecker,
) -> Result<(SubjectType, Option<&'a str>), Failure> {
    let WantedSubject::Pairwise {
        sector_identifier_uri,
    } = wanted.subject
    else {
        return Ok((SubjectType::Public, None));
    };
    let refused = |member| Failure::with_detail(ErrorCode::ClientMetadataInvalid, member);
    if app.settings.pairwise_subjects == PairwiseSubjects::Closed {
        return Err(refused("subject_type"));
    }
    let registration = matches!(checker, ClientChecker::Registration(_));
    if registration && sector_identifier_uri.is_none() {
        return Err(refused("sector_identifier_uri"));
    }
    // An address of this machine is every application's that listens there:
    // listed by another, it would hand its sector to whoever registers it.
    if registration
        && wanted
            .redirect_uris
            .iter()
            .any(|uri| Sector::read_host(read_redirect_host(uri)).is_none())
    {
        return Err(refused("redirect_uris"));
    }
    let origin = &app.settings.public_origin;
    let subject_type = choose_subject_type(wanted.subject, wanted.redirect_uris, origin)?;
    if let Some(uri) = sector_identifier_uri {
        check_called_address(uri, &app.settings, registration, "sector_identifier_uri")?;
    }
    let posted_on_a_return_host = wanted
        .backchannel_logout_uri
        .is_none_or(|uri| is_on_a_return_host(uri, wanted.redirect_uris));
    if !posted_on_a_return_host && sector_identifier_uri.is_none() {
        return Err(refused("backchannel_logout_uri"));
    }
    Ok((subject_type, sector_identifier_uri))
}

/// Whether an address this server posts to is on the host of one of
/// `redirect_uris`, in any case and with or without a final dot.
pub(crate) fn is_on_a_return_host(uri: &str, redirect_uris: &[String]) -> bool {
    let Some(ServerName::Name(posted)) = Destination::parse(uri).map(|posted| posted.host) else {
        return false;
    };
    let posted = Sector::read_host(posted.as_str());
    posted.is_some()
        && redirect_uris
            .iter()
            .any(|redirect| Sector::read_host(read_redirect_host(redirect)) == posted)
}

/// Reads the document of the sector a pairwise client names, as the last
/// check before it is written, and returns the client ready to write. A read
/// an unknown caller asks is counted against `daily_reads` of the realm, and
/// committed before it goes out, whether it answers or not, in a unit of its
/// own that holds nothing while it goes out; one an administrator asks is
/// not counted. Either is read by the reader of registrations alone. The
/// document lists each redirect URI of the client, and its back-channel
/// address when that is on another host.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationBudgetSpent`] past the reads the realm
/// makes in a day, [`ErrorCode::ClientDocumentsBusy`] while the reader holds
/// as many as it may, [`ErrorCode::ClientMetadataInvalid`] naming
/// `sector_identifier_uri` for a document that does not answer or does not
/// list the redirect URIs, or naming `backchannel_logout_uri` for one that
/// does not list that address, or the storage failure.
pub async fn read_sector_document<'a>(
    app: &App,
    scope: RealmScope,
    checked: CheckedClient<'a>,
    daily_reads: Option<u32>,
) -> Result<CheckedClient<'a>, Failure> {
    let Some(uri) = checked.unread_sector else {
        return Ok(checked);
    };
    if let Some(most) = daily_reads {
        let mut counting = app.storage.begin(scope).await?;
        admit_sector_read(app, counting.as_mut(), most).await?;
        counting.commit().await?;
    }
    let request =
        DocumentRequest::for_new_client(checked.checker, scope, uri, DocumentKind::SectorRedirects);
    let refused = |member| Failure::with_detail(ErrorCode::ClientMetadataInvalid, member);
    let document = match app.registration_documents.read_document(request).await {
        Ok(document) => document,
        Err(failure) if failure.is_busy() => {
            return Err(Failure::new(ErrorCode::ClientDocumentsBusy));
        }
        Err(failure) => {
            tracing::info!(
                host = Destination::parse(uri).map(|read| read.describe()).as_deref(),
                %failure,
                "the document of a sector was not read"
            );
            return Err(refused("sector_identifier_uri"));
        }
    };
    let wanted = &checked.wanted;
    if !check_sector_redirects(&document, wanted.redirect_uris) {
        return Err(refused("sector_identifier_uri"));
    }
    if let Some(posted) = wanted
        .backchannel_logout_uri
        .filter(|posted| !is_on_a_return_host(posted, wanted.redirect_uris))
        && !check_sector_redirects(&document, &[posted.to_owned()])
    {
        return Err(refused("backchannel_logout_uri"));
    }
    Ok(CheckedClient {
        unread_sector: None,
        ..checked
    })
}

/// Checks what a client may ask the authorization endpoint to hand back:
/// each type once, for a client that sends people through it; for one that
/// registers itself, its realm judges which. A type that puts an access
/// token in an address is never a default: it is named (RFC 9700, section
/// 2.1.2). An application sent back to this machine declares no type
/// without a code, nor one with an access token (RFC 8252, 8.2).
fn check_response_types(wanted: &NewClient<'_>) -> Result<(), Failure> {
    let invalid = || Failure::new(ErrorCode::ResponseTypesInvalid);
    let named_once = wanted
        .response_types
        .iter()
        .enumerate()
        .all(|(at, kind)| !wanted.response_types[..at].contains(kind));
    if !named_once {
        return Err(invalid());
    }
    let beyond_a_code = wanted
        .response_types
        .iter()
        .any(|kind| *kind != ResponseType::Code);
    if beyond_a_code && wanted.redirect_uris.is_empty() {
        return Err(invalid());
    }
    // Whatever listens on this machine reads what comes back there: a code
    // its verifier binds, and never an access token.
    let native = wanted
        .redirect_uris
        .iter()
        .any(|uri| is_loopback_host(read_redirect_host(uri)));
    let implicit = wanted
        .response_types
        .iter()
        .any(|kind| !kind.issues_code() || kind.issues_access_token());
    if native && implicit {
        return Err(invalid());
    }
    Ok(())
}

/// Refuses an algorithm of identity tokens the realm has no active key of:
/// a token is never signed in another algorithm than the one registered, so
/// one the realm cannot sign in now is refused here, not at a sign-in.
async fn check_id_token_algorithm(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithm: Option<SignatureAlgorithm>,
) -> Result<(), Failure> {
    let Some(algorithm) = algorithm else {
        return Ok(());
    };
    let keys = work.list_token_keys().await?;
    if list_active_algorithms(app.signer.as_ref(), &keys).contains(&algorithm) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::KeyAlgorithmUnavailable))
    }
}

/// Registers a client checked by [`check_new_client`], and returns the
/// secret the realm generated for it when its method keeps one. The secret
/// is returned here and never again: it is kept as a digest, or sealed.
///
/// # Errors
///
/// Returns [`ErrorCode::KeyAlgorithmUnavailable`] for an algorithm of
/// identity tokens the realm cannot sign in,
/// [`ErrorCode::SessionFrameLimitReached`] for a client opted in past the
/// bounds of its realm,
/// [`ErrorCode::ClientIdentifierTaken`] when the realm has that client
/// already, [`ErrorCode::RealmQuotaReached`] or
/// [`ErrorCode::RealmSettingsUnreadable`], or the storage failure.
pub async fn register_client(
    app: &App,
    work: &mut dyn UnitOfWork,
    checked: CheckedClient<'_>,
) -> Result<(Client, Option<Secret>), Failure> {
    let settings = read_stored_settings(work.scope(), Some(&work.lock_realm_settings().await?))?;
    admit_client(work, &settings).await?;
    if let Some(origins) = &checked.session_origins {
        admit_session_client(work, origins).await?;
    }
    let (client, secret, created) = insert_checked_client(app, work, checked).await?;
    record_event(app, work, EventKind::ClientCreated, created).await?;
    Ok((client, secret))
}

/// Inserts a client after the caller has admitted it under the realm lock.
/// Returns what the caller can record in its own creation event.
#[expect(
    clippy::too_many_lines,
    reason = "keeps the client and its creation event together"
)]
pub(crate) async fn insert_checked_client(
    app: &App,
    work: &mut dyn UnitOfWork,
    checked: CheckedClient<'_>,
) -> Result<(Client, Option<Secret>, Value), Failure> {
    let CheckedClient {
        wanted,
        name,
        method,
        jwks,
        checker,
        subject_type,
        unread_sector,
        session_origins,
    } = checked;
    // Every client is made here, whoever asks: one refusal holds them all.
    let mut asked = wanted.capabilities.iter().copied();
    if asked.any(Capability::is_given_by_operator_alone) {
        return Err(Failure::new(ErrorCode::CapabilityFromOperator));
    }
    // Never written on what was not read.
    if unread_sector.is_some() {
        return Err(Failure::new(ErrorCode::Internal));
    }
    check_id_token_algorithm(app, work, wanted.id_token_signed_response_alg).await?;

    let id = mint_id(app)?;
    let (secret, proof) = if method.keeps_secret() {
        let secret = make_client_secret(app)?;
        let proof = keep_client_secret(app, work, id, method, &secret).await?;
        (Some(secret), proof)
    } else {
        let proof = KeptProof {
            secret_digest: None,
            sealed_secret: None,
            jwks,
        };
        (None, proof)
    };
    let client = Client {
        session_origins,
        id,
        client_id: wanted.client_id.to_owned(),
        name: name.to_owned(),
        auth_method: method,
        auth_signing_alg: wanted.auth_signing_alg,
        allows_client_credentials: method != ClientAuthMethod::None
            && wanted.redirect_uris.is_empty(),
        allows_authorization_code: !wanted.redirect_uris.is_empty(),
        redirect_uris: wanted.redirect_uris.to_vec(),
        response_types: if wanted.response_types.is_empty() {
            vec![ResponseType::Code]
        } else {
            wanted.response_types.to_vec()
        },
        post_logout_redirect_uris: wanted.post_logout_redirect_uris.to_vec(),
        frontchannel_logout_uri: wanted.frontchannel_logout_uri.map(str::to_owned),
        backchannel_logout_uri: wanted.backchannel_logout_uri.map(str::to_owned),
        jwks_uri: wanted.jwks_uri.map(str::to_owned),
        request_uris: wanted.request_uris.to_vec(),
        initiate_login_uri: wanted.initiate_login_uri.map(str::to_owned),
        sector_identifier_uri: wanted.subject.read_document().map(str::to_owned),
        subject_type,
        requires_consent: wanted.requires_consent,
        scopes: wanted.scopes.to_vec(),
        capabilities: wanted.capabilities.to_vec(),
        id_token_signed_response_alg: wanted.id_token_signed_response_alg,
        request_object_signing_alg: wanted.request_object_signing_alg,
        require_signed_request_object: wanted.require_signed_request_object,
        require_pkce: wanted.require_pkce,
        require_pushed_authorization_requests: wanted.require_pushed_authorization_requests,
        enabled: true,
        self_registered: matches!(checker, ClientChecker::Registration(_)),
        created_at: app.now(),
    };
    insert_new_client(work, &client, &proof).await?;
    let capabilities: Vec<&str> = client
        .capabilities
        .iter()
        .map(|granted| granted.name())
        .collect();
    let mut created = json!({
        "client_id": client.client_id,
        "scopes": client.scopes,
        "capabilities": capabilities,
        "public": wanted.public,
        "requires_consent": client.requires_consent,
        "auth_method": method.name(),
    });
    if let Some(actor) = wanted.created_by {
        created["actor"] = json!({ "client_id": actor });
    }
    keep_pairwise_subject(app, work, &client, &mut created).await?;
    if let Some(algorithm) = client.id_token_signed_response_alg {
        created["id_token_signed_response_alg"] = json!(algorithm.name());
    }
    describe_called_hosts(&client, &mut created);
    if let Some(algorithm) = client.request_object_signing_alg {
        created["request_object_signing_alg"] = json!(algorithm.name());
        created["require_signed_request_object"] = json!(client.require_signed_request_object);
    }
    if client.response_types != [ResponseType::Code] {
        let declared: Vec<&str> = client
            .response_types
            .iter()
            .map(|kind| kind.name())
            .collect();
        created["response_types"] = json!(declared);
    }
    // Said only of a client let off: the chain is where an administrator
    // finds who lifted the binding of its codes, and when.
    if !client.require_pkce {
        created["require_pkce"] = json!(false);
    }
    if client.session_origins.is_some() {
        created["session_management_enabled"] = json!(true);
    }
    if client.require_pushed_authorization_requests {
        created["require_pushed_authorization_requests"] = json!(true);
    }
    Ok((client, secret, created))
}

/// Writes a client, refused when its realm has its identifier already.
async fn insert_new_client(
    work: &mut dyn UnitOfWork,
    client: &Client,
    proof: &KeptProof,
) -> Result<(), Failure> {
    work.insert_client(client, proof)
        .await
        .map_err(|error| match error {
            StorageError::Taken("client identifier") => {
                Failure::new(ErrorCode::ClientIdentifierTaken)
            }
            other => other.into(),
        })
}

/// Keeps the secret of the realm for a pairwise client, under its row: the
/// first two of a realm at once keep one. Its event names its sector.
async fn keep_pairwise_subject(
    app: &App,
    work: &mut dyn UnitOfWork,
    client: &Client,
    created: &mut Value,
) -> Result<(), Failure> {
    let SubjectType::Pairwise(sector) = &client.subject_type else {
        return Ok(());
    };
    keep_subject_secret(app, work).await?;
    created["subject_type"] = json!("pairwise");
    created["sector"] = json!(sector.as_str());
    Ok(())
}

/// Says where this server calls a client, by host alone, as the chain keeps
/// every destination: where it posts, and where it reads.
pub(crate) fn describe_called_hosts(client: &Client, told: &mut Value) {
    if let Some(host) = describe_backchannel_host(client) {
        told["backchannel_logout_host"] = json!(host);
    }
    let describe = |uri: &str| Destination::parse(uri).map(|destination| destination.describe());
    if let Some(host) = client.jwks_uri.as_deref().and_then(describe) {
        told["jwks_uri_host"] = json!(host);
    }
    if let Some(host) = client.sector_identifier_uri.as_deref().and_then(describe) {
        told["sector_identifier_host"] = json!(host);
    }
    if !client.request_uris.is_empty() {
        let hosts: Vec<String> = client
            .request_uris
            .iter()
            .filter_map(|uri| describe(uri))
            .collect();
        told["request_uri_hosts"] = json!(hosts);
    }
}

/// The host a client is posted its logout tokens on, with its port when it is
/// not the one of `https`, as the chain says it.
pub(crate) fn describe_backchannel_host(client: &Client) -> Option<String> {
    let uri = client.backchannel_logout_uri.as_deref()?;
    Destination::parse(uri).map(|destination| destination.describe())
}

/// Rewrites the client of the row `kept`, read and taken in `work`, with
/// what [`check_new_client`] let through of its metadata, and the instant it
/// moved its back-channel address to another host when it did; and returns
/// it with the keys it is now kept with. Its identifier, its method, its
/// secret, its types, grants and capabilities, its subjects, whether it asks
/// each person and whether it is enabled stay as they were kept: a client
/// that would prove itself another way registers again. A member it may
/// change and left out is taken away.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`] for another method than
/// kept, [`ErrorCode::KeyAlgorithmUnavailable`],
/// [`ErrorCode::ClientNotFound`], or the storage failure.
pub async fn rewrite_client(
    app: &App,
    work: &mut dyn UnitOfWork,
    kept: Client,
    checked: CheckedClient<'_>,
    moved_at: Option<OffsetDateTime>,
) -> Result<(Client, Option<Value>), Failure> {
    let CheckedClient {
        wanted,
        name,
        method,
        jwks,
        ..
    } = checked;
    if method != kept.auth_method {
        return Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "token_endpoint_auth_method",
        ));
    }
    check_id_token_algorithm(app, work, wanted.id_token_signed_response_alg).await?;
    let client = Client {
        name: name.to_owned(),
        auth_signing_alg: wanted.auth_signing_alg,
        redirect_uris: wanted.redirect_uris.to_vec(),
        post_logout_redirect_uris: wanted.post_logout_redirect_uris.to_vec(),
        frontchannel_logout_uri: wanted.frontchannel_logout_uri.map(str::to_owned),
        backchannel_logout_uri: wanted.backchannel_logout_uri.map(str::to_owned),
        scopes: wanted.scopes.to_vec(),
        id_token_signed_response_alg: wanted.id_token_signed_response_alg,
        jwks_uri: wanted.jwks_uri.map(str::to_owned),
        request_uris: wanted.request_uris.to_vec(),
        request_object_signing_alg: wanted.request_object_signing_alg,
        initiate_login_uri: wanted.initiate_login_uri.map(str::to_owned),
        require_pkce: wanted.require_pkce,
        ..kept
    };
    if !work
        .write_client_metadata(&client, jwks.as_ref(), moved_at)
        .await?
    {
        return Err(Failure::new(ErrorCode::ClientNotFound));
    }
    Ok((client, jwks))
}

/// Registers a client that authenticates as itself, and returns the secret
/// the realm generated for it, once.
///
/// # Errors
///
/// As [`register_client`].
pub async fn register_service_client(
    app: &App,
    work: &mut dyn UnitOfWork,
    wanted: NewServiceClient<'_>,
) -> Result<(Client, Secret), Failure> {
    let checked = check_new_client(
        app,
        ClientChecker::Administrator(work.scope().tenant()),
        NewClient {
            client_id: wanted.client_id,
            name: wanted.name,
            scopes: wanted.scopes,
            capabilities: wanted.capabilities,
            redirect_uris: &[],
            post_logout_redirect_uris: &[],
            frontchannel_logout_uri: None,
            backchannel_logout_uri: None,
            response_types: &[],
            public: false,
            requires_consent: false,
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
            subject: WantedSubject::Public,
            created_by: None,
        },
    )
    .await?;
    let (client, secret) = register_client(app, work, checked).await?;
    // A client that presents its secret in the Basic scheme is always given one.
    let secret = secret.ok_or(Failure::new(ErrorCode::Internal))?;
    Ok((client, secret))
}

#[cfg(test)]
mod tests {
    use super::{NewServiceClient, register_service_client};
    use crate::clients::subject::WantedSubject;
    use crate::clients::{AssertionAlgorithm, Client, ClientAuthMethod};
    use crate::error::ErrorCode;
    use crate::ports::crypto::{Digester, SignatureAlgorithm, Signer};
    use crate::secret::Secret;
    use crate::testkit::crypto::WeakSigner;
    use crate::testkit::digest::WeakDigester;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{check_and_register_client, create_realm};
    use crate::testkit::memory::MemoryStorage;

    /// What the realm keeps to check that `client_id` of `acme` is who it says.
    fn read_proof(app: &crate::app::App, client_id: &str) -> crate::clients::KeptProof {
        let scope = complete(crate::tenancy::resolve::resolve_realm(app, "acme"))
            .expect("the realm")
            .1;
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        complete(work.read_client_with_proof(client_id))
            .expect("a read")
            .expect("the client")
            .1
    }

    #[test]
    fn a_service_client_is_kept_with_the_digest_of_its_secret_and_its_creation_recorded() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let scopes = ["invoices:read".to_owned()];
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");

        let (client, secret) = complete(register_service_client(
            &app,
            work.as_mut(),
            NewServiceClient {
                client_id: "billing",
                name: "Billing",
                scopes: &scopes,
                capabilities: &[],
            },
        ))
        .expect("a client");
        complete(work.commit()).expect("a commit");

        assert_eq!(secret.expose().len(), 43, "256 bits in base64url");
        assert_eq!(
            read_proof(&app, "billing").secret_digest,
            Some(WeakDigester.sha256(secret.expose()).to_vec())
        );
        assert!(client.allows_client_credentials && client.enabled);
        let kinds: Vec<String> = storage
            .read_audit_envelopes(scope.realm())
            .iter()
            .filter_map(|event| event["kind"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(kinds.last().map(String::as_str), Some("client.created"));
    }

    #[test]
    fn a_name_or_an_identifier_that_cannot_be_used_and_one_already_taken_are_refused() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let register = |client_id, name| {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let refused = complete(register_service_client(
                &app,
                work.as_mut(),
                NewServiceClient {
                    client_id,
                    name,
                    scopes: &[],
                    capabilities: &[],
                },
            ))
            .map(|_| ())
            .map_err(|failure| failure.code);
            let _ = complete(work.commit());
            refused
        };

        assert_eq!(register("billing", "Billing"), Ok(()));
        assert_eq!(
            register("billing", "Another"),
            Err(ErrorCode::ClientIdentifierTaken)
        );
        assert_eq!(
            register("bill ing", "Billing"),
            Err(ErrorCode::ClientIdentifierInvalid)
        );
        assert_eq!(register("ledger", "  "), Err(ErrorCode::ClientNameInvalid));
    }

    #[test]
    fn an_application_is_sent_back_only_where_it_registered_and_a_public_one_keeps_no_secret() {
        use super::NewClient;

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let scopes = ["openid".to_owned()];
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");

        let (client, secret) = complete(check_and_register_client(
            &app,
            work.as_mut(),
            NewClient {
                client_id: "webapp",
                name: "Web app",
                scopes: &scopes,
                capabilities: &[],
                redirect_uris: &callbacks,
                post_logout_redirect_uris: &[],
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                response_types: &[],
                public: true,
                requires_consent: false,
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
        .expect("an application");
        complete(work.commit()).expect("a commit");

        assert!(secret.is_none() && read_proof(&app, "webapp").secret_digest.is_none());
        assert!(client.allows_authorization_code && !client.allows_client_credentials);
        assert_eq!(client.redirect_uris, callbacks);
        let created = storage
            .read_audit_envelopes(scope.realm())
            .last()
            .cloned()
            .expect("an event");
        assert_eq!(created["payload"]["public"], true);
        assert_eq!(created["payload"]["actor"]["client_id"], "operator");
    }

    #[test]
    fn only_a_client_that_authenticates_is_bound_to_push_and_its_creation_says_so() {
        use super::NewClient;

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/cb".to_owned()];
        let register = |client_id: &str, public: bool| {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let wanted = NewClient {
                client_id,
                name: client_id,
                scopes: &[],
                capabilities: &[],
                redirect_uris: &callbacks,
                post_logout_redirect_uris: &[],
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                response_types: &[],
                public,
                requires_consent: false,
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
                require_pushed_authorization_requests: true,
                created_by: None,
                subject: WantedSubject::Public,
            };
            let registered = complete(check_and_register_client(&app, work.as_mut(), wanted));
            let _ = complete(work.commit());
            registered
                .map(|(client, _)| client.require_pushed_authorization_requests)
                .map_err(|failure| (failure.code, failure.detail))
        };

        assert_eq!(register("portal", false), Ok(true));
        let created = storage.read_audit_envelopes(scope.realm());
        let said = &created.last().expect("its creation")["payload"];
        assert_eq!(
            said["require_pushed_authorization_requests"], true,
            "{said}"
        );
        let detail = Some("require_pushed_authorization_requests".to_owned());
        assert_eq!(
            register("spa", true),
            Err((ErrorCode::ClientMetadataInvalid, detail))
        );
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one client registered for each rule")]
    fn only_a_confidential_client_sent_back_elsewhere_than_this_machine_is_let_off_its_verifier() {
        use super::NewClient;

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let register = |client_id: &str, callbacks: &[&str], public: bool, require_pkce| {
            let callbacks: Vec<String> = callbacks.iter().map(|uri| (*uri).to_owned()).collect();
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let registered = complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id,
                    name: client_id,
                    scopes: &[],
                    capabilities: &[],
                    redirect_uris: &callbacks,
                    post_logout_redirect_uris: &[],
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types: &[],
                    public,
                    requires_consent: false,
                    id_token_signed_response_alg: None,
                    auth_method: None,
                    jwks: None,
                    jwks_uri: None,
                    request_uris: &[],
                    initiate_login_uri: None,
                    auth_signing_alg: None,
                    request_object_signing_alg: None,
                    require_signed_request_object: false,
                    require_pkce,
                    require_pushed_authorization_requests: false,
                    created_by: None,
                    subject: WantedSubject::Public,
                },
            ))
            .map(|(client, _)| client.require_pkce)
            .map_err(|failure| (failure.code, failure.detail));
            let _ = complete(work.commit());
            registered
        };
        let created_by = |client_id: &str| {
            storage
                .read_audit_envelopes(scope.realm())
                .into_iter()
                .find(|event| event["payload"]["client_id"] == client_id)
                .expect("the creation of the client")["payload"]
                .clone()
        };
        let named = || {
            Err((
                ErrorCode::ClientMetadataInvalid,
                Some("require_pkce".to_owned()),
            ))
        };

        assert_eq!(
            register("portal", &["https://app.example.org/cb"], false, false),
            Ok(false),
            "a confidential client sent back to a public address"
        );
        assert_eq!(
            created_by("portal")["require_pkce"],
            false,
            "the creation of a client let off says so"
        );
        assert_eq!(
            register("held", &["https://app.example.org/cb"], false, true),
            Ok(true),
            "a confidential client held to its verifier"
        );
        assert!(
            created_by("held").get("require_pkce").is_none(),
            "a client held to its verifier is said as before"
        );
        assert_eq!(
            register("spa", &["https://app.example.org/cb"], true, false),
            named(),
            "a client that proves nothing"
        );
        for callback in ["http://127.0.0.1:8080/cb", "http://localhost:8080/cb"] {
            assert_eq!(
                register("native", &[callback], false, false),
                named(),
                "{callback}"
            );
        }
        assert_eq!(
            register(
                "desktop",
                &["https://app.example.org/cb", "http://127.0.0.1:8080/cb"],
                false,
                false
            ),
            named(),
            "a client sent back to a public address and to this machine"
        );
        assert_eq!(
            register("billing", &[], false, false),
            Err((ErrorCode::RequestInvalid, None)),
            "a client given no code"
        );
    }

    #[test]
    fn an_application_holds_no_capability_and_a_public_client_must_send_people_somewhere() {
        use crate::authz::capability::Capability;

        use super::NewClient;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let register = |redirect_uris: &[String], capabilities: &[Capability], public: bool| {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id: "webapp",
                    name: "Web app",
                    scopes: &[],
                    capabilities,
                    redirect_uris,
                    post_logout_redirect_uris: &[],
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types: &[],
                    public,
                    requires_consent: false,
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
                    created_by: None,
                    subject: WantedSubject::Public,
                },
            ))
            .map(|_| ())
            .map_err(|failure| failure.code)
        };

        assert_eq!(
            register(&callbacks, &[Capability::UserRead], false),
            Err(ErrorCode::RequestInvalid),
            "it would lend the capability to every person of the realm"
        );
        assert_eq!(register(&[], &[], true), Err(ErrorCode::RequestInvalid));
        assert_eq!(
            register(&["http://app.example.org/cb".to_owned()], &[], true),
            Err(ErrorCode::RedirectUriInvalid)
        );
    }

    #[test]
    fn an_application_is_handed_back_what_it_declares_each_type_once() {
        use super::{ClientChecker, NewClient, check_new_client, register_client};
        use crate::oidc::response::ResponseType;

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let register = |client_id: &str,
                        redirect_uris: &[String],
                        response_types: &[ResponseType],
                        checker: ClientChecker| {
            let wanted = NewClient {
                client_id,
                name: client_id,
                scopes: &[],
                capabilities: &[],
                redirect_uris,
                post_logout_redirect_uris: &[],
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                response_types,
                public: false,
                requires_consent: false,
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
                created_by: None,
                subject: WantedSubject::Public,
            };
            let checked = complete(check_new_client(&app, checker, wanted))
                .map_err(|failure| failure.code)?;
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let (client, _) = complete(register_client(&app, work.as_mut(), checked))
                .map_err(|failure| failure.code)?;
            complete(work.commit()).expect("a commit");
            Ok(client.response_types)
        };
        let administrator = ClientChecker::Administrator(scope.tenant());
        let itself = ClientChecker::Registration(scope.realm());
        let declared = [ResponseType::IdTokenToken, ResponseType::Code];

        assert_eq!(
            register("plain", &callbacks, &[], administrator),
            Ok(vec![ResponseType::Code]),
            "a code alone when none is named"
        );
        assert_eq!(
            register("spa", &callbacks, &declared, administrator),
            Ok(declared.to_vec())
        );
        for (client_id, redirect_uris, response_types, checker) in [
            (
                "twice",
                &callbacks[..],
                &[ResponseType::Code, ResponseType::Code][..],
                administrator,
            ),
            ("service", &[], &[ResponseType::IdToken], administrator),
            ("itself", &[], &[ResponseType::CodeIdToken], itself),
        ] {
            assert_eq!(
                register(client_id, redirect_uris, response_types, checker),
                Err(ErrorCode::ResponseTypesInvalid),
                "{client_id}"
            );
        }
        assert_eq!(
            register("itself", &callbacks, &[ResponseType::CodeIdToken], itself),
            Ok(vec![ResponseType::CodeIdToken]),
            "its realm judged which, before"
        );
        let created = |client_id: &str| {
            storage
                .read_audit_envelopes(scope.realm())
                .into_iter()
                .find(|event| {
                    event["kind"] == "client.created" && event["payload"]["client_id"] == client_id
                })
                .expect("its creation")["payload"]
                .clone()
        };
        assert_eq!(
            created("spa")["response_types"],
            serde_json::json!(["id_token token", "code"]),
            "the chain says what was declared beyond a code"
        );
        assert!(created("plain").get("response_types").is_none());
    }

    #[test]
    fn an_address_after_sign_out_is_checked_and_belongs_to_an_application_only() {
        use super::NewClient;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let register = |redirect_uris: &[String], goodbye: &str| {
            let goodbyes = [goodbye.to_owned()];
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id: "webapp",
                    name: "Web app",
                    scopes: &[],
                    capabilities: &[],
                    redirect_uris,
                    post_logout_redirect_uris: &goodbyes,
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types: &[],
                    public: false,
                    requires_consent: false,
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
                    created_by: None,
                    subject: WantedSubject::Public,
                },
            ))
            .map(|(client, _)| client.post_logout_redirect_uris)
            .map_err(|failure| failure.code)
        };

        assert_eq!(
            register(&[], "https://app.example.org/goodbye"),
            Err(ErrorCode::RequestInvalid),
            "a service signs nobody out"
        );
        assert_eq!(
            register(&callbacks, "https://app.example.org/goodbye#part"),
            Err(ErrorCode::RedirectUriInvalid)
        );
        assert_eq!(
            register(&callbacks, "https://app.example.org/goodbye"),
            Ok(vec!["https://app.example.org/goodbye".to_owned()])
        );
    }

    #[test]
    fn an_application_sent_back_to_this_machine_is_handed_back_a_code_and_no_access_token() {
        use super::NewClient;
        use crate::oidc::response::ResponseType;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let register = |client_id: &str, local: &str, response_types: &[ResponseType]| {
            let native = [
                "https://app.example.org/callback".to_owned(),
                local.to_owned(),
            ];
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id,
                    name: "Native",
                    scopes: &[],
                    capabilities: &[],
                    redirect_uris: &native,
                    post_logout_redirect_uris: &[],
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types,
                    public: true,
                    requires_consent: false,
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
                    created_by: None,
                    subject: WantedSubject::Public,
                },
            ))
            .map(|(client, _)| client.response_types)
            .map_err(|failure| failure.code)
        };

        for local in [
            "http://127.0.0.1:8080/callback",
            "https://127.0.0.2:8443/cb",
            "https://[0:0:0:0:0:0:0:1]/cb",
            "https://localhost./cb",
            "https://app.localhost/cb",
        ] {
            for refused in [
                ResponseType::IdToken,
                ResponseType::IdTokenToken,
                ResponseType::CodeToken,
                ResponseType::CodeIdTokenToken,
            ] {
                assert_eq!(
                    register("native", local, &[ResponseType::Code, refused]),
                    Err(ErrorCode::ResponseTypesInvalid),
                    "{local} {refused:?}"
                );
            }
        }
        let with_a_code = [ResponseType::Code, ResponseType::CodeIdToken];
        assert_eq!(
            register("native", "http://127.0.0.1:8080/callback", &with_a_code),
            Ok(with_a_code.to_vec())
        );
        let implicit = [ResponseType::IdTokenToken];
        assert_eq!(
            register("spa", "https://app.example.org/other", &implicit),
            Ok(implicit.to_vec()),
            "not refused for want of an address of this machine"
        );
    }

    #[test]
    fn no_page_of_this_deployment_is_an_address_to_send_anyone_back_to() {
        use super::NewClient;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let register = |redirect_uri: &str, goodbye: Option<&str>| {
            let callbacks = [redirect_uri.to_owned()];
            let goodbyes: Vec<String> = goodbye.into_iter().map(str::to_owned).collect();
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id: "relay",
                    name: "Relay",
                    scopes: &[],
                    capabilities: &[],
                    redirect_uris: &callbacks,
                    post_logout_redirect_uris: &goodbyes,
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types: &[],
                    public: false,
                    requires_consent: false,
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
                    created_by: None,
                    subject: WantedSubject::Public,
                },
            ))
            .map(|_| ())
            .map_err(|failure| failure.code)
        };

        for (redirect_uri, goodbye) in [
            ("https://id.example.test/realms/beta/oauth2/logout", None),
            (
                "https://id.example.test:8443/realms/beta/oauth2/logout",
                None,
            ),
            ("https://id.example.test/admin/v1/realms/beta/clients", None),
            (
                "https://app.example.org/callback",
                Some("https://id.example.test/realms/beta/oauth2/logout"),
            ),
        ] {
            assert_eq!(
                register(redirect_uri, goodbye),
                Err(ErrorCode::RedirectUriInvalid),
                "{redirect_uri} {goodbye:?}"
            );
        }
        assert_eq!(
            register("https://id.example.test/portal/callback", None),
            Ok(()),
            "an address of the origin outside the pages of the deployment"
        );
    }

    #[test]
    fn only_an_application_asks_people_for_their_consent() {
        use super::NewClient;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let register = |client_id, redirect_uris: &[String]| {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id,
                    name: "Partner",
                    scopes: &[],
                    capabilities: &[],
                    redirect_uris,
                    post_logout_redirect_uris: &[],
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types: &[],
                    public: false,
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
                    created_by: None,
                    subject: WantedSubject::Public,
                },
            ))
            .map(|(client, _)| client.requires_consent)
            .map_err(|failure| failure.code)
        };

        assert_eq!(
            register("billing", &[]),
            Err(ErrorCode::RequestInvalid),
            "a service signs nobody in"
        );
        assert_eq!(register("partner", &callbacks), Ok(true));
    }

    /// How a service of the realm `acme` asks to prove itself.
    #[derive(Clone, Copy)]
    struct Proof<'a> {
        method: Option<ClientAuthMethod>,
        jwks: Option<&'a serde_json::Value>,
        jwks_uri: Option<&'a str>,
        signing: Option<AssertionAlgorithm>,
    }

    const BY_DEFAULT: Proof<'static> = Proof {
        method: None,
        jwks: None,
        jwks_uri: None,
        signing: None,
    };

    fn register_proven(
        app: &crate::app::App,
        client_id: &str,
        proof: Proof<'_>,
    ) -> Result<(Client, Option<Secret>), ErrorCode> {
        use super::NewClient;

        let scope = complete(crate::tenancy::resolve::resolve_realm(app, "acme"))
            .expect("the realm")
            .1;
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let registered = complete(check_and_register_client(
            app,
            work.as_mut(),
            NewClient {
                client_id,
                name: "A service",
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
                auth_method: proof.method,
                jwks: proof.jwks,
                jwks_uri: proof.jwks_uri,
                request_uris: &[],
                initiate_login_uri: None,
                auth_signing_alg: proof.signing,
                request_object_signing_alg: None,
                require_signed_request_object: false,
                require_pkce: true,
                require_pushed_authorization_requests: false,
                created_by: None,
                subject: WantedSubject::Public,
            },
        ))
        .map_err(|failure| failure.code)?;
        complete(work.commit()).expect("a commit");
        Ok(registered)
    }

    /// A key of its own: two signers just made would make the same one.
    fn make_key(signer: &WeakSigner, algorithm: SignatureAlgorithm) -> serde_json::Value {
        complete(signer.generate_key(algorithm, Box::new(())))
            .expect("a key")
            .public_jwk
    }

    fn make_key_set(algorithm: SignatureAlgorithm) -> serde_json::Value {
        serde_json::json!({ "keys": [make_key(&WeakSigner::default(), algorithm)] })
    }

    #[test]
    fn only_the_methods_that_keep_a_secret_are_given_one_in_the_form_their_method_keeps() {
        use crate::clients::authenticate::CLIENT_SECRET_PURPOSE;
        use crate::ports::crypto::{SealPlace, Sealer};
        use crate::testkit::crypto::TransparentSealer;

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let method = |method| Proof {
            method: Some(method),
            ..BY_DEFAULT
        };
        let keys = make_key_set(SignatureAlgorithm::Es256);

        for (client_id, presented) in [
            ("basic", ClientAuthMethod::ClientSecretBasic),
            ("posted", ClientAuthMethod::ClientSecretPost),
        ] {
            let (client, secret) =
                register_proven(&app, client_id, method(presented)).expect("a client");
            let secret = secret.expect("a secret, shown once");
            assert_eq!(client.auth_method, presented);
            let proof = read_proof(&app, client_id);
            assert_eq!(
                proof.secret_digest,
                Some(WeakDigester.sha256(secret.expose()).to_vec())
            );
            assert_eq!(proof.sealed_secret, None);
        }
        let (signer, secret) =
            register_proven(&app, "signer", method(ClientAuthMethod::ClientSecretJwt))
                .expect("a client");
        let secret = secret.expect("a secret, shown once");
        let proof = read_proof(&app, "signer");
        assert_eq!(proof.secret_digest, None, "kept sealed, not digested");
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let data_key = complete(work.read_data_key())
            .expect("a read")
            .expect("a data key");
        let place = SealPlace {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
            purpose: CLIENT_SECRET_PURPOSE,
            row: signer.id,
        };
        let opened = TransparentSealer
            .open(
                &data_key,
                &place,
                &proof.sealed_secret.expect("a sealed secret"),
            )
            .expect("it opens for its row");
        assert_eq!(opened.expose(), secret.expose());
        let (keyed, secret) = register_proven(
            &app,
            "keyed",
            Proof {
                jwks: Some(&keys),
                ..method(ClientAuthMethod::PrivateKeyJwt)
            },
        )
        .expect("a client");
        let proof = read_proof(&app, "keyed");
        assert_eq!(keyed.auth_method, ClientAuthMethod::PrivateKeyJwt);
        assert!(secret.is_none() && proof.secret_digest.is_none() && proof.sealed_secret.is_none());
        assert_eq!(proof.jwks.expect("its keys")["keys"][0]["alg"], "ES256");
        let created = storage
            .read_audit_envelopes(scope.realm())
            .last()
            .cloned()
            .expect("an event");
        assert_eq!(created["payload"]["auth_method"], "private_key_jwt");
    }

    #[test]
    fn what_a_client_shows_of_itself_holds_none_of_what_proves_it() {
        let (app, _storage) = MemoryStorage::wire();
        complete(create_realm(&app, "acme"));
        let method = |method| Proof {
            method: Some(method),
            ..BY_DEFAULT
        };
        let keys = make_key_set(SignatureAlgorithm::Es256);
        let with_keys = Proof {
            jwks: Some(&keys),
            ..method(ClientAuthMethod::PrivateKeyJwt)
        };

        let (basic, _) =
            register_proven(&app, "basic", method(ClientAuthMethod::ClientSecretBasic))
                .expect("a client");
        let (signer, _) =
            register_proven(&app, "signer", method(ClientAuthMethod::ClientSecretJwt))
                .expect("a client");
        let (keyed, _) = register_proven(&app, "keyed", with_keys).expect("a client");

        let digest = read_proof(&app, "basic").secret_digest.expect("a digest");
        let sealed = read_proof(&app, "signer")
            .sealed_secret
            .expect("a sealed secret");
        let key = keys["keys"][0]["x"].as_str().expect("a key").to_owned();
        for (client, proof) in [
            (basic, format!("{digest:?}")),
            (signer, format!("{sealed:?}")),
            (keyed, key),
        ] {
            let shown = format!("{client:?}");
            assert!(!shown.contains(&proof), "{shown}");
        }
    }

    #[test]
    fn a_way_of_proving_that_does_not_fit_the_client_is_refused() {
        let (app, _storage) = MemoryStorage::wire();
        complete(create_realm(&app, "acme"));
        let keys = make_key_set(SignatureAlgorithm::Es256);
        let proven = |method, signing, jwks, jwks_uri| {
            register_proven(
                &app,
                "odd",
                Proof {
                    method,
                    jwks,
                    jwks_uri,
                    signing,
                },
            )
            .map(|_| ())
        };
        let (basic, signed, keyed) = (
            Some(ClientAuthMethod::ClientSecretBasic),
            Some(ClientAuthMethod::ClientSecretJwt),
            Some(ClientAuthMethod::PrivateKeyJwt),
        );

        for (refused, code, why) in [
            (
                proven(Some(ClientAuthMethod::None), None, None, None),
                ErrorCode::AuthMethodInvalid,
                "a confidential client proves something",
            ),
            (
                proven(keyed, Some(AssertionAlgorithm::Hs256), Some(&keys), None),
                ErrorCode::AuthMethodInvalid,
                "a key does not sign with a secret",
            ),
            (
                proven(signed, AssertionAlgorithm::parse("ES256"), None, None),
                ErrorCode::AuthMethodInvalid,
                "a secret does not sign as a key",
            ),
            (
                proven(basic, Some(AssertionAlgorithm::Hs256), None, None),
                ErrorCode::AuthMethodInvalid,
                "a client that signs nothing names no algorithm",
            ),
            (
                proven(keyed, None, None, None),
                ErrorCode::ClientJwksInvalid,
                "a client of a key without keys",
            ),
            (
                proven(basic, None, Some(&keys), None),
                ErrorCode::ClientJwksInvalid,
                "keys for a client of a secret",
            ),
            (
                proven(
                    keyed,
                    None,
                    Some(&keys),
                    Some("https://keys.example.org/jwks"),
                ),
                ErrorCode::ClientJwksInvalid,
                "an address of keys, read by nothing yet",
            ),
        ] {
            assert_eq!(refused, Err(code), "{why}");
        }
    }

    #[test]
    fn a_key_set_is_kept_only_as_the_signer_of_this_build_reads_it() {
        use std::sync::Arc;

        let (mut app, _storage) = MemoryStorage::wire();
        complete(create_realm(&app, "acme"));
        let eddsa = make_key_set(SignatureAlgorithm::EdDsa);
        let es256 = make_key_set(SignatureAlgorithm::Es256);
        // As a `fips-strict` build: no EdDSA, made or read.
        app.signer = Arc::new(WeakSigner::refusing(SignatureAlgorithm::EdDsa));
        let keyed = |client_id, jwks, signing| {
            register_proven(
                &app,
                client_id,
                Proof {
                    method: Some(ClientAuthMethod::PrivateKeyJwt),
                    jwks: Some(jwks),
                    jwks_uri: None,
                    signing,
                },
            )
            .map(|_| ())
        };
        let unread = serde_json::json!({ "keys": [{ "kty": "RSA", "n": "AQAB", "e": "AQAB" }] });

        assert_eq!(
            keyed("eddsa", &eddsa, None),
            Err(ErrorCode::ClientJwksInvalid)
        );
        assert_eq!(
            keyed("unread", &unread, None),
            Err(ErrorCode::ClientJwksInvalid),
            "a key the signer does not read is refused before it is kept"
        );
        assert_eq!(
            keyed("named", &es256, AssertionAlgorithm::parse("EdDSA")),
            Err(ErrorCode::AlgorithmUnknown)
        );
        assert_eq!(keyed("es256", &es256, None), Ok(()));
    }
    #[test]
    fn a_key_set_an_assertion_could_not_choose_in_is_refused() {
        let (app, _storage) = MemoryStorage::wire();
        complete(create_realm(&app, "acme"));
        let signer = WeakSigner::default();
        let (es256, es384, other) = (
            make_key(&signer, SignatureAlgorithm::Es256),
            make_key(&signer, SignatureAlgorithm::Es384),
            make_key(&signer, SignatureAlgorithm::Es256),
        );
        let mut unnamed = other.clone();
        unnamed
            .as_object_mut()
            .expect("an object")
            .remove("kid")
            .expect("a name");
        let mut twin = other.clone();
        twin["kid"] = es256["kid"].clone();
        let keyed = |client_id, keys: &[&serde_json::Value], signing| {
            let jwks = serde_json::json!({ "keys": keys });
            register_proven(
                &app,
                client_id,
                Proof {
                    method: Some(ClientAuthMethod::PrivateKeyJwt),
                    jwks: Some(&jwks),
                    jwks_uri: None,
                    signing,
                },
            )
            .map(|_| ())
        };

        for (refused, why) in [
            (
                keyed("a", &[&es256, &es384], AssertionAlgorithm::parse("ES256")),
                "a key of another algorithm than the one registered",
            ),
            (
                keyed("b", &[&es256, &unnamed], None),
                "a key without a name beside another",
            ),
            (keyed("c", &[&es256, &twin], None), "two keys of one name"),
            (
                keyed("f", &[&es256, &other, &twin], None),
                "two keys of one name, apart",
            ),
        ] {
            assert_eq!(refused, Err(ErrorCode::ClientJwksInvalid), "{why}");
        }
        assert_eq!(keyed("d", &[&es256, &other], None), Ok(()));
        assert_eq!(
            keyed("e", &[&unnamed], None),
            Ok(()),
            "the only key needs no name"
        );
    }

    #[test]
    fn a_public_client_names_no_way_of_proving_but_none() {
        use super::NewClient;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let register = |client_id, method| {
            let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
            let registered = complete(check_and_register_client(
                &app,
                work.as_mut(),
                NewClient {
                    client_id,
                    name: "Web app",
                    scopes: &[],
                    capabilities: &[],
                    redirect_uris: &callbacks,
                    post_logout_redirect_uris: &[],
                    frontchannel_logout_uri: None,
                    backchannel_logout_uri: None,
                    response_types: &[],
                    public: true,
                    requires_consent: false,
                    id_token_signed_response_alg: None,
                    auth_method: Some(method),
                    jwks: None,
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
            ))
            .map(|(client, _)| client.auth_method)
            .map_err(|failure| failure.code);
            complete(work.commit()).expect("a commit");
            registered
        };

        assert_eq!(
            register("posted", ClientAuthMethod::ClientSecretPost),
            Err(ErrorCode::AuthMethodInvalid)
        );
        assert_eq!(
            register("webapp", ClientAuthMethod::None),
            Ok(ClientAuthMethod::None)
        );
    }

    /// How an application of `acme` would sign its request objects.
    struct Requesting<'a> {
        method: ClientAuthMethod,
        jwks: Option<&'a serde_json::Value>,
        algorithm: Option<AssertionAlgorithm>,
        required: bool,
        callbacks: &'a [String],
    }

    fn register_requesting(
        app: &crate::app::App,
        checker: super::ClientChecker,
        client_id: &str,
        wanted: &Requesting<'_>,
    ) -> Result<Client, ErrorCode> {
        use super::{NewClient, check_new_client, register_client};

        let scope = complete(crate::tenancy::resolve::resolve_realm(app, "acme"))
            .expect("the realm")
            .1;
        let admitted = complete(check_new_client(
            app,
            checker,
            NewClient {
                client_id,
                name: "Web app",
                scopes: &[],
                capabilities: &[],
                redirect_uris: wanted.callbacks,
                post_logout_redirect_uris: &[],
                frontchannel_logout_uri: None,
                backchannel_logout_uri: None,
                response_types: &[],
                public: false,
                requires_consent: false,
                id_token_signed_response_alg: None,
                auth_method: Some(wanted.method),
                jwks: wanted.jwks,
                jwks_uri: None,
                request_uris: &[],
                initiate_login_uri: None,
                auth_signing_alg: None,
                request_object_signing_alg: wanted.algorithm,
                require_signed_request_object: wanted.required,
                require_pkce: true,
                require_pushed_authorization_requests: false,
                created_by: None,
                subject: WantedSubject::Public,
            },
        ))
        .map_err(|failure| failure.code)?;
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let (client, _) = complete(register_client(app, work.as_mut(), admitted))
            .map_err(|failure| failure.code)?;
        complete(work.commit()).expect("a commit");
        Ok(client)
    }

    #[test]
    fn a_client_signs_its_request_objects_as_it_proves_itself_and_one_that_requires_them_names_how()
    {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let administrator = super::ClientChecker::Administrator(scope.tenant());
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let keys = make_key_set(SignatureAlgorithm::Es256);
        let es256 = AssertionAlgorithm::parse("ES256");
        let by_secret = Requesting {
            method: ClientAuthMethod::ClientSecretJwt,
            jwks: None,
            algorithm: Some(AssertionAlgorithm::Hs256),
            required: true,
            callbacks: &callbacks,
        };
        let by_key = Requesting {
            method: ClientAuthMethod::PrivateKeyJwt,
            jwks: Some(&keys),
            algorithm: es256,
            required: false,
            ..by_secret
        };

        let signed = register_requesting(&app, administrator, "signed", &by_secret)
            .expect("a client that signs with its secret");
        assert_eq!(
            (
                signed.request_object_signing_alg,
                signed.require_signed_request_object
            ),
            (Some(AssertionAlgorithm::Hs256), true)
        );
        let created = storage
            .read_audit_envelopes(scope.realm())
            .last()
            .cloned()
            .expect("an event");
        assert_eq!(created["payload"]["request_object_signing_alg"], "HS256");
        assert_eq!(created["payload"]["require_signed_request_object"], true);
        let keyed = register_requesting(&app, administrator, "keyed", &by_key)
            .expect("a client that signs with a key");
        assert_eq!(keyed.request_object_signing_alg, es256);
        assert!(!keyed.require_signed_request_object);

        for (refused, code, why) in [
            (
                Requesting {
                    method: ClientAuthMethod::ClientSecretBasic,
                    ..by_secret
                },
                ErrorCode::AuthMethodInvalid,
                "a secret it presents signs nothing",
            ),
            (
                Requesting {
                    algorithm: es256,
                    ..by_secret
                },
                ErrorCode::AuthMethodInvalid,
                "a secret does not sign as a key",
            ),
            (
                Requesting {
                    algorithm: Some(AssertionAlgorithm::Hs256),
                    ..by_key
                },
                ErrorCode::AuthMethodInvalid,
                "a key does not sign with a secret",
            ),
            (
                Requesting {
                    algorithm: AssertionAlgorithm::parse("ES384"),
                    ..by_key
                },
                ErrorCode::ClientJwksInvalid,
                "no key of the client verifies in it",
            ),
            (
                Requesting {
                    algorithm: None,
                    ..by_secret
                },
                ErrorCode::RequestInvalid,
                "required, and read in no algorithm",
            ),
            (
                Requesting {
                    callbacks: &[],
                    method: ClientAuthMethod::ClientSecretJwt,
                    required: false,
                    ..by_secret
                },
                ErrorCode::RequestInvalid,
                "a service sends nobody through the authorization endpoint",
            ),
        ] {
            assert_eq!(
                register_requesting(&app, administrator, "odd", &refused).map(|_| ()),
                Err(code),
                "{why}"
            );
        }
    }

    #[test]
    fn a_client_that_registers_itself_signs_no_request_object() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let keys = make_key_set(SignatureAlgorithm::Es256);
        let by_key = Requesting {
            method: ClientAuthMethod::PrivateKeyJwt,
            jwks: Some(&keys),
            algorithm: AssertionAlgorithm::parse("ES256"),
            required: false,
            callbacks: &callbacks,
        };
        let registering = super::ClientChecker::Registration(scope.realm());

        for wanted in [
            &by_key,
            &Requesting {
                algorithm: None,
                required: true,
                ..by_key
            },
        ] {
            assert_eq!(
                register_requesting(&app, registering, "itself", wanted).map(|_| ()),
                Err(ErrorCode::ClientMetadataInvalid)
            );
        }
        let signing_none = Requesting {
            algorithm: None,
            ..by_key
        };
        assert!(
            register_requesting(&app, registering, "itself", &signing_none).is_ok(),
            "the same client, signing no request object"
        );
    }

    #[test]
    fn a_request_object_is_signed_only_in_an_algorithm_this_build_serves() {
        use std::sync::Arc;

        let (mut app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let signer = WeakSigner::default();
        let keys = serde_json::json!({ "keys": [
            make_key(&signer, SignatureAlgorithm::EdDsa),
            make_key(&signer, SignatureAlgorithm::Es256),
        ] });
        let requesting = |algorithm| Requesting {
            method: ClientAuthMethod::PrivateKeyJwt,
            jwks: Some(&keys),
            algorithm: AssertionAlgorithm::parse(algorithm),
            required: false,
            callbacks: &callbacks,
        };
        let administrator = super::ClientChecker::Administrator(scope.tenant());
        assert!(register_requesting(&app, administrator, "eddsa", &requesting("EdDSA")).is_ok());

        // As a `fips-strict` build reads no EdDSA, it checks no key of it
        // either: the set is one of ES256 alone.
        app.signer = Arc::new(WeakSigner::refusing(SignatureAlgorithm::EdDsa));
        let es256 = make_key_set(SignatureAlgorithm::Es256);
        let refused = Requesting {
            jwks: Some(&es256),
            ..requesting("EdDSA")
        };
        assert_eq!(
            register_requesting(&app, administrator, "refused", &refused).map(|_| ()),
            Err(ErrorCode::AlgorithmUnknown)
        );
    }

    #[test]
    fn a_closed_node_refuses_by_name_what_it_does_not_judge_however_a_client_reaches_it() {
        use super::{NewClient, check_new_client};

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let callbacks = ["https://app.example.org/callback".to_owned()];
        let requests = ["https://requests.example.org/r".to_owned()];
        let by_secret = NewClient {
            client_id: "itself",
            name: "Web app",
            scopes: &[],
            capabilities: &[],
            redirect_uris: &callbacks,
            post_logout_redirect_uris: &[],
            frontchannel_logout_uri: None,
            backchannel_logout_uri: None,
            response_types: &[],
            public: false,
            requires_consent: false,
            id_token_signed_response_alg: None,
            auth_method: Some(ClientAuthMethod::ClientSecretJwt),
            jwks: None,
            jwks_uri: None,
            request_uris: &[],
            initiate_login_uri: None,
            auth_signing_alg: None,
            request_object_signing_alg: Some(AssertionAlgorithm::Hs256),
            require_signed_request_object: false,
            require_pkce: true,
            require_pushed_authorization_requests: false,
            created_by: None,
            subject: WantedSubject::Public,
        };
        let by_key = NewClient {
            auth_method: Some(ClientAuthMethod::PrivateKeyJwt),
            jwks_uri: Some("https://keys.example.org/jwks"),
            auth_signing_alg: AssertionAlgorithm::parse("ES256"),
            request_object_signing_alg: None,
            ..by_secret
        };
        let requesting = NewClient {
            request_uris: &requests,
            ..by_secret
        };
        let registering = super::ClientChecker::Registration(scope.realm());

        for (wanted, code, member) in [
            (
                by_secret,
                ErrorCode::ClientMetadataInvalid,
                "request_object_signing_alg",
            ),
            (by_key, ErrorCode::ClientJwksInvalid, "jwks_uri"),
            (requesting, ErrorCode::ClientMetadataInvalid, "request_uris"),
        ] {
            let refused = complete(check_new_client(&app, registering, wanted))
                .map(|_| ())
                .map_err(|failure| (failure.code, failure.detail));
            assert_eq!(refused, Err((code, Some(member.to_owned()))), "{member}");
        }
    }
}

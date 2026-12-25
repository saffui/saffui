//! The frame of OpenID Connect Session Management 1.0, behind its
//! capability: the origins it answers, under the bounds kept when a client
//! is opted in; the marker a browser keeps beside its session, which proves
//! nothing; and the `session_state` an answer carries.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::response::{AuthorizationResponse, write_frame_source};
use crate::app::App;
use crate::clients::{
    Client, check_redirect_uri, is_frame_source_bounded, is_within_dns_lengths, read_redirect_host,
};
use crate::error::{ErrorCode, Failure};
use crate::features::Feature;
use crate::ports::crypto::Digester;
use crate::ports::storage::UnitOfWork;
use crate::tenancy::resolve::resolve_realm;

/// The most clients of a realm the frame answers for, disabled ones counted:
/// one enabled again finds its place.
pub const MOST_SESSION_CLIENTS: u32 = 32;
/// The most pairs of a client and an origin among them.
const MOST_SESSION_PAIRS: usize = 64;
/// The most bytes of the origins a policy of the frame names, a space
/// between two.
const MOST_SOURCE_BYTES: usize = 3072;

/// What the frame reads of a client opted in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionClient {
    pub enabled: bool,
    /// As its row keeps them, read from its redirect URIs when it was made.
    pub origins: Vec<String>,
}

/// The client and the origin an answer gives a `session_state` for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecipient {
    pub client_id: String,
    pub origin: String,
}

fn refuse_opt_in() -> Failure {
    Failure::with_detail(
        ErrorCode::ClientMetadataInvalid,
        "session_management_enabled",
    )
}

/// The origin a browser writes for `uri`, as the frame compares it with the
/// origin of a message: https, a host in lower case within the lengths of
/// the DNS, and a port only when it is not 443, without a zero ahead.
/// Nothing for any other address.
#[must_use]
pub fn read_session_origin(uri: &str) -> Option<String> {
    check_redirect_uri(uri).ok()?;
    let origin = write_frame_source(uri)?;
    let host = read_redirect_host(uri);
    let written_by_a_browser = origin.starts_with("https://")
        && !origin.ends_with(":443")
        && is_frame_source_bounded(&origin)
        && is_within_dns_lengths(host)
        && !host.bytes().any(|byte| byte.is_ascii_uppercase());
    written_by_a_browser.then_some(origin)
}

/// The origins of `redirect_uris`, each once, for a client an administrator
/// opts in: read now, before its unit of work opens, and kept with it.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientMetadataInvalid`], naming the member, while
/// the capability is off on this process, for a client with no redirect
/// URI, for an address whose origin a browser writes otherwise, or for
/// origins past the bounds of a realm on their own.
pub(crate) fn list_session_origins(
    app: &App,
    redirect_uris: &[String],
) -> Result<Vec<String>, Failure> {
    if !app.features.enabled(Feature::SessionManagement) || redirect_uris.is_empty() {
        return Err(refuse_opt_in());
    }
    let origins = redirect_uris
        .iter()
        .map(|uri| read_session_origin(uri))
        .collect::<Option<BTreeSet<_>>>()
        .ok_or_else(refuse_opt_in)?;
    let alone = SessionClient {
        enabled: true,
        origins: origins.into_iter().collect(),
    };
    // No place given back would ever admit it: malformed, not a full frame.
    collect_frame_origins(std::slice::from_ref(&alone)).ok_or_else(refuse_opt_in)?;
    Ok(alone.origins)
}

/// The origins the frame answers, those of the enabled clients, when the
/// clients opted in keep to the bounds of an admission, disabled ones
/// counted. Nothing past them, nor for an origin this product would not
/// have written: it never reaches a policy.
fn collect_frame_origins(clients: &[SessionClient]) -> Option<BTreeSet<String>> {
    if u32::try_from(clients.len()).map_or(true, |held| held > MOST_SESSION_CLIENTS) {
        return None;
    }
    let (mut held, mut served) = (BTreeSet::new(), BTreeSet::new());
    let mut pairs = 0;
    for client in clients {
        pairs += client.origins.len();
        if client.origins.is_empty() || pairs > MOST_SESSION_PAIRS {
            return None;
        }
        for origin in &client.origins {
            if read_session_origin(origin).as_ref() != Some(origin) {
                return None;
            }
            held.insert(origin.as_str());
            if client.enabled {
                served.insert(origin.clone());
            }
        }
    }
    let bytes =
        held.iter().map(|origin| origin.len()).sum::<usize>() + held.len().saturating_sub(1);
    (bytes <= MOST_SOURCE_BYTES).then_some(served)
}

/// Admits a client opted in with `origins`, under the row of the settings
/// of its realm its caller holds: refused past the bounds of the realm, the
/// clients opted in before it counted, disabled ones too.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionFrameLimitReached`] past a bound, or the
/// storage failure.
pub(crate) async fn admit_session_client(
    work: &mut dyn UnitOfWork,
    origins: &[String],
) -> Result<(), Failure> {
    let mut held = work.read_session_clients(MOST_SESSION_CLIENTS + 1).await?;
    held.push(SessionClient {
        enabled: true,
        origins: origins.to_vec(),
    });
    collect_frame_origins(&held)
        .map(|_| ())
        .ok_or(Failure::new(ErrorCode::SessionFrameLimitReached))
}

/// When the frame last said that a realm is past its bounds, in seconds of
/// the monotonic clock of the node, one added: zero for never.
static PAST_BOUNDS_TOLD: AtomicU64 = AtomicU64::new(0);

/// Whether a line said at most once a minute is said at `now`: the first
/// caller past the minute says it, and no other.
fn is_time_to_tell(told: &AtomicU64, now: Duration) -> bool {
    let now = now.as_secs().saturating_add(1);
    let last = told.load(Ordering::Relaxed);
    (last == 0 || now >= last.saturating_add(60))
        && told
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// The origins the frame of `realm` answers, read from what the rows of its
/// clients opted in keep. The unit of work is let go before anything is
/// computed: an anonymous load holds no connection longer than its read.
///
/// # Errors
///
/// Returns a realm or storage failure, or [`ErrorCode::Internal`] for
/// clients past the bounds of an admission, which this product never
/// writes: said in the journal once a minute at most.
pub async fn read_frame_origins(app: &App, realm: &str) -> Result<BTreeSet<String>, Failure> {
    let (_, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin(scope).await?;
    let clients = work.read_session_clients(MOST_SESSION_CLIENTS + 1).await?;
    drop(work);
    collect_frame_origins(&clients).ok_or_else(|| {
        if is_time_to_tell(&PAST_BOUNDS_TOLD, app.clock.read_monotonic()) {
            tracing::warn!(
                tenant = %scope.tenant().as_uuid(),
                realm = %scope.realm().as_uuid(),
                "the clients opted in to the session frame of a realm are past their bounds: the frame is not served"
            );
        }
        Failure::new(ErrorCode::Internal)
    })
}

/// Who an answer that goes to `callback` gives a `session_state`: a client
/// the frame answers for, enabled, which registered `callback` as it is
/// written. Nothing while the capability is off.
pub(crate) fn find_session_recipient(
    app: &App,
    client: &Client,
    callback: &str,
) -> Option<SessionRecipient> {
    let watched = client.enabled
        && client.session_origins.is_some()
        && client.redirect_uris.iter().any(|uri| uri == callback);
    name_session_recipient(app, &client.client_id, callback, watched)
}

/// As [`find_session_recipient`], for a client the caller has not read:
/// read here only while the capability is on.
///
/// # Errors
///
/// Returns the storage failure.
pub(crate) async fn read_session_recipient(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
    callback: &str,
) -> Result<Option<SessionRecipient>, Failure> {
    if !app.features.enabled(Feature::SessionManagement) {
        return Ok(None);
    }
    let client = work.read_client(client_id).await?;
    Ok(client.and_then(|client| find_session_recipient(app, &client, callback)))
}

/// As [`find_session_recipient`], for a client not read here: `watched`
/// is what the storage answered of it, in the statement that recorded it.
pub(crate) fn name_session_recipient(
    app: &App,
    client_id: &str,
    callback: &str,
    watched: bool,
) -> Option<SessionRecipient> {
    if !watched || !app.features.enabled(Feature::SessionManagement) {
        return None;
    }
    read_session_origin(callback).map(|origin| SessionRecipient {
        client_id: client_id.to_owned(),
        origin,
    })
}

/// What becomes of the session of a browser as a response leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketChange {
    /// A session was just made for it: whatever marker it held goes.
    Replaced,
    /// It keeps the session it came with, or still has none.
    Kept,
    /// Its session ended: so does any marker it holds, served or not.
    Ended,
}

/// What a request carries of the marker of its realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldMarker {
    Absent,
    /// Named once, as this server writes one.
    Readable(String),
    /// Written otherwise, or named twice: never believed.
    Unreadable,
}

/// What an answer is to the marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerUse {
    /// No `session_state`: the client is not watched, or the capability is off.
    Unused,
    /// A `session_state` on the marker held, or on one drawn for it.
    Watched,
    /// A refusal, with a `session_state` on the marker the browser keeps
    /// after it: a kept session draws none for a refusal.
    Refused,
}

impl MarkerUse {
    #[must_use]
    pub fn read(answer: &AuthorizationResponse) -> Self {
        match (answer.session_recipient(), answer.read_parameter("error")) {
            (None, _) => Self::Unused,
            (Some(_), None) => Self::Watched,
            (Some(_), Some(_)) => Self::Refused,
        }
    }
}

/// What an answer tells the browser to keep of its marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarkerCookie {
    Untouched,
    /// A marker drawn for this answer, in place of any other.
    Set(String),
    /// Taken back.
    Expired,
}

/// What a browser keeps of its marker once a response leaves. A session
/// that ends takes any marker back. Without the capability, none is
/// written, and one left by a process that served it goes when the session
/// changes. With it, a new session draws a new marker when the browser held
/// one or the answer is watched; a kept session keeps the marker it holds,
/// and draws one only for a watched answer that is no refusal.
///
/// # Errors
///
/// Returns [`ErrorCode::RandomUnavailable`] when a marker cannot be drawn.
pub fn choose_marker_cookie(
    app: &App,
    ticket: TicketChange,
    held: &HeldMarker,
    used: MarkerUse,
) -> Result<MarkerCookie, Failure> {
    let served = app.features.enabled(Feature::SessionManagement);
    Ok(match (served, ticket, held, used) {
        (_, TicketChange::Ended, HeldMarker::Absent, _) => MarkerCookie::Untouched,
        (_, TicketChange::Ended, ..)
        | (false, TicketChange::Replaced, HeldMarker::Readable(_) | HeldMarker::Unreadable, _) => {
            MarkerCookie::Expired
        }
        (false, ..)
        | (true, TicketChange::Replaced, HeldMarker::Absent, MarkerUse::Unused)
        | (true, TicketChange::Kept, HeldMarker::Readable(_), _)
        | (true, TicketChange::Kept, _, MarkerUse::Unused | MarkerUse::Refused) => {
            MarkerCookie::Untouched
        }
        (true, TicketChange::Replaced, ..) | (true, TicketChange::Kept, _, MarkerUse::Watched) => {
            MarkerCookie::Set(draw_browser_marker(app)?)
        }
    })
}

/// A watched answer with its `session_state`, computed on the marker the
/// browser keeps after it, or on the empty one when it keeps none. Nothing
/// for an answer not watched.
///
/// # Errors
///
/// Returns [`ErrorCode::RandomUnavailable`] when its salt cannot be drawn.
pub fn add_session_state(
    app: &App,
    answer: &AuthorizationResponse,
    held: &HeldMarker,
    cookie: &MarkerCookie,
) -> Result<Option<AuthorizationResponse>, Failure> {
    let Some(recipient) = answer.session_recipient() else {
        return Ok(None);
    };
    let marker = match (cookie, held) {
        (MarkerCookie::Set(drawn), _) => drawn.as_str(),
        (MarkerCookie::Untouched, HeldMarker::Readable(kept)) => kept.as_str(),
        _ => "",
    };
    let salt = draw_state_salt(app)?;
    let state = compute_session_state(app.digester.as_ref(), recipient, marker, &salt);
    Ok(Some(answer.clone().with_session_state(state)))
}

/// The `session_state` of an answer to `recipient` for a browser that keeps
/// `marker` (Session Management 1.0, section 3.2): the SHA-256 of the
/// client, the origin, the marker and the salt, a space between two, in
/// hexadecimal, then a dot and the salt. The frame computes it again.
#[must_use]
pub fn compute_session_state(
    digester: &dyn Digester,
    recipient: &SessionRecipient,
    marker: &str,
    salt: &str,
) -> String {
    let hashed = format!(
        "{} {} {marker} {salt}",
        recipient.client_id, recipient.origin
    );
    let mut written = String::with_capacity(65 + salt.len());
    for byte in digester.sha256(hashed.as_bytes()) {
        let _ = write!(written, "{byte:02x}");
    }
    written.push('.');
    written.push_str(salt);
    written
}

fn draw_sixteen_bytes(app: &App) -> Result<String, Failure> {
    let mut bytes = [0_u8; 16];
    app.random
        .fill(&mut bytes)
        .map_err(|_| ErrorCode::RandomUnavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// A marker for a browser: drawn, and nothing of its session in it.
fn draw_browser_marker(app: &App) -> Result<String, Failure> {
    draw_sixteen_bytes(app)
}

/// The salt of one `session_state`, drawn for each answer.
fn draw_state_salt(app: &App) -> Result<String, Failure> {
    draw_sixteen_bytes(app)
}

/// Whether a cookie holds a marker as this server writes one: sixteen
/// bytes, in base64url without padding.
#[must_use]
pub fn is_browser_marker(written: &str) -> bool {
    written.len() == 22
        && URL_SAFE_NO_PAD
            .decode(written)
            .is_ok_and(|bytes| bytes.len() == 16)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    use super::{
        HeldMarker, MarkerCookie, MarkerUse, SessionClient, SessionRecipient, TicketChange,
        add_session_state, choose_marker_cookie, collect_frame_origins, compute_session_state,
        find_session_recipient, is_browser_marker, is_time_to_tell, list_session_origins,
        name_session_recipient, read_frame_origins, read_session_origin,
    };
    use crate::app::App;
    use crate::clients::{Client, KeptProof};
    use crate::consent::answer::{ConsentDecision, answer_consent};
    use crate::error::ErrorCode;
    use crate::features::Features;
    use crate::ids::mint_id;
    use crate::oidc::authorize::{
        Authorization, AuthorizationParameters, AuthorizationRefusal, SignInAnswer, SignInStep,
        TypedSignIn, begin_authorization, finish_sign_in,
    };
    use crate::oidc::response::{AuthorizationResponse, ResponseMode, ResponseType};
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{
        Application, create_person, create_realm, register_application,
        register_watched_application,
    };
    use crate::testkit::memory::MemoryStorage;

    const CALLBACK: &str = "https://app.example.org/callback";
    const ORIGIN: &str = "https://app.example.org";
    const PASSWORD: &str = "correct horse battery";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// A process that serves the frame, with the realm `acme`, the person
    /// `ada`, and `watched`, opted in, that answers `id_token token` too.
    fn start_watched(requires_consent: bool) -> (App, Arc<MemoryStorage>, RealmScope) {
        let (mut app, storage) = MemoryStorage::wire();
        app.features =
            Features::read("+session-management", &app.settings.public_origin).expect("served");
        let scope = complete(create_realm(&app, "acme"));
        complete(create_person(&app, scope, "ada", PASSWORD));
        let watched = name_application("watched", requires_consent);
        let answered = [ResponseType::Code, ResponseType::IdTokenToken];
        complete(register_watched_application(
            &app, scope, watched, &answered,
        ))
        .expect("watched");
        (app, storage, scope)
    }

    /// A public application that sends people back to [`CALLBACK`].
    fn name_application(client_id: &str, requires_consent: bool) -> Application<'_> {
        Application {
            client_id,
            redirect_uri: CALLBACK,
            post_logout_redirect_uri: None,
            public: true,
            requires_consent,
        }
    }

    fn ask(client_id: &str) -> AuthorizationParameters<'_> {
        AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some(client_id),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            nonce: Some("a-nonce"),
            code_challenge: Some(CHALLENGE),
            code_challenge_method: Some("S256"),
            ..AuthorizationParameters::default()
        }
    }

    /// Has `ada` sign in for what `parameters` asks, and says where she goes
    /// next, with the request and the secret of its browser.
    fn sign_in_for(
        app: &App,
        parameters: &AuthorizationParameters<'_>,
    ) -> (SignInStep, uuid::Uuid, Secret) {
        let begun = complete(begin_authorization(app, "acme", *parameters, None));
        let Ok(Authorization::SignInRequired {
            request,
            browser_secret,
        }) = begun
        else {
            panic!("a person without a session signs in first: {begun:?}");
        };
        let typed = TypedSignIn {
            answer: SignInAnswer::Password {
                name: "ada",
                password: Secret::new(PASSWORD.as_bytes().to_vec()),
            },
            caller: None,
            known_browsers: &[],
        };
        let step = complete(finish_sign_in(app, "acme", request, &browser_secret, typed));
        (step.expect("a signed-in person"), request, browser_secret)
    }

    fn name_watched() -> SessionRecipient {
        SessionRecipient {
            client_id: "watched".to_owned(),
            origin: ORIGIN.to_owned(),
        }
    }

    #[test]
    fn every_answer_to_a_watched_client_names_it_and_the_origin_of_its_callback() {
        let (app, storage, _scope) = start_watched(false);
        let watched = Some(name_watched());
        let mut off = app.clone();
        off.features = Features::default();
        let count_reads = |app: &App| {
            let before = storage.count_client_reads();
            let (step, _, _) = sign_in_for(app, &ask("watched"));
            (step, storage.count_client_reads() - before)
        };

        let (_, unwatched_reads) = count_reads(&off);
        let (step, reads) = count_reads(&app);
        assert_eq!(reads, unwatched_reads, "no read of the client to name it");
        let finished = step.into_finished().expect("a code");
        assert_eq!(finished.response.session_recipient(), watched.as_ref());
        assert!(finished.response.read_parameter("code").is_some());

        let in_session = complete(begin_authorization(
            &app,
            "acme",
            ask("watched"),
            Some(&finished.ticket),
        ));
        let Ok(Authorization::Granted { response }) = in_session else {
            panic!("the session answers: {in_session:?}");
        };
        assert_eq!(
            response.session_recipient(),
            watched.as_ref(),
            "a code in the session"
        );

        let implicit = AuthorizationParameters {
            response_type: Some("id_token token"),
            ..ask("watched")
        };
        let (step, _, _) = sign_in_for(&app, &implicit);
        let signed = step.into_finished().expect("tokens");
        assert!(signed.response.read_parameter("id_token").is_some());
        assert_eq!(
            signed.response.session_recipient(),
            watched.as_ref(),
            "tokens"
        );

        let silent = AuthorizationParameters {
            prompt: Some("none"),
            ..ask("watched")
        };
        let refused = complete(begin_authorization(&app, "acme", silent, None));
        let Err(AuthorizationRefusal::Returned { response }) = refused else {
            panic!("told it needs a sign-in: {refused:?}");
        };
        assert_eq!(response.read_parameter("error"), Some("login_required"));
        assert_eq!(response.session_recipient(), watched.as_ref(), "a refusal");
        let undeclared = AuthorizationParameters {
            response_type: Some("code id_token"),
            ..ask("watched")
        };
        let refused = complete(begin_authorization(&app, "acme", undeclared, None));
        let Err(AuthorizationRefusal::Returned { response }) = refused else {
            panic!("told the type is not its own: {refused:?}");
        };
        assert_eq!(
            response.session_recipient(),
            watched.as_ref(),
            "{response:?}"
        );

        let levels = r#"{"id_token": {"acr": {"essential": true, "values": ["2"]}}}"#;
        let short = AuthorizationParameters {
            claims: Some(levels),
            ..ask("watched")
        };
        let (step, _, _) = sign_in_for(&app, &short);
        let unmet = step.into_finished().expect("sent back with the session");
        assert_eq!(
            unmet.response.read_parameter("error"),
            Some("unmet_authentication_requirements")
        );
        assert_eq!(
            unmet.response.session_recipient(),
            watched.as_ref(),
            "a refusal after a sign-in"
        );
    }

    #[test]
    fn a_person_who_refuses_a_watched_client_sends_it_back_named() {
        let (app, _storage, _scope) = start_watched(true);

        let (step, request, browser_secret) = sign_in_for(&app, &ask("watched"));
        let SignInStep::ConsentRequired(signed_in) = step else {
            panic!("asked first: {step:?}");
        };
        let refused = complete(answer_consent(
            &app,
            "acme",
            request,
            &browser_secret,
            Some(&signed_in.ticket),
            ConsentDecision::Deny,
        ))
        .expect("sent back");

        assert_eq!(refused.read_parameter("error"), Some("access_denied"));
        assert_eq!(refused.session_recipient(), Some(&name_watched()));
    }

    #[test]
    fn no_answer_names_a_client_while_the_process_does_not_serve_the_frame_or_it_is_not_watched() {
        let (served, _storage, scope) = start_watched(false);
        let plain = name_application("plain", false);
        complete(register_application(&served, scope, plain));
        let (step, _, _) = sign_in_for(&served, &ask("plain"));
        let finished = step.into_finished().expect("a code");
        assert_eq!(finished.response.session_recipient(), None, "not watched");
        let in_session = complete(begin_authorization(
            &served,
            "acme",
            ask("plain"),
            Some(&finished.ticket),
        ));
        let Ok(Authorization::Granted { response }) = in_session else {
            panic!("the session answers: {in_session:?}");
        };
        assert_eq!(
            response.session_recipient(),
            None,
            "not watched, in the session"
        );

        let mut off = served.clone();
        off.features = Features::default();
        let (step, _, _) = sign_in_for(&off, &ask("watched"));
        let finished = step.into_finished().expect("a code");
        assert_eq!(
            finished.response.session_recipient(),
            None,
            "after a sign-in"
        );
        let in_session = complete(begin_authorization(
            &off,
            "acme",
            ask("watched"),
            Some(&finished.ticket),
        ));
        let Ok(Authorization::Granted { response }) = in_session else {
            panic!("the session answers: {in_session:?}");
        };
        assert_eq!(response.session_recipient(), None, "in the session");
        let silent = AuthorizationParameters {
            prompt: Some("none"),
            ..ask("watched")
        };
        let refused = complete(begin_authorization(&off, "acme", silent, None));
        let Err(AuthorizationRefusal::Returned { response }) = refused else {
            panic!("told it needs a sign-in: {refused:?}");
        };
        assert_eq!(response.session_recipient(), None, "a refusal");
    }

    #[test]
    fn a_client_is_named_enabled_opted_in_and_sent_to_a_callback_it_registered_as_written() {
        let (app, _storage, scope) = start_watched(false);
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let client = complete(work.read_client("watched"))
            .expect("a read")
            .expect("the client");
        drop(work);
        let watched = Some(name_watched());

        assert_eq!(find_session_recipient(&app, &client, CALLBACK), watched);
        let disabled = Client {
            enabled: false,
            ..client.clone()
        };
        let not_opted_in = Client {
            session_origins: None,
            ..client.clone()
        };
        assert_eq!(find_session_recipient(&app, &disabled, CALLBACK), None);
        assert_eq!(find_session_recipient(&app, &not_opted_in, CALLBACK), None);
        for elsewhere in [
            "https://app.example.org/callback/",
            "https://app.example.org/Callback",
            "https://app.example.org/callback?x=1",
        ] {
            assert_eq!(
                find_session_recipient(&app, &client, elsewhere),
                None,
                "{elsewhere}"
            );
        }
        let mut off = app.clone();
        off.features = Features::default();
        assert_eq!(find_session_recipient(&off, &client, CALLBACK), None);

        assert_eq!(
            name_session_recipient(&app, "watched", CALLBACK, true),
            watched
        );
        assert_eq!(
            name_session_recipient(&app, "watched", CALLBACK, false),
            None
        );
        assert_eq!(
            name_session_recipient(&off, "watched", CALLBACK, true),
            None
        );
        assert_eq!(
            name_session_recipient(&app, "watched", "http://127.0.0.1/callback", true),
            None,
            "no origin a browser writes"
        );
    }

    #[test]
    fn the_origin_of_a_callback_is_written_as_a_browser_writes_it_or_not_at_all() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        for (uri, origin) in [
            (
                "https://app.example.org/callback?x=1",
                Some("https://app.example.org"),
            ),
            (
                "https://app.example.org:8443/cb",
                Some("https://app.example.org:8443"),
            ),
            ("https://192.0.2.7/cb", Some("https://192.0.2.7")),
            ("https://app.example.org", Some("https://app.example.org")),
            ("http://127.0.0.1:8080/cb", None),
            ("https://app.example.org:443/cb", None),
            ("https://app.example.org:08443/cb", None),
            ("https://App.example.org/cb", None),
            ("https://[2001:db8::1]/cb", None),
            ("https://app.example.org./cb", None),
            ("https://app_1.example.org/cb", None),
        ] {
            assert_eq!(read_session_origin(uri).as_deref(), origin, "{uri}");
        }
        let at = |host: &str| read_session_origin(&format!("https://{host}/cb"));
        assert_eq!(
            at(&format!("{label}.org")),
            Some(format!("https://{label}.org"))
        );
        assert_eq!(at(&format!("{label}a.org")), None, "a label of 64 bytes");
        assert_eq!(at(&longest), Some(format!("https://{longest}")));
        assert_eq!(at(&format!("{longest}b")), None, "a host of 254 bytes");
    }

    #[test]
    fn a_client_is_opted_in_at_the_origins_of_its_callbacks_while_the_process_serves_the_frame() {
        let (app, _storage, _scope) = start_watched(false);
        let callbacks = [
            "https://b.example.org/cb",
            "https://a.example.org/x",
            "https://b.example.org/other",
        ]
        .map(str::to_owned);
        assert_eq!(
            list_session_origins(&app, &callbacks),
            Ok(vec![
                "https://a.example.org".to_owned(),
                "https://b.example.org".to_owned()
            ])
        );
        let refused = |app: &App, callbacks: &[String]| {
            list_session_origins(app, callbacks)
                .err()
                .map(|failure| (failure.code, failure.detail))
        };
        let named = Some((
            ErrorCode::ClientMetadataInvalid,
            Some("session_management_enabled".to_owned()),
        ));
        assert_eq!(refused(&app, &[]), named, "no callback");
        let local = ["https://a.example.org/x", "http://127.0.0.1/cb"].map(str::to_owned);
        assert_eq!(refused(&app, &local), named, "one origin no frame answers");
        let alone: Vec<String> = (0..65)
            .map(|index| format!("{}/cb", write_origin(index, 24)))
            .collect();
        let held = list_session_origins(&app, &alone[..64]).map(|origins| origins.len());
        assert_eq!(held, Ok(64), "64 origins of its own");
        assert_eq!(refused(&app, &alone), named, "65, before any realm is read");
        let mut off = app.clone();
        off.features = Features::default();
        assert_eq!(refused(&off, &callbacks), named, "the frame is not served");
    }

    /// An origin of `length` bytes, the `index`th of its length.
    fn write_origin(index: usize, length: usize) -> String {
        let mut host = format!("h{index:02}");
        while host.len() < length - 8 {
            host.push(if host.len() % 60 == 59 { '.' } else { 'a' });
        }
        format!("https://{host}")
    }

    fn hold(enabled: bool, origins: &[String]) -> SessionClient {
        SessionClient {
            enabled,
            origins: origins.to_vec(),
        }
    }

    #[test]
    fn the_frame_answers_its_enabled_clients_within_the_bounds_of_an_admission_alone() {
        let one = |index| vec![write_origin(index, 24)];
        let mut clients: Vec<_> = (0..31).map(|index| hold(true, &one(index))).collect();
        clients.push(hold(false, &one(31)));
        let served = collect_frame_origins(&clients).expect("32 clients");
        assert_eq!(
            served.len(),
            31,
            "a disabled client is counted and not served"
        );
        assert!(!served.contains(&write_origin(31, 24)));
        clients.push(hold(true, &one(32)));
        assert_eq!(collect_frame_origins(&clients), None, "33 clients");

        let many = |from: usize, count: usize| -> Vec<String> {
            (from..from + count)
                .map(|index| write_origin(index, 24))
                .collect()
        };
        let pairs = [hold(true, &many(0, 32)), hold(false, &many(32, 32))];
        assert!(collect_frame_origins(&pairs).is_some(), "64 pairs");
        let pairs = [pairs[0].clone(), hold(false, &many(32, 33))];
        assert_eq!(collect_frame_origins(&pairs), None, "65 pairs");
        let shared = [hold(true, &many(0, 40)), hold(true, &many(0, 25))];
        assert_eq!(collect_frame_origins(&shared), None, "pairs, not origins");

        // Twelve origins of 255 bytes and their spaces, then one byte more.
        let mut origins: Vec<String> = (0..12).map(|index| write_origin(index, 255)).collect();
        origins[0] = write_origin(0, 256);
        assert_eq!(origins.iter().map(String::len).sum::<usize>() + 11, 3072);
        assert!(
            collect_frame_origins(&[hold(false, &origins)]).is_some(),
            "3072 bytes"
        );
        let again = [hold(false, &origins), hold(true, &origins[..2])];
        assert!(collect_frame_origins(&again).is_some(), "no new origin");
        origins[1] = write_origin(1, 256);
        assert_eq!(
            collect_frame_origins(&[hold(false, &origins)]),
            None,
            "3073 bytes"
        );

        for kept in [
            "https://App.example.org",
            "https://app.example.org/cb",
            "http://app.example.org",
        ] {
            let written_otherwise = [hold(true, &[kept.to_owned()])];
            assert_eq!(collect_frame_origins(&written_otherwise), None, "{kept}");
        }
        assert_eq!(collect_frame_origins(&[hold(true, &[])]), None, "no origin");
        assert_eq!(collect_frame_origins(&[]), Some(BTreeSet::default()));
    }

    #[test]
    fn the_33rd_client_opted_in_is_refused_and_the_chain_says_which_are() {
        let (app, storage, scope) = start_watched(false);
        for index in 1..32 {
            let client_id = format!("watched-{index:02}");
            let wanted = name_application(&client_id, false);
            complete(register_watched_application(&app, scope, wanted, &[])).expect("watched");
        }
        let plain = name_application("plain", false);
        complete(register_application(&app, scope, plain));

        let wanted = name_application("one-too-many", false);
        let refused = complete(register_watched_application(&app, scope, wanted, &[]));
        assert_eq!(
            refused.err().map(|failure| failure.code),
            Some(ErrorCode::SessionFrameLimitReached),
            "the 33rd"
        );
        let created: Vec<_> = storage
            .read_audit_envelopes(scope.realm())
            .into_iter()
            .filter(|event| event["kind"] == "client.created")
            .map(|event| event["payload"].clone())
            .collect();
        assert_eq!(created.len(), 33);
        for payload in &created {
            let opted_in = payload["client_id"] != "plain";
            assert_eq!(
                payload.get("session_management_enabled"),
                opted_in.then_some(&serde_json::Value::Bool(true)),
                "{payload}"
            );
        }
    }

    #[test]
    fn the_frame_reads_its_origins_and_refuses_a_realm_past_its_bounds() {
        let (app, _storage, scope) = start_watched(false);
        assert_eq!(
            complete(read_frame_origins(&app, "acme")).map(|origins| origins.into_iter().collect()),
            Ok(vec![ORIGIN.to_owned()])
        );
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let kept = complete(work.read_client("watched"))
            .expect("a read")
            .expect("the client");
        let nothing = KeptProof {
            secret_digest: None,
            sealed_secret: None,
            jwks: None,
        };
        for index in 0..32 {
            let written = Client {
                id: mint_id(&app).expect("an identifier"),
                client_id: format!("kept-{index:02}"),
                ..kept.clone()
            };
            complete(work.insert_client(&written, &nothing)).expect("written behind its back");
        }
        complete(work.commit()).expect("a commit");

        let past = complete(read_frame_origins(&app, "acme"));
        assert_eq!(
            past.map_err(|failure| failure.code),
            Err(ErrorCode::Internal)
        );
    }

    #[test]
    fn a_line_said_once_a_minute_is_said_by_the_first_caller_past_it() {
        let told = AtomicU64::new(0);
        let at = Duration::from_secs;
        assert!(is_time_to_tell(&told, at(0)), "the first time");
        assert!(!is_time_to_tell(&told, at(0)));
        assert!(!is_time_to_tell(&told, at(59)));
        assert!(is_time_to_tell(&told, at(60)));
        assert!(!is_time_to_tell(&told, at(119)));
        assert!(is_time_to_tell(&told, at(500)));
    }

    #[test]
    fn a_browser_keeps_a_marker_drawn_for_a_watched_session_and_loses_it_with_its_session() {
        use HeldMarker::{Absent, Readable, Unreadable};
        use MarkerCookie::{Expired, Set, Untouched};
        use MarkerUse::{Refused, Unused, Watched};
        use TicketChange::{Ended, Kept, Replaced};

        let (served, _storage, _scope) = start_watched(false);
        let mut off = served.clone();
        off.features = Features::default();
        let kept = || Readable("AAAAAAAAAAAAAAAAAAAAAA".to_owned());
        let choose = |app: &App, ticket, held: &HeldMarker, used| match choose_marker_cookie(
            app, ticket, held, used,
        )
        .expect("a marker")
        {
            Set(drawn) => {
                assert!(is_browser_marker(&drawn), "{drawn}");
                assert_ne!(Readable(drawn), *held, "drawn anew");
                "set"
            }
            Untouched => "untouched",
            Expired => "expired",
        };
        for used in [Unused, Watched, Refused] {
            for app in [&served, &off] {
                assert_eq!(choose(app, Ended, &Absent, used), "untouched");
                assert_eq!(choose(app, Ended, &kept(), used), "expired");
                assert_eq!(choose(app, Ended, &Unreadable, used), "expired");
                assert_eq!(choose(app, Kept, &kept(), used), "untouched");
            }
            assert_eq!(choose(&off, Replaced, &kept(), used), "expired");
            assert_eq!(choose(&off, Replaced, &Unreadable, used), "expired");
            assert_eq!(choose(&off, Replaced, &Absent, used), "untouched");
            for held in [Absent, Unreadable] {
                assert_eq!(choose(&off, Kept, &held, used), "untouched");
            }
            assert_eq!(choose(&served, Replaced, &kept(), used), "set");
            assert_eq!(choose(&served, Replaced, &Unreadable, used), "set");
        }
        assert_eq!(choose(&served, Replaced, &Absent, Unused), "untouched");
        assert_eq!(choose(&served, Replaced, &Absent, Watched), "set");
        assert_eq!(choose(&served, Replaced, &Absent, Refused), "set");
        for held in [Absent, Unreadable] {
            assert_eq!(choose(&served, Kept, &held, Watched), "set");
            assert_eq!(choose(&served, Kept, &held, Refused), "untouched");
            assert_eq!(choose(&served, Kept, &held, Unused), "untouched");
        }
    }

    #[test]
    fn a_session_state_is_computed_on_the_marker_the_browser_keeps_after_the_answer() {
        let (app, _storage, _scope) = start_watched(false);
        let answer = AuthorizationResponse::write(
            CALLBACK,
            ResponseMode::Query,
            "https://id.example.test/realms/acme",
            None,
            vec![("code", "a-code".to_owned())],
        );
        let watched = answer.clone().with_session_recipient(Some(name_watched()));
        let held = HeldMarker::Readable("AAAAAAAAAAAAAAAAAAAAAA".to_owned());
        let drawn = "BBBBBBBBBBBBBBBBBBBBBB";
        for (held, cookie, marker) in [
            (&held, MarkerCookie::Set(drawn.to_owned()), drawn),
            (&held, MarkerCookie::Untouched, "AAAAAAAAAAAAAAAAAAAAAA"),
            (&held, MarkerCookie::Expired, ""),
            (&HeldMarker::Unreadable, MarkerCookie::Untouched, ""),
            (&HeldMarker::Absent, MarkerCookie::Untouched, ""),
        ] {
            let stated = add_session_state(&app, &watched, held, &cookie)
                .expect("a salt")
                .expect("a state");
            let state = stated.read_parameter("session_state").expect("a state");
            let (_, salt) = state.split_once('.').expect("a salt after a dot");
            assert!(is_browser_marker(salt), "{state}");
            assert_eq!(
                state,
                compute_session_state(app.digester.as_ref(), &name_watched(), marker, salt),
                "{cookie:?}"
            );
            assert_eq!(stated.read_parameter("code"), Some("a-code"));
        }
        let unwatched = add_session_state(&app, &answer, &held, &MarkerCookie::Untouched);
        assert_eq!(unwatched, Ok(None));
    }
}

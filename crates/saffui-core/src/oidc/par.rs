//! The pushed authorization request endpoint (RFC 9126). A confidential
//! client sends the request it would send through the browser, proving
//! itself as at the token endpoint, and is given a reference that serves
//! once, for its own requests, within a minute. The request is judged as
//! the authorization endpoint judges one, and judged again when the browser
//! brings the reference, against the client as it is then.
//!
//! A push passes the pace of its client and of its realm on this node, then
//! is counted against its client in the database, a refusal of the request
//! as much as a reference given: what a client is refused costs it as what
//! it is given. A failure of the service is counted nowhere.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use time::Duration;

use super::authorize::{AuthorizationParameters, AuthorizationRefusal, judge_pushed_request};
use super::code::PushedRequest;
use super::discovery::name_issuer;
use super::errors::{OAuthError, OAuthFailure};
use super::push_pace::Pusher;
use super::request_object::name_request_signer;
use crate::app::App;
use crate::clients::authenticate::{
    ClientProof, PresentedProof, authenticate_client_with_proof, read_client_proof,
};
use crate::clients::published::prove_with_published_key;
use crate::clients::{Client, KeptProof};
use crate::error::{ErrorCode, Failure};
use crate::login::throttle::admit_client_push;
use crate::ports::storage::UnitOfWork;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};

/// What a reference starts with (RFC 9126, section 2.2): the rest is drawn
/// at random, and nothing else names a request of this endpoint.
pub const PUSHED_REFERENCE_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// How long a pushed request waits for its browser.
const PUSHED_LIFETIME: Duration = Duration::seconds(60);

/// How many random bytes a reference holds: 43 characters once written.
const REFERENCE_BYTES: usize = 32;

/// The largest request kept, in its compact JSON: the values a judgment
/// bounds fit well within it, a very long list of scopes alone does not.
const MAX_KEPT_BYTES: usize = 16 * 1024;

/// What a client pushes, as the endpoint read it.
// No `Debug`: it carries the proof of the client, and the request may carry
// a hint of identity.
pub struct PushRequest<'a> {
    /// The parameters of the request, `request` included, and the client
    /// the form names.
    pub parameters: AuthorizationParameters<'a>,
    /// The client the authentication names: in the Basic scheme, or the
    /// one of the form.
    pub claimed: Option<&'a str>,
    pub proof: PresentedProof<'a>,
}

/// The reference a pushed request is given, and how many seconds it lives.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct PushedReference {
    pub request_uri: String,
    pub expires_in: i64,
}

/// The digest a request is kept under, of the reference `asked`, when it is
/// one this endpoint writes: the prefix, then 43 characters of base64url.
pub(crate) fn read_pushed_reference(app: &App, asked: &str) -> Option<[u8; 32]> {
    let drawn = asked.strip_prefix(PUSHED_REFERENCE_PREFIX)?;
    let well_formed = drawn.len() == 43
        && drawn
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    well_formed.then(|| app.digester.sha256(drawn.as_bytes()))
}

/// The refusal of the authorization endpoint, as this endpoint tells it: a
/// refusal sent back to the client by its error, a refusal shown to the
/// person by the code of the catalog. A client the endpoint does not serve
/// fails its authentication here, and an object it cannot read is told so.
fn tell_refusal(refusal: AuthorizationRefusal) -> OAuthFailure {
    match refusal {
        AuthorizationRefusal::Returned { response } => OAuthFailure {
            error: response
                .read_parameter("error")
                .and_then(OAuthError::read)
                .unwrap_or(OAuthError::InvalidRequest),
            cause: Failure::new(ErrorCode::RequestInvalid),
        },
        AuthorizationRefusal::Shown(cause) => match cause.code {
            ErrorCode::ClientNotFound => OAuthFailure {
                error: OAuthError::InvalidClient,
                cause,
            },
            ErrorCode::RequestObjectInvalid => OAuthFailure {
                error: OAuthError::InvalidRequestObject,
                cause,
            },
            _ => cause.into(),
        },
    }
}

/// Whether a form that carries a request object repeats beside it a
/// parameter an object carries.
fn repeats_object_parameter(form: &AuthorizationParameters<'_>) -> bool {
    [
        form.response_type,
        form.redirect_uri,
        form.scope,
        form.state,
        form.nonce,
        form.code_challenge,
        form.code_challenge_method,
        form.response_mode,
        form.prompt,
        form.max_age,
        form.id_token_hint,
        form.claims,
    ]
    .into_iter()
    .flatten()
    .any(|value| !value.is_empty())
}

/// A push refused, and whether its client is counted for it.
enum Refused {
    /// The request is refused: its client is counted.
    Counted(OAuthFailure),
    /// The service failed, or the keys of the client are being read.
    Failed(OAuthFailure),
}

impl From<AuthorizationRefusal> for Refused {
    fn from(refusal: AuthorizationRefusal) -> Self {
        Self::from(tell_refusal(refusal))
    }
}

impl From<OAuthFailure> for Refused {
    fn from(failure: OAuthFailure) -> Self {
        match failure.error {
            OAuthError::TemporarilyUnavailable | OAuthError::ServerError => Self::Failed(failure),
            _ => Self::Counted(failure),
        }
    }
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Self {
        Self::from(AuthorizationRefusal::Shown(failure))
    }
}

/// Judges a push of `client`, once it is authenticated and paced, and
/// writes the request it keeps. Gives back the unit of work it goes on in,
/// or none when the keys of the client were read and nothing was found.
async fn judge_push(
    app: &App,
    (scope, issuer): (RealmScope, &str),
    realm: RealmName,
    proven: (Client, KeptProof),
    work: Box<dyn UnitOfWork>,
    form: &AuthorizationParameters<'_>,
) -> (Option<Box<dyn UnitOfWork>>, Result<PushedRequest, Refused>) {
    let (mut client, mut kept) = proven;
    let mut work = work;
    if !client.allows_authorization_code {
        let refused = Refused::from(Failure::new(ErrorCode::GrantNotAllowed));
        return (Some(work), Err(refused));
    }
    let request = form.request.filter(|text| !text.is_empty());
    // A client that signs its requests sends nothing beside its object
    // (RFC 9126, section 2.3).
    if request.is_some() && client.require_signed_request_object && repeats_object_parameter(form) {
        let refused = Refused::from(Failure::new(ErrorCode::RequestInvalid));
        return (Some(work), Err(refused));
    }
    // An assertion proves the one key that signed it: the key that signed the
    // object is found, or read with no unit of work open.
    if request.is_some() && client.jwks_uri.is_some() {
        let invalid = || Refused::from(Failure::new(ErrorCode::RequestObjectInvalid));
        let Some((algorithm, key_id)) = name_request_signer(app, &client, issuer, form) else {
            return (Some(work), Err(invalid()));
        };
        let signing_key = (algorithm, key_id.as_deref());
        match prove_with_published_key(app, scope, work, (client, kept), signing_key).await {
            Err(failure) => return (None, Err(failure.into())),
            Ok(None) => return (None, Err(invalid())),
            Ok(Some((again, held, again_work))) => {
                if !again.enabled || !again.allows_authorization_code {
                    let refused = Refused::from(Failure::new(ErrorCode::ClientNotFound));
                    return (Some(again_work), Err(refused));
                }
                (client, kept, work) = (again, held, again_work);
            }
        }
    }
    let row = client.id;
    let client_id = client.client_id.clone();
    let judged =
        judge_pushed_request(app, work.as_mut(), (realm, issuer), (client, &kept), form).await;
    let (kept_request, signed_with) = match judged {
        Ok(judged) => judged,
        Err(refusal) => return (Some(work), Err(refusal.into())),
    };
    if serde_json::to_vec(&kept_request.write_document()).map_or(usize::MAX, |text| text.len())
        > MAX_KEPT_BYTES
    {
        let refused = Failure::with_detail(ErrorCode::RequestInvalid, "a kept request too large");
        return (Some(work), Err(refused.into()));
    }
    let pushed = PushedRequest {
        reference_digest: [0; 32],
        client_id,
        client_row: row,
        kept: kept_request,
        signed_with,
        expires_at: app.now() + PUSHED_LIFETIME,
    };
    (Some(work), Ok(pushed))
}

/// Counts a refused push against its client and commits the count, in the
/// unit of work the push went on in, or in a new one. A client counted as
/// many times as it may is told the refusal of its request still, and gives
/// back what it took of the pace of its realm.
async fn count_refused_push(
    app: &App,
    paced_as: Pusher,
    client_id: &str,
    work: Option<Box<dyn UnitOfWork>>,
    refused: OAuthFailure,
) -> OAuthFailure {
    let counted = async {
        let mut work = match work {
            Some(work) => work,
            None => app.storage.begin(paced_as.scope).await?,
        };
        match admit_client_push(app, work.as_mut(), client_id).await {
            Ok(()) => work.commit().await.map_err(Failure::from),
            Err(failure) if failure.code == ErrorCode::PushesTooFrequent => {
                app.push_pace
                    .give_back_realm(paced_as, app.settings.push_pace);
                Ok(())
            }
            Err(failure) => Err(failure),
        }
    };
    match counted.await {
        Ok(()) => refused,
        Err(failure) => failure.into(),
    }
}

/// Keeps a request a client pushes, and gives back its reference.
///
/// # Errors
///
/// Returns the refusal in the words of RFC 6749 and RFC 9126: the request
/// is told why the authorization endpoint would refuse it, the client why
/// it may not push it.
pub async fn push_authorization_request(
    app: &App,
    realm: &str,
    request: PushRequest<'_>,
) -> Result<PushedReference, OAuthFailure> {
    let PushRequest {
        parameters: form,
        claimed,
        proof,
    } = request;
    // A reference is never pushed in place of a request (RFC 9126, section 2.1).
    if form.request_uri.is_some_and(|asked| !asked.is_empty()) {
        return Err(ErrorCode::RequestInvalid.into());
    }
    // Named in the form, the client it authenticates as (RFC 9126, section 2.1).
    let named = form.client_id.filter(|named| !named.is_empty());
    if named.is_none() || claimed.is_some_and(|claimed| Some(claimed) != named) {
        return Err(ErrorCode::RequestInvalid.into());
    }
    let proof = read_client_proof(proof)?;
    if matches!(proof, ClientProof::Nothing) {
        return Err(ErrorCode::ClientAuthenticationFailed.into());
    }
    let (realm, scope) = resolve_realm(app, realm).await?;
    let issuer = name_issuer(&app.settings, &realm);
    let (client, kept, work) =
        authenticate_client_with_proof(app, scope, claimed.or(named), proof, &issuer).await?;
    let paced_as = Pusher {
        scope,
        client: client.id,
        self_registered: client.self_registered,
    };
    let pace = app.settings.push_pace;
    if !app
        .push_pace
        .pass_push(paced_as, pace, app.clock.read_monotonic())
    {
        return Err(ErrorCode::PushesTooFrequent.into());
    }
    let client_id = client.client_id.clone();
    let (work, judged) =
        judge_push(app, (scope, &issuer), realm, (client, kept), work, &form).await;
    let mut pushed = match judged {
        Ok(pushed) => pushed,
        Err(Refused::Failed(failure)) => return Err(failure),
        Err(Refused::Counted(refused)) => {
            return Err(count_refused_push(app, paced_as, &client_id, work, refused).await);
        }
    };
    let mut drawn = [0_u8; REFERENCE_BYTES];
    app.random
        .fill(&mut drawn)
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    let reference = URL_SAFE_NO_PAD.encode(drawn);
    pushed.reference_digest = app.digester.sha256(reference.as_bytes());
    let mut work = match work {
        Some(work) => work,
        None => app.storage.begin(scope).await.map_err(Failure::from)?,
    };
    // Counted before anything is written: a client counted as many times as
    // it may writes nothing, and holds no row another push could remove.
    if let Err(failure) = admit_client_push(app, work.as_mut(), &client_id).await {
        if failure.code == ErrorCode::PushesTooFrequent {
            app.push_pace.give_back_realm(paced_as, pace);
        }
        return Err(failure.into());
    }
    work.insert_pushed_request(&pushed, app.now())
        .await
        .map_err(Failure::from)?;
    work.commit().await.map_err(Failure::from)?;
    Ok(PushedReference {
        request_uri: format!("{PUSHED_REFERENCE_PREFIX}{reference}"),
        expires_in: PUSHED_LIFETIME.whole_seconds(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration as Elapsed;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use super::{
        PUSHED_REFERENCE_PREFIX, PushRequest, PushedReference, push_authorization_request,
    };
    use crate::app::App;
    use crate::authz::capability::Capability;
    use crate::clients::assertion::ASSERTION_TYPE;
    use crate::clients::authenticate::{PresentedProof, PresentedSecret};
    use crate::clients::register::NewClient;
    use crate::clients::subject::WantedSubject;
    use crate::clients::{AssertionAlgorithm, ClientAuthMethod};
    use crate::error::ErrorCode;
    use crate::features::Features;
    use crate::login::manage::end_person_session;
    use crate::login::policy::{SecondFactorRule, SignInPolicy};
    use crate::oidc::authorize::{
        Authorization, AuthorizationParameters, AuthorizationRefusal, SignInAnswer, TypedSignIn,
        begin_authorization, finish_sign_in,
    };
    use crate::oidc::code::KeptRequest;
    use crate::oidc::errors::{OAuthError, OAuthFailure};
    use crate::oidc::response::ResponseType;
    use crate::oidc::scenario::{CALLBACK, ISSUER, PASSWORD, Scenario, VERIFIER};
    use crate::ports::random::{Random, RandomUnavailable};
    use crate::ports::storage::StorageUnavailable;
    use crate::secret::Secret;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{
        CodeFlow, check_and_register_client, create_application, create_person, run_code_flow,
        sign_client_assertion,
    };

    struct Pushing {
        scenario: Scenario,
        /// The secret of `portal`, a confidential application.
        secret: Secret,
        challenge: String,
    }

    fn start() -> Pushing {
        let scenario = Scenario::start();
        let (app, scope) = (&scenario.app, scenario.scope);
        let secret = complete(create_application(app, scope, "portal", CALLBACK, false));
        let challenge = URL_SAFE_NO_PAD.encode(app.digester.sha256(VERIFIER.as_bytes()));
        Pushing {
            secret: secret.expect("a secret"),
            scenario,
            challenge,
        }
    }

    fn present(secret: &Secret) -> PresentedProof<'static> {
        PresentedProof {
            secret: Some(PresentedSecret::Basic(Secret::new(
                secret.expose().to_vec(),
            ))),
            ..PresentedProof::default()
        }
    }

    /// What a refusal says, pushed or sent: the error the client is told,
    /// the code of the page a person is shown, or that it was served.
    fn name_outcome(begun: Result<Authorization, AuthorizationRefusal>) -> String {
        match begun {
            Ok(_) => "served".to_owned(),
            Err(AuthorizationRefusal::Shown(failure)) => failure.code.slug().to_owned(),
            Err(AuthorizationRefusal::Returned { response }) => response
                .read_parameter("error")
                .unwrap_or_default()
                .to_owned(),
        }
    }

    fn read_kept<'a>(kept: &'a KeptRequest, client_id: &'a str) -> AuthorizationParameters<'a> {
        AuthorizationParameters {
            response_type: kept.read("response_type"),
            client_id: Some(client_id),
            redirect_uri: kept.read("redirect_uri"),
            scope: kept.read("scope"),
            state: kept.read("state"),
            nonce: kept.read("nonce"),
            code_challenge: kept.read("code_challenge"),
            code_challenge_method: kept.read("code_challenge_method"),
            response_mode: kept.read("response_mode"),
            prompt: kept.read("prompt"),
            max_age: kept.read("max_age"),
            claims: kept.read("claims"),
            ..AuthorizationParameters::default()
        }
    }

    impl Pushing {
        fn app(&self) -> &App {
            &self.scenario.app
        }

        fn form(&self) -> AuthorizationParameters<'_> {
            AuthorizationParameters {
                response_type: Some("code"),
                client_id: Some("portal"),
                redirect_uri: Some(CALLBACK),
                scope: Some("openid"),
                state: Some("a-state"),
                nonce: Some("a-nonce"),
                code_challenge: Some(&self.challenge),
                code_challenge_method: Some("S256"),
                ..AuthorizationParameters::default()
            }
        }

        fn push_with(
            &self,
            claimed: &str,
            proof: PresentedProof<'_>,
            form: &AuthorizationParameters<'_>,
        ) -> Result<PushedReference, OAuthFailure> {
            let request = PushRequest {
                parameters: *form,
                claimed: Some(claimed),
                proof,
            };
            complete(push_authorization_request(self.app(), "acme", request))
        }

        fn push(
            &self,
            form: &AuthorizationParameters<'_>,
        ) -> Result<PushedReference, OAuthFailure> {
            self.push_with("portal", present(&self.secret), form)
        }

        fn authorize(&self, client_id: Option<&str>, request_uri: &str) -> String {
            let query = AuthorizationParameters {
                client_id,
                request_uri: Some(request_uri),
                ..AuthorizationParameters::default()
            };
            name_outcome(complete(begin_authorization(
                self.app(),
                "acme",
                query,
                None,
            )))
        }

        fn send(&self, query: &AuthorizationParameters<'_>) -> String {
            name_outcome(complete(begin_authorization(
                self.app(),
                "acme",
                *query,
                None,
            )))
        }

        fn advance(&self, by: Elapsed) {
            self.scenario.clock.advance(by);
        }

        /// `signer`, which proves itself and signs its requests with its
        /// secret, and its secret.
        fn register_signer(&self, require_signed: bool) -> Secret {
            let (scopes, callbacks) = (["openid".to_owned()], [CALLBACK.to_owned()]);
            let mut work = complete(self.app().storage.begin(self.scenario.scope)).expect("a unit");
            let wanted = NewClient {
                client_id: "signer",
                name: "signer",
                scopes: &scopes,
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
                require_signed_request_object: require_signed,
                require_pkce: true,
                require_pushed_authorization_requests: false,
                created_by: None,
                subject: WantedSubject::Public,
            };
            let (_, secret) =
                complete(check_and_register_client(self.app(), work.as_mut(), wanted))
                    .expect("a client that signs");
            complete(work.commit()).expect("a commit");
            secret.expect("a secret")
        }

        /// A request object of `signer`, signed with `secret`, with each of
        /// `changes` written in it.
        fn sign_object(&self, secret: &Secret, changes: &Value) -> String {
            let mut claims = json!({
                "iss": "signer",
                "aud": ISSUER,
                "exp": self.app().now().unix_timestamp() + 60,
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid",
                "state": "signed-state",
                "nonce": "n-1",
                "code_challenge": self.challenge,
                "code_challenge_method": "S256",
            });
            for (name, value) in changes.as_object().expect("changes") {
                claims[name] = value.clone();
            }
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let tag = self.app().digester.hmac_sha256(secret, input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(tag.expect("a tag")))
        }

        /// Pushes `form` as the client it names, by an assertion of `signer`
        /// for `audience`.
        fn push_signed(
            &self,
            secret: &Secret,
            audience: &str,
            jti: &str,
            form: &AuthorizationParameters<'_>,
        ) -> Result<PushedReference, OAuthFailure> {
            let assertion = sign_client_assertion(self.app(), "signer", secret, audience, jti);
            let proof = PresentedProof {
                secret: None,
                assertion_type: Some(ASSERTION_TYPE),
                assertion: Some(&assertion),
            };
            self.push_with(form.client_id.expect("a client named"), proof, form)
        }
    }

    #[test]
    fn a_reference_serves_once_its_own_client_and_no_longer_than_a_minute() {
        let pushing = start();
        let storage = &pushing.scenario.storage;
        let read = || (storage.count_client_reads(), storage.count_units_of_work());
        let (clients, units) = read();
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        let expired = ErrorCode::AuthorizationRequestExpired.slug();

        assert_eq!(read(), (clients + 1, units + 1), "one read, one unit");

        assert_eq!(pushed.expires_in, 60);
        assert_eq!(pushed.request_uri.len(), 77);
        assert!(pushed.request_uri.starts_with(PUSHED_REFERENCE_PREFIX));
        let asked = pushed.request_uri.as_str();
        assert_eq!(
            pushing.authorize(Some("webapp"), asked),
            expired,
            "of another client"
        );
        assert_eq!(pushing.authorize(Some("portal"), asked), "served");
        assert_eq!(
            pushing.authorize(Some("portal"), asked),
            expired,
            "served once"
        );
        let later = pushing.push(&pushing.form()).expect("a reference");
        pushing.advance(Elapsed::from_secs(61));
        assert_eq!(
            pushing.authorize(Some("portal"), &later.request_uri),
            expired
        );
    }

    #[test]
    fn a_pushed_request_is_answered_as_pushed_whatever_its_query_says_and_however_long_its_sign_in()
    {
        let pushing = start();
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        let query = AuthorizationParameters {
            client_id: Some("portal"),
            request_uri: Some(&pushed.request_uri),
            redirect_uri: Some("https://elsewhere.example.org/callback"),
            response_type: Some("token"),
            state: Some("another"),
            scope: Some("openid email"),
            ..AuthorizationParameters::default()
        };
        let begun = complete(begin_authorization(pushing.app(), "acme", query, None));
        let Ok(Authorization::SignInRequired {
            request,
            browser_secret,
        }) = begun
        else {
            panic!("a person without a session signs in first");
        };
        pushing.advance(Elapsed::from_mins(5));
        let typed = TypedSignIn {
            answer: SignInAnswer::Password {
                name: "ada",
                password: Secret::new(PASSWORD.as_bytes().to_vec()),
            },
            caller: None,
            known_browsers: &[],
        };
        let answer = complete(finish_sign_in(
            pushing.app(),
            "acme",
            request,
            &browser_secret,
            typed,
        ))
        .expect("a signed-in person")
        .into_finished()
        .expect("an answer")
        .response;

        let location = answer.write_location().expect("an answer in the address");
        assert!(location.starts_with(&format!("{CALLBACK}?")), "{location}");
        assert_eq!(answer.read_parameter("state"), Some("a-state"));
        assert!(answer.read_parameter("code").is_some());
    }

    #[test]
    fn a_reference_this_endpoint_did_not_write_shows_the_expired_page_and_opens_no_unit() {
        let pushing = start();
        let expired = ErrorCode::AuthorizationRequestExpired.slug();
        let drawn = "A".repeat(43);
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        let storage = &pushing.scenario.storage;

        for (client_id, asked) in [
            (Some("portal"), PUSHED_REFERENCE_PREFIX.to_owned()),
            (
                Some("portal"),
                format!("{PUSHED_REFERENCE_PREFIX}{}", &drawn[..42]),
            ),
            (Some("portal"), format!("{PUSHED_REFERENCE_PREFIX}{drawn}A")),
            (
                Some("portal"),
                format!("{PUSHED_REFERENCE_PREFIX}{}+", &drawn[..42]),
            ),
            (None, pushed.request_uri.clone()),
        ] {
            let units = storage.count_units_of_work();
            assert_eq!(pushing.authorize(client_id, &asked), expired, "{asked}");
            assert_eq!(storage.count_units_of_work(), units, "{asked}");
        }
        assert_eq!(
            pushing.authorize(Some("portal"), &pushed.request_uri),
            "served"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of refusals, each pushed and sent"
    )]
    fn a_request_is_refused_alike_pushed_and_sent_and_each_refusal_pushed_is_counted() {
        let pushing = start();
        let storage = &pushing.scenario.storage;
        let state = "s".repeat(1_000);
        let elsewhere = "https://elsewhere.example.org/callback";
        let base = pushing.form();
        let cases = [
            (
                AuthorizationParameters {
                    redirect_uri: Some(elsewhere),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    response_type: Some("code bogus"),
                    ..base
                },
                "unsupported_response_type",
            ),
            (
                AuthorizationParameters {
                    response_mode: Some("fragment"),
                    ..base
                },
                "unsupported_response_mode",
            ),
            (
                AuthorizationParameters {
                    code_challenge_method: Some("plain"),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    code_challenge: None,
                    code_challenge_method: None,
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    scope: Some("openid invoices:read"),
                    ..base
                },
                "invalid_scope",
            ),
            (
                AuthorizationParameters {
                    claims: Some("{"),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    state: Some(&state),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    state: Some("a\u{7}"),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    prompt: Some("none login"),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    max_age: Some("ten"),
                    ..base
                },
                "invalid_request",
            ),
        ];

        for (form, error) in cases {
            let attempts = storage.count_recorded_attempts();
            let refused = pushing.push(&form).expect_err("a refusal");
            assert_eq!(
                refused.error.name(),
                error,
                "{form:?}",
                form = form.redirect_uri
            );
            assert_eq!(
                storage.count_recorded_attempts(),
                attempts + 1,
                "counted: {error}"
            );
            pushing.advance(Elapsed::from_secs(1));
            let sent = pushing.send(&form);
            if form.redirect_uri == Some(elsewhere) {
                assert_eq!(sent, ErrorCode::RedirectUriMismatch.slug());
            } else {
                assert_eq!(sent, error);
            }
        }
        assert_eq!(storage.count_pushed_requests(), 0);
        storage.rewrite_client("portal", |client| {
            client.response_types.push(ResponseType::CodeIdToken);
        });
        let hybrid = |scope, nonce| AuthorizationParameters {
            response_type: Some("code id_token"),
            scope: Some(scope),
            nonce,
            ..base
        };
        for form in [hybrid("profile", Some("a-nonce")), hybrid("openid", None)] {
            let attempts = storage.count_recorded_attempts();
            let refused = pushing.push(&form).expect_err("no identity token");
            assert_eq!(refused.error, OAuthError::InvalidRequest);
            assert_eq!(storage.count_recorded_attempts(), attempts + 1);
            assert_eq!(pushing.send(&form), "invalid_request");
            pushing.advance(Elapsed::from_secs(1));
        }
        // A client with no right to a code is told so here, and shown the page there.
        storage.rewrite_client("portal", |client| client.allows_authorization_code = false);
        let refused = pushing.push(&pushing.form()).expect_err("no code");
        assert_eq!(refused.error, OAuthError::UnauthorizedClient);
        assert_eq!(
            pushing.send(&pushing.form()),
            ErrorCode::ClientNotFound.slug()
        );
        storage.rewrite_client("portal", |client| {
            client.allows_authorization_code = true;
            client.require_signed_request_object = true;
        });
        let refused = pushing.push(&pushing.form()).expect_err("an object owed");
        assert_eq!(refused.error, OAuthError::InvalidRequest);
        assert_eq!(pushing.send(&pushing.form()), "invalid_request");
        storage.disable_client("portal");
        let refused = pushing
            .push(&pushing.form())
            .expect_err("a disabled client");
        assert_eq!(refused.error, OAuthError::InvalidClient);
    }

    #[test]
    fn a_pushed_request_is_kept_as_judged_in_strings_and_judged_again_is_kept_the_same() {
        let pushing = start();
        let storage = &pushing.scenario.storage;
        let (long_age, claims) = (
            "9".repeat(40),
            r#"{ "id_token": { "auth_time": { "essential": true } } }"#,
        );
        let spaced = format!("code{}", " ".repeat(16_000));
        for response_type in ["code code code", spaced.as_str()] {
            let form = AuthorizationParameters {
                response_type: Some(response_type),
                scope: Some("openid  openid profile openid"),
                prompt: Some("login select_account login consent"),
                max_age: Some(&long_age),
                response_mode: Some("query"),
                claims: Some(claims),
                ..pushing.form()
            };
            pushing.push(&form).expect("a reference");
        }
        let kept: Vec<KeptRequest> = storage
            .read_pushed_requests()
            .into_iter()
            .map(|pushed| pushed.kept)
            .collect();

        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0], kept[1], "one judgment, one form");
        let written = kept[0].write_document();
        let members = written.as_object().expect("an object");
        assert!(members.values().all(Value::is_string), "{written}");
        assert_eq!(
            written,
            json!({
                "response_type": "code",
                "redirect_uri": CALLBACK,
                "scope": "openid profile",
                "state": "a-state",
                "nonce": "a-nonce",
                "code_challenge": pushing.challenge,
                "code_challenge_method": "S256",
                "response_mode": "query",
                "prompt": "login consent",
                "max_age": i64::MAX.to_string(),
                "claims": claims,
            })
        );
        pushing.advance(Elapsed::from_secs(1));
        pushing
            .push(&read_kept(&kept[0], "portal"))
            .expect("a reference");
        let again = storage.read_pushed_requests();
        assert!(
            again.iter().all(|pushed| pushed.kept == kept[0]),
            "a fixed point"
        );
    }

    #[test]
    fn a_kept_request_longer_than_its_bound_is_refused_and_counted() {
        let pushing = start();
        let storage = &pushing.scenario.storage;
        let scopes: Vec<String> = (0..300).map(|scope| format!("{scope:0>60}")).collect();
        let allowed = scopes.clone();
        storage.rewrite_client("portal", move |client| client.scopes.clone_from(&allowed));
        let asked = scopes.join(" ");
        let attempts = storage.count_recorded_attempts();

        let refused = pushing
            .push(&AuthorizationParameters {
                scope: Some(&asked),
                ..pushing.form()
            })
            .expect_err("too long");

        assert_eq!(refused.error, OAuthError::InvalidRequest);
        assert_eq!(storage.count_recorded_attempts(), attempts + 1);
        assert_eq!(storage.count_pushed_requests(), 0);
    }

    #[test]
    fn a_request_at_the_bound_of_each_value_a_judgment_bounds_is_kept() {
        use crate::claims::request::MAX_CLAIMS_PARAMETER_BYTES;

        let pushing = start();
        let storage = &pushing.scenario.storage;
        let callback = format!("{CALLBACK}/{}", "c".repeat(2_000 - CALLBACK.len() - 1));
        let registered = callback.clone();
        storage.rewrite_client("portal", move |client| {
            client.redirect_uris.push(registered.clone());
        });
        let (state, nonce) = ("s".repeat(512), "n".repeat(512));
        let named = "n".repeat(MAX_CLAIMS_PARAMETER_BYTES - 24);
        let claims = format!(r#"{{"userinfo": {{"{named}": null}}}}"#);
        let form = AuthorizationParameters {
            redirect_uri: Some(&callback),
            state: Some(&state),
            nonce: Some(&nonce),
            claims: Some(&claims),
            ..pushing.form()
        };

        pushing.push(&form).expect("a reference");

        assert_eq!(storage.count_pushed_requests(), 1);
    }

    #[test]
    fn a_hint_pushed_is_kept_as_the_person_it_names_and_answered_by_her_session_alone() {
        let pushing = start();
        let (app, storage) = (pushing.app(), &pushing.scenario.storage);
        complete(create_person(app, pushing.scenario.scope, "bob", PASSWORD));
        let flow = |client_id, client_secret, username| CodeFlow {
            realm: "acme",
            client_id,
            client_secret,
            redirect_uri: CALLBACK,
            scope: "openid",
            username,
            password: PASSWORD,
        };
        let secret = Some(&pushing.secret);
        let ada = complete(run_code_flow(app, flow("portal", secret, "ada")));
        let of_ada = ada.tokens.id_token.expect("an identity token");
        let bob = complete(run_code_flow(app, flow("webapp", None, "bob")));
        let of_webapp = pushing.scenario.sign_in("openid").tokens.id_token;
        let hinted = |hint| AuthorizationParameters {
            prompt: Some("none"),
            id_token_hint: Some(hint),
            ..pushing.form()
        };
        let begin = |request_uri: &str, ticket| {
            let query = AuthorizationParameters {
                client_id: Some("portal"),
                request_uri: Some(request_uri),
                ..AuthorizationParameters::default()
            };
            complete(begin_authorization(app, "acme", query, Some(ticket)))
        };

        let pushed = pushing.push(&hinted(&of_ada)).expect("a reference");
        let kept = storage.read_pushed_requests().remove(0).kept;
        assert!(kept.read("expected_subject").is_some());
        let written = kept.write_document().to_string();
        assert!(!written.contains(&of_ada), "{written}");
        let Err(AuthorizationRefusal::Returned { response }) =
            begin(&pushed.request_uri, &bob.ticket)
        else {
            panic!("the session of bob does not answer for ada");
        };
        assert_eq!(response.read_parameter("error"), Some("login_required"));
        assert_eq!(response.read_parameter("code"), None);
        let pushed = pushing.push(&hinted(&of_ada)).expect("a reference");
        let keys = storage.count_signing_key_reads();
        let served = begin(&pushed.request_uri, &ada.ticket);
        assert!(matches!(served, Ok(Authorization::Granted { .. })));
        assert_eq!(storage.count_signing_key_reads(), keys, "read at the push");
        let of_webapp = of_webapp.expect("an identity token");
        let attempts = storage.count_recorded_attempts();
        let refused = pushing.push(&hinted(&of_webapp)).expect_err("not ours");
        assert_eq!(refused.error, OAuthError::InvalidRequest);
        assert_eq!(storage.count_recorded_attempts(), attempts + 1);
        assert_eq!(pushing.send(&hinted(&of_webapp)), "invalid_request");
    }

    #[test]
    fn a_pushed_request_is_held_to_the_age_of_its_realm_and_answers_name_a_watched_client() {
        let mut pushing = start();
        let served = Features::read("+session-management", &pushing.app().settings.public_origin);
        pushing.scenario.app.features = served.expect("a capability");
        let scenario = &pushing.scenario;
        scenario.storage.rewrite_client("portal", |client| {
            client.session_origins = Some(vec!["https://app.example.org".to_owned()]);
        });
        let ticket = scenario.sign_in("openid").ticket;
        let aged = SignInPolicy::from_seconds(SecondFactorRule::Optional, Some(300));
        scenario.ask_sign_in_policy(aged);
        let silent = AuthorizationParameters {
            prompt: Some("none"),
            ..pushing.form()
        };

        for (waited, error) in [(0, None), (300, Some("login_required"))] {
            pushing.advance(Elapsed::from_secs(waited));
            let pushed = pushing.push(&silent).expect("a reference");
            let query = AuthorizationParameters {
                client_id: Some("portal"),
                request_uri: Some(&pushed.request_uri),
                ..AuthorizationParameters::default()
            };
            let begun = begin_authorization(pushing.app(), "acme", query, Some(&ticket));
            let (Ok(Authorization::Granted { response })
            | Err(AuthorizationRefusal::Returned { response })) = complete(begun)
            else {
                panic!("told without a page");
            };
            assert_eq!(response.read_parameter("error"), error);
            assert!(response.session_recipient().is_some(), "{error:?}");
        }
    }

    /// The session is judged as the browser arrives: one an administrator
    /// asked to end since the push answers nothing, its row still to end.
    #[test]
    fn a_pushed_request_is_not_answered_by_a_session_asked_to_end_since() {
        let pushing = start();
        let (app, scenario) = (pushing.app(), &pushing.scenario);
        let (ada, storage) = (scenario.find_ada(), &scenario.storage);
        let ticket = scenario.sign_in("openid").ticket;
        let operator = scenario.name_operator(&[Capability::UserWrite]);
        let silent = AuthorizationParameters {
            prompt: Some("none"),
            ..pushing.form()
        };
        let pushed = [silent, pushing.form()].map(|form| pushing.push(&form).expect("a push"));
        storage.fail_marked_endings(&[StorageUnavailable::Unreachable]);
        let ending = end_person_session(app, &operator, ada, ticket.session);
        complete(ending).expect("the end accepted");
        assert_eq!(storage.count_active_sessions(ada), 1, "left to its end");

        let [silent, shown] = pushed.map(|pushed| {
            let query = AuthorizationParameters {
                client_id: Some("portal"),
                request_uri: Some(&pushed.request_uri),
                ..AuthorizationParameters::default()
            };
            complete(begin_authorization(app, "acme", query, Some(&ticket)))
        });

        assert_eq!(name_outcome(silent), "login_required");
        assert!(matches!(shown, Ok(Authorization::SignInRequired { .. })));
    }

    #[test]
    fn a_push_names_and_proves_its_client_as_the_form_says_before_anything_is_read() {
        let pushing = start();
        let storage = &pushing.scenario.storage;
        let units = storage.count_units_of_work();
        for realm in ["acme", "nowhere"] {
            let request = PushRequest {
                parameters: pushing.form(),
                claimed: Some("portal"),
                proof: PresentedProof::default(),
            };
            let refused = complete(push_authorization_request(pushing.app(), realm, request));
            assert_eq!(
                refused.expect_err("no proof").error,
                OAuthError::InvalidClient
            );
        }
        assert_eq!(
            storage.count_units_of_work(),
            units,
            "nothing read without a proof"
        );
        let wrong = Secret::new(b"not the secret".to_vec());
        let named = |client_id| AuthorizationParameters {
            client_id,
            ..pushing.form()
        };
        let refused = |claimed: &str, secret: &Secret, form| {
            pushing
                .push_with(claimed, present(secret), &form)
                .expect_err("a refusal")
                .error
        };
        assert_eq!(
            refused("portal", &wrong, named(Some("portal"))),
            OAuthError::InvalidClient
        );
        assert_eq!(
            refused("webapp", &pushing.secret, named(Some("webapp"))),
            OAuthError::InvalidClient
        );
        assert_eq!(
            refused("portal", &pushing.secret, named(Some("billing"))),
            OAuthError::InvalidRequest
        );
        assert_eq!(
            refused("portal", &pushing.secret, named(None)),
            OAuthError::InvalidRequest
        );
        let referenced = AuthorizationParameters {
            request_uri: Some("https://app.example.org/request"),
            ..pushing.form()
        };
        assert_eq!(
            refused("portal", &pushing.secret, referenced),
            OAuthError::InvalidRequest
        );
        let empty_reference = AuthorizationParameters {
            request_uri: Some(""),
            ..pushing.form()
        };
        assert!(
            pushing.push(&empty_reference).is_ok(),
            "a parameter without a value"
        );
    }

    #[test]
    fn a_client_that_signs_pushes_its_object_alone_and_it_serves_while_its_algorithm_stands() {
        let pushing = start();
        let secret = pushing.register_signer(false);
        let object = pushing.sign_object(&secret, &json!({}));
        let with = |beside: AuthorizationParameters<'static>| AuthorizationParameters {
            client_id: Some("signer"),
            request: Some(&object),
            ..beside
        };
        let alone = AuthorizationParameters::default();
        let elsewhere = AuthorizationParameters {
            redirect_uri: Some("https://elsewhere.example.org/callback"),
            ..alone
        };

        let storage = &pushing.scenario.storage;
        let reads = storage.count_client_reads();
        let first = pushing.push_signed(&secret, ISSUER, "j-1", &with(elsewhere));
        let first = first.expect("the form beside the object passed over");
        assert_eq!(storage.count_client_reads(), reads + 1, "one read");
        let kept = storage.read_pushed_requests();
        assert_eq!(kept[0].signed_with, Some(AssertionAlgorithm::Hs256));
        assert_eq!(kept[0].kept.read("state"), Some("signed-state"));
        assert_eq!(kept[0].kept.read("redirect_uri"), Some(CALLBACK));
        let audience = format!("{ISSUER}/oauth2/par");
        let refused = pushing.push_signed(&secret, &audience, "j-2", &with(alone));
        assert_eq!(
            refused.expect_err("another audience").error,
            OAuthError::InvalidClient
        );
        let refused = pushing.push_signed(&secret, ISSUER, "j-6", &pushing.form());
        assert_eq!(
            refused.expect_err("the form of portal").error,
            OAuthError::InvalidClient
        );
        let token = crate::oidc::token::TokenRequest {
            grant_type: Some("authorization_code"),
            code: Some("a-code"),
            redirect_uri: Some(CALLBACK),
            client_assertion_type: Some(ASSERTION_TYPE),
            client_assertion: Some(&sign_client_assertion(
                pushing.app(),
                "signer",
                &secret,
                ISSUER,
                "j-1",
            )),
            ..crate::oidc::token::TokenRequest::default()
        };
        let replayed = complete(crate::oidc::token::grant_token(
            pushing.app(),
            "acme",
            token,
        ));
        assert_eq!(
            replayed.err().map(|failure| failure.error),
            Some(OAuthError::InvalidClient)
        );
        let other_type = AuthorizationParameters {
            response_type: Some("token"),
            ..alone
        };
        let refused = pushing.push_signed(&secret, ISSUER, "j-3", &with(other_type));
        assert_eq!(
            refused.expect_err("said otherwise").error,
            OAuthError::InvalidRequestObject
        );

        storage.rewrite_client("signer", |client| {
            client.require_signed_request_object = true;
        });
        assert_eq!(
            pushing.authorize(Some("signer"), &first.request_uri),
            "served"
        );
        let stated = AuthorizationParameters {
            state: Some("beside"),
            ..alone
        };
        let refused = pushing.push_signed(&secret, ISSUER, "j-4", &with(stated));
        assert_eq!(
            refused.expect_err("a parameter beside").error,
            OAuthError::InvalidRequest
        );
        for require_signed in [true, false] {
            pushing.advance(Elapsed::from_secs(1));
            let jti = format!("j-5-{require_signed}");
            let pushed = pushing.push_signed(&secret, ISSUER, &jti, &with(alone));
            let pushed = pushed.expect("an object alone");
            storage.rewrite_client("signer", |client| {
                client.request_object_signing_alg = AssertionAlgorithm::parse("ES256");
                client.require_signed_request_object = require_signed;
            });
            let refused = pushing.authorize(Some("signer"), &pushed.request_uri);
            assert_eq!(
                refused, "invalid_request_object",
                "required: {require_signed}"
            );
            storage.rewrite_client("signer", |client| {
                client.request_object_signing_alg = Some(AssertionAlgorithm::Hs256);
            });
        }
    }

    #[test]
    fn the_key_of_an_object_is_read_apart_and_the_client_believed_as_read_again_after() {
        use crate::ports::crypto::SignatureAlgorithm;
        use crate::ports::documents::DocumentFailure;
        use crate::testkit::documents::PublishingClients;

        const KEYS: &str = "https://keys.saffui.github.io/jwks";
        let mut pushing = start();
        let storage = Arc::clone(&pushing.scenario.storage);
        let published = Arc::new(PublishingClients::watching(Arc::clone(&storage)));
        pushing.scenario.app.documents = published.clone();
        let app = pushing.app();
        let es256 = SignatureAlgorithm::Es256;
        let [proving, signing, later] = [(); 3]
            .map(|()| complete(app.signer.generate_key(es256, Box::new(()))).expect("a key"));
        storage.rewrite_client("portal", |client| {
            client.auth_method = ClientAuthMethod::PrivateKeyJwt;
            client.jwks_uri = Some(KEYS.to_owned());
            client.auth_signing_alg = AssertionAlgorithm::parse("ES256");
            client.request_object_signing_alg = client.auth_signing_alg;
        });
        let sign = |key: &crate::ports::crypto::GeneratedSigningKey, claims: Value| {
            let header = json!({ "alg": "ES256", "kid": key.key_id });
            let input = [header, claims].map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
            let input = input.join(".");
            let signature = app.signer.sign(es256, &key.private_key, input.as_bytes());
            format!(
                "{input}.{}",
                URL_SAFE_NO_PAD.encode(signature.expect("a signature"))
            )
        };
        let exp = app.now().unix_timestamp() + 120;
        let asked = json!({
            "iss": "portal", "aud": ISSUER, "exp": exp,
            "response_type": "code", "redirect_uri": CALLBACK, "scope": "openid",
            "code_challenge": pushing.challenge, "code_challenge_method": "S256",
        });
        let [object, signed_later] = [&signing, &later].map(|key| sign(key, asked.clone()));
        let push = |jti: &str, request: Option<&str>| {
            let claims =
                json!({ "iss": "portal", "sub": "portal", "aud": ISSUER, "jti": jti, "exp": exp });
            let assertion = sign(&proving, claims);
            let proof = PresentedProof {
                secret: None,
                assertion_type: Some(ASSERTION_TYPE),
                assertion: Some(&assertion),
            };
            let form = match request {
                Some(_) => AuthorizationParameters {
                    client_id: Some("portal"),
                    request,
                    ..AuthorizationParameters::default()
                },
                None => pushing.form(),
            };
            pushing.push_with("portal", proof, &form)
        };
        published.publish(
            KEYS,
            Ok(json!({ "keys": [proving.public_jwk] })
                .to_string()
                .into_bytes()),
        );
        push("j-1", None).expect("the key that proves it");
        pushing.advance(Elapsed::from_secs(31));
        let counts = || {
            (
                storage.count_recorded_attempts(),
                storage.count_pushed_requests(),
            )
        };
        let before = counts();
        published.publish(KEYS, Err(DocumentFailure::Busy));
        let busy = push("j-2", Some(&object)).expect_err("its keys out of reach");
        assert_eq!(busy.error, OAuthError::TemporarilyUnavailable);
        assert_eq!(counts(), before, "counted nowhere, kept nowhere");
        let both = json!({ "keys": [proving.public_jwk, signing.public_jwk] });
        published.publish(KEYS, Ok(both.to_string().into_bytes()));

        let held = Arc::clone(&storage);
        published.act_before_next_read(move || held.disable_client("portal"));
        let refused = push("j-3", Some(&object)).expect_err("disabled as its keys were read");
        assert_eq!(refused.error, OAuthError::InvalidClient);
        storage.rewrite_client("portal", |client| client.enabled = true);
        push("j-4", Some(&object)).expect("the key that signed the object");
        pushing.advance(Elapsed::from_secs(31));
        let both = json!({ "keys": [proving.public_jwk, later.public_jwk] });
        published.publish(KEYS, Ok(both.to_string().into_bytes()));
        let held = Arc::clone(&storage);
        published.act_before_next_read(move || {
            held.rewrite_client("portal", |client| client.redirect_uris.clear());
        });
        let refused = push("j-5", Some(&signed_later)).expect_err("its callback gone meanwhile");
        assert_eq!(refused.error, OAuthError::InvalidRequest);

        assert_eq!(
            published.list_read(),
            vec![(KEYS.to_owned(), 0); 4],
            "no unit open"
        );
        let kept = storage.read_pushed_requests();
        assert!(
            kept.iter()
                .any(|pushed| pushed.signed_with == AssertionAlgorithm::parse("ES256"))
        );
    }

    #[test]
    fn a_client_bound_to_push_is_refused_what_it_did_not_push_and_nothing_is_read_for_it() {
        use crate::testkit::documents::PublishingClients;

        let mut pushing = start();
        let storage = Arc::clone(&pushing.scenario.storage);
        let published = Arc::new(PublishingClients::watching(Arc::clone(&storage)));
        pushing.scenario.app.documents = published.clone();
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        storage.rewrite_client("portal", |client| {
            client.require_pushed_authorization_requests = true;
            client.jwks_uri = Some("https://keys.saffui.github.io/jwks".to_owned());
            client.request_object_signing_alg = AssertionAlgorithm::parse("ES256");
            client.request_uris = vec!["https://app.example.org/r".to_owned()];
        });
        // Read as far as costs nothing: its key would be looked for next.
        let exp = pushing.app().now().unix_timestamp() + 60;
        let [header, claims] = [
            json!({ "alg": "ES256", "kid": "k-1" }),
            json!({
                "iss": "portal", "aud": ISSUER, "exp": exp,
                "response_type": "code", "scope": "openid",
            }),
        ]
        .map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
        let object = format!("{header}.{claims}.c2ln");
        let caller = Some("203.0.113.7".parse().expect("an address"));
        let base = AuthorizationParameters {
            caller,
            ..pushing.form()
        };
        let elsewhere = "https://elsewhere.example.org/callback";
        let attempts = storage.count_recorded_attempts();

        for (query, refused) in [
            (base, "invalid_request"),
            (
                AuthorizationParameters {
                    request: Some(&object),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    request_uri: Some("https://app.example.org/r"),
                    ..base
                },
                "invalid_request",
            ),
            (
                AuthorizationParameters {
                    redirect_uri: Some(elsewhere),
                    ..base
                },
                ErrorCode::RequestInvalid.slug(),
            ),
        ] {
            let answered = pushing.send(&query);
            assert_eq!(published.list_read(), Vec::new(), "nothing read");
            assert_eq!(answered, refused);
        }
        assert_eq!(
            storage.count_recorded_attempts(),
            attempts,
            "no sign-in left waiting"
        );
        assert_eq!(
            pushing.authorize(Some("portal"), &pushed.request_uri),
            "served"
        );
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        storage.rewrite_client("portal", |client| {
            client.require_signed_request_object = true;
        });
        assert_eq!(
            pushing.authorize(Some("portal"), &pushed.request_uri),
            "invalid_request"
        );
    }

    /// The capabilities of a node that takes no pushed request.
    fn taking_no_push(app: &App) -> Features {
        Features::read("-par", &app.settings.public_origin).expect("a node that serves less")
    }

    #[test]
    fn a_client_bound_to_push_is_refused_whatever_the_node_serves_and_nothing_is_read_for_it() {
        use crate::testkit::documents::PublishingClients;

        let mut pushing = start();
        let storage = Arc::clone(&pushing.scenario.storage);
        let published = Arc::new(PublishingClients::watching(Arc::clone(&storage)));
        pushing.scenario.app.documents = published.clone();
        pushing.scenario.app.features = taking_no_push(pushing.app());
        storage.rewrite_client("portal", |client| {
            client.require_pushed_authorization_requests = true;
            client.jwks_uri = Some("https://keys.saffui.github.io/jwks".to_owned());
            client.request_object_signing_alg = AssertionAlgorithm::parse("ES256");
            client.request_uris = vec!["https://app.example.org/r".to_owned()];
        });
        // Read as far as costs nothing: its key would be looked for next.
        let exp = pushing.app().now().unix_timestamp() + 60;
        let [header, claims] = [
            json!({ "alg": "ES256", "kid": "k-1" }),
            json!({
                "iss": "portal", "aud": ISSUER, "exp": exp,
                "response_type": "code", "scope": "openid",
            }),
        ]
        .map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
        let object = format!("{header}.{claims}.c2ln");
        let base = AuthorizationParameters {
            caller: Some("203.0.113.7".parse().expect("an address")),
            ..pushing.form()
        };
        let attempts = storage.count_recorded_attempts();

        for query in [
            base,
            AuthorizationParameters {
                request: Some(&object),
                ..base
            },
            AuthorizationParameters {
                request_uri: Some("https://app.example.org/r"),
                ..base
            },
        ] {
            assert_eq!(
                pushing.send(&query),
                "invalid_request",
                "a node that takes no push does not lift the requirement"
            );
            assert_eq!(published.list_read(), Vec::new(), "nothing read");
        }
        assert_eq!(
            storage.count_recorded_attempts(),
            attempts,
            "no sign-in left waiting"
        );
    }

    #[test]
    fn a_reference_already_given_serves_once_on_a_node_that_takes_no_push() {
        let mut pushing = start();
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        pushing.scenario.app.features = taking_no_push(pushing.app());

        assert_eq!(
            pushing.authorize(Some("portal"), &pushed.request_uri),
            "served",
            "a browser that arrives with a reference another node gave signs in"
        );
        assert_eq!(
            pushing.authorize(Some("portal"), &pushed.request_uri),
            ErrorCode::AuthorizationRequestExpired.slug(),
            "and it serves that once"
        );
    }

    #[test]
    fn a_reference_of_a_client_made_again_under_its_identifier_shows_the_expired_page() {
        let pushing = start();
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        let scenario = &pushing.scenario;
        scenario.storage.remove_client("portal");
        complete(create_application(
            &scenario.app,
            scenario.scope,
            "portal",
            CALLBACK,
            false,
        ));

        let shown = pushing.authorize(Some("portal"), &pushed.request_uri);

        assert_eq!(shown, ErrorCode::AuthorizationRequestExpired.slug());
    }

    #[test]
    fn a_pushed_reference_that_leaves_a_sign_in_waiting_counts_its_caller_once() {
        let pushing = start();
        let storage = &pushing.scenario.storage;
        let pushed = pushing.push(&pushing.form()).expect("a reference");
        let attempts = storage.count_recorded_attempts();
        let query = AuthorizationParameters {
            client_id: Some("portal"),
            request_uri: Some(&pushed.request_uri),
            caller: Some("203.0.113.7".parse().expect("an address")),
            ..AuthorizationParameters::default()
        };

        assert_eq!(pushing.send(&query), "served");
        assert_eq!(storage.count_recorded_attempts(), attempts + 1);
    }

    #[test]
    fn a_failure_of_the_service_is_told_as_such_and_counted_nowhere() {
        struct BrokenRandom;
        impl Random for BrokenRandom {
            fn fill(&self, _buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
                Err(RandomUnavailable)
            }
        }
        let mut pushing = start();
        pushing.scenario.app.random = Arc::new(BrokenRandom);
        let attempts = pushing.scenario.storage.count_recorded_attempts();

        let failed = pushing
            .push(&pushing.form())
            .expect_err("no reference drawn");

        assert_eq!(failed.error, OAuthError::ServerError);
        assert_eq!(pushing.scenario.storage.count_recorded_attempts(), attempts);
        assert_eq!(pushing.scenario.storage.count_pushed_requests(), 0);
    }

    #[test]
    fn a_client_flooding_its_realm_passes_at_a_fifth_of_it_and_its_neighbour_at_its_own_pace() {
        let pushing = start();
        let (app, scope) = (pushing.app(), pushing.scenario.scope);
        let desk = complete(create_application(app, scope, "desk", CALLBACK, false));
        let desk = desk.expect("a secret");
        let desk_form = AuthorizationParameters {
            client_id: Some("desk"),
            ..pushing.form()
        };
        let (mut flooded, mut neighbour) = (0, 0);

        // From 0 s to 10 s, both included.
        for tick in 0..=1_000 {
            flooded += usize::from(pushing.push(&pushing.form()).is_ok());
            if tick % 100 == 0 {
                let desk_pushed = pushing.push_with("desk", present(&desk), &desk_form);
                neighbour += usize::from(desk_pushed.is_ok());
            }
            pushing.advance(Elapsed::from_millis(10));
        }

        assert_eq!((flooded, neighbour), (24, 11));
        assert_eq!(
            pushing.scenario.storage.count_recorded_attempts(),
            35,
            "a push its pace refuses is counted nowhere"
        );
    }

    #[test]
    fn a_client_at_its_full_counter_reaches_it_at_its_own_pace() {
        let mut pushing = start();
        pushing.scenario.app.settings.pushes_per_client = 1;
        let mut served = 0;

        for _ in 0..=1_000 {
            served += usize::from(pushing.push(&pushing.form()).is_ok());
            pushing.advance(Elapsed::from_millis(10));
        }

        assert_eq!(served, 1);
        assert_eq!(pushing.scenario.storage.count_recorded_attempts(), 24);
        assert_eq!(pushing.scenario.storage.count_pushed_inserts(), 1);
    }

    #[test]
    fn a_refusal_is_counted_as_a_reference_is_and_a_wrong_proof_is_not() {
        let mut pushing = start();
        pushing.scenario.app.settings.pushes_per_client = 3;
        let wrong = Secret::new(b"not the secret".to_vec());
        let elsewhere = AuthorizationParameters {
            redirect_uri: Some("https://elsewhere.example.org/callback"),
            ..pushing.form()
        };

        for _ in 0..50 {
            let refused = pushing.push_with("portal", present(&wrong), &pushing.form());
            assert_eq!(
                refused.expect_err("a wrong secret").error,
                OAuthError::InvalidClient
            );
        }
        pushing.push(&pushing.form()).expect("its pace whole");
        for _ in 0..2 {
            pushing.push(&elsewhere).expect_err("a refusal");
        }
        pushing.advance(Elapsed::from_secs(1));
        let full = pushing.push(&pushing.form()).expect_err("its counter full");
        assert_eq!(full.cause.code, ErrorCode::PushesTooFrequent);
        assert_eq!(full.error, OAuthError::TemporarilyUnavailable);
        let refused = pushing.push(&elsewhere).expect_err("judged first");
        assert_eq!(refused.error, OAuthError::InvalidRequest);
    }

    #[test]
    fn clients_their_counter_refuses_give_back_what_they_took_of_their_realm() {
        let mut pushing = start();
        pushing.scenario.app.settings.pushes_per_client = 2;
        let (app, scope) = (&pushing.scenario.app, pushing.scenario.scope);
        let names = ["c1", "c2", "c3", "c4", "c5"];
        let secrets: Vec<Secret> = names
            .iter()
            .map(|name| {
                complete(create_application(app, scope, name, CALLBACK, false)).expect("a secret")
            })
            .collect();

        // Their requests served, then refused.
        for redirect_uri in [CALLBACK, "https://elsewhere.example.org/callback"] {
            let mut served = Vec::new();
            for tick in 0..200 {
                for (name, secret) in names.iter().zip(&secrets) {
                    let form = AuthorizationParameters {
                        client_id: Some(name),
                        redirect_uri: Some(redirect_uri),
                        ..pushing.form()
                    };
                    let _ = pushing.push_with(name, present(secret), &form);
                }
                if tick >= 100 && tick % 50 == 0 {
                    served.push(pushing.push(&pushing.form()).is_ok());
                }
                pushing.advance(Elapsed::from_millis(100));
            }
            assert_eq!(served, vec![true, true], "{redirect_uri}");
            pushing.advance(Elapsed::from_mins(11));
        }
    }
}

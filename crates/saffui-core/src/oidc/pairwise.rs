//! How each endpoint tells a pairwise client who a person is, tried across
//! the flows, the logout, and what each path reads.
#![cfg(test)]

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use uuid::Uuid;

use super::authorize::{
    Authorization, AuthorizationParameters, AuthorizationRefusal, SignInAnswer, SignInStep,
    TypedSignIn, begin_authorization, finish_sign_in,
};
use super::introspect::introspect_token;
use super::logout::{ConfirmationCause, Logout, LogoutParameters, begin_logout};
use super::response::{AuthorizationResponse, ResponseType};
use super::scenario::{CALLBACK, PASSWORD, Scenario, VERIFIER};
use super::token::{TokenRequest, TokenResponse, grant_token};
use super::userinfo::read_user_info;
use crate::authz::admin::AdminCaller;
use crate::authz::admin::authorize_admin_call;
use crate::authz::capability::Capability;
use crate::authz::decide::{DecisionRequest, decide};
use crate::authz::policy::{Combine, Effect, NewPolicy, create_policy};
use crate::clients::authenticate::{PresentedProof, PresentedSecret};
use crate::clients::manage::create_client;
use crate::clients::register::NewClient;
use crate::clients::subject::{SeenBy, SubjectType, WantedSubject};
use crate::error::{ErrorCode, Failure};
use crate::events::backchannel::deferred::write_deferred_notices;
use crate::login::session::{MOST_BROWSER_SESSIONS, SessionTicket};
use crate::ports::documents::RegistrationDocuments;
use crate::secret::Secret;
use crate::settings::PairwiseSubjects;
use crate::testkit::crypto::WeakSigner;
use crate::testkit::documents::PublishingClients;
use crate::testkit::drive::complete;
use crate::testkit::fixtures::create_administrator;
use crate::tokens::DEFAULT_ALGORITHM;
use crate::tokens::mint::{AccessTokenSubject, TokenSubject, mint_access_token, open_minting_key};

/// Where the sector `sector.saffui.github.io` lists the callback and
/// [`POSTED`].
pub(crate) const SECTOR_DOCUMENT: &str = "https://sector.saffui.github.io/redirects.json";

/// Where a client of that sector is posted its logout tokens.
pub(crate) const POSTED: &str = "https://rp.saffui.github.io/backchannel";

/// How a client made by [`Pairwise::register`] is told who a person is.
#[derive(Clone, Copy, Default)]
pub(crate) enum MadeSubject {
    #[default]
    Public,
    /// Pairwise, of the sector of the callback.
    OfTheCallback,
    /// Pairwise, of the sector of [`SECTOR_DOCUMENT`].
    OfTheDocument,
}

/// What a client is made with, beyond an application sent back to the
/// callback.
#[derive(Clone, Copy, Default)]
pub(crate) struct Made<'a> {
    pub(crate) subject: MadeSubject,
    pub(crate) consent: bool,
    /// Given a secret, which it proves itself with.
    pub(crate) confidential: bool,
    /// Sent back there too, beside the callback, and handed back a code alone.
    pub(crate) redirect: Option<&'a str>,
    pub(crate) backchannel: Option<&'a str>,
    pub(crate) frontchannel: Option<&'a str>,
}

/// What a request names of its person, and whether it asks for no page.
#[derive(Clone, Copy, Default)]
pub(crate) struct Named<'a> {
    pub(crate) hint: Option<&'a str>,
    pub(crate) claims: Option<&'a str>,
    pub(crate) prompt: Option<&'a str>,
}

/// The realm `acme` of [`Scenario`], where pairwise clients may be made.
pub(crate) struct Pairwise {
    pub(crate) scenario: Scenario,
    pub(crate) documents: Arc<PublishingClients>,
    operator: AdminCaller,
}

impl Pairwise {
    pub(crate) fn open() -> Self {
        let mut scenario = Scenario::start();
        scenario.app.settings.pairwise_subjects = PairwiseSubjects::Open;
        let documents = Arc::new(PublishingClients::default());
        let listed = json!([CALLBACK, POSTED]).to_string().into_bytes();
        documents.publish(SECTOR_DOCUMENT, Ok(listed));
        let reader = RegistrationDocuments::new(Arc::clone(&documents));
        scenario.app.registration_documents = Arc::new(reader);
        let held = [
            Capability::ClientWrite,
            Capability::EgressWrite,
            Capability::UserRead,
            Capability::PolicyWrite,
        ];
        let operator = scenario.name_operator(&held);
        Self {
            scenario,
            documents,
            operator,
        }
    }

    /// Makes the application `client_id`, handed back each response type,
    /// and allowed `openid`, `email` and `offline_access`. Returns its
    /// secret, when it is given one.
    pub(crate) fn register(&self, client_id: &str, made: Made<'_>) -> Option<Secret> {
        self.register_as(&self.operator, client_id, made)
            .expect("a client")
    }

    /// As [`Pairwise::register`], made by `caller`.
    pub(crate) fn register_as(
        &self,
        caller: &AdminCaller,
        client_id: &str,
        made: Made<'_>,
    ) -> Result<Option<Secret>, Failure> {
        let scopes = ["openid", "email", "offline_access"].map(str::to_owned);
        let mut callbacks = vec![CALLBACK.to_owned()];
        callbacks.extend(made.redirect.map(str::to_owned));
        let response_types = match made.redirect {
            Some(_) => &[ResponseType::Code][..],
            None => &ResponseType::ALL[..],
        };
        let subject = match made.subject {
            MadeSubject::Public => WantedSubject::Public,
            MadeSubject::OfTheCallback => WantedSubject::Pairwise {
                sector_identifier_uri: None,
            },
            MadeSubject::OfTheDocument => WantedSubject::Pairwise {
                sector_identifier_uri: Some(SECTOR_DOCUMENT),
            },
        };
        let wanted = NewClient {
            client_id,
            name: client_id,
            scopes: &scopes,
            capabilities: &[],
            redirect_uris: &callbacks,
            post_logout_redirect_uris: &[],
            frontchannel_logout_uri: made.frontchannel,
            backchannel_logout_uri: made.backchannel,
            response_types,
            public: !made.confidential,
            requires_consent: made.consent,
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
            subject,
            created_by: None,
        };
        complete(create_client(&self.scenario.app, caller, wanted)).map(|(_, secret)| secret)
    }

    /// Presents `request` to the token endpoint as `client_id`, with its
    /// secret.
    pub(crate) fn ask_token(
        &self,
        client_id: &str,
        secret: &Secret,
        request: &TokenRequest<'_>,
    ) -> TokenResponse {
        let request = TokenRequest {
            client_id: Some(client_id),
            client_secret: Some(PresentedSecret::Basic(copy(secret))),
            ..*request
        };
        complete(grant_token(&self.scenario.app, "acme", request)).expect("tokens")
    }

    /// What `client_id` is told of `token`, proving itself with its secret.
    pub(crate) fn introspect_as(&self, client_id: &str, secret: &Secret, token: &str) -> Value {
        let proof = PresentedProof {
            secret: Some(PresentedSecret::Basic(copy(secret))),
            ..PresentedProof::default()
        };
        let answer = introspect_token(
            &self.scenario.app,
            "acme",
            Some(client_id),
            proof,
            Some(token),
        );
        serde_json::to_value(complete(answer).expect("an answer")).expect("JSON")
    }

    /// Asks `client_id` for `response_type` in the session of `ticket`, or
    /// without one, with what `named` names of the person.
    pub(crate) fn authorize(
        &self,
        client_id: &str,
        response_type: &str,
        ticket: Option<&SessionTicket>,
        named: Named<'_>,
    ) -> Result<Authorization, AuthorizationRefusal> {
        let challenge =
            URL_SAFE_NO_PAD.encode(self.scenario.app.digester.sha256(VERIFIER.as_bytes()));
        let parameters = AuthorizationParameters {
            response_type: Some(response_type),
            client_id: Some(client_id),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            nonce: Some("a-nonce"),
            code_challenge: Some(&challenge),
            code_challenge_method: Some("S256"),
            prompt: named.prompt,
            id_token_hint: named.hint,
            claims: named.claims,
            ..AuthorizationParameters::default()
        };
        complete(begin_authorization(
            &self.scenario.app,
            "acme",
            parameters,
            ticket,
        ))
    }

    /// Asks `client_id` for `response_type` of a person without a session,
    /// with what `named` names of them, and signs `ada` in for it: what the
    /// client is sent back.
    pub(crate) fn sign_in_for(
        &self,
        client_id: &str,
        response_type: &str,
        named: Named<'_>,
    ) -> AuthorizationResponse {
        let begun = self.authorize(client_id, response_type, None, named);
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
        let app = &self.scenario.app;
        match complete(finish_sign_in(app, "acme", request, &browser_secret, typed)) {
            Ok(SignInStep::Finished(finished)) => finished.response,
            Ok(SignInStep::SentBack(sent)) => sent.response,
            other => panic!("an answer: {other:?}"),
        }
    }

    /// Asks `client_id` for `response_type` in the session of `ticket`,
    /// which answers.
    pub(crate) fn answer(
        &self,
        client_id: &str,
        response_type: &str,
        ticket: &SessionTicket,
    ) -> AuthorizationResponse {
        match self.authorize(client_id, response_type, Some(ticket), Named::default()) {
            Ok(Authorization::Granted { response }) => response,
            other => panic!("the session answers: {other:?}"),
        }
    }

    pub(crate) fn introspect(&self, token: &str) -> Value {
        let secret = self.scenario.copy_service_secret();
        self.introspect_as("billing", &secret, token)
    }

    /// What `billing` is decided of `token` approving an invoice of `owner`.
    fn decide(&self, token: &str, owner: &Value) -> &'static str {
        let attributes = json!({ "owner": owner });
        let request = DecisionRequest {
            subject_token: Some(token),
            action: "approve",
            resource_type: "invoice",
            resource_id: None,
            attributes: attributes.as_object().expect("attributes"),
        };
        let secret = Some(self.scenario.copy_service_secret());
        let app = &self.scenario.app;
        let decision = complete(decide(app, "acme", Some("billing"), secret, request));
        decision.expect("an answer").decision
    }
}

fn copy(secret: &Secret) -> Secret {
    Secret::new(secret.expose().to_vec())
}

/// What a compact token says.
pub(crate) fn read_claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("a compact token");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON")
}

pub(crate) fn read_uuid(value: &Value) -> Uuid {
    Uuid::parse_str(value.as_str().expect("a text")).expect("a UUID")
}

/// Every way a text may carry `id`: with its hyphens, in 32 digits, in
/// capitals, and as its 16 bytes in base64url.
fn spell(id: Uuid) -> [String; 4] {
    [
        id.to_string(),
        id.simple().to_string(),
        id.to_string().to_uppercase(),
        URL_SAFE_NO_PAD.encode(id.as_bytes()),
    ]
}

fn assert_never_told(told: &[String], ids: &[Uuid]) {
    for (text, id) in told
        .iter()
        .flat_map(|text| ids.iter().map(move |id| (text, id)))
    {
        for spelled in spell(*id) {
            assert!(!text.contains(&spelled), "{spelled} in {text}");
        }
    }
}

fn read_tokens(tokens: &TokenResponse) -> Vec<String> {
    let mut read = vec![tokens.access_token.clone()];
    read.extend(tokens.id_token.clone());
    read.extend(
        read.clone()
            .iter()
            .map(|token| read_claims(token).to_string()),
    );
    read
}

#[test]
fn a_pairwise_client_is_told_one_subject_in_every_flow_and_never_the_person() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let asking = Made {
        subject: MadeSubject::OfTheCallback,
        consent: true,
        ..Made::default()
    };
    pairwise.register("north", asking);
    let plain = Made {
        subject: MadeSubject::OfTheCallback,
        ..Made::default()
    };
    pairwise.register("north-plain", plain);
    let ada = scenario.find_ada();

    // Offline, by a code, then renewed.
    let (code, ticket) = scenario.allow_on_the_page("north", "openid offline_access");
    let offline = scenario.exchange_as("north", &code);
    let refresh_token = offline.refresh_token.clone().expect("a refresh token");
    let renewed = scenario
        .refresh_as("north", &refresh_token, None)
        .expect("renewed tokens");
    // In the browser session, by a code naming a claim for userinfo, and by
    // the hybrid flow.
    let named = scenario.grant_in_session(
        "north-plain",
        "openid",
        Some(r#"{"userinfo":{"email":null}}"#),
        &ticket,
    );
    let hybrid = pairwise.answer("north-plain", "code id_token token", &ticket);
    let from_hybrid = scenario.exchange_as(
        "north-plain",
        hybrid.read_parameter("code").expect("a code"),
    );

    let mut told = Vec::new();
    for tokens in [&offline, &renewed, &named, &from_hybrid] {
        told.extend(read_tokens(tokens));
    }
    for name in ["id_token", "access_token"] {
        let token = hybrid.read_parameter(name).expect("a token");
        told.extend([token.to_owned(), read_claims(token).to_string()]);
    }
    let info = complete(read_user_info(&scenario.app, "acme", &named.access_token))
        .expect("what the token allows");
    assert_eq!(info["email"], "ada@example.org", "named by the grant");
    told.push(info.to_string());
    told.push(pairwise.introspect(&offline.access_token).to_string());

    let subjects: Vec<Uuid> = told
        .iter()
        .filter_map(|text| serde_json::from_str::<Value>(text).ok())
        .filter_map(|said| said.get("sub").map(read_uuid))
        .collect();
    assert_eq!(subjects.len(), 12, "{told:?}");
    assert!(subjects.iter().all(|subject| *subject == subjects[0]));
    assert_eq!(subjects[0].get_version_num(), 8);
    assert_never_told(&told, &[ada, ticket.session]);
}

#[test]
fn each_sector_is_told_its_own_subject_and_each_client_its_own_sid() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let (callback, document) = (MadeSubject::OfTheCallback, MadeSubject::OfTheDocument);
    for (client_id, subject) in [
        ("north", callback),
        ("north-again", callback),
        ("south", document),
    ] {
        let made = Made {
            subject,
            ..Made::default()
        };
        pairwise.register(client_id, made);
    }
    let signed = scenario.sign_in("openid");
    let ticket = &signed.ticket;
    let told = |client_id: &str| {
        let tokens = scenario.grant_in_session(client_id, "openid", None, ticket);
        let identity = read_claims(tokens.id_token.as_deref().expect("an identity token"));
        let access = read_claims(&tokens.access_token);
        assert_eq!(identity["sub"], access["sub"], "{client_id}");
        assert_eq!(identity["sid"], access["sid"], "{client_id}");
        (read_uuid(&identity["sub"]), read_uuid(&identity["sid"]))
    };
    let public = read_claims(
        signed
            .tokens
            .id_token
            .as_deref()
            .expect("an identity token"),
    );
    let [north, again, south] = ["north", "north-again", "south"].map(told);

    assert_eq!(read_uuid(&public["sub"]), scenario.find_ada());
    assert_eq!(read_uuid(&public["sid"]), ticket.session);
    assert_eq!(north.0, again.0, "one sector, one subject");
    assert_ne!(north.0, south.0);
    for (subject, sid) in [north, again, south] {
        assert_eq!(subject.get_version_num(), 8);
        assert_eq!(sid.get_version_num(), 4, "drawn, and no instant in it");
        assert_ne!(sid, ticket.session);
    }
    assert!(north.1 != again.1 && north.1 != south.1 && again.1 != south.1);
    assert_eq!(told("north"), north, "kept for the session");
}

#[test]
fn a_hint_and_a_named_subject_are_read_as_the_client_knows_the_person() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    pairwise.register(
        "north",
        Made {
            subject: MadeSubject::OfTheCallback,
            ..Made::default()
        },
    );
    let ticket = scenario.sign_in("openid").ticket;
    let tokens = scenario.grant_in_session("north", "openid", None, &ticket);
    let hint = tokens.id_token.expect("an identity token");
    let subject = read_claims(&hint)["sub"]
        .as_str()
        .expect("a subject")
        .to_owned();
    let silently = |hint: Option<&str>, claims: Option<&str>| {
        let named = Named {
            hint,
            claims,
            prompt: Some("none"),
        };
        pairwise.authorize("north", "code", Some(&ticket), named)
    };
    let ask_for = |sub: &str| json!({ "id_token": { "sub": { "value": sub } } }).to_string();
    let (as_known, as_the_person) = (ask_for(&subject), ask_for(&scenario.find_ada().to_string()));

    assert!(matches!(
        silently(Some(&hint), None),
        Ok(Authorization::Granted { .. })
    ));
    assert!(matches!(
        silently(None, Some(&as_known)),
        Ok(Authorization::Granted { .. })
    ));
    assert!(
        matches!(
            silently(None, Some(&as_the_person)),
            Err(AuthorizationRefusal::Returned { .. })
        ),
        "the person is not the subject a pairwise client knows"
    );

    // A person without a session signs in for the request: named alike.
    let after_sign_in = |hint, claims| {
        let named = Named {
            hint,
            claims,
            prompt: None,
        };
        let answer = pairwise.sign_in_for("north", "code", named);
        answer.read_parameter("error").map(str::to_owned)
    };
    assert_eq!(after_sign_in(Some(&hint), None), None);
    assert_eq!(after_sign_in(None, Some(&as_known)), None);
    let refused = after_sign_in(None, Some(&as_the_person));
    assert_eq!(refused.as_deref(), Some("login_required"));
}

#[test]
fn the_end_of_a_session_tells_a_pairwise_client_what_its_tokens_said() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let framed = "https://app.example.org/frame";
    let made = Made {
        subject: MadeSubject::OfTheDocument,
        backchannel: Some(POSTED),
        frontchannel: Some(framed),
        ..Made::default()
    };
    pairwise.register("north", made);
    let ticket = scenario.sign_in("openid").ticket;
    let tokens = scenario.grant_in_session("north", "openid", None, &ticket);
    let identity = read_claims(tokens.id_token.as_deref().expect("an identity token"));
    let other = scenario.sign_in("openid").ticket;
    let elsewhere = scenario.grant_in_session("north", "openid", None, &other);

    let logout = |hint: Option<&str>| {
        let parameters = LogoutParameters {
            id_token_hint: hint,
            ..LogoutParameters::default()
        };
        complete(begin_logout(
            &scenario.app,
            "acme",
            parameters,
            Some(&ticket),
        ))
    };
    assert_eq!(
        logout(elsewhere.id_token.as_deref()),
        Ok(Logout::ConfirmationRequired(
            ConfirmationCause::HintNotOfSession
        )),
        "the hint of another session proves nothing"
    );
    let ended = logout(tokens.id_token.as_deref());
    let Ok(Logout::SignedOut { frames, .. }) = ended else {
        panic!("signed out: {ended:?}");
    };
    let sid = identity["sid"].as_str().expect("a sid");
    let frame = frames
        .iter()
        .find(|frame| frame.url.starts_with(framed))
        .expect("the frame of the client");
    assert!(frame.url.ends_with(&format!("sid={sid}")), "{}", frame.url);
    let notice = scenario
        .read_notices()
        .into_iter()
        .find(|notice| notice.client_id == "north")
        .expect("a logout token");
    let logout_token = read_claims(&notice.token);
    assert_eq!(logout_token["sub"], identity["sub"]);
    assert_eq!(logout_token["sid"], identity["sid"]);
    assert_eq!(read_uuid(&logout_token["jti"]).get_version_num(), 4);
    let told = [frame.url.clone(), logout_token.to_string()];
    assert_never_told(&told, &[scenario.find_ada(), ticket.session]);
}

#[test]
fn nothing_is_told_a_pairwise_client_in_place_of_what_cannot_be_named() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let made = Made {
        subject: MadeSubject::OfTheDocument,
        backchannel: Some(POSTED),
        ..Made::default()
    };
    pairwise.register("north", made);
    let ticket = scenario.sign_in("openid").ticket;
    let code = pairwise.answer("north", "code", &ticket);
    let code = code.read_parameter("code").expect("a code").to_owned();

    scenario.storage.forget_subject_secrets();
    let exchange = TokenRequest {
        grant_type: Some("authorization_code"),
        client_id: Some("north"),
        code: Some(&code),
        redirect_uri: Some(CALLBACK),
        code_verifier: Some(VERIFIER),
        ..TokenRequest::default()
    };
    let refused = complete(grant_token(&scenario.app, "acme", exchange));
    assert!(refused.is_err(), "no token without the secret");

    scenario.end_session(&ticket);
    assert!(
        scenario.read_notices().is_empty(),
        "no logout token says the person in place of the subject"
    );
}

#[test]
fn a_pairwise_client_told_soon_after_is_told_what_its_tokens_said() {
    let mut pairwise = Pairwise::open();
    let made = Made {
        subject: MadeSubject::OfTheDocument,
        backchannel: Some(POSTED),
        ..Made::default()
    };
    pairwise.register("north", made);
    let ticket = pairwise.scenario.sign_in("openid").ticket;
    let tokens = pairwise
        .scenario
        .grant_in_session("north", "openid", None, &ticket);
    let identity = read_claims(tokens.id_token.as_deref().expect("an identity token"));
    let later = || std::time::Duration::from_secs(1);
    for _ in 1..MOST_BROWSER_SESSIONS {
        pairwise.scenario.clock.advance(later());
        pairwise.scenario.sign_in("openid");
    }
    pairwise.scenario.clock.advance(later());
    pairwise.scenario.app.signer = Arc::new(WeakSigner::busy());
    pairwise.scenario.sign_in("openid");
    pairwise.scenario.app.signer = Arc::new(WeakSigner::default());
    let scenario = &pairwise.scenario;
    assert!(
        scenario.read_notices().is_empty(),
        "nothing signed on its way"
    );

    let round = complete(write_deferred_notices(
        &scenario.app,
        scenario.storage.as_ref(),
    ));
    assert_eq!(round.expect("a round").written, 1);
    let notice = scenario.read_notices().pop().expect("a logout token");
    let said = read_claims(&notice.token);
    assert_eq!(notice.client_id, "north");
    assert_eq!(said["sub"], identity["sub"]);
    assert_eq!(said["sid"], identity["sid"]);
}

/// What a path read: keys and secrets, identifiers sessions gave clients,
/// sessions, and clients.
fn count_reads(scenario: &Scenario, path: impl FnOnce()) -> [usize; 4] {
    let storage = &scenario.storage;
    let read = || {
        [
            storage.count_data_key_reads(),
            storage.count_client_sid_reads(),
            storage.count_session_reads(),
            storage.count_client_reads() + storage.count_client_standing_reads(),
        ]
    };
    let before = read();
    path();
    let after = read();
    [0, 1, 2, 3].map(|kind| after[kind] - before[kind])
}

/// What each path of the confidential client `client_id` reads, in a
/// session of its own: answered, exchanged, renewed, told, introspected,
/// hinted, answered with tokens on a hint, told and decided of that token,
/// signed in for a request on a hint, signed out. Its refresh token is
/// introspected as its access token says.
fn walk(pairwise: &Pairwise, client_id: &str, secret: &Secret) -> Vec<[usize; 4]> {
    let scenario = &pairwise.scenario;
    let ticket = scenario.sign_in("openid").ticket;
    let mut code = String::new();
    let mut tokens = None;
    let mut reads = vec![
        count_reads(scenario, || {
            let answer = pairwise.answer(client_id, "code", &ticket);
            code = answer.read_parameter("code").expect("a code").to_owned();
        }),
        count_reads(scenario, || {
            let exchange = TokenRequest {
                grant_type: Some("authorization_code"),
                code: Some(&code),
                redirect_uri: Some(CALLBACK),
                code_verifier: Some(VERIFIER),
                ..TokenRequest::default()
            };
            tokens = Some(pairwise.ask_token(client_id, secret, &exchange));
        }),
    ];
    let refresh_token = tokens.and_then(|tokens| tokens.refresh_token);
    let mut renewed = None;
    reads.push(count_reads(scenario, || {
        let renewal = TokenRequest {
            grant_type: Some("refresh_token"),
            refresh_token: refresh_token.as_deref(),
            ..TokenRequest::default()
        };
        renewed = Some(pairwise.ask_token(client_id, secret, &renewal));
    }));
    let renewed = renewed.expect("renewed");
    let access = read_claims(&renewed.access_token);
    let hint = renewed.id_token.as_deref().expect("an identity token");
    let mut introspected = Value::Null;
    let mut implicit = String::new();
    let hinted = Named {
        hint: Some(hint),
        ..Named::default()
    };
    reads.extend([
        count_reads(scenario, || {
            complete(read_user_info(&scenario.app, "acme", &renewed.access_token)).expect("claims");
        }),
        count_reads(scenario, || {
            drop(pairwise.introspect(&renewed.access_token));
        }),
        count_reads(scenario, || {
            let token = renewed.refresh_token.as_deref().expect("a refresh token");
            introspected = pairwise.introspect_as(client_id, secret, token);
        }),
        count_reads(scenario, || {
            let answer = pairwise.authorize(client_id, "code", Some(&ticket), hinted);
            assert!(matches!(answer, Ok(Authorization::Granted { .. })));
        }),
        count_reads(scenario, || {
            let answer = pairwise.authorize(client_id, "id_token token", Some(&ticket), hinted);
            let Ok(Authorization::Granted { response }) = answer else {
                panic!("tokens on a hint: {answer:?}");
            };
            implicit = response
                .read_parameter("access_token")
                .expect("a token")
                .to_owned();
        }),
        count_reads(scenario, || {
            complete(read_user_info(&scenario.app, "acme", &implicit)).expect("claims");
        }),
        count_reads(scenario, || {
            assert_eq!(pairwise.decide(&implicit, &Value::Null), "deny");
        }),
        count_reads(scenario, || {
            let answer = pairwise.sign_in_for(client_id, "code", hinted);
            assert!(answer.read_parameter("code").is_some(), "{client_id}");
        }),
        count_reads(scenario, || {
            let parameters = LogoutParameters {
                id_token_hint: Some(hint),
                ..LogoutParameters::default()
            };
            let ended = complete(begin_logout(
                &scenario.app,
                "acme",
                parameters,
                Some(&ticket),
            ));
            assert!(matches!(ended, Ok(Logout::SignedOut { .. })), "{ended:?}");
        }),
    ]);
    assert_eq!(introspected["sub"], access["sub"], "{client_id}");
    assert_eq!(introspected["sid"], access["sid"], "{client_id}");
    reads
}

#[test]
fn a_pairwise_client_reads_no_more_than_one_more_row_on_any_path() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let mut secrets = Vec::new();
    let mut made = |client_id: &str| {
        let subject = match client_id {
            "east" => MadeSubject::Public,
            _ => MadeSubject::OfTheCallback,
        };
        let made = Made {
            subject,
            confidential: true,
            ..Made::default()
        };
        let storage = &scenario.storage;
        let inserts = storage.count_subject_secret_inserts();
        let read = count_reads(scenario, || {
            secrets.extend(pairwise.register(client_id, made));
        });
        (read, storage.count_subject_secret_inserts() - inserts)
    };
    let [(public, unwritten), (first, written), (second, again)] =
        ["east", "north", "north-again"].map(&mut made);
    assert_eq!(
        first[0] - public[0],
        1,
        "the secret and the data key it is sealed under, in one read"
    );
    assert_eq!(second[0] - public[0], 1, "the secret, already there");
    assert_eq!([unwritten, written, again], [0, 1, 0], "one secret written");

    let public = walk(&pairwise, "east", &secrets[0]);
    let named = walk(&pairwise, "north", &secrets[1]);
    let more: Vec<[usize; 4]> = public
        .iter()
        .zip(&named)
        .map(|(public, named)| [0, 1, 2, 3].map(|kind| named[kind] - public[kind]))
        .collect();
    let none = [0; 4];
    let secret = [1, 0, 0, 0];
    let client_sid = [0, 1, 0, 0];
    assert_eq!(
        more,
        [
            none, none, none, none, none, secret, secret, secret, none, none, secret, client_sid
        ],
        "answered, exchanged, renewed, told, introspected, a refresh token introspected, \
         hinted, answered with tokens on a hint, told and decided of that token, signed in \
         for a request on a hint, signed out"
    );
    assert_eq!(public, PUBLIC_READS, "as a public client read before");
}

/// What [`walk`] reads for a public client, as it read before pairwise
/// clients were made: but for the sign-in for a request on a hint, which
/// reads the client once more, and the session it opened again.
const PUBLIC_READS: [[usize; 4]; 12] = [
    [0, 0, 1, 1],
    [1, 0, 1, 1],
    [1, 0, 1, 1],
    [0, 0, 1, 1],
    [0, 0, 1, 2],
    [0, 0, 1, 1],
    [0, 0, 1, 1],
    [1, 0, 1, 1],
    [0, 0, 1, 1],
    [0, 0, 1, 2],
    [0, 0, 1, 2],
    [0, 0, 1, 0],
];

/// `token` signed again by the realm, with `sid` in place of its own.
fn forge(scenario: &Scenario, token: &str, sid: Uuid) -> String {
    let claims = read_claims(token);
    let seen = SeenBy::named(read_uuid(&claims["sub"]), sid);
    let read = |name: &str| claims[name].as_str().expect(name).to_owned();
    let scopes: Vec<String> = read("scope").split(' ').map(str::to_owned).collect();
    let (issuer, client_id) = (read("iss"), read("client_id"));
    let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
    let key = complete(open_minting_key(
        &scenario.app,
        work.as_mut(),
        DEFAULT_ALGORITHM,
    ));
    let subject = AccessTokenSubject {
        issuer: &issuer,
        subject: TokenSubject::Person(&seen),
        client_id: &client_id,
        scopes: &scopes,
        session: None,
        family: None,
        claims: None,
    };
    let minted = mint_access_token(&scenario.app, &key.expect("a key"), subject);
    minted.expect("a token").token
}

#[test]
fn a_token_is_read_back_only_by_the_sid_its_client_was_given() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let made = Made {
        subject: MadeSubject::OfTheCallback,
        ..Made::default()
    };
    pairwise.register("north", made);
    pairwise.register("south", made);
    let (code, ticket) = scenario.allow_on_the_page("south", "openid offline_access");
    let offline = scenario.exchange_as("south", &code);
    let refresh_token = offline.refresh_token.as_deref().expect("a refresh token");
    let renewed = scenario
        .refresh_as("south", refresh_token, None)
        .expect("renewed");
    let north = scenario.grant_in_session("north", "openid email", None, &ticket);
    let sid_of = |token: &str| read_uuid(&read_claims(token)["sid"]);
    let subject = read_claims(&north.access_token)["sub"].clone();

    // A policy that reads the subject as the client knows it.
    let owned = json!([{ "attribute": {
        "left": { "subject": "id" }, "operator": "equals", "right": { "resource": "owner" }
    } }]);
    let policy = NewPolicy {
        client_id: "billing",
        name: "owners",
        resource_type: "invoice",
        action: "approve",
        effect: Effect::Permit,
        combine: Combine::All,
        conditions: &owned,
    };
    complete(create_policy(&scenario.app, &pairwise.operator, policy)).expect("a policy");
    let decided = |token: &str, owner: &Value| pairwise.decide(token, owner);
    assert_eq!(decided(&north.access_token, &subject), "permit");
    let ada = json!(scenario.find_ada().to_string());
    assert_eq!(
        decided(&north.access_token, &ada),
        "deny",
        "the person is not its subject"
    );

    let answers = |token: &str| {
        let told = complete(read_user_info(&scenario.app, "acme", token)).is_ok();
        let active = pairwise.introspect(token)["active"] == true;
        (told, active, decided(token, &subject))
    };
    let own = forge(scenario, &north.access_token, sid_of(&north.access_token));
    assert_eq!(
        answers(&own),
        (true, true, "permit"),
        "signed again as it was"
    );
    let given_elsewhere = [
        sid_of(&offline.access_token),
        sid_of(&renewed.access_token),
        ticket.session,
    ];
    for sid in given_elsewhere {
        let forged = forge(scenario, &north.access_token, sid);
        assert_eq!(answers(&forged), (false, false, "deny"), "{sid}");
    }
}

#[test]
fn an_administrator_makes_a_pairwise_client_and_the_chain_names_no_subject() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let held = [Capability::ClientWrite, Capability::UserRead];
    let token = complete(create_administrator(
        &scenario.app,
        "acme",
        scenario.scope,
        "clerk",
        &held,
    ));
    let clerk = complete(authorize_admin_call(
        &scenario.app,
        "acme",
        Some(&token),
        held[0],
    ));
    let made = Made {
        subject: MadeSubject::OfTheDocument,
        backchannel: Some(POSTED),
        ..Made::default()
    };
    let refused = pairwise.register_as(&clerk.expect("a clerk"), "north", made);
    assert_eq!(
        refused.map_err(|failure| failure.code).err(),
        Some(ErrorCode::CapabilityMissing)
    );
    assert!(
        pairwise.documents.list_read().is_empty(),
        "nothing read for a refusal"
    );

    let mut undocumented = made;
    undocumented.subject = MadeSubject::OfTheCallback;
    let refused = pairwise.register_as(&pairwise.operator, "west", undocumented);
    let named = Failure::with_detail(ErrorCode::ClientMetadataInvalid, "backchannel_logout_uri");
    assert_eq!(
        refused.map(|_| ()),
        Err(named),
        "posted off its hosts, in no document"
    );
    pairwise.register("north", made);
    assert_eq!(
        pairwise.documents.list_public_only(),
        [false],
        "read as the realm allows"
    );
    let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
    let client = complete(work.read_client("north"))
        .expect("a read")
        .expect("north");
    drop(work);
    let sector = "sector.saffui.github.io";
    assert!(matches!(&client.subject_type, SubjectType::Pairwise(read) if read.as_str() == sector));
    assert_eq!(
        client.sector_identifier_uri.as_deref(),
        Some(SECTOR_DOCUMENT)
    );

    let ticket = scenario.sign_in("openid").ticket;
    let tokens = scenario.grant_in_session("north", "openid", None, &ticket);
    let identity = read_claims(tokens.id_token.as_deref().expect("an identity token"));
    scenario.end_session(&ticket);
    let events = scenario
        .storage
        .read_audit_envelopes(scenario.scope.realm());
    let created = events
        .iter()
        .find(|event| event["kind"] == "client.created" && event.to_string().contains("north"))
        .expect("the creation")
        .to_string();
    assert!(
        created.contains(&format!(r#""sector":"{sector}""#)),
        "{created}"
    );
    assert!(
        created.contains(r#""sector_identifier_host":"#),
        "{created}"
    );
    assert!(
        !created.contains("redirects.json"),
        "the host alone: {created}"
    );
    let told: Vec<String> = events.iter().map(Value::to_string).collect();
    assert_never_told(
        &told,
        &[read_uuid(&identity["sub"]), read_uuid(&identity["sid"])],
    );
}

#[test]
fn closed_pairwise_subjects_make_no_pairwise_client_and_keep_those_made() {
    let mut pairwise = Pairwise::open();
    let made = Made {
        subject: MadeSubject::OfTheCallback,
        ..Made::default()
    };
    pairwise.register("north", made);
    pairwise.scenario.app.settings.pairwise_subjects = PairwiseSubjects::Closed;
    assert_eq!(
        pairwise
            .register_as(&pairwise.operator, "south", made)
            .map(|_| ()),
        Err(Failure::with_detail(
            ErrorCode::ClientMetadataInvalid,
            "subject_type"
        ))
    );
    let scenario = &pairwise.scenario;
    let ticket = scenario.sign_in("openid").ticket;
    let tokens = scenario.grant_in_session("north", "openid", None, &ticket);
    let subject = read_uuid(&read_claims(&tokens.access_token)["sub"]);
    assert_eq!(subject.get_version_num(), 8, "served as it was made");
}

/// Each call, outside the tests and the module that names, of what names a
/// person or a session to a client, by file.
fn find_named_sites(directory: &std::path::Path, root: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            find_named_sites(&path, root, found);
            continue;
        }
        let file = path
            .strip_prefix(root)
            .expect("a source")
            .display()
            .to_string();
        let source = std::fs::read_to_string(&path).expect("a source");
        let served = source.split("cfg(test)]").next().unwrap_or_default();
        for name in [
            "name_seen_by(",
            "name_sid_seen_by(",
            "name_pairwise_subject(",
        ] {
            let calls = served.matches(name).count();
            found.extend((0..calls).map(|_| format!("{file} {name}")));
        }
    }
}

#[test]
fn a_client_is_told_who_a_person_is_in_these_places_alone() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    find_named_sites(&root, &root, &mut found);
    found.retain(|site| !site.starts_with("clients/subject.rs"));
    found.sort();
    assert_eq!(
        found,
        [
            "login/session.rs name_seen_by(",
            "oidc/authorize.rs name_pairwise_subject(",
            "oidc/introspect.rs name_seen_by(",
            "oidc/logout.rs name_sid_seen_by(",
            "oidc/token.rs name_seen_by(",
        ],
        "a new place is read for what it tells before it is listed"
    );
}

#[test]
fn a_sid_given_meanwhile_by_another_answer_is_read_again() {
    let pairwise = Pairwise::open();
    let scenario = &pairwise.scenario;
    let made = Made {
        subject: MadeSubject::OfTheCallback,
        ..Made::default()
    };
    pairwise.register("north", made);
    let ticket = scenario.sign_in("openid").ticket;
    let sid = |answer: AuthorizationResponse| {
        read_claims(
            answer
                .read_parameter("id_token")
                .expect("an identity token"),
        )["sid"]
            .clone()
    };
    let first = sid(pairwise.answer("north", "code id_token", &ticket));
    scenario.storage.see_client_sids_late();
    assert_eq!(
        sid(pairwise.answer("north", "code id_token", &ticket)),
        first
    );
}

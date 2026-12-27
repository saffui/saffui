//! What was sealed under the data key of a realm before the latest opens
//! under its own generation, as the header of the value names it, until the
//! realm no longer holds it.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use async_trait::async_trait;
use pgcore::RELAY_ROLE;
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::audit::append::record_event;
use saffui_core::authz::admin::authorize_admin_call;
use saffui_core::authz::capability::Capability;
use saffui_core::clients::ClientAuthMethod;
use saffui_core::clients::authenticate::{ClientProof, authenticate_client};
use saffui_core::clients::register::NewClient;
use saffui_core::clients::subject::WantedSubject;
use saffui_core::error::ErrorCode;
use saffui_core::events::backchannel::enqueue::enqueue_logout_notices;
use saffui_core::events::backchannel::pace::NoticePaces;
use saffui_core::events::backchannel::send::{NoticeReport, NoticeSender, run_notice_pass};
use saffui_core::events::backchannel::{LogoutNotice, NoticeLane};
use saffui_core::events::outbox::enqueue_mail;
use saffui_core::events::relay::{Parts, PassBounds};
use saffui_core::events::webhooks::deliver::{Courier, Turn};
use saffui_core::events::webhooks::manage::create_webhook;
use saffui_core::events::webhooks::turns::Lane;
use saffui_core::events::{MailContent, NoticeSource};
use saffui_core::keys::jwks::{DataKeyRead, open_signing_keys, open_signing_keys_apart};
use saffui_core::keys::rotate::rotate_signing_key_as_operator;
use saffui_core::login::enroll::{begin_totp_enrollment, confirm_totp_enrollment};
use saffui_core::login::flow::{FirstStep, finish_sign_in_with_code, sign_in_with_password};
use saffui_core::oidc::authorize::{
    Authorization, AuthorizationParameters, AuthorizationRefusal, begin_authorization,
};
use saffui_core::ports::crypto::SignatureAlgorithm;
use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};
use saffui_core::secret::Secret;
use saffui_core::settings::PairwiseSubjects;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::crypto::PredictableCodes;
use saffui_core::testkit::delivery::{RecordingCaller, RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::{
    CodeFlow, check_and_register_client, create_administrator, create_application, create_person,
    hold_data_key, read_first_factor, run_code_flow, sign_client_assertion,
};
use store::notice_relay::PgNoticeRelay;
use store::relay::PgRelay;
use store::webhook_relay::PgWebhookRelay;

use super::OWNER;
use crate::support::product::{connect_as, create_realm, scope_statement, wire_on_postgres};

const ISSUER: &str = "https://id.example.test/realms/acme";
const CALLBACK: &str = "https://rp.example.test/cb";
const PASSWORD: &str = "correct horse battery";

/// Removes a generation of the data key of the realm, as a hand in the database would.
async fn remove_data_key(database: &TestDatabase, scope: RealmScope, generation: u32) {
    let owner = connect_as(database, OWNER).await;
    owner
        .batch_execute(&format!(
            "BEGIN; {}; DELETE FROM realm_data_keys WHERE generation = {generation}; COMMIT",
            scope_statement(scope)
        ))
        .await
        .expect("a hand in the database");
}

/// Registers `signer`, which proves itself with its secret by `method` and
/// is told pairwise subjects: its secret and the secret of the realm are
/// sealed then.
async fn register_signer(app: &App, scope: RealmScope, method: ClientAuthMethod) -> Secret {
    let callbacks = [CALLBACK.to_owned()];
    let scopes = ["openid".to_owned()];
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let wanted = NewClient {
        client_id: "signer",
        name: "A client that signs",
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
        subject: WantedSubject::Pairwise {
            sector_identifier_uri: None,
        },
    };
    let (_client, secret) = check_and_register_client(app, work.as_mut(), wanted)
        .await
        .expect("a client");
    work.commit().await.expect("a commit");
    secret.expect("a secret, shown once")
}

/// What opens of the realm: its keys whole and apart, the secret of its
/// subjects, and the secret `signer` signs an assertion with.
async fn open_all(
    app: &App,
    scope: RealmScope,
    secret: &Secret,
    jti: &str,
) -> (
    Result<usize, ErrorCode>,
    Vec<bool>,
    bool,
    Result<(), ErrorCode>,
) {
    let algorithms = [SignatureAlgorithm::Es256, SignatureAlgorithm::Rs256];
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let whole = open_signing_keys(app, work.as_mut(), &algorithms).await;
    let read = DataKeyRead::WithSubjectSecret;
    let apart = open_signing_keys_apart(app, work.as_mut(), &algorithms, read).await;
    let apart = apart.expect("the keys");
    drop(work);
    let assertion = sign_client_assertion(app, "signer", secret, ISSUER, jti);
    let proof = ClientProof::Assertion(&assertion);
    let proved = authenticate_client(app, scope, None, proof, ISSUER).await;
    (
        whole.map(|keys| keys.len()).map_err(|failure| failure.code),
        apart.keys.iter().map(|(_, key)| key.is_some()).collect(),
        apart.subject_secret.is_some(),
        proved.map(|_| ()).map_err(|failure| failure.code),
    )
}

#[tokio::test]
async fn what_was_sealed_before_the_latest_data_key_opens_while_its_generation_is_held() {
    let (mut app, database) = wire_on_postgres().await;
    app.settings.pairwise_subjects = PairwiseSubjects::Open;
    let scope = create_realm(&app, "acme").await;
    let secret = register_signer(&app, scope, ClientAuthMethod::ClientSecretJwt).await;
    hold_data_key(&app, scope, 2).await;
    rotate_signing_key_as_operator(&app, "acme", SignatureAlgorithm::Es256)
        .await
        .expect("a key sealed under the latest");

    let opened = open_all(&app, scope, &secret, "g-1").await;

    assert_eq!(opened, (Ok(2), vec![true, true], true, Ok(())));
    remove_data_key(&database, scope, 1).await;
    let unavailable = ErrorCode::CryptoUnavailable;
    let opened = open_all(&app, scope, &secret, "g-2").await;
    assert_eq!(
        opened,
        (Err(unavailable), vec![true, false], false, Err(unavailable))
    );
}

/// A hint of a pairwise client names its person under the generation the
/// secret of the realm was sealed under, until the realm no longer holds it.
#[tokio::test]
async fn a_hint_of_a_pairwise_client_names_its_person_while_the_secret_of_its_realm_is_held() {
    let (mut app, database) = wire_on_postgres().await;
    app.settings.pairwise_subjects = PairwiseSubjects::Open;
    let scope = create_realm(&app, "acme").await;
    create_person(&app, scope, "ada", PASSWORD).await;
    let secret = register_signer(&app, scope, ClientAuthMethod::ClientSecretBasic).await;
    hold_data_key(&app, scope, 2).await;
    for algorithm in [SignatureAlgorithm::Es256, SignatureAlgorithm::Rs256] {
        let rotated = rotate_signing_key_as_operator(&app, "acme", algorithm).await;
        rotated.expect("a key sealed under the latest");
    }
    let flow = CodeFlow {
        realm: "acme",
        client_id: "signer",
        client_secret: Some(&secret),
        redirect_uri: CALLBACK,
        scope: "openid",
        username: "ada",
        password: PASSWORD,
    };
    let signed_in = run_code_flow(&app, flow).await;
    let hint = signed_in.tokens.id_token.expect("an identity token");
    let ask = async || {
        let parameters = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some("signer"),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            // Of the verifier of RFC 7636, appendix B.
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            code_challenge_method: Some("S256"),
            id_token_hint: Some(&hint),
            ..AuthorizationParameters::default()
        };
        begin_authorization(&app, "acme", parameters, Some(&signed_in.ticket)).await
    };

    assert!(matches!(ask().await, Ok(Authorization::Granted { .. })));
    remove_data_key(&database, scope, 1).await;
    let refused = ask().await.map(|_| ());
    assert!(matches!(
        refused,
        Err(AuthorizationRefusal::Shown(failure)) if failure.code == ErrorCode::CryptoUnavailable
    ));
}

/// The secret of an authenticator enrolled before the latest data key
/// proves the codes of a sign-in while its generation is held, and no
/// longer once the realm does not hold it.
#[tokio::test]
async fn an_authenticator_enrolled_before_the_latest_data_key_proves_codes_while_its_key_is_held() {
    let (mut app, database) = wire_on_postgres().await;
    let clock = Arc::new(FixedClock::default());
    app.clock = clock.clone();
    app.one_time_codes = Arc::new(PredictableCodes::default());
    let scope = create_realm(&app, "acme").await;
    create_person(&app, scope, "ada", PASSWORD).await;
    create_application(&app, scope, "webapp", CALLBACK, true).await;
    let flow = CodeFlow {
        realm: "acme",
        client_id: "webapp",
        client_secret: None,
        redirect_uri: CALLBACK,
        scope: "openid",
        username: "ada",
        password: PASSWORD,
    };
    let ticket = run_code_flow(&app, flow).await.ticket;
    let offered = begin_totp_enrollment(&app, "acme", Some(&ticket)).await;
    let typed = offered.expect("a secret to enroll").typed_secret;
    let read_code = || {
        let seconds = u64::try_from(app.now().unix_timestamp()).expect("after 1970");
        PredictableCodes::compute_from_text(&typed, seconds)
    };
    let password = || Secret::new(PASSWORD.as_bytes().to_vec());
    let code = read_code();
    let confirmed =
        confirm_totp_enrollment(&app, "acme", Some(&ticket), password(), &code, None, &[]);
    confirmed.await.expect("a confirmed authenticator");
    hold_data_key(&app, scope, 2).await;
    // The next step each time: a code is spent once.
    let give_code = async || {
        clock.advance(Duration::from_secs(30));
        let step = sign_in_with_password(&app, scope, "ada", password(), None, &[]).await;
        let Ok(FirstStep::SecondFactorRequired(owed)) = step else {
            panic!("ada owes a code");
        };
        let code = read_code();
        let first = read_first_factor(app.storage.as_ref(), scope, owed.person.id).await;
        let given = finish_sign_in_with_code(&app, scope, first, &code, None, &[]);
        given.await.map(|_| ()).map_err(|failure| failure.code)
    };

    assert_eq!(give_code().await, Ok(()));
    remove_data_key(&database, scope, 1).await;
    assert_eq!(give_code().await, Err(ErrorCode::CryptoUnavailable));
}

async fn enqueue(app: &App, scope: RealmScope, to: &str) {
    let content = MailContent {
        to: to.to_owned(),
        subject: "A subject".to_owned(),
        text: "A code".to_owned(),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    enqueue_mail(app, work.as_mut(), &content, time::Duration::minutes(10))
        .await
        .expect("a message");
    work.commit().await.expect("a commit");
}

/// Writes a notice in the realm of `scope`, as an ending does.
async fn write_notice(app: &App, scope: RealmScope) {
    let notice = LogoutNotice {
        client_id: "client".to_owned(),
        address: "https://rp.saffui.github.io/backchannel".to_owned(),
        token: "a.logout.token".to_owned(),
        expires_at: app.now().unix_timestamp() + 120,
        public_only: false,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let key = work.read_data_key().await.expect("a read").expect("a key");
    let ending = NoticeSource::Ending;
    let written = enqueue_logout_notices(app, work.as_mut(), &key, &[notice], ending).await;
    assert_eq!(written.expect("the notice"), [true]);
    work.commit().await.expect("a commit");
}

/// A client that takes every notice posted to it.
struct Taking;

#[async_trait]
impl LogoutCaller for Taking {
    fn budget(&self) -> Duration {
        Duration::from_secs(10)
    }

    async fn post_logout(&self, _request: LogoutRequest) -> Result<u16, CallFailure> {
        Ok(200)
    }
}

/// Posts what waits of the notices, in one pass of any client.
async fn post_notices(app: &App, relay: &PgNoticeRelay) -> NoticeReport {
    let stopping = AtomicBool::new(false);
    let bounds = PassBounds {
        budget: Duration::from_mins(1),
        stopping: &stopping,
    };
    let paces = NoticePaces::default();
    let sender = NoticeSender {
        lane: NoticeLane::AdminsFirst,
        paces: &paces,
    };
    let mut parts = Parts::default();
    let passed = run_notice_pass(app, relay, &Taking, sender, bounds, &mut parts);
    passed.await.expect("a pass")
}

/// Each message and notice opens under the generation it was sealed under,
/// in the same pass; one sealed under a generation its realm no longer
/// holds does not open.
#[tokio::test]
async fn a_message_and_a_notice_are_sent_under_the_generation_they_were_sealed_under() {
    let (app, database) = wire_on_postgres().await;
    let acme = create_realm(&app, "acme").await;
    let globex = create_realm(&app, "globex").await;
    for scope in [acme, globex] {
        enqueue(&app, scope, "ada@example.org").await;
        write_notice(&app, scope).await;
        hold_data_key(&app, scope, 2).await;
    }
    enqueue(&app, acme, "bob@example.org").await;
    remove_data_key(&database, globex, 1).await;
    let relay = PgRelay::new(database.plan(RELAY_ROLE), Duration::from_secs(15));
    let mailer = RecordingMailer::default();

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    let report = report.expect("a pass");
    assert_eq!((report.sent, report.given_back), (2, 1));
    let relay = PgNoticeRelay::new(database.plan(RELAY_ROLE), Duration::from_secs(15));
    let report = post_notices(&app, &relay).await;
    assert_eq!(
        (report.taken, report.given_back, report.given_up),
        (1, 1, 0)
    );
}

/// Calls what waits of every webhook, and tells how many were called.
async fn call_webhooks(app: &App, database: &TestDatabase) -> usize {
    let relay = PgWebhookRelay::new(database.plan(RELAY_ROLE), Duration::from_secs(15));
    let caller = Arc::new(RecordingCaller::default());
    let courier = Courier::new(app.clone(), Arc::new(relay), caller.clone());
    let stopping = AtomicBool::new(false);
    courier.look(None).await.expect("a look");
    for _ in 0..10 {
        let turn = courier.send_next(Lane::Any, &stopping).await;
        if turn.expect("a turn") == Turn::Nothing {
            break;
        }
    }
    caller.take_posted().len()
}

async fn write_event(app: &App, scope: RealmScope) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    record_event(
        app,
        work.as_mut(),
        EventKind::PersonCreated,
        serde_json::json!({}),
    )
    .await
    .expect("an event");
    work.commit().await.expect("a commit");
}

/// Opens a webhook at each of `urls`, and after each gives the realm the
/// next generation of its data key: each target is sealed before the latest.
async fn open_webhooks(app: &App, realm: &str, scope: RealmScope, urls: &[&str]) {
    let capabilities = [Capability::EgressWrite, Capability::AuditRead];
    let token = create_administrator(app, realm, scope, "operator", &capabilities).await;
    let caller = authorize_admin_call(app, realm, Some(&token), Capability::EgressWrite).await;
    let caller = caller.expect("an administrator");
    let kinds = ["person.created".to_owned()];
    for (url, generation) in urls.iter().zip(2..) {
        let opened = create_webhook(app, &caller, url, &kinds).await;
        opened.expect("a webhook");
        hold_data_key(app, scope, generation).await;
    }
}

/// A webhook opened before the latest data key is called under the
/// generation its target was sealed under; a target sealed under a
/// generation its realm no longer holds does not open.
#[tokio::test]
async fn a_webhook_is_called_under_the_generation_its_target_was_sealed_under() {
    let (app, database) = wire_on_postgres().await;
    let (acme, globex) = (
        create_realm(&app, "acme").await,
        create_realm(&app, "globex").await,
    );
    let hooks = [
        "https://hooks.saffui.github.io/a",
        "https://hooks.saffui.github.io/b",
    ];
    open_webhooks(&app, "acme", acme, &hooks).await;
    open_webhooks(
        &app,
        "globex",
        globex,
        &["https://hooks.saffui.github.io/c"],
    )
    .await;
    for scope in [acme, globex] {
        write_event(&app, scope).await;
    }

    assert_eq!(call_webhooks(&app, &database).await, 3);
    remove_data_key(&database, globex, 1).await;
    write_event(&app, globex).await;
    assert_eq!(call_webhooks(&app, &database).await, 0);
    let relay = database.plan(RELAY_ROLE).connect_directly().await;
    let failing = "SELECT count(*) FROM webhook_deliveries WHERE failures > 0";
    let failing = relay.expect("a connection").query_one(failing, &[]).await;
    assert_eq!(failing.expect("a count").get::<_, i64>(0), 0);
}

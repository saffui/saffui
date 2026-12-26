//! What the database keeps of the pairwise subjects whatever writes it: the
//! sector of a client by its rules, written once, and the secret of a realm
//! and the identifier a session gives a client, each written once even by
//! two units at once.

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use saffui_core::app::App;
use saffui_core::clients::subject::{Sector, SubjectType};
use saffui_core::clients::{Client, ClientAuthMethod, KeptProof};
use saffui_core::ids::mint_id;
use saffui_core::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use saffui_core::login::store::ServedRecord;
use saffui_core::oidc::response::ResponseType;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{create_person, create_realm};
use time::Duration;
use tokio_postgres::error::SqlState;

use super::applications::insert_copy_as_owner;
use crate::support::locks::{ON_A_ROW, wait_for_waiter};
use crate::support::{self, connect};

/// The realm `acme`, its pairwise client `north` of the sector of a
/// document, and a session of `ada`.
pub(crate) async fn open_pairwise(app: &App) -> (RealmScope, Client, Session) {
    let scope = create_realm(app, "acme").await;
    let now = app.now();
    let client = Client {
        session_origins: None,
        id: mint_id(app).expect("an identifier"),
        client_id: "north".to_owned(),
        name: "North".to_owned(),
        auth_method: ClientAuthMethod::None,
        auth_signing_alg: None,
        allows_client_credentials: false,
        allows_authorization_code: true,
        redirect_uris: vec!["https://app.example.org/callback".to_owned()],
        response_types: vec![ResponseType::Code],
        post_logout_redirect_uris: Vec::new(),
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        jwks_uri: None,
        request_uris: Vec::new(),
        initiate_login_uri: None,
        requires_consent: false,
        scopes: vec!["openid".to_owned()],
        capabilities: Vec::new(),
        id_token_signed_response_alg: None,
        request_object_signing_alg: None,
        require_signed_request_object: false,
        require_pkce: true,
        require_pushed_authorization_requests: false,
        enabled: true,
        self_registered: false,
        created_at: now,
        sector_identifier_uri: Some("https://docs.example.org/sector.json".to_owned()),
        subject_type: SubjectType::Pairwise(
            Sector::read_host("docs.example.org").expect("a sector"),
        ),
    };
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![3; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now,
        expires_at: now + Duration::hours(1),
    };
    let proof = KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks: None,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_client(&client, &proof).await.expect("a client");
    work.insert_session(&session).await.expect("a session");
    work.commit().await.expect("a commit");
    (scope, client, session)
}

#[tokio::test]
async fn a_sector_is_kept_to_its_rules_and_out_of_reach_of_the_serving_role() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, client, _) = open_pairwise(&app).await;

    let named = Some("clients_subject_sector_named");
    let bounded = Some("clients_sector_identifier_uri_bounded");
    let long = format!(
        "sector_identifier_uri = 'https://docs.example.org/{}'",
        "a".repeat(1976)
    );
    for (changes, rule) in [
        ("subject_sector = 'docs.example.org'", None),
        ("subject_sector = '127.0.0.1'", named),
        ("subject_sector = '0x7f000001'", named),
        ("subject_sector = 'docs.example.42'", named),
        ("subject_sector = '0x2a.example.org'", None),
        ("subject_sector = 'localhost'", named),
        ("subject_sector = 'id.localhost'", named),
        ("subject_sector = 'Docs.example.org'", named),
        ("subject_sector = 'docs.example.org.'", named),
        ("subject_sector = NULL", bounded),
        (long.as_str(), bounded),
    ] {
        let refused = insert_copy_as_owner(&database, scope, client.id, changes).await;
        assert_eq!(refused.as_deref(), rule, "{changes}");
    }
    let held = "subject_sector = 'docs.example.org', capabilities = '{client:read}'";
    let refused = insert_copy_as_owner(&database, scope, client.id, held).await;
    assert!(
        refused.is_some(),
        "a client that holds a capability is no one's sector"
    );

    let mut serving = connect(&database, APP_ROLE).await;
    for statement in [
        "UPDATE clients SET subject_sector = subject_sector",
        "UPDATE clients SET sector_identifier_uri = sector_identifier_uri",
        "UPDATE session_client_sids SET client_sid = client_sid",
        "DELETE FROM session_client_sids",
        "UPDATE subject_secrets SET sealed_secret = sealed_secret",
        "DELETE FROM subject_secrets",
    ] {
        let writing = serving.transaction().await.expect("a transaction");
        let refused = writing.execute(statement, &[]).await.expect_err(statement);
        assert_eq!(
            refused.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{statement}: {refused}"
        );
    }
}

/// Of two first pairwise clients of a realm made at once, the second waits
/// for the secret the first writes, and leaves it as it is.
#[tokio::test]
async fn two_first_secrets_of_a_realm_written_at_once_leave_the_first() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, _, _) = open_pairwise(&app).await;
    let observer = connect(&database, APP_ROLE).await;

    let mut first = app.storage.begin(scope).await.expect("a unit of work");
    first
        .insert_sealed_subject_secret(b"first", app.now())
        .await
        .expect("a secret");
    let second = {
        let app = app.clone();
        tokio::spawn(async move {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let written = work
                .insert_sealed_subject_secret(b"second", app.now())
                .await;
            work.commit().await.expect("a commit");
            written
        })
    };
    assert!(
        wait_for_waiter(&observer, ON_A_ROW, &second).await,
        "the second waits"
    );
    first.commit().await.expect("a commit");
    assert_eq!(second.await.expect("the second"), Ok(()), "and leaves it");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let (_, kept) = work
        .read_data_key_and_subject_secret()
        .await
        .expect("a read");
    assert_eq!(kept.as_deref(), Some(&b"first"[..]));
}

/// Two first answers of a session to a pairwise client at once: the first
/// holds its row, the second waits for it, then reads the identifier it
/// wrote, and writes none of its own.
#[tokio::test]
async fn two_first_answers_to_a_pairwise_client_give_it_one_sid() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, client, session) = open_pairwise(&app).await;
    let observer = connect(&database, APP_ROLE).await;
    let (given, drawn) = (mint_id(&app).expect("an id"), mint_id(&app).expect("an id"));

    let mut first = app.storage.begin(scope).await.expect("a unit of work");
    let recorded = first
        .record_served_client_and_sid(session.id, &client.client_id, given, None, app.now())
        .await;
    assert_eq!(recorded, Ok((ServedRecord::Written, Some(given), false)));
    let second = {
        let app = app.clone();
        tokio::spawn(async move {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let recorded = work
                .record_served_client_and_sid(session.id, "north", drawn, None, app.now())
                .await
                .expect("a record");
            let read = work
                .read_client_sid(session.id, "north")
                .await
                .expect("a read");
            work.commit().await.expect("a commit");
            (recorded, read)
        })
    };
    assert!(
        wait_for_waiter(&observer, ON_A_ROW, &second).await,
        "the second waits"
    );
    first.commit().await.expect("a commit");
    let ((recorded, seen, _), read) = second.await.expect("the second");
    assert_eq!(recorded, ServedRecord::AlreadyWritten);
    assert!(seen.is_none_or(|seen| seen == given), "{seen:?}");
    assert_eq!(read, Some(given), "read again, as the first wrote it");
}

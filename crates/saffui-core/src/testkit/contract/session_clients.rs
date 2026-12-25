//! What a store reads of the clients the session frame watches: their
//! origins, and whether a callback is watched where a service is recorded.

use time::Duration;

use crate::app::App;
use crate::clients::{Client, KeptProof};
use crate::ids::mint_id;
use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use crate::oidc::session_management::SessionClient;
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::create_person;

/// Checks what a store reads of the clients opted in to the session frame,
/// written in two realms from `base`, a client an administrator made.
///
/// # Panics
///
/// Panics where the store breaks the contract.
pub(super) async fn check_session_clients_contract(
    app: &App,
    scopes: [RealmScope; 2],
    base: &Client,
) {
    let callback = "https://app.example.org/callback";
    let watched = |client_id: &str, enabled: bool, origins: &[&str]| Client {
        id: mint_id(app).expect("an identifier"),
        client_id: client_id.to_owned(),
        redirect_uris: vec![callback.to_owned()],
        enabled,
        self_registered: false,
        session_origins: Some(origins.iter().map(|origin| (*origin).to_owned()).collect()),
        ..base.clone()
    };
    let kept = [
        watched("frame-c", true, &["https://c.example.org"]),
        watched(
            "frame-a",
            false,
            &["https://a.example.org", "https://b.example.org"],
        ),
        Client {
            session_origins: None,
            ..watched("frame-b", true, &[])
        },
        watched("frame-d", true, &["https://d.example.org"]),
    ];
    let nothing = || KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks: None,
    };
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    for client in &kept {
        work.insert_client(client, &nothing())
            .await
            .expect("a client");
    }
    work.commit().await.expect("a commit");
    let elsewhere = watched("frame-e", true, &["https://e.example.org"]);
    let mut work = app.storage.begin(scopes[1]).await.expect("a unit of work");
    work.insert_client(&elsewhere, &nothing())
        .await
        .expect("a client");
    work.commit().await.expect("a commit");

    let read = |enabled, origins: &[&str]| SessionClient {
        enabled,
        origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
    };
    let mut work = app.storage.begin(scopes[0]).await.expect("a unit of work");
    assert_eq!(
        work.read_client("frame-a").await,
        Ok(Some(kept[1].clone())),
        "a client is read back with its origins"
    );
    assert_eq!(
        work.read_session_clients(33).await,
        Ok(vec![
            read(false, &["https://a.example.org", "https://b.example.org"]),
            read(true, &["https://c.example.org"]),
            read(true, &["https://d.example.org"]),
        ]),
        "the clients opted in alone, disabled ones among them, in the order of their identifiers"
    );
    assert_eq!(
        work.read_session_clients(2)
            .await
            .map(|clients| clients.len()),
        Ok(2),
        "no more than asked"
    );
    drop(work);
    let mut work = app.storage.begin(scopes[1]).await.expect("a unit of work");
    assert_eq!(
        work.read_session_clients(33).await,
        Ok(vec![read(true, &["https://e.example.org"])]),
        "those of its realm alone"
    );
    drop(work);
    check_watched_services(app, scopes[0], callback).await;
}

/// Where a service is recorded, the frame is said to watch an enabled
/// client opted in, at a callback it registered as written.
async fn check_watched_services(app: &App, scope: RealmScope, callback: &str) {
    let ada = create_person(app, scope, "frame-ada", "correct horse battery").await;
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![5; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: app.now() - Duration::minutes(1),
        expires_at: app.now() + Duration::hours(1),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&session).await.expect("a session");
    for (client_id, at, expected) in [
        ("frame-c", Some(callback), true),
        ("frame-c", None, false),
        ("frame-c", Some("https://app.example.org/callback/"), false),
        ("frame-a", Some(callback), false),
        ("frame-b", Some(callback), false),
        ("frame-e", Some(callback), false),
    ] {
        let drawn = mint_id(app).expect("an identifier");
        let recorded = work
            .record_served_client_and_sid(session.id, client_id, drawn, at, app.now())
            .await;
        let watched = recorded.expect("recorded").2;
        assert_eq!(watched, expected, "{client_id} at {at:?}");
    }
    work.commit().await.expect("a commit");
}

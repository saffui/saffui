//! What a store keeps of the pairwise subjects: the secret of each realm,
//! and the identifier a session gives each pairwise client it serves.

use time::Duration;

use super::notices::NO_CLIENT_BOUND;
use crate::app::App;
use crate::clients::register::{ClientChecker, NewClient, check_new_client, register_client};
use crate::clients::subject::{Sector, SubjectType, WantedSubject};
use crate::ids::mint_id;
use crate::login::policy::{SecondFactorRule, SignInPolicy};
use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use crate::login::store::{Keeping, ServedRecord};
use crate::settings::PairwiseSubjects;
use crate::testkit::fixtures::{create_person, create_realm};
use crate::tokens::store::RefreshToken;

/// Checks what a store keeps of the pairwise subjects.
///
/// # Panics
///
/// Panics where the store breaks the contract.
#[expect(
    clippy::too_many_lines,
    reason = "one session served from its first client to its end"
)]
pub async fn check_subjects_contract(app: &App) {
    let mut opened = app.clone();
    opened.settings.pairwise_subjects = PairwiseSubjects::Open;
    let app = &opened;
    let scope = create_realm(app, "contract-subjects").await;
    let other = create_realm(app, "contract-subjects-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;

    // The secret of a realm is written once, and read with its data key.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let (_, sealed) = work
        .read_data_key_and_subject_secret()
        .await
        .expect("a read");
    assert_eq!(sealed, None);
    for sealed in [b"first", b"again"] {
        let written = work.insert_sealed_subject_secret(sealed, app.now()).await;
        written.expect("written, or left as it is");
    }
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let (data_key, sealed) = work
        .read_data_key_and_subject_secret()
        .await
        .expect("a read");
    assert_eq!(data_key, work.read_data_key().await.expect("a read"));
    assert_eq!(sealed.as_deref(), Some(&b"first"[..]));
    drop(work);
    let mut work = app.storage.begin(other).await.expect("a unit of work");
    let (_, elsewhere) = work
        .read_data_key_and_subject_secret()
        .await
        .expect("a read");
    assert_eq!(elsewhere, None, "the secret of its realm alone");
    drop(work);

    let callbacks = ["https://rp.saffui.github.io/cb".to_owned()];
    let scopes = ["openid".to_owned()];
    let posted = "https://rp.saffui.github.io/backchannel";
    let pairwise = WantedSubject::Pairwise {
        sector_identifier_uri: None,
    };
    for (client_id, subject) in [("north", pairwise), ("east", WantedSubject::Public)] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let wanted = NewClient {
            client_id,
            name: client_id,
            scopes: &scopes,
            capabilities: &[],
            redirect_uris: &callbacks,
            post_logout_redirect_uris: &[],
            frontchannel_logout_uri: None,
            backchannel_logout_uri: Some(posted),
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
            created_by: None,
            subject,
        };
        let made_by = ClientChecker::Administrator(scope.tenant());
        let checked = check_new_client(app, made_by, wanted)
            .await
            .expect("a client");
        register_client(app, work.as_mut(), checked)
            .await
            .expect("a client");
        work.commit().await.expect("a commit");
    }
    let now = app.now();
    let open = |kind| Session {
        id: mint_id(app).expect("an identifier"),
        person: ada.id,
        secret_digest: vec![4; 32],
        state: SessionState::Active,
        kind,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(1),
        expires_at: now + Duration::hours(1),
    };
    let live = open(SessionKind::Browser);
    let offline = Session {
        secret_digest: Vec::new(),
        ..open(SessionKind::Offline)
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for session in [&live, &offline] {
        work.insert_session(session).await.expect("a session");
    }
    work.commit().await.expect("a commit");

    // Given at the first service of a pairwise client, and kept; a public
    // client is given none.
    let (drawn, again) = (mint_id(app).expect("an id"), mint_id(app).expect("an id"));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let first = work
        .record_served_client_and_sid(live.id, "north", drawn, None, now)
        .await;
    assert_eq!(first, Ok((ServedRecord::Written, Some(drawn), false)));
    let second = work
        .record_served_client_and_sid(live.id, "north", again, None, now)
        .await;
    assert_eq!(
        second,
        Ok((ServedRecord::AlreadyWritten, Some(drawn), false))
    );
    let public = work
        .record_served_client_and_sid(live.id, "east", again, None, now)
        .await;
    assert_eq!(public, Ok((ServedRecord::Written, None, false)));
    work.commit().await.expect("a commit");

    // Read back by the session, or by the client and the identifier alone,
    // each with what the realm asks of every sign-in.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let policy = SignInPolicy {
        second_factor: SecondFactorRule::Required,
        max_authentication_age: None,
    };
    work.write_sign_in_policy(&policy).await.expect("a policy");
    assert_eq!(
        work.read_client_sid(live.id, "north").await,
        Ok(Some(drawn))
    );
    assert_eq!(work.read_client_sid(live.id, "east").await, Ok(None));
    let seen = work
        .read_session_seen_by(live.id, "north")
        .await
        .expect("a read");
    assert_ne!(drawn, live.id);
    assert_eq!(
        seen.map(|(read, sid)| (read.session.id, read.policy, sid)),
        Some((live.id, policy, Some(drawn)))
    );
    let read = work.read_session(live.id).await.expect("a read");
    assert_eq!(read.map(|read| read.policy), Some(policy));
    let seen = work
        .read_session_seen_by(live.id, "east")
        .await
        .expect("a read");
    assert_eq!(
        seen.map(|(read, sid)| (read.session.id, sid)),
        Some((live.id, None))
    );
    for (client_id, sid, found) in [
        ("north", drawn, Some(live.id)),
        ("east", drawn, None),
        ("north", offline.id, None),
    ] {
        let read = work
            .find_session_of_client_sid(client_id, sid)
            .await
            .expect("a read");
        let read = read.map(|read| (read.session.id, read.policy));
        let found = found.map(|session| (session, policy));
        assert_eq!(read, found, "{client_id} by {sid}");
    }
    // An offline session is found by its own identifier, for a client with a
    // refresh token in it, and for no other; a browser session never is.
    for (session, digest) in [(offline.id, 9), (live.id, 10)] {
        let refresh = RefreshToken {
            token_digest: vec![digest; 32],
            family: mint_id(app).expect("an id"),
            client_id: "north".to_owned(),
            person: ada.id,
            session,
            scopes: scopes.to_vec(),
            claims: None,
            issued_at: now,
            expires_at: now + Duration::hours(1),
        };
        work.insert_refresh_token(&refresh).await.expect("a token");
    }
    let found = work
        .find_session_of_client_sid("north", live.id)
        .await
        .expect("a read");
    assert_eq!(found.map(|read| read.session.id), None, "a browser session");
    let found = work
        .find_session_of_client_sid("north", offline.id)
        .await
        .expect("a read");
    assert_eq!(found.map(|read| read.session.id), Some(offline.id));
    let found = work
        .find_session_of_client_sid("east", offline.id)
        .await
        .expect("a read");
    assert_eq!(found.map(|read| read.session.id), None, "not its token");
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(other).await.expect("a unit of work");
    let found = work
        .find_session_of_client_sid("north", drawn)
        .await
        .expect("a read");
    assert!(found.is_none(), "another realm finds nothing");
    drop(work);

    // The end of the session reads them, and so does the take of what was
    // kept of it.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let listed = work.list_served_clients(&[live.id], 10, 10, None).await;
    let listed = listed.expect("the clients").sessions.remove(0).first;
    let told: Vec<_> = listed
        .iter()
        .map(|client| {
            (
                client.client_id.as_str(),
                client.client_sid,
                client.subject_type.clone(),
            )
        })
        .collect();
    let sector = Sector::read_host("rp.saffui.github.io").expect("a sector");
    let sector = SubjectType::Pairwise(sector);
    assert_eq!(
        told,
        [
            ("east", None, SubjectType::Public),
            ("north", Some(drawn), sector.clone())
        ]
    );
    let keeping = Keeping {
        person: ada.id,
        ended: now,
        until: now + Duration::hours(1),
    };
    let kept = work
        .list_served_clients(&[live.id], 0, 0, Some(keeping))
        .await;
    assert!(kept.is_ok(), "{kept:?}");
    let taken = work
        .take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, now)
        .await;
    let taken: Vec<_> = taken
        .expect("the pairs")
        .pairs
        .into_iter()
        .map(|pair| {
            (
                pair.client.client_id,
                pair.client.client_sid,
                pair.client.subject_type,
            )
        })
        .collect();
    assert_eq!(
        taken,
        [
            ("east".to_owned(), None, SubjectType::Public),
            ("north".to_owned(), Some(drawn), sector)
        ]
    );
    work.commit().await.expect("a commit");
}

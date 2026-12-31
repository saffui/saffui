use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::app::App;
use crate::claims::store::MailLocales;
use crate::directory::email::{EmailChallenge, EmailProof};
use crate::directory::store::PersonToTell;
use crate::ids::mint_id;
use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::{create_person, create_realm};

/// A challenge of `session` for `person`, sent at `sent_at`, whose digests
/// are made of `digest`.
fn describe(session: Uuid, person: Uuid, digest: u8, sent_at: OffsetDateTime) -> EmailChallenge {
    EmailChallenge {
        session,
        person,
        address_digest: vec![digest; 32],
        code_digest: vec![digest + 1; 32],
        sent_at,
        expires_at: sent_at + Duration::minutes(10),
    }
}

/// What a challenge described with `digest` is judged against.
fn describe_proof(digest: u8, attempts: u32) -> EmailProof {
    EmailProof {
        address_digest: vec![digest; 32],
        code_digest: vec![digest + 1; 32],
        attempts,
    }
}

/// Writes a session of `person`, active until `expires_at`.
async fn write_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    expires_at: OffsetDateTime,
) -> Uuid {
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![8; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: app.now(),
        expires_at,
    };
    work.insert_session(&session).await.expect("a session");
    session.id
}

/// What every storage must answer of the codes sent to prove an address:
/// each is kept in the session that asked for it, and counted at, read and
/// spent there alone, while that session is active and unexpired.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_email_contract(app: &App) {
    let scope = create_realm(app, "contract-email").await;
    let other = create_realm(app, "contract-email-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery")
        .await
        .id;
    let now = app.now();
    let (wait, hour) = (Duration::minutes(1), Duration::hours(1));

    // Each session keeps its own challenge, and waits its own minute.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let first = write_session(app, work.as_mut(), ada, now + hour).await;
    let second = write_session(app, work.as_mut(), ada, now + hour).await;
    let kept = describe(first, ada, 1, now);
    assert_eq!(
        work.replace_email_challenge(&kept, now - wait).await,
        Ok(true)
    );
    let beside = describe(second, ada, 3, now + Duration::seconds(30));
    assert_eq!(
        work.replace_email_challenge(&beside, beside.sent_at - wait)
            .await,
        Ok(true),
        "within the minute of another session"
    );
    let too_soon = describe(first, ada, 5, now + Duration::seconds(59));
    assert_eq!(
        work.replace_email_challenge(&too_soon, too_soon.sent_at - wait)
            .await,
        Ok(false)
    );
    assert_eq!(work.read_email_code_instant(first).await, Ok(Some(now)));
    let instant = work.read_email_code_instant(second).await;
    assert_eq!(instant, Ok(Some(beside.sent_at)));
    work.commit().await.expect("a commit");

    // Each attempt is counted at the challenge of its session and answered
    // with what it is judged against, up to the bound and no further.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for attempt in 1..=3 {
        assert_eq!(
            work.count_email_attempt(first, ada, now, 3).await,
            Ok(Some(describe_proof(1, attempt))),
            "the challenge that was not replaced"
        );
    }
    assert_eq!(
        work.count_email_attempt(first, ada, now, 3).await,
        Ok(None),
        "a fourth attempt is judged against nothing"
    );
    assert_eq!(
        work.count_email_attempt(second, ada, now, 5).await,
        Ok(Some(describe_proof(3, 1))),
        "the other session counts from none"
    );
    work.commit().await.expect("a commit");
    {
        let mut abandoned = app.storage.begin(scope).await.expect("a unit of work");
        let next = abandoned.count_email_attempt(first, ada, now, 4).await;
        assert_eq!(
            next,
            Ok(Some(describe_proof(1, 4))),
            "the count was kept: a fourth of four"
        );
    }

    // The one that replaces it starts with no attempt counted, and the
    // challenge of the other session stays as it was.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let later = now + wait;
    let replacing = describe(first, ada, 7, later);
    assert_eq!(
        work.replace_email_challenge(&replacing, later - wait).await,
        Ok(true),
        "a minute later, to the instant"
    );
    assert_eq!(
        work.count_email_attempt(first, ada, later, 1).await,
        Ok(Some(describe_proof(7, 1)))
    );
    assert_eq!(
        work.count_email_attempt(first, ada, replacing.expires_at, 5)
            .await,
        Ok(None),
        "expired to the instant"
    );
    assert_eq!(
        work.count_email_attempt(second, ada, later, 5).await,
        Ok(Some(describe_proof(3, 2)))
    );
    let nobody = Uuid::from_u128(9);
    let counted = work.count_email_attempt(nobody, ada, later, 5).await;
    assert_eq!(counted, Ok(None), "no session asked for it");
    work.commit().await.expect("a commit");

    check_that_a_challenge_is_of_its_realm(app, other, &replacing).await;
    check_that_a_challenge_is_spent_as_it_was_judged(app, scope, &kept, &replacing, &beside).await;
    check_that_a_challenge_is_of_its_session(app, scope, ada).await;
    check_that_an_address_is_verified_once(app, scope, ada).await;
    check_that_the_locales_of_a_mail_are_read_as_written(app, scope, other, ada).await;
    check_that_whom_a_notice_goes_to_is_read_whole(app, scope, other, ada).await;
}

/// Neither counted at, read, replaced nor removed from another realm.
async fn check_that_a_challenge_is_of_its_realm(
    app: &App,
    other: RealmScope,
    kept: &EmailChallenge,
) {
    let (session, person, later) = (kept.session, kept.person, kept.sent_at);
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    let counted = elsewhere.count_email_attempt(session, person, later, 5);
    assert_eq!(counted.await, Ok(None));
    let spent = elsewhere.spend_email_challenge(session, person, &kept.code_digest, later);
    assert_eq!(spent.await, Ok(false));
    assert_eq!(elsewhere.read_email_code_instant(session).await, Ok(None));
    assert_eq!(
        elsewhere
            .mark_email_verified(person, "ada@example.org")
            .await,
        Ok(false)
    );
    assert_eq!(
        elsewhere.replace_email_challenge(kept, later).await,
        Err(StorageError::Failed),
        "a challenge is of a session of its realm"
    );
}

/// A challenge is spent while it is the one that was judged, alive, of its
/// person and in its session, and once; the one of another session stays.
async fn check_that_a_challenge_is_spent_as_it_was_judged(
    app: &App,
    scope: RealmScope,
    replaced: &EmailChallenge,
    kept: &EmailChallenge,
    beside: &EmailChallenge,
) {
    let (session, person, later) = (kept.session, kept.person, kept.sent_at);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (spent_in, spent_for, digest, at, refused) in [
        (
            session,
            person,
            &replaced.code_digest,
            later,
            "the first was replaced",
        ),
        (
            session,
            Uuid::from_u128(9),
            &kept.code_digest,
            later,
            "of its person alone",
        ),
        (
            beside.session,
            person,
            &kept.code_digest,
            later,
            "in its session alone",
        ),
        (
            session,
            person,
            &kept.code_digest,
            kept.expires_at,
            "expired to the instant",
        ),
    ] {
        let spent = work.spend_email_challenge(spent_in, spent_for, digest, at);
        assert_eq!(spent.await, Ok(false), "{refused}");
    }
    let spent = work.spend_email_challenge(session, person, &kept.code_digest, later);
    assert_eq!(spent.await, Ok(true));
    let spent = work.spend_email_challenge(session, person, &kept.code_digest, later);
    assert_eq!(spent.await, Ok(false), "spent once");
    let counted = work.count_email_attempt(session, person, later, 5).await;
    assert_eq!(counted, Ok(None));
    assert_eq!(work.read_email_code_instant(session).await, Ok(None));
    let instant = work.read_email_code_instant(beside.session).await;
    assert_eq!(
        instant,
        Ok(Some(beside.sent_at)),
        "the other session keeps its own"
    );
    work.commit().await.expect("a commit");
}

/// A challenge is counted at and spent while its session is active,
/// unexpired and of its person. Kept for a session that ended, or for a
/// session of another person, it is never judged; and a challenge of one
/// person never replaces the one a session holds for another.
async fn check_that_a_challenge_is_of_its_session(app: &App, scope: RealmScope, ada: Uuid) {
    let bob = create_person(app, scope, "bob", "correct horse battery")
        .await
        .id;
    let now = app.now();
    let wait = Duration::minutes(1);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let ended = write_session(app, work.as_mut(), ada, now + Duration::hours(1)).await;
    let brief = write_session(app, work.as_mut(), ada, now + wait).await;
    let of_bob = write_session(app, work.as_mut(), bob, now + Duration::hours(1)).await;
    for (session, digest) in [(ended, 11), (brief, 13), (of_bob, 15)] {
        let challenge = describe(session, ada, digest, now);
        let kept = work.replace_email_challenge(&challenge, now - wait);
        assert_eq!(kept.await, Ok(true), "kept, as the key allows it");
    }
    assert_eq!(work.end_session(ended).await, Ok(true));
    let past = now + Duration::minutes(2);
    assert_eq!(
        work.count_email_attempt(brief, ada, now, 5).await,
        Ok(Some(describe_proof(13, 1))),
        "while the session lasts"
    );
    for (session, person, at, digest) in [
        (ended, ada, now, 12),
        (brief, ada, past, 14),
        (of_bob, ada, now, 16),
        (of_bob, bob, now, 16),
    ] {
        let counted = work.count_email_attempt(session, person, at, 5).await;
        assert_eq!(counted, Ok(None), "counted at {digest}");
        let code_digest = [digest; 32];
        let spent = work.spend_email_challenge(session, person, &code_digest, at);
        assert_eq!(spent.await, Ok(false), "spent at {digest}");
    }
    let of_another = describe(of_bob, bob, 17, now + wait);
    assert_eq!(
        work.replace_email_challenge(&of_another, now).await,
        Ok(false),
        "a challenge of another person replaces none"
    );
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let stray = describe(Uuid::from_u128(9), ada, 19, now);
    assert_eq!(
        work.replace_email_challenge(&stray, now).await,
        Err(StorageError::Failed),
        "a challenge is of a session"
    );
}

async fn check_that_an_address_is_verified_once(app: &App, scope: RealmScope, person: Uuid) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.mark_email_verified(person, "eve@example.org").await,
        Ok(false),
        "another address than the one the person has"
    );
    for (enabled, proven) in [(false, Ok(false)), (true, Ok(true))] {
        let was = work.set_person_enabled(person, enabled).await;
        assert_eq!(was, Ok(Some(!enabled)));
        let marked = work.mark_email_verified(person, "ada@example.org").await;
        assert_eq!(marked, proven, "an account open: {enabled}");
    }
    assert_eq!(
        work.mark_email_verified(person, "ada@example.org").await,
        Ok(false),
        "said once"
    );
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_person(person).await.expect("a read");
    assert!(read.is_some_and(|person| person.email_verified));
    drop(work);

    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    let session = Uuid::from_u128(9);
    let spent = snapshot.spend_email_challenge(session, person, &[6; 32], app.now());
    assert!(spent.await.is_err());
}

async fn check_that_the_locales_of_a_mail_are_read_as_written(
    app: &App,
    scope: RealmScope,
    other: RealmScope,
    person: Uuid,
) {
    let nothing = MailLocales {
        locale: None,
        mail_locale: None,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.read_mail_locales(person).await.as_ref(),
        Ok(&nothing),
        "nothing written"
    );
    let attributes = serde_json::json!({ "locale": "fr-CA", "team": "ops" });
    let attributes = attributes.as_object().expect("an object");
    work.lock_person_attributes(person).await.expect("a lock");
    work.write_person_attributes(person, attributes)
        .await
        .expect("attributes");
    work.lock_realm_settings().await.expect("a lock");
    let settings = serde_json::json!({ "mail_locale": "es", "max_persons": 3 });
    work.write_realm_settings(&settings)
        .await
        .expect("settings");
    work.commit().await.expect("a commit");

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let written = MailLocales {
        locale: Some(serde_json::json!("fr-CA")),
        mail_locale: Some(serde_json::json!("es")),
    };
    assert_eq!(
        work.read_mail_locales(person).await.as_ref(),
        Ok(&written),
        "as written, whatever the catalog holds"
    );
    let recipient = work.read_link_recipient("ada@example.org").await;
    assert_eq!(recipient.expect("a read").locales, written);
    drop(work);
    let mut work = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        work.read_mail_locales(person).await.as_ref(),
        Ok(&nothing),
        "none of another realm"
    );
}

/// Once their address was proved and their locales written, with the later of
/// two data keys, then once their account closed.
async fn check_that_whom_a_notice_goes_to_is_read_whole(
    app: &App,
    scope: RealmScope,
    other: RealmScope,
    person: Uuid,
) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let latest = WrappedDataKey {
        generation: 2,
        wrapped: b"another key".to_vec(),
    };
    work.insert_data_key(&latest).await.expect("a data key");
    let mut known = PersonToTell {
        address: Some("ada@example.org".to_owned()),
        verified: true,
        enabled: true,
        locales: work.read_mail_locales(person).await.expect("locales"),
        realm: "contract-email".to_owned(),
        data_key: Some(latest),
    };
    let read = work.read_person_to_tell(person).await;
    assert_eq!(read.as_ref(), Ok(&known));
    let closed = work.set_person_enabled(person, false).await;
    assert_eq!(closed, Ok(Some(true)));
    known.enabled = false;
    assert_eq!(work.read_person_to_tell(person).await, Ok(known));
    let unknown = work.read_person_to_tell(Uuid::from_u128(9)).await;
    assert_eq!(unknown, Err(StorageError::Failed));
    drop(work);
    let bob = create_person(app, other, "bob", "another battery").await.id;
    let mut work = app.storage.begin(other).await.expect("a unit of work");
    let elsewhere = work.read_person_to_tell(person).await;
    assert_eq!(elsewhere, Err(StorageError::Failed));
    let theirs = work.read_person_to_tell(bob).await.expect("a person");
    let read = (theirs.verified, theirs.enabled, theirs.realm.as_str());
    assert_eq!(read, (false, true, "contract-email-other"));
}

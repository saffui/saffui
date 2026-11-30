use time::Duration;
use uuid::Uuid;

use crate::app::App;
use crate::directory::email::{EmailChallenge, EmailProof};
use crate::ports::storage::StorageError;
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::{create_person, create_realm};

/// What every storage must answer of the codes sent to prove an address.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_email_contract(app: &App) {
    let scope = create_realm(app, "contract-email").await;
    let other = create_realm(app, "contract-email-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let wait = Duration::minutes(1);
    let describe = |person: Uuid, digest: u8, sent_at| EmailChallenge {
        person,
        address_digest: vec![digest; 32],
        code_digest: vec![digest + 1; 32],
        sent_at,
        expires_at: sent_at + Duration::minutes(10),
    };
    let proof = |digest: u8, attempts: u32| {
        Some(EmailProof {
            address_digest: vec![digest; 32],
            code_digest: vec![digest + 1; 32],
            attempts,
        })
    };

    // A challenge is kept, and another replaces it only once it was sent
    // long enough ago.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let first = describe(ada.id, 1, now);
    assert_eq!(
        work.replace_email_challenge(&first, now - wait).await,
        Ok(true)
    );
    let too_soon = describe(ada.id, 3, now + Duration::seconds(59));
    assert_eq!(
        work.replace_email_challenge(&too_soon, too_soon.sent_at - wait)
            .await,
        Ok(false)
    );
    work.commit().await.expect("a commit");

    // Each attempt is counted and answered with what it is judged against,
    // up to the bound and no further.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for attempt in 1..=3 {
        assert_eq!(
            work.count_email_attempt(ada.id, now, 3).await,
            Ok(proof(1, attempt)),
            "the challenge that was not replaced"
        );
    }
    assert_eq!(
        work.count_email_attempt(ada.id, now, 3).await,
        Ok(None),
        "a fourth attempt is judged against nothing"
    );
    work.commit().await.expect("a commit");
    {
        let mut abandoned = app.storage.begin(scope).await.expect("a unit of work");
        let next = abandoned.count_email_attempt(ada.id, now, 4).await;
        assert_eq!(
            next,
            Ok(proof(1, 4)),
            "the count was kept: a fourth of four"
        );
    }

    // The one that replaces it starts with no attempt counted.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let later = now + wait;
    let second = describe(ada.id, 5, later);
    assert_eq!(
        work.replace_email_challenge(&second, later - wait).await,
        Ok(true),
        "a minute later, to the instant"
    );
    assert_eq!(
        work.count_email_attempt(ada.id, later, 1).await,
        Ok(proof(5, 1))
    );
    assert_eq!(
        work.count_email_attempt(ada.id, second.expires_at, 5).await,
        Ok(None),
        "expired to the instant"
    );
    assert_eq!(
        work.count_email_attempt(Uuid::from_u128(9), later, 5).await,
        Ok(None),
        "nobody was sent it"
    );
    work.commit().await.expect("a commit");

    check_that_a_challenge_is_spent_as_it_was_judged(app, scope, &first, &second).await;
    check_that_a_challenge_is_of_its_realm(app, scope, other, &second).await;
    check_that_an_address_is_verified_once(app, scope, ada.id).await;
}

/// When the code a person has was sent is told, whatever became of its
/// attempts. It is spent while it is the one that was judged, and by its
/// person alone.
async fn check_that_a_challenge_is_spent_as_it_was_judged(
    app: &App,
    scope: RealmScope,
    replaced: &EmailChallenge,
    kept: &EmailChallenge,
) {
    let (person, nobody) = (kept.person, Uuid::from_u128(9));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.read_email_code_instant(person).await,
        Ok(Some(kept.sent_at)),
        "the one that replaced the first"
    );
    assert_eq!(work.read_email_code_instant(nobody).await, Ok(None));
    assert_eq!(
        work.spend_email_challenge(person, &replaced.code_digest)
            .await,
        Ok(false),
        "the first was replaced"
    );
    assert_eq!(
        work.spend_email_challenge(nobody, &kept.code_digest).await,
        Ok(false)
    );
    work.commit().await.expect("a commit");
}

/// Neither counted at, replaced nor removed from another realm.
async fn check_that_a_challenge_is_of_its_realm(
    app: &App,
    scope: RealmScope,
    other: RealmScope,
    kept: &EmailChallenge,
) {
    let (person, later) = (kept.person, kept.sent_at);
    let judged = Some(EmailProof {
        address_digest: kept.address_digest.clone(),
        code_digest: kept.code_digest.clone(),
        attempts: 2,
    });
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(
        elsewhere.count_email_attempt(person, later, 5).await,
        Ok(None)
    );
    assert_eq!(
        elsewhere
            .spend_email_challenge(person, &kept.code_digest)
            .await,
        Ok(false)
    );
    assert_eq!(elsewhere.read_email_code_instant(person).await, Ok(None));
    assert_eq!(
        elsewhere
            .mark_email_verified(person, "ada@example.org")
            .await,
        Ok(false)
    );
    assert_eq!(
        elsewhere.replace_email_challenge(kept, later).await,
        Err(StorageError::Failed),
        "a challenge is of a person of its realm"
    );
    drop(elsewhere);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.count_email_attempt(person, later, 5).await,
        Ok(judged.clone())
    );
    assert_eq!(
        work.spend_email_challenge(person, &kept.code_digest).await,
        Ok(true)
    );
    assert_eq!(
        work.spend_email_challenge(person, &kept.code_digest).await,
        Ok(false),
        "spent once"
    );
    assert_eq!(work.count_email_attempt(person, later, 5).await, Ok(None));
    assert_eq!(work.read_email_code_instant(person).await, Ok(None));
    work.commit().await.expect("a commit");
}

async fn check_that_an_address_is_verified_once(app: &App, scope: RealmScope, person: Uuid) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(
        work.mark_email_verified(person, "eve@example.org").await,
        Ok(false),
        "another address than the one the person has"
    );
    assert_eq!(
        work.mark_email_verified(person, "ada@example.org").await,
        Ok(true)
    );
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
    assert!(
        snapshot
            .spend_email_challenge(person, &[6; 32])
            .await
            .is_err()
    );
}

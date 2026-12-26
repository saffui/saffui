use time::{Duration, OffsetDateTime};

use super::{ask_held_factors, write_password_session};
use crate::app::App;
use crate::ids::mint_id;
use crate::login::session::{HeldFactors, Session};
use crate::login::store::RecoveryCodes;
use crate::testkit::fixtures::{create_person, create_realm};

/// What any storage owes to the recovery codes of a person: a code is spent
/// once, by its person alone and in no other realm, and not at all by a unit
/// that does not commit; a draw takes the place of every code left; and the
/// set is held since the first one, after every session of the person, until
/// it is removed, its last code spent or not.
///
/// # Panics
///
/// Panics when the storage breaks the contract.
pub async fn check_recovery_codes_contract(app: &App) {
    let scope = create_realm(app, "contract-recovery").await;
    let other = create_realm(app, "contract-recovery-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let bob = create_person(app, scope, "bob", "correct horse battery").await;
    let (ada, bob, now) = (ada.id, bob.id, app.now());
    let digests = |from: u8| -> Vec<Vec<u8>> { (from..from + 10).map(|n| vec![n; 32]).collect() };
    let set = |left, drawn_at| Ok(Some(RecoveryCodes { left, drawn_at }));
    let held = |recovery_since: Option<OffsetDateTime>| {
        let held = HeldFactors {
            recovery_since,
            ..HeldFactors::default()
        };
        [held; 2]
    };

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_recovery_codes(ada).await, Ok(None));
    assert_eq!(work.spend_recovery_code(ada, &[1; 32]).await, Ok(false));
    assert_eq!(work.delete_recovery_codes(ada).await, Ok(None));
    assert_eq!(
        ask_held_factors(app, work.as_mut(), ada).await,
        held(None),
        "their last session is opened now"
    );
    let drawn = work.replace_recovery_codes(ada, &digests(1), now).await;
    assert_eq!(drawn, Ok(()));
    assert_eq!(work.read_recovery_codes(ada).await, set(10, now));
    let since = Some(now + Duration::MICROSECOND);
    assert_eq!(
        ask_held_factors(app, work.as_mut(), ada).await,
        held(since),
        "just after their last session"
    );
    work.commit().await.expect("a commit");

    // Of nobody else, and nowhere else.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_recovery_codes(bob).await, Ok(None));
    assert_eq!(work.spend_recovery_code(bob, &[1; 32]).await, Ok(false));
    assert_eq!(work.delete_recovery_codes(bob).await, Ok(None));
    assert_eq!(ask_held_factors(app, work.as_mut(), bob).await, held(None));
    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    assert_eq!(elsewhere.read_recovery_codes(ada).await, Ok(None));
    assert_eq!(
        elsewhere.spend_recovery_code(ada, &[1; 32]).await,
        Ok(false)
    );
    assert_eq!(elsewhere.delete_recovery_codes(ada).await, Ok(None));
    drop(elsewhere);

    // Spent once, and not at all by a unit that does not commit.
    assert_eq!(work.spend_recovery_code(ada, &[1; 32]).await, Ok(true));
    assert_eq!(work.read_recovery_codes(ada).await, set(9, now));
    drop(work);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.spend_recovery_code(ada, &[1; 32]).await, Ok(true));
    work.commit().await.expect("a commit");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.spend_recovery_code(ada, &[1; 32]).await, Ok(false));
    assert_eq!(work.spend_recovery_code(ada, &[99; 32]).await, Ok(false));
    assert_eq!(work.read_recovery_codes(ada).await, set(9, now));

    // A new draw voids the codes left, and is dated to the microsecond: the
    // set is held since the first.
    let later = now + Duration::hours(1);
    let within = later + Duration::nanoseconds(1_234);
    let drawn = work.replace_recovery_codes(ada, &digests(20), within).await;
    assert_eq!(drawn, Ok(()));
    let drawn_at = later + Duration::MICROSECOND;
    assert_eq!(work.read_recovery_codes(ada).await, set(10, drawn_at));
    assert_eq!(work.spend_recovery_code(ada, &[2; 32]).await, Ok(false));
    for digest in digests(20) {
        assert_eq!(work.spend_recovery_code(ada, &digest).await, Ok(true));
    }
    assert_eq!(work.read_recovery_codes(ada).await, set(0, drawn_at));
    assert_eq!(
        ask_held_factors(app, work.as_mut(), ada).await,
        held(since),
        "the last code spent, the set is still held"
    );

    // Removed, it is held no more, and the next one is held since later.
    assert_eq!(work.delete_recovery_codes(ada).await, Ok(Some(0)));
    assert_eq!(work.read_recovery_codes(ada).await, Ok(None));
    assert_eq!(ask_held_factors(app, work.as_mut(), ada).await, held(None));
    let opened = write_password_session(app, work.as_mut(), ada).await;
    let read = work.read_session(opened).await.expect("a read");
    let last = Session {
        id: mint_id(app).expect("an identifier"),
        authenticated_at: later,
        ..read.expect("the session").session
    };
    work.insert_session(&last).await.expect("a session");
    let drawn = work.replace_recovery_codes(ada, &digests(40), now).await;
    assert_eq!(drawn, Ok(()));
    let since = Some(later + Duration::MICROSECOND);
    assert_eq!(ask_held_factors(app, work.as_mut(), ada).await, held(since));
    assert_eq!(work.delete_recovery_codes(ada).await, Ok(Some(10)));
    work.commit().await.expect("a commit");
}

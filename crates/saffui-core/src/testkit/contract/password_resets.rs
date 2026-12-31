use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::sign_in_links::{describe_link, write_request, write_session};
use crate::app::App;
use crate::directory::Person;
use crate::events::{Channel, MailPurpose, OutboxMessage};
use crate::ids::mint_id;
use crate::login::store::{NewResetLink, ResetKept};
use crate::ports::storage::UnitOfWork;
use crate::testkit::fixtures::create_realm;

const COUNTER: [u8; 32] = [9; 32];
const ADA: &str = "ada@example.org";
/// How many links the day of the realm holds in the contract.
const MOST_MAILED: u32 = 5;

/// A link of `person`, whose digest is made of `digest`.
///
/// # Panics
///
/// If the application draws no identifier.
#[must_use]
pub fn describe_reset_link(app: &App, person: Uuid, address: &str, digest: u8) -> NewResetLink {
    let (now, lifetime) = (app.now(), Duration::minutes(30));
    NewResetLink {
        person,
        address: Zeroizing::new(address.to_owned()),
        token_digest: vec![digest; 32],
        expires_at: now + lifetime,
        mail: OutboxMessage {
            id: mint_id(app).expect("an identifier"),
            channel: Channel::Email,
            purpose: Some(MailPurpose::PasswordResetLink),
            recipient: None,
            sealed_content: b"sealed".to_vec(),
            lifetime,
        },
        counter: COUNTER.to_vec(),
        bucket_start: now,
        window_start: now - Duration::days(1),
        most_mailed: MOST_MAILED,
    }
}

/// A person of that name, whose address is `verified`, with a password set at
/// `set_at` if they have one.
async fn write_person(
    app: &App,
    work: &mut dyn UnitOfWork,
    name: &str,
    [email_verified, enabled]: [bool; 2],
    set_at: Option<OffsetDateTime>,
) -> Uuid {
    let person = Person {
        id: mint_id(app).expect("an identifier"),
        username: name.to_owned(),
        email: Some(format!("{name}@example.org")),
        email_verified,
        display_name: None,
        enabled,
        created_at: app.now(),
    };
    work.insert_person(&person).await.expect("a person");
    if let Some(set_at) = set_at {
        let written = work.insert_password(person.id, "$first", set_at).await;
        written.expect("a password");
    }
    person.id
}

/// What every storage must answer of the links to set a password: whom one is
/// kept for, how many the day of the realm holds, whose password it
/// sets and until when, and the date of the password it sets, or of one
/// written without a link.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_password_resets_contract(app: &App) {
    check_that_a_link_is_kept_for_who_may_use_it_and_as_many_as_the_day_holds(app).await;
    check_that_a_link_sets_the_password_it_was_sent_for(app).await;
    check_that_a_new_password_is_dated_past_what_came_before(app, true).await;
    check_that_a_new_password_is_dated_past_what_came_before(app, false).await;
    check_that_a_password_is_written_for_whoever_has_one_or_none(app).await;
}

async fn check_that_a_link_is_kept_for_who_may_use_it_and_as_many_as_the_day_holds(app: &App) {
    let scope = create_realm(app, "contract-resets").await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let work = work.as_mut();
    let set_at = Some(app.now());
    let ada = write_person(app, work, "ada", [true; 2], set_at).await;
    let nobody = mint_id(app).expect("an identifier");
    let mut refused = vec![("nobody", nobody), ("another", ada)];
    for (name, standing, set_at) in [
        ("unverified", [false, true], set_at),
        ("disabled", [true, false], set_at),
        ("passwordless", [true; 2], None),
    ] {
        let person = write_person(app, work, name, standing, set_at).await;
        refused.push((name, person));
    }
    // A bucket at the start of the day counts, the one before does not.
    let window_start = describe_reset_link(app, ada, ADA, 1).window_start;
    for minutes in [0, -1, 60] {
        let start = window_start + Duration::minutes(minutes);
        let counted = work.record_login_failure(&COUNTER, start).await;
        counted.expect("a count");
    }

    for (name, person) in refused {
        let address = format!("{name}@example.org");
        for most_mailed in [MOST_MAILED, 1] {
            let mut link = describe_reset_link(app, person, &address, 2);
            link.most_mailed = most_mailed;
            let kept = work.keep_reset_link(&link).await;
            assert_eq!(kept, Ok(ResetKept::NobodyMailed), "{name}");
        }
        let read = work.read_reset_link(&[2; 32], app.now()).await;
        assert!(read.is_ok_and(|link| link.is_none()), "{name}");
    }
    // Two were counted already.
    for digest in [1, 3, 4] {
        let link = describe_reset_link(app, ada, ADA, digest);
        let kept = work.keep_reset_link(&link).await;
        assert_eq!(kept, Ok(ResetKept::Mailed));
    }
    let mut next = describe_reset_link(app, ada, ADA, 5);
    for later in [0, 1] {
        next.bucket_start += Duration::hours(later);
        let kept = work.keep_reset_link(&next).await;
        assert_eq!(kept, Ok(ResetKept::BudgetSpent), "in this bucket or a new");
    }
    let read = work.read_reset_link(&[5; 32], app.now()).await;
    assert!(read.is_ok_and(|link| link.is_none()));
    next.window_start += Duration::hours(1);
    let kept = work.keep_reset_link(&next).await;
    assert_eq!(kept, Ok(ResetKept::Mailed), "a day later");
}

async fn check_that_a_link_sets_the_password_it_was_sent_for(app: &App) {
    let scope = create_realm(app, "contract-resets-use").await;
    let other = create_realm(app, "contract-resets-use-other").await;
    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let ada = write_person(app, work.as_mut(), "ada", [true; 2], Some(now)).await;
    let bob = write_person(app, work.as_mut(), "bob", [true; 2], Some(now)).await;
    let links = [1, 2].map(|digest| describe_reset_link(app, ada, ADA, digest));
    for link in &links {
        let kept = work.keep_reset_link(link).await;
        assert_eq!(kept, Ok(ResetKept::Mailed));
    }
    let [link, sibling] = links;
    let last = link.expires_at - Duration::MICROSECOND;
    let read = work.read_reset_link(&link.token_digest, last).await;
    let read = read.expect("a read").expect("a live link");
    assert_eq!((read.person, read.address.as_str()), (ada, ADA));
    let locales = work.read_mail_locales(ada).await;
    assert_eq!(locales.expect("some"), read.locales);
    assert!(read.data_key.is_some(), "it seals what tells them");
    let read = work.read_reset_recipient(ADA).await.expect("a read");
    assert_eq!(read.person.map(|person| person.id), Some(ada));
    work.commit().await.expect("a commit");

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    let read = elsewhere.read_reset_link(&link.token_digest, now).await;
    assert!(read.is_ok_and(|link| link.is_none()), "of another realm");
    let set = elsewhere.replace_password(&link.token_digest, ada, "$other", now);
    assert_eq!(set.await, Ok(None), "of another realm");
    drop(elsewhere);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (digest, person, at) in [
        (&link.token_digest, ada, link.expires_at),
        (&link.token_digest, bob, now),
        (&vec![7; 32], ada, now),
    ] {
        let set = work.replace_password(digest, person, "$other", at).await;
        assert_eq!(set, Ok(None));
    }
    let gone = work.read_reset_link(&link.token_digest, link.expires_at);
    assert!(gone.await.is_ok_and(|link| link.is_none()), "expired");
    let set = work.replace_password(&link.token_digest, ada, "$second", last);
    assert_eq!(set.await, Ok(Some(last)));
    let stored = work.read_password(ada).await.expect("a read");
    let stored = stored.map(|stored| (stored.phc, stored.changed_at));
    assert_eq!(stored, Some(("$second".to_owned(), last)));
    let held = work.read_held_factors(ada).await.expect("a read");
    assert_eq!(held.password_since, Some(last));
    for dead in [&link, &sibling] {
        let read = work.read_reset_link(&dead.token_digest, now).await;
        assert!(read.is_ok_and(|link| link.is_none()), "a password later");
        let set = work.replace_password(&dead.token_digest, ada, "$third", now);
        assert_eq!(set.await, Ok(None), "a password later");
    }
    let untouched = work.read_password(bob).await.expect("a read");
    assert_eq!(untouched.map(|stored| stored.changed_at), Some(now));
}

/// Replaced `by_link`, or written without one.
async fn check_that_a_new_password_is_dated_past_what_came_before(app: &App, by_link: bool) {
    let scope = create_realm(app, &format!("contract-resets-date-{by_link}")).await;
    let (now, minute) = (app.now(), Duration::minutes(1));
    let just_after = |before: OffsetDateTime| before + Duration::MICROSECOND;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let work = work.as_mut();
    let ada = write_person(app, work, "ada", [true; 2], Some(now)).await;
    let bob = write_person(app, work, "bob", [true; 2], Some(now)).await;
    write_session(app, work, bob, now + 9 * minute).await;
    let mut before = now;
    for (digest, what) in [
        (1, "the password before"),
        (2, "a session of a node ahead"),
        (3, "a link sent by a node ahead"),
        (4, "a link sent by one, and used"),
    ] {
        let ahead = before + minute;
        if digest == 2 {
            write_session(app, work, ada, ahead).await;
        } else if digest > 2 {
            let request = write_request(app, work).await.id;
            let link = describe_link(app, request, Some(ada), digest, ahead);
            work.keep_sign_in_link(&link).await.expect("a link");
            if digest == 4 {
                let spent = work.spend_sign_in_link(request, &link.link_digest, now);
                assert!(spent.await.is_ok_and(|spent| spent.is_some()));
            }
        }
        let set = if by_link {
            let link = describe_reset_link(app, ada, ADA, 10 + digest);
            work.keep_reset_link(&link).await.expect("a link");
            let set = work.replace_password(&link.token_digest, ada, "$new", now);
            set.await.expect("a write").expect("a live link")
        } else {
            let set = work.write_password(ada, "$new", now).await;
            set.expect("a write")
        };
        let last = if digest == 1 { before } else { ahead };
        assert_eq!(set, just_after(last), "{what}, by a link: {by_link}");
        before = set;
    }
}

async fn check_that_a_password_is_written_for_whoever_has_one_or_none(app: &App) {
    let scope = create_realm(app, "contract-passwords-written").await;
    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let work = work.as_mut();
    let bob = write_person(app, work, "bob", [true; 2], Some(now)).await;
    let ada = write_person(app, work, "ada", [true; 2], Some(now)).await;
    let link = describe_reset_link(app, ada, ADA, 1);
    work.keep_reset_link(&link).await.expect("a link");
    let passwordless = write_person(app, work, "none", [true; 2], None).await;
    let later = now + Duration::minutes(1);
    for person in [ada, passwordless] {
        let set = work.write_password(person, "$given", later).await;
        assert_eq!(set, Ok(later));
        let stored = work.read_password(person).await.expect("a read");
        let stored = stored.map(|stored| (stored.phc, stored.changed_at));
        assert_eq!(stored, Some(("$given".to_owned(), later)));
    }
    let dead = work.read_reset_link(&link.token_digest, later).await;
    assert!(dead.is_ok_and(|link| link.is_none()), "a password later");
    let untouched = work.read_password(bob).await.expect("a read");
    assert_eq!(
        untouched.map(|stored| stored.phc),
        Some("$first".to_owned())
    );
    let nobody = mint_id(app).expect("an identifier");
    let written = work.write_password(nobody, "$given", now).await;
    assert!(written.is_err(), "a password is of a person of the realm");
}

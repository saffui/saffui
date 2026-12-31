use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::app::App;
use crate::events::{Channel, MailPurpose, OutboxMessage};
use crate::ids::mint_id;
use crate::login::policy::{SecondFactorRule, SignInPolicy};
use crate::login::session::{
    AuthenticationMethod, PasswordProof, Session, SessionKind, SessionState,
};
use crate::oidc::code::{KeptLink, LastLink, LinkCounters, NewLink, PendingAuthorization};
use crate::oidc::response::{ResponseMode, ResponseType};
use crate::ports::storage::UnitOfWork;
use crate::testkit::fixtures::{create_person, create_realm};

const COUNTER: [u8; 32] = [7; 32];
/// How many links the day of the realm holds in the contract.
const MOST_MAILED: u32 = 4;

pub(super) async fn write_request(app: &App, work: &mut dyn UnitOfWork) -> PendingAuthorization {
    let pending = PendingAuthorization {
        id: mint_id(app).expect("an identifier"),
        browser_digest: vec![4; 32],
        client_id: "webapp".to_owned(),
        redirect_uri: "https://app.example.org/cb".to_owned(),
        scopes: vec!["openid".to_owned()],
        state: None,
        nonce: None,
        response_type: ResponseType::Code,
        response_mode: ResponseMode::Query,
        code_challenge: Some("challenge".to_owned()),
        expires_at: app.now() + Duration::minutes(10),
        expected_subject: None,
        first_factor: None,
        key_proof: None,
        consent_prompted: false,
        consent_session: None,
        claims: None,
    };
    let written = work.insert_pending_authorization(&pending).await;
    written.expect("a pending request");
    pending
}

/// A link of `request` for `person`, sent at `sent_at`, whose digests are
/// made of `digest`, one of three a minute apart.
///
/// # Panics
///
/// If the application draws no identifier.
#[must_use]
pub fn describe_link(
    app: &App,
    request: Uuid,
    person: Option<Uuid>,
    digest: u8,
    sent_at: OffsetDateTime,
) -> NewLink {
    let day = Duration::days(1);
    NewLink {
        request,
        person,
        link_digest: vec![digest; 32],
        address_digest: vec![digest + 1; 32],
        sent_at,
        expires_at: sent_at + Duration::minutes(5),
        last_sent_by: sent_at - Duration::minutes(1),
        most_sends: 3,
        mail: OutboxMessage {
            id: mint_id(app).expect("an identifier"),
            channel: Channel::Email,
            purpose: Some(MailPurpose::SignInLink),
            recipient: None,
            sealed_content: b"sealed".to_vec(),
            lifetime: Duration::minutes(5),
        },
        counter: COUNTER.to_vec(),
        bucket_start: app.now(),
        window_start: app.now() - day,
        most_mailed: MOST_MAILED,
    }
}

/// What every storage must answer of the links mailed to sign in: where a
/// request stands, a link kept and counted in one go, a link spent once, who
/// an address is of, and since when a realm takes links.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_sign_in_links_contract(app: &App) {
    check_that_a_link_is_kept_counted_and_spent_once(app).await;
    check_that_no_link_is_kept_for_a_request_that_went_further(app).await;
    check_that_the_recipient_of_an_address_is_read_whoever_has_it(app).await;
    check_that_a_realm_opens_after_what_it_holds(app).await;
}

async fn check_that_a_link_is_kept_counted_and_spent_once(app: &App) {
    let scope = create_realm(app, "contract-links").await;
    let other = create_realm(app, "contract-links-other").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let (now, minute) = (app.now(), Duration::minutes(1));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let pending = write_request(app, work.as_mut()).await;
    let request = pending.id;
    let counters = LinkCounters {
        address: vec![6; 32],
        realm: COUNTER.to_vec(),
        window_start: now - Duration::days(1),
    };
    // A bucket at the start of the day counts, the one before does not.
    for (counter, start) in [
        (&counters.address, counters.window_start),
        (&counters.realm, counters.window_start - minute),
    ] {
        let counted = work.record_login_failure(counter, start).await;
        counted.expect("a count");
    }

    let standing = work.read_link_standing(request, now, Some(&counters)).await;
    let standing = standing.expect("a read").expect("a request");
    assert_eq!(standing.pending, pending);
    assert_eq!((standing.link, standing.open_since), (None, None));
    let counted = (standing.asked_for_address, standing.mailed_in_realm);
    assert_eq!(counted, (1, 0));
    let past = work.read_link_standing(request, pending.expires_at, None);
    assert_eq!(past.await, Ok(None));

    // One for nobody takes no place in the day; the next replaces it.
    let nobody = describe_link(app, request, None, 1, now);
    let kept = |budget_left| Ok(KeptLink::Kept { budget_left });
    assert_eq!(work.keep_sign_in_link(&nobody).await, kept(4));
    let link = describe_link(app, request, Some(ada.id), 3, now + minute);
    assert_eq!(work.keep_sign_in_link(&link).await, kept(3));
    let standing = work.read_link_standing(request, now, Some(&counters)).await;
    let standing = standing.expect("a read").expect("a request");
    let last = LastLink {
        spent: false,
        sends: 2,
        sent_at: link.sent_at,
    };
    assert_eq!(standing.link, Some(last));
    assert_eq!(standing.mailed_in_realm, 1);
    let unread = work.read_link_standing(request, now, None).await;
    let unread = unread.expect("a read").expect("a request");
    assert_eq!((unread.asked_for_address, unread.mailed_in_realm), (0, 0));
    work.commit().await.expect("a commit");

    // Refused, a link leaves with its unit what it wrote before.
    let sent_at = link.sent_at + minute;
    let early = describe_link(app, request, Some(ada.id), 5, sent_at - Duration::SECOND);
    let mut fourth = describe_link(app, request, Some(ada.id), 5, sent_at);
    fourth.most_sends = 2;
    for refused in [early, fourth] {
        let mut dropped = app.storage.begin(scope).await.expect("a unit of work");
        let answer = dropped.keep_sign_in_link(&refused).await;
        assert_eq!(answer, Ok(KeptLink::TooSoon));
    }
    // Full in the bucket of now, then in one before a new bucket.
    for (person, later) in [(Some(ada.id), 0), (None, 0), (None, 1)] {
        let mut dropped = app.storage.begin(scope).await.expect("a unit of work");
        let mut full = describe_link(app, request, person, 5, sent_at);
        full.most_mailed = 1;
        full.bucket_start += minute * later;
        let answer = dropped.keep_sign_in_link(&full).await;
        assert_eq!(answer, Ok(KeptLink::BudgetSpent), "whoever it is for");
    }

    let mut elsewhere = app.storage.begin(other).await.expect("a unit of work");
    let found = elsewhere.spend_sign_in_link(request, &link.link_digest, sent_at);
    assert_eq!(found.await, Ok(None));
    drop(elsewhere);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let another = write_request(app, work.as_mut()).await.id;
    for (request, digest, at) in [
        (request, &nobody.link_digest, sent_at),
        (another, &link.link_digest, sent_at),
        (request, &link.link_digest, link.expires_at),
    ] {
        let found = work.spend_sign_in_link(request, digest, at).await;
        assert_eq!(found, Ok(None));
    }
    let spent = work.spend_sign_in_link(request, &link.link_digest, sent_at);
    let spent = spent.await.expect("a spend").expect("the link");
    assert_eq!(spent.address_digest, link.address_digest);
    assert_eq!(spent.person.map(|person| person.id), Some(ada.id));
    let again = work.spend_sign_in_link(request, &link.link_digest, sent_at);
    assert_eq!(again.await, Ok(None));
    let standing = work.read_link_standing(request, now, None).await;
    let standing = standing.expect("a read").expect("a request");
    let used = LastLink {
        spent: true,
        ..last
    };
    assert_eq!(standing.link, Some(used));
    let of_one_gone = describe_link(app, another, Some(Uuid::nil()), 9, now);
    assert_eq!(work.keep_sign_in_link(&of_one_gone).await, kept(2));
    let spent = work.spend_sign_in_link(another, &of_one_gone.link_digest, now);
    let spent = spent.await.expect("a spend").expect("the link");
    assert_eq!(spent.person, None, "nobody else in their place");
    let after = describe_link(app, request, Some(ada.id), 5, sent_at);
    let after = work.keep_sign_in_link(&after).await;
    assert_eq!(after, Ok(KeptLink::TooSoon), "it was spent");
}

async fn check_that_no_link_is_kept_for_a_request_that_went_further(app: &App) {
    let scope = create_realm(app, "contract-links-further").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let now = app.now();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let proven = write_request(app, work.as_mut()).await.id;
    let owed = write_request(app, work.as_mut()).await;
    let password = PasswordProof::of_password_set_at(now);
    let marked = work.mark_first_factor(proven, ada.id, password, None, now);
    let marked = marked.await;
    assert_eq!(marked, Ok(true));
    let absent = mint_id(app).expect("an identifier");
    for (request, sent_at) in [(proven, now), (absent, now), (owed.id, owed.expires_at)] {
        let link = describe_link(app, request, Some(ada.id), 1, sent_at);
        assert_eq!(work.keep_sign_in_link(&link).await, Ok(KeptLink::Gone));
    }
    let session = write_session(app, work.as_mut(), ada.id, now).await;
    let marked = work.mark_consent_owed(owed.id, session, now).await;
    assert_eq!(marked, Ok(true));
    let link = describe_link(app, owed.id, Some(ada.id), 1, now);
    assert_eq!(work.keep_sign_in_link(&link).await, Ok(KeptLink::Gone));
}

async fn check_that_the_recipient_of_an_address_is_read_whoever_has_it(app: &App) {
    let scope = create_realm(app, "contract-links-recipient").await;
    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let known = work.read_link_recipient("ada@example.org").await;
    let known = known.expect("a read");
    assert_eq!(known.person, Some(ada), "the address not verified yet");
    let nobody = work.read_link_recipient("nobody@example.org").await;
    let nobody = nobody.expect("a read");
    assert_eq!(nobody.person, None);
    assert!(nobody.data_key.is_some(), "a mail is sealed all the same");
    assert_eq!(nobody.data_key, known.data_key);
}

/// Writes a session of `person` proven by their password at `at`.
pub(super) async fn write_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    at: OffsetDateTime,
) -> Uuid {
    let session = Session {
        id: mint_id(app).expect("an identifier"),
        person,
        secret_digest: vec![8; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: at,
        expires_at: at + Duration::hours(1),
    };
    work.insert_session(&session).await.expect("a session");
    session.id
}

async fn check_that_a_realm_opens_after_what_it_holds(app: &App) {
    let scope = create_realm(app, "contract-links-opening").await;
    let other = create_realm(app, "contract-links-opening-other").await;
    let (now, second) = (app.now(), Duration::SECOND);
    let mut work = app.storage.begin(other).await.expect("a unit of work");
    let bob = create_person(app, other, "bob", "correct horse battery").await;
    write_session(app, work.as_mut(), bob.id, now + 90 * second).await;
    work.commit().await.expect("a commit");

    let ada = create_person(app, scope, "ada", "correct horse battery").await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.lock_sign_in_policy().await.expect("a lock");
    let policy = work.read_sign_in_policy().await.expect("a policy");
    assert_eq!(policy, Some(SignInPolicy::default()));
    let written = SignInPolicy {
        second_factor: SecondFactorRule::Required,
        max_authentication_age: Some(Duration::hours(1)),
    };
    work.write_sign_in_policy(&written).await.expect("a policy");
    assert_eq!(work.read_sign_in_links_since().await, Ok(None));
    for (opened_at, since) in [
        (Some(now), Some(now)),
        (Some(now + second), Some(now)),
        (None, None),
        (None, None),
    ] {
        work.lock_sign_in_policy().await.expect("a lock");
        let changed = work.write_sign_in_links_since(opened_at).await;
        changed.expect("an instant");
        assert_eq!(work.read_sign_in_links_since().await, Ok(since));
    }

    // Past a session a node ahead opened, then past a link it sent.
    let ahead = now + 30 * second;
    let session = write_session(app, work.as_mut(), ada.id, ahead).await;
    assert_eq!(work.end_session(session).await, Ok(true));
    let request = write_request(app, work.as_mut()).await.id;
    for last in [ahead, ahead + second] {
        let opened = work.write_sign_in_links_since(Some(now)).await;
        opened.expect("an instant");
        let since = Some(last + Duration::MICROSECOND);
        assert_eq!(work.read_sign_in_links_since().await, Ok(since));
        work.write_sign_in_policy(&written).await.expect("a policy");
        let read = work.read_session(session).await.expect("a read");
        assert_eq!(read.expect("the session").links_since, since);
        let standing = work.read_link_standing(request, now, None).await;
        let standing = standing.expect("a read").expect("a request");
        assert_eq!(standing.open_since, since);
        let closed = work.write_sign_in_links_since(None).await;
        closed.expect("a change");
        let link = describe_link(app, request, None, 1, ahead + second);
        work.keep_sign_in_link(&link).await.expect("a link");
    }
    let policy = work.read_sign_in_policy().await.expect("a policy");
    assert_eq!(policy, Some(written), "the rules stay as they were");
}

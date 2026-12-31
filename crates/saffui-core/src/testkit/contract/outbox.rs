use async_trait::async_trait;
use time::Duration;
use uuid::Uuid;

use crate::app::App;
use crate::events::relay::{
    Claim, Claimed, ClaimedMessage, ExpiredMessage, Relay, Settled, Settlement, Share,
};
use crate::events::{Channel, MailPurpose, OutboxMessage};
use crate::ids::mint_id;
use crate::ports::crypto::WrappedDataKey;
use crate::tenancy::RealmScope;
use crate::testkit::clock::FixedClock;
use crate::testkit::fixtures::create_realm;

const LEASE: Duration = Duration::minutes(3);
/// More than a step of the contract takes on a database, whose clock runs.
const MARGIN: Duration = Duration::seconds(20);

/// How the outbox is told that time passed: it judges by a clock of its own,
/// which a test cannot read ahead.
#[async_trait]
pub trait Passage: Send + Sync {
    async fn let_pass(&self, time: Duration);
}

#[async_trait]
impl Passage for FixedClock {
    async fn let_pass(&self, time: Duration) {
        self.advance(time.unsigned_abs());
    }
}

/// A message of use for ten minutes.
fn describe(app: &App) -> OutboxMessage {
    OutboxMessage {
        id: mint_id(app).expect("an identifier"),
        channel: Channel::Email,
        purpose: None,
        recipient: None,
        sealed_content: b"sealed".to_vec(),
        lifetime: Duration::minutes(10),
    }
}

async fn write(app: &App, scope: RealmScope, messages: &[&OutboxMessage]) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for message in messages {
        work.insert_outbox_message(message)
            .await
            .expect("a message");
    }
    work.commit().await.expect("a commit");
}

async fn claim(app: &App, relay: &dyn Relay) -> Option<ClaimedMessage> {
    claim_but_of(app, relay, Share::Codes, &[]).await
}

/// Claims of a share as a node that passes over those realms does.
async fn claim_but_of(
    app: &App,
    relay: &dyn Relay,
    share: Share,
    passed_over: &[RealmScope],
) -> Option<ClaimedMessage> {
    let claim = Claim {
        token: mint_id(app).expect("an identifier"),
        held_for: LEASE,
        passed_over: passed_over
            .iter()
            .map(|scope| scope.realm().as_uuid())
            .collect(),
    };
    let claimed = relay
        .claim_message(share, &claim)
        .await
        .expect("an answer of the outbox");
    match claimed {
        Claimed::Message(claimed) => {
            assert_eq!(claimed.token, claim.token);
            Some(claimed)
        }
        Claimed::Nothing => None,
        Claimed::Undecodable => panic!("a row it wrote and cannot decode"),
    }
}

async fn claim_one(app: &App, relay: &dyn Relay) -> ClaimedMessage {
    claim(app, relay).await.expect("a message that is due")
}

async fn settle(relay: &dyn Relay, claimed: &ClaimedMessage, settlement: Settlement) -> Settled {
    relay
        .settle_message(claimed, settlement)
        .await
        .expect("an answer of the outbox")
}

async fn remove(relay: &dyn Relay, claimed: &ClaimedMessage) -> Settled {
    settle(relay, claimed, Settlement::Removed).await
}

async fn remove_expired(relay: &dyn Relay, most: u32) -> Vec<(Share, ExpiredMessage)> {
    relay
        .remove_expired_messages(most)
        .await
        .expect("an answer of the outbox")
}

/// What every storage must answer of the outbox, to the use cases that write
/// it and to the relay that empties it. The outbox must be empty, and the
/// clock of `app` the one it judges by.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_outbox_contract(app: &App, relay: &dyn Relay, passage: &dyn Passage) {
    check_that_a_message_waits_once_committed(app, relay, passage).await;
    check_that_a_claim_holds_its_message_until_it_ends(app, relay, passage).await;
    check_that_a_message_waits_for_its_next_attempt(app, relay, passage).await;
    check_that_an_expired_message_is_never_claimed(app, relay, passage).await;
    check_that_no_message_waits_past_its_expiry(app, relay, passage).await;
    check_that_a_message_given_back_stays_as_if_untried(app, relay, passage).await;
    check_that_a_claim_passes_over_the_realms_it_is_told(app, relay, passage).await;
    check_that_each_realm_is_relayed_with_the_key_of_a_generation(app, relay).await;
    check_that_a_claim_of_a_share_finds_none_of_the_other(app, relay).await;
}

/// A code, a link and what does not say what it is for are of one share, a
/// notice of the other.
async fn check_that_a_claim_of_a_share_finds_none_of_the_other(app: &App, relay: &dyn Relay) {
    let scope = create_realm(app, "contract-outbox-shares").await;
    let messages = [
        None,
        Some(MailPurpose::VerificationCode),
        Some(MailPurpose::SignInLink),
        Some(MailPurpose::PasswordResetLink),
        Some(MailPurpose::SecurityNotice),
    ]
    .map(|purpose| OutboxMessage {
        purpose,
        ..describe(app)
    });
    write(app, scope, &messages.each_ref()).await;
    let (codes, notices) = messages.split_at(4);

    for (share, of_share) in [(Share::Notices, notices), (Share::Codes, codes)] {
        let mut taken = 0;
        while let Some(claimed) = claim_but_of(app, relay, share, &[]).await {
            assert_eq!(remove(relay, &claimed).await, Settled::Written);
            assert!(of_share.iter().any(|message| message.id == claimed.id));
            taken += 1;
        }
        assert_eq!(taken, of_share.len(), "{share:?}");
    }
}

async fn check_that_a_message_waits_once_committed(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-outbox").await;
    let message = describe(app);
    assert_eq!(claim(app, relay).await, None, "nothing waits yet");
    {
        let mut abandoned = app.storage.begin(scope).await.expect("a unit of work");
        abandoned
            .insert_outbox_message(&message)
            .await
            .expect("a message");
        assert_eq!(
            claim(app, relay).await,
            None,
            "what did not commit is not there to send"
        );
    }
    assert_eq!(claim(app, relay).await, None, "nor what was abandoned");
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    assert!(snapshot.insert_outbox_message(&message).await.is_err());
    drop(snapshot);

    let before = app.now();
    write(app, scope, &[&message]).await;
    let claimed = claim_one(app, relay).await;
    let after = app.now();
    // Written by the clock of the storage, which is the one of `app` here.
    assert!(
        (before - Duration::SECOND..=after + Duration::SECOND).contains(&claimed.created_at),
        "{} is not now",
        claimed.created_at
    );
    assert_eq!(
        claimed,
        ClaimedMessage {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
            id: message.id,
            token: claimed.token,
            sealed_content: message.sealed_content.clone(),
            attempts: 1,
            created_at: claimed.created_at,
        }
    );
    assert_eq!(remove(relay, &claimed).await, Settled::Written);
    assert_eq!(
        remove(relay, &claimed).await,
        Settled::ClaimLost,
        "a message leaves once"
    );

    // Of use for as long as it was written to be, whatever that is.
    let brief = OutboxMessage {
        lifetime: MARGIN * 3,
        ..describe(app)
    };
    write(app, scope, &[&brief]).await;
    passage.let_pass(MARGIN * 2).await;
    assert_eq!(remove_expired(relay, 10).await, Vec::new());
    passage.let_pass(MARGIN).await;
    let expired = remove_expired(relay, 10).await;
    assert_eq!(expired.len(), 1, "as long as it was written to be");
}

async fn check_that_a_claim_holds_its_message_until_it_ends(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-outbox-claims").await;
    let (first, second) = (describe(app), describe(app));
    write(app, scope, &[&first]).await;
    passage.let_pass(Duration::SECOND).await;
    write(app, scope, &[&second]).await;

    // One at a time, the one due longest first.
    let taken = claim_one(app, relay).await;
    assert_eq!(taken.id, first.id);
    assert_eq!(claim_one(app, relay).await.id, second.id);
    passage.let_pass(LEASE - MARGIN).await;
    assert_eq!(claim(app, relay).await, None, "both are held");

    // A node that died: once its claim ran out, another takes the row under
    // a token of its own, and the first may settle it no more.
    passage.let_pass(MARGIN).await;
    let taken_over = claim_one(app, relay).await;
    assert_eq!((taken_over.id, taken_over.attempts), (first.id, 2));
    assert_ne!(taken_over.token, taken.token);
    for settlement in [
        Settlement::Removed,
        Settlement::Delayed {
            wait: Duration::ZERO,
        },
        // Past the expiry of the row, which another holds all the same.
        Settlement::Delayed {
            wait: Duration::hours(1),
        },
        Settlement::Returned,
    ] {
        assert_eq!(
            settle(relay, &taken, settlement).await,
            Settled::ClaimLost,
            "{settlement:?}"
        );
    }
    assert_eq!(remove(relay, &taken_over).await, Settled::Written);
    let rest = claim_one(app, relay).await;
    assert_eq!(rest.id, second.id);
    assert_eq!(remove(relay, &rest).await, Settled::Written);
}

async fn check_that_a_message_waits_for_its_next_attempt(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-outbox-retries").await;
    let message = describe(app);
    write(app, scope, &[&message]).await;

    let taken = claim_one(app, relay).await;
    let delayed = Settlement::Delayed {
        wait: Duration::minutes(1),
    };
    assert_eq!(settle(relay, &taken, delayed).await, Settled::Written);
    assert_eq!(
        settle(relay, &taken, delayed).await,
        Settled::ClaimLost,
        "a settled claim is over"
    );
    passage.let_pass(Duration::minutes(1) - MARGIN).await;
    assert_eq!(claim(app, relay).await, None, "not due again yet");
    passage.let_pass(MARGIN).await;
    let again = claim_one(app, relay).await;
    assert_eq!((again.id, again.attempts), (message.id, 2));
    assert_eq!(remove(relay, &again).await, Settled::Written);
}

async fn check_that_an_expired_message_is_never_claimed(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-outbox-expiry").await;
    let mut held = describe(app);
    held.purpose = Some(MailPurpose::SecurityNotice);
    write(app, scope, &[&held]).await;
    passage.let_pass(Duration::minutes(10) - MARGIN).await;
    let taken = claim_but_of(app, relay, Share::Notices, &[]).await;
    let taken = taken.expect("a notice that is due");
    let waiting = OutboxMessage {
        lifetime: MARGIN,
        ..describe(app)
    };
    write(app, scope, &[&waiting]).await;
    assert_eq!(
        remove_expired(relay, 10).await,
        Vec::new(),
        "both are of use"
    );

    passage.let_pass(MARGIN).await;
    assert_eq!(claim(app, relay).await, None, "expired");
    let expired = |share, message: &OutboxMessage| {
        let (realm, id) = (scope.realm().as_uuid(), message.id);
        (share, ExpiredMessage { realm, id })
    };
    assert_eq!(
        remove_expired(relay, 10).await,
        vec![expired(Share::Codes, &waiting)],
        "a message a node holds is that node's to settle"
    );
    passage.let_pass(LEASE).await;
    assert_eq!(
        remove_expired(relay, 0).await,
        Vec::new(),
        "no more than it was asked"
    );
    assert_eq!(
        remove_expired(relay, 10).await,
        vec![expired(Share::Notices, &held)],
        "its claim ran out"
    );
    assert_eq!(remove(relay, &taken).await, Settled::ClaimLost);
}

async fn check_that_no_message_waits_past_its_expiry(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-outbox-waits").await;
    let message = describe(app);
    write(app, scope, &[&message]).await;
    let half = Duration::minutes(5);

    // Five minutes of ten: it has the time of another attempt.
    let taken = claim_one(app, relay).await;
    let delayed = Settlement::Delayed { wait: half };
    assert_eq!(settle(relay, &taken, delayed).await, Settled::Written);
    passage.let_pass(half).await;

    // Five more: it would start as the message expires.
    let taken = claim_one(app, relay).await;
    assert_eq!(settle(relay, &taken, delayed).await, Settled::NoTimeLeft);
    assert_eq!(settle(relay, &taken, delayed).await, Settled::ClaimLost);
    passage.let_pass(half).await;
    assert_eq!(remove_expired(relay, 10).await, Vec::new(), "it left");
}

/// Whoever could not send it says nothing of it: it is due at once for
/// another, behind what already was, with every attempt it had, and stays
/// until it expires.
async fn check_that_a_message_given_back_stays_as_if_untried(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let scope = create_realm(app, "contract-outbox-returns").await;
    let (message, other) = (describe(app), describe(app));
    write(app, scope, &[&message]).await;
    passage.let_pass(Duration::SECOND).await;
    write(app, scope, &[&other]).await;

    let taken = claim_one(app, relay).await;
    assert_eq!(taken.id, message.id);
    let returned = Settlement::Returned;
    assert_eq!(settle(relay, &taken, returned).await, Settled::Written);
    assert_eq!(
        settle(relay, &taken, returned).await,
        Settled::ClaimLost,
        "a settled claim is over"
    );
    let next = claim_one(app, relay).await;
    assert_eq!(next.id, other.id, "behind what already was due");
    let again = claim_one(app, relay).await;
    assert_eq!((again.id, again.attempts), (message.id, 1), "as if untried");
    assert_eq!(remove(relay, &next).await, Settled::Written);

    // Whoever gives it back does so to its last moment: only that removes it.
    assert_eq!(settle(relay, &again, returned).await, Settled::Written);
    passage.let_pass(Duration::minutes(10) - MARGIN).await;
    let taken = claim_one(app, relay).await;
    assert_eq!(settle(relay, &taken, returned).await, Settled::Written);
    assert_eq!(remove_expired(relay, 10).await, Vec::new());
    passage.let_pass(MARGIN).await;
    let removed = remove_expired(relay, 10).await;
    let removed: Vec<Uuid> = removed.iter().map(|(_, expired)| expired.id).collect();
    assert_eq!(removed, [message.id], "only its expiry removes it");
}

async fn check_that_a_claim_passes_over_the_realms_it_is_told(
    app: &App,
    relay: &dyn Relay,
    passage: &dyn Passage,
) {
    let mut scopes = Vec::new();
    for name in [
        "contract-outbox-first",
        "contract-outbox-then",
        "contract-outbox-last",
    ] {
        let scope = create_realm(app, name).await;
        write(app, scope, &[&describe(app)]).await;
        passage.let_pass(Duration::SECOND).await;
        scopes.push(scope);
    }
    let [first, then, last] = scopes[..] else {
        panic!("three realms");
    };

    assert_eq!(
        claim_but_of(app, relay, Share::Codes, &[first, then, last]).await,
        None,
        "every realm is passed over"
    );
    for (passed_over, found) in [
        (vec![first, then], last),
        (vec![first], then),
        (vec![], first),
    ] {
        let taken = claim_but_of(app, relay, Share::Codes, &passed_over).await;
        let taken = taken.expect("a message of a realm it does not pass over");
        assert_eq!(taken.realm, found.realm().as_uuid());
        assert_eq!(remove(relay, &taken).await, Settled::Written);
    }
}

async fn check_that_each_realm_is_relayed_with_the_key_of_a_generation(
    app: &App,
    relay: &dyn Relay,
) {
    let mut scopes = Vec::new();
    for name in ["contract-outbox-one", "contract-outbox-two"] {
        let scope = create_realm(app, name).await;
        write(app, scope, &[&describe(app)]).await;
        scopes.push(scope);
    }
    let mut realms = Vec::new();
    for _ in 0..2 {
        let taken = claim_one(app, relay).await;
        realms.push((taken.tenant, taken.realm));
        assert_eq!(remove(relay, &taken).await, Settled::Written);
    }
    realms.sort_unstable();
    let mut written: Vec<(Uuid, Uuid)> = scopes
        .iter()
        .map(|scope| (scope.tenant().as_uuid(), scope.realm().as_uuid()))
        .collect();
    written.sort_unstable();
    assert_eq!(realms, written, "the messages of every realm");

    let scope = scopes[0];
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let first = relay
        .read_data_key(tenant, realm, 1)
        .await
        .expect("an answer")
        .expect("a realm has a data key");
    assert_eq!(first.generation, 1);
    let latest = WrappedDataKey {
        generation: 2,
        wrapped: b"another key".to_vec(),
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_data_key(&latest).await.expect("a data key");
    work.commit().await.expect("a commit");
    // Each generation is read as it is asked, the one before the latest too.
    assert_eq!(
        relay.read_data_key(tenant, realm, 2).await,
        Ok(Some(latest))
    );
    assert_eq!(relay.read_data_key(tenant, realm, 1).await, Ok(Some(first)));
    assert_eq!(relay.read_data_key(tenant, realm, 3).await, Ok(None));
    assert_eq!(
        relay.read_data_key(tenant, Uuid::from_u128(9), 1).await,
        Ok(None),
        "no such realm"
    );
}

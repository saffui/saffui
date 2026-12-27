use std::ops::RangeInclusive;

use async_trait::async_trait;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::outbox::Passage;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::events::webhooks::deliver::{
    Claimed, ClaimedWebhook, Examined, RealmHead, RealmKey, Sent, Settled, Settlement,
    WINDOW_RANKS, WebhookClaim, WebhookRelay,
};
use crate::events::webhooks::turns::WebhookKey;
use crate::events::webhooks::{
    DeliveryProgress, DeliveryState, Enabled, ListedWebhook, MOST_REPLAYS_IN_WAIT, NewWebhook,
    StopReason,
};
use crate::ids::mint_id;
use crate::ports::storage::{StorageError, UnitOfWork};
use crate::tenancy::RealmScope;
use crate::testkit::fixtures::create_realm;

const LEASE: Duration = Duration::seconds(75);
/// More than a step of the contract takes on a database, whose clock runs.
const MARGIN: Duration = Duration::seconds(20);

/// How the sending to a webhook goes, as a storage holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryRow {
    pub cursor: i64,
    pub failures: u8,
    /// The token of the last claim, until it is settled for good.
    pub token: Option<Uuid>,
    /// Whether that claim holds still.
    pub held: bool,
    pub stopped: Option<StopReason>,
    /// A replay asked for that no claim took yet.
    pub replay_after: Option<i64>,
    /// A resume asked for that no claim or settlement applied yet.
    pub resume_asked: bool,
    /// The head the last claim that went back read.
    pub replay_until: Option<i64>,
    pub stepped_at: Option<OffsetDateTime>,
    /// The rank its receiver refused last, until an attempt ends another way.
    pub failing_rank: Option<i64>,
    /// A pass asked for that no claim judged yet.
    pub pass_asked: bool,
}

/// What a test reads of a storage that no interface of the product shows.
#[async_trait]
pub trait Ledger: Send + Sync {
    async fn read_row(&self, webhook: Uuid) -> Option<DeliveryRow>;

    /// Puts a webhook off for `wait`, failures as they are, as the role that
    /// serves once could, or a hand with the rights of the relay.
    async fn put_off_row(&self, webhook: Uuid, wait: Duration);

    /// Disables a realm, as an operator does.
    async fn disable_realm(&self, realm: Uuid);
}

/// A storage under test: what sends, what reads its rows and what has time
/// pass in them.
pub struct Deliveries<'a> {
    pub app: &'a App,
    pub relay: &'a dyn WebhookRelay,
    pub ledger: &'a dyn Ledger,
    pub passage: &'a dyn Passage,
}

fn locate(scope: RealmScope, webhook: Uuid) -> WebhookKey {
    WebhookKey {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        webhook,
    }
}

fn taken(cursor: i64, on: bool) -> Settlement {
    Settlement::Taken {
        cursor,
        status: 204,
        held_for: on.then_some(LEASE),
    }
}

/// So many signals of the event just after `cursor` are taken, and it has more
/// to say.
fn take_part(cursor: i64, signals_taken: u32, on: bool) -> Settlement {
    Settlement::PartlyTaken {
        cursor,
        signals_taken,
        status: 202,
        held_for: on.then_some(LEASE),
    }
}

/// The waits of a test: each told from the others.
fn plan_waits() -> [Duration; 9] {
    [1, 2, 3, 4, 5, 6, 7, 8, 9].map(Duration::hours)
}

fn put_off(status: Option<u16>) -> Settlement {
    Settlement::PutOff {
        status,
        waits: plan_waits(),
        gone: false,
        rank: None,
    }
}

/// The receiver refuses the event of `rank`.
fn refuse(rank: i64) -> Settlement {
    Settlement::PutOff {
        status: Some(500),
        waits: plan_waits(),
        gone: false,
        rank: Some(rank),
    }
}

/// The receiver asks to be sent nothing any more.
fn answer_gone() -> Settlement {
    Settlement::PutOff {
        status: Some(410),
        waits: plan_waits(),
        gone: true,
        rank: None,
    }
}

/// What a pass asked for met: whether the webhook fails there and may pass it,
/// and the pass that waited already. It is written on the first of these.
type Asked = Option<(bool, Option<i64>)>;
const WRITTEN: Asked = Some((true, None));
const REFUSED: Asked = Some((false, None));

impl Deliveries<'_> {
    /// Opens a webhook that asks for the people who are made.
    async fn open(&self, scope: RealmScope) -> Uuid {
        self.open_for(scope, None).await
    }

    /// Opens a signal stream when it has an audience, a webhook otherwise.
    async fn open_for(&self, scope: RealmScope, audience: Option<&str>) -> Uuid {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let webhook = NewWebhook {
            id: mint_id(self.app).expect("an identifier"),
            host: "hooks.saffui.github.io",
            sealed_target: b"sealed",
            kinds: &["person.created", "role.created"],
            audience,
            created_by: "operator",
        };
        let written = work.insert_webhook(&webhook).await.expect("a write");
        assert!(written.is_some(), "a place");
        work.start_webhook_delivery(webhook.id)
            .await
            .expect("a delivery");
        work.commit().await.expect("a commit");
        webhook.id
    }

    async fn close(&self, scope: RealmScope, webhook: Uuid) {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let closed = work.delete_webhook(webhook).await.expect("an answer");
        assert!(closed.is_some(), "it was there");
        work.commit().await.expect("a commit");
    }

    /// Records in `work` the event that asks for a replay after `after`, or
    /// for an enable.
    async fn record_ask(&self, work: &mut dyn UnitOfWork, webhook: Uuid, after: Option<i64>) {
        let (kind, told) = match after {
            Some(after) => (
                EventKind::WebhookReplayed,
                json!({ "after": after, "webhook_id": webhook.to_string() }),
            ),
            None => (
                EventKind::WebhookEnabled,
                json!({ "webhook_id": webhook.to_string() }),
            ),
        };
        record_event(self.app, work, kind, told)
            .await
            .expect("an event");
    }

    /// Asks for an enable, as an administrator does: its request in the unit
    /// of its event, when it asks anything.
    async fn enable(&self, scope: RealmScope, webhook: Uuid) -> Option<Enabled> {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let enabled = work.read_enable(webhook).await.expect("an answer");
        if let Some(Enabled::Asked { .. }) = enabled {
            self.record_ask(work.as_mut(), webhook, None).await;
            let found = work.request_resume(webhook).await.expect("an answer");
            assert!(found.written.is_some(), "{found:?}");
            work.commit().await.expect("a commit");
        }
        enabled
    }

    /// Asks for a webhook to be sent again from `after`, as an administrator
    /// does: its request in the unit of its event, which commits when the
    /// storage writes it or one that waits covers it, and is over when the
    /// storage refuses it.
    async fn replay(
        &self,
        scope: RealmScope,
        webhook: Uuid,
        after: i64,
    ) -> Result<Option<String>, StorageError> {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let span = work.read_replay_span(webhook, after).await;
        let Some(span) = span.expect("an answer") else {
            return Ok(None);
        };
        self.record_ask(work.as_mut(), webhook, Some(after)).await;
        let found = work.request_replay(webhook, after).await?;
        assert!(found.written.is_some() || found.covered, "{found:?}");
        work.commit().await.expect("a commit");
        Ok(Some(span.host))
    }

    async fn record_pass(
        &self,
        work: &mut dyn UnitOfWork,
        webhook: Uuid,
        rank: i64,
        signal: Option<u32>,
    ) {
        let mut told = json!({ "rank": rank, "webhook_id": webhook.to_string() });
        if let Some(signal) = signal {
            told["signal"] = json!(signal);
        }
        record_event(self.app, work, EventKind::WebhookPassed, told)
            .await
            .expect("an event");
    }

    /// Asks for a rank to be passed, as an administrator does: its request in
    /// the unit of its event, when what was read admits it.
    async fn ask_pass(&self, scope: RealmScope, webhook: Uuid, rank: i64) -> Asked {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let state = work.read_pass(webhook, rank).await.expect("an answer")?;
        assert_eq!(state.host, "hooks.saffui.github.io");
        let asked = Some((state.admitted, state.waiting));
        if asked == WRITTEN {
            self.record_pass(work.as_mut(), webhook, rank, state.signal)
                .await;
            let found = work.request_pass(webhook, rank).await.expect("an answer");
            assert!(found.written.is_some(), "{found:?}");
            work.commit().await.expect("a commit");
        }
        asked
    }

    /// A webhook of a realm of its own, sent five events of eight, whose
    /// receiver refuses the seventh: it asks for each but the sixth.
    async fn open_failing(&self, name: &str) -> (RealmScope, WebhookKey, i64) {
        let scope = create_realm(self.app, name).await;
        let webhook = self.open(scope).await;
        let start = self.row(webhook).await.cursor;
        for rank in 1..=8 {
            let kind = match rank {
                6 => EventKind::TokenIssued,
                _ => EventKind::PersonCreated,
            };
            self.write(scope, kind).await;
        }
        let claimed = self.claim(locate(scope, webhook)).await;
        self.write_taken(&claimed, taken(start + 5, true)).await;
        self.write_taken(&claimed, refuse(start + 7)).await;
        (scope, claimed.key, start)
    }

    /// A stream of a realm of its own, whose receiver took `place` signals of
    /// the first of two events and refuses the next: tells the rank of the
    /// first.
    async fn open_failing_stream(&self, name: &str, place: u32) -> (RealmScope, WebhookKey, i64) {
        let scope = create_realm(self.app, name).await;
        let key = locate(scope, self.open_for(scope, Some("a-receiver")).await);
        let rank = self.write_person(scope).await;
        self.write_person(scope).await;
        let claimed = self.claim(key).await;
        if place > 0 {
            let part = take_part(rank - 1, place, true);
            self.write_taken(&claimed, part).await;
        }
        self.write_taken(&claimed, refuse(rank)).await;
        (scope, key, rank)
    }

    /// Claims a stream, and tells where it is: its cursor and its place.
    async fn claim_place(&self, key: WebhookKey) -> (i64, u32) {
        let claimed = self.claim_now(key).await;
        self.settle(&claimed, Settlement::Returned).await;
        (claimed.cursor, claimed.signals_taken)
    }

    /// Claims a webhook that failed, whatever it waits for.
    async fn claim_now(&self, key: WebhookKey) -> ClaimedWebhook {
        self.ledger.put_off_row(key.webhook, Duration::ZERO).await;
        self.claim(key).await
    }

    async fn read_span(&self, scope: RealmScope, webhook: Uuid) -> Option<RangeInclusive<i64>> {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let span = work.read_replay_span(webhook, 0).await.expect("an answer");
        span.map(|span| span.ranks)
    }

    async fn read_head(&self, scope: RealmScope) -> i64 {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let head = work.read_audit_head().await.expect("a head");
        head.expect("an event").seq
    }

    async fn find_listed(&self, scope: RealmScope, webhook: Uuid) -> ListedWebhook {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        let listed = work.list_webhooks().await.expect("a list");
        let found = listed
            .into_iter()
            .find(|listed| listed.webhook.id == webhook);
        found.expect("the webhook")
    }

    async fn show(&self, scope: RealmScope, webhook: Uuid) -> DeliveryState {
        self.find_listed(scope, webhook).await.webhook.delivery
    }

    async fn show_progress(&self, scope: RealmScope, webhook: Uuid) -> DeliveryProgress {
        self.find_listed(scope, webhook).await.progress
    }

    /// Writes an event, and tells its rank.
    async fn write(&self, scope: RealmScope, kind: EventKind) -> i64 {
        let mut work = self.app.storage.begin(scope).await.expect("a unit of work");
        record_event(self.app, work.as_mut(), kind, json!({}))
            .await
            .expect("an event");
        let head = work.read_audit_head().await.expect("a head");
        work.commit().await.expect("a commit");
        head.expect("an event").seq
    }

    async fn write_person(&self, scope: RealmScope) -> i64 {
        self.write(scope, EventKind::PersonCreated).await
    }

    async fn ask_claim(&self, key: WebhookKey) -> Claimed {
        let claim = WebhookClaim {
            key,
            token: mint_id(self.app).expect("an identifier"),
            held_for: LEASE,
        };
        let claimed = self.relay.claim_webhook(&claim).await.expect("an answer");
        if let Claimed::Webhook(claimed) = &claimed {
            assert_eq!((claimed.key, claimed.token), (key, claim.token));
        }
        claimed
    }

    async fn try_claim(&self, key: WebhookKey) -> Option<ClaimedWebhook> {
        match self.ask_claim(key).await {
            Claimed::Webhook(claimed) => Some(claimed),
            Claimed::Nothing => None,
            Claimed::Undecodable => panic!("a row it wrote and cannot decode"),
            Claimed::Cancelled => panic!("a request written with its event, not applied"),
        }
    }

    async fn claim(&self, key: WebhookKey) -> ClaimedWebhook {
        self.try_claim(key).await.expect("a webhook that is due")
    }

    async fn settle(&self, claimed: &ClaimedWebhook, settlement: Settlement) -> Settled {
        let settled = self.relay.settle_webhook(claimed, settlement).await;
        settled.expect("an answer")
    }

    async fn write_taken(&self, claimed: &ClaimedWebhook, settlement: Settlement) {
        let settled = self.settle(claimed, settlement).await;
        assert!(matches!(settled, Settled::Written { .. }), "{settled:?}");
    }

    async fn row(&self, webhook: Uuid) -> DeliveryRow {
        self.ledger.read_row(webhook).await.expect("a delivery")
    }

    async fn pass(&self, time: Duration) {
        self.passage.let_pass(time).await;
    }

    /// The heads one look after another finds, whoever they are of.
    async fn find_heads(&self, most: u32) -> Vec<RealmHead> {
        let (mut found, mut after) = (Vec::new(), None);
        loop {
            let heads = self.relay.find_heads(after, most).await;
            let heads = heads.expect("an answer");
            assert!(heads.heads.len() <= usize::try_from(most).expect("a number"));
            found.extend(heads.heads);
            match heads.next {
                Some(next) => after = Some(next),
                None => return found,
            }
        }
    }

    async fn examine(&self, scope: RealmScope) -> Examined {
        self.examine_sent(scope, Sent::Everything).await
    }

    /// What a look at a realm finds of the rows `sent` names.
    async fn examine_sent(&self, scope: RealmScope, sent: Sent) -> Examined {
        let examined = self.relay.examine_realm(locate_realm(scope), sent).await;
        examined.expect("an answer")
    }
}

fn locate_realm(scope: RealmScope) -> RealmKey {
    RealmKey {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
    }
}

fn list_due(examined: &Examined) -> Vec<Uuid> {
    examined.due.iter().map(|due| due.key.webhook).collect()
}

/// What every storage must answer to what sends to webhooks, and of it to who
/// keeps them. No webhook is there yet.
///
/// # Panics
///
/// Panics at the first answer the contract does not allow.
pub async fn check_deliveries_contract(storage: &Deliveries<'_>) {
    check_that_a_webhook_is_there_with_its_delivery(storage).await;
    check_that_a_stream_starts_with_the_event_that_opened_it(storage).await;
    check_that_a_claim_holds_until_it_ends(storage).await;
    check_that_a_settlement_takes_the_token_of_the_claim(storage).await;
    check_that_each_settlement_writes_what_it_says(storage).await;
    check_that_failures_wait_then_stop(storage).await;
    check_that_a_webhook_is_enabled_from_where_it_was(storage).await;
    check_that_a_resume_asked_during_a_claim_is_applied_by_the_next_claim(storage).await;
    check_that_a_webhook_put_off_says_when_and_is_enabled_at_once(storage).await;
    check_that_a_webhook_is_replayed_from_a_rank_after_its_start(storage).await;
    check_that_a_replay_waits_through_a_stop(storage).await;
    check_that_progress_steps_with_the_cursor(storage).await;
    check_that_a_replay_waits_for_the_one_under_way(storage).await;
    check_that_a_replay_that_moves_nothing_is_taken_at_once(storage).await;
    check_that_the_wider_replay_stays(storage).await;
    check_that_a_replay_that_waits_asks_no_enable(storage).await;
    check_that_requests_wait_once_and_within_their_bound(storage).await;
    check_that_the_rank_refused_is_kept_until_it_is_settled(storage).await;
    check_that_a_pass_lets_go_of_the_rank_that_fails_alone(storage).await;
    check_that_a_pass_gives_way_to_the_replay_that_sends_its_rank(storage).await;
    check_that_a_pass_is_judged_on_what_the_attempt_at_hand_came_to(storage).await;
    check_that_a_pass_that_applies_no_more_is_removed_alone(storage).await;
    check_that_a_look_that_stops_short_of_the_rank_keeps_it(storage).await;
    check_that_a_part_of_an_event_is_taken_where_it_stands(storage).await;
    check_that_a_replay_has_the_event_at_hand_said_again_whole(storage).await;
    check_that_a_resume_goes_on_from_the_signal_that_fails(storage).await;
    check_that_a_pass_lets_go_of_the_signal_that_fails_alone(storage).await;
    check_that_a_pass_of_a_signal_taken_since_is_removed(storage).await;
    check_that_events_are_read_in_order_in_their_realm(storage).await;
    check_that_heads_are_found_window_by_window(storage).await;
    check_that_a_disabled_realm_counts_in_its_window_of_heads(storage).await;
    check_that_a_look_moves_past_what_none_asks_for(storage).await;
    check_that_a_look_tells_what_is_due_and_moves_no_claim(storage).await;
    check_that_a_look_leaves_the_webhooks_out_and_judges_the_streams_alone(storage).await;
    check_that_a_realm_is_sent_to_with_the_key_of_a_generation(storage).await;
}

async fn check_that_a_webhook_is_there_with_its_delivery(storage: &Deliveries<'_>) {
    let app = storage.app;
    let scope = create_realm(app, "contract-deliveries").await;
    let other = create_realm(app, "contract-deliveries-other").await;
    let describe = || NewWebhook {
        id: mint_id(app).expect("an identifier"),
        host: "hooks.saffui.github.io",
        sealed_target: b"sealed",
        kinds: &["person.created"],
        audience: None,
        created_by: "operator",
    };
    // As a node of the version before would: at the commit, and no sooner.
    let alone = describe();
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_webhook(&alone).await.expect("a write");
    assert_eq!(work.count_webhooks().await, Ok(1));
    assert!(work.commit().await.is_err(), "a webhook without a delivery");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.count_webhooks().await, Ok(0), "nor is it there");
    drop(work);

    let webhook = storage.open(scope).await;
    for (scope, webhook) in [
        (scope, webhook),
        (scope, Uuid::nil()),
        (scope, alone.id),
        (other, webhook),
    ] {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let started = work.start_webhook_delivery(webhook).await;
        assert!(started.is_err(), "{webhook}: not there, or started already");
    }
    let mut snapshot = app.storage.begin_snapshot(scope).await.expect("a snapshot");
    assert!(snapshot.request_resume(webhook).await.is_err());
    drop(snapshot);

    // It starts after what its own unit of work wrote.
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let written = describe();
    work.insert_webhook(&written).await.expect("a write");
    record_event(app, work.as_mut(), EventKind::WebhookCreated, json!({}))
        .await
        .expect("an event");
    let progress = work.start_webhook_delivery(written.id).await.expect("it");
    work.commit().await.expect("a commit");
    let started = storage.row(written.id).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let head = work.read_audit_head().await.expect("a head");
    drop(work);
    let head = head.expect("an event").seq;
    assert_eq!(started.cursor, head);
    assert_eq!(progress, DeliveryProgress::start_at(head, head));
    let fresh = DeliveryRow {
        cursor: started.cursor,
        failures: 0,
        token: None,
        held: false,
        stopped: None,
        replay_after: None,
        resume_asked: false,
        replay_until: None,
        stepped_at: None,
        failing_rank: None,
        pass_asked: false,
    };
    assert_eq!(started, fresh);
    let state = storage.show(scope, written.id).await;
    assert_eq!(state, DeliveryState::default());

    storage.close(scope, written.id).await;
    assert_eq!(storage.ledger.read_row(written.id).await, None);
    assert_eq!(storage.row(webhook).await.cursor, fresh.cursor - 1);
}

/// A webhook that has an audience starts one rank before any other: its first
/// claim finds the event its unit wrote last, and nothing before. The claim and
/// the list tell its audience, and only its own.
async fn check_that_a_stream_starts_with_the_event_that_opened_it(storage: &Deliveries<'_>) {
    const AUDIENCE: &str = "https://signals.example.test";
    let app = storage.app;
    let scope = create_realm(app, "contract-streams").await;
    let neighbour = storage.open(scope).await;
    for _ in 0..3 {
        storage.write(scope, EventKind::WebhookCreated).await;
    }

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let stream = NewWebhook {
        id: mint_id(app).expect("an identifier"),
        host: "signals.saffui.github.io",
        sealed_target: b"sealed",
        kinds: &["webhook.created"],
        audience: Some(AUDIENCE),
        created_by: "operator",
    };
    work.insert_webhook(&stream).await.expect("a write");
    for kind in [EventKind::TokenIssued, EventKind::WebhookCreated] {
        record_event(app, work.as_mut(), kind, json!({}))
            .await
            .expect("an event");
    }
    let progress = work.start_webhook_delivery(stream.id).await.expect("it");
    work.commit().await.expect("a commit");

    let head = storage.read_head(scope).await;
    assert_eq!(progress, DeliveryProgress::start_at(head - 1, head));
    assert_eq!(storage.show_progress(scope, stream.id).await, progress);
    assert_eq!(storage.row(stream.id).await.cursor, head - 1);
    assert_eq!(
        storage.read_span(scope, stream.id).await,
        Some(head - 1..=head)
    );
    let listed = storage.find_listed(scope, stream.id).await.webhook;
    assert_eq!(listed.audience.as_deref(), Some(AUDIENCE));
    let beside = storage.find_listed(scope, neighbour).await.webhook;
    assert_eq!(beside.audience, None);

    let claimed = storage.claim(locate(scope, stream.id)).await;
    assert_eq!(claimed.audience.as_deref(), Some(AUDIENCE));
    let found = storage.relay.read_events(&claimed, head, 10).await;
    let ranks: Vec<i64> = found
        .expect("events")
        .iter()
        .map(|event| event.seq)
        .collect();
    assert_eq!(ranks, [head], "the event that opened it, and no other");
    let claimed = storage.claim(locate(scope, neighbour)).await;
    assert_eq!(claimed.audience, None);
}

async fn check_that_a_claim_holds_until_it_ends(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-claims").await;
    let other = create_realm(storage.app, "contract-claims-other").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let cursor = storage.row(webhook).await.cursor;
    assert_eq!(storage.try_claim(key).await, None, "nothing came since");
    let head = storage.write_person(scope).await;
    let strangers = [
        locate(scope, Uuid::nil()),
        locate(other, webhook),
        WebhookKey {
            tenant: other.tenant().as_uuid(),
            ..key
        },
        WebhookKey {
            realm: other.realm().as_uuid(),
            ..key
        },
    ];
    for stranger in strangers {
        assert_eq!(storage.try_claim(stranger).await, None, "{stranger:?}");
    }

    let claimed = storage.claim(key).await;

    assert_eq!((claimed.cursor, claimed.head), (cursor, head));
    assert_eq!(claimed.realm_name.as_str(), "contract-claims");
    assert_eq!(claimed.sealed_target, b"sealed");
    assert_eq!(claimed.kinds, ["person.created", "role.created"]);
    let row = storage.row(webhook).await;
    assert_eq!((row.token, row.held), (Some(claimed.token), true));
    assert_eq!(storage.try_claim(key).await, None, "held");
    storage.pass(LEASE - MARGIN).await;
    assert_eq!(storage.try_claim(key).await, None, "to its end");
    storage.pass(MARGIN).await;
    let again = storage.claim(key).await;
    assert_ne!(again.token, claimed.token);
    assert_eq!(again.cursor, cursor);
    // Renewed, it holds for as long again from then on.
    storage.pass(LEASE - MARGIN).await;
    let further = storage.write_person(scope).await;
    storage.write_taken(&again, taken(head, true)).await;
    storage.pass(LEASE - MARGIN).await;
    assert_eq!(storage.try_claim(key).await, None, "renewed");
    storage.write_taken(&again, taken(further, false)).await;
    assert_eq!(storage.try_claim(key).await, None, "nothing is left");
    storage.write_person(scope).await;
    let last = storage.claim(key).await;
    assert_eq!(last.cursor, further, "due at once");
    storage.settle(&last, Settlement::Returned).await;
}

async fn check_that_a_settlement_takes_the_token_of_the_claim(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-tokens").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let head = storage.write_person(scope).await;
    let lost = storage.claim(key).await;
    storage.pass(LEASE).await;
    let owned = storage.claim(key).await;
    let before = storage.row(webhook).await;
    let every = [
        taken(head, true),
        taken(head, false),
        Settlement::Skipped { cursor: head },
        put_off(Some(500)),
        answer_gone(),
        Settlement::Returned,
    ];
    let nobody = ClaimedWebhook {
        token: Uuid::nil(),
        ..owned.clone()
    };
    // Its token, under the key of another realm or another tenant.
    let elsewhere = create_realm(storage.app, "contract-tokens-elsewhere").await;
    let [of_another_tenant, of_another_realm] = [
        WebhookKey {
            tenant: elsewhere.tenant().as_uuid(),
            ..key
        },
        WebhookKey {
            realm: elsewhere.realm().as_uuid(),
            ..key
        },
    ]
    .map(|key| ClaimedWebhook {
        key,
        ..owned.clone()
    });
    for settlement in every {
        for stranger in [&lost, &nobody, &of_another_tenant, &of_another_realm] {
            let settled = storage.settle(stranger, settlement).await;
            assert_eq!(settled, Settled::ClaimLost, "{settlement:?}");
        }
        assert_eq!(storage.row(webhook).await, before, "{settlement:?}");
    }
    // Run out, and taken by nobody since, it settles still.
    storage.pass(LEASE).await;
    storage.write_taken(&owned, taken(head, false)).await;
    for settlement in every {
        let settled = storage.settle(&owned, settlement).await;
        assert_eq!(settled, Settled::ClaimLost, "once: {settlement:?}");
    }
    assert_eq!(storage.row(webhook).await.cursor, head);

    // Gone, nothing of it settles, nor is it claimed.
    storage.write_person(scope).await;
    let claimed = storage.claim(key).await;
    storage.close(scope, webhook).await;
    for settlement in every {
        let settled = storage.settle(&claimed, settlement).await;
        assert_eq!(settled, Settled::ClaimLost, "{settlement:?}");
    }
    assert_eq!(storage.try_claim(key).await, None);
}

async fn check_that_each_settlement_writes_what_it_says(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-settlements").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let cursor = storage.row(webhook).await.cursor;
    for _ in 0..5 {
        storage.write_person(scope).await;
    }
    let free = DeliveryRow {
        cursor,
        failures: 0,
        token: None,
        held: false,
        stopped: None,
        replay_after: None,
        resume_asked: false,
        replay_until: None,
        stepped_at: None,
        failing_rank: None,
        pass_asked: false,
    };
    // When it stepped is checked on its own.
    let read = async || DeliveryRow {
        stepped_at: None,
        ..storage.row(webhook).await
    };

    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, taken(cursor + 1, true)).await;
    let on = DeliveryRow {
        cursor: cursor + 1,
        token: Some(claimed.token),
        held: true,
        ..free
    };
    assert_eq!(read().await, on);
    storage
        .write_taken(&claimed, taken(cursor + 2, false))
        .await;
    let moved = DeliveryRow {
        cursor: cursor + 2,
        ..free
    };
    assert_eq!(read().await, moved);
    let state = storage.show(scope, webhook).await;
    assert_eq!(state.last_status, Some(204));
    assert_eq!((state.failures, state.next_attempt_at), (0, None));

    let claimed = storage.claim(key).await;
    let settled = storage.settle(&claimed, put_off(Some(503))).await;
    let Settled::Written { due_at } = settled else {
        panic!("it waits: {settled:?}");
    };
    let failed = DeliveryRow {
        failures: 1,
        ..moved
    };
    assert_eq!(read().await, failed);
    let state = storage.show(scope, webhook).await;
    assert_eq!((state.failures, state.last_status), (1, Some(503)));
    assert_eq!(state.next_attempt_at, Some(due_at));
    assert_eq!(storage.try_claim(key).await, None, "it waits");
    storage.pass(Duration::hours(1) - MARGIN).await;
    assert_eq!(storage.try_claim(key).await, None, "to its end");
    storage.pass(MARGIN).await;

    // Given back, it is due at once, and as it was.
    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, Settlement::Returned).await;
    assert_eq!(read().await, failed);
    assert_eq!(storage.show(scope, webhook).await.last_status, Some(503));
    // Gone past without a call, it failed as often as before.
    let claimed = storage.claim(key).await;
    let skipped = Settlement::Skipped { cursor: cursor + 3 };
    storage.write_taken(&claimed, skipped).await;
    let further = DeliveryRow {
        cursor: cursor + 3,
        ..failed
    };
    assert_eq!(read().await, further);
    assert_eq!(storage.show(scope, webhook).await.last_status, Some(503));
    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, taken(cursor + 4, true)).await;
    let state = storage.show(scope, webhook).await;
    assert_eq!((state.failures, state.last_status), (0, Some(204)));
    // An attempt that met nobody leaves no status.
    let settled = storage.settle(&claimed, put_off(None)).await;
    assert!(matches!(settled, Settled::Written { .. }), "{settled:?}");
    let state = storage.show(scope, webhook).await;
    assert_eq!((state.failures, state.last_status), (1, None));
}

async fn check_that_failures_wait_then_stop(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-failures").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    storage.write_person(scope).await;
    for (failures, wait) in (1..).zip(plan_waits()) {
        let claimed = storage.claim(key).await;
        let settled = storage.settle(&claimed, put_off(Some(500))).await;
        assert!(matches!(settled, Settled::Written { .. }), "{settled:?}");
        let row = storage.row(webhook).await;
        assert_eq!((row.failures, row.stopped), (failures, None));
        storage.pass(wait - MARGIN).await;
        assert_eq!(storage.try_claim(key).await, None, "{failures}: it waits");
        storage.pass(MARGIN).await;
    }
    let claimed = storage.claim(key).await;
    let settled = storage.settle(&claimed, put_off(Some(502))).await;
    assert_eq!(settled, Settled::Stopped(StopReason::Failures));
    let stopped = DeliveryState {
        stopped: Some(StopReason::Failures),
        failures: 10,
        last_status: Some(502),
        next_attempt_at: None,
    };
    assert_eq!(storage.show(scope, webhook).await, stopped);
    let row = storage.row(webhook).await;
    assert_eq!((row.token, row.held), (None, false));
    storage.pass(Duration::days(30)).await;
    assert_eq!(storage.try_claim(key).await, None, "stopped");

    // At whichever failure the receiver says that it is gone.
    for failures in [0, 9] {
        let webhook = storage.open(scope).await;
        let key = locate(scope, webhook);
        storage.write_person(scope).await;
        for _ in 0..failures {
            let claimed = storage.claim(key).await;
            storage.settle(&claimed, put_off(None)).await;
            storage.pass(Duration::hours(10)).await;
        }
        let claimed = storage.claim(key).await;
        let settled = storage.settle(&claimed, answer_gone()).await;
        assert_eq!(settled, Settled::Stopped(StopReason::Gone), "{failures}");
        let state = storage.show(scope, webhook).await;
        assert_eq!(state.stopped, Some(StopReason::Gone));
        assert_eq!(
            (state.failures, state.last_status),
            (failures + 1, Some(410))
        );
        storage.pass(Duration::days(30)).await;
        assert_eq!(storage.try_claim(key).await, None, "stopped");
    }
}

async fn check_that_a_webhook_is_enabled_from_where_it_was(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-enabled").await;
    let other = create_realm(storage.app, "contract-enabled-other").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let asked = || {
        Some(Enabled::Asked {
            host: "hooks.saffui.github.io".to_owned(),
            signal_stream: false,
        })
    };
    let unchanged = Some(Enabled::Unchanged {
        signal_stream: false,
    });
    assert_eq!(storage.enable(scope, webhook).await, unchanged);
    assert_eq!(storage.enable(scope, Uuid::nil()).await, None);
    assert_eq!(storage.enable(other, webhook).await, None, "in its realm");
    let cursor = storage.row(webhook).await.cursor;
    storage.write_person(scope).await;

    // One that waits, then one that is stopped: asked once, and as its last
    // attempt left it until a claim applies it.
    for gone in [false, true] {
        let claimed = storage.claim(key).await;
        let failed = Settlement::PutOff {
            status: Some(410),
            waits: plan_waits(),
            gone,
            rank: None,
        };
        storage.settle(&claimed, failed).await;
        assert_eq!(storage.try_claim(key).await, None);
        let before = storage.show(scope, webhook).await;
        assert_eq!(storage.enable(other, webhook).await, None, "in its realm");
        assert_eq!(storage.enable(scope, webhook).await, asked());
        assert_eq!(storage.enable(scope, webhook).await, unchanged, "once");
        let row = storage.row(webhook).await;
        let stopped = gone.then_some(StopReason::Gone);
        let waiting = (row.failures, row.stopped, row.resume_asked);
        assert_eq!(waiting, (1, stopped, true), "{gone}");
        assert_eq!(storage.show(scope, webhook).await, before, "until a claim");
        let examined = storage.examine(scope).await;
        assert_eq!(list_due(&examined), [webhook], "{gone}: due at once");
        assert!(!examined.clean, "{gone}");
        let told = examined.due[0];
        assert!(!told.failing, "{gone}: as the claim leaves it");
        if let Some(next) = before.next_attempt_at {
            assert!(told.due_at < next, "{gone}: not after its wait");
        }
        let claimed = storage.claim(key).await;
        assert_eq!(claimed.cursor, cursor, "nothing is lost");
        let row = storage.row(webhook).await;
        let applied = (row.failures, row.stopped, row.resume_asked);
        assert_eq!(applied, (0, None, false), "{gone}");
        // Its node gone, the claim runs out and leaves it due.
        storage.pass(LEASE).await;
        let claimed = storage.claim(key).await;
        storage.settle(&claimed, Settlement::Returned).await;
        let resumed = DeliveryState {
            last_status: Some(410),
            ..DeliveryState::default()
        };
        assert_eq!(storage.show(scope, webhook).await, resumed, "{gone}");
    }
    // What is abandoned changes nothing.
    storage.write_person(scope).await;
    let claimed = storage.claim(key).await;
    storage.settle(&claimed, put_off(None)).await;
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    assert_eq!(work.read_enable(webhook).await, Ok(asked()));
    storage.record_ask(work.as_mut(), webhook, None).await;
    let found = work.request_resume(webhook).await.expect("an answer");
    assert!(found.written.is_some(), "{found:?}");
    drop(work);
    let row = storage.row(webhook).await;
    assert_eq!((row.failures, row.resume_asked), (1, false));
}

/// Asked while it is called, a resume waits for the next claim: the
/// settlement of the claim at hand counts its failure as it would, a stop
/// included, and the next claim forgets them.
async fn check_that_a_resume_asked_during_a_claim_is_applied_by_the_next_claim(
    storage: &Deliveries<'_>,
) {
    let scope = create_realm(storage.app, "contract-enabled-called").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let asked = || {
        Some(Enabled::Asked {
            host: "hooks.saffui.github.io".to_owned(),
            signal_stream: false,
        })
    };
    let head = storage.write_person(scope).await;
    let claimed = storage.claim(key).await;
    storage.settle(&claimed, put_off(None)).await;
    storage.pass(Duration::hours(1)).await;
    let claimed = storage.claim(key).await;
    assert_eq!(storage.enable(scope, webhook).await, asked());
    assert_eq!(storage.try_claim(key).await, None, "held still");
    storage.settle(&claimed, put_off(None)).await;
    let row = storage.row(webhook).await;
    let waits = (row.failures, row.stopped, row.resume_asked);
    assert_eq!(waits, (2, None, true), "counted, and asked still");
    let next = storage.claim(key).await;
    let row = storage.row(webhook).await;
    let applied = (row.failures, row.stopped, row.resume_asked);
    assert_eq!(applied, (0, None, false), "by the next claim");
    storage.settle(&next, put_off(None)).await;
    for _ in 1..9 {
        storage.pass(Duration::hours(10)).await;
        let claimed = storage.claim(key).await;
        storage.settle(&claimed, put_off(None)).await;
    }
    assert_eq!(storage.row(webhook).await.failures, 9);
    storage.pass(Duration::hours(10)).await;
    let tenth = storage.claim(key).await;
    assert_eq!(storage.enable(scope, webhook).await, asked());
    let settled = storage.settle(&tenth, put_off(Some(500))).await;
    assert_eq!(settled, Settled::Stopped(StopReason::Failures), "the tenth");
    let lifted = storage.claim(key).await;
    let row = storage.row(webhook).await;
    assert_eq!((row.failures, row.stopped), (0, None), "the stop lifted");
    storage.write_taken(&lifted, taken(head, false)).await;
}

/// Put off without a failure, as the role that serves once could, or a hand
/// with the rights of the relay, a webhook says when it is tried next; an
/// enable has it due at once, even at the head.
async fn check_that_a_webhook_put_off_says_when_and_is_enabled_at_once(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-put-off").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let head = storage.row(webhook).await.cursor;
    storage
        .ledger
        .put_off_row(webhook, Duration::days(30))
        .await;
    let state = storage.show(scope, webhook).await;
    assert_eq!((state.failures, state.stopped), (0, None));
    assert!(state.next_attempt_at.is_some(), "{state:?}");
    let examined = storage.examine(scope).await;
    assert_eq!((examined.clean, list_due(&examined)), (true, Vec::new()));

    let asked = Some(Enabled::Asked {
        host: "hooks.saffui.github.io".to_owned(),
        signal_stream: false,
    });
    assert_eq!(storage.enable(scope, webhook).await, asked);

    assert_eq!(storage.show(scope, webhook).await, state, "until a claim");
    let examined = storage.examine(scope).await;
    let told = (examined.clean, list_due(&examined));
    assert_eq!(told, (false, vec![webhook]), "due at once");
    let claimed = storage.claim(key).await;
    let past = (claimed.cursor, claimed.head);
    assert_eq!(
        past,
        (head + 1, head + 1),
        "its event, passed over by the look"
    );
    let skipped = Settlement::Skipped { cursor: head + 1 };
    storage.write_taken(&claimed, skipped).await;
    let row = storage.row(webhook).await;
    assert_eq!((row.resume_asked, row.token), (false, None));
    assert_eq!(storage.show(scope, webhook).await, DeliveryState::default());
    assert!(storage.examine(scope).await.clean);
    assert_eq!(storage.try_claim(key).await, None, "nothing to send");
}

async fn check_that_a_webhook_is_replayed_from_a_rank_after_its_start(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-replays").await;
    let other = create_realm(storage.app, "contract-replays-other").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    let host = || Ok(Some("hooks.saffui.github.io".to_owned()));
    assert_eq!(storage.read_span(scope, webhook).await, Some(start..=start));
    for (scope, webhook) in [(scope, Uuid::nil()), (other, webhook)] {
        assert_eq!(storage.read_span(scope, webhook).await, None);
        assert_eq!(storage.replay(scope, webhook, start).await, Ok(None));
    }
    let row = storage.row(webhook).await;
    assert_eq!(row.replay_after, None, "in its realm alone");
    let mut head = start;
    for _ in 0..3 {
        head = storage.write_person(scope).await;
    }
    assert_eq!(storage.read_span(scope, webhook).await, Some(start..=head));
    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, taken(head, false)).await;

    // Asked for, a replay moves nothing: it waits for the next claim, and a
    // look tells it due even at the head, once past its event.
    assert_eq!(storage.replay(scope, webhook, start).await, host());
    let row = storage.row(webhook).await;
    let waits = (row.cursor, row.failures, row.token, row.held, row.stopped);
    assert_eq!(waits, (head, 0, None, false, None));
    let requests = (row.replay_after, row.resume_asked, row.replay_until);
    assert_eq!(requests, (Some(start), true, None));
    head += 1;
    let examined = storage.examine(scope).await;
    let told = (examined.clean, examined.moved, list_due(&examined));
    assert_eq!(told, (false, 1, vec![webhook]), "a replay waits");
    let again = storage.claim(key).await;
    assert_eq!((again.cursor, again.head), (start, head), "back to it");
    let row = storage.row(webhook).await;
    let taken_once = (row.cursor, row.replay_after, row.resume_asked);
    assert_eq!(taken_once, (start, None, false), "taken once");
    storage.write_taken(&again, taken(head, false)).await;
    assert_eq!(storage.try_claim(key).await, None, "and once only");
    assert!(storage.examine(scope).await.clean);

    // Never forward: one past the cursor leaves it where it is.
    let sent = head;
    head = storage.write_person(scope).await;
    assert_eq!(storage.replay(scope, webhook, head).await, host());
    let at_hand = storage.claim(key).await;
    assert_eq!(at_hand.cursor, sent, "what was not sent is sent");

    // Asked while a claim holds it: that claim settles as it would, and the
    // next one takes the replay. Of one asked meanwhile, the wider one stays.
    assert_eq!(storage.replay(scope, webhook, start + 1).await, host());
    assert_eq!(storage.replay(scope, webhook, start + 2).await, host());
    storage.write_taken(&at_hand, taken(head, true)).await;
    let row = storage.row(webhook).await;
    let holding = (row.cursor, row.token, row.replay_after);
    assert_eq!(holding, (head, Some(at_hand.token), Some(start + 1)));
    storage.write_taken(&at_hand, taken(head, false)).await;
    let third = storage.claim(key).await;
    assert_eq!(third.cursor, start + 1);

    // Stopped, it is asked to go on: the next claim enables it, its failures
    // forgotten.
    let settled = storage.settle(&third, answer_gone()).await;
    assert_eq!(settled, Settled::Stopped(StopReason::Gone));
    assert_eq!(storage.replay(scope, webhook, start).await, host());
    let row = storage.row(webhook).await;
    let asked = (row.stopped, row.replay_after, row.resume_asked);
    assert_eq!(asked, (Some(StopReason::Gone), Some(start), true));
    let examined = storage.examine(scope).await;
    assert_eq!(list_due(&examined), [webhook]);
    assert!(!examined.due[0].failing, "as the claim leaves it");
    let fourth = storage.claim(key).await;
    assert_eq!(fourth.cursor, start + 1, "the replay under way goes on");
    storage.settle(&fourth, Settlement::Returned).await;
    let resumed = DeliveryState {
        last_status: Some(410),
        ..DeliveryState::default()
    };
    assert_eq!(storage.show(scope, webhook).await, resumed);
    let fifth = storage.claim(key).await;
    storage.write_taken(&fifth, taken(fifth.head, false)).await;
    let sixth = storage.claim(key).await;
    assert_eq!(sixth.cursor, start, "then the one asked after the 410");
    storage.settle(&sixth, Settlement::Returned).await;

    // Never before its start: the storage refuses it, and nothing changes;
    // nor does a snapshot, or a unit of work that is abandoned. No event asks
    // for i64::MIN: it is refused as no JSON reader is bound to keep it exact.
    let before = storage.row(webhook).await;
    for after in [start - 1, -1] {
        let refused = storage.replay(scope, webhook, after).await;
        assert_eq!(refused, Err(StorageError::Failed), "{after}");
    }
    let snapshot = storage.app.storage.begin_snapshot(scope).await;
    let mut snapshot = snapshot.expect("a snapshot");
    assert!(snapshot.request_replay(webhook, start).await.is_err());
    drop(snapshot);
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    storage
        .record_ask(work.as_mut(), webhook, Some(start))
        .await;
    let found = work.request_replay(webhook, start).await;
    assert!(found.is_ok_and(|found| found.written.is_some()));
    drop(work);
    assert_eq!(storage.row(webhook).await, before);
}

/// Asked while a claim holds the webhook, which is then answered 410: the
/// replay waits for the next claim, which lifts the stop and starts from it,
/// not from where it was.
async fn check_that_a_replay_waits_through_a_stop(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-replay-stopped").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    let mut head = start;
    for _ in 0..3 {
        head = storage.write_person(scope).await;
    }
    let at_hand = storage.claim(key).await;
    storage.write_taken(&at_hand, taken(head, true)).await;

    let host = Ok(Some("hooks.saffui.github.io".to_owned()));
    assert_eq!(storage.replay(scope, webhook, start + 1).await, host);
    head += 1;
    let settled = storage.settle(&at_hand, answer_gone()).await;
    assert_eq!(settled, Settled::Stopped(StopReason::Gone));

    let row = storage.row(webhook).await;
    let stopped = (row.cursor, row.stopped, row.replay_after, row.resume_asked);
    let replay_kept = (head - 1, Some(StopReason::Gone), Some(start + 1), true);
    assert_eq!(stopped, replay_kept, "the replay waits");
    let next = storage.claim(key).await;
    let read = (next.cursor, next.head);
    assert_eq!(read, (start + 1, head), "from the replay");
    assert_eq!(storage.row(webhook).await.stopped, None, "the stop lifted");

    // Enabled after a replay, it goes back to the rank of the replay.
    storage.write_taken(&next, taken(head, false)).await;
    assert_eq!(storage.replay(scope, webhook, start).await, host);
    let unchanged = Some(Enabled::Unchanged {
        signal_stream: false,
    });
    assert_eq!(storage.enable(scope, webhook).await, unchanged, "asked");
    let last = storage.claim(key).await;
    assert_eq!(last.cursor, start, "the rank of the replay");
}

/// A replay that waits in the column for the one under way enables nothing:
/// a 410 stops the webhook as it would, and so do ten failures, each counted.
async fn check_that_a_replay_that_waits_asks_no_enable(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-replay-no-enable").await;
    for gone in [true, false] {
        let webhook = storage.open(scope).await;
        let key = locate(scope, webhook);
        let start = storage.row(webhook).await.cursor;
        let mut head = start;
        for _ in 0..3 {
            head = storage.write_person(scope).await;
        }
        let claimed = storage.claim(key).await;
        storage.write_taken(&claimed, taken(head, false)).await;
        assert!(matches!(
            storage.replay(scope, webhook, start).await,
            Ok(Some(_))
        ));
        let first = storage.claim(key).await;
        storage.write_taken(&first, taken(start + 1, false)).await;
        assert!(matches!(
            storage.replay(scope, webhook, start).await,
            Ok(Some(_))
        ));
        let mut claimed = storage.claim(key).await;
        let row = storage.row(webhook).await;
        let waits = (row.cursor, row.replay_after, row.resume_asked);
        assert_eq!(
            waits,
            (start + 1, Some(start), false),
            "{gone}: in the column"
        );
        if gone {
            let settled = storage.settle(&claimed, answer_gone()).await;
            assert_eq!(settled, Settled::Stopped(StopReason::Gone));
            for _ in 0..10 {
                storage.pass(LEASE).await;
                assert_eq!(storage.try_claim(key).await, None, "stopped");
            }
            // One the column does not cover enables it.
            assert!(matches!(
                storage.replay(scope, webhook, start + 1).await,
                Ok(Some(_))
            ));
            let lifted = storage.claim(key).await;
            assert_eq!(storage.row(webhook).await.stopped, None, "lifted");
            storage
                .write_taken(&lifted, taken(lifted.head, false))
                .await;
            continue;
        }
        for (failures, wait) in (1..).zip(plan_waits()) {
            storage.settle(&claimed, put_off(Some(500))).await;
            assert_eq!(storage.row(webhook).await.failures, failures);
            storage.pass(wait).await;
            claimed = storage.claim(key).await;
        }
        let settled = storage.settle(&claimed, put_off(Some(500))).await;
        assert_eq!(settled, Settled::Stopped(StopReason::Failures));
        storage.pass(Duration::days(30)).await;
        assert_eq!(storage.try_claim(key).await, None, "stopped");
        assert_eq!(storage.row(webhook).await.replay_after, Some(start));
    }
}

/// A resume waits once for a webhook, and an enable asks nothing while a
/// request waits; a replay after a rank no lower than one that waits is
/// covered by it, and writes its event alone; and once as many replays wait
/// as a webhook holds, one more that none covers is refused before its event,
/// until a claim takes them.
async fn check_that_requests_wait_once_and_within_their_bound(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-requests-bound").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    let most = i64::from(MOST_REPLAYS_IN_WAIT);
    for _ in 0..=most {
        storage.write_person(scope).await;
    }
    let claimed = storage.claim(key).await;
    storage
        .write_taken(&claimed, taken(start + most + 1, false))
        .await;
    storage
        .ledger
        .put_off_row(webhook, Duration::days(30))
        .await;
    let host = Ok(Some("hooks.saffui.github.io".to_owned()));
    assert_eq!(storage.replay(scope, webhook, start + most).await, host);
    let head = storage.read_head(scope).await;
    let unchanged = Some(Enabled::Unchanged {
        signal_stream: false,
    });
    assert_eq!(
        storage.enable(scope, webhook).await,
        unchanged,
        "a replay waits"
    );
    assert_eq!(storage.read_head(scope).await, head, "and no event");
    assert_eq!(storage.replay(scope, webhook, start + most + 1).await, host);
    assert_eq!(storage.read_head(scope).await, head + 1, "its event");
    assert_eq!(storage.row(webhook).await.replay_after, Some(start + most));

    // Each lower than the last, none covered.
    for after in (start + 1..start + most).rev() {
        assert_eq!(storage.replay(scope, webhook, after).await, host);
    }
    let read = async |after| {
        let mut work = storage.app.storage.begin(scope).await.expect("a unit");
        let span = work.read_replay_span(webhook, after).await;
        span.expect("an answer").expect("a span").full
    };
    assert!(read(start).await, "one more, lower");
    assert!(!read(start + 1).await, "covered");
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    storage
        .record_ask(work.as_mut(), webhook, Some(start))
        .await;
    let found = work
        .request_replay(webhook, start)
        .await
        .expect("an answer");
    assert_eq!((found.written, found.capped), (None, true), "{found:?}");
    drop(work);

    let claimed = storage.claim(key).await;
    assert_eq!(claimed.cursor, start + 1, "the lowest");
    assert!(!read(start).await, "taken");
    assert_eq!(storage.replay(scope, webhook, start).await, host);
}

/// The rank a receiver refused is kept until an attempt is settled another
/// way: a claim, even of a resume, and a claim given back leave it.
async fn check_that_the_rank_refused_is_kept_until_it_is_settled(storage: &Deliveries<'_>) {
    let (scope, key, start) = storage.open_failing("contract-failing-rank").await;
    let read = async || {
        let kept = storage.row(key.webhook).await.failing_rank;
        let shown = storage.show_progress(scope, key.webhook).await;
        assert_eq!(shown.failing_rank, kept);
        kept
    };
    let rank = start + 7;
    for (settlement, left) in [
        (Settlement::Returned, Some(rank)),
        (refuse(rank + 1), Some(rank + 1)),
        (put_off(None), None),
        (taken(start + 5, true), None),
        (taken(start + 5, false), None),
        (Settlement::Skipped { cursor: start + 6 }, None),
        (answer_gone(), None),
    ] {
        let claimed = storage.claim_now(key).await;
        storage.settle(&claimed, refuse(rank)).await;
        assert_eq!(read().await, Some(rank));
        let asked = storage.enable(scope, key.webhook).await;
        assert!(matches!(asked, Some(Enabled::Asked { .. })), "{asked:?}");
        let claimed = storage.claim(key).await;
        assert_eq!(read().await, Some(rank), "a resume");
        storage.settle(&claimed, settlement).await;
        assert_eq!(read().await, left, "{settlement:?}");
        storage.settle(&claimed, Settlement::Returned).await;
    }
}

/// A pass has the rank that fails let go, and it alone: what follows is sent
/// at once, the failures and their stop forgotten. Asked again it waits once.
async fn check_that_a_pass_lets_go_of_the_rank_that_fails_alone(storage: &Deliveries<'_>) {
    let other = create_realm(storage.app, "contract-pass-other").await;
    for failures in [1, 10] {
        let name = format!("contract-pass-{failures}");
        let (scope, key, start) = storage.open_failing(&name).await;
        let (webhook, rank) = (key.webhook, start + 7);
        for _ in 1..failures {
            let claimed = storage.claim_now(key).await;
            storage.settle(&claimed, refuse(rank)).await;
        }
        let before = storage.row(webhook).await;
        let stopped = (failures == 10).then_some(StopReason::Failures);
        assert_eq!((before.failures, before.stopped), (failures, stopped));
        assert_eq!(storage.ask_pass(other, webhook, rank).await, None);
        assert_eq!(storage.ask_pass(scope, Uuid::nil(), rank).await, None);
        for wrong in [start + 5, rank - 1, rank + 1, -1] {
            assert_eq!(storage.ask_pass(scope, webhook, wrong).await, REFUSED);
        }
        let head = storage.read_head(scope).await;

        assert_eq!(storage.ask_pass(scope, webhook, rank).await, WRITTEN);

        let waits = Some(rank);
        let again = storage.ask_pass(scope, webhook, rank).await;
        assert_eq!(again, Some((true, waits)), "once");
        let next = storage.ask_pass(scope, webhook, rank + 1).await;
        assert_eq!(next, Some((false, waits)), "one place");
        assert_eq!(storage.read_head(scope).await, head + 1, "one event");
        // What another unit finds once it holds the head.
        for (webhook, present, waiting) in [(webhook, true, waits), (Uuid::nil(), false, None)] {
            let mut work = storage.app.storage.begin(scope).await.expect("a unit");
            storage
                .record_pass(work.as_mut(), webhook, rank, None)
                .await;
            let found = work.request_pass(webhook, rank).await.expect("an answer");
            let told = (found.written, found.present, found.waiting);
            assert_eq!(told, (None, present, waiting));
        }
        let asked = DeliveryRow {
            pass_asked: true,
            ..before
        };
        assert_eq!(storage.row(webhook).await, asked, "until a claim");
        assert!(storage.show_progress(scope, webhook).await.pass_asked);
        let examined = storage.examine(scope).await;
        assert_eq!(
            (examined.clean, list_due(&examined)),
            (false, vec![webhook])
        );
        assert!(!examined.due[0].failing, "as the claim leaves it");
        storage.pass(Duration::SECOND).await;
        let claimed = storage.claim(key).await;
        assert_eq!(claimed.cursor, rank, "what follows it");
        let row = storage.row(webhook).await;
        assert!(row.stepped_at > before.stepped_at, "a step");
        let passed = DeliveryRow {
            cursor: rank,
            failures: 0,
            token: Some(claimed.token),
            held: true,
            stopped: None,
            stepped_at: row.stepped_at,
            failing_rank: None,
            ..before
        };
        assert_eq!(row, passed);
    }
}

/// A replay that sends the rank again has the pass let go, whether it moves
/// the cursor back or not. One after the rank does not, nor does one that
/// waits for the replay under way: that one is taken once this is over.
async fn check_that_a_pass_gives_way_to_the_replay_that_sends_its_rank(storage: &Deliveries<'_>) {
    for (after, cursor, failing) in [(3, 3, None), (6, 5, Some(7)), (7, 7, None)] {
        let name = format!("contract-pass-replay-{after}");
        let (scope, key, start) = storage.open_failing(&name).await;
        let asked = storage.ask_pass(scope, key.webhook, start + 7).await;
        assert_eq!(asked, WRITTEN);
        let replayed = storage.replay(scope, key.webhook, start + after).await;
        assert!(matches!(replayed, Ok(Some(_))), "{after}");
        let claimed = storage.claim(key).await;
        assert_eq!(claimed.cursor, start + cursor, "after {after}");
        let row = storage.row(key.webhook).await;
        let left = (row.failing_rank, row.pass_asked);
        let failing = failing.map(|rank: i64| start + rank);
        assert_eq!(left, (failing, false), "after {after}");
    }

    let (scope, key, start) = storage.open_failing("contract-pass-replay-waits").await;
    let replay = async |after| {
        let replayed = storage.replay(scope, key.webhook, start + after).await;
        assert!(matches!(replayed, Ok(Some(_))), "{after}");
    };
    replay(0).await;
    let first = storage.claim(key).await;
    storage.write_taken(&first, taken(start + 5, true)).await;
    storage.write_taken(&first, refuse(start + 7)).await;
    replay(3).await;
    let asked = storage.ask_pass(scope, key.webhook, start + 7).await;
    assert_eq!(asked, WRITTEN);
    let second = storage.claim(key).await;
    assert_eq!(second.cursor, start + 7, "passed meanwhile");
    let row = storage.row(key.webhook).await;
    let waits = (row.replay_after, row.replay_until, row.failing_rank);
    assert_eq!(waits, (Some(start + 3), Some(first.head), None));
    storage.write_taken(&second, taken(first.head, false)).await;
    let third = storage.claim(key).await;
    assert_eq!(third.cursor, start + 3, "then the replay, whole");
}

/// Asked while an attempt is under way, a pass is judged on what that attempt
/// came to: it is applied whatever wait the receiver asks for, removed of an
/// event that was taken, and waits through a 410, which it does not lift.
async fn check_that_a_pass_is_judged_on_what_the_attempt_at_hand_came_to(storage: &Deliveries<'_>) {
    let ask = async |name| {
        let (scope, key, start) = storage.open_failing(name).await;
        let claimed = storage.claim_now(key).await;
        let asked = storage.ask_pass(scope, key.webhook, start + 7).await;
        assert_eq!(asked, WRITTEN);
        (scope, claimed, start)
    };
    let (scope, claimed, start) = ask("contract-pass-refused").await;
    storage.write_taken(&claimed, refuse(start + 7)).await;
    let examined = storage.examine(scope).await;
    assert_eq!(list_due(&examined), [claimed.key.webhook], "due at once");
    assert!(!examined.due[0].failing);
    assert_eq!(storage.claim(claimed.key).await.cursor, start + 7);

    let (scope, claimed, _) = ask("contract-pass-taken").await;
    let head = storage.read_head(scope).await;
    storage.write_taken(&claimed, taken(head, false)).await;
    let examined = storage.examine(scope).await;
    let told = (examined.clean, list_due(&examined));
    assert_eq!(told, (false, vec![claimed.key.webhook]), "to be removed");
    assert_eq!(storage.ask_claim(claimed.key).await, Claimed::Cancelled);
    assert!(!storage.row(claimed.key.webhook).await.pass_asked);
    assert!(storage.examine(scope).await.clean);

    let (scope, claimed, start) = ask("contract-pass-gone").await;
    let (key, webhook) = (claimed.key, claimed.key.webhook);
    let settled = storage.settle(&claimed, answer_gone()).await;
    assert_eq!(settled, Settled::Stopped(StopReason::Gone));
    let examined = storage.examine(scope).await;
    assert_eq!((examined.clean, list_due(&examined)), (true, Vec::new()));
    assert_eq!(storage.try_claim(key).await, None);
    let row = storage.row(webhook).await;
    let waits = (row.stopped, row.pass_asked, row.resume_asked);
    assert_eq!(waits, (Some(StopReason::Gone), true, false));
    for rank in [start + 7, start + 8] {
        let asked = storage.ask_pass(scope, webhook, rank).await;
        assert_eq!(asked, Some((false, Some(start + 7))), "the one that waits");
    }
    let enabled = storage.enable(scope, webhook).await;
    assert!(
        matches!(enabled, Some(Enabled::Asked { .. })),
        "{enabled:?}"
    );
    let started = storage.claim(key).await;
    assert_eq!(started.cursor, start + 5, "started, and passed nothing");
    assert!(!storage.row(webhook).await.pass_asked);
}

/// A pass of a rank the webhook fails at no more is due to be removed, even
/// once failures stopped it, and changes nothing else: another rank may then
/// be passed.
async fn check_that_a_pass_that_applies_no_more_is_removed_alone(storage: &Deliveries<'_>) {
    for stopped in [false, true] {
        let name = format!("contract-pass-stale-{stopped}");
        let (scope, key, start) = storage.open_failing(&name).await;
        for _ in 1..if stopped { 9 } else { 1 } {
            let claimed = storage.claim_now(key).await;
            storage.write_taken(&claimed, refuse(start + 7)).await;
        }
        let claimed = storage.claim_now(key).await;
        let asked = storage.ask_pass(scope, key.webhook, start + 7).await;
        assert_eq!(asked, WRITTEN);
        if stopped {
            let tenth = storage.settle(&claimed, put_off(None)).await;
            assert_eq!(tenth, Settled::Stopped(StopReason::Failures));
        } else {
            storage.write_taken(&claimed, taken(start + 7, true)).await;
            storage.write_taken(&claimed, refuse(start + 8)).await;
            let asked = storage.ask_pass(scope, key.webhook, start + 8).await;
            assert_eq!(asked, Some((true, Some(start + 7))), "the place is taken");
        }
        let before = storage.row(key.webhook).await;
        let examined = storage.examine(scope).await;
        let told = (examined.clean, list_due(&examined));
        assert_eq!(told, (false, vec![key.webhook]), "{stopped}");
        assert!(examined.due[0].failing, "{stopped}: it lifts nothing");
        assert_eq!(storage.ask_claim(key).await, Claimed::Cancelled);
        let removed = DeliveryRow {
            pass_asked: false,
            ..before
        };
        assert_eq!(storage.row(key.webhook).await, removed, "{stopped}");
        if !stopped {
            let asked = storage.ask_pass(scope, key.webhook, start + 8).await;
            assert_eq!(asked, WRITTEN);
            assert_eq!(storage.claim(key).await.cursor, start + 8);
        }
    }
}

/// Those behind share the ranks of a look, while a claim reads as many alone:
/// one a look moves short of the rank that fails is passed there still.
async fn check_that_a_look_that_stops_short_of_the_rank_keeps_it(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-pass-look").await;
    let (webhook, beside) = (storage.open(scope).await, storage.open(scope).await);
    let start = storage.row(webhook).await.cursor;
    let share = WINDOW_RANKS / 2;
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    for _ in 0..=share {
        let (app, kind) = (storage.app, EventKind::TokenIssued);
        let told = record_event(app, work.as_mut(), kind, json!({})).await;
        told.expect("an event");
    }
    work.commit().await.expect("a commit");
    let rank = storage.write_person(scope).await;
    let claimed = storage.claim(locate(scope, webhook)).await;
    storage.write_taken(&claimed, refuse(rank)).await;

    let examined = storage.examine(scope).await;

    assert_eq!(examined.moved, 2);
    for webhook in [webhook, beside] {
        assert_eq!(storage.row(webhook).await.cursor, start + share);
    }
    assert_eq!(storage.row(webhook).await.failing_rank, Some(rank));
    assert_eq!(storage.ask_pass(scope, webhook, rank).await, WRITTEN);
    assert_eq!(storage.claim(locate(scope, webhook)).await.cursor, rank);
}

/// A signal taken while its event has more to say keeps the cursor just before
/// the event, and the place of the next: whoever claims next goes on from
/// there. The last of them, or what has nothing to say, goes past the event.
async fn check_that_a_part_of_an_event_is_taken_where_it_stands(storage: &Deliveries<'_>) {
    let (_, key, rank) = storage.open_failing_stream("contract-place", 3).await;
    let before = rank - 1;
    assert_eq!(storage.claim_place(key).await, (before, 3), "refused");
    assert_eq!(storage.claim_place(key).await, (before, 3), "given back");

    // The node dies in the middle of the event: the next one goes on.
    let lost = storage.claim_now(key).await;
    let stepped = storage.row(key.webhook).await.stepped_at;
    storage.pass(Duration::SECOND).await;
    storage.write_taken(&lost, take_part(before, 5, true)).await;
    let row = storage.row(key.webhook).await;
    assert_eq!((row.cursor, row.failures), (before, 0));
    assert!(row.stepped_at > stepped, "it is not stuck");
    storage.pass(LEASE + MARGIN).await;
    let next = storage.claim(key).await;
    assert_eq!((next.cursor, next.signals_taken), (before, 5));
    let late = storage.settle(&lost, take_part(before, 9, false)).await;
    assert_eq!(late, Settled::ClaimLost);
    storage
        .write_taken(&next, take_part(before, 6, false))
        .await;
    let let_go = storage.row(key.webhook).await.stepped_at;
    assert!(let_go > row.stepped_at, "a step as well");
    assert_eq!(storage.claim_place(key).await, (before, 6), "let go");

    let after = [
        (taken(rank, true), "the last one"),
        (taken(rank, false), "the last one, let go"),
        (Settlement::Skipped { cursor: rank }, "nothing left"),
    ];
    for (number, (settlement, told)) in after.into_iter().enumerate() {
        let name = format!("contract-place-{number}");
        let (_, key, rank) = storage.open_failing_stream(&name, 3).await;
        let claimed = storage.claim_now(key).await;
        storage.write_taken(&claimed, settlement).await;
        storage.settle(&claimed, Settlement::Returned).await;
        assert_eq!(storage.claim_place(key).await, (rank, 0), "{told}");
    }
}

/// A replay that asks for the event at hand has it said from its first signal,
/// whether it goes back before it, waited to, or starts at its very rank. One
/// that asks for what follows leaves it where it is. Once it is not at the
/// signal that was refused, nothing is told to fail: a pass would let go of a
/// signal nobody refused.
async fn check_that_a_replay_has_the_event_at_hand_said_again_whole(storage: &Deliveries<'_>) {
    for (refused, back, place, pass) in [
        (3, 2, 0, REFUSED),
        (3, 1, 0, REFUSED),
        (3, 0, 3, WRITTEN),
        (0, 2, 0, WRITTEN),
    ] {
        let name = format!("contract-place-replay-{refused}-{back}");
        let (scope, key, rank) = storage.open_failing_stream(&name, refused).await;
        let start = storage.read_span(scope, key.webhook).await.expect("a span");
        assert_eq!(*start.start(), rank - 2);
        let replayed = storage.replay(scope, key.webhook, rank - back).await;
        assert!(matches!(replayed, Ok(Some(_))), "{name}");
        let cursor = rank - back.max(1);
        assert_eq!(storage.claim_place(key).await, (cursor, place), "{name}");
        let asked = storage.ask_pass(scope, key.webhook, rank).await;
        assert_eq!(asked, pass, "{name}");
    }

    let (scope, key, rank) = storage.open_failing_stream("contract-place-waits", 3).await;
    let replay = async || {
        let replayed = storage.replay(scope, key.webhook, rank - 2).await;
        assert!(matches!(replayed, Ok(Some(_))), "{replayed:?}");
    };
    replay().await;
    let claimed = storage.claim(key).await;
    storage
        .write_taken(&claimed, take_part(rank - 1, 2, false))
        .await;
    replay().await;
    let claimed = storage.claim(key).await;
    let place = (claimed.cursor, claimed.signals_taken);
    assert_eq!(place, (rank - 1, 2), "it waits for the one under way");
    // Over in the middle of a later event, which it asks for as well.
    let head = claimed.head;
    storage
        .write_taken(&claimed, take_part(head, 4, true))
        .await;
    storage.write_taken(&claimed, refuse(head + 1)).await;
    assert_eq!(storage.claim_place(key).await, (rank - 2, 0));
    let asked = storage.ask_pass(scope, key.webhook, head + 1).await;
    assert_eq!(asked, REFUSED, "waited");
}

/// What was taken is not said again: nor is what was passed, which would hold
/// the stream up once more.
async fn check_that_a_resume_goes_on_from_the_signal_that_fails(storage: &Deliveries<'_>) {
    let (scope, key, rank) = storage
        .open_failing_stream("contract-place-resume", 3)
        .await;
    let resume = async || {
        let asked = storage.enable(scope, key.webhook).await;
        assert!(matches!(asked, Some(Enabled::Asked { .. })), "{asked:?}");
    };
    resume().await;
    let claimed = storage.claim(key).await;
    let place = (claimed.cursor, claimed.signals_taken);
    assert_eq!(place, (rank - 1, 3), "resumed");
    storage.write_taken(&claimed, refuse(rank)).await;

    // Both applied by one claim, then a resume alone.
    let asked = storage.ask_pass(scope, key.webhook, rank).await;
    assert_eq!(asked, WRITTEN);
    resume().await;
    let claimed = storage.claim(key).await;
    let place = (claimed.cursor, claimed.signals_taken);
    assert_eq!(place, (rank - 1, 4), "passed and resumed");
    storage.write_taken(&claimed, refuse(rank)).await;
    resume().await;
    assert_eq!(storage.claim_place(key).await, (rank - 1, 4), "resumed");
}

/// Of a stream, a pass lets go of one signal: the others of its event are said,
/// and those of the next one from its first. Of a webhook, of the whole event.
async fn check_that_a_pass_lets_go_of_the_signal_that_fails_alone(storage: &Deliveries<'_>) {
    for place in [0, 6] {
        let name = format!("contract-place-pass-{place}");
        let (scope, key, rank) = storage.open_failing_stream(&name, place).await;
        let before = storage.row(key.webhook).await;
        let asked = storage.ask_pass(scope, key.webhook, rank).await;
        assert_eq!(asked, WRITTEN);
        storage.pass(Duration::SECOND).await;
        let claimed = storage.claim(key).await;
        let passed = (claimed.cursor, claimed.signals_taken);
        assert_eq!(passed, (rank - 1, place + 1));
        let row = storage.row(key.webhook).await;
        assert_eq!((row.failures, row.failing_rank), (0, None));
        assert!(row.stepped_at > before.stepped_at, "a step");

        // It was the last: nothing is left of its event, and the next is whole.
        let gone_past = Settlement::Skipped { cursor: rank };
        storage.write_taken(&claimed, gone_past).await;
        let claimed = storage.claim(key).await;
        let next = (claimed.cursor, claimed.signals_taken);
        assert_eq!(next, (rank, 0), "of the next event");
        storage
            .write_taken(&claimed, take_part(rank, 1, false))
            .await;
        assert_eq!(storage.claim_place(key).await, (rank, 1));
    }
    let (scope, key, start) = storage.open_failing("contract-place-webhook").await;
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    let state = work.read_pass(key.webhook, start + 7).await;
    assert_eq!(state.expect("an answer").expect("it").signal, None);
    drop(work);
    let asked = storage.ask_pass(scope, key.webhook, start + 7).await;
    assert_eq!(asked, WRITTEN);
    assert_eq!(storage.claim_place(key).await, (start + 7, 0));
}

/// A pass names the signal that failed as it was asked: one taken since by the
/// attempt at hand has it removed, and the next, which nobody saw refused, is
/// not let go in its place. Nor is any by one that names none, as a node of
/// the version before writes it.
async fn check_that_a_pass_of_a_signal_taken_since_is_removed(storage: &Deliveries<'_>) {
    let (scope, key, rank) = storage.open_failing_stream("contract-place-stale", 3).await;
    let claimed = storage.claim_now(key).await;
    let asked = storage.ask_pass(scope, key.webhook, rank).await;
    assert_eq!(asked, WRITTEN);
    storage
        .write_taken(&claimed, take_part(rank - 1, 4, true))
        .await;
    storage.write_taken(&claimed, refuse(rank)).await;
    let before = storage.row(key.webhook).await;

    assert_eq!(storage.ask_claim(key).await, Claimed::Cancelled);

    let removed = DeliveryRow {
        pass_asked: false,
        ..before
    };
    assert_eq!(storage.row(key.webhook).await, removed);
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    storage
        .record_pass(work.as_mut(), key.webhook, rank, None)
        .await;
    let found = work.request_pass(key.webhook, rank).await;
    assert!(found.expect("an answer").written.is_some());
    work.commit().await.expect("a commit");
    assert_eq!(storage.ask_claim(key).await, Claimed::Cancelled);
    assert_eq!(storage.row(key.webhook).await, removed, "it names none");
    let asked = storage.ask_pass(scope, key.webhook, rank).await;
    assert_eq!(asked, WRITTEN, "of the one that fails now");
    assert_eq!(storage.claim_place(key).await, (rank - 1, 5));
}

/// When the cursor last went to another rank: a claim, a skip where it is,
/// a wait, a claim given back, a resume or a request leave it as it was.
async fn check_that_progress_steps_with_the_cursor(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-steps").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    let mut head = start;
    for _ in 0..3 {
        head = storage.write_person(scope).await;
    }
    let host = || Ok(Some("hooks.saffui.github.io".to_owned()));
    let stepped = async || {
        let row = storage.row(webhook).await;
        storage.pass(Duration::SECOND).await;
        row.stepped_at
    };

    let claimed = storage.claim(key).await;
    assert_eq!(stepped().await, None, "a claim alone");
    storage.write_taken(&claimed, taken(start + 1, true)).await;
    let first = stepped().await;
    assert!(first.is_some(), "taken");
    let skipped = Settlement::Skipped { cursor: start + 1 };
    storage.write_taken(&claimed, skipped).await;
    assert_eq!(stepped().await, first, "skipped where it was");
    let claimed = storage.claim(key).await;
    storage.settle(&claimed, put_off(Some(500))).await;
    assert_eq!(stepped().await, first, "put off");
    storage.ledger.put_off_row(webhook, Duration::ZERO).await;
    assert!(matches!(
        storage.enable(scope, webhook).await,
        Some(Enabled::Asked { .. })
    ));
    let claimed = storage.claim(key).await;
    storage.settle(&claimed, Settlement::Returned).await;
    assert_eq!(stepped().await, first, "resumed, and given back");
    let claimed = storage.claim(key).await;
    storage
        .write_taken(&claimed, Settlement::Skipped { cursor: head })
        .await;
    let second = stepped().await;
    assert!(second > first, "skipped to another rank");

    assert_eq!(storage.replay(scope, webhook, head).await, host());
    let claimed = storage.claim(key).await;
    assert_eq!(claimed.cursor, head);
    storage.settle(&claimed, Settlement::Returned).await;
    assert_eq!(stepped().await, second, "a replay that moves nothing back");
    assert_eq!(storage.replay(scope, webhook, start).await, host());
    let claimed = storage.claim(key).await;
    assert_eq!(claimed.cursor, start);
    let third = stepped().await;
    assert!(third > second, "a replay that goes back");
    storage.write_taken(&claimed, taken(head, false)).await;
    assert!(stepped().await > third, "taken, and let go");
}

/// A replay asked while another is under way waits until the cursor reached
/// the head the claim of the other read, and no longer: a cursor exactly
/// there takes it. The list says so meanwhile, as the storage holds it.
async fn check_that_a_replay_waits_for_the_one_under_way(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-replay-under-way").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    let progress = storage.show_progress(scope, webhook).await;
    assert_eq!(
        progress,
        DeliveryProgress::start_at(start, start),
        "as it starts"
    );
    let mut head = start;
    for _ in 0..3 {
        head = storage.write_person(scope).await;
    }
    let host = || Ok(Some("hooks.saffui.github.io".to_owned()));
    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, taken(head, false)).await;
    assert_eq!(storage.replay(scope, webhook, start).await, host());
    head += 1;
    let first = storage.claim(key).await;
    assert_eq!(first.cursor, start);
    assert_eq!(storage.row(webhook).await.replay_until, Some(head));
    let bound = head;
    head = storage.write_person(scope).await;

    storage.write_taken(&first, taken(start + 2, false)).await;
    assert_eq!(storage.replay(scope, webhook, start + 1).await, host());
    head += 1;
    let row = storage.row(webhook).await;
    let progress = DeliveryProgress {
        start_rank: start,
        reached_rank: start + 2,
        head_rank: head,
        stepped_at: row.stepped_at,
        replay_after: Some(start + 1),
        replaying_until: Some(bound),
        resume_asked: true,
        failing_rank: None,
        pass_asked: false,
    };
    assert_eq!(storage.show_progress(scope, webhook).await, progress);
    let waits = storage.claim(key).await;
    assert_eq!(waits.cursor, start + 2, "it waits");
    assert_eq!(storage.row(webhook).await.replay_after, Some(start + 1));
    storage.write_taken(&waits, taken(bound, false)).await;
    let progress = storage.show_progress(scope, webhook).await;
    assert_eq!(progress.replaying_until, None, "at the head it read");
    let second = storage.claim(key).await;
    assert_eq!(second.cursor, start + 1, "taken there");
    let row = storage.row(webhook).await;
    assert_eq!((row.replay_after, row.replay_until), (None, Some(head)));
    storage.settle(&second, Settlement::Returned).await;
}

/// A replay that moves nothing back is taken by the next claim, during a
/// replay or not, and leaves the head the last one read as it was.
async fn check_that_a_replay_that_moves_nothing_is_taken_at_once(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-replay-absorbed").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    for _ in 0..3 {
        storage.write_person(scope).await;
    }
    let host = || Ok(Some("hooks.saffui.github.io".to_owned()));
    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, taken(start + 2, false)).await;
    let mut until = None;
    for back in [false, true] {
        if back {
            assert_eq!(storage.replay(scope, webhook, start).await, host());
            let claimed = storage.claim(key).await;
            storage.write_taken(&claimed, taken(start + 1, false)).await;
            until = Some(claimed.head);
            storage.write_person(scope).await;
        }
        let cursor = storage.row(webhook).await.cursor;
        for after in [cursor, cursor + 1] {
            assert_eq!(storage.replay(scope, webhook, after).await, host());
            let claimed = storage.claim(key).await;
            assert_eq!(claimed.cursor, cursor, "{back}: after {after}");
            storage.settle(&claimed, Settlement::Returned).await;
            let row = storage.row(webhook).await;
            let left = (row.cursor, row.replay_after, row.replay_until);
            assert_eq!(left, (cursor, None, until), "{back}: after {after}");
        }
    }
}

/// Of two replays asked before a claim takes one, the one that goes back
/// further stays, whichever came first.
async fn check_that_the_wider_replay_stays(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-replay-wider").await;
    let webhook = storage.open(scope).await;
    let key = locate(scope, webhook);
    let start = storage.row(webhook).await.cursor;
    let mut head = start;
    for _ in 0..3 {
        head = storage.write_person(scope).await;
    }
    let claimed = storage.claim(key).await;
    storage.write_taken(&claimed, taken(head, false)).await;
    for asked in [[start + 1, start + 2], [start + 2, start + 1]] {
        for after in asked {
            let replayed = storage.replay(scope, webhook, after).await;
            assert!(matches!(replayed, Ok(Some(_))), "{asked:?}");
        }
        assert_eq!(storage.row(webhook).await.replay_after, Some(start + 1));
        let claimed = storage.claim(key).await;
        assert_eq!(claimed.cursor, start + 1, "{asked:?}");
        storage
            .write_taken(&claimed, taken(claimed.head, false))
            .await;
    }
}

async fn check_that_events_are_read_in_order_in_their_realm(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-events").await;
    let other = create_realm(storage.app, "contract-events-other").await;
    let (webhook, twin) = (storage.open(scope).await, storage.open(other).await);
    let base = storage.row(webhook).await.cursor;
    assert_eq!(
        storage.row(twin).await.cursor,
        base,
        "two realms at one rank"
    );
    for place in 0..12 {
        let kind = match place % 4 {
            0 => EventKind::RoleCreated,
            3 => EventKind::TokenIssued,
            _ => EventKind::PersonCreated,
        };
        storage.write(scope, kind).await;
        storage.write(other, EventKind::PersonCreated).await;
    }
    let claimed = storage.claim(locate(scope, webhook)).await;
    let read = async |claimed: &ClaimedWebhook, last: i64, most: u32| -> Vec<i64> {
        let read = storage.relay.read_events(claimed, last, most).await;
        let read = read.expect("events");
        for event in &read {
            let envelope = event.envelope.as_deref().expect("its envelope");
            let realm = claimed.key.realm.to_string();
            let told = String::from_utf8(envelope.to_vec()).expect("text");
            assert!(told.contains(&realm), "of its realm: {told}");
        }
        read.iter().map(|event| event.seq - base).collect()
    };
    let wanted = [1, 2, 3, 5, 6, 7, 9, 10, 11];
    assert_eq!(read(&claimed, claimed.head, 100).await, wanted);
    assert_eq!(read(&claimed, claimed.head, 4).await, wanted[..4]);
    assert_eq!(read(&claimed, base + 6, 100).await, wanted[..5]);
    assert_eq!(read(&claimed, base, 100).await, Vec::<i64>::new());
    let further = ClaimedWebhook {
        cursor: base + 6,
        ..claimed.clone()
    };
    assert_eq!(read(&further, claimed.head, 100).await, wanted[5..]);
    let narrower = ClaimedWebhook {
        kinds: vec!["role.created".to_owned()],
        ..claimed.clone()
    };
    assert_eq!(read(&narrower, claimed.head, 100).await, [1, 5, 9]);
    let of_nothing = ClaimedWebhook {
        kinds: vec!["person".to_owned()],
        ..claimed.clone()
    };
    let none = Vec::<i64>::new();
    assert_eq!(read(&of_nothing, claimed.head, 100).await, none);
    // Under a key that is of no one realm, nothing.
    for stranger in [
        WebhookKey {
            tenant: other.tenant().as_uuid(),
            ..claimed.key
        },
        WebhookKey {
            realm: Uuid::nil(),
            ..claimed.key
        },
    ] {
        let stray = ClaimedWebhook {
            key: stranger,
            ..claimed.clone()
        };
        assert_eq!(read(&stray, i64::MAX, 100).await, none, "{stranger:?}");
    }
    let theirs = storage.claim(locate(other, twin)).await;
    let all: Vec<i64> = (1..=12).collect();
    assert_eq!(read(&theirs, theirs.head, 100).await, all);
}

async fn check_that_heads_are_found_window_by_window(storage: &Deliveries<'_>) {
    let scopes = [
        create_realm(storage.app, "contract-heads").await,
        create_realm(storage.app, "contract-heads-two").await,
        create_realm(storage.app, "contract-heads-three").await,
    ];
    let without = create_realm(storage.app, "contract-heads-without").await;
    for scope in scopes {
        storage.open(scope).await;
    }
    storage.open(scopes[0]).await;
    storage.write_person(scopes[1]).await;
    let mut expected = Vec::new();
    for scope in scopes {
        let head = storage.write(scope, EventKind::TokenIssued).await;
        expected.push(RealmHead {
            key: locate_realm(scope),
            head,
        });
    }
    expected.sort_unstable_by_key(|head| head.key);
    // Those of the steps before are none of this one.
    let mine = async |most: u32| {
        let mut found = storage.find_heads(most).await;
        let keys: Vec<RealmKey> = found.iter().map(|head| head.key).collect();
        assert!(keys.is_sorted(), "in the order of their keys");
        found.retain(|head| expected.iter().any(|mine| mine.key == head.key));
        found
    };
    for most in [1, 2, 3, 1_000] {
        assert_eq!(mine(most).await, expected, "each once, {most} at a time");
    }
    let all = storage.find_heads(1_000).await;
    assert!(
        all.iter().all(|head| head.key != locate_realm(without)),
        "no webhook"
    );
}

/// A window of heads is of the realms that have webhooks: one disabled counts
/// in it, and is not told. A realm whose webhooks are all gone is told as one
/// that is gone.
async fn check_that_a_disabled_realm_counts_in_its_window_of_heads(storage: &Deliveries<'_>) {
    let scopes = [
        create_realm(storage.app, "contract-heads-disabled").await,
        create_realm(storage.app, "contract-heads-enabled").await,
    ];
    let mut keys = scopes.map(locate_realm);
    for scope in scopes {
        storage.open(scope).await;
    }
    keys.sort_unstable();
    let [first, second] = keys;
    storage.ledger.disable_realm(first.realm).await;
    // No realm has a key between this one and the first.
    let before_first = RealmKey {
        tenant: first.tenant,
        realm: Uuid::from_u128(first.realm.as_u128() - 1),
    };

    let heads = storage.relay.find_heads(Some(before_first), 1).await;
    let heads = heads.expect("an answer");
    assert_eq!((heads.heads, heads.next), (Vec::new(), Some(first)));

    let heads = storage.relay.find_heads(Some(first), 1_000).await;
    let heads = heads.expect("an answer");
    assert!(heads.heads.iter().any(|head| head.key == second));

    let scope = create_realm(storage.app, "contract-heads-gone").await;
    let webhook = storage.open(scope).await;
    storage.write_person(scope).await;
    storage.close(scope, webhook).await;
    let examined = storage.examine(scope).await;
    let told = (examined.head, examined.clean, examined.due, examined.moved);
    assert_eq!(told, (None, false, Vec::new(), 0));
}

async fn check_that_a_look_moves_past_what_none_asks_for(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-look-moves").await;
    let (one, two) = (storage.open(scope).await, storage.open(scope).await);
    let first = storage.examine(scope).await;
    assert_eq!(first.head, Some(storage.row(one).await.cursor));
    assert!(first.clean, "nothing came since");
    assert_eq!((first.moved, list_due(&first)), (0, Vec::new()));

    let mut head = 0;
    for _ in 0..3 {
        head = storage.write(scope, EventKind::TokenIssued).await;
    }
    let before = storage.row(one).await;
    let examined = storage.examine(scope).await;
    assert_eq!((examined.head, examined.clean), (Some(head), true));
    assert_eq!((examined.moved, list_due(&examined)), (2, Vec::new()));
    for webhook in [one, two] {
        let row = storage.row(webhook).await;
        assert!(row.stepped_at.is_some(), "a step");
        let moved = DeliveryRow {
            cursor: head,
            stepped_at: row.stepped_at,
            ..before
        };
        assert_eq!(row, moved, "to the head, and nothing else");
    }
    // Asked for by one: the other moves past it all the same.
    let mut work = storage
        .app
        .storage
        .begin(scope)
        .await
        .expect("a unit of work");
    let narrower = NewWebhook {
        id: mint_id(storage.app).expect("an identifier"),
        host: "hooks.saffui.github.io",
        sealed_target: b"sealed",
        kinds: &["token.issued"],
        audience: None,
        created_by: "operator",
    };
    work.insert_webhook(&narrower).await.expect("a write");
    work.start_webhook_delivery(narrower.id)
        .await
        .expect("a delivery");
    work.commit().await.expect("a commit");
    let opened_at = storage.row(narrower.id).await.cursor;
    let head = storage.write_person(scope).await;
    storage.write(scope, EventKind::TokenIssued).await;
    let examined = storage.examine(scope).await;
    assert!(!examined.clean);
    let mut due = vec![one, two, narrower.id];
    due.sort_unstable();
    assert_eq!(
        (examined.moved, list_due(&examined)),
        (0, due),
        "each has one"
    );
    assert_eq!(storage.row(narrower.id).await.cursor, opened_at);
    assert_eq!(storage.row(one).await.cursor, head - 1);

    // What came is asked for by one alone: each is judged by its own kinds.
    let scope = create_realm(storage.app, "contract-look-kinds").await;
    let person = storage.open(scope).await;
    let mut work = storage
        .app
        .storage
        .begin(scope)
        .await
        .expect("a unit of work");
    let tokens = NewWebhook {
        id: mint_id(storage.app).expect("an identifier"),
        ..narrower
    };
    work.insert_webhook(&tokens).await.expect("a write");
    work.start_webhook_delivery(tokens.id)
        .await
        .expect("a delivery");
    work.commit().await.expect("a commit");
    let head = storage.write(scope, EventKind::TokenIssued).await;
    let examined = storage.examine(scope).await;
    assert_eq!((examined.moved, list_due(&examined)), (1, vec![tokens.id]));
    assert_eq!(storage.row(person).await.cursor, head);

    // What its cursor is at was sent: only what comes after it counts.
    let scope = create_realm(storage.app, "contract-look-sent").await;
    let webhook = storage.open(scope).await;
    let sent = storage.write_person(scope).await;
    let claimed = storage.claim(locate(scope, webhook)).await;
    storage.write_taken(&claimed, taken(sent, false)).await;
    let head = storage.write(scope, EventKind::TokenIssued).await;
    let examined = storage.examine(scope).await;
    assert_eq!((examined.moved, list_due(&examined)), (1, Vec::new()));
    assert_eq!(storage.row(webhook).await.cursor, head);
}

async fn check_that_a_look_tells_what_is_due_and_moves_no_claim(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-look-claims").await;
    let mut opened = Vec::new();
    for _ in 0..4 {
        opened.push(locate(scope, storage.open(scope).await));
    }
    opened.sort_unstable();
    let keys: [WebhookKey; 4] = opened.try_into().expect("four");
    let [held, waits, gone, free] = keys.map(|key| key.webhook);
    storage.write(scope, EventKind::TokenIssued).await;
    // Held, a claim moves past what is not asked for: nothing else does.
    let claimed = storage.claim(keys[0]).await;
    let examined = storage.examine(scope).await;
    assert_eq!((examined.moved, list_due(&examined)), (3, Vec::new()));
    assert!(!examined.clean, "one is held");
    assert_eq!(storage.row(held).await.cursor, claimed.cursor, "held");
    // Its claim ran out, its node maybe gone: a claim takes it again.
    storage.pass(LEASE).await;
    let examined = storage.examine(scope).await;
    assert_eq!((examined.moved, list_due(&examined)), (0, vec![held]));
    assert!(!examined.clean);
    assert_eq!(
        storage.row(held).await.cursor,
        claimed.cursor,
        "never moved"
    );
    let taken_again = storage.claim(keys[0]).await;
    storage
        .write_taken(&taken_again, taken(taken_again.head, false))
        .await;
    let examined = storage.examine(scope).await;
    assert!(examined.clean, "all at the head, none held");

    // One fails and waits, one is stopped: the first is due once its wait is
    // over, the second never, and it keeps no realm from being clean.
    let latest = storage.write_person(scope).await;
    let failed = storage.claim(keys[1]).await;
    storage.settle(&failed, put_off(Some(500))).await;
    let stopped = storage.claim(keys[2]).await;
    storage.settle(&stopped, answer_gone()).await;
    let examined = storage.examine(scope).await;
    assert_eq!(list_due(&examined), vec![held, free]);
    assert!(examined.due.iter().all(|due| !due.failing));
    storage.pass(Duration::hours(1)).await;
    let examined = storage.examine(scope).await;
    assert_eq!(list_due(&examined), vec![held, waits, free]);
    let failing: Vec<bool> = examined.due.iter().map(|due| due.failing).collect();
    assert_eq!(failing, [false, true, false]);
    for key in [keys[0], keys[1], keys[3]] {
        let claimed = storage.claim(key).await;
        storage.write_taken(&claimed, taken(latest, false)).await;
    }
    let examined = storage.examine(scope).await;
    assert!(examined.clean, "but the stopped one, all at the head");
    assert_eq!(storage.row(gone).await.cursor, latest - 1);

    // Under a key that is of no one realm, nothing, and nothing changes.
    let other = create_realm(storage.app, "contract-look-claims-other").await;
    storage.write(scope, EventKind::TokenIssued).await;
    let before = storage.row(free).await;
    for stranger in [
        RealmKey {
            tenant: other.tenant().as_uuid(),
            ..locate_realm(scope)
        },
        RealmKey {
            realm: other.realm().as_uuid(),
            ..locate_realm(scope)
        },
    ] {
        let examined = storage
            .relay
            .examine_realm(stranger, Sent::Everything)
            .await;
        let examined = examined.expect("an answer");
        assert_eq!((examined.moved, examined.due.len()), (0, 0), "{stranger:?}");
        assert_eq!(storage.row(free).await, before, "{stranger:?}");
    }
}

/// A look for the signal streams alone leaves every row without an audience
/// where it stands: its window is not read, its cursor does not move, it is
/// never due, and a realm that holds none but those is read as clean. The
/// streams beside it are judged as they would be alone.
async fn check_that_a_look_leaves_the_webhooks_out_and_judges_the_streams_alone(
    storage: &Deliveries<'_>,
) {
    let scope = create_realm(storage.app, "contract-streams-alone").await;
    let webhook = storage.open(scope).await;
    let stream = storage.open_for(scope, Some("a-receiver")).await;
    let kept = storage.row(webhook).await.cursor;

    // An event neither asks for: the stream moves past it, the webhook does
    // not, and the realm is clean without it.
    storage.write(scope, EventKind::TokenIssued).await;
    let examined = storage.examine_sent(scope, Sent::StreamsAlone).await;
    let head = storage.read_head(scope).await;
    assert_eq!((examined.head, examined.moved), (Some(head), 1));
    assert_eq!((examined.clean, list_due(&examined)), (true, Vec::new()));
    assert_eq!(storage.row(webhook).await.cursor, kept, "left where it was");
    assert_eq!(storage.row(stream).await.cursor, head, "moved past it");

    // One both ask for, the stream put off: it is behind, so the realm is not
    // clean, and nothing is due until its wait is over.
    storage.write_person(scope).await;
    storage.ledger.put_off_row(stream, Duration::hours(1)).await;
    let examined = storage.examine_sent(scope, Sent::StreamsAlone).await;
    assert_eq!((examined.clean, list_due(&examined)), (false, Vec::new()));
    storage.pass(Duration::hours(1) + MARGIN).await;
    let examined = storage.examine_sent(scope, Sent::StreamsAlone).await;
    assert_eq!(list_due(&examined), vec![stream], "the stream alone");
    assert!(!examined.clean, "the stream has an event to send");
    assert_eq!(storage.row(webhook).await.cursor, kept, "left where it was");

    // The same look for everything finds them both.
    let examined = storage.examine(scope).await;
    let mut both = vec![webhook, stream];
    both.sort_unstable();
    let mut told = list_due(&examined);
    told.sort_unstable();
    assert_eq!(told, both);

    // What a route reads of a stream says that it streams signals.
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    let enabled = work.read_enable(stream).await.expect("an answer");
    assert_eq!(enabled.map(|read| read.streams_signals()), Some(true));
    let span = work.read_replay_span(stream, 0).await.expect("an answer");
    assert!(span.expect("a span").signal_stream);
    let state = work.read_pass(stream, 1).await.expect("an answer");
    assert!(state.expect("what a pass is judged on").signal_stream);
    drop(work);

    // A realm whose rows are all left out is read as it stands, and clean:
    // without that it would never be found clean again.
    storage.close(scope, stream).await;
    let examined = storage.examine_sent(scope, Sent::StreamsAlone).await;
    assert_eq!(examined.head, Some(storage.read_head(scope).await));
    assert_eq!((examined.clean, list_due(&examined)), (true, Vec::new()));
    assert_eq!(storage.row(webhook).await.cursor, kept, "left where it was");

    check_that_a_look_leaves_out_a_webhook_whatever_waits_for_it(storage, scope, webhook).await;
}

/// Whatever a webhook the look leaves out waits for, it is never due and
/// nothing of it moves: not a resume, not a replay, not a pass, not a 410 that
/// stopped it with a resume waiting, and not a claim that ran out. Each one
/// would put it among those a sender takes, were it read as any other row.
async fn check_that_a_look_leaves_out_a_webhook_whatever_waits_for_it(
    storage: &Deliveries<'_>,
    scope: RealmScope,
    webhook: Uuid,
) {
    let key = locate(scope, webhook);
    let left_alone = async |told: &str, before: DeliveryRow| {
        let examined = storage.examine_sent(scope, Sent::StreamsAlone).await;
        assert_eq!((examined.clean, examined.moved), (true, 0), "{told}");
        assert_eq!(list_due(&examined), Vec::<Uuid>::new(), "{told}");
        assert_eq!(storage.row(webhook).await, before, "{told}");
    };
    let start = storage.row(webhook).await.cursor;
    storage.ledger.put_off_row(webhook, LEASE).await;
    storage.enable(scope, webhook).await;
    left_alone("a resume waits", storage.row(webhook).await).await;
    storage.replay(scope, webhook, start).await.expect("a span");
    left_alone("a replay waits", storage.row(webhook).await).await;

    let claimed = storage.claim_now(key).await;
    storage.settle(&claimed, refuse(start + 1)).await;
    assert_eq!(storage.ask_pass(scope, webhook, start + 1).await, WRITTEN);
    left_alone("a pass waits", storage.row(webhook).await).await;
    let claimed = storage.claim_now(key).await;
    storage.settle(&claimed, answer_gone()).await;
    storage.enable(scope, webhook).await;
    left_alone("stopped, a resume waiting", storage.row(webhook).await).await;
    let ran_out = storage.claim_now(key).await;
    storage.pass(LEASE).await;
    left_alone("its claim ran out", storage.row(webhook).await).await;

    // A look for everything has it due again, from where it never moved.
    let examined = storage.examine(scope).await;
    assert_eq!(list_due(&examined), vec![webhook]);
    assert_eq!(storage.row(webhook).await.cursor, ran_out.cursor);
}

async fn check_that_a_realm_is_sent_to_with_the_key_of_a_generation(storage: &Deliveries<'_>) {
    let scope = create_realm(storage.app, "contract-delivery-keys").await;
    let mut work = storage.app.storage.begin(scope).await.expect("a unit");
    let key = work.read_data_key().await.expect("an answer");
    drop(work);
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    assert!(key.is_some());
    assert_eq!(storage.relay.read_data_key(tenant, realm, 1).await, Ok(key));
    for (realm, generation) in [(realm, 2), (Uuid::nil(), 1)] {
        let none = storage.relay.read_data_key(tenant, realm, generation).await;
        assert_eq!(none, Ok::<_, StorageError>(None));
    }
}

/// The same numbers at each run.
struct Draws(u64);

impl Draws {
    fn below(&mut self, most: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut word = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((word ^ (word >> 31)) >> 33).unwrap_or(0) % most
    }
}

/// What a node has at hand.
#[derive(Clone)]
enum Hand {
    Idle,
    /// A claim, and the event it is sending.
    Calling(ClaimedWebhook, i64),
    /// Taken by the receiver or not, and not settled yet.
    Answered(ClaimedWebhook, i64, bool),
}

/// What a world of two nodes does in as many steps, whatever the order they
/// come in: events come that the webhook asks for or not, a node looks at the
/// realm, a claim runs out at any instant, a node freezes, dies, or answers
/// late, and an administrator enables, replays from any rank or closes the
/// webhook; in a world of an odd seed, a replay is asked before each claim.
/// The receiver sees each event it asks for first in the order of the chain,
/// without a hole, and again from the rank of a replay, in that order and
/// without a hole, but for what a claim taken before sends late. A cursor
/// goes back only when a claim takes a replay, to its rank and never forward,
/// and never past one it asks for that was not taken, nor sent again since;
/// of two replays asked the wider stays, and a claim takes it once the one
/// under way reached the head it read, or at once if it moves nothing back,
/// so that each event goes in two passes at most; a look moves no webhook
/// that a claim holds or held, and tells one a replay or a resume waits for
/// as due; an enable asks once and changes nothing else, a settlement applies
/// no request, and the claim that applies one leaves no failure and no stop;
/// and only the token of the claim
/// that the storage holds settles anything.
///
/// # Panics
///
/// Panics at the first step that breaks one of these.
pub async fn check_that_no_order_of_two_nodes_loses_or_reorders_an_event(
    storage: &Deliveries<'_>,
    worlds: u64,
    steps: usize,
) {
    for seed in 0..worlds {
        let mut draws = Draws(seed);
        let name = format!("contract-world-{seed}");
        let scope = create_realm(storage.app, &name).await;
        let mut world = World::open(storage, scope, seed % 2 == 1).await;
        for step in 0..steps {
            let told = format!("world {seed}, step {step}");
            world.play(storage, &mut draws, &told).await;
        }
    }
}

struct World {
    scope: RealmScope,
    webhook: Uuid,
    /// The rank its cursor started at.
    start: i64,
    nodes: [Hand; 2],
    /// The last event the receiver took.
    received: i64,
    head: i64,
    /// The ranks of the events the webhook asks for.
    asked: Vec<i64>,
    before: DeliveryRow,
    /// The rank of the widest replay asked for, until a claim takes it.
    replay: Option<i64>,
    /// The head the last claim that went back read.
    until: Option<i64>,
    replays_each_claim: bool,
    /// Since a claim last moved the cursor back: the last event sent again,
    /// or the rank it went back to.
    resent: Option<i64>,
    /// The claims taken before that: what they send comes out of its order.
    taken_before: Vec<Uuid>,
}

impl World {
    async fn open(storage: &Deliveries<'_>, scope: RealmScope, replays_each_claim: bool) -> Self {
        let webhook = storage.open(scope).await;
        let before = storage.row(webhook).await;
        Self {
            scope,
            webhook,
            start: before.cursor,
            nodes: [Hand::Idle, Hand::Idle],
            received: before.cursor,
            head: before.cursor,
            asked: Vec::new(),
            before,
            replay: None,
            until: None,
            replays_each_claim,
            resent: None,
            taken_before: Vec::new(),
        }
    }

    /// The first event it asks for after `after`, up to `last`.
    fn find_asked(&self, after: i64, last: i64) -> Option<i64> {
        let mut asked = self.asked.iter().copied();
        asked.find(|seq| *seq > after && *seq <= last)
    }

    async fn play(&mut self, storage: &Deliveries<'_>, chance: &mut Draws, told: &str) {
        let drawn = chance.below(100);
        let node = drawn % 2;
        match drawn {
            0..12 => {
                self.head = storage.write_person(self.scope).await;
                self.asked.push(self.head);
            }
            12..20 => self.head = storage.write(self.scope, EventKind::TokenIssued).await,
            20..30 => storage.pass(LEASE).await,
            30..33 => self.enable(storage, told).await,
            33..35 => {
                storage.close(self.scope, self.webhook).await;
                for hand in self.nodes.clone() {
                    self.settle_after_the_end(storage, hand, told).await;
                }
                *self = Self::open(storage, self.scope, self.replays_each_claim).await;
                return;
            }
            35..40 => self.nodes[node] = Hand::Idle,
            40..50 => {
                let before = storage.row(self.webhook).await;
                let examined = storage.examine(self.scope).await;
                let after = storage.row(self.webhook).await;
                if before.token.is_some() {
                    assert_eq!(after.cursor, before.cursor, "{told}: a claim's, moved");
                }
                assert!(examined.due.len() <= 1, "{told}");
                let goes_on = before.stopped.is_none() || before.resume_asked;
                let waits = before.replay_after.is_some() || before.resume_asked;
                if waits && goes_on && !before.held {
                    let told = format!("{told}: a request waits");
                    assert_eq!(list_due(&examined), [self.webhook], "{told}");
                    assert!(!examined.clean, "{told}");
                }
            }
            50..53 => self.replay(storage, chance, told).await,
            _ => {
                if self.replays_each_claim && matches!(self.nodes[node], Hand::Idle) {
                    self.replay(storage, chance, told).await;
                }
                self.move_on(storage, node, drawn, told).await;
            }
        }
        let row = storage.row(self.webhook).await;
        assert!(
            row.cursor >= self.before.cursor,
            "{told}: {row:?} went back"
        );
        let skipped = self.find_asked(self.received, row.cursor);
        assert_eq!(skipped, None, "{told}: {row:?} past what was not taken");
        if let Some(resent) = self.resent {
            let skipped = self.find_asked(resent, row.cursor);
            assert_eq!(
                skipped, None,
                "{told}: {row:?} past what was not sent again"
            );
        }
        self.before = row;
    }

    /// Asks for a replay from a rank between its start and the head, with
    /// its event, as an administrator does: nothing else moves.
    async fn replay(&mut self, storage: &Deliveries<'_>, chance: &mut Draws, told: &str) {
        let span = usize::try_from(self.head - self.start).expect("a span") + 1;
        let after = self.start + i64::try_from(chance.below(span)).expect("a rank");
        let before = storage.row(self.webhook).await;
        let asked = storage.replay(self.scope, self.webhook, after).await;
        assert!(matches!(asked, Ok(Some(_))), "{told}: {asked:?}");
        // Its event.
        self.head += 1;
        self.replay = Some(self.replay.map_or(after, |asked| asked.min(after)));
        let asked = DeliveryRow {
            replay_after: self.replay,
            resume_asked: true,
            ..before
        };
        assert_eq!(storage.row(self.webhook).await, asked, "{told}");
    }

    /// Asks for a resume, with its event, as an administrator does: once, of
    /// a webhook that failed or was stopped, and nothing else moves.
    async fn enable(&mut self, storage: &Deliveries<'_>, told: &str) {
        let before = storage.row(self.webhook).await;
        let enabled = storage.enable(self.scope, self.webhook).await;
        let after = storage.row(self.webhook).await;
        let held_up = before.failures > 0 || before.stopped.is_some();
        match enabled {
            Some(Enabled::Asked { .. }) => {
                assert!(held_up && !before.resume_asked, "{told}: {before:?}");
                self.head += 1;
                let asked = DeliveryRow {
                    resume_asked: true,
                    ..before
                };
                assert_eq!(after, asked, "{told}");
            }
            Some(Enabled::Unchanged { .. }) => {
                assert!(!held_up || before.resume_asked, "{told}: {before:?}");
                assert_eq!(after, before, "{told}");
            }
            None => panic!("{told}: the webhook is there"),
        }
    }

    /// The replay a claim at `cursor` takes: once the one under way reached
    /// the head it read, or at once if it moves nothing back.
    fn take_replay(&mut self, cursor: i64) -> Option<i64> {
        let over = self.until.is_none_or(|until| cursor >= until);
        let taken = self.replay.filter(|after| over || *after >= cursor);
        if taken.is_some() {
            self.replay = None;
        }
        taken
    }

    async fn settle_after_the_end(&self, storage: &Deliveries<'_>, hand: Hand, told: &str) {
        if let Hand::Calling(claimed, _) | Hand::Answered(claimed, ..) = hand {
            let settled = storage.settle(&claimed, taken(i64::MAX, true)).await;
            assert_eq!(settled, Settled::ClaimLost, "{told}");
        }
    }

    async fn move_on(&mut self, storage: &Deliveries<'_>, node: usize, drawn: usize, told: &str) {
        let key = locate(self.scope, self.webhook);
        let hand = std::mem::replace(&mut self.nodes[node], Hand::Idle);
        self.nodes[node] = match hand {
            Hand::Idle => {
                let before = storage.row(self.webhook).await;
                match storage.try_claim(key).await {
                    Some(claimed) => {
                        let goes_on = before.stopped.is_none() || before.resume_asked;
                        assert!(!before.held && goes_on, "{told}");
                        assert_eq!(before.replay_after, self.replay, "{told}");
                        let asked = self.take_replay(before.cursor);
                        let back = asked.map_or(before.cursor, |after| after.min(before.cursor));
                        assert_eq!(claimed.cursor, back, "{told}: back, never forward");
                        assert_eq!(claimed.head, self.head, "{told}");
                        if back < before.cursor {
                            let left = self
                                .until
                                .and_then(|end| self.find_asked(self.received, end));
                            assert_eq!(left, None, "{told}: two passes at most");
                            self.until = Some(claimed.head);
                            let other = &self.nodes[1 - node];
                            if let Hand::Calling(late, _) | Hand::Answered(late, ..) = other {
                                self.taken_before.push(late.token);
                            }
                            self.resent = Some(back);
                        }
                        self.before = storage.row(self.webhook).await;
                        let row = self.before;
                        let still = row.stepped_at == before.stepped_at;
                        assert!(back < before.cursor || still, "{told}: no step");
                        assert!(!row.resume_asked && row.stopped.is_none(), "{told}");
                        let requests = (row.replay_after, row.replay_until);
                        assert_eq!(requests, (self.replay, self.until), "{told}");
                        assert!(!before.resume_asked || row.failures == 0, "{told}");
                        if let Some(next) = self.find_asked(claimed.cursor, claimed.head) {
                            Hand::Calling(claimed, next)
                        } else {
                            // Nothing it asks for: past it, under the claim.
                            let skipped = Settlement::Skipped {
                                cursor: claimed.head,
                            };
                            storage.settle(&claimed, skipped).await;
                            Hand::Idle
                        }
                    }
                    None => Hand::Idle,
                }
            }
            Hand::Calling(claimed, seq) => {
                // Refused, taken, or taken and answered too late.
                let (reaches, answers) = match drawn % 5 {
                    0 => (false, false),
                    1 => (true, false),
                    _ => (true, true),
                };
                if reaches {
                    let before = self.find_asked(self.received, seq - 1);
                    assert_eq!(before, None, "{told}: a hole before {seq}");
                    self.received = self.received.max(seq);
                    let late = self.taken_before.contains(&claimed.token);
                    if let Some(resent) = self.resent.filter(|_| !late) {
                        let before = self.find_asked(resent, seq - 1);
                        assert_eq!(before, None, "{told}: a hole in the replay before {seq}");
                        self.resent = Some(resent.max(seq));
                    }
                }
                Hand::Answered(claimed, seq, answers)
            }
            Hand::Answered(claimed, seq, answers) => {
                let before = storage.row(self.webhook).await;
                let holds = before.token == Some(claimed.token);
                let next = self.find_asked(seq, claimed.head);
                let goes_on = answers && next.is_some() && !drawn.is_multiple_of(3);
                let settlement = if answers {
                    taken(seq, goes_on)
                } else {
                    Settlement::PutOff {
                        status: None,
                        waits: [Duration::ZERO; 9],
                        gone: false,
                        rank: None,
                    }
                };
                let settled = storage.settle(&claimed, settlement).await;
                if holds {
                    assert_ne!(settled, Settled::ClaimLost, "{told}");
                    let after = storage.row(self.webhook).await;
                    let waits = (after.resume_asked, after.replay_after);
                    let asked = (before.resume_asked, before.replay_after);
                    assert_eq!(waits, asked, "{told}: for the next claim");
                } else {
                    assert_eq!(settled, Settled::ClaimLost, "{told}");
                    assert_eq!(storage.row(self.webhook).await, before, "{told}");
                }
                match next {
                    Some(next) if holds && goes_on => Hand::Calling(claimed, next),
                    _ => Hand::Idle,
                }
            }
        };
    }
}

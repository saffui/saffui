//! Which webhook a node sends to next. It is told what is due, realm by realm
//! as it looks at them, and keeps it in memory; its senders choose among it,
//! one realm at a time each. A realm has its part, then leaves the others
//! theirs: neither a backlog nor receivers that are slow, mute or opened again
//! without end hold another realm up for longer than that and the call at
//! hand. One sender keeps to the realms that are not slow, so that as many
//! slow ones as there are senders leave one to the others. What the node lacks
//! to sign for a stream is found out by those at hand: the others that would
//! lack it go back for the round, and no sender rests for it.
//!
//! It is the memory of one node, and no promise: what the storage grants a
//! claim on is what is sent. It holds the realms it heard of in the last round
//! of its looks, and is rebuilt whenever parts are given again.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use time::{OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;

use super::MOST_WEBHOOKS;

/// The part of a realm: as many events, or as long spent sending them,
/// whichever comes first. A claim sends no more than that.
pub const MOST_EVENTS_PER_PART: u32 = 10;
const LONGEST_SENDING_PER_PART: Duration = Duration::from_secs(5);

/// A realm is slow on a node once a call of it took that long, until one does
/// not.
const SLOW_CALL: Duration = Duration::from_secs(1);

/// How many realms one look goes over, and the most webhooks a node keeps of
/// those that are due: past it nothing is looked for, until some had their
/// turn.
pub const LOOK_REALMS: u32 = 1_000;
const MOST_WAITING: usize = 100_000;

/// Which webhook, in the order of the table they are looked for in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WebhookKey {
    pub tenant: Uuid,
    pub realm: Uuid,
    pub webhook: Uuid,
}

/// A webhook that is due, as it was when it was looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DueWebhook {
    pub key: WebhookKey,
    /// Whether its last attempt failed.
    pub failing: bool,
    pub due_at: OffsetDateTime,
    /// Where its cursor was.
    pub cursor: i64,
}

/// Which realms a sender takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Any,
    /// Those that are not slow, for as long as they are not.
    Quick,
}

/// How long the last call of a realm on this node took, as far as it counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Pace {
    Quick,
    #[default]
    Unknown,
    Slow,
}

/// What a realm had of its part, since every one that waits had its own.
#[derive(Clone, Copy, Debug, Default)]
struct Part {
    events: u32,
    sending: Duration,
}

impl Part {
    fn is_spent(self) -> bool {
        self.events >= MOST_EVENTS_PER_PART || self.sending >= LONGEST_SENDING_PER_PART
    }

    /// How many calls it leaves: one once it is spent, for a sender that has
    /// the realm at hand makes one.
    fn count_left(self) -> u32 {
        if self.is_spent() {
            1
        } else {
            MOST_EVENTS_PER_PART - self.events
        }
    }
}

/// Where the webhook of a realm that comes first stands among those of the
/// others: the least is the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    had_its_part: bool,
    pace: Pace,
    failing: bool,
    spent: Duration,
    due_at: OffsetDateTime,
    key: WebhookKey,
}

impl Rank {
    /// Before every rank of a realm that had its part, or of any.
    fn before_all(had_its_part: bool) -> Self {
        Self {
            had_its_part,
            pace: Pace::Quick,
            failing: false,
            spent: Duration::ZERO,
            due_at: PrimitiveDateTime::MIN.assume_utc(),
            key: WebhookKey {
                tenant: Uuid::nil(),
                realm: Uuid::nil(),
                webhook: Uuid::nil(),
            },
        }
    }
}

/// What a node knows of one realm. Each list holds its webhooks, twenty at
/// most.
#[derive(Debug, Default)]
struct RealmTurns {
    /// Those that are due and not being sent to.
    waiting: Vec<DueWebhook>,
    /// How long each of its webhooks was sent to since parts were given.
    spent: Vec<(Uuid, Duration)>,
    part: Part,
    pace: Pace,
    /// A sender of this node has it at hand.
    busy: bool,
    /// The node does not open its webhooks, for the round.
    passed_over: bool,
    /// Heard of since the round started.
    seen: bool,
    /// Its rank among those a sender may take, by its first webhook.
    rank: Option<Rank>,
}

impl RealmTurns {
    fn find_spent(&self, webhook: Uuid) -> Duration {
        let found = self.spent.iter().find(|(known, _)| *known == webhook);
        found.map_or(Duration::ZERO, |(_, spent)| *spent)
    }

    /// Where it stands now, if a sender may take it.
    fn find_rank(&self) -> Option<Rank> {
        if self.busy {
            return None;
        }
        let had_its_part = self.part.is_spent();
        let ranks = self.waiting.iter().map(|due| Rank {
            had_its_part,
            pace: self.pace,
            failing: due.failing,
            spent: self.find_spent(due.key.webhook),
            due_at: due.due_at,
            key: due.key,
        });
        ranks.min()
    }

    /// Whether nothing of it is worth keeping past the round.
    fn is_idle(&self) -> bool {
        self.waiting.is_empty() && !self.busy
    }
}

/// What a node knows of the webhooks that are due, and of what it sent.
#[derive(Default)]
pub struct Turns {
    realms: HashMap<Uuid, RealmTurns>,
    /// How many webhooks wait, in every realm.
    counted: usize,
    /// The rank of each realm a sender may take.
    ready: BTreeSet<Rank>,
    /// The tenants none of whose realms is sent to, for the round.
    passed_tenants: HashSet<Uuid>,
    /// The tenants found signing as much as they may, for the round.
    busy_signing: HashSet<Uuid>,
    /// The realms found without a key that signs, for the round.
    unsigned_realms: HashSet<Uuid>,
    /// Whether the node was found to sign for no realm, for the round.
    signs_nothing: bool,
}

impl Turns {
    /// Whether what one more look may find has its place.
    #[must_use]
    pub fn has_room(&self) -> bool {
        let look = u64::from(LOOK_REALMS) * MOST_WEBHOOKS;
        let look = usize::try_from(look).unwrap_or(usize::MAX);
        self.counted.saturating_add(look) <= MOST_WAITING
    }

    /// Keeps a webhook that is due, unless its realm or its tenant is passed
    /// over.
    pub fn note(&mut self, due: DueWebhook) {
        let realm = self.realms.entry(due.key.realm).or_default();
        realm.seen = true;
        if realm.passed_over || self.passed_tenants.contains(&due.key.tenant) {
            return;
        }
        let known = realm
            .waiting
            .iter_mut()
            .find(|known| known.key.webhook == due.key.webhook);
        if let Some(known) = known {
            *known = due;
        } else {
            // Most realms have one webhook that waits: no room for more.
            realm.waiting.reserve_exact(1);
            realm.waiting.push(due);
            self.counted += 1;
        }
        self.rank(due.key.realm);
    }

    /// Takes the next webhook of those that wait, as it was looked at, whose
    /// realm is at hand from then on. Once every realm that waits had its
    /// part, each is given another, but by a sender that takes some of them
    /// alone.
    pub fn choose(&mut self, lane: Lane) -> Option<DueWebhook> {
        let chosen = match lane {
            Lane::Any => {
                if self.ready.first().is_some_and(|rank| rank.had_its_part) {
                    self.give_parts();
                }
                self.ready.first()
            }
            Lane::Quick => [false, true].into_iter().find_map(|had_its_part| {
                let first = self.ready.range(Rank::before_all(had_its_part)..).next();
                first.filter(|rank| rank.had_its_part == had_its_part && rank.pace < Pace::Slow)
            }),
        };
        let key = chosen?.key;
        let mut due = None;
        if let Some(realm) = self.realms.get_mut(&key.realm) {
            due = realm.waiting.iter().find(|due| due.key == key).copied();
            let before = realm.waiting.len();
            realm.waiting.retain(|due| due.key.webhook != key.webhook);
            self.counted -= before - realm.waiting.len();
            if realm.waiting.is_empty() {
                realm.waiting = Vec::new();
            }
            realm.busy = true;
            realm.seen = true;
        }
        self.rank(key.realm);
        due
    }

    /// Counts an event, and how long its call took: what its realm had of its
    /// part, and how quick it is.
    pub fn record_call(&mut self, key: WebhookKey, took: Duration) {
        self.record_turn(key, took);
        let pace = if took >= SLOW_CALL {
            Pace::Slow
        } else {
            Pace::Quick
        };
        self.realms.entry(key.realm).or_default().pace = pace;
        self.rank(key.realm);
    }

    /// Counts a turn that met no event to send, as long as it took: a chain
    /// of nothing a webhook asks for has its part and no more.
    pub fn record_turn(&mut self, key: WebhookKey, took: Duration) {
        let realm = self.realms.entry(key.realm).or_default();
        realm.seen = true;
        realm.part.events += 1;
        realm.part.sending += took;
        let known = realm
            .spent
            .iter_mut()
            .find(|(known, _)| *known == key.webhook);
        if let Some((_, spent)) = known {
            *spent += took;
        } else {
            realm.spent.reserve_exact(1);
            realm.spent.push((key.webhook, took));
        }
        self.rank(key.realm);
    }

    /// Whether a sender goes on with the webhook it has at hand, after a call
    /// that took that long.
    #[must_use]
    pub fn goes_on(&self, realm: Uuid, lane: Lane, took: Duration) -> bool {
        let spent = self
            .realms
            .get(&realm)
            .is_some_and(|realm| realm.part.is_spent());
        let leaves = lane == Lane::Quick && took >= SLOW_CALL;
        !spent && !leaves
    }

    /// How many calls the part of a realm leaves to the webhook at hand: what
    /// is signed past them is signed for nothing. One when the realm is slow,
    /// whose part may be over at any call.
    #[must_use]
    pub fn count_left(&self, realm: Uuid) -> u32 {
        match self.realms.get(&realm) {
            None => Part::default().count_left(),
            Some(realm) if realm.pace == Pace::Slow => 1,
            Some(realm) => realm.part.count_left(),
        }
    }

    /// Keeps, for the rest of the round, that no place to sign of a tenant
    /// came in time.
    pub fn note_busy_signing(&mut self, tenant: Uuid) {
        self.busy_signing.insert(tenant);
    }

    #[must_use]
    pub fn is_busy_signing(&self, tenant: Uuid) -> bool {
        self.busy_signing.contains(&tenant)
    }

    /// Keeps, for the rest of the round, that the node signs for no realm.
    pub fn note_signs_nothing(&mut self) {
        self.signs_nothing = true;
    }

    /// Keeps, for the rest of the round, that a realm is not signed for.
    pub fn note_unsigned_realm(&mut self, realm: Uuid) {
        self.unsigned_realms.insert(realm);
    }

    /// Whether signing for a realm is worth a try in this round.
    #[must_use]
    pub fn may_sign_for(&self, realm: Uuid) -> bool {
        !self.signs_nothing && !self.unsigned_realms.contains(&realm)
    }

    /// Lets go of a realm. The webhook that was at hand waits again when there
    /// is more to send to it.
    pub fn release(&mut self, realm: Uuid, again: Option<DueWebhook>) {
        if let Some(released) = self.realms.get_mut(&realm) {
            released.busy = false;
        }
        if let Some(due) = again {
            self.note(due);
        }
        self.rank(realm);
    }

    /// Passes a realm over for the rest of the round: whatever the node lacks
    /// to open a webhook of it, it lacks for each. It had its part, and the one
    /// that was at hand comes after the others of the realm.
    pub fn pass_over(&mut self, key: WebhookKey) {
        self.record_turn(key, LONGEST_SENDING_PER_PART);
        let realm = self.realms.entry(key.realm).or_default();
        realm.passed_over = true;
        self.counted -= realm.waiting.len();
        realm.waiting = Vec::new();
        self.rank(key.realm);
    }

    /// Passes the realm of `key` over as [`Self::pass_over`] does, and every
    /// other realm of its tenant for the rest of the round: those that wait
    /// already, and those noted later.
    pub fn pass_over_tenant(&mut self, key: WebhookKey) {
        self.pass_over(key);
        self.passed_tenants.insert(key.tenant);
        let of_tenant: Vec<Uuid> = (self.realms.iter())
            .filter(|(_, realm)| {
                realm
                    .waiting
                    .first()
                    .is_some_and(|due| due.key.tenant == key.tenant)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in of_tenant {
            if let Some(realm) = self.realms.get_mut(&id) {
                realm.passed_over = true;
                self.counted -= realm.waiting.len();
                realm.waiting = Vec::new();
            }
            self.rank(id);
        }
    }

    /// Says that the node goes round once more. A realm it did not hear of in
    /// the last round, and that waits for nothing, is forgotten: its part, the
    /// time spent on it and its pace.
    pub fn start_round(&mut self) {
        self.realms
            .retain(|_, realm| realm.seen || !realm.is_idle());
        for realm in self.realms.values_mut() {
            realm.seen = false;
            realm.passed_over = false;
        }
        self.passed_tenants.clear();
        self.busy_signing.clear();
        self.unsigned_realms.clear();
        self.signs_nothing = false;
        self.realms.shrink_to_fit();
    }

    /// Gives each realm its part again, and keeps no more than what waits and
    /// what is at hand, and the pace of the realms heard of in the round.
    fn give_parts(&mut self) {
        let realms = std::mem::take(&mut self.realms);
        self.ready.clear();
        self.realms = realms
            .into_iter()
            .filter(|(_, realm)| realm.seen || !realm.is_idle())
            .map(|(id, realm)| {
                let kept = RealmTurns {
                    part: Part::default(),
                    spent: Vec::new(),
                    rank: None,
                    ..realm
                };
                (id, kept)
            })
            .collect();
        let realms: Vec<Uuid> = self.realms.keys().copied().collect();
        for realm in realms {
            self.rank(realm);
        }
    }

    /// Puts a realm where it stands now, if a sender may take it.
    fn rank(&mut self, realm: Uuid) {
        let Some(turns) = self.realms.get_mut(&realm) else {
            return;
        };
        if let Some(before) = turns.rank.take() {
            self.ready.remove(&before);
        }
        turns.rank = turns.find_rank();
        if let Some(rank) = turns.rank {
            self.ready.insert(rank);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{DueWebhook, Lane, Pace, Turns, WebhookKey};

    fn key(realm: u128, webhook: u128) -> WebhookKey {
        WebhookKey {
            tenant: Uuid::from_u128(1),
            realm: Uuid::from_u128(realm),
            webhook: Uuid::from_u128(webhook),
        }
    }

    fn due(realm: u128, webhook: u128, seconds: i64) -> DueWebhook {
        DueWebhook {
            key: key(realm, webhook),
            failing: false,
            due_at: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(seconds),
            cursor: 0,
        }
    }

    fn failing(realm: u128, webhook: u128, seconds: i64) -> DueWebhook {
        DueWebhook {
            failing: true,
            ..due(realm, webhook, seconds)
        }
    }

    fn turns(webhooks: &[DueWebhook]) -> Turns {
        let mut turns = Turns::default();
        for webhook in webhooks {
            turns.note(*webhook);
        }
        turns
    }

    fn choose(turns: &mut Turns, lane: Lane) -> Option<WebhookKey> {
        turns.choose(lane).map(|due| due.key)
    }

    /// Chooses, sends one event that takes that long, and lets go.
    fn send_one(turns: &mut Turns, lane: Lane, took: Duration) -> Option<(u128, u128)> {
        let chosen = choose(turns, lane)?;
        turns.record_call(chosen, took);
        turns.release(chosen.realm, None);
        Some((chosen.realm.as_u128(), chosen.webhook.as_u128()))
    }

    /// Spends the part of a realm, at the pace its last call has.
    fn spend_part(turns: &mut Turns, realm: u128, last: Duration) {
        turns.record_call(key(realm, 99), Duration::from_secs(5));
        turns.record_call(key(realm, 99), last);
    }

    const INSTANT: Duration = Duration::from_millis(50);
    const SLOW: Duration = Duration::from_secs(4);

    #[test]
    fn the_one_due_longest_is_next_and_is_taken_once() {
        let mut turns = turns(&[due(1, 1, 30), due(2, 2, 10), due(3, 3, 20)]);

        let order = [(); 4].map(|()| send_one(&mut turns, Lane::Any, INSTANT));

        assert_eq!(order, [Some((2, 2)), Some((3, 3)), Some((1, 1)), None]);
    }

    /// Ten calls, or five seconds of them, and one past either.
    #[test]
    fn a_part_leaves_what_is_left_of_ten_calls_and_one_once_it_is_spent() {
        let mut turns = Turns::default();
        let realm = Uuid::from_u128(1);
        assert_eq!(turns.count_left(realm), 10, "a realm it knows nothing of");
        for left in [9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 1] {
            turns.record_call(key(1, 1), INSTANT);
            assert_eq!(turns.count_left(realm), left);
        }
        let other = Uuid::from_u128(2);
        turns.record_call(key(2, 2), SLOW);
        assert_eq!(turns.count_left(other), 1, "slow");
        turns.record_call(key(2, 2), INSTANT);
        assert_eq!(turns.count_left(other), 8, "quick again");
        spend_part(&mut turns, 2, INSTANT);
        assert_eq!(turns.count_left(other), 1, "nine seconds");
    }

    #[test]
    fn what_is_found_unsigned_is_kept_for_its_round_and_of_no_other_tenant_or_realm() {
        let (one, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut turns = Turns::default();
        turns.note_busy_signing(one);
        assert!(turns.is_busy_signing(one) && !turns.is_busy_signing(other));
        turns.note_unsigned_realm(one);
        assert!(turns.may_sign_for(other) && !turns.may_sign_for(one));
        turns.note_signs_nothing();
        assert!(!turns.may_sign_for(other));

        turns.start_round();
        assert!(turns.may_sign_for(one) && !turns.is_busy_signing(one));
    }

    #[test]
    fn a_realm_a_sender_has_at_hand_is_taken_by_no_other_until_it_is_let_go() {
        let mut turns = turns(&[due(1, 1, 10), due(1, 2, 20), due(2, 3, 30)]);

        assert_eq!(choose(&mut turns, Lane::Any), Some(key(1, 1)));
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(2, 3)));
        assert_eq!(choose(&mut turns, Lane::Any), None);
        assert_eq!(choose(&mut turns, Lane::Quick), None);
        // What is found of it meanwhile waits as well.
        turns.note(due(1, 4, 1));
        assert_eq!(choose(&mut turns, Lane::Any), None);

        turns.release(Uuid::from_u128(1), None);
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(1, 4)));
        turns.release(Uuid::from_u128(1), Some(due(1, 1, 40)));
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(1, 2)));
        turns.release(Uuid::from_u128(1), None);
        assert_eq!(
            choose(&mut turns, Lane::Any),
            Some(key(1, 1)),
            "more to send"
        );
    }

    /// One thing at a time tells two webhooks apart, the first that does.
    #[test]
    fn a_part_comes_before_a_pace_a_pace_before_a_failure_and_a_failure_before_the_time_spent() {
        let chosen = |prepare: &dyn Fn(&mut Turns), webhooks: &[DueWebhook]| {
            let mut turns = turns(webhooks);
            prepare(&mut turns);
            let chosen = choose(&mut turns, Lane::Any).expect("a webhook");
            chosen.realm.as_u128()
        };
        // Realm 1 had its part, and is quick, sound, unspent and due first.
        let spent = |turns: &mut Turns| {
            spend_part(turns, 1, INSTANT);
            turns.record_call(key(2, 2), SLOW);
        };
        assert_eq!(chosen(&spent, &[due(1, 1, 1), failing(2, 2, 9)]), 2);
        // Realm 1 is slow: one not known, then one that is quick, come first.
        let slow = |turns: &mut Turns| turns.record_call(key(1, 1), SLOW);
        assert_eq!(chosen(&slow, &[due(1, 1, 1), failing(2, 2, 9)]), 2);
        let quick = |turns: &mut Turns| turns.record_call(key(2, 2), INSTANT);
        assert_eq!(chosen(&quick, &[due(1, 1, 1), failing(2, 2, 9)]), 2);
        // Realm 1 failed.
        let both = |turns: &mut Turns| {
            turns.record_call(key(1, 8), INSTANT);
            turns.record_call(key(2, 2), INSTANT * 2);
        };
        assert_eq!(chosen(&both, &[failing(1, 1, 1), due(2, 2, 9)]), 2);
        // Realm 1 was sent to for longer, be it by a millisecond.
        let longer = |turns: &mut Turns| {
            turns.record_call(key(1, 1), INSTANT + Duration::from_millis(1));
            turns.record_call(key(2, 2), INSTANT);
        };
        assert_eq!(chosen(&longer, &[due(1, 1, 1), due(2, 2, 9)]), 2);
        // Neither but when each is due.
        assert_eq!(chosen(&|_| {}, &[due(1, 1, 9), due(2, 2, 1)]), 2);
    }

    #[test]
    fn the_part_of_a_realm_is_ten_events_or_five_seconds_whichever_comes_first() {
        let goes_on = |events: u32, each: u64| {
            let mut turns = Turns::default();
            for _ in 0..events {
                turns.record_call(key(1, 1), Duration::from_millis(each));
            }
            turns.goes_on(Uuid::from_u128(1), Lane::Any, Duration::from_millis(each))
        };
        assert!(goes_on(9, 0));
        assert!(!goes_on(10, 0));
        assert!(goes_on(4, 1_249));
        assert!(!goes_on(4, 1_250));
        assert!(goes_on(1, 4_999));
        assert!(!goes_on(1, 5_000));
        // Of the realm, whichever of its webhooks had them.
        let mut turns = Turns::default();
        for webhook in 0..10 {
            assert!(turns.goes_on(Uuid::from_u128(1), Lane::Any, INSTANT));
            turns.record_call(key(1, webhook), INSTANT);
        }
        assert!(!turns.goes_on(Uuid::from_u128(1), Lane::Any, INSTANT));
        assert!(turns.goes_on(Uuid::from_u128(2), Lane::Any, INSTANT));
    }

    #[test]
    fn parts_are_given_again_once_every_realm_that_waits_had_its_own_and_not_before() {
        let mut turns = turns(&[due(1, 1, 1), due(2, 2, 2), due(3, 3, 3)]);
        spend_part(&mut turns, 1, INSTANT);
        spend_part(&mut turns, 2, INSTANT);

        // Realm 3 had none: the two others wait for it.
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(3, 3)));
        assert!(!turns.goes_on(Uuid::from_u128(1), Lane::Any, INSTANT));
        // It is at hand, and waits no more: the two others have another part.
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(1, 1)));
        assert!(turns.goes_on(Uuid::from_u128(1), Lane::Any, INSTANT));
        assert!(turns.goes_on(Uuid::from_u128(2), Lane::Any, INSTANT));
    }

    /// With the parts goes the time that was spent: it orders the webhooks of
    /// one round, and is no debt.
    #[test]
    fn the_time_spent_on_a_webhook_is_forgotten_when_parts_are_given_again() {
        let mut turns = turns(&[due(1, 1, 1), due(1, 2, 2)]);
        turns.record_call(key(1, 1), INSTANT);
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(1, 2)), "spent less");
        turns.release(Uuid::from_u128(1), Some(due(1, 2, 2)));

        for _ in 0..10 {
            turns.record_call(key(1, 1), INSTANT);
        }
        assert_eq!(
            choose(&mut turns, Lane::Any),
            Some(key(1, 1)),
            "due longest"
        );
    }

    #[test]
    fn a_realm_is_slow_once_a_call_took_a_second_and_until_one_does_not() {
        let mut turns = turns(&[due(1, 1, 1)]);
        let takes_it = |turns: &mut Turns| {
            let chosen = choose(turns, Lane::Quick);
            if chosen.is_some() {
                turns.release(Uuid::from_u128(1), Some(due(1, 1, 1)));
            }
            chosen.is_some()
        };
        assert!(takes_it(&mut turns), "nothing is known of it");
        for (millis, quick) in [(999, true), (1_000, false), (999, true), (4_000, false)] {
            turns.record_call(key(1, 1), Duration::from_millis(millis));
            assert_eq!(takes_it(&mut turns), quick, "{millis}");
        }
        // A turn that met nothing to send says nothing of its receivers.
        turns.record_turn(key(1, 1), INSTANT);
        assert!(!takes_it(&mut turns));
        turns.record_call(key(1, 1), INSTANT);
        turns.record_turn(key(1, 1), SLOW);
        assert!(takes_it(&mut turns));
    }

    #[test]
    fn the_quick_lane_takes_no_slow_realm_gives_no_part_again_and_lets_go_after_a_slow_call() {
        let mut turns = turns(&[due(1, 1, 1), due(2, 2, 2), due(3, 3, 3)]);
        spend_part(&mut turns, 1, SLOW);
        spend_part(&mut turns, 2, INSTANT);
        turns.record_call(key(3, 3), SLOW);

        // The only one that is not slow had its part: it is taken all the same.
        assert_eq!(choose(&mut turns, Lane::Quick), Some(key(2, 2)));
        assert_eq!(choose(&mut turns, Lane::Quick), None);
        assert!(!turns.goes_on(Uuid::from_u128(2), Lane::Quick, INSTANT));
        assert_eq!(
            choose(&mut turns, Lane::Any),
            Some(key(3, 3)),
            "its part is left"
        );

        turns.release(Uuid::from_u128(3), None);
        let realm = Uuid::from_u128(4);
        turns.record_call(key(4, 4), Duration::from_secs(1));
        assert!(turns.goes_on(realm, Lane::Any, Duration::from_secs(1)));
        assert!(!turns.goes_on(realm, Lane::Quick, Duration::from_secs(1)));
        assert!(turns.goes_on(realm, Lane::Quick, Duration::from_millis(999)));
    }

    /// A quick realm that had its part comes after a quick one that had not,
    /// and one not known before one that is slow.
    #[test]
    fn the_quick_lane_takes_those_that_had_no_part_first() {
        let mut turns = turns(&[due(1, 1, 1), due(2, 2, 2), due(3, 3, 3), due(4, 4, 4)]);
        spend_part(&mut turns, 1, INSTANT);
        turns.record_call(key(2, 2), SLOW);
        turns.record_call(key(4, 4), INSTANT);

        let order = [(); 4].map(|()| {
            let chosen = choose(&mut turns, Lane::Quick);
            chosen.map(|key| key.realm.as_u128())
        });

        assert_eq!(order, [Some(4), Some(3), Some(1), None]);
    }

    #[test]
    fn a_realm_the_node_does_not_open_is_passed_over_until_it_went_round() {
        let mut turns = turns(&[due(1, 1, 1), due(1, 2, 2), due(2, 3, 3)]);
        let chosen = choose(&mut turns, Lane::Any).expect("a webhook");
        assert_eq!(chosen, key(1, 1));

        turns.pass_over(chosen);
        turns.release(chosen.realm, Some(due(1, 1, 1)));
        turns.note(due(1, 4, 0));

        assert_eq!(choose(&mut turns, Lane::Any), Some(key(2, 3)));
        assert_eq!(choose(&mut turns, Lane::Any), None);
        turns.start_round();
        turns.note(due(1, 4, 0));
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(1, 4)));
    }

    /// A tenant passed over keeps each of its realms from the rest of the
    /// round, those that wait and those noted later, and no other realm.
    #[test]
    fn a_tenant_passed_over_keeps_each_of_its_realms_until_it_went_round() {
        let elsewhere = |due: DueWebhook| DueWebhook {
            key: WebhookKey {
                tenant: Uuid::from_u128(2),
                ..due.key
            },
            ..due
        };
        let mut turns = turns(&[due(1, 1, 1), due(2, 2, 2), elsewhere(due(3, 3, 3))]);
        let chosen = choose(&mut turns, Lane::Any).expect("a webhook");
        assert_eq!(chosen, key(1, 1));

        turns.pass_over_tenant(chosen);
        turns.release(chosen.realm, None);
        turns.note(due(4, 4, 0));

        assert_eq!(turns.counted, 1, "the one of the other tenant waits alone");
        assert_eq!(
            choose(&mut turns, Lane::Any),
            Some(elsewhere(due(3, 3, 3)).key)
        );
        assert_eq!(choose(&mut turns, Lane::Any), None);
        turns.start_round();
        turns.note(due(2, 2, 2));
        assert_eq!(choose(&mut turns, Lane::Any), Some(key(2, 2)));
    }

    /// Found again, it comes after the others of its realm, which it would
    /// otherwise keep passed over, and its realm after those that had no part.
    #[test]
    fn a_webhook_the_node_does_not_open_keeps_none_of_its_realm_from_its_turn() {
        let mut turns = turns(&[due(1, 1, 1), due(1, 2, 9)]);
        let chosen = choose(&mut turns, Lane::Any).expect("a webhook");
        assert_eq!(chosen, key(1, 1));
        // The one the quick lane took of the realm cost it some of its part.
        turns.record_call(key(1, 2), INSTANT);

        turns.pass_over(chosen);
        turns.release(chosen.realm, None);
        turns.start_round();
        for found in [due(1, 1, 1), due(1, 2, 9), due(2, 3, 20)] {
            turns.note(found);
        }

        let order = [(); 3].map(|()| {
            let chosen = choose(&mut turns, Lane::Quick)?;
            turns.release(chosen.realm, None);
            Some(chosen)
        });
        assert_eq!(order, [key(2, 3), key(1, 2), key(1, 1)].map(Some));
    }

    /// A realm the node did not hear of for a whole round, and that waits for
    /// nothing, leaves its memory: its pace and its part with it.
    #[test]
    fn a_realm_not_heard_of_for_a_round_is_forgotten_with_its_pace_and_its_part() {
        let mut turns = turns(&[due(1, 1, 1), due(2, 2, 2)]);
        spend_part(&mut turns, 1, SLOW);
        assert_eq!(send_one(&mut turns, Lane::Any, INSTANT), Some((2, 2)));
        turns.start_round();
        // Heard of in the round that ended: kept, slow and spent.
        turns.note(due(1, 1, 1));
        assert_eq!(choose(&mut turns, Lane::Quick), None, "slow");
        turns.start_round();
        turns.start_round();
        assert_eq!(turns.realms.len(), 1, "the one that waits");
        choose(&mut turns, Lane::Any).expect("the one that waits");
        turns.release(Uuid::from_u128(1), None);
        turns.start_round();
        turns.start_round();

        assert!(turns.realms.is_empty());
        turns.note(due(1, 1, 1));
        turns.note(due(3, 3, 0));
        assert_eq!(
            choose(&mut turns, Lane::Quick),
            Some(key(3, 3)),
            "due first"
        );
        assert_eq!(
            choose(&mut turns, Lane::Quick),
            Some(key(1, 1)),
            "not known as slow"
        );
        assert!(
            turns.goes_on(Uuid::from_u128(1), Lane::Any, INSTANT),
            "a part again"
        );
    }

    /// When parts are given again, what each realm spent goes, and so does
    /// whatever it held but its pace and what waits. A realm heard of in the
    /// round keeps its pace though nothing of it waits.
    #[test]
    fn parts_given_again_keep_what_waits_and_the_paces_of_the_round_alone() {
        let mut turns = turns(&[due(1, 1, 1), due(2, 2, 2)]);
        spend_part(&mut turns, 1, SLOW);
        spend_part(&mut turns, 2, INSTANT);
        spend_part(&mut turns, 3, SLOW);
        choose(&mut turns, Lane::Any).expect("parts given again");

        let realm = &turns.realms[&Uuid::from_u128(2)];
        assert!(realm.spent.is_empty());
        assert_eq!(realm.part.events, 0);
        for realm in [1, 3] {
            let pace = turns
                .realms
                .get(&Uuid::from_u128(realm))
                .map(|realm| realm.pace);
            assert_eq!(pace, Some(Pace::Slow), "{realm}");
        }
    }

    #[test]
    fn what_is_found_again_is_kept_once_as_it_was_found_last() {
        let mut turns = turns(&[due(1, 1, 5), due(2, 2, 6), due(1, 1, 7)]);

        let order = [(); 3].map(|()| send_one(&mut turns, Lane::Any, INSTANT));

        assert_eq!(order, [Some((2, 2)), Some((1, 1)), None]);
        assert_eq!(turns.counted, 0);
    }

    #[test]
    fn a_node_looks_no_further_once_it_keeps_as_many_as_it_may_with_one_more_look() {
        let mut turns = Turns::default();
        let realms = |number: usize| due(1 + number as u128 / 20, number as u128, 1);
        // A hundred thousand, and a look of a thousand realms of twenty, as
        // written: the bounds are not read from the code.
        for number in 0..80_000 {
            assert!(turns.has_room(), "{number}");
            turns.note(realms(number));
        }
        assert!(turns.has_room(), "as many as one look may find");
        turns.note(realms(100_000));
        assert!(!turns.has_room());
        turns.note(realms(100_000));
        assert_eq!(turns.counted, 80_001, "each once");

        let chosen = choose(&mut turns, Lane::Any).expect("a webhook");
        assert!(turns.has_room(), "one had its turn");
        turns.pass_over(chosen);
        assert_eq!(turns.counted, 79_981);
    }
}

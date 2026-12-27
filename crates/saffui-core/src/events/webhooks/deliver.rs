//! Sending to the webhooks. A node goes round the heads of the chains of the
//! realms that have webhooks, and looks at a realm only when its chain went on
//! since the node found it clean: every webhook that is not stopped sent all,
//! and held by nobody. Looking at a realm moves past what none of its webhooks
//! asks for, and finds those that have an event to send; the senders of the
//! node take them in turn. A webhook is claimed by one node at a time, under a
//! token of that claim alone: the events its cursor is before are read,
//! posted one by one in the order of the chain, and the cursor follows each
//! that was taken. Nothing goes past an event that was not: it is tried
//! again, under the same identifier, until it is taken, a claim applies the
//! pass an administrator asked for, or the webhook is stopped. What an event
//! says to a signal stream is sent one signal at a time, and the place of the
//! next is kept with the cursor.
//!
//! The token is the whole safety: whoever no longer holds it settles nothing,
//! so that no settlement moves a cursor back, nor past what was taken. What a
//! claim is held for bounds duplicates alone. Both are judged by the clock of
//! the storage, as whether a webhook is due. A replay an administrator asks
//! for waits for a claim, which moves the cursor back to it and never
//! forward: the next one, or the first once a replay under way reached the
//! head it read. The claim at hand goes on as it was. A resume waits for the
//! next claim, and no look: when a webhook is due and whether it is stopped
//! are the relay's.
//!
//! The head a claim read is never gone past: every rank up to it is there,
//! and one after it may not be yet.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::missed::{MissedClaims, MissedReport};
use super::request::{EventBody, Unwritable, write_event, write_request};
use super::turns::{DueWebhook, LOOK_REALMS, Lane, MOST_EVENTS_PER_PART, Turns, WebhookKey};
use super::verdict::{Verdict, judge_call, plan_waits};
use super::{MOST_FAILURES, StopReason, WebhookTarget, locate_target};
use crate::app::App;
use crate::error::Failure;
use crate::events::backchannel::deferred::DEFERRED_PATIENCE;
use crate::events::signals::sign::{Unsigned, sign_signals};
use crate::events::signals::translate::{SignalClaims, StreamSeen, Untranslated, translate_event};
use crate::events::signals::{SignalTarget, write_push};
use crate::features::{Feature, Features};
use crate::ids::mint_id;
use crate::keys::generations::read_sealed_generation;
use crate::oidc::discovery::name_issuer;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::delivery::{CallFailure, CrowdKind, WebhookCaller, WebhookRequest};
use crate::ports::random::Random;
use crate::ports::storage::StorageError;
use crate::secret::Secret;
use crate::tenancy::RealmName;

/// How much longer than a call its claim holds: what a sender does beside it,
/// events and a key to read and a settlement to write.
const CLAIM_MARGIN: Duration = Duration::minutes(1);

/// How many ranks of a chain one claim reads, or one look moves past,
/// whatever they hold.
pub const WINDOW_RANKS: i64 = 10_000;

/// How many events one claim of a signal stream reads from the start of one:
/// those it asks for may say nothing to it, and are no call.
const MOST_EVENTS_OF_A_STREAM: u32 = 100;

/// How a webhook is taken: for how long, and under which token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebhookClaim {
    pub key: WebhookKey,
    pub token: Uuid,
    pub held_for: Duration,
}

/// A webhook that was claimed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedWebhook {
    pub key: WebhookKey,
    pub token: Uuid,
    /// The rank of the last event that was settled.
    pub cursor: i64,
    /// How many signals of the first event it asks for after its cursor were
    /// taken or passed: none but of a signal stream.
    pub signals_taken: u32,
    /// The last rank of the chain of its realm, as the claim read it.
    pub head: i64,
    pub realm_name: RealmName,
    pub sealed_target: Vec<u8>,
    pub kinds: Vec<String>,
    /// Whom its signals are for, when it is a signal stream.
    pub audience: Option<String>,
}

impl ClaimedWebhook {
    /// The last rank this claim reads.
    fn find_window_end(&self) -> i64 {
        self.cursor.saturating_add(WINDOW_RANKS).min(self.head)
    }
}

/// What a claim found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claimed {
    Webhook(ClaimedWebhook),
    /// A row the storage holds and cannot decode, left held.
    Undecodable,
    /// It is not due any more, another holds it, or it is gone.
    Nothing,
    /// Nothing was taken, and requests that ask for nothing, or for nothing
    /// any more, were removed.
    Cancelled,
}

/// Which realm, in the order of the table its head is read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RealmKey {
    pub tenant: Uuid,
    pub realm: Uuid,
}

/// The last rank of the chain of a realm, as a look read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmHead {
    pub key: RealmKey,
    pub head: i64,
}

/// What one look at the heads found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Heads {
    pub heads: Vec<RealmHead>,
    /// Where the next look starts, unless this one saw the last of them.
    pub next: Option<RealmKey>,
    /// How long the storage took to answer, not counting the wait for the
    /// link.
    pub spent: std::time::Duration,
}

/// What came of looking at a realm.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Examined {
    /// The head it was looked at by: none for a realm that is not enabled,
    /// is gone, or has no webhook any more.
    pub head: Option<i64>,
    /// Whether every webhook of it that is not stopped is at that head, held
    /// by nobody, and has no replay or resume waiting, and none a pass to judge.
    pub clean: bool,
    /// Those held by nobody that have an event to send, were just moved and
    /// are still behind, or have a replay, a resume or a pass to judge waiting,
    /// and those whose claim ran out, when they are due.
    pub due: Vec<DueWebhook>,
    /// How many were moved past what none of them asks for.
    pub moved: u32,
    /// How long the storage took to answer, not counting the wait for the
    /// link.
    pub spent: std::time::Duration,
}

/// Which rows of a realm a look is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// Every webhook of it, the signal streams among them.
    Everything,
    /// The signal streams alone, those that have an audience: every other row
    /// is left where it stands, its window unread and its cursor untouched.
    StreamsAlone,
}

impl Sent {
    /// What a node that serves these capabilities is sent by a look.
    #[must_use]
    pub const fn read_by(features: Features) -> Self {
        if features.enabled(Feature::Webhooks) {
            Self::Everything
        } else {
            Self::StreamsAlone
        }
    }
}

/// An event of a chain that a webhook asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEvent {
    pub seq: i64,
    /// `None` for one longer than any the product writes: it is not read.
    pub envelope: Option<Vec<u8>>,
}

/// What becomes of a claimed webhook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// An event was taken: the cursor is there, nothing failed, and the claim
    /// holds for as long again. `None`: it ends, and the webhook is due.
    Taken {
        cursor: i64,
        status: u16,
        held_for: Option<Duration>,
    },
    /// As `Taken`, of a signal whose event has more to say: the cursor is just
    /// before that event, and so many of its signals were taken.
    PartlyTaken {
        cursor: i64,
        signals_taken: u32,
        status: u16,
        held_for: Option<Duration>,
    },
    /// No event up to there is one it asks for, or has anything left to say:
    /// the claim ends, and the webhook is due.
    Skipped { cursor: i64 },
    /// An attempt failed: the claim ends, and the webhook is due after the
    /// wait of as many failures in a row, or is stopped.
    PutOff {
        status: Option<u16>,
        waits: [Duration; MOST_FAILURES as usize - 1],
        gone: bool,
        /// The rank it failed at, which an administrator may pass: none when
        /// any other event would have failed alike.
        rank: Option<i64>,
    },
    /// No attempt was made: the claim ends, the webhook is due, and nothing
    /// is counted.
    Returned,
}

/// Whether a settlement was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    /// It is due from then on.
    Written { due_at: OffsetDateTime },
    /// Nothing more is sent to it.
    Stopped(StopReason),
    /// The claim is another's, or the webhook gone: nothing changed.
    ClaimLost,
}

/// What the sending to webhooks reads and writes across realms.
#[async_trait]
pub trait WebhookRelay: Send + Sync {
    /// The heads of the enabled ones among the next `most` realms that have
    /// webhooks, after one of them, in the order of their keys: one disabled,
    /// or without a head, counts and is not told.
    async fn find_heads(&self, after: Option<RealmKey>, most: u32) -> Result<Heads, StorageError>;

    /// Looks at the webhooks of a realm, in one operation. Those held by
    /// nobody, not stopped and behind the head share a budget of ranks, each a
    /// window of its own: one whose window holds no event it asks for is moved
    /// to the end of it, and keeps when it is due and what failed. A resume
    /// asked of one has it due and not stopped, but one stopped and asked to
    /// go on is not moved by a look: its claim moves it. Told are those held
    /// by nobody that have an event to send, were just moved and are still
    /// behind, or have a replay or a resume waiting, even at the head, and
    /// those whose claim ran out, when they are due: a claim takes each, and
    /// goes on window after window. A row another holds is passed over. The
    /// rank a webhook fails at is kept until it is moved there or past it. A
    /// pass that waits is due at once, to be applied or removed: only one
    /// that applies has it told as failing no more, and one of a webhook a 410
    /// stopped waits for the resume or the replay that starts it again. A row
    /// `sent` leaves out is told and no more: it takes no share of the ranks,
    /// its window is not read, its cursor is not moved, and it is neither due
    /// nor counted against a realm being clean.
    async fn examine_realm(&self, realm: RealmKey, sent: Sent) -> Result<Examined, StorageError>;

    /// Claims a webhook that is due, or that a request waits for even
    /// stopped, behind the head or with a replay or a resume waiting, and
    /// applies each request it removes, once: it forgets the failures, the
    /// stop and the wait; the cursor goes back to the replay, never forward,
    /// unless a replay under way has not reached the head it read. A pass it
    /// removes moves the cursor to the rank the webhook fails at, and there
    /// alone: not past another event it asks for, nor past one a replay sends
    /// again, nor out of the stop of a 410. One operation: no two claims hold
    /// one, and no two apply one request.
    async fn claim_webhook(&self, claim: &WebhookClaim) -> Result<Claimed, StorageError>;

    /// The events of its realm a claimed webhook asks for, after its cursor
    /// and up to rank `last`, in order, at most `most` of them.
    async fn read_events(
        &self,
        claimed: &ClaimedWebhook,
        last: i64,
        most: u32,
    ) -> Result<Vec<ChainEvent>, StorageError>;

    /// Settles a claimed webhook, as long as it is held under the token it was
    /// claimed with: a request asked since waits for the next claim. A claim
    /// that ran out and that nobody took since settles.
    async fn settle_webhook(
        &self,
        claimed: &ClaimedWebhook,
        settlement: Settlement,
    ) -> Result<Settled, StorageError>;

    /// The data key of a realm at `generation`, when it holds it.
    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError>;
}

/// Why a webhook is given back, its receiver having no part in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum GivenBack {
    #[error("it does not open under the keys this node reads")]
    Sealed,
    #[error("the key of its realm cannot be read: {0}")]
    KeyUnread(StorageError),
    #[error("{0}")]
    Unsigned(Unwritable),
    #[error("{0}")]
    Uncalled(CallFailure),
    /// A newer node opened the stream or wrote the event, which is not gone
    /// past.
    #[error("an event it asks for is of a kind this node does not know, or its factor is")]
    KindUnknown,
    #[error("its signals are not signed: {0}")]
    SignalsUnsigned(Unsigned),
}

/// Why nothing could be sent of an event, the node itself or the event at
/// fault.
enum Unsent {
    /// The node: it gives the webhook back.
    GivenBack(GivenBack),
    /// The event or the target, which another node reads no better: it counts
    /// as a failure.
    Unwritable(Unwritable),
}

impl From<Unwritable> for Unsent {
    fn from(reason: Unwritable) -> Self {
        match reason {
            Unwritable::Signature => Self::GivenBack(GivenBack::Unsigned(reason)),
            Unwritable::Event | Unwritable::Target => Self::Unwritable(reason),
        }
    }
}

/// What a look came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Looked {
    /// Others follow.
    Further(RealmKey),
    /// Every head was gone round.
    Round,
    /// A realm could not be looked at, as the journal says: the next look
    /// starts after it, and the next round looks at it again.
    Unexamined(RealmKey),
    /// Nothing was looked for: as many wait already as a node keeps.
    Full,
}

/// What a sender did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    /// No webhook waits that it may take.
    Nothing,
    /// The sender goes on: it took a webhook, missed its claim, or gave back
    /// one whose realm or tenant asks as many names as it may, or a signal
    /// stream it was not signed for.
    Taken,
    /// It gave back what it took, for what the node lacks: the sender rests.
    GaveBack,
}

/// What was done since it was last told.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub sent: u32,
    /// Attempts that were not taken.
    pub failed: u32,
    /// Webhooks given back for what the node lacks, each said in a warning:
    /// those of a crowd count in `crowded` alone.
    pub given_back: u32,
    /// Webhooks nothing more is sent to, each said in the journal.
    pub stopped: u32,
    /// Webhooks another node took meanwhile, or that were deleted: what this
    /// one did of them stands.
    pub lost: u32,
    /// Claims that took nothing of a webhook found due.
    pub missed: u32,
    /// Webhooks given back while their realm or tenant asks as many names as
    /// it may: apart from `given_back`, and said in no warning of their own.
    pub crowded: u32,
    /// Signal streams given back while their tenant signs as much as it may, or
    /// for what another one of the round was found to lack: apart from
    /// `given_back`, and said in no warning of their own.
    pub signing: u32,
}

/// One call to a claimed webhook.
struct Step {
    /// The rank of the event it is sent.
    seq: i64,
    /// Where its cursor goes once that is taken.
    cursor: i64,
    /// How many signals of the event after the cursor are taken by then.
    signals_taken: u32,
    /// Whether another call follows in this claim.
    follows: bool,
}

/// Where the node found each realm clean.
#[derive(Default)]
struct Looking {
    /// At the end of the last round: a realm at that head is not looked at.
    kept: HashMap<RealmKey, i64>,
    /// So far in this round.
    found: HashMap<RealmKey, i64>,
    /// What the storage took to answer the looks, since it was last told.
    spent: std::time::Duration,
}

/// What waits for the senders, and what they could not claim: one lock.
#[derive(Default)]
struct Waiting {
    turns: Turns,
    missed: MissedClaims,
}

/// What a node sends to webhooks with. Its senders share it.
pub struct Courier {
    app: App,
    relay: Arc<dyn WebhookRelay>,
    caller: Arc<dyn WebhookCaller>,
    waiting: Mutex<Waiting>,
    tally: Mutex<Tally>,
    looking: Mutex<Looking>,
}

/// A realm at hand, let go whatever becomes of the sender that has it.
struct HeldRealm<'a> {
    courier: &'a Courier,
    realm: Uuid,
    /// The webhook that was at hand, when there is more to send to it.
    again: Option<DueWebhook>,
}

impl Drop for HeldRealm<'_> {
    fn drop(&mut self) {
        let again = self.again.take();
        self.courier.lock_waiting().turns.release(self.realm, again);
    }
}

impl Courier {
    #[must_use]
    pub fn new(app: App, relay: Arc<dyn WebhookRelay>, caller: Arc<dyn WebhookCaller>) -> Self {
        Self {
            app,
            relay,
            caller,
            waiting: Mutex::default(),
            tally: Mutex::default(),
            looking: Mutex::default(),
        }
    }

    fn lock_looking(&self) -> MutexGuard<'_, Looking> {
        // Whatever became of who held it, the worst is a realm looked at again.
        self.looking.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_waiting(&self) -> MutexGuard<'_, Waiting> {
        // Whatever became of who held it, it only orders what is tried, and
        // what is said of it.
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(&self, count: impl FnOnce(&mut Tally)) {
        count(&mut self.tally.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// What was done since this was last asked.
    pub fn take_tally(&self) -> Tally {
        std::mem::take(&mut *self.tally.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// How many webhooks found due were not claimed for long.
    pub fn count_long_missed(&self) -> usize {
        self.lock_waiting().missed.count_long_missed()
    }

    /// What to warn of webhooks found due and not claimed for long, at most
    /// once a period for the node.
    pub fn find_long_missed(&self) -> Option<MissedReport> {
        let now = self.app.clock.now();
        self.lock_waiting().missed.find_long_missed(now)
    }

    /// What the storage took to answer the looks since this was last asked,
    /// not counting the wait for the link.
    pub fn take_look_spent(&self) -> std::time::Duration {
        std::mem::take(&mut self.lock_looking().spent)
    }

    /// Looks once at the heads of the realms that have webhooks, after one of
    /// them, and at each realm whose chain went on since the node found it
    /// clean. What it finds due is kept for the senders. With no realm to
    /// start after, a round starts once the heads are read: what was found
    /// clean in the last one is what is kept, and nothing else. A realm that
    /// cannot be looked at ends the look there, and is said in the journal.
    ///
    /// # Errors
    ///
    /// Returns the failure to read the heads. What was looked at before it
    /// stays done.
    pub async fn look(&self, after: Option<RealmKey>) -> Result<Looked, Failure> {
        if !self.lock_waiting().turns.has_room() {
            return Ok(Looked::Full);
        }
        let heads = self.relay.find_heads(after, LOOK_REALMS).await?;
        if after.is_none() {
            {
                let mut waiting = self.lock_waiting();
                waiting.turns.start_round();
                waiting.missed.forget_claims_not_noted();
            }
            let mut looking = self.lock_looking();
            looking.kept = std::mem::take(&mut looking.found);
        }
        self.lock_looking().spent += heads.spent;
        let sent = Sent::read_by(self.app.features);
        for head in heads.heads {
            let clean_at = self.lock_looking().kept.get(&head.key).copied();
            if clean_at == Some(head.head) {
                self.lock_looking().found.insert(head.key, head.head);
                continue;
            }
            let examined = match self.relay.examine_realm(head.key, sent).await {
                Ok(examined) => examined,
                Err(error) => {
                    tracing::error!(
                        realm = %head.key.realm,
                        cause = %error,
                        "the webhooks of a realm could not be looked at: the next look starts after it"
                    );
                    return Ok(Looked::Unexamined(head.key));
                }
            };
            {
                let mut looking = self.lock_looking();
                looking.spent += examined.spent;
                if let (true, Some(at)) = (examined.clean, examined.head) {
                    looking.found.insert(head.key, at);
                }
            }
            let mut waiting = self.lock_waiting();
            for due in examined.due {
                waiting.missed.note_looked_cursor(due.key, due.cursor);
                waiting.turns.note(due);
            }
        }
        Ok(heads.next.map_or(Looked::Round, Looked::Further))
    }

    /// Takes the next webhook in turn and sends it its part. Once `stopping`
    /// is raised nothing is claimed, and the call at hand is the last.
    ///
    /// # Errors
    ///
    /// Returns the storage failure. What was settled before it stays settled.
    pub async fn send_next(&self, lane: Lane, stopping: &AtomicBool) -> Result<Turn, Failure> {
        if stopping.load(Ordering::Relaxed) {
            return Ok(Turn::Nothing);
        }
        let Some(due) = self.lock_waiting().turns.choose(lane) else {
            return Ok(Turn::Nothing);
        };
        let key = due.key;
        let mut held = HeldRealm {
            courier: self,
            realm: key.realm,
            again: None,
        };
        let claim = WebhookClaim {
            key,
            token: mint_id(&self.app)?,
            held_for: self.plan_hold(),
        };
        let claimed = match self.relay.claim_webhook(&claim).await? {
            Claimed::Webhook(claimed) => {
                self.lock_waiting().missed.forget_missed_claim(key);
                claimed
            }
            // Said by the storage, and left held.
            Claimed::Undecodable => return Ok(Turn::Taken),
            Claimed::Nothing => {
                self.count(|tally| tally.missed += 1);
                let now = self.app.clock.now();
                self.lock_waiting().missed.record_missed_claim(due, now);
                return Ok(Turn::Taken);
            }
            // Not missed: the claim did what it found to do.
            Claimed::Cancelled => {
                tracing::debug!(
                    realm = %key.realm,
                    webhook = %key.webhook,
                    "a claim removed requests that ask for nothing"
                );
                return Ok(Turn::Taken);
            }
        };
        let (turn, again) = self
            .send_claimed(&claimed, due.failing, lane, stopping)
            .await?;
        held.again = again;
        Ok(turn)
    }

    fn plan_hold(&self) -> Duration {
        CLAIM_MARGIN + self.caller.budget()
    }

    /// Sends a claimed webhook what it asks for of the window it is at, and
    /// tells whether it is to wait again.
    async fn send_claimed(
        &self,
        claimed: &ClaimedWebhook,
        failing: bool,
        lane: Lane,
        stopping: &AtomicBool,
    ) -> Result<(Turn, Option<DueWebhook>), Failure> {
        let started = Instant::now();
        let last = claimed.find_window_end();
        // In the middle of an event, or failing, the turn is for the event at
        // hand: what comes after it would be read again.
        let starts = claimed.audience.is_some() && claimed.signals_taken == 0 && !failing;
        let most = if starts {
            MOST_EVENTS_OF_A_STREAM
        } else {
            MOST_EVENTS_PER_PART
        };
        let events = self.relay.read_events(claimed, last, most).await?;
        // Fewer than it may be: none is left in the window after the last.
        let whole_part = usize::try_from(most).is_ok_and(|most| events.len() >= most);
        let end = events
            .last()
            .filter(|_| whole_part)
            .map_or(last, |event| event.seq);
        if events.is_empty() {
            return self.skip(claimed, end, started).await;
        }
        if let Some(audience) = &claimed.audience {
            let left = if failing {
                1
            } else {
                self.lock_waiting().turns.count_left(claimed.key.realm)
            };
            let left = usize::try_from(left).unwrap_or(usize::MAX);
            let spoken = self.translate_events(claimed, audience, &events, left);
            let silent = spoken.first().is_none_or(|said| said.seq != events[0].seq);
            if silent {
                let (cursor, _) = find_place_before(&spoken, 0, end);
                return self.skip(claimed, cursor, started).await;
            }
            return self
                .send_signals(claimed, &spoken, end, left, lane, stopping)
                .await;
        }
        let opened = match self.open_target(claimed).await {
            Ok(opened) => opened,
            Err(reason) => return self.give_back(claimed, reason).await,
        };
        let Ok(target) = serde_json::from_slice::<WebhookTarget<'_>>(opened.expose()) else {
            return self
                .fail_unsent(claimed, Unwritable::Target.into(), None)
                .await;
        };
        for (event, follows) in events.iter().zip((0..events.len()).rev()) {
            let written = match self.write_event(claimed, event) {
                Ok(written) => written,
                Err(reason) => {
                    let rank = Some(event.seq);
                    return self.fail_unsent(claimed, reason.into(), rank).await;
                }
            };
            let digester = self.app.digester.as_ref();
            let now = self.app.now();
            let request = match write_request(digester, claimed.key, &target, &written, now) {
                Ok(request) => request,
                Err(reason) => return self.fail_unsent(claimed, reason.into(), None).await,
            };
            let step = Step {
                seq: event.seq,
                cursor: if follows > 0 { event.seq } else { end },
                signals_taken: 0,
                follows: follows > 0,
            };
            let ended = self.send_one(claimed, &step, request, lane, stopping);
            if let Some(ended) = ended.await? {
                return Ok(ended);
            }
        }
        Ok((Turn::Taken, None))
    }

    /// Moves a claimed webhook past what has nothing to send it.
    async fn skip(
        &self,
        claimed: &ClaimedWebhook,
        cursor: i64,
        started: Instant,
    ) -> Result<(Turn, Option<DueWebhook>), Failure> {
        let settled = self.settle(claimed, Settlement::Skipped { cursor }).await?;
        self.lock_waiting()
            .turns
            .record_turn(claimed.key, started.elapsed());
        Ok((Turn::Taken, find_again(claimed, cursor, settled)))
    }

    /// What the events a stream asked for have left to say to it: `left`
    /// signals, and the next one, before which its place goes after them.
    fn translate_events(
        &self,
        claimed: &ClaimedWebhook,
        audience: &str,
        events: &[ChainEvent],
        left: usize,
    ) -> Vec<Spoken> {
        let stream = StreamSeen {
            id: claimed.key.webhook,
            issuer: &name_issuer(&self.app.settings, &claimed.realm_name),
            audience,
        };
        let digester = self.app.digester.as_ref();
        let mut spoken = Vec::new();
        let mut first = claimed.signals_taken;
        for event in events {
            let most = left.saturating_add(1) - spoken.len();
            if most == 0 {
                break;
            }
            let envelope = event.envelope.as_deref().ok_or(Untranslated::Unreadable);
            let said = envelope
                .and_then(|envelope| translate_event(digester, &stream, envelope, first, most));
            let seq = event.seq;
            match said {
                Ok(signals) => {
                    let placed = (first..).zip(signals);
                    spoken.extend(placed.map(|(place, claims)| Spoken {
                        seq,
                        place,
                        said: Ok(claims),
                    }));
                }
                // Nothing of it was ever taken: it was passed.
                Err(Untranslated::Unreadable) if first > 0 => {}
                Err(reason) => spoken.push(Spoken {
                    seq,
                    place: first,
                    said: Err(reason),
                }),
            }
            first = 0;
        }
        spoken
    }

    /// Sends a claimed stream what its events say, up to one that this node
    /// does not read, and no more than `left`: what the part of its realm leaves
    /// it, or one when it was failing. What is signed is sent, but past a call
    /// that fails or turns slow. Its cursor is always just before the event of
    /// the call, so that a pass of that event finds none it asks for in between.
    async fn send_signals(
        &self,
        claimed: &ClaimedWebhook,
        spoken: &[Spoken],
        end: i64,
        left: usize,
        lane: Lane,
        stopping: &AtomicBool,
    ) -> Result<(Turn, Option<DueWebhook>), Failure> {
        match spoken.first().map(|first| (first.seq, &first.said)) {
            Some((seq, Err(Untranslated::Unreadable))) => {
                return self
                    .fail_unsent(claimed, Unwritable::Event.into(), Some(seq))
                    .await;
            }
            Some((_, Err(Untranslated::UnknownKind))) => {
                return self.give_back(claimed, GivenBack::KindUnknown).await;
            }
            Some((_, Ok(_))) | None => {}
        }
        let WebhookKey { tenant, realm, .. } = claimed.key;
        if !self.lock_waiting().turns.may_sign_for(realm) {
            return self.give_back_unsaid(claimed).await;
        }
        let opened = match self.open_target(claimed).await {
            Ok(opened) => opened,
            Err(reason) => return self.give_back(claimed, reason).await,
        };
        let Ok(target) = serde_json::from_slice::<SignalTarget<'_>>(opened.expose()) else {
            return self
                .fail_unsent(claimed, Unwritable::Target.into(), None)
                .await;
        };
        let signals: Vec<&SignalClaims> = spoken
            .iter()
            .take(left)
            .map_while(|spoken| spoken.said.as_ref().ok())
            .collect();
        // The first of a tenant in the round waits for its turn. The others
        // find a place at once, or none, once it found the tenant busy.
        let patience = if self.lock_waiting().turns.is_busy_signing(tenant) {
            std::time::Duration::ZERO
        } else {
            DEFERRED_PATIENCE
        };
        let signed = sign_signals(
            &self.app,
            &claimed.realm_name,
            claimed.key,
            &signals,
            patience,
        );
        let tokens = match signed.await {
            Ok(tokens) => tokens,
            // It waited for none: the node may have a place for the next.
            Err(Unsigned::NodeBusy) if patience.is_zero() => {
                return self.give_back_unsaid(claimed).await;
            }
            Err(reason) => {
                let reason = GivenBack::SignalsUnsigned(reason);
                return self.give_back(claimed, reason).await;
            }
        };
        let follows = (0..tokens.len()).rev();
        for ((at, token), follows) in tokens.into_iter().enumerate().zip(follows) {
            let (cursor, signals_taken) = find_place_before(spoken, at + 1, end);
            let step = Step {
                seq: spoken[at].seq,
                cursor,
                signals_taken,
                follows: follows > 0,
            };
            let request = write_push(claimed.key, &target, token);
            let ended = self.send_one(claimed, &step, request, lane, stopping);
            if let Some(ended) = ended.await? {
                return Ok(ended);
            }
        }
        Ok((Turn::Taken, None))
    }

    /// Makes one call to a claimed webhook and settles what came of it. Tells
    /// how the claim ended, unless it goes on with the next call.
    async fn send_one(
        &self,
        claimed: &ClaimedWebhook,
        step: &Step,
        request: WebhookRequest,
        lane: Lane,
        stopping: &AtomicBool,
    ) -> Result<Option<(Turn, Option<DueWebhook>)>, Failure> {
        let (verdict, took) = self.attempt(claimed, request).await;
        let status = match verdict {
            Verdict::Taken { status } => status,
            Verdict::GivenBack(failure) => {
                let reason = GivenBack::Uncalled(failure);
                return self.give_back(claimed, reason).await.map(Some);
            }
            Verdict::Gone { .. } | Verdict::Refused { .. } | Verdict::Unreachable(_) => {
                self.lock_waiting().turns.record_call(claimed.key, took);
                self.put_off(claimed, step.seq, verdict).await?;
                return Ok(Some((Turn::Taken, None)));
            }
        };
        let goes_on = {
            let mut waiting = self.lock_waiting();
            waiting.turns.record_call(claimed.key, took);
            waiting.turns.goes_on(claimed.key.realm, lane, took)
        };
        let goes_on = goes_on && step.follows && !stopping.load(Ordering::Relaxed);
        let held_for = goes_on.then(|| self.plan_hold());
        let taken = if step.signals_taken == 0 {
            Settlement::Taken {
                cursor: step.cursor,
                status,
                held_for,
            }
        } else {
            Settlement::PartlyTaken {
                cursor: step.cursor,
                signals_taken: step.signals_taken,
                status,
                held_for,
            }
        };
        self.count(|tally| tally.sent += 1);
        let settled = self.settle(claimed, taken).await?;
        if goes_on && settled != Settled::ClaimLost {
            return Ok(None);
        }
        let again = find_again(claimed, step.cursor, settled);
        Ok(Some((Turn::Taken, again)))
    }

    /// Opens what is sealed of a claimed webhook: its URL and its secret.
    async fn open_target(&self, claimed: &ClaimedWebhook) -> Result<Secret, GivenBack> {
        let WebhookKey {
            tenant,
            realm,
            webhook,
        } = claimed.key;
        let generation =
            read_sealed_generation(&self.app, &claimed.sealed_target).ok_or(GivenBack::Sealed)?;
        let key = self
            .relay
            .read_data_key(tenant, realm, generation)
            .await
            // Of this realm alone, whatever it holds. A database that is lost
            // says so where the webhook is settled.
            .map_err(GivenBack::KeyUnread)?
            .ok_or(GivenBack::Sealed)?;
        let place = locate_target(tenant, realm, webhook);
        self.app
            .sealer
            .open(&key, &place, &claimed.sealed_target)
            .map_err(|_| GivenBack::Sealed)
    }

    fn write_event(
        &self,
        claimed: &ClaimedWebhook,
        event: &ChainEvent,
    ) -> Result<EventBody, Unwritable> {
        let issuer = name_issuer(&self.app.settings, &claimed.realm_name);
        let envelope = event.envelope.as_deref().ok_or(Unwritable::Event)?;
        write_event(&issuer, event.seq, envelope)
    }

    /// Makes one attempt, and tells what came of it and how long it took.
    async fn attempt(
        &self,
        claimed: &ClaimedWebhook,
        request: WebhookRequest,
    ) -> (Verdict, std::time::Duration) {
        let started = Instant::now();
        let answered = self.caller.post_webhook(request).await;
        let took = started.elapsed();
        let verdict = judge_call(answered, self.app.now());
        say_failed(claimed, verdict);
        (verdict, took)
    }

    /// Settles an attempt at the event of `seq` that failed, and says what it
    /// stopped. Only an answer that refuses the event has it passed: a mute or
    /// gone receiver would answer the next one alike.
    async fn put_off(
        &self,
        claimed: &ClaimedWebhook,
        seq: i64,
        verdict: Verdict,
    ) -> Result<(), Failure> {
        let (status, retry_after, rank) = match verdict {
            Verdict::Taken { status } | Verdict::Gone { status } => (Some(status), None, None),
            Verdict::Refused {
                status,
                retry_after,
            } => (Some(status), retry_after, Some(seq)),
            Verdict::Unreachable(_) | Verdict::GivenBack(_) => (None, None, None),
        };
        let gone = matches!(verdict, Verdict::Gone { .. });
        self.settle_failure(claimed, status, retry_after, gone, rank)
            .await
    }

    /// Settles what could not be sent: a failure when the event or the target
    /// is at fault, which no other node writes better; given back when the
    /// node is. `rank` is that of an event at fault, which may be passed.
    async fn fail_unsent(
        &self,
        claimed: &ClaimedWebhook,
        reason: Unsent,
        rank: Option<i64>,
    ) -> Result<(Turn, Option<DueWebhook>), Failure> {
        let reason = match reason {
            Unsent::GivenBack(reason) => return self.give_back(claimed, reason).await,
            Unsent::Unwritable(reason) => reason,
        };
        tracing::warn!(
            realm = %claimed.key.realm,
            webhook = %claimed.key.webhook,
            cause = %reason,
            "a webhook was sent nothing of an event: it counts as an attempt that failed"
        );
        self.lock_waiting()
            .turns
            .record_turn(claimed.key, std::time::Duration::ZERO);
        self.settle_failure(claimed, None, None, false, rank)
            .await?;
        Ok((Turn::Taken, None))
    }

    async fn settle_failure(
        &self,
        claimed: &ClaimedWebhook,
        status: Option<u16>,
        retry_after: Option<Duration>,
        gone: bool,
        rank: Option<i64>,
    ) -> Result<(), Failure> {
        let put_off = Settlement::PutOff {
            status,
            waits: plan_waits(draw(self.app.random.as_ref()), retry_after),
            gone,
            rank,
        };
        self.count(|tally| tally.failed += 1);
        if let Settled::Stopped(reason) = self.settle(claimed, put_off).await? {
            self.count(|tally| tally.stopped += 1);
            tracing::warn!(
                realm = %claimed.key.realm,
                webhook = %claimed.key.webhook,
                reason = reason.name(),
                "a webhook is stopped: nothing more is sent to it until it is enabled"
            );
        }
        Ok(())
    }

    /// Gives a claimed webhook back, its attempt not counted. What the node
    /// lacks to open it or to write what it is sent, it lacks for the realm;
    /// what it lacks to sign a stream is no lack of the webhooks: the sender
    /// goes on.
    async fn give_back(
        &self,
        claimed: &ClaimedWebhook,
        reason: GivenBack,
    ) -> Result<(Turn, Option<DueWebhook>), Failure> {
        let rests = match reason {
            // Its realm or its tenant asks as many names as it may: the other
            // webhooks of that one would wait too, and nothing keeps the sender
            // from the next.
            GivenBack::Uncalled(CallFailure::Crowded(crowd)) => {
                match crowd {
                    CrowdKind::Realm => self.lock_waiting().turns.pass_over(claimed.key),
                    CrowdKind::Tenant => self.lock_waiting().turns.pass_over_tenant(claimed.key),
                }
                self.count(|tally| tally.crowded += 1);
                self.settle(claimed, Settlement::Returned).await?;
                return Ok((Turn::Taken, None));
            }
            GivenBack::SignalsUnsigned(reason) => {
                self.note_unsigned(claimed.key, reason);
                if reason == Unsigned::TenantBusy {
                    return self.give_back_unsaid(claimed).await;
                }
                if reason == Unsigned::OtherRealm {
                    tracing::error!(
                        realm = %claimed.key.realm,
                        name = claimed.realm_name.as_str(),
                        "a realm is not the one its name leads to: its streams are sent nothing"
                    );
                }
                false
            }
            GivenBack::KindUnknown => false,
            GivenBack::Uncalled(_) => true,
            GivenBack::Sealed | GivenBack::KeyUnread(_) | GivenBack::Unsigned(_) => {
                self.lock_waiting().turns.pass_over(claimed.key);
                true
            }
        };
        self.count(|tally| tally.given_back += 1);
        tracing::warn!(
            realm = %claimed.key.realm,
            webhook = %claimed.key.webhook,
            cause = %reason,
            "a webhook is given back, to this node later or to another"
        );
        self.settle(claimed, Settlement::Returned).await?;
        let turn = if rests { Turn::GaveBack } else { Turn::Taken };
        Ok((turn, None))
    }

    /// Keeps for the round whom the node was found not to sign for.
    fn note_unsigned(&self, key: WebhookKey, reason: Unsigned) {
        let turns = &mut self.lock_waiting().turns;
        match reason {
            Unsigned::TenantBusy => turns.note_busy_signing(key.tenant),
            Unsigned::NodeBusy | Unsigned::StorageUnavailable => turns.note_signs_nothing(),
            Unsigned::RealmGone
            | Unsigned::OtherRealm
            | Unsigned::KeyMissing
            | Unsigned::KeyRefused
            | Unsigned::RealmUnread(_) => turns.note_unsigned_realm(key.realm),
        }
    }

    /// Gives a stream back that is not signed for, and says nothing of it: its
    /// tenant is only busy, or the first stream of the round said why.
    async fn give_back_unsaid(
        &self,
        claimed: &ClaimedWebhook,
    ) -> Result<(Turn, Option<DueWebhook>), Failure> {
        self.count(|tally| tally.signing += 1);
        self.settle(claimed, Settlement::Returned).await?;
        Ok((Turn::Taken, None))
    }

    async fn settle(
        &self,
        claimed: &ClaimedWebhook,
        settlement: Settlement,
    ) -> Result<Settled, Failure> {
        let settled = self.relay.settle_webhook(claimed, settlement).await?;
        if settled == Settled::ClaimLost {
            self.count(|tally| tally.lost += 1);
            tracing::warn!(
                realm = %claimed.key.realm,
                webhook = %claimed.key.webhook,
                "the claim of a webhook was taken by another node, or the webhook deleted, before it was settled: an event may be sent twice"
            );
        }
        Ok(settled)
    }
}

/// One thing an event says to a stream that asked for it, or why this node
/// cannot tell.
struct Spoken {
    seq: i64,
    /// Among all its event says, whatever of it was taken.
    place: u32,
    said: Result<SignalClaims, Untranslated>,
}

/// Where a stream stands just before what is said there, or past the last of
/// it: its cursor, and the signals taken of the event after it.
fn find_place_before(spoken: &[Spoken], at: usize, end: i64) -> (i64, u32) {
    spoken
        .get(at)
        .map_or((end, 0), |next| (next.seq - 1, next.place))
}

/// What waits again of a webhook whose cursor is there: one whose chain went
/// on past it when it was claimed.
fn find_again(claimed: &ClaimedWebhook, cursor: i64, settled: Settled) -> Option<DueWebhook> {
    match settled {
        Settled::Written { due_at } if cursor < claimed.head => Some(DueWebhook {
            key: claimed.key,
            failing: false,
            due_at,
            cursor,
        }),
        Settled::Written { .. } | Settled::Stopped(_) | Settled::ClaimLost => None,
    }
}

/// Draws what moves the waits of a failure, each as likely as any other.
/// Without a random source, what makes them longest.
fn draw(random: &dyn Random) -> u32 {
    let mut drawn = [0; 4];
    match random.fill(&mut drawn) {
        Ok(()) => u32::from_be_bytes(drawn),
        Err(_) => u32::MAX,
    }
}

/// Says why an attempt failed: to whoever reads the journal of the node alone,
/// and nothing that names where it went.
fn say_failed(claimed: &ClaimedWebhook, verdict: Verdict) {
    let (realm, webhook) = (claimed.key.realm, claimed.key.webhook);
    match verdict {
        Verdict::Taken { .. } | Verdict::GivenBack(_) => {}
        Verdict::Gone { status } | Verdict::Refused { status, .. } => {
            tracing::warn!(%realm, %webhook, status, "a webhook did not take an event");
        }
        Verdict::Unreachable(cause) => {
            tracing::warn!(%realm, %webhook, %cause, "a webhook did not take an event");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use serde_json::{Value, json};
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use super::{
        ChainEvent, Claimed, ClaimedWebhook, Courier, Examined, Heads, Looked, RealmHead, RealmKey,
        Sent, Settled, Settlement, Tally, Turn, WebhookClaim, WebhookRelay, draw,
    };
    use crate::app::App;
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::error::ErrorCode;
    use crate::events::signals::sign::Unsigned;
    use crate::events::webhooks::turns::{DueWebhook, Lane, WebhookKey};
    use crate::events::webhooks::{
        DeliveryState, NewWebhook, StopReason, WebhookTarget, locate_target,
    };
    use crate::features::Features;
    use crate::ids::mint_id;
    use crate::ports::crypto::{CryptoFailure, Digester, WrappedDataKey};
    use crate::ports::delivery::{
        CallFailure, CrowdKind, WebhookAnswer, WebhookCaller, WebhookRequest,
    };
    use crate::ports::random::{Random, RandomUnavailable};
    use crate::ports::storage::{StorageError, StorageUnavailable};
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::clock::FixedClock;
    use crate::testkit::contract::notices::create_realm_beside;
    use crate::testkit::delivery::{CALL_BUDGET, RecordingCaller};
    use crate::testkit::digest::WeakDigester;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_realm, forge_generation, hold_data_key};
    use crate::testkit::memory::MemoryStorage;

    const URL: &str = "https://hooks.saffui.github.io/in?key=T0KEN";
    const SECRET: &str = "whsec_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    struct Scene {
        app: App,
        storage: Arc<MemoryStorage>,
        clock: Arc<FixedClock>,
        scope: RealmScope,
        caller: Arc<RecordingCaller>,
        courier: Courier,
        stopping: AtomicBool,
    }

    impl Scene {
        fn start() -> Self {
            let (app, storage, clock) = MemoryStorage::wire_with_clock();
            let scope = complete(create_realm(&app, "acme"));
            let caller = Arc::new(RecordingCaller::default());
            let courier = Courier::new(app.clone(), storage.clone(), caller.clone());
            Self {
                app,
                storage,
                clock,
                scope,
                caller,
                courier,
                stopping: AtomicBool::new(false),
            }
        }

        /// The same node over another storage, or with another caller.
        fn hand_to(&self, relay: Arc<dyn WebhookRelay>, caller: Arc<dyn WebhookCaller>) -> Courier {
            Courier::new(self.app.clone(), relay, caller)
        }

        /// Opens a webhook that asks for the people who are made, its target
        /// sealed as `seal` does it.
        fn open_sealed(&self, scope: RealmScope, seal: impl FnOnce(Uuid) -> Vec<u8>) -> Uuid {
            self.open_as(None, scope, seal)
        }

        /// Opens a webhook, or a signal stream when it has an audience.
        fn open_as(
            &self,
            audience: Option<&str>,
            scope: RealmScope,
            seal: impl FnOnce(Uuid) -> Vec<u8>,
        ) -> Uuid {
            let id = mint_id(&self.app).expect("an identifier");
            let sealed_target = seal(id);
            complete(async {
                let mut work = self.app.storage.begin(scope).await.expect("a unit");
                let webhook = NewWebhook {
                    id,
                    host: "hooks.saffui.github.io",
                    sealed_target: &sealed_target,
                    kinds: &["person.created", "role.created", "session.ended"],
                    audience,
                    created_by: "operator",
                };
                let written = work.insert_webhook(&webhook).await.expect("a webhook");
                assert!(written.is_some(), "a place");
                work.start_webhook_delivery(id).await.expect("a delivery");
                work.commit().await.expect("a commit");
            });
            id
        }

        fn seal(&self, scope: RealmScope, row: Uuid, written: &[u8]) -> Vec<u8> {
            let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
            let key = complete(WebhookRelay::read_data_key(
                self.storage.as_ref(),
                tenant,
                realm,
                1,
            ));
            let key = key.expect("an answer").expect("a data key");
            let place = locate_target(tenant, realm, row);
            let sealed = self
                .app
                .sealer
                .seal(&key, &place, &Secret::new(written.to_vec()));
            sealed.expect("a seal")
        }

        fn open_in(&self, scope: RealmScope) -> Uuid {
            let target = WebhookTarget {
                url: URL,
                secret: SECRET,
            };
            let target = serde_json::to_vec(&target).expect("a target");
            self.open_sealed(scope, |id| self.seal(scope, id, &target))
        }

        fn open(&self) -> Uuid {
            self.open_in(self.scope)
        }

        /// Writes an event in the chain of a realm, and tells its rank.
        fn write_in(&self, scope: RealmScope, kind: EventKind, told: Value) -> i64 {
            complete(async {
                let mut work = self.app.storage.begin(scope).await.expect("a unit");
                record_event(&self.app, work.as_mut(), kind, told)
                    .await
                    .expect("an event");
                let head = work.read_audit_head().await.expect("a head");
                work.commit().await.expect("a commit");
                head.expect("an event").seq
            })
        }

        fn write(&self, name: &str) -> i64 {
            let told = json!({ "username": name });
            self.write_in(self.scope, EventKind::PersonCreated, told)
        }

        /// Goes round the table once, then sends until nothing waits.
        fn go_round(&self) -> Vec<Turn> {
            self.go_round_with(&self.courier)
        }

        fn go_round_with(&self, courier: &Courier) -> Vec<Turn> {
            assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
            let mut turns = Vec::new();
            loop {
                let turn = complete(courier.send_next(Lane::Any, &self.stopping));
                match turn.expect("a turn") {
                    Turn::Nothing => return turns,
                    turn => turns.push(turn),
                }
                assert!(turns.len() < 500, "it never ends");
            }
        }

        fn tally(&self) -> Tally {
            self.courier.take_tally()
        }

        /// What was posted, by the name each event tells.
        fn read_told(&self) -> Vec<String> {
            let posted = self.caller.take_posted();
            posted.iter().map(read_name).collect()
        }

        fn advance(&self, seconds: u64) {
            self.clock.advance(std::time::Duration::from_secs(seconds));
        }

        fn read_head(&self) -> i64 {
            let head = self.storage.read_head(self.scope.realm().as_uuid());
            head.expect("a chain")
        }

        fn read_cursor(&self, webhook: Uuid) -> i64 {
            self.storage
                .read_delivery(webhook)
                .expect("a delivery")
                .cursor
        }

        fn read_failing_rank(&self, webhook: Uuid) -> Option<i64> {
            let row = self.storage.read_delivery(webhook);
            row.expect("a delivery").failing_rank
        }

        fn read_state(&self, webhook: Uuid) -> DeliveryState {
            let listed = complete(async {
                let mut work = self.app.storage.begin(self.scope).await.expect("a unit");
                work.list_webhooks().await.expect("a list")
            });
            let found = listed
                .into_iter()
                .find(|listed| listed.webhook.id == webhook);
            found.expect("the webhook").webhook.delivery
        }
    }

    fn read_body(request: &WebhookRequest) -> Value {
        serde_json::from_slice(&request.body).expect("JSON")
    }

    fn read_name(request: &WebhookRequest) -> String {
        let body = read_body(request);
        body["data"]["username"].as_str().unwrap_or("?").to_owned()
    }

    fn read_header<'a>(request: &'a WebhookRequest, name: &str) -> &'a str {
        let found = request.headers.iter().find(|(header, _)| *header == name);
        found.map_or("", |(_, value)| value.as_str())
    }

    const NONE: Tally = Tally {
        sent: 0,
        failed: 0,
        given_back: 0,
        stopped: 0,
        lost: 0,
        missed: 0,
        crowded: 0,
        signing: 0,
    };

    #[test]
    fn each_event_a_webhook_asks_for_is_posted_once_to_its_url_in_the_order_of_the_chain() {
        let scene = Scene::start();
        scene.write("before");
        let webhook = scene.open();
        assert_eq!(scene.go_round(), [], "nothing came since");
        let first = scene.write("ada");
        scene.write_in(scene.scope, EventKind::TokenIssued, json!({}));
        scene.write_in(
            scene.scope,
            EventKind::RoleCreated,
            json!({ "username": "r" }),
        );
        scene.write("bob");
        let head = scene.write_in(scene.scope, EventKind::TokenIssued, json!({}));

        assert_eq!(scene.go_round(), [Turn::Taken]);

        assert_eq!(scene.tally(), Tally { sent: 3, ..NONE });
        assert_eq!(scene.read_cursor(webhook), head, "to the end of the window");
        let posted = scene.caller.take_posted();
        let named: Vec<String> = posted.iter().map(read_name).collect();
        assert_eq!(named, ["ada", "r", "bob"]);
        let body = read_body(&posted[0]);
        assert_eq!(body["source"], "https://id.example.test/realms/acme");
        assert_eq!(body["type"], "person.created");
        assert_eq!(body["chainseq"], first.to_string());
        assert_eq!(posted[0].url.expose(), URL.as_bytes());
        assert_eq!(read_body(&posted[1])["type"], "role.created");
        assert_eq!(scene.go_round(), [], "once");
        assert_eq!(scene.tally(), NONE);
        let state = DeliveryState {
            last_status: Some(204),
            ..DeliveryState::default()
        };
        assert_eq!(scene.read_state(webhook), state);
    }

    /// Its URL, its headers in order and its body, as they are handed over.
    fn write_out(request: &WebhookRequest) -> String {
        let headers = request.headers.iter();
        let headers: String = headers
            .flat_map(|(name, value)| ["\n", name, ": ", value])
            .collect();
        let url = String::from_utf8_lossy(request.url.expose());
        let body = String::from_utf8_lossy(&request.body);
        format!("{url}{headers}\n\n{body}")
    }

    /// Every byte a webhook that is no signal stream is sent.
    #[test]
    fn the_request_of_a_webhook_is_these_bytes_and_no_other() {
        let scene = Scene::start();
        scene.open();
        scene.write("ada");

        scene.go_round();

        let posted: Vec<String> = scene.caller.take_posted().iter().map(write_out).collect();
        let expected = concat!(
            "https://hooks.saffui.github.io/in?key=T0KEN\n",
            "content-type: application/cloudevents+json; charset=utf-8\n",
            "user-agent: saffui\n",
            "webhook-id: 019b796d-d67b-7d29-825c-75521255c3cf\n",
            "webhook-timestamp: 1767268800\n",
            "webhook-signature: v1,cpqhqqGSucfpkENnJWDIY58u7Ui0qvdahe3n3fYuSkk=\n\n",
            r#"{"specversion":"1.0","id":"019b796d-d67b-7d29-825c-75521255c3cf","#,
            r#""source":"https://id.example.test/realms/acme","type":"person.created","#,
            r#""time":"2026-01-01T12:00:00.123456Z","datacontenttype":"application/json","#,
            r#""chainseq":"4","data":{"username":"ada"}}"#,
        );
        assert_eq!(posted, [expected]);
    }

    /// Two realms at one rank, and each with its own.
    #[test]
    fn a_webhook_is_sent_the_events_of_its_realm_and_of_no_other() {
        let scene = Scene::start();
        let globex = complete(create_realm(&scene.app, "globex"));
        let (ours, theirs) = (scene.open(), scene.open_in(globex));
        assert_eq!(scene.read_cursor(ours), scene.read_cursor(theirs));
        scene.write("ours");
        let told = json!({ "username": "theirs" });
        scene.write_in(globex, EventKind::PersonCreated, told);

        scene.go_round();

        let posted = scene.caller.take_posted();
        let told: Vec<(String, Value)> = posted
            .iter()
            .map(|request| (read_name(request), read_body(request)["source"].clone()))
            .collect();
        let at = |realm: &str| json!(format!("https://id.example.test/realms/{realm}"));
        assert_eq!(told.len(), 2);
        assert!(told.contains(&("ours".to_owned(), at("acme"))), "{told:?}");
        assert!(
            told.contains(&("theirs".to_owned(), at("globex"))),
            "{told:?}"
        );
    }

    #[test]
    fn an_event_that_is_not_taken_is_tried_again_the_same_after_its_wait_and_nothing_passes_it() {
        let scene = Scene::start();
        let webhook = scene.open();
        let cursor = scene.read_cursor(webhook);
        scene.write("ada");
        scene.write("bob");
        scene.caller.answer_next(500);

        assert_eq!(scene.go_round(), [Turn::Taken]);

        assert_eq!(scene.tally(), Tally { failed: 1, ..NONE });
        assert_eq!(scene.read_cursor(webhook), cursor);
        let state = scene.read_state(webhook);
        assert_eq!((state.failures, state.last_status), (1, Some(500)));
        assert_eq!(state.stopped, None);
        let wait = state.next_attempt_at.expect("a next attempt") - scene.app.now();
        assert!(wait >= Duration::seconds(4), "{wait}");
        assert!(wait <= Duration::seconds(6), "{wait}");
        scene.advance(3);
        assert_eq!(scene.go_round(), [], "not before its wait");
        scene.advance(3);
        assert_eq!(scene.go_round(), [Turn::Taken]);

        assert_eq!(scene.tally(), Tally { sent: 2, ..NONE });
        let posted = scene.caller.take_posted();
        let named: Vec<String> = posted.iter().map(read_name).collect();
        assert_eq!(named, ["ada", "ada", "bob"]);
        assert_eq!(posted[0].body, posted[1].body);
        let id = |request: &WebhookRequest| read_header(request, "webhook-id").to_owned();
        assert_eq!(id(&posted[0]), id(&posted[1]));
        assert_ne!(id(&posted[1]), id(&posted[2]));
        // The instant is the one of the attempt, and so is the signature.
        let instant = |request: &WebhookRequest| {
            let written = read_header(request, "webhook-timestamp");
            written.parse::<i64>().expect("seconds")
        };
        assert_eq!(instant(&posted[1]) - instant(&posted[0]), 6);
        let signature =
            |request: &WebhookRequest| read_header(request, "webhook-signature").to_owned();
        assert_ne!(signature(&posted[0]), signature(&posted[1]));
        assert_eq!(instant(&posted[1]), scene.app.now().unix_timestamp());
        let state = scene.read_state(webhook);
        assert_eq!((state.failures, state.next_attempt_at), (0, None));
    }

    const HOUR: u64 = 3_600;
    const WAITS: [u64; 9] = [
        5,
        300,
        1_800,
        2 * HOUR,
        5 * HOUR,
        10 * HOUR,
        14 * HOUR,
        20 * HOUR,
        24 * HOUR,
    ];

    #[test]
    fn ten_attempts_in_a_row_that_fail_stop_a_webhook_after_the_waits_of_the_schedule() {
        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        for (failed, wait) in (1..).zip(WAITS) {
            scene.caller.end_next(Err(CallFailure::TimedOut));
            assert_eq!(scene.go_round(), [Turn::Taken], "{failed}");
            let state = scene.read_state(webhook);
            assert_eq!((state.failures, state.stopped), (failed, None));
            let planned = state.next_attempt_at.expect("a next attempt") - scene.app.now();
            let planned = planned.as_seconds_f64();
            let exact = f64::from(u32::try_from(wait).expect("seconds"));
            let within = (exact * 0.799..=(exact * 1.201).min(86_400.0)).contains(&planned);
            assert!(within, "{failed}: {planned} of {exact}");
            scene.advance(wait + wait / 5 + 1);
        }
        scene.tally();
        scene.caller.end_next(Err(CallFailure::TimedOut));

        assert_eq!(scene.go_round(), [Turn::Taken]);

        assert_eq!(
            scene.tally(),
            Tally {
                failed: 1,
                stopped: 1,
                ..NONE
            }
        );
        let stopped = DeliveryState {
            stopped: Some(StopReason::Failures),
            failures: 10,
            last_status: None,
            next_attempt_at: None,
        };
        assert_eq!(scene.read_state(webhook), stopped);
        assert_eq!(scene.caller.take_posted().len(), 10);
        for _ in 0..3 {
            scene.advance(30 * 24 * HOUR);
            assert_eq!(scene.go_round(), [], "nothing more is sent");
        }
    }

    /// What was counted is forgotten by the first that is taken.
    #[test]
    fn nine_failures_then_an_event_that_is_taken_leave_ten_more_to_fail() {
        let scene = Scene::start();
        let webhook = scene.open();
        for name in ["ada", "bob"] {
            scene.write(name);
            for _ in 0..9 {
                scene.caller.answer_next(503);
                scene.go_round();
                scene.advance(30 * HOUR);
            }
            assert_eq!(scene.read_state(webhook).failures, 9, "{name}");
            scene.go_round();
            let state = scene.read_state(webhook);
            assert_eq!((state.failures, state.stopped), (0, None), "{name}");
        }
    }

    #[test]
    fn a_receiver_that_says_it_is_gone_stops_its_webhook_at_once() {
        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        scene.caller.answer_next(410);

        assert_eq!(scene.go_round(), [Turn::Taken]);

        let tally = Tally {
            failed: 1,
            stopped: 1,
            ..NONE
        };
        assert_eq!(scene.tally(), tally);
        let state = scene.read_state(webhook);
        assert_eq!(state.stopped, Some(StopReason::Gone));
        assert_eq!((state.failures, state.last_status), (1, Some(410)));
        assert_eq!(scene.read_failing_rank(webhook), None, "none at fault");
        scene.advance(30 * HOUR);
        assert_eq!(scene.go_round(), []);
    }

    #[test]
    fn a_receiver_that_asks_for_a_delay_is_left_alone_for_as_long_and_a_day_at_most() {
        for (asked, seconds) in [
            (Some("3600"), 3_600),
            (Some("999999"), 86_400),
            (Some("Thu, 01 Jan 2026 13:00:00 GMT"), 3_599),
            (Some("1"), 4),
            (Some("soon"), 4),
            (None, 4),
        ] {
            let scene = Scene::start();
            let webhook = scene.open();
            let rank = scene.write("ada");
            scene.caller.end_next(Ok(WebhookAnswer {
                status: 429,
                retry_after: asked.map(str::to_owned),
            }));

            scene.go_round();

            let state = scene.read_state(webhook);
            let wait = state.next_attempt_at.expect("a next attempt") - scene.app.now();
            let most = if seconds < 10 { 6 } else { seconds + 1 };
            let within = (seconds..=most).contains(&wait.whole_seconds());
            assert!(within, "{asked:?}: {wait}");
            assert_eq!(state.last_status, Some(429));
            assert_eq!(scene.read_failing_rank(webhook), Some(rank));
        }
    }

    /// Outside the node, one verdict: no name, no address, no certificate.
    #[test]
    fn whatever_keeps_a_receiver_from_answering_counts_alike_and_leaves_no_status() {
        for failure in [
            CallFailure::Unreadable,
            CallFailure::AddressRefused,
            CallFailure::NameUnknown,
            CallFailure::Link(ErrorKind::ConnectionRefused),
            CallFailure::Protocol,
            CallFailure::TimedOut,
        ] {
            let scene = Scene::start();
            let webhook = scene.open();
            let rank = scene.write("ada");
            scene.caller.answer_next(500);
            scene.go_round();
            assert_eq!(scene.read_failing_rank(webhook), Some(rank));
            scene.advance(6);
            scene.caller.end_next(Err(failure));

            assert_eq!(scene.go_round(), [Turn::Taken], "{failure}");

            let state = scene.read_state(webhook);
            assert_eq!((state.failures, state.last_status), (2, None), "{failure}");
            assert_eq!(scene.read_failing_rank(webhook), None, "{failure}");
        }
    }

    #[test]
    fn a_call_the_node_could_not_make_costs_the_webhook_nothing_and_is_due_at_once() {
        for failure in [CallFailure::Busy, CallFailure::Abandoned] {
            let scene = Scene::start();
            let webhook = scene.open();
            scene.write("ada");
            let before = scene.read_state(webhook);
            for _ in 0..20 {
                scene.caller.end_next(Err(failure));
                assert_eq!(scene.go_round(), [Turn::GaveBack], "{failure}");
            }
            let tally = Tally {
                given_back: 20,
                ..NONE
            };
            assert_eq!(scene.tally(), tally);
            assert_eq!(scene.read_state(webhook), before, "{failure}");
            assert_eq!(scene.go_round(), [Turn::Taken]);
            assert_eq!(scene.read_told().last().map(String::as_str), Some("ada"));
        }
    }

    /// What the node cannot open, another node may: it is given back, and its
    /// realm passed over for the round. The others go on.
    #[test]
    fn what_the_node_does_not_open_is_given_back_and_keeps_no_other_realm_waiting() {
        let readable = format!(r#"{{"url":"{URL}","secret":"{SECRET}"}}"#);
        for what in ["not sealed", "sealed elsewhere"] {
            let scene = Scene::start();
            let webhook = scene.open_sealed(scene.scope, |_| match what {
                "not sealed" => b"not sealed".to_vec(),
                _ => scene.seal(scene.scope, Uuid::nil(), readable.as_bytes()),
            });
            let before = scene.read_state(webhook);
            let second = scene.open();
            let globex = complete(create_realm(&scene.app, "globex"));
            scene.open_in(globex);
            scene.write("ada");
            let told = json!({ "username": "globex" });
            scene.write_in(globex, EventKind::PersonCreated, told);
            scene.advance(1);

            let turns = scene.go_round();

            assert_eq!(turns.len(), 2, "{what}: once for its realm, in a round");
            assert!(turns.contains(&Turn::GaveBack), "{what}");
            assert_eq!(scene.read_told(), ["globex"], "{what}");
            assert_eq!(scene.read_state(webhook), before, "{what}");
            // The other webhook of the realm has its turn in the next.
            scene.go_round();
            assert_eq!(scene.read_told(), ["ada"], "{what}");
            assert!(scene.read_state(second).last_status.is_some(), "{what}");
            // Nor does it move, round after round: it shows behind the head.
            assert_eq!(scene.read_state(webhook), before, "{what}");
            let row = scene.storage.read_delivery(webhook).expect("a delivery");
            assert_eq!(row.stepped_at, None, "{what}");
            assert!(row.cursor < scene.read_head(), "{what}");
        }
    }

    /// A target opens under the generation its header names, read alone. One
    /// sealed under a generation the realm does not hold does not open; a
    /// header that names no generation a realm may hold reads no key.
    #[test]
    fn a_target_opens_under_the_generation_its_header_names() {
        let target = WebhookTarget {
            url: URL,
            secret: SECRET,
        };
        let target = serde_json::to_vec(&target).expect("a target");
        // Sealed under, named by the header, keys read.
        let cases = [
            (1, 1, 1),
            (2, 2, 1),
            (3, 3, 1),
            (1, 0, 0),
            (1, 1_001, 0),
            (1, 4_000_000_000, 0),
        ];
        for (sealed_under, named, reads) in cases {
            let scene = Scene::start();
            let (tenant, realm) = (
                scene.scope.tenant().as_uuid(),
                scene.scope.realm().as_uuid(),
            );
            complete(hold_data_key(&scene.app, scene.scope, 2));
            scene.open_sealed(scene.scope, |id| {
                let key = scene.app.sealer.make_data_key(tenant, realm, sealed_under);
                let place = locate_target(tenant, realm, id);
                let written = Secret::new(target.clone());
                let sealed = scene
                    .app
                    .sealer
                    .seal(&key.expect("a key"), &place, &written);
                forge_generation(&sealed.expect("a seal"), named)
            });
            scene.write("ada");
            scene.advance(1);
            let before = scene.storage.count_data_key_reads();

            let turns = scene.go_round();

            let read = scene.storage.count_data_key_reads() - before;
            assert_eq!(read, reads, "{sealed_under} named {named}");
            let opens = sealed_under == named && named < 3;
            assert_eq!(turns.contains(&Turn::GaveBack), !opens, "{named}");
            assert_eq!(scene.read_told().len(), usize::from(opens), "{named}");
        }
    }

    /// A target no node reads is sealed as it was written: it fails as a
    /// receiver that does not answer does, and its realm goes on.
    #[test]
    fn a_target_that_does_not_read_counts_as_an_attempt_that_failed() {
        let targets: [(&str, &[u8]); 4] = [
            ("not json", b"not json"),
            ("one member more", br#"{"url":"u","secret":"s","x":1}"#),
            ("no key", br#"{"url":"https://a.b/","secret":"whsec_"}"#),
            ("a stream", br#"{"url":"https://a.b/","secret":"s"}"#),
        ];
        let id = Uuid::nil();
        let ended = json!({ "username": "ada", "person_id": id, "session_id": id });
        for (what, written) in targets {
            let scene = Scene::start();
            let audience = (what == "a stream").then_some("https://a.b");
            let seal = |id| scene.seal(scene.scope, id, written);
            let webhook = scene.open_as(audience, scene.scope, seal);
            let second = scene.open();
            let cursor = scene.read_cursor(webhook);
            scene.write_in(scene.scope, EventKind::SessionEnded, ended.clone());

            let turns = scene.go_round();

            assert_eq!(turns, [Turn::Taken; 2], "{what}");
            assert_eq!(scene.read_told(), ["ada"], "{what}: the other");
            let tally = Tally {
                sent: 1,
                failed: 1,
                ..NONE
            };
            assert_eq!(scene.tally(), tally, "{what}");
            let state = scene.read_state(webhook);
            assert_eq!((state.failures, state.last_status), (1, None), "{what}");
            assert!(state.next_attempt_at.is_some(), "{what}");
            assert_eq!(scene.read_failing_rank(webhook), None, "{what}");
            assert_eq!(scene.read_cursor(webhook), cursor, "{what}");
            assert!(scene.read_state(second).last_status.is_some(), "{what}");
        }
    }

    /// An event no node reads fails as long as it is there, and holds what
    /// follows it until the webhook stops, or it is passed.
    #[test]
    fn an_event_the_node_does_not_read_counts_as_an_attempt_that_failed_and_none_passes_it() {
        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        let rank = scene.write("bob");
        scene.write("eve");
        let realm = scene.scope.realm();
        scene.storage.tamper_with_audit_chain(realm, |chain| {
            let place = chain.len() - 2;
            let envelope = br#"{"kind":"person.created"}"#;
            chain[place].envelope = envelope.to_vec();
        });

        assert_eq!(scene.go_round(), [Turn::Taken]);

        assert_eq!(scene.read_told(), ["ada"]);
        let tally = Tally {
            sent: 1,
            failed: 1,
            ..NONE
        };
        assert_eq!(scene.tally(), tally);
        let state = scene.read_state(webhook);
        assert_eq!((state.failures, state.last_status), (1, None));
        assert_eq!(scene.read_failing_rank(webhook), Some(rank));
        assert_eq!(scene.go_round(), [], "not before its wait");
        for failed in 2..=10 {
            scene.advance(30 * HOUR);
            assert_eq!(scene.go_round(), [Turn::Taken], "{failed}");
            assert_eq!(scene.read_state(webhook).failures, failed);
        }
        assert_eq!(scene.read_told(), Vec::<String>::new());
        let state = scene.read_state(webhook);
        assert_eq!(state.stopped, Some(StopReason::Failures));
    }

    /// A storage a test steers: it keeps what it is asked, and answers the
    /// settlements as it is told.
    struct Steered {
        storage: Arc<MemoryStorage>,
        claims: Mutex<Vec<WebhookClaim>>,
        reads: Mutex<Vec<(i64, i64, u32)>>,
        settlements: Mutex<Vec<Settlement>>,
        /// Which settlement, from the first, is answered so.
        settles: Option<(usize, Result<Settled, StorageError>)>,
        claims_fail: AtomicBool,
        undecodable: AtomicUsize,
        /// The next claims remove requests that ask for nothing, and take none.
        cancelled: AtomicUsize,
        key_fails_for: Option<Uuid>,
        examine_fails_for: Option<Uuid>,
        long_envelopes: bool,
        /// Each look finds as many realms as it goes over, each with twenty
        /// webhooks that are due.
        floods: bool,
        looks: AtomicUsize,
        examined: Mutex<Vec<RealmKey>>,
        /// Each look tells every webhook that is behind as due, and moves none.
        hands_every_one: bool,
        /// The next read of the heads fails.
        heads_fail_next: AtomicBool,
    }

    impl Steered {
        fn over(scene: &Scene) -> Self {
            Self {
                storage: Arc::clone(&scene.storage),
                claims: Mutex::default(),
                reads: Mutex::default(),
                settlements: Mutex::default(),
                settles: None,
                claims_fail: AtomicBool::new(false),
                undecodable: AtomicUsize::new(0),
                cancelled: AtomicUsize::new(0),
                key_fails_for: None,
                examine_fails_for: None,
                long_envelopes: false,
                floods: false,
                looks: AtomicUsize::new(0),
                examined: Mutex::default(),
                hands_every_one: false,
                heads_fail_next: AtomicBool::new(false),
            }
        }
    }

    #[async_trait]
    impl WebhookRelay for Steered {
        async fn find_heads(
            &self,
            after: Option<RealmKey>,
            most: u32,
        ) -> Result<Heads, StorageError> {
            let looks = self.looks.fetch_add(1, Ordering::SeqCst);
            if self.heads_fail_next.swap(false, Ordering::SeqCst) {
                return Err(StorageError::Failed);
            }
            if !self.floods {
                return self.storage.find_heads(after, most).await;
            }
            let most = u128::from(most);
            let first = u128::try_from(looks).expect("a count") * most;
            let heads: Vec<RealmHead> = (first..first + most)
                .map(|number| RealmHead {
                    key: RealmKey {
                        tenant: Uuid::nil(),
                        realm: Uuid::from_u128(number + 1),
                    },
                    head: 1,
                })
                .collect();
            let next = heads.last().map(|head| head.key);
            Ok(Heads {
                heads,
                next,
                spent: std::time::Duration::ZERO,
            })
        }

        async fn examine_realm(
            &self,
            realm: RealmKey,
            sent: Sent,
        ) -> Result<Examined, StorageError> {
            self.examined.lock().expect("the looks").push(realm);
            if self.examine_fails_for == Some(realm.realm) {
                return Err(StorageError::Failed);
            }
            if self.hands_every_one {
                let behind = self.storage.list_behind(realm.realm);
                let due = behind.into_iter().map(|webhook| DueWebhook {
                    key: WebhookKey {
                        tenant: realm.tenant,
                        realm: realm.realm,
                        webhook,
                    },
                    failing: false,
                    due_at: OffsetDateTime::UNIX_EPOCH,
                    cursor: 0,
                });
                return Ok(Examined {
                    head: Some(0),
                    due: due.collect(),
                    ..Examined::default()
                });
            }
            if !self.floods {
                return self.storage.examine_realm(realm, sent).await;
            }
            // Twenty webhooks, each with an event to send.
            let due = (0..20)
                .map(|number| DueWebhook {
                    key: WebhookKey {
                        tenant: realm.tenant,
                        realm: realm.realm,
                        webhook: Uuid::from_u128((realm.realm.as_u128() << 8) + number),
                    },
                    failing: false,
                    due_at: OffsetDateTime::UNIX_EPOCH,
                    cursor: 0,
                })
                .collect();
            Ok(Examined {
                head: Some(1),
                due,
                ..Examined::default()
            })
        }

        async fn claim_webhook(&self, claim: &WebhookClaim) -> Result<Claimed, StorageError> {
            self.claims.lock().expect("the claims").push(*claim);
            if self.claims_fail.load(Ordering::Relaxed) {
                return Err(StorageError::Unavailable(StorageUnavailable::Unreachable));
            }
            let undecodable = self.undecodable.load(Ordering::Relaxed);
            if undecodable > 0 {
                self.undecodable.store(undecodable - 1, Ordering::Relaxed);
                return Ok(Claimed::Undecodable);
            }
            let cancelled = self.cancelled.load(Ordering::Relaxed);
            if cancelled > 0 {
                self.cancelled.store(cancelled - 1, Ordering::Relaxed);
                return Ok(Claimed::Cancelled);
            }
            self.storage.claim_webhook(claim).await
        }

        async fn read_events(
            &self,
            claimed: &ClaimedWebhook,
            last: i64,
            most: u32,
        ) -> Result<Vec<ChainEvent>, StorageError> {
            let asked = (claimed.cursor, last, most);
            self.reads.lock().expect("the reads").push(asked);
            let mut read = self.storage.read_events(claimed, last, most).await?;
            if self.long_envelopes {
                for event in &mut read {
                    event.envelope = None;
                }
            }
            Ok(read)
        }

        async fn settle_webhook(
            &self,
            claimed: &ClaimedWebhook,
            settlement: Settlement,
        ) -> Result<Settled, StorageError> {
            let place = {
                let mut settlements = self.settlements.lock().expect("the settlements");
                settlements.push(settlement);
                settlements.len()
            };
            match self.settles {
                Some((told, answer)) if told == place => answer,
                _ => self.storage.settle_webhook(claimed, settlement).await,
            }
        }

        async fn read_data_key(
            &self,
            tenant: Uuid,
            realm: Uuid,
            generation: u32,
        ) -> Result<Option<WrappedDataKey>, StorageError> {
            if self.key_fails_for == Some(realm) {
                return Err(StorageError::Failed);
            }
            WebhookRelay::read_data_key(self.storage.as_ref(), tenant, realm, generation).await
        }
    }

    /// Which realms the looks of a node looked at, in their order.
    fn list_examined(relay: &Steered) -> Vec<Uuid> {
        let examined = relay.examined.lock().expect("the looks");
        examined.iter().map(|realm| realm.realm).collect()
    }

    /// Looked at once its chain went on since it was found clean, and not
    /// before: its webhooks have nothing more to send.
    #[test]
    fn a_realm_found_clean_is_looked_at_again_once_its_chain_went_on_and_not_before() {
        let scene = Scene::start();
        let webhook = scene.open();
        let realm = scene.scope.realm().as_uuid();
        let relay = Arc::new(Steered::over(&scene));
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());
        scene.write_in(scene.scope, EventKind::TokenIssued, json!({}));

        assert_eq!(scene.go_round_with(&courier), []);
        assert_eq!(list_examined(&relay), [realm], "its chain went on");
        for _ in 0..3 {
            assert_eq!(scene.go_round_with(&courier), []);
        }
        assert_eq!(list_examined(&relay), [realm], "clean at its head");

        scene.write("ada");
        assert_eq!(scene.go_round_with(&courier), [Turn::Taken]);
        assert_eq!(scene.go_round_with(&courier), []);
        assert_eq!(list_examined(&relay), [realm; 3], "and found clean");
        assert_eq!(scene.read_cursor(webhook), scene.read_head());
        assert_eq!(relay.claims.lock().expect("the claims").len(), 1);
    }

    #[test]
    fn what_a_realm_lacks_to_be_signed_for_is_a_lack_of_no_other() {
        let [realm, other] = [1, 2].map(Uuid::from_u128);
        let key = WebhookKey {
            tenant: realm,
            realm,
            webhook: realm,
        };
        for reason in [
            Unsigned::RealmGone,
            Unsigned::OtherRealm,
            Unsigned::KeyMissing,
            Unsigned::KeyRefused,
            Unsigned::RealmUnread(ErrorCode::Internal),
        ] {
            let scene = Scene::start();
            scene.courier.note_unsigned(key, reason);
            let turns = &scene.courier.lock_waiting().turns;
            assert!(!turns.may_sign_for(realm), "{reason}");
            assert!(turns.may_sign_for(other), "{reason}");
        }
    }

    /// Those behind that are held by nobody share what a look reads: three
    /// behind ten thousand ranks of nothing they ask for move a third of it
    /// each. One held takes no share; one that waits for its next attempt is
    /// moved and not told.
    #[test]
    fn those_behind_share_what_a_look_reads_and_the_one_that_waits_is_not_told() {
        let scene = Scene::start();
        let [one, two, waits, held] = [(); 4].map(|()| scene.open());
        let base = scene.read_cursor(one);
        scene
            .storage
            .tamper_with_audit_chain(scene.scope.realm(), |chain| {
                let last = chain.last().expect("an event").clone();
                for seq in base + 1..=base + 10_000 {
                    let envelope = format!(r#"{{"id":"{seq}","kind":"token.issued","ts":"t"}}"#);
                    let event = crate::audit::store::ChainedEvent {
                        seq,
                        envelope: envelope.into_bytes(),
                        ..last.clone()
                    };
                    chain.push(event);
                }
            });
        let key = |webhook| WebhookKey {
            tenant: scene.scope.tenant().as_uuid(),
            realm: scene.scope.realm().as_uuid(),
            webhook,
        };
        let claim = |webhook| {
            let claim = WebhookClaim {
                key: key(webhook),
                token: mint_id(&scene.app).expect("a token"),
                held_for: HELD,
            };
            match complete(scene.storage.claim_webhook(&claim)) {
                Ok(Claimed::Webhook(claimed)) => claimed,
                other => panic!("{other:?}"),
            }
        };
        claim(held);
        let failed = claim(waits);
        let put_off = Settlement::PutOff {
            status: Some(500),
            waits: [Duration::hours(1); 9],
            gone: false,
            rank: None,
        };
        let settled = complete(scene.storage.settle_webhook(&failed, put_off));
        assert!(
            matches!(settled, Ok(Settled::Written { .. })),
            "{settled:?}"
        );
        let realm = RealmKey {
            tenant: scene.scope.tenant().as_uuid(),
            realm: scene.scope.realm().as_uuid(),
        };

        let examined = complete(scene.storage.examine_realm(realm, Sent::Everything));
        let examined = examined.expect("an answer");

        assert_eq!(examined.moved, 3);
        for webhook in [one, two, waits] {
            assert_eq!(scene.read_cursor(webhook), base + 3_333);
        }
        let mut told: Vec<Uuid> = examined.due.iter().map(|due| due.key.webhook).collect();
        told.sort_unstable();
        let mut expected = vec![one, two];
        expected.sort_unstable();
        assert_eq!(told, expected);
    }

    /// A node told to serve no webhook sends to none and moves none: a look of
    /// it leaves every one where it stands, and what waited goes whole once a
    /// node serves them again.
    #[test]
    fn a_webhook_left_out_keeps_its_place_and_is_sent_what_waited_once_it_is_served() {
        let scene = Scene::start();
        let webhook = scene.open();
        let kept = scene.read_cursor(webhook);
        let mut app = scene.app.clone();
        app.features = Features::read("-webhooks", &app.settings.public_origin)
            .expect("a node that serves less");
        let node = Courier::new(app, scene.storage.clone(), scene.caller.clone());
        scene.write("ada");

        assert_eq!(scene.go_round_with(&node), []);

        assert!(scene.read_told().is_empty(), "nothing was posted");
        assert_eq!(scene.read_cursor(webhook), kept, "its place is kept");
        assert!(
            scene.read_cursor(webhook) < scene.read_head(),
            "behind still"
        );

        // The same realm, over a node that serves them: what waited goes.
        assert_eq!(scene.go_round(), [Turn::Taken]);
        assert_eq!(scene.read_told(), ["ada"]);
        assert_eq!(scene.read_cursor(webhook), scene.read_head());
    }

    /// Heads that cannot be read at the start of a round leave what the node
    /// found clean as it was: the next round looks at no realm it kept.
    #[test]
    fn heads_that_cannot_be_read_keep_what_the_last_round_found() {
        let scene = Scene::start();
        scene.open();
        let realm = scene.scope.realm().as_uuid();
        let relay = Arc::new(Steered::over(&scene));
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());
        scene.write_in(scene.scope, EventKind::TokenIssued, json!({}));
        assert_eq!(scene.go_round_with(&courier), []);
        assert_eq!(scene.go_round_with(&courier), []);
        assert_eq!(list_examined(&relay), [realm], "found clean");

        relay.heads_fail_next.store(true, Ordering::SeqCst);
        assert!(complete(courier.look(None)).is_err());
        assert_eq!(scene.go_round_with(&courier), []);

        assert_eq!(list_examined(&relay), [realm], "still clean at its head");
    }

    /// Three windows of nothing it asks for, then an event it asks for: what
    /// the look moved and left behind is told, and its claim goes on, so that
    /// the event is sent in the first round, or the next, and not the fourth.
    #[test]
    fn a_webhook_far_behind_reaches_what_it_asks_for_within_two_rounds() {
        let scene = Scene::start();
        let webhook = scene.open();
        let base = scene.read_cursor(webhook);
        scene.storage.tamper_with_audit_chain(scene.scope.realm(), |chain| {
            let last = chain.last().expect("an event").clone();
            for seq in base + 1..=base + 30_001 {
                let kind = if seq == base + 30_001 {
                    "person.created"
                } else {
                    "token.issued"
                };
                let envelope = format!(
                    r#"{{"id":"{seq}","kind":"{kind}","ts":"t","payload":{{"username":"ada"}}}}"#
                );
                let event = crate::audit::store::ChainedEvent {
                    seq,
                    envelope: envelope.into_bytes(),
                    ..last.clone()
                };
                chain.push(event);
            }
        });

        for _ in 0..2 {
            scene.go_round();
        }

        assert_eq!(scene.read_told(), ["ada"]);
        assert_eq!(scene.read_cursor(webhook), base + 30_001);
    }

    /// One that failed, or is held, keeps its realm from being clean: it is
    /// looked at each round, and what failed is found once its wait is over.
    #[test]
    fn a_realm_that_is_not_clean_is_looked_at_each_round() {
        let scene = Scene::start();
        let webhook = scene.open();
        let realm = scene.scope.realm().as_uuid();
        let relay = Arc::new(Steered::over(&scene));
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());
        scene.write("ada");
        scene.caller.answer_next(503);

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken]);
        for _ in 0..3 {
            assert_eq!(scene.go_round_with(&courier), [], "not before its wait");
        }
        assert_eq!(list_examined(&relay), [realm; 4]);
        scene.advance(10);
        assert_eq!(scene.go_round_with(&courier), [Turn::Taken]);
        assert_eq!(scene.read_told(), ["ada", "ada"]);
        assert_eq!(scene.read_cursor(webhook), scene.read_head());
    }

    /// What a node keeps is what the last round found: a realm that is no
    /// longer looked at leaves it.
    #[test]
    fn what_a_node_keeps_of_the_realms_is_what_its_last_round_found() {
        let scene = Scene::start();
        let webhook = scene.open();
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.open_in(globex);
        let courier = scene.hand_to(scene.storage.clone(), scene.caller.clone());
        scene.go_round_with(&courier);
        scene.go_round_with(&courier);
        assert_eq!(courier.lock_looking().kept.len(), 2);

        complete(async {
            let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
            work.delete_webhook(webhook).await.expect("a removal");
            work.commit().await.expect("a commit");
        });
        scene.go_round_with(&courier);
        scene.go_round_with(&courier);

        let kept = courier.lock_looking().kept.clone();
        let realm = globex.realm().as_uuid();
        assert_eq!(
            kept.keys().map(|key| key.realm).collect::<Vec<_>>(),
            [realm]
        );
    }

    /// Past as many as a node keeps, nothing is looked for until some had
    /// their turn: the storage is not asked.
    #[test]
    fn a_node_that_keeps_as_many_webhooks_as_it_may_looks_for_no_other() {
        let scene = Scene::start();
        let relay = Arc::new(Steered {
            floods: true,
            ..Steered::over(&scene)
        });
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());
        let mut after = None;
        for look in 0..5 {
            match complete(courier.look(after)) {
                Ok(Looked::Further(last)) => after = Some(last),
                other => panic!("{look}: {other:?}"),
            }
        }

        for from in [after, None] {
            assert_eq!(complete(courier.look(from)), Ok(Looked::Full));
        }
        assert_eq!(relay.looks.load(Ordering::SeqCst), 5, "a hundred thousand");
    }

    /// A realm that cannot be looked at keeps none of those after it waiting:
    /// they are sent to, and it is looked at again each round.
    #[test]
    fn a_realm_that_cannot_be_looked_at_keeps_no_realm_after_it_waiting() {
        let scene = Scene::start();
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.open();
        scene.open_in(globex);
        scene.write("ada");
        let told = json!({ "username": "globex" });
        scene.write_in(globex, EventKind::PersonCreated, told);
        let key = |scope: RealmScope| RealmKey {
            tenant: scope.tenant().as_uuid(),
            realm: scope.realm().as_uuid(),
        };
        let (mut first, mut second) = ((key(scene.scope), "ada"), (key(globex), "globex"));
        if second.0 < first.0 {
            std::mem::swap(&mut first, &mut second);
        }
        let relay = Arc::new(Steered {
            examine_fails_for: Some(first.0.realm),
            ..Steered::over(&scene)
        });
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());

        for round in 0..2 {
            let looked = complete(courier.look(None));
            assert_eq!(looked, Ok(Looked::Unexamined(first.0)), "{round}");
            let looked = complete(courier.look(Some(first.0)));
            assert_eq!(looked, Ok(Looked::Round), "{round}");
        }
        let send = || complete(courier.send_next(Lane::Any, &scene.stopping));
        assert_eq!([send(), send()], [Ok(Turn::Taken), Ok(Turn::Nothing)]);

        assert_eq!(scene.read_told(), [second.1]);
        let realms = [first.0.realm, second.0.realm];
        assert_eq!(list_examined(&relay), [realms, realms].concat());
    }

    /// A realm the node cannot open is passed over until the table is gone
    /// round again: a later window of the round finds it, and leaves it.
    #[test]
    fn a_realm_passed_over_stays_so_in_every_window_of_its_round() {
        let scene = Scene::start();
        scene.open();
        scene.open();
        scene.write("ada");
        let relay = Steered {
            key_fails_for: Some(scene.scope.realm().as_uuid()),
            ..Steered::over(&scene)
        };
        let courier = scene.hand_to(Arc::new(relay), scene.caller.clone());
        let send = || complete(courier.send_next(Lane::Any, &scene.stopping));
        let before_all = RealmKey {
            tenant: Uuid::nil(),
            realm: Uuid::nil(),
        };

        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
        assert_eq!(send(), Ok(Turn::GaveBack));
        assert_eq!(complete(courier.look(Some(before_all))), Ok(Looked::Round));
        assert_eq!(send(), Ok(Turn::Nothing), "in the same round");

        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
        assert_eq!(send(), Ok(Turn::GaveBack), "in the next");
    }

    /// The node itself was short of something: the other webhooks of the
    /// realm are none the worse.
    #[test]
    fn a_call_the_node_could_not_make_passes_no_realm_over() {
        let scene = Scene::start();
        scene.open();
        scene.open();
        scene.write("ada");
        scene.caller.end_next(Err(CallFailure::Busy));

        let turns = scene.go_round();

        assert_eq!(turns, [Turn::GaveBack, Turn::Taken]);
        assert_eq!(scene.read_told(), ["ada", "ada"]);
    }

    /// Answers that the names of one realm, or of one tenant, wait for others
    /// while it is told so, and as the recording caller does every other call.
    struct Crowding {
        crowd: (CrowdKind, Uuid),
        crowds: AtomicBool,
        crowded: AtomicUsize,
        recording: RecordingCaller,
    }

    impl Crowding {
        fn refusing(kind: CrowdKind, whose: Uuid) -> Self {
            Self {
                crowd: (kind, whose),
                crowds: AtomicBool::new(false),
                crowded: AtomicUsize::new(0),
                recording: RecordingCaller::default(),
            }
        }
    }

    #[async_trait]
    impl WebhookCaller for Crowding {
        fn budget(&self) -> std::time::Duration {
            CALL_BUDGET
        }

        async fn post_webhook(
            &self,
            request: WebhookRequest,
        ) -> Result<WebhookAnswer, CallFailure> {
            let (kind, whose) = self.crowd;
            let of = match kind {
                CrowdKind::Realm => request.realm.as_uuid(),
                CrowdKind::Tenant => request.tenant.as_uuid(),
            };
            if of == whose && self.crowds.load(Ordering::SeqCst) {
                self.crowded.fetch_add(1, Ordering::SeqCst);
                return Err(CallFailure::Crowded(kind));
            }
            self.recording.post_webhook(request).await
        }
    }

    /// Names of its realm or tenant that wait for others cost a webhook
    /// nothing: its realm is claimed once and passed over for the round, the
    /// other realms, of its tenant or not, are sent to in the same round, and
    /// the round after sends to it.
    #[test]
    fn a_realm_whose_names_wait_for_others_is_passed_over_for_the_round_at_no_cost() {
        let scene = Scene::start();
        let webhooks: [Uuid; 20] = std::array::from_fn(|_| scene.open());
        let globex = complete(create_realm(&scene.app, "globex"));
        let beside = complete(create_realm_beside(&scene.app, scene.scope, "acme-two"));
        let others = [globex, beside];
        let opened = others.map(|scope| scene.open_in(scope));
        let refused = scene.scope.realm().as_uuid();
        let caller = Arc::new(Crowding::refusing(CrowdKind::Realm, refused));
        let courier = scene.hand_to(scene.storage.clone(), caller.clone());
        let write_both = |name: &str| {
            scene.write(name);
            for scope in others {
                scene.write_in(scope, EventKind::PersonCreated, json!({ "username": name }));
            }
        };
        write_both("ada");
        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 22]);
        assert_eq!(courier.take_tally(), Tally { sent: 22, ..NONE });
        assert_eq!(caller.recording.take_posted().len(), 22);
        // A round that hears of no realm forgets their parts, and the others
        // are due after it: its realm is claimed first.
        assert!(scene.go_round_with(&courier).is_empty());
        scene.advance(1);
        for webhook in opened {
            scene.storage.make_due(webhook);
        }
        write_both("bob");
        let before = webhooks.map(|webhook| scene.read_state(webhook));
        assert_eq!(before[0].last_status, Some(204), "a status to keep");
        caller.crowds.store(true, Ordering::SeqCst);

        let turns = scene.go_round_with(&courier);

        assert_eq!(turns, [Turn::Taken; 3], "a turn of each realm, and no rest");
        let crowded = caller.crowded.load(Ordering::SeqCst);
        assert_eq!(crowded, 1, "one claim of its realm a round");
        let tally = Tally {
            sent: 2,
            crowded: 1,
            ..NONE
        };
        assert_eq!(courier.take_tally(), tally, "neither failed nor given back");
        let after = webhooks.map(|webhook| scene.read_state(webhook));
        assert_eq!(after, before, "no failure counted, no status changed");
        let posted = caller.recording.take_posted();
        let whose: Vec<_> = posted.iter().map(|sent| sent.realm).collect();
        let sent = others.iter().all(|scope| whose.contains(&scope.realm()));
        assert!(sent, "the other realms, of its tenant or not: {whose:?}");
        caller.crowds.store(false, Ordering::SeqCst);
        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 20]);
        let posted = caller.recording.take_posted();
        assert_eq!(
            posted.iter().map(read_name).collect::<Vec<_>>(),
            ["bob"; 20]
        );
    }

    /// Names of a tenant that wait for others pass each of its realms over for
    /// the round at one claim, and leave another tenant its turns.
    #[test]
    fn a_tenant_whose_names_wait_for_others_costs_one_claim_a_round() {
        let scene = Scene::start();
        let beside = ["acme-two", "acme-three"];
        let beside =
            beside.map(|name| complete(create_realm_beside(&scene.app, scene.scope, name)));
        let globex = complete(create_realm(&scene.app, "globex"));
        let realms = [scene.scope, beside[0], beside[1], globex];
        for scope in realms {
            scene.open_in(scope);
        }
        let refused = scene.scope.tenant().as_uuid();
        let caller = Arc::new(Crowding::refusing(CrowdKind::Tenant, refused));
        let courier = scene.hand_to(scene.storage.clone(), caller.clone());
        let write_all = |name: &str| {
            for scope in realms {
                let told = json!({ "username": name });
                scene.write_in(scope, EventKind::PersonCreated, told);
            }
        };
        write_all("ada");
        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 4]);
        assert_eq!(courier.take_tally(), Tally { sent: 4, ..NONE });
        assert_eq!(caller.recording.take_posted().len(), 4);
        write_all("bob");
        caller.crowds.store(true, Ordering::SeqCst);

        let turns = scene.go_round_with(&courier);

        assert_eq!(turns, [Turn::Taken; 2], "a turn of each tenant");
        let crowded = caller.crowded.load(Ordering::SeqCst);
        assert_eq!(crowded, 1, "one claim of its tenant a round");
        let tally = Tally {
            sent: 1,
            crowded: 1,
            ..NONE
        };
        assert_eq!(courier.take_tally(), tally);
        let posted = caller.recording.take_posted();
        let whose: Vec<_> = posted.iter().map(|sent| sent.tenant).collect();
        assert_eq!(whose, [globex.tenant()]);
    }

    /// Which realm each claim was of, in their order.
    fn list_claimed_realms(relay: &Steered) -> Vec<Uuid> {
        let claims = relay.claims.lock().expect("the claims");
        claims.iter().map(|claim| claim.key.realm).collect()
    }

    /// A window of nothing a webhook asks for, met under a claim, is a turn as
    /// an event is: a chain of them is gone through between the turns of others.
    #[test]
    fn a_window_of_nothing_asked_for_is_a_turn_and_another_realm_has_the_next() {
        let scene = Scene::start();
        let long = scene.scope.realm();
        let base = scene.read_cursor(scene.open());
        scene.storage.tamper_with_audit_chain(long, |chain| {
            let last = chain.last().expect("an event").clone();
            for seq in base + 1..=base + 25_000 {
                let envelope =
                    format!(r#"{{"id":"{seq}","kind":"token.issued","ts":"t","payload":{{}}}}"#);
                let event = crate::audit::store::ChainedEvent {
                    seq,
                    envelope: envelope.into_bytes(),
                    ..last.clone()
                };
                chain.push(event);
            }
        });
        scene.advance(1);
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.open_in(globex);
        let told = json!({ "username": "globex" });
        scene.write_in(globex, EventKind::PersonCreated, told);
        // As a look tells webhooks whose windows another node went past since.
        let relay = Arc::new(Steered {
            hands_every_one: true,
            ..Steered::over(&scene)
        });
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 4]);

        let other = globex.realm().as_uuid();
        let long = long.as_uuid();
        assert_eq!(list_claimed_realms(&relay), [long, other, long, long]);
    }

    /// Whatever came of its attempts, answered or not or met with a target no
    /// node reads, a realm has its part of ten, and the next realm the
    /// eleventh turn: each attempt counts, and so does how quick it was.
    #[test]
    fn a_realm_has_ten_attempts_whatever_came_of_them_then_another_its_turn() {
        for status in [Some(204), Some(500), None] {
            let scene = Scene::start();
            for _ in 0..12 {
                if status.is_some() {
                    scene.open();
                } else {
                    scene.open_sealed(scene.scope, |id| scene.seal(scene.scope, id, b"not json"));
                }
            }
            scene.write("ada");
            scene.advance(1);
            let globex = complete(create_realm(&scene.app, "globex"));
            scene.open_in(globex);
            let told = json!({ "username": "globex" });
            scene.write_in(globex, EventKind::PersonCreated, told);
            for _ in 0..13 {
                scene.caller.answer_next(status.unwrap_or(204));
            }
            let relay = Arc::new(Steered::over(&scene));
            let courier = scene.hand_to(relay.clone(), scene.caller.clone());

            assert_eq!(scene.go_round_with(&courier).len(), 13, "{status:?}");

            let claimed = list_claimed_realms(&relay);
            let other = globex.realm().as_uuid();
            let place = claimed.iter().position(|realm| *realm == other);
            assert_eq!(place, Some(10), "{status:?}");
        }
    }

    /// A digester that makes no keyed digest, as a library that stopped
    /// answering does.
    struct Unkeyed;

    impl Digester for Unkeyed {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            WeakDigester.sha256(data)
        }

        fn sha384(&self, data: &[u8]) -> Result<[u8; 48], CryptoFailure> {
            WeakDigester.sha384(data)
        }

        fn sha512(&self, data: &[u8]) -> Result<[u8; 64], CryptoFailure> {
            WeakDigester.sha512(data)
        }

        fn hmac_sha256(&self, _: &Secret, _: &[u8]) -> Result<[u8; 32], CryptoFailure> {
            Err(CryptoFailure)
        }

        fn equal_in_constant_time(&self, left: &[u8], right: &[u8]) -> bool {
            WeakDigester.equal_in_constant_time(left, right)
        }
    }

    /// A signature the node cannot make is its own failure, which another
    /// node may not have: the webhook is given back, and nothing counts
    /// against it.
    #[test]
    fn a_signature_the_node_cannot_make_is_given_back_and_counts_nothing() {
        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        let app = App {
            features: crate::features::Features::default(),
            digester: Arc::new(Unkeyed),
            ..scene.app.clone()
        };
        let courier = Courier::new(app, scene.storage.clone(), scene.caller.clone());

        assert_eq!(scene.go_round_with(&courier), [Turn::GaveBack]);

        assert!(scene.caller.take_posted().is_empty());
        let tally = Tally {
            given_back: 1,
            ..NONE
        };
        assert_eq!(courier.take_tally(), tally);
        let state = scene.read_state(webhook);
        assert_eq!((state.failures, state.last_status), (0, None));
        assert_eq!(scene.go_round(), [Turn::Taken], "another node signs it");
    }

    #[test]
    fn a_key_that_cannot_be_read_keeps_the_webhooks_of_its_realm_and_of_no_other() {
        let scene = Scene::start();
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.open();
        scene.open_in(globex);
        scene.write("ada");
        let told = json!({ "username": "globex" });
        scene.write_in(globex, EventKind::PersonCreated, told);
        let relay = Steered {
            key_fails_for: Some(scene.scope.realm().as_uuid()),
            ..Steered::over(&scene)
        };
        let courier = scene.hand_to(Arc::new(relay), scene.caller.clone());

        let turns = scene.go_round_with(&courier);

        assert_eq!(turns.len(), 2);
        assert_eq!(scene.read_told(), ["globex"]);
        assert_eq!(scene.go_round(), [Turn::Taken], "another node reads it");
        assert_eq!(scene.read_told(), ["ada"]);
    }

    #[test]
    fn an_event_longer_than_any_the_product_writes_is_sent_by_no_node() {
        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        let relay = Steered {
            long_envelopes: true,
            ..Steered::over(&scene)
        };
        let courier = scene.hand_to(Arc::new(relay), scene.caller.clone());

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken]);

        assert!(scene.caller.take_posted().is_empty());
        let state = scene.read_state(webhook);
        assert_eq!((state.failures, state.last_status), (1, None));
        assert_eq!(courier.take_tally().failed, 1);
    }

    const HELD: Duration = Duration::seconds(75);

    /// Each event that is taken holds the claim for as long again, in the
    /// statement that moves the cursor; the last one of a part ends it.
    #[test]
    fn a_claim_sends_a_part_of_ten_events_and_is_renewed_by_each_that_is_taken() {
        let scene = Scene::start();
        let webhook = scene.open();
        let base = scene.read_cursor(webhook);
        for number in 0..25 {
            scene.write(&format!("{number}"));
        }
        let relay = Arc::new(Steered::over(&scene));
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 3]);

        let expected: Vec<String> = (0..25).map(|number| number.to_string()).collect();
        assert_eq!(scene.read_told(), expected);
        let claims = relay.claims.lock().expect("the claims");
        let mut tokens: Vec<Uuid> = claims.iter().map(|claim| claim.token).collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), 3, "a token of its own for each claim");
        assert!(claims.iter().all(|claim| claim.held_for == HELD));
        let head = base + 25;
        assert_eq!(
            *relay.reads.lock().expect("the reads"),
            [
                (base, head, 10),
                (base + 10, head, 10),
                (base + 20, head, 10)
            ]
        );
        let settlements = relay.settlements.lock().expect("the settlements");
        let expected: Vec<Settlement> = (1..=25)
            .map(|place| Settlement::Taken {
                cursor: base + place,
                status: 204,
                held_for: (place % 10 != 0 && place != 25).then_some(HELD),
            })
            .collect();
        assert_eq!(*settlements, expected);
    }

    /// The last of fewer than ten is followed by nothing up to the end of the
    /// window; the tenth of ten, by what is not known yet.
    #[test]
    fn a_cursor_goes_to_the_end_of_its_window_once_nothing_it_asks_for_is_left_there() {
        for (wanted, lands_on_head) in [(9, true), (10, false), (11, true)] {
            let scene = Scene::start();
            let webhook = scene.open();
            let mut last = 0;
            for number in 0..wanted {
                last = scene.write(&format!("{number}"));
            }
            let head = scene.write_in(scene.scope, EventKind::TokenIssued, json!({}));
            assert_eq!(complete(scene.courier.look(None)), Ok(Looked::Round));
            let turns = if wanted == 11 { 2 } else { 1 };
            for _ in 0..turns {
                let turn = complete(scene.courier.send_next(Lane::Any, &scene.stopping));
                assert_eq!(turn, Ok(Turn::Taken));
            }

            let cursor = if lands_on_head { head } else { last };
            assert_eq!(scene.read_cursor(webhook), cursor, "{wanted}");
            scene.go_round();
            assert_eq!(scene.read_cursor(webhook), head, "{wanted}");
            assert_eq!(scene.read_told().len(), wanted, "each once");
        }
    }

    #[test]
    fn a_chain_of_nothing_a_webhook_asks_for_is_gone_through_ten_thousand_ranks_a_look() {
        let scene = Scene::start();
        let webhook = scene.open();
        let base = scene.read_cursor(webhook);
        let realm = scene.scope.realm();
        // One of each end of the second window, among what it did not ask for.
        scene.storage.tamper_with_audit_chain(realm, |chain| {
            let last = chain.last().expect("an event").clone();
            for seq in base + 1..=base + 25_000 {
                let kind = match seq - base {
                    10_001 | 20_000 => "person.created",
                    _ => "token.issued",
                };
                let envelope = format!(
                    r#"{{"id":"{seq}","kind":"{kind}","ts":"t","payload":{{"username":"{}"}}}}"#,
                    seq - base
                );
                let event = crate::audit::store::ChainedEvent {
                    seq,
                    envelope: envelope.into_bytes(),
                    ..last.clone()
                };
                chain.push(event);
            }
        });
        let relay = Arc::new(Steered::over(&scene));
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());

        // A look moves it past the first window, which holds nothing it asks
        // for, and tells it, still behind; a claim sends what the second
        // holds, and the claim that comes after it moves it past the third.
        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 2]);
        assert_eq!(scene.read_cursor(webhook), base + 25_000);

        assert_eq!(scene.read_told(), ["10001", "20000"]);
        assert_eq!(relay.claims.lock().expect("the claims").len(), 2);
        let reads = relay.reads.lock().expect("the reads");
        let read = reads.iter().map(|read| (read.0, read.1));
        let read: Vec<(i64, i64)> = read.collect();
        let windows = [(10_000, 20_000), (20_000, 25_000)];
        assert_eq!(read, windows.map(|(from, to)| (base + from, base + to)));
        assert_eq!(scene.read_state(webhook).last_status, Some(204), "kept");
        assert_eq!(scene.go_round_with(&courier), [], "clean at the head");
        assert_eq!(relay.examined.lock().expect("the looks").len(), 2);
    }

    /// Writes an event while it is called: past the head of the claim.
    struct Busy<'a> {
        scene: &'a Scene,
        posted: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl WebhookCaller for Busy<'_> {
        fn budget(&self) -> std::time::Duration {
            CALL_BUDGET
        }

        async fn post_webhook(
            &self,
            request: WebhookRequest,
        ) -> Result<WebhookAnswer, CallFailure> {
            let named = read_name(&request);
            if named == "ada" {
                self.scene.write("meanwhile");
            }
            self.posted.lock().expect("what was posted").push(named);
            Ok(WebhookAnswer {
                status: 200,
                retry_after: None,
            })
        }
    }

    #[test]
    fn what_is_written_after_the_claim_is_never_gone_past_by_it() {
        let scene: &'static Scene = Box::leak(Box::new(Scene::start()));
        let webhook = scene.open();
        let head = scene.write("ada");
        let caller = Arc::new(Busy {
            scene,
            posted: Mutex::default(),
        });
        let courier = scene.hand_to(scene.storage.clone(), caller.clone());

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken]);

        assert_eq!(scene.read_cursor(webhook), head);
        scene.go_round_with(&courier);
        let posted = caller.posted.lock().expect("what was posted");
        assert_eq!(*posted, ["ada", "meanwhile"]);
    }

    #[test]
    fn a_node_that_stops_claims_nothing_and_the_call_at_hand_is_the_last() {
        struct Stops(Arc<AtomicBool>, Arc<RecordingCaller>);

        #[async_trait]
        impl WebhookCaller for Stops {
            fn budget(&self) -> std::time::Duration {
                CALL_BUDGET
            }

            async fn post_webhook(
                &self,
                request: WebhookRequest,
            ) -> Result<WebhookAnswer, CallFailure> {
                self.0.store(true, Ordering::Relaxed);
                self.1.post_webhook(request).await
            }
        }

        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        scene.write("bob");
        let stopping = Arc::new(AtomicBool::new(false));
        let caller = Stops(stopping.clone(), scene.caller.clone());
        let courier = scene.hand_to(scene.storage.clone(), Arc::new(caller));
        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));

        let turn = complete(courier.send_next(Lane::Any, &stopping));
        assert_eq!(turn, Ok(Turn::Taken));
        assert_eq!(scene.read_told(), ["ada"]);
        let row = scene.storage.read_delivery(webhook).expect("a delivery");
        assert_eq!((row.token, row.held), (None, false), "settled, and let go");
        let turn = complete(courier.send_next(Lane::Any, &stopping));
        assert_eq!(turn, Ok(Turn::Nothing), "no claim more");

        stopping.store(false, Ordering::Relaxed);
        let turn = complete(courier.send_next(Lane::Any, &stopping));
        assert_eq!(turn, Ok(Turn::Taken), "what was left waits");
        assert_eq!(scene.read_told(), ["bob"]);
    }

    /// Whichever settlement it is, the part ends there.
    #[test]
    fn a_claim_lost_before_its_settlement_ends_the_part_and_is_counted() {
        for (place, answers, told) in [
            (1, &[204, 204][..], &["ada"][..]),
            (2, &[204, 204], &["ada", "bob"]),
            (1, &[500], &["ada"]),
            (1, &[410], &["ada"]),
            (2, &[204, 500], &["ada", "bob"]),
        ] {
            let scene = Scene::start();
            scene.open();
            for name in ["ada", "bob", "eve"] {
                scene.write(name);
            }
            let relay = Steered {
                settles: Some((place, Ok(Settled::ClaimLost))),
                ..Steered::over(&scene)
            };
            for status in answers {
                scene.caller.answer_next(*status);
            }
            let courier = scene.hand_to(Arc::new(relay), scene.caller.clone());

            assert_eq!(scene.go_round_with(&courier), [Turn::Taken], "{place}");

            assert_eq!(scene.read_told(), told, "{answers:?}");
            let tally = courier.take_tally();
            assert_eq!((tally.lost, tally.stopped), (1, 0), "{answers:?}");
        }
    }

    /// A claim that removed requests asking for nothing, and took nothing,
    /// is not missed: nothing is sent, and no warning follows.
    #[test]
    fn a_claim_that_only_removes_requests_is_not_missed() {
        let scene = Scene::start();
        scene.open();
        scene.write("ada");
        let relay = Arc::new(Steered {
            cancelled: AtomicUsize::new(1),
            ..Steered::over(&scene)
        });
        let courier = scene.hand_to(relay, scene.caller.clone());
        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
        let turn = complete(courier.send_next(Lane::Any, &scene.stopping));
        assert_eq!(turn, Ok(Turn::Taken));
        assert!(scene.caller.take_posted().is_empty());
        assert_eq!(courier.take_tally().missed, 0);
        scene.advance(600);
        assert_eq!(courier.count_long_missed(), 0);
    }

    #[test]
    fn a_storage_that_fails_ends_the_part_and_lets_go_of_the_realm() {
        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        let down = StorageError::Unavailable(StorageUnavailable::Unreachable);
        let relay = Arc::new(Steered {
            settles: Some((1, Err(down))),
            claims_fail: AtomicBool::new(true),
            undecodable: AtomicUsize::new(1),
            ..Steered::over(&scene)
        });
        let courier = scene.hand_to(relay.clone(), scene.caller.clone());
        let next = || {
            assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
            complete(courier.send_next(Lane::Any, &scene.stopping)).map_err(|failure| failure.code)
        };

        assert_eq!(next(), Err(ErrorCode::StorageUnavailable), "the claim");
        relay.claims_fail.store(false, Ordering::Relaxed);
        assert_eq!(next(), Ok(Turn::Taken), "a row it does not decode");
        assert_eq!(next(), Err(ErrorCode::StorageUnavailable), "the settlement");
        assert_eq!(scene.read_told(), ["ada"]);
        assert_eq!(next(), Ok(Turn::Nothing), "held until its claim runs out");
        scene.advance(75);
        assert_eq!(next(), Ok(Turn::Taken));
        assert_eq!(
            scene.read_told(),
            ["ada"],
            "sent twice, under one identifier"
        );
        assert_eq!(scene.read_state(webhook).failures, 0);
    }

    /// A webhook found due while another holds it is said after ten minutes,
    /// until a claim takes it or no round finds it; one not decoded never is.
    #[test]
    fn a_webhook_found_due_and_not_claimed_is_said_after_ten_minutes() {
        let scene = Scene::start();
        let webhooks = [scene.open(), scene.open()];
        scene.write("ada");
        let keys = webhooks.map(|webhook| WebhookKey {
            tenant: scene.scope.tenant().as_uuid(),
            realm: scene.scope.realm().as_uuid(),
            webhook,
        });
        for key in keys {
            let held = WebhookClaim {
                key,
                token: mint_id(&scene.app).expect("a token"),
                held_for: Duration::hours(1),
            };
            let taken = complete(scene.storage.claim_webhook(&held));
            assert!(matches!(taken, Ok(Claimed::Webhook(_))), "held by another");
        }
        let found_due = |undecodable| {
            let relay = Arc::new(Steered {
                hands_every_one: true,
                undecodable: AtomicUsize::new(undecodable),
                ..Steered::over(&scene)
            });
            scene.hand_to(relay, scene.caller.clone())
        };
        let courier = found_due(0);

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken; 2]);
        assert_eq!(courier.take_tally(), Tally { missed: 2, ..NONE });
        scene.advance(599);
        scene.go_round_with(&courier);
        assert_eq!(courier.find_long_missed(), None);
        scene.advance(1);
        scene.go_round_with(&courier);
        assert_eq!(courier.count_long_missed(), 2);
        let said = courier.find_long_missed().expect("a warning");
        assert_eq!((said.count, said.examples.len()), (2, 2));

        let blind = found_due(usize::MAX);
        scene.go_round_with(&blind);
        scene.advance(600);
        scene.go_round_with(&blind);
        assert_eq!(blind.take_tally(), NONE);
        assert_eq!(blind.find_long_missed(), None);

        scene.storage.run_out_claim(webhooks[0]);
        scene.go_round_with(&courier);
        assert_eq!(courier.count_long_missed(), 1, "one is claimed");
        scene.storage.disable_realm("acme");
        scene.go_round_with(&courier);
        scene.go_round_with(&courier);
        assert_eq!(courier.count_long_missed(), 0, "none is found due");
    }

    /// A sender that panics leaves the realm to the others.
    #[test]
    fn a_part_that_panics_lets_go_of_its_realm() {
        struct Panics;

        #[async_trait]
        impl WebhookCaller for Panics {
            fn budget(&self) -> std::time::Duration {
                CALL_BUDGET
            }

            async fn post_webhook(
                &self,
                _request: WebhookRequest,
            ) -> Result<WebhookAnswer, CallFailure> {
                panic!("a caller that panics")
            }
        }

        let scene = Scene::start();
        scene.open();
        scene.open();
        scene.write("ada");
        let courier = scene.hand_to(scene.storage.clone(), Arc::new(Panics));
        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));

        for _ in 0..2 {
            let part = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                complete(courier.send_next(Lane::Any, &scene.stopping))
            }));
            assert!(part.is_err(), "it panics, on each of the two");
        }
        let turn = complete(courier.send_next(Lane::Any, &scene.stopping));
        assert_eq!(turn, Ok(Turn::Nothing));
    }

    #[test]
    fn a_realm_that_is_disabled_is_sent_nothing_and_what_it_has_waits() {
        let scene = Scene::start();
        let webhook = scene.open();
        let cursor = scene.read_cursor(webhook);
        assert_eq!(complete(scene.courier.look(None)), Ok(Looked::Round));
        scene.write("ada");
        assert_eq!(complete(scene.courier.look(None)), Ok(Looked::Round));
        scene.storage.disable_realm("acme");

        // Found before it was, it is not claimed; nor is it found any more.
        assert_eq!(scene.go_round(), [Turn::Taken]);
        assert_eq!(scene.go_round(), []);

        assert!(scene.caller.take_posted().is_empty());
        assert_eq!(scene.read_cursor(webhook), cursor);
        assert_eq!(scene.tally(), Tally { missed: 1, ..NONE });
    }

    #[test]
    fn a_webhook_that_goes_while_it_is_called_is_no_failure_of_the_node() {
        struct Closes {
            app: App,
            scope: RealmScope,
            webhook: Mutex<Option<Uuid>>,
        }

        #[async_trait]
        impl WebhookCaller for Closes {
            fn budget(&self) -> std::time::Duration {
                CALL_BUDGET
            }

            async fn post_webhook(
                &self,
                _request: WebhookRequest,
            ) -> Result<WebhookAnswer, CallFailure> {
                let webhook = self.webhook.lock().expect("a webhook").take();
                let mut work = self.app.storage.begin(self.scope).await.expect("a unit");
                let closed = work.delete_webhook(webhook.expect("one call")).await;
                assert!(closed.expect("an answer").is_some());
                work.commit().await.expect("a commit");
                Err(CallFailure::TimedOut)
            }
        }

        let scene = Scene::start();
        let webhook = scene.open();
        scene.write("ada");
        let caller = Closes {
            app: scene.app.clone(),
            scope: scene.scope,
            webhook: Mutex::new(Some(webhook)),
        };
        let courier = scene.hand_to(scene.storage.clone(), Arc::new(caller));

        assert_eq!(scene.go_round_with(&courier), [Turn::Taken]);

        assert_eq!(courier.take_tally().lost, 1);
        assert_eq!(scene.go_round_with(&courier), []);
    }

    #[test]
    fn a_look_goes_on_where_the_last_one_ended_until_it_went_round() {
        let scene = Scene::start();
        let mut scopes = vec![scene.scope];
        for name in ["globex", "initech"] {
            scopes.push(complete(create_realm(&scene.app, name)));
        }
        let mut realms: Vec<RealmKey> = scopes
            .iter()
            .map(|scope| {
                scene.open_in(*scope);
                let told = json!({ "username": "ada" });
                scene.write_in(*scope, EventKind::PersonCreated, told);
                RealmKey {
                    tenant: scope.tenant().as_uuid(),
                    realm: scope.realm().as_uuid(),
                }
            })
            .collect();
        realms.sort_unstable();
        let look = |after: Option<RealmKey>, most| {
            let heads = complete(scene.storage.find_heads(after, most));
            let heads = heads.expect("an answer");
            let found: Vec<RealmKey> = heads.heads.iter().map(|head| head.key).collect();
            (found, heads.next)
        };
        let (first, second, third) = (realms[0], realms[1], realms[2]);

        assert_eq!(look(None, 2), (vec![first, second], Some(second)));
        assert_eq!(look(Some(second), 2), (vec![third], None));
        assert_eq!(look(None, 3), (realms.clone(), Some(third)));
        assert_eq!(look(Some(third), 3), (Vec::new(), None));
        assert_eq!(
            complete(scene.courier.look(Some(second))),
            Ok(Looked::Round)
        );
        let turn = complete(scene.courier.send_next(Lane::Any, &scene.stopping));
        assert_eq!(turn, Ok(Turn::Taken), "the third alone");
        let turn = complete(scene.courier.send_next(Lane::Any, &scene.stopping));
        assert_eq!(turn, Ok(Turn::Nothing));
    }

    struct Told(Mutex<Option<u8>>);

    impl Random for Told {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            let told = self.0.lock().expect("a draw").take();
            buffer.fill(told.ok_or(RandomUnavailable)?);
            Ok(())
        }
    }

    #[test]
    fn a_wait_is_moved_by_what_is_drawn_and_is_the_longest_when_nothing_is() {
        let told = |byte| draw(&Told(Mutex::new(byte)));
        assert_eq!(told(Some(0)), 0);
        assert_eq!(told(Some(255)), u32::MAX);
        assert_eq!(told(Some(128)), 0x8080_8080);
        assert_eq!(told(None), u32::MAX);
        assert_eq!(OffsetDateTime::UNIX_EPOCH.unix_timestamp(), 0);
    }
}

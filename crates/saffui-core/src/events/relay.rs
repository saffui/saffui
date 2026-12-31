//! The relay: what waits in the outbox of every realm is sent, once its unit
//! of work committed. One of the rare works across tenants: it runs under a
//! role of its own, never the one that serves. Every node relays, and a row
//! is taken by one of them at a time: a claim holds it for longer than a
//! message may take, and only the node that still holds it settles it. A
//! message that was sent and could not be settled is sent again, under the
//! same identifier.
//!
//! A notice may wait for a day, where somebody waits for a code or a link: each
//! has a share of its own. One claim in a few asks for a notice first, and a
//! claim of a notice that fails stops no code. Slow notices take no more than a
//! fifth of the time while a code waits, nor less while one of them does.
//!
//! What is due, held or expired is written and judged by the clock of the
//! storage, never by the one of a node: no hour a node reads loses a message
//! that is still of use, nor takes one another node sends.
//!
//! What this node cannot open, another may: it is given back at once, and
//! only its expiry removes it. So is the message at hand when the mail relay
//! of this node does not answer, and the pass ends there. A message given
//! back is due at once, its attempt not counted: another node takes it as
//! soon as it passes.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::locate_content;
use super::mail::read_mail;
use crate::app::App;
use crate::error::Failure;
use crate::ids::mint_id;
use crate::keys::generations::read_sealed_generation;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::delivery::{DeliveryFailure, DeliveryVerdict, Mail, MailAddress, Mailer};
use crate::ports::storage::StorageError;

/// How much longer than the budget of a message its claim holds: what a pass
/// does beside sending it, a key to read and a settlement to write.
const CLAIM_MARGIN: Duration = Duration::minutes(1);

/// How long after each failed attempt the next one waits. Past the last,
/// the message is given up. A code or a link expires within the fourth.
const RETRY_WAITS: [Duration; 8] = [
    Duration::seconds(30),
    Duration::minutes(2),
    Duration::minutes(5),
    Duration::minutes(30),
    Duration::hours(1),
    Duration::hours(2),
    Duration::hours(4),
    Duration::hours(8),
];

/// One claim in as many asks for a notice first, the others for a code or a
/// link.
const CLAIMS_PER_NOTICE: u32 = 5;

/// How far a share may be ahead in time before the other is asked first.
const LONGEST_AHEAD: Duration = Duration::seconds(5);

/// The most messages one pass claims.
const MOST_MESSAGES_PER_PASS: u32 = 100;

/// The part of a realm in a share: as many messages, or as long sending them,
/// whichever comes first. It is given another once no other realm waits that
/// had not its own, however many passes that takes: neither a realm that
/// fills the outbox nor one whose messages are slow to send holds the others
/// up for longer than that and the message at hand.
const MOST_MESSAGES_PER_REALM: u32 = 10;
const LONGEST_SENDING_PER_REALM: std::time::Duration = std::time::Duration::from_secs(5);

/// How many expired messages one statement removes. A pass goes on as long
/// as they come back full: a claim would read what it left through.
const EXPIRED_BATCH: u32 = 1_000;

/// A share of the mail due. A claim is made of one, and each realm has a part
/// of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    /// The codes and the links, and what does not say what it is for.
    Codes,
    /// What tells a person of a change of their account.
    Notices,
}

/// How a row is taken from the outbox: for how long, under which token, and
/// from which realms none is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub token: Uuid,
    pub held_for: Duration,
    pub passed_over: Vec<Uuid>,
}

impl Claim {
    /// A claim under a token nobody else has, for a message that `mailer`
    /// hands over.
    fn make(app: &App, mailer: &dyn Mailer, passed_over: Vec<Uuid>) -> Result<Self, Failure> {
        Ok(Self {
            token: mint_id(app)?,
            held_for: CLAIM_MARGIN + mailer.budget(),
            passed_over,
        })
    }
}

/// A message claimed from the outbox of a realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedMessage {
    pub tenant: Uuid,
    pub realm: Uuid,
    pub id: Uuid,
    pub token: Uuid,
    pub sealed_content: Vec<u8>,
    /// How many attempts were made or are being, this one included.
    pub attempts: u32,
    pub created_at: OffsetDateTime,
}

/// What a claim found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claimed {
    Message(ClaimedMessage),
    /// A row the storage holds and cannot decode, left held.
    Undecodable,
    /// No message is due, of those realms the claim does not pass over.
    Nothing,
}

/// A message removed unsent because it expired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpiredMessage {
    pub realm: Uuid,
    pub id: Uuid,
}

/// What becomes of a claimed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// It leaves the outbox, sent or given up.
    Removed,
    /// It waits that long for another attempt, held by nobody, unless it
    /// expires by then: it leaves the outbox instead.
    Delayed { wait: Duration },
    /// It is due at once, behind what already was, held by nobody, and its
    /// attempt does not count.
    Returned,
}

/// Whether a settlement was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    Written,
    /// It was to wait, and expires by then: it left the outbox.
    NoTimeLeft,
    /// The claim ran out, and the row is another's or gone: nothing changed.
    ClaimLost,
}

/// What the relay reads and writes across realms.
#[async_trait]
pub trait Relay: Send + Sync {
    /// Claims the message of a share due longest, among those that are due, did
    /// not expire, are of no realm it passes over and that no claim still holds,
    /// and counts the attempt. One operation: no two claims take one row.
    async fn claim_message(&self, share: Share, claim: &Claim) -> Result<Claimed, StorageError>;

    /// Settles a claimed message, as long as its row is still held under
    /// the token it was claimed with.
    async fn settle_message(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
    ) -> Result<Settled, StorageError>;

    /// Removes the messages that expired and that no claim still holds, at
    /// most `most` of them, and tells the share of each.
    async fn remove_expired_messages(
        &self,
        most: u32,
    ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError>;

    /// The data key of a realm at `generation`, when it holds it.
    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError>;
}

/// Why a message leaves the outbox unsent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum GivenUp {
    #[error("it expired")]
    Expired,
    #[error("it was tried as often as it may be: {0}")]
    TriedEnough(DeliveryFailure),
    #[error("it would expire before its next attempt: {0}")]
    NoTimeLeft(DeliveryFailure),
    #[error("it can be sent by no attempt: {0}")]
    Refused(DeliveryFailure),
}

/// Why a message is given back, through no fault of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum GivenBack {
    #[error("it does not open under the keys this node reads")]
    Sealed,
    #[error("what it says cannot be read by this node")]
    Unreadable,
    #[error("the key of its realm cannot be read: {0}")]
    KeyUnread(StorageError),
    #[error("{0}")]
    RelayDown(DeliveryFailure),
}

/// What came of one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    Sent,
    Delayed(Duration, DeliveryFailure),
    GivenBack(GivenBack),
    GivenUp(GivenUp),
}

/// What bounds a pass, beside the messages it may send.
#[derive(Clone, Copy)]
pub struct PassBounds<'a> {
    /// Past it, no message is claimed.
    pub budget: std::time::Duration,
    /// Raised once the node stops: no message is claimed from there on.
    pub stopping: &'a AtomicBool,
}

impl PassBounds<'_> {
    /// Why a pass that started then goes no further, when it does not.
    fn find_end(&self, started: Instant) -> Option<PassEnd> {
        if self.stopping.load(Ordering::Relaxed) {
            Some(PassEnd::NodeStopping)
        } else if started.elapsed() >= self.budget {
            Some(PassEnd::BudgetSpent)
        } else {
            None
        }
    }
}

/// Why a pass went no further.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PassEnd {
    #[default]
    NothingDue,
    /// It claimed as many messages as a pass may: others may be due.
    MessagesSpent,
    BudgetSpent,
    /// The mail relay of this node does not answer.
    RelayDown,
    NodeStopping,
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayReport {
    pub sent: u32,
    /// Messages that wait for another attempt.
    pub delayed: u32,
    /// Messages given back, to this node later or to another.
    pub given_back: u32,
    /// Messages claimed that left the outbox unsent, each said in the journal.
    pub given_up: u32,
    /// Messages that expired before they were claimed, said as well.
    pub expired: u32,
    /// Messages another node took meanwhile: what this one did of them stands.
    pub lost: u32,
    pub end: PassEnd,
}

/// The data keys of the realms a pass met, by generation, each read once.
pub(crate) type DataKeys = HashMap<(Uuid, Uuid, u32), Option<WrappedDataKey>>;

/// What each realm had of its part, since every one that waits had its own.
/// It is kept from a pass to the next: a pass ends before every realm had
/// its turn, and the next goes on from there.
#[derive(Default)]
pub struct Parts(HashMap<Uuid, Part>);

#[derive(Default)]
struct Part {
    messages: u32,
    sending: std::time::Duration,
}

impl Part {
    fn is_spent(&self) -> bool {
        self.messages >= MOST_MESSAGES_PER_REALM || self.sending >= LONGEST_SENDING_PER_REALM
    }
}

impl Parts {
    /// Counts a message of a realm, and how long it took to send.
    pub(super) fn record(&mut self, realm: Uuid, sending: std::time::Duration) {
        let part = self.0.entry(realm).or_default();
        part.messages += 1;
        part.sending += sending;
    }

    /// Spends the part of a realm whose messages this node does not open.
    pub(super) fn spend(&mut self, realm: Uuid) {
        self.0.entry(realm).or_default().messages = MOST_MESSAGES_PER_REALM;
    }

    /// The realms that had theirs.
    pub(super) fn list_spent(&self) -> Vec<Uuid> {
        let spent = self.0.iter().filter(|(_, part)| part.is_spent());
        spent.map(|(realm, _)| *realm).collect()
    }
}

/// What a node keeps from a pass to the next: what each realm had of its part
/// in each share, and the claims made since one asked for a notice first.
#[derive(Default)]
pub struct Turns {
    codes: Parts,
    notices: Parts,
    claims: u32,
    /// How much longer the notices took to send than a quarter of what the codes
    /// did. What a share is owed is forgotten when none of its own is claimed.
    notices_ahead: Duration,
}

impl Turns {
    /// The shares, in the order the next claim asks them. It is counted before
    /// it is made: one that fails does not keep its turn.
    fn take(&mut self) -> [Share; 2] {
        self.claims = (self.claims + 1) % CLAIMS_PER_NOTICE;
        match self.notices_ahead {
            ahead if ahead > LONGEST_AHEAD => [Share::Codes, Share::Notices],
            ahead if ahead < -LONGEST_AHEAD => [Share::Notices, Share::Codes],
            _ if self.claims == 0 => [Share::Notices, Share::Codes],
            _ => [Share::Codes, Share::Notices],
        }
    }

    /// Counts a message and its sending, for its realm and for its share.
    fn record(&mut self, share: Share, realm: Uuid, sending: std::time::Duration) {
        self.parts(share).record(realm, sending);
        match share {
            Share::Codes => self.notices_ahead -= sending / (CLAIMS_PER_NOTICE - 1),
            Share::Notices => self.notices_ahead += sending,
        }
    }

    /// Forgets what a share is owed, never what it owes.
    fn forget_owed(&mut self, share: Share) {
        self.notices_ahead = match share {
            Share::Codes => self.notices_ahead.min(Duration::ZERO),
            Share::Notices => self.notices_ahead.max(Duration::ZERO),
        };
    }

    fn parts(&mut self, share: Share) -> &mut Parts {
        match share {
            Share::Codes => &mut self.codes,
            Share::Notices => &mut self.notices,
        }
    }
}

/// What is not claimed for the rest of a pass: of each share, the messages of
/// the realms this node does not open, whoever else had their part, and every
/// notice once a claim of one failed.
#[derive(Default)]
struct SetAside {
    codes: Vec<Uuid>,
    notices: Vec<Uuid>,
    every_notice: bool,
}

impl SetAside {
    fn realms(&mut self, share: Share) -> &mut Vec<Uuid> {
        match share {
            Share::Codes => &mut self.codes,
            Share::Notices => &mut self.notices,
        }
    }
}

/// Runs one pass: what expired is removed, then each message due is claimed,
/// sent and settled, one at a time, each share and each realm in its turn.
/// Without a mailer nothing is claimed.
///
/// # Errors
///
/// Returns the storage failure, short of that of a claim of a notice. What was
/// settled before it stays settled.
pub async fn run_relay_pass(
    app: &App,
    relay: &dyn Relay,
    mailer: Option<&dyn Mailer>,
    bounds: PassBounds<'_>,
    turns: &mut Turns,
) -> Result<RelayReport, Failure> {
    let started = Instant::now();
    let mut report = RelayReport {
        expired: remove_expired(relay, || bounds.find_end(started)).await?,
        ..RelayReport::default()
    };
    let Some(mailer) = mailer else {
        return Ok(report);
    };
    let mut keys = DataKeys::new();
    let mut aside = SetAside::default();
    for _ in 0..MOST_MESSAGES_PER_PASS {
        if let Some(end) = bounds.find_end(started) {
            report.end = end;
            return Ok(report);
        }
        let (share, claimed) = claim_in_turn(app, relay, mailer, turns, &mut aside).await?;
        let claimed = match claimed {
            Claimed::Message(claimed) => claimed,
            Claimed::Undecodable => continue,
            Claimed::Nothing => return Ok(report),
        };
        let (attempt, sending) = attempt_message(app, relay, mailer, &mut keys, &claimed).await;
        settle_attempt(relay, share, &claimed, attempt, &mut report).await?;
        match attempt {
            // The realm has no part in it: it keeps its own.
            Attempt::GivenBack(GivenBack::RelayDown(_)) => {
                report.end = PassEnd::RelayDown;
                return Ok(report);
            }
            Attempt::GivenBack(
                GivenBack::Sealed | GivenBack::Unreadable | GivenBack::KeyUnread(_),
            ) => {
                turns.parts(share).spend(claimed.realm);
                aside.realms(share).push(claimed.realm);
            }
            Attempt::Sent | Attempt::Delayed(..) | Attempt::GivenUp(_) => {
                turns.record(share, claimed.realm, sending);
            }
        }
    }
    report.end = PassEnd::MessagesSpent;
    Ok(report)
}

/// Removes what expired, a batch at a time, as long as they come back full
/// and the pass is not at its end. Returns how many.
async fn remove_expired(
    relay: &dyn Relay,
    find_end: impl Fn() -> Option<PassEnd>,
) -> Result<u32, Failure> {
    let mut removed = 0;
    loop {
        let batch = relay.remove_expired_messages(EXPIRED_BATCH).await?;
        for (share, message) in &batch {
            say_given_up(*share, message.realm, message.id, GivenUp::Expired);
        }
        let batch = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        removed += batch;
        if batch < EXPIRED_BATCH || find_end().is_some() {
            return Ok(removed);
        }
    }
}

/// Claims the next message, of the share whose turn it is, or of the other
/// when nothing is due there. Once a claim of a notice failed, the notices wait
/// for the next pass and the codes go on.
async fn claim_in_turn(
    app: &App,
    relay: &dyn Relay,
    mailer: &dyn Mailer,
    turns: &mut Turns,
    aside: &mut SetAside,
) -> Result<(Share, Claimed), Failure> {
    for share in turns.take() {
        if share == Share::Notices && aside.every_notice {
            continue;
        }
        let (parts, unopened) = (turns.parts(share), aside.realms(share));
        let claimed = claim_of_share(app, relay, mailer, share, parts, unopened).await;
        // A share is not owed the time its claims fail either.
        if matches!(claimed, Ok(Claimed::Nothing) | Err(_)) {
            turns.forget_owed(share);
        }
        match (share, claimed) {
            (_, Ok(Claimed::Nothing)) => {}
            (_, Ok(claimed)) => return Ok((share, claimed)),
            (Share::Codes, Err(failure)) => return Err(failure),
            (Share::Notices, Err(failure)) => {
                aside.every_notice = true;
                tracing::error!(
                    code = failure.code.slug(),
                    "a notice could not be claimed: they wait for the next pass"
                );
            }
        }
    }
    Ok((Share::Codes, Claimed::Nothing))
}

/// Claims the next message of a share, of a realm that had not its part yet
/// and that this node opens. Once no other waits, every realm is given another
/// part.
async fn claim_of_share(
    app: &App,
    relay: &dyn Relay,
    mailer: &dyn Mailer,
    share: Share,
    parts: &mut Parts,
    unopened: &[Uuid],
) -> Result<Claimed, Failure> {
    let spent = parts.list_spent();
    let all_had_theirs = spent.iter().any(|realm| !unopened.contains(realm));
    let mut passed_over = spent;
    passed_over.extend(unopened);
    let claimed = relay
        .claim_message(share, &Claim::make(app, mailer, passed_over)?)
        .await?;
    if claimed != Claimed::Nothing {
        return Ok(claimed);
    }
    *parts = Parts::default();
    if !all_had_theirs {
        return Ok(Claimed::Nothing);
    }
    let claim = Claim::make(app, mailer, unopened.to_vec())?;
    Ok(relay.claim_message(share, &claim).await?)
}

/// Opens a claimed message and hands it over. Returns what came of it, and
/// how long it was being sent.
async fn attempt_message(
    app: &App,
    relay: &dyn Relay,
    mailer: &dyn Mailer,
    keys: &mut DataKeys,
    claimed: &ClaimedMessage,
) -> (Attempt, std::time::Duration) {
    let given_back = |reason| (Attempt::GivenBack(reason), std::time::Duration::ZERO);
    let Some(generation) = read_sealed_generation(app, &claimed.sealed_content) else {
        return given_back(GivenBack::Sealed);
    };
    let key = match keys.entry((claimed.tenant, claimed.realm, generation)) {
        Entry::Occupied(read) => read.into_mut(),
        Entry::Vacant(unread) => {
            match relay
                .read_data_key(claimed.tenant, claimed.realm, generation)
                .await
            {
                Ok(key) => unread.insert(key),
                // Of this realm alone, whatever it holds. A database that is
                // lost says so where the message is settled.
                Err(failure) => return given_back(GivenBack::KeyUnread(failure)),
            }
        }
    };
    let mail = match open_mail(app, key.as_ref(), claimed) {
        Ok(mail) => mail,
        Err(reason) => return given_back(reason),
    };
    let started = Instant::now();
    let handed = mailer.send_mail(mail).await;
    let attempt = match handed {
        Ok(()) => Attempt::Sent,
        Err(failure) => judge_failure(claimed.attempts, failure),
    };
    (attempt, started.elapsed())
}

/// Reads what a claimed message says. One that this node does not open or
/// does not read, another may: its keys or its version may be the wrong ones.
fn open_mail(
    app: &App,
    key: Option<&WrappedDataKey>,
    claimed: &ClaimedMessage,
) -> Result<Mail, GivenBack> {
    let place = locate_content(claimed.tenant, claimed.realm, claimed.id);
    let opened = app
        .sealer
        .open(
            key.ok_or(GivenBack::Sealed)?,
            &place,
            &claimed.sealed_content,
        )
        .map_err(|_| GivenBack::Sealed)?;
    let (to, subject, body) = read_mail(opened.expose()).ok_or(GivenBack::Unreadable)?;
    Ok(Mail {
        id: claimed.id,
        created_at: claimed.created_at,
        to: MailAddress::parse(&to).ok_or(GivenBack::Unreadable)?,
        subject,
        body,
    })
}

/// What a failed attempt leads to, the one counted `attempts`.
fn judge_failure(attempts: u32, failure: DeliveryFailure) -> Attempt {
    match failure.judge() {
        DeliveryVerdict::Outage => Attempt::GivenBack(GivenBack::RelayDown(failure)),
        DeliveryVerdict::Final => Attempt::GivenUp(GivenUp::Refused(failure)),
        DeliveryVerdict::Passing => {
            let wait = usize::try_from(attempts)
                .ok()
                .and_then(|attempts| attempts.checked_sub(1))
                .and_then(|waited| RETRY_WAITS.get(waited));
            match wait {
                Some(wait) => Attempt::Delayed(*wait, failure),
                None => Attempt::GivenUp(GivenUp::TriedEnough(failure)),
            }
        }
    }
}

/// Settles an attempt, counts it, and says what did not leave.
async fn settle_attempt(
    relay: &dyn Relay,
    share: Share,
    claimed: &ClaimedMessage,
    attempt: Attempt,
    report: &mut RelayReport,
) -> Result<(), Failure> {
    let settlement = match attempt {
        Attempt::Sent | Attempt::GivenUp(_) => Settlement::Removed,
        Attempt::Delayed(wait, _) => Settlement::Delayed { wait },
        Attempt::GivenBack(_) => Settlement::Returned,
    };
    match (relay.settle_message(claimed, settlement).await?, attempt) {
        (Settled::ClaimLost, _) => {
            report.lost += 1;
            tracing::warn!(
                realm = %claimed.realm,
                message_id = %claimed.id,
                "the claim of a message ran out before it was settled: it may be sent twice"
            );
        }
        (Settled::NoTimeLeft, Attempt::Delayed(_, failure)) => {
            let given_up = Attempt::GivenUp(GivenUp::NoTimeLeft(failure));
            say_attempt(share, claimed, given_up, report);
        }
        (Settled::Written | Settled::NoTimeLeft, attempt) => {
            say_attempt(share, claimed, attempt, report);
        }
    }
    Ok(())
}

/// Counts an attempt once it is settled, and says what did not leave.
fn say_attempt(share: Share, claimed: &ClaimedMessage, attempt: Attempt, report: &mut RelayReport) {
    match attempt {
        Attempt::Sent => report.sent += 1,
        Attempt::Delayed(_, failure) => {
            report.delayed += 1;
            say_waiting(share, claimed, &failure);
        }
        Attempt::GivenBack(reason) => {
            report.given_back += 1;
            say_waiting(share, claimed, &reason);
        }
        Attempt::GivenUp(reason) => {
            report.given_up += 1;
            say_given_up(share, claimed.realm, claimed.id, reason);
        }
    }
}

fn say_waiting(share: Share, claimed: &ClaimedMessage, cause: &dyn std::error::Error) {
    tracing::warn!(
        ?share,
        realm = %claimed.realm,
        message_id = %claimed.id,
        attempts = claimed.attempts,
        %cause,
        "a message waits for another attempt"
    );
}

/// The realm, the identifier and the reason: never what it said, nor to whom.
fn say_given_up(share: Share, realm: Uuid, message_id: Uuid, reason: GivenUp) {
    tracing::warn!(
        ?share,
        %realm,
        %message_id,
        %reason,
        "a message was given up, and left the outbox unsent"
    );
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use time::Duration;
    use uuid::Uuid;

    use super::{
        Claim, Claimed, ClaimedMessage, ExpiredMessage, Parts, PassBounds, PassEnd, Relay,
        RelayReport, Settled, Settlement, Share, Turns, run_relay_pass,
    };
    use crate::app::App;
    use crate::error::ErrorCode;
    use crate::events::mail::render_mail;
    use crate::events::outbox::{enqueue_mail, enqueue_rendered_mail};
    use crate::events::{Channel, MailContent, MailPurpose, OutboxMessage};
    use crate::ids::mint_id;
    use crate::ports::crypto::{SealPlace, WrappedDataKey};
    use crate::ports::delivery::{
        DeliveryFailure, DeliveryStep, Mail, MailAddress, MailLanguage, Mailer,
    };
    use crate::ports::storage::{StorageError, StorageUnavailable};
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::clock::FixedClock;
    use crate::testkit::delivery::RecordingMailer;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_realm, forge_generation, hold_data_key};
    use crate::testkit::memory::MemoryStorage;

    const REFUSED: DeliveryFailure = DeliveryFailure::Refused {
        step: DeliveryStep::Recipient,
        code: 550,
    };
    const PUT_OFF: DeliveryFailure = DeliveryFailure::PutOff {
        step: DeliveryStep::Recipient,
        code: 451,
    };
    const DOWN: DeliveryFailure = DeliveryFailure::Link {
        step: DeliveryStep::Connection,
        kind: ErrorKind::ConnectionRefused,
    };

    /// Far past what any pass of a test takes.
    const BUDGET: std::time::Duration = std::time::Duration::from_mins(1);

    struct Scene {
        app: App,
        outbox: Arc<MemoryStorage>,
        clock: Arc<FixedClock>,
        scope: RealmScope,
        mailer: RecordingMailer,
        stopping: AtomicBool,
    }

    impl Scene {
        fn start() -> Self {
            let (app, outbox, clock) = MemoryStorage::wire_with_clock();
            let scope = complete(create_realm(&app, "acme"));
            Self {
                app,
                outbox,
                clock,
                scope,
                mailer: RecordingMailer::default(),
                stopping: AtomicBool::new(false),
            }
        }

        fn bounds(&self) -> PassBounds<'_> {
            PassBounds {
                budget: BUDGET,
                stopping: &self.stopping,
            }
        }

        /// Writes a message of use for ten minutes.
        fn enqueue(&self, to: &str) {
            self.enqueue_in(self.scope, to);
        }

        fn enqueue_in(&self, scope: RealmScope, to: &str) {
            complete(async {
                let mut work = self.app.storage.begin(scope).await.expect("a unit");
                let content = MailContent {
                    to: to.to_owned(),
                    subject: "A subject".to_owned(),
                    text: "A code".to_owned(),
                };
                enqueue_mail(&self.app, work.as_mut(), &content, Duration::minutes(10))
                    .await
                    .expect("a message");
                work.commit().await.expect("a commit");
            });
        }

        /// Writes a notice of use for a day.
        fn notify(&self, to: &str) {
            self.notify_in(self.scope, to);
        }

        fn notify_in(&self, scope: RealmScope, to: &str) {
            let paragraphs = ["A", "notice", "is written"].map(str::to_owned);
            let mail = render_mail(MailLanguage::En, "A notice", paragraphs);
            let to = MailAddress::parse(to).expect("an address");
            complete(async {
                let mut work = self.app.storage.begin(scope).await.expect("a unit");
                let (notice, day) = (MailPurpose::SecurityNotice, Duration::DAY);
                enqueue_rendered_mail(&self.app, work.as_mut(), &to, &mail, notice, day)
                    .await
                    .expect("a notice");
                work.commit().await.expect("a commit");
            });
        }

        /// Writes a message whose content is `sealed`, whatever it is.
        fn plant(&self, id: Uuid, sealed_content: Vec<u8>) {
            self.plant_in(self.scope, id, None, sealed_content);
        }

        fn plant_in(
            &self,
            scope: RealmScope,
            id: Uuid,
            purpose: Option<MailPurpose>,
            sealed_content: Vec<u8>,
        ) {
            complete(async {
                let mut work = self.app.storage.begin(scope).await.expect("a unit");
                work.insert_outbox_message(&OutboxMessage {
                    id,
                    channel: Channel::Email,
                    purpose,
                    recipient: None,
                    sealed_content,
                    lifetime: Duration::minutes(10),
                })
                .await
                .expect("a message");
                work.commit().await.expect("a commit");
            });
        }

        fn pass(&self) -> RelayReport {
            self.pass_over(self.outbox.as_ref()).expect("a pass")
        }

        fn pass_over(&self, relay: &dyn Relay) -> Result<RelayReport, ErrorCode> {
            self.pass_with(relay, &self.mailer)
        }

        fn pass_with(
            &self,
            relay: &dyn Relay,
            mailer: &dyn Mailer,
        ) -> Result<RelayReport, ErrorCode> {
            self.pass_after(relay, mailer, &mut Turns::default())
        }

        /// A pass that goes on from what each realm had of its part.
        fn pass_after(
            &self,
            relay: &dyn Relay,
            mailer: &dyn Mailer,
            turns: &mut Turns,
        ) -> Result<RelayReport, ErrorCode> {
            let pass = run_relay_pass(&self.app, relay, Some(mailer), self.bounds(), turns);
            complete(pass).map_err(|failure| failure.code)
        }

        /// Writes a mail for each letter, `c` a code and `n` a notice, and tells
        /// who left by the end of a pass, in their order.
        fn send_mails(&self, relay: Option<&dyn Relay>, turns: &mut Turns, mails: &str) -> String {
            for mail in mails.chars() {
                match mail {
                    'c' => self.enqueue("c@example.org"),
                    _ => self.notify("n@example.org"),
                }
            }
            let relay = relay.unwrap_or(self.outbox.as_ref());
            self.pass_after(relay, &self.mailer, turns).expect("a pass");
            let handed = self.mailer.read_handed();
            handed.iter().map(|mail| &mail.to.as_str()[..1]).collect()
        }

        fn advance(&self, seconds: u64) {
            self.clock.advance(std::time::Duration::from_secs(seconds));
        }

        /// Whether a node that comes long after still finds a message: one
        /// removed is told from one that only waits.
        fn holds_a_message(&self) -> bool {
            self.advance(86_400);
            !complete(self.outbox.remove_expired_messages(10))
                .expect("an answer")
                .is_empty()
        }
    }

    const IDLE: RelayReport = RelayReport {
        sent: 0,
        delayed: 0,
        given_back: 0,
        given_up: 0,
        expired: 0,
        lost: 0,
        end: PassEnd::NothingDue,
    };
    const SENT: RelayReport = RelayReport { sent: 1, ..IDLE };
    const DELAYED: RelayReport = RelayReport { delayed: 1, ..IDLE };
    const GIVEN_UP: RelayReport = RelayReport {
        given_up: 1,
        ..IDLE
    };
    const EXPIRED: RelayReport = RelayReport { expired: 1, ..IDLE };
    const GIVEN_BACK: RelayReport = RelayReport {
        given_back: 1,
        ..IDLE
    };

    #[test]
    fn what_waits_is_sent_once_each_as_it_was_written() {
        let scene = Scene::start();
        assert_eq!(scene.pass(), IDLE);
        scene.enqueue("ada@example.org");
        scene.enqueue("bob@example.org");
        let written_at = scene.app.now();
        scene.advance(5);

        assert_eq!(scene.pass(), RelayReport { sent: 2, ..IDLE });
        assert_eq!(scene.pass(), IDLE, "sent once");

        let handed = scene.mailer.read_handed();
        let told: Vec<(&str, &str, &str)> = handed
            .iter()
            .map(|mail| (mail.to.as_str(), mail.subject.as_str(), mail.body.text()))
            .collect();
        assert_eq!(
            told,
            [
                ("ada@example.org", "A subject", "A code"),
                ("bob@example.org", "A subject", "A code")
            ]
        );
        assert_eq!(handed[0].created_at, written_at);
        assert_ne!(handed[0].id, handed[1].id);
        assert!(!scene.holds_a_message());
    }

    /// A code expires within the fourth wait; a notice outlives them all.
    #[test]
    fn a_message_put_off_is_tried_again_the_same_after_each_wait_then_given_up() {
        put_off_message(Scene::enqueue, &[30, 120], 300);
        let waits = [30, 120, 300, 1_800, 3_600, 7_200, 14_400];
        put_off_message(Scene::notify, &waits, 28_800);
    }

    fn put_off_message(write: fn(&Scene, &str), waits: &[u64], last: u64) {
        let scene = Scene::start();
        write(&scene, "ada@example.org");
        for _ in 0..waits.len() + 2 {
            scene.mailer.answer_next(Err(PUT_OFF));
        }

        assert_eq!(scene.pass(), DELAYED, "at once");
        for wait in waits {
            scene.advance(wait - 1);
            assert_eq!(scene.pass(), IDLE, "not before {wait} s");
            scene.advance(1);
            assert_eq!(scene.pass(), DELAYED, "{wait} s later");
        }
        scene.advance(last - 1);
        assert_eq!(scene.pass(), IDLE, "not before {last} s");
        scene.advance(1);
        assert_eq!(scene.pass(), GIVEN_UP, "tried as often as it may be");

        let handed = scene.mailer.read_handed();
        assert_eq!(handed.len(), waits.len() + 2);
        assert!(
            handed
                .iter()
                .all(|mail| mail.id == handed[0].id && mail.created_at == handed[0].created_at),
            "one message, whatever the attempt"
        );
        assert!(!scene.holds_a_message(), "it left the outbox");
    }

    #[test]
    fn a_message_refused_for_good_is_not_tried_again() {
        for refusal in [REFUSED, DeliveryFailure::Unwritable] {
            let scene = Scene::start();
            scene.enqueue("ada@example.org");
            scene.mailer.answer_next(Err(refusal));

            assert_eq!(scene.pass(), GIVEN_UP);

            assert_eq!(scene.mailer.read_handed().len(), 1);
            assert!(!scene.holds_a_message());
        }
    }

    #[test]
    fn no_attempt_starts_once_the_message_expired_nor_waits_to() {
        // A first attempt made nine minutes and a half late: the next would
        // start as the message expires.
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        scene.advance(570);
        scene.mailer.answer_next(Err(PUT_OFF));
        assert_eq!(scene.pass(), GIVEN_UP, "no time is left");
        assert!(!scene.holds_a_message());

        // A second before that, it has the time of one more.
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        scene.advance(569);
        scene.mailer.answer_next(Err(PUT_OFF));
        assert_eq!(scene.pass(), DELAYED);

        // Never tried in time: it is removed, and handed to nobody.
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        scene.advance(600);
        assert_eq!(scene.pass(), EXPIRED);
        assert!(scene.mailer.read_handed().is_empty());
        assert!(!scene.holds_a_message());
    }

    #[test]
    fn without_a_mailer_nothing_is_claimed_and_what_expired_still_goes() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        let pass = || {
            let mut turns = Turns::default();
            let outbox = scene.outbox.as_ref();
            complete(run_relay_pass(
                &scene.app,
                outbox,
                None,
                scene.bounds(),
                &mut turns,
            ))
        };

        assert_eq!(pass(), Ok(IDLE));
        assert_eq!(scene.pass(), SENT, "left to a node that sends mail");
        scene.enqueue("ada@example.org");
        scene.advance(600);
        assert_eq!(pass(), Ok(EXPIRED));
        assert!(!scene.holds_a_message());
    }

    /// Wherever it went wrong, another node may open it and read it.
    #[test]
    fn a_message_that_does_not_open_or_does_not_read_is_given_back_and_only_its_expiry_removes_it()
    {
        let scene = Scene::start();
        let (tenant, realm) = (
            scene.scope.tenant().as_uuid(),
            scene.scope.realm().as_uuid(),
        );
        let key = complete(scene.outbox.read_data_key(tenant, realm, 1))
            .expect("an answer")
            .expect("a data key");
        let seal = |row: Uuid, purpose: &'static str, content: &str| {
            let place = SealPlace {
                tenant,
                realm,
                purpose,
                row,
            };
            let content = Secret::new(content.as_bytes().to_vec());
            scene
                .app
                .sealer
                .seal(&key, &place, &content)
                .expect("a seal")
        };
        let readable = r#"{"to":"ada@example.org","subject":"s","text":"t"}"#;
        let one_more = r#"{"to":"ada@example.org","subject":"s","text":"t","cc":"x"}"#;
        let two_addresses = r#"{"to":"ada@example.org,eve@example.org","subject":"s","text":"t"}"#;
        let (row, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        for sealed in [
            b"not sealed".to_vec(),
            seal(other, "outbox-message", readable),
            seal(row, "totp-secret", readable),
            seal(row, "outbox-message", "not json"),
            seal(row, "outbox-message", one_more),
            seal(row, "outbox-message", two_addresses),
        ] {
            scene.plant(row, sealed);
            for _ in 0..20 {
                assert_eq!(
                    scene.pass(),
                    GIVEN_BACK,
                    "once in a pass, and at once again"
                );
            }
            scene.advance(599);
            assert_eq!(scene.pass(), GIVEN_BACK, "to its last moment");
            scene.advance(1);
            assert_eq!(scene.pass(), EXPIRED);
        }
        assert!(scene.mailer.read_handed().is_empty());
        scene.plant(row, seal(row, "outbox-message", readable));
        assert_eq!(scene.pass(), SENT, "the same, sealed where it is stored");
    }

    /// A node that reads no key, or the wrong one, takes nothing from the
    /// others: the attempts it made count for none, and the next node sends.
    #[test]
    fn a_message_one_node_does_not_open_is_sent_by_another_as_if_untried() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        let blind = Steered {
            keys: Keys::None,
            ..Steered::over(&scene, Ok(Settled::Written))
        };
        for _ in 0..5 {
            assert_eq!(scene.pass_over(&blind), Ok(GIVEN_BACK));
        }

        scene.mailer.answer_next(Err(PUT_OFF));
        assert_eq!(scene.pass(), DELAYED, "its first attempt");
        scene.advance(30);
        assert_eq!(scene.pass(), SENT);
    }

    /// A message opens under the generation its header names, each read once
    /// a pass. One sealed under a generation the realm does not hold does not
    /// open; a header that names no generation a realm may hold reads none.
    #[test]
    fn a_message_opens_under_the_generation_its_header_names() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        complete(hold_data_key(&scene.app, scene.scope, 2));
        scene.enqueue("bob@example.org");
        let relay = Steered::over(&scene, Ok(Settled::Written));
        assert_eq!(scene.pass_over(&relay), Ok(RelayReport { sent: 2, ..IDLE }));
        assert_eq!(relay.keys_read.load(Ordering::Relaxed), 2);

        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        complete(hold_data_key(&scene.app, scene.scope, 2));
        scene
            .outbox
            .remove_data_key(scene.scope.realm().as_uuid(), 1);
        let relay = Steered::over(&scene, Ok(Settled::Written));
        assert_eq!(scene.pass_over(&relay), Ok(GIVEN_BACK));
        assert_eq!(relay.keys_read.load(Ordering::Relaxed), 1);

        for named in [0, 1_001, 4_000_000_000] {
            let scene = Scene::start();
            let (tenant, realm) = (
                scene.scope.tenant().as_uuid(),
                scene.scope.realm().as_uuid(),
            );
            let key = complete(scene.outbox.read_data_key(tenant, realm, 1));
            let row = Uuid::from_u128(1);
            let place = SealPlace {
                tenant,
                realm,
                purpose: "outbox-message",
                row,
            };
            let readable = br#"{"to":"ada@example.org","subject":"s","text":"t"}"#.to_vec();
            let sealed = scene.app.sealer.seal(
                &key.expect("an answer").expect("a data key"),
                &place,
                &Secret::new(readable),
            );
            scene.plant(row, forge_generation(&sealed.expect("a seal"), named));
            let relay = Steered::over(&scene, Ok(Settled::Written));
            assert_eq!(scene.pass_over(&relay), Ok(GIVEN_BACK), "{named}");
            assert_eq!(relay.keys_read.load(Ordering::Relaxed), 0, "{named}");
        }
    }

    /// Every message would fare as the first: one is tried, at no cost for it.
    #[test]
    fn a_relay_that_does_not_answer_ends_the_pass_and_costs_no_message_an_attempt() {
        let steps = [
            DeliveryStep::Connection,
            DeliveryStep::Upgrade,
            DeliveryStep::Greeting,
            DeliveryStep::Hello,
            DeliveryStep::Authentication,
            DeliveryStep::Sender,
        ];
        for step in steps {
            let scene = Scene::start();
            for address in ["ada@example.org", "bob@example.org", "eve@example.org"] {
                scene.enqueue(address);
            }
            let refused = DeliveryFailure::Refused { step, code: 554 };
            let down = RelayReport {
                end: PassEnd::RelayDown,
                ..GIVEN_BACK
            };
            for _ in 0..9 {
                let tried = scene.mailer.read_handed().len();
                scene.mailer.answer_next(Err(refused));
                assert_eq!(scene.pass(), down, "{step}");
                let tried = scene.mailer.read_handed().len() - tried;
                assert_eq!(tried, 1, "{step}");
            }
            // Each had its three turns: what was given back comes behind.
            let handed = scene.mailer.read_handed();
            for pair in handed.windows(2) {
                assert_ne!(pair[0].id, pair[1].id, "{step}");
            }

            // The relay is back: each has every attempt of its own left.
            for _ in 0..3 {
                scene.mailer.answer_next(Err(PUT_OFF));
            }
            assert_eq!(scene.pass(), RelayReport { delayed: 3, ..IDLE });
            scene.advance(30);
            assert_eq!(scene.pass(), RelayReport { sent: 3, ..IDLE }, "{step}");
        }
    }

    #[test]
    fn a_failure_that_is_of_one_message_leaves_the_pass_to_the_others() {
        for (failure, left) in [
            (PUT_OFF, DELAYED),
            (REFUSED, GIVEN_UP),
            (DeliveryFailure::Abandoned, DELAYED),
            (
                DeliveryFailure::Link {
                    step: DeliveryStep::Recipient,
                    kind: ErrorKind::TimedOut,
                },
                DELAYED,
            ),
        ] {
            let scene = Scene::start();
            scene.enqueue("ada@example.org");
            scene.enqueue("bob@example.org");
            scene.mailer.answer_next(Err(failure));

            assert_eq!(scene.pass(), RelayReport { sent: 1, ..left }, "{failure}");
        }
    }

    #[test]
    fn what_expired_goes_by_whole_batches_before_anything_is_claimed() {
        let scene = Scene::start();
        for number in 0..2_500 {
            scene.plant(Uuid::from_u128(number), b"sealed".to_vec());
        }
        scene.advance(600);
        scene.enqueue("ada@example.org");
        let relay = Steered::over(&scene, Ok(Settled::Written));

        // A pass out of time removes a batch, and claims nothing.
        let out_of_time = PassBounds {
            budget: std::time::Duration::ZERO,
            stopping: &scene.stopping,
        };
        let mut turns = Turns::default();
        let pass = run_relay_pass(
            &scene.app,
            &relay,
            Some(&scene.mailer),
            out_of_time,
            &mut turns,
        );
        let report = complete(pass).expect("a pass");
        assert_eq!(
            report,
            RelayReport {
                expired: 1_000,
                end: PassEnd::BudgetSpent,
                ..IDLE
            }
        );
        assert!(scene.mailer.read_handed().is_empty());

        let report = scene.pass_over(&relay);
        assert_eq!(
            report,
            Ok(RelayReport {
                expired: 1_500,
                ..SENT
            })
        );
        let batches = relay.batches.lock().expect("the batches");
        assert_eq!(*batches, [(1_000, 1_000), (1_000, 1_000), (1_000, 500)]);
    }

    /// Takes its time with each message, and raises the flag of a node that
    /// stops when it is told to.
    struct Unhurried<'a> {
        takes: std::time::Duration,
        stops: Option<&'a AtomicBool>,
        handed: RecordingMailer,
    }

    #[async_trait]
    impl Mailer for Unhurried<'_> {
        fn budget(&self) -> std::time::Duration {
            BUDGET
        }

        async fn send_mail(&self, mail: Mail) -> Result<(), DeliveryFailure> {
            std::thread::sleep(self.takes);
            if let Some(stops) = self.stops {
                stops.store(true, Ordering::Relaxed);
            }
            self.handed.send_mail(mail).await
        }
    }

    #[test]
    fn a_pass_out_of_time_claims_no_more_and_leaves_the_rest_to_the_next() {
        let scene = Scene::start();
        for _ in 0..50 {
            scene.enqueue("ada@example.org");
        }
        // All of them would take five times what the pass is given.
        let slow = Unhurried {
            takes: std::time::Duration::from_millis(100),
            stops: None,
            handed: RecordingMailer::default(),
        };
        let bounds = PassBounds {
            budget: std::time::Duration::from_secs(1),
            stopping: &scene.stopping,
        };
        let mut turns = Turns::default();

        let outbox = scene.outbox.as_ref();
        let pass = run_relay_pass(&scene.app, outbox, Some(&slow), bounds, &mut turns);
        let report = complete(pass).expect("a pass");

        assert_eq!(report.end, PassEnd::BudgetSpent);
        assert!((1..50).contains(&report.sent), "{report:?}");
        assert_eq!(scene.pass().sent, 50 - report.sent);
    }

    #[test]
    fn a_node_that_stops_finishes_the_message_it_is_sending_and_claims_no_other() {
        let scene = Scene::start();
        for _ in 0..3 {
            scene.enqueue("ada@example.org");
        }
        let stopped = Unhurried {
            takes: std::time::Duration::ZERO,
            stops: Some(&scene.stopping),
            handed: RecordingMailer::default(),
        };
        let stopping = RelayReport {
            end: PassEnd::NodeStopping,
            ..IDLE
        };

        let report = scene.pass_with(scene.outbox.as_ref(), &stopped);
        assert_eq!(
            report,
            Ok(RelayReport {
                sent: 1,
                ..stopping
            })
        );
        assert_eq!(
            scene.pass(),
            stopping,
            "a pass that starts then claims none"
        );
        assert_eq!(stopped.handed.read_handed().len(), 1);

        scene.stopping.store(false, Ordering::Relaxed);
        assert_eq!(scene.pass(), RelayReport { sent: 2, ..IDLE });
    }

    /// A realm that fills the outbox comes first, by its rows: the others
    /// wait for its part, and no longer.
    #[test]
    fn a_realm_that_fills_the_outbox_holds_up_no_other_for_longer_than_its_part() {
        let scene = Scene::start();
        let [globex, initech] =
            ["globex", "initech"].map(|name| complete(create_realm(&scene.app, name)));
        for _ in 0..25 {
            scene.enqueue("flood@example.org");
            scene.advance(1);
        }
        for number in 0..12 {
            scene.enqueue_in(globex, &format!("globex-{number}@example.org"));
        }
        scene.enqueue_in(initech, "initech@example.org");

        let report = scene.pass();

        assert_eq!(report, RelayReport { sent: 38, ..IDLE });
        let handed = scene.mailer.read_handed();
        let told: Vec<&str> = handed
            .iter()
            .map(|mail| {
                mail.to
                    .as_str()
                    .split(['-', '@'])
                    .next()
                    .unwrap_or_default()
            })
            .collect();
        let in_turn = [
            ("flood", 10),
            ("globex", 10),
            ("initech", 1),
            // Each had its part: each is given another.
            ("flood", 10),
            ("globex", 2),
            ("flood", 5),
        ];
        let expected: Vec<&str> = in_turn
            .iter()
            .flat_map(|(realm, messages)| std::iter::repeat_n(*realm, *messages))
            .collect();
        assert_eq!(told, expected);
    }

    /// As many realms, each with as many messages of whatever `write` makes
    /// of them, and one after them with a message that is sent.
    fn fill_realms(scene: &Scene, realms: u32, messages: u32, write: impl Fn(RealmScope)) {
        for number in 0..realms {
            let scope = complete(create_realm(&scene.app, &format!("full-{number}")));
            for _ in 0..messages {
                write(scope);
            }
            scene.advance(1);
        }
        let last = complete(create_realm(&scene.app, "last"));
        scene.enqueue_in(last, "last@example.org");
    }

    /// Where in what was handed over the message of the last realm came.
    fn find_last(scene: &Scene) -> Option<usize> {
        let handed = scene.mailer.read_handed();
        handed
            .iter()
            .position(|mail| mail.to.as_str() == "last@example.org")
    }

    #[test]
    fn what_a_node_does_not_open_costs_it_one_claim_for_each_realm_and_keeps_nobody_waiting() {
        let scene = Scene::start();
        fill_realms(&scene, 12, 50, |scope| {
            scene.plant_in(
                scope,
                mint_id(&scene.app).expect("an identifier"),
                None,
                b"not sealed".to_vec(),
            );
        });

        let report = scene.pass();

        assert_eq!(
            report,
            RelayReport {
                given_back: 12,
                ..SENT
            }
        );
        assert_eq!(find_last(&scene), Some(0));
    }

    /// Past as many realms as a pass claims messages, the next goes on with
    /// those that had no turn.
    #[test]
    fn realms_a_node_does_not_open_are_gone_through_a_pass_after_the_other() {
        let scene = Scene::start();
        fill_realms(&scene, 150, 2, |scope| {
            scene.plant_in(
                scope,
                mint_id(&scene.app).expect("an identifier"),
                None,
                b"not sealed".to_vec(),
            );
        });
        let mut turns = Turns::default();
        let outbox = scene.outbox.as_ref();

        let first = scene.pass_after(outbox, &scene.mailer, &mut turns);
        assert_eq!(
            first,
            Ok(RelayReport {
                given_back: 100,
                end: PassEnd::MessagesSpent,
                ..IDLE
            })
        );
        let second = scene.pass_after(outbox, &scene.mailer, &mut turns);
        let second = second.expect("a pass");
        assert_eq!(find_last(&scene), Some(0), "{second:?}");
        assert_eq!(second.sent, 1);
    }

    /// Ten realms as full as they like have a hundred messages for their
    /// parts, as many as a pass: the eleventh comes first in the next, which
    /// follows at once.
    #[test]
    fn realms_that_fill_the_outbox_leave_the_next_pass_to_those_that_had_no_turn() {
        let scene = Scene::start();
        fill_realms(&scene, 10, 40, |scope| {
            scene.enqueue_in(scope, "full@example.org");
        });
        let mut turns = Turns::default();
        let outbox = scene.outbox.as_ref();

        for _ in 0..2 {
            let report = scene.pass_after(outbox, &scene.mailer, &mut turns);
            let full = RelayReport {
                sent: 100,
                end: PassEnd::MessagesSpent,
                ..IDLE
            };
            assert_eq!(report, Ok(full));
        }

        assert_eq!(find_last(&scene), Some(100));
        // Every realm had its part again since, and no more than that.
        let handed = scene.mailer.read_handed();
        assert_eq!(handed.len(), 200);
    }

    /// What a node keeps `claims` after one that asked for a notice first, once
    /// a message of `share` took `millis` to send.
    fn start_turns(claims: u32, share: Share, millis: u64) -> Turns {
        let mut turns = Turns::default();
        let took = std::time::Duration::from_millis(millis);
        turns.record(share, Uuid::nil(), took);
        turns.claims = claims;
        turns
    }

    #[test]
    fn one_message_in_five_is_a_notice_whatever_waits_of_either_share() {
        let mails = "n".repeat(300) + &"c".repeat(300);
        for (claims, before) in (0..5).zip(0..) {
            let mut turns = start_turns(claims, Share::Codes, 0);
            let order = &"ccccn".repeat(21)[before..before + 100];
            assert_eq!(Scene::start().send_mails(None, &mut turns, &mails), order);
        }
    }

    #[test]
    fn a_realm_that_fills_the_notices_holds_up_those_of_no_other() {
        let scene = Scene::start();
        let notify = |scope| scene.notify_in(scope, "full@example.org");
        fill_realms(&scene, 1, 30, notify);
        scene.notify("other@example.org");

        let order = scene.send_mails(None, &mut Turns::default(), "");
        assert_eq!(&order[..12], "lffffffffffo", "behind a code and a part");
    }

    #[test]
    fn a_share_ahead_in_time_lets_every_message_of_the_other_go_first() {
        for (ahead, millis, mails, order) in [
            (Share::Notices, 6_000, "nnncccccccccccc", "ccccccccccccnnn"),
            (Share::Codes, 30_000, "cccnnnnnnnnnnnn", "nnnnnnnnnnnnccc"),
        ] {
            let mut turns = start_turns(4, ahead, millis);
            assert_eq!(Scene::start().send_mails(None, &mut turns, mails), order);
        }
    }

    #[test]
    fn a_share_keeps_its_turn_until_it_is_more_than_five_seconds_ahead() {
        let first = |claims, ahead, millis| start_turns(claims, ahead, millis).take()[0];
        assert_eq!(first(4, Share::Notices, 5_000), Share::Notices);
        assert_eq!(first(4, Share::Notices, 5_001), Share::Codes);
        assert_eq!(first(0, Share::Codes, 20_000), Share::Codes);
        assert_eq!(first(0, Share::Codes, 20_001), Share::Notices);
    }

    #[test]
    fn a_share_found_empty_loses_what_it_is_owed_and_not_what_it_owes() {
        let left = |ahead, millis, empty| {
            let mut turns = start_turns(0, ahead, millis);
            turns.forget_owed(empty);
            turns.notices_ahead.whole_milliseconds()
        };
        assert_eq!(left(Share::Notices, 4_500, Share::Notices), 4_500);
        assert_eq!(left(Share::Notices, 4_500, Share::Codes), 0);
        assert_eq!(left(Share::Codes, 18_000, Share::Codes), -4_500);
        assert_eq!(left(Share::Codes, 18_000, Share::Notices), 0);
    }

    /// Whichever of the two is asked first.
    #[test]
    fn slow_notices_sent_while_no_code_waits_cost_the_next_ones_no_turn() {
        for (claims, order) in [(0, "cccncc"), (4, "ccccnc")] {
            let (scene, mut turns) = (Scene::start(), start_turns(claims, Share::Notices, 4_900));
            assert_eq!(scene.send_mails(None, &mut turns, ""), "");
            turns.notices_ahead += Duration::milliseconds(4_900);
            assert_eq!(scene.send_mails(None, &mut turns, "cccccn"), order);
        }
    }

    #[test]
    fn notices_are_not_owed_the_time_none_of_them_can_be_claimed() {
        let (scene, mut turns) = (Scene::start(), start_turns(0, Share::Codes, 30_000));
        let relay = Steered::failing(&scene, Some(Share::Notices));

        assert_eq!(scene.send_mails(Some(&relay), &mut turns, "cccn"), "ccc");
        assert_eq!(scene.send_mails(None, &mut turns, "cccn"), "cccncccn");
    }

    /// Eight realms had their part of codes, and one its part of notices: the
    /// code the latter asks for next comes just behind the last, asked for
    /// before it by a realm that had no turn.
    #[test]
    fn a_realm_that_had_its_part_of_notices_has_the_whole_of_its_part_of_codes() {
        let scene = Scene::start();
        fill_realms(&scene, 8, 20, |scope| {
            scene.enqueue_in(scope, "full@example.org");
        });
        let mut turns = Turns::default();
        let first = scene.send_mails(None, &mut turns, &"n".repeat(20));
        assert_eq!(first.len(), 100);
        scene.advance(1);

        let order = scene.send_mails(None, &mut turns, "c");

        assert_eq!(order.len(), 182);
        assert_eq!(&order[100..102], "lc");
    }

    /// Not even one of its own realm, set aside for its notices alone.
    #[test]
    fn a_notice_that_cannot_be_read_or_claimed_holds_up_no_code() {
        for (claims, failing) in (0..5).flat_map(|claims| [(claims, false), (claims, true)]) {
            let scene = Scene::start();
            let (notice, sealed) = (Some(MailPurpose::SecurityNotice), b"not sealed".to_vec());
            scene.plant_in(scene.scope, Uuid::from_u128(1), notice, sealed);
            let relay = Steered::failing(&scene, failing.then_some(Share::Notices));
            let (mut turns, codes) = (start_turns(claims, Share::Codes, 0), "c".repeat(60));

            let order = scene.send_mails(Some(&relay), &mut turns, &codes);

            assert_eq!(order, codes, "{claims}, {failing}");
            let claimed = relay.claims.lock().expect("the claims");
            let asked = claimed.iter().filter(|(share, _)| *share == Share::Notices);
            assert!(!failing || asked.count() == 1, "one a pass: {claims}");
        }
    }

    /// The turn of a notice comes all the same, a pass after the other.
    #[test]
    fn a_code_that_cannot_be_claimed_ends_the_pass() {
        let scene = Scene::start();
        scene.notify("ada@example.org");
        let relay = Steered::failing(&scene, Some(Share::Codes));
        let mut turns = start_turns(3, Share::Notices, 6_000);

        for sent in [0, 1] {
            let passed = scene.pass_after(&relay, &scene.mailer, &mut turns);
            assert_eq!(passed, Err(ErrorCode::Internal));
            assert_eq!(scene.mailer.read_handed().len(), sent);
        }
    }

    /// An address the relay takes long to answer holds one send up, not the
    /// part of a realm.
    #[test]
    fn a_realm_whose_messages_are_slow_leaves_the_next_to_the_others() {
        let scene = Scene::start();
        for _ in 0..3 {
            scene.enqueue("slow@example.org");
        }
        scene.advance(1);
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.enqueue_in(globex, "globex@example.org");
        scene.notify("notice@example.org");
        let slow = Unhurried {
            takes: std::time::Duration::from_millis(20),
            stops: None,
            handed: RecordingMailer::default(),
        };
        // Its part is nearly spent, and so is what the codes may be ahead by.
        let realm = scene.scope.realm().as_uuid();
        let mut turns = start_turns(0, Share::Codes, 19_999);
        let nearly_all = std::time::Duration::from_millis(4_990);
        turns.codes.record(realm, nearly_all);

        let report = scene.pass_after(scene.outbox.as_ref(), &slow, &mut turns);

        assert_eq!(report.map(|report| report.sent), Ok(5));
        let handed = slow.handed.read_handed();
        let handed: String = handed.iter().map(|mail| &mail.to.as_str()[..1]).collect();
        assert_eq!(handed, "sngss", "a slow code, a notice, a code of globex");
    }

    #[test]
    fn the_part_of_a_realm_is_ten_messages_or_five_seconds_whichever_comes_first() {
        let realm = Uuid::from_u128(7);
        let spent_after = |messages: u32, each: u64| {
            let mut parts = Parts::default();
            for _ in 0..messages {
                parts.record(realm, std::time::Duration::from_millis(each));
            }
            !parts.list_spent().is_empty()
        };

        assert!(!spent_after(9, 0));
        assert!(spent_after(10, 0));
        assert!(!spent_after(4, 1_249));
        assert!(spent_after(4, 1_250));
        assert!(spent_after(1, 5_000));
        assert!(!spent_after(1, 4_999));
        let mut parts = Parts::default();
        parts.spend(realm);
        assert_eq!(parts.list_spent(), [realm], "whatever it had");
    }

    /// Its realm has no part in the relay being down.
    #[test]
    fn a_relay_that_does_not_answer_costs_no_realm_of_its_part() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        let mut turns = Turns::default();
        for _ in 0..20 {
            scene.mailer.answer_next(Err(DOWN));
            let outbox = scene.outbox.as_ref();
            let report = scene.pass_after(outbox, &scene.mailer, &mut turns);
            assert_eq!(report.map(|report| report.end), Ok(PassEnd::RelayDown));
        }

        assert!(turns.codes.list_spent().is_empty());
    }

    /// Whatever the key of one realm holds, the messages of the others leave
    /// in the same pass.
    #[test]
    fn a_key_that_cannot_be_read_keeps_the_messages_of_its_realm_and_of_no_other() {
        let scene = Scene::start();
        for _ in 0..40 {
            scene.enqueue("ada@example.org");
        }
        scene.advance(1);
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.enqueue_in(globex, "globex@example.org");
        let relay = Steered {
            keys: Keys::Failing(scene.scope.realm().as_uuid()),
            ..Steered::over(&scene, Ok(Settled::Written))
        };

        for pass in 0..3 {
            let sent = u32::from(pass == 0);
            let report = RelayReport {
                given_back: 1,
                sent,
                ..IDLE
            };
            assert_eq!(scene.pass_over(&relay), Ok(report), "pass {pass}");
        }
        let handed = scene.mailer.read_handed();
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].to.as_str(), "globex@example.org");
        assert_eq!(scene.pass().sent, 40, "another node reads it");
    }

    /// A realm this node does not open is not come back to because the
    /// others had their parts.
    #[test]
    fn a_realm_a_node_does_not_open_is_claimed_once_in_a_pass_however_often_parts_are_given() {
        let scene = Scene::start();
        for _ in 0..30 {
            scene.enqueue("ada@example.org");
        }
        let globex = complete(create_realm(&scene.app, "globex"));
        for _ in 0..5 {
            let id = mint_id(&scene.app).expect("an identifier");
            scene.plant_in(globex, id, None, b"not sealed".to_vec());
        }

        let report = RelayReport {
            sent: 30,
            given_back: 1,
            ..IDLE
        };
        assert_eq!(scene.pass(), report);
    }

    #[test]
    fn a_row_the_storage_cannot_decode_stops_no_pass() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        let relay = Steered {
            undecodable: AtomicUsize::new(3),
            ..Steered::over(&scene, Ok(Settled::Written))
        };

        assert_eq!(scene.pass_over(&relay), Ok(SENT));
    }

    /// The data keys a relay a test steers finds.
    enum Keys {
        Stored,
        None,
        /// Those of every realm but one, whose own cannot be read.
        Failing(Uuid),
    }

    /// A relay beside the one a test steers: it counts what it is asked, and
    /// answers the claims and the settlements as it is told.
    struct Steered {
        outbox: Arc<MemoryStorage>,
        keys: Keys,
        keys_read: AtomicUsize,
        claims: std::sync::Mutex<Vec<(Share, Claim)>>,
        /// The share whose every claim fails.
        failing: Option<Share>,
        /// How many claims find a row that cannot be decoded, at first.
        undecodable: AtomicUsize,
        settlements: Result<Settled, StorageError>,
        /// Of each removal, what it was asked and what it removed.
        batches: std::sync::Mutex<Vec<(u32, usize)>>,
    }

    impl Steered {
        fn over(scene: &Scene, settlements: Result<Settled, StorageError>) -> Self {
            Self {
                outbox: Arc::clone(&scene.outbox),
                keys: Keys::Stored,
                keys_read: AtomicUsize::new(0),
                claims: std::sync::Mutex::default(),
                failing: None,
                undecodable: AtomicUsize::new(0),
                settlements,
                batches: std::sync::Mutex::default(),
            }
        }

        fn failing(scene: &Scene, failing: Option<Share>) -> Self {
            Self {
                failing,
                ..Self::over(scene, Ok(Settled::Written))
            }
        }
    }

    #[async_trait]
    impl Relay for Steered {
        async fn claim_message(
            &self,
            share: Share,
            claim: &Claim,
        ) -> Result<Claimed, StorageError> {
            let asked = (share, claim.clone());
            self.claims.lock().expect("the claims").push(asked);
            if self.failing == Some(share) {
                return Err(StorageError::Failed);
            }
            let undecodable = self.undecodable.load(Ordering::Relaxed);
            if undecodable > 0 {
                self.undecodable.store(undecodable - 1, Ordering::Relaxed);
                return Ok(Claimed::Undecodable);
            }
            self.outbox.claim_message(share, claim).await
        }

        async fn settle_message(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
        ) -> Result<Settled, StorageError> {
            match self.settlements {
                Ok(Settled::Written) => self.outbox.settle_message(claimed, settlement).await,
                other => other,
            }
        }

        async fn remove_expired_messages(
            &self,
            most: u32,
        ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError> {
            let removed = self.outbox.remove_expired_messages(most).await?;
            let mut batches = self.batches.lock().expect("the batches");
            batches.push((most, removed.len()));
            Ok(removed)
        }

        async fn read_data_key(
            &self,
            tenant: Uuid,
            realm: Uuid,
            generation: u32,
        ) -> Result<Option<WrappedDataKey>, StorageError> {
            self.keys_read.fetch_add(1, Ordering::Relaxed);
            match self.keys {
                Keys::None => Ok(None),
                Keys::Failing(failing) if failing == realm => Err(StorageError::Failed),
                Keys::Stored | Keys::Failing(_) => {
                    self.outbox.read_data_key(tenant, realm, generation).await
                }
            }
        }
    }

    #[test]
    fn a_pass_reads_the_key_of_a_realm_once_and_claims_each_message_for_longer_than_it_may_take() {
        let scene = Scene::start();
        for _ in 0..3 {
            scene.enqueue("ada@example.org");
        }
        let relay = Steered::over(&scene, Ok(Settled::Written));

        let report = scene.pass_over(&relay);

        assert_eq!(report, Ok(RelayReport { sent: 3, ..IDLE }));
        assert_eq!(relay.keys_read.load(Ordering::Relaxed), 1);
        let claims = relay.claims.lock().expect("the claims");
        let mut tokens: Vec<Uuid> = claims.iter().map(|(_, claim)| claim.token).collect();
        tokens.sort_unstable();
        tokens.dedup();
        // Once the last is sent, each share is asked in vain.
        assert_eq!(tokens.len(), 5, "a token of its own for each claim");
        for (_, claim) in claims.iter() {
            assert!(
                claim.held_for >= Duration::seconds(30) + scene.mailer.budget(),
                "no other node takes what this one sends, nor what it settles"
            );
        }
    }

    /// A mailer that is given longer, as an operator may set it.
    struct Patient(RecordingMailer);

    #[async_trait]
    impl Mailer for Patient {
        fn budget(&self) -> std::time::Duration {
            std::time::Duration::from_mins(5)
        }

        async fn send_mail(&self, mail: Mail) -> Result<(), DeliveryFailure> {
            self.0.send_mail(mail).await
        }
    }

    #[test]
    fn a_claim_holds_for_longer_than_whatever_its_mailer_may_take() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        let relay = Steered::over(&scene, Ok(Settled::Written));
        let patient = Patient(RecordingMailer::default());

        let report = scene.pass_with(&relay, &patient);

        assert_eq!(report, Ok(SENT));
        let claims = relay.claims.lock().expect("the claims");
        assert!(
            claims
                .iter()
                .all(|(_, claim)| claim.held_for > Duration::minutes(5))
        );
    }

    #[test]
    fn a_claim_lost_before_its_settlement_is_said_and_counted_as_nothing_else() {
        for (answer, end) in [
            (Ok(()), PassEnd::NothingDue),
            (Err(PUT_OFF), PassEnd::NothingDue),
            (Err(REFUSED), PassEnd::NothingDue),
            (Err(DOWN), PassEnd::RelayDown),
        ] {
            let scene = Scene::start();
            scene.enqueue("ada@example.org");
            scene.mailer.answer_next(answer);
            let relay = Steered::over(&scene, Ok(Settled::ClaimLost));

            let report = scene.pass_over(&relay);

            let lost = RelayReport {
                lost: 1,
                end,
                ..IDLE
            };
            assert_eq!(report, Ok(lost), "{answer:?}");
        }
    }

    #[test]
    fn a_pass_whose_storage_fails_stops_there() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        scene.enqueue("bob@example.org");
        let down = StorageError::Unavailable(StorageUnavailable::Unreachable);
        let relay = Steered::over(&scene, Err(down));

        let failed = scene.pass_over(&relay);

        assert_eq!(failed, Err(ErrorCode::StorageUnavailable));
        assert_eq!(scene.mailer.read_handed().len(), 1);
        assert_eq!(
            scene.pass(),
            SENT,
            "the one it did not reach; the other is held"
        );
        scene.advance(180);
        assert_eq!(scene.pass(), SENT, "and goes once its claim ran out");
    }

    /// A mailer that takes longer than a claim holds, as a suspended machine
    /// would: meanwhile another node sends the message.
    struct Overtaken<'a> {
        scene: &'a Scene,
    }

    #[async_trait]
    impl Mailer for Overtaken<'_> {
        fn budget(&self) -> std::time::Duration {
            self.scene.mailer.budget()
        }

        async fn send_mail(&self, _mail: Mail) -> Result<(), DeliveryFailure> {
            self.scene.advance(181);
            let mut turns = Turns::default();
            let other = run_relay_pass(
                &self.scene.app,
                self.scene.outbox.as_ref(),
                Some(&self.scene.mailer),
                self.scene.bounds(),
                &mut turns,
            );
            assert_eq!(other.await, Ok(SENT), "the other node");
            Err(PUT_OFF)
        }
    }

    #[test]
    fn a_node_overtaken_while_it_sends_settles_nothing_of_what_the_other_did() {
        let scene = Scene::start();
        scene.enqueue("ada@example.org");
        let overtaken = Overtaken { scene: &scene };

        let report = scene.pass_with(scene.outbox.as_ref(), &overtaken);

        assert_eq!(report, Ok(RelayReport { lost: 1, ..IDLE }));
        assert!(!scene.holds_a_message(), "sent and settled by the other");
    }

    #[test]
    fn a_pass_sends_a_bounded_number_of_messages_and_says_that_others_may_be_due() {
        let scene = Scene::start();
        for _ in 0..101 {
            scene.enqueue("ada@example.org");
        }

        let full = RelayReport {
            sent: 100,
            end: PassEnd::MessagesSpent,
            ..IDLE
        };
        assert_eq!(scene.pass(), full);
        assert_eq!(scene.pass(), SENT);
    }
}

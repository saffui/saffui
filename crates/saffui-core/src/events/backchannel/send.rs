//! The pass that posts the notices of the outbox. It needs no mail relay, and
//! a client that does not answer is that client's fault alone: the pass goes
//! on to the next notice. What the node lacks, a resolver or the time to call
//! within its claim, gives a notice back uncounted.
//!
//! A notice is claimed only while a call that starts within [`START_GRACE`]
//! still ends before its row expires, and its call starts only while it ends
//! before the token expires by the clock of this node: nothing is posted
//! after that, as far as the clocks of the deployment agree. The grace and
//! the length of a call are read on a clock that never goes back.
//!
//! Two senders take the notices of clients an administrator made before
//! those of clients that registered themselves, one takes the notice due
//! longest whoever its client, and the sender of the quick lane those of
//! clients an administrator made alone: first of the clients its node heard
//! answer in time, then of those it never heard, never of one it heard
//! answer late.

use std::collections::hash_map::Entry;
use std::fmt;
use std::sync::atomic::Ordering;
use std::time::Instant;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::pace::NoticePaces;
use super::{
    ClaimedNotice, LogoutNotice, NoticeChoice, NoticeClaim, NoticeClaimed, NoticeClient,
    NoticeCrowds, NoticeLane, NoticeRelay,
};
use crate::app::App;
use crate::error::Failure;
use crate::events::locate_content;
use crate::events::relay::{
    Claim, ClaimedMessage, DataKeys, Parts, PassBounds, Settled, Settlement,
};
use crate::events::webhooks::turns::Lane;
use crate::ids::mint_id;
use crate::keys::generations::read_sealed_generation;
use crate::oidc::authorize::write_query_value;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::delivery::{CallFailure, CrowdKind, LogoutCaller, LogoutRequest};
use crate::secret::Secret;
use crate::tenancy::{RealmId, TenantId};

/// How long a claim may take to come back before its call starts. Past it the
/// notice is given back uncounted: its whole call would no longer be sure to
/// end before its claim runs out, nor before its row expires.
pub const START_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How much longer than its call a claim holds: the grace before the call,
/// and the settlement after it, which waits for its link no longer than the
/// relay is wired to (an assertion of the wiring holds the sum). Past it,
/// another node may post the notice again.
pub const CLAIM_MARGIN: std::time::Duration = std::time::Duration::from_secs(20);

/// How long after each failed attempt the next one waits, when a call after
/// the wait still ends before the token expires. Past the last, or past the
/// token, the notice is given up.
const RETRY_WAITS: [Duration; 3] = [
    Duration::seconds(5),
    Duration::seconds(15),
    Duration::seconds(45),
];

/// The most notices one pass claims.
const MOST_NOTICES_PER_PASS: u32 = 100;

/// How many notices one statement removes once no claim would take them. A
/// pass goes on as long as they come back full.
const EXPIRED_BATCH: u32 = 1_000;

const CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const USER_AGENT: &str = "saffui";

/// Why a notice was not taken, and may be by a later attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// The client answered with a fault of its own.
    Answered(u16),
    Unanswered(CallFailure),
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answered(status) => write!(formatter, "it answered {status}"),
            Self::Unanswered(failure) => write!(formatter, "{failure}"),
        }
    }
}

/// Why a notice is given back, through no fault of the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum GivenBack {
    #[error("it does not open under the keys this node reads")]
    Sealed,
    #[error("what it says cannot be read by this node")]
    Unreadable,
    #[error("its claim came back too late for a whole call")]
    Late,
    #[error("this node cannot call now: {0}")]
    NodeBusy(CallFailure),
    /// As many names of clients an administrator made of its realm, or of
    /// its tenant, are unanswered as may be: theirs wait for the next pass.
    #[error("this node asks as many names of its realm or its tenant as it may already")]
    Crowded(CrowdKind),
    /// The same, of clients that registered themselves, asked apart.
    #[error(
        "this node asks as many names of clients that registered themselves of its realm or its tenant as it may already"
    )]
    SelfRegisteredCrowded(CrowdKind),
}

/// What came of one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    /// The client took it, and is never posted it again.
    Taken(u16),
    /// The client refused it for good: it sent elsewhere, or refused the
    /// request itself.
    Refused(u16),
    Delayed(Duration, Fault),
    /// It was tried as often as it may be.
    TriedEnough(Fault),
    /// Its token would expire before a call ends, by the clock of this node.
    Expiring,
    GivenBack(GivenBack),
}

/// Why a pass of the notices went no further.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NoticePassEnd {
    #[default]
    NothingDue,
    /// It claimed as many notices as a pass may: others may be due.
    NoticesSpent,
    BudgetSpent,
    /// This node could not call: it asks as many names as it may already, or
    /// a claim came back too late.
    NodeBusy,
    NodeStopping,
}

/// What one pass of the notices did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoticeReport {
    pub taken: u32,
    pub refused: u32,
    /// Notices that wait for another attempt.
    pub delayed: u32,
    /// Notices given back, to this node later or to another.
    pub given_back: u32,
    /// Notices tried as often as they may be, or past their token.
    pub given_up: u32,
    /// Notices that no claim would take any more, removed unposted.
    pub expired: u32,
    /// Notices another node took meanwhile: what this one did of them stands.
    pub lost: u32,
    pub end: NoticePassEnd,
}

/// Who runs a pass: which notices it takes, and what its node knows of the
/// pace of their clients, which it adds to.
#[derive(Clone, Copy)]
pub struct NoticeSender<'a> {
    pub lane: NoticeLane,
    pub paces: &'a NoticePaces,
}

/// Runs one pass: what no claim would take is removed, then each notice due
/// is claimed, posted and settled, one at a time, each realm having its part
/// of `parts`. A sender of the quick lane takes only the notices of clients
/// an administrator made that its node knows as quick, then of those it does
/// not know.
///
/// # Errors
///
/// Returns the storage failure. What was settled before it stays settled.
pub async fn run_notice_pass(
    app: &App,
    relay: &dyn NoticeRelay,
    caller: &dyn LogoutCaller,
    sender: NoticeSender<'_>,
    bounds: PassBounds<'_>,
    parts: &mut Parts,
) -> Result<NoticeReport, Failure> {
    let started = Instant::now();
    let find_end = || {
        if bounds.stopping.load(Ordering::Relaxed) {
            Some(NoticePassEnd::NodeStopping)
        } else if started.elapsed() >= bounds.budget {
            Some(NoticePassEnd::BudgetSpent)
        } else {
            None
        }
    };
    let call = Duration::ZERO + caller.budget();
    // What a claim asks be left of a notice: a call that starts late within
    // its grace ends before it expires.
    let left = call + START_GRACE;
    let mut report = NoticeReport {
        expired: remove_expired(relay, left, &find_end).await?,
        ..NoticeReport::default()
    };
    // The realms this node does not open, and the realms and tenants with as
    // many names asked as may be: for the rest of the pass, none of their
    // notices is claimed, of the sort of client those names are of.
    let mut unopened = Vec::new();
    let mut crowded = NoticeCrowds::default();
    let mut keys = DataKeys::new();
    for _ in 0..MOST_NOTICES_PER_PASS {
        if let Some(end) = find_end() {
            report.end = end;
            return Ok(report);
        }
        let asked = app.clock.read_monotonic();
        let wanted = Wanted {
            left,
            held_for: call + CLAIM_MARGIN,
            choice: NoticeChoice::AdminsFirst,
            crowded: &crowded,
        };
        let claimed = match claim_for(app, relay, sender, wanted, parts, &unopened).await? {
            NoticeClaimed::Notice(claimed) => claimed,
            NoticeClaimed::Undecodable => continue,
            NoticeClaimed::Nothing => return Ok(report),
        };
        let key = find_notice_key(app, relay, &mut keys, &claimed).await;
        let (attempt, sending) =
            attempt_notice(app, caller, sender, asked, call, &claimed, key).await;
        settle_attempt(relay, left, &claimed, attempt, &mut report).await?;
        let (tenant, realm) = (claimed.message.tenant, claimed.message.realm);
        match attempt {
            Attempt::GivenBack(GivenBack::NodeBusy(_) | GivenBack::Late) => {
                report.end = NoticePassEnd::NodeBusy;
                return Ok(report);
            }
            Attempt::GivenBack(GivenBack::Sealed | GivenBack::Unreadable) => {
                parts.spend(realm);
                unopened.push(realm);
            }
            Attempt::GivenBack(GivenBack::Crowded(CrowdKind::Realm)) => crowded.realms.push(realm),
            Attempt::GivenBack(GivenBack::Crowded(CrowdKind::Tenant)) => {
                crowded.tenants.push(tenant);
            }
            Attempt::GivenBack(GivenBack::SelfRegisteredCrowded(CrowdKind::Realm)) => {
                crowded.self_registered_realms.push(realm);
            }
            Attempt::GivenBack(GivenBack::SelfRegisteredCrowded(CrowdKind::Tenant)) => {
                crowded.self_registered_tenants.push(tenant);
            }
            Attempt::Taken(_)
            | Attempt::Refused(_)
            | Attempt::Delayed(..)
            | Attempt::TriedEnough(_)
            | Attempt::Expiring => parts.record(realm, sending),
        }
    }
    report.end = NoticePassEnd::NoticesSpent;
    Ok(report)
}

/// Removes what no claim would take any more, a batch at a time, as long as
/// they come back full and the pass is not at its end. Returns how many.
async fn remove_expired(
    relay: &dyn NoticeRelay,
    left: Duration,
    find_end: impl Fn() -> Option<NoticePassEnd>,
) -> Result<u32, Failure> {
    let mut removed = 0;
    loop {
        let batch = relay.remove_expired_notices(EXPIRED_BATCH, left).await?;
        for notice in &batch {
            tracing::warn!(
                realm = %notice.realm,
                message_id = %notice.id,
                "a logout notice left the outbox unposted: no call would end before its token expired"
            );
        }
        let batch = u32::try_from(batch.len()).unwrap_or(u32::MAX);
        removed += batch;
        if batch < EXPIRED_BATCH || find_end().is_some() {
            return Ok(removed);
        }
    }
}

/// What a claim asks of a notice, beside the realms it passes over.
#[derive(Clone, Copy)]
struct Wanted<'a> {
    left: Duration,
    held_for: Duration,
    choice: NoticeChoice<'a>,
    crowded: &'a NoticeCrowds,
}

/// Claims the next notice `sender` takes: of any client, those an
/// administrator made first or the one due longest; or on the quick lane of
/// a client an administrator made that its node knows as quick, then of one
/// it does not know.
async fn claim_for(
    app: &App,
    relay: &dyn NoticeRelay,
    sender: NoticeSender<'_>,
    wanted: Wanted<'_>,
    parts: &mut Parts,
    unopened: &[Uuid],
) -> Result<NoticeClaimed, Failure> {
    match sender.lane {
        NoticeLane::AdminsFirst => {
            return claim_in_turn(app, relay, wanted, parts, unopened).await;
        }
        NoticeLane::ByAge => {
            let by_age = Wanted {
                choice: NoticeChoice::ByAge,
                ..wanted
            };
            return claim_in_turn(app, relay, by_age, parts, unopened).await;
        }
        NoticeLane::Quick => {}
    }
    let quick = sender.paces.list_quick();
    if !quick.is_empty() {
        let among = Wanted {
            choice: NoticeChoice::AmongThese(&quick),
            ..wanted
        };
        let claimed = claim_in_turn(app, relay, among, parts, unopened).await?;
        if claimed != NoticeClaimed::Nothing {
            return Ok(claimed);
        }
    }
    let known = sender.paces.list_known();
    let unknown = Wanted {
        choice: NoticeChoice::NoneOfThese(&known),
        ..wanted
    };
    claim_in_turn(app, relay, unknown, parts, unopened).await
}

/// Claims the next notice, of a realm that had not its part yet and that this
/// node opens. Once no other waits, every realm is given another part.
async fn claim_in_turn(
    app: &App,
    relay: &dyn NoticeRelay,
    wanted: Wanted<'_>,
    parts: &mut Parts,
    unopened: &[Uuid],
) -> Result<NoticeClaimed, Failure> {
    let claim_passing_over = |passed_over: Vec<Uuid>| async move {
        let claim = Claim {
            token: mint_id(app)?,
            held_for: wanted.held_for,
            passed_over,
        };
        let asked = NoticeClaim {
            claim: &claim,
            left: wanted.left,
            choice: wanted.choice,
            crowded: wanted.crowded,
        };
        Ok::<_, Failure>(relay.claim_notice(&asked).await?)
    };
    let spent = parts.list_spent();
    let all_had_theirs = spent.iter().any(|realm| !unopened.contains(realm));
    let mut passed_over = spent;
    passed_over.extend(unopened);
    let claimed = claim_passing_over(passed_over).await?;
    if claimed != NoticeClaimed::Nothing {
        return Ok(claimed);
    }
    *parts = Parts::default();
    if !all_had_theirs {
        return Ok(NoticeClaimed::Nothing);
    }
    claim_passing_over(unopened.to_vec()).await
}

/// The data key the header of a claimed notice names: the latest its claim
/// read when it is that one, or else read once a pass. None for a generation
/// its realm does not hold, or a header that names none a realm may hold.
async fn find_notice_key<'a>(
    app: &App,
    relay: &dyn NoticeRelay,
    keys: &'a mut DataKeys,
    claimed: &'a ClaimedNotice,
) -> Option<&'a WrappedDataKey> {
    let message = &claimed.message;
    let generation = read_sealed_generation(app, &message.sealed_content)?;
    let latest = claimed.data_key.as_ref();
    if latest.is_some_and(|latest| latest.generation == generation) {
        return latest;
    }
    let read = match keys.entry((message.tenant, message.realm, generation)) {
        Entry::Occupied(read) => read.into_mut(),
        // A failure is not kept, and passes over this realm alone: a
        // database that is lost says so where the notice is settled.
        Entry::Vacant(unread) => {
            let read = relay.read_data_key(message.tenant, message.realm, generation);
            unread.insert(read.await.ok()?)
        }
    };
    read.as_ref()
}

/// Opens a claimed notice and posts it, unless its claim, asked for at
/// `asked` by the clock that never goes back, came back too late for a whole
/// call, or its token would expire before the call ends. Says how quick its
/// client was, when an administrator made it. Returns what came of it, and
/// how long it was being posted.
async fn attempt_notice(
    app: &App,
    caller: &dyn LogoutCaller,
    sender: NoticeSender<'_>,
    asked: std::time::Duration,
    call: Duration,
    claimed: &ClaimedNotice,
    key: Option<&WrappedDataKey>,
) -> (Attempt, std::time::Duration) {
    let unposted = |attempt| (attempt, std::time::Duration::ZERO);
    if app.clock.read_monotonic().saturating_sub(asked) > START_GRACE {
        return unposted(Attempt::GivenBack(GivenBack::Late));
    }
    let notice = match open_notice(app, key, claimed) {
        Ok(notice) => notice,
        Err(reason) => return unposted(Attempt::GivenBack(reason)),
    };
    let expires = OffsetDateTime::from_unix_timestamp(notice.expires_at);
    if expires.is_err() || expires.is_ok_and(|expires| app.now() + call > expires) {
        return unposted(Attempt::Expiring);
    }
    let realm = claimed.message.realm;
    let request = write_request(&notice, sender.lane.places(), &claimed.message);
    let started = app.clock.read_monotonic();
    let answered = caller.post_logout(request).await;
    let took = app.clock.read_monotonic().saturating_sub(started);
    let by_the_node = matches!(
        answered,
        Err(CallFailure::Busy | CallFailure::Abandoned | CallFailure::Crowded(_))
    );
    if !notice.public_only && !by_the_node {
        let client = NoticeClient {
            realm,
            client_id: claimed.client_id.clone(),
        };
        sender.paces.record_call(client, answered.is_ok(), took);
    }
    let attempt = judge_answer(claimed.message.attempts, answered, notice.public_only);
    (attempt, took)
}

/// Reads what a claimed notice says. One that this node does not open or does
/// not read, another may: its keys or its version may be the wrong ones.
fn open_notice(
    app: &App,
    key: Option<&WrappedDataKey>,
    claimed: &ClaimedNotice,
) -> Result<LogoutNotice, GivenBack> {
    let message = &claimed.message;
    let place = locate_content(message.tenant, message.realm, message.id);
    let key = key.ok_or(GivenBack::Sealed)?;
    let opened = app
        .sealer
        .open(key, &place, &message.sealed_content)
        .map_err(|_| GivenBack::Sealed)?;
    serde_json::from_slice(opened.expose()).map_err(|_| GivenBack::Unreadable)
}

/// What a notice posts: a form with its logout token and nothing else
/// (OpenID Connect Back-Channel Logout 1.0, section 2.5), of the tenant and
/// the realm of `message`, whose names it counts against.
fn write_request(notice: &LogoutNotice, lane: Lane, message: &ClaimedMessage) -> LogoutRequest {
    let mut body = String::from("logout_token=");
    write_query_value(&mut body, &notice.token);
    LogoutRequest {
        url: Secret::new(notice.address.as_bytes().to_vec()),
        headers: [("content-type", CONTENT_TYPE), ("user-agent", USER_AGENT)]
            .map(|(name, value)| (name, value.to_owned())),
        body: body.into_bytes(),
        public_only: notice.public_only,
        lane,
        tenant: TenantId::from_uuid(message.tenant),
        realm: RealmId::from_uuid(message.realm),
    }
}

/// What an answer means for the attempt counted `attempts`, of a client that
/// registered itself when `public_only` says so: a success is final, and so
/// is a redirection or a refusal of the request; a fault of the client or no
/// answer at all may pass, and is tried again.
fn judge_answer(attempts: u32, answered: Result<u16, CallFailure>, public_only: bool) -> Attempt {
    let fault = match answered {
        Ok(status @ 200..=299) => return Attempt::Taken(status),
        Ok(status @ 300..=499) => return Attempt::Refused(status),
        Ok(status) => Fault::Answered(status),
        Err(failure @ (CallFailure::Busy | CallFailure::Abandoned)) => {
            return Attempt::GivenBack(GivenBack::NodeBusy(failure));
        }
        Err(CallFailure::Crowded(kind)) if public_only => {
            return Attempt::GivenBack(GivenBack::SelfRegisteredCrowded(kind));
        }
        Err(CallFailure::Crowded(kind)) => return Attempt::GivenBack(GivenBack::Crowded(kind)),
        Err(failure) => Fault::Unanswered(failure),
    };
    let wait = usize::try_from(attempts)
        .ok()
        .and_then(|attempts| attempts.checked_sub(1))
        .and_then(|waited| RETRY_WAITS.get(waited));
    match wait {
        Some(wait) => Attempt::Delayed(*wait, fault),
        None => Attempt::TriedEnough(fault),
    }
}

/// Settles an attempt, counts it, and says what came of it.
async fn settle_attempt(
    relay: &dyn NoticeRelay,
    left: Duration,
    claimed: &ClaimedNotice,
    attempt: Attempt,
    report: &mut NoticeReport,
) -> Result<(), Failure> {
    let settlement = match attempt {
        Attempt::Taken(_) | Attempt::Refused(_) | Attempt::TriedEnough(_) | Attempt::Expiring => {
            Settlement::Removed
        }
        Attempt::Delayed(wait, _) => Settlement::Delayed { wait },
        Attempt::GivenBack(_) => Settlement::Returned,
    };
    let settled = relay
        .settle_notice(&claimed.message, settlement, left)
        .await?;
    let said = Said {
        claimed: &claimed.message,
        client: &claimed.client_id,
    };
    match (settled, attempt) {
        (Settled::ClaimLost, _) => {
            report.lost += 1;
            said.warn(
                "the claim of a notice ran out before it was settled: it may be posted twice",
            );
        }
        (Settled::NoTimeLeft, Attempt::Delayed(_, fault)) => {
            report.given_up += 1;
            said.give_up(&format!(
                "its token would expire before another attempt: {fault}"
            ));
        }
        (Settled::Written | Settled::NoTimeLeft, attempt) => match attempt {
            Attempt::Taken(status) => {
                report.taken += 1;
                said.tell_taken(status);
            }
            Attempt::Refused(status) => {
                report.refused += 1;
                said.give_up(&format!("the client refused it, answering {status}"));
            }
            Attempt::Delayed(_, fault) => {
                report.delayed += 1;
                said.warn(&format!(
                    "a logout notice waits for another attempt: {fault}"
                ));
            }
            Attempt::TriedEnough(fault) => {
                report.given_up += 1;
                said.give_up(&format!("it was tried as often as it may be: {fault}"));
            }
            Attempt::Expiring => {
                report.given_up += 1;
                said.give_up(
                    "its token would expire before a call ends, by the clock of this node",
                );
            }
            Attempt::GivenBack(reason) => {
                report.given_back += 1;
                said.warn(&format!("a logout notice is given back: {reason}"));
            }
        },
    }
    Ok(())
}

/// What the journal says of a notice: its realm, its row and its client,
/// never where it was posted nor what it carried.
struct Said<'a> {
    claimed: &'a ClaimedMessage,
    client: &'a str,
}

impl Said<'_> {
    fn tell_taken(&self, status: u16) {
        tracing::info!(
            realm = %self.claimed.realm,
            message_id = %self.claimed.id,
            client_id = self.client,
            attempts = self.claimed.attempts,
            status,
            "a client took a logout notice"
        );
    }

    fn warn(&self, outcome: &str) {
        tracing::warn!(
            realm = %self.claimed.realm,
            message_id = %self.claimed.id,
            client_id = self.client,
            attempts = self.claimed.attempts,
            outcome,
            "a logout notice was not taken"
        );
    }

    fn give_up(&self, reason: &str) {
        tracing::warn!(
            realm = %self.claimed.realm,
            message_id = %self.claimed.id,
            client_id = self.client,
            attempts = self.claimed.attempts,
            reason,
            "a logout notice was given up, and left the outbox"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use async_trait::async_trait;
    use time::{Duration, OffsetDateTime};

    use super::{NoticePassEnd, NoticeReport, NoticeSender, run_notice_pass};
    use crate::app::App;
    use crate::events::backchannel::enqueue::enqueue_logout_notices;
    use crate::events::backchannel::pace::NoticePaces;
    use crate::events::backchannel::{
        CatchUpRoom, DeferringRealm, LogoutNotice, NODE_SENDERS, NoticeClaim, NoticeClaimed,
        NoticeClient, NoticeLane, NoticeRelay,
    };
    use crate::events::relay::{
        ClaimedMessage, ExpiredMessage, Parts, PassBounds, Settled, Settlement,
    };
    use crate::events::{Channel, NoticeRecipient, NoticeSource, OutboxMessage};
    use crate::ids::mint_id;
    use crate::ports::clock::Clock;
    use crate::ports::delivery::{CallFailure, CrowdKind, LogoutCaller, LogoutRequest};
    use crate::ports::storage::StorageError;
    use crate::tenancy::RealmScope;
    use crate::testkit::clock::FixedClock;
    use crate::testkit::contract::notices::create_realm_beside;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_realm, forge_generation, hold_data_key};
    use crate::testkit::memory::MemoryStorage;

    const ADDRESS: &str = "https://rp.saffui.github.io/backchannel?from=idp";
    /// What a call is given, as the caller of a node says.
    const CALL: std::time::Duration = std::time::Duration::from_secs(10);
    const QUICK: std::time::Duration = std::time::Duration::from_millis(100);
    const TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzaWQiOiJzIn0.c2ln";

    fn wait(seconds: u64) -> std::time::Duration {
        std::time::Duration::from_secs(seconds)
    }

    /// A receiver whose answers are written in advance: each call takes the
    /// next, and the time it says.
    struct Scripted {
        clock: Arc<FixedClock>,
        answers: Mutex<VecDeque<(Result<u16, CallFailure>, std::time::Duration)>>,
        heard: Mutex<Vec<(OffsetDateTime, LogoutRequest)>>,
    }

    impl Scripted {
        fn answering(
            clock: &Arc<FixedClock>,
            answers: &[(Result<u16, CallFailure>, std::time::Duration)],
        ) -> Self {
            Self {
                clock: Arc::clone(clock),
                answers: Mutex::new(answers.iter().copied().collect()),
                heard: Mutex::default(),
            }
        }

        fn count_heard(&self) -> usize {
            self.heard.lock().expect("what was heard").len()
        }

        fn list_heard_at(&self) -> Vec<OffsetDateTime> {
            let heard = self.heard.lock().expect("what was heard");
            heard.iter().map(|(at, _)| *at).collect()
        }
    }

    #[async_trait]
    impl LogoutCaller for Scripted {
        fn budget(&self) -> std::time::Duration {
            CALL
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            let (answer, took) = self
                .answers
                .lock()
                .expect("the answers")
                .pop_front()
                .expect("an answer written for each call");
            self.heard
                .lock()
                .expect("what was heard")
                .push((self.clock.now(), request));
            self.clock.advance(took);
            answer
        }
    }

    struct Scene {
        app: App,
        outbox: Arc<MemoryStorage>,
        clock: Arc<FixedClock>,
        scope: RealmScope,
        stopping: AtomicBool,
        paces: NoticePaces,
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
                stopping: AtomicBool::new(false),
                paces: NoticePaces::default(),
            }
        }

        fn describe(&self, client_id: &str, expires_in: i64) -> LogoutNotice {
            LogoutNotice {
                client_id: client_id.to_owned(),
                address: ADDRESS.to_owned(),
                token: TOKEN.to_owned(),
                expires_at: self.app.now().unix_timestamp() + expires_in,
                public_only: false,
            }
        }

        fn write(&self, scope: RealmScope, notices: &[LogoutNotice]) {
            complete(async {
                let mut work = self.app.storage.begin(scope).await.expect("a unit");
                let key = work.read_data_key().await.expect("a read");
                let key = key.expect("the data key of the realm");
                let ending = NoticeSource::Ending;
                let written =
                    enqueue_logout_notices(&self.app, work.as_mut(), &key, notices, ending);
                let written = written.await.expect("the notices");
                assert!(written.iter().all(|written| *written));
                work.commit().await.expect("a commit");
            });
        }

        /// Writes the notice of `client_id`, as an ending does, and returns
        /// when its row expires.
        fn enqueue(&self, client_id: &str) -> OffsetDateTime {
            self.write(self.scope, &[self.describe(client_id, 120)]);
            self.app.now() + Duration::seconds(120)
        }

        fn pass_by(
            &self,
            relay: &dyn NoticeRelay,
            caller: &dyn LogoutCaller,
            lane: NoticeLane,
            parts: &mut Parts,
        ) -> NoticeReport {
            let bounds = PassBounds {
                budget: std::time::Duration::from_mins(1),
                stopping: &self.stopping,
            };
            let sender = NoticeSender {
                lane,
                paces: &self.paces,
            };
            let passed = run_notice_pass(&self.app, relay, caller, sender, bounds, parts);
            complete(passed).expect("a pass")
        }

        fn pass(&self, caller: &dyn LogoutCaller) -> NoticeReport {
            self.pass_by(
                self.outbox.as_ref(),
                caller,
                NoticeLane::AdminsFirst,
                &mut Parts::default(),
            )
        }

        fn wait(&self, seconds: u64) {
            self.clock.advance(wait(seconds));
        }

        fn count_waiting(&self) -> usize {
            self.outbox.list_outbox(Channel::BackchannelLogout).len()
        }
    }

    #[test]
    fn a_notice_is_posted_as_a_form_of_its_token_alone_and_once_it_was_taken_never_again() {
        let scene = Scene::start();
        scene.enqueue("posted");
        let receiver = Scripted::answering(&scene.clock, &[(Ok(204), QUICK)]);

        let report = scene.pass(&receiver);

        assert_eq!((report.taken, report.end), (1, NoticePassEnd::NothingDue));
        let heard = receiver.heard.lock().expect("what was heard");
        let [(_, request)] = &heard[..] else {
            panic!("one post");
        };
        assert_eq!(request.url.expose(), ADDRESS.as_bytes(), "its query kept");
        assert_eq!(
            request.headers,
            [
                (
                    "content-type",
                    "application/x-www-form-urlencoded".to_owned()
                ),
                ("user-agent", "saffui".to_owned()),
            ]
        );
        assert_eq!(
            request.body,
            format!("logout_token={TOKEN}").as_bytes(),
            "the token alone, as a form writes it"
        );
        assert!(!request.public_only, "named by an administrator");
        let whose = (request.tenant, request.realm);
        assert_eq!(whose, (scene.scope.tenant(), scene.scope.realm()));
        drop(heard);
        assert_eq!(scene.count_waiting(), 0, "it left the outbox");
        scene.wait(60);
        assert_eq!(scene.pass(&receiver), NoticeReport::default());
        assert_eq!(receiver.count_heard(), 1, "never posted again");
    }

    /// A notice opens under the generation its header names, read once a
    /// pass when its claim read another; one sealed under a generation its
    /// realm no longer holds does not open, and a header that names none a
    /// realm may hold reads no key.
    #[test]
    fn a_notice_opens_under_the_generation_its_header_names() {
        let scene = Scene::start();
        scene.enqueue("first");
        scene.enqueue("second");
        complete(hold_data_key(&scene.app, scene.scope, 2));
        scene.enqueue("middle");
        complete(hold_data_key(&scene.app, scene.scope, 3));
        scene.enqueue("latest");
        let reads = scene.outbox.count_data_key_reads();
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK); 4]);
        assert_eq!(scene.pass(&receiver).taken, 4);
        assert_eq!(scene.outbox.count_data_key_reads(), reads + 2);
        let inherited = Slowed {
            kept: Arc::clone(&scene.outbox),
            clock: Arc::clone(&scene.clock),
            late: wait(0),
        };
        let (tenant, realm) = (scene.scope.tenant(), scene.scope.realm());
        let read = inherited.read_data_key(tenant.as_uuid(), realm.as_uuid(), 1);
        assert_eq!(complete(read), Err(StorageError::Failed), "a key it holds");

        let scene = Scene::start();
        scene.enqueue("first");
        complete(hold_data_key(&scene.app, scene.scope, 2));
        let realm = scene.scope.realm().as_uuid();
        scene.outbox.remove_data_key(realm, 1);
        let report = scene.pass(&Scripted::answering(&scene.clock, &[]));
        assert_eq!((report.given_back, scene.count_waiting()), (1, 1));

        for named in [0, 1_001, 4_000_000_000] {
            let scene = Scene::start();
            scene.enqueue("first");
            let (first, _) = scene.outbox.list_outbox(Channel::BackchannelLogout)[0].clone();
            let forged = OutboxMessage {
                id: mint_id(&scene.app).expect("an identifier"),
                sealed_content: forge_generation(&first.sealed_content, named),
                ..first
            };
            complete(async {
                let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
                work.insert_outbox_message(&forged).await.expect("a notice");
                work.commit().await.expect("a commit");
            });
            let reads = scene.outbox.count_data_key_reads();
            let report = scene.pass(&Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]));
            assert_eq!((report.taken, report.given_back), (1, 1), "{named}");
            assert_eq!(scene.outbox.count_data_key_reads(), reads, "{named}");
        }
    }

    #[test]
    fn the_notice_of_a_client_that_registered_itself_is_posted_on_the_public_network_alone() {
        let scene = Scene::start();
        let notice = LogoutNotice {
            public_only: true,
            ..scene.describe("itself", 120)
        };
        scene.write(scene.scope, &[notice]);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);

        scene.pass(&receiver);

        let heard = receiver.heard.lock().expect("what was heard");
        assert!(heard.iter().all(|(_, request)| request.public_only));
        assert_eq!(heard.len(), 1);
    }

    #[test]
    fn a_redirection_or_a_refusal_of_the_request_is_heard_once() {
        for status in [301, 302, 307, 400, 401, 404, 410, 429, 499] {
            let scene = Scene::start();
            scene.enqueue("posted");
            let receiver = Scripted::answering(&scene.clock, &[(Ok(status), QUICK)]);

            let report = scene.pass(&receiver);

            assert_eq!(report.refused, 1, "{status}");
            assert_eq!(scene.count_waiting(), 0, "{status}");
            for _ in 0..5 {
                scene.wait(50);
                scene.pass(&receiver);
            }
            assert_eq!(receiver.count_heard(), 1, "{status}");
        }
    }

    #[test]
    fn a_fault_of_the_client_or_no_answer_is_tried_again_after_5_15_then_45_seconds() {
        let failures = [
            Ok(500),
            Ok(503),
            Ok(101),
            Ok(600),
            Err(CallFailure::TimedOut),
            Err(CallFailure::NameUnknown),
            Err(CallFailure::AddressRefused),
            Err(CallFailure::Protocol),
        ];
        for failure in failures {
            let scene = Scene::start();
            scene.enqueue("posted");
            let receiver = Scripted::answering(&scene.clock, &[(failure, wait(1)); 4]);
            let mut tried_at = Vec::new();
            for (waited, report) in [(0, 1), (4, 0), (1, 1), (14, 0), (1, 1), (44, 0), (1, 1)] {
                scene.wait(waited);
                let passed = scene.pass(&receiver);
                assert_eq!(
                    receiver.count_heard(),
                    tried_at.len() + report,
                    "{failure:?}"
                );
                if report == 1 {
                    tried_at.push(passed);
                }
            }
            let delayed: Vec<u32> = tried_at.iter().map(|report| report.delayed).collect();
            assert_eq!(delayed, [1, 1, 1, 0], "{failure:?}");
            assert_eq!(
                tried_at[3].given_up, 1,
                "four attempts at most: {failure:?}"
            );
            assert_eq!(scene.count_waiting(), 0, "{failure:?}");
        }
    }

    #[test]
    fn no_attempt_starts_unless_a_call_that_starts_within_its_grace_ends_before_the_row_expires() {
        let scene = Scene::start();
        scene.enqueue("posted");
        let receiver = Scripted::answering(&scene.clock, &[(Ok(500), CALL); 3]);

        // Sixty seconds in: 5 and 15 seconds of wait, and fifteen after them, fit; 45 do not.
        scene.wait(60);
        for waited in [0, 5, 15] {
            scene.wait(waited);
            scene.pass(&receiver);
        }
        assert_eq!(receiver.count_heard(), 3);
        assert_eq!(scene.count_waiting(), 0, "given up: no attempt would fit");

        // Less than fifteen seconds left: no claim takes it, and the pass
        // removes it unposted.
        let scene = Scene::start();
        scene.enqueue("posted");
        scene.wait(106);
        assert_eq!(
            scene.pass(&receiver),
            NoticeReport {
                expired: 1,
                ..NoticeReport::default()
            }
        );
        assert_eq!(scene.count_waiting(), 0);

        // Ten seconds left once the call failed: five of wait and fifteen
        // would end past the row, and it is given up at once.
        let scene = Scene::start();
        scene.enqueue("posted");
        let receiver = Scripted::answering(&scene.clock, &[(Ok(500), CALL)]);
        scene.wait(100);
        let report = scene.pass(&receiver);
        assert_eq!((report.delayed, report.given_up), (0, 1));
        assert_eq!(scene.count_waiting(), 0);
    }

    /// Read at the microsecond, as a database reads its clock: fifteen
    /// seconds left to the microsecond is enough, and one less is not.
    #[test]
    fn a_notice_is_claimed_with_fifteen_seconds_left_to_the_microsecond_and_not_after() {
        for (late, heard) in [(0, 1), (1, 0)] {
            let scene = Scene::start();
            scene.enqueue("posted");
            let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);
            scene.wait(105);
            scene.clock.advance(std::time::Duration::from_micros(late));

            scene.pass(&receiver);

            assert_eq!(receiver.count_heard(), heard, "{late} microseconds late");
        }
    }

    /// A node that minted the token while its clock was behind the database:
    /// the token expires before the row does, and the node that would post it
    /// reads it by its own clock.
    #[test]
    fn a_notice_whose_token_expires_before_its_call_ends_by_this_clock_is_given_up_unposted() {
        let scene = Scene::start();
        scene.write(scene.scope, &[scene.describe("posted", 100)]);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);
        scene.wait(91);

        let report = scene.pass(&receiver);

        assert_eq!((report.given_up, report.taken), (1, 0));
        assert_eq!(receiver.count_heard(), 0);
        assert_eq!(scene.count_waiting(), 0, "no other node posts it either");

        let scene = Scene::start();
        scene.write(scene.scope, &[scene.describe("posted", 100)]);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);
        scene.wait(89);
        assert_eq!(
            scene.pass(&receiver).taken,
            1,
            "a call of ten ends before it"
        );
    }

    /// Read by the clock of this node, to the microsecond it keeps: a call
    /// that ends as the token expires is made, and not one that would end a
    /// microsecond later.
    #[test]
    fn a_call_that_ends_as_the_token_expires_is_made_and_not_one_a_microsecond_later() {
        for (late, taken) in [(0, 1), (1, 0)] {
            let scene = Scene::start();
            scene.write(scene.scope, &[scene.describe("posted", 100)]);
            let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);
            let to_the_second = 1_000_000_000 - u64::from(scene.clock.now().nanosecond());
            let late_by = std::time::Duration::from_micros(late);
            scene
                .clock
                .advance(std::time::Duration::from_nanos(to_the_second) + late_by);
            scene.wait(89);

            let report = scene.pass(&receiver);

            assert_eq!(report.taken, taken, "{late} microseconds late");
        }
    }

    /// An outbox whose claims come back late, as a link the senders share,
    /// or a node slow to read what it got, may make them.
    struct Slowed {
        kept: Arc<MemoryStorage>,
        clock: Arc<FixedClock>,
        late: std::time::Duration,
    }

    #[async_trait]
    impl NoticeRelay for Slowed {
        async fn claim_notice(
            &self,
            asked: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            let claimed = self.kept.claim_notice(asked).await;
            if matches!(claimed, Ok(NoticeClaimed::Notice(_))) {
                self.clock.advance(self.late);
            }
            claimed
        }

        async fn settle_notice(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
            left: Duration,
        ) -> Result<Settled, StorageError> {
            self.kept.settle_notice(claimed, settlement, left).await
        }

        async fn remove_expired_notices(
            &self,
            most: u32,
            left: Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            self.kept.remove_expired_notices(most, left).await
        }

        async fn list_deferring_realms(
            &self,
            most: u32,
            room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            self.kept.list_deferring_realms(most, room).await
        }
    }

    #[test]
    fn a_notice_is_heard_before_its_token_expires_or_not_at_all_when_its_claim_came_back_late() {
        for waited in [90, 96, 100, 110] {
            let scene = Scene::start();
            let expires = scene.enqueue("posted");
            let slowed = Slowed {
                kept: Arc::clone(&scene.outbox),
                clock: Arc::clone(&scene.clock),
                late: wait(15),
            };
            let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK); 2]);
            scene.wait(waited);

            scene.pass_by(
                &slowed,
                &receiver,
                NoticeLane::AdminsFirst,
                &mut Parts::default(),
            );

            // A call may reach its receiver at any moment of its ten seconds.
            let heard = receiver.list_heard_at();
            assert!(
                heard.iter().all(|at| *at + CALL <= expires),
                "{waited}: called at {heard:?}, expires {expires}"
            );
        }
    }

    #[test]
    fn a_claim_that_came_back_later_than_its_grace_gives_the_notice_back_uncounted() {
        let scene = Scene::start();
        scene.enqueue("posted");
        let receiver = Scripted::answering(&scene.clock, &[(Ok(500), QUICK); 2]);
        for (late, heard) in [(6, 0), (5, 1)] {
            let slowed = Slowed {
                kept: Arc::clone(&scene.outbox),
                clock: Arc::clone(&scene.clock),
                late: wait(late),
            };

            let report = scene.pass_by(
                &slowed,
                &receiver,
                NoticeLane::AdminsFirst,
                &mut Parts::default(),
            );

            assert_eq!(receiver.count_heard(), heard, "{late}");
            if heard == 0 {
                assert_eq!(report.given_back, 1);
                assert_eq!(report.end, NoticePassEnd::NodeBusy);
            }
        }
        // The attempt given back did not count: the one heard was the first.
        let report = scene.pass(&receiver);
        assert_eq!(report, NoticeReport::default(), "it waits five seconds");
        scene.wait(5);
        assert_eq!(
            scene.pass(&receiver).delayed,
            1,
            "a second fault, waited for"
        );
    }

    /// More notices than a statement removes no longer live long enough for
    /// a call: one pass removes them all, batch after batch.
    #[test]
    fn a_pass_removes_every_notice_that_no_claim_would_take_however_many() {
        let scene = Scene::start();
        let notices: Vec<LogoutNotice> = (0..1_001)
            .map(|at| scene.describe(&format!("client-{at}"), 120))
            .collect();
        scene.write(scene.scope, &notices);
        scene.wait(110);
        let receiver = Scripted::answering(&scene.clock, &[]);

        let report = scene.pass(&receiver);

        assert_eq!(report.expired, 1_001);
        assert_eq!(scene.count_waiting(), 0);
    }

    /// As many names of its realm are asked as may be: its notice is given
    /// back uncounted, its realm waits for the next pass, and the pass goes on
    /// to the others.
    #[test]
    fn a_realm_whose_names_are_asked_already_waits_for_the_next_pass_and_no_other_does() {
        let scene = Scene::start();
        let other = complete(create_realm(&scene.app, "globex"));
        let itself = |client| describe_for(&scene, client, true);
        scene.write(scene.scope, &[itself("itself-1"), itself("itself-2")]);
        scene.write(other, &[itself("elsewhere")]);
        let receiver = Scripted::answering(
            &scene.clock,
            &[
                (Err(CallFailure::Crowded(CrowdKind::Realm)), QUICK),
                (Ok(200), QUICK),
            ],
        );

        let report = scene.pass(&receiver);

        assert_eq!(
            (report.given_back, report.taken, report.end),
            (1, 1, NoticePassEnd::NothingDue)
        );
        assert_eq!(
            receiver.count_heard(),
            2,
            "its realm passed over, the other posted"
        );
        assert_eq!(scene.count_waiting(), 2, "both of its realm wait");
    }

    /// Answers that as many names of the realm are asked as may be for the
    /// first client, and writes meanwhile a notice of a client an
    /// administrator made of the same realm; answers 200 to any other.
    struct CrowdedOnce<'a> {
        scene: &'a Scene,
        heard: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl LogoutCaller for CrowdedOnce<'_> {
        fn budget(&self) -> std::time::Duration {
            CALL
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            let address = String::from_utf8_lossy(request.url.expose()).into_owned();
            let client = address.rsplit('/').next().unwrap_or_default().to_owned();
            let first = self.heard.lock().expect("heard").is_empty();
            self.heard.lock().expect("heard").push(client);
            if first {
                let partner = describe_for(self.scene, "partner", false);
                self.scene.write(self.scene.scope, &[partner]);
                return Err(CallFailure::Crowded(CrowdKind::Realm));
            }
            Ok(200)
        }
    }

    /// A realm whose names are asked already waits for the next pass for its
    /// clients that registered themselves alone: one an administrator made is
    /// posted in the same pass.
    #[test]
    fn a_crowded_realm_still_has_its_clients_an_administrator_made_posted() {
        let scene = Scene::start();
        let own = |client| describe_for(&scene, client, true);
        scene.write(scene.scope, &[own("own-1"), own("own-2")]);
        let caller = CrowdedOnce {
            scene: &scene,
            heard: Mutex::default(),
        };

        let report = scene.pass(&caller);

        let heard = caller.heard.lock().expect("heard").clone();
        assert_eq!(heard, ["own-1", "partner"], "{report:?}");
        assert_eq!(
            scene.count_waiting(),
            2,
            "those of the realm that registered themselves wait"
        );
    }

    /// Answers that as many names of the tenant of `scope` are asked as may
    /// be, and 200 to any other.
    struct CrowdedTenant(RealmScope);

    #[async_trait]
    impl LogoutCaller for CrowdedTenant {
        fn budget(&self) -> std::time::Duration {
            CALL
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            if request.tenant == self.0.tenant() {
                return Err(CallFailure::Crowded(CrowdKind::Tenant));
            }
            Ok(200)
        }
    }

    /// A tenant whose names are asked already waits for the next pass at one
    /// claim, whatever the realms of it that have notices due: one of another
    /// tenant, written after them all, is posted in the same pass.
    #[test]
    fn a_crowded_tenant_waits_for_the_next_pass_at_one_claim_whatever_its_realms() {
        let scene = Scene::start();
        let beside = (1..=100).map(|at| {
            let name = format!("acme-{at}");
            complete(create_realm_beside(&scene.app, scene.scope, &name))
        });
        for scope in std::iter::once(scene.scope).chain(beside) {
            scene.write(scope, &[scene.describe("rp", 120)]);
        }
        let globex = complete(create_realm(&scene.app, "globex"));
        scene.write(globex, &[scene.describe("rp", 120)]);

        let report = scene.pass(&CrowdedTenant(scene.scope));

        assert_eq!(
            (report.given_back, report.taken, report.end),
            (1, 1, NoticePassEnd::NothingDue)
        );
        assert_eq!(scene.count_waiting(), 101, "each realm of the tenant waits");
    }

    /// A call whose names wait for others is not one of its client: a client
    /// heard answer in time stays quick.
    #[test]
    fn a_quick_client_whose_names_wait_for_others_stays_quick() {
        let scene = Scene::start();
        let sound = NoticeClient {
            realm: scene.scope.realm().as_uuid(),
            client_id: "sound".to_owned(),
        };
        scene.paces.record_call(sound.clone(), true, QUICK);
        for kind in [CrowdKind::Realm, CrowdKind::Tenant] {
            scene.enqueue("sound");
            let crowded = (Err(CallFailure::Crowded(kind)), QUICK);
            scene.pass(&Scripted::answering(&scene.clock, &[crowded]));
            let quick = scene.paces.list_quick();
            assert_eq!(quick, std::slice::from_ref(&sound), "{kind:?}");
            scene.wait(120);
        }
    }

    /// A client that registered itself is posted as any other, and its node
    /// never keeps its pace.
    #[test]
    fn a_client_that_registered_itself_is_posted_and_never_kept_the_pace_of() {
        let scene = Scene::start();
        scene.write(scene.scope, &[describe_for(&scene, "itself", true)]);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);

        assert_eq!(scene.pass(&receiver).taken, 1);

        assert!(scene.paces.list_known().is_empty());
    }

    /// An outbox whose claims come back thirty seconds late, while the time
    /// of day is set back as much.
    struct SetBack {
        kept: Arc<MemoryStorage>,
        clock: Arc<FixedClock>,
    }

    #[async_trait]
    impl NoticeRelay for SetBack {
        async fn claim_notice(
            &self,
            asked: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            let claimed = self.kept.claim_notice(asked).await;
            self.clock.pass_while_set_back(wait(30));
            claimed
        }

        async fn settle_notice(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
            left: Duration,
        ) -> Result<Settled, StorageError> {
            self.kept.settle_notice(claimed, settlement, left).await
        }

        async fn remove_expired_notices(
            &self,
            most: u32,
            left: Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            self.kept.remove_expired_notices(most, left).await
        }

        async fn list_deferring_realms(
            &self,
            most: u32,
            room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            self.kept.list_deferring_realms(most, room).await
        }
    }

    #[test]
    fn a_time_of_day_set_back_while_a_claim_came_back_late_hides_nothing_of_its_lateness() {
        let scene = Scene::start();
        scene.enqueue("posted");
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);
        let set_back = SetBack {
            kept: Arc::clone(&scene.outbox),
            clock: Arc::clone(&scene.clock),
        };

        let report = scene.pass_by(
            &set_back,
            &receiver,
            NoticeLane::AdminsFirst,
            &mut Parts::default(),
        );

        assert_eq!(receiver.count_heard(), 0);
        assert_eq!(
            (report.given_back, report.end),
            (1, NoticePassEnd::NodeBusy)
        );
    }

    /// What a pass asks of the outbox, as the relay of a node is asked it.
    struct Watched {
        kept: Arc<MemoryStorage>,
        claims: Mutex<Vec<(Duration, Duration, Vec<uuid::Uuid>)>>,
        settlements: Mutex<Vec<Duration>>,
    }

    #[async_trait]
    impl NoticeRelay for Watched {
        async fn claim_notice(
            &self,
            asked: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            let claim = (
                asked.claim.held_for,
                asked.left,
                asked.claim.passed_over.clone(),
            );
            self.claims.lock().expect("the claims").push(claim);
            self.kept.claim_notice(asked).await
        }

        async fn settle_notice(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
            left: Duration,
        ) -> Result<Settled, StorageError> {
            self.settlements.lock().expect("the settlements").push(left);
            self.kept.settle_notice(claimed, settlement, left).await
        }

        async fn remove_expired_notices(
            &self,
            most: u32,
            left: Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            self.kept.remove_expired_notices(most, left).await
        }

        async fn list_deferring_realms(
            &self,
            most: u32,
            room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            self.kept.list_deferring_realms(most, room).await
        }
    }

    impl Watched {
        fn over(kept: &Arc<MemoryStorage>) -> Self {
            Self {
                kept: Arc::clone(kept),
                claims: Mutex::default(),
                settlements: Mutex::default(),
            }
        }
    }

    #[test]
    fn a_claim_holds_a_notice_for_its_call_and_twenty_seconds_more_and_asks_fifteen_be_left() {
        let scene = Scene::start();
        scene.enqueue("posted");
        let watched = Watched::over(&scene.outbox);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(503), QUICK)]);

        let report = scene.pass_by(
            &watched,
            &receiver,
            NoticeLane::AdminsFirst,
            &mut Parts::default(),
        );

        assert_eq!(report.delayed, 1);
        let claims = watched.claims.lock().expect("the claims").clone();
        assert_eq!(
            claims.first(),
            Some(&(Duration::seconds(30), Duration::seconds(15), Vec::new()))
        );
        assert_eq!(
            *watched.settlements.lock().expect("the settlements"),
            [Duration::seconds(15)]
        );
    }

    #[test]
    fn what_this_node_lacks_gives_the_notice_back_uncounted_and_ends_the_pass() {
        for lacking in [CallFailure::Busy, CallFailure::Abandoned] {
            let scene = Scene::start();
            scene.enqueue("posted");
            scene.enqueue("other");
            let receiver = Scripted::answering(
                &scene.clock,
                &[(Err(lacking), QUICK), (Ok(200), QUICK), (Ok(200), QUICK)],
            );

            let posted = NoticeClient {
                realm: scene.scope.realm().as_uuid(),
                client_id: "posted".to_owned(),
            };
            scene.paces.record_call(posted.clone(), true, QUICK);

            let report = scene.pass(&receiver);

            assert_eq!(report.given_back, 1, "{lacking:?}");
            assert_eq!(report.end, NoticePassEnd::NodeBusy, "{lacking:?}");
            assert_eq!(receiver.count_heard(), 1, "the other waits: {lacking:?}");
            assert_eq!(
                scene.paces.list_quick(),
                [posted],
                "says nothing of its pace: {lacking:?}"
            );
            let report = scene.pass(&receiver);
            assert_eq!(report.taken, 2, "at once, as if untried: {lacking:?}");
        }
    }

    #[test]
    fn a_notice_given_back_keeps_the_attempts_it_had_and_no_more() {
        let scene = Scene::start();
        scene.enqueue("posted");
        let busy = (Err(CallFailure::Busy), QUICK);
        let receiver =
            Scripted::answering(&scene.clock, &[busy, busy, busy, busy, (Ok(500), QUICK)]);

        for _ in 0..4 {
            assert_eq!(scene.pass(&receiver).given_back, 1);
        }
        let report = scene.pass(&receiver);

        assert_eq!(
            (report.delayed, report.given_up),
            (1, 0),
            "a first fault, waited for five seconds"
        );
    }

    /// Writes a notice nobody opens in `scope`.
    fn write_unreadable(scene: &Scene, scope: RealmScope) {
        complete(async {
            let mut work = scene.app.storage.begin(scope).await.expect("a unit");
            work.insert_outbox_message(&OutboxMessage {
                id: mint_id(&scene.app).expect("an identifier"),
                channel: Channel::BackchannelLogout,
                purpose: None,
                recipient: Some(NoticeRecipient {
                    client_id: "unread".to_owned(),
                    self_registered: false,
                    source: NoticeSource::Ending,
                }),
                sealed_content: b"not sealed".to_vec(),
                lifetime: Duration::seconds(120),
            })
            .await
            .expect("a notice nobody opens");
            work.commit().await.expect("a commit");
        });
    }

    #[test]
    fn a_notice_this_node_does_not_open_is_given_back_and_its_realm_passed_over() {
        let scene = Scene::start();
        scene.enqueue("readable");
        write_unreadable(&scene, scene.scope);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK)]);

        let report = scene.pass(&receiver);

        assert_eq!(report.taken + report.given_back, 2, "{report:?}");
        let report = scene.pass(&receiver);
        assert_eq!(report.given_back, 1, "given back again, uncounted");
        assert_eq!(receiver.count_heard(), 1);
        assert_eq!(scene.count_waiting(), 1, "until no claim would take it");
    }

    /// A realm whose notices this node does not open is passed over for the
    /// rest of the pass, and the others had their parts: once every realm
    /// that waits had its own, each that this node opens has another.
    #[test]
    fn a_realm_this_node_does_not_open_leaves_the_others_another_part() {
        let scene = Scene::start();
        let other = complete(create_realm(&scene.app, "globex"));
        write_unreadable(&scene, other);
        let notices: Vec<LogoutNotice> = (0..11)
            .map(|at| scene.describe(&format!("client-{at}"), 120))
            .collect();
        scene.write(scene.scope, &notices);
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK); 11]);

        let report = scene.pass(&receiver);

        assert_eq!(
            (report.given_back, report.taken),
            (1, 11),
            "a part of ten, then another"
        );
    }

    /// A pass the node could not go on with keeps the parts it gave: the
    /// next starts with the realm it did not open passed over.
    #[test]
    fn a_realm_this_node_does_not_open_waits_behind_the_others_in_the_next_pass() {
        let scene = Scene::start();
        let other = complete(create_realm(&scene.app, "globex"));
        write_unreadable(&scene, other);
        scene.write(
            scene.scope,
            &[scene.describe("first", 120), scene.describe("second", 120)],
        );
        let busy = (Err(CallFailure::Busy), QUICK);
        let receiver =
            Scripted::answering(&scene.clock, &[busy, (Ok(200), QUICK), (Ok(200), QUICK)]);
        let watched = Watched::over(&scene.outbox);
        let mut parts = Parts::default();

        let report = scene.pass_by(&watched, &receiver, NoticeLane::AdminsFirst, &mut parts);
        assert_eq!(
            (report.given_back, report.end),
            (2, NoticePassEnd::NodeBusy)
        );
        watched.claims.lock().expect("the claims").clear();
        let report = scene.pass_by(&watched, &receiver, NoticeLane::AdminsFirst, &mut parts);

        assert_eq!((report.taken, report.given_back), (2, 1));
        let claims = watched.claims.lock().expect("the claims").clone();
        let (_, _, first) = &claims[0];
        assert_eq!(first, &[other.realm().as_uuid()], "{claims:?}");
    }

    /// The quick sender takes the notices of clients an administrator made
    /// that its node knows as quick, then of those it never heard: never of
    /// one it heard answer late, nor of one that registered itself, which
    /// it never keeps the pace of.
    #[test]
    fn the_quick_sender_takes_clients_an_administrator_made_quick_ones_first_then_unheard_ones() {
        let scene = Scene::start();
        let realm = scene.scope.realm().as_uuid();
        let client = |client_id: &str| NoticeClient {
            realm,
            client_id: client_id.to_owned(),
        };
        scene.paces.record_call(client("sound"), true, QUICK);
        scene.paces.record_call(client("mute"), false, CALL);
        scene.write(
            scene.scope,
            &[
                describe_for(&scene, "mute", false),
                describe_for(&scene, "unheard", false),
                describe_for(&scene, "itself", true),
                describe_for(&scene, "sound", false),
            ],
        );
        let receiver = Scripted::answering(&scene.clock, &[(Ok(200), QUICK); 3]);

        let quick = scene.pass_by(
            scene.outbox.as_ref(),
            &receiver,
            NoticeLane::Quick,
            &mut Parts::default(),
        );

        assert_eq!((quick.taken, quick.end), (2, NoticePassEnd::NothingDue));
        let heard = receiver.heard.lock().expect("what was heard");
        let heard: Vec<String> = heard
            .iter()
            .map(|(_, request)| String::from_utf8_lossy(request.url.expose()).into_owned())
            .collect();
        assert_eq!(
            heard,
            [
                "https://rp.saffui.github.io/sound",
                "https://rp.saffui.github.io/unheard"
            ]
        );
        assert_eq!(
            scene.count_waiting(),
            2,
            "the others wait for another sender"
        );
        let mut known = scene.paces.list_known();
        known.sort_by(|one, other| one.client_id.cmp(&other.client_id));
        assert_eq!(
            known,
            [client("mute"), client("sound"), client("unheard")],
            "a client that registered itself is never kept"
        );
    }

    #[test]
    fn a_call_says_the_pace_of_its_client_and_a_slow_answer_makes_it_slow() {
        let scene = Scene::start();
        let realm = scene.scope.realm().as_uuid();
        let sound = NoticeClient {
            realm,
            client_id: "sound".to_owned(),
        };
        for (answer, took, quick) in [
            (Ok(200), QUICK, true),
            (Ok(200), wait(1), false),
            (Ok(500), QUICK, true),
            (Err(CallFailure::NameUnknown), QUICK, false),
        ] {
            scene.enqueue("sound");
            let receiver = Scripted::answering(&scene.clock, &[(answer, took)]);
            scene.pass(&receiver);
            assert_eq!(
                scene.paces.list_quick() == [sound.clone()],
                quick,
                "{answer:?} in {took:?}"
            );
            // What was not taken is no longer claimed by then.
            scene.wait(120);
        }
    }

    /// The receivers the model of the notices plays against.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Ok,
        Slow,
        Mute,
        Fault,
        Refusing,
        Redirecting,
        Flaky,
        /// It answers 200 once the call gave up.
        Late,
    }

    /// Draws from a seed, the same for every run of it.
    struct Draws(Mutex<u64>);

    impl Draws {
        fn draw(&self, below: u64) -> u64 {
            let mut state = self.0.lock().expect("the draws");
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (*state >> 33) % below
        }

        fn draw_millis(&self, below_seconds: u64) -> std::time::Duration {
            std::time::Duration::from_millis(self.draw(below_seconds * 1_000))
        }
    }

    /// A clock that moves only when every future that runs beside the others
    /// waits for it, to the first instant one of them waits for.
    struct Virtual {
        clock: Arc<FixedClock>,
        wakes: Mutex<Vec<OffsetDateTime>>,
    }

    impl Virtual {
        async fn sleep(&self, time: std::time::Duration) {
            let at = self.clock.now() + time;
            self.wakes.lock().expect("the wakes").push(at);
            std::future::poll_fn(|_| {
                if self.clock.now() >= at {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }

        /// Runs every future side by side until each ended, or the clock
        /// reached `end`.
        fn run<'a>(
            &self,
            mut futures: Vec<Pin<Box<dyn Future<Output = ()> + 'a>>>,
            end: OffsetDateTime,
        ) {
            let mut context = Context::from_waker(Waker::noop());
            loop {
                futures.retain_mut(|future| future.as_mut().poll(&mut context).is_pending());
                if futures.is_empty() {
                    return;
                }
                let now = self.clock.now();
                let mut wakes = self.wakes.lock().expect("the wakes");
                let before = wakes.len();
                wakes.retain(|at| *at > now);
                if wakes.len() < before {
                    continue;
                }
                match wakes.iter().min().copied() {
                    Some(next) if next <= end => self.clock.advance((next - now).unsigned_abs()),
                    _ => return,
                }
            }
        }
    }

    /// Receivers of each kind, known by the client the address names.
    struct Receivers<'a> {
        time: &'a Virtual,
        draws: &'a Draws,
        kinds: Vec<(String, Kind)>,
        heard: Mutex<Vec<(String, OffsetDateTime)>>,
    }

    #[async_trait]
    impl LogoutCaller for Receivers<'_> {
        fn budget(&self) -> std::time::Duration {
            CALL
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            let address = String::from_utf8_lossy(request.url.expose()).into_owned();
            let client = address.rsplit('/').next().unwrap_or_default().to_owned();
            let kind = self
                .kinds
                .iter()
                .find(|(known, _)| *known == client)
                .map_or(Kind::Ok, |(_, kind)| *kind);
            // A slow lookup or handshake, now and then, before it is heard.
            let reach = if self.draws.draw(5) == 0 {
                self.draws.draw_millis(9)
            } else {
                std::time::Duration::ZERO
            };
            self.time.sleep(reach).await;
            let attempt = {
                let mut heard = self.heard.lock().expect("heard");
                let attempt = heard.iter().filter(|(known, _)| *known == client).count();
                heard.push((client, self.time.clock.now()));
                attempt
            };
            let left = CALL.saturating_sub(reach);
            let (took, answer) = match kind {
                Kind::Ok => (QUICK, Ok(200)),
                Kind::Slow => ((wait(5) + self.draws.draw_millis(4)).min(left), Ok(204)),
                Kind::Mute | Kind::Late => (left, Err(CallFailure::TimedOut)),
                Kind::Fault => (QUICK, Ok(500)),
                Kind::Refusing => (QUICK, Ok(400)),
                Kind::Redirecting => (QUICK, Ok(302)),
                Kind::Flaky => (QUICK, Ok(if attempt < 1 { 500 } else { 200 })),
            };
            self.time.sleep(took).await;
            answer
        }
    }

    /// An outbox whose claims now and then come back late, and whose
    /// settlements wait for the link, within its patience.
    struct Waiting<'a> {
        kept: Arc<MemoryStorage>,
        time: &'a Virtual,
        draws: &'a Draws,
    }

    #[async_trait]
    impl NoticeRelay for Waiting<'_> {
        async fn claim_notice(
            &self,
            asked: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            let claimed = self.kept.claim_notice(asked).await;
            if self.draws.draw(10) == 0 {
                self.time.sleep(self.draws.draw_millis(15)).await;
            }
            claimed
        }

        async fn settle_notice(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
            left: Duration,
        ) -> Result<Settled, StorageError> {
            if self.draws.draw(10) == 0 {
                self.time.sleep(self.draws.draw_millis(14)).await;
            }
            self.kept.settle_notice(claimed, settlement, left).await
        }

        async fn remove_expired_notices(
            &self,
            most: u32,
            left: Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            self.kept.remove_expired_notices(most, left).await
        }

        async fn list_deferring_realms(
            &self,
            most: u32,
            room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            self.kept.list_deferring_realms(most, room).await
        }
    }

    /// One run of the model: `nodes` of four senders each, three of any
    /// client and one of the clients the node knows as quick, run side by
    /// side, each resting three to five seconds after a pass, until the
    /// notices expired a minute ago. `mutes` mute notices are written first,
    /// then one of each kind, then one of a sound client every node knows as
    /// quick. Returns what was heard, and when the notices expire.
    fn play(
        seed: u64,
        nodes: usize,
        mutes: usize,
    ) -> (Vec<(String, OffsetDateTime)>, OffsetDateTime) {
        let scene = Scene::start();
        let draws = Draws(Mutex::new(seed));
        let kinds = [
            Kind::Ok,
            Kind::Slow,
            Kind::Fault,
            Kind::Refusing,
            Kind::Redirecting,
            Kind::Flaky,
            Kind::Late,
        ];
        let mut written: Vec<(String, Kind)> = (0..mutes)
            .map(|at| (format!("mute-{at}"), Kind::Mute))
            .collect();
        written.extend(kinds.iter().map(|kind| (format!("{kind:?}"), *kind)));
        written.push(("quick".to_owned(), Kind::Ok));
        let notices: Vec<LogoutNotice> = written
            .iter()
            .map(|(client, _)| LogoutNotice {
                address: format!("https://rp.saffui.github.io/{client}"),
                ..scene.describe(client, 120)
            })
            .collect();
        scene.write(scene.scope, &notices);
        let expires = scene.app.now() + Duration::seconds(120);
        let time = Virtual {
            clock: Arc::clone(&scene.clock),
            wakes: Mutex::default(),
        };
        let relay = Waiting {
            kept: Arc::clone(&scene.outbox),
            time: &time,
            draws: &draws,
        };
        let receivers = Receivers {
            time: &time,
            draws: &draws,
            kinds: written,
            heard: Mutex::default(),
        };
        let paces: Vec<NoticePaces> = (0..nodes).map(|_| NoticePaces::default()).collect();
        let quick = NoticeClient {
            realm: scene.scope.realm().as_uuid(),
            client_id: "quick".to_owned(),
        };
        for known in &paces {
            known.record_call(quick.clone(), true, QUICK);
        }
        let end = expires + Duration::minutes(1);
        let mut senders: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
        for known in &paces {
            for lane in NODE_SENDERS {
                let (scene, relay, receivers, time, draws) =
                    (&scene, &relay, &receivers, &time, &draws);
                senders.push(Box::pin(async move {
                    time.sleep(draws.draw_millis(5)).await;
                    let mut parts = Parts::default();
                    while scene.app.now() < end {
                        let bounds = PassBounds {
                            budget: std::time::Duration::from_mins(1),
                            stopping: &scene.stopping,
                        };
                        let sender = NoticeSender { lane, paces: known };
                        let passed = run_notice_pass(
                            &scene.app, relay, receivers, sender, bounds, &mut parts,
                        );
                        passed.await.expect("a pass");
                        time.sleep(wait(3) + draws.draw_millis(2)).await;
                    }
                }));
            }
        }
        time.run(senders, end);
        let heard = receivers.heard.lock().expect("heard").clone();
        (heard, expires)
    }

    /// Clients named `turn-*` answer at once while the node holds them slow,
    /// or knows nothing of them, and hold the call its ten seconds while it
    /// holds them quick; `mute-*` hold every call; any other answers at once.
    struct Hostile<'a> {
        time: &'a Virtual,
        paces: &'a NoticePaces,
        realm: uuid::Uuid,
        heard: Mutex<Vec<(String, OffsetDateTime)>>,
    }

    #[async_trait]
    impl LogoutCaller for Hostile<'_> {
        fn budget(&self) -> std::time::Duration {
            CALL
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            let address = String::from_utf8_lossy(request.url.expose()).into_owned();
            let client = address.rsplit('/').next().unwrap_or_default().to_owned();
            let held_quick = self.paces.list_quick().contains(&NoticeClient {
                realm: self.realm,
                client_id: client.clone(),
            });
            let holds = client.starts_with("mute-") || (client.starts_with("turn-") && held_quick);
            self.heard
                .lock()
                .expect("heard")
                .push((client, self.time.clock.now()));
            if holds {
                self.time.sleep(CALL).await;
                return Err(CallFailure::TimedOut);
            }
            self.time.sleep(QUICK).await;
            Ok(if address.contains("/turn-") { 500 } else { 200 })
        }
    }

    /// A notice for `client`, posted at an address that names it, of a client
    /// that registered itself or not.
    fn describe_for(scene: &Scene, client: &str, public_only: bool) -> LogoutNotice {
        LogoutNotice {
            address: format!("https://rp.saffui.github.io/{client}"),
            public_only,
            ..scene.describe(client, 120)
        }
    }

    /// One node of four senders, three of any client and one of the quick
    /// ones, side by side on `time` until `end`, the notices of `writes`
    /// written as each comes due, their tokens minted then.
    fn run_node(
        scene: &Scene,
        caller: &dyn LogoutCaller,
        paces: &NoticePaces,
        time: &Virtual,
        writes: Vec<(std::time::Duration, Vec<LogoutNotice>)>,
        end: OffsetDateTime,
    ) {
        let start = scene.app.now();
        let mut running: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
        running.push(Box::pin(async move {
            for (at, notices) in writes {
                let now = scene.app.now() - start;
                let left = std::time::Duration::try_from(Duration::ZERO + at - now);
                time.sleep(left.unwrap_or_default()).await;
                let minted = i64::try_from(at.as_secs()).expect("seconds");
                let notices: Vec<LogoutNotice> = notices
                    .into_iter()
                    .map(|notice| LogoutNotice {
                        expires_at: notice.expires_at + minted,
                        ..notice
                    })
                    .collect();
                scene.write(scene.scope, &notices);
            }
        }));
        for (at, lane) in NODE_SENDERS.into_iter().enumerate() {
            running.push(Box::pin(async move {
                let rested = u64::try_from(at).expect("a sender") * 300;
                time.sleep(std::time::Duration::from_millis(rested)).await;
                let mut parts = Parts::default();
                while scene.app.now() < end {
                    let bounds = PassBounds {
                        budget: std::time::Duration::from_mins(1),
                        stopping: &scene.stopping,
                    };
                    let sender = NoticeSender { lane, paces };
                    let passed = run_notice_pass(
                        &scene.app,
                        scene.outbox.as_ref(),
                        caller,
                        sender,
                        bounds,
                        &mut parts,
                    );
                    passed.await.expect("a pass");
                    time.sleep(wait(4)).await;
                }
            }));
        }
        time.run(running, end);
    }

    /// How long after it was written each notice of `client` was heard.
    fn list_heard_after(
        heard: &[(String, OffsetDateTime)],
        client: &str,
        written: &[std::time::Duration],
        start: OffsetDateTime,
    ) -> Vec<Option<Duration>> {
        written
            .iter()
            .map(|at| {
                let from = start + *at;
                heard
                    .iter()
                    .filter(|(known, when)| known == client && *when >= from)
                    .map(|(_, when)| *when - from)
                    .min()
            })
            .collect()
    }

    /// A hundred clients that registered themselves answer at once while the
    /// node holds them slow and hold the call while it holds them quick, a
    /// round of sign-outs every thirty seconds; a client an administrator made,
    /// of the same realm, is posted each of its notices within seconds.
    #[test]
    fn a_client_that_answers_by_turns_holds_no_notice_of_a_client_an_administrator_made() {
        let scene = Scene::start();
        let realm = scene.scope.realm().as_uuid();
        let paces = NoticePaces::default();
        paces.record_call(
            NoticeClient {
                realm,
                client_id: "partner".to_owned(),
            },
            true,
            QUICK,
        );
        let time = Virtual {
            clock: Arc::clone(&scene.clock),
            wakes: Mutex::default(),
        };
        let caller = Hostile {
            time: &time,
            paces: &paces,
            realm,
            heard: Mutex::default(),
        };
        let start = scene.app.now();
        let rounds: Vec<std::time::Duration> = (0..4).map(|round| wait(round * 30)).collect();
        let partner: Vec<std::time::Duration> = rounds.iter().map(|at| *at + wait(5)).collect();
        let mut writes = Vec::new();
        for (round, after) in rounds.iter().zip(&partner) {
            let turns = (0..100).map(|at| describe_for(&scene, &format!("turn-{at}"), true));
            writes.push((*round, turns.collect()));
            writes.push((*after, vec![describe_for(&scene, "partner", false)]));
        }

        run_node(
            &scene,
            &caller,
            &paces,
            &time,
            writes,
            start + Duration::seconds(240),
        );

        let heard = caller.heard.lock().expect("heard").clone();
        let after = list_heard_after(&heard, "partner", &partner, start);
        assert!(
            after
                .iter()
                .all(|after| after.is_some_and(|after| after <= Duration::seconds(10))),
            "{after:?}"
        );
    }

    /// The application of the realm stopped answering: a notice of it every
    /// five seconds. Ten sound clients of the realm that registered
    /// themselves are each posted before their token expires.
    #[test]
    fn sound_clients_that_registered_themselves_are_posted_beside_a_mute_application_of_their_realm()
     {
        let scene = Scene::start();
        let realm = scene.scope.realm().as_uuid();
        let paces = NoticePaces::default();
        let time = Virtual {
            clock: Arc::clone(&scene.clock),
            wakes: Mutex::default(),
        };
        let caller = Hostile {
            time: &time,
            paces: &paces,
            realm,
            heard: Mutex::default(),
        };
        let start = scene.app.now();
        let mut writes: Vec<(std::time::Duration, Vec<LogoutNotice>)> = (0..22)
            .map(|at| {
                (
                    wait(at * 5),
                    vec![describe_for(&scene, "mute-portal", false)],
                )
            })
            .collect();
        let written: Vec<std::time::Duration> = (0..10).map(|at| wait(20 + at * 7)).collect();
        for (at, when) in written.iter().enumerate() {
            writes.push((
                *when,
                vec![describe_for(&scene, &format!("own-{at}"), true)],
            ));
        }
        writes.sort_by_key(|(at, _)| *at);

        run_node(
            &scene,
            &caller,
            &paces,
            &time,
            writes,
            start + Duration::seconds(240),
        );

        let heard = caller.heard.lock().expect("heard").clone();
        let after: Vec<Option<Duration>> = written
            .iter()
            .enumerate()
            .map(|(at, when)| list_heard_after(&heard, &format!("own-{at}"), &[*when], start)[0])
            .collect();
        assert!(
            after
                .iter()
                .all(|after| after.is_some_and(|after| after <= Duration::seconds(105))),
            "{after:?}"
        );
    }

    /// Twelve clients that registered themselves answered at once, and hold
    /// every call now; a client an administrator made is written after them,
    /// and is posted long before its token expires.
    #[test]
    fn clients_that_answered_quickly_then_hold_every_call_keep_no_client_waiting() {
        let scene = Scene::start();
        let realm = scene.scope.realm().as_uuid();
        let paces = NoticePaces::default();
        let mut notices = Vec::new();
        for at in 0..12 {
            let client = format!("mute-{at}");
            paces.record_call(
                NoticeClient {
                    realm,
                    client_id: client.clone(),
                },
                true,
                QUICK,
            );
            notices.push(describe_for(&scene, &client, true));
        }
        paces.record_call(
            NoticeClient {
                realm,
                client_id: "legit".to_owned(),
            },
            true,
            QUICK,
        );
        let time = Virtual {
            clock: Arc::clone(&scene.clock),
            wakes: Mutex::default(),
        };
        let caller = Hostile {
            time: &time,
            paces: &paces,
            realm,
            heard: Mutex::default(),
        };
        let start = scene.app.now();
        let writes = vec![
            (wait(0), notices),
            (wait(1), vec![describe_for(&scene, "legit", false)]),
        ];

        run_node(
            &scene,
            &caller,
            &paces,
            &time,
            writes,
            start + Duration::seconds(150),
        );

        let heard = caller.heard.lock().expect("heard").clone();
        let after = list_heard_after(&heard, "legit", &[wait(1)], start);
        assert!(
            after[0].is_some_and(|after| after <= Duration::seconds(10)),
            "{after:?}"
        );
    }

    /// The properties the model of the notices holds, played on the passes
    /// themselves, side by side on many nodes, their claims coming back late
    /// now and then and their settlements waiting for the link: nothing is
    /// heard after the token expired, a refusal is heard once at most and a
    /// success once, no notice is tried more than four times; alone, a sound
    /// receiver is heard, and beside twenty mute ones, the quick sound client
    /// is. What it does not play: a node that dies or stalls, and clocks apart.
    #[test]
    fn the_passes_of_many_nodes_keep_what_the_model_of_the_notices_holds() {
        for seed in 0..60_u64 {
            let nodes = usize::try_from(seed % 3 + 1).expect("nodes");
            let mutes = if seed < 30 { 0 } else { 20 };
            let (heard, expires) = play(seed, nodes, mutes);
            let case = format!("seed {seed}, {nodes} nodes, {mutes} mute: {heard:?}");
            assert!(
                heard.iter().all(|(_, at)| *at <= expires),
                "after exp: {case}"
            );
            let count = |client: &str| heard.iter().filter(|(known, _)| known == client).count();
            assert_eq!(count("quick"), 1, "{case}");
            for (client, most) in [
                ("Ok", 1),
                ("Slow", 1),
                ("Refusing", 1),
                ("Redirecting", 1),
                ("Flaky", 2),
                ("Fault", 4),
                ("Late", 4),
            ] {
                let heard = count(client);
                assert!(heard <= most, "{client} heard {heard} times: {case}");
                if mutes == 0 {
                    assert!(heard >= 1.min(most), "{client} never heard: {case}");
                    if client != "Fault" && client != "Late" {
                        assert_eq!(heard, most, "{client}: {case}");
                    }
                }
            }
            for at in 0..mutes {
                assert!(count(&format!("mute-{at}")) <= 4, "{case}");
            }
        }
    }
}

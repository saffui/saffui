//! The timers of a node. Each calls a pass of the core and says what it did.

pub(crate) mod notices;
pub(crate) mod webhooks;

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use actix_rt::task::JoinHandle;
use saffui_core::app::App;
use saffui_core::directory::email::EMAIL_CODE_LIFETIME;
use saffui_core::events::relay::{PassBounds, PassEnd, Relay, RelayReport, Turns, run_relay_pass};
use saffui_core::ports::clock::Clock;
use saffui_core::ports::delivery::Mailer;
use saffui_core::ports::random::Random;
use saffui_core::retention::{PurgeOutcome, PurgeReport, Retention, run_retention_pass};
use tracing::{error, info, warn};

/// How often a node offers to run the retention pass. Every node offers;
/// one of them does it.
const RETENTION_PERIOD: Duration = Duration::from_mins(10);

/// How long a pass goes on removing: a tenth of the period, room for millions
/// of rows, and a pass ends long before the next one is offered.
const RETENTION_BUDGET: Duration = Duration::from_mins(1);

/// How long a node rests after a pass of the relay before the next, drawn
/// between these each time. Every node passes, and a message is sent by one
/// of them. One put off waits for a multiple of the longest: were that every
/// rest, the node that put it off could be the first back to it, each time,
/// until its attempts are spent.
const RELAY_RESTS: RangeInclusive<Duration> = Duration::from_secs(3)..=Duration::from_secs(5);

/// How many times its rest a node waits at most after a pass that met a mail
/// relay which did not take what it was handed. Each such pass doubles it,
/// until the relay settles a message: a hosted one is not hammered with a
/// password it refuses, and one that is back is found in a minute of rest.
const LONGEST_STRETCH: u32 = 12;
const LONGEST_RELAY_REST: Duration = RELAY_RESTS.end().saturating_mul(LONGEST_STRETCH);

/// How long after the last of them such passes are forgotten: none of the
/// codes it was handed is of use by then. A pass that found nothing due says
/// nothing of the relay: another node may have sent it all.
const OUTAGES_LIFETIME: Duration = EMAIL_CODE_LIFETIME.unsigned_abs();
const _: () = assert!(OUTAGES_LIFETIME.as_secs() >= 10 * LONGEST_RELAY_REST.as_secs());

/// How long a pass of the relay goes on claiming. What expired is removed
/// between two passes: a mail relay that is slow on each message keeps it
/// there no longer than that, and the message claimed last.
const RELAY_BUDGET: Duration = Duration::from_mins(1);
// A tenth of the time a code lives at most: what waits is mostly codes.
const _: () =
    assert!(EMAIL_CODE_LIFETIME.whole_seconds().unsigned_abs() >= 10 * RELAY_BUDGET.as_secs());

/// How often a timer that waits looks at whether the node stops.
const STOP_SLICE: Duration = Duration::from_millis(100);

/// Starts the timer of retention on the runtime of the caller. The first
/// pass runs at once: a node that restarts often still purges. Each pass
/// runs as a task of its own: one that panics is said, and the next tick
/// runs the next.
pub(crate) fn start_retention(retention: Arc<dyn Retention>, clock: Arc<dyn Clock>) {
    start_retention_every(retention, clock, RETENTION_PERIOD);
}

fn start_retention_every(retention: Arc<dyn Retention>, clock: Arc<dyn Clock>, period: Duration) {
    actix_rt::spawn(async move {
        loop {
            let pass = {
                let retention = Arc::clone(&retention);
                let now = clock.now();
                actix_rt::spawn(async move {
                    run_retention_pass(retention.as_ref(), now, RETENTION_BUDGET).await
                })
            };
            match pass.await {
                Ok(Ok(Some(report))) => {
                    info!(
                        pending_requests = report.pending_requests.removed,
                        codes = report.codes.removed,
                        refresh_tokens = report.refresh_tokens.removed,
                        sessions = report.sessions.removed,
                        known_browsers = report.known_browsers.removed,
                        failure_counters = report.failure_counters.removed,
                        key_enrollments = report.key_enrollments.removed,
                        outbox_messages = report.outbox_messages.removed,
                        client_assertions = report.client_assertions.removed,
                        registered_clients = report.registered_clients.removed,
                        pushed_requests = report.pushed_requests.removed,
                        password_resets = report.password_resets.removed,
                        "retention pass done"
                    );
                    warn_unfinished_tables(&report);
                }
                // Another node holds the lock: the work is being done.
                Ok(Ok(None)) => {}
                // The pass could not start, lost its link, or failed on every
                // table. Tried again at the next tick: serving does not wait on it.
                Ok(Err(_)) => error!("retention pass failed"),
                Err(_) => error!("retention pass panicked"),
            }
            // Waited from the end of the pass: one that took long is not
            // followed by those it made late.
            actix_rt::time::sleep(period).await;
        }
    });
}

/// Starts the timer of the relay on the runtime of the caller, as the one of
/// retention: the first pass runs at once, and one that panics is said. Once
/// `stopping` is raised no pass starts, the one that runs claims nothing
/// more, and the timer ends with it: whoever waits for the timer gives the
/// message at hand the time to be sent and settled.
pub(crate) fn start_relay(
    app: App,
    outbox: Arc<dyn Relay>,
    mailer: Option<Arc<dyn Mailer>>,
    stopping: Arc<AtomicBool>,
) -> JoinHandle<()> {
    start_relay_resting(app, outbox, mailer, stopping, RELAY_RESTS)
}

fn start_relay_resting(
    app: App,
    outbox: Arc<dyn Relay>,
    mailer: Option<Arc<dyn Mailer>>,
    stopping: Arc<AtomicBool>,
    rests: RangeInclusive<Duration>,
) -> JoinHandle<()> {
    let random = Arc::clone(&app.random);
    actix_rt::spawn(async move {
        let mut turns = Turns::default();
        let mut outages = Outages::default();
        while !stopping.load(Ordering::Relaxed) {
            let (app, outbox, mailer) = (app.clone(), Arc::clone(&outbox), mailer.clone());
            let raised = Arc::clone(&stopping);
            let mut lent = std::mem::take(&mut turns);
            let pass = actix_rt::spawn(async move {
                let bounds = PassBounds {
                    budget: RELAY_BUDGET,
                    stopping: &raised,
                };
                let mailer = mailer.as_deref();
                let passed = run_relay_pass(&app, outbox.as_ref(), mailer, bounds, &mut lent);
                (passed.await, lent)
            });
            // A pass that panicked takes what each realm had of its part along.
            let passed = pass.await.map(|(passed, lent)| {
                turns = lent;
                passed
            });
            match &passed {
                Ok(Ok(report)) if *report == RelayReport::default() => {}
                Ok(Ok(report)) => info!(
                    sent = report.sent,
                    delayed = report.delayed,
                    given_back = report.given_back,
                    given_up = report.given_up,
                    expired = report.expired,
                    lost = report.lost,
                    "relay pass done"
                ),
                // Its cause is said where it failed. What was not settled is
                // claimed again once its claim runs out.
                Ok(Err(failure)) => error!(code = failure.code.slug(), "relay pass failed"),
                Err(_) => error!("relay pass panicked"),
            }
            let report = passed.as_ref().ok().and_then(|passed| passed.as_ref().ok());
            outages = count_outages(outages, report, Instant::now());
            if !report.is_some_and(is_followed_at_once) {
                let rest = draw_rest(random.as_ref(), &rests);
                let end = report.map(|report| report.end);
                let rest = stretch_rest(rest, end, outages.passes);
                wait_unless_stopping(rest, &stopping).await;
            }
        }
    })
}

/// Whether another pass follows at once: others may be due after as many as
/// a pass claims. Not after one that only gave messages back, or removed
/// what expired, for a node that opens none would go round without a rest.
fn is_followed_at_once(report: &RelayReport) -> bool {
    report.end == PassEnd::MessagesSpent && has_settled_messages(report)
}

/// Whether a message was settled: sent, put off or given up.
fn has_settled_messages(report: &RelayReport) -> bool {
    report.sent + report.delayed + report.given_up > 0
}

/// The passes that met a mail relay which did not take what it was handed,
/// since it last settled a message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Outages {
    passes: u32,
    last: Option<Instant>,
}

/// Counts a pass that ended `now`, with a report unless it failed or panicked.
fn count_outages(before: Outages, report: Option<&RelayReport>, now: Instant) -> Outages {
    let forgotten = before
        .last
        .is_some_and(|last| now.saturating_duration_since(last) >= OUTAGES_LIFETIME);
    let known = if forgotten || report.is_some_and(has_settled_messages) {
        Outages::default()
    } else {
        before
    };
    match report.map(|report| report.end) {
        Some(PassEnd::RelayDown) => Outages {
            passes: known.passes.saturating_add(1),
            last: Some(now),
        },
        Some(
            PassEnd::NothingDue
            | PassEnd::MessagesSpent
            | PassEnd::BudgetSpent
            | PassEnd::NodeStopping,
        )
        | None => known,
    }
}

/// How long to rest after a pass that ended so, or that failed, after as many
/// that met no mail relay. One that failed may have met it too.
fn stretch_rest(rest: Duration, end: Option<PassEnd>, outages: u32) -> Duration {
    match end {
        Some(PassEnd::RelayDown) | None => {
            rest.saturating_mul(2_u32.saturating_pow(outages).min(LONGEST_STRETCH))
        }
        Some(
            PassEnd::NothingDue
            | PassEnd::MessagesSpent
            | PassEnd::BudgetSpent
            | PassEnd::NodeStopping,
        ) => rest,
    }
}

/// Draws how long to rest between two bounds, each length as likely as any
/// other. Without a random source, the longest.
fn draw_rest(random: &dyn Random, rests: &RangeInclusive<Duration>) -> Duration {
    let mut drawn = [0; 4];
    if random.fill(&mut drawn).is_err() {
        return *rests.end();
    }
    let span = rests.end().saturating_sub(*rests.start());
    *rests.start() + span * u32::from_be_bytes(drawn) / u32::MAX
}

async fn wait_unless_stopping(rest: Duration, stopping: &AtomicBool) {
    let ends_at = Instant::now() + rest;
    while !stopping.load(Ordering::Relaxed) {
        let left = ends_at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        actix_rt::time::sleep(left.min(STOP_SLICE)).await;
    }
}

/// What sends on a node: the mail of the outbox, the webhooks, and the
/// logout tokens of the outbox.
pub(crate) struct Relaying {
    pub(crate) mail: JoinHandle<()>,
    pub(crate) webhooks: JoinHandle<()>,
    pub(crate) notices: JoinHandle<()>,
}

/// Waits for what sends to end, as long as `patience` for all: past it, the
/// message or the call at hand is cut short, and another node takes it once
/// its claim runs out.
pub(crate) async fn wait_for_relay(relaying: Relaying, patience: Duration) {
    let ends_at = Instant::now() + patience;
    for (timer, late) in [
        (
            relaying.mail,
            "the relay was still in a pass when the node stopped",
        ),
        (
            relaying.webhooks,
            "a webhook was still being sent to when the node stopped",
        ),
        (
            relaying.notices,
            "a logout token was still being posted when the node stopped",
        ),
    ] {
        let left = ends_at.saturating_duration_since(Instant::now());
        if actix_rt::time::timeout(left, timer).await.is_err() {
            warn!("{late}");
        }
    }
}

/// Says each table a pass left unfinished: one that fails at every pass, or
/// never catches up, would otherwise grow unseen.
fn warn_unfinished_tables(report: &PurgeReport) {
    for (table, purged) in report.list_tables() {
        match purged.outcome {
            PurgeOutcome::Done => {}
            PurgeOutcome::RowsLeft => warn!(
                table,
                removed = purged.removed,
                "retention left rows to the next pass"
            ),
            PurgeOutcome::Failed => warn!(
                table,
                removed = purged.removed,
                "retention failed on a table"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use actix_rt::task::JoinHandle;
    use async_trait::async_trait;
    use saffui_core::app::App;
    use saffui_core::events::outbox::enqueue_mail;
    use saffui_core::events::relay::{
        Claim, Claimed, ClaimedMessage, ExpiredMessage, PassEnd, Relay, RelayReport, Settled,
        Settlement, Share,
    };
    use saffui_core::events::{Channel, MailContent, OutboxMessage};
    use saffui_core::ports::crypto::WrappedDataKey;
    use saffui_core::ports::delivery::{DeliveryFailure, DeliveryStep, Mail, Mailer};
    use saffui_core::ports::random::{Random, RandomUnavailable};
    use saffui_core::ports::storage::StorageError;
    use saffui_core::retention::{PurgeCutoffs, PurgeReport, Retention};
    use saffui_core::tenancy::RealmScope;
    use saffui_core::testkit::clock::FixedClock;
    use saffui_core::testkit::delivery::RecordingMailer;
    use saffui_core::testkit::fixtures::create_realm;
    use saffui_core::testkit::memory::MemoryStorage;
    use saffui_core::testkit::random::CountingRandom;
    use uuid::Uuid;

    use super::{
        LONGEST_STRETCH, Outages, RELAY_RESTS, Relaying, count_outages, draw_rest,
        is_followed_at_once, start_relay_resting, start_retention_every, stretch_rest,
        wait_for_relay,
    };

    /// A work whose first pass panics, and whose others take `pass`.
    struct Passes {
        started: AtomicU32,
        pass: Duration,
    }

    impl Passes {
        fn taking(pass: Duration) -> Self {
            Self {
                started: AtomicU32::new(0),
                pass,
            }
        }

        async fn run(&self) {
            assert!(
                self.started.fetch_add(1, Ordering::SeqCst) > 0,
                "a first pass that panics"
            );
            // Blocked, as a pass that keeps the thread is: the timer is late.
            std::thread::sleep(self.pass);
            actix_rt::task::yield_now().await;
        }

        fn count(&self) -> u32 {
            self.started.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl Retention for Passes {
        async fn purge_expired(
            &self,
            _cutoffs: PurgeCutoffs,
            _budget: Duration,
        ) -> Result<Option<PurgeReport>, StorageError> {
            self.run().await;
            Ok(None)
        }
    }

    #[async_trait]
    impl Relay for Passes {
        async fn claim_message(
            &self,
            _share: Share,
            _claim: &Claim,
        ) -> Result<Claimed, StorageError> {
            unreachable!("without a mailer nothing is claimed")
        }

        async fn settle_message(
            &self,
            _claimed: &ClaimedMessage,
            _settlement: Settlement,
        ) -> Result<Settled, StorageError> {
            unreachable!("without a mailer nothing is settled")
        }

        async fn remove_expired_messages(
            &self,
            _most: u32,
        ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError> {
            self.run().await;
            Ok(Vec::new())
        }

        async fn read_data_key(
            &self,
            _tenant: Uuid,
            _realm: Uuid,
            _generation: u32,
        ) -> Result<Option<WrappedDataKey>, StorageError> {
            unreachable!("without a mailer no key is read")
        }
    }

    /// Starts one of the two timers, on a work that takes `pass` and is run
    /// again `period` after.
    type Start = fn(Duration, Duration) -> Arc<Passes>;

    const TIMERS: [Start; 2] = [
        |pass, period| {
            let work = Arc::new(Passes::taking(pass));
            start_retention_every(work.clone(), Arc::new(FixedClock::default()), period);
            work
        },
        |pass, period| {
            let work = Arc::new(Passes::taking(pass));
            let (app, _storage) = MemoryStorage::wire();
            start_relay_resting(app, work.clone(), None, Arc::default(), period..=period);
            work
        },
    ];

    /// Waits until a work was run as often, and returns how long it took.
    async fn wait_for_passes(work: &Passes, passes: u32, started: Instant) -> Duration {
        while work.count() < passes {
            assert!(started.elapsed() < Duration::from_secs(10), "no pass comes");
            actix_rt::time::sleep(Duration::from_millis(5)).await;
        }
        started.elapsed()
    }

    #[test]
    fn a_pass_that_panics_leaves_the_timer_running() {
        for start in TIMERS {
            actix_rt::System::new().block_on(async move {
                let started = Instant::now();
                let work = start(Duration::ZERO, Duration::from_millis(5));
                wait_for_passes(&work, 3, started).await;
            });
        }
    }

    /// Passes made late by one that took long would all come at once.
    #[test]
    fn a_pass_that_took_long_is_followed_by_a_whole_period() {
        let (pass, period) = (Duration::from_millis(130), Duration::from_millis(100));
        for start in TIMERS {
            actix_rt::System::new().block_on(async move {
                let started = Instant::now();
                let work = start(pass, period);
                let took = wait_for_passes(&work, 4, started).await;

                // The one that panicked takes no time, and the last one only
                // started: three waits and two passes lie between.
                assert!(took >= period * 3 + pass * 2, "four passes in {took:?}");
            });
        }
    }

    /// Writes as many messages in the outbox of a realm.
    async fn enqueue(app: &App, scope: RealmScope, to: &str, messages: u32) {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        for _ in 0..messages {
            let content = MailContent {
                to: to.to_owned(),
                subject: "A subject".to_owned(),
                text: "A code".to_owned(),
            };
            let lifetime = time::Duration::minutes(10);
            enqueue_mail(app, work.as_mut(), &content, lifetime)
                .await
                .expect("a message");
        }
        work.commit().await.expect("a commit");
    }

    /// Writes a message nobody opens in the outbox of a realm.
    async fn plant_unopened(app: &App, scope: RealmScope, lifetime: time::Duration) {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        work.insert_outbox_message(&OutboxMessage {
            id: Uuid::from_u128(1),
            channel: Channel::Email,
            purpose: None,
            recipient: None,
            sealed_content: b"not sealed".to_vec(),
            lifetime,
        })
        .await
        .expect("a message nobody opens");
        work.commit().await.expect("a commit");
    }

    /// An outbox, a relay over it that counts its passes, and the mailer it
    /// hands messages to.
    struct Node {
        app: App,
        relay: Arc<Counted>,
        mailer: Arc<RecordingMailer>,
        stopping: Arc<AtomicBool>,
    }

    impl Node {
        fn over(app: &App, outbox: &Arc<MemoryStorage>) -> Self {
            Self {
                app: app.clone(),
                relay: Arc::new(Counted::over(outbox)),
                mailer: Arc::default(),
                stopping: Arc::default(),
            }
        }

        /// One whose keys are the wrong ones.
        fn blind_over(app: &App, outbox: &Arc<MemoryStorage>) -> Self {
            let relay = Counted {
                opens: false,
                ..Counted::over(outbox)
            };
            Self {
                relay: Arc::new(relay),
                ..Self::over(app, outbox)
            }
        }

        /// One whose third pass fails, and whose fourth panics.
        fn broken_over(app: &App, outbox: &Arc<MemoryStorage>) -> Self {
            let relay = Counted {
                breaks: true,
                ..Counted::over(outbox)
            };
            Self {
                relay: Arc::new(relay),
                ..Self::over(app, outbox)
            }
        }

        fn start(&self, period: Duration) -> JoinHandle<()> {
            let mailer: Arc<dyn Mailer> = self.mailer.clone();
            self.start_with(mailer, period)
        }

        fn start_with(&self, mailer: Arc<dyn Mailer>, period: Duration) -> JoinHandle<()> {
            start_relay_resting(
                self.app.clone(),
                self.relay.clone(),
                Some(mailer),
                self.stopping.clone(),
                period..=period,
            )
        }

        fn count_sent(&self) -> usize {
            self.mailer.read_handed().len()
        }

        fn count_passes(&self) -> usize {
            self.relay.starts.lock().expect("the starts").len()
        }

        fn count_settled(&self) -> usize {
            self.relay.settled.lock().expect("the settlements").len()
        }
    }

    /// Waits until something is, for as long as a machine under load takes.
    async fn wait_until(mut is_so: impl FnMut() -> bool) {
        let started = Instant::now();
        while !is_so() {
            assert!(started.elapsed() < Duration::from_secs(30), "it never is");
            actix_rt::time::sleep(Duration::from_millis(5)).await;
        }
    }

    const HOUR: Duration = Duration::from_hours(1);

    #[test]
    fn a_pass_is_followed_at_once_by_another_when_it_was_full_and_settled_something() {
        let full = RelayReport {
            end: PassEnd::MessagesSpent,
            ..RelayReport::default()
        };
        let given_back = RelayReport {
            given_back: 100,
            expired: 1,
            lost: 1,
            ..full
        };
        assert!(!is_followed_at_once(&full));
        assert!(!is_followed_at_once(&given_back));
        for settled in [
            RelayReport {
                sent: 1,
                ..given_back
            },
            RelayReport {
                delayed: 1,
                ..given_back
            },
            RelayReport {
                given_up: 1,
                ..given_back
            },
        ] {
            assert!(is_followed_at_once(&settled), "{settled:?}");
            for end in [
                PassEnd::NothingDue,
                PassEnd::BudgetSpent,
                PassEnd::RelayDown,
                PassEnd::NodeStopping,
            ] {
                let ended = RelayReport { end, ..settled };
                assert!(!is_followed_at_once(&ended), "{ended:?}");
            }
        }
    }

    /// Waited after each, a pass that sends as many as it may would leave
    /// what else is due for nothing: the period here is an hour.
    #[test]
    fn a_pass_that_sent_as_many_as_it_may_is_followed_at_once_by_another() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            enqueue(&app, scope, "ada@example.org", 250).await;
            let node = Node::over(&app, &outbox);

            node.start(HOUR);

            wait_until(|| node.count_sent() == 250).await;
        });
    }

    /// One message a node cannot open among those it sends changes nothing.
    #[test]
    fn a_pass_that_gave_a_message_back_is_followed_at_once_by_another_if_it_sent_some() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            let unopened = create_realm(&app, "unopened").await;
            plant_unopened(&app, unopened, time::Duration::minutes(10)).await;
            let scope = create_realm(&app, "acme").await;
            enqueue(&app, scope, "ada@example.org", 250).await;
            let node = Node::over(&app, &outbox);

            node.start(HOUR);

            wait_until(|| node.count_sent() == 250).await;
        });
    }

    #[test]
    fn what_each_realm_had_of_its_part_is_kept_from_a_pass_to_the_next() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            for number in 0..10 {
                let scope = create_realm(&app, &format!("full-{number}")).await;
                enqueue(&app, scope, "full@example.org", 40).await;
            }
            let last = create_realm(&app, "last").await;
            enqueue(&app, last, "last@example.org", 1).await;
            let node = Node::over(&app, &outbox);

            node.start(HOUR);

            wait_until(|| node.count_sent() == 401).await;
            let place = node
                .mailer
                .read_handed()
                .iter()
                .position(|mail| mail.to.as_str() == "last@example.org");
            assert_eq!(place, Some(100), "the first of the second pass");
        });
    }

    /// A relay over an outbox that says when each pass started and each
    /// message was settled, and opens none or breaks if a test has it.
    struct Counted {
        outbox: Arc<MemoryStorage>,
        opens: bool,
        breaks: bool,
        starts: Mutex<Vec<Instant>>,
        settled: Mutex<Vec<Instant>>,
        removed: AtomicUsize,
    }

    impl Counted {
        fn over(outbox: &Arc<MemoryStorage>) -> Self {
            Self {
                outbox: Arc::clone(outbox),
                opens: true,
                breaks: false,
                starts: Mutex::default(),
                settled: Mutex::default(),
                removed: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl Relay for Counted {
        async fn claim_message(
            &self,
            share: Share,
            claim: &Claim,
        ) -> Result<Claimed, StorageError> {
            // As a database does, it leaves the thread to the others.
            actix_rt::task::yield_now().await;
            self.outbox.claim_message(share, claim).await
        }

        async fn settle_message(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
        ) -> Result<Settled, StorageError> {
            let settled = self.outbox.settle_message(claimed, settlement).await;
            let mut instants = self.settled.lock().expect("the settlements");
            instants.push(Instant::now());
            settled
        }

        async fn remove_expired_messages(
            &self,
            most: u32,
        ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError> {
            let pass = {
                let mut starts = self.starts.lock().expect("the starts");
                starts.push(Instant::now());
                starts.len()
            };
            match pass {
                3 if self.breaks => return Err(StorageError::Failed),
                4 if self.breaks => panic!("a pass that panics"),
                _ => {}
            }
            let removed = self.outbox.remove_expired_messages(most).await?;
            self.removed.fetch_add(removed.len(), Ordering::Relaxed);
            Ok(removed)
        }

        async fn read_data_key(
            &self,
            tenant: Uuid,
            realm: Uuid,
            generation: u32,
        ) -> Result<Option<WrappedDataKey>, StorageError> {
            if self.opens {
                self.outbox.read_data_key(tenant, realm, generation).await
            } else {
                Ok(None)
            }
        }
    }

    /// More realms than a pass claims messages: it ends as full as one that
    /// sent them, and gave every one of them back. Nor is what expired of
    /// use to anybody: it is removed, and the node rests all the same.
    #[test]
    fn a_node_that_opens_no_message_rests_between_its_passes() {
        actix_rt::System::new().block_on(async {
            for expired in [false, true] {
                let (app, outbox) = MemoryStorage::wire();
                for number in 0..120 {
                    let scope = create_realm(&app, &format!("realm-{number}")).await;
                    enqueue(&app, scope, "ada@example.org", 1).await;
                }
                if expired {
                    let scope = create_realm(&app, "expired").await;
                    plant_unopened(&app, scope, time::Duration::ZERO).await;
                }
                let node = Node::blind_over(&app, &outbox);
                let period = Duration::from_millis(300);

                node.start(period);
                wait_until(|| node.count_settled() > 100 && node.count_passes() > 1).await;

                let settled = node.relay.settled.lock().expect("the settlements")[99];
                let next = node.relay.starts.lock().expect("the starts")[1];
                let rested = next - settled;
                assert!(rested >= period, "{expired}: {rested:?}");
                assert_eq!(node.count_sent(), 0);
                let removed = node.relay.removed.load(Ordering::Relaxed);
                assert_eq!(removed, usize::from(expired));
            }
        });
    }

    /// Draws as it is told, from the last to the first, then nothing.
    struct Told(Mutex<Vec<u8>>);

    impl Random for Told {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            let told = self.0.lock().expect("the draws").pop();
            buffer.fill(told.ok_or(RandomUnavailable)?);
            Ok(())
        }
    }

    #[test]
    fn a_rest_is_drawn_between_its_bounds_and_is_the_longest_when_none_can_be() {
        let draw = |told: &[u8]| draw_rest(&Told(Mutex::new(told.to_vec())), &RELAY_RESTS);
        assert_eq!(draw(&[0]), Duration::from_secs(3));
        assert_eq!(draw(&[255]), Duration::from_secs(5));
        assert_eq!(draw(&[]), Duration::from_secs(5));

        let random = CountingRandom::default();
        let rests: Vec<_> = (0..1_000)
            .map(|_| draw_rest(&random, &RELAY_RESTS))
            .collect();
        assert!(rests.iter().all(|rest| RELAY_RESTS.contains(rest)));
        assert!(rests.windows(2).all(|pair| pair[0] != pair[1]));
        // In each quarter of the two seconds, about as many.
        for quarter in 0..4 {
            let from = Duration::from_secs(3) + Duration::from_millis(500) * quarter;
            let within = from..from + Duration::from_millis(500);
            let drawn = rests.iter().filter(|rest| within.contains(*rest)).count();
            assert!((200..300).contains(&drawn), "{drawn} in {within:?}");
        }
    }

    #[test]
    fn each_rest_of_a_node_is_drawn_anew() {
        actix_rt::System::new().block_on(async {
            let (mut app, outbox) = MemoryStorage::wire();
            let told = Arc::new(Told(Mutex::new(vec![255, 0])));
            app.random = told.clone();
            let node = Node::over(&app, &outbox);

            // None, then an hour. Without a mailer nothing else is drawn.
            let rests = Duration::ZERO..=HOUR;
            start_relay_resting(app, node.relay.clone(), None, Arc::default(), rests);

            wait_until(|| told.0.lock().expect("the draws").is_empty()).await;
            assert_eq!(node.count_passes(), 2);
        });
    }

    #[test]
    fn a_node_that_stops_ends_its_timer_and_starts_no_pass_more() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            enqueue(&app, scope, "ada@example.org", 1).await;
            let node = Node::over(&app, &outbox);
            // It waits for an hour when it is told: it does not wait it out.
            let timer = node.start(HOUR);
            wait_until(|| node.count_settled() == 1).await;
            enqueue(&app, scope, "bob@example.org", 1).await;

            node.stopping.store(true, Ordering::Relaxed);

            let ended = actix_rt::time::timeout(Duration::from_secs(30), timer).await;
            assert!(ended.is_ok_and(|ended| ended.is_ok()), "the timer ends");
            assert_eq!((node.count_sent(), node.count_passes()), (1, 1));
        });
    }

    /// Takes a message when it is told to, and no sooner.
    #[derive(Default)]
    struct Held {
        handed: AtomicBool,
        taken: AtomicBool,
    }

    #[async_trait]
    impl Mailer for Held {
        fn budget(&self) -> Duration {
            Duration::from_mins(2)
        }

        async fn send_mail(&self, _mail: Mail) -> Result<(), DeliveryFailure> {
            self.handed.store(true, Ordering::Relaxed);
            while !self.taken.load(Ordering::Relaxed) {
                actix_rt::time::sleep(Duration::from_millis(5)).await;
            }
            Ok(())
        }
    }

    #[test]
    fn a_node_that_stops_waits_for_the_message_at_hand_and_no_longer_than_it_drains() {
        actix_rt::System::new().block_on(async {
            for in_time in [true, false] {
                let (app, outbox) = MemoryStorage::wire();
                let scope = create_realm(&app, "acme").await;
                enqueue(&app, scope, "ada@example.org", 2).await;
                let node = Node::over(&app, &outbox);
                let held = Arc::new(Held::default());
                let timer = node.start_with(held.clone(), HOUR);
                wait_until(|| held.handed.load(Ordering::Relaxed)).await;
                node.stopping.store(true, Ordering::Relaxed);
                held.taken.store(in_time, Ordering::Relaxed);
                let drain = Duration::from_millis(if in_time { 20_000 } else { 200 });
                let started = Instant::now();

                let (webhooks, notices) = (actix_rt::spawn(async {}), actix_rt::spawn(async {}));
                let relaying = Relaying {
                    mail: timer,
                    webhooks,
                    notices,
                };
                let waited = wait_for_relay(relaying, drain);
                let waited = actix_rt::time::timeout(Duration::from_secs(30), waited);
                assert!(waited.await.is_ok(), "{in_time}: for ever");

                assert_eq!(node.count_settled(), usize::from(in_time), "{in_time}");
                assert_eq!(started.elapsed() >= drain, !in_time, "{in_time}");
            }
        });
    }

    /// The drain is one wait, whatever is late: not one for each.
    #[test]
    fn a_node_that_stops_waits_for_what_sends_as_long_as_it_drains_in_all() {
        actix_rt::System::new().block_on(async {
            let stuck = || actix_rt::spawn(std::future::pending::<()>());
            let relaying = Relaying {
                mail: stuck(),
                webhooks: stuck(),
                notices: stuck(),
            };
            let drain = Duration::from_secs(1);
            let started = Instant::now();

            wait_for_relay(relaying, drain).await;

            let waited = started.elapsed();
            assert!(waited >= drain && waited < drain * 2, "{waited:?}");
        });
    }

    /// Answers every message as a mail relay that is down does.
    struct Down;

    #[async_trait]
    impl Mailer for Down {
        fn budget(&self) -> Duration {
            Duration::from_mins(2)
        }

        async fn send_mail(&self, _mail: Mail) -> Result<(), DeliveryFailure> {
            Err(DeliveryFailure::Link {
                step: DeliveryStep::Connection,
                kind: std::io::ErrorKind::ConnectionRefused,
            })
        }
    }

    const DOWN: RelayReport = RelayReport {
        sent: 0,
        delayed: 0,
        given_back: 1,
        given_up: 0,
        expired: 0,
        lost: 0,
        end: PassEnd::RelayDown,
    };

    #[test]
    fn the_rest_doubles_after_each_pass_that_meets_no_mail_relay_until_it_is_a_minute() {
        let now = Instant::now();
        let mut outages = Outages::default();
        for (shortest, longest) in [(6, 10), (12, 20), (24, 40), (36, 60), (36, 60)] {
            outages = count_outages(outages, Some(&DOWN), now);
            for (rest, expected) in [
                (RELAY_RESTS.start(), shortest),
                (RELAY_RESTS.end(), longest),
            ] {
                // One that failed may have met the relay too.
                for end in [Some(PassEnd::RelayDown), None] {
                    let stretched = stretch_rest(*rest, end, outages.passes);
                    assert_eq!(stretched, Duration::from_secs(expected), "{outages:?}");
                }
            }
        }
        let stretched = stretch_rest(*RELAY_RESTS.end(), Some(PassEnd::RelayDown), u32::MAX);
        assert_eq!(stretched, Duration::from_mins(1), "however long it lasts");
        let rest = stretch_rest(*RELAY_RESTS.start(), None, 0);
        assert_eq!(rest, *RELAY_RESTS.start(), "nothing says the relay is down");
    }

    #[test]
    fn a_message_the_relay_settles_puts_the_rest_back_to_what_it_was_and_nothing_else_does() {
        let now = Instant::now();
        let met_before = |passes| Outages {
            passes,
            last: Some(now),
        };
        let count =
            |passes, report: Option<&RelayReport>| count_outages(met_before(passes), report, now);
        assert_eq!(count(0, Some(&DOWN)), met_before(1));
        assert_eq!(count(4, Some(&DOWN)), met_before(5));
        assert_eq!(count(4, None), met_before(4), "one that failed");
        let unsettled = RelayReport {
            given_back: 1,
            expired: 1,
            lost: 1,
            ..DOWN
        };
        assert_eq!(count(4, Some(&unsettled)), met_before(5));
        for end in [
            PassEnd::NothingDue,
            PassEnd::MessagesSpent,
            PassEnd::BudgetSpent,
            PassEnd::NodeStopping,
        ] {
            let unsettled = RelayReport { end, ..unsettled };
            assert_eq!(count(4, Some(&unsettled)), met_before(4), "{end:?}");
            for settled in [
                RelayReport {
                    sent: 1,
                    ..unsettled
                },
                RelayReport {
                    delayed: 1,
                    ..unsettled
                },
                RelayReport {
                    given_up: 1,
                    ..unsettled
                },
            ] {
                assert_eq!(count(4, Some(&settled)), Outages::default(), "{settled:?}");
                let then_down = RelayReport {
                    end: PassEnd::RelayDown,
                    ..settled
                };
                assert_eq!(count(4, Some(&then_down)), met_before(1));
            }
            // Whatever came before, it rests as it always does.
            for rest in [*RELAY_RESTS.start(), *RELAY_RESTS.end()] {
                assert_eq!(stretch_rest(rest, Some(end), 4), rest, "{end:?}");
            }
        }
    }

    /// A pass that finds nothing does not say that the relay is back: of two
    /// nodes, one may be refused each time the other sent it all.
    #[test]
    fn the_passes_that_met_no_mail_relay_are_forgotten_ten_minutes_after_the_last() {
        let last = Instant::now();
        let before = Outages {
            passes: 4,
            last: Some(last),
        };
        let after = |seconds| last + Duration::from_secs(seconds);
        let nothing = RelayReport::default();
        for report in [Some(&nothing), None] {
            for soon in [0, 60, 599] {
                assert_eq!(count_outages(before, report, after(soon)), before);
            }
            for late in [600, 3_600] {
                let counted = count_outages(before, report, after(late));
                assert_eq!(counted, Outages::default());
            }
        }
        for (seconds, passes) in [(599, 5), (600, 1)] {
            let counted = count_outages(before, Some(&DOWN), after(seconds));
            let last = Some(after(seconds));
            assert_eq!(counted, Outages { passes, last });
        }
    }

    #[test]
    fn a_node_whose_mail_relay_is_down_leaves_it_alone_longer_after_each_pass() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            enqueue(&app, scope, "ada@example.org", 1).await;
            let node = Node::over(&app, &outbox);
            let period = Duration::from_millis(20);

            node.start_with(Arc::new(Down), period);
            wait_until(|| node.count_passes() > 5).await;

            let starts = node.relay.starts.lock().expect("the starts");
            for (pair, times) in starts.windows(2).zip([2, 4, 8, 12, 12]) {
                let rested = pair[1] - pair[0];
                assert!(rested >= period * times, "{times}: {rested:?}");
            }
        });
    }

    /// Nothing says that it did not meet the relay too, nor that it is back.
    #[test]
    fn a_pass_that_fails_or_panics_while_the_mail_relay_is_down_rests_as_the_one_before() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            enqueue(&app, scope, "ada@example.org", 1).await;
            let node = Node::broken_over(&app, &outbox);
            let period = Duration::from_millis(20);

            node.start_with(Arc::new(Down), period);
            wait_until(|| node.count_passes() > 5).await;

            let starts = node.relay.starts.lock().expect("the starts");
            for (pair, times) in starts.windows(2).zip([2, 4, 4, 4, 8]) {
                let rested = pair[1] - pair[0];
                assert!(rested >= period * times, "{times}: {rested:?}");
            }
        });
    }

    /// Full, the pass that sends is followed at once by another: it puts the
    /// rest back all the same.
    #[test]
    fn a_node_whose_mail_relay_is_back_rests_from_then_on_as_if_it_never_was_down() {
        actix_rt::System::new().block_on(async {
            let (app, outbox) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            enqueue(&app, scope, "ada@example.org", 101).await;
            let node = Node::over(&app, &outbox);
            let down = Err(DeliveryFailure::Link {
                step: DeliveryStep::Connection,
                kind: std::io::ErrorKind::ConnectionRefused,
            });
            let answers = [vec![down; 3], vec![Ok(()); 100], vec![down]].concat();
            for answer in answers {
                node.mailer.answer_next(answer);
            }
            let period = Duration::from_millis(200);

            node.start(period);
            // Three that meet nobody, the full one, one that meets nobody.
            wait_until(|| node.count_passes() > 5).await;

            let starts = node.relay.starts.lock().expect("the starts");
            assert!(starts[3] - starts[2] >= period * 8, "the third doubled");
            let rested = starts[5] - starts[4];
            assert!(rested >= period * 2 && rested < period * 11, "{rested:?}");
        });
    }

    /// Two nodes over one outbox, both alive, and both passing for as long as
    /// the one sends: what the other gives back, it sends in its next pass.
    #[test]
    fn a_node_that_cannot_send_keeps_no_message_from_one_that_can() {
        actix_rt::System::new().block_on(async {
            for blind in [false, true] {
                let (app, outbox) = MemoryStorage::wire();
                let scope = create_realm(&app, "acme").await;
                let period = Duration::from_millis(40);
                let able = Node::over(&app, &outbox);
                let unable = if blind {
                    Node::blind_over(&app, &outbox)
                } else {
                    Node::over(&app, &outbox)
                };
                // The one that cannot send passes first, and as often: its
                // rest is that of the other once it is as long as it gets.
                enqueue(&app, scope, "ada@example.org", 1).await;
                if blind {
                    unable.start(period);
                } else {
                    unable.start_with(Arc::new(Down), period / LONGEST_STRETCH);
                }
                wait_until(|| unable.count_settled() > 0).await;
                able.start(period);

                let met_alone = unable.count_settled();
                let mut sent = 0;
                while sent < 10 || unable.count_settled() < met_alone + 5 {
                    sent += 1;
                    let passes = able.count_passes();
                    wait_until(|| able.count_sent() == sent).await;
                    let passes = able.count_passes() - passes;
                    assert!(passes <= 3, "message {sent}: {passes} passes");
                    assert!(sent < 200, "{blind}: the two hardly ever meet");
                    enqueue(&app, scope, "ada@example.org", 1).await;
                }

                assert_eq!(unable.count_sent(), 0);
            }
        });
    }
}

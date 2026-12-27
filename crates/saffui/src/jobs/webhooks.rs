//! What sends to the webhooks on a node: a task that looks for those that are
//! due, and senders that take them in turn.

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use actix_rt::task::JoinHandle;
use saffui_core::events::webhooks::deliver::{Courier, Looked, Tally, Turn};
use saffui_core::events::webhooks::missed::MissedReport;
use saffui_core::events::webhooks::turns::Lane;
use saffui_core::ports::random::Random;
use tracing::{error, info, warn};

use super::{RELAY_RESTS, draw_rest, wait_unless_stopping};

/// As many realms are sent to at once, by one sender each, of which one is
/// kept from those that are slow.
const SENDERS: [Lane; 4] = [Lane::Any, Lane::Any, Lane::Any, Lane::Quick];

/// How many times as long as its statements took a node rests before it goes
/// round the heads again, up to `MOST_LOOK_REST`: up to there, looking at the
/// realms takes a tenth of one core of the database per node at most.
const LOOK_SHARE: u32 = 10;

/// The longest rest a round earns. The price, assumed: past three seconds of
/// statements a round, looking takes more than a tenth of one core per node,
/// and an event waits for no more than the round and half a minute.
const MOST_LOOK_REST: Duration = Duration::from_secs(30);

/// How long a sender with nothing to send waits before it asks again what the
/// node found meanwhile. It asks the memory of the node, and nobody else.
const IDLE_REST: Duration = Duration::from_millis(100);

/// Starts what sends to webhooks on the runtime of the caller: what looks for
/// those that are due, and its senders. Each look and each part of a realm is
/// a task of its own: one that panics is said, and the next follows. Once
/// `stopping` is raised nothing is claimed, and what is returned ends with the
/// call at hand, once it is settled.
pub(crate) fn start_webhooks(
    courier: Courier,
    random: Arc<dyn Random>,
    stopping: Arc<AtomicBool>,
) -> JoinHandle<()> {
    start_webhooks_resting(courier, random, stopping, RELAY_RESTS)
}

fn start_webhooks_resting(
    courier: Courier,
    random: Arc<dyn Random>,
    stopping: Arc<AtomicBool>,
    rests: RangeInclusive<Duration>,
) -> JoinHandle<()> {
    let courier = Arc::new(courier);
    let node = Arc::new(Sending {
        random,
        stopping,
        rests,
    });
    let looking = actix_rt::spawn(keep_looking(Arc::clone(&courier), Arc::clone(&node)));
    let senders =
        SENDERS.map(|lane| actix_rt::spawn(keep_sending(Arc::clone(&courier), lane, node.clone())));
    actix_rt::spawn(async move {
        for sender in senders {
            let _ = sender.await;
        }
        let _ = looking.await;
        say_sent(courier.take_tally(), courier.count_long_missed());
    })
}

/// What the tasks that send to webhooks share.
struct Sending {
    random: Arc<dyn Random>,
    stopping: Arc<AtomicBool>,
    rests: RangeInclusive<Duration>,
}

impl Sending {
    fn draw_rest(&self) -> Duration {
        draw_rest(self.random.as_ref(), &self.rests)
    }

    async fn rest(&self, rest: Duration) {
        wait_unless_stopping(rest, &self.stopping).await;
    }
}

/// Goes round the heads, window by window, for as long as the node runs. A
/// look whose heads could not be read is made again where it was; one that
/// stopped at a realm it could not look at goes on after it, once rested.
async fn keep_looking(courier: Arc<Courier>, node: Arc<Sending>) {
    let mut after = None;
    let mut was_full = false;
    let mut unclaimed = (0, 0);
    while !node.stopping.load(Ordering::Relaxed) {
        let courier = Arc::clone(&courier);
        let looking = Arc::clone(&courier);
        let look = actix_rt::spawn(async move { looking.look(after).await }).await;
        let rest = match look {
            Ok(Ok(Looked::Further(last))) => {
                after = Some(last);
                was_full = false;
                continue;
            }
            Ok(Ok(Looked::Round)) => {
                after = None;
                was_full = false;
                rest_after_round(courier.take_look_spent(), node.draw_rest())
            }
            // Said where it failed: the realms after it are not kept waiting.
            Ok(Ok(Looked::Unexamined(realm))) => {
                after = Some(realm);
                was_full = false;
                node.draw_rest()
            }
            Ok(Ok(Looked::Full)) => {
                if !was_full {
                    warn!(
                        "as many webhooks are due as a node keeps: it looks for no other until it sent to some"
                    );
                }
                was_full = true;
                node.draw_rest()
            }
            Ok(Err(failure)) => {
                error!(code = failure.code.slug(), "the look for webhooks failed");
                node.draw_rest()
            }
            Err(_) => {
                error!("the look for webhooks panicked");
                node.draw_rest()
            }
        };
        let (tally, stuck) = (courier.take_tally(), courier.count_long_missed());
        let before = std::mem::replace(&mut unclaimed, (tally.missed, stuck));
        if is_worth_saying(tally, before, unclaimed) {
            say_sent(tally, stuck);
        }
        if let Some(report) = courier.find_long_missed() {
            say_missed(&report);
        }
        node.rest(rest).await;
    }
}

/// Whether a round line says anything: what the round did but missed claims,
/// or how many are missed and stuck, from `before` to `after`.
fn is_worth_saying(tally: Tally, before: (u32, usize), after: (u32, usize)) -> bool {
    after != before || (Tally { missed: 0, ..tally }) != Tally::default()
}

/// How long to rest once the heads were gone round, after statements that
/// took that long, not counting the wait for the link.
fn rest_after_round(looked_for: Duration, drawn: Duration) -> Duration {
    let earned = looked_for.saturating_mul(LOOK_SHARE).min(MOST_LOOK_REST);
    drawn.max(earned)
}

/// Sends to webhooks in turn, for as long as the node runs.
async fn keep_sending(courier: Arc<Courier>, lane: Lane, node: Arc<Sending>) {
    while !node.stopping.load(Ordering::Relaxed) {
        let (courier, raised) = (Arc::clone(&courier), Arc::clone(&node.stopping));
        let turn = actix_rt::spawn(async move { courier.send_next(lane, &raised).await });
        let rest = match turn.await {
            Ok(Ok(Turn::Taken)) => continue,
            Ok(Ok(Turn::Nothing)) => IDLE_REST,
            Ok(Ok(Turn::GaveBack)) => node.draw_rest(),
            // Its cause is said where it failed. What was not settled is
            // claimed again once its claim runs out.
            Ok(Err(failure)) => {
                error!(code = failure.code.slug(), "a webhook could not be sent to");
                node.draw_rest()
            }
            Err(_) => {
                error!("the sending to a webhook panicked");
                node.draw_rest()
            }
        };
        node.rest(rest).await;
    }
}

/// Says what was sent to webhooks since the last rest, if anything was,
/// and how many found due were not claimed for long.
fn say_sent(tally: Tally, stuck: usize) {
    if tally != Tally::default() || stuck > 0 {
        info!(
            sent = tally.sent,
            failed = tally.failed,
            given_back = tally.given_back,
            stopped = tally.stopped,
            lost = tally.lost,
            missed = tally.missed,
            crowded = tally.crowded,
            signing = tally.signing,
            stuck,
            "webhook round done"
        );
    }
}

/// Warns of the webhooks found due and not claimed for long: how many, since
/// when, the oldest few by realm and webhook, and whether there may be more
/// than the node keeps.
fn say_missed(report: &MissedReport) {
    let examples: Vec<String> = report
        .examples
        .iter()
        .map(|key| format!("{}/{}", key.realm, key.webhook))
        .collect();
    warn!(
        count = report.count,
        since = %report.since,
        ?examples,
        full = report.full,
        "webhooks found due cannot be claimed"
    );
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::ops::RangeInclusive;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use actix_rt::task::JoinHandle;
    use async_trait::async_trait;
    use saffui_core::app::App;
    use saffui_core::authz::admin::authorize_admin_call;
    use saffui_core::authz::capability::Capability;
    use saffui_core::events::webhooks::deliver::{
        ChainEvent, Claimed, ClaimedWebhook, Courier, Examined, Heads, RealmHead, RealmKey, Sent,
        Settled, Settlement, Tally, WebhookClaim, WebhookRelay,
    };
    use saffui_core::events::webhooks::manage::create_webhook;
    use saffui_core::events::webhooks::turns::{DueWebhook, WebhookKey};
    use saffui_core::ports::crypto::WrappedDataKey;
    use saffui_core::ports::delivery::{
        CallFailure, CrowdKind, WebhookAnswer, WebhookCaller, WebhookRequest,
    };
    use saffui_core::ports::random::{Random, RandomUnavailable};
    use saffui_core::ports::storage::StorageError;
    use saffui_core::testkit::fixtures::{create_administrator, create_person, create_realm};
    use saffui_core::testkit::memory::MemoryStorage;
    use tracing::Dispatch;
    use tracing::subscriber::NoSubscriber;
    use uuid::Uuid;

    use super::{is_worth_saying, rest_after_round, start_webhooks_resting};
    use crate::jobs::{Relaying, wait_for_relay};

    const HOUR: Duration = Duration::from_hours(1);
    const AT_ONCE: RangeInclusive<Duration> = Duration::ZERO..=Duration::ZERO;

    /// Opens a webhook in a realm of its own, with as many events to send.
    async fn open_webhook(app: &App, realm: &str, events: usize) {
        let opens = [Capability::EgressWrite, Capability::AuditRead];
        let scope = create_realm(app, realm).await;
        let token = create_administrator(app, realm, scope, "operator", &opens).await;
        let caller = authorize_admin_call(app, realm, Some(&token), Capability::EgressWrite)
            .await
            .expect("an administrator");
        let url = "https://hooks.saffui.github.io/";
        create_webhook(app, &caller, url, &["person.created".to_owned()])
            .await
            .expect("a webhook");
        for number in 0..events {
            create_person(app, scope, &format!("ada-{number}"), "a passphrase of hers").await;
        }
    }

    /// How a storage the sending works on behaves, beyond keeping what it is told.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Storage {
        Sound,
        /// The second look fails, and the third panics.
        LooksBreak,
        /// The first claim fails, and the second panics.
        ClaimsBreak,
        ClaimsFail,
        /// Every look finds as many that are due as it goes over, and nothing
        /// is claimed in time.
        Endless,
        /// Three looks go round it.
        ThreeWindows,
        /// A look goes round it, and takes a fifth of a second while it tells
        /// that its statements took no time.
        SlowLink,
        /// A look goes round it at once, and tells that its statements took a
        /// third of a second.
        SlowStatements,
        /// As much, the statement that looks at its one realm.
        SlowExamine,
        /// A look goes over three realms, and the second cannot be looked at.
        ExamineBreaks,
    }

    struct Watched {
        kept: Arc<MemoryStorage>,
        behaves: Storage,
        looks: Mutex<Vec<Option<RealmKey>>>,
        examined: Mutex<Vec<RealmKey>>,
        claims: AtomicUsize,
        settled: AtomicUsize,
    }

    impl Watched {
        fn over(kept: &Arc<MemoryStorage>, behaves: Storage) -> Arc<Self> {
            Arc::new(Self {
                kept: Arc::clone(kept),
                behaves,
                looks: Mutex::default(),
                examined: Mutex::default(),
                claims: AtomicUsize::new(0),
                settled: AtomicUsize::new(0),
            })
        }

        fn read_looks(&self) -> Vec<Option<RealmKey>> {
            self.looks.lock().expect("the looks").clone()
        }

        fn read_examined(&self) -> Vec<RealmKey> {
            self.examined.lock().expect("the realms").clone()
        }

        fn count_claims(&self) -> usize {
            self.claims.load(Ordering::SeqCst)
        }
    }

    fn number_key(number: usize) -> RealmKey {
        let id = |value: usize| Uuid::from_u128(value as u128);
        RealmKey {
            tenant: id(1),
            realm: id(number),
        }
    }

    #[async_trait]
    impl WebhookRelay for Watched {
        async fn find_heads(
            &self,
            after: Option<RealmKey>,
            most: u32,
        ) -> Result<Heads, StorageError> {
            // As a database does, it leaves the thread to the others.
            actix_rt::task::yield_now().await;
            let looks = {
                let mut looks = self.looks.lock().expect("the looks");
                looks.push(after);
                looks.len()
            };
            match (self.behaves, looks) {
                (Storage::LooksBreak, 2) => return Err(StorageError::Failed),
                (Storage::LooksBreak, 3) => panic!("a look that panics"),
                _ => {}
            }
            match self.behaves {
                Storage::SlowLink => {
                    actix_rt::time::sleep(Duration::from_millis(200)).await;
                    return Ok(Heads::default());
                }
                Storage::SlowStatements => {
                    return Ok(Heads {
                        spent: Duration::from_millis(300),
                        ..Heads::default()
                    });
                }
                Storage::SlowExamine => {
                    let head = RealmHead {
                        key: number_key(1),
                        head: 1,
                    };
                    return Ok(Heads {
                        heads: vec![head],
                        ..Heads::default()
                    });
                }
                Storage::ExamineBreaks => {
                    let first = after.map_or(1, |after| after.realm.as_u128() + 1);
                    let heads = (first..=3).map(|number| RealmHead {
                        key: number_key(usize::try_from(number).expect("a realm")),
                        head: 1,
                    });
                    return Ok(Heads {
                        heads: heads.collect(),
                        ..Heads::default()
                    });
                }
                _ => {}
            }
            match self.behaves {
                Storage::ThreeWindows | Storage::LooksBreak => Ok(Heads {
                    heads: Vec::new(),
                    next: (looks % 3 != 0).then(|| number_key(looks)),
                    spent: Duration::from_millis(1),
                }),
                Storage::Endless => {
                    let most = usize::try_from(most).expect("a window");
                    let heads = (0..most).map(|number| RealmHead {
                        key: number_key(looks * most + number + 1),
                        head: 1,
                    });
                    Ok(Heads {
                        heads: heads.collect(),
                        next: Some(number_key(looks)),
                        spent: Duration::ZERO,
                    })
                }
                _ => self.kept.find_heads(after, most).await,
            }
        }

        async fn examine_realm(
            &self,
            realm: RealmKey,
            sent: Sent,
        ) -> Result<Examined, StorageError> {
            actix_rt::task::yield_now().await;
            self.examined.lock().expect("the realms").push(realm);
            if self.behaves == Storage::ExamineBreaks {
                if realm == number_key(2) {
                    return Err(StorageError::Failed);
                }
                return Ok(Examined::default());
            }
            if self.behaves == Storage::SlowExamine {
                return Ok(Examined {
                    spent: Duration::from_millis(300),
                    ..Examined::default()
                });
            }
            if self.behaves != Storage::Endless {
                return self.kept.examine_realm(realm, sent).await;
            }
            let due = (0..20).map(|number| DueWebhook {
                key: WebhookKey {
                    tenant: realm.tenant,
                    realm: realm.realm,
                    webhook: Uuid::from_u128((realm.realm.as_u128() << 8) + number),
                },
                failing: false,
                due_at: time::OffsetDateTime::UNIX_EPOCH,
                cursor: 0,
            });
            Ok(Examined {
                head: Some(1),
                due: due.collect(),
                ..Examined::default()
            })
        }

        async fn claim_webhook(&self, claim: &WebhookClaim) -> Result<Claimed, StorageError> {
            actix_rt::task::yield_now().await;
            let claims = self.claims.fetch_add(1, Ordering::SeqCst);
            match (self.behaves, claims) {
                (Storage::ClaimsFail, _) | (Storage::ClaimsBreak, 0) => Err(StorageError::Failed),
                (Storage::ClaimsBreak, 1) => panic!("a part that panics"),
                (Storage::Endless, _) => std::future::pending().await,
                _ => self.kept.claim_webhook(claim).await,
            }
        }

        async fn read_events(
            &self,
            claimed: &ClaimedWebhook,
            last: i64,
            most: u32,
        ) -> Result<Vec<ChainEvent>, StorageError> {
            self.kept.read_events(claimed, last, most).await
        }

        async fn settle_webhook(
            &self,
            claimed: &ClaimedWebhook,
            settlement: Settlement,
        ) -> Result<Settled, StorageError> {
            self.settled.fetch_add(1, Ordering::SeqCst);
            self.kept.settle_webhook(claimed, settlement).await
        }

        async fn read_data_key(
            &self,
            tenant: Uuid,
            realm: Uuid,
            generation: u32,
        ) -> Result<Option<WrappedDataKey>, StorageError> {
            WebhookRelay::read_data_key(self.kept.as_ref(), tenant, realm, generation).await
        }
    }

    /// Answers when it is told to, and no sooner, as it is told.
    struct Held {
        answers: AtomicBool,
        busy: bool,
        called: Mutex<Vec<String>>,
    }

    impl Held {
        fn until_told() -> Arc<Self> {
            Arc::new(Self {
                answers: AtomicBool::new(false),
                busy: false,
                called: Mutex::default(),
            })
        }

        fn answering(busy: bool) -> Arc<Self> {
            Arc::new(Self {
                answers: AtomicBool::new(true),
                busy,
                called: Mutex::default(),
            })
        }

        /// The issuer each call was made for.
        fn read_called(&self) -> Vec<String> {
            self.called.lock().expect("the calls").clone()
        }
    }

    #[async_trait]
    impl WebhookCaller for Held {
        fn budget(&self) -> Duration {
            Duration::from_secs(15)
        }

        async fn post_webhook(
            &self,
            request: WebhookRequest,
        ) -> Result<WebhookAnswer, CallFailure> {
            let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON");
            let source = body["source"].as_str().expect("an issuer").to_owned();
            self.called.lock().expect("the calls").push(source);
            while !self.answers.load(Ordering::SeqCst) {
                actix_rt::time::sleep(Duration::from_millis(5)).await;
            }
            if self.busy {
                return Err(CallFailure::Busy);
            }
            Ok(WebhookAnswer {
                status: 204,
                retry_after: None,
            })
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

    /// Long enough for whatever would follow to have come.
    async fn wait_a_while() {
        actix_rt::time::sleep(Duration::from_millis(400)).await;
    }

    fn start(
        app: &App,
        relay: &Arc<Watched>,
        caller: Arc<dyn WebhookCaller>,
        rests: RangeInclusive<Duration>,
    ) -> (JoinHandle<()>, Arc<AtomicBool>) {
        start_drawing(app, relay, caller, rests, Arc::clone(&app.random))
    }

    fn start_drawing(
        app: &App,
        relay: &Arc<Watched>,
        caller: Arc<dyn WebhookCaller>,
        rests: RangeInclusive<Duration>,
        random: Arc<dyn Random>,
    ) -> (JoinHandle<()>, Arc<AtomicBool>) {
        let courier = Courier::new(app.clone(), relay.clone(), caller);
        let stopping = Arc::new(AtomicBool::new(false));
        let timer = start_webhooks_resting(courier, random, Arc::clone(&stopping), rests);
        (timer, stopping)
    }

    /// Runs on the runtime of a node, where what is started never ends alone.
    fn run(work: impl Future<Output = ()>) {
        actix_rt::System::new().block_on(work);
    }

    #[test]
    fn four_realms_are_sent_to_at_once_and_one_realm_by_one_sender() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            for number in 0..6 {
                open_webhook(&app, &format!("realm-{number}"), 3).await;
            }
            let relay = Watched::over(&storage, Storage::Sound);
            let caller = Held::until_told();

            start(&app, &relay, caller.clone(), HOUR..=HOUR);
            wait_until(|| caller.read_called().len() == 4).await;
            wait_a_while().await;

            let issuers = caller.read_called();
            assert_eq!(issuers.len(), 4, "{issuers:?}");
            let distinct: HashSet<_> = issuers.iter().collect();
            assert_eq!(distinct.len(), 4, "{issuers:?}");
            caller.answers.store(true, Ordering::SeqCst);
            // Found by the one look: the next is an hour away.
            wait_until(|| caller.read_called().len() == 18).await;
            assert_eq!(relay.read_looks(), [None]);
        });
    }

    #[test]
    fn the_windows_of_the_table_are_looked_at_one_after_the_other_from_the_first_each_round() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            let relay = Watched::over(&storage, Storage::ThreeWindows);
            let rest = Duration::from_millis(5);

            start(&app, &relay, Held::until_told(), rest..=rest);
            wait_until(|| relay.read_looks().len() >= 6).await;

            let rounds = [None, Some(1), Some(2), None, Some(4), Some(5)];
            let rounds = rounds.map(|after| after.map(number_key));
            assert_eq!(relay.read_looks()[..6], rounds);
        });
    }

    #[test]
    fn a_look_that_fails_or_panics_is_made_again_where_it_was() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            let relay = Watched::over(&storage, Storage::LooksBreak);

            start(&app, &relay, Held::until_told(), AT_ONCE);
            wait_until(|| relay.read_looks().len() >= 5).await;

            let first = Some(number_key(1));
            assert_eq!(
                relay.read_looks()[..5],
                [None, first, first, first, Some(number_key(4))]
            );
        });
    }

    /// A realm that cannot be looked at keeps none after it waiting: the next
    /// look starts after it, once rested, and the next round looks at it
    /// again.
    #[test]
    fn a_look_that_stops_at_a_realm_goes_on_after_it_and_looks_at_it_again_next_round() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            let relay = Watched::over(&storage, Storage::ExamineBreaks);
            let draws = Arc::new(Draws::default());
            let rest = Duration::from_millis(5);

            start_drawing(&app, &relay, Held::until_told(), rest..=rest, draws.clone());
            wait_until(|| relay.read_looks().len() >= 4).await;

            let stopped = Some(number_key(2));
            assert_eq!(relay.read_looks()[..4], [None, stopped, None, stopped]);
            let round = [1, 2, 3].map(number_key);
            assert_eq!(relay.read_examined()[..6], [round, round].concat());
            assert!(draws.0.load(Ordering::SeqCst) >= 3, "a rest after each");
        });
    }

    /// What it waited for the link, or anything else, is no time its
    /// statements took: the rest is ten times theirs.
    #[test]
    fn the_rest_after_a_round_is_ten_times_what_its_statements_took_and_no_more() {
        run(async {
            for (behaves, rounds) in [
                (Storage::SlowLink, 4..100),
                (Storage::SlowStatements, 1..2),
                (Storage::SlowExamine, 1..2),
            ] {
                let (app, storage) = MemoryStorage::wire();
                let relay = Watched::over(&storage, behaves);
                let rest = Duration::from_millis(5);

                start(&app, &relay, Held::until_told(), rest..=rest);
                actix_rt::time::sleep(Duration::from_millis(1_500)).await;

                let looks = relay.read_looks().len();
                assert!(rounds.contains(&looks), "{looks} rounds");
            }
        });
    }

    /// Missed claims as many as before say nothing; anything else done does,
    /// webhooks whose names wait for others among it.
    #[test]
    fn a_round_line_is_written_for_what_was_done_but_the_same_missed_claims() {
        let missed = Tally {
            missed: 3,
            ..Tally::default()
        };
        assert!(!is_worth_saying(missed, (3, 1), (3, 1)));
        assert!(is_worth_saying(missed, (2, 1), (3, 1)), "more missed");
        let crowded = Tally {
            crowded: 1,
            ..missed
        };
        assert!(is_worth_saying(crowded, (3, 1), (3, 1)));
    }

    /// Half a minute at most: an event waits for the round and no more.
    #[test]
    fn a_round_that_took_long_is_followed_by_a_rest_ten_times_as_long_up_to_half_a_minute() {
        let seconds = Duration::from_secs;
        for (looked, drawn, rest) in [
            (Duration::ZERO, 3, seconds(3)),
            (Duration::from_millis(300), 1, seconds(3)),
            (Duration::from_millis(301), 3, Duration::from_millis(3_010)),
            (seconds(2), 5, seconds(20)),
            (seconds(10), 5, seconds(30)),
            (seconds(600), 5, seconds(30)),
            (seconds(10), 40, seconds(40)),
        ] {
            assert_eq!(rest_after_round(looked, seconds(drawn)), rest, "{looked:?}");
        }
    }

    /// Counts what is drawn of it.
    #[derive(Default)]
    struct Draws(AtomicUsize);

    impl Random for Draws {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            self.0.fetch_add(1, Ordering::SeqCst);
            buffer.fill(0);
            Ok(())
        }
    }

    #[test]
    fn a_node_that_keeps_as_many_as_it_may_looks_for_no_other_and_rests() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            let relay = Watched::over(&storage, Storage::Endless);
            let draws = Arc::new(Draws::default());

            let caller = Held::until_told();
            start_drawing(&app, &relay, caller, HOUR..=HOUR, draws.clone());
            wait_until(|| draws.0.load(Ordering::SeqCst) == 1).await;
            wait_a_while().await;

            assert_eq!(relay.read_looks().len(), 5, "a hundred thousand");
            assert_eq!(draws.0.load(Ordering::SeqCst), 1, "one rest, of an hour");
        });
    }

    /// Who panicked is the part, not the sender: four calls are made at once
    /// after it as before.
    #[test]
    fn a_sender_whose_part_panicked_goes_on_sending() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            for number in 0..10 {
                open_webhook(&app, &format!("realm-{number}"), 1).await;
            }
            let relay = Watched::over(&storage, Storage::ClaimsBreak);
            let caller = Held::until_told();

            start(&app, &relay, caller.clone(), AT_ONCE);

            wait_until(|| caller.read_called().len() == 4).await;
            assert!(relay.count_claims() >= 6, "two broke before");
        });
    }

    /// Takes a second and more for the realms whose name starts so, and no
    /// time for the others, and says when each call started and ended.
    struct Paced {
        slow: &'static str,
        calls: Mutex<Vec<(String, bool)>>,
    }

    impl Paced {
        fn count(&self, realm: &str, ended: bool) -> usize {
            let calls = self.calls.lock().expect("the calls");
            let of_realm = |(source, done): &&(String, bool)| {
                source.ends_with(&format!("/realms/{realm}")) && *done == ended
            };
            calls.iter().filter(of_realm).count()
        }
    }

    #[async_trait]
    impl WebhookCaller for Paced {
        fn budget(&self) -> Duration {
            Duration::from_secs(15)
        }

        async fn post_webhook(
            &self,
            request: WebhookRequest,
        ) -> Result<WebhookAnswer, CallFailure> {
            let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON");
            let source = body["source"].as_str().expect("an issuer").to_owned();
            let slow = source.contains(&format!("/realms/{}", self.slow));
            self.calls
                .lock()
                .expect("the calls")
                .push((source.clone(), false));
            if slow {
                actix_rt::time::sleep(Duration::from_millis(1_100)).await;
            }
            self.calls.lock().expect("the calls").push((source, true));
            Ok(WebhookAnswer {
                status: 204,
                retry_after: None,
            })
        }
    }

    /// As many slow realms as there are senders keep three of them: the fourth
    /// takes a quick realm at once, and none of the slow ones.
    #[test]
    fn a_quick_realm_is_sent_to_at_once_beside_as_many_slow_ones_as_there_are_senders() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            for number in 0..4 {
                open_webhook(&app, &format!("slow-{number}"), 30).await;
            }
            let relay = Watched::over(&storage, Storage::Sound);
            let caller = Arc::new(Paced {
                slow: "slow-",
                calls: Mutex::default(),
            });
            let rest = Duration::from_millis(20);
            let slow = |number: usize| format!("slow-{number}");

            start(&app, &relay, caller.clone(), rest..=rest);
            wait_until(|| (0..4).all(|number| caller.count(&slow(number), true) >= 1)).await;
            open_webhook(&app, "quick", 1).await;
            let written = Instant::now();
            wait_until(|| caller.count("quick", false) == 1).await;

            let waited = written.elapsed();
            assert!(waited < Duration::from_millis(2_500), "{waited:?}");
            // And every slow one goes on, by the others.
            wait_until(|| (0..4).all(|number| caller.count(&slow(number), true) >= 3)).await;
        });
    }

    #[test]
    fn a_part_that_fails_or_panics_leaves_the_senders_running() {
        run(async {
            let (app, storage) = MemoryStorage::wire();
            for number in 0..8 {
                open_webhook(&app, &format!("realm-{number}"), 1).await;
            }
            let relay = Watched::over(&storage, Storage::ClaimsBreak);
            let caller = Held::answering(false);

            start(&app, &relay, caller.clone(), AT_ONCE);

            // Looked at again, the two that broke are sent to as the others.
            wait_until(|| caller.read_called().len() == 8).await;
        });
    }

    /// Without a rest, each would go through all that waits, for nothing.
    #[test]
    fn a_sender_that_gives_back_or_fails_rests_before_it_takes_another() {
        run(async {
            for (behaves, busy) in [(Storage::Sound, true), (Storage::ClaimsFail, false)] {
                let (app, storage) = MemoryStorage::wire();
                for number in 0..9 {
                    open_webhook(&app, &format!("realm-{number}"), 1).await;
                }
                let relay = Watched::over(&storage, behaves);

                start(&app, &relay, Held::answering(busy), HOUR..=HOUR);
                wait_until(|| relay.count_claims() >= 4).await;
                wait_a_while().await;

                assert_eq!(relay.count_claims(), 4, "one by each sender");
            }
        });
    }

    /// Answers that the names of each realm wait for others, but for the
    /// realm `busy`, for which the node asks as many names as it may.
    struct Crowding;

    #[async_trait]
    impl WebhookCaller for Crowding {
        fn budget(&self) -> Duration {
            Duration::from_secs(15)
        }

        async fn post_webhook(
            &self,
            request: WebhookRequest,
        ) -> Result<WebhookAnswer, CallFailure> {
            let body: serde_json::Value = serde_json::from_slice(&request.body).expect("JSON");
            let source = body["source"].as_str().expect("an issuer");
            if source.ends_with("/realms/busy") {
                return Err(CallFailure::Busy);
            }
            Err(CallFailure::Crowded(CrowdKind::Realm))
        }
    }

    /// What the journal of a test is told, kept in memory.
    #[derive(Clone, Default)]
    struct Journal(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Journal {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the journal").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs `work` and gives back what it wrote to the journal of this thread.
    /// While one subscriber lives, tracing asks only the thread that first meets
    /// an event whether it is wanted; a second one has every subscriber asked.
    fn keep_journal(work: impl FnOnce()) -> String {
        let journal = Journal::default();
        let written = journal.clone();
        let _deaf = Dispatch::new(NoSubscriber::new());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || written.clone())
            .finish();
        tracing::dispatcher::with_default(&Dispatch::new(subscriber), work);
        let said = journal.0.lock().expect("the journal").clone();
        String::from_utf8(said).expect("text")
    }

    /// Names of their realm or tenant that wait for others rest no sender,
    /// and no warning says each webhook: every realm is claimed once, and the
    /// lines of the rounds count them. A call the node cannot make is warned
    /// of, and rests its sender.
    #[test]
    fn webhooks_whose_names_wait_for_others_rest_no_sender_and_are_said_in_the_round_line_alone() {
        let said = keep_journal(|| {
            run(async {
                let (app, storage) = MemoryStorage::wire();
                for number in 0..8 {
                    open_webhook(&app, &format!("realm-{number}"), 1).await;
                }
                open_webhook(&app, "busy", 1).await;
                let relay = Watched::over(&storage, Storage::Sound);
                let (webhooks, stopping) = start(&app, &relay, Arc::new(Crowding), HOUR..=HOUR);
                wait_until(|| relay.count_claims() >= 4).await;
                wait_a_while().await;
                stopping.store(true, Ordering::SeqCst);
                let _ = webhooks.await;

                assert_eq!(relay.count_claims(), 9, "each realm once, and no rest");
            });
        });

        let warned = |line: &&str| line.contains("WARN") && line.contains("is given back");
        assert_eq!(
            said.lines().filter(warned).count(),
            1,
            "the busy one: {said}"
        );
        let crowded: u32 = said
            .lines()
            .filter(|line| line.contains("webhook round done"))
            .filter_map(|line| line.split_once("crowded=")?.1.split(' ').next())
            .map(|count| count.parse::<u32>().expect("a count"))
            .sum();
        assert_eq!(crowded, 8, "{said}");
    }

    #[test]
    fn a_node_that_stops_waits_for_the_calls_at_hand_and_claims_nothing_more() {
        run(async {
            for in_time in [true, false] {
                let (app, storage) = MemoryStorage::wire();
                for number in 0..6 {
                    open_webhook(&app, &format!("realm-{number}"), 3).await;
                }
                let relay = Watched::over(&storage, Storage::Sound);
                let caller = Held::until_told();
                let (webhooks, stopping) = start(&app, &relay, caller.clone(), HOUR..=HOUR);
                wait_until(|| caller.read_called().len() == 4).await;

                stopping.store(true, Ordering::SeqCst);
                caller.answers.store(in_time, Ordering::SeqCst);
                let drain = Duration::from_millis(if in_time { 20_000 } else { 200 });
                let started = Instant::now();
                let relaying = Relaying {
                    mail: actix_rt::spawn(async {}),
                    webhooks,
                    notices: actix_rt::spawn(async {}),
                };
                wait_for_relay(relaying, drain).await;

                assert_eq!(started.elapsed() >= drain, !in_time, "{in_time}");
                let settled = relay.settled.load(Ordering::SeqCst);
                assert_eq!(settled, if in_time { 4 } else { 0 });
                assert_eq!(caller.read_called().len(), 4, "the call at hand");
                assert_eq!(relay.count_claims(), 4, "{in_time}");
            }
        });
    }
}

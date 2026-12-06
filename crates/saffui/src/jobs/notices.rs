//! What posts logout tokens on a node: senders that each run passes of the
//! notices of the outbox, apart from the mail and whether or not this node
//! sends any, as [`NODE_SENDERS`] says; and the rounds that sign the pairs
//! kept past the hundred an ending signs.

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use actix_rt::task::JoinHandle;
use saffui_core::app::App;
use saffui_core::events::backchannel::deferred::{
    DeferredReport, MOST_SETS_PER_REALM, write_deferred_notices_by,
};
use saffui_core::events::backchannel::pace::NoticePaces;
use saffui_core::events::backchannel::send::{
    NoticePassEnd, NoticeReport, NoticeSender, run_notice_pass,
};
use saffui_core::events::backchannel::{NODE_SENDERS, NoticeLane, NoticeRelay};
use saffui_core::events::relay::{Parts, PassBounds};
use saffui_core::ports::delivery::LogoutCaller;
use tracing::{error, info};

use super::{RELAY_RESTS, draw_rest, wait_unless_stopping};

/// How long a pass goes on claiming. What expired is removed between two.
const NOTICE_BUDGET: Duration = Duration::from_mins(1);

/// The rest after a round that wrote or removed pairs kept, or put a realm
/// off, and after one that left a full set behind while the senders are
/// behind: the next takes the pairs it left. None follows a round that left
/// one while they keep up.
const DEFERRED_REST: Duration = Duration::from_millis(200);

/// Starts the senders of the notices on the runtime of the caller. Each pass
/// is a task of its own: one that panics is said, and the next follows. Once
/// `stopping` is raised nothing is claimed, and what is returned ends with
/// the calls at hand, once they are settled.
pub(crate) fn start_notices(
    app: App,
    relay: Arc<dyn NoticeRelay>,
    caller: Arc<dyn LogoutCaller>,
    stopping: Arc<AtomicBool>,
) -> JoinHandle<()> {
    start_notices_resting(app, relay, caller, stopping, RELAY_RESTS)
}

fn start_notices_resting(
    app: App,
    relay: Arc<dyn NoticeRelay>,
    caller: Arc<dyn LogoutCaller>,
    stopping: Arc<AtomicBool>,
    rests: RangeInclusive<Duration>,
) -> JoinHandle<()> {
    start_notices_by(app, relay, caller, stopping, rests, NODE_SENDERS)
}

fn start_notices_by(
    app: App,
    relay: Arc<dyn NoticeRelay>,
    caller: Arc<dyn LogoutCaller>,
    stopping: Arc<AtomicBool>,
    rests: RangeInclusive<Duration>,
    lanes: [NoticeLane; 4],
) -> JoinHandle<()> {
    let sending = Arc::new(Sending {
        app,
        relay,
        caller,
        stopping,
        rests,
        paces: NoticePaces::default(),
        behind: AtomicBool::new(false),
    });
    let mut senders: Vec<JoinHandle<()>> = lanes
        .into_iter()
        .map(|lane| actix_rt::spawn(keep_sending(Arc::clone(&sending), lane)))
        .collect();
    senders.push(actix_rt::spawn(keep_writing_deferred(Arc::clone(&sending))));
    actix_rt::spawn(async move {
        for sender in senders {
            let _ = sender.await;
        }
    })
}

/// What the senders of a node share.
struct Sending {
    app: App,
    relay: Arc<dyn NoticeRelay>,
    caller: Arc<dyn LogoutCaller>,
    stopping: Arc<AtomicBool>,
    rests: RangeInclusive<Duration>,
    /// How quick each client was, as its senders heard.
    paces: NoticePaces,
    /// Raised by a pass that likely leaves notices due, lowered by one of any
    /// sender that finds none it may take: the catch-up slows meanwhile.
    behind: AtomicBool,
}

/// Runs passes of `lane` for as long as the node runs, each realm having its
/// part.
async fn keep_sending(sending: Arc<Sending>, lane: NoticeLane) {
    let mut parts = Parts::default();
    while !sending.stopping.load(Ordering::Relaxed) {
        let shared = Arc::clone(&sending);
        let mut lent = std::mem::take(&mut parts);
        let pass = actix_rt::spawn(async move {
            let bounds = PassBounds {
                budget: NOTICE_BUDGET,
                stopping: &shared.stopping,
            };
            let sender = NoticeSender {
                lane,
                paces: &shared.paces,
            };
            let (relay, caller) = (shared.relay.as_ref(), shared.caller.as_ref());
            let passed = run_notice_pass(&shared.app, relay, caller, sender, bounds, &mut lent);
            (passed.await, lent)
        });
        // A pass that panicked takes what each realm had of its part along.
        let passed = pass.await.map(|(passed, lent)| {
            parts = lent;
            passed
        });
        match &passed {
            Ok(Ok(report)) if *report == NoticeReport::default() => {}
            Ok(Ok(report)) => say_passed(report),
            // Its cause is said where it failed. What was not settled is
            // claimed again once its claim runs out.
            Ok(Err(failure)) => error!(code = failure.code.slug(), "notice pass failed"),
            Err(_) => error!("notice pass panicked"),
        }
        let report = passed.as_ref().ok().and_then(|passed| passed.as_ref().ok());
        if let Some(report) = report {
            if leaves_notices_due(report) {
                sending.behind.store(true, Ordering::Relaxed);
            } else if report.end == NoticePassEnd::NothingDue {
                sending.behind.store(false, Ordering::Relaxed);
            }
        }
        if !report.is_some_and(is_followed_at_once) {
            let rest = draw_rest(sending.app.random.as_ref(), &sending.rests);
            wait_unless_stopping(rest, &sending.stopping).await;
        }
    }
}

/// Signs and writes the pairs kept past the most a request writes, a round
/// after another for as long as the node runs: at once after a round that
/// left a full set behind, soon after one that wrote or removed some, or put
/// a realm off, and after the rest of the senders otherwise. While the
/// senders are behind, it slows: one set of each realm a round, never at
/// once. It does not wait for them: what it writes faster than they post
/// waits in the outbox, and what they do not post within two minutes of its
/// writing expires there.
async fn keep_writing_deferred(sending: Arc<Sending>) {
    while !sending.stopping.load(Ordering::Relaxed) {
        let shared = Arc::clone(&sending);
        let behind = sending.behind.load(Ordering::Relaxed);
        let most_sets = count_sets(behind);
        let round = actix_rt::spawn(async move {
            let relay = shared.relay.as_ref();
            write_deferred_notices_by(&shared.app, relay, most_sets).await
        });
        let (written, ready) = match round.await {
            Ok(Ok(report)) => {
                if report != DeferredReport::default() {
                    info!(
                        written = report.written,
                        dropped = report.dropped,
                        put_off = report.put_off,
                        "deferred logout notices"
                    );
                }
                let wrote = report.written > 0 || report.dropped > 0 || report.put_off > 0;
                (wrote, report.ready)
            }
            Ok(Err(failure)) => {
                error!(code = failure.code.slug(), "deferred notices failed");
                (false, false)
            }
            Err(_) => {
                error!("deferred notices panicked");
                (false, false)
            }
        };
        let rest = choose_deferred_rest(ready, written, behind)
            .unwrap_or_else(|| draw_rest(sending.app.random.as_ref(), &sending.rests));
        wait_unless_stopping(rest, &sending.stopping).await;
    }
}

/// How many sets of a realm a round writes at most: one while the senders
/// are behind.
fn count_sets(behind: bool) -> u32 {
    if behind { 1 } else { MOST_SETS_PER_REALM }
}

/// The rest after a round of the pairs kept: none after one that left a full
/// set behind while the senders keep up, [`DEFERRED_REST`] after one that
/// left one while they are behind or did something, and the rest of the
/// senders, `None`, otherwise.
fn choose_deferred_rest(ready: bool, written: bool, behind: bool) -> Option<Duration> {
    if ready && !behind {
        Some(Duration::ZERO)
    } else if written || ready {
        Some(DEFERRED_REST)
    } else {
        None
    }
}

/// Whether a pass ended with notices likely still due: it settled some, and
/// claimed as many as a pass may or spent its budget.
fn leaves_notices_due(report: &NoticeReport) -> bool {
    let settled = report.taken + report.refused + report.delayed + report.given_up;
    let spent = [NoticePassEnd::NoticesSpent, NoticePassEnd::BudgetSpent].contains(&report.end);
    spent && settled > 0
}

/// Whether another pass follows at once: others may be due after as many as
/// a pass claims. Not after one that only gave notices back.
fn is_followed_at_once(report: &NoticeReport) -> bool {
    let settled = report.taken + report.refused + report.delayed + report.given_up;
    report.end == NoticePassEnd::NoticesSpent && settled > 0
}

fn say_passed(report: &NoticeReport) {
    info!(
        taken = report.taken,
        refused = report.refused,
        delayed = report.delayed,
        given_back = report.given_back,
        given_up = report.given_up,
        expired = report.expired,
        lost = report.lost,
        "notice pass done"
    );
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use async_trait::async_trait;
    use saffui_core::app::App;
    use saffui_core::events::Channel;
    use saffui_core::events::backchannel::LogoutNotice;
    use saffui_core::events::backchannel::NoticeLane;
    use saffui_core::events::backchannel::enqueue::enqueue_logout_notices;
    use saffui_core::events::backchannel::send::{NoticePassEnd, NoticeReport};
    use saffui_core::events::webhooks::turns::Lane;
    use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};
    use saffui_core::tenancy::RealmScope;
    use saffui_core::testkit::fixtures::create_realm;
    use saffui_core::testkit::memory::MemoryStorage;

    use super::{NODE_SENDERS, is_followed_at_once, start_notices_by, start_notices_resting};
    use crate::jobs::{Relaying, wait_for_relay};

    /// Clients that hold each call until they are told to answer, but the
    /// one named `sound`, which answers at once.
    #[derive(Default)]
    struct Held {
        calls: AtomicUsize,
        answering: AtomicBool,
        answered: AtomicUsize,
        sound: AtomicUsize,
    }

    #[async_trait]
    impl LogoutCaller for Held {
        fn budget(&self) -> Duration {
            Duration::from_secs(10)
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            if request.url.expose().ends_with(b"/sound") {
                self.sound.fetch_add(1, Ordering::SeqCst);
                return Ok(200);
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            while !self.answering.load(Ordering::SeqCst) {
                actix_rt::time::sleep(Duration::from_millis(5)).await;
            }
            self.answered.fetch_add(1, Ordering::SeqCst);
            Ok(200)
        }
    }

    async fn wait_until(mut is_so: impl FnMut() -> bool) {
        let started = Instant::now();
        while !is_so() {
            assert!(started.elapsed() < Duration::from_secs(30), "it never is");
            actix_rt::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Writes a notice for each client, posted at an address that names it.
    async fn write_notices(app: &App, scope: RealmScope, clients: &[String]) {
        write_notices_of(app, scope, clients, false).await;
    }

    /// The same, of clients that registered themselves or not.
    async fn write_notices_of(app: &App, scope: RealmScope, clients: &[String], public_only: bool) {
        let notices: Vec<LogoutNotice> = clients
            .iter()
            .map(|client_id| LogoutNotice {
                client_id: client_id.clone(),
                address: format!("https://rp.saffui.github.io/{client_id}"),
                token: "a.logout.token".to_owned(),
                expires_at: app.now().unix_timestamp() + 120,
                public_only,
            })
            .collect();
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let key = work.read_data_key().await.expect("a read").expect("a key");
        let written = enqueue_logout_notices(app, work.as_mut(), &key, &notices).await;
        assert!(written.expect("the notices").iter().all(|written| *written));
        work.commit().await.expect("a commit");
    }

    fn name_clients(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|at| format!("{prefix}-{at}")).collect()
    }

    /// Four calls are made at once: by the senders that take any client, and
    /// by the one that takes the quick ones, of clients an administrator
    /// made that the node never heard. Once the node stops, those at hand
    /// are settled and no other is made.
    #[test]
    fn the_senders_of_a_node_post_four_notices_at_once_and_settle_those_at_hand_as_it_stops() {
        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            write_notices(&app, scope, &name_clients("client", 6)).await;
            let caller = Arc::new(Held::default());
            let stopping = Arc::new(AtomicBool::new(false));
            let at_once = Duration::from_millis(1)..=Duration::from_millis(1);

            let notices = start_notices_resting(
                app,
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
                at_once,
            );

            wait_until(|| caller.calls.load(Ordering::SeqCst) == 4).await;
            actix_rt::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(caller.calls.load(Ordering::SeqCst), 4, "four senders");
            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(
                caller.answered.load(Ordering::SeqCst),
                4,
                "the calls at hand"
            );
            assert_eq!(caller.calls.load(Ordering::SeqCst), 4, "and no other");
            assert_eq!(storage.list_outbox(Channel::BackchannelLogout).len(), 2);
        });
    }

    /// Three pairs kept in a realm, on a node whose signer gives a tenant one
    /// place: the node signs, writes and posts each of them, by itself, once.
    /// One realm: a unit of the double writes back all it read, and would
    /// undo what the senders settled meanwhile for another.
    #[test]
    fn a_node_posts_the_pairs_kept_by_itself() {
        use crypto::adapters::open_provider;
        use crypto::adapters::sign::JoseSigner;
        use saffui_core::ports::crypto::SigningPlaces;
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;

        actix_rt::System::new().block_on(async {
            let (mut app, storage) = MemoryStorage::wire();
            let places = SigningPlaces { node: 2, tenant: 1 };
            let provider = open_provider().expect("a provider");
            app.signer = Arc::new(JoseSigner::signing_on(provider, places));
            let scope = create_realm(&app, "acme").await;
            keep_pairs_to_tell(&app, scope, 3).await;
            let caller = Arc::new(Held::default());
            caller.answering.store(true, Ordering::SeqCst);
            let stopping = Arc::new(AtomicBool::new(false));
            let at_once = Duration::from_millis(1)..=Duration::from_millis(1);

            let notices = start_notices_resting(
                app,
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
                at_once,
            );

            wait_until(|| caller.answered.load(Ordering::SeqCst) == 3).await;
            stopping.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(caller.answered.load(Ordering::SeqCst), 3);
            assert!(storage.list_outbox(Channel::BackchannelLogout).is_empty());
        });
    }

    /// Keeps, beside the hundred pairs `keep_pairs_to_tell` keeps for one
    /// session, those of `more` sessions of one person each served by the
    /// same hundred clients.
    async fn keep_many_pairs(app: &App, scope: RealmScope, more: usize) {
        use saffui_core::login::session::{
            AuthenticationMethod, DEFERRED_LIFETIME, Session, SessionKind, SessionState,
        };
        use saffui_core::login::store::Keeping;
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;
        use saffui_core::testkit::fixtures::create_person;

        let clients = keep_pairs_to_tell(app, scope, 100).await;
        let person = create_person(app, scope, "many", "correct horse battery").await;
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let now = app.now();
        let mut sessions = Vec::with_capacity(more);
        for at in 0..more {
            let session = Session {
                id: uuid::Uuid::from_u128(1 + u128::try_from(at).expect("a count")),
                person: person.id,
                secret_digest: vec![4; 32],
                state: SessionState::Active,
                kind: SessionKind::Browser,
                methods: vec![AuthenticationMethod::Password],
                authenticated_at: now - time::Duration::hours(1),
                expires_at: now + time::Duration::hours(1),
            };
            work.insert_session(&session).await.expect("a session");
            for client_id in &clients {
                let served = work.record_served_client(session.id, client_id, now).await;
                served.expect("a line");
            }
            sessions.push(session.id);
        }
        let keeping = Keeping {
            person: person.id,
            ended: now,
            until: now + DEFERRED_LIFETIME,
        };
        let kept = work
            .list_served_clients(&sessions, 0, 0, Some(keeping))
            .await;
        let kept = kept.expect("the pairs kept").kept;
        assert_eq!(kept, u64::try_from(more * 100).expect("a count"));
        work.commit().await.expect("a commit");
    }

    /// Clients that answer each call after `delay`, and the audience of each
    /// logout token posted to them.
    struct Answering {
        delay: Duration,
        posted: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl LogoutCaller for Answering {
        fn budget(&self) -> Duration {
            Duration::from_secs(10)
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            use base64::Engine as _;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;

            actix_rt::time::sleep(self.delay).await;
            let body = String::from_utf8(request.body).expect("a form");
            let token = body.strip_prefix("logout_token=").expect("a logout token");
            let claims = token.split('.').nth(1).expect("claims");
            let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
            let claims: serde_json::Value = serde_json::from_slice(&claims).expect("JSON");
            let audience = claims["aud"].as_str().expect("an audience").to_owned();
            self.posted.lock().expect("the posted").push(audience);
            Ok(200)
        }
    }

    /// Keeps the pairs of `more` sessions and of the one kept by
    /// `keep_many_pairs`, then one of another client, last; runs the senders
    /// of a node against clients that answer after `delay` until that last
    /// one is posted or `within` passed; and says how long it took, and how
    /// many tokens were posted then.
    fn post_the_last_of_pairs_kept(
        more: usize,
        delay: Duration,
        within: Duration,
    ) -> (Duration, usize) {
        use saffui_core::testkit::clock::MachineClock;
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;

        actix_rt::System::new().block_on(async {
            let (mut app, storage) = MemoryStorage::wire();
            app.clock = Arc::new(MachineClock::default());
            let scope = create_realm(&app, "acme").await;
            keep_many_pairs(&app, scope, more).await;
            let last = keep_pairs_to_tell(&app, scope, 1).await.remove(0);
            let caller = Arc::new(Answering {
                delay,
                posted: std::sync::Mutex::default(),
            });
            let stopping = Arc::new(AtomicBool::new(false));
            let started = Instant::now();

            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );
            let is_posted = || caller.posted.lock().expect("the posted").contains(&last);
            while !is_posted() && started.elapsed() < within {
                actix_rt::time::sleep(Duration::from_millis(50)).await;
            }
            let took = started.elapsed();
            let posted = caller.posted.lock().expect("the posted").len();
            stopping.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            (took, posted)
        })
    }

    /// Two thousand pairs of clients an administrator made are kept before
    /// that of one more client, as a flood of sign-ins past the most keeps
    /// them: one node posts the last within seconds, after at least as many
    /// calls as pairs.
    #[test]
    fn two_thousand_pairs_kept_ahead_are_posted_within_seconds() {
        // Some eight seconds on a machine at rest: room for one under load.
        let within = Duration::from_secs(30);

        let (took, posted) = post_the_last_of_pairs_kept(19, Duration::ZERO, within);

        assert!(took < within, "{took:?}");
        assert!(posted >= 2_001, "{posted}");
    }

    /// Four hundred pairs kept before the last, posted to clients that answer
    /// in 50 ms: the last is posted within half a minute, after at least as
    /// many calls as pairs. It says nothing of the pace of the catch-up: it
    /// holds without the slowing too.
    #[test]
    fn the_last_of_pairs_kept_ahead_is_posted_to_clients_that_answer_in_fifty_milliseconds() {
        let within = Duration::from_secs(30);

        let (took, posted) = post_the_last_of_pairs_kept(3, Duration::from_millis(50), within);

        assert!(took < within, "{took:?}");
        assert!(posted >= 401, "{posted}");
    }

    /// While the senders are behind, a round writes one set of a realm and
    /// never follows at once; otherwise four, and at once after a round that
    /// left a full set behind. These two choices alone, not the flag that
    /// feeds them.
    #[test]
    fn while_the_senders_are_behind_a_round_writes_one_set_of_a_realm_and_never_follows_at_once() {
        use super::{DEFERRED_REST, choose_deferred_rest, count_sets};

        assert_eq!((count_sets(false), count_sets(true)), (4, 1));
        assert_eq!(
            choose_deferred_rest(true, true, false),
            Some(Duration::ZERO)
        );
        assert_eq!(choose_deferred_rest(true, true, true), Some(DEFERRED_REST));
        assert_eq!(choose_deferred_rest(false, true, true), Some(DEFERRED_REST));
        assert_eq!(choose_deferred_rest(false, false, false), None);
        assert_eq!(choose_deferred_rest(false, false, true), None);
    }

    /// A pass leaves notices due when it settled some and claimed or spent
    /// as much as a pass may; not when it found nothing, nor when it only
    /// gave notices back.
    #[test]
    fn a_pass_that_claimed_all_it_may_says_its_senders_are_behind() {
        use super::leaves_notices_due;

        let pass = |end, taken, given_back| NoticeReport {
            taken,
            given_back,
            end,
            ..NoticeReport::default()
        };
        assert!(leaves_notices_due(&pass(NoticePassEnd::NoticesSpent, 1, 0)));
        assert!(leaves_notices_due(&pass(NoticePassEnd::BudgetSpent, 1, 0)));
        assert!(!leaves_notices_due(&pass(
            NoticePassEnd::NoticesSpent,
            0,
            3
        )));
        assert!(!leaves_notices_due(&pass(NoticePassEnd::NothingDue, 1, 0)));
    }

    /// A hundred pairs of clients removed since, then one of a client still
    /// there, kept after them: the rounds that only remove pairs are each
    /// followed soon by the next, and the last writes it.
    #[test]
    fn a_round_that_only_removed_pairs_is_followed_soon_by_the_next() {
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;

        actix_rt::System::new().block_on(async {
            let (app, storage, clock) = MemoryStorage::wire_with_clock();
            let scope = create_realm(&app, "acme").await;
            for client_id in keep_pairs_to_tell(&app, scope, 100).await {
                storage.remove_client(&client_id);
            }
            clock.advance(Duration::from_secs(1));
            keep_pairs_to_tell(&app, scope, 1).await;
            let caller = Arc::new(Held::default());
            let stopping = Arc::new(AtomicBool::new(false));

            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );

            actix_rt::time::sleep(Duration::from_millis(1_500)).await;
            let written = storage.list_outbox(Channel::BackchannelLogout).len();
            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(written, 1, "written within a second and a half");
        });
    }

    /// A round that found no place to sign is followed soon by the next,
    /// which writes the pairs once a place is free.
    #[test]
    fn a_round_put_off_is_followed_soon_by_the_next() {
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;
        use saffui_core::testkit::crypto::WeakSigner;

        actix_rt::System::new().block_on(async {
            let (mut app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            keep_pairs_to_tell(&app, scope, 3).await;
            app.signer = Arc::new(WeakSigner::busy_for(1));
            let caller = Arc::new(Held::default());
            let stopping = Arc::new(AtomicBool::new(false));

            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );

            actix_rt::time::sleep(Duration::from_millis(1_500)).await;
            let written = storage.list_outbox(Channel::BackchannelLogout).len();
            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(written, 3, "written within a second and a half");
        });
    }

    /// Thirty pairs kept, more than a set signs: the node writes the second
    /// set soon after the first, without the rest of its senders between.
    #[test]
    fn a_round_that_wrote_pairs_is_followed_soon_by_the_next() {
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;

        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            keep_pairs_to_tell(&app, scope, 30).await;
            let caller = Arc::new(Held::default());
            let stopping = Arc::new(AtomicBool::new(false));

            let notices =
                super::start_notices(app, storage.clone(), caller.clone(), Arc::clone(&stopping));

            // Held, a notice the senders claimed stays in the outbox.
            actix_rt::time::sleep(Duration::from_millis(1_500)).await;
            let soon = storage.list_outbox(Channel::BackchannelLogout).len();
            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(soon, 30, "both sets within a second and a half");
        });
    }

    /// Twelve notices of a client that holds its calls, then one of a client
    /// the node heard answer at once: it is posted while the other senders
    /// are held. Without a sender kept from slow clients, it would wait for
    /// them, past its token.
    fn count_sound_posted_beside_mute_ones(lanes: [NoticeLane; 4]) -> usize {
        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            let caller = Arc::new(Held::default());
            let stopping = Arc::new(AtomicBool::new(false));
            let at_once = Duration::from_millis(1)..=Duration::from_millis(1);
            let notices = start_notices_by(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
                at_once,
                lanes,
            );
            write_notices(&app, scope, &["sound".to_owned()]).await;
            wait_until(|| caller.sound.load(Ordering::SeqCst) == 1).await;

            let mute = vec!["mute".to_owned(); 12];
            write_notices(&app, scope, &mute).await;
            write_notices(&app, scope, &["sound".to_owned()]).await;
            let held = lanes
                .iter()
                .filter(|lane| lane.places() == Lane::Any)
                .count();
            wait_until(|| caller.calls.load(Ordering::SeqCst) >= held).await;
            actix_rt::time::sleep(Duration::from_millis(300)).await;
            let posted = caller.sound.load(Ordering::SeqCst) - 1;

            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            drop(storage);
            posted
        })
    }

    #[test]
    fn a_client_heard_to_answer_at_once_is_posted_while_mute_ones_hold_the_other_senders() {
        assert_eq!(count_sound_posted_beside_mute_ones(NODE_SENDERS), 1);
        assert_eq!(
            count_sound_posted_beside_mute_ones([NoticeLane::AdminsFirst; 4]),
            0,
            "four senders of any client are held by the mute one"
        );
    }

    /// Twelve notices of a client that registered itself and holds its
    /// calls, which hold the three senders of any client; then one of a
    /// client an administrator made that the node has never heard: the quick
    /// sender posts it.
    #[test]
    fn a_client_an_administrator_made_is_posted_beside_mute_ones_before_it_was_ever_heard() {
        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            let caller = Arc::new(Held::default());
            let stopping = Arc::new(AtomicBool::new(false));
            let at_once = Duration::from_millis(1)..=Duration::from_millis(1);
            let notices = start_notices_resting(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
                at_once,
            );
            write_notices_of(&app, scope, &vec!["mute".to_owned(); 12], true).await;
            wait_until(|| caller.calls.load(Ordering::SeqCst) == 3).await;

            write_notices(&app, scope, &["sound".to_owned()]).await;
            actix_rt::time::sleep(Duration::from_millis(300)).await;
            let posted = caller.sound.load(Ordering::SeqCst);

            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(posted, 1);
        });
    }

    #[test]
    fn a_pass_is_followed_at_once_when_it_was_full_and_settled_something() {
        let full = NoticeReport {
            taken: 1,
            end: NoticePassEnd::NoticesSpent,
            ..NoticeReport::default()
        };
        assert!(is_followed_at_once(&full));
        for (report, why) in [
            (
                NoticeReport {
                    end: NoticePassEnd::NothingDue,
                    ..full
                },
                "nothing more is due",
            ),
            (
                NoticeReport {
                    taken: 0,
                    given_back: 100,
                    ..full
                },
                "it only gave notices back",
            ),
            (
                NoticeReport {
                    end: NoticePassEnd::NodeBusy,
                    ..full
                },
                "the node could not call",
            ),
        ] {
            assert!(!is_followed_at_once(&report), "{why}");
        }
    }
}

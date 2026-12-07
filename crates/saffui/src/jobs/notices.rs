//! What posts logout tokens on a node: senders that each run passes of the
//! notices of the outbox, apart from the mail and whether or not this node
//! sends any, as [`NODE_SENDERS`] says; and the rounds that sign the pairs
//! kept past the hundred an ending signs.

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use actix_rt::task::JoinHandle;
use saffui_core::app::App;
use saffui_core::events::backchannel::deferred::{DeferredReport, write_deferred_notices};
use saffui_core::events::backchannel::pace::NoticePaces;
use saffui_core::events::backchannel::send::{
    NoticePassEnd, NoticeReport, NoticeSender, run_notice_pass,
};
use saffui_core::events::backchannel::{NODE_SENDERS, NoticeLane, NoticeRelay};
use saffui_core::events::relay::{Parts, PassBounds};
use saffui_core::ports::delivery::LogoutCaller;
use tracing::{error, info};

use super::{RELAY_RESTS, STOP_SLICE, draw_rest, wait_unless_stopping};

/// How long a pass goes on claiming. What expired is removed between two.
const NOTICE_BUDGET: Duration = Duration::from_mins(1);

/// The rest after a round that wrote or removed pairs kept, or put a realm
/// off: the next takes the pairs it left.
const DEFERRED_REST: Duration = Duration::from_millis(200);

/// The rest after a round that only held back tenants whose room the outbox
/// holds: it opens as the senders post, and the list a round reads takes the
/// link they share.
const HELD_BACK_REST: Duration = Duration::from_secs(1);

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
        rounds_written: AtomicU64::new(0),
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
    /// How many rounds of the catch-up wrote tokens: a sender that found
    /// nothing due goes once it moves, a room opening only as tokens leave.
    rounds_written: AtomicU64,
}

/// Runs passes of `lane` for as long as the node runs, each realm having its
/// part.
async fn keep_sending(sending: Arc<Sending>, lane: NoticeLane) {
    let mut parts = Parts::default();
    while !sending.stopping.load(Ordering::Relaxed) {
        // Read before the pass: what a round writes while it runs wakes it.
        let seen = sending.rounds_written.load(Ordering::Relaxed);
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
        if report.is_some_and(is_followed_at_once) {
            continue;
        }
        let rest = draw_rest(sending.app.random.as_ref(), &sending.rests);
        // Only a pass that found nothing due goes once a round writes; any
        // other rests whole, one whose node could not call above all.
        if report.is_some_and(|report| report.end == NoticePassEnd::NothingDue) {
            let written = &sending.rounds_written;
            rest_unless_written(rest, &sending.stopping, written, seen).await;
        } else {
            wait_unless_stopping(rest, &sending.stopping).await;
        }
    }
}

/// Rests `rest`, or less: until the node stops, or `written` moves past the
/// count `seen`.
async fn rest_unless_written(
    rest: Duration,
    stopping: &AtomicBool,
    written: &AtomicU64,
    seen: u64,
) {
    let ends_at = Instant::now() + rest;
    while !stopping.load(Ordering::Relaxed) && written.load(Ordering::Relaxed) == seen {
        let left = ends_at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        actix_rt::time::sleep(left.min(STOP_SLICE)).await;
    }
}

/// Signs and writes the pairs kept past the most a request writes, a round
/// after another for as long as the node runs, resting as
/// [`choose_deferred_rest`] says. A round that wrote tokens wakes the senders
/// of the node that found nothing due. One that only held tenants back says
/// nothing.
async fn keep_writing_deferred(sending: Arc<Sending>) {
    while !sending.stopping.load(Ordering::Relaxed) {
        let shared = Arc::clone(&sending);
        let round = actix_rt::spawn(async move {
            write_deferred_notices(&shared.app, shared.relay.as_ref()).await
        });
        let rest = match round.await {
            Ok(Ok(report)) => {
                if report.written > 0 {
                    sending.rounds_written.fetch_add(1, Ordering::Relaxed);
                }
                let moved = report.written > 0
                    || report.dropped > 0
                    || report.put_off > 0
                    || report.failed > 0;
                if moved {
                    info!(
                        written = report.written,
                        dropped = report.dropped,
                        put_off = report.put_off,
                        held_back = report.held_back,
                        "deferred logout notices"
                    );
                }
                choose_deferred_rest(&report)
            }
            Ok(Err(failure)) => {
                error!(code = failure.code.slug(), "deferred notices failed");
                None
            }
            Err(_) => {
                error!("deferred notices panicked");
                None
            }
        };
        let rest = rest.unwrap_or_else(|| draw_rest(sending.app.random.as_ref(), &sending.rests));
        wait_unless_stopping(rest, &sending.stopping).await;
    }
}

/// The rest after a round of the pairs kept: none after one that left a full
/// set behind, [`DEFERRED_REST`] after one that wrote, removed or put off
/// pairs, [`HELD_BACK_REST`] after one that only held tenants back, and the
/// rest of the senders, `None`, otherwise.
fn choose_deferred_rest(report: &DeferredReport) -> Option<Duration> {
    if report.ready {
        Some(Duration::ZERO)
    } else if report.written > 0 || report.dropped > 0 || report.put_off > 0 {
        Some(DEFERRED_REST)
    } else if report.held_back > 0 {
        Some(HELD_BACK_REST)
    } else {
        None
    }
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
    use saffui_core::clients::register::ClientChecker;
    use saffui_core::events::backchannel::enqueue::enqueue_logout_notices;
    use saffui_core::events::backchannel::send::{NoticePassEnd, NoticeReport};
    use saffui_core::events::backchannel::{
        CatchUpRoom, DeferringRealm, LogoutNotice, NoticeClaim, NoticeClaimed, NoticeLane,
        NoticeRelay,
    };
    use saffui_core::events::relay::{ClaimedMessage, ExpiredMessage, Settled, Settlement};
    use saffui_core::events::webhooks::turns::Lane;
    use saffui_core::events::{Channel, NoticeSource};
    use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};
    use saffui_core::ports::storage::StorageError;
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
        let ending = NoticeSource::Ending;
        let written = enqueue_logout_notices(app, work.as_mut(), &key, &notices, ending).await;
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
    /// many calls as pairs.
    #[test]
    fn the_last_of_pairs_kept_ahead_is_posted_to_clients_that_answer_in_fifty_milliseconds() {
        let within = Duration::from_secs(30);

        let (took, posted) = post_the_last_of_pairs_kept(3, Duration::from_millis(50), within);

        assert!(took < within, "{took:?}");
        assert!(posted >= 401, "{posted}");
    }

    /// A round that left a full set behind is followed at once; one that
    /// wrote, removed or put off pairs, soon; one that only held tenants
    /// back, after a second; and one that did nothing, after the rest of the
    /// senders.
    #[test]
    fn a_round_rests_by_what_it_did() {
        use saffui_core::events::backchannel::deferred::DeferredReport;

        use super::{DEFERRED_REST, HELD_BACK_REST, choose_deferred_rest};

        let did = |written, dropped, put_off, held_back, ready| DeferredReport {
            written,
            dropped,
            put_off,
            held_back,
            ready,
            ..DeferredReport::default()
        };
        let soon = Some(DEFERRED_REST);
        for (round, rest) in [
            (did(100, 0, 0, 3, true), Some(Duration::ZERO)),
            (did(0, 100, 0, 0, true), Some(Duration::ZERO)),
            (did(1, 0, 0, 3, false), soon),
            (did(0, 1, 0, 3, false), soon),
            (did(0, 0, 1, 3, false), soon),
            (did(0, 0, 0, 3, false), Some(HELD_BACK_REST)),
            (did(0, 0, 0, 0, false), None),
        ] {
            assert_eq!(choose_deferred_rest(&round), rest, "{round:?}");
        }
        assert_eq!(
            (DEFERRED_REST, HELD_BACK_REST),
            (Duration::from_millis(200), Duration::from_secs(1))
        );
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

    /// The audience of the logout token a request posts: its client.
    fn read_audience(request: &LogoutRequest) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let body = std::str::from_utf8(&request.body).expect("a form");
        let token = body.strip_prefix("logout_token=").expect("a logout token");
        let claims = token.split('.').nth(1).expect("claims");
        let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
        let claims: serde_json::Value = serde_json::from_slice(&claims).expect("JSON");
        claims["aud"].as_str().expect("an audience").to_owned()
    }

    /// How many notices of `clients` the outbox holds, those claimed included.
    fn count_held_of(storage: &MemoryStorage, clients: &[String]) -> usize {
        let held = storage.list_outbox(Channel::BackchannelLogout);
        let recipients = held
            .iter()
            .filter_map(|(message, _)| message.recipient.as_ref());
        recipients
            .filter(|recipient| clients.contains(&recipient.client_id))
            .count()
    }

    /// Clients of one tenant that never answer, and those of another that
    /// answer at once.
    #[derive(Default)]
    struct SilentFor {
        silent: std::sync::Mutex<Vec<String>>,
        answering: AtomicBool,
    }

    #[async_trait]
    impl LogoutCaller for SilentFor {
        fn budget(&self) -> Duration {
            Duration::from_secs(10)
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            let audience = read_audience(&request);
            let silent = self.silent.lock().expect("the silent").contains(&audience);
            while silent && !self.answering.load(Ordering::SeqCst) {
                actix_rt::time::sleep(Duration::from_millis(5)).await;
            }
            Ok(200)
        }
    }

    /// Five hundred pairs of a tenant whose clients never answer fill its
    /// room; a hundred of another kept after: those are written within the
    /// second or so of their rounds, and the first keeps a hundred in the
    /// outbox.
    #[test]
    fn a_tenant_whose_clients_never_answer_takes_nothing_of_the_room_of_another() {
        use saffui_core::testkit::contract::notices::{
            keep_pairs_to_tell, keep_served_pairs, serve_clients_to_tell,
        };

        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let silent = create_realm(&app, "silent").await;
            let mut held = Vec::new();
            for _ in 0..5 {
                held.extend(keep_pairs_to_tell(&app, silent, 100).await);
            }
            let other = create_realm(&app, "other").await;
            let others = serve_clients_to_tell(&app, other, 100).await;
            let caller = Arc::new(SilentFor::default());
            caller.silent.lock().expect("the silent").clone_from(&held);
            let stopping = Arc::new(AtomicBool::new(false));

            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );
            wait_until(|| count_held_of(&storage, &held) >= 100).await;

            keep_served_pairs(&app, other, &others).await;
            let (started, mut most) = (Instant::now(), 0);
            while started.elapsed() < Duration::from_secs(3) {
                most = most.max(count_held_of(&storage, &held));
                actix_rt::time::sleep(Duration::from_millis(50)).await;
            }
            let left = count_held_of(&storage, &others.clients);
            let kept = complete_take(&app, other).await;
            stopping.store(true, Ordering::SeqCst);
            caller.answering.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert_eq!(
                kept, 0,
                "every pair of the other was written, {left} still held"
            );
            assert!(most <= 100, "{most}");
        });
    }

    /// How many pairs the realm of `scope` still keeps, read by a unit that
    /// gives them back.
    async fn complete_take(app: &App, scope: RealmScope) -> usize {
        use saffui_core::testkit::contract::notices::NO_CLIENT_BOUND;

        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let taken = work
            .take_deferred_pairs(1_000, 1_000, &NO_CLIENT_BOUND, app.now())
            .await;
        taken.expect("the pairs").pairs.len()
    }

    /// Three thousand pairs of a tenant kept, posted to clients that answer
    /// in 50 ms; ten of another kept once the first are being posted. Says
    /// how long the ten took to be posted, `within` at most, and the most
    /// tokens of the first the outbox held at a look, every 50 ms.
    fn post_ten_behind_three_thousand(within: Duration) -> (Duration, usize) {
        use saffui_core::testkit::clock::MachineClock;
        use saffui_core::testkit::contract::notices::{keep_served_pairs, serve_clients_to_tell};

        actix_rt::System::new().block_on(async {
            let (mut app, storage) = MemoryStorage::wire();
            app.clock = Arc::new(MachineClock::default());
            let ahead = create_realm(&app, "ahead").await;
            keep_many_pairs(&app, ahead, 29).await;
            let behind = create_realm(&app, "behind").await;
            let late = serve_clients_to_tell(&app, behind, 10).await;
            let caller = Arc::new(Answering {
                delay: Duration::from_millis(50),
                posted: std::sync::Mutex::default(),
            });
            let stopping = Arc::new(AtomicBool::new(false));
            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );
            let count_posted = || caller.posted.lock().expect("the posted").len();
            while count_posted() == 0 {
                actix_rt::time::sleep(Duration::from_millis(5)).await;
            }

            keep_served_pairs(&app, behind, &late).await;
            let started = Instant::now();
            let is_posted = || {
                let posted = caller.posted.lock().expect("the posted");
                late.clients.iter().all(|client| posted.contains(client))
            };
            let mut most = 0;
            while !is_posted() && started.elapsed() < within {
                let held = storage.list_outbox(Channel::BackchannelLogout);
                let recipients = held
                    .iter()
                    .filter_map(|(message, _)| message.recipient.as_ref());
                let ahead =
                    recipients.filter(|recipient| !late.clients.contains(&recipient.client_id));
                most = most.max(ahead.count());
                actix_rt::time::sleep(Duration::from_millis(50)).await;
            }
            let took = started.elapsed();
            stopping.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            (took, most)
        })
    }

    /// Ten pairs of a tenant kept while three thousand of another are posted
    /// to clients that answer in 50 ms: the ten are posted within seconds,
    /// and the outbox holds a hundred tokens of the other at most.
    #[test]
    fn ten_pairs_of_a_tenant_are_posted_within_seconds_behind_three_thousand_of_another() {
        // Three times what the ten took when nothing bounded the other.
        let within = Duration::from_secs(5);

        let (took, most) = post_ten_behind_three_thousand(within);

        assert!(took < within, "{took:?}");
        assert!(most <= 100, "{most}");
    }

    /// `pairs` pairs of one client an administrator made, posted to it
    /// answering after `delay`: says how long they all took, `within` at most,
    /// and how many tokens were posted then.
    fn post_the_pairs_of_one_client(
        pairs: usize,
        delay: Duration,
        within: Duration,
    ) -> (Duration, usize) {
        use saffui_core::testkit::clock::MachineClock;
        use saffui_core::testkit::contract::notices::{
            keep_pairs_of_client, register_client_to_tell,
        };

        actix_rt::System::new().block_on(async {
            let (mut app, storage) = MemoryStorage::wire();
            app.clock = Arc::new(MachineClock::default());
            let scope = create_realm(&app, "acme").await;
            let administrator = ClientChecker::Administrator(scope.tenant());
            let one = register_client_to_tell(&app, scope, administrator).await;
            keep_pairs_of_client(&app, scope, &one, pairs).await;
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
            let count_posted = || caller.posted.lock().expect("the posted").len();
            while count_posted() < pairs && started.elapsed() < within {
                actix_rt::time::sleep(Duration::from_millis(50)).await;
            }
            let (took, posted) = (started.elapsed(), count_posted());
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

    /// Two thousand and one pairs of one client an administrator made, which
    /// answers at once: one node posts every one of them within a minute.
    #[test]
    fn two_thousand_pairs_of_one_client_are_posted_within_a_minute() {
        // Three times what they took on a machine at rest, some 17 seconds.
        let within = Duration::from_mins(1);

        let (took, posted) = post_the_pairs_of_one_client(2_001, Duration::ZERO, within);

        assert!(took < within, "{took:?}");
        assert!(posted >= 2_001, "{posted}");
    }

    /// Five hundred and one of them, to a client that answers in 50 ms: all
    /// posted.
    #[test]
    fn five_hundred_pairs_of_one_client_that_answers_in_fifty_milliseconds_are_all_posted() {
        // Three times what they took on a machine at rest, some 7 seconds.
        let within = Duration::from_secs(21);

        let (took, posted) = post_the_pairs_of_one_client(501, Duration::from_millis(50), within);

        assert!(took < within, "{took:?}");
        assert!(posted >= 501, "{posted}");
    }

    /// Clients that answer 503 when they are `failing`, and every other at
    /// once, and the audience of each token those others were posted.
    struct FailingFor {
        failing: String,
        posted: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl LogoutCaller for FailingFor {
        fn budget(&self) -> Duration {
            Duration::from_secs(10)
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            let audience = read_audience(&request);
            if audience == self.failing {
                return Ok(503);
            }
            self.posted.lock().expect("the posted").push(audience);
            Ok(200)
        }
    }

    /// A client `checker` registers answers 503 to each call, three hundred of
    /// its pairs kept ahead and more as it goes; a second after the outbox
    /// holds `bound` of its tokens, a pair of another client it registers in
    /// the same realm is kept. Says how long that pair took to be written, then posted,
    /// `within` at most, and the most tokens of the first the outbox held at
    /// a look, every 50 ms.
    fn post_one_beside_a_failing_client(
        checker: fn(RealmScope) -> ClientChecker,
        bound: usize,
        within: Duration,
    ) -> (Duration, Duration, usize) {
        use saffui_core::testkit::clock::MachineClock;
        use saffui_core::testkit::contract::notices::{
            keep_pairs_of_client, register_client_to_tell,
        };

        actix_rt::System::new().block_on(async {
            let (mut app, storage) = MemoryStorage::wire();
            app.clock = Arc::new(MachineClock::default());
            let scope = create_realm(&app, "acme").await;
            let failing = register_client_to_tell(&app, scope, checker(scope)).await;
            keep_pairs_of_client(&app, scope, &failing, 300).await;
            let caller = Arc::new(FailingFor {
                failing: failing.clone(),
                posted: std::sync::Mutex::default(),
            });
            let stopping = Arc::new(AtomicBool::new(false));
            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );
            let keeping = {
                let (app, stopping) = (app.clone(), Arc::clone(&stopping));
                let failing = failing.clone();
                actix_rt::spawn(async move {
                    while !stopping.load(Ordering::SeqCst) {
                        keep_pairs_of_client(&app, scope, &failing, 2).await;
                        actix_rt::time::sleep(Duration::from_millis(200)).await;
                    }
                })
            };
            let held = [failing];
            wait_until(|| count_held_of(&storage, &held) >= bound).await;
            actix_rt::time::sleep(Duration::from_secs(1)).await;

            let other = [register_client_to_tell(&app, scope, checker(scope)).await];
            let started = Instant::now();
            keep_pairs_of_client(&app, scope, &other[0], 1).await;
            let (mut written, mut most) = (None, 0);
            let is_posted = || {
                caller
                    .posted
                    .lock()
                    .expect("the posted")
                    .contains(&other[0])
            };
            while !is_posted() && started.elapsed() < within {
                if written.is_none() && count_held_of(&storage, &other) > 0 {
                    written = Some(started.elapsed());
                }
                most = most.max(count_held_of(&storage, &held));
                actix_rt::time::sleep(Duration::from_millis(50)).await;
            }
            let posted = started.elapsed();
            stopping.store(true, Ordering::SeqCst);
            keeping.await.expect("the pairs kept");
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            (written.unwrap_or(posted), posted, most)
        })
    }

    /// A client an administrator made answers 503 to each call, its pairs
    /// kept ahead by the hundreds and more as it goes: the pair of another
    /// client of its realm is written and posted within seconds, and the
    /// outbox holds twenty-five tokens of the first at most.
    #[test]
    fn a_failing_client_holds_up_no_other_client_of_its_realm() {
        // Three times the longest rest of a round that writes nothing.
        let within = Duration::from_secs(15);
        let administrator = |scope: RealmScope| ClientChecker::Administrator(scope.tenant());

        let (written, posted, most) = post_one_beside_a_failing_client(administrator, 25, within);

        assert!(
            posted < within,
            "written in {written:?}, posted in {posted:?}"
        );
        assert!(most <= 25, "{most}");
    }

    /// The same of clients that registered themselves: the outbox holds five
    /// tokens of the failing one at most, and the rest of their share is the
    /// others'.
    #[test]
    fn a_failing_client_that_registered_itself_holds_up_no_other_of_their_share() {
        let within = Duration::from_secs(15);
        let itself = |scope: RealmScope| ClientChecker::Registration(scope.realm());

        let (written, posted, most) = post_one_beside_a_failing_client(itself, 5, within);

        assert!(
            posted < within,
            "written in {written:?}, posted in {posted:?}"
        );
        assert!(most <= 5, "{most}");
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

    /// A rest ends once a round writes, 50 ms in, within the slice the rest
    /// looks at; with none, it lasts whole.
    #[test]
    fn a_rest_ends_once_a_round_writes_and_lasts_whole_otherwise() {
        use std::sync::atomic::AtomicU64;

        use super::rest_unless_written;

        actix_rt::System::new().block_on(async {
            let stopping = AtomicBool::new(false);
            let written = Arc::new(AtomicU64::new(3));
            let writing = {
                let written = Arc::clone(&written);
                actix_rt::spawn(async move {
                    actix_rt::time::sleep(Duration::from_millis(50)).await;
                    written.fetch_add(1, Ordering::Relaxed);
                })
            };

            let started = Instant::now();
            rest_unless_written(Duration::from_secs(2), &stopping, &written, 3).await;
            let woken = started.elapsed();
            writing.await.expect("the round");
            let started = Instant::now();
            let unmoved = Duration::from_millis(500);
            rest_unless_written(unmoved, &stopping, &written, 4).await;
            let whole = started.elapsed();

            assert!(woken < Duration::from_millis(300), "{woken:?}");
            assert!(whole >= unmoved, "{whole:?}");
        });
    }

    /// The notices as the storage holds them, each claim answered 50 ms after
    /// it was decided: a round writes meanwhile.
    struct LateAnswers(Arc<MemoryStorage>);

    #[async_trait]
    impl NoticeRelay for LateAnswers {
        async fn claim_notice(
            &self,
            claim: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            let claimed = self.0.claim_notice(claim).await;
            actix_rt::time::sleep(Duration::from_millis(50)).await;
            claimed
        }

        async fn settle_notice(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
            left: time::Duration,
        ) -> Result<Settled, StorageError> {
            self.0.settle_notice(claimed, settlement, left).await
        }

        async fn remove_expired_notices(
            &self,
            most: u32,
            left: time::Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            self.0.remove_expired_notices(most, left).await
        }

        async fn list_deferring_realms(
            &self,
            most: u32,
            room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            self.0.list_deferring_realms(most, room).await
        }
    }

    /// The senders of a node rest ten seconds; a round writes three pairs
    /// kept while each of them, having found nothing due, ends its pass: they
    /// go once it wrote, and post the three within seconds.
    #[test]
    fn senders_that_found_nothing_due_go_once_a_round_writes() {
        use saffui_core::testkit::contract::notices::keep_pairs_to_tell;

        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            keep_pairs_to_tell(&app, scope, 3).await;
            let caller = Arc::new(Held::default());
            caller.answering.store(true, Ordering::SeqCst);
            let stopping = Arc::new(AtomicBool::new(false));
            let long = Duration::from_secs(10)..=Duration::from_secs(10);
            let relay = Arc::new(LateAnswers(Arc::clone(&storage)));
            let (started, within) = (Instant::now(), Duration::from_secs(3));

            let notices =
                start_notices_resting(app, relay, caller.clone(), Arc::clone(&stopping), long);

            while caller.answered.load(Ordering::SeqCst) < 3 && started.elapsed() < within {
                actix_rt::time::sleep(Duration::from_millis(5)).await;
            }
            let took = started.elapsed();
            stopping.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert!(took < within, "{took:?}");
        });
    }

    /// Calls this node cannot make, of the senders of any client, and
    /// clients that answer the quick one at once.
    #[derive(Default)]
    struct BusyButQuick {
        busy: AtomicUsize,
        posted: AtomicUsize,
    }

    #[async_trait]
    impl LogoutCaller for BusyButQuick {
        fn budget(&self) -> Duration {
            Duration::from_secs(10)
        }

        async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
            if request.lane == Lane::Any {
                self.busy.fetch_add(1, Ordering::SeqCst);
                return Err(CallFailure::Busy);
            }
            self.posted.fetch_add(1, Ordering::SeqCst);
            Ok(200)
        }
    }

    /// The senders of any client find this node busy, and the quick one posts
    /// what rounds write, round after round: each of the three, its pass
    /// ended busy, rests whole, three seconds at least, and calls once at most
    /// in two seconds and a half.
    #[test]
    fn a_sender_whose_node_was_busy_rests_whole_while_rounds_write() {
        actix_rt::System::new().block_on(async {
            let (app, storage) = MemoryStorage::wire();
            let scope = create_realm(&app, "acme").await;
            keep_many_pairs(&app, scope, 4).await;
            let caller = Arc::new(BusyButQuick::default());
            let stopping = Arc::new(AtomicBool::new(false));

            let notices = super::start_notices(
                app.clone(),
                storage.clone(),
                caller.clone(),
                Arc::clone(&stopping),
            );

            actix_rt::time::sleep(Duration::from_millis(2_500)).await;
            let busy = caller.busy.load(Ordering::SeqCst);
            let posted = caller.posted.load(Ordering::SeqCst);
            stopping.store(true, Ordering::SeqCst);
            let relaying = Relaying {
                mail: actix_rt::spawn(async {}),
                webhooks: actix_rt::spawn(async {}),
                notices,
            };
            wait_for_relay(relaying, Duration::from_secs(20)).await;
            assert!(posted > 100, "rounds wrote after the first: {posted}");
            assert!(busy <= 3, "{busy}");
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

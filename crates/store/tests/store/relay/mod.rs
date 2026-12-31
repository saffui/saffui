//! The relay on Postgres: the messages of every realm are taken one at a time
//! by one node, under a role that may do nothing else, and no transaction
//! waits on the network while one is sent.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use async_trait::async_trait;
use pgcore::RELAY_ROLE;
use pgcore::connect::{TlsMode, plan_connection};
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::events::outbox::enqueue_mail;

use saffui_core::error::Failure;
use saffui_core::events::MailContent;
use saffui_core::events::relay::{
    Claim, Claimed, ClaimedMessage, Relay, RelayReport, Settled, Settlement, Share,
};
use saffui_core::ids::mint_id;
use saffui_core::ports::delivery::{DeliveryFailure, Mail, Mailer};
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::contract::outbox::Passage;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::create_realm;
use store::relay::PgRelay;
use time::Duration;
use tokio::sync::Barrier;
use tokio_postgres::Client;

use crate::support::{self, connect};

mod notices;
mod role;
mod rows;

const OWNER: &str = "saffui_owner";

async fn enqueue(app: &App, scope: RealmScope, to: &str) {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let content = MailContent {
        to: to.to_owned(),
        subject: "A subject".to_owned(),
        text: "A code".to_owned(),
    };
    enqueue_mail(app, work.as_mut(), &content, Duration::minutes(10))
        .await
        .expect("a message");
    work.commit().await.expect("a commit");
}

/// A realm in which as many messages wait, each due at once.
async fn prepare(messages: u32) -> (App, TestDatabase, RealmScope) {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "acme").await;
    for number in 0..messages {
        enqueue(&app, scope, &format!("ada-{number}@example.org")).await;
    }
    (app, database, scope)
}

fn make_claim(app: &App) -> Claim {
    Claim {
        token: mint_id(app).expect("an identifier"),
        held_for: Duration::minutes(3),
        passed_over: Vec::new(),
    }
}

async fn claim(app: &App, relay: &PgRelay) -> Result<Claimed, StorageError> {
    relay.claim_message(Share::Codes, &make_claim(app)).await
}

/// Claims a message that is due.
async fn claim_one(app: &App, relay: &PgRelay) -> ClaimedMessage {
    match claim(app, relay).await {
        Ok(Claimed::Message(claimed)) => claimed,
        other => panic!("a message: {other:?}"),
    }
}

async fn count_waiting(database: &TestDatabase) -> i64 {
    connect(database, RELAY_ROLE)
        .await
        .query_one("SELECT count(*) FROM outbox_messages", &[])
        .await
        .expect("a count")
        .get(0)
}

#[tokio::test]
async fn a_pass_sends_the_messages_of_every_tenant_and_leaves_none() {
    let (app, database, _scope) = prepare(1).await;
    let globex = create_realm(&app, "globex").await;
    enqueue(&app, globex, "eve@example.org").await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();
    assert_eq!(count_waiting(&database).await, 2);

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    assert_eq!(
        report,
        Ok(RelayReport {
            sent: 2,
            ..RelayReport::default()
        })
    );
    let mut told: Vec<String> = mailer
        .read_handed()
        .iter()
        .map(|mail| mail.to.as_str().to_owned())
        .collect();
    told.sort_unstable();
    assert_eq!(told, ["ada-0@example.org", "eve@example.org"]);
    assert_eq!(count_waiting(&database).await, 0);
}

const NODES: usize = 4;

/// Counts what the nodes send. The first four sends wait for one another: a
/// node sends one at a time, so each node holds one before any goes on.
struct SharedSends {
    begun: AtomicUsize,
    each_holds_one: Barrier,
    ended: AtomicU32,
}

impl SharedSends {
    fn new() -> Self {
        Self {
            begun: AtomicUsize::new(0),
            each_holds_one: Barrier::new(NODES),
            ended: AtomicU32::new(0),
        }
    }

    /// Sends one, slowly enough for the nodes to go on running into each other.
    async fn send(&self) {
        if self.begun.fetch_add(1, Ordering::SeqCst) < NODES {
            let others = self.each_holds_one.wait();
            // Less than the ten seconds a notice is given to be posted.
            tokio::time::timeout(std::time::Duration::from_secs(8), others)
                .await
                .expect("each node holds one at once");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        self.ended.fetch_add(1, Ordering::SeqCst);
    }
}

struct SlowMailer(SharedSends);

#[async_trait]
impl Mailer for SlowMailer {
    fn budget(&self) -> std::time::Duration {
        std::time::Duration::from_mins(2)
    }

    async fn send_mail(&self, _mail: Mail) -> Result<(), DeliveryFailure> {
        self.0.send().await;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_that_relay_at_once_send_each_message_once() {
    let (app, database, _scope) = prepare(MESSAGES_TO_SHARE).await;

    share_the_messages(&app, &database).await;
}

/// Under another level than the one it sets, a claim would fail on each row
/// another node took since it looked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_that_relay_at_once_do_so_under_a_repeatable_read_default() {
    let (app, database, _scope) = prepare(MESSAGES_TO_SHARE).await;
    database.default_transactions_to_repeatable_read().await;

    share_the_messages(&app, &database).await;
}

const MESSAGES_TO_SHARE: u32 = 40;

/// Four nodes pass at once over the messages that wait.
async fn share_the_messages(app: &App, database: &TestDatabase) {
    let mailer = Arc::new(SlowMailer(SharedSends::new()));

    let nodes: Vec<_> = (0..NODES)
        .map(|_| {
            let (app, mailer) = (app.clone(), Arc::clone(&mailer));
            let relay = support::open_relay(database, RELAY_ROLE);
            tokio::spawn(async move {
                run_unhurried_pass(&app, &relay, Some(mailer.as_ref()))
                    .await
                    .expect("a pass")
            })
        })
        .collect();
    let mut sent = Vec::new();
    for node in nodes {
        let report = node.await.expect("a node");
        assert_eq!((report.delayed, report.given_up, report.lost), (0, 0, 0));
        sent.push(report.sent);
    }

    assert_eq!(sent.iter().sum::<u32>(), MESSAGES_TO_SHARE, "{sent:?}");
    assert_eq!(mailer.0.ended.load(Ordering::SeqCst), MESSAGES_TO_SHARE);
    assert!(sent.iter().all(|sent| *sent > 0), "{sent:?}");
    assert_eq!(count_waiting(database).await, 0);
}

/// A table held by an operator holds a pass for a second, not for as long as
/// the operator does.
#[tokio::test]
async fn a_statement_that_waits_too_long_is_given_up() {
    let (app, database, _scope) = prepare(1).await;
    let operator = connect(&database, OWNER).await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    assert_eq!(relay.verify_role().await, Ok(()));
    operator
        .batch_execute("BEGIN; LOCK TABLE outbox_messages IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("the table held");

    let started = std::time::Instant::now();
    let given_up = tokio::time::timeout(std::time::Duration::from_secs(20), claim(&app, &relay))
        .await
        .expect("a claim given up while the table is still held");
    let waited = started.elapsed();

    assert_eq!(given_up, Err(StorageError::Failed));
    let second = std::time::Duration::from_secs(1);
    assert!(waited >= second && waited < second * 5, "{waited:?}");
    operator
        .batch_execute("ROLLBACK")
        .await
        .expect("the table let go");
    claim_one(&app, &relay).await;
}

/// A node that takes a row holds it as any transaction does: another passes
/// over it, rather than wait for it or take it too.
#[tokio::test]
async fn a_claim_passes_over_a_row_another_is_taking() {
    let (app, database, _scope) = prepare(2).await;
    let mut other_node = connect(&database, RELAY_ROLE).await;
    let taking = other_node.transaction().await.expect("a transaction");
    let held: uuid::Uuid = taking
        .query_one(
            "SELECT message_id FROM outbox_messages ORDER BY next_attempt_at, message_id LIMIT 1
             FOR UPDATE",
            &[],
        )
        .await
        .expect("a row held")
        .get(0);
    let relay = support::open_relay(&database, RELAY_ROLE);

    let claimed = tokio::time::timeout(std::time::Duration::from_secs(5), claim_one(&app, &relay))
        .await
        .expect("a claim that does not wait");
    assert_ne!(claimed.id, held, "the other row");
    let nothing = claim(&app, &relay).await;
    assert_eq!(
        nothing,
        Ok(Claimed::Nothing),
        "one is held, the other claimed"
    );
    taking.rollback().await.expect("the row let go");
}

/// A node whose clock is wrong by far, ahead or behind, with the database and
/// the keys of the others.
fn misread_clock(app: &App, by: Duration) -> App {
    let clock = FixedClock::default();
    let apart = app.now() + by - saffui_core::ports::clock::Clock::now(&clock);
    clock.advance(apart.unsigned_abs());
    App {
        clock: Arc::new(clock),
        ..app.clone()
    }
}

/// What is due, held or expired is written and told by the clock of the
/// database: no node loses a message that is still good, nor takes one
/// another sends, nor writes one nobody sends, for the hour it reads.
#[tokio::test]
async fn a_node_whose_clock_is_wrong_removes_takes_and_keeps_what_the_others_would() {
    let (app, database, scope) = prepare(1).await;
    let ahead = misread_clock(&app, Duration::days(1));
    let behind = misread_clock(&app, -Duration::days(1));
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    // Held by a node that is sending it: neither takes it, nor removes it.
    let held = claim_one(&app, &relay).await;
    for node in [&ahead, &behind] {
        assert_eq!(
            run_unhurried_pass(node, &relay, Some(&mailer)).await,
            Ok(RelayReport::default())
        );
    }
    let delayed = Settlement::Delayed {
        wait: Duration::minutes(5),
    };
    assert_eq!(
        relay.settle_message(&held, delayed).await,
        Ok(Settled::Written)
    );

    // Waiting for its next attempt: neither tries it, nor removes it.
    for node in [&ahead, &behind] {
        assert_eq!(
            run_unhurried_pass(node, &relay, Some(&mailer)).await,
            Ok(RelayReport::default())
        );
    }
    assert!(mailer.read_handed().is_empty());

    // Due: either sends it, whatever hour it reads, and so are sent at once
    // and to the end of their life those it writes.
    let passage = support::AgedOutbox(&database);
    passage.let_pass(Duration::minutes(5)).await;
    for node in [&ahead, &behind] {
        let sent = run_unhurried_pass(node, &relay, Some(&mailer)).await;
        assert_eq!(sent.map(|report| report.sent), Ok(1));
        enqueue(node, scope, "bob@example.org").await;
        let sent = run_unhurried_pass(&app, &relay, Some(&mailer)).await;
        assert_eq!(sent.map(|report| report.sent), Ok(1));
        enqueue(node, scope, "bob@example.org").await;
        passage.let_pass(Duration::minutes(9)).await;
    }
    let sent = run_unhurried_pass(&app, &relay, Some(&mailer)).await;
    assert_eq!(sent.map(|report| report.sent), Ok(1));
    enqueue(&app, scope, "bob@example.org").await;

    // Expired: either removes it.
    passage.let_pass(Duration::minutes(10)).await;
    let removed = run_unhurried_pass(&behind, &relay, Some(&mailer)).await;
    assert_eq!(removed.map(|report| report.expired), Ok(1));
    assert_eq!(count_waiting(&database).await, 0);
}

#[tokio::test]
async fn the_message_of_a_node_that_died_goes_to_another_once_its_claim_ran_out() {
    let (app, database, _scope) = prepare(1).await;
    let (dead, alive) = (
        support::open_relay(&database, RELAY_ROLE),
        support::open_relay(&database, RELAY_ROLE),
    );
    let held = claim_one(&app, &dead).await;
    let passage = support::AgedOutbox(&database);
    passage.let_pass(Duration::seconds(170)).await;
    assert_eq!(
        claim(&app, &alive).await,
        Ok(Claimed::Nothing),
        "a claim holds to its end"
    );

    passage.let_pass(Duration::seconds(10)).await;
    let taken = claim_one(&app, &alive).await;

    assert_eq!((taken.id, taken.attempts), (held.id, 2));
    // The node was only slow: what it settles is no longer its own.
    for settlement in [
        Settlement::Removed,
        Settlement::Delayed {
            wait: Duration::ZERO,
        },
        Settlement::Returned,
    ] {
        assert_eq!(
            dead.settle_message(&held, settlement).await,
            Ok(Settled::ClaimLost)
        );
    }
    assert_eq!(count_waiting(&database).await, 1);
    assert_eq!(
        alive.settle_message(&taken, Settlement::Removed).await,
        Ok(Settled::Written)
    );
}

/// Reads, while it is handed a message, what the database holds open.
struct Watching {
    observer: Client,
    /// The process of each session of the relay, its state, and whether it
    /// is in no transaction.
    seen: std::sync::Mutex<Vec<(i32, String, bool)>>,
}

#[async_trait]
impl Mailer for Watching {
    fn budget(&self) -> std::time::Duration {
        std::time::Duration::from_mins(2)
    }

    async fn send_mail(&self, _mail: Mail) -> Result<(), DeliveryFailure> {
        let sessions = self
            .observer
            .query(
                "SELECT pid, state, xact_start IS NULL FROM pg_stat_activity
                 WHERE datname = current_database() AND application_name = 'saffui-relay'",
                &[],
            )
            .await
            .expect("the sessions of the relay");
        let claimed: i64 = self
            .observer
            .query_one(
                "SELECT count(*) FROM outbox_messages WHERE claim_token IS NOT NULL",
                &[],
            )
            .await
            .expect("a count")
            .get(0);
        assert_eq!(claimed, 1, "the claim committed before anything was sent");
        let mut seen = self.seen.lock().expect("what was seen");
        seen.extend(
            sessions
                .iter()
                .map(|row| (row.get(0), row.get(1), row.get(2))),
        );
        Ok(())
    }
}

#[tokio::test]
async fn no_transaction_of_the_relay_is_open_while_a_message_is_sent() {
    let (app, database, _scope) = prepare(2).await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let watching = Watching {
        observer: connect(&database, RELAY_ROLE).await,
        seen: std::sync::Mutex::default(),
    };

    let report = run_unhurried_pass(&app, &relay, Some(&watching)).await;

    assert_eq!(report.map(|report| report.sent), Ok(2));
    let seen = watching.seen.into_inner().expect("what was seen");
    let process = seen.first().map_or(0, |(process, ..)| *process);
    assert_eq!(
        seen,
        vec![(process, "idle".to_owned(), true); 2],
        "one link, kept between statements, and in no transaction"
    );
}

/// The link of a relay is cut, as by a server that restarts: the next pass
/// opens another, and checks its role again.
#[tokio::test]
async fn a_link_that_was_cut_is_opened_again_and_its_role_checked_again() {
    let (app, database, scope) = prepare(1).await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();
    assert_eq!(relay.verify_role().await, Ok(()));
    let cut = async || {
        connect(&database, OWNER)
            .await
            .execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE datname = current_database() AND application_name = 'saffui-relay'",
                &[],
            )
            .await
            .expect("the link cut");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };

    cut().await;
    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;
    assert_eq!(report.map(|report| report.sent), Ok(1));

    // Given one right more meanwhile, it is not trusted when it comes back.
    enqueue(&app, scope, "bob@example.org").await;
    connect(&database, OWNER)
        .await
        .batch_execute("GRANT SELECT ON persons TO saffui_relay")
        .await
        .expect("a right more");
    cut().await;
    assert!(
        run_unhurried_pass(&app, &relay, Some(&mailer))
            .await
            .is_err()
    );
    assert_eq!(mailer.read_handed().len(), 1, "nothing is claimed under it");
    assert_eq!(count_waiting(&database).await, 1);
}

/// A realm that filled the outbox first, and one that asked after: on
/// Postgres as on a double, the second waits for the part of the first.
#[tokio::test]
async fn a_realm_that_fills_the_outbox_holds_up_no_other_for_longer_than_its_part() {
    let (app, database, _scope) = prepare(150).await;
    let globex = create_realm(&app, "globex").await;
    enqueue(&app, globex, "globex@example.org").await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    assert_eq!(report.map(|report| report.sent), Ok(100));
    let place = mailer
        .read_handed()
        .iter()
        .position(|mail| mail.to.as_str() == "globex@example.org");
    assert_eq!(place, Some(10));
}

/// Stands between the relay and the database, and is frozen by a test, as a
/// server that went away without a word: what it is sent goes nowhere.
struct Proxy {
    port: u16,
    frozen: Arc<AtomicBool>,
    accepted: Arc<AtomicU32>,
}

async fn start_proxy() -> Proxy {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let port = listener.local_addr().expect("an address").port();
    let proxy = Proxy {
        port,
        frozen: Arc::default(),
        accepted: Arc::default(),
    };
    let (frozen, accepted) = (Arc::clone(&proxy.frozen), Arc::clone(&proxy.accepted));
    let cluster: tokio_postgres::Config = std::env::var("SAFFUI_TEST_PG")
        .expect("a cluster")
        .parse()
        .expect("a connection string");
    let behind = cluster.get_ports().first().copied().unwrap_or(5432);
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let far = tokio::net::TcpStream::connect(("127.0.0.1", behind))
                .await
                .expect("the cluster");
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            tokio::spawn(pump(near_read, far_write, Arc::clone(&frozen)));
            tokio::spawn(pump(far_read, near_write, Arc::clone(&frozen)));
        }
    });
    proxy
}

/// Hands on what it reads, for as long as the proxy is not frozen.
async fn pump(
    from: tokio::net::tcp::OwnedReadHalf,
    to: tokio::net::tcp::OwnedWriteHalf,
    frozen: Arc<AtomicBool>,
) {
    let mut piece = [0_u8; 4_096];
    loop {
        from.readable().await.expect("a socket");
        let read = match from.try_read(&mut piece) {
            Ok(0) => return,
            Ok(read) => read,
            Err(_) => continue,
        };
        if frozen.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let mut written = 0;
        while written < read {
            if to.writable().await.is_err() {
                return;
            }
            written += to.try_write(&piece[written..read]).unwrap_or(0);
        }
    }
}

/// The server bounds its statements, and nothing bounds a server that is no
/// longer there: the link is given up, and the next one relays.
#[tokio::test]
async fn a_database_that_stops_answering_costs_a_pass_and_not_the_relay() {
    let (app, database, _scope) = prepare(1).await;
    let proxy = start_proxy().await;
    let link = format!(
        "host=127.0.0.1 port={} user={RELAY_ROLE} dbname={}",
        proxy.port,
        database.name()
    );
    let plan = plan_connection(&link, Some(TlsMode::Disable), None).expect("a plan");
    // Ample for a link to open on a machine under load: what follows waits it out.
    let patience = std::time::Duration::from_secs(3);
    let relay = PgRelay::new(plan, patience);
    let mailer = RecordingMailer::default();
    let timed_out = StorageError::Unavailable(StorageUnavailable::TimedOut);
    assert_eq!(relay.verify_role().await, Ok(()));

    // Between two statements, then while a link is opened.
    proxy.frozen.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let started = std::time::Instant::now();
        let failed = tokio::time::timeout(
            patience * 5,
            run_unhurried_pass(&app, &relay, Some(&mailer)),
        )
        .await
        .expect("a pass that ends");
        assert_eq!(
            failed.map_err(|failure| failure.code),
            Err(Failure::from(timed_out).code)
        );
        assert!(started.elapsed() >= patience, "{:?}", started.elapsed());
    }
    assert_eq!(relay.verify_role().await, Err(timed_out));
    assert!(mailer.read_handed().is_empty());

    proxy.frozen.store(false, Ordering::SeqCst);
    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;
    assert_eq!(report.map(|report| report.sent), Ok(1));
    assert_eq!(
        proxy.accepted.load(Ordering::SeqCst),
        4,
        "a link of its own after each that was given up"
    );
}

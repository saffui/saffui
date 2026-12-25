//! The proof of an address, asked for twice at once: of two requests of one
//! session, the second waits for the first, then is judged by what it left.
//! Two sessions of one person wait for each other only for the counter of
//! their person. The language of a code is read in one statement, counted
//! on the wire, and a failure to read it keeps nothing.

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use pgcore::connect::plan_connection;
use pgcore::pool::{PoolSettings, build_pool};
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::directory::email::{
    EMAIL_CODE_LIFETIME, EMAIL_CODE_WAIT, EmailChallenge, EmailState, MAX_EMAIL_CODE_ATTEMPTS,
    confirm_email_code, describe_email, send_email_code,
};
use saffui_core::error::ErrorCode;
use saffui_core::login::session::{AuthenticationMethod, SessionTicket, open_session};
use saffui_core::ports::crypto::{CryptoFailure, Digester};
use saffui_core::ports::delivery::{MailBody, MailLanguage};
use saffui_core::secret::Secret;
use saffui_core::settings::MailService;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::digest::WeakDigester;
use saffui_core::testkit::fixtures::{create_person, create_realm};
use serde_json::json;
use store::PgStorage;
use tokio_postgres::Client;
use uuid::Uuid;

use crate::support::locks::{
    ON_A_ROW, ON_A_TABLE, count_waiters, race_two_writers, wait_for_waiter,
};
use crate::support::{self, connect};

/// The realm `acme`, which sends mail, and `ada` signed in.
struct Scene {
    app: App,
    database: TestDatabase,
    scope: RealmScope,
    person: Uuid,
    ticket: Arc<SessionTicket>,
}

impl Scene {
    async fn start_on(app: App, database: TestDatabase) -> Self {
        let mut app = app;
        app.settings.mail = MailService::Served;
        let scope = create_realm(&app, "acme").await;
        let person = create_person(&app, scope, "ada", "correct horse battery")
            .await
            .id;
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let methods = [AuthenticationMethod::Password];
        let (_, ticket, _) = open_session(&app, work.as_mut(), person, &methods)
            .await
            .expect("a session");
        work.commit().await.expect("a commit");
        Self {
            app,
            database,
            scope,
            person,
            ticket: Arc::new(ticket),
        }
    }

    /// On the clock of the database, by which the relay reads what was sent.
    async fn start() -> Self {
        let (app, database) = support::wire_on_the_clock_of_postgres().await;
        Self::start_on(app, database).await
    }

    /// Opens a session for one more person of the realm.
    async fn sign_in_another(&self, name: &str) -> Arc<SessionTicket> {
        let person = create_person(&self.app, self.scope, name, "a password").await;
        self.sign_in_as(person.id).await
    }

    /// Opens another session of `person`.
    async fn sign_in_as(&self, person: Uuid) -> Arc<SessionTicket> {
        let mut work = (self.app.storage.begin(self.scope).await).expect("a unit of work");
        let methods = [AuthenticationMethod::Password];
        let (_, ticket, _) = open_session(&self.app, work.as_mut(), person, &methods)
            .await
            .expect("a session");
        work.commit().await.expect("a commit");
        Arc::new(ticket)
    }

    /// A challenge of the session of the scene, sent now, whose digests are
    /// made of `digest`.
    fn describe(&self, digest: u8) -> EmailChallenge {
        let now = self.app.now();
        EmailChallenge {
            session: self.ticket.session,
            person: self.person,
            address_digest: vec![digest; 32],
            code_digest: vec![digest; 32],
            sent_at: now,
            expires_at: now + EMAIL_CODE_LIFETIME,
        }
    }

    fn send(&self) -> impl Future<Output = Result<(), ErrorCode>> + Send + 'static {
        self.send_as(&self.ticket)
    }

    fn send_as(
        &self,
        ticket: &Arc<SessionTicket>,
    ) -> impl Future<Output = Result<(), ErrorCode>> + Send + 'static {
        let (app, ticket) = (self.app.clone(), Arc::clone(ticket));
        async move {
            send_email_code(&app, "acme", Some(&ticket))
                .await
                .map_err(|failure| failure.code)
        }
    }

    fn confirm(&self, code: &str) -> impl Future<Output = Result<(), ErrorCode>> + Send + 'static {
        self.confirm_as(&self.ticket, code)
    }

    fn confirm_as(
        &self,
        ticket: &Arc<SessionTicket>,
        code: &str,
    ) -> impl Future<Output = Result<(), ErrorCode>> + Send + 'static {
        let (app, ticket, code) = (self.app.clone(), Arc::clone(ticket), code.to_owned());
        async move {
            confirm_email_code(&app, "acme", Some(&ticket), &code)
                .await
                .map_err(|failure| failure.code)
        }
    }

    async fn receive_code(&self) -> String {
        self.receive_code_as(&self.ticket).await
    }

    async fn receive_code_as(&self, ticket: &Arc<SessionTicket>) -> String {
        self.send_as(ticket).await.expect("a code");
        let relay = support::open_relay(&self.database, RELAY_ROLE);
        let mailer = RecordingMailer::default();
        run_unhurried_pass(&self.app, &relay, Some(&mailer))
            .await
            .expect("a pass");
        let mails = mailer.read_handed();
        assert_eq!(mails.len(), 1, "one code, one message");
        let (_, rest) = mails[0]
            .body
            .text()
            .split_once("Your code is ")
            .expect("a code");
        rest.chars().take(8).collect()
    }

    /// A transaction of the serving role in the realm, left open.
    async fn begin_by_hand(&self) -> Client {
        let session = connect(&self.database, APP_ROLE).await;
        session
            .batch_execute(&format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
                 set_config('saffui.realm', '{}', true)",
                self.scope.tenant().as_uuid(),
                self.scope.realm().as_uuid()
            ))
            .await
            .expect("a scoped transaction");
        session
    }

    /// A transaction of the owner in the realm, left open: bound by row
    /// security as any role.
    async fn begin_as_owner(&self) -> Client {
        let session = connect(&self.database, "saffui_owner").await;
        session
            .batch_execute(&format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
                 set_config('saffui.realm', '{}', true)",
                self.scope.tenant().as_uuid(),
                self.scope.realm().as_uuid()
            ))
            .await
            .expect("a scoped transaction");
        session
    }

    async fn count(&self, rows: &str) -> i64 {
        self.begin_by_hand()
            .await
            .query_one(&format!("SELECT count(*) FROM {rows}"), &[])
            .await
            .expect("a count")
            .get(0)
    }

    async fn count_messages(&self) -> i64 {
        connect(&self.database, RELAY_ROLE)
            .await
            .query_one("SELECT count(*) FROM outbox_messages", &[])
            .await
            .expect("a count")
            .get(0)
    }

    async fn count_proofs(&self) -> i64 {
        self.count_events(EventKind::PersonEmailVerified).await
    }

    async fn count_events(&self, kind: EventKind) -> i64 {
        let kind = kind.name();
        self.count(&format!("audit_events WHERE kind = '{kind}'"))
            .await
    }

    async fn is_verified(&self) -> bool {
        let state = describe_email(&self.app, "acme", Some(&self.ticket)).await;
        matches!(state, Ok(EmailState::Verified { .. }))
    }
}

fn mistype(code: &str) -> String {
    let last = if code.ends_with('0') { '1' } else { '0' };
    format!("{}{last}", &code[..7])
}

/// Lets the outbox be read and not written: a send stops once it counted the
/// code and replaced the challenge, before it commits either.
const OUTBOX_READ_ONLY: &str = "LOCK TABLE outbox_messages IN SHARE MODE";

#[tokio::test]
async fn two_codes_asked_for_at_once_are_one_message_and_one_challenge() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scene = Scene::start_on(app, database).await;

    let (waited, first, second) = race_two_writers(
        &scene.database,
        OUTBOX_READ_ONLY,
        scene.send(),
        scene.send(),
    )
    .await;

    assert!(waited, "the second waits for what the first writes");
    assert_eq!(first, Ok(()));
    assert_eq!(second, Err(ErrorCode::EmailCodeTooSoon));
    assert_eq!(scene.count_messages().await, 1);
    assert_eq!(scene.count("session_email_challenges").await, 1);
    assert_eq!(
        scene.count("login_failures WHERE failures = 1").await,
        3,
        "the code that was refused is counted for none of its session, person and realm"
    );
}

/// Two sessions of one person ask at once: each is sent its code, and the
/// second waits for the first only to count the codes of their person.
#[tokio::test]
async fn two_sessions_of_a_person_that_ask_at_once_are_each_sent_a_code() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scene = Scene::start_on(app, database).await;
    let elsewhere = scene.sign_in_as(scene.person).await;

    let (waited, first, second) = race_two_writers(
        &scene.database,
        OUTBOX_READ_ONLY,
        scene.send(),
        scene.send_as(&elsewhere),
    )
    .await;

    assert!(waited, "the second waits for the counter of the person");
    assert_eq!((first, second), (Ok(()), Ok(())));
    assert_eq!(scene.count_messages().await, 2);
    assert_eq!(scene.count("session_email_challenges").await, 2);
    assert_eq!(
        scene.count("login_failures WHERE failures = 2").await,
        2,
        "of the person, and of the realm"
    );
}

/// Of the challenge alone, two writers at once: the second is judged on the
/// row the first wrote, not on the one it found when it started.
#[tokio::test]
async fn a_challenge_is_judged_by_the_one_that_is_there_when_it_is_written() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scene = Scene::start_on(app, database).await;
    let now = scene.app.now();
    let wait = EMAIL_CODE_WAIT;
    let mut first = (scene.app.storage.begin(scene.scope).await).expect("a unit of work");
    let written = first
        .replace_email_challenge(&scene.describe(1), now - wait)
        .await;
    assert_eq!(written, Ok(true));
    let observer = connect(&scene.database, APP_ROLE).await;

    let (app, scope, other) = (scene.app.clone(), scene.scope, scene.describe(2));
    let second = tokio::spawn(async move {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        work.replace_email_challenge(&other, now - wait).await
    });
    let waited = wait_for_waiter(&observer, ON_A_ROW, &second).await;
    first.commit().await.expect("a commit");

    assert!(waited, "the second waits for the challenge of the first");
    assert_eq!(second.await.expect("the second writer"), Ok(false));
    assert_eq!(
        scene
            .count("session_email_challenges WHERE code_digest = decode(repeat('01', 32), 'hex')")
            .await,
        1
    );
}

/// Nine codes were sent in the day, three in each of three sessions, and two
/// more sessions ask for one at once: ten leave.
#[tokio::test]
async fn the_codes_of_a_day_are_ten_whoever_asks_for_the_last_at_once() {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let clock = Arc::new(FixedClock::default());
    app.clock = clock.clone();
    let scene = Scene::start_on(app, database).await;
    for _ in 0..3 {
        let elsewhere = scene.sign_in_as(scene.person).await;
        for _ in 0..3 {
            assert_eq!(scene.send_as(&elsewhere).await, Ok(()));
            clock.advance(Duration::from_mins(1));
        }
    }
    let elsewhere = scene.sign_in_as(scene.person).await;

    let (waited, first, second) = race_two_writers(
        &scene.database,
        OUTBOX_READ_ONLY,
        scene.send(),
        scene.send_as(&elsewhere),
    )
    .await;

    assert!(waited, "the second waits for what the first counted");
    assert_eq!(first, Ok(()));
    assert_eq!(second, Err(ErrorCode::EmailCodesSpent));
    assert_eq!(scene.count_messages().await, 10);
    assert_eq!(
        scene.count("login_failures WHERE failures = 10").await,
        2,
        "of the person, and of the realm"
    );
}

/// One code is left to the realm, and two people ask for it at once.
#[tokio::test]
async fn the_last_code_of_a_realm_is_sent_once_whoever_asks_for_it_at_once() {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let clock = Arc::new(FixedClock::default());
    app.clock = clock.clone();
    app.settings.email_codes_per_realm = 3;
    let scene = Scene::start_on(app, database).await;
    let bob = scene.sign_in_another("bob").await;
    for _ in 0..2 {
        assert_eq!(scene.send().await, Ok(()));
        clock.advance(Duration::from_mins(1));
    }

    let (waited, first, second) = race_two_writers(
        &scene.database,
        OUTBOX_READ_ONLY,
        scene.send(),
        scene.send_as(&bob),
    )
    .await;

    assert!(waited, "the second waits for what the first counted");
    assert_eq!(first, Ok(()));
    assert_eq!(second, Err(ErrorCode::EmailRealmCodesSpent));
    assert_eq!(scene.count_messages().await, 3);
}

/// Each takes the counter of its session, then of its person, then the one
/// of the realm, then the challenge: however they cross, none waits for one
/// that waits for it. Each person has two sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_of_one_realm_who_ask_and_type_at_once_wait_for_each_other_in_one_order() {
    let scene = Scene::start().await;
    let mut tickets = vec![
        Arc::clone(&scene.ticket),
        scene.sign_in_as(scene.person).await,
    ];
    for number in 0..3 {
        let name = format!("person-{number}");
        let person = create_person(&scene.app, scene.scope, &name, "a password").await;
        for _ in 0..2 {
            tickets.push(scene.sign_in_as(person.id).await);
        }
    }
    let mut asked = Vec::new();
    for round in 0..4 {
        for ticket in &tickets {
            asked.push(tokio::spawn(scene.send_as(ticket)));
            let typed = format!("0000000{round}");
            asked.push(tokio::spawn(scene.confirm_as(ticket, &typed)));
        }
    }
    let mut sent = 0;
    for answer in asked {
        match answer.await.expect("an answer") {
            Ok(()) => sent += 1,
            Err(refused) => assert!(
                [ErrorCode::EmailCodeTooSoon, ErrorCode::EmailCodeRejected].contains(&refused),
                "{refused:?}"
            ),
        }
    }

    assert_eq!(sent, 8, "one code for each session");
    assert_eq!(scene.count_messages().await, 8);
}

/// Counts the codes compared with the one that was sent, and holds each
/// there until as many are, or a test lets them go.
struct WatchfulDigester {
    sent: Vec<u8>,
    judged: AtomicU32,
    held_until: AtomicU32,
}

impl WatchfulDigester {
    /// Watches the code that was sent to the one person of the scene.
    async fn watch(scene: &Scene, held_until: u32) -> Arc<Self> {
        let sent = scene
            .begin_by_hand()
            .await
            .query_one("SELECT code_digest FROM session_email_challenges", &[])
            .await
            .expect("the challenge")
            .get(0);
        Arc::new(Self {
            sent,
            judged: AtomicU32::new(0),
            held_until: AtomicU32::new(held_until),
        })
    }

    fn count_judged(&self) -> u32 {
        self.judged.load(Ordering::SeqCst)
    }

    fn let_go(&self) {
        self.held_until.store(0, Ordering::SeqCst);
    }

    /// Ends by itself: what never comes is told by the test, which goes on.
    fn hold(&self) {
        let started = Instant::now();
        while self.count_judged() < self.held_until.load(Ordering::SeqCst)
            && started.elapsed() < Duration::from_secs(10)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Digester for WatchfulDigester {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        WeakDigester.sha256(data)
    }

    fn sha384(&self, data: &[u8]) -> Result<[u8; 48], CryptoFailure> {
        WeakDigester.sha384(data)
    }

    fn sha512(&self, data: &[u8]) -> Result<[u8; 64], CryptoFailure> {
        WeakDigester.sha512(data)
    }

    fn hmac_sha256(&self, key: &Secret, data: &[u8]) -> Result<[u8; 32], CryptoFailure> {
        WeakDigester.hmac_sha256(key, data)
    }

    fn equal_in_constant_time(&self, left: &[u8], right: &[u8]) -> bool {
        if right == self.sent {
            self.judged.fetch_add(1, Ordering::SeqCst);
            if self.held_until.load(Ordering::SeqCst) > 0 {
                // Handed over first: what runs on this thread goes on.
                tokio::task::block_in_place(|| self.hold());
            }
        }
        WeakDigester.equal_in_constant_time(left, right)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_twelve_codes_typed_at_once_five_are_judged() {
    let mut scene = Scene::start().await;
    let code = scene.receive_code().await;
    let digester = WatchfulDigester::watch(&scene, 0).await;
    scene.app.digester = digester.clone();

    // Their row is another's until more of them wait for it than are judged:
    // each read it before any of them was counted.
    let observer = connect(&scene.database, APP_ROLE).await;
    let holder = scene.begin_by_hand().await;
    holder
        .batch_execute("SELECT FROM session_email_challenges FOR UPDATE")
        .await
        .expect("the row held");
    let typed: Vec<_> = (0..12)
        .map(|_| tokio::spawn(scene.confirm(&mistype(&code))))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(3);
    while count_waiters(&observer, ON_A_ROW).await < 6 {
        assert!(Instant::now() < deadline, "six wait for the row");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    holder
        .batch_execute("ROLLBACK")
        .await
        .expect("the row let go");
    for answer in typed {
        assert_eq!(
            answer.await.expect("an answer"),
            Err(ErrorCode::EmailCodeRejected)
        );
    }

    assert_eq!(digester.count_judged(), 5);
    assert_eq!(
        scene
            .count("session_email_challenges WHERE attempts = 5")
            .await,
        1
    );
    let exhausted = scene
        .count_events(EventKind::PersonEmailCodeExhausted)
        .await;
    assert_eq!(exhausted, 1, "said once, by the fifth");
    assert_eq!(
        scene.confirm(&code).await,
        Err(ErrorCode::EmailCodeRejected),
        "the right one comes too late"
    );
    assert_eq!(digester.count_judged(), 5);
    assert!(!scene.is_verified().await);
}

/// The last attempt is said to the chain, which another writer may hold.
/// Whoever cuts the request short while it waits there learns nothing: its
/// code was not judged, and the next attempt is still the last.
#[tokio::test]
async fn a_last_attempt_cut_while_it_waits_for_the_chain_was_not_judged_and_is_not_played_again() {
    let mut scene = Scene::start().await;
    let code = scene.receive_code().await;
    let digester = WatchfulDigester::watch(&scene, 0).await;
    scene.app.digester = digester.clone();
    for _ in 1..MAX_EMAIL_CODE_ATTEMPTS {
        let wrong = scene.confirm(&mistype(&code)).await;
        assert_eq!(wrong, Err(ErrorCode::EmailCodeRejected));
    }
    let observer = connect(&scene.database, APP_ROLE).await;
    let holder = connect(&scene.database, "saffui_owner").await;

    for typed in [mistype(&code), code.clone(), mistype(&code)] {
        holder
            .batch_execute(&format!("BEGIN; {CHAIN_READ_ONLY}"))
            .await
            .expect("the chain held");
        let fifth = tokio::spawn(scene.confirm(&typed));
        assert!(wait_for_waiter(&observer, ON_A_TABLE, &fifth).await);
        fifth.abort();
        assert!(fifth.await.is_err(), "cut short");
        holder
            .batch_execute("ROLLBACK")
            .await
            .expect("the chain let go");
        assert_eq!(digester.count_judged(), 4, "right or wrong, not judged");
        let left = scene.count("session_email_challenges WHERE attempts = 4");
        assert_eq!(left.await, 1);
    }

    let fifth = scene.confirm(&mistype(&code)).await;
    assert_eq!(fifth, Err(ErrorCode::EmailCodeRejected));
    assert_eq!(digester.count_judged(), 5);
    let exhausted = scene
        .count_events(EventKind::PersonEmailCodeExhausted)
        .await;
    assert_eq!(exhausted, 1);
    assert_eq!(
        scene.confirm(&code).await,
        Err(ErrorCode::EmailCodeRejected)
    );
    assert_eq!(digester.count_judged(), 5, "the right one comes too late");
    assert!(!scene.is_verified().await);
}

/// Two requests typed the right code and both were judged before either
/// spent it: it is spent once, and proves once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_right_code_judged_twice_at_once_proves_the_address_once() {
    let mut scene = Scene::start().await;
    let code = scene.receive_code().await;
    let digester = WatchfulDigester::watch(&scene, 2).await;
    scene.app.digester = digester.clone();

    let typed: Vec<_> = (0..2).map(|_| tokio::spawn(scene.confirm(&code))).collect();
    let mut answers = Vec::new();
    for answer in typed {
        answers.push(answer.await.expect("an answer"));
    }

    assert_eq!(digester.count_judged(), 2, "neither was spent when judged");
    answers.sort_by_key(Result::is_err);
    assert_eq!(answers, [Ok(()), Err(ErrorCode::EmailCodeRejected)]);
    assert_eq!(scene.count_proofs().await, 1);
    assert_eq!(scene.count("session_email_challenges").await, 0);
    assert!(scene.is_verified().await);
}

/// Another code was sent between the two units of work: what was judged is
/// no longer what is there to spend.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_replaced_once_it_was_judged_proves_nothing() {
    let mut scene = Scene::start().await;
    let code = scene.receive_code().await;
    let digester = WatchfulDigester::watch(&scene, 2).await;
    scene.app.digester = digester.clone();
    let typed = tokio::spawn(scene.confirm(&code));
    while digester.count_judged() == 0 && !typed.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let now = scene.app.now();
    let mut work = (scene.app.storage.begin(scene.scope).await).expect("a unit of work");
    let written = work.replace_email_challenge(&scene.describe(2), now).await;
    assert_eq!(written, Ok(true));
    work.commit().await.expect("a commit");
    digester.let_go();

    let refused = typed.await.expect("an answer");

    assert_eq!(refused, Err(ErrorCode::EmailCodeRejected));
    assert_eq!(scene.count_proofs().await, 0);
    let kept = "session_email_challenges WHERE code_digest = decode(repeat('02', 32), 'hex')";
    assert_eq!(scene.count(kept).await, 1, "the other is not spent");
    assert_eq!(scene.count("persons WHERE email_verified").await, 0);
}

/// Who hammers waits for nobody and holds nobody up: both counters are held
/// by another, and the refusal comes all the same.
#[tokio::test]
async fn a_code_refused_for_the_wait_locks_and_writes_nothing() {
    let scene = Scene::start().await;
    assert_eq!(scene.send().await, Ok(()));
    let holder = connect(&scene.database, "saffui_owner").await;
    holder
        .batch_execute("BEGIN; LOCK TABLE login_failures, session_email_challenges IN SHARE MODE")
        .await
        .expect("the tables held");

    for _ in 0..3 {
        let refused = tokio::time::timeout(Duration::from_secs(3), scene.send()).await;
        let refused = refused.expect("a refusal that waits for nobody");
        assert_eq!(refused, Err(ErrorCode::EmailCodeTooSoon));
    }

    holder.batch_execute("ROLLBACK").await.expect("let go");
    assert_eq!(scene.count("login_failures WHERE failures = 1").await, 3);
    assert_eq!(scene.count_messages().await, 1);
}

/// The fifth code is being judged elsewhere: the sixth waits to know, and is
/// not judged, though it be right.
#[tokio::test]
async fn a_code_waits_for_the_one_before_it_to_be_counted() {
    let scene = Scene::start().await;
    let code = scene.receive_code().await;
    for _ in 1..MAX_EMAIL_CODE_ATTEMPTS {
        let wrong = scene.confirm(&mistype(&code)).await;
        assert_eq!(wrong, Err(ErrorCode::EmailCodeRejected));
    }
    let observer = connect(&scene.database, APP_ROLE).await;
    let mut fifth = scene
        .app
        .storage
        .begin(scene.scope)
        .await
        .expect("a unit of work");
    let counted = fifth
        .count_email_attempt(
            scene.ticket.session,
            scene.person,
            scene.app.now(),
            MAX_EMAIL_CODE_ATTEMPTS,
        )
        .await;
    assert!(matches!(counted, Ok(Some(_))), "{counted:?}");

    let sixth = tokio::spawn(scene.confirm(&code));
    let waited = wait_for_waiter(&observer, ON_A_ROW, &sixth).await;
    fifth.commit().await.expect("a commit");

    assert!(waited, "the sixth waits for the fifth");
    assert_eq!(
        sixth.await.expect("an answer"),
        Err(ErrorCode::EmailCodeRejected)
    );
    assert!(!scene.is_verified().await);
}

/// Lets the chain be read and not written: a proof stops once it spent the
/// code and marked the address, before it commits either.
const CHAIN_READ_ONLY: &str = "LOCK TABLE audit_events IN SHARE MODE";

#[tokio::test]
async fn a_code_typed_twice_at_once_proves_the_address_once() {
    let scene = Scene::start().await;
    let code = scene.receive_code().await;

    let (waited, first, second) = race_two_writers(
        &scene.database,
        CHAIN_READ_ONLY,
        scene.confirm(&code),
        scene.confirm(&code),
    )
    .await;

    assert!(waited, "the second waits for the code the first spends");
    assert_eq!(first, Ok(()));
    assert_eq!(second, Err(ErrorCode::EmailCodeRejected));
    assert_eq!(scene.count_proofs().await, 1);
    assert_eq!(scene.count("session_email_challenges").await, 0);
    assert!(scene.is_verified().await);
}

/// A code is sent again while the one before is being typed: the proof waits
/// for what replaces its challenge, then is judged against it.
#[tokio::test]
async fn a_code_replaced_while_it_is_typed_proves_nothing() {
    let scene = Scene::start().await;
    let code = scene.receive_code().await;
    let observer = connect(&scene.database, APP_ROLE).await;
    let now = scene.app.now();
    let mut replacing = scene
        .app
        .storage
        .begin(scene.scope)
        .await
        .expect("a unit of work");
    let written = replacing
        .replace_email_challenge(&scene.describe(2), now)
        .await;
    assert_eq!(written, Ok(true));

    let typed = tokio::spawn(scene.confirm(&code));
    let waited = wait_for_waiter(&observer, ON_A_ROW, &typed).await;
    replacing.commit().await.expect("a commit");

    assert!(waited, "the proof waits for the challenge being replaced");
    assert_eq!(
        typed.await.expect("an answer"),
        Err(ErrorCode::EmailCodeRejected)
    );
    assert!(!scene.is_verified().await);
    let counted = scene.count("session_email_challenges WHERE attempts = 1");
    assert_eq!(counted.await, 1);
}

/// The address changes after the proof has read it and before it is marked:
/// the mark asks it of the row again, and the code is spent for nothing.
#[tokio::test]
async fn an_address_that_changes_while_its_code_is_typed_is_not_proven() {
    let scene = Scene::start().await;
    let code = scene.receive_code().await;
    let observer = connect(&scene.database, APP_ROLE).await;
    // As what changes an address holds its row: by a right no role has yet.
    connect(&scene.database, "saffui_owner")
        .await
        .batch_execute("GRANT UPDATE (email) ON persons TO saffui_app")
        .await
        .expect("a right");
    let changing = scene.begin_by_hand().await;
    let changed = changing
        .execute("UPDATE persons SET email = 'eve@example.org'", &[])
        .await;
    assert_eq!(changed.ok(), Some(1));

    let typed = tokio::spawn(scene.confirm(&code));
    let waited = wait_for_waiter(&observer, ON_A_ROW, &typed).await;
    changing.batch_execute("COMMIT").await.expect("a commit");

    assert!(waited, "the mark waits for the row of the person");
    assert_eq!(
        typed.await.expect("an answer"),
        Err(ErrorCode::EmailCodeRejected)
    );
    assert!(!scene.is_verified().await);
    assert_eq!(scene.count_proofs().await, 0);
    assert_eq!(scene.count("session_email_challenges").await, 0);
    assert_eq!(scene.count("persons WHERE email_verified").await, 0);
}

/// An address is verified, not a person: whatever statement gives them
/// another, it is to be proven again.
#[tokio::test]
async fn an_address_that_changes_is_to_be_proven_again_whatever_the_statement_says() {
    let scene = Scene::start().await;
    connect(&scene.database, "saffui_owner")
        .await
        .batch_execute("GRANT UPDATE (email) ON persons TO saffui_app")
        .await
        .expect("a right");
    let code = scene.receive_code().await;
    assert_eq!(scene.confirm(&code).await, Ok(()));
    let verified_after = async |statement: &str| -> bool {
        let session = scene.begin_by_hand().await;
        session.batch_execute(statement).await.expect("a change");
        session
            .query_one("SELECT email_verified FROM persons", &[])
            .await
            .expect("a person")
            .get(0)
    };

    for kept in [
        "UPDATE persons SET email = email",
        "UPDATE persons SET email = 'ada@example.org', attributes = '{}'",
        "UPDATE persons SET attributes = '{}'",
    ] {
        assert!(verified_after(kept).await, "{kept}");
    }
    for changed in [
        "UPDATE persons SET email = 'eve@example.org'",
        "UPDATE persons SET email = 'eve@example.org', email_verified = true",
        "UPDATE persons SET email = 'ada@example.org.evil.example'",
        "UPDATE persons SET email = NULL",
    ] {
        assert!(!verified_after(changed).await, "{changed}");
    }
}

/// What counts at a challenge and what spends it ask its session again:
/// once the session ended or expired, its challenge is neither counted at
/// nor spent, while the challenge of a session still active is.
#[tokio::test]
async fn a_challenge_of_a_session_that_ended_or_expired_is_neither_counted_nor_spent() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scene = Scene::start_on(app, database).await;
    let now = scene.app.now();
    let ended = scene.sign_in_as(scene.person).await;
    let expired = scene.sign_in_as(scene.person).await;
    let sessions = [scene.ticket.session, ended.session, expired.session];
    let mut work = (scene.app.storage.begin(scene.scope).await).expect("a unit of work");
    for (session, digest) in sessions.into_iter().zip(1..) {
        let challenge = EmailChallenge {
            session,
            ..scene.describe(digest)
        };
        assert_eq!(
            work.replace_email_challenge(&challenge, now).await,
            Ok(true)
        );
    }
    work.commit().await.expect("a commit");
    // A hand in the database, behind the product.
    let hand = scene.begin_as_owner().await;
    let state = "UPDATE sessions SET state = 'ended' WHERE session_id = $1";
    assert_eq!(hand.execute(state, &[&ended.session]).await.ok(), Some(1));
    let past = now - time::Duration::seconds(1);
    let expiry = "UPDATE sessions SET expires_at = $1 WHERE session_id = $2";
    let changed = hand.execute(expiry, &[&past, &expired.session]).await;
    assert_eq!(changed.ok(), Some(1));
    hand.batch_execute("COMMIT").await.expect("a commit");

    let mut work = (scene.app.storage.begin(scene.scope).await).expect("a unit of work");
    for (session, digest) in [(ended.session, 2), (expired.session, 3)] {
        let counted = work
            .count_email_attempt(session, scene.person, now, 5)
            .await;
        assert_eq!(counted, Ok(None), "counted at {digest}");
        let code_digest = [digest; 32];
        let spent = work.spend_email_challenge(session, scene.person, &code_digest, now);
        assert_eq!(spent.await, Ok(false), "spent at {digest}");
    }
    let session = scene.ticket.session;
    let counted = work
        .count_email_attempt(session, scene.person, now, 5)
        .await;
    assert!(matches!(counted, Ok(Some(_))), "{counted:?}");
    let spent = work.spend_email_challenge(session, scene.person, &[1; 32], now);
    assert_eq!(spent.await, Ok(true), "the session still active");
    work.commit().await.expect("a commit");
    let untouched = scene.count("session_email_challenges WHERE attempts = 0");
    assert_eq!(untouched.await, 2);
}

/// A session that asked for its codes of the day is refused at once while
/// another session of the person holds the counter of their person: the
/// refusal locks nothing, and reads that count without a lock.
#[tokio::test]
async fn a_session_that_asked_for_its_codes_is_refused_without_waiting_for_another() {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let clock = Arc::new(FixedClock::default());
    app.clock = clock.clone();
    let scene = Scene::start_on(app, database).await;
    for _ in 0..3 {
        assert_eq!(scene.send().await, Ok(()));
        clock.advance(Duration::from_mins(1));
    }
    let elsewhere = scene.sign_in_as(scene.person).await;
    let observer = connect(&scene.database, APP_ROLE).await;
    let operator = connect(&scene.database, "saffui_owner").await;
    operator
        .batch_execute(&format!("BEGIN; {OUTBOX_READ_ONLY}"))
        .await
        .expect("the outbox held");
    let holding = tokio::spawn(scene.send_as(&elsewhere));
    let held = wait_for_waiter(&observer, ON_A_TABLE, &holding).await;
    assert!(held, "the other session holds the counters it took");

    let refused = tokio::time::timeout(Duration::from_secs(3), scene.send()).await;

    let refused = refused.expect("a refusal that waits for nobody");
    assert_eq!(refused, Err(ErrorCode::EmailSessionCodesSpent));
    operator.batch_execute("ROLLBACK").await.expect("let go");
    assert_eq!(holding.await.expect("an answer"), Ok(()));
    assert_eq!(
        scene.count("login_failures WHERE failures = 4").await,
        2,
        "of the person and of the realm: the refusal counted nothing"
    );
}

/// One, two or three other sessions of the person ask for codes and type
/// wrong ones, and hers, at once, while she types her own: she proves her
/// address, and no other session does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_sessions_that_ask_and_type_at_once_leave_a_person_her_proof() {
    for others in 1..=3 {
        let scene = Scene::start().await;
        let code = scene.receive_code().await;
        let mut tickets = Vec::new();
        for _ in 0..others {
            tickets.push(scene.sign_in_as(scene.person).await);
        }
        let (mut sent, mut typed) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            for ticket in &tickets {
                sent.push(tokio::spawn(scene.send_as(ticket)));
                typed.push(tokio::spawn(scene.confirm_as(ticket, &mistype(&code))));
                typed.push(tokio::spawn(scene.confirm_as(ticket, &code)));
            }
        }

        let proven = scene.confirm(&code).await;

        for answer in sent {
            let answer = answer.await.expect("an answer");
            let told = [ErrorCode::EmailCodeTooSoon, ErrorCode::EmailAlreadyVerified];
            assert!(
                answer.is_ok() || told.contains(&answer.unwrap_err()),
                "{answer:?}"
            );
        }
        for answer in typed {
            let answer = answer.await.expect("an answer").unwrap_err();
            let told = [
                ErrorCode::EmailCodeRejected,
                ErrorCode::EmailAlreadyVerified,
            ];
            assert!(told.contains(&answer), "{answer:?}");
        }
        assert_eq!(proven, Ok(()), "{others} other sessions");
        assert_eq!(scene.count_proofs().await, 1);
        assert!(scene.is_verified().await);
    }
}

/// The statements of the version before on the codes sent to prove an
/// address, word for word.
const STATEMENTS_OF_THE_VERSION_BEFORE: [&str; 4] = [
    "INSERT INTO email_challenges (tenant_id, realm_id, person_id, address_digest,
                                   code_digest, sent_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     ON CONFLICT (tenant_id, realm_id, person_id) DO UPDATE
         SET address_digest = EXCLUDED.address_digest,
             code_digest = EXCLUDED.code_digest,
             attempts = 0,
             sent_at = EXCLUDED.sent_at,
             expires_at = EXCLUDED.expires_at
         WHERE email_challenges.sent_at <= $8",
    "UPDATE email_challenges SET attempts = attempts + 1
     WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
       AND expires_at > $4 AND attempts < $5
     RETURNING address_digest, code_digest, attempts",
    "SELECT sent_at FROM email_challenges
     WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3",
    "DELETE FROM email_challenges
     WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
       AND code_digest = $4",
];

/// A database of the version before, where `ada` of `acme` was sent a code
/// she has not typed yet. Answers the keys of the realm and of `ada`, and
/// the statement that sets them as the scope of a transaction.
async fn prepare_version_before() -> (TestDatabase, [Uuid; 3], String) {
    use pgcore::migrate::EMBEDDED;

    let before = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0089_session_email_challenges")
        .expect("the migration");
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let (tenant, realm, ada) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let scoped = format!(
        "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true), \
         set_config('saffui.realm', '{realm}', true)"
    );
    connect(&database, "saffui_owner")
        .await
        .batch_execute(&format!(
            "{scoped};
             INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
             INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
             INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                  enabled, created_at, attributes)
             VALUES ('{tenant}', '{realm}', '{ada}', 'ada', false, true, now(), '{{}}');
             INSERT INTO email_challenges (tenant_id, realm_id, person_id, address_digest,
                                           code_digest, sent_at, expires_at)
             VALUES ('{tenant}', '{realm}', '{ada}', '\\x01', '\\x02', now(),
                     now() + interval '10 minutes');
             COMMIT"
        ))
        .await
        .expect("a realm of the version before");
    (database, [tenant, realm, ada], scoped)
}

#[tokio::test]
async fn the_upgrade_lets_go_of_the_codes_of_the_version_before_and_of_every_right_on_them() {
    use pgcore::migrate::{EMBEDDED, apply_pending};

    let (database, ..) = prepare_version_before().await;

    apply_pending(&database.plan("saffui_owner"), EMBEDDED)
        .await
        .expect("the migrations");

    let superuser = connect(&database, "postgres").await;
    let left: i64 = superuser
        .query_one("SELECT count(*) FROM email_challenges", &[])
        .await
        .expect("a count")
        .get(0);
    assert_eq!(left, 0, "a code asked for before is asked for again");
    for role in [
        "public",
        APP_ROLE,
        MAINTENANCE_ROLE,
        RETENTION_ROLE,
        RELAY_ROLE,
    ] {
        let held: (bool, bool) = superuser
            .query_one(
                "SELECT has_table_privilege($1, 'email_challenges',
                            'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER'),
                        has_any_column_privilege($1, 'email_challenges',
                            'SELECT, INSERT, UPDATE, REFERENCES')",
                &[&role],
            )
            .await
            .map(|row| (row.get(0), row.get(1)))
            .expect("the rights of the role");
        assert_eq!(held, (false, false), "{role}");
    }
}

/// A node of the version before prepared its statements before the upgrade,
/// as it keeps them on a connection: run after it, each fails.
#[tokio::test]
async fn the_statements_of_the_version_before_fail_once_the_upgrade_is_done() {
    use pgcore::migrate::{EMBEDDED, apply_pending};
    use tokio_postgres::error::SqlState;
    use tokio_postgres::types::ToSql;

    let (database, [tenant, realm, ada], scoped) = prepare_version_before().await;
    let node = connect(&database, APP_ROLE).await;
    node.batch_execute(&scoped).await.expect("a scope");
    let mut prepared = Vec::new();
    for statement in STATEMENTS_OF_THE_VERSION_BEFORE {
        let statement = node.prepare(statement).await;
        prepared.push(statement.expect("a statement of the version before"));
    }
    let read = node.query(&prepared[2], &[&tenant, &realm, &ada]).await;
    assert_eq!(
        read.map(|rows| rows.len()).ok(),
        Some(1),
        "the code it sent"
    );
    node.batch_execute("COMMIT").await.expect("a commit");

    apply_pending(&database.plan("saffui_owner"), EMBEDDED)
        .await
        .expect("the migrations");

    let (now, digest, most) = (time::OffsetDateTime::now_utc(), vec![2_u8], 5_i32);
    let parameters: [&[&(dyn ToSql + Sync)]; 4] = [
        &[&tenant, &realm, &ada, &digest, &digest, &now, &now, &now],
        &[&tenant, &realm, &ada, &now, &most],
        &[&tenant, &realm, &ada],
        &[&tenant, &realm, &ada, &digest],
    ];
    for (statement, parameters) in prepared.iter().zip(parameters) {
        node.batch_execute(&scoped).await.expect("a scope");
        let refused = node.execute(statement, parameters).await;
        let refused = refused.expect_err("a statement of the version before");
        assert_eq!(
            refused.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{refused}"
        );
        node.batch_execute("ROLLBACK").await.expect("a rollback");
    }
}

/// Counts the round trips that cross it: each simple query, and each sync of
/// the extended protocol, that of a statement prepared on its connection too.
struct Counted {
    address: SocketAddr,
    statements: Arc<AtomicUsize>,
}

/// Reads one message of a frontend, its type first unless it is the first.
fn read_message(stream: &mut TcpStream, first: bool) -> Option<Vec<u8>> {
    let mut head = vec![0; if first { 4 } else { 5 }];
    stream.read_exact(&mut head).ok()?;
    let length = u32::from_be_bytes(head[head.len() - 4..].try_into().ok()?);
    let mut body = vec![0; usize::try_from(length).ok()?.checked_sub(4)?];
    stream.read_exact(&mut body).ok()?;
    head.extend(body);
    Some(head)
}

fn start_counting(target: SocketAddr) -> Counted {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let statements = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&statements);
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let Ok(server) = TcpStream::connect(target) else {
                continue;
            };
            let (mut from_server, mut to_client) = (
                server.try_clone().expect("the server"),
                client.try_clone().expect("the client"),
            );
            thread::spawn(move || {
                let _ = std::io::copy(&mut from_server, &mut to_client);
                let _ = to_client.shutdown(Shutdown::Both);
            });
            let counted = Arc::clone(&counted);
            thread::spawn(move || {
                let (mut client, mut server) = (client, server);
                let mut first = true;
                while let Some(message) = read_message(&mut client, first) {
                    if !first && (message[0] == b'S' || message[0] == b'Q') {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    first = false;
                    if server.write_all(&message).is_err() {
                        break;
                    }
                }
                let _ = server.shutdown(Shutdown::Both);
            });
        }
    });
    Counted {
        address,
        statements,
    }
}

/// A product on Postgres whose pool reaches it through `counted`, on a clock
/// that moves when a test says so.
async fn wire_counted() -> (App, TestDatabase, Counted, Arc<FixedClock>) {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let written = database.connection_string(APP_ROLE);
    let port = written
        .split_whitespace()
        .find_map(|part| part.strip_prefix("port="))
        .and_then(|port| port.parse().ok())
        .expect("the port of the cluster");
    let counted = start_counting(SocketAddr::from(([127, 0, 0, 1], port)));
    let through = written.replace(
        &format!("port={port}"),
        &format!("port={}", counted.address.port()),
    );
    let plan = plan_connection(&through, None, None).expect("a plan");
    let pool = build_pool(&plan, PoolSettings::default()).expect("a pool");
    let window = pgcore::migrate::window::SchemaWindow::of_exactly(pgcore::migrate::EMBEDDED);
    app.storage = Arc::new(PgStorage::new(pool, window));
    let clock = Arc::new(FixedClock::default());
    app.clock = clock.clone();
    (app, database, counted, clock)
}

/// A code sent costs as many round trips in English as in the language of its
/// person, two of them for the language on a connection that has not prepared
/// it and one on a connection that has; one refused for the wait or for the
/// codes of its session reads none.
#[tokio::test]
async fn a_code_reads_its_language_in_one_statement_and_one_refused_reads_none() {
    let (app, database, counted, clock) = wire_counted().await;
    let scene = Scene::start_on(app, database).await;
    let statements = || counted.statements.load(Ordering::SeqCst);

    let before = statements();
    assert_eq!(scene.send().await, Ok(()));
    let in_english = statements() - before;
    let before = statements();
    assert_eq!(scene.send().await, Err(ErrorCode::EmailCodeTooSoon));
    let too_soon = statements() - before;
    let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let attributes = json!({ "locale": "fr-CA" });
    work.lock_person_attributes(scene.person)
        .await
        .expect("a lock");
    let attributes = attributes.as_object().expect("an object");
    work.write_person_attributes(scene.person, attributes)
        .await
        .expect("attributes");
    work.commit().await.expect("a commit");
    clock.advance(Duration::from_mins(1));
    let before = statements();
    assert_eq!(scene.send().await, Ok(()));
    let in_french = statements() - before;
    clock.advance(Duration::from_mins(1));
    let before = statements();
    assert_eq!(scene.send().await, Ok(()));
    let prepared = statements() - before;
    clock.advance(Duration::from_mins(1));
    let before = statements();
    assert_eq!(scene.send().await, Err(ErrorCode::EmailSessionCodesSpent));
    let spent = statements() - before;

    let each_sent = (in_english, in_french, prepared);
    assert_eq!(each_sent, (25, 25, 16), "a code sent");
    assert_eq!((too_soon, spent), (7, 9), "a code refused");
    let relay = support::open_relay(&scene.database, RELAY_ROLE);
    let mailer = RecordingMailer::default();
    run_unhurried_pass(&scene.app, &relay, Some(&mailer))
        .await
        .expect("a pass");
    let languages: Vec<_> = mailer
        .read_handed()
        .iter()
        .map(|mail| match &mail.body {
            MailBody::Alternative { language, .. } => Some(*language),
            MailBody::Text(_) => None,
        })
        .collect();
    let (en, fr) = (Some(MailLanguage::En), Some(MailLanguage::Fr));
    assert_eq!(
        languages,
        [en, fr, fr],
        "her locale, read where it is written"
    );
}

/// The language of its mail cannot be read: the code is neither kept nor
/// counted, and nothing waits to be sent.
#[tokio::test]
async fn a_code_whose_language_cannot_be_read_keeps_and_counts_nothing() {
    let scene = Scene::start().await;
    let revoke = format!("REVOKE SELECT ON realm_settings FROM {APP_ROLE}");
    support::run_as_superuser(&scene.database, &revoke).await;

    let refused = scene.send().await;

    assert_eq!(refused, Err(ErrorCode::Internal));
    assert_eq!(scene.count_messages().await, 0, "nothing to send");
    assert_eq!(scene.count("session_email_challenges").await, 0, "no code");
    assert_eq!(scene.count("login_failures").await, 0, "no counter");
    let grant = format!("GRANT SELECT ON realm_settings TO {APP_ROLE}");
    support::run_as_superuser(&scene.database, &grant).await;
    assert_eq!(scene.send().await, Ok(()), "the same code, read");
    assert_eq!(scene.count("login_failures WHERE failures = 1").await, 3);
}

/// The proof of an address takes its challenge, then waits for the person:
/// while it waits, the challenge is held and the person is not its own.
#[tokio::test]
async fn an_address_proof_takes_its_challenge_then_waits_for_the_person() {
    let scene = Scene::start().await;
    let code = scene.receive_code().await;
    let observer = connect(&scene.database, APP_ROLE).await;
    let holding = scene.begin_as_owner().await;
    let held = holding
        .query("SELECT 1 FROM persons FOR NO KEY UPDATE", &[])
        .await;
    assert_eq!(held.map(|rows| rows.len()).ok(), Some(1));

    let typed = tokio::spawn(scene.confirm(&code));
    let waited = wait_for_waiter(&observer, ON_A_ROW, &typed).await;
    let probe = scene.begin_as_owner().await;
    let challenge = probe
        .query(
            "SELECT 1 FROM session_email_challenges FOR UPDATE NOWAIT",
            &[],
        )
        .await;
    probe.batch_execute("ROLLBACK").await.expect("a rollback");
    holding.batch_execute("ROLLBACK").await.expect("a rollback");

    assert!(waited, "the proof waits for the person");
    assert_eq!(
        challenge.err().and_then(|refused| refused.code().cloned()),
        Some(tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE)
    );
    assert_eq!(typed.await.expect("an answer"), Ok(()));
    assert!(scene.is_verified().await);
}

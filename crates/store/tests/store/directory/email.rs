//! The proof of an address, asked for twice at once: of two requests of one
//! person, the second waits for the first, then is judged by what it left.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, RELAY_ROLE};
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::directory::email::{
    EMAIL_CODE_LIFETIME, EMAIL_CODE_WAIT, EmailChallenge, EmailState, MAX_EMAIL_CODE_ATTEMPTS,
    confirm_email_code, describe_email, send_email_code,
};
use saffui_core::error::ErrorCode;
use saffui_core::login::session::{AuthenticationMethod, SessionTicket, open_session};
use saffui_core::ports::crypto::{CryptoFailure, Digester};
use saffui_core::secret::Secret;
use saffui_core::settings::MailService;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::digest::WeakDigester;
use saffui_core::testkit::fixtures::{create_person, create_realm};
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
        let mut work = (self.app.storage.begin(self.scope).await).expect("a unit of work");
        let methods = [AuthenticationMethod::Password];
        let (_, ticket, _) = open_session(&self.app, work.as_mut(), person.id, &methods)
            .await
            .expect("a session");
        work.commit().await.expect("a commit");
        Arc::new(ticket)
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
        self.send().await.expect("a code");
        let relay = support::open_relay(&self.database, RELAY_ROLE);
        let mailer = RecordingMailer::default();
        run_unhurried_pass(&self.app, &relay, Some(&mailer))
            .await
            .expect("a pass");
        let mails = mailer.read_handed();
        assert_eq!(mails.len(), 1, "one code, one message");
        let (_, rest) = mails[0].text.split_once("Your code is ").expect("a code");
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
    assert_eq!(scene.count("email_challenges").await, 1);
    assert_eq!(
        scene.count("login_failures WHERE failures = 1").await,
        2,
        "the code that was refused is counted for neither the person nor the realm"
    );
}

/// Of the challenge alone, two writers at once: the second is judged on the
/// row the first wrote, not on the one it found when it started.
#[tokio::test]
async fn a_challenge_is_judged_by_the_one_that_is_there_when_it_is_written() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scene = Scene::start_on(app, database).await;
    let now = scene.app.now();
    let challenge = |byte: u8| EmailChallenge {
        person: scene.person,
        address_digest: vec![byte; 32],
        code_digest: vec![byte; 32],
        sent_at: now,
        expires_at: now + EMAIL_CODE_LIFETIME,
    };
    let wait = EMAIL_CODE_WAIT;
    let mut first = (scene.app.storage.begin(scene.scope).await).expect("a unit of work");
    let written = first
        .replace_email_challenge(&challenge(1), now - wait)
        .await;
    assert_eq!(written, Ok(true));
    let observer = connect(&scene.database, APP_ROLE).await;

    let (app, scope, other) = (scene.app.clone(), scene.scope, challenge(2));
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
            .count("email_challenges WHERE code_digest = decode(repeat('01', 32), 'hex')")
            .await,
        1
    );
}

/// Nine codes were sent in the day, and two are asked for at once: ten leave.
#[tokio::test]
async fn the_codes_of_a_day_are_ten_whoever_asks_for_the_last_at_once() {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let clock = Arc::new(FixedClock::default());
    app.clock = clock.clone();
    let scene = Scene::start_on(app, database).await;
    for _ in 0..9 {
        assert_eq!(scene.send().await, Ok(()));
        clock.advance(Duration::from_mins(1));
    }

    let (waited, first, second) = race_two_writers(
        &scene.database,
        OUTBOX_READ_ONLY,
        scene.send(),
        scene.send(),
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

/// Each takes the counter of its person, then the one of the realm, then the
/// challenge: however they cross, none waits for one that waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_of_one_realm_who_ask_and_type_at_once_wait_for_each_other_in_one_order() {
    let scene = Scene::start().await;
    let mut tickets = vec![Arc::clone(&scene.ticket)];
    for number in 0..3 {
        tickets.push(scene.sign_in_another(&format!("person-{number}")).await);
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

    assert_eq!(sent, 4, "one code for each person");
    assert_eq!(scene.count_messages().await, 4);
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
            .query_one("SELECT code_digest FROM email_challenges", &[])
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
        .batch_execute("SELECT FROM email_challenges FOR UPDATE")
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
    assert_eq!(scene.count("email_challenges WHERE attempts = 5").await, 1);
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
        assert_eq!(scene.count("email_challenges WHERE attempts = 4").await, 1);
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
    assert_eq!(scene.count("email_challenges").await, 0);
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
    let other = EmailChallenge {
        person: scene.person,
        address_digest: vec![1; 32],
        code_digest: vec![2; 32],
        sent_at: now,
        expires_at: now + EMAIL_CODE_LIFETIME,
    };
    let mut work = (scene.app.storage.begin(scene.scope).await).expect("a unit of work");
    let written = work.replace_email_challenge(&other, now).await;
    assert_eq!(written, Ok(true));
    work.commit().await.expect("a commit");
    digester.let_go();

    let refused = typed.await.expect("an answer");

    assert_eq!(refused, Err(ErrorCode::EmailCodeRejected));
    assert_eq!(scene.count_proofs().await, 0);
    let kept = "email_challenges WHERE code_digest = decode(repeat('02', 32), 'hex')";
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
        .batch_execute("BEGIN; LOCK TABLE login_failures, email_challenges IN SHARE MODE")
        .await
        .expect("the tables held");

    for _ in 0..3 {
        let refused = tokio::time::timeout(Duration::from_secs(3), scene.send()).await;
        let refused = refused.expect("a refusal that waits for nobody");
        assert_eq!(refused, Err(ErrorCode::EmailCodeTooSoon));
    }

    holder.batch_execute("ROLLBACK").await.expect("let go");
    assert_eq!(scene.count("login_failures WHERE failures = 1").await, 2);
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
        .count_email_attempt(scene.person, scene.app.now(), MAX_EMAIL_CODE_ATTEMPTS)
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
    assert_eq!(scene.count("email_challenges").await, 0);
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
    let other = EmailChallenge {
        person: scene.person,
        address_digest: vec![1; 32],
        code_digest: vec![2; 32],
        sent_at: now,
        expires_at: now + EMAIL_CODE_LIFETIME,
    };
    let mut replacing = scene
        .app
        .storage
        .begin(scene.scope)
        .await
        .expect("a unit of work");
    let written = replacing.replace_email_challenge(&other, now).await;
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
    assert_eq!(scene.count("email_challenges WHERE attempts = 1").await, 1);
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
    assert_eq!(scene.count("email_challenges").await, 0);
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

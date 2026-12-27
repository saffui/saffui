//! What only Postgres holds of the codes a person types: an attempt is
//! counted for good before its code is compared, whoever leaves or waits
//! meanwhile, a count that is not kept judges nothing, and a right code lifts
//! no suspension written beside it.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::audit::append::record_event;
use saffui_core::authz::admin::authorize_admin_call;
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::login::enroll::{begin_totp_enrollment, confirm_totp_enrollment, remove_totp};
use saffui_core::login::flow::finish_sign_in_with_code;
use saffui_core::ports::crypto::{CryptoFailure, OneTimeCodes, TotpEnrollmentText};
use saffui_core::ports::storage::UnitOfWork;
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::crypto::PredictableCodes;
use saffui_core::testkit::fixtures::{
    Application, CodeFlow, create_administrator, create_person, create_realm, read_first_factor,
    register_application, run_code_flow,
};
use tokio_postgres::Client;
use uuid::Uuid;

use crate::support::locks::{ON_A_ROW, ON_A_TABLE, wait_for_waiter};
use crate::support::{self, connect};

const CALLBACK: &str = "https://app.example.org/cb";
const PASSWORD: &str = "correct horse battery";
const OWNER: &str = "saffui_owner";
/// The code of no step near the clock's.
pub(super) const WRONG: &str = "000000";
/// Read by anyone, and no line of it written by anyone but its holder.
const FAILURES_READ_ONLY: &str = "LOCK TABLE login_failures IN EXCLUSIVE MODE";

/// The codes of the double, and how many were compared.
#[derive(Default)]
struct WatchedCodes {
    inner: PredictableCodes,
    compared: AtomicUsize,
}

impl OneTimeCodes for WatchedCodes {
    fn make_totp_secret(&self) -> Result<Secret, CryptoFailure> {
        self.inner.make_totp_secret()
    }

    fn find_totp_step(
        &self,
        secret: &Secret,
        code: &str,
        unix_seconds: u64,
    ) -> Result<Option<u64>, CryptoFailure> {
        self.compared.fetch_add(1, Ordering::SeqCst);
        self.inner.find_totp_step(secret, code, unix_seconds)
    }

    fn write_totp_enrollment(
        &self,
        issuer: &str,
        account: &str,
        secret: &Secret,
    ) -> Result<TotpEnrollmentText, CryptoFailure> {
        self.inner.write_totp_enrollment(issuer, account, secret)
    }
}

/// A person who set up an authenticator application, and who watches.
pub(super) struct Scene {
    pub(super) app: App,
    pub(super) database: TestDatabase,
    pub(super) scope: RealmScope,
    pub(super) person: Uuid,
    secret: String,
    codes: Arc<WatchedCodes>,
    clock: Arc<FixedClock>,
    /// Of the serving role: it sees what the sessions of the node wait on.
    pub(super) observer: Client,
    last_address: AtomicU8,
}

impl Scene {
    pub(super) async fn start() -> Self {
        let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
        let clock = Arc::new(FixedClock::default());
        let codes = Arc::new(WatchedCodes::default());
        app.clock = clock.clone();
        app.one_time_codes = codes.clone();
        let scope = create_realm(&app, "acme").await;
        let portal = Application {
            client_id: "portal",
            redirect_uri: CALLBACK,
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(&app, scope, portal).await;
        let person = create_person(&app, scope, "ada", PASSWORD).await.id;
        let flow = CodeFlow {
            realm: "acme",
            client_id: "portal",
            client_secret: None,
            redirect_uri: CALLBACK,
            scope: "openid",
            username: "ada",
            password: PASSWORD,
        };
        let ticket = run_code_flow(&app, flow).await.ticket;
        let secret = begin_totp_enrollment(&app, "acme", Some(&ticket))
            .await
            .expect("a secret to enroll")
            .typed_secret;
        let observer = connect(&database, APP_ROLE).await;
        let scene = Self {
            app,
            database,
            scope,
            person,
            secret,
            codes,
            clock,
            observer,
            last_address: AtomicU8::new(0),
        };
        confirm_totp_enrollment(
            &scene.app,
            "acme",
            Some(&ticket),
            Secret::new(PASSWORD.as_bytes().to_vec()),
            &scene.read_code_now(),
            None,
            &[],
        )
        .await
        .expect("a confirmed authenticator");
        scene.move_to_the_next_code();
        scene.codes.compared.store(0, Ordering::SeqCst);
        scene
    }

    pub(super) fn read_code_now(&self) -> String {
        let seconds = u64::try_from(self.app.now().unix_timestamp()).expect("after 1970");
        PredictableCodes::compute_from_text(&self.secret, seconds)
    }

    /// A code that served serves no more: the next one does.
    pub(super) fn move_to_the_next_code(&self) {
        self.clock.advance(Duration::from_secs(30));
    }

    /// Gives a code, from an address of its own each time: the lock of the
    /// name is not what refuses it.
    pub(super) fn give(
        &self,
        code: &str,
    ) -> impl Future<Output = Result<(), ErrorCode>> + Send + use<> {
        let (app, scope, person) = (self.app.clone(), self.scope, self.person);
        let last = self.last_address.fetch_add(1, Ordering::SeqCst) + 1;
        let caller = Some(IpAddr::from([192, 0, 2, last]));
        let code = code.to_owned();
        async move {
            let first = read_first_factor(app.storage.as_ref(), scope, person).await;
            finish_sign_in_with_code(&app, scope, first, &code, caller, &[])
                .await
                .map(|_| ())
                .map_err(|failure| failure.code)
        }
    }

    pub(super) async fn guess(&self, times: usize) {
        for _ in 0..times {
            assert_eq!(self.give(WRONG).await, Err(ErrorCode::CodeRejected));
        }
    }

    fn count_compared(&self) -> usize {
        self.codes.compared.load(Ordering::SeqCst)
    }

    /// The head of the chain, taken as whatever writes an event takes it,
    /// until what is returned is dropped.
    pub(super) async fn hold_chain(&self) -> Box<dyn UnitOfWork> {
        let mut work = self.app.storage.begin(self.scope).await.expect("a unit");
        let told = serde_json::json!({ "client_id": "portal" });
        record_event(&self.app, work.as_mut(), EventKind::TokenIssued, told)
            .await
            .expect("an event");
        work
    }

    /// An operator of the realm, its transaction open on `statement`.
    pub(super) async fn hold(&self, statement: &str) -> Client {
        let operator = connect(&self.database, OWNER).await;
        operator
            .batch_execute(&format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{}', true),
                        set_config('saffui.realm', '{}', true);
                 {statement}",
                self.scope.tenant().as_uuid(),
                self.scope.realm().as_uuid()
            ))
            .await
            .expect("what the operator holds");
        operator
    }

    pub(super) async fn count(&self, statement: &str) -> i64 {
        connect(&self.database, MAINTENANCE_ROLE)
            .await
            .query_one(statement, &[])
            .await
            .expect("a count")
            .get(0)
    }

    pub(super) async fn count_attempts(&self) -> i64 {
        self.count("SELECT COALESCE(max(attempts), 0)::int8 FROM code_attempts")
            .await
    }

    pub(super) async fn count_suspensions(&self) -> i64 {
        self.count("SELECT count(*) FROM audit_events WHERE kind = 'authenticator.codes_suspended'")
            .await
    }
}

#[tokio::test]
async fn a_tenth_wrong_code_left_to_finish_says_the_suspension() {
    let scene = Scene::start().await;

    scene.guess(10).await;

    assert_eq!(scene.count_compared(), 10);
    assert_eq!(scene.count_suspensions().await, 1);
    assert_eq!(
        scene.give(&scene.read_code_now()).await,
        Err(ErrorCode::CodeRejected),
        "the right code comes one too late"
    );
    assert_eq!(scene.count_compared(), 10, "and is compared to nothing");
    assert_eq!(scene.count_suspensions().await, 1, "said once");
}

#[tokio::test]
async fn a_tenth_wrong_code_given_up_while_it_waits_for_the_chain_is_counted_and_the_next_suspends()
{
    let scene = Scene::start().await;

    let held = scene.hold_chain().await;
    // None of the nine waits for the chain, or it would give up and not count.
    scene.guess(9).await;
    let left = tokio::spawn(scene.give(WRONG));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &left).await);
    assert_eq!(
        scene.count_compared(),
        10,
        "the tenth was judged, and waits"
    );
    left.abort();
    assert!(left.await.is_err(), "the request is given up");
    assert_eq!(scene.count_attempts().await, 10);
    drop(held);
    // It lets go of the count once it has rolled back: the next waiter is not it.
    let row = scene.hold("SELECT 1 FROM code_attempts FOR UPDATE").await;
    row.batch_execute("ROLLBACK").await.expect("a rollback");

    // Who leaves while the next one waits learns nothing: it was not judged.
    let code = scene.read_code_now();
    let held = scene.hold_chain().await;
    let left = tokio::spawn(scene.give(&code));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &left).await);
    left.abort();
    assert!(left.await.is_err(), "the request is given up");
    drop(held);
    assert_eq!(scene.count_compared(), 10);

    assert_eq!(scene.count_suspensions().await, 0);
    assert_eq!(scene.give(&code).await, Err(ErrorCode::CodeRejected));
    assert_eq!(scene.count_compared(), 10, "compared to nothing either");
    assert_eq!(scene.count_attempts().await, 11);
    assert_eq!(scene.count_suspensions().await, 1);
}

#[tokio::test]
async fn a_code_whose_count_is_not_kept_is_compared_to_nothing() {
    let scene = Scene::start().await;
    connect(&scene.database, OWNER)
        .await
        .batch_execute(
            "CREATE FUNCTION refuse_the_count() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN RAISE EXCEPTION 'refused at the commit'; END $$;
             CREATE CONSTRAINT TRIGGER refuse_the_count AFTER INSERT ON code_attempts
                 DEFERRABLE INITIALLY DEFERRED
                 FOR EACH ROW EXECUTE FUNCTION refuse_the_count()",
        )
        .await
        .expect("a commit that fails");

    let answered = scene.give(&scene.read_code_now()).await;

    assert!(
        answered.is_err_and(|code| code != ErrorCode::CodeRejected),
        "{answered:?}"
    );
    assert_eq!(scene.count_compared(), 0);
    assert_eq!(scene.count_attempts().await, 0);
}

#[tokio::test]
async fn a_code_that_waited_to_be_counted_is_judged_at_the_instant_it_is_compared() {
    let scene = Scene::start().await;
    scene.guess(1).await;
    let held = scene.hold("SELECT 1 FROM code_attempts FOR UPDATE").await;

    let late = tokio::spawn(scene.give(&scene.read_code_now()));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &late).await);
    for _ in 0..3 {
        scene.move_to_the_next_code();
    }
    held.batch_execute("ROLLBACK").await.expect("a rollback");

    assert_eq!(
        late.await.expect("an answer"),
        Err(ErrorCode::CodeRejected),
        "its steps are over"
    );
}

#[tokio::test]
async fn a_code_whose_request_is_given_up_once_it_was_judged_stays_counted() {
    let scene = Scene::start().await;
    let held = scene.hold(FAILURES_READ_ONLY).await;

    let left = tokio::spawn(scene.give(WRONG));
    assert!(wait_for_waiter(&scene.observer, ON_A_TABLE, &left).await);
    assert_eq!(scene.count_compared(), 1, "it was judged, and waits");
    left.abort();
    assert!(left.await.is_err(), "the request is given up");
    held.batch_execute("ROLLBACK").await.expect("a rollback");

    assert_eq!(scene.count_attempts().await, 1);
}

/// Gives the tenth code, judged wrong once `meanwhile` was played beside it:
/// it waits to be accepted, for a step another code took before it.
async fn refuse_the_tenth_after(scene: &Scene, meanwhile: impl Future<Output = ()>, last: &str) {
    scene.guess(9).await;
    let held = scene
        .hold("UPDATE totp_authenticators SET last_step = last_step + 100")
        .await;
    let tenth = tokio::spawn(scene.give(&scene.read_code_now()));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &tenth).await);
    meanwhile.await;
    held.batch_execute(last).await.expect("what another wrote");

    assert_eq!(
        tenth.await.expect("an answer"),
        Err(ErrorCode::CodeRejected)
    );
}

#[tokio::test]
async fn a_tenth_wrong_code_judged_beside_the_attempt_that_suspends_says_nothing_again() {
    let scene = Scene::start().await;

    let eleventh = async {
        assert_eq!(scene.give(WRONG).await, Err(ErrorCode::CodeRejected));
        assert_eq!(scene.count_suspensions().await, 1);
    };
    refuse_the_tenth_after(&scene, eleventh, "COMMIT").await;

    assert_eq!(scene.count_attempts().await, 12);
    assert_eq!(scene.count_suspensions().await, 1);
}

#[tokio::test]
async fn a_tenth_wrong_code_judged_beside_codes_resumed_suspends_nobody() {
    let scene = Scene::start().await;

    let resumed = "DELETE FROM code_attempts; COMMIT";
    refuse_the_tenth_after(&scene, async {}, resumed).await;

    assert_eq!(scene.count_attempts().await, 1);
    assert_eq!(scene.count_suspensions().await, 0);
}

#[tokio::test]
async fn a_right_code_judged_beside_the_attempt_that_suspends_signs_in_and_lifts_nothing() {
    let scene = Scene::start().await;
    scene.guess(9).await;
    let held = scene
        .hold("SELECT 1 FROM totp_authenticators FOR UPDATE")
        .await;

    // The tenth is right, and counted: it waits to be accepted.
    let right = tokio::spawn(scene.give(&scene.read_code_now()));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &right).await);
    // The eleventh suspends meanwhile.
    assert_eq!(scene.give(WRONG).await, Err(ErrorCode::CodeRejected));
    assert_eq!(scene.count_suspensions().await, 1);
    held.batch_execute("ROLLBACK").await.expect("a rollback");

    assert_eq!(right.await.expect("an answer"), Ok(()));
    scene.move_to_the_next_code();
    assert_eq!(
        scene.give(&scene.read_code_now()).await,
        Err(ErrorCode::CodeRejected),
        "only an administrator resumes suspended codes"
    );
    assert_eq!(scene.count_suspensions().await, 1, "said once");
}

/// The removal of a factor takes it before the counters of its codes: while
/// it waits for the factor, another clears those counters without waiting.
#[tokio::test]
async fn a_removal_takes_the_factor_of_a_person_before_her_codes() {
    let scene = Scene::start().await;
    scene.guess(1).await;
    let (app, scope) = (&scene.app, scene.scope);
    let capabilities = [Capability::UserWrite];
    let token = create_administrator(app, "acme", scope, "operator", &capabilities).await;
    let caller = authorize_admin_call(app, "acme", Some(&token), Capability::UserWrite).await;
    let caller = caller.expect("an administrator");
    let held = scene
        .hold("UPDATE totp_authenticators SET last_step = last_step")
        .await;

    let removing = {
        let (app, person) = (scene.app.clone(), scene.person);
        tokio::spawn(async move {
            let removed = remove_totp(&app, &caller, person).await;
            removed.map_err(|failure| failure.code)
        })
    };
    let waited = wait_for_waiter(&scene.observer, ON_A_ROW, &removing).await;
    held.batch_execute("SET LOCAL lock_timeout = '2s'")
        .await
        .expect("a bound");
    let cleared = held.execute("DELETE FROM code_attempts", &[]).await;
    held.batch_execute("COMMIT").await.expect("a commit");

    assert!(waited, "the removal waits for the factor");
    assert_eq!(cleared.ok(), Some(1), "its counters are not held");
    assert_eq!(removing.await.expect("the removal"), Ok(()));
}

/// A right code takes its factor before the counters of its codes: while it
/// waits for the factor, the count it wrote is not held.
#[tokio::test]
async fn a_right_code_takes_its_factor_before_its_codes() {
    let scene = Scene::start().await;
    let held = scene
        .hold("SELECT 1 FROM totp_authenticators FOR NO KEY UPDATE")
        .await;

    let right = tokio::spawn(scene.give(&scene.read_code_now()));
    let waited = wait_for_waiter(&scene.observer, ON_A_ROW, &right).await;
    let probe = scene.hold("").await;
    let counted = probe
        .query("SELECT 1 FROM code_attempts FOR UPDATE NOWAIT", &[])
        .await;
    probe.batch_execute("ROLLBACK").await.expect("a rollback");
    held.batch_execute("ROLLBACK").await.expect("a rollback");

    assert!(waited, "the code waits for its factor");
    assert_eq!(
        counted
            .map(|rows| rows.len())
            .map_err(|refused| refused.code().cloned()),
        Ok(1)
    );
    assert_eq!(right.await.expect("an answer"), Ok(()));
}

/// The same right code, sent twice at once, step after step: one signs in,
/// the other is told the code served, and neither is ever told busy.
#[tokio::test]
async fn a_right_code_sent_twice_at_once_signs_in_once_and_is_never_busy() {
    let scene = Scene::start().await;
    for _ in 0..20 {
        let code = scene.read_code_now();
        let (first, second) = tokio::join!(scene.give(&code), scene.give(&code));
        let mut answers = [first, second];
        answers.sort_by_key(Result::is_err);
        assert_eq!(answers, [Ok(()), Err(ErrorCode::CodeRejected)]);
        scene.move_to_the_next_code();
        let cleared = scene.hold("DELETE FROM code_attempts").await;
        cleared.batch_execute("COMMIT").await.expect("a commit");
    }
}

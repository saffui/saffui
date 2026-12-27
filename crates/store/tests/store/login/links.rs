//! What only Postgres holds of the links mailed to sign in: one spent once,
//! one kept at a time, and what is done beside each while it is decided.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode::{
    self, AuthorizationRequestExpired, SignInLinkInvalid, SignInLinkTooSoon,
};
use saffui_core::login::enroll::{begin_totp_enrollment, confirm_totp_enrollment};
use saffui_core::login::link::opening::change_sign_in_link;
use saffui_core::login::link::send::send_sign_in_link;
use saffui_core::login::link::spend::finish_sign_in_by_link;
use saffui_core::oidc::authorize::{
    Authorization, AuthorizationParameters, SignedInForRequest, begin_authorization,
};
use saffui_core::oidc::token::{TokenRequest, grant_token};
use saffui_core::retention::run_retention_pass;
use saffui_core::secret::Secret;
use saffui_core::settings::MailService;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::contract::sign_in_links::describe_link;
use saffui_core::testkit::crypto::PredictableCodes;
use saffui_core::testkit::fixtures::{
    Application, CodeFlow, create_administrator, create_person, create_realm, prove_password_of,
    register_application, run_code_flow, serve_sign_in_links,
};
use store::retention::PgRetention;
use tokio::task::JoinHandle;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::support::locks::{
    ON_A_ROW, ON_A_TABLE, count_waiters, race_two_writers, wait_for_waiter,
};
use crate::support::{self, connect};

pub(super) const CALLBACK: &str = "https://app.example.org/cb";
pub(super) const PASSWORD: &str = "correct horse battery";
pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(super) const ADA: &str = "ada@example.org";
const LINK_ROW: &str = "SELECT 1 FROM sign_in_links FOR UPDATE";
const COUNTER_ROWS: &str = "SELECT 1 FROM login_failures ORDER BY identifier_digest FOR UPDATE";
/// Read by anyone, and no event written but by its holder.
const CHAIN_READ_ONLY: &str = "LOCK TABLE audit_events IN EXCLUSIVE MODE";

pub(super) type Refused<T> = Result<T, ErrorCode>;

/// `acme`, open to links, `ada`, `bob` and the portal they sign in through.
pub(super) struct Scene {
    pub(super) app: App,
    pub(super) clock: Arc<FixedClock>,
    pub(super) database: TestDatabase,
    pub(super) scope: RealmScope,
    pub(super) operator: AdminCaller,
    /// Of the serving role: it sees what the sessions of the node wait on.
    pub(super) observer: Client,
    pub(super) superuser: Client,
}

/// A request, and the secret of its browser.
pub(super) type Browser = (Uuid, Vec<u8>);

impl Scene {
    pub(super) async fn start() -> Self {
        let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
        Self::start_on(app, database).await
    }

    pub(super) async fn start_on(mut app: App, database: TestDatabase) -> Self {
        let clock = Arc::new(FixedClock::default());
        app.clock = clock.clone();
        app.features = serve_sign_in_links();
        app.settings.mail = MailService::Served;
        let scope = create_realm(&app, "acme").await;
        for name in ["ada", "bob"] {
            create_person(&app, scope, name, PASSWORD).await;
        }
        let verified = "SET session_replication_role = replica;
                        UPDATE persons SET email_verified = true";
        support::run_as_superuser(&database, verified).await;
        let portal = Application {
            client_id: "portal",
            redirect_uri: CALLBACK,
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(&app, scope, portal).await;
        let writes = Capability::RealmWrite;
        let token = create_administrator(&app, "acme", scope, "operator", &[writes]).await;
        let operator = authorize_admin_call(&app, "acme", Some(&token), writes).await;
        let scene = Self {
            operator: operator.expect("an administrator"),
            observer: connect(&database, APP_ROLE).await,
            superuser: connect(&database, "postgres").await,
            app,
            clock,
            database,
            scope,
        };
        assert_eq!(scene.open_realm(true).await, Ok(()));
        scene
    }

    fn open_realm(&self, open: bool) -> impl Future<Output = Refused<()>> + Send + use<> {
        let (app, operator) = (self.app.clone(), self.operator.clone());
        async move {
            let changed = change_sign_in_link(&app, &operator, open).await;
            changed.map_err(|failure| failure.code)
        }
    }

    pub(super) async fn ask_page(&self) -> Browser {
        let digest = self.app.digester.sha256(VERIFIER.as_bytes());
        let encode = "SELECT translate(encode($1, 'base64'), '+/=', '-_')";
        let digest = digest.as_slice();
        let encoded = self.superuser.query_one(encode, &[&digest]).await;
        let challenge: String = encoded.expect("a challenge").get(0);
        let parameters = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some("portal"),
            redirect_uri: Some(CALLBACK),
            scope: Some("openid"),
            code_challenge: Some(&challenge),
            code_challenge_method: Some("S256"),
            ..AuthorizationParameters::default()
        };
        let begun = begin_authorization(&self.app, "acme", parameters, None).await;
        let Ok(Authorization::SignInRequired {
            request,
            browser_secret,
        }) = begun
        else {
            panic!("nobody is signed in: {begun:?}");
        };
        (request, browser_secret.expose().to_vec())
    }

    /// Asks a link for `typed` from the address `2001:db8:<caller>::1`.
    fn send(
        &self,
        browser: &Browser,
        caller: u16,
        typed: &'static str,
    ) -> impl Future<Output = Refused<()>> + Send + use<> {
        let (app, (request, secret)) = (self.app.clone(), browser.clone());
        async move {
            let caller = IpAddr::from([0x2001, 0xdb8, caller, 0, 0, 0, 0, 1]);
            let secret = Secret::new(secret);
            let sent = send_sign_in_link(&app, "acme", request, &secret, Some(caller), typed);
            sent.await.map(|_| ()).map_err(|failure| failure.code)
        }
    }

    /// Uses a link, for the code its request is answered with.
    pub(super) fn spend(
        &self,
        browser: &Browser,
        token: &str,
    ) -> impl Future<Output = Refused<String>> + Send + use<> {
        let (app, (request, secret)) = (self.app.clone(), browser.clone());
        let token = Secret::new(token.as_bytes().to_vec());
        Box::pin(async move {
            let secret = Secret::new(secret);
            let spent = finish_sign_in_by_link(&app, "acme", request, &secret, &token, None).await;
            let step = spent.map_err(|failure| failure.code)?;
            let finished: SignedInForRequest = step.into_finished().expect("an answer");
            let code = finished.response.read_parameter("code").expect("a code");
            Ok(code.to_owned())
        })
    }

    /// The secret of the last link mailed for a request.
    async fn read_token(&self, browser: &Browser) -> String {
        self.read_secret(&format!("request={}", browser.0)).await
    }

    /// What follows the `#` of the last link mailed whose address ends so.
    pub(super) async fn read_secret(&self, address: &str) -> String {
        let read = "SELECT substring(encode(sealed_content, 'escape') from $1)
                    FROM outbox_messages WHERE encode(sealed_content, 'escape') ~ $1
                    ORDER BY created_at DESC, message_id DESC LIMIT 1";
        let link = format!("{address}#([A-Za-z0-9_-]{{43}})");
        let mail = self.superuser.query_one(read, &[&link]).await;
        mail.expect("a mail").get(0)
    }

    pub(super) async fn find_person(&self, name: &str) -> Uuid {
        let mut work = self.app.storage.begin(self.scope).await.expect("a unit");
        let found = work.read_person_by_username(name).await;
        found.expect("a read").expect("a person").id
    }

    /// Begins setting up the application of `ada` in a session of theirs,
    /// and gives what confirms it.
    pub(super) async fn begin_set_up(&self) -> impl Future<Output = Refused<()>> + Send + use<> {
        let flow = CodeFlow {
            realm: "acme",
            client_id: "portal",
            client_secret: None,
            redirect_uri: CALLBACK,
            scope: "openid",
            username: "ada",
            password: PASSWORD,
        };
        let app = self.app.clone();
        let owner = run_code_flow(&app, flow).await.ticket;
        let begun = begin_totp_enrollment(&app, "acme", Some(&owner)).await;
        let secret = begun.expect("a secret").typed_secret;
        let seconds = u64::try_from(app.now().unix_timestamp()).expect("after 1970");
        let code = PredictableCodes::compute_from_text(&secret, seconds);
        async move {
            let password = Secret::new(PASSWORD.as_bytes().to_vec());
            confirm_totp_enrollment(&app, "acme", Some(&owner), password, &code, None, &[])
                .await
                .map_err(|failure| failure.code)
        }
    }

    /// A browser that asked for a link of `ada`, and its secret.
    pub(super) async fn ask_link(&self) -> (Browser, String) {
        let browser = self.ask_page().await;
        assert_eq!(self.send(&browser, 1, ADA).await, Ok(()));
        let token = self.read_token(&browser).await;
        (browser, token)
    }

    /// The counts of the realm: links asked again, attempts counted, mails
    /// that wait, sessions a link proved, and those of them that answer.
    async fn read_facts(&self) -> [i64; 5] {
        let read = "SELECT (SELECT COALESCE(sum(sends), 0) FROM sign_in_links),
                           (SELECT COALESCE(sum(failures), 0) FROM login_failures),
                           (SELECT count(*) FROM outbox_messages),
                           (SELECT count(*) FROM sessions WHERE methods = '{email}'),
                           (SELECT count(*) FROM sessions
                            WHERE methods = '{email}' AND state = 'active')";
        let row = self
            .superuser
            .query_one(read, &[])
            .await
            .expect("the facts");
        std::array::from_fn(|at| row.get(at))
    }

    async fn set_counters(&self, count: i32) {
        let fill = "UPDATE login_failures SET failures = $1";
        let filled = self.superuser.execute(fill, &[&count]).await;
        filled.expect("the counters");
    }

    /// Plays two writers behind the rows `held` locks: both are stopped, the
    /// first ahead of the second, before the rows are let go.
    pub(super) async fn race<A: Send + 'static, B: Send + 'static>(
        &self,
        held: &str,
        first: impl Future<Output = A> + Send + 'static,
        second: impl Future<Output = B> + Send + 'static,
    ) -> (A, B) {
        let holder = support::begin_as_owner(&self.database, self.scope).await;
        assert!(holder.execute(held, &[]).await.expect("rows") > 0);
        let first = tokio::spawn(first);
        assert!(self.is_held(&first, 1).await, "the first is stopped");
        let second = tokio::spawn(second);
        assert!(self.is_held(&second, 2).await, "and the second");
        holder.batch_execute("COMMIT").await.expect("let go");
        (first.await.expect("one"), second.await.expect("another"))
    }

    /// Whether `task` waits on a row, `waiters` of them in all.
    pub(super) async fn is_held<T>(&self, task: &JoinHandle<T>, waiters: i64) -> bool {
        for _ in 0..300 {
            if count_waiters(&self.observer, ON_A_ROW).await == waiters {
                return !task.is_finished();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }
}

#[tokio::test]
async fn of_two_uses_of_a_link_at_once_one_signs_in() {
    let scene = Scene::start().await;
    let (browser, token) = scene.ask_link().await;
    let (one, other) = (scene.spend(&browser, &token), scene.spend(&browser, &token));

    let (one, other) = scene.race(LINK_ROW, one, other).await;

    assert!(one.is_ok(), "{one:?}");
    assert_eq!(other, Err(SignInLinkInvalid));
    let [.., opened, answering] = scene.read_facts().await;
    assert_eq!((opened, answering), (1, 1));
}

/// A second link sent while the first is used: whichever is first, the first
/// link signs in once at most and never after the second is sent.
#[tokio::test]
async fn a_link_sent_while_the_one_before_is_used_leaves_one_that_works() {
    let scene = Scene::start().await;
    let (browser, old) = scene.ask_link().await;
    scene.clock.advance(Duration::from_mins(1));
    let (sending, using) = (scene.send(&browser, 2, ADA), scene.spend(&browser, &old));
    let (sent, used) = scene.race(LINK_ROW, sending, using).await;
    assert_eq!((sent, used), (Ok(()), Err(SignInLinkInvalid)));
    let new = scene.read_token(&browser).await;
    assert!(scene.spend(&browser, &new).await.is_ok());

    let (browser, old) = scene.ask_link().await;
    scene.clock.advance(Duration::from_mins(1));
    let before = scene.read_facts().await;
    let (using, sending) = (scene.spend(&browser, &old), scene.send(&browser, 2, ADA));
    let (used, sent) = scene.race(LINK_ROW, using, sending).await;
    assert!(used.is_ok(), "{used:?}");
    assert_eq!(sent, Err(SignInLinkTooSoon));
    let after = scene.read_facts().await;
    assert_eq!(after[1..3], before[1..3], "refused, it counts nothing");
    assert_eq!(after[3] - before[3], 1);
}

#[tokio::test]
async fn a_link_used_is_followed_by_no_other_for_its_request() {
    let scene = Scene::start().await;
    let (browser, token) = scene.ask_link().await;
    let disabled = "UPDATE persons SET enabled = false";
    let disabled = scene.superuser.batch_execute(disabled).await;
    disabled.expect("disabled");
    assert_eq!(scene.spend(&browser, &token).await, Err(SignInLinkInvalid));
    scene.clock.advance(Duration::from_mins(1));
    let before = scene.read_facts().await;

    let sent = scene.send(&browser, 1, ADA).await;

    assert_eq!(sent, Err(AuthorizationRequestExpired));
    assert_eq!(scene.read_facts().await, before);
}

#[tokio::test]
async fn of_two_links_asked_at_once_for_a_request_one_is_mailed_and_counted() {
    let scene = Scene::start().await;
    let (browser, _) = scene.ask_link().await;
    scene.clock.advance(Duration::from_mins(1));
    let before = scene.read_facts().await;
    let (one, other) = (scene.send(&browser, 2, ADA), scene.send(&browser, 3, ADA));

    let (one, other) = scene.race(LINK_ROW, one, other).await;

    assert_eq!((one, other), (Ok(()), Err(SignInLinkTooSoon)));
    let [sends, counted, mails, ..] = scene.read_facts().await;
    let left = [sends - before[0], counted - before[1], mails - before[2]];
    assert_eq!(
        left,
        [1, 4, 1],
        "its network, its caller, the address, the realm"
    );
}

/// Two links asked at once for the last place of an address, then of a
/// caller, then of a realm, whose counter alone they share: one is mailed.
#[tokio::test]
async fn of_two_links_asked_at_once_for_the_last_place_one_is_mailed() {
    use ErrorCode::{SignInLinksSpent, SignInRequestsTooFrequent};
    const BOB: &str = "bob@example.org";
    for (count, callers, typed, refusal) in [
        (9, [1, 2], [ADA, ADA], SignInRequestsTooFrequent),
        (19, [1, 1], [ADA, BOB], SignInRequestsTooFrequent),
        (0, [2, 3], [ADA, BOB], SignInLinksSpent),
    ] {
        let mut scene = Scene::start().await;
        let asked = scene.ask_page().await;
        let first = if count == 9 { ADA } else { "carol@example.org" };
        assert_eq!(scene.send(&asked, 1, first).await, Ok(()));
        scene.set_counters(count).await;
        if count == 0 {
            scene.app.settings.sign_in_links_per_realm = 1;
        }
        let before = scene.read_facts().await;
        let pages = [scene.ask_page().await, scene.ask_page().await];
        let one = scene.send(&pages[0], callers[0], typed[0]);
        let other = scene.send(&pages[1], callers[1], typed[1]);

        let (one, other) = scene.race(COUNTER_ROWS, one, other).await;

        let answers = [one, other];
        assert!(answers.contains(&Ok(())), "{count}: {answers:?}");
        assert!(answers.contains(&Err(refusal)), "{count}: {answers:?}");
        assert_eq!(scene.read_facts().await[2] - before[2], 1, "{count}");
    }
}

/// The last link of a day goes to somebody: an address that is nobody's
/// takes no place, and once the place is taken everybody is refused alike.
#[tokio::test]
async fn the_last_link_of_a_realm_goes_to_somebody_then_everybody_is_refused() {
    use ErrorCode::SignInLinksSpent;
    let mut scene = Scene::start().await;
    scene.app.settings.sign_in_links_per_realm = 1;
    for (typed, answer) in [
        ("nobody@example.org", Ok(())),
        (ADA, Ok(())),
        (ADA, Err(SignInLinksSpent)),
        ("nobody@example.org", Err(SignInLinksSpent)),
    ] {
        let browser = scene.ask_page().await;
        assert_eq!(scene.send(&browser, 1, typed).await, answer, "{typed}");
    }
    assert_eq!(scene.read_facts().await[2], 1);
}

/// A request being taken makes a link wait for it, then finds it gone and
/// leaves nothing; one going further is not waited for, and spends no link.
#[tokio::test]
async fn a_link_waits_for_its_request_to_be_taken_and_for_nothing_else() {
    let scene = Scene::start().await;
    let (taken, beside) = (scene.ask_page().await, scene.ask_page().await);
    let begin = || scene.app.storage.begin(scene.scope);
    let mut taking = begin().await.expect("a unit of work");
    let now = scene.app.now();
    let found = taking.take_pending_authorization(taken.0, now).await;
    assert!(matches!(found, Ok(Some(_))));
    let sending = tokio::spawn(scene.send(&taken, 1, ADA));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &sending).await);

    let mut going_further = begin().await.expect("a unit of work");
    let bob = scene.find_person("bob").await;
    let password = prove_password_of(&scene.app, going_further.as_mut(), bob).await;
    let marked = going_further.mark_first_factor(beside.0, bob, password, None, now);
    assert_eq!(marked.await, Ok(true));
    let sent = scene.send(&beside, 2, "bob@example.org").await;
    assert_eq!(sent, Ok(()), "it waited for nothing");
    let before = scene.read_facts().await;
    taking.commit().await.expect("a commit");
    let sent = sending.await.expect("an answer");
    assert_eq!(sent, Err(AuthorizationRequestExpired));
    assert_eq!(scene.read_facts().await, before, "it left nothing");

    going_further.commit().await.expect("a commit");
    let mailed = scene.read_token(&beside).await;
    assert_eq!(scene.spend(&beside, &mailed).await, Err(SignInLinkInvalid));
    assert_eq!(scene.read_facts().await[3], 0, "no session");
}

/// The realm closed before a link is used, while it is used, and after its
/// code was given: nothing of the link is of use past the close.
#[tokio::test]
async fn a_realm_closed_while_a_link_is_used_answers_nothing_of_it() {
    let scene = Scene::start().await;
    let (browser, token) = scene.ask_link().await;
    assert_eq!(scene.open_realm(false).await, Ok(()));
    let refused = scene.spend(&browser, &token).await;
    assert_eq!(refused, Err(ErrorCode::SignInLinkClosed));
    assert_eq!(scene.open_realm(true).await, Ok(()));

    // Its session is written, and is not committed yet.
    let (browser, token) = scene.ask_link().await;
    let holder = connect(&scene.database, "saffui_owner").await;
    let held = format!("BEGIN; {CHAIN_READ_ONLY}");
    holder.batch_execute(&held).await.expect("the chain");
    let using = tokio::spawn(scene.spend(&browser, &token));
    assert!(wait_for_waiter(&scene.observer, ON_A_TABLE, &using).await);
    let mut closing = scene.app.storage.begin(scene.scope).await.expect("a unit");
    closing.lock_sign_in_policy().await.expect("the row");
    let closed = closing.write_sign_in_links_since(None).await;
    closed.expect("closed");
    closing.commit().await.expect("a commit");
    holder.batch_execute("ROLLBACK").await.expect("let go");
    let refused = using.await.expect("an answer");
    assert_eq!(refused, Err(AuthorizationRequestExpired));
    assert_eq!(scene.read_facts().await[3..], [1, 0], "its session ended");

    assert_eq!(scene.open_realm(true).await, Ok(()));
    let (browser, token) = scene.ask_link().await;
    let code = scene.spend(&browser, &token).await.expect("a code");
    assert_eq!(scene.open_realm(false).await, Ok(()));
    let exchange = TokenRequest {
        grant_type: Some("authorization_code"),
        client_id: Some("portal"),
        code: Some(&code),
        redirect_uri: Some(CALLBACK),
        code_verifier: Some(VERIFIER),
        ..TokenRequest::default()
    };
    let exchanged = grant_token(&scene.app, "acme", exchange).await;
    let refused = exchanged
        .err()
        .map(|refused| refused.error.name().to_owned());
    assert_eq!(refused.as_deref(), Some("invalid_grant"));
}

/// A factor set up while a link is used, one before the other: no session a
/// link alone opened answers beside the factor.
#[tokio::test]
async fn a_factor_set_up_while_a_link_is_used_leaves_no_session_of_the_link() {
    let scene = Scene::start().await;
    let (browser, token) = scene.ask_link().await;
    let (using, set_up) = (scene.spend(&browser, &token), scene.begin_set_up().await);
    let raced = race_two_writers(&scene.database, CHAIN_READ_ONLY, using, set_up).await;
    let (waited, used, set_up) = raced;
    assert!(waited, "the setting up waits for the session");
    assert_eq!(set_up, Ok(()));
    // Ended before its request is answered, while it is, or after.
    let told = [AuthorizationRequestExpired, ErrorCode::SessionRequired];
    assert!(used.map_or_else(|refusal| told.contains(&refusal), |_| true));
    assert_eq!(scene.read_facts().await[3..], [1, 0], "opened, then ended");

    let scene = Scene::start().await;
    let (browser, token) = scene.ask_link().await;
    let (using, set_up) = (scene.spend(&browser, &token), scene.begin_set_up().await);
    let raced = race_two_writers(&scene.database, CHAIN_READ_ONLY, set_up, using).await;
    let refused = Err(ErrorCode::StorageUnavailable);
    assert_eq!(raced, (false, Ok(()), refused), "the link waits for none");
    assert_eq!(scene.read_facts().await[3..], [0, 0]);
    assert_eq!(scene.spend(&browser, &token).await, Err(SignInLinkInvalid));
}

/// Two changes at once of whether a realm takes links: the second waits for
/// the first, and tells the time once it holds the row.
#[tokio::test]
async fn a_realm_is_opened_and_closed_one_change_after_the_other() {
    let scene = Scene::start().await;
    let begin = || scene.app.storage.begin(scene.scope);
    let mut closing = begin().await.expect("a unit of work");
    closing.lock_sign_in_policy().await.expect("the row");
    let opening = tokio::spawn(scene.open_realm(true));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &opening).await);
    scene.clock.advance(Duration::from_secs(30));
    let closed = closing.write_sign_in_links_since(None).await;
    closed.expect("closed");
    closing.commit().await.expect("a commit");
    assert_eq!(opening.await.expect("opened"), Ok(()));
    let mut work = begin().await.expect("a unit of work");
    let since = work.read_sign_in_links_since().await;
    assert_eq!(since, Ok(Some(scene.app.now())));
    drop(work);

    // Two openings of a realm that never wrote a policy.
    let forgotten = "DELETE FROM sign_in_policies";
    let forgotten = scene.superuser.batch_execute(forgotten).await;
    forgotten.expect("no policy");
    let first = scene.app.now();
    let mut opening = begin().await.expect("a unit of work");
    opening.lock_sign_in_policy().await.expect("the row");
    let opened = opening.write_sign_in_links_since(Some(first)).await;
    opened.expect("opened");
    let again = tokio::spawn(scene.open_realm(true));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &again).await);
    scene.clock.advance(Duration::from_secs(30));
    opening.commit().await.expect("a commit");
    assert_eq!(again.await.expect("opened"), Ok(()));
    let mut work = begin().await.expect("a unit of work");
    assert_eq!(work.read_sign_in_links_since().await, Ok(Some(first)));
    drop(work);

    // The other settings of the realm, held by a client that registers.
    let holder = connect(&scene.database, "saffui_owner").await;
    let held = "BEGIN; LOCK TABLE realm_settings IN EXCLUSIVE MODE";
    holder.batch_execute(held).await.expect("the settings");
    assert_eq!(scene.open_realm(false).await, Ok(()), "it waits for none");
}

/// A link is reached from its realm alone, no role that serves removes it,
/// and it goes with its request once that one is purged.
#[tokio::test]
async fn a_link_is_reached_from_its_realm_alone_and_purged_with_its_request() {
    let scene = Scene::start().await;
    scene.ask_link().await;
    let elsewhere = create_realm(&scene.app, "globex").await;
    let node = connect(&scene.database, APP_ROLE).await;
    for (scope, reached) in [(scene.scope, 1), (elsewhere, 0)] {
        let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
        let scoped = format!(
            "SELECT set_config('saffui.tenant', '{tenant}', false),
                    set_config('saffui.realm', '{realm}', false)"
        );
        node.batch_execute(&scoped).await.expect("a scope");
        let changed = "UPDATE sign_in_links SET sends = sends";
        let changed = node.execute(changed, &[]).await;
        assert_eq!(changed.expect("a change"), reached);
        let given_away = "UPDATE sign_in_links SET request_id = request_id";
        for denied in ["DELETE FROM sign_in_links", given_away] {
            let denied = node.execute(denied, &[]).await.expect_err("a refusal");
            assert_eq!(denied.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
        }
    }

    let retention = PgRetention::new(scene.database.plan(RETENTION_ROLE));
    let tomorrow = scene.app.now() + time::Duration::DAY;
    let purged = run_retention_pass(&retention, tomorrow, Duration::from_mins(1)).await;
    purged.expect("a pass").expect("the pass of this node");
    assert_eq!(scene.read_facts().await[0], 0);
}

/// The mail of a link is left in the outbox as any other is.
#[tokio::test]
async fn the_mail_of_a_link_waits_in_the_outbox_as_any_other() {
    let scene = Scene::start().await;
    let ada = scene.find_person("ada").await;
    let browser = scene.ask_page().await;
    let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let link = describe_link(&scene.app, browser.0, Some(ada), 1, scene.app.now());
    work.keep_sign_in_link(&link).await.expect("a link");
    let mut other = link.mail.clone();
    other.id = saffui_core::ids::mint_id(&scene.app).expect("an identifier");
    let written = work.insert_outbox_message(&other).await;
    written.expect("a message");
    work.commit().await.expect("a commit");

    let read = "SELECT count(*), count(DISTINCT to_jsonb(message) - 'message_id')
                FROM outbox_messages AS message";
    let rows = scene.superuser.query_one(read, &[]).await.expect("rows");
    assert_eq!((rows.get::<_, i64>(0), rows.get::<_, i64>(1)), (2, 1));
}

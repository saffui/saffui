//! What only Postgres holds of the recovery codes of a person: the rights on
//! their row, and one code spent once, by the unit that opens its session,
//! whatever changes the set or the factors of the person beside it.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::login::enroll::remove_totp;
use saffui_core::login::flow::{finish_sign_in_with_code, finish_sign_in_with_recovery_code};
use saffui_core::login::recovery::{
    RecoveryDraw, describe_my_recovery_codes, draw_my_recovery_codes, void_person_recovery_codes,
};
use saffui_core::login::session::{
    Session, SessionKind, SessionTicket, find_answering_session, read_live_subject,
};
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{
    create_administrator, create_person, create_realm, read_first_factor,
};
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use super::code_attempts::{Scene, WRONG};
use super::enrollments::read_last_payload;
use crate::support::locks::{ON_A_ROW, wait_for_waiter};
use crate::support::{self, connect};

const PASSWORD: &str = "correct horse battery";

/// The realm `acme` and the person `ada`.
async fn prepare() -> (App, TestDatabase, RealmScope, Uuid) {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let ada = create_person(&app, scope, "ada", PASSWORD).await.id;
    (app, database, scope, ada)
}

/// A row of the codes of `ada`, as the role that serves writes it.
async fn write_row() -> (TestDatabase, RealmScope) {
    let (_, database, scope, ada) = prepare().await;
    let node = open_scope(&database, scope).await;
    node.execute(
        "INSERT INTO recovery_codes
             (tenant_id, realm_id, person_id, held_since, drawn_at, digests)
         VALUES ($1, $2, $3, now(), now(), ARRAY['\\x01'::bytea])",
        &[&scope.tenant().as_uuid(), &scope.realm().as_uuid(), &ada],
    )
    .await
    .expect("a row of the role that serves");
    node.batch_execute("COMMIT").await.expect("a commit");
    (database, scope)
}

/// A transaction of the role that serves, in `scope`.
async fn open_scope(database: &TestDatabase, scope: RealmScope) -> Client {
    let node = connect(database, APP_ROLE).await;
    node.batch_execute(&format!(
        "BEGIN; SELECT set_config('saffui.tenant', '{}', true),
                       set_config('saffui.realm', '{}', true)",
        scope.tenant().as_uuid(),
        scope.realm().as_uuid()
    ))
    .await
    .expect("a scoped transaction");
    node
}

async fn count_rows(client: &Client) -> i64 {
    let counted = client.query_one("SELECT count(*) FROM recovery_codes", &[]);
    counted.await.expect("a count").get(0)
}

#[tokio::test]
async fn a_session_without_a_scope_reads_no_recovery_code() {
    let (database, scope) = write_row().await;

    let scoped = open_scope(&database, scope).await;
    assert_eq!(count_rows(&scoped).await, 1, "inside its scope");
    scoped.batch_execute("COMMIT").await.expect("a commit");

    assert_eq!(count_rows(&scoped).await, 0, "after it");
    let bare = connect(&database, APP_ROLE).await;
    assert_eq!(count_rows(&bare).await, 0, "without any");
}

/// Since when a set is held and whose it is are written once: the role that
/// serves may change neither.
#[tokio::test]
async fn the_role_that_serves_changes_neither_since_when_a_set_is_held_nor_whose_it_is() {
    let (database, scope) = write_row().await;

    for (change, allowed) in [
        ("drawn_at = now(), digests = '{}'", true),
        ("held_since = now()", false),
        ("person_id = gen_random_uuid()", false),
        ("realm_id = gen_random_uuid()", false),
        ("tenant_id = gen_random_uuid()", false),
    ] {
        let node = open_scope(&database, scope).await;
        let changed = node
            .execute(&format!("UPDATE recovery_codes SET {change}"), &[])
            .await;
        let refused = changed.err().and_then(|refused| refused.code().cloned());
        let expected = (!allowed).then_some(SqlState::INSUFFICIENT_PRIVILEGE);
        assert_eq!(refused, expected, "{change}");
    }
}

const HOLD_THE_SET: &str = "SELECT 1 FROM recovery_codes FOR UPDATE";
const REJECTED: Result<(), ErrorCode> = Err(ErrorCode::CodeRejected);

/// What an administrator does to the factors of a person.
#[derive(Clone, Copy, Debug)]
enum Change {
    ApplicationRemoved,
    CodesVoided,
}

/// `ada`, the session her application opened, and who writes people.
struct Beside {
    scene: Scene,
    owner: SessionTicket,
    operator: AdminCaller,
}

impl Beside {
    async fn start() -> Self {
        let scene = Scene::start().await;
        let (app, scope) = (&scene.app, scene.scope);
        let code = scene.read_code_now();
        let first = read_first_factor(app.storage.as_ref(), scope, scene.person).await;
        let signed_in = finish_sign_in_with_code(app, scope, first, &code, None, &[]).await;
        let capabilities = [Capability::UserWrite];
        let token = create_administrator(app, "acme", scope, "operator", &capabilities).await;
        let operator = authorize_admin_call(app, "acme", Some(&token), Capability::UserWrite).await;
        let operator = operator.expect("an administrator");
        scene.move_to_the_next_code();
        Self {
            owner: signed_in.expect("a right code").ticket,
            operator,
            scene,
        }
    }

    async fn start_with_codes() -> (Self, Vec<String>) {
        let beside = Self::start().await;
        let codes = beside.draw().await.expect("a first draw");
        (beside, codes)
    }

    /// Draws codes in place of the set held as the draw begins.
    fn draw(&self) -> impl Future<Output = Result<Vec<String>, ErrorCode>> + Send + use<> {
        let (app, cookie) = (self.scene.app.clone(), self.owner.write());
        async move {
            let ticket = SessionTicket::parse(&cookie);
            let ticket = ticket.as_ref();
            let code = |failure: Failure| failure.code;
            let held = describe_my_recovery_codes(&app, "acme", ticket).await;
            let shown = held.map_err(code)?.map(|set| set.drawn_at);
            let password = Some(Secret::new(PASSWORD.as_bytes().to_vec()));
            let drawn =
                draw_my_recovery_codes(&app, "acme", ticket, password, shown, None, &[]).await;
            let RecoveryDraw::Drawn(codes) = drawn.map_err(code)? else {
                panic!("the password came with it");
            };
            let read = |code: &Secret| String::from_utf8(code.expose().to_vec()).expect("text");
            Ok(codes.iter().map(read).collect())
        }
    }

    /// Signs `ada` in with a recovery code, typed after her password.
    fn sign_in(
        &self,
        code: &str,
    ) -> impl Future<Output = Result<SessionTicket, ErrorCode>> + Send + use<> {
        let (app, scope, person) = (self.scene.app.clone(), self.scene.scope, self.scene.person);
        let typed = Secret::new(code.as_bytes().to_vec());
        let caller = Some(IpAddr::from([198, 51, 100, 7]));
        async move {
            let first = read_first_factor(app.storage.as_ref(), scope, person).await;
            finish_sign_in_with_recovery_code(&app, scope, first, &typed, caller, &[])
                .await
                .map(|signed_in| signed_in.ticket)
                .map_err(|failure| failure.code)
        }
    }

    fn change(&self, change: Change) -> impl Future<Output = Result<(), ErrorCode>> + Send + use<> {
        let (app, caller) = (self.scene.app.clone(), self.operator.clone());
        let person = self.scene.person;
        async move {
            match change {
                Change::ApplicationRemoved => remove_totp(&app, &caller, person).await,
                Change::CodesVoided => void_person_recovery_codes(&app, &caller, person).await,
            }
            .map_err(|failure| failure.code)
        }
    }

    /// How many codes are left, when a set is held.
    async fn count_left(&self) -> Option<u32> {
        let (scene, person) = (&self.scene, self.scene.person);
        let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
        let set = work.read_recovery_codes(person).await.expect("a read");
        set.map(|set| set.left)
    }

    async fn count_sessions_opened(&self) -> i64 {
        let opened = "SELECT count(*) FROM audit_events WHERE kind = 'session.opened'";
        self.scene.count(opened).await
    }
}

#[tokio::test]
async fn of_two_uses_of_a_code_the_second_waits_and_finds_it_spent() {
    let (app, database, scope, ada) = prepare().await;
    let mut first = app.storage.begin(scope).await.expect("a unit of work");
    let digests = [vec![1; 32], vec![2; 32]];
    let drawn = first.replace_recovery_codes(ada, &digests, app.now());
    drawn.await.expect("a set");
    first.commit().await.expect("a commit");
    let mut first = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(first.spend_recovery_code(ada, &[1; 32]).await, Ok(true));
    let mut second = app.storage.begin(scope).await.expect("a unit of work");
    let spending = tokio::spawn(async move {
        let spent = second.spend_recovery_code(ada, &[1; 32]).await;
        second.commit().await.map(|()| spent)
    });

    let observer = connect(&database, APP_ROLE).await;
    let waited = wait_for_waiter(&observer, ON_A_ROW, &spending).await;
    first.commit().await.expect("a commit");

    assert!(waited, "the second waits for the first");
    assert_eq!(spending.await.expect("the second"), Ok(Ok(false)));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let left = work.read_recovery_codes(ada).await.expect("a read");
    assert_eq!(left.map(|set| set.left), Some(1), "the other is kept");
}

#[tokio::test]
async fn a_code_a_draw_in_flight_voids_waits_for_it_and_is_refused() {
    let (beside, codes) = Beside::start_with_codes().await;
    let held = beside.scene.hold_chain().await;
    let drawing = tokio::spawn(beside.draw());
    assert!(wait_for_waiter(&beside.scene.observer, ON_A_ROW, &drawing).await);

    let spending = tokio::spawn(beside.sign_in(&codes[0]));
    let waited = wait_for_two_waiters(&beside.scene.observer).await;
    drop(held);

    assert!(waited, "the code waits for the draw");
    let codes = drawing.await.expect("the draw").expect("new codes");
    let refused = spending.await.expect("an answer").map(|_| ());
    assert_eq!(refused, REJECTED);
    assert_eq!(beside.count_left().await, Some(10));
    assert!(beside.sign_in(&codes[0]).await.is_ok(), "a new one serves");
}

/// How many sessions of the database wait for a lock not granted to them: one
/// is granted as what held it ends, whenever its session wakes up.
async fn count_ungranted(observer: &Client) -> i64 {
    observer
        .query_one(
            "SELECT count(DISTINCT pid) FROM pg_locks JOIN pg_stat_activity USING (pid)
             WHERE datname = current_database() AND NOT granted",
            &[],
        )
        .await
        .expect("a count")
        .get(0)
}

/// Waits until two sessions of the database wait for a lock, for three
/// seconds at most.
async fn wait_for_two_waiters(observer: &Client) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while count_ungranted(observer).await < 2 {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// A first draw is in flight as the factor or the codes are taken away: that
/// waits for it, and leaves no code.
#[tokio::test]
async fn no_code_outlives_a_change_asked_as_the_first_draw_commits() {
    for change in [Change::ApplicationRemoved, Change::CodesVoided] {
        let beside = Beside::start().await;
        let held = beside.scene.hold_chain().await;
        let drawing = tokio::spawn(beside.draw());
        assert!(wait_for_waiter(&beside.scene.observer, ON_A_ROW, &drawing).await);

        let changing = tokio::spawn(beside.change(change));
        let waited = wait_for_two_waiters(&beside.scene.observer).await;
        drop(held);

        assert!(waited, "{change:?} waits for the draw");
        assert!(drawing.await.expect("the draw").is_ok(), "{change:?}");
        assert_eq!(changing.await.expect("the change"), Ok(()), "{change:?}");
        assert_eq!(beside.count_left().await, None, "{change:?}");
    }
}

#[tokio::test]
async fn a_draw_that_waits_for_the_removal_of_the_last_factor_draws_nothing() {
    let beside = Beside::start().await;
    let held = beside.scene.hold_chain().await;
    let removing = tokio::spawn(beside.change(Change::ApplicationRemoved));
    assert!(wait_for_waiter(&beside.scene.observer, ON_A_ROW, &removing).await);

    let drawing = tokio::spawn(beside.draw());
    let waited = wait_for_two_waiters(&beside.scene.observer).await;
    drop(held);

    assert!(waited, "the draw waits for the removal");
    assert_eq!(removing.await.expect("the removal"), Ok(()));
    let refused = drawing.await.expect("the draw").map(|_| ());
    assert_eq!(refused, Err(ErrorCode::SessionRequired));
    assert_eq!(beside.count_left().await, None);
}

/// A code is spent and its session not opened yet, as a draw or a removal
/// takes the person, then waits for the set: the sign-in gives up at once,
/// and neither waits for the other.
#[tokio::test]
async fn a_code_spent_beside_a_change_of_factor_gives_up_and_the_change_goes_on() {
    for removed in [false, true] {
        let (beside, codes) = Beside::start_with_codes().await;
        let held = beside.scene.hold(HOLD_THE_SET).await;
        let signing_in = tokio::spawn(beside.sign_in(&codes[0]));
        assert!(wait_for_waiter(&beside.scene.observer, ON_A_ROW, &signing_in).await);
        let changing = if removed {
            tokio::spawn(beside.change(Change::ApplicationRemoved))
        } else {
            let drawing = beside.draw();
            tokio::spawn(async move { drawing.await.map(|_| ()) })
        };
        let waited = wait_for_two_waiters(&beside.scene.observer).await;
        held.batch_execute("ROLLBACK").await.expect("a rollback");
        let mut waiting = 0;
        while !signing_in.is_finished() {
            waiting = waiting.max(count_ungranted(&beside.scene.observer).await);
        }

        assert!(waited, "the change waits for the set, removed: {removed}");
        assert!(waiting < 2, "the sign-in waits for nobody: {removed}");
        let refused = signing_in.await.expect("an answer").map(|_| ());
        assert_eq!(refused, Err(ErrorCode::StorageUnavailable), "{removed}");
        assert_eq!(changing.await.expect("the change"), Ok(()), "{removed}");
        let left = (!removed).then_some(10);
        assert_eq!(beside.count_left().await, left, "{removed}");
    }
}

/// A right code is counted ninth or tenth, and waits for its set as a wrong
/// code of the application suspends them all.
#[tokio::test]
async fn a_right_code_judged_beside_the_one_that_suspends_signs_in_and_lifts_nothing() {
    for wrong in [8, 9] {
        let (beside, codes) = Beside::start_with_codes().await;
        let scene = &beside.scene;
        scene.guess(wrong).await;
        let held = scene.hold(HOLD_THE_SET).await;
        let right = tokio::spawn(beside.sign_in(&codes[0]));
        assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &right).await);

        assert_eq!(scene.give(WRONG).await, REJECTED);
        assert_eq!(scene.count_suspensions().await, 1, "after {wrong}");
        held.batch_execute("ROLLBACK").await.expect("a rollback");

        assert!(right.await.expect("an answer").is_ok(), "after {wrong}");
        assert_eq!(scene.count_attempts().await, 11, "after {wrong}");
        assert_eq!(beside.sign_in(&codes[1]).await.map(|_| ()), REJECTED);
        assert_eq!(scene.give(&scene.read_code_now()).await, REJECTED);
        assert_eq!(scene.count_suspensions().await, 1, "said once");
    }
}

#[tokio::test]
async fn a_right_code_refused_as_busy_is_not_spent() {
    let (beside, codes) = Beside::start_with_codes().await;
    let (scene, opened) = (&beside.scene, beside.count_sessions_opened().await);
    let mut held = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let person = held.lock_person_sessions(scene.person).await;
    person.expect("the person held");

    let refused = tokio::spawn(beside.sign_in(&codes[0]));
    let waited = wait_for_waiter(&scene.observer, ON_A_ROW, &refused).await;

    assert!(!waited, "it never waits for the person");
    let refused = refused.await.expect("an answer").map(|_| ());
    assert_eq!(refused, Err(ErrorCode::StorageUnavailable));
    assert_eq!(beside.count_left().await, Some(10));
    assert_eq!(beside.count_sessions_opened().await, opened);
    held.abandon().await;
    let signed_in = beside.sign_in(&codes[0]).await.map(|_| ());
    assert_eq!(signed_in, Ok(()), "the same code");
    assert_eq!(beside.count_left().await, Some(9));
}

/// The set goes by its own statement, which ends no session. A new one is
/// drawn after, and the application is held all along.
#[tokio::test]
async fn no_session_a_code_opened_answers_once_the_codes_are_voided() {
    let (beside, codes) = Beside::start_with_codes().await;
    let ticket = beside.sign_in(&codes[0]).await.expect("a session");
    let (app, scope) = (&beside.scene.app, beside.scene.scope);
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(ticket.session).await.expect("a read");
    let offline = Session {
        id: saffui_core::ids::mint_id(app).expect("an identifier"),
        secret_digest: Vec::new(),
        kind: SessionKind::Offline,
        ..read.expect("the session").session
    };
    work.insert_session(&offline).await.expect("a session");
    work.commit().await.expect("a commit");
    let ask = async || {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let work = work.as_mut();
        let browser = find_answering_session(app, work, &ticket).await;
        let offline = read_live_subject(app, work, offline.id).await;
        [
            browser.expect("a read").is_some(),
            offline.expect("a read").is_some(),
        ]
    };
    assert_eq!(ask().await, [true, true]);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let voided = work.delete_recovery_codes(beside.scene.person).await;
    assert_eq!(voided, Ok(Some(9)));
    work.commit().await.expect("a commit");

    assert_eq!(ask().await, [false, false]);
    assert!(beside.draw().await.is_ok(), "a new set");
    assert_eq!(ask().await, [false, false], "nor beside a new set");
}

/// An answer holds a session a code opened as the codes are voided: that
/// commits without waiting for it and names it, then ends it and tells its
/// clients once the answer let it go.
#[tokio::test]
async fn codes_voided_while_an_answer_holds_a_session_end_it_just_after() {
    let (beside, codes) = Beside::start_with_codes().await;
    let addressed = "SET session_replication_role = replica;
        UPDATE clients SET backchannel_logout_uri = 'https://rp.saffui.github.io/backchannel'
        WHERE client_id = 'portal'";
    support::run_as_superuser(&beside.scene.database, addressed).await;
    let session = beside.sign_in(&codes[0]).await.expect("a session").session;
    let (app, scope) = (&beside.scene.app, beside.scene.scope);
    let mut answer = app.storage.begin(scope).await.expect("a unit of work");
    let holding = answer.record_served_client(session, "portal", app.now());
    assert!(holding.await.is_ok(), "the session held");

    let voiding = tokio::spawn(beside.change(Change::CodesVoided));
    let waited = wait_for_waiter(&beside.scene.observer, ON_A_ROW, &voiding).await;
    let left = beside.count_left().await;
    answer.commit().await.expect("a commit");

    assert!(waited, "its end waits for the answer");
    assert_eq!(left, None, "the codes were voided before");
    assert_eq!(voiding.await.expect("the void"), Ok(()));
    let told = read_last_payload(&beside.scene.database, "authenticator.removed").await;
    assert_eq!(told["held_session_ids"], serde_json::json!([session]));
    let superuser = connect(&beside.scene.database, "postgres").await;
    let left = superuser
        .query_one(
            "SELECT (SELECT state FROM sessions WHERE session_id = $1),
                    (SELECT count(*) FROM backchannel_deferred WHERE session_id = $1)",
            &[&session],
        )
        .await
        .expect("what is left");
    let left: (String, i64) = (left.get(0), left.get(1));
    assert_eq!(left, ("ended".to_owned(), 1), "ended, and its client told");
}

//! What only Postgres holds of a password set by a mailed link: what it does
//! to what runs beside it, what asking for a link costs whoever has the
//! address, and who may read or change one.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::clients::authenticate::{PresentedProof, PresentedSecret};
use saffui_core::directory::email::describe_email;
use saffui_core::error::ErrorCode::{
    self, CodeRejected, PasswordReplaced, PasswordResetLinkDead, SecondFactorNowRequired,
    SessionRequired, SignInLinkInvalid,
};
use saffui_core::error::Failure;
use saffui_core::login::fairness::HashingShares;
use saffui_core::login::flow::{
    SignedIn, finish_sign_in_with_code, finish_sign_in_with_key, finish_sign_in_with_recovery_code,
};
use saffui_core::login::reset::ask::ask_password_reset;
use saffui_core::login::reset::replace::{admit_password_reset, finish_password_reset};
use saffui_core::login::session::{Session, SessionKind, SessionTicket};
use saffui_core::oidc::authorize::{SignInAnswer, TypedSignIn, finish_sign_in};
use saffui_core::oidc::introspect::introspect_token;
use saffui_core::oidc::token::{TokenRequest, grant_token};
use saffui_core::oidc::userinfo::read_user_info;
use saffui_core::retention::run_retention_pass;
use saffui_core::secret::Secret;
use saffui_core::settings::PasswordResets;
use saffui_core::tenancy::settings::{PasswordReset, change_password_reset};
use saffui_core::testkit::contract::password_resets::describe_reset_link;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::{
    CodeFlow, allow_consented_code, create_person, create_realm, create_service_client,
    read_first_factor,
};
use store::retention::PgRetention;

use super::announced::wire_counted;
use super::code_attempts::{Scene as CodeScene, WRONG};
use super::enrollments::read_last_payload;
use super::links::{ADA, Browser, CALLBACK, PASSWORD, Refused, Scene, VERIFIER};
use super::sessions::{mint_two, rotate_in_flight};
use crate::oidc::connect_in;
use crate::support;
use crate::support::locks::{ON_A_ROW, ON_A_TABLE, wait_for_waiter};

pub(super) const NEXT: &str = "a horse with another battery";
const PERSON_ROW: &str = "SELECT 1 FROM persons WHERE username = 'ada' FOR UPDATE";

/// Opens the node and the realm of a scene to new passwords.
pub(super) async fn open(mut scene: Scene) -> Scene {
    scene.app.settings.password_resets = PasswordResets::Open;
    scene.app.hashing_shares = Arc::new(HashingShares::new(100));
    let wanted = PasswordReset { open: true };
    let opened = change_password_reset(&scene.app, &scene.operator, wanted).await;
    opened.expect("a setting");
    scene
}

fn ask(scene: &Scene, typed: &str) -> impl Future<Output = Refused<()>> + Send + use<> {
    let (app, typed) = (scene.app.clone(), Secret::new(typed.as_bytes().to_vec()));
    Box::pin(async move {
        let asked = ask_password_reset(&app, "acme", None, &typed).await;
        asked.map_err(|failure| failure.code)
    })
}

pub(super) async fn receive_link(scene: &Scene) -> String {
    let mails = count(scene, "outbox_messages").await;
    // Lost while the machine is busy for 250 ms, one is asked for again.
    while count(scene, "outbox_messages").await == mails {
        assert_eq!(ask(scene, ADA).await, Ok(()));
    }
    scene.read_secret("password/reset").await
}

/// Sets the password `typed` by the link of `secret`.
pub(super) fn reset(
    scene: &Scene,
    secret: &str,
    typed: &'static str,
) -> impl Future<Output = Refused<()>> + Send + use<> {
    let app = scene.app.clone();
    let read = |typed: &str| Secret::new(typed.as_bytes().to_vec());
    let (secret, password, again) = (read(secret), read(typed), read(typed));
    Box::pin(async move {
        let admitted = admit_password_reset(&app, "acme", None, &secret, password, &again).await;
        let finished = finish_password_reset(&app, admitted.map_err(|failure| failure.code)?);
        finished.await.map_err(|failure| failure.code)
    })
}

/// Signs `ada` in by a password alone, for their session.
pub(super) fn sign_in(
    scene: &Scene,
    browser: &Browser,
    typed: &'static str,
) -> impl Future<Output = Refused<SessionTicket>> + Send + use<> {
    let (app, (request, secret)) = (scene.app.clone(), browser.clone());
    Box::pin(async move {
        let typed = TypedSignIn {
            answer: SignInAnswer::Password {
                name: "ada",
                password: Secret::new(typed.as_bytes().to_vec()),
            },
            caller: None,
            known_browsers: &[],
        };
        let step = finish_sign_in(&app, "acme", request, &Secret::new(secret), typed).await;
        let step = step.map_err(|failure| failure.code)?;
        let finished = step.into_finished().ok_or(SecondFactorNowRequired)?;
        Ok(finished.ticket)
    })
}

pub(super) async fn answers(scene: &Scene, ticket: &SessionTicket) -> bool {
    let described = describe_email(&scene.app, "acme", Some(ticket)).await;
    match described.map_err(|failure| failure.code) {
        Ok(_) => true,
        Err(SessionRequired) => false,
        Err(code) => panic!("{code:?}"),
    }
}

/// Runs statements as the superuser, past the triggers of the tables.
pub(super) async fn plant(scene: &Scene, statements: &str) {
    let past = "BEGIN; SET LOCAL session_replication_role = replica";
    let statements = format!("{past}; {statements}; COMMIT");
    let planted = scene.superuser.batch_execute(&statements).await;
    planted.expect("statements of the superuser");
}

pub(super) async fn count(scene: &Scene, what: &str) -> i64 {
    let counted = format!("SELECT count(*) FROM {what}");
    let counted = scene.superuser.query_one(&counted, &[]).await;
    counted.expect("a count").get(0)
}

/// By one link or by two, whichever commits first sets the password; what
/// retention removes meanwhile holds neither.
#[tokio::test]
async fn of_two_resets_at_once_one_sets_a_password_and_retention_waits_for_none() {
    for siblings in [false, true] {
        let scene = open(Scene::start().await).await;
        receive_link(&scene).await;
        scene.clock.advance(Duration::from_mins(31));
        let first = receive_link(&scene).await;
        let second = if siblings {
            receive_link(&scene).await
        } else {
            first.clone()
        };
        let holder = support::begin_as_owner(&scene.database, scene.scope).await;
        holder.batch_execute(PERSON_ROW).await.expect("the person");
        let one = tokio::spawn(reset(&scene, &first, NEXT));
        assert!(scene.is_held(&one, 1).await, "it waits for the person");
        let other = tokio::spawn(reset(&scene, &second, PASSWORD));
        assert!(scene.is_held(&other, 2).await, "and so does the other");
        let retention = PgRetention::new(scene.database.plan(RETENTION_ROLE));
        let pass = run_retention_pass(&retention, scene.app.now(), Duration::from_mins(1)).await;
        holder.batch_execute("COMMIT").await.expect("let go");

        assert_eq!(one.await.expect("one"), Ok(()));
        assert_eq!(other.await.expect("another"), Err(PasswordResetLinkDead));
        let purged = pass.expect("a pass").expect("no other pass");
        assert_eq!(purged.password_resets.removed, 1, "the one that expired");
        let told = "audit_events WHERE kind = 'person.password_reset'";
        assert_eq!(count(&scene, told).await, 1);
        let written = "outbox_messages WHERE encode(sealed_content, 'escape')
                       ~ 'Your password was changed' AND purpose = 'security_notice'
                       AND expires_at > now() + interval '23 hours'";
        assert_eq!(count(&scene, written).await, 1, "the table takes the mail");
    }
}

/// The password was right, and the browser is kept: another is set before
/// the session is opened, on a clock that does not move.
#[tokio::test]
async fn a_sign_in_by_the_password_before_opens_nothing_and_one_by_the_new_one_answers() {
    let scene = open(Scene::start().await).await;
    let (secret, browser) = (receive_link(&scene).await, scene.ask_page().await);
    let holder = support::begin_as_owner(&scene.database, scene.scope).await;
    let held = holder.batch_execute("LOCK TABLE known_browsers IN EXCLUSIVE MODE");
    held.await.expect("the browsers");
    let signing_in = tokio::spawn(sign_in(&scene, &browser, PASSWORD));
    assert!(wait_for_waiter(&scene.observer, ON_A_TABLE, &signing_in).await);

    assert_eq!(reset(&scene, &secret, NEXT).await, Ok(()));

    holder.batch_execute("COMMIT").await.expect("let go");
    let refused = signing_in.await.expect("an answer").err();
    assert_eq!(refused, Some(PasswordReplaced));
    assert_eq!(count(&scene, "sessions").await, 0, "none was opened");
    let new = sign_in(&scene, &browser, NEXT).await;
    let new = new.expect("the request still waits");
    assert!(answers(&scene, &new).await, "at the same instant");
}

/// An answer holds a browser session, a rotation the token of an offline one:
/// the change commits beside both, which answer nothing from then on. Then
/// the browser session ends, or its end is cut and the next sign-in ends it.
#[tokio::test]
async fn a_reset_waits_for_no_session_nor_token_and_what_was_held_ends_after() {
    for cut in [false, true] {
        let scene = open(Scene::start().await).await;
        let addressed = "UPDATE clients
            SET backchannel_logout_uri = 'https://rp.saffui.github.io/out' WHERE client_id = 'portal'";
        plant(&scene, addressed).await;
        let signed_in = sign_in(&scene, &scene.ask_page().await, PASSWORD).await;
        let browser = signed_in.expect("a session");
        let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
        let read = work.read_session(browser.session).await.expect("a read");
        let offline = Session {
            id: saffui_core::ids::mint_id(&scene.app).expect("an identifier"),
            secret_digest: Vec::new(),
            kind: SessionKind::Offline,
            ..read.expect("the session").session
        };
        work.insert_session(&offline).await.expect("a session");
        work.commit().await.expect("a commit");
        let secret = receive_link(&scene).await;
        let (first, next) = mint_two(&scene.app, &offline);
        let rotation = rotate_in_flight(&scene.app, scene.scope, &first, &next).await;
        let mut answer = scene.app.storage.begin(scene.scope).await.expect("a unit");
        let holding = answer.record_served_client(browser.session, "portal", scene.app.now());
        holding.await.expect("the browser session held");

        let resetting = tokio::spawn(reset(&scene, &secret, NEXT));
        assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &resetting).await);

        assert!(!answers(&scene, &browser).await, "it committed");
        let told = read_last_payload(&scene.database, "person.password_reset").await;
        let named = |id: uuid::Uuid| serde_json::json!([id]);
        assert_eq!(told["held_session_ids"], named(browser.session));
        assert_eq!(told["ended_session_ids"], named(offline.id));
        let cancel = "SELECT pg_cancel_backend(pid) FROM pg_stat_activity
                      WHERE datname = current_database() AND wait_event_type = 'Lock'";
        while cut && !resetting.is_finished() {
            scene.observer.query(cancel, &[]).await.expect("cut");
            tokio::task::yield_now().await;
        }
        answer.commit().await.expect("a commit");
        rotation.commit().await.expect("a commit");
        assert_eq!(resetting.await.expect("an answer"), Ok(()), "it is set");
        let active = "sessions WHERE state = 'active'";
        assert_eq!(count(&scene, active).await, i64::from(cut));
        assert!(!answers(&scene, &browser).await);
        if cut {
            let signed_in = sign_in(&scene, &scene.ask_page().await, NEXT).await;
            assert!(signed_in.is_ok(), "{signed_in:?}");
            assert_eq!(count(&scene, active).await, 1, "theirs alone");
        } else {
            let left = "refresh_tokens WHERE family_id NOT IN
                (SELECT family_id FROM refresh_tokens WHERE revoked_at IS NOT NULL)";
            assert_eq!(count(&scene, left).await, 0, "that of the rotation too");
        }
        let kept = "backchannel_deferred";
        assert_eq!(count(&scene, kept).await, 1, "the client is told once");
    }
}

/// The password was given and is replaced before the second factor: whatever
/// is answered is refused, and a wrong code counts for nothing.
#[tokio::test]
async fn no_second_factor_follows_a_password_that_was_replaced() {
    let scene = CodeScene::start().await;
    let (app, scope) = (&scene.app, scene.scope);
    let first = read_first_factor(app.storage.as_ref(), scope, scene.person).await;
    let replaced = "SET session_replication_role = replica;
        UPDATE password_credentials SET changed_at = changed_at + interval '1 microsecond'";
    support::run_as_superuser(&scene.database, replaced).await;
    let right = scene.read_code_now();

    let refuses = |given: Result<SignedIn, Failure>| {
        let refused = given.err().map(|failure| failure.code);
        assert_eq!(refused, Some(PasswordReplaced));
    };
    for typed in [WRONG; 10].into_iter().chain([right.as_str()]) {
        refuses(finish_sign_in_with_code(app, scope, first, typed, None, &[]).await);
    }
    let typed = Secret::new(b"any of theirs".to_vec());
    refuses(finish_sign_in_with_recovery_code(app, scope, first, &typed, None, &[]).await);
    let key = serde_json::json!({});
    refuses(finish_sign_in_with_key(app, scope, first, b"", &key, None, &[]).await);

    assert_eq!(scene.give(&right).await, Ok(()), "it had not served");
}

#[tokio::test]
async fn of_a_reset_and_a_factor_set_up_the_second_waits_and_finds_the_first() {
    for set_up_first in [false, true] {
        let scene = open(Scene::start().await).await;
        let secret = receive_link(&scene).await;
        let (set_up, set) = (scene.begin_set_up().await, reset(&scene, &secret, NEXT));
        let (raced, owed) = if set_up_first {
            let (set_up, set) = scene.race(PERSON_ROW, set_up, set).await;
            ((set, set_up), (Ok(()), Ok(())))
        } else {
            let raced = scene.race(PERSON_ROW, set, set_up).await;
            (raced, (Ok(()), Err(CodeRejected)))
        };
        assert_eq!(raced, owed);
        let signed_in = sign_in(&scene, &scene.ask_page().await, NEXT).await;
        let owed = set_up_first.then_some(SecondFactorNowRequired);
        assert_eq!(signed_in.err(), owed, "a factor set up stays");
    }
}

/// The link is written for the password of before, and committed after
/// another is set: neither waits for the other.
#[tokio::test]
async fn a_link_kept_while_another_password_is_set_is_dead() {
    let scene = open(Scene::start().await).await;
    let secret = receive_link(&scene).await;
    let ada = scene.find_person("ada").await;
    let mut asking = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let link = describe_reset_link(&scene.app, ada, ADA, 7);
    asking.keep_reset_link(&link).await.expect("a link");
    assert_eq!(reset(&scene, &secret, NEXT).await, Ok(()));
    asking.commit().await.expect("a commit");
    let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let read = work.read_reset_link(&link.token_digest, scene.app.now());
    assert!(read.await.is_ok_and(|link| link.is_none()));
}

/// Disabled, or their address no longer verified, since it was sent.
#[tokio::test]
async fn a_link_of_a_person_who_may_no_longer_use_it_is_dead() {
    let scene = open(Scene::start().await).await;
    let (ada, now) = (scene.find_person("ada").await, scene.app.now());
    let link = describe_reset_link(&scene.app, ada, ADA, 7);
    let mut work = scene.app.storage.begin(scene.scope).await.expect("a unit");
    work.keep_reset_link(&link).await.expect("a link");
    for standing in ["enabled", "email_verified"] {
        plant(&scene, &format!("UPDATE persons SET {standing} = false")).await;
        let read = work.read_reset_link(&link.token_digest, now).await;
        assert!(read.is_ok_and(|link| link.is_none()), "{standing}");
        let set = work.replace_password(&link.token_digest, ada, "$other", now);
        assert_eq!(set.await, Ok(None), "{standing}");
        plant(&scene, &format!("UPDATE persons SET {standing} = true")).await;
    }
}

/// An offline session written across the change answers nothing, whatever
/// proved the one it comes from.
#[tokio::test]
async fn an_offline_session_written_across_a_reset_answers_nothing() {
    for by_link in [false, true] {
        let scene = open(Scene::start().await).await;
        let consent = "UPDATE clients SET requires_consent = true WHERE client_id = 'portal'";
        plant(&scene, consent).await;
        let flow = CodeFlow {
            realm: "acme",
            client_id: "portal",
            client_secret: None,
            redirect_uri: CALLBACK,
            scope: "openid offline_access",
            username: "ada",
            password: PASSWORD,
        };
        // By a node whose clock is ten minutes ahead.
        scene.clock.advance(Duration::from_mins(10));
        let (code, _) = allow_consented_code(&scene.app, &flow).await;
        scene.clock.set_back(Duration::from_mins(10));
        if by_link {
            plant(&scene, "UPDATE sessions SET methods = '{email}'").await;
        }
        let secret = receive_link(&scene).await;
        // Held until the change is committed.
        let stop = "CREATE FUNCTION saffui_test_stop() RETURNS trigger LANGUAGE plpgsql AS
                $$ BEGIN PERFORM pg_advisory_xact_lock(7); RETURN NEW; END $$;
            CREATE TRIGGER saffui_test_stop BEFORE INSERT ON refresh_tokens
                FOR EACH ROW EXECUTE FUNCTION saffui_test_stop()";
        plant(&scene, stop).await;
        let held = scene.superuser.batch_execute("SELECT pg_advisory_lock(7)");
        held.await.expect("the lock");
        let app = scene.app.clone();
        let exchanging = tokio::spawn(async move {
            let exchange = TokenRequest {
                grant_type: Some("authorization_code"),
                client_id: Some("portal"),
                code: Some(&code),
                redirect_uri: Some(CALLBACK),
                code_verifier: Some(VERIFIER),
                ..TokenRequest::default()
            };
            grant_token(&app, "acme", exchange).await
        });
        assert!(wait_for_waiter(&scene.observer, &["advisory"], &exchanging).await);

        assert_eq!(reset(&scene, &secret, NEXT).await, Ok(()));

        let let_go = "SELECT pg_advisory_unlock(7)";
        let let_go = scene.superuser.batch_execute(let_go).await;
        let_go.expect("let go");
        let tokens = exchanging.await.expect("an answer").expect("tokens");
        let offline = "sessions WHERE kind = 'offline' AND state = 'active'";
        assert_eq!(count(&scene, offline).await, 1);
        let refresh = tokens.refresh_token.expect("a refresh token");
        let refresh = TokenRequest {
            grant_type: Some("refresh_token"),
            client_id: Some("portal"),
            refresh_token: Some(&refresh),
            ..TokenRequest::default()
        };
        let refused = grant_token(&scene.app, "acme", refresh).await.err();
        let refused = refused.map(|refused| refused.error.name().to_owned());
        assert_eq!(refused.as_deref(), Some("invalid_grant"), "{by_link}");
        let access = tokens.access_token.as_str();
        let refused = read_user_info(&scene.app, "acme", access).await.err();
        let refused = refused.map(|failure| failure.code);
        assert_eq!(refused, Some(ErrorCode::TokenInvalid), "{by_link}");
        let secret = create_service_client(&scene.app, scene.scope, "api", &[]).await;
        let proof = PresentedProof {
            secret: Some(PresentedSecret::Basic(secret)),
            ..PresentedProof::default()
        };
        let told = introspect_token(&scene.app, "acme", Some("api"), proof, Some(access)).await;
        assert!(!told.expect("an answer").active, "{by_link}");
    }
}

/// A link to sign in sent before the change opens nothing, even from a node
/// ahead; one sent at the instant of the change or after does.
#[tokio::test]
async fn a_link_to_sign_in_sent_before_a_reset_is_refused_and_spent() {
    for ahead in [Duration::ZERO, Duration::from_mins(9)] {
        let scene = open(Scene::start().await).await;
        let secret = receive_link(&scene).await;
        scene.clock.advance(ahead);
        let (browser, token) = scene.ask_link().await;
        scene.clock.set_back(ahead);

        assert_eq!(reset(&scene, &secret, NEXT).await, Ok(()));

        for _ in ["used", "spent"] {
            let refused = scene.spend(&browser, &token).await;
            assert_eq!(refused, Err(SignInLinkInvalid), "{ahead:?}");
        }
        assert_eq!(count(&scene, "sessions").await, 0);
        // What was refused lets go of the person a moment after its answer.
        plant(&scene, "BEGIN; LOCK persons IN EXCLUSIVE MODE; COMMIT").await;
        // The change is dated a microsecond past the link before it.
        scene.clock.advance(ahead + Duration::from_micros(1));
        for _ in ["at that instant", "after"] {
            let (browser, token) = scene.ask_link().await;
            assert_eq!(scene.spend(&browser, &token).await.err(), None);
            scene.clock.advance(Duration::from_mins(1));
        }
    }
}

/// Watches how the statements that count, set a password or claim a mail
/// commit: each takes a lock its connection keeps, under `case`, which says
/// whether it may pass 250 ms, wait for the disk, and whether it wrote.
async fn watch_commits(scene: &Scene, case: i32) {
    let watch = format!(
        "CREATE OR REPLACE FUNCTION saffui_test_watch() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_lock({case}, 20 * (current_setting('statement_timeout')
             <> '250ms')::int + 10 * (current_setting('synchronous_commit') = 'on')::int
             + (pg_current_xact_id_if_assigned() IS NOT NULL)::int);
         RETURN NULL; END $$;
         CREATE OR REPLACE TRIGGER saffui_test_watch AFTER INSERT ON login_failures
             EXECUTE FUNCTION saffui_test_watch();
         CREATE OR REPLACE TRIGGER saffui_test_watch AFTER UPDATE ON password_credentials
             EXECUTE FUNCTION saffui_test_watch();
         CREATE OR REPLACE TRIGGER saffui_test_watch AFTER UPDATE ON outbox_messages
             EXECUTE FUNCTION saffui_test_watch()"
    );
    plant(scene, &watch).await;
}

/// Whoever has the address, or nobody, a link costs the same statements in
/// the same order, and the second unit waits for no disk, nor past 250 ms.
/// What follows on its connection waits again, as does the relay that takes
/// the mail: by then the link is written.
#[tokio::test]
async fn a_link_asked_for_costs_the_same_statements_whoever_has_the_address() {
    let (app, database, counted) = wire_counted().await;
    let scene = open(Scene::start_on(app, database).await).await;
    for name in ["carol", "dan", "eve"] {
        create_person(&scene.app, scene.scope, name, PASSWORD).await;
    }
    let changed =
        "UPDATE persons SET email_verified = username <> 'carol', enabled = username <> 'dan';
        DELETE FROM password_credentials AS c USING persons AS p
        WHERE p.person_id = c.person_id AND p.username = 'eve'";
    plant(&scene, changed).await;
    receive_link(&scene).await;
    let read_locks = "SELECT COALESCE(array_agg(objid::int8 ORDER BY objid), '{}') FROM pg_locks
                      WHERE locktype = 'advisory' AND classid = $1::int8::oid AND database =
                          (SELECT oid FROM pg_database WHERE datname = current_database())";
    let read_commits = async |case: i64| -> Vec<i64> {
        let read = scene.superuser.query_one(read_locks, &[&case]).await;
        read.expect("the locks").get(0)
    };
    let (waited_and_written, written, nothing) = (31, 1, 0);

    let mut costs = Vec::new();
    for (case, name) in ["ada", "nobody", "carol", "dan", "eve"].iter().enumerate() {
        let number = i32::try_from(case).expect("a few");
        watch_commits(&scene, number).await;
        counted.sent.lock().expect("no panic").clear();
        let mails = count(&scene, "outbox_messages").await;
        assert_eq!(ask(&scene, &format!("{name}@example.org")).await, Ok(()));
        costs.push(counted.sent.lock().expect("no panic").clone());
        let mailed = count(&scene, "outbox_messages").await - mails;
        assert_eq!(mailed, i64::from(case == 0), "{name}");
        let second = if case == 0 { written } else { nothing };
        let commits = read_commits(i64::from(number)).await;
        assert_eq!(commits, [second, waited_and_written], "{name}");
    }

    assert_eq!(costs, [&costs[0]; 5].map(Clone::clone));
    assert_eq!(costs[0].len(), 12, "{:?}", costs[0]);
    watch_commits(&scene, 7).await;
    let secret = scene.read_secret("password/reset").await;
    assert_eq!(reset(&scene, &secret, NEXT).await, Ok(()));
    assert_eq!(read_commits(7).await, [waited_and_written], "a password");
    watch_commits(&scene, 8).await;
    let relay = support::open_relay(&scene.database, RELAY_ROLE);
    let mailer = RecordingMailer::default();
    let relayed = run_unhurried_pass(&scene.app, &relay, Some(&mailer)).await;
    relayed.expect("a pass");
    let handed = mailer.read_handed().len();
    assert_eq!(handed, 3, "two links and what tells them");
    let relayed = read_commits(8).await;
    assert_eq!(relayed.last(), Some(&waited_and_written), "the relay");
    assert!(relayed.iter().all(|commit| *commit >= 30), "{relayed:?}");
}

/// The link waits for one, then for another, each for less than the bound: it
/// is lost, and the page answers all the same.
#[tokio::test]
async fn a_count_held_too_long_loses_the_link_and_never_the_answer() {
    let scene = open(Scene::start().await).await;
    receive_link(&scene).await;
    let mut holders = Vec::new();
    for rows in ["login_failures", "persons"] {
        let holder = support::begin_as_owner(&scene.database, scene.scope).await;
        let held = format!("SELECT 1 FROM {rows} FOR UPDATE");
        holder.batch_execute(&held).await.expect("the rows");
        holders.push(holder);
    }
    let asking = tokio::spawn(ask(&scene, "bob@example.org"));
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &asking).await);
    for holder in holders {
        let held = holder.batch_execute("SELECT pg_sleep(0.2); COMMIT").await;
        held.expect("let go");
    }

    assert_eq!(asking.await.expect("an answer"), Ok(()));
    let links = "outbox_messages WHERE purpose = 'password_reset_link'";
    assert_eq!(count(&scene, links).await, 1, "that of ada");
}

#[tokio::test]
async fn each_role_holds_on_links_and_passwords_what_its_work_takes_and_no_more() {
    let scene = open(Scene::start().await).await;
    receive_link(&scene).await;
    let roles = [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE];
    let held = "SELECT concat_ws(' ', role, right_held, relname, string_agg(attname, ',' ORDER BY attname))
        FROM unnest($1::text[]) AS role,
             unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'REFERENCES']) AS right_held,
             pg_class AS held JOIN pg_attribute ON attrelid = held.oid AND attnum > 0
        WHERE has_column_privilege(role, attrelid, attnum, right_held)
          AND (relname IN ('password_resets', 'password_credentials')
               OR attname = 'first_factor_password_changed_at')
        GROUP BY role, right_held, relname
        UNION ALL
        SELECT concat_ws(' ', role, right_held, relname)
        FROM unnest($1::text[]) AS role, unnest(ARRAY['DELETE', 'TRUNCATE', 'TRIGGER']) AS right_held,
             pg_class WHERE relname IN ('password_resets', 'password_credentials')
          AND has_table_privilege(role, pg_class.oid, right_held)
        ORDER BY 1";
    let held = scene.superuser.query(held, &[&&roles[..]]).await;
    let held = held.expect("the rights");
    let held: Vec<String> = held.iter().map(|row| row.get(0)).collect();
    let password = "password_credentials changed_at,person_id,phc,realm_id,tenant_id";
    let link =
        "password_resets expires_at,password_changed_at,person_id,realm_id,tenant_id,token_digest";
    let date = "authorization_requests first_factor_password_changed_at";
    let expected = [
        format!("saffui_app INSERT {date}"),
        format!("saffui_app INSERT {password}"),
        format!("saffui_app INSERT {link}"),
        format!("saffui_app SELECT {date}"),
        format!("saffui_app SELECT {password}"),
        format!("saffui_app SELECT {link}"),
        format!("saffui_app UPDATE {date}"),
        "saffui_app UPDATE password_credentials changed_at,phc".to_owned(),
        format!("saffui_maintenance SELECT {date}"),
        "saffui_retention DELETE password_resets".to_owned(),
        format!("saffui_retention SELECT {date}"),
        "saffui_retention SELECT password_resets expires_at".to_owned(),
    ];
    assert_eq!(held, expected);

    let other = create_realm(&scene.app, "other").await;
    let node = connect_in(&scene.database, APP_ROLE, scene.scope).await;
    // The tenant stays the same: the realm is a wall of its own.
    for (scope, seen) in [(scene.scope, 1), (other, 0)] {
        let bound = format!("SET saffui.realm = '{}'", scope.realm().as_uuid());
        node.batch_execute(&bound).await.expect("a realm");
        let read = "SELECT count(*) FROM password_resets";
        let read = node.query_one(read, &[]).await.expect("a count");
        assert_eq!(read.get::<_, i64>(0), seen);
    }
}

/// The date of a password is weighed against every session: what writes one
/// is what creates a password with its person, and the two that date it past
/// them all.
#[test]
fn three_statements_write_a_password_and_no_other() {
    fn read_sources(directory: &Path, read: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(directory).expect("the sources") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                read_sources(&path, read);
            } else {
                let text = std::fs::read_to_string(&path).expect("a source");
                let name = path.file_name().expect("a name").to_string_lossy();
                read.push((name.into_owned(), text.split_whitespace().collect()));
            }
        }
    }
    let mut sources = Vec::new();
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    read_sources(&directory, &mut sources);
    let mut writers = Vec::new();
    // In constant SQL, or by the builder.
    for verb in "UPDATE INTO DELETEFROM ::into( ::table(".split(' ') {
        let write = format!("{verb}password_credentials");
        for (name, text) in &sources {
            writers.extend(text.matches(&write).map(|_| (name.as_str(), verb)));
        }
    }
    assert_eq!(
        writers,
        [
            ("resets.rs", "UPDATE"),
            ("resets.rs", "INTO"),
            ("persons.rs", "::into(")
        ]
    );
}

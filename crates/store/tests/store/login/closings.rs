//! What only Postgres holds of an account closed and reopened: what runs
//! beside either is before it, and ends with it, or after it, and is refused.

use std::time::Duration;

use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::directory::close::{disable_person, enable_person};
use saffui_core::directory::email::{confirm_email_code, send_email_code};
use saffui_core::error::ErrorCode::{
    CodeRejected, EmailCodeRejected, PasswordReplaced, PasswordResetLinkDead, SignInFailed,
    SignInLinkInvalid, StorageUnavailable,
};
use saffui_core::login::flow::finish_sign_in_with_code;
use saffui_core::login::session::SessionTicket;
use saffui_core::oidc::token::{TokenRequest, grant_token};
use saffui_core::secret::Secret;
use saffui_core::testkit::fixtures::{
    CodeFlow, allow_consented_code, create_administrator, read_first_factor,
};
use serde_json::{Value, json};

use super::enrollments::read_last_payload;
use super::links::{Browser, CALLBACK, PASSWORD, Refused, Scene, VERIFIER};
use super::resets::{NEXT, answers, count, open, plant, receive_link, reset, sign_in};
use crate::support;
use crate::support::locks::{ON_A_ROW, ON_A_TABLE, race_two_writers, wait_for_waiter};

const PERSON_ROW: &str = "SELECT 1 FROM persons WHERE username = 'ada' FOR NO KEY UPDATE";
const ACTIVE: &str = "sessions WHERE state = 'active'";
const OPEN: &str = "persons WHERE username = 'ada' AND enabled";
const CLOSE: &str = "UPDATE persons SET enabled = false WHERE username = 'ada'";

/// A realm that serves every way in, and an administrator who writes people.
async fn start() -> (Scene, AdminCaller) {
    let scene = open(Scene::start().await).await;
    let writes = [Capability::UserWrite, Capability::PasswordWrite];
    let token = create_administrator(&scene.app, "acme", scene.scope, "closer", &writes).await;
    let caller = authorize_admin_call(&scene.app, "acme", Some(&token), writes[0]).await;
    (scene, caller.expect("an administrator"))
}

/// Opens the account of `ada`, or closes it, waiting `patience` at most when
/// one is given.
async fn set_open(
    scene: &Scene,
    caller: &AdminCaller,
    opened: bool,
    patience: Option<Duration>,
) -> impl Future<Output = Refused<()>> + Send + use<> {
    let (mut app, caller) = (scene.app.clone(), caller.clone());
    if let Some(patience) = patience {
        app = support::wait_at_most(&app, &scene.database, patience).await;
    }
    let ada = scene.find_person("ada").await;
    Box::pin(async move {
        let done = if opened {
            enable_person(&app, &caller, ada, None).await
        } else {
            disable_person(&app, &caller, ada).await
        };
        done.map_err(|failure| failure.code)
    })
}

/// Signs `ada` in by the link of `token`, or by the password without one, each
/// from the page of its own.
fn start_sign_in(
    scene: &Scene,
    token: Option<&String>,
    (asked, page): (&Browser, &Browser),
) -> impl Future<Output = Refused<()>> + Send + use<> {
    let spent = token.map(|token| scene.spend(asked, token));
    let by_password = sign_in(scene, page, PASSWORD);
    async move {
        match spent {
            Some(spent) => spent.await.map(drop),
            None => by_password.await.map(drop),
        }
    }
}

async fn sign_in_now(scene: &Scene) -> SessionTicket {
    let signed_in = sign_in(scene, &scene.ask_page().await, PASSWORD).await;
    signed_in.expect("a session")
}

/// The sessions the last event of `kind` says ended, then those held.
async fn read_told(scene: &Scene, kind: &str) -> [Value; 2] {
    let told = read_last_payload(&scene.database, kind).await;
    ["ended_session_ids", "held_session_ids"].map(|named| told[named].clone())
}

/// A sign-in never waits for the person: judged while the account is open, it
/// is stopped just before it opens a session, and the account closes.
#[tokio::test]
async fn a_sign_in_judged_before_a_closing_opens_nothing_after_it() {
    for (by_link, held) in [(false, "known_browsers"), (true, "persons")] {
        let (scene, caller) = start().await;
        let (browser, token) = scene.ask_link().await;
        let page = scene.ask_page().await;
        let holder = support::begin_as_owner(&scene.database, scene.scope).await;
        let hold = format!("LOCK TABLE {held} IN EXCLUSIVE MODE");
        holder.batch_execute(&hold).await.expect("the table");
        let signing_in = start_sign_in(&scene, by_link.then_some(&token), (&browser, &page));
        let signing_in = tokio::spawn(signing_in);
        assert!(wait_for_waiter(&scene.observer, ON_A_TABLE, &signing_in).await);

        // The table a link stops on is the one a closing writes.
        if by_link {
            holder.batch_execute(CLOSE).await.expect("closed");
        } else {
            let closing = set_open(&scene, &caller, false, None).await;
            assert_eq!(closing.await, Ok(()));
        }
        holder.batch_execute("COMMIT").await.expect("let go");

        let refusal = if by_link {
            SignInLinkInvalid
        } else {
            SignInFailed
        };
        assert_eq!(signing_in.await.expect("an answer"), Err(refusal));
        assert_eq!(count(&scene, "sessions").await, 0, "by a link: {by_link}");
    }
}

/// The account closes, and reopens with another password on a clock that
/// does not move: what the one before began, and a link sent by a node ahead,
/// open nothing.
#[tokio::test]
async fn nothing_begun_before_another_password_is_set_signs_in_after_it() {
    let (scene, caller) = start().await;
    let ada = scene.find_person("ada").await;
    scene.clock.advance(Duration::from_mins(9));
    let (browser, token) = scene.ask_link().await;
    scene.clock.set_back(Duration::from_mins(9));
    let (page, next_page) = (scene.ask_page().await, scene.ask_page().await);
    let owed = read_first_factor(scene.app.storage.as_ref(), scene.scope, ada).await;
    let holder = support::begin_as_owner(&scene.database, scene.scope).await;
    let held = holder.batch_execute("LOCK TABLE known_browsers IN EXCLUSIVE MODE");
    held.await.expect("the browsers");
    let signing_in = tokio::spawn(sign_in(&scene, &page, PASSWORD));
    assert!(wait_for_waiter(&scene.observer, ON_A_TABLE, &signing_in).await);

    let closing = set_open(&scene, &caller, false, None).await;
    assert_eq!(closing.await, Ok(()));
    let next = Some(Secret::new(NEXT.as_bytes().to_vec()));
    let given = enable_person(&scene.app, &caller, ada, next).await;

    given.expect("reopened with another password");
    holder.batch_execute("COMMIT").await.expect("let go");
    let refused = signing_in.await.expect("an answer").err();
    assert_eq!(refused, Some(PasswordReplaced));
    let (app, scope) = (&scene.app, scene.scope);
    let owed = finish_sign_in_with_code(app, scope, owed, "123456", None, &[]).await;
    let owed = owed.err().map(|failure| failure.code);
    assert_eq!(owed, Some(PasswordReplaced));
    let by_link = scene.spend(&browser, &token).await;
    assert_eq!(by_link, Err(SignInLinkInvalid));
    assert_eq!(count(&scene, "sessions").await, 0);
    let theirs = sign_in(&scene, &next_page, NEXT).await;
    assert!(answers(&scene, &theirs.expect("a session")).await);
}

/// The closing waits for the person a sign-in holds: committed meanwhile, the
/// session is read by the closing, which names it and ends it, at once or as
/// soon as the answer of the sign-in, which writes it again, lets it go.
#[tokio::test]
async fn a_session_that_opens_as_an_account_closes_ends_with_it() {
    for by_link in [false, true] {
        let (scene, caller) = start().await;
        let (browser, token) = scene.ask_link().await;
        let page = scene.ask_page().await;
        let signing_in = start_sign_in(&scene, by_link.then_some(&token), (&browser, &page));
        let closing = set_open(&scene, &caller, false, None).await;

        let chain = "LOCK TABLE audit_events IN SHARE MODE";
        let raced = race_two_writers(&scene.database, chain, signing_in, closing).await;

        assert_eq!((raced.0, raced.2), (true, Ok(())), "by a link: {by_link}");
        let opened = "SELECT session_id FROM sessions";
        let opened = scene.superuser.query_one(opened, &[]).await;
        let opened: uuid::Uuid = opened.expect("the one that opened").get(0);
        let mut told = read_told(&scene, "person.disabled").await;
        told.sort_by_key(|named| named.as_array().map(Vec::len));
        assert_eq!(told, [json!([]), json!([opened])], "by a link: {by_link}");
        assert_eq!(count(&scene, ACTIVE).await, 0, "by a link: {by_link}");
    }
}

/// The closing waits for what is in progress. Past the wait, it is busy, and
/// changes nothing.
#[tokio::test]
async fn a_closed_account_keeps_no_session_whatever_was_in_progress() {
    let (scene, caller) = start().await;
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
    let (code, _) = allow_consented_code(&scene.app, &flow).await;
    let holder = support::begin_as_owner(&scene.database, scene.scope).await;
    let held = holder.batch_execute("SELECT 1 FROM consents FOR UPDATE");
    held.await.expect("the consent held");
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
        grant_token(&app, "acme", exchange).await.is_ok()
    });
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &exchanging).await);

    let written = count(&scene, "audit_events").await;
    let hurried = Some(Duration::from_millis(300));
    let hurried = set_open(&scene, &caller, false, hurried).await;
    assert_eq!(hurried.await, Err(StorageUnavailable), "its turn is held");
    assert_eq!(count(&scene, OPEN).await, 1);
    assert_eq!(count(&scene, "audit_events").await, written);

    let closing = tokio::spawn(set_open(&scene, &caller, false, None).await);
    let waited = wait_for_waiter(&scene.observer, &["advisory"], &closing).await;
    holder.batch_execute("COMMIT").await.expect("let go");
    assert!(exchanging.await.expect("an answer"), "it was first");
    assert_eq!(closing.await.expect("an answer"), Ok(()));
    assert_eq!(count(&scene, "sessions WHERE kind = 'offline'").await, 1);
    assert_eq!(count(&scene, ACTIVE).await, 0);
    assert!(waited, "the closing waits for its turn");
}

/// An answer holds a session: the account closes beside it, and names it.
#[tokio::test]
async fn closing_passes_a_held_session_then_ends_it_once_let_go() {
    let (scene, caller) = start().await;
    let held = sign_in_now(&scene).await;
    let mut answer = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let holding = answer.record_served_client(held.session, "portal", scene.app.now());
    holding.await.expect("the session held");

    let closing = tokio::spawn(set_open(&scene, &caller, false, None).await);

    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &closing).await);
    assert_eq!(count(&scene, OPEN).await, 0, "it committed");
    let told = read_told(&scene, "person.disabled").await;
    assert_eq!(told, [json!([]), json!([held.session])]);
    assert!(!answers(&scene, &held).await);
    answer.commit().await.expect("the answer completes");
    assert_eq!(closing.await.expect("an answer"), Ok(()));
    assert_eq!(count(&scene, ACTIVE).await, 0);
}

/// A session left as the account closed is held: the account stays closed
/// until it is let go, or as long as that takes too long.
#[tokio::test]
async fn reopening_waits_for_a_held_session_or_leaves_the_account_closed() {
    let (scene, caller) = start().await;
    let left = sign_in_now(&scene).await;
    plant(&scene, CLOSE).await;
    let mut answer = scene.app.storage.begin(scene.scope).await.expect("a unit");
    let holding = answer.record_served_client(left.session, "portal", scene.app.now());
    holding.await.expect("the session held");
    let written = count(&scene, "audit_events").await;
    let mailed = count(&scene, "outbox_messages").await;

    let patience = Duration::from_millis(300);
    let hurried = support::wait_at_most(&scene.app, &scene.database, patience).await;
    let ada = scene.find_person("ada").await;
    for next in [None, Some(Secret::new(NEXT.as_bytes().to_vec()))] {
        let refused = enable_person(&hurried, &caller, ada, next).await.err();
        let refused = refused.map(|failure| failure.code);
        assert_eq!(refused, Some(StorageUnavailable));
    }
    assert_eq!(count(&scene, "outbox_messages").await, mailed);
    let reopening = tokio::spawn(set_open(&scene, &caller, true, None).await);
    assert!(wait_for_waiter(&scene.observer, ON_A_ROW, &reopening).await);
    assert_eq!(count(&scene, OPEN).await, 0, "closed all along");
    assert_eq!(count(&scene, "audit_events").await, written);

    answer.commit().await.expect("a commit");
    assert_eq!(reopening.await.expect("an answer"), Ok(()));
    let told = read_told(&scene, "person.enabled").await;
    assert_eq!(told, [json!([left.session]), json!([])]);
    assert_eq!(count(&scene, OPEN).await, 1);
    assert_eq!(count(&scene, ACTIVE).await, 0);
    sign_in_now(&scene).await;
}

/// A password set by a link, a factor set up and an address proven, each
/// asked while the account was open: before the closing it is done, after it
/// refused, and leaves nothing.
#[tokio::test]
async fn nothing_asked_before_a_closing_is_done_after_it() {
    let born = [
        "audit_events WHERE kind = 'person.password_reset'",
        "totp_authenticators",
        "persons WHERE username = 'ada' AND email_verified",
    ];
    let refusals = [PasswordResetLinkDead, CodeRejected, EmailCodeRejected];
    for closed_first in [true, false] {
        for (asked, refusal) in refusals.into_iter().enumerate() {
            let (scene, caller) = start().await;
            let closing = set_open(&scene, &caller, false, None).await;
            let doing: std::pin::Pin<Box<dyn Future<Output = Refused<()>> + Send>> = match asked {
                0 => Box::pin(reset(&scene, &receive_link(&scene).await, NEXT)),
                1 => Box::pin(scene.begin_set_up().await),
                _ => {
                    plant(&scene, "UPDATE persons SET email_verified = false").await;
                    let owner = sign_in_now(&scene).await;
                    let sent = send_email_code(&scene.app, "acme", Some(&owner)).await;
                    sent.expect("a code");
                    let read = "SELECT substring(encode(sealed_content, 'escape')
                        from 'Your code is (.{8})') FROM outbox_messages";
                    let code = scene.superuser.query_one(read, &[]).await;
                    let (app, code): (_, String) = (scene.app.clone(), code.expect("one").get(0));
                    Box::pin(async move {
                        let proven = confirm_email_code(&app, "acme", Some(&owner), &code).await;
                        proven.map_err(|failure| failure.code)
                    })
                }
            };

            let (done, closed) = if closed_first {
                let raced = scene.race(PERSON_ROW, closing, doing).await;
                (raced.1, raced.0)
            } else {
                scene.race(PERSON_ROW, doing, closing).await
            };

            assert_eq!(closed, Ok(()), "{refusal:?}");
            let expected = if closed_first { Err(refusal) } else { Ok(()) };
            assert_eq!(done, expected, "closed first: {closed_first}");
            let left = count(&scene, born[asked]).await;
            assert_eq!(left, i64::from(!closed_first), "{refusal:?}");
            assert_eq!(count(&scene, ACTIVE).await, 0, "{refusal:?}");
        }
    }
}

/// Of two closings each writes its event, the second of no session. One that
/// crosses a reopening waits for it, or is waited for: the last of the two says
/// how the account stays.
#[tokio::test]
async fn closings_and_reopenings_at_once_come_one_after_the_other() {
    let (scene, caller) = start().await;
    let ended = sign_in_now(&scene).await;
    let holder = support::begin_as_owner(&scene.database, scene.scope).await;
    holder.batch_execute(PERSON_ROW).await.expect("the person");
    let first = tokio::spawn(set_open(&scene, &caller, false, None).await);
    assert!(scene.is_held(&first, 1).await);
    let second = tokio::spawn(set_open(&scene, &caller, false, None).await);
    assert!(wait_for_waiter(&scene.observer, &["advisory"], &second).await);
    holder.batch_execute("COMMIT").await.expect("let go");
    for closing in [first, second] {
        assert_eq!(closing.await.expect("an answer"), Ok(()));
    }
    let told = "SELECT string_agg(convert_from(envelope, 'UTF8')::jsonb
                    #>> '{payload,ended_session_ids}', ' ' ORDER BY seq)
                FROM audit_events WHERE kind = 'person.disabled'";
    let told = scene.superuser.query_one(told, &[]).await;
    let told: String = told.expect("two events").get(0);
    assert_eq!(told, format!("[\"{}\"] []", ended.session));

    for closed_last in [true, false] {
        let reopening = set_open(&scene, &caller, true, None).await;
        let closing = set_open(&scene, &caller, false, None).await;
        let raced = if closed_last {
            scene.race(PERSON_ROW, reopening, closing).await
        } else {
            scene.race(PERSON_ROW, closing, reopening).await
        };
        assert_eq!(raced, (Ok(()), Ok(())));
        assert_eq!(count(&scene, OPEN).await, i64::from(!closed_last));
        let reopened = set_open(&scene, &caller, true, None).await;
        assert_eq!(reopened.await, Ok(()));
    }
    let written = "audit_events WHERE kind IN ('person.disabled', 'person.enabled')";
    assert_eq!(
        count(&scene, written).await,
        7,
        "none as it was open already"
    );
}

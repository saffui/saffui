use std::collections::HashMap;
use std::time::Duration as Pause;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::opening::change_sign_in_link;
use super::rules::{digest_link, draw_link_token, end_link, read_link_token, write_link_url};
use super::send::send_sign_in_link;
use super::spend::finish_sign_in_by_link;
use crate::audit::EventKind;
use crate::authz::admin::AdminCaller;
use crate::authz::capability::Capability;
use crate::directory::Person;
use crate::directory::email::{Digested, digest_proof};
use crate::error::ErrorCode::{
    self, AuthorizationRequestExpired, SignInLinkClosed, SignInLinkInvalid, SignInLinkNotEnough,
    SignInLinkTooSoon, SignInLinksSpent, SignInRequestsTooFrequent,
};
use crate::events::{Channel, MailPurpose};
use crate::features::Features;
use crate::login::enroll::tests::{answers, use_session};
use crate::login::enroll::{describe_enrollment, remove_totp};
use crate::login::manage::tests::Journal;
use crate::login::session::{AuthenticationMethod, Session, SessionState, SessionTicket};
use crate::login::store::TotpAuthenticator;
use crate::login::throttle::{MAX_DAILY_SIGN_IN_LINKS_PER_ADDRESS, list_link_counters};
use crate::oidc::authorize::{Authorization, SignInAnswer, SignInStep, SignedInForRequest};
use crate::oidc::code::{FirstFactor, PendingAuthorization};
use crate::oidc::scenario::Scenario;
use crate::ports::delivery::{Mail, MailBody};
use crate::secret::Secret;
use crate::settings::{MailService, PublicOrigin};
use crate::tenancy::RealmName;
use crate::testkit::delivery::{RecordingMailer, find_unlisted_markup, run_unhurried_pass};
use crate::testkit::drive::complete;
use crate::testkit::fixtures::{create_person, serve_sign_in_links};
use crate::testkit::memory::{KeptSignInLink, State};

const ADA: &str = "ada@example.org";
const NOBODY: &str = "nobody@example.org";
const CALLER: &str = "2001:db8:1:2::7";

/// The browser that started a pending request.
type Browser = (Uuid, Secret);

/// What a refusal leaves as it was: the links, the counters, the mail that
/// waits, the sessions and the length of the chain.
type Written = (
    HashMap<(Uuid, Uuid), KeptSignInLink>,
    HashMap<(Uuid, Vec<u8>, OffsetDateTime), u32>,
    usize,
    HashMap<Uuid, Vec<Session>>,
    usize,
);

/// `acme` open to links on a node that serves them, and `ada`, whose address
/// is verified and who holds no factor.
struct Scene {
    scenario: Scenario,
    mailer: RecordingMailer,
    operator: AdminCaller,
}

impl Scene {
    fn start() -> Self {
        let mut scenario = Scenario::start();
        scenario.app.settings.mail = MailService::Served;
        scenario.app.features = serve_sign_in_links();
        let scene = Self {
            operator: scenario.name_operator(&[Capability::RealmWrite]),
            scenario,
            mailer: RecordingMailer::default(),
        };
        scene.change_ada(|ada| ada.email_verified = true);
        scene.open_realm(true);
        scene.scenario.storage.take_link_steps();
        scene
    }

    /// The scene, a browser that asked for a link and the secret mailed.
    fn start_with_link() -> (Self, Browser, String) {
        let scene = Self::start();
        let browser = scene.ask_page();
        let secret = scene.receive_link(&browser);
        (scene, browser, secret)
    }

    fn open_realm(&self, open: bool) {
        let changed = change_sign_in_link(&self.scenario.app, &self.operator, open);
        complete(changed).expect("a change");
    }

    fn touch<T>(&self, touch: impl FnOnce(&mut State) -> T) -> T {
        self.scenario.storage.touch_state(touch)
    }

    fn change_ada(&self, change: impl FnOnce(&mut Person)) {
        self.touch(|state| {
            let mut persons = state.persons.values_mut().flatten();
            let ada = persons.find(|person| person.username == "ada");
            change(ada.expect("ada"));
        });
    }

    fn change_request(&self, browser: &Browser, change: impl FnOnce(&mut PendingAuthorization)) {
        self.touch(|state| {
            let mut waiting = state.pending_authorizations.values_mut().flatten();
            let request = waiting.find(|pending| pending.id == browser.0);
            change(request.expect("the request"));
        });
    }

    /// A browser sent to sign in.
    fn ask_page(&self) -> Browser {
        let asked = self.scenario.ask_code("webapp", None, None, None);
        let Ok(Authorization::SignInRequired {
            request,
            browser_secret,
        }) = asked
        else {
            panic!("nobody is signed in: {asked:?}");
        };
        (request, browser_secret)
    }

    fn send(&self, browser: &Browser, typed: &str) -> Result<OffsetDateTime, ErrorCode> {
        let caller = Some(CALLER.parse().expect("an address"));
        let app = &self.scenario.app;
        let sent = send_sign_in_link(app, "acme", browser.0, &browser.1, caller, typed);
        complete(sent).map_err(|failure| failure.code)
    }

    /// What the relay hands over now, of all that waits.
    fn relay(&self) -> Vec<Mail> {
        let known = self.mailer.read_handed().len();
        let (app, storage) = (&self.scenario.app, self.scenario.storage.as_ref());
        complete(run_unhurried_pass(app, storage, Some(&self.mailer))).expect("a pass");
        self.mailer.read_handed().split_off(known)
    }

    /// The secret of the link mailed to `ada` at the ask of `browser`.
    fn receive_link(&self, browser: &Browser) -> String {
        self.send(browser, ADA).expect("a link sent");
        let mails = self.relay();
        let [mail] = &mails[..] else {
            panic!("one mail: {mails:?}");
        };
        assert_eq!(mail.to.as_str(), ADA);
        read_secret(mail, browser)
    }

    /// Uses a link, and says why it was refused, if it was.
    fn spend(&self, browser: &Browser, secret: &str) -> Result<(), ErrorCode> {
        self.spend_from(browser, secret, CALLER).map(|_| ())
    }

    fn spend_from(
        &self,
        browser: &Browser,
        secret: &str,
        caller: &str,
    ) -> Result<SignInStep, ErrorCode> {
        let presented = Secret::new(secret.as_bytes().to_vec());
        let spent = finish_sign_in_by_link(
            &self.scenario.app,
            "acme",
            browser.0,
            &browser.1,
            &presented,
            Some(caller.parse().expect("an address")),
        );
        complete(spent).map_err(|failure| failure.code)
    }

    fn finish(&self, browser: &Browser, secret: &str) -> SignedInForRequest {
        let step = self.spend_from(browser, secret, CALLER).expect("a sign-in");
        step.into_finished().expect("an answer")
    }

    /// Signs `ada` in by a link, from the ask to the ticket.
    fn sign_in(&self) -> SessionTicket {
        let browser = self.ask_page();
        let secret = self.receive_link(&browser);
        self.finish(&browser, &secret).ticket
    }

    fn read_link(&self, browser: &Browser) -> Option<KeptSignInLink> {
        let realm = self.scenario.scope.realm().as_uuid();
        self.touch(|state| state.sign_in_links.get(&(realm, browser.0)).cloned())
    }

    fn list_sessions(&self) -> Vec<Session> {
        self.touch(|state| state.sessions.values().flatten().cloned().collect())
    }

    fn read_written(&self) -> Written {
        self.touch(|state| {
            (
                state.sign_in_links.clone(),
                state.login_failures.clone(),
                state.outbox.len(),
                state.sessions.clone(),
                state.audit.values().map(Vec::len).sum(),
            )
        })
    }

    /// Writes that an address, or the realm, was sent `count` links today.
    fn fill_counter(&self, of_the_realm: bool, count: u32) {
        let (app, scope) = (&self.scenario.app, self.scenario.scope);
        let counters = list_link_counters(app, scope, ADA, app.now()).expect("the counters");
        let counter = if of_the_realm {
            counters.realm
        } else {
            counters.address
        };
        let bucket = (scope.realm().as_uuid(), counter, counters.window_start);
        self.touch(|state| state.login_failures.insert(bucket, count));
    }

    /// Writes a factor of `ada` where factors are kept, and nothing else.
    fn hold_factor(&self) -> impl FnOnce(&mut State) + Send + 'static + use<> {
        let (ada, now) = (self.scenario.find_ada(), self.scenario.app.now());
        let realm = self.scenario.scope.realm().as_uuid();
        move |state| {
            let held = TotpAuthenticator {
                person: ada,
                sealed_secret: vec![1],
                confirmed_at: Some(now),
                last_step: None,
                created_at: now,
            };
            state.totp.insert((realm, ada), held);
        }
    }
}

/// The secret in the link of a mail, whose address is that of the page.
fn read_secret(mail: &Mail, browser: &Browser) -> String {
    let page = "https://id.example.test/realms/acme/login/link";
    let link = format!("{page}?request={}#", browser.0);
    let (_, rest) = mail.body.text().split_once(&link).expect("the link");
    let secret = rest.split_whitespace().next().expect("the secret");
    secret.to_owned()
}

#[test]
fn a_link_signs_its_person_in_once_in_the_browser_that_asked() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let (scene, browser, secret) = Scene::start_with_link();
    let elsewhere = (browser.0, scene.ask_page().1);
    let written = scene.read_written();
    let refused = Err(AuthorizationRequestExpired);
    assert_eq!(scene.spend(&elsewhere, &secret), refused);
    assert_eq!(scene.read_written(), written, "nothing counted, nor spent");

    let finished = scene.finish(&browser, &secret);
    assert_eq!(finished.device_mark, None);
    let [session] = &scene.list_sessions()[..] else {
        panic!("one session");
    };
    assert_eq!(session.methods, [AuthenticationMethod::Email]);
    assert_eq!(session.person, scene.scenario.find_ada());
    let code = finished.response.read_parameter("code").expect("a code");
    let tokens = scene.scenario.exchange_as("webapp", code);
    let id_token = tokens.id_token.expect("an identity token");
    let claims = id_token.split('.').nth(1).expect("claims");
    let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
    let claims: serde_json::Value = serde_json::from_slice(&claims).expect("JSON");
    assert_eq!(claims["amr"], serde_json::json!(["email"]));
    assert_eq!(claims["acr"], "1");
    assert_eq!(scene.spend(&browser, &secret), refused);
}

#[test]
fn a_link_stops_ten_minutes_after_it_is_sent_or_with_its_request() {
    let scene = Scene::start();
    let asked_at = scene.scenario.app.now();
    let ten_minutes_later = asked_at + Duration::minutes(10);
    let long_after = asked_at + Duration::hours(1);
    assert_eq!(end_link(asked_at, long_after), ten_minutes_later);

    let browser = scene.ask_page();
    scene.scenario.clock.advance(Pause::from_secs(90));
    assert_eq!(scene.send(&browser, ADA), Ok(ten_minutes_later));
    let kept = scene.read_link(&browser).expect("the link");
    assert_eq!(kept.expires_at, ten_minutes_later, "with its request");
    let (mail, mail_ends) = scene.scenario.storage.list_outbox(Channel::Email).remove(0);
    assert_eq!(mail_ends, ten_minutes_later, "and its mail");
    assert_eq!(mail.purpose, Some(MailPurpose::SignInLink));
}

#[test]
fn the_secret_of_a_link_comes_after_the_hash_and_only_its_digest_is_kept() {
    let (scene, browser, mailed) = Scene::start_with_link();
    let app = &scene.scenario.app;
    let origin = PublicOrigin::parse("https://sign-in.example.test").expect("an origin");
    let realm = RealmName::parse("acme").expect("a name");
    let token = draw_link_token(app).expect("a secret");
    assert_eq!(format!("{token:?}"), "LinkToken(..)");
    let url = write_link_url(&origin, &realm, Uuid::nil(), &token);
    let (sent_to_servers, secret) = url.split_once('#').expect("a hash");
    let scope = scene.scenario.scope;
    let digest = |request| digest_link(app, scope, request, &token).expect("a digest");
    let digested = digest_proof(app, scope, Digested::Code, &[Uuid::nil()], secret);
    let as_code = digested.expect("a digest");
    assert!(![digest(Uuid::max()), as_code].contains(&digest(Uuid::nil())));
    let page = "https://sign-in.example.test/realms/acme/login/link";
    assert_eq!(sent_to_servers, format!("{page}?request={}", Uuid::nil()));
    let read = |written: &str| read_link_token(&Secret::new(written.as_bytes().to_vec())).is_some();
    assert!(secret.len() == 43 && read(secret) && read(&mailed));
    let (short, long) = (&secret[1..], format!("{secret}A"));
    let (padded, accented) = (format!("{short}="), format!("{}\u{e9}", &secret[2..]));
    for refused in ["", short, &long, &padded, &accented] {
        assert!(!read(refused), "{refused:?}");
    }

    let kept = scene.read_link(&browser).expect("the link").link_digest;
    let unkeyed = app.digester.sha256(mailed.as_bytes());
    assert!(kept.is_some_and(|digest| digest.len() == 32 && digest != unkeyed));
}

/// Who an address belongs to is read once everything is counted, and shows
/// nowhere but in the mail that leaves and in the count of the realm.
#[test]
fn an_address_of_nobody_is_answered_and_served_as_one_of_somebody() {
    let steps = ["standing", "count", "count", "count", "recipient", "keep"];
    let mut answered = Vec::new();
    for (case, typed) in [
        ("known", " ADA@Example.org "),
        ("unknown", NOBODY),
        ("unverified", ADA),
        ("disabled", ADA),
    ] {
        let scene = Scene::start();
        scene.change_ada(|ada| {
            ada.email_verified = case != "unverified";
            ada.enabled = case != "disabled";
        });
        let browser = scene.ask_page();

        answered.push(scene.send(&browser, typed).expect("the same answer"));

        let taken = scene.scenario.storage.take_link_steps();
        assert_eq!(taken, steps, "{case}");
        let known = case == "known";
        assert_eq!(scene.relay().len(), usize::from(known), "{case}");
        let kept = scene.read_link(&browser).expect("a link for anybody");
        let ada = scene.scenario.find_ada();
        assert_eq!(kept.person, known.then_some(ada), "{case}");
        let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
        let typed = typed.trim().to_lowercase();
        let counters = list_link_counters(app, scope, &typed, app.now()).expect("counters");
        let (_, counted, ..) = scene.read_written();
        let count = |digest: &[u8]| -> u32 {
            let of_it = counted.iter().filter(|((_, of, _), _)| of == digest);
            of_it.map(|(_, count)| count).sum()
        };
        assert_eq!(count(&counters.address), 1, "{case}");
        assert_eq!(count(&counters.realm), u32::from(known), "{case}");
        scene.scenario.clock.advance(Pause::from_mins(1));
        assert!(scene.send(&browser, &typed).is_ok());
        let taken = scene.scenario.storage.take_link_steps();
        assert_eq!(taken, steps, "{case}: a link asked again counts as much");
    }
    assert_eq!(answered, [answered[0]; 4]);
}

#[test]
fn a_realm_mailed_its_last_link_of_the_day_says_so_and_neither_to_whom_nor_what() {
    let scene = Scene::start();
    let journal = Journal::default();
    let _capture = tracing::subscriber::set_default(journal.clone());
    let lines = || std::mem::take(&mut *journal.0.lock().expect("the journal"));

    scene.fill_counter(true, 998);
    scene.receive_link(&scene.ask_page());
    assert_eq!(lines(), [""; 0], "one is left");
    let secret = scene.receive_link(&scene.ask_page());

    let said = lines();
    assert_eq!(said.len(), 1, "{said:?}");
    let realm = format!("realm={}", scene.scenario.scope.realm().as_uuid());
    assert!(said[0].contains(&realm) && said[0].contains("links=1000"));
    assert!(!said[0].contains(ADA) && !said[0].contains(&secret));
    assert_eq!(scene.send(&scene.ask_page(), ADA), Err(SignInLinksSpent));
}

#[test]
fn a_node_that_serves_no_link_and_what_is_none_ask_nothing_of_the_storage() {
    let (mut scene, browser, secret) = Scene::start_with_link();
    let units = scene.scenario.storage.count_units_of_work();
    let not_typed = scene.send(&browser, "no address");
    assert_eq!(not_typed, Err(ErrorCode::EmailInvalid));
    assert_eq!(scene.spend(&browser, "no-link"), Err(SignInLinkInvalid));
    scene.scenario.app.settings.mail = MailService::Off;
    assert_eq!(scene.send(&browser, ADA), Err(ErrorCode::MailUnavailable));
    scene.scenario.app.features = Features::default();
    assert_eq!(scene.send(&browser, ADA), Err(SignInLinkClosed));
    assert_eq!(scene.spend(&browser, &secret), Err(SignInLinkInvalid));
    assert_eq!(scene.scenario.storage.count_units_of_work(), units);
}

/// Everything judged on the first read: a refusal costs it, and takes no
/// place in any counter.
#[test]
fn a_link_refused_on_the_first_read_counts_nothing_and_writes_nothing() {
    for (case, refusal) in [
        ("closed", SignInLinkClosed),
        ("sent a moment ago", SignInLinkTooSoon),
        ("sent three", SignInLinkTooSoon),
        ("the address", SignInRequestsTooFrequent),
        ("the realm", SignInLinksSpent),
        ("another browser", AuthorizationRequestExpired),
        ("a password proven", AuthorizationRequestExpired),
        ("a consent due", AuthorizationRequestExpired),
        ("a link spent", AuthorizationRequestExpired),
    ] {
        let (scene, mut browser, _) = Scene::start_with_link();
        let clock = &scene.scenario.clock;
        clock.advance(Pause::from_mins(1));
        match case {
            "closed" => scene.open_realm(false),
            "sent a moment ago" => clock.set_back(Pause::from_secs(1)),
            "sent three" => {
                scene.receive_link(&browser);
                clock.advance(Pause::from_mins(1));
                scene.receive_link(&browser);
                clock.advance(Pause::from_mins(1));
            }
            "the address" => scene.fill_counter(false, MAX_DAILY_SIGN_IN_LINKS_PER_ADDRESS),
            "the realm" => scene.fill_counter(true, 1_000),
            "another browser" => browser.1 = Secret::new(vec![7; 32]),
            "a password proven" => scene.change_request(&browser, prove_password),
            "a consent due" => scene.change_request(&browser, owe_consent),
            _ => scene.touch(|state| {
                let links = state.sign_in_links.values_mut();
                links.for_each(|link| link.link_digest = None);
            }),
        }
        let written = scene.read_written();
        scene.scenario.storage.take_link_steps();

        assert_eq!(scene.send(&browser, ADA), Err(refusal), "{case}");

        let steps = scene.scenario.storage.take_link_steps();
        assert_eq!(steps, ["standing"], "{case}");
        assert_eq!(scene.read_written(), written, "{case}");
    }
}

fn prove_password(request: &mut PendingAuthorization) {
    request.first_factor = Some(FirstFactor {
        person: Uuid::nil(),
        password_changed_at: None,
    });
}

fn owe_consent(request: &mut PendingAuthorization) {
    request.consent_session = Some(Uuid::nil());
}

/// A request that went further belongs to the person it went further for.
#[test]
fn a_request_that_went_further_spends_no_link() {
    for step in [prove_password, owe_consent] {
        let (scene, browser, secret) = Scene::start_with_link();
        scene.change_request(&browser, step);
        let written = scene.read_written();
        assert_eq!(scene.spend(&browser, &secret), Err(SignInLinkInvalid));
        assert_eq!(scene.read_written(), written);
    }
}

#[test]
fn a_link_is_refused_once_its_person_is_not_who_it_was_mailed_to() {
    for case in ["another address", "not verified", "disabled", "gone"] {
        let (scene, browser, secret) = Scene::start_with_link();
        scene.change_ada(|ada| match case {
            "another address" => ada.email = Some("ada@example.net".to_owned()),
            "not verified" => ada.email_verified = false,
            "disabled" => ada.enabled = false,
            _ => ada.id = Uuid::nil(),
        });
        let used = scene.spend(&browser, &secret);
        assert_eq!(used, Err(SignInLinkInvalid), "{case}");
        let kept = scene.read_link(&browser).expect("the row");
        assert_eq!(kept.link_digest, None, "{case}: spent all the same");
        assert!(scene.list_sessions().is_empty(), "{case}");
    }
}

#[test]
fn a_realm_closed_takes_no_link_and_opened_again_takes_none_sent_before() {
    let (scene, browser, secret) = Scene::start_with_link();
    for (open, refusal) in [(false, SignInLinkClosed), (true, SignInLinkInvalid)] {
        scene.open_realm(open);
        let written = scene.read_written();
        assert_eq!(scene.spend(&browser, &secret), Err(refusal));
        assert_eq!(scene.read_written(), written, "nothing counted, nor spent");
    }
    scene.scenario.clock.advance(Pause::from_mins(1));
    let sent_since = scene.receive_link(&browser);
    scene.finish(&browser, &sent_since);
}

#[test]
fn a_person_who_holds_a_factor_is_refused_a_link_which_stays_spent() {
    let (scene, browser, secret) = Scene::start_with_link();
    scene.touch(scene.hold_factor());
    assert_eq!(scene.spend(&browser, &secret), Err(SignInLinkNotEnough));
    assert_eq!(scene.spend(&browser, &secret), Err(SignInLinkInvalid));
    assert!(scene.list_sessions().is_empty());
}

#[test]
fn a_wrong_link_counts_against_its_caller_and_leaves_the_right_one() {
    let (scene, browser, secret) = Scene::start_with_link();
    let wrong = "A".repeat(43);
    for _ in 0..30 {
        assert_eq!(scene.spend(&browser, &wrong), Err(SignInLinkInvalid));
    }
    let past_the_bound = scene.spend(&browser, &secret);
    assert_eq!(past_the_bound, Err(SignInRequestsTooFrequent));
    assert!(scene.spend_from(&browser, &secret, "192.0.2.9").is_ok());
    for (minutes, answer) in [(59, Err(SignInRequestsTooFrequent)), (1, Ok(()))] {
        scene.scenario.clock.advance(Pause::from_mins(minutes));
        let browser = scene.ask_page();
        let secret = scene.receive_link(&browser);
        assert_eq!(scene.spend(&browser, &secret), answer, "{minutes}");
    }
}

/// What happens between the opening of the session and the answer to its
/// request leaves no session that answered nothing.
#[test]
fn a_session_a_link_opened_ends_when_it_answers_nothing() {
    for (case, refusal) in [
        ("another tab took the request", AuthorizationRequestExpired),
        ("a factor was set up", AuthorizationRequestExpired),
        ("a factor is held", SignInLinkNotEnough),
        ("the realm was closed", AuthorizationRequestExpired),
    ] {
        let (scene, browser, secret) = Scene::start_with_link();
        let hold = scene.hold_factor();
        let between = move |state: &mut State| match case {
            "another tab took the request" => state.pending_authorizations.clear(),
            "the realm was closed" => state.sign_in_links_since.clear(),
            "a factor is held" => hold(state),
            _ => {
                hold(state);
                let sessions = state.sessions.values_mut().flatten();
                sessions.for_each(|session| session.state = SessionState::Ended);
            }
        };
        let storage = &scene.scenario.storage;
        storage.change_after_commit_recording(EventKind::SessionOpened, between);

        assert_eq!(scene.spend(&browser, &secret), Err(refusal), "{case}");

        let sessions = scene.list_sessions();
        assert_eq!(sessions.len(), 1, "{case}: it was opened");
        assert_eq!(sessions[0].state, SessionState::Ended, "{case}");
    }
}

#[test]
fn a_link_leaves_what_the_password_counts_as_it_was() {
    let scene = Scene::start();
    let (name, password) = ("ada", Secret::new(b"a guess".to_vec()));
    let guess = SignInAnswer::Password { name, password };
    let answered = scene.scenario.answer_on_the_page(&scene.ask_page(), guess);
    let refused = answered.expect_err("a refusal").code;
    assert_eq!(refused, ErrorCode::SignInFailed);
    let (_, guesses, ..) = scene.read_written();
    assert!(!guesses.is_empty());

    scene.sign_in();

    let (_, counted, ..) = scene.read_written();
    for (counter, count) in guesses {
        assert_eq!(counted.get(&counter), Some(&count), "no guess is forgotten");
    }
    assert!(scene.touch(|state| state.known_browsers.is_empty()));
}

/// Closed, a realm silences every session a link alone opened and what was
/// made from it; opened again it brings none back; and a node that serves no
/// link hears none, without spending their tokens.
#[test]
fn the_sessions_of_links_fall_silent_as_their_realm_closes_and_stay_so() {
    let mut scene = Scene::start();
    let mut before = use_session(&scene.scenario, scene.sign_in());
    let ticket = SessionTicket::parse(&before.ticket.write()).expect("a ticket");
    let is_let_set_up = |scene: &Scene| {
        let shown = describe_enrollment(&scene.scenario.app, "acme", Some(&ticket));
        complete(shown).is_ok()
    };
    scene.open_realm(true);
    assert!(answers(&scene.scenario, &mut before), "it was open already");
    assert!(is_let_set_up(&scene));

    // The node that opens the realm again is late on the one before.
    scene.open_realm(false);
    assert!(!answers(&scene.scenario, &mut before) && !is_let_set_up(&scene));
    scene.scenario.clock.set_back(Pause::from_secs(3));
    scene.open_realm(true);
    assert!(!answers(&scene.scenario, &mut before) && !is_let_set_up(&scene));

    let mut since = use_session(&scene.scenario, scene.sign_in());
    assert!(answers(&scene.scenario, &mut since), "on the late node too");
    let served = std::mem::take(&mut scene.scenario.app.features);
    assert!(!answers(&scene.scenario, &mut since));
    scene.scenario.app.features = served;
    assert!(answers(&scene.scenario, &mut since));
    assert!(!answers(&scene.scenario, &mut before));
}

#[test]
fn a_link_is_mailed_as_plain_text_in_the_language_of_its_person() {
    let en = [
        "Your link to sign in",
        "Someone asked on 2026-01-01 at 12:00:00 UTC to sign in to https://id.example.test ",
        "If someone else may read your mail, tell your administrator.",
    ];
    let fr = [
        "Votre lien de connexion",
        "Quelqu'un a demand\u{e9} le 2026-01-01 \u{e0} 12:00:00 UTC \u{e0} se connecter ",
        "pr\u{e9}venez votre administrateur.",
    ];
    for (locale, [subject, first, last]) in [("en", en), ("fr", fr)] {
        let scene = Scene::start();
        let realm = scene.scenario.scope.realm().as_uuid();
        let ada = (realm, scene.scenario.find_ada());
        let spoken = serde_json::Map::from_iter([("locale".to_owned(), locale.into())]);
        scene.touch(|state| state.attributes.insert(ada, spoken));
        let browser = scene.ask_page();
        scene.send(&browser, ADA).expect("a link sent");
        let mail = scene.relay().pop().expect("a mail");

        let secret = read_secret(&mail, &browser);
        assert_eq!(mail.subject, subject);
        let text = mail.body.text();
        assert!(text.starts_with(first), "{text}");
        assert!(text.trim_end().ends_with(last), "{text}");
        let MailBody::Alternative { html, .. } = &mail.body else {
            panic!("text and markup");
        };
        assert_eq!(find_unlisted_markup(html.as_str()), None);
        assert!(html.as_str().contains(&secret), "written as text");
        assert!(!format!("{mail:?}").contains(&secret));
    }
}

/// A request and its link as the rules leave them, in seconds since it began.
#[derive(Default)]
struct Told {
    /// Who the last link was mailed to and at which address, if anybody.
    to: Option<(usize, String)>,
    secrets: Vec<String>,
    sent: i64,
    spent: bool,
    taken: bool,
}

impl Told {
    fn judge_ask(&self, now: i64, mailed: usize) -> Result<(), ErrorCode> {
        let again = !self.secrets.is_empty();
        if self.taken || self.spent || now >= 600 {
            Err(AuthorizationRequestExpired)
        } else if again && (now < self.sent + 60 || self.secrets.len() == 3) {
            Err(SignInLinkTooSoon)
        } else if mailed == 2 {
            Err(SignInLinksSpent)
        } else {
            Ok(())
        }
    }

    /// Who the link signs in, `people` having these verified addresses.
    fn use_link(
        &mut self,
        (now, newest, held): (i64, bool, bool),
        people: &[Option<String>; 2],
    ) -> Result<usize, ErrorCode> {
        if self.taken || now >= 600 {
            return Err(AuthorizationRequestExpired);
        }
        let to = self.to.clone().filter(|_| newest && !self.spent);
        self.spent |= to.is_some();
        match to {
            Some((who, to)) if people[who].as_ref() == Some(&to) => {
                self.taken = who == 1 || !held;
                self.taken.then_some(who).ok_or(SignInLinkNotEnough)
            }
            _ => Err(SignInLinkInvalid),
        }
    }
}

/// Asks, uses of links, addresses changed and proven again, a factor set up
/// and taken away, in an order drawn from a fixed seed: every verdict, every
/// mail and every session is the one the rules of [`Told`] give.
#[test]
fn whatever_the_order_a_link_does_what_its_rules_say() {
    let mut drawn = 0x9e37_79b9_u64;
    let mut draw = |below: usize| {
        drawn = drawn.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        usize::try_from(drawn >> 40).expect("24 bits") % below
    };
    let mut met = std::collections::BTreeSet::new();
    for _ in 0..150 {
        let mut scene = Scene::start();
        scene.scenario.app.settings.sign_in_links_per_realm = 2;
        let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
        let bob = complete(create_person(app, scope, "bob", "a password")).id;
        let ids = [scene.scenario.find_ada(), bob];
        let mut people = [Some(ADA.to_owned()), None];
        let pages = [scene.ask_page(), scene.ask_page()];
        let mut requests = [Told::default(), Told::default()];
        let (started, mut mailed, mut held, mut live) = (app.now(), 0, false, [0_usize; 2]);
        for _ in 0..30 {
            let now = (app.now() - started).whole_seconds();
            let (at, who) = (draw(2), draw(3));
            let told = &mut requests[at];
            match draw(8) {
                0..=2 => {
                    let verified = people.get(who).cloned().flatten();
                    let typed = verified.as_deref().unwrap_or(NOBODY);
                    let expected = told.judge_ask(now, mailed);
                    let sent = scene.send(&pages[at], typed).map(|_| ());
                    assert_eq!(sent, expected);
                    let mails = scene.relay();
                    let count = usize::from(sent.is_ok() && verified.is_some());
                    assert_eq!(mails.len(), count);
                    mailed += count;
                    met.insert(format!("ask {sent:?}"));
                    if sent.is_ok() {
                        let secret = mails.first().map(|mail| read_secret(mail, &pages[at]));
                        told.secrets.push(secret.unwrap_or_default());
                        (told.to, told.sent) = (verified.map(|address| (who, address)), now);
                    }
                }
                3..=5 if !told.secrets.is_empty() => {
                    let elsewhere = (pages[at].0, Secret::new(pages[1 - at].1.expose().to_vec()));
                    let last = told.secrets.len() - 1;
                    let which = last.saturating_sub(who / 2);
                    let secret = told.secrets[which].clone();
                    let refused = Err(AuthorizationRequestExpired);
                    let secret = if secret.is_empty() {
                        "A".repeat(43)
                    } else {
                        secret
                    };
                    assert_eq!(scene.spend(&elsewhere, &secret), refused);
                    let expected = told.use_link((now, which == last, held), &people);
                    let used = scene.spend(&pages[at], &secret);
                    assert_eq!(used, expected.map(|who| live[who] += 1));
                    met.insert(format!("use {used:?}"));
                }
                6 => {
                    let who = who % 2;
                    let address = format!("{who}-{now}@example.net");
                    let verified = people[who].take().is_none();
                    scene.touch(|state| {
                        let mut persons = state.persons.values_mut().flatten();
                        let person = persons.find(|person| person.id == ids[who]);
                        let person = person.expect("a person");
                        person.email_verified = verified;
                        person.email = Some(address.clone());
                    });
                    people[who] = verified.then_some(address);
                }
                7 if held => {
                    complete(remove_totp(app, &scene.operator, ids[0])).expect("taken away");
                    scene.relay();
                    held = false;
                }
                7 => {
                    let ticket = scene.scenario.sign_in("openid").ticket;
                    scene.scenario.enroll_authenticator(&ticket);
                    scene.relay();
                    (held, live[0]) = (true, 0);
                }
                _ => {}
            }
            let pause = [1, 30, 60][draw(3)];
            scene.scenario.clock.advance(Pause::from_secs(pause));
            let mut sessions = scene.list_sessions();
            sessions.retain(|session| {
                session.methods == [AuthenticationMethod::Email]
                    && session.state == SessionState::Active
            });
            let of = |id| {
                sessions
                    .iter()
                    .filter(|session| session.person == id)
                    .count()
            };
            assert_eq!(ids.map(of), live);
        }
    }
    assert_eq!(met.len(), 8, "every verdict was met: {met:?}");
}

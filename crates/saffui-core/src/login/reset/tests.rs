use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration as Pause;

use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::ask::ask_password_reset;
use super::replace::{AdmittedReset, admit_password_reset, finish_password_reset};
use crate::authz::admin::AdminCaller;
use crate::authz::capability::Capability;
use crate::directory::Person;
use crate::directory::notice::tests::digest_mail;
use crate::directory::store::StoredPassword;
use crate::error::ErrorCode::{
    self, HashingBusy, PasswordMismatch, PasswordResetLinkDead, PasswordResetNotOffered,
    PasswordResetsTooFrequent, PasswordUnacceptable,
};
use crate::events::backchannel::deferred::write_deferred_notices;
use crate::events::{Channel, MailPurpose};
use crate::login::enroll::tests::{
    Proven, answers, is_revoked, open_muted_session, read_last_event, use_session,
};
use crate::login::fairness::HashingShares;
use crate::login::link::opening::change_sign_in_link;
use crate::login::manage::tests::Journal;
use crate::login::session::{
    AuthenticationMethod, PasswordProof, Session, SessionState, open_offline_session, open_session,
    open_session_from_mail, read_live_subject,
};
use crate::login::throttle::digest_realm_reset_counter;
use crate::oidc::scenario::{CALLBACK, PASSWORD, Scenario};
use crate::ports::delivery::{Mail, MailBody};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::settings::{MailService, PasswordResets};
use crate::tenancy::settings::{PasswordReset, change_password_reset};
use crate::testkit::delivery::{RecordingMailer, find_unlisted_markup, run_unhurried_pass};
use crate::testkit::drive::complete;
use crate::testkit::fixtures::{
    CodeFlow, create_person, create_realm, run_code_flow, serve_sign_in_links,
};
use crate::testkit::memory::{KeptResetLink, KeptSignInLink, State};

const ADA: &str = "ada@example.org";
const NOBODY: &str = "nobody@example.org";
const CALLER: &str = "2001:db8:1:2::7";
const NEXT: &str = "a horse with another battery";

/// What a refusal leaves as it was: the links, the passwords, the counters,
/// the mail that waits, the sessions and the length of the chain.
type Written = (
    HashMap<(Uuid, Vec<u8>), KeptResetLink>,
    HashMap<Uuid, StoredPassword>,
    HashMap<(Uuid, Vec<u8>, OffsetDateTime), u32>,
    usize,
    HashMap<Uuid, Vec<Session>>,
    usize,
);

type Admitted = Result<AdmittedReset, ErrorCode>;

/// `acme` open to new passwords on a node that is, and `ada`, whose address
/// is verified.
struct Scene {
    scenario: Scenario,
    mailer: RecordingMailer,
    operator: AdminCaller,
}

impl Scene {
    fn start() -> Self {
        let mut scenario = Scenario::start();
        scenario.app.settings.mail = MailService::Served;
        scenario.app.settings.password_resets = PasswordResets::Open;
        let scene = Self {
            operator: scenario.name_operator(&[Capability::RealmWrite]),
            scenario,
            mailer: RecordingMailer::default(),
        };
        scene.change_ada(|ada| ada.email_verified = true);
        scene.open_realm(true);
        scene
    }

    fn open_realm(&self, open: bool) {
        let wanted = PasswordReset { open };
        let changed = change_password_reset(&self.scenario.app, &self.operator, wanted);
        complete(changed).expect("a change");
    }

    fn begin(&self) -> Box<dyn UnitOfWork> {
        let begun = self.scenario.app.storage.begin(self.scenario.scope);
        complete(begun).expect("a unit of work")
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

    fn ask(&self, typed: &str) -> Result<(), ErrorCode> {
        self.ask_from(Some(CALLER), typed)
    }

    fn ask_from(&self, caller: Option<&str>, typed: &str) -> Result<(), ErrorCode> {
        let caller = caller.map(|caller| caller.parse().expect("an address"));
        let typed = Secret::new(typed.as_bytes().to_vec());
        let asked = ask_password_reset(&self.scenario.app, "acme", caller, &typed);
        complete(asked).map_err(|failure| failure.code)
    }

    /// What the relay hands over now, of all that waits.
    fn relay(&self) -> Vec<Mail> {
        let known = self.mailer.read_handed().len();
        let (app, storage) = (&self.scenario.app, self.scenario.storage.as_ref());
        complete(run_unhurried_pass(app, storage, Some(&self.mailer))).expect("a pass");
        self.mailer.read_handed().split_off(known)
    }

    /// The secret of a link mailed to `ada` at the ask of anybody, once what
    /// told them of their factors left.
    fn receive_link(&self) -> String {
        self.relay();
        self.ask(ADA).expect("a link asked for");
        let mails = self.relay();
        assert_eq!(mails.len(), 1, "{mails:?}");
        assert_eq!(mails[0].to.as_str(), ADA);
        read_secret(&mails[0])
    }

    fn admit(&self, secret: &str, typed: &str, again: &str) -> Admitted {
        self.admit_in("acme", secret, typed, again)
    }

    fn admit_in(&self, realm: &str, secret: &str, typed: &str, again: &str) -> Admitted {
        let read = |written: &str| Secret::new(written.as_bytes().to_vec());
        let caller = Some(CALLER.parse().expect("an address"));
        let app = &self.scenario.app;
        let (secret, again) = (read(secret), read(again));
        let admitted = admit_password_reset(app, realm, caller, &secret, read(typed), &again);
        complete(admitted).map_err(|failure| failure.code)
    }

    /// Sets the password `typed` by a link, and says why it was refused.
    fn reset(&self, secret: &str, typed: &str) -> Result<(), ErrorCode> {
        let admitted = self.admit(secret, typed, typed)?;
        self.finish(admitted)
    }

    fn finish(&self, admitted: AdmittedReset) -> Result<(), ErrorCode> {
        let finished = finish_password_reset(&self.scenario.app, admitted);
        complete(finished).map_err(|failure| failure.code)
    }

    fn read_written(&self) -> Written {
        self.touch(|state| {
            (
                state.reset_links.clone(),
                state.passwords.clone(),
                state.login_failures.clone(),
                state.outbox.len(),
                state.sessions.clone(),
                state.audit.values().map(Vec::len).sum(),
            )
        })
    }

    /// Writes a link to sign in sent to `ada` at `sent_at`.
    fn write_sent_link(&self, sent_at: OffsetDateTime) {
        let link = KeptSignInLink {
            person: Some(self.scenario.find_ada()),
            link_digest: None,
            address_digest: vec![1; 32],
            sends: 1,
            sent_at,
            expires_at: sent_at + Duration::minutes(10),
        };
        let request = crate::ids::mint_id(&self.scenario.app).expect("an identifier");
        let place = (self.scenario.scope.realm().as_uuid(), request);
        self.touch(|state| state.sign_in_links.insert(place, link));
    }

    fn count_resets(&self) -> usize {
        let kinds = self.scenario.read_event_kinds();
        let resets = kinds.iter().filter(|kind| *kind == "person.password_reset");
        resets.count()
    }

    /// Writes that the realm was mailed `count` links an hour ago.
    fn fill_day(&self, count: u32) {
        let (app, scope) = (&self.scenario.app, self.scenario.scope);
        let counter = digest_realm_reset_counter(app, scope).expect("a counter");
        let bucket = app.now() - Duration::hours(1);
        let key = (scope.realm().as_uuid(), counter, bucket);
        self.touch(|state| state.login_failures.insert(key, count));
    }
}

/// The secret in the link of a mail, whose address is that of the page.
fn read_secret(mail: &Mail) -> String {
    let page = "https://id.example.test/realms/acme/password/reset#";
    let (_, rest) = mail.body.text().split_once(page).expect("the link");
    String::from(rest.split_whitespace().next().expect("the secret"))
}

#[test]
fn a_link_sets_a_new_password_once_and_signs_nobody_in() {
    let scene = Scene::start();
    let (secret, sibling) = (scene.receive_link(), scene.receive_link());
    let (links, before, ..) = scene.read_written();
    let ada = scene.scenario.find_ada();
    assert_eq!(links.len(), 2, "one asked for again leaves the other");
    scene.scenario.clock.advance(Pause::from_mins(30));
    scene.scenario.clock.set_back(Pause::from_secs(1));

    assert_eq!(scene.reset(&secret, NEXT), Ok(()));

    let (links, after, _, _, sessions, _) = scene.read_written();
    assert_eq!(links.len(), 2, "retention alone removes one");
    assert!(sessions.values().all(Vec::is_empty), "nobody is signed in");
    let dates = [before, after].map(|passwords| passwords[&ada].changed_at);
    assert_eq!(dates[1], scene.scenario.app.now());
    assert!(dates[0] < dates[1]);
    for dead in [&secret, &sibling] {
        let written = scene.read_written();
        assert_eq!(scene.reset(dead, PASSWORD), Err(PasswordResetLinkDead));
        assert_eq!(scene.read_written(), written);
    }
    assert_eq!(scene.count_resets(), 1);
    let mails = scene.relay();
    assert_eq!(mails.len(), 1, "{mails:?}");
    let told = (mails[0].to.as_str(), mails[0].subject.as_str());
    assert_eq!(told, (ADA, "Your password was changed"));
}

/// Dead for one reason or another, a link is answered alike and writes
/// nothing; no link gives a password to who has none.
#[test]
fn a_link_that_is_dead_says_so_and_nothing_is_written() {
    for case in [
        "expired", "realm", "disabled", "unproven", "unset", "unknown", "cut", "accented",
    ] {
        let scene = Scene::start();
        let app = &scene.scenario.app;
        let mut secret = scene.receive_link();
        let mut realm = "acme";
        match case {
            "expired" => scene.scenario.clock.advance(Pause::from_mins(30)),
            "realm" => {
                let other = complete(create_realm(app, "other"));
                let open = json!({ "password_reset": { "open": true } });
                scene.touch(|state| state.realm_settings.insert(other.realm().as_uuid(), open));
                realm = "other";
            }
            "disabled" => scene.change_ada(|ada| ada.enabled = false),
            "unproven" => scene.change_ada(|ada| ada.email_verified = false),
            "unset" => {
                let ada = scene.scenario.find_ada();
                scene.touch(|state| state.passwords.remove(&ada));
            }
            "unknown" => secret = "A".repeat(43),
            "cut" => secret.truncate(42),
            _ => secret = format!("{}\u{e9}", &secret[2..]),
        }
        let written = scene.read_written();
        let refused = scene.admit_in(realm, &secret, NEXT, NEXT).err();
        assert_eq!(refused, Some(PasswordResetLinkDead), "{case}");
        assert_eq!(scene.read_written(), written, "{case}");
    }
}

#[test]
fn a_link_that_died_while_its_password_was_hashed_sets_none() {
    for change in [
        |scene: &Scene| scene.change_ada(|ada| ada.enabled = false),
        |scene: &Scene| scene.change_ada(|ada| ada.email_verified = false),
        |scene: &Scene| scene.scenario.clock.advance(Pause::from_mins(30)),
    ] {
        let scene = Scene::start();
        let secret = scene.receive_link();
        let admitted = scene.admit(&secret, NEXT, NEXT).expect("admitted");
        change(&scene);
        let written = scene.read_written();
        assert_eq!(scene.finish(admitted), Err(PasswordResetLinkDead));
        assert_eq!(scene.read_written(), written);
    }
}

#[test]
fn a_refusal_of_what_was_typed_or_of_the_node_leaves_the_link_as_it_was() {
    let mut scene = Scene::start();
    let secret = scene.receive_link();
    let written = scene.read_written();
    let units = scene.scenario.storage.count_units_of_work();
    for (typed, again, refusal) in [
        (NEXT, "another", PasswordMismatch),
        (NEXT, "", PasswordMismatch),
        ("short", "short", PasswordUnacceptable),
    ] {
        assert_eq!(scene.admit(&secret, typed, again).err(), Some(refusal));
    }
    scene.scenario.app.settings.mail = MailService::Off;
    let refused = scene.admit(&secret, NEXT, NEXT).err();
    assert_eq!(refused, Some(ErrorCode::MailUnavailable));
    scene.scenario.app.settings.mail = MailService::Served;
    assert_eq!(scene.scenario.storage.count_units_of_work(), units);

    // One place for the network of the caller, four workers in all.
    let first = scene.admit(&secret, NEXT, NEXT).expect("admitted");
    assert_eq!(scene.admit(&secret, NEXT, NEXT).err(), Some(HashingBusy));
    drop(first);
    scene.open_realm(false);
    let refused = scene.admit(&secret, NEXT, NEXT).err();
    assert_eq!(refused, Some(PasswordResetNotOffered));
    scene.open_realm(true);
    let (links, passwords, counted, mail, ..) = scene.read_written();
    assert_eq!((links, passwords), (written.0, written.1));
    assert_eq!((counted, mail), (written.2, written.3));

    assert_eq!(scene.reset(&secret, NEXT), Ok(()));
}

#[test]
fn each_bound_refuses_one_past_it_whoever_has_the_address() {
    let (v4, same_64) = ("192.0.2.7", "2001:db8:1:2::8");
    // Three callers of one /48, ten each, a fresh address each time.
    let scene = Scene::start();
    let fresh = |at: usize| format!("person-{at}@example.org");
    for at in 0..30 {
        let caller = format!("2001:db8:1:{}::7", 2 + at / 10);
        assert_eq!(scene.ask_from(Some(&caller), &fresh(at)), Ok(()));
        if at == 9 {
            for refused in [CALLER, same_64] {
                let asked = scene.ask_from(Some(refused), ADA);
                assert_eq!(asked, Err(PasswordResetsTooFrequent));
            }
        }
    }
    let another = scene.ask_from(Some("2001:db8:1:9::7"), ADA);
    assert_eq!(another, Err(PasswordResetsTooFrequent), "the /48");

    // An IPv4 has no /48, and a caller unknown is not counted. Nobody is
    // looked up before what is counted, nor past a bound.
    scene.scenario.storage.take_link_steps();
    let steps = ["count", "count", "recipient", "keep"];
    for (caller, typed, taken) in [(Some(v4), ADA, &steps[..]), (None, NOBODY, &steps[1..])] {
        assert_eq!(scene.ask_from(caller, typed), Ok(()));
        assert_eq!(scene.scenario.storage.take_link_steps(), taken);
    }
    for at in 1..10 {
        assert_eq!(scene.ask_from(Some(v4), &fresh(at + 40)), Ok(()));
    }
    scene.scenario.storage.take_link_steps();
    let asked = scene.ask_from(Some(v4), ADA);
    assert_eq!(asked, Err(PasswordResetsTooFrequent));
    assert_eq!(scene.scenario.storage.take_link_steps(), ["count"]);

    for typed in [ADA, NOBODY] {
        let scene = Scene::start();
        for _ in 0..10 {
            assert_eq!(scene.ask_from(None, typed), Ok(()));
        }
        let mailed = scene.relay().len();
        assert_eq!(mailed, if typed == ADA { 10 } else { 0 });
        let refused = Err(PasswordResetsTooFrequent);
        // The last is refused for the ten before it: they counted.
        for typed in [typed; 10].into_iter().chain([fresh(0).as_str()]) {
            assert_eq!(scene.ask_from(Some(v4), typed), refused, "{typed}");
        }
        assert_eq!(scene.relay().len(), 0);
        scene.scenario.clock.advance(Pause::from_hours(23));
        assert_eq!(scene.ask_from(None, typed), refused, "{typed}");
        scene.scenario.clock.advance(Pause::from_hours(2));
        assert_eq!(scene.ask_from(None, typed), Ok(()), "a day later");
    }
}

/// The page never says that the realm was mailed all it may be: the journal
/// does, for each link that is not, and names nobody.
#[test]
fn a_realm_mailed_all_it_may_be_answers_the_same_and_the_journal_says_so() {
    let mut scene = Scene::start();
    scene.scenario.app.settings.password_resets_per_realm = 50;
    let journal = Journal::default();
    let _capture = tracing::subscriber::set_default(journal.clone());
    let lines = || std::mem::take(&mut *journal.0.lock().expect("the journal"));

    scene.fill_day(48);
    scene.receive_link();
    scene.receive_link();
    assert_eq!(scene.ask(NOBODY), Ok(()));
    assert_eq!(lines(), [""; 0], "fifty of them");
    for busy in [false, true] {
        scene.touch(|state| state.reset_links_busy = busy);
        assert_eq!(scene.ask(ADA), Ok(()));
        let mailed = scene.relay().len();
        assert_eq!(mailed, 0, "past the last one, or held too long");
        let said = lines();
        assert_eq!(said.len(), 1, "{said:?}");
        let realm = format!("realm={}", scene.scenario.scope.realm().as_uuid());
        for part in [&realm, "links=50", "not mailed"] {
            assert!(said[0].contains(part), "{said:?}");
        }
        assert!(!said[0].contains(ADA), "{said:?}");
    }
}

/// Closed, the node or the realm refuses every address alike before anything
/// is counted, and a link already mailed waits for them.
#[test]
fn a_node_or_a_realm_that_is_closed_offers_nothing_and_counts_nothing() {
    let mut scene = Scene::start();
    let secret = scene.receive_link();
    let refuses_all = |scene: &Scene, refusal: ErrorCode| {
        for typed in [ADA, NOBODY] {
            assert_eq!(scene.ask(typed), Err(refusal));
        }
        assert_eq!(scene.admit(&secret, NEXT, NEXT).err(), Some(refusal));
    };
    scene.open_realm(false);
    let written = scene.read_written();
    refuses_all(&scene, PasswordResetNotOffered);
    let unreadable = json!({ "password_reset": { "open": true }, "max_persons": "many" });
    let realm = scene.scenario.scope.realm().as_uuid();
    scene.touch(|state| state.realm_settings.insert(realm, unreadable));
    refuses_all(&scene, PasswordResetNotOffered);
    assert_eq!(scene.read_written(), written);

    let open = json!({ "password_reset": { "open": true } });
    scene.touch(|state| state.realm_settings.insert(realm, open));
    let units = scene.scenario.storage.count_units_of_work();
    let written = scene.read_written();
    assert_eq!(scene.ask("no address"), Err(ErrorCode::EmailInvalid));
    scene.scenario.app.settings.mail = MailService::Off;
    refuses_all(&scene, ErrorCode::MailUnavailable);
    scene.scenario.app.settings.password_resets = PasswordResets::Closed;
    refuses_all(&scene, PasswordResetNotOffered);
    assert_eq!(scene.scenario.storage.count_units_of_work(), units);
    assert_eq!(scene.read_written(), written);
}

/// Whatever proved them, on whatever device: the browsers, what works away
/// from them, and one another request holds. A neighbour keeps theirs.
#[test]
fn a_new_password_ends_every_session_of_its_person_and_tells_their_clients() {
    let scene = Scene::start();
    let scenario = &scene.scenario;
    scenario.register_posted("posted", "https://partner.saffui.github.io/bc", None);
    let app = &scenario.app;
    complete(create_person(app, scenario.scope, "bob", "a password"));
    let neighbour = complete(run_code_flow(
        app,
        CodeFlow {
            realm: "acme",
            client_id: "webapp",
            client_secret: None,
            redirect_uri: CALLBACK,
            scope: "openid",
            username: "bob",
            password: "a password",
        },
    ));
    let mut proven: Vec<Proven> = Vec::new();
    proven.push(use_session(scenario, scenario.sign_in("openid").ticket));
    let typed_secret = scenario.enroll_authenticator(&proven[0].ticket);
    proven.push(use_session(
        scenario,
        scenario.sign_in_with_code(&typed_secret),
    ));
    let codes = scenario.draw_recovery_codes(&proven[1].ticket);
    let by_a_code = scenario.sign_in_with_recovery_code(&codes[0]);
    proven.push(use_session(scenario, by_a_code.expect("a sign-in")));
    let muted = open_muted_session(scenario, AuthenticationMethod::Email);
    for last in &proven[1..] {
        scenario.grant_in_session("posted", "openid", None, &last.ticket);
    }
    let held = proven[2].ticket.session;
    let secret = scene.receive_link();
    let (ada, (.., sessions, _)) = (scenario.find_ada(), scene.read_written());
    let live = sessions.values().flatten().filter(|session| {
        session.person == ada && session.state == SessionState::Active && session.id != held
    });
    let mut expected: Vec<Uuid> = live.map(|session| session.id).collect();
    expected.sort_unstable();
    let opened = [
        proven[1].ticket.session,
        proven[1].offline,
        proven[2].offline,
        muted,
    ];
    assert!(opened.iter().all(|opened| expected.contains(opened)));
    scenario.storage.hold_session(held);

    assert_eq!(scene.reset(&secret, NEXT), Ok(()));

    let told = read_last_event(scenario, "person.password_reset");
    let last = scenario.read_event_kinds().pop();
    assert_eq!(last.as_deref(), Some("person.password_reset"));
    let payload = &told["payload"];
    let named = |member: &str| -> Vec<Uuid> {
        let named = payload[member].as_array().expect("a list").iter();
        let named = named.map(|id| id.as_str().expect("a text").parse().expect("an identifier"));
        named.collect()
    };
    let mut ended = named("ended_session_ids");
    ended.sort_unstable();
    assert_eq!(ended, expected);
    let waiting = scenario.storage.list_outbox(Channel::Email);
    let said = json!({
        "person_id": ada.to_string(),
        "ended_session_ids": payload["ended_session_ids"],
        "sessions_ended": expected.len(),
        "sessions_held": 1,
        "held_session_ids": [held],
        "backchannel_notices_queued": 1,
        "backchannel_clients_untold": 0,
        "backchannel_notices_deferred": 0,
        "notice_queued": true,
        "notice_digest": digest_mail(waiting[0].0.id),
    });
    assert_eq!(payload, &said, "no count of tokens, revoked after this");
    assert_eq!(scenario.read_notices().len(), 1);
    let written = write_deferred_notices(app, scenario.storage.as_ref());
    complete(written).expect("a round");
    assert_eq!(scenario.read_notices().len(), 2, "and the one held");
    for proven in &mut proven {
        assert!(!answers(scenario, proven));
        assert!(is_revoked(scenario, &proven.refresh_token));
    }
    assert_eq!(scenario.storage.count_active_sessions(ada), 0);
    assert!(scenario.is_token_active(&neighbour.tokens.access_token));
    let text = told.to_string();
    assert!(!text.contains(&secret) && !text.contains(NEXT) && !text.contains(ADA));
}

#[test]
fn both_mails_are_plain_text_in_the_language_of_their_person() {
    let en = [
        "Set a new password",
        "Someone asked on 2026-01-01 at 12:00:00 UTC to set a new password on https://id.example.test ",
        "tell your administrator.",
        "Your password was changed",
        "The password of your account on id.example.test was changed on 2026-01-01 at 12:00:00 UTC,",
    ];
    let fr = [
        "Choisir un nouveau mot de passe",
        "Quelqu'un a demand\u{e9} le 2026-01-01 \u{e0} 12:00:00 UTC un nouveau mot de passe sur ",
        "pr\u{e9}venez votre administrateur.",
        "Votre mot de passe a \u{e9}t\u{e9} chang\u{e9}",
        "Le mot de passe de votre compte sur id.example.test a \u{e9}t\u{e9} chang\u{e9} le ",
    ];
    for (locale, [subject, first, last, told, happened]) in [("en", en), ("fr", fr)] {
        let scene = Scene::start();
        let realm = scene.scenario.scope.realm().as_uuid();
        let ada = (realm, scene.scenario.find_ada());
        let spoken = serde_json::Map::from_iter([("locale".to_owned(), locale.into())]);
        scene.touch(|state| state.attributes.insert(ada, spoken));
        scene.ask(ADA).expect("a link asked for");
        let mail = scene.relay().pop().expect("a mail");
        let secret = read_secret(&mail);
        assert_eq!(scene.reset(&secret, NEXT), Ok(()));
        let notice = scene.relay().pop().expect("a mail");

        for (mail, subject, first) in [(&mail, subject, first), (&notice, told, happened)] {
            assert_eq!(mail.subject, subject);
            let text = mail.body.text();
            assert!(text.starts_with(first), "{text}");
            assert!(text.trim_end().ends_with(last), "{text}");
            let MailBody::Alternative { html, .. } = &mail.body else {
                panic!("text and markup");
            };
            assert_eq!(find_unlisted_markup(html.as_str()), None);
        }
        assert!(!notice.body.text().contains(&secret));
        assert!(!format!("{mail:?}").contains(&secret));
    }
}

#[test]
fn the_digest_of_a_link_is_kept_and_never_its_secret() {
    let scene = Scene::start();
    let app = &scene.scenario.app;
    scene.ask(ADA).expect("a link asked for");
    let waiting = scene.scenario.storage.list_outbox(Channel::Email);
    let lives: Vec<_> = waiting
        .iter()
        .map(|(mail, _)| (mail.purpose, mail.lifetime))
        .collect();
    let link = Some(MailPurpose::PasswordResetLink);
    assert_eq!(
        lives,
        [(link, Duration::minutes(30))],
        "as long as its link"
    );
    let secret = read_secret(&scene.relay().pop().expect("a mail"));
    let (links, ..) = scene.read_written();
    let [((_, kept), link)] = &links.iter().collect::<Vec<_>>()[..] else {
        panic!("one link");
    };
    assert_eq!(kept[..], app.digester.sha256(secret.as_bytes())[..]);
    assert_eq!(link.expires_at, app.now() + Duration::minutes(30));
}

/// What was read before a password was replaced, and is written after.
enum UnderWay {
    SignIn(PasswordProof),
    LinkUsed(OffsetDateTime),
    Offline(Session),
    Reset(AdmittedReset),
}

/// A realm whose nodes disagree by a hundred seconds, its passwords counted
/// from nought: each step under way, each link and each session is kept with
/// the password it was begun under.
struct Told {
    scene: Scene,
    ada: Uuid,
    links_since: OffsetDateTime,
    now: usize,
    under_way: Vec<(UnderWay, usize)>,
    links: Vec<(String, usize)>,
    sessions: Vec<(Uuid, usize)>,
    met: BTreeSet<String>,
}

impl Told {
    fn begin(met: BTreeSet<String>) -> Self {
        let mut scene = Scene::start();
        scene.scenario.app.hashing_shares = Arc::new(HashingShares::new(100));
        scene.scenario.app.features = serve_sign_in_links();
        let opened = change_sign_in_link(&scene.scenario.app, &scene.operator, true);
        complete(opened).expect("a realm open to links");
        let since = complete(scene.begin().read_sign_in_links_since());
        Self {
            ada: scene.scenario.find_ada(),
            links_since: since.expect("a read").expect("an instant"),
            scene,
            now: 0,
            under_way: Vec::new(),
            links: Vec::new(),
            sessions: Vec::new(),
            met,
        }
    }

    fn answers(&self, session: Uuid) -> bool {
        let mut work = self.scene.begin();
        let live = read_live_subject(&self.scene.scenario.app, work.as_mut(), session);
        complete(live).expect("a read").is_some()
    }

    fn read_password_date(&self) -> OffsetDateTime {
        self.scene
            .touch(|state| state.passwords[&self.ada].changed_at)
    }

    /// Reads what the next step of a use case is judged by, and stops there.
    fn start_one(&mut self, which: usize, drawn: usize) {
        let now = self.now;
        match which {
            0 => {
                let proof = PasswordProof::of_password_set_at(self.read_password_date());
                self.under_way.push((UnderWay::SignIn(proof), now));
            }
            1 => {
                let mailed = self.scene.scenario.app.now();
                self.scene.write_sent_link(mailed);
                self.under_way.push((UnderWay::LinkUsed(mailed), now));
            }
            2 if !self.sessions.is_empty() => {
                let (id, of) = self.sessions[drawn % self.sessions.len()];
                if self.answers(id) {
                    let read = complete(self.scene.begin().read_session(id));
                    let from = read.expect("a read").expect("the session").session;
                    self.under_way.push((UnderWay::Offline(from), of));
                }
            }
            3 if self.links.len() < 9 => self.links.push((self.scene.receive_link(), now)),
            4 if !self.links.is_empty() => {
                let (secret, of) = &self.links[drawn % self.links.len()];
                let admitted = self.scene.admit(secret, NEXT, NEXT);
                assert_eq!(admitted.is_ok(), *of == now);
                if let Ok(admitted) = admitted {
                    self.under_way.push((UnderWay::Reset(admitted), *of));
                }
            }
            _ => {}
        }
    }

    /// Writes what a step under way was to write, as if it had waited until
    /// now. A new password finds the sessions of the one before held or not.
    fn finish_one(&mut self, step: UnderWay, of: usize, held: bool) {
        let (app, now) = (&self.scene.scenario.app, self.now);
        let mut work = self.scene.begin();
        // Mailed by a node behind the one that dated the password of now.
        let dated = self.read_password_date();
        let late = matches!(&step, UnderWay::LinkUsed(mailed) if *mailed < dated);
        let opened = match step {
            UnderWay::SignIn(proof) => {
                let opened = open_session(app, work.as_mut(), self.ada, proof, None);
                complete(opened).map(|(session, ..)| session)
            }
            UnderWay::LinkUsed(mailed) => {
                let since = self.links_since;
                let opened = open_session_from_mail(app, work.as_mut(), self.ada, since, mailed);
                complete(opened).map(|(session, ..)| session)
            }
            UnderWay::Offline(from) => complete(open_offline_session(app, work.as_mut(), &from)),
            UnderWay::Reset(admitted) => {
                let of_now = self.sessions.iter().filter(|(_, of)| held && *of == now);
                of_now.for_each(|(id, _)| self.scene.scenario.storage.hold_session(*id));
                let set = self.scene.finish(admitted);
                assert_eq!(set.is_ok(), of == now);
                self.scene.relay();
                self.met.insert(format!("reset {set:?}"));
                self.now += usize::from(set.is_ok());
                return;
            }
        };
        match opened {
            Ok(session) => {
                let kind = session.kind;
                self.met.insert(format!("{kind:?} of now: {}", of == now));
                complete(work.commit()).expect("a commit");
                self.sessions.push((session.id, of));
            }
            Err(refused) => {
                assert!(of < now || late, "{refused:?}");
                self.met.insert(format!("{:?}", refused.code));
            }
        }
    }
}

/// The steps of a sign-in, of an exchange and of a new password, cut where
/// another may pass, in an order drawn from a fixed seed. After each, a
/// session answers exactly when what it was opened from was proved under the
/// password of now.
#[test]
fn whatever_the_order_no_session_of_a_password_before_answers_and_each_of_this_one_does() {
    let mut drawn = 0x2545_f491_u64;
    let mut draw = |below: usize| {
        drawn = drawn.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        usize::try_from(drawn >> 40).expect("24 bits") % below
    };
    let mut met = BTreeSet::new();
    for _ in 0..100 {
        let mut told = Told::begin(met);
        for _ in 0..24 {
            let (which, at) = (draw(8), draw(1000));
            if which < 5 {
                told.start_one(which, at);
            } else if !told.under_way.is_empty() {
                let (step, of) = told.under_way.swap_remove(at % told.under_way.len());
                told.finish_one(step, of, which == 5);
            }
            let shift = Pause::from_secs(100);
            match draw(3) {
                0 => told.scene.scenario.clock.advance(shift),
                1 => told.scene.scenario.clock.set_back(shift),
                _ => {}
            }
            for (session, of) in &told.sessions {
                let answers = told.answers(*session);
                assert_eq!(answers, *of == told.now, "opened under {of}");
            }
        }
        met = told.met;
    }
    let expected = [
        "Browser of now: true",
        "Offline of now: false",
        "Offline of now: true",
        "PasswordReplaced",
        "SignInLinkInvalid",
        "reset Err(PasswordResetLinkDead)",
        "reset Ok(())",
    ];
    assert_eq!(met.into_iter().collect::<Vec<_>>(), expected);
}

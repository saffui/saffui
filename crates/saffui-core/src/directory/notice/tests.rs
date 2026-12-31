use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::texts::render_notice;
use super::{Change, NOTICE_LIFETIME, Notice, tell_person};
use crate::audit::EventKind;
use crate::authz::admin::AdminCaller;
use crate::authz::capability::Capability;
use crate::claims::store::MailLocales;
use crate::directory::Person;
use crate::directory::store::PersonToTell;
use crate::error::ErrorCode::{
    self, AuthenticatorAlreadyEnrolled, AuthenticatorNotFound, CapabilityMissing, CodeRejected,
    CryptoUnavailable, KeyRejected, RecoveryCodesNotFound, SecurityKeyNotFound, StorageUnavailable,
};
use crate::events::outbox::seal_rendered_mail;
use crate::events::{Channel, MailPurpose, OUTBOX_MESSAGE_PURPOSE, OutboxMessage};
use crate::instant::write_day_and_hour;
use crate::login::enroll::tests::{count_one_more_code, read_last_event};
use crate::login::enroll::{
    begin_key_enrollment, begin_totp_enrollment, confirm_totp_enrollment, finish_key_enrollment,
    remove_security_keys, remove_totp, resume_codes,
};
use crate::login::flow::{
    FirstStep, finish_sign_in_with_code, finish_sign_in_with_key, sign_in_by_link,
    sign_in_with_password,
};
use crate::login::manage::tests::Journal;
use crate::login::recovery::{
    RecoveryDraw, describe_my_recovery_codes, draw_my_recovery_codes, void_person_recovery_codes,
};
use crate::login::session::{FactorKind, SessionTicket};
use crate::login::store::{SecurityKey, TotpAuthenticator};
use crate::oidc::scenario::{PASSWORD, Scenario};
use crate::ports::crypto::Digester;
use crate::ports::delivery::{Mail, MailAddress};
use crate::secret::Secret;
use crate::settings::{MailService, PublicOrigin};
use crate::testkit::crypto::{FaultySealer, SealerCall, TrustingKeys, to_hex};
use crate::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use crate::testkit::digest::WeakDigester;
use crate::testkit::drive::complete;
use crate::testkit::fixtures::create_person;

const EVERY: [Change; 11] = [
    Change::ApplicationAdded,
    Change::KeyAdded,
    Change::CodesDrawn,
    Change::CodeSpent,
    Change::CodesSuspended,
    Change::KeyCopySuspected,
    Change::ApplicationRemoved {
        codes_voided: false,
    },
    Change::ApplicationRemoved { codes_voided: true },
    Change::KeysRemoved {
        codes_voided: false,
    },
    Change::KeysRemoved { codes_voided: true },
    Change::CodesVoided,
];

/// The event of a change, what makes it answers, and the subject of its mail.
fn describe(change: Change) -> (EventKind, Result<(), ErrorCode>, &'static str) {
    let (kind, answer) = match change {
        Change::ApplicationAdded | Change::KeyAdded | Change::CodesDrawn => {
            (EventKind::AuthenticatorEnrolled, Ok(()))
        }
        Change::CodeSpent => (EventKind::SessionOpened, Ok(())),
        Change::CodesSuspended => (EventKind::CodesSuspended, Err(CodeRejected)),
        Change::KeyCopySuspected => (EventKind::KeyCopySuspected, Err(KeyRejected)),
        Change::ApplicationRemoved { .. } | Change::KeysRemoved { .. } | Change::CodesVoided => {
            (EventKind::AuthenticatorRemoved, Ok(()))
        }
    };
    let subject = match change {
        Change::ApplicationAdded => "An authenticator application was added to your account",
        Change::KeyAdded => "A security key was added to your account",
        Change::CodesDrawn => "You have new recovery codes",
        Change::CodeSpent => "A recovery code was used to sign in to your account",
        Change::CodesSuspended => "The codes of your account no longer work",
        Change::KeyCopySuspected => "A security key of your account may have been copied",
        Change::ApplicationRemoved { .. } => "Your authenticator application was removed",
        Change::KeysRemoved { .. } => "Your security keys were removed",
        Change::CodesVoided => "Your recovery codes were voided",
    };
    (kind, answer, subject)
}

/// What the event of a change names its mail by.
pub(crate) fn digest_mail(mail: Uuid) -> String {
    to_hex(&WeakDigester.sha256(mail.to_string().as_bytes()))
}

fn type_password() -> Secret {
    Secret::new(PASSWORD.as_bytes().to_vec())
}

/// What a refusal leaves as it was: the chain, the mail that waits, and the
/// factors and the codes of `ada`.
type Written = (
    Vec<String>,
    usize,
    Vec<TotpAuthenticator>,
    Vec<SecurityKey>,
    Vec<Vec<u8>>,
);

/// `ada`, whose address is verified, on a node that sends mail, with what a
/// change needs: a key, an application and codes.
struct Scene {
    scenario: Scenario,
    operator: AdminCaller,
    ada: Uuid,
    /// A session their key opened.
    owner: SessionTicket,
    /// What their application keeps.
    secret: Option<String>,
    codes: Vec<String>,
}

impl Scene {
    /// Nothing done here is told: mail is off until the end.
    fn start_for(change: Change) -> Self {
        let mut scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::UserWrite]);
        scenario.enroll_security_key(&scenario.sign_in("openid").ticket, "k1");
        let owner = scenario.sign_in_with_key("k1", 1);
        let holds = change != Change::ApplicationAdded;
        let secret = holds.then(|| scenario.enroll_authenticator(&owner));
        let codes = scenario.draw_recovery_codes(&owner);
        if change == (Change::ApplicationRemoved { codes_voided: true }) {
            scenario.erase_factor(FactorKind::SecurityKey);
        }
        if change == (Change::KeysRemoved { codes_voided: true }) {
            scenario.erase_factor(FactorKind::Application);
        }
        scenario.app.settings.mail = MailService::Served;
        let scene = Self {
            ada: scenario.find_ada(),
            scenario,
            operator,
            owner,
            secret,
            codes,
        };
        scene.change_ada(|ada| ada.email_verified = true);
        scene
    }

    fn change(&self, id: Uuid, change: impl FnOnce(&mut Person)) {
        self.scenario.storage.touch_state(|state| {
            let mut persons = state.persons.values_mut().flatten();
            change(persons.find(|person| person.id == id).expect("a person"));
        });
    }

    fn change_ada(&self, change: impl FnOnce(&mut Person)) {
        self.change(self.ada, change);
    }

    /// Makes `change` as the person, or their administrator, does.
    fn make(&mut self, change: Change) -> Result<(), ErrorCode> {
        let (app, scope) = (&self.scenario.app, self.scenario.scope);
        let (owner, ada) = (Some(&self.owner), self.ada);
        let made = match change {
            Change::ApplicationAdded => {
                let shown = complete(begin_totp_enrollment(app, "acme", owner)).expect("a secret");
                return self.confirm(&self.owner, &shown.typed_secret);
            }
            Change::KeyAdded => {
                let begun = begin_key_enrollment(app, "acme", owner, type_password(), None, &[]);
                let options = complete(begun).expect("a started enrollment");
                let answer = TrustingKeys::answer_enrollment(&options, "k2");
                complete(finish_key_enrollment(app, "acme", owner, &answer))
            }
            Change::CodesDrawn => {
                let held = complete(describe_my_recovery_codes(app, "acme", owner));
                let shown = held.expect("a factor beside").map(|set| set.drawn_at);
                let password = Some(type_password());
                let drawn = draw_my_recovery_codes(app, "acme", owner, password, shown, None, &[]);
                complete(drawn).map(|drawn| {
                    let RecoveryDraw::Drawn(codes) = drawn else {
                        panic!("the password came with it");
                    };
                    let read = |code: &Secret| String::from_utf8_lossy(code.expose()).into_owned();
                    self.codes = codes.iter().map(read).collect();
                })
            }
            Change::CodeSpent => {
                let code = self.codes.pop().expect("a code left");
                return self.scenario.sign_in_with_recovery_code(&code).map(drop);
            }
            Change::CodesSuspended => {
                for _ in 0..9 {
                    count_one_more_code(&self.scenario, ada);
                }
                let factor = self.scenario.name_first_factor(ada);
                let given = finish_sign_in_with_code(app, scope, factor, "000000", None, &[]);
                complete(given).map(drop)
            }
            Change::KeyCopySuspected => {
                let step = sign_in_with_password(app, scope, "ada", type_password(), None, &[]);
                let Ok(FirstStep::SecondFactorRequired(owed)) = complete(step) else {
                    panic!("ada holds a key");
                };
                let asked = owed.key.expect("a started proof");
                let answer = TrustingKeys::answer_proof(&asked.options, "k1", 1);
                let factor = self.scenario.name_first_factor(ada);
                let (state, none) = (&asked.state, &[]);
                let given = finish_sign_in_with_key(app, scope, factor, state, &answer, None, none);
                complete(given).map(drop)
            }
            Change::ApplicationRemoved { .. } => complete(remove_totp(app, &self.operator, ada)),
            Change::KeysRemoved { .. } => complete(remove_security_keys(app, &self.operator, ada)),
            Change::CodesVoided => complete(void_person_recovery_codes(app, &self.operator, ada)),
        };
        made.map_err(|failure| failure.code)
    }

    /// Confirms the application holding `typed_secret` from `ticket`.
    fn confirm(&self, ticket: &SessionTicket, typed_secret: &str) -> Result<(), ErrorCode> {
        let code = self.scenario.read_code_now(typed_secret);
        let password = type_password();
        let (app, ticket) = (&self.scenario.app, Some(ticket));
        let confirmed = confirm_totp_enrollment(app, "acme", ticket, password, &code, None, &[]);
        complete(confirmed).map_err(|failure| failure.code)
    }

    fn list_waiting(&self) -> Vec<OutboxMessage> {
        let waiting = self.scenario.storage.list_outbox(Channel::Email);
        waiting.into_iter().map(|(message, _)| message).collect()
    }

    fn relay(&self) -> Vec<Mail> {
        let mailer = RecordingMailer::default();
        let (app, storage) = (&self.scenario.app, self.scenario.storage.as_ref());
        complete(run_unhurried_pass(app, storage, Some(&mailer))).expect("a pass");
        mailer.read_handed()
    }

    /// Why the last event says nobody was written to, if it does.
    fn read_withheld(&self) -> Option<String> {
        let realm = self.scenario.scope.realm();
        let events = self.scenario.storage.read_audit_envelopes(realm);
        let told = &events.last().expect("an event")["payload"];
        let withheld = told["notice_withheld"].as_str().map(str::to_owned);
        let queued = withheld.is_none();
        assert_eq!(told["notice_queued"], queued, "{told}");
        assert_eq!(told["notice_digest"].is_string(), queued, "{told}");
        withheld
    }

    fn read_written(&self) -> Written {
        let kinds = self.scenario.read_event_kinds();
        self.scenario.storage.touch_state(|state| {
            let codes = state.recovery_codes.values();
            (
                kinds,
                state.outbox.len(),
                state.totp.values().cloned().collect(),
                state.security_keys.values().flatten().cloned().collect(),
                codes.flat_map(|set| set.digests.clone()).collect(),
            )
        })
    }
}

#[test]
fn each_change_is_told_by_one_mail_which_its_event_written_last_names() {
    for change in EVERY {
        let mut scene = Scene::start_for(change);
        let (kind, answer, subject) = describe(change);

        assert_eq!(scene.make(change), answer, "{change:?}");

        let [message] = &scene.list_waiting()[..] else {
            panic!("{change:?}: one mail");
        };
        assert_eq!(message.purpose, Some(MailPurpose::SecurityNotice));
        assert_eq!(message.lifetime, time::Duration::DAY);
        let realm = scene.scenario.scope.realm();
        let events = scene.scenario.storage.read_audit_envelopes(realm);
        let last = events.last().expect("an event");
        assert_eq!(last["kind"], kind.name(), "{change:?}");
        assert_eq!(last["payload"]["notice_digest"], digest_mail(message.id));
        assert!(!last.to_string().contains(&message.id.to_string()));
        assert_eq!(scene.read_withheld(), None, "{change:?}");
        let [mail] = &scene.relay()[..] else {
            panic!("{change:?}: one mail sent");
        };
        let sent = (mail.id, mail.to.as_str(), mail.subject.as_str());
        assert_eq!(sent, (message.id, "ada@example.org", subject));
        let text = mail.body.text();
        let codes_gone = text.contains("recovery codes no longer work either");
        assert_eq!(codes_gone, change.voided_codes(), "{change:?}");
        let (date, hour) = write_day_and_hour(scene.scenario.app.now());
        assert!(text.contains(&format!("{date} at {hour}")), "{text}");
    }
}

#[test]
fn a_change_that_is_refused_is_told_to_nobody() {
    for change in EVERY {
        let mut scene = Scene::start_for(change);
        let before = scene.read_written();
        let storage = &scene.scenario.storage;
        storage.refuse_commits_recording(describe(change).0);
        assert_eq!(scene.make(change), Err(StorageUnavailable), "{change:?}");
        assert_eq!(scene.read_written(), before, "{change:?}");
    }
    // Taken away once, then by an administrator who lost the right to meanwhile.
    let codes_voided = false;
    let application = Change::ApplicationRemoved { codes_voided };
    for (change, refusal) in [
        (application, AuthenticatorNotFound),
        (Change::KeysRemoved { codes_voided }, SecurityKeyNotFound),
        (Change::CodesVoided, RecoveryCodesNotFound),
    ] {
        for (again, refusal) in [(true, refusal), (false, CapabilityMissing)] {
            let mut scene = Scene::start_for(change);
            if again {
                assert_eq!(scene.make(change), Ok(()));
            } else {
                let storage = &scene.scenario.storage;
                storage.rewrite_client("operator", |client| client.capabilities.clear());
            }
            let before = scene.read_written();
            assert_eq!(scene.make(change), Err(refusal), "{change:?}");
            assert_eq!(scene.read_written(), before, "{change:?}");
        }
    }
}

/// A form sent again, an application set up from another session meanwhile,
/// and the answer of a key given twice.
#[test]
fn what_is_sent_twice_is_told_once() {
    let scene = Scene::start_for(Change::ApplicationAdded);
    let app = &scene.scenario.app;
    let other = scene.scenario.sign_in_with_key("k1", 2);
    let [first, second] = [&scene.owner, &other].map(|ticket| {
        let shown = complete(begin_totp_enrollment(app, "acme", Some(ticket)));
        shown.expect("a secret").typed_secret
    });
    assert_eq!(scene.confirm(&scene.owner, &first), Ok(()));
    let before = scene.read_written();
    assert_eq!(before.1, 1);
    let again = scene.confirm(&scene.owner, &first);
    assert_eq!(again, Err(CodeRejected));
    let late = scene.confirm(&other, &second);
    assert_eq!(late, Err(AuthenticatorAlreadyEnrolled));
    assert_eq!(scene.read_written(), before);

    let owner = Some(&scene.owner);
    let begun = begin_key_enrollment(app, "acme", owner, type_password(), None, &[]);
    let begun = complete(begun);
    let answer = TrustingKeys::answer_enrollment(&begun.expect("an enrollment"), "k2");
    let finish = || complete(finish_key_enrollment(app, "acme", owner, &answer));
    assert_eq!(finish(), Ok(()));
    let before = scene.read_written();
    assert_eq!(finish().map_err(|failure| failure.code), Err(KeyRejected));
    assert_eq!((scene.read_written(), before.1), (before.clone(), 2));
}

#[test]
fn a_change_passes_when_the_person_cannot_be_written_to_and_its_event_says_why() {
    for change in EVERY {
        for why in [
            "mail_off",
            "no_address",
            "address_unverified",
            "address_unsupported",
        ] {
            let mut scene = Scene::start_for(change);
            if why == "mail_off" {
                scene.scenario.app.settings.mail = MailService::Off;
            }
            scene.change_ada(|ada| match why {
                "no_address" => ada.email = None,
                "address_unverified" => ada.email_verified = false,
                "address_unsupported" => ada.email = Some("ad\u{e0}@example.org".to_owned()),
                _ => {}
            });

            assert_eq!(scene.make(change), describe(change).1, "{change:?}");

            assert_eq!(scene.read_withheld().as_deref(), Some(why), "{change:?}");
            assert_eq!(scene.list_waiting(), [], "{change:?}");
        }
    }
}

/// The mail that cannot be sealed, then the count of the day that cannot be
/// digested, of the changes counted. The journal says it and names nobody.
#[test]
fn a_notice_that_cannot_be_sealed_refuses_a_way_in_and_nothing_else() {
    let sealing = |call: &SealerCall<'_>| matches!(call, SealerCall::Seal(OUTBOX_MESSAGE_PURPOSE));
    let counting = |call: &SealerCall<'_>| matches!(call, SealerCall::DigestName([32 | 33, ..]));
    for change in EVERY {
        for fault in [FaultySealer(sealing), FaultySealer(counting)] {
            let counts = change.bound_in_day().is_some();
            if !fault.0(&SealerCall::Seal(OUTBOX_MESSAGE_PURPOSE)) && !counts {
                continue;
            }
            let mut scene = Scene::start_for(change);
            scene.scenario.app.sealer = Arc::new(fault);
            let before = scene.read_written();
            let journal = Journal::default();
            let _capture = tracing::subscriber::set_default(journal.clone());

            let made = scene.make(change);

            if let Change::ApplicationAdded | Change::KeyAdded | Change::CodesDrawn = change {
                assert_eq!(made, Err(CryptoUnavailable), "{change:?}");
                assert_eq!(scene.read_written(), before, "{change:?}");
            } else {
                assert_eq!(made, describe(change).1, "{change:?}");
                let withheld = scene.read_withheld();
                assert_eq!(withheld.as_deref(), Some("not_sealed"), "{change:?}");
                assert_eq!(scene.list_waiting(), [], "{change:?}");
                let said = journal.0.lock().expect("the journal").join("\n");
                assert_eq!(said.matches("the person is not told").count(), 1, "{said}");
                for known in ["ada", &scene.ada.to_string()] {
                    assert!(!said.contains(known), "{said}");
                }
            }
        }
    }
}

#[test]
fn of_the_ways_to_sign_in_a_recovery_code_alone_is_told() {
    let mut scene = Scene::start_for(Change::CodeSpent);
    let silent = |scene: &Scene, waiting: &[OutboxMessage]| {
        let told = read_last_event(&scene.scenario, "session.opened")["payload"].clone();
        assert_eq!(told.get("notice_queued"), None, "{told}");
        assert_eq!(scene.list_waiting(), waiting);
    };
    let secret = scene.secret.clone().expect("an application");
    scene.scenario.sign_in_with_code(&secret);
    silent(&scene, &[]);
    scene.scenario.sign_in_with_key("k1", 2);
    silent(&scene, &[]);
    assert_eq!(scene.make(Change::CodeSpent), Ok(()));
    assert_eq!(scene.list_waiting().len(), 1);

    scene.scenario.erase_factor(FactorKind::SecurityKey);
    scene.scenario.erase_factor(FactorKind::Application);
    let waiting = scene.list_waiting();
    let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
    let step = sign_in_with_password(app, scope, "ada", type_password(), None, &[]);
    let step = complete(step).expect("a sign-in").into_signed_in();
    let ada = step.expect("no factor").person;
    silent(&scene, &waiting);
    let since = app.now() + time::Duration::SECOND;
    complete(sign_in_by_link(app, scope, ada, since, since)).expect("a sign-in");
    silent(&scene, &waiting);
}

#[test]
fn codes_suspended_are_told_once_until_they_are_resumed() {
    let mut scene = Scene::start_for(Change::CodesSuspended);
    for told in [1, 2] {
        assert_eq!(scene.make(Change::CodesSuspended), Err(CodeRejected));
        assert_eq!(scene.list_waiting().len(), told);
        let written = scene.read_written();
        let code = scene.codes.pop().expect("a code");
        let refused = scene.scenario.sign_in_with_recovery_code(&code);
        assert_eq!(refused.map(drop), Err(CodeRejected));
        assert_eq!(scene.read_written(), written, "suspended already");
        let (app, operator) = (&scene.scenario.app, &scene.operator);
        complete(resume_codes(app, operator, scene.ada)).expect("codes resumed");
        assert_eq!(scene.list_waiting().len(), told, "resumed");
        scene.scenario.clock.advance(Duration::from_mins(15));
    }
}

#[test]
fn a_key_that_answers_as_a_copy_is_told_once_a_day_and_an_event_each_time() {
    let change = Change::KeyCopySuspected;
    let mut scene = Scene::start_for(change);
    scene.change_ada(|ada| ada.email_verified = false);
    let mut told = Vec::new();
    for hours in [0, 0, 23, 1] {
        scene.scenario.clock.advance(Duration::from_hours(hours));
        assert_eq!(scene.make(change), Err(KeyRejected));
        told.push(scene.read_withheld());
        scene.change_ada(|ada| ada.email_verified = true);
    }
    let withheld = |why: &str| Some(why.to_owned());
    let expected = [
        withheld("address_unverified"),
        None,
        withheld("told_today"),
        None,
    ];
    assert_eq!(told, expected, "one nobody was told of counts for none");
    assert_eq!(scene.list_waiting().len(), 2);
}

#[test]
fn codes_drawn_and_used_share_the_notices_of_a_day() {
    let mut scene = Scene::start_for(Change::CodesDrawn);
    for told in 1..=10 {
        assert_eq!(scene.make(Change::CodesDrawn), Ok(()));
        assert_eq!(scene.make(Change::CodeSpent), Ok(()));
        assert_eq!(scene.list_waiting().len(), 2 * told);
    }
    let held = scene.codes.clone();
    for change in [Change::CodesDrawn, Change::CodeSpent] {
        assert_eq!(scene.make(change), Ok(()), "{change:?}");
        assert_eq!(scene.read_withheld().as_deref(), Some("told_today"));
    }
    assert!(scene.codes.iter().all(|code| !held.contains(code)));
    assert_eq!(scene.make(Change::KeyAdded), Ok(()));
    assert_eq!(scene.read_withheld(), None, "a key is not counted");

    let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
    let bob = complete(create_person(app, scope, "bob", PASSWORD)).id;
    scene.change(bob, |bob| bob.email_verified = true);
    let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
    let told = complete(tell_person(app, work.as_mut(), bob, Change::CodesDrawn));
    assert!(matches!(told, Ok(Notice::Queued(_))), "{told:?}");
    drop(work);

    scene.scenario.clock.advance(Duration::from_hours(24));
    assert_eq!(scene.make(Change::CodeSpent), Ok(()));
    assert_eq!(scene.read_withheld(), None, "a day later");
}

/// The mail of `change` to a person of `realm`, at `origin`, in the language
/// `tag`: its subject and its text, which the outbox takes.
fn render(
    (realm, origin): (&str, &str),
    tag: &str,
    change: Change,
    enabled: bool,
) -> (String, String) {
    let scenario = Scenario::start();
    let person = PersonToTell {
        address: None,
        verified: true,
        enabled,
        locales: MailLocales {
            locale: Some(Value::from(tag)),
            mail_locale: None,
        },
        realm: realm.to_owned(),
        data_key: scenario.storage.touch_state(|state| {
            let realm = scenario.scope.realm().as_uuid();
            state.data_keys[&realm].first().cloned()
        }),
    };
    let origin = PublicOrigin::parse(origin).expect("an origin");
    let at = OffsetDateTime::from_unix_timestamp(1_767_268_800).expect("an instant");
    let mail = render_notice(&person, &origin, change, at);
    let to = MailAddress::parse("ada@example.org").expect("an address");
    let (scope, key) = (scenario.scope, person.data_key.as_ref());
    let (written, purpose) = ((&to, &mail), MailPurpose::SecurityNotice);
    let sealed = seal_rendered_mail(&scenario.app, scope, key, written, purpose, NOTICE_LIFETIME);
    assert!(sealed.is_ok(), "{change:?}: {sealed:?}");
    let (subject, body) = mail.into_parts();
    (subject.to_owned(), body.text().to_owned())
}

#[test]
fn a_notice_fits_in_a_mail_in_each_language_and_holds_no_link() {
    let realm = "r".repeat(63);
    let label = "h".repeat(63);
    let host = format!("{label}.{label}.{label}.{}:65535", &label[..61]);
    let origin = format!("https://{host}");
    for change in EVERY {
        for enabled in [true, false] {
            let [english, french] =
                ["en", "fr"].map(|tag| render((&realm, &origin), tag, change, enabled));
            assert!(english.1.contains("2026-01-01 at 12:00:00 UTC"));
            assert!(french.1.contains("le 2026-01-01 \u{e0} 12:00:00 UTC"));
            for (subject, text) in [&english, &french] {
                assert!(!format!("{subject}{text}").contains("http"), "{text}");
                assert!(!text.contains(['{', '}']), "{text}");
                assert!(text.contains(&format!("{realm} ({host})")), "{text}");
            }
            let (english, french) = (english.1.split("\n\n"), french.1.split("\n\n"));
            for (said, translated) in english.zip(french) {
                assert_ne!(said, translated, "{change:?}");
            }
        }
    }
}

/// Words of the sentence that says what happened, in each language.
#[test]
fn the_sentence_that_says_what_happened_is_of_its_change_alone() {
    let find_words = |change| match change {
        Change::ApplicationAdded => ["application was added", "Une application d'auth"],
        Change::KeyAdded => ["key was added", "s\u{e9}curit\u{e9} a \u{e9}t\u{e9} ajout"],
        Change::CodesDrawn => ["codes were made", "ont \u{e9}t\u{e9} cr\u{e9}\u{e9}s"],
        Change::CodeSpent => ["Someone signed in", "Quelqu'un s'est connect"],
        Change::CodesSuspended => ["Too many wrong codes", "Trop de codes faux"],
        Change::KeyCopySuspected => ["answered as a copy", "comme une copie"],
        Change::ApplicationRemoved { .. } => ["removed the auth", "retir\u{e9} l'app"],
        Change::KeysRemoved { .. } => ["removed the sec", "retir\u{e9} les cl"],
        Change::CodesVoided => ["voided the rec", "annul\u{e9} les codes"],
    };
    for change in EVERY {
        let read = |tag| render(("acme", "https://id.example"), tag, change, true).1;
        let (english, french) = (read("en"), read("fr"));
        for other in EVERY.map(find_words) {
            let said = [english.contains(other[0]), french.contains(other[1])];
            let own = other == find_words(change);
            assert_eq!(said, [own; 2], "{change:?}: {other:?}");
        }
    }
}

/// The steps in their order, then what a closed account cannot do and the
/// codes that went with a factor, in each language.
#[test]
fn a_notice_names_the_steps_in_order_and_none_that_a_closed_account_cannot_take() {
    let said = [
        (
            "en",
            ["password of this mailbox", "your acme password", "Last, "],
            ["sign-in page", "Set up", "make new ones"],
            ["recovery codes no longer work either", "nothing to do"],
        ),
        (
            "fr",
            ["passe de cette bo\u{ee}te", "de passe acme", "Enfin, "],
            ["page de connexion", "Ajoutez", "en cr\u{e9}er de nouveaux"],
            ["de secours ne marchent plus non plus", "rien \u{e0} faire"],
        ),
    ];
    for (tag, steps, unreachable, [codes_gone, nothing]) in said {
        for change in EVERY {
            let read = |enabled| render(("acme", "https://id.example"), tag, change, enabled).1;
            let (open, closed) = (read(true), read(false));
            let places = steps.map(|step| open.find(step).expect(step));
            assert!(places.is_sorted(), "{open}");
            assert_eq!(open.contains(codes_gone), change.voided_codes(), "{open}");
            if change == Change::KeyCopySuspected {
                assert!(!open.contains(nothing), "{open}");
            }
            if describe(change).0 == EventKind::AuthenticatorRemoved {
                assert!(
                    unreachable.iter().all(|step| !closed.contains(step)),
                    "{closed}"
                );
                assert!(unreachable.iter().any(|step| open.contains(step)), "{open}");
            } else {
                assert_eq!(open, closed, "their own change: the account is open");
            }
        }
    }
}

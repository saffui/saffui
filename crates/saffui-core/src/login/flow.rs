//! The flow of signing in: what a person owes, and the session that opens
//! once all of it is proven. A step proves one thing and opens nothing.

use std::net::IpAddr;

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::assurance::Assurance;
use super::device::{DeviceMark, MOST_BROWSERS_PER_PERSON, issue_device_mark};
use super::session::{
    EndedPast, MOST_NAMED_ENDED_SESSIONS, PasswordProof, ServedFactor, Session, SessionTicket,
    open_session, open_session_from_mail, revoke_tokens_of_ended_sessions,
};
use super::steps::password::{ProvenPassword, verify_password};
use super::steps::recovery::{SpentCode, verify_recovery_code};
use super::steps::totp::verify_code;
use super::steps::webauthn::{KeyProofStart, start_key_proof, verify_key};
use super::store::KnownBrowser;
use super::throttle::Brake;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::directory::Person;
use crate::error::{ErrorCode, Failure};
use crate::oidc::code::FirstFactor;
use crate::ports::crypto::KeyCeremony;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;

/// A person who just signed in, the ticket of their new session, and the
/// mark their browser keeps from now on when their password proved it.
#[derive(Debug)]
pub struct SignedIn {
    pub person: Person,
    pub session: Uuid,
    /// What the sign-in reached, as the session it opened says.
    pub reached: Assurance,
    pub ticket: SessionTicket,
    /// None for a mailed link: its browser proved no password.
    pub device_mark: Option<DeviceMark>,
}

/// What a person owes after their password. One of them is enough.
#[derive(Debug)]
pub struct SecondFactor {
    pub person: Person,
    /// Which password they proved: the second factor adds to that one alone.
    pub password: PasswordProof,
    /// They set up an authenticator application: one of its codes will do.
    pub code: bool,
    /// They hold a security key, and keys are served here: its answer to
    /// this ceremony will do.
    pub key: Option<KeyCeremony>,
    /// They hold recovery codes, the spent ones included, beside a factor.
    pub recovery: bool,
}

/// Where the password leaves a person.
#[derive(Debug)]
pub enum FirstStep {
    /// The password was all they owed.
    SignedIn(SignedIn),
    /// They set up a second factor and owe it. No session exists yet, and
    /// their browser is given no mark.
    SecondFactorRequired(SecondFactor),
}

impl FirstStep {
    /// The session, when the password was all the person owed.
    #[must_use]
    pub fn into_signed_in(self) -> Option<SignedIn> {
        match self {
            Self::SignedIn(signed_in) => Some(signed_in),
            Self::SecondFactorRequired(_) => None,
        }
    }
}

/// Who proved their password, and which one.
type ProvenPerson = (Person, PasswordProof);

/// Opens the session of a person who proved all they owe, in a unit of its
/// own.
async fn open_session_for(
    app: &App,
    scope: RealmScope,
    proven: ProvenPerson,
    typed: &str,
    brake: &Brake,
    served: Option<ServedFactor>,
) -> Result<SignedIn, Failure> {
    let mut work = app.storage.begin(scope).await?;
    let (signed_in, past) =
        open_session_in(app, work.as_mut(), proven, typed, brake, served).await?;
    work.commit().await?;
    revoke_tokens_of_ended_sessions(app, scope, &past.sessions).await;
    Ok(signed_in)
}

/// Opens the session of a person who proved all they owe, in `work`, which it
/// does not commit. The browser that proved it is cleared, and kept for the
/// person. Answers what the session ended too, whose refresh tokens are to be
/// revoked once the unit commits.
async fn open_session_in(
    app: &App,
    work: &mut dyn UnitOfWork,
    (person, password): ProvenPerson,
    typed: &str,
    brake: &Brake,
    served: Option<ServedFactor>,
) -> Result<(SignedIn, EndedPast), Failure> {
    let scope = work.scope();
    brake.forget_browser_failures(work).await?;
    let device_mark = issue_device_mark(app, scope, typed, brake.browser())?;
    let browser = KnownBrowser {
        device: device_mark.device,
        person: person.id,
        expires_at: OffsetDateTime::from_unix_timestamp(device_mark.expires_at)
            .map_err(|_| Failure::new(ErrorCode::Internal))?,
    };
    work.remember_browser(&browser, MOST_BROWSERS_PER_PERSON)
        .await?;
    let opened = open_session(app, work, person.id, password, served).await?;
    record_opened_session(app, work, person, opened, Some(device_mark)).await
}

/// Signs in, in a unit of its own, a person a link mailed at `sent_at` proved
/// in a realm that takes links since `since`. No password was typed: no mark
/// is given to the browser, and no failed password is forgotten.
///
/// # Errors
///
/// As [`open_session_from_mail`].
pub(crate) async fn sign_in_by_link(
    app: &App,
    scope: RealmScope,
    person: Person,
    since: OffsetDateTime,
    sent_at: OffsetDateTime,
) -> Result<SignedIn, Failure> {
    let mut work = app.storage.begin(scope).await?;
    let opened = open_session_from_mail(app, work.as_mut(), person.id, since, sent_at).await?;
    let (signed_in, past) = record_opened_session(app, work.as_mut(), person, opened, None).await?;
    work.commit().await?;
    revoke_tokens_of_ended_sessions(app, scope, &past.sessions).await;
    Ok(signed_in)
}

/// Writes in the chain the session just opened for `person`, with what it
/// ended past the most sessions of a person.
async fn record_opened_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Person,
    (session, ticket, past): (Session, SessionTicket, EndedPast),
    device_mark: Option<DeviceMark>,
) -> Result<(SignedIn, EndedPast), Failure> {
    let names: Vec<&str> = session.methods.iter().map(|method| method.name()).collect();
    let mut opened = json!({
        "methods": names,
        "person_id": person.id.to_string(),
        "session_id": session.id.to_string(),
    });
    // Past the most sessions of a person, the oldest ended: said here.
    if !past.sessions.is_empty() {
        let ended = past.sessions.iter().take(MOST_NAMED_ENDED_SESSIONS);
        let ended: Vec<String> = ended.map(Uuid::to_string).collect();
        opened["ended_sessions"] = json!(past.sessions.len());
        opened["ended_session_ids"] = json!(ended);
        opened["backchannel_clients_untold"] = json!(past.announced.untold);
        opened["backchannel_notices_deferred"] = json!(past.announced.deferred);
    }
    record_event(app, work, EventKind::SessionOpened, opened).await?;
    let signed_in = SignedIn {
        person,
        session: session.id,
        reached: Assurance::reached_by(&session),
        ticket,
        device_mark,
    };
    Ok((signed_in, past))
}

/// Takes the name and the password of a person. Signs them in when that is
/// all they owe, and says so when they owe a second factor: a code, or the
/// answer of a key to the challenge started here. Where keys are not served,
/// a person who also set up an application owes its code.
///
/// # Errors
///
/// As [`verify_password`], [`ErrorCode::SecurityKeysNotServed`] after the
/// right password of a person whose only factor is a key where keys are not
/// served, [`ErrorCode::SecondFactorNowRequired`] when a factor was set up
/// since theirs were read, [`ErrorCode::PasswordReplaced`] when another
/// password was set since that one was read, or the storage failure.
pub async fn sign_in_with_password(
    app: &App,
    scope: RealmScope,
    typed_name: &str,
    password: Secret,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<FirstStep, Failure> {
    let ProvenPassword {
        person,
        password,
        typed,
        brake,
    } = verify_password(app, scope, typed_name, password, caller, known_browsers).await?;
    let mut work = app.storage.begin(scope).await?;
    let held = work.read_held_factors(person.id).await?;
    let code = held.application_since.is_some();
    let key = match start_key_proof(app, work.as_mut(), person.id).await? {
        KeyProofStart::Started(ceremony) => Some(ceremony),
        KeyProofStart::NoKeyHeld => None,
        KeyProofStart::NotServed if code => None,
        KeyProofStart::NotServed => return Err(Failure::new(ErrorCode::SecurityKeysNotServed)),
    };
    drop(work);
    if code || key.is_some() {
        return Ok(FirstStep::SecondFactorRequired(SecondFactor {
            person,
            password,
            code,
            key,
            recovery: held.recovery_since.is_some(),
        }));
    }
    open_session_for(app, scope, (person, password), &typed, &brake, None)
        .await
        .map(FirstStep::SignedIn)
}

/// Reads the person who owes a second factor, as long as they still may sign
/// in, by the password they proved: told replaced before any answer counts.
async fn read_person_who_owes(
    app: &App,
    scope: RealmScope,
    owed: FirstFactor,
    refusal: ErrorCode,
) -> Result<ProvenPerson, Failure> {
    let mut work = app.storage.begin(scope).await?;
    let person = work.read_person(owed.person).await?;
    let person = person
        .filter(|person| person.enabled)
        .ok_or(Failure::new(refusal))?;
    let stored = work.read_password(person.id).await?;
    let proven = owed
        .password_changed_at
        .filter(|set_at| stored.is_some_and(|stored| stored.changed_at == *set_at))
        .ok_or(Failure::new(ErrorCode::PasswordReplaced))?;
    Ok((person, PasswordProof::of_password_set_at(proven)))
}

/// Takes the answer of a security key a person owes after their password,
/// and signs them in.
///
/// # Errors
///
/// Returns [`ErrorCode::KeyRejected`] when the person is gone or disabled
/// since their password, or no longer holds the key that answered,
/// [`ErrorCode::PasswordReplaced`] when that password is theirs no more, and
/// otherwise as [`verify_key`].
pub async fn finish_sign_in_with_key(
    app: &App,
    scope: RealmScope,
    owed: FirstFactor,
    state: &[u8],
    answer: &serde_json::Value,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<SignedIn, Failure> {
    let proven = read_person_who_owes(app, scope, owed, ErrorCode::KeyRejected).await?;
    let (brake, served) =
        verify_key(app, scope, &proven.0, state, answer, caller, known_browsers).await?;
    let typed = proven.0.username.clone();
    open_session_for(app, scope, proven, &typed, &brake, Some(served)).await
}

/// Takes the code a person owes after their password, and signs them in.
///
/// # Errors
///
/// Returns [`ErrorCode::CodeRejected`] when the person is gone or disabled
/// since their password, or no longer holds the application that made the
/// code, [`ErrorCode::PasswordReplaced`] when that password is theirs no
/// more, the code then uncounted, and otherwise as [`verify_code`].
pub async fn finish_sign_in_with_code(
    app: &App,
    scope: RealmScope,
    owed: FirstFactor,
    code: &str,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<SignedIn, Failure> {
    let proven = read_person_who_owes(app, scope, owed, ErrorCode::CodeRejected).await?;
    let (brake, served) = verify_code(app, scope, &proven.0, code, caller, known_browsers).await?;
    let typed = proven.0.username.clone();
    open_session_for(app, scope, proven, &typed, &brake, Some(served)).await
}

/// Takes a recovery code of a person who owes a second factor after their
/// password, and signs them in: the code is spent and the session opened by
/// one commit. Refused as busy before it, the code is not spent.
///
/// # Errors
///
/// Returns [`ErrorCode::CodeRejected`] when the person is gone or disabled
/// since their password, [`ErrorCode::PasswordReplaced`] when that password
/// is theirs no more, and otherwise as [`verify_recovery_code`].
pub async fn finish_sign_in_with_recovery_code(
    app: &App,
    scope: RealmScope,
    owed: FirstFactor,
    recovery_code: &Secret,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<SignedIn, Failure> {
    let proven = read_person_who_owes(app, scope, owed, ErrorCode::CodeRejected).await?;
    let spent = verify_recovery_code(app, scope, &proven.0, recovery_code, caller, known_browsers);
    let SpentCode { brake, mut work } = spent.await?;
    let typed = proven.0.username.clone();
    let served = Some(ServedFactor::RecoveryCode);
    let (signed_in, past) =
        open_session_in(app, work.as_mut(), proven, &typed, &brake, served).await?;
    work.commit().await?;
    revoke_tokens_of_ended_sessions(app, scope, &past.sessions).await;
    Ok(signed_in)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        FirstStep, SignedIn, finish_sign_in_with_code, finish_sign_in_with_key,
        sign_in_with_password,
    };
    use crate::error::{ErrorCode, Failure};
    use crate::login::device::DeviceMark;
    use crate::login::session::{
        AuthenticationMethod, ReadSession, SESSION_LIFETIME, ServedFactor, answers_for_its_person,
        open_session, open_session_from_mail,
    };
    use crate::login::steps::webauthn::{KeyProofStart, start_key_proof, verify_key};
    use crate::oidc::scenario::{PASSWORD, Scenario};
    use crate::ports::crypto::{
        CryptoFailure, KeyCeremony, OneTimeCodes, SealPlace, Sealer, TotpEnrollmentText,
        WrappedDataKey,
    };
    use crate::ports::storage::{Storage, StorageError};
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::crypto::{PredictableCodes, TransparentSealer, TrustingKeys, UnservedKeys};
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{hold_data_key, prove_password_of};
    use crate::testkit::memory::MemoryStorage;

    /// A person with an authenticator, and the secret their application holds.
    fn start_enrolled() -> (Scenario, String) {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&ticket);
        (scenario, secret)
    }

    fn give_password(
        scenario: &Scenario,
        password: &str,
        marks: &[DeviceMark],
    ) -> Result<FirstStep, ErrorCode> {
        complete(sign_in_with_password(
            &scenario.app,
            scenario.scope,
            "ada",
            Secret::new(password.as_bytes().to_vec()),
            None,
            marks,
        ))
        .map_err(|failure| failure.code)
    }

    /// Gives the password of `ada` and returns who owes a code.
    fn owe_a_code(scenario: &Scenario, marks: &[DeviceMark]) -> Uuid {
        match give_password(scenario, PASSWORD, marks).expect("a right password") {
            FirstStep::SecondFactorRequired(owed) => {
                assert!(owed.code && owed.key.is_none());
                owed.person.id
            }
            FirstStep::SignedIn(_) => panic!("a person with an authenticator owes a code"),
        }
    }

    fn give_code(
        scenario: &Scenario,
        person: Uuid,
        code: &str,
        marks: &[DeviceMark],
    ) -> Result<SignedIn, ErrorCode> {
        complete(finish_sign_in_with_code(
            &scenario.app,
            scenario.scope,
            scenario.name_first_factor(person),
            code,
            None,
            marks,
        ))
        .map_err(|failure| failure.code)
    }

    fn count_sessions_opened(scenario: &Scenario) -> usize {
        scenario
            .read_event_kinds()
            .iter()
            .filter(|kind| *kind == "session.opened")
            .count()
    }

    #[test]
    fn a_person_with_an_authenticator_gets_no_session_from_their_password_alone() {
        let (scenario, secret) = start_enrolled();
        let opened_before = count_sessions_opened(&scenario);

        let person = owe_a_code(&scenario, &[]);

        assert_eq!(count_sessions_opened(&scenario), opened_before);
        let signed_in = give_code(&scenario, person, &scenario.read_code_now(&secret), &[])
            .expect("a right code");
        assert_eq!(count_sessions_opened(&scenario), opened_before + 1);
        let session = complete(async {
            let mut work = scenario
                .app
                .storage
                .begin(scenario.scope)
                .await
                .expect("a unit of work");
            work.read_session(signed_in.session)
                .await
                .expect("a read")
                .expect("the session")
                .session
        });
        assert_eq!(
            session.methods,
            [
                AuthenticationMethod::Password,
                AuthenticationMethod::OneTimeCode
            ]
        );
    }

    /// The secret of an authenticator opens under the generation it was
    /// sealed under, one before the latest too, in one statement, and no
    /// longer once the realm does not hold it.
    #[test]
    fn an_authenticator_sealed_before_the_latest_data_key_proves_codes_while_its_key_is_held() {
        let (scenario, secret) = start_enrolled();
        let prove = || {
            let person = owe_a_code(&scenario, &[]);
            let code = scenario.read_code_now(&secret);
            let reads = scenario.storage.count_data_key_reads();
            let given = give_code(&scenario, person, &code, &[]).map(|_| ());
            scenario.clock.advance(Duration::from_secs(30));
            (given, scenario.storage.count_data_key_reads() - reads)
        };

        assert_eq!(prove(), (Ok(()), 1));
        complete(hold_data_key(&scenario.app, scenario.scope, 2));
        assert_eq!(prove(), (Ok(()), 1));
        let realm = scenario.scope.realm().as_uuid();
        scenario.storage.remove_data_key(realm, 1);
        assert_eq!(prove(), (Err(ErrorCode::CryptoUnavailable), 1));
    }

    /// A factor committed after her password was read, as her sign-in locks
    /// her to open her session: the password alone opens nothing, and the
    /// next sign-in asks for the factor.
    #[test]
    fn a_factor_set_up_since_the_password_was_read_opens_no_session() {
        use crate::testkit::fixtures::{create_person, create_realm};

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let person = complete(create_person(&app, scope, "ada", PASSWORD)).id;
        storage.give_key_as_person_is_locked(scope.realm(), person);
        let sign_in = || {
            let password = Secret::new(PASSWORD.as_bytes().to_vec());
            complete(sign_in_with_password(
                &app,
                scope,
                "ada",
                password,
                None,
                &[],
            ))
        };

        let refused = sign_in().map(|_| ()).map_err(|failure| failure.code);

        assert_eq!(refused, Err(ErrorCode::SecondFactorNowRequired));
        assert_eq!(storage.count_active_sessions(person), 0, "nothing written");
        let next = sign_in().expect("a right password");
        assert!(
            matches!(next, FirstStep::SecondFactorRequired(_)),
            "{next:?}"
        );
    }

    /// The database is lost as a sign-in past the most sessions of its person
    /// commits: it stands, the node says which session its tokens are left of,
    /// and they are refused with it. One that ends none opens no unit for them.
    #[test]
    fn a_sign_in_stands_though_the_tokens_of_the_session_it_ended_are_left() {
        use crate::audit::EventKind;
        use crate::login::enroll::tests::is_revoked;
        use crate::login::manage::tests::Journal;
        use crate::login::session::{MOST_BROWSER_SESSIONS, find_answering_session};
        use crate::ports::storage::StorageUnavailable::PoolExhausted;

        let scenario = Scenario::start();
        let kept = &scenario.storage;
        let oldest = scenario.sign_in("openid");
        for _ in 1..MOST_BROWSER_SESSIONS {
            scenario.clock.advance(Duration::from_secs(1));
            let begun = kept.count_units_of_work();
            give_password(&scenario, PASSWORD, &[]).expect("a right password");
            assert_eq!(kept.count_units_of_work() - begun, 3, "none ended");
        }
        scenario.clock.advance(Duration::from_secs(1));
        let storage = scenario.storage.clone();
        let lose = Box::new(move || storage.fail_with(PoolExhausted));
        kept.run_after_commit_recording(EventKind::SessionOpened, lose);
        let journal = Journal::default();
        let capture = tracing::subscriber::set_default(journal.clone());

        let signed_in = give_password(&scenario, PASSWORD, &[]);

        drop(capture);
        kept.recover();
        let signed_in = signed_in.expect("a right password").into_signed_in();
        let opened = signed_in.expect("no factor").ticket;
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let found = find_answering_session(&scenario.app, work.as_mut(), &opened);
        assert!(complete(found).expect("a read").is_some(), "it answers");
        let said = journal.0.lock().expect("the journal");
        let of = format!("sessions=[{}]", oldest.ticket.session);
        assert!(said.len() == 1 && said[0].contains(&of), "{said:?}");
        let token = oldest.tokens.refresh_token.expect("a refresh token");
        assert!(!is_revoked(&scenario, &token), "left as it was");
        assert!(scenario.refresh(&token).is_err(), "refused all the same");
    }

    /// The application `ada` holds now, as a code of it serves a sign-in.
    fn name_application(scenario: &Scenario) -> ServedFactor {
        let ada = scenario.find_ada();
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let known = complete(work.read_totp(ada)).expect("a read");
        let sealed_secret = known.expect("an application").sealed_secret;
        ServedFactor::Application { sealed_secret }
    }

    fn name_key(credential_id: &str) -> ServedFactor {
        let credential_id = credential_id.as_bytes().to_vec();
        ServedFactor::SecurityKey { credential_id }
    }

    /// Opens the session of `ada` that `served` proved, or the password alone,
    /// and tells how it reads, or why none is opened: their active sessions are
    /// then the same.
    fn open_by(
        scenario: &Scenario,
        served: impl Into<Option<ServedFactor>>,
    ) -> Result<ReadSession, ErrorCode> {
        let ada = scenario.find_ada();
        let before = scenario.storage.count_active_sessions(ada);
        let opened = complete(async {
            let app = &scenario.app;
            let mut work = app.storage.begin(scenario.scope).await?;
            let password = prove_password_of(app, work.as_mut(), ada).await;
            let (session, _, _) =
                open_session(app, work.as_mut(), ada, password, served.into()).await?;
            let read = work.read_session(session.id).await?;
            work.commit().await?;
            Ok::<_, Failure>(read.expect("the session"))
        });
        let active = scenario.storage.count_active_sessions(ada);
        assert_eq!(active, before + usize::from(opened.is_ok()));
        opened.map_err(|failure| failure.code)
    }

    /// The factor that served is taken away before the session opens, then
    /// another of its kind is set up in its place, twice while the clock
    /// stands still: the applications carry one date, and are told apart.
    #[test]
    fn a_sign_in_opens_its_session_only_while_its_factor_is_held() {
        use crate::authz::capability::Capability;
        use crate::login::enroll::{remove_security_keys, remove_totp};

        let scenario = Scenario::start();
        let (app, ada) = (&scenario.app, scenario.find_ada());
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        let set_up = || {
            let owner = scenario.sign_in("openid").ticket;
            scenario.enroll_authenticator(&owner);
            scenario.clock.set_back(Duration::from_secs(30));
            let mut work = complete(app.storage.begin(scenario.scope)).expect("a unit");
            complete(work.read_held_factors(ada)).expect("the date of the application")
        };
        let since = set_up();
        let ServedFactor::Application { sealed_secret } = name_application(&scenario) else {
            unreachable!("the application");
        };
        let refused = || {
            let sealed_secret = sealed_secret.clone();
            let opened = open_by(&scenario, ServedFactor::Application { sealed_secret });
            opened.map(|_| ())
        };
        for _ in 0..2 {
            complete(remove_totp(app, &caller, ada)).expect("removed");
            assert_eq!(refused(), Err(ErrorCode::CodeRejected), "taken away");
            assert_eq!(set_up(), since, "the date tells them apart no more");
            assert_eq!(refused(), Err(ErrorCode::CodeRejected), "another one");
        }
        let opened = open_by(&scenario, name_application(&scenario)).expect("the one held");
        assert!(answers_for_its_person(&opened, scenario.app.features));

        complete(remove_totp(app, &caller, ada)).expect("removed");
        let refused = || open_by(&scenario, name_key("k1")).map(|_| ());
        assert_eq!(refused(), Err(ErrorCode::KeyRejected), "no key held");
        for (name, expected) in [("k1", Ok(())), ("k2", Err(ErrorCode::KeyRejected))] {
            let owner = scenario.sign_in("openid").ticket;
            scenario.enroll_security_key(&owner, name);
            assert_eq!(refused(), expected, "{name} held");
            complete(remove_security_keys(app, &caller, ada)).expect("removed");
        }
    }

    /// Each was proved while the account was open, and opens a session as long
    /// as it is: closed since, each is refused as a wrong proof of its kind.
    #[test]
    fn an_account_closed_since_a_proof_opens_no_session_whatever_proved_it() {
        let scenario = Scenario::start();
        let (app, ada) = (&scenario.app, scenario.find_ada());
        let judge = |prove: &dyn Fn() -> Result<(), ErrorCode>, refusal: ErrorCode| {
            for (open, expected) in [(true, Ok(())), (false, Err(refusal)), (true, Ok(()))] {
                scenario.storage.touch_state(|state| {
                    let mut persons = state.persons.values_mut().flatten();
                    let known = persons.find(|known| known.id == ada);
                    known.expect("ada").enabled = open;
                });
                assert_eq!(prove(), expected, "{refusal:?}, open: {open}");
            }
        };
        let by_link = || {
            let opened = complete(async {
                let mut work = app.storage.begin(scenario.scope).await?;
                let now = app.now();
                open_session_from_mail(app, work.as_mut(), ada, now, now).await
            });
            opened.map(|_| ()).map_err(|failure| failure.code)
        };
        let by = |served: Option<ServedFactor>| open_by(&scenario, served).map(|_| ());

        judge(&by_link, ErrorCode::SignInLinkInvalid);
        judge(&|| by(None), ErrorCode::SignInFailed);
        let owner = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&owner);
        let proven = scenario.sign_in_with_code(&secret);
        scenario.draw_recovery_codes(&proven);
        scenario.enroll_security_key(&proven, "k1");
        let application = || by(Some(name_application(&scenario)));
        judge(&application, ErrorCode::CodeRejected);
        judge(&|| by(Some(name_key("k1"))), ErrorCode::KeyRejected);
        let recovery = || by(Some(ServedFactor::RecoveryCode));
        judge(&recovery, ErrorCode::CodeRejected);
    }

    /// The second key is dated ten minutes after the sign-in it proves: the
    /// session is dated now, a key being held since before.
    #[test]
    fn a_sign_in_by_the_second_of_two_keys_opens_a_session_that_answers() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        scenario.enroll_security_key(&owner, "k1");
        scenario.clock.advance(Duration::from_mins(1));
        let first = scenario.sign_in_with_key("k1", 1);
        scenario.clock.advance(Duration::from_mins(10));
        scenario.enroll_security_key(&first, "k2");
        scenario.clock.set_back(Duration::from_mins(10));

        let second = scenario.sign_in_with_key("k2", 1);

        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let read = complete(work.read_session(second.session)).expect("a read");
        let read = read.expect("the session");
        assert_eq!(read.session.authenticated_at, scenario.app.now());
        assert!(answers_for_its_person(&read, scenario.app.features));
    }

    /// Of two keys held, what opens the session is the one that answered.
    #[test]
    fn the_proof_of_a_key_names_the_key_that_answered() {
        let scenario = Scenario::start();
        let (app, scope) = (&scenario.app, scenario.scope);
        let owner = scenario.sign_in("openid").ticket;
        scenario.enroll_security_key(&owner, "k1");
        scenario.clock.advance(Duration::from_mins(1));
        let first = scenario.sign_in_with_key("k1", 1);
        scenario.enroll_security_key(&first, "k2");
        for name in ["k2", "k1"] {
            let mut work = complete(app.storage.begin(scope)).expect("a unit");
            let read = complete(work.read_person(scenario.find_ada())).expect("a read");
            let ada = read.expect("ada");
            let started = complete(start_key_proof(app, work.as_mut(), ada.id));
            drop(work);
            let Ok(KeyProofStart::Started(asked)) = started else {
                unreachable!("she holds two keys");
            };
            let answer = TrustingKeys::answer_proof(&asked.options, name, 2);
            let verified = verify_key(app, scope, &ada, &asked.state, &answer, None, &[]);
            let (_, served) = complete(verified).expect("a right answer");
            let ServedFactor::SecurityKey { credential_id } = served else {
                unreachable!("a key served");
            };
            assert_eq!(credential_id, name.as_bytes());
        }
    }

    #[test]
    fn a_session_is_dated_no_earlier_than_the_factor_that_proved_it() {
        for by_key in [false, true] {
            let scenario = Scenario::start();
            let owner = scenario.sign_in("openid").ticket;
            scenario.clock.advance(Duration::from_mins(10));
            let since = scenario.app.now();
            let mut ahead = Duration::from_mins(10);
            let served = if by_key {
                scenario.enroll_security_key(&owner, "k1");
                name_key("k1")
            } else {
                scenario.enroll_authenticator(&owner);
                ahead += Duration::from_secs(30);
                name_application(&scenario)
            };
            scenario.clock.set_back(ahead);

            let opened = open_by(&scenario, served).expect("a session");

            assert_eq!(opened.session.authenticated_at, since);
            let expiry = scenario.app.now() + SESSION_LIFETIME;
            assert_eq!(opened.session.expires_at, expiry, "no longer for that");
            assert!(answers_for_its_person(&opened, scenario.app.features));
        }
    }

    #[test]
    fn a_code_serves_once_and_the_code_of_another_minute_does_not_serve() {
        let (scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        let code = scenario.read_code_now(&secret);

        assert!(give_code(&scenario, person, &code, &[]).is_ok());
        assert_eq!(
            give_code(&scenario, person, &code, &[]).map(|_| ()),
            Err(ErrorCode::CodeRejected),
            "a code someone read over a shoulder is spent"
        );

        scenario.clock.advance(Duration::from_mins(5));
        assert_eq!(
            give_code(&scenario, person, &code, &[]).map(|_| ()),
            Err(ErrorCode::CodeRejected)
        );
        assert!(give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).is_ok());
    }

    #[test]
    fn guessed_codes_lock_the_name_as_guessed_passwords_do() {
        let (scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);

        for _ in 0..5 {
            assert_eq!(
                give_code(&scenario, person, "000000", &[]).map(|_| ()),
                Err(ErrorCode::CodeRejected)
            );
        }

        assert_eq!(
            give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).map(|_| ()),
            Err(ErrorCode::CodeRejected),
            "the right code comes too late: the name is locked"
        );
        assert_eq!(
            give_password(&scenario, PASSWORD, &[]).map(|_| ()),
            Err(ErrorCode::SignInFailed),
            "the guesses of both steps are counted under one name"
        );
    }

    #[test]
    fn ten_wrong_codes_in_a_row_suspend_the_codes_of_a_person_until_an_administrator_resumes_them()
    {
        use crate::authz::admin::authorize_admin_call;
        use crate::authz::capability::Capability;
        use crate::login::enroll::resume_codes;
        use crate::testkit::fixtures::create_administrator;

        let (scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        let next_step = || scenario.clock.advance(Duration::from_secs(30));
        // Each guess from an address of its own: only the person is counted.
        let mut addresses = (1..=u8::MAX).map(|last| std::net::IpAddr::from([192, 0, 2, last]));
        let mut guess = |code: &str| {
            complete(finish_sign_in_with_code(
                &scenario.app,
                scenario.scope,
                scenario.name_first_factor(person),
                code,
                addresses.next(),
                &[],
            ))
            .map(|_| ())
            .map_err(|failure| failure.code)
        };

        // A right code forgets the wrong ones before it.
        for _ in 0..9 {
            assert_eq!(guess("000000"), Err(ErrorCode::CodeRejected));
        }
        for said in ["the tenth is judged", "and forgot the nine before it"] {
            assert_eq!(guess(&scenario.read_code_now(&secret)), Ok(()), "{said}");
            next_step();
        }
        for _ in 0..10 {
            assert_eq!(guess("000000"), Err(ErrorCode::CodeRejected));
        }
        let count_suspensions = || {
            scenario
                .read_event_kinds()
                .iter()
                .filter(|kind| *kind == "authenticator.codes_suspended")
                .count()
        };
        assert_eq!(count_suspensions(), 1, "said at the tenth");
        for _ in 0..2 {
            assert_eq!(
                guess(&scenario.read_code_now(&secret)),
                Err(ErrorCode::CodeRejected),
                "suspended: even the right code is refused"
            );
            assert_eq!(count_suspensions(), 1, "said once");
        }

        let token = complete(create_administrator(
            &scenario.app,
            "acme",
            scenario.scope,
            "operator",
            &[Capability::UserWrite],
        ));
        let operator = complete(authorize_admin_call(
            &scenario.app,
            "acme",
            Some(&token),
            Capability::UserWrite,
        ))
        .expect("an administrator");
        complete(resume_codes(&scenario.app, &operator, person)).expect("resumed");
        next_step();
        assert_eq!(guess(&scenario.read_code_now(&secret)), Ok(()));
    }

    #[test]
    fn codes_refused_without_being_compared_lock_the_name_as_the_compared_ones_do() {
        use crate::login::steps::totp::MAX_CODE_FAILURES;

        let lock_by_guessing = |scenario: &Scenario, person: Uuid| {
            for _ in 0..5 {
                assert_eq!(
                    give_code(scenario, person, "000000", &[]).map(|_| ()),
                    Err(ErrorCode::CodeRejected)
                );
            }
            give_password(scenario, PASSWORD, &[]).map(|_| ())
        };

        let scenario = start_with_a_key();
        let (person, _) = owe_a_key(&scenario);
        assert_eq!(
            lock_by_guessing(&scenario, person),
            Err(ErrorCode::SignInFailed),
            "the codes of a person who has none"
        );

        let (scenario, _) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        guess_codes(&scenario, person, MAX_CODE_FAILURES + 1);
        scenario.clock.advance(Duration::from_mins(10));
        assert_eq!(
            lock_by_guessing(&scenario, person),
            Err(ErrorCode::SignInFailed),
            "the codes of a person whose codes are suspended"
        );
    }

    /// The codes of the double, which keep how many attempts were committed
    /// when each code was compared.
    struct CountedCodes {
        inner: PredictableCodes,
        storage: Arc<MemoryStorage>,
        scope: RealmScope,
        person: Uuid,
        committed: Mutex<Vec<u32>>,
    }

    impl OneTimeCodes for CountedCodes {
        fn make_totp_secret(&self) -> Result<Secret, CryptoFailure> {
            self.inner.make_totp_secret()
        }

        fn find_totp_step(
            &self,
            secret: &Secret,
            code: &str,
            unix_seconds: u64,
        ) -> Result<Option<u64>, CryptoFailure> {
            // Counted once more in a unit of work that is not committed.
            let counted = complete(async {
                let mut work = self.storage.begin(self.scope).await.expect("a unit");
                work.count_code_attempt(self.person, OffsetDateTime::UNIX_EPOCH)
                    .await
                    .expect("a count")
            });
            self.committed.lock().expect("counts").push(counted - 1);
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

    #[test]
    fn a_code_is_compared_once_its_attempt_is_counted_for_good_and_past_the_bound_never() {
        let (mut scenario, _) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        let codes = Arc::new(CountedCodes {
            inner: PredictableCodes::default(),
            storage: scenario.storage.clone(),
            scope: scenario.scope,
            person,
            committed: Mutex::default(),
        });
        scenario.app.one_time_codes = codes.clone();

        guess_codes(&scenario, person, 12);

        let committed = codes.committed.lock().expect("counts").clone();
        assert_eq!(committed, (1..=10).collect::<Vec<u32>>());
    }

    /// A sealer that opens nothing, as a node given another root key.
    struct ShutSealer;

    impl Sealer for ShutSealer {
        fn make_data_key(
            &self,
            tenant: Uuid,
            realm: Uuid,
            generation: u32,
        ) -> Result<WrappedDataKey, CryptoFailure> {
            TransparentSealer.make_data_key(tenant, realm, generation)
        }

        fn seal(
            &self,
            _data_key: &WrappedDataKey,
            _place: &SealPlace,
            _plaintext: &Secret,
        ) -> Result<Vec<u8>, CryptoFailure> {
            Err(CryptoFailure)
        }

        fn open(
            &self,
            _data_key: &WrappedDataKey,
            _place: &SealPlace,
            _sealed: &[u8],
        ) -> Result<Secret, CryptoFailure> {
            Err(CryptoFailure)
        }

        fn read_generation(&self, sealed: &[u8]) -> Option<u32> {
            TransparentSealer.read_generation(sealed)
        }

        fn digest_typed_name(
            &self,
            tenant: Uuid,
            realm: Uuid,
            typed: &[u8],
        ) -> Result<Vec<u8>, CryptoFailure> {
            TransparentSealer.digest_typed_name(tenant, realm, typed)
        }

        fn digest_email_proof(
            &self,
            tenant: Uuid,
            realm: Uuid,
            written: &[u8],
        ) -> Result<Vec<u8>, CryptoFailure> {
            TransparentSealer.digest_email_proof(tenant, realm, written)
        }
    }

    #[test]
    fn a_node_that_opens_no_secret_counts_no_code_and_suspends_nobody() {
        let (mut scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        let sealer = std::mem::replace(&mut scenario.app.sealer, Arc::new(ShutSealer));
        for _ in 0..12 {
            assert_eq!(
                give_code(&scenario, person, "000000", &[]).map(|_| ()),
                Err(ErrorCode::CryptoUnavailable)
            );
        }
        scenario.app.sealer = sealer;

        assert!(give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).is_ok());
    }

    #[test]
    fn a_code_is_asked_of_nobody_who_was_disabled_meanwhile() {
        let (scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        scenario.storage.disable_person("ada");

        assert_eq!(
            give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).map(|_| ()),
            Err(ErrorCode::CodeRejected)
        );
    }

    #[test]
    fn a_browser_the_person_signed_in_from_passes_a_lock_at_the_code_as_at_the_password() {
        let (scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        let mark = give_code(&scenario, person, &scenario.read_code_now(&secret), &[])
            .expect("a right code")
            .device_mark
            .expect("a mark");
        scenario.clock.advance(Duration::from_secs(30));
        for _ in 0..5 {
            assert_eq!(
                give_password(&scenario, "not the password", &[]).map(|_| ()),
                Err(ErrorCode::SignInFailed)
            );
        }

        let marks = std::slice::from_ref(&mark);
        let person = owe_a_code(&scenario, marks);
        assert_eq!(
            give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).map(|_| ()),
            Err(ErrorCode::CodeRejected),
            "from elsewhere the name is locked"
        );
        assert!(
            give_code(&scenario, person, &scenario.read_code_now(&secret), marks).is_ok(),
            "the browser the person signed in from is counted apart"
        );
    }

    /// A person who holds the security key `k1`.
    fn start_with_a_key() -> Scenario {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        scenario.enroll_security_key(&ticket, "k1");
        scenario
    }

    /// Gives the password of `ada` and returns who owes the answer of a key,
    /// and what the key is asked.
    fn owe_a_key(scenario: &Scenario) -> (Uuid, KeyCeremony) {
        match give_password(scenario, PASSWORD, &[]).expect("a right password") {
            FirstStep::SecondFactorRequired(owed) => {
                assert!(!owed.code);
                (owed.person.id, owed.key.expect("a started proof"))
            }
            FirstStep::SignedIn(_) => panic!("a person with a key owes its answer"),
        }
    }

    fn give_key(
        scenario: &Scenario,
        person: Uuid,
        asked: &KeyCeremony,
        counter: u64,
    ) -> Result<SignedIn, ErrorCode> {
        let answer = TrustingKeys::answer_proof(&asked.options, "k1", counter);
        complete(finish_sign_in_with_key(
            &scenario.app,
            scenario.scope,
            scenario.name_first_factor(person),
            &asked.state,
            &answer,
            None,
            &[],
        ))
        .map_err(|failure| failure.code)
    }

    #[test]
    fn a_person_with_a_key_gets_no_session_from_their_password_alone_and_one_from_its_answer() {
        let scenario = start_with_a_key();
        let opened_before = count_sessions_opened(&scenario);

        let (person, asked) = owe_a_key(&scenario);

        assert_eq!(count_sessions_opened(&scenario), opened_before);
        let signed_in = give_key(&scenario, person, &asked, 1).expect("a right answer");
        let session = complete(async {
            let mut work = scenario
                .app
                .storage
                .begin(scenario.scope)
                .await
                .expect("a unit of work");
            work.read_session(signed_in.session)
                .await
                .expect("a read")
                .expect("the session")
                .session
        });
        assert_eq!(
            session.methods,
            [
                AuthenticationMethod::Password,
                AuthenticationMethod::SecurityKey
            ]
        );
    }

    #[test]
    fn an_answer_whose_counter_does_not_move_forward_is_refused() {
        let scenario = start_with_a_key();
        let (person, asked) = owe_a_key(&scenario);
        assert!(give_key(&scenario, person, &asked, 3).is_ok());

        let (person, asked) = owe_a_key(&scenario);
        assert_eq!(
            give_key(&scenario, person, &asked, 3).map(|_| ()),
            Err(ErrorCode::KeyRejected),
            "a copy of the key answers with a counter that stood still"
        );
        assert_eq!(
            scenario.read_event_kinds().last().map(String::as_str),
            Some("authenticator.key_copy_suspected"),
            "and the chain says so"
        );
        assert_eq!(
            give_key(&scenario, person, &asked, 2).map(|_| ()),
            Err(ErrorCode::KeyRejected)
        );
        assert!(give_key(&scenario, person, &asked, 4).is_ok());
    }

    #[test]
    fn a_key_taken_away_after_the_challenge_was_made_proves_nothing() {
        use crate::authz::admin::authorize_admin_call;
        use crate::authz::capability::Capability;
        use crate::login::enroll::remove_security_keys;
        use crate::testkit::fixtures::create_administrator;

        let scenario = start_with_a_key();
        let (person, asked) = owe_a_key(&scenario);
        let token = complete(create_administrator(
            &scenario.app,
            "acme",
            scenario.scope,
            "operator",
            &[Capability::UserWrite],
        ));
        let operator = complete(authorize_admin_call(
            &scenario.app,
            "acme",
            Some(&token),
            Capability::UserWrite,
        ))
        .expect("an administrator");
        complete(remove_security_keys(&scenario.app, &operator, person)).expect("removed");

        assert_eq!(
            give_key(&scenario, person, &asked, 1).map(|_| ()),
            Err(ErrorCode::KeyRejected)
        );
    }

    #[test]
    fn refused_answers_lock_the_name_as_wrong_codes_do() {
        let scenario = start_with_a_key();
        let (person, asked) = owe_a_key(&scenario);
        let of_another = TrustingKeys::answer_proof(&asked.options, "not-held", 1);
        for _ in 0..5 {
            let refused = complete(finish_sign_in_with_key(
                &scenario.app,
                scenario.scope,
                scenario.name_first_factor(person),
                &asked.state,
                &of_another,
                None,
                &[],
            ));
            assert_eq!(
                refused.map(|_| ()).map_err(|failure| failure.code),
                Err(ErrorCode::KeyRejected)
            );
        }

        assert_eq!(
            give_key(&scenario, person, &asked, 1).map(|_| ()),
            Err(ErrorCode::KeyRejected),
            "the right answer comes too late: the name is locked"
        );
    }

    #[test]
    fn a_person_with_a_code_and_a_key_is_offered_both_and_let_in_by_either() {
        let (scenario, secret) = start_enrolled();
        let proved = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&proved, "k1");
        scenario.clock.advance(Duration::from_secs(30));

        let FirstStep::SecondFactorRequired(owed) =
            give_password(&scenario, PASSWORD, &[]).expect("a right password")
        else {
            panic!("a person with two factors owes one");
        };
        assert!(owed.code, "a code is offered");
        let asked = owed.key.expect("and a key");
        assert!(give_key(&scenario, owed.person.id, &asked, 1).is_ok());

        let person = owe_a_code_beside_a_key(&scenario);
        assert!(give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).is_ok());
    }

    /// Gives the password of `ada`, who holds a code and a key, and returns
    /// who owes one of them.
    fn owe_a_code_beside_a_key(scenario: &Scenario) -> Uuid {
        match give_password(scenario, PASSWORD, &[]).expect("a right password") {
            FirstStep::SecondFactorRequired(owed) => {
                assert!(owed.code && owed.key.is_some());
                owed.person.id
            }
            FirstStep::SignedIn(_) => panic!("a person with two factors owes one"),
        }
    }

    /// Gives a wrong code for `person` `times` times, from an address of its
    /// own each time: only the person and the name are counted.
    fn guess_codes(scenario: &Scenario, person: Uuid, times: u32) {
        for last in 1..=times {
            let address = std::net::IpAddr::from([192, 0, 2, u8::try_from(last).expect("a byte")]);
            let refused = complete(finish_sign_in_with_code(
                &scenario.app,
                scenario.scope,
                scenario.name_first_factor(person),
                "000000",
                Some(address),
                &[],
            ));
            assert_eq!(
                refused.map(|_| ()).map_err(|failure| failure.code),
                Err(ErrorCode::CodeRejected)
            );
        }
    }

    /// Spends what `address` may attempt in the window, on a name nobody
    /// has: one attempt more is refused before anything is hashed.
    fn spend_attempts_of(scenario: &Scenario, address: std::net::IpAddr) {
        use crate::login::throttle::MAX_RECENT_ATTEMPTS_PER_ADDRESS;

        let attempt = || {
            complete(sign_in_with_password(
                &scenario.app,
                scenario.scope,
                "nobody",
                Secret::new(b"a guess".to_vec()),
                Some(address),
                &[],
            ))
            .map(|_| ())
            .map_err(|failure| failure.code)
        };
        for _ in 0..MAX_RECENT_ATTEMPTS_PER_ADDRESS {
            assert_eq!(attempt(), Err(ErrorCode::SignInFailed));
        }
        assert_eq!(
            attempt(),
            Err(ErrorCode::HashingBusy),
            "the address spent what it may attempt"
        );
    }

    #[test]
    fn a_bound_the_node_raises_lets_an_address_attempt_past_the_default_and_no_further() {
        use crate::login::throttle::MAX_RECENT_ATTEMPTS_PER_ADDRESS;

        let mut scenario = Scenario::start();
        let raised = MAX_RECENT_ATTEMPTS_PER_ADDRESS + 5;
        scenario.app.settings.address_bounds.sign_in_attempts = raised;
        let address = std::net::IpAddr::from([203, 0, 113, 7]);
        let attempt = || {
            complete(sign_in_with_password(
                &scenario.app,
                scenario.scope,
                "nobody",
                Secret::new(b"a guess".to_vec()),
                Some(address),
                &[],
            ))
            .map(|_| ())
            .map_err(|failure| failure.code)
        };
        for _ in 0..raised {
            assert_eq!(
                attempt(),
                Err(ErrorCode::SignInFailed),
                "an attempt within the raised bound is judged"
            );
        }

        assert_eq!(
            attempt(),
            Err(ErrorCode::HashingBusy),
            "the attempt past the raised bound is turned away"
        );
    }

    #[test]
    fn a_second_step_is_not_counted_against_what_its_address_may_attempt() {
        let address = std::net::IpAddr::from([203, 0, 113, 7]);
        let (scenario, secret) = start_enrolled();
        let person = owe_a_code(&scenario, &[]);
        spend_attempts_of(&scenario, address);

        let by_code = complete(finish_sign_in_with_code(
            &scenario.app,
            scenario.scope,
            scenario.name_first_factor(person),
            &scenario.read_code_now(&secret),
            Some(address),
            &[],
        ));
        assert_eq!(
            by_code.map(|_| ()).map_err(|failure| failure.code),
            Ok(()),
            "nothing is hashed for a code"
        );

        let scenario = start_with_a_key();
        let (person, asked) = owe_a_key(&scenario);
        spend_attempts_of(&scenario, address);
        let by_key = complete(finish_sign_in_with_key(
            &scenario.app,
            scenario.scope,
            scenario.name_first_factor(person),
            &asked.state,
            &TrustingKeys::answer_proof(&asked.options, "k1", 1),
            Some(address),
            &[],
        ));
        assert_eq!(
            by_key.map(|_| ()).map_err(|failure| failure.code),
            Ok(()),
            "nor for the answer of a key"
        );
    }

    #[test]
    fn a_key_that_counts_nothing_answers_zero_each_time_and_is_let_in_each_time() {
        let scenario = start_with_a_key();

        for _ in 0..2 {
            let (person, asked) = owe_a_key(&scenario);
            assert_eq!(
                give_key(&scenario, person, &asked, 0).map(|_| ()),
                Ok(()),
                "a counter that stays at zero tells no copy"
            );
        }
    }

    #[test]
    fn a_proven_key_forgets_the_codes_the_person_got_wrong_short_of_a_suspension() {
        use crate::login::steps::totp::MAX_CODE_FAILURES;

        let (scenario, secret) = start_enrolled();
        let proved = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&proved, "k1");
        let person = owe_a_code_beside_a_key(&scenario);
        guess_codes(&scenario, person, MAX_CODE_FAILURES - 1);
        // Past the window that locks the name for whoever comes from no address.
        scenario.clock.advance(Duration::from_mins(10));

        scenario.sign_in_with_key("k1", 1);

        // Counted once more in a unit of work that is not committed.
        let counted = complete(async {
            let mut work = scenario
                .app
                .storage
                .begin(scenario.scope)
                .await
                .expect("a unit of work");
            work.count_code_attempt(person, scenario.app.now())
                .await
                .expect("a count")
        });
        assert_eq!(counted, 1, "the key forgot the nine wrong codes");
    }

    #[test]
    fn a_proven_key_lets_the_person_in_and_leaves_their_suspended_codes_suspended() {
        use crate::login::steps::totp::MAX_CODE_FAILURES;

        let (scenario, secret) = start_enrolled();
        let proved = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&proved, "k1");
        let person = owe_a_code_beside_a_key(&scenario);
        guess_codes(&scenario, person, MAX_CODE_FAILURES);
        scenario.clock.advance(Duration::from_mins(10));

        scenario.sign_in_with_key("k1", 1);

        let person = owe_a_code_beside_a_key(&scenario);
        assert_eq!(
            give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).map(|_| ()),
            Err(ErrorCode::CodeRejected),
            "only an administrator resumes suspended codes"
        );
    }

    #[test]
    fn a_proven_key_gives_no_code_back_to_a_person_who_spent_them_all_unsaid() {
        use crate::login::steps::totp::{MAX_CODE_FAILURES, SUSPENDING_COUNT};

        let (scenario, secret) = start_enrolled();
        let proved = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&proved, "k1");
        let person = owe_a_code_beside_a_key(&scenario);
        let count_one_more = || {
            complete(async {
                let mut work = scenario.app.storage.begin(scenario.scope).await?;
                let counted = work.count_code_attempt(person, scenario.app.now()).await?;
                work.commit().await?;
                Ok::<u32, StorageError>(counted)
            })
            .expect("a count")
        };
        // The tenth was lost once it was judged: nothing says the suspension.
        for _ in 0..MAX_CODE_FAILURES {
            count_one_more();
        }

        scenario.sign_in_with_key("k1", 1);

        assert_eq!(count_one_more(), SUSPENDING_COUNT);
    }

    #[test]
    fn codes_given_by_a_person_without_an_application_are_not_counted_and_suspend_nothing() {
        use crate::login::steps::totp::MAX_CODE_FAILURES;

        let scenario = start_with_a_key();
        let (person, _) = owe_a_key(&scenario);
        guess_codes(&scenario, person, MAX_CODE_FAILURES + 1);

        assert!(
            !scenario
                .read_event_kinds()
                .iter()
                .any(|kind| kind == "authenticator.codes_suspended"),
            "a person who has no codes has none suspended"
        );
        // Counted once more in a unit of work that is not committed.
        let counted = complete(async {
            let mut work = scenario
                .app
                .storage
                .begin(scenario.scope)
                .await
                .expect("a unit of work");
            work.count_code_attempt(person, scenario.app.now())
                .await
                .expect("a count")
        });
        assert_eq!(
            counted, 1,
            "none of the codes was counted against the person"
        );
    }

    #[test]
    fn where_keys_are_not_served_a_person_with_a_key_and_an_application_owes_the_code() {
        let (mut scenario, secret) = start_enrolled();
        let proved = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&proved, "k1");
        scenario.clock.advance(Duration::from_secs(30));
        scenario.app.security_keys = Arc::new(UnservedKeys);

        let person = owe_a_code(&scenario, &[]);

        assert!(give_code(&scenario, person, &scenario.read_code_now(&secret), &[]).is_ok());
    }

    #[test]
    fn where_keys_are_not_served_a_person_with_only_a_key_is_told_so_after_their_password() {
        let mut scenario = start_with_a_key();
        scenario.app.security_keys = Arc::new(UnservedKeys);
        let opened_before = count_sessions_opened(&scenario);

        assert_eq!(
            give_password(&scenario, "not the password", &[]).map(|_| ()),
            Err(ErrorCode::SignInFailed),
            "nobody who does not know the password is told"
        );
        assert_eq!(
            give_password(&scenario, PASSWORD, &[]).map(|_| ()),
            Err(ErrorCode::SecurityKeysNotServed)
        );
        assert_eq!(count_sessions_opened(&scenario), opened_before);
    }
}

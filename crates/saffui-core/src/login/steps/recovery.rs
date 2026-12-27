//! The second step of signing in, by a recovery code: one of those a person
//! keeps beside their other factor, each of which serves once.

use std::net::IpAddr;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::totp::{MAX_CODE_FAILURES, SUSPENDING_COUNT, record_refusal};
use crate::app::App;
use crate::directory::Person;
use crate::error::{ErrorCode, Failure};
use crate::login::device::{DeviceMark, find_known_browser, prove_device_marks};
use crate::login::throttle::{Brake, DigestKind};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;

/// How many codes one draw gives.
pub(crate) const RECOVERY_CODE_COUNT: usize = 10;

/// How many random bytes make a code: nobody guesses 120 bits, so that a
/// digest under a key of the deployment is enough to keep one.
pub(crate) const RECOVERY_CODE_BYTES: usize = 15;

/// A code in clear: its bytes are wiped when it goes.
type ClearCode = Zeroizing<[u8; RECOVERY_CODE_BYTES]>;

/// How many signs write a code, of five bits each.
const RECOVERY_CODE_SIGNS: usize = 24;

/// How much of what is typed is read, blanks and hyphens included.
const MOST_TYPED_BYTES: usize = 64;

/// The digits, and the letters but `i`, `l`, `o` and `u`.
const SIGNS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Writes a code as its person reads it: six groups of four signs.
fn write_recovery_code(code: &[u8; RECOVERY_CODE_BYTES]) -> String {
    let mut bytes = [0_u8; 16];
    bytes[1..].copy_from_slice(code);
    let bits = u128::from_be_bytes(bytes);
    // Written at once: a text that grows leaves copies of itself.
    let mut written = String::with_capacity(RECOVERY_CODE_SIGNS + 5);
    for sign in 0..RECOVERY_CODE_SIGNS {
        if sign > 0 && sign % 4 == 0 {
            written.push('-');
        }
        let [.., low] = (bits >> (5 * (RECOVERY_CODE_SIGNS - 1 - sign))).to_be_bytes();
        written.push(char::from(SIGNS[usize::from(low & 31)]));
    }
    written
}

/// Reads a code as it was typed: blanks, hyphens and case say nothing, `i`
/// and `l` are read `1`, and `o` is read `0`. Anything else is no code.
fn read_typed_recovery_code(typed: &Secret) -> Option<ClearCode> {
    let typed = typed.expose();
    if typed.len() > MOST_TYPED_BYTES {
        return None;
    }
    let (mut bits, mut signs) = (0_u128, 0);
    for typed in typed.iter().map(u8::to_ascii_lowercase) {
        let sign = match typed {
            b'-' => continue,
            blank if blank.is_ascii_whitespace() => continue,
            b'i' | b'l' => b'1',
            b'o' => b'0',
            other => other,
        };
        let value = (0_u128..).zip(SIGNS).find(|(_, known)| **known == sign)?.0;
        signs += 1;
        bits = bits << 5 | value;
    }
    let [_, code @ ..] = bits.to_be_bytes();
    (signs == RECOVERY_CODE_SIGNS).then_some(Zeroizing::new(code))
}

/// What is kept of a code: nobody tries codes against it without the key of
/// the deployment, nor tells that two people hold the same one.
pub(crate) fn digest_recovery_code(
    app: &App,
    scope: RealmScope,
    person: Uuid,
    code: &ClearCode,
) -> Result<Vec<u8>, Failure> {
    let written = Zeroizing::new(
        [
            &[DigestKind::RecoveryCode as u8],
            &person.as_bytes()[..],
            &code[..],
        ]
        .concat(),
    );
    app.sealer
        .digest_typed_name(scope.tenant().as_uuid(), scope.realm().as_uuid(), &written)
        .map_err(|_| Failure::new(ErrorCode::CryptoUnavailable))
}

/// Draws the codes of a person: each as it is shown, and what is kept of it.
pub(crate) fn draw_recovery_codes(
    app: &App,
    scope: RealmScope,
    person: Uuid,
) -> Result<(Vec<Secret>, Vec<Vec<u8>>), Failure> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut digests = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut code = ClearCode::default();
        app.random
            .fill(&mut code[..])
            .map_err(|_| Failure::new(ErrorCode::CryptoUnavailable))?;
        digests.push(digest_recovery_code(app, scope, person, &code)?);
        codes.push(Secret::new(write_recovery_code(&code).into_bytes()));
    }
    Ok((codes, digests))
}

/// A code just spent, in a unit of work that is not committed: dropped, the
/// code is held again.
pub(crate) struct SpentCode {
    /// The brake the code was counted under, for the flow to clear.
    pub(crate) brake: Brake,
    pub(crate) work: Box<dyn UnitOfWork>,
}

/// Spends a recovery code of a person, counted and refused as
/// [`super::totp::verify_code`] counts and refuses a code of their
/// application, under the same counter: ten wrong in a row suspend both. A
/// person who holds no code, the last one spent included, is counted under
/// their name alone.
///
/// The attempt is counted, and committed, before the code is looked for. The
/// code is spent in a second unit, given back open, for the session to be
/// opened in it: should that fail, the attempt stays counted and the code is
/// not spent. A code whose digest cannot be made counts nothing.
///
/// # Errors
///
/// Returns [`ErrorCode::CodeRejected`] for every refusal, or the storage
/// failure.
pub(crate) async fn verify_recovery_code(
    app: &App,
    scope: RealmScope,
    person: &Person,
    typed: &Secret,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<SpentCode, Failure> {
    let rejected = || Failure::new(ErrorCode::CodeRejected);
    let name = person.username.as_str();
    let mut brake = Brake::of(app, scope, name, caller)?;
    let now = app.now();
    let proven = prove_device_marks(app, scope, known_browsers, name, now)?;
    let digest = read_typed_recovery_code(typed)
        .map(|code| digest_recovery_code(app, scope, person.id, &code))
        .transpose()?;

    let mut work = app.storage.begin(scope).await?;
    if let Some(device) = find_known_browser(work.as_mut(), &proven, Some(person), now).await? {
        brake.count_browser_apart(app, scope, name, device)?;
    }
    if brake.is_name_locked(work.as_mut(), now).await? {
        work.commit().await?;
        return Err(rejected());
    }
    let held = work.read_recovery_codes(person.id).await?;
    if held.is_none_or(|held| held.left == 0) {
        brake.record_failure(work.as_mut(), now).await?;
        work.commit().await?;
        return Err(rejected());
    }
    let attempts = work.count_code_attempt(person.id, now).await?;
    if attempts > MAX_CODE_FAILURES {
        record_refusal(app, work.as_mut(), &brake, person.id, attempts, now).await?;
        work.commit().await?;
        return Err(rejected());
    }
    work.commit().await?;

    let mut work = app.storage.begin(scope).await?;
    let spent = match &digest {
        Some(digest) => work.spend_recovery_code(person.id, digest).await?,
        None => false,
    };
    if spent {
        // Below the bound: attempts counted meanwhile may have suspended the
        // codes, and no code resumes them.
        work.clear_code_attempts_below(person.id, SUSPENDING_COUNT)
            .await?;
        return Ok(SpentCode { brake, work });
    }
    // Counted once more after the last of them, as a code of the application.
    let now = app.now();
    let counted = if attempts == MAX_CODE_FAILURES {
        work.count_code_attempt(person.id, now).await?
    } else {
        attempts
    };
    record_refusal(app, work.as_mut(), &brake, person.id, counted, now).await?;
    work.commit().await?;
    Err(rejected())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;

    use super::{ClearCode, digest_recovery_code, read_typed_recovery_code, write_recovery_code};
    use crate::authz::capability::Capability;
    use crate::error::ErrorCode;
    use crate::login::enroll::resume_codes;
    use crate::login::enroll::tests::{answers, count_one_more_code, is_revoked, use_session};
    use crate::login::session::{MOST_BROWSER_SESSIONS, SessionTicket};
    use crate::login::steps::totp::SUSPENDING_COUNT;
    use crate::oidc::scenario::Scenario;
    use crate::ports::storage::{
        RealmLocation, Storage, StorageError, StorageUnavailable, UnitOfWork,
    };
    use crate::secret::Secret;
    use crate::tenancy::{RealmName, RealmScope};
    use crate::testkit::drive::complete;
    use crate::testkit::memory::MemoryStorage;

    const WRONG: &str = "0000-0000-0000-0000-0000-0000";
    const REJECTED: Result<(), ErrorCode> = Err(ErrorCode::CodeRejected);

    #[test]
    fn a_code_is_read_as_it_is_written_whatever_its_case_and_its_blanks() {
        let read = |typed: &str| read_typed_recovery_code(&Secret::new(typed.as_bytes().to_vec()));
        let counted: [u8; 15] = std::array::from_fn(|at| u8::try_from(at).expect("a byte"));
        let written = "000g-40r4-0m30-e209-185g-r38e";
        assert_eq!(write_recovery_code(&counted), written);
        assert_eq!(write_recovery_code(&[0xff; 15]), "zzzz-".repeat(6)[..29]);

        let blank = format!("{written:>64}");
        for typed in [
            written,
            "000G40R40M30E209185GR38E",
            "ooOg 4or4 OM3o\te2o9 i85g-r38e",
            &blank,
        ] {
            assert_eq!(read(typed).as_deref(), Some(&counted), "{typed}");
        }
        assert_eq!(read("lIi1-1111-1111-1111-1111-1111"), read(&"1".repeat(24)));
        let too_long = format!("{written:>65}");
        let (short, long) = ("0".repeat(23), "0".repeat(25));
        for typed in ["", &short, &long, &written.replace('g', "u"), &too_long] {
            assert_eq!(read(typed), None, "{typed}");
        }
    }

    #[test]
    fn what_is_kept_of_a_code_differs_from_one_person_to_another() {
        let scenario = Scenario::start();
        let code = ClearCode::new([7; 15]);
        let digest = |person| {
            let digest = digest_recovery_code(&scenario.app, scenario.scope, person, &code);
            digest.expect("a digest")
        };
        let (ada, bob) = (scenario.find_ada(), uuid::Uuid::from_u128(7));

        assert_eq!(digest(ada), digest(ada));
        assert_ne!(digest(ada), digest(bob));
    }

    /// `ada`, the secret of her application and her recovery codes, drawn
    /// from the session the application opened.
    fn start_with_codes() -> (Scenario, String, Vec<String>) {
        let scenario = Scenario::start();
        let secret = scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
        let codes = scenario.draw_recovery_codes(&scenario.sign_in_with_code(&secret));
        scenario.clock.advance(Duration::from_secs(30));
        (scenario, secret, codes)
    }

    fn guess(scenario: &Scenario, code: &str) -> Result<(), ErrorCode> {
        scenario.sign_in_with_recovery_code(code).map(|_| ())
    }

    /// A code of the application of `ada`, given from an address of its own.
    fn guess_application(scenario: &Scenario, code: &str) -> Result<(), ErrorCode> {
        use crate::login::flow::finish_sign_in_with_code;

        let address = std::net::IpAddr::from([203, 0, 113, 7]);
        let ada = scenario.name_first_factor(scenario.find_ada());
        complete(finish_sign_in_with_code(
            &scenario.app,
            scenario.scope,
            ada,
            code,
            Some(address),
            &[],
        ))
        .map(|_| ())
        .map_err(|failure| failure.code)
    }

    fn count_left(scenario: &Scenario) -> Option<u32> {
        let read = complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            work.read_recovery_codes(scenario.find_ada()).await
        });
        read.expect("a read").map(|set| set.left)
    }

    fn count_suspensions(scenario: &Scenario) -> usize {
        let kinds = scenario.read_event_kinds();
        let suspended = |kind: &&String| *kind == "authenticator.codes_suspended";
        kinds.iter().filter(suspended).count()
    }

    #[test]
    fn a_wrong_code_is_counted_and_the_tenth_suspends_them_all() {
        let (scenario, secret, codes) = start_with_codes();
        let ada = scenario.find_ada();
        assert_eq!(guess(&scenario, WRONG), REJECTED);
        assert_eq!(guess(&scenario, "no code"), REJECTED, "nor readable");
        assert_eq!(count_one_more_code(&scenario, ada), 3, "both are counted");

        for _ in 3..9 {
            assert_eq!(guess(&scenario, WRONG), REJECTED);
        }
        assert_eq!(count_suspensions(&scenario), 0);
        assert_eq!(guess(&scenario, WRONG), REJECTED, "the tenth");
        for _ in 0..2 {
            assert_eq!(count_suspensions(&scenario), 1, "said once");
            assert_eq!(guess(&scenario, &codes[0]), REJECTED, "the right one too");
        }
        assert_eq!(count_left(&scenario), Some(10), "none is spent");
        let code = scenario.read_code_now(&secret);
        assert_eq!(guess_application(&scenario, &code), REJECTED, "one counter");
    }

    #[test]
    fn a_right_code_at_the_tenth_attempt_is_let_in_and_forgets_the_nine_before() {
        let (scenario, _, codes) = start_with_codes();
        for _ in 0..5 {
            assert_eq!(guess(&scenario, WRONG), REJECTED);
        }
        for _ in 5..9 {
            assert_eq!(guess_application(&scenario, "000000"), REJECTED);
        }

        let opened = scenario.sign_in_with_recovery_code(&codes[0]);

        let mut proven = use_session(&scenario, opened.expect("the tenth is judged"));
        assert!(answers(&scenario, &mut proven));
        assert_eq!(count_one_more_code(&scenario, scenario.find_ada()), 1);
        assert_eq!(guess(&scenario, &codes[0]), REJECTED, "it served once");
        assert_eq!(count_left(&scenario), Some(9));
    }

    #[test]
    fn a_sign_in_by_a_code_revokes_the_tokens_of_the_session_it_ends() {
        let (scenario, secret, codes) = start_with_codes();
        let oldest = use_session(&scenario, scenario.sign_in_with_code(&secret));
        for _ in 1..MOST_BROWSER_SESSIONS {
            scenario.clock.advance(Duration::from_secs(30));
            scenario.sign_in_with_code(&secret);
        }
        assert!(!is_revoked(&scenario, &oldest.refresh_token));

        assert_eq!(guess(&scenario, &codes[0]), Ok(()));

        assert!(is_revoked(&scenario, &oldest.refresh_token));
    }

    #[test]
    fn suspended_codes_are_resumed_by_an_administrator_and_not_by_a_key() {
        let (scenario, secret, codes) = start_with_codes();
        let owner = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&owner, "k1");
        for _ in 1..SUSPENDING_COUNT {
            count_one_more_code(&scenario, scenario.find_ada());
        }
        assert_eq!(guess(&scenario, &codes[0]), REJECTED, "the eleventh");
        assert_eq!(count_suspensions(&scenario), 1);

        scenario.sign_in_with_key("k1", 1);
        assert_eq!(guess(&scenario, &codes[0]), REJECTED, "a key resumes none");

        let operator = scenario.name_operator(&[Capability::UserWrite]);
        complete(resume_codes(&scenario.app, &operator, scenario.find_ada())).expect("resumed");
        assert_eq!(guess(&scenario, &codes[0]), Ok(()));
    }

    /// A recovery code of `ada`, given each time from the same address.
    fn give_from_one_address(scenario: &Scenario, code: &str) -> Result<(), ErrorCode> {
        use crate::login::flow::finish_sign_in_with_recovery_code;

        let address = Some(std::net::IpAddr::from([203, 0, 113, 7]));
        let (app, scope) = (&scenario.app, scenario.scope);
        let ada = scenario.name_first_factor(scenario.find_ada());
        let typed = Secret::new(code.as_bytes().to_vec());
        let given = finish_sign_in_with_recovery_code(app, scope, ada, &typed, address, &[]);
        complete(given).map(|_| ()).map_err(|failure| failure.code)
    }

    #[test]
    fn guessed_codes_lock_the_name_and_the_right_one_is_then_neither_counted_nor_spent() {
        let (scenario, _, codes) = start_with_codes();
        for _ in 0..5 {
            assert_eq!(give_from_one_address(&scenario, WRONG), REJECTED);
        }

        assert_eq!(give_from_one_address(&scenario, &codes[0]), REJECTED);

        assert_eq!(count_one_more_code(&scenario, scenario.find_ada()), 6);
        assert_eq!(count_left(&scenario), Some(10));
    }

    /// Without a set, then with one all spent, what is typed is counted under
    /// the name alone.
    #[test]
    fn a_person_with_no_code_left_is_counted_under_their_name_alone() {
        use crate::login::flow::sign_in_with_password;
        use crate::oidc::scenario::PASSWORD;

        for spent in [false, true] {
            let scenario = Scenario::start();
            let secret = scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
            if spent {
                let owner = scenario.sign_in_with_code(&secret);
                for code in scenario.draw_recovery_codes(&owner) {
                    assert_eq!(guess(&scenario, &code), Ok(()));
                }
            }
            let address = Some(std::net::IpAddr::from([203, 0, 113, 7]));
            let (app, scope, ada) = (&scenario.app, scenario.scope, scenario.find_ada());
            for _ in 0..5 {
                assert_eq!(give_from_one_address(&scenario, WRONG), REJECTED);
            }

            assert_eq!(count_one_more_code(&scenario, ada), 1, "spent: {spent}");
            let password = Secret::new(PASSWORD.as_bytes().to_vec());
            let locked = sign_in_with_password(app, scope, "ada", password, address, &[]);
            assert_eq!(
                complete(locked).map(|_| ()).map_err(|failure| failure.code),
                Err(ErrorCode::SignInFailed),
                "the name is locked from there, spent: {spent}"
            );
        }
    }

    /// What happens as the fourth unit of work of a sign-in opens: the person
    /// found, then read, the attempt counted, and the code about to be spent.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Meanwhile {
        /// Another attempt is counted, and committed.
        Counted,
        /// The storage opens no unit any more.
        Lost,
    }

    /// The storage of the doubles, with what happens between the two units
    /// of the judge.
    struct CountedBetweenUnits {
        inner: Arc<MemoryStorage>,
        person: uuid::Uuid,
        meanwhile: Meanwhile,
        /// The units opened, and how many attempts the other one made it.
        seen: Mutex<(usize, Option<u32>)>,
    }

    #[async_trait]
    impl Storage for CountedBetweenUnits {
        async fn probe(&self) -> Result<(), StorageUnavailable> {
            self.inner.probe().await
        }

        async fn locate_realm(
            &self,
            name: &RealmName,
        ) -> Result<Option<RealmLocation>, StorageError> {
            self.inner.locate_realm(name).await
        }

        async fn begin(&self, scope: RealmScope) -> Result<Box<dyn UnitOfWork>, StorageError> {
            let opened = {
                let mut seen = self.seen.lock().expect("the units");
                seen.0 += 1;
                seen.0
            };
            if opened == 4 && self.meanwhile == Meanwhile::Lost {
                return Err(StorageUnavailable::PoolExhausted.into());
            }
            if opened == 4 {
                let now = time::OffsetDateTime::UNIX_EPOCH;
                let mut other = self.inner.begin(scope).await?;
                let counted = other.count_code_attempt(self.person, now).await?;
                other.commit().await?;
                self.seen.lock().expect("the units").1 = Some(counted);
            }
            self.inner.begin(scope).await
        }

        async fn begin_snapshot(
            &self,
            scope: RealmScope,
        ) -> Result<Box<dyn UnitOfWork>, StorageError> {
            self.inner.begin_snapshot(scope).await
        }
    }

    /// Gives a right code of `ada` as `meanwhile` happens. Answers what came
    /// of it, and what the other attempt was counted.
    fn give_with(
        scenario: &mut Scenario,
        meanwhile: Meanwhile,
        code: &str,
    ) -> (Result<SessionTicket, ErrorCode>, Option<u32>) {
        let person = scenario.find_ada();
        let storage = Arc::new(CountedBetweenUnits {
            inner: scenario.storage.clone(),
            person,
            meanwhile,
            seen: Mutex::default(),
        });
        scenario.app.storage = storage.clone();
        let given = scenario.sign_in_with_recovery_code(code);
        scenario.app.storage = scenario.storage.clone();
        let counted = storage.seen.lock().expect("the units").1;
        (given, counted)
    }

    #[test]
    fn a_right_code_lets_in_and_resumes_nothing_suspended_beside_it() {
        let (mut scenario, secret, codes) = start_with_codes();
        for _ in 0..9 {
            assert_eq!(guess(&scenario, WRONG), REJECTED);
        }

        let (given, counted) = give_with(&mut scenario, Meanwhile::Counted, &codes[0]);

        assert!(given.is_ok(), "judged at the tenth");
        assert_eq!(counted, Some(SUSPENDING_COUNT), "the eleventh, beside it");
        let resumed = "authenticator.codes_resumed";
        assert!(
            !scenario
                .read_event_kinds()
                .iter()
                .any(|kind| kind == resumed)
        );
        assert_eq!(guess(&scenario, &codes[1]), REJECTED, "still suspended");
        let code = scenario.read_code_now(&secret);
        assert_eq!(guess_application(&scenario, &code), REJECTED);
    }

    #[test]
    fn an_attempt_whose_answer_is_lost_stays_counted_and_its_code_is_not_spent() {
        let (mut scenario, _, codes) = start_with_codes();

        let (given, _) = give_with(&mut scenario, Meanwhile::Lost, &codes[0]);

        assert_eq!(given.map(|_| ()), Err(ErrorCode::StorageUnavailable));
        assert_eq!(count_one_more_code(&scenario, scenario.find_ada()), 2);
        assert_eq!(count_left(&scenario), Some(10));
        assert_eq!(guess(&scenario, &codes[0]), Ok(()), "given again, it opens");
    }

    #[test]
    fn a_code_of_a_set_a_node_ahead_drew_opens_a_session_that_answers() {
        let scenario = Scenario::start();
        let secret = scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
        let owner = scenario.sign_in_with_code(&secret);
        let ahead = Duration::from_mins(10);
        scenario.clock.advance(ahead);
        let codes = scenario.draw_recovery_codes(&owner);
        scenario.clock.set_back(ahead);

        let opened = scenario.sign_in_with_recovery_code(&codes[0]);

        let mut proven = use_session(&scenario, opened.expect("a session"));
        assert!(answers(&scenario, &mut proven));
    }
}

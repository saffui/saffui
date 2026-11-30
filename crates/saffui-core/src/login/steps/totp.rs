//! The second step of signing in: a code of the person's authenticator
//! application.

use std::net::IpAddr;

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::directory::Person;
use crate::error::{ErrorCode, Failure};
use crate::login::device::{DeviceMark, find_known_browser, prove_device_marks};
use crate::login::store::TotpUse;
use crate::login::throttle::Brake;
use crate::ports::crypto::{SealPlace, WrappedDataKey};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;

/// What the secret of an authenticator is sealed for.
pub(crate) const TOTP_SECRET_PURPOSE: &str = "totp-secret";

/// How many codes in a row a person may get wrong, from whatever addresses:
/// past it, their codes are suspended until an administrator resumes them;
/// short of it, a key of theirs that proves itself forgets them. Ten guesses
/// at the three codes each one is compared to leave about three chances in a
/// hundred thousand. The person bounds the codes here, and the name by its
/// lock; the address bounds the hashes, and a code hashes nothing.
pub(crate) const MAX_CODE_FAILURES: u32 = 10;

/// The count that suspends the codes of a person, one past those they may get
/// wrong. The last of them leaves it once it is judged wrong. Should that be
/// lost, the next attempt does, refused whatever it is and never compared.
pub(crate) const SUSPENDING_COUNT: u32 = MAX_CODE_FAILURES + 1;

/// Where the secret of an authenticator is sealed: under the data key of the
/// realm, for the row of its person.
pub(crate) async fn read_secret_place(
    work: &mut dyn UnitOfWork,
    person: Uuid,
) -> Result<(WrappedDataKey, SealPlace), Failure> {
    let scope = work.scope();
    let data_key = work.read_data_key().await?.ok_or_else(|| {
        Failure::with_detail(ErrorCode::CryptoUnavailable, "the realm has no data key")
    })?;
    let place = SealPlace {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        purpose: TOTP_SECRET_PURPOSE,
        row: person,
    };
    Ok((data_key, place))
}

fn fail_crypto(detail: &str) -> Failure {
    Failure::with_detail(ErrorCode::CryptoUnavailable, detail)
}

/// Opens the secret of an authenticator, where it is stored.
async fn open_totp_secret(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    sealed_secret: &[u8],
) -> Result<Secret, Failure> {
    let (data_key, place) = read_secret_place(work, person).await?;
    app.sealer
        .open(&data_key, &place, sealed_secret)
        .map_err(|_| fail_crypto("an authenticator secret does not open where it is stored"))
}

/// The step `code` is the code of at `now`, if it is one: the comparison, and
/// nothing else. It reads and writes nothing.
fn compare_code(
    app: &App,
    secret: &Secret,
    code: &str,
    now: OffsetDateTime,
) -> Result<Option<i64>, Failure> {
    let Ok(seconds) = u64::try_from(now.unix_timestamp()) else {
        return Ok(None);
    };
    let step = app
        .one_time_codes
        .find_totp_step(secret, code.trim(), seconds)
        .map_err(|_| fail_crypto("a one-time code cannot be computed"))?;
    Ok(step.and_then(|step| i64::try_from(step).ok()))
}

/// Tells whether `code` is a code of the sealed secret of `person`, and
/// confirms that secret with it, as long as it is still the one kept. Nothing
/// is counted here: whoever confirms a secret was shown it.
pub(crate) async fn accept_first_code(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    sealed_secret: &[u8],
    code: &str,
) -> Result<bool, Failure> {
    let secret = open_totp_secret(app, work, person, sealed_secret).await?;
    let now = app.now();
    let Some(step) = compare_code(app, &secret, code, now)? else {
        return Ok(false);
    };
    // One operation: a code of a secret replaced or confirmed since it was
    // read is refused.
    Ok(work
        .accept_totp_step(person, sealed_secret, step, TotpUse::Confirmation, now)
        .await?)
}

/// Writes a refused code under the name, and the suspension when `counted` is
/// the count that suspends. The event comes last, after the counters, in the
/// order the opening of a session takes them: the head of the chain stays
/// locked from the event to the commit.
async fn record_refusal(
    app: &App,
    work: &mut dyn UnitOfWork,
    brake: &Brake,
    person: Uuid,
    counted: u32,
    now: OffsetDateTime,
) -> Result<(), Failure> {
    brake.record_failure(work, now).await?;
    if counted == SUSPENDING_COUNT {
        let suspended = json!({ "person_id": person.to_string() });
        record_event(app, work, EventKind::CodesSuspended, suspended).await?;
    }
    Ok(())
}

/// Proves that a person holds their authenticator application, and gives
/// back the brake the code was counted under, for the flow to clear.
///
/// The code is counted under the name, with the guesses of the password: a
/// person who knows the password gets no fresh allowance for the code. A
/// browser the realm keeps for this person answers for its own failures, as
/// it does for the password. Nothing is hashed here: the attempt is not
/// counted against its address. A wrong code, a code already used and a
/// locked name are one refusal, and so are codes suspended: ten wrong in a
/// row, counted under a person who has an application whatever their
/// address, and the right code too is refused until an administrator
/// resumes them: a key the person proves does not. A locked name and
/// suspended codes are refused before the secret is opened.
///
/// An attempt is counted against the person, and committed, before its code
/// is compared: none that was judged waits to be counted, whoever cuts the
/// request short or makes it wait. What the judgment leaves, the failure under
/// the name included, is written in a unit of work of its own. A request lost
/// in between costs an attempt, its code right or wrong. A secret that does
/// not open counts nothing.
///
/// # Errors
///
/// Returns [`ErrorCode::CodeRejected`] for every refusal above, or the
/// storage failure.
pub(crate) async fn verify_code(
    app: &App,
    scope: RealmScope,
    person: &Person,
    code: &str,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<Brake, Failure> {
    let rejected = || Failure::new(ErrorCode::CodeRejected);
    // The name of a person is written as the brake counts what is typed.
    let typed = person.username.as_str();
    let mut brake = Brake::of(app, scope, typed, caller)?;
    let now = app.now();
    let proven = prove_device_marks(app, scope, known_browsers, typed, now)?;

    let mut work = app.storage.begin(scope).await?;
    if let Some(device) = find_known_browser(work.as_mut(), &proven, Some(person), now).await? {
        brake.count_browser_apart(app, scope, typed, device)?;
    }
    if brake.is_name_locked(work.as_mut(), now).await? {
        work.commit().await?;
        return Err(rejected());
    }
    let authenticator = work
        .read_totp(person.id)
        .await?
        .filter(|known| known.confirmed_at.is_some());
    // Counted only for a person who has codes. Attempts that run beside each
    // other each get a count of their own, and none past the bound is judged.
    let Some(known) = authenticator else {
        brake.record_failure(work.as_mut(), now).await?;
        work.commit().await?;
        return Err(rejected());
    };
    let attempts = work.count_code_attempt(person.id, now).await?;
    if attempts > MAX_CODE_FAILURES {
        record_refusal(app, work.as_mut(), &brake, person.id, attempts, now).await?;
        work.commit().await?;
        return Err(rejected());
    }
    // Opened before the commit: a secret that does not open counts nothing.
    let secret = open_totp_secret(app, work.as_mut(), person.id, &known.sealed_secret).await?;
    work.commit().await?;

    let now = app.now();
    let step = compare_code(app, &secret, code, now)?;
    // Not kept while the second unit of work waits.
    drop(secret);
    let mut work = app.storage.begin(scope).await?;
    let accepted = match step {
        // One operation: a code that verifies but was accepted before, by this
        // request or by one that ran beside it, is refused, and so is a code
        // of a secret replaced since it was read.
        Some(step) => {
            let sign_in = TotpUse::SignIn;
            work.accept_totp_step(person.id, &known.sealed_secret, step, sign_in, now)
                .await?
        }
        None => false,
    };
    if accepted {
        // Below the bound: attempts counted meanwhile may have suspended the
        // codes, and only an administrator resumes them.
        work.clear_code_attempts_below(person.id, SUSPENDING_COUNT)
            .await?;
    } else {
        // Counted once more after the last of them: the one count that
        // suspends is reached once, here or by an attempt beside this one.
        let counted = if attempts == MAX_CODE_FAILURES {
            work.count_code_attempt(person.id, now).await?
        } else {
            attempts
        };
        record_refusal(app, work.as_mut(), &brake, person.id, counted, now).await?;
    }
    work.commit().await?;
    if accepted { Ok(brake) } else { Err(rejected()) }
}

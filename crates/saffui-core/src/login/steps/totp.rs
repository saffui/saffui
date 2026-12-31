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
use crate::directory::notice::{Change, tell_person};
use crate::error::{ErrorCode, Failure};
use crate::keys::generations::read_sealing_key;
use crate::login::device::{DeviceMark, find_known_browser, prove_device_marks};
use crate::login::session::ServedFactor;
use crate::login::store::PendingTotp;
use crate::login::throttle::Brake;
use crate::ports::crypto::{SealPlace, WrappedDataKey};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;

/// What the secret of an authenticator is sealed for.
pub(crate) const TOTP_SECRET_PURPOSE: &str = "totp-secret";

/// How many codes in a row a person may get wrong, of their application or
/// among their recovery codes, from whatever addresses: past it, both are
/// suspended until an administrator resumes them or takes the application
/// away, or one is set up; short of it, a key of theirs that proves itself
/// forgets them. Ten guesses at the three codes each one of the application is
/// compared to leave about three chances in a hundred thousand. The person
/// bounds the codes here, and the name by its lock; the address bounds the
/// hashes, and a code hashes nothing.
pub(crate) const MAX_CODE_FAILURES: u32 = 10;

/// The count that suspends the codes of a person, one past those they may get
/// wrong. The last of them leaves it once it is judged wrong. Should that be
/// lost, the next attempt does, refused whatever it is and never compared.
pub(crate) const SUSPENDING_COUNT: u32 = MAX_CODE_FAILURES + 1;

fn place_totp_secret(scope: RealmScope, person: Uuid) -> SealPlace {
    SealPlace {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        purpose: TOTP_SECRET_PURPOSE,
        row: person,
    }
}

/// Where a new secret of an authenticator is sealed: under the latest data
/// key of the realm, for the row of its person.
pub(crate) async fn read_secret_place(
    work: &mut dyn UnitOfWork,
    person: Uuid,
) -> Result<(WrappedDataKey, SealPlace), Failure> {
    let data_key = work.read_data_key().await?.ok_or_else(|| {
        Failure::with_detail(ErrorCode::CryptoUnavailable, "the realm has no data key")
    })?;
    Ok((data_key, place_totp_secret(work.scope(), person)))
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
    let data_key = read_sealing_key(app, work, sealed_secret)
        .await?
        .ok_or_else(|| fail_crypto("the realm holds no data key an authenticator secret names"))?;
    let place = place_totp_secret(work.scope(), person);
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

/// The step `code` is the code of at `now`, of the secret that waits in a
/// session, if it is one. Nothing is counted: the password was asked again
/// and braked just before, and a count of the person would let another of
/// their sessions keep this one from ever setting the application up.
pub(crate) async fn judge_first_code(
    app: &App,
    work: &mut dyn UnitOfWork,
    pending: &PendingTotp,
    code: &str,
    now: OffsetDateTime,
) -> Result<Option<i64>, Failure> {
    let secret = open_totp_secret(app, work, pending.person, &pending.sealed_secret).await?;
    compare_code(app, &secret, code, now)
}

/// Writes a refused code under the name, and the suspension when `counted` is
/// the count that suspends. The event comes last, after the counters, in the
/// order the opening of a session takes them: the head of the chain stays
/// locked from the event to the commit.
pub(super) async fn record_refusal(
    app: &App,
    work: &mut dyn UnitOfWork,
    brake: &Brake,
    person: Uuid,
    counted: u32,
    now: OffsetDateTime,
) -> Result<(), Failure> {
    brake.record_failure(work, now).await?;
    if counted == SUSPENDING_COUNT {
        let mut suspended = json!({ "person_id": person.to_string() });
        let notice = tell_person(app, work, person, Change::CodesSuspended).await?;
        notice.describe_in(&mut suspended);
        record_event(app, work, EventKind::CodesSuspended, suspended).await?;
    }
    Ok(())
}

/// Proves that a person holds their authenticator application, and gives
/// back the brake the code was counted under, for the flow to clear, and the
/// application that served.
///
/// The code is counted under the name, with the guesses of the password: a
/// person who knows the password gets no fresh allowance for the code. A
/// browser the realm keeps for this person answers for its own failures, as
/// it does for the password. Nothing is hashed here: the attempt is not
/// counted against its address. A wrong code, a code already used and a
/// locked name are one refusal, and so are codes suspended: ten wrong in a
/// row, counted under a person who has an application whatever their
/// address, their recovery codes with them, and the right code too is
/// refused until they are resumed, as [`MAX_CODE_FAILURES`] says: a key the
/// person proves does not. A locked name and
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
) -> Result<(Brake, ServedFactor), Failure> {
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
            work.accept_totp_step(person.id, &known.sealed_secret, step)
                .await?
        }
        None => false,
    };
    if accepted {
        // Below the bound: attempts counted meanwhile may have suspended the
        // codes, and no code resumes them.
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
    if !accepted {
        return Err(rejected());
    }
    let sealed_secret = known.sealed_secret;
    Ok((brake, ServedFactor::Application { sealed_secret }))
}

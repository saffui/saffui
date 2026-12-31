//! Setting up a second factor: a person enrolls their authenticator
//! application, and an administrator can take it away.

use std::net::IpAddr;

use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::device::DeviceMark;
use super::manage::Unended;
use super::session::{
    AuthenticationMethod, Ending, FactorKind, HeldFactors, Session, SessionKind, SessionState,
    SessionTicket, Signing, announce_ended_browser_sessions, list_methods_without_possession,
    proves_second_factor, read_proven_session, revoke_tokens_of_ended_sessions,
};
use super::steps::password::verify_password;
use super::steps::totp::{judge_first_code, read_secret_place};
use super::store::{EndedOrHeld, PendingTotp, SecurityKey, TotpConfirmation, TotpStanding};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::directory::Person;
use crate::directory::notice::{Change, tell_person};
use crate::error::{ErrorCode, Failure};
use crate::features::Features;
use crate::oidc::discovery::name_issuer;
use crate::ports::crypto::{KeyRefusal, TotpEnrollmentText};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};

/// Where a person stands with their authenticator application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentState {
    NotEnrolled,
    /// A secret was shown to this session and no code confirmed it yet.
    Pending,
    Enrolled {
        since: OffsetDateTime,
    },
}

struct SignedInPerson {
    realm: RealmName,
    scope: RealmScope,
    work: Box<dyn UnitOfWork>,
    session: Session,
    held: HeldFactors,
    person: Person,
}

/// Finds who a ticket proves, in a unit of work that stays open. Setting
/// up a second factor is for a person who is signed in, and for nobody else:
/// a session whose factor is held no more is refused as one that ended.
async fn require_signed_in_person(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<SignedInPerson, Failure> {
    let required = || Failure::new(ErrorCode::SessionRequired);
    let (realm, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin(scope).await?;
    let ticket = ticket.ok_or_else(required)?;
    let read = read_proven_session(app, work.as_mut(), ticket)
        .await?
        .filter(|read| !read.has_lapsed(app.features))
        .ok_or_else(required)?;
    let person = work
        .read_person(read.session.person)
        .await?
        .filter(|person| person.enabled)
        .ok_or_else(required)?;
    Ok(SignedInPerson {
        realm,
        scope,
        work,
        session: read.session,
        held: read.held,
        person,
    })
}

/// Tells where the signed-in person stands.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session, or the
/// storage failure.
pub async fn describe_enrollment(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<EnrollmentState, Failure> {
    let mut found = require_signed_in_person(app, realm, ticket).await?;
    let (person, session) = (found.person.id, found.session.id);
    let standing = found.work.read_totp_standing(person, session).await?;
    // Set up between the two reads, it is shown the next time.
    Ok(match (standing, found.held.application_since) {
        (TotpStanding { enrolled: true, .. }, Some(since)) => EnrollmentState::Enrolled { since },
        (TotpStanding { pending: true, .. }, _) => EnrollmentState::Pending,
        (TotpStanding { .. }, _) => EnrollmentState::NotEnrolled,
    })
}

/// Makes a secret for the signed-in person and returns what their
/// application enrolls it from. The secret is shown this once, to this
/// session, in place of the one it was shown before: it serves for nothing
/// until a code confirms it from this session, and goes with the session.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session,
/// [`ErrorCode::AuthenticatorAlreadyEnrolled`] when a confirmed
/// authenticator exists, or the storage failure.
pub async fn begin_totp_enrollment(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<TotpEnrollmentText, Failure> {
    let unavailable = |detail: &str| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
    let mut found = require_signed_in_person(app, realm, ticket).await?;
    refuse_unproven_session(&found.session, found.held.holds_any())?;
    let secret = app
        .one_time_codes
        .make_totp_secret()
        .map_err(|_| unavailable("a one-time secret cannot be made"))?;
    let (data_key, place) = read_secret_place(found.work.as_mut(), found.person.id).await?;
    let sealed_secret = app
        .sealer
        .seal(&data_key, &place, &secret)
        .map_err(|_| unavailable("a one-time secret cannot be sealed"))?;
    let pending = PendingTotp {
        session: found.session.id,
        person: found.person.id,
        sealed_secret,
        created_at: app.now(),
    };
    if !found.work.write_pending_totp(&pending).await? {
        return Err(Failure::new(ErrorCode::AuthenticatorAlreadyEnrolled));
    }
    found.work.commit().await?;
    let issuer = name_issuer(&app.settings, &found.realm);
    app.one_time_codes
        .write_totp_enrollment(&issuer, &found.person.username, &secret)
        .map_err(|_| unavailable("a one-time secret cannot be written"))
}

/// Confirms the authenticator of the signed-in person, from the session that
/// was shown its secret. They prove again who they are, with their password,
/// and that their application holds the secret, with one of its codes: a
/// session someone else got hold of sets up nothing. A browser the realm
/// keeps for the person is counted apart, as at sign-in: guesses on the name
/// from elsewhere do not keep them from setting up a factor. The application
/// starts with no code counted against the person: it is not born suspended,
/// and recovery codes suspended before are resumed with it.
/// What the commit leaves is settled after it: a caller that may drop the
/// call runs it as a task.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session,
/// [`ErrorCode::SignInFailed`] for a wrong password,
/// [`ErrorCode::SecondFactorProofRequired`] from a session the password
/// alone opened for a person who holds a factor, [`ErrorCode::CodeRejected`]
/// for a wrong code, or when no secret waits for one in this session or it
/// ended, [`ErrorCode::AuthenticatorAlreadyEnrolled`] when the person holds
/// one already, the secret that waited removed,
/// [`ErrorCode::CryptoUnavailable`] while the mail that tells them cannot be
/// sealed, or the storage failure.
pub async fn confirm_totp_enrollment(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
    password: Secret,
    code: &str,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<(), Failure> {
    let found = require_signed_in_person(app, realm, ticket).await?;
    let issuer = name_issuer(&app.settings, &found.realm);
    let (scope, session, person) = (found.scope, found.session, found.person);
    // No transaction is held while the password is hashed.
    drop(found.work);
    let proven = verify_password(
        app,
        scope,
        &person.username,
        password,
        caller,
        known_browsers,
    )
    .await?;
    if proven.person.id != person.id {
        return Err(Failure::new(ErrorCode::SignInFailed));
    }

    let rejected = || Failure::new(ErrorCode::CodeRejected);
    let mut work = begin_factor_change(app, scope, person.id).await?;
    let now = app.now();
    let ended = ErrorCode::CodeRejected;
    let held_before =
        require_factor_proof(work.as_mut(), app.features, session.id, now, ended).await?;
    let pending = work
        .read_pending_totp(session.id)
        .await?
        .ok_or_else(rejected)?;
    let step = judge_first_code(app, work.as_mut(), &pending, code, now)
        .await?
        .ok_or_else(rejected)?;
    match work.confirm_totp(&pending, step, now).await? {
        TotpConfirmation::Confirmed => {}
        TotpConfirmation::NothingWaits => return Err(rejected()),
        TotpConfirmation::AlreadyEnrolled => {
            // The secret that waited goes all the same.
            work.commit().await?;
            return Err(Failure::new(ErrorCode::AuthenticatorAlreadyEnrolled));
        }
    }
    let codes_voided = void_codes_left_alone(work.as_mut(), person.id, &held_before).await?;
    work.clear_code_attempts(person.id).await?;
    let reach = Reach::FreeBut(session.id);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person.id, reach).await?;
    let mut enrolled = json!({
        "kind": FactorKind::Application.name(),
        "person_id": person.id.to_string(),
        "session_id": session.id.to_string(),
        "ended_session_ids": closed.name_sessions(),
        "sessions_ended": closed.sessions.len(),
        "sessions_held": closed.held.len(),
        "held_session_ids": closed.name_held(),
        "backchannel_notices_queued": closed.notices,
        "backchannel_clients_untold": closed.untold,
        "backchannel_notices_deferred": closed.deferred,
        "recovery_codes_voided": codes_voided,
    });
    let notice = tell_person(app, work.as_mut(), person.id, Change::ApplicationAdded).await?;
    notice.describe_in(&mut enrolled);
    record_event(
        app,
        work.as_mut(),
        EventKind::AuthenticatorEnrolled,
        enrolled,
    )
    .await?;
    work.commit().await?;
    settle_ended_sessions(app, scope, person.id, &closed).await;
    Ok(())
}

/// Takes the authenticator of a person away, on behalf of an administrator:
/// what a person who lost their device asks for. Their recovery codes go with
/// their last factor, and the sessions it proved end with it, as
/// [`close_sessions_of_removal`] says. What the commit leaves is settled after
/// it: a caller that may drop the call runs it as a task.
///
/// # Errors
///
/// Returns [`ErrorCode::AuthenticatorNotFound`] when the person has none set
/// up, a secret only shown to a session included, or the storage failure,
/// which takes nothing away.
pub async fn remove_totp(app: &App, caller: &AdminCaller, person: Uuid) -> Result<(), Failure> {
    let mut work = begin_factor_change(app, caller.scope, person).await?;
    if !work.delete_totp(person).await? {
        return Err(Failure::new(ErrorCode::AuthenticatorNotFound));
    }
    let held = work.read_held_factors(person).await?;
    let codes_voided = void_codes_left_alone(work.as_mut(), person, &held).await?;
    work.clear_code_attempts(person).await?;
    let proved = AuthenticationMethod::OneTimeCode;
    let closed =
        close_sessions_of_removal(app, work.as_mut(), caller, person, proved, &held).await?;
    let mut removed = describe_removal(caller, FactorKind::Application, person, &held, &closed);
    removed["recovery_codes_voided"] = json!(codes_voided);
    let codes_voided = codes_voided > 0;
    let change = Change::ApplicationRemoved { codes_voided };
    let notice = tell_person(app, work.as_mut(), person, change).await?;
    notice.describe_in(&mut removed);
    record_event(app, work.as_mut(), EventKind::AuthenticatorRemoved, removed).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

/// How long a started enrollment of a key waits for the key to answer.
const KEY_ENROLLMENT_LIFETIME: Duration = Duration::minutes(5);
/// How many keys a person may hold: enough for every device they own.
const MAX_SECURITY_KEYS: usize = 10;

/// Tells when each key of the signed-in person was set up, oldest first.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session, or the
/// storage failure.
pub async fn list_key_dates(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
) -> Result<Vec<OffsetDateTime>, Failure> {
    let mut found = require_signed_in_person(app, realm, ticket).await?;
    let keys = found.work.list_security_keys(found.person.id).await?;
    Ok(keys.iter().map(|key| key.created_at).collect())
}

/// Starts the enrollment of a security key for the signed-in person, who
/// proves again who they are with their password: a session someone else
/// got hold of enrolls nothing, and a browser the realm keeps for them is
/// counted apart, as at sign-in. Returns what the page hands to the browser.
/// Where keys are not served, it is refused before the password is hashed.
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session,
/// [`ErrorCode::SecurityKeysNotServed`] where keys are not served,
/// [`ErrorCode::SignInFailed`] for a wrong password,
/// [`ErrorCode::SecondFactorProofRequired`] from a session the password
/// alone opened for a person who holds a factor, [`ErrorCode::KeyRejected`]
/// when the person holds as many keys as one may, or the storage failure.
pub async fn begin_key_enrollment(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
    password: Secret,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<serde_json::Value, Failure> {
    let found = require_signed_in_person(app, realm, ticket).await?;
    if !app.security_keys.are_served() {
        return Err(Failure::new(ErrorCode::SecurityKeysNotServed));
    }
    let (scope, session, person) = (found.scope, found.session, found.person);
    // No transaction is held while the password is hashed.
    drop(found.work);
    let proven = verify_password(
        app,
        scope,
        &person.username,
        password,
        caller,
        known_browsers,
    )
    .await?;
    if proven.person.id != person.id {
        return Err(Failure::new(ErrorCode::SignInFailed));
    }

    let mut work = app.storage.begin(scope).await?;
    require_factor_proof(
        work.as_mut(),
        app.features,
        session.id,
        app.now(),
        ErrorCode::SessionRequired,
    )
    .await?;
    let held: Vec<Vec<u8>> = work
        .list_security_keys(person.id)
        .await?
        .into_iter()
        .map(|key| key.record)
        .collect();
    if held.len() >= MAX_SECURITY_KEYS {
        return Err(Failure::new(ErrorCode::KeyRejected));
    }
    let ceremony = app
        .security_keys
        .start_enrollment(person.id, &person.username, &held)
        .map_err(|_| {
            Failure::with_detail(
                ErrorCode::CryptoUnavailable,
                "the enrollment of a security key cannot be started",
            )
        })?;
    work.write_key_enrollment(
        session.id,
        person.id,
        &ceremony.state,
        app.now() + KEY_ENROLLMENT_LIFETIME,
    )
    .await?;
    work.commit().await?;
    Ok(ceremony.options)
}

/// Finishes the enrollment the signed-in person started in this session,
/// with what their browser handed back. What was started serves once: a
/// refused answer ends it. What another session started is not reached. What
/// the commit leaves is settled as by [`confirm_totp_enrollment`].
///
/// # Errors
///
/// Returns [`ErrorCode::SessionRequired`] without a live session,
/// [`ErrorCode::KeyRejected`] when nothing was started in this session, when
/// it expired, when the answer proves no key, when the key is enrolled
/// already, or when the session ended meanwhile,
/// [`ErrorCode::SecondFactorProofRequired`] when a factor was set up since
/// it began, [`ErrorCode::CryptoUnavailable`] as
/// [`confirm_totp_enrollment`], or the storage failure.
pub async fn finish_key_enrollment(
    app: &App,
    realm: &str,
    ticket: Option<&SessionTicket>,
    answer: &serde_json::Value,
) -> Result<(), Failure> {
    let rejected = || Failure::new(ErrorCode::KeyRejected);
    let mut found = require_signed_in_person(app, realm, ticket).await?;
    let issuer = name_issuer(&app.settings, &found.realm);
    let (scope, session, person) = (found.scope, found.session, found.person);
    let state = found
        .work
        .take_key_enrollment(session.id, person.id, app.now())
        .await?;
    // Committed before the answer is judged: whatever it is worth, the
    // challenge is spent.
    found.work.commit().await?;
    let state = state.ok_or_else(rejected)?;
    let enrolled = match app.security_keys.finish_enrollment(&state, answer) {
        Ok(enrolled) => enrolled,
        Err(KeyRefusal::Refused | KeyRefusal::CopySuspected) => return Err(rejected()),
        Err(KeyRefusal::Failed) => {
            return Err(Failure::with_detail(
                ErrorCode::CryptoUnavailable,
                "the enrollment of a security key cannot be finished",
            ));
        }
    };

    let mut work = begin_factor_change(app, scope, person.id).await?;
    // Asked again: the session may have ended, or a factor been set up, since
    // the enrollment began.
    let ended = ErrorCode::KeyRejected;
    let held_before =
        require_factor_proof(work.as_mut(), app.features, session.id, app.now(), ended).await?;
    let key = SecurityKey {
        credential_id: enrolled.credential_id,
        person: person.id,
        record: enrolled.record,
        created_at: app.now(),
        last_used_at: None,
    };
    if !work.insert_security_key(&key).await? {
        return Err(rejected());
    }
    let codes_voided = void_codes_left_alone(work.as_mut(), person.id, &held_before).await?;
    let reach = Reach::FreeBut(session.id);
    let closed =
        close_sessions_of_factor_change(app, work.as_mut(), &issuer, person.id, reach).await?;
    let mut told = json!({
        "kind": FactorKind::SecurityKey.name(),
        "person_id": person.id.to_string(),
        "ended_session_ids": closed.name_sessions(),
        "session_id": session.id.to_string(),
        "sessions_ended": closed.sessions.len(),
        "sessions_held": closed.held.len(),
        "held_session_ids": closed.name_held(),
        "backchannel_notices_queued": closed.notices,
        "backchannel_clients_untold": closed.untold,
        "backchannel_notices_deferred": closed.deferred,
        "recovery_codes_voided": codes_voided,
    });
    let notice = tell_person(app, work.as_mut(), person.id, Change::KeyAdded).await?;
    notice.describe_in(&mut told);
    record_event(app, work.as_mut(), EventKind::AuthenticatorEnrolled, told).await?;
    work.commit().await?;
    settle_ended_sessions(app, scope, person.id, &closed).await;
    Ok(())
}

/// Takes every security key of a person away, on behalf of an administrator,
/// and ends the sessions they proved, as [`remove_totp`] does.
///
/// # Errors
///
/// Returns [`ErrorCode::SecurityKeyNotFound`] when the person holds none, or
/// the storage failure, which takes nothing away.
pub async fn remove_security_keys(
    app: &App,
    caller: &AdminCaller,
    person: Uuid,
) -> Result<(), Failure> {
    let mut work = begin_factor_change(app, caller.scope, person).await?;
    let removed = work.delete_security_keys(person).await?;
    if removed == 0 {
        return Err(Failure::new(ErrorCode::SecurityKeyNotFound));
    }
    let held = work.read_held_factors(person).await?;
    let codes_voided = void_codes_left_alone(work.as_mut(), person, &held).await?;
    let proved = AuthenticationMethod::SecurityKey;
    let closed =
        close_sessions_of_removal(app, work.as_mut(), caller, person, proved, &held).await?;
    let mut told = describe_removal(caller, FactorKind::SecurityKey, person, &held, &closed);
    told["keys"] = json!(removed);
    told["recovery_codes_voided"] = json!(codes_voided);
    let codes_voided = codes_voided > 0;
    let change = Change::KeysRemoved { codes_voided };
    let notice = tell_person(app, work.as_mut(), person, change).await?;
    notice.describe_in(&mut told);
    record_event(app, work.as_mut(), EventKind::AuthenticatorRemoved, told).await?;
    commit_admin_change(work, caller).await?;
    settle_ended_sessions(app, caller.scope, person, &closed).await;
    Ok(())
}

/// Refuses to set up a factor from a session the password alone opened, for
/// a person who holds one already: whoever got hold of that session would
/// add a factor of their own to the account.
fn refuse_unproven_session(session: &Session, person_holds_factor: bool) -> Result<(), Failure> {
    if !proves_second_factor(session) && person_holds_factor {
        return Err(Failure::new(ErrorCode::SecondFactorProofRequired));
    }
    Ok(())
}

/// Opens the unit of work that sets up or takes away a factor of `person`,
/// holding her from its first statement to the commit: it waits for a
/// sign-in that holds her, and a sign-in is refused at once while it does.
/// Whoever changes a factor then takes, in this order, the rows of the
/// factor, the counters of her codes, her sessions, and the head of the
/// chain last, with the event, as [`super::store::SessionStore`] orders them.
pub(super) async fn begin_factor_change(
    app: &App,
    scope: RealmScope,
    person: Uuid,
) -> Result<Box<dyn UnitOfWork>, Failure> {
    let mut work = app.storage.begin(scope).await?;
    work.lock_person_sessions(person).await?;
    Ok(work)
}

/// As [`refuse_unproven_session`], with the session and what its person holds
/// read again and answered: a session no longer active, past its end at
/// `now`, or whose factor is held no more, sets up nothing, refused with
/// `ended`.
async fn require_factor_proof(
    work: &mut dyn UnitOfWork,
    features: Features,
    session: Uuid,
    now: OffsetDateTime,
    ended: ErrorCode,
) -> Result<HeldFactors, Failure> {
    let read = work
        .read_session(session)
        .await?
        .filter(|read| read.session.state == SessionState::Active)
        .filter(|read| read.session.expires_at > now && !read.has_lapsed(features))
        .ok_or_else(|| Failure::new(ended))?;
    refuse_unproven_session(&read.session, read.held.holds_any())?;
    Ok(read.held)
}

/// Voids the recovery codes of a person who holds no factor, as `held` says:
/// a set stands beside one, and none outlives the last nor meets the first.
/// Answers how many were left.
async fn void_codes_left_alone(
    work: &mut dyn UnitOfWork,
    person: Uuid,
    held: &HeldFactors,
) -> Result<u32, Failure> {
    if held.holds_any() {
        return Ok(0);
    }
    Ok(work.delete_recovery_codes(person).await?.unwrap_or(0))
}

/// What the setting up or the removal of a factor ended, as its event tells
/// it: the chain names each session, since nothing else keeps when it ended.
pub(crate) struct ClosedSessions {
    sessions: Vec<Uuid>,
    /// Held by another request at that instant, each with its kind: they
    /// end, and their clients are told, just after.
    held: Vec<(Uuid, SessionKind)>,
    /// The logout tokens written for the clients the browser sessions served.
    notices: u32,
    /// The clients with an address written none, and that are not to be.
    untold: u32,
    /// The pairs kept, past the most a request writes, to be written soon.
    deferred: u32,
}

impl ClosedSessions {
    /// The identifiers of the ended sessions, as the event writes them.
    fn name_sessions(&self) -> Vec<String> {
        self.sessions.iter().map(ToString::to_string).collect()
    }

    /// The identifiers of the sessions held, as the event writes them.
    fn name_held(&self) -> Vec<String> {
        self.held
            .iter()
            .map(|(session, _)| session.to_string())
            .collect()
    }

    /// What the event of a new password, or of an account closed or reopened,
    /// says: whose it is, and what it ended.
    pub(crate) fn describe_ends(&self, person: Uuid) -> serde_json::Value {
        json!({
            "person_id": person.to_string(),
            "ended_session_ids": self.name_sessions(),
            "sessions_ended": self.sessions.len(),
            "sessions_held": self.held.len(),
            "held_session_ids": self.name_held(),
            "backchannel_notices_queued": self.notices,
            "backchannel_clients_untold": self.untold,
            "backchannel_notices_deferred": self.deferred,
        })
    }
}

/// Which sessions of a person a change of factor, or of their account, ends.
#[derive(Clone, Copy)]
pub(crate) enum Reach<'a> {
    /// Each the password alone, or a link alone, opened, but the one that
    /// sets the factor up: one another request holds is passed over, and
    /// ended once the factor is committed.
    FreeBut(Uuid),
    /// Each one of these methods proved, those held passed over as above.
    ProvenWith(&'a [AuthenticationMethod]),
    /// As [`Self::ProvenWith`], and every one a password alone, or a link
    /// alone, opened, each another request holds waited for: once the person
    /// holds no factor, none is left that would answer again.
    ProvenWithOrPassword(&'a [AuthenticationMethod]),
    /// Every one, each another request holds waited for: none is left that
    /// would answer again once the account is open.
    Every,
}

/// Ends the sessions of a person `reach` names, offline ones included, then
/// tells the clients each browser session served as at a sign-out: a few
/// statements whatever their number. An offline session served none, and
/// tells nobody. Their refresh tokens are left to [`settle_ended_sessions`].
pub(crate) async fn close_sessions_of_factor_change(
    app: &App,
    work: &mut dyn UnitOfWork,
    issuer: &str,
    person: Uuid,
    reach: Reach<'_>,
) -> Result<ClosedSessions, Failure> {
    let free = list_methods_without_possession();
    let mut found = match reach {
        Reach::FreeBut(kept) => {
            work.end_sessions_proven_only_by(person, &free, Some(kept), app.now())
                .await?
        }
        Reach::ProvenWith(methods) => {
            work.end_sessions_proven_with(person, methods, app.now())
                .await?
        }
        // The sessions waited for are taken first, before any other.
        Reach::ProvenWithOrPassword(methods) => {
            let alone = work
                .end_every_session_proven_only_by(person, &free, app.now())
                .await?;
            let mut found = work
                .end_sessions_proven_with(person, methods, app.now())
                .await?;
            found.ended.extend(alone);
            found
        }
        Reach::Every => EndedOrHeld {
            ended: work
                .end_every_session_proven_only_by(person, &AuthenticationMethod::ALL, app.now())
                .await?,
            held: Vec::new(),
        },
    };
    found.held.sort_unstable_by_key(|(session, _)| *session);
    let mut ended = found.ended;
    ended.sort_unstable_by_key(|(session, _)| *session);
    let sessions: Vec<Uuid> = ended.iter().map(|(session, _)| *session).collect();
    let browsers: Vec<Uuid> = ended
        .iter()
        .filter(|(_, kind)| *kind == SessionKind::Browser)
        .map(|(session, _)| *session)
        .collect();
    // Of many sessions, the clients are counted, not named.
    let ending = Ending {
        signing: Signing::Now { issuer },
        person,
        sessions: &browsers,
        named: 0,
    };
    let told = announce_ended_browser_sessions(app, work, ending).await?;
    Ok(ClosedSessions {
        sessions,
        held: found.held,
        notices: told.sessions.iter().map(|ending| ending.notices).sum(),
        untold: told.untold,
        deferred: told.deferred,
    })
}

/// Ends the sessions `proved`, the method of the factor taken away, proved.
/// Once the person holds no factor, as `held` says, those a recovery code
/// proved end too, and every one the password alone opened: while a factor
/// was held they answered for nothing, and they would answer again. One of
/// these another request holds is waited for, past which the removal is
/// refused, busy: none is left active, and nothing is taken away.
async fn close_sessions_of_removal(
    app: &App,
    work: &mut dyn UnitOfWork,
    caller: &AdminCaller,
    person: Uuid,
    proved: AuthenticationMethod,
    held: &HeldFactors,
) -> Result<ClosedSessions, Failure> {
    let reach = if held.holds_any() {
        Reach::ProvenWith(&[proved])
    } else {
        Reach::ProvenWithOrPassword(&[proved, AuthenticationMethod::RecoveryCode])
    };
    let issuer = name_issuer(&app.settings, &caller.realm);
    close_sessions_of_factor_change(app, work, &issuer, person, reach).await
}

/// The event of a factor taken away: who took it, what its person still
/// holds, and what it ended.
pub(super) fn describe_removal(
    caller: &AdminCaller,
    kind: FactorKind,
    person: Uuid,
    held: &HeldFactors,
    closed: &ClosedSessions,
) -> serde_json::Value {
    json!({
        "actor": { "client_id": caller.client.client_id },
        "kind": kind.name(),
        "factors_left": held.name_kinds(),
        "person_id": person.to_string(),
        "ended_session_ids": closed.name_sessions(),
        "sessions_ended": closed.sessions.len(),
        "sessions_held": closed.held.len(),
        "held_session_ids": closed.name_held(),
        "backchannel_notices_queued": closed.notices,
        "backchannel_clients_untold": closed.untold,
        "backchannel_notices_deferred": closed.deferred,
    })
}

/// Settles what a change of factor left at its commit, holding the person no
/// more: ends the sessions another request held, then revokes the refresh
/// tokens of all it closed. A failure is said, never answered: none of these
/// sessions answers any more, nor gives anything for its tokens.
pub(crate) async fn settle_ended_sessions(
    app: &App,
    scope: RealmScope,
    person: Uuid,
    closed: &ClosedSessions,
) {
    end_held_sessions(app, scope, person, &closed.held).await;
    let held = closed.held.iter().map(|(session, _)| *session);
    let sessions: Vec<Uuid> = closed.sessions.iter().copied().chain(held).collect();
    revoke_tokens_of_ended_sessions(app, scope, &sessions).await;
}

/// Ends the sessions a change of factor found held of `person`, once it is
/// committed, and tells their clients then, every pair kept for a node: the
/// answer that held one is done, and the clients it served are read with the
/// others. None of them answers any more, so that no request takes one
/// again, and what held them is done in an instant. Tried once more, at once,
/// when it gave up waiting. A failure ends nothing and tells nobody, said
/// unless the node stops first.
async fn end_held_sessions(
    app: &App,
    scope: RealmScope,
    person: Uuid,
    held: &[(Uuid, SessionKind)],
) {
    if held.is_empty() {
        return;
    }
    let ids: Vec<Uuid> = held.iter().map(|(session, _)| *session).collect();
    let end = || async {
        let mut work = app.storage.begin(scope).await?;
        let ended = work.end_sessions(person, &ids).await?;
        let browsers: Vec<Uuid> = held
            .iter()
            .filter(|(session, kind)| *kind == SessionKind::Browser && ended.contains(session))
            .map(|(session, _)| *session)
            .collect();
        let ending = Ending {
            signing: Signing::Later,
            person,
            sessions: &browsers,
            named: 0,
        };
        announce_ended_browser_sessions(app, work.as_mut(), ending).await?;
        work.commit().await?;
        Ok::<(), Unended>(())
    };
    let mut tried = end().await;
    if matches!(tried, Err(Unended::Waited(_))) {
        tried = end().await;
    }
    if let Err(Unended::Waited(failure) | Unended::Failed(failure)) = tried {
        tracing::warn!(
            realm = %scope.realm().as_uuid(),
            sessions = ?ids,
            code = failure.code.slug(),
            "sessions another request held are left active, answering nothing"
        );
    }
}

/// Lets a person whose codes were suspended type them again, on behalf of an
/// administrator who checked it is them: their device is still theirs, and
/// someone else got the codes wrong.
///
/// # Errors
///
/// Returns [`ErrorCode::PersonNotFound`] or the storage failure.
pub async fn resume_codes(app: &App, caller: &AdminCaller, person: Uuid) -> Result<(), Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    work.read_person(person)
        .await?
        .ok_or(Failure::new(ErrorCode::PersonNotFound))?;
    work.clear_code_attempts(person).await?;
    let resumed = json!({
        "actor": { "client_id": caller.client.client_id },
        "person_id": person.to_string(),
    });
    record_event(app, work.as_mut(), EventKind::CodesResumed, resumed).await?;
    commit_admin_change(work, caller).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::events::backchannel::deferred::write_deferred_notices;
    use std::time::Duration;

    use serde_json::{Value, json};

    use super::{
        EnrollmentState, begin_key_enrollment, begin_totp_enrollment, confirm_totp_enrollment,
        describe_enrollment, finish_key_enrollment, list_key_dates, remove_security_keys,
        remove_totp, require_factor_proof,
    };
    use crate::audit::EventKind;
    use crate::authz::capability::Capability;
    use crate::error::{ErrorCode, Failure};
    use crate::login::manage::tests::Journal;
    use crate::login::session::{
        AuthenticationMethod, FactorKind, MOST_BROWSER_SESSIONS, SessionState, SessionTicket,
        find_answering_session, open_offline_session, read_live_subject,
    };
    use crate::oidc::scenario::{PASSWORD, Scenario};
    use crate::ports::storage::StorageUnavailable::{PoolExhausted, TimedOut, Unreachable};
    use crate::secret::Secret;
    use crate::testkit::crypto::TrustingKeys;
    use crate::testkit::drive::complete;
    use crate::testkit::memory::State;

    fn confirm(
        scenario: &Scenario,
        ticket: &SessionTicket,
        password: &str,
        code: &str,
    ) -> Result<(), ErrorCode> {
        complete(confirm_totp_enrollment(
            &scenario.app,
            "acme",
            Some(ticket),
            Secret::new(password.as_bytes().to_vec()),
            code,
            None,
            &[],
        ))
        .map_err(|failure| failure.code)
    }

    fn describe(scenario: &Scenario, ticket: &SessionTicket) -> EnrollmentState {
        ask_state(scenario, ticket).expect("a state")
    }

    fn is_enrolled(scenario: &Scenario, ticket: &SessionTicket) -> bool {
        matches!(describe(scenario, ticket), EnrollmentState::Enrolled { .. })
    }

    fn ask_state(
        scenario: &Scenario,
        ticket: &SessionTicket,
    ) -> Result<EnrollmentState, ErrorCode> {
        complete(describe_enrollment(&scenario.app, "acme", Some(ticket)))
            .map_err(|failure| failure.code)
    }

    #[test]
    fn a_signed_in_person_enrolls_with_their_password_and_a_first_code() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        assert_eq!(describe(&scenario, &ticket), EnrollmentState::NotEnrolled);

        let offered = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&ticket)))
            .expect("a secret to enroll");
        assert!(
            offered
                .uri
                .starts_with("otpauth://totp/https://id.example.test/realms/acme:ada?secret="),
            "{}",
            offered.uri
        );
        assert_eq!(describe(&scenario, &ticket), EnrollmentState::Pending);
        let code = scenario.read_code_now(&offered.typed_secret);

        assert_eq!(
            confirm(&scenario, &ticket, "not the password", &code),
            Err(ErrorCode::SignInFailed),
            "a session alone sets up nothing: the password is asked again"
        );
        assert_eq!(
            confirm(&scenario, &ticket, PASSWORD, "000000"),
            Err(ErrorCode::CodeRejected)
        );
        assert_eq!(describe(&scenario, &ticket), EnrollmentState::Pending);
        assert_eq!(confirm(&scenario, &ticket, PASSWORD, &code), Ok(()));

        assert!(is_enrolled(&scenario, &ticket));
        assert_eq!(
            scenario.read_event_kinds().last().map(String::as_str),
            Some("authenticator.enrolled")
        );
        let again = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&ticket)));
        assert_eq!(
            again.map(|_| ()).map_err(|failure| failure.code),
            Err(ErrorCode::SecondFactorProofRequired),
            "the password alone opened this session"
        );
        scenario.clock.advance(Duration::from_secs(30));
        let proved = scenario.sign_in_with_code(&offered.typed_secret);
        let again = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&proved)));
        assert_eq!(
            again.map(|_| ()).map_err(|failure| failure.code),
            Err(ErrorCode::AuthenticatorAlreadyEnrolled),
            "an authenticator that was confirmed is not replaced from a session"
        );
    }

    #[test]
    fn a_browser_the_person_signed_in_from_sets_up_a_factor_through_a_locked_name() {
        use crate::login::flow::sign_in_with_password;

        let scenario = Scenario::start();
        let attempt = |password: &str| {
            complete(sign_in_with_password(
                &scenario.app,
                scenario.scope,
                "ada",
                Secret::new(password.as_bytes().to_vec()),
                None,
                &[],
            ))
        };
        let signed_in = attempt(PASSWORD)
            .expect("a right password")
            .into_signed_in()
            .expect("no factor yet");
        for _ in 0..5 {
            assert!(attempt("not the password").is_err());
        }
        let offered = complete(begin_totp_enrollment(
            &scenario.app,
            "acme",
            Some(&signed_in.ticket),
        ))
        .expect("a secret to enroll");
        let code = scenario.read_code_now(&offered.typed_secret);

        assert_eq!(
            confirm(&scenario, &signed_in.ticket, PASSWORD, &code),
            Err(ErrorCode::SignInFailed),
            "from elsewhere the name is locked"
        );
        let through_the_mark = complete(confirm_totp_enrollment(
            &scenario.app,
            "acme",
            Some(&signed_in.ticket),
            Secret::new(PASSWORD.as_bytes().to_vec()),
            &code,
            None,
            signed_in.device_mark.as_slice(),
        ));
        assert_eq!(through_the_mark.map_err(|failure| failure.code), Ok(()));
    }

    #[test]
    fn the_sessions_the_password_alone_opened_end_when_a_factor_is_set_up() {
        let scenario = Scenario::start();
        let other = scenario.sign_in("openid");
        let owner = scenario.sign_in("openid").ticket;
        let by_link = open_muted_session(&scenario, AuthenticationMethod::Email);

        let secret = scenario.enroll_authenticator(&owner);

        assert_eq!(
            complete(describe_enrollment(
                &scenario.app,
                "acme",
                Some(&other.ticket)
            ))
            .map_err(|failure| failure.code),
            Err(ErrorCode::SessionRequired),
            "the other session ended when the factor was set up"
        );
        let refresh_token = other.tokens.refresh_token.expect("a refresh token");
        assert!(is_revoked(&scenario, &refresh_token));
        assert!(
            scenario.refresh(&refresh_token).is_err(),
            "a refresh token of the ended session gives nothing"
        );
        assert!(
            is_enrolled(&scenario, &owner),
            "the session that set it up is kept"
        );
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        let mut ended = [other.ticket.session, by_link];
        ended.sort_unstable();
        assert_eq!(enrolled["payload"]["sessions_ended"], 2);
        assert_eq!(
            enrolled["payload"]["ended_session_ids"],
            serde_json::json!(ended),
            "the chain names the sessions it ended"
        );
        assert_eq!(enrolled["payload"].get("refresh_tokens_revoked"), None);
        let proved = scenario.sign_in_with_code(&secret);
        assert!(is_enrolled(&scenario, &proved));
    }

    #[test]
    fn the_clients_of_each_browser_session_a_factor_ends_are_written_a_logout_token() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let other = scenario.sign_in("openid").ticket;
        scenario.grant_in_session("posted", "openid", None, &other);
        let owner = scenario.sign_in("openid").ticket;
        scenario.grant_in_session("posted", "openid", None, &owner);

        scenario.enroll_authenticator(&owner);

        let notices = scenario.read_notices();
        let told: Vec<(String, Value)> = notices
            .iter()
            .map(|notice| {
                let claims = notice.token.split('.').nth(1).expect("a compact token");
                let claims: Value = serde_json::from_slice(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        claims,
                    )
                    .expect("base64url"),
                )
                .expect("claims");
                assert_eq!(
                    Some(notice.expires_at),
                    claims["exp"].as_i64(),
                    "the exp a node reads"
                );
                (notice.client_id.clone(), claims["sid"].clone())
            })
            .collect();
        assert_eq!(
            told,
            [("posted".to_owned(), json!(other.session.to_string()))],
            "of the session it ended, not of the one kept"
        );
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        assert_eq!(enrolled["payload"]["backchannel_notices_queued"], 1);
    }

    /// Whoever holds the password opened more sessions than a person keeps,
    /// each served by `bank`: a sign-in past them ended the oldest, its pair
    /// kept; the person sets a factor up from one more. `bank` is told of
    /// each of them, those the factor ends at once, the others soon after.
    #[test]
    fn a_factor_set_up_past_the_sessions_a_thief_opened_tells_bank_of_each() {
        let scenario = Scenario::start();
        scenario.register_posted("bank", "https://bank.saffui.github.io/backchannel", None);
        let opened = usize::try_from(MOST_BROWSER_SESSIONS).expect("a count") + 10;
        for _ in 0..opened {
            let other = scenario.sign_in("openid").ticket;
            scenario.grant_in_session("bank", "openid", None, &other);
        }
        let owner = scenario.sign_in("openid").ticket;

        scenario.enroll_authenticator(&owner);

        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        let kept = MOST_BROWSER_SESSIONS - 1;
        assert_eq!(enrolled["payload"]["sessions_ended"], kept);
        assert_eq!(scenario.read_notices().len(), 49, "at once");
        let written = complete(write_deferred_notices(
            &scenario.app,
            scenario.storage.as_ref(),
        ));
        assert_eq!(written.expect("a round").written, 11, "ended by sign-ins");
        assert_eq!(scenario.read_notices().len(), opened, "one for each");
    }

    /// No place to sign is free for the three tokens of the sessions the
    /// factor ends: it is set up all the same, the sessions the password
    /// opened end, nobody is told at once, and their pairs are kept for a
    /// node, which tells them after.
    #[test]
    fn a_factor_set_up_while_the_tenant_signs_all_it_may_ends_its_sessions_and_keeps_their_pairs() {
        use std::sync::Arc;

        use crate::login::session::read_live_subject;
        use crate::testkit::crypto::WeakSigner;

        let mut scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let others: Vec<_> = (0..3).map(|_| scenario.sign_in("openid").ticket).collect();
        for other in &others {
            scenario.grant_in_session("posted", "openid", None, other);
        }
        let owner = scenario.sign_in("openid").ticket;
        let signer = std::mem::replace(&mut scenario.app.signer, Arc::new(WeakSigner::busy()));
        let offered = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&owner)));
        let code = scenario.read_code_now(&offered.expect("a secret").typed_secret);

        let set_up = confirm(&scenario, &owner, PASSWORD, &code);

        assert_eq!(set_up, Ok(()));
        assert!(scenario.read_notices().is_empty(), "nobody is told at once");
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        assert_eq!(enrolled["payload"]["backchannel_notices_deferred"], 3);
        assert_eq!(enrolled["payload"]["backchannel_clients_untold"], 0);
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let live = complete(read_live_subject(
            &scenario.app,
            work.as_mut(),
            others[0].session,
        ));
        assert!(live.expect("a read").is_none(), "the sessions end");
        drop(work);
        scenario.app.signer = signer;
        let written = complete(write_deferred_notices(
            &scenario.app,
            scenario.storage.as_ref(),
        ));
        assert_eq!(written.expect("a round").written, 3);
    }

    /// A hundred tokens at most, whatever the sessions a request ends: the
    /// pairs past them are kept, counted in the event, and told soon after;
    /// those of `bank`, which an administrator made, first.
    #[test]
    fn a_factor_that_ends_sessions_of_more_than_a_hundred_clients_writes_a_hundred_tokens() {
        let scenario = Scenario::start();
        let posted = ["bank", "mail", "shop"];
        for client_id in posted {
            scenario.register_posted(client_id, "https://rp.saffui.github.io/backchannel", None);
        }
        for _ in 0..40 {
            let other = scenario.sign_in("openid").ticket;
            for client_id in posted {
                scenario.grant_in_session(client_id, "openid", None, &other);
            }
        }
        let owner = scenario.sign_in("openid").ticket;

        scenario.enroll_authenticator(&owner);

        assert_eq!(scenario.read_notices().len(), 100);
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        assert_eq!(enrolled["payload"]["sessions_ended"], 40);
        assert_eq!(enrolled["payload"]["backchannel_notices_queued"], 100);
        assert_eq!(enrolled["payload"]["backchannel_clients_untold"], 0);
        assert_eq!(enrolled["payload"]["backchannel_notices_deferred"], 20);
        let written = complete(write_deferred_notices(
            &scenario.app,
            scenario.storage.as_ref(),
        ));
        assert_eq!(written.expect("a round").written, 20);
        assert_eq!(scenario.read_notices().len(), 120);
    }

    #[test]
    fn a_session_the_password_alone_opened_answers_for_nothing_once_a_factor_is_set_up() {
        use crate::oidc::authorize::{Authorization, AuthorizationParameters, begin_authorization};

        let scenario = Scenario::start();
        // The session that sets the factor up is kept, as one a sign-in that
        // ran beside the setting up would have opened: neither proved it.
        let owner = scenario.sign_in("openid");
        scenario.enroll_authenticator(&owner.ticket);

        let refresh_token = owner.tokens.refresh_token.expect("a refresh token");
        assert!(
            scenario.refresh(&refresh_token).is_err(),
            "its refresh tokens give nothing"
        );
        let asked = AuthorizationParameters {
            response_type: Some("code"),
            client_id: Some("webapp"),
            redirect_uri: Some(crate::oidc::scenario::CALLBACK),
            scope: Some("openid"),
            state: None,
            nonce: None,
            code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            code_challenge_method: Some("S256"),
            response_mode: None,
            prompt: None,
            max_age: None,
            id_token_hint: None,
            request: None,
            request_uri: None,
            claims: None,
            caller: None,
            known_browsers: &[],
        };
        let begun = complete(begin_authorization(
            &scenario.app,
            "acme",
            asked,
            Some(&owner.ticket),
        ))
        .expect("an answer");
        assert!(
            matches!(begun, Authorization::SignInRequired { .. }),
            "it gives no code: the person signs in with the factor"
        );
    }

    #[test]
    fn a_secret_shown_again_replaces_the_one_nobody_confirmed() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let first = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&ticket)))
            .expect("a secret");
        let second = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&ticket)))
            .expect("another secret");
        assert_ne!(first.typed_secret, second.typed_secret);

        assert_eq!(
            confirm(
                &scenario,
                &ticket,
                PASSWORD,
                &scenario.read_code_now(&first.typed_secret)
            ),
            Err(ErrorCode::CodeRejected),
            "the first secret is gone"
        );
        assert_eq!(
            confirm(
                &scenario,
                &ticket,
                PASSWORD,
                &scenario.read_code_now(&second.typed_secret)
            ),
            Ok(())
        );
    }

    #[test]
    fn nobody_enrolls_without_a_live_session() {
        let scenario = Scenario::start();
        let signed_in = scenario.sign_in("openid");
        let required = Err(ErrorCode::SessionRequired);

        let anonymous = complete(begin_totp_enrollment(&scenario.app, "acme", None));
        assert_eq!(
            anonymous.map(|_| ()).map_err(|failure| failure.code),
            required
        );

        scenario.clock.advance(Duration::from_hours(12));
        let expired = complete(begin_totp_enrollment(
            &scenario.app,
            "acme",
            Some(&signed_in.ticket),
        ));
        assert_eq!(
            expired.map(|_| ()).map_err(|failure| failure.code),
            required
        );
        assert_eq!(
            confirm(&scenario, &signed_in.ticket, PASSWORD, "000000"),
            Err(ErrorCode::SessionRequired)
        );
    }

    #[test]
    fn a_session_at_its_end_sets_up_no_factor() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let read = complete(work.read_session(ticket.session)).expect("a read");
        let session = read.expect("the session").session;
        let ended = ErrorCode::CodeRejected;

        let (features, id) = (scenario.app.features, session.id);
        let started = session.authenticated_at;
        let live = require_factor_proof(work.as_mut(), features, id, started, ended);
        assert!(complete(live).is_ok(), "a live one");
        let past = require_factor_proof(work.as_mut(), features, id, session.expires_at, ended);
        assert_eq!(
            complete(past).map_err(|failure| failure.code),
            Err(ended),
            "refused as an ended session"
        );
    }

    #[test]
    fn a_session_whose_factor_is_gone_is_refused_as_an_ended_one() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&owner);
        let proved = scenario.sign_in_with_code(&secret).session;
        let judge = |ended| {
            let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
            let (features, now) = (scenario.app.features, scenario.app.now());
            let judged = require_factor_proof(work.as_mut(), features, proved, now, ended);
            complete(judged).map(|_| ()).map_err(|failure| failure.code)
        };
        let refusals = [ErrorCode::CodeRejected, ErrorCode::KeyRejected];
        assert_eq!(refusals.map(judge), [Ok(()), Ok(())]);

        scenario.erase_factor(FactorKind::Application);

        assert_eq!(refusals.map(judge), refusals.map(Err));
    }

    /// The session the application proved ends with it.
    #[test]
    fn an_administrator_takes_an_authenticator_away_and_the_chain_says_who() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&owner);
        let ticket = scenario.sign_in_with_code(&secret);
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        let person = scenario.find_ada();

        assert_eq!(
            complete(remove_totp(&scenario.app, &caller, person)).map_err(|failure| failure.code),
            Ok(())
        );

        assert_eq!(
            ask_state(&scenario, &ticket),
            Err(ErrorCode::SessionRequired),
            "the application proved this session"
        );
        assert_eq!(
            read_state(&scenario, ticket.session),
            Some(SessionState::Ended)
        );
        let removed = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.removed")
            .expect("the removal");
        assert_eq!(removed["payload"]["actor"]["client_id"], "operator");
        assert_eq!(removed["payload"]["factors_left"], json!([]));
        assert_eq!(
            complete(remove_totp(&scenario.app, &caller, person)).map_err(|failure| failure.code),
            Err(ErrorCode::AuthenticatorNotFound)
        );
    }

    fn begin_key(
        scenario: &Scenario,
        ticket: &SessionTicket,
        password: &str,
    ) -> Result<Value, ErrorCode> {
        complete(begin_key_enrollment(
            &scenario.app,
            "acme",
            Some(ticket),
            Secret::new(password.as_bytes().to_vec()),
            None,
            &[],
        ))
        .map_err(|failure| failure.code)
    }

    fn finish_key(
        scenario: &Scenario,
        ticket: &SessionTicket,
        answer: &Value,
    ) -> Result<(), ErrorCode> {
        complete(finish_key_enrollment(
            &scenario.app,
            "acme",
            Some(ticket),
            answer,
        ))
        .map_err(|failure| failure.code)
    }

    fn count_keys(scenario: &Scenario, ticket: &SessionTicket) -> usize {
        let dates = complete(list_key_dates(&scenario.app, "acme", Some(ticket)));
        dates.expect("the dates").len()
    }

    #[test]
    fn a_signed_in_person_enrolls_a_key_with_their_password_and_the_answer_of_the_key() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        assert_eq!(count_keys(&scenario, &ticket), 0);
        assert_eq!(
            begin_key(&scenario, &ticket, "not the password"),
            Err(ErrorCode::SignInFailed),
            "a session alone enrolls nothing: the password is asked again"
        );
        let unasked = TrustingKeys::answer_enrollment(&json!({ "challenge": "challenge-0" }), "k1");
        assert_eq!(
            finish_key(&scenario, &ticket, &unasked),
            Err(ErrorCode::KeyRejected),
            "nothing was started"
        );

        let options = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");
        assert_eq!(options["user"], "ada");
        let answer = TrustingKeys::answer_enrollment(&options, "k1");
        assert_eq!(finish_key(&scenario, &ticket, &answer), Ok(()));

        assert_eq!(count_keys(&scenario, &ticket), 1);
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .pop()
            .expect("an event");
        assert_eq!(enrolled["kind"], "authenticator.enrolled");
        assert_eq!(enrolled["payload"]["kind"], "security_key");
        assert_eq!(
            finish_key(&scenario, &ticket, &answer),
            Err(ErrorCode::KeyRejected),
            "what was started served once"
        );
    }

    #[test]
    fn an_answer_that_proves_no_key_ends_what_was_started() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let options = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");

        let of_another = TrustingKeys::answer_enrollment(&json!({ "challenge": "another" }), "k1");
        assert_eq!(
            finish_key(&scenario, &ticket, &of_another),
            Err(ErrorCode::KeyRejected)
        );
        assert_eq!(
            finish_key(
                &scenario,
                &ticket,
                &TrustingKeys::answer_enrollment(&options, "k1")
            ),
            Err(ErrorCode::KeyRejected),
            "the refused answer spent the challenge"
        );
        assert_eq!(count_keys(&scenario, &ticket), 0);
    }

    #[test]
    fn a_later_start_replaces_what_was_started_and_what_was_started_waits_five_minutes() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let first = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");
        let second = begin_key(&scenario, &ticket, PASSWORD).expect("a later start");
        assert_ne!(first["challenge"], second["challenge"]);
        assert_eq!(
            finish_key(
                &scenario,
                &ticket,
                &TrustingKeys::answer_enrollment(&first, "k1")
            ),
            Err(ErrorCode::KeyRejected),
            "the first challenge is gone"
        );

        let late = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");
        scenario.clock.advance(Duration::from_mins(5));
        assert_eq!(
            finish_key(
                &scenario,
                &ticket,
                &TrustingKeys::answer_enrollment(&late, "k1")
            ),
            Err(ErrorCode::KeyRejected)
        );

        let in_time = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");
        scenario.clock.advance(Duration::from_mins(4));
        assert_eq!(
            finish_key(
                &scenario,
                &ticket,
                &TrustingKeys::answer_enrollment(&in_time, "k1")
            ),
            Ok(())
        );
    }

    #[test]
    fn a_key_is_enrolled_once_and_a_person_holds_ten_at_most() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        scenario.enroll_security_key(&ticket, "k0");
        // From now on a session proves the key, or it adds none beside it.
        let ticket = scenario.sign_in_with_key("k0", 1);

        let options = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");
        assert_eq!(
            options["excluded"],
            json!(["k0"]),
            "the browser is told which keys are held already"
        );
        assert_eq!(
            finish_key(
                &scenario,
                &ticket,
                &TrustingKeys::answer_enrollment(&options, "k0")
            ),
            Err(ErrorCode::KeyRejected)
        );

        for name in 1..10 {
            scenario.enroll_security_key(&ticket, &format!("k{name}"));
        }
        assert_eq!(count_keys(&scenario, &ticket), 10);
        assert_eq!(
            begin_key(&scenario, &ticket, PASSWORD),
            Err(ErrorCode::KeyRejected)
        );
    }

    #[test]
    fn a_key_set_up_ends_the_sessions_the_password_alone_opened_and_asks_itself_next() {
        let scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let other = scenario.sign_in("openid").ticket;
        scenario.grant_in_session("posted", "openid", None, &other);
        let owner = scenario.sign_in("openid").ticket;

        scenario.enroll_security_key(&owner, "k1");

        let told: Vec<String> = scenario
            .read_notices()
            .into_iter()
            .map(|notice| notice.client_id)
            .collect();
        assert_eq!(told, ["posted"], "the client of the session it ended");
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        assert_eq!(enrolled["payload"]["backchannel_notices_queued"], 1);

        assert_eq!(
            begin_key(&scenario, &other, PASSWORD),
            Err(ErrorCode::SessionRequired),
            "the other session ended when the key was set up"
        );
        assert_eq!(
            begin_key(&scenario, &owner, PASSWORD),
            Err(ErrorCode::SecondFactorProofRequired),
            "the session that set it up did not prove it"
        );
        let proved = scenario.sign_in_with_key("k1", 1);
        assert!(begin_key(&scenario, &proved, PASSWORD).is_ok());
    }

    /// No place to sign is free for the three tokens of the sessions a key
    /// ends: the key is kept, the sessions the password opened end, and their
    /// pairs are kept for a node.
    #[test]
    fn a_key_confirmed_while_the_node_signs_all_it_may_is_kept_and_its_pairs_too() {
        use std::sync::Arc;

        use crate::login::session::read_live_subject;
        use crate::testkit::crypto::WeakSigner;

        let mut scenario = Scenario::start();
        scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
        let others: Vec<_> = (0..3).map(|_| scenario.sign_in("openid").ticket).collect();
        for other in &others {
            scenario.grant_in_session("posted", "openid", None, other);
        }
        let owner = scenario.sign_in("openid").ticket;
        let options = begin_key(&scenario, &owner, PASSWORD).expect("a started enrollment");
        let answer = TrustingKeys::answer_enrollment(&options, "k1");
        scenario.app.signer = Arc::new(WeakSigner::busy());

        let kept = finish_key(&scenario, &owner, &answer);

        assert_eq!(kept, Ok(()));
        assert_eq!(count_keys(&scenario, &owner), 1, "the key is kept");
        assert!(scenario.read_notices().is_empty(), "nobody is told at once");
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let live = complete(read_live_subject(
            &scenario.app,
            work.as_mut(),
            others[0].session,
        ));
        assert!(live.expect("a read").is_none(), "the sessions end");
        let enrolled = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "authenticator.enrolled")
            .expect("the enrollment");
        assert_eq!(enrolled["payload"]["backchannel_notices_deferred"], 3);
    }

    #[test]
    fn a_session_the_password_alone_opened_adds_no_key_beside_an_authenticator() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&ticket);

        assert_eq!(
            begin_key(&scenario, &ticket, PASSWORD),
            Err(ErrorCode::SecondFactorProofRequired)
        );
        let proved = scenario.sign_in_with_code(&secret);
        let options = begin_key(&scenario, &proved, PASSWORD).expect("a started enrollment");
        assert_eq!(
            finish_key(
                &scenario,
                &proved,
                &TrustingKeys::answer_enrollment(&options, "k1")
            ),
            Ok(())
        );
    }

    /// The session a key proved ends with them.
    #[test]
    fn an_administrator_takes_every_key_away_and_the_chain_says_who_and_how_many() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        scenario.enroll_security_key(&ticket, "k1");
        let ticket = scenario.sign_in_with_key("k1", 1);
        scenario.enroll_security_key(&ticket, "k2");
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        let person = scenario.find_ada();
        let remove = || {
            complete(remove_security_keys(&scenario.app, &caller, person))
                .map_err(|failure| failure.code)
        };

        assert_eq!(remove(), Ok(()));

        let counted = complete(list_key_dates(&scenario.app, "acme", Some(&ticket)));
        assert_eq!(
            counted.map_err(|failure| failure.code),
            Err(ErrorCode::SessionRequired),
            "a key proved this session"
        );
        assert_eq!(
            read_state(&scenario, ticket.session),
            Some(SessionState::Ended)
        );
        let removed = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .pop()
            .expect("an event");
        assert_eq!(removed["kind"], "authenticator.removed");
        assert_eq!(removed["payload"]["actor"]["client_id"], "operator");
        assert_eq!(removed["payload"]["kind"], "security_key");
        assert_eq!(removed["payload"]["keys"], 2);
        assert_eq!(removed["payload"]["factors_left"], json!([]));
        assert_eq!(remove(), Err(ErrorCode::SecurityKeyNotFound));
    }

    #[test]
    fn a_session_the_password_alone_opened_confirms_no_application_once_a_key_is_set_up() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let offered = complete(begin_totp_enrollment(&scenario.app, "acme", Some(&ticket)))
            .expect("a secret to enroll");

        scenario.enroll_security_key(&ticket, "k1");

        let code = scenario.read_code_now(&offered.typed_secret);
        assert_eq!(
            confirm(&scenario, &ticket, PASSWORD, &code),
            Err(ErrorCode::SecondFactorProofRequired),
            "a key was set up since the secret was shown"
        );
        assert_eq!(describe(&scenario, &ticket), EnrollmentState::Pending);
    }

    #[test]
    fn a_session_the_password_alone_opened_finishes_no_key_once_an_application_is_set_up() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let options = begin_key(&scenario, &ticket, PASSWORD).expect("a started enrollment");

        scenario.enroll_authenticator(&ticket);

        assert_eq!(
            finish_key(
                &scenario,
                &ticket,
                &TrustingKeys::answer_enrollment(&options, "k1")
            ),
            Err(ErrorCode::SecondFactorProofRequired),
            "an application was set up since the key was asked"
        );
        assert_eq!(count_keys(&scenario, &ticket), 0);
    }

    #[test]
    fn where_keys_are_not_served_adding_one_is_refused_before_the_password_is_judged() {
        use std::sync::Arc;

        use crate::testkit::crypto::UnservedKeys;

        let mut scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        scenario.app.security_keys = Arc::new(UnservedKeys);

        assert_eq!(
            begin_key(&scenario, &ticket, "not the password"),
            Err(ErrorCode::SecurityKeysNotServed),
            "a wrong password is not judged: nothing was hashed"
        );
        assert_eq!(
            begin_key(&scenario, &ticket, PASSWORD),
            Err(ErrorCode::SecurityKeysNotServed)
        );
    }

    /// Counts one more code typed by `person`, and answers how many that makes.
    pub(crate) fn count_one_more_code(scenario: &Scenario, person: uuid::Uuid) -> u32 {
        complete(async {
            let mut work = scenario
                .app
                .storage
                .begin(scenario.scope)
                .await
                .expect("a unit of work");
            let counted = work
                .count_code_attempt(person, scenario.app.now())
                .await
                .expect("a count");
            work.commit().await.expect("a commit");
            counted
        })
    }

    fn give_code(scenario: &Scenario, person: uuid::Uuid, code: &str) -> Result<(), ErrorCode> {
        use crate::login::flow::finish_sign_in_with_code;

        complete(finish_sign_in_with_code(
            &scenario.app,
            scenario.scope,
            scenario.name_first_factor(person),
            code,
            None,
            &[],
        ))
        .map(|_| ())
        .map_err(|failure| failure.code)
    }

    #[test]
    fn an_application_set_up_starts_with_no_code_counted_against_its_person() {
        use crate::login::steps::totp::SUSPENDING_COUNT;

        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        let person = scenario.find_ada();
        // Left by codes counted before the application was set up.
        for _ in 0..SUSPENDING_COUNT {
            count_one_more_code(&scenario, person);
        }

        let secret = scenario.enroll_authenticator(&ticket);

        assert_eq!(
            give_code(&scenario, person, &scenario.read_code_now(&secret)),
            Ok(()),
            "the application is not born suspended"
        );
    }

    #[test]
    fn an_administrator_who_takes_an_application_away_forgets_the_codes_typed_for_it() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        scenario.enroll_authenticator(&ticket);
        let person = scenario.find_ada();
        for _ in 0..3 {
            assert_eq!(
                give_code(&scenario, person, "000000"),
                Err(ErrorCode::CodeRejected)
            );
        }
        let caller = scenario.name_operator(&[Capability::UserWrite]);

        complete(remove_totp(&scenario.app, &caller, person)).expect("removed");

        assert_eq!(
            count_one_more_code(&scenario, person),
            1,
            "the three codes went with the application"
        );
    }

    /// Two sessions of one person each begin to set up the application: each
    /// is shown its own secret, a later start in one replaces nothing of the
    /// other, and a third session, which began nothing, confirms nothing.
    #[test]
    fn a_setting_up_belongs_to_the_session_that_began_it() {
        let scenario = Scenario::start();
        let first = scenario.sign_in("openid").ticket;
        let second = scenario.sign_in("openid").ticket;
        let third = scenario.sign_in("openid").ticket;
        let begin = |ticket: &SessionTicket| {
            complete(begin_totp_enrollment(&scenario.app, "acme", Some(ticket))).expect("a secret")
        };
        let shown_first = begin(&first);
        let shown_second = begin(&second);
        let code_of = |shown: &crate::ports::crypto::TotpEnrollmentText| {
            scenario.read_code_now(&shown.typed_secret)
        };

        assert_eq!(describe(&scenario, &third), EnrollmentState::NotEnrolled);
        assert_eq!(
            confirm(&scenario, &third, PASSWORD, &code_of(&shown_second)),
            Err(ErrorCode::CodeRejected),
            "a session that began nothing confirms nothing"
        );
        assert_eq!(
            confirm(&scenario, &second, PASSWORD, &code_of(&shown_first)),
            Err(ErrorCode::CodeRejected),
            "the secret another session was shown"
        );
        assert_eq!(
            confirm(&scenario, &first, PASSWORD, &code_of(&shown_first)),
            Ok(()),
            "a start in another session replaced nothing"
        );
        assert!(is_enrolled(&scenario, &first));
    }

    /// A session the key proved was shown a secret before another set the
    /// application up: it reads her enrolled, its code confirms nothing, and
    /// the secret goes.
    #[test]
    fn a_secret_shown_before_another_session_set_the_application_up_goes_at_its_code() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        scenario.enroll_security_key(&owner, "k1");
        let first = scenario.sign_in_with_key("k1", 1);
        let second = scenario.sign_in_with_key("k1", 2);
        let shown =
            complete(begin_totp_enrollment(&scenario.app, "acme", Some(&first))).expect("a secret");
        scenario.enroll_authenticator(&second);
        let code = scenario.read_code_now(&shown.typed_secret);

        assert!(is_enrolled(&scenario, &first));
        assert_eq!(
            confirm(&scenario, &first, PASSWORD, &code),
            Err(ErrorCode::AuthenticatorAlreadyEnrolled)
        );
        let waiting = complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            work.read_pending_totp(first.session).await
        });
        assert_eq!(waiting, Ok(None), "the secret that waited goes");
    }

    /// What another session of the person hands back, whatever it is, ends
    /// nothing of a ceremony it did not begin.
    #[test]
    fn a_ceremony_of_a_key_is_finished_by_the_session_that_began_it_alone() {
        let scenario = Scenario::start();
        let first = scenario.sign_in("openid").ticket;
        let second = scenario.sign_in("openid").ticket;
        let options = begin_key(&scenario, &first, PASSWORD).expect("a started enrollment");

        assert_eq!(
            finish_key(&scenario, &second, &json!({})),
            Err(ErrorCode::KeyRejected),
            "it began nothing"
        );
        let answer = TrustingKeys::answer_enrollment(&options, "k1");
        assert_eq!(finish_key(&scenario, &first, &answer), Ok(()));
        assert_eq!(count_keys(&scenario, &first), 1);
    }

    /// The last of the event of `kind`.
    pub(crate) fn read_last_event(scenario: &Scenario, kind: &str) -> Value {
        scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == kind)
            .expect("the event")
    }

    /// The state of `session`, as a unit of work reads it.
    fn read_state(scenario: &Scenario, session: uuid::Uuid) -> Option<SessionState> {
        let read = complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            work.read_session(session).await
        });
        read.expect("a read").map(|read| read.session.state)
    }

    /// A session of `ada` that `method` alone opened, the password or a link,
    /// and that answers for nothing, as one born beside the setting up of
    /// their factor is left.
    pub(crate) fn open_muted_session(
        scenario: &Scenario,
        method: AuthenticationMethod,
    ) -> uuid::Uuid {
        use crate::login::session::{Session, SessionKind};

        let now = scenario.app.now();
        let session = Session {
            id: crate::ids::mint_id(&scenario.app).expect("an identifier"),
            person: scenario.find_ada(),
            secret_digest: vec![7; 32],
            state: SessionState::Active,
            kind: SessionKind::Browser,
            methods: vec![method],
            authenticated_at: now,
            expires_at: now + time::Duration::hours(1),
        };
        let written = complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            work.insert_session(&session).await?;
            work.commit().await
        });
        written.expect("a session");
        session.id
    }

    /// Opens an offline session from `session`, as the exchange of a code does.
    pub(crate) fn open_offline(scenario: &Scenario, session: uuid::Uuid) -> uuid::Uuid {
        let opened = complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            let read = work.read_session(session).await?;
            let from = read.expect("the session").session;
            let opened = open_offline_session(&scenario.app, work.as_mut(), &from).await?;
            work.commit().await?;
            Ok::<_, Failure>(opened.id)
        });
        opened.expect("an offline session")
    }

    /// A session two factors opened, with what was made from it.
    pub(crate) struct Proven {
        pub(crate) ticket: SessionTicket,
        pub(crate) offline: uuid::Uuid,
        access_token: String,
        pub(crate) refresh_token: String,
    }

    pub(crate) fn use_session(scenario: &Scenario, ticket: SessionTicket) -> Proven {
        let given = scenario.grant_in_session("webapp", "openid", None, &ticket);
        Proven {
            offline: open_offline(scenario, ticket.session),
            ticket,
            access_token: given.access_token,
            refresh_token: given.refresh_token.expect("a refresh token"),
        }
    }

    /// Whether the browser, the offline session and both tokens still answer:
    /// all of them do, or none.
    pub(crate) fn answers(scenario: &Scenario, proven: &mut Proven) -> bool {
        let app = &scenario.app;
        let read = complete(async {
            let mut work = app.storage.begin(scenario.scope).await?;
            let work = work.as_mut();
            Ok::<_, Failure>([
                find_answering_session(app, work, &proven.ticket)
                    .await?
                    .is_some(),
                read_live_subject(app, work, proven.ticket.session)
                    .await?
                    .is_some(),
                read_live_subject(app, work, proven.offline)
                    .await?
                    .is_some(),
            ])
        });
        let active = scenario.is_token_active(&proven.access_token);
        let refreshed = scenario.refresh(&proven.refresh_token);
        let found = (read.expect("a read"), active, refreshed.is_ok());
        assert_eq!(found, ([active; 3], active, active));
        if let Ok(next) = refreshed {
            proven.refresh_token = next.refresh_token.expect("the next one");
        }
        active
    }

    /// Whether the family of `refresh_token` is revoked where it is kept.
    pub(crate) fn is_revoked(scenario: &Scenario, refresh_token: &str) -> bool {
        let digest = scenario.app.digester.sha256(refresh_token.as_bytes());
        let read = complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            work.read_refresh_token(&digest).await
        });
        let stored = read.expect("a read").expect("the token");
        stored.revoked_at.is_some()
    }

    /// The sessions a factor proved end as it is taken away, the offline one
    /// too, and no other; with the last factor, those the password or a link
    /// alone opened end as well. The event names them, their clients are told, and
    /// their refresh tokens are revoked once the removal answers.
    #[test]
    fn the_sessions_a_factor_proved_end_as_it_is_taken_away() {
        for application_first in [true, false] {
            let scenario = Scenario::start();
            scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
            let secret = scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
            let by_code = use_session(&scenario, scenario.sign_in_with_code(&secret));
            scenario.enroll_security_key(&by_code.ticket, "k1");
            let by_key = use_session(&scenario, scenario.sign_in_with_key("k1", 1));
            for proven in [&by_code, &by_key] {
                scenario.grant_in_session("posted", "openid", None, &proven.ticket);
            }
            let muted = open_muted_session(&scenario, AuthenticationMethod::Password);
            let by_link = open_muted_session(&scenario, AuthenticationMethod::Email);
            let alone = [muted, by_link].map(|session| open_offline(&scenario, session));
            let mut taken = [(by_code, "totp"), (by_key, "security_key")];
            if !application_first {
                taken.reverse();
            }
            let [(first, first_kind), (last, last_kind)] = taken;
            let (of_first, of_last) = (first.ticket.session, last.ticket.session);
            let tokens = [first.refresh_token, last.refresh_token];
            let caller = scenario.name_operator(&[Capability::UserWrite]);
            let (app, ada) = (&scenario.app, scenario.find_ada());

            for (kind, factors_left, mut ended, active) in [
                (
                    first_kind,
                    json!([last_kind]),
                    vec![of_first, first.offline],
                    6,
                ),
                (
                    last_kind,
                    json!([]),
                    [vec![of_last, last.offline, muted, by_link], alone.to_vec()].concat(),
                    0,
                ),
            ] {
                let removed = if kind == "totp" {
                    complete(remove_totp(app, &caller, ada))
                } else {
                    complete(remove_security_keys(app, &caller, ada))
                };
                removed.expect("removed");

                let told = read_last_event(&scenario, "authenticator.removed")["payload"].clone();
                ended.sort_unstable();
                assert_eq!(told["factors_left"], factors_left);
                assert_eq!(told["ended_session_ids"], json!(ended));
                assert_eq!(told["sessions_ended"], ended.len());
                assert_eq!(told["held_session_ids"], json!([]));
                assert_eq!(told["sessions_held"], 0);
                assert_eq!(told.get("refresh_tokens_revoked"), None);
                assert_eq!(told["backchannel_notices_queued"], 1);
                assert_eq!(scenario.storage.count_active_sessions(ada), active);
                let revoked = tokens.each_ref().map(|token| is_revoked(&scenario, token));
                assert_eq!(revoked, [true, active == 0]);
            }
        }
    }

    /// Another request holds the sessions a factor proved as it is taken
    /// away: named, they end just after, tried once more when their end gave
    /// up waiting. A second wait, or any other failure, is said and not tried
    /// again: their tokens are revoked, and the next sign-in ends the browser
    /// one.
    #[test]
    fn the_sessions_held_as_a_factor_is_taken_away_end_just_after() {
        for (failures, left) in [
            (&[TimedOut][..], 0),
            (&[PoolExhausted], 0),
            (&[TimedOut, PoolExhausted], 2),
            (&[Unreachable], 2),
        ] {
            let scenario = Scenario::start();
            scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
            let owner = scenario.sign_in("openid");
            let secret = scenario.enroll_authenticator(&owner.ticket);
            let proved = use_session(&scenario, scenario.sign_in_with_code(&secret));
            scenario.grant_in_session("posted", "openid", None, &proved.ticket);
            let mut held = [proved.ticket.session, proved.offline];
            held.sort_unstable();
            for session in held {
                scenario.storage.hold_session(session);
            }
            scenario.storage.fail_marked_endings(failures);
            let caller = scenario.name_operator(&[Capability::UserWrite]);
            let (app, ada) = (&scenario.app, scenario.find_ada());
            let journal = Journal::default();
            let capture = tracing::subscriber::set_default(journal.clone());

            let removed = complete(remove_totp(app, &caller, ada));

            drop(capture);
            assert!(removed.is_ok(), "{failures:?}");
            let told = read_last_event(&scenario, "authenticator.removed")["payload"].clone();
            assert_eq!(told["ended_session_ids"], json!([owner.ticket.session]));
            assert_eq!(told["held_session_ids"], json!(held));
            assert_eq!(told["sessions_held"], 2);
            let active = scenario.storage.count_active_sessions(ada);
            assert_eq!(active, left, "{failures:?}");
            let answers = read_state(&scenario, proved.ticket.session);
            assert_eq!(answers, Some(SessionState::Ended), "no answer for it");
            let of_owner = owner.tokens.refresh_token.expect("a refresh token");
            let revoked =
                [proved.refresh_token, of_owner].map(|token| is_revoked(&scenario, &token));
            assert_eq!(revoked, [true, true], "of those held and of those ended");
            let (said, held) = (
                journal.0.lock().expect("said"),
                format!("sessions={held:?}"),
            );
            let said = said.iter().filter(|line| line.contains(&held)).count();
            assert_eq!(said, usize::from(left > 0), "{failures:?}");

            scenario.sign_in("openid");
            let written = write_deferred_notices(app, scenario.storage.as_ref());
            assert_eq!(complete(written).expect("a round").written, 1, "told once");
        }
    }

    /// Another request holds a session the password alone opened as a factor
    /// is set up: named, it ends just after, its tokens are revoked, and its
    /// client is told once: by the setting up, by the next sign-in when that
    /// end failed, or by the request that ended it meanwhile, alone.
    #[test]
    fn a_session_held_as_a_factor_is_set_up_ends_just_after_and_is_told_once() {
        let twice = &[TimedOut, PoolExhausted][..];
        let cases = [
            (&[][..], false, 0, 1),
            (twice, false, 1, 1),
            (&[], true, 0, 0),
        ];
        for (by_key, (failures, ended_meanwhile, left, told)) in [false, true]
            .map(|by_key| cases.map(|case| (by_key, case)))
            .concat()
        {
            let scenario = Scenario::start();
            scenario.register_posted("posted", "https://rp.saffui.github.io/backchannel", None);
            let held = scenario.sign_in("openid").ticket;
            let given = scenario.grant_in_session("posted", "openid", None, &held);
            let owner = scenario.sign_in("openid").ticket;
            let (ada, storage) = (scenario.find_ada(), &scenario.storage);
            storage.hold_session(held.session);
            storage.fail_marked_endings(failures);
            if ended_meanwhile {
                let realm = scenario.scope.realm().as_uuid();
                let end = move |state: &mut State| {
                    let kept = state.sessions.get_mut(&realm).expect("the sessions");
                    let kept = kept.iter_mut().find(|kept| kept.id == held.session);
                    kept.expect("the one held").state = SessionState::Ended;
                };
                storage.change_after_commit_recording(EventKind::AuthenticatorEnrolled, end);
            }

            let secret = (!by_key).then(|| scenario.enroll_authenticator(&owner));
            if by_key {
                scenario.enroll_security_key(&owner, "k1");
            }

            let named = read_last_event(&scenario, "authenticator.enrolled")["payload"].clone();
            assert_eq!(named["held_session_ids"], json!([held.session]));
            assert_eq!(named["ended_session_ids"], json!([]));
            let token = given.refresh_token.expect("a refresh token");
            assert!(is_revoked(&scenario, &token), "held, its tokens go too");
            assert_eq!(storage.count_active_sessions(ada), 1 + left);
            match secret {
                Some(secret) => scenario.sign_in_with_code(&secret),
                None => scenario.sign_in_with_key("k1", 1),
            };
            assert_eq!(storage.count_active_sessions(ada), 2, "no other is left");
            let written = write_deferred_notices(&scenario.app, storage.as_ref());
            assert_eq!(complete(written).expect("a round").written, told);
        }
    }

    /// The database is lost as the removal commits: the factor is gone, and
    /// the node says which sessions are left, and of which the tokens are.
    #[test]
    fn a_removal_an_outage_follows_is_done_and_what_it_leaves_is_said() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&owner);
        let proved = scenario.sign_in_with_code(&secret).session;
        scenario.storage.hold_session(proved);
        let caller = scenario.name_operator(&[Capability::UserWrite]);
        let (ada, storage) = (scenario.find_ada(), scenario.storage.clone());
        let lose = Box::new(move || storage.fail_with(Unreachable));
        let (removal, kept) = (EventKind::AuthenticatorRemoved, &scenario.storage);
        kept.run_after_commit_recording(removal, lose);
        let journal = Journal::default();
        let capture = tracing::subscriber::set_default(journal.clone());

        let removed = complete(remove_totp(&scenario.app, &caller, ada));

        drop(capture);
        assert!(removed.is_ok());
        let said = journal.0.lock().expect("the journal");
        let of = |sessions: &[uuid::Uuid]| format!("sessions={sessions:?}");
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains(&of(&[proved])), "{said:?}");
        assert!(said[1].contains(&of(&[owner.session, proved])), "{said:?}");
    }

    #[test]
    fn a_session_answers_only_while_the_factor_that_proved_it_is_held() {
        for application_first in [true, false] {
            let scenario = Scenario::start();
            let owner = scenario.sign_in("openid").ticket;
            let secret = scenario.enroll_authenticator(&owner);
            let mut by_code = use_session(&scenario, scenario.sign_in_with_code(&secret));
            scenario.enroll_security_key(&by_code.ticket, "k1");
            let mut by_key = use_session(&scenario, scenario.sign_in_with_key("k1", 1));
            let mut ask = || {
                let by_code = answers(&scenario, &mut by_code);
                [by_code, answers(&scenario, &mut by_key)]
            };
            let mut kinds = [FactorKind::Application, FactorKind::SecurityKey];
            if !application_first {
                kinds.reverse();
            }
            assert_eq!(ask(), [true, true]);

            scenario.erase_factor(kinds[0]);
            assert_eq!(ask(), [!application_first, application_first]);

            scenario.erase_factor(kinds[1]);
            assert_eq!(ask(), [false, false], "nor once no factor is held");
        }
    }

    /// The person sets an application up again ten minutes later, or at a
    /// time of day ten minutes sooner.
    #[test]
    fn a_factor_set_up_after_a_session_opened_does_not_prove_it() {
        let ten_minutes = Duration::from_mins(10);
        for late in [false, true] {
            let scenario = Scenario::start();
            let owner = scenario.sign_in("openid").ticket;
            let secret = scenario.enroll_authenticator(&owner);
            let mut earlier = use_session(&scenario, scenario.sign_in_with_code(&secret));
            scenario.erase_factor(FactorKind::Application);
            if late {
                scenario.clock.set_back(ten_minutes);
            } else {
                scenario.clock.advance(ten_minutes);
            }

            let owner = scenario.sign_in("openid").ticket;
            let secret = scenario.enroll_authenticator(&owner);

            assert!(!answers(&scenario, &mut earlier));
            let mut later = use_session(&scenario, scenario.sign_in_with_code(&secret));
            assert!(answers(&scenario, &mut later));
        }
    }

    /// What each page of the account answers to the session of `ticket`.
    fn open_every_page(scenario: &Scenario, ticket: &SessionTicket) -> [Result<(), ErrorCode>; 6] {
        let app = &scenario.app;
        let counted = complete(list_key_dates(app, "acme", Some(ticket)));
        let offered = complete(begin_totp_enrollment(app, "acme", Some(ticket)));
        [
            ask_state(scenario, ticket).map(|_| ()),
            counted.map(|_| ()).map_err(|failure| failure.code),
            offered.map(|_| ()).map_err(|failure| failure.code),
            confirm(scenario, ticket, PASSWORD, "000000"),
            begin_key(scenario, ticket, PASSWORD).map(|_| ()),
            finish_key(scenario, ticket, &json!({})),
        ]
    }

    #[test]
    fn a_session_whose_factor_is_gone_opens_no_page_of_the_account() {
        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&owner);
        let proved = scenario.sign_in_with_code(&secret);
        scenario.enroll_security_key(&proved, "k1");
        let refused = [Err(ErrorCode::SessionRequired); 6];

        scenario.erase_factor(FactorKind::Application);
        assert_eq!(open_every_page(&scenario, &proved), refused, "a key left");
        scenario.erase_factor(FactorKind::SecurityKey);
        assert_eq!(open_every_page(&scenario, &proved), refused, "nothing left");

        let signed_in = scenario.sign_in("openid").ticket;
        let served = [
            Ok(()),
            Ok(()),
            Ok(()),
            Err(ErrorCode::CodeRejected),
            Ok(()),
            Err(ErrorCode::KeyRejected),
        ];
        assert_eq!(open_every_page(&scenario, &signed_in), served);
    }

    #[test]
    fn a_session_whose_factor_is_gone_still_signs_out() {
        use crate::oidc::logout::confirm_logout;

        let scenario = Scenario::start();
        let owner = scenario.sign_in("openid").ticket;
        let secret = scenario.enroll_authenticator(&owner);
        let proved = scenario.sign_in_with_code(&secret);
        scenario.erase_factor(FactorKind::Application);

        complete(confirm_logout(&scenario.app, "acme", &proved)).expect("a sign-out");

        let state = read_state(&scenario, proved.session);
        assert_eq!(state, Some(SessionState::Ended));
    }

    /// A secret shown and never confirmed is no application: there is none
    /// to take away, no session ends, and the secret still waits.
    #[test]
    fn a_setting_up_only_begun_leaves_no_application_to_take_away() {
        let scenario = Scenario::start();
        let ticket = scenario.sign_in("openid").ticket;
        complete(begin_totp_enrollment(&scenario.app, "acme", Some(&ticket))).expect("a secret");
        let caller = scenario.name_operator(&[Capability::UserWrite]);

        let removed = complete(remove_totp(&scenario.app, &caller, scenario.find_ada()));

        assert_eq!(
            removed.map_err(|failure| failure.code),
            Err(ErrorCode::AuthenticatorNotFound)
        );
        assert_eq!(
            read_state(&scenario, ticket.session),
            Some(SessionState::Active),
            "the session that was shown the secret goes on"
        );
        assert_eq!(describe(&scenario, &ticket), EnrollmentState::Pending);
    }
}

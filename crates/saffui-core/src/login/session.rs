//! Sessions. A session is known by an identifier, which appears in tokens,
//! and proven by a secret, which appears only in the cookie of the browser
//! that signed in. The identifier alone opens nothing.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use serde_json::json;

use super::policy::{SecondFactorRule, SignInPolicy};
use super::store::{Keeping, ServedClient, ServedClients};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::clients::subject::{SeenBy, SubjectType, choose_client_sid, name_seen_by};
use crate::directory::Person;
use crate::error::{ErrorCode, Failure};
use crate::events::NoticeSource;
use crate::events::backchannel::LogoutNotice;
use crate::events::backchannel::enqueue::enqueue_logout_notices;
use crate::features::{Feature, Features};
use crate::ids::mint_id;
use crate::keys::jwks::DataKeyRead;
use crate::ports::crypto::{SignatureAlgorithm, SigningTurn};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;
use crate::tenancy::RealmScope;
use crate::tokens::DEFAULT_ALGORITHM;
use crate::tokens::mint::{
    LogoutSet, LogoutTokenSubject, MOST_SIGNED_ON_THE_REQUEST, PlacesTaken, SigningPath,
    mint_logout_tokens, open_logout_keys,
};

/// How long a session lasts, whatever is done with it.
pub const SESSION_LIFETIME: Duration = Duration::hours(12);

/// The instant at or before which no browser session still live at `now`
/// was opened: each expires [`SESSION_LIFETIME`] after its sign-in at most.
/// Should that lifetime ever vary, this is to be the longest one ever given.
#[must_use]
pub fn compute_oldest_live_opening(now: OffsetDateTime) -> OffsetDateTime {
    now - SESSION_LIFETIME
}

/// How long an offline session lasts, whatever is done with it.
pub const OFFLINE_SESSION_LIFETIME: Duration = Duration::days(90);

/// How many of the clients a session served its ending reads and names in its
/// event: the rest are counted. Each is one row read and one name kept.
pub const MOST_NAMED_SERVED_CLIENTS: u32 = 100;

/// The most logout tokens one request writes, whatever sessions it ends: each
/// is one signature and one row. Those an administrator made are written
/// first; the pairs of a session and a client past them are kept, and a node
/// signs and writes them soon after.
pub const MOST_NOTICES_PER_REQUEST: u32 = 100;

/// How long a pair of a session and its client past the most a request
/// writes is kept to be signed by a node: past it, it is removed, and said.
pub const DEFERRED_LIFETIME: Duration = Duration::minutes(10);

/// How many browser sessions of a person a realm keeps open: a sign-in past
/// them ends the oldest, and keeps every pair of it and a client to tell, for
/// a node to sign. Five for each of the browsers a realm keeps for a person,
/// each of which keeps a session standing when it signs in again; and the
/// pairs of as many sessions, each serving a hundred clients, are told well
/// within their lifetime.
pub const MOST_BROWSER_SESSIONS: u32 = 50;

/// How many of the sessions a sign-in ended its event names: the rest are
/// counted. The first sign-in of a person who holds thousands ends them all.
pub const MOST_NAMED_ENDED_SESSIONS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Ended,
}

impl SessionState {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Ended => "ended",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Active, Self::Ended]
            .into_iter()
            .find(|state| state.name() == name)
    }
}

/// Where a session lives: in a browser, behind its cookie, or offline, for
/// the one grant of a client allowed to act while the person is away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Browser,
    /// No cookie proves it: only the refresh tokens of its grant reach it.
    Offline,
}

impl SessionKind {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Offline => "offline",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Browser, Self::Offline]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

/// What proved who a person is, by the name it is stored and audited under;
/// [`Self::amr`] gives the value a token carries, from the IANA registry
/// (RFC 8176).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticationMethod {
    Password,
    OneTimeCode,
    /// Named `pop`, the holding of a key: no attestation is asked, so nothing
    /// says the key is hardware (`hwk`) rather than synced from an account.
    SecurityKey,
    /// One of the codes a person keeps for when no other factor is at hand.
    RecoveryCode,
    /// A link mailed to their verified address: `email` is not in the registry.
    Email,
}

impl AuthenticationMethod {
    pub const ALL: [Self; 5] = [
        Self::Password,
        Self::OneTimeCode,
        Self::SecurityKey,
        Self::RecoveryCode,
        Self::Email,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Password => "pwd",
            Self::OneTimeCode => "otp",
            Self::SecurityKey => "pop",
            Self::RecoveryCode => "recovery_code",
            Self::Email => "email",
        }
    }

    /// The value a token names it by: `otp` for any code that serves once.
    #[must_use]
    pub fn amr(self) -> &'static str {
        match self {
            Self::Password => "pwd",
            Self::OneTimeCode | Self::RecoveryCode => "otp",
            Self::SecurityKey => "pop",
            Self::Email => "email",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.name() == name)
    }

    /// Each method in its class, without a default: a new method is classed
    /// before it compiles.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn class(self) -> FactorClass {
        match self {
            Self::Password => FactorClass::Knowledge,
            Self::OneTimeCode | Self::SecurityKey | Self::RecoveryCode => FactorClass::Possession,
            Self::Email => FactorClass::Mailbox,
        }
    }
}

/// The methods that prove nothing the person holds: what a factor set up, or
/// the last one taken away, ends the sessions of.
pub(super) fn list_methods_without_possession() -> Vec<AuthenticationMethod> {
    AuthenticationMethod::ALL
        .into_iter()
        .filter(|method| method.class() != FactorClass::Possession)
        .collect()
}

/// What a method proves of the person: what they know, or what they hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorClass {
    Knowledge,
    Possession,
    /// The reading of the mail sent to them: neither of the two.
    Mailbox,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: Uuid,
    pub person: Uuid,
    pub secret_digest: Vec<u8>,
    pub state: SessionState,
    pub kind: SessionKind,
    /// What the person proved themselves with, in the order they did.
    pub methods: Vec<AuthenticationMethod>,
    /// When the person proved who they are. Never moved by later requests.
    pub authenticated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// A kind of second factor, or the recovery codes that stand beside one, as
/// the events of a factor name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FactorKind {
    Application,
    SecurityKey,
    RecoveryCodes,
}

impl FactorKind {
    pub(crate) const ALL: [Self; 3] = [Self::Application, Self::SecurityKey, Self::RecoveryCodes];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Application => "totp",
            Self::SecurityKey => "security_key",
            Self::RecoveryCodes => "recovery_codes",
        }
    }
}

/// Since when a person holds each kind of second factor. `None`: she holds
/// none of that kind. And since when their password is the one they have.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldFactors {
    /// When her authenticator application was confirmed.
    pub application_since: Option<OffsetDateTime>,
    /// When the oldest of her security keys was set up.
    pub keys_since: Option<OffsetDateTime>,
    /// Since when they hold a set of recovery codes, the spent ones
    /// included. No factor alone: a set stands beside one.
    pub recovery_since: Option<OffsetDateTime>,
    /// When their password was last set. No session opened before it answers,
    /// whatever proved it. None: they have no password. It is no factor.
    pub password_since: Option<OffsetDateTime>,
}

impl HeldFactors {
    pub(crate) fn holds_any(&self) -> bool {
        self.application_since.is_some() || self.keys_since.is_some()
    }

    /// Whether `method` still proves a session opened at `opened_at`: a
    /// factor does while one of its kind is held, set up no later, a
    /// recovery code while its set is held beside a factor, and a mailed
    /// link while links sign in since `links_since`, no later either.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn still_proves(
        &self,
        method: AuthenticationMethod,
        opened_at: OffsetDateTime,
        links_since: Option<OffsetDateTime>,
    ) -> bool {
        let since = match method {
            AuthenticationMethod::Password => return true,
            AuthenticationMethod::OneTimeCode => self.application_since,
            AuthenticationMethod::SecurityKey => self.keys_since,
            AuthenticationMethod::RecoveryCode => self.recovery_since.filter(|_| self.holds_any()),
            AuthenticationMethod::Email => links_since,
        };
        since.is_some_and(|since| since <= opened_at)
    }

    /// The kinds held, as the events of a factor name them.
    pub(crate) fn name_kinds(&self) -> Vec<&'static str> {
        [
            (self.application_since, FactorKind::Application),
            (self.keys_since, FactorKind::SecurityKey),
        ]
        .into_iter()
        .filter_map(|(since, kind)| since.map(|_| kind.name()))
        .collect()
    }
}

/// The second factor that served a sign-in, told from any other of its
/// person. Never shown: it carries what is sealed.
pub enum ServedFactor {
    /// The application whose secret is sealed so.
    Application { sealed_secret: Vec<u8> },
    /// The security key of that credential.
    SecurityKey { credential_id: Vec<u8> },
    /// A recovery code, spent in the unit that opens the session: that unit
    /// holds the row of its set.
    RecoveryCode,
}

/// A session as it is read, with what its person holds at that instant:
/// what tells whether the session still answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadSession {
    pub session: Session,
    /// Read with the session, in the same statement.
    pub held: HeldFactors,
    pub policy: SignInPolicy,
    /// Since when a mailed link signs in to the realm. None: it does not.
    pub links_since: Option<OffsetDateTime>,
}

impl ReadSession {
    /// Whether the password of its person was set since it opened, a factor
    /// that proved the session is held no more, or was set up again since,
    /// or a link opened it that the realm, or a node of these `features`,
    /// takes no more: it answers nothing, whatever is held.
    pub(crate) fn has_lapsed(&self, features: Features) -> bool {
        let opened_at = self.session.authenticated_at;
        let replaced = self.held.password_since;
        if replaced.is_some_and(|since| opened_at < since) {
            return true;
        }
        let served = features.enabled(Feature::EmailSignIn);
        let links_since = self.links_since.filter(|_| served);
        let mut methods = self.session.methods.iter();
        methods.any(|method| !self.held.still_proves(*method, opened_at, links_since))
    }
}

/// What the browser holds: the identifier of the session and its secret.
#[derive(Debug)]
pub struct SessionTicket {
    pub session: Uuid,
    pub secret: Secret,
}

impl SessionTicket {
    /// The value of the cookie.
    #[must_use]
    pub fn write(&self) -> String {
        format!(
            "{}.{}",
            self.session,
            URL_SAFE_NO_PAD.encode(self.secret.expose())
        )
    }

    /// Reads the value of a cookie. Anything else than an identifier, a dot
    /// and 32 bytes of secret is no ticket.
    #[must_use]
    pub fn parse(cookie: &str) -> Option<Self> {
        let (session, secret) = cookie.split_once('.')?;
        let secret = URL_SAFE_NO_PAD.decode(secret).ok()?;
        (secret.len() == 32).then_some(())?;
        Some(Self {
            session: Uuid::parse_str(session).ok()?,
            secret: Secret::new(secret),
        })
    }
}

/// What a sign-in ended to keep its person within [`MOST_BROWSER_SESSIONS`]:
/// the sessions, whose refresh tokens are to be revoked once it commits, and
/// how the clients they served are told.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndedPast {
    pub sessions: Vec<Uuid>,
    pub announced: Announced,
}

/// Which password a person proved, by when it was set: it opens a session
/// while it is still the one they have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordProof(OffsetDateTime);

impl PasswordProof {
    /// Made where the password was judged, or read back from its request.
    pub(crate) fn of_password_set_at(changed_at: OffsetDateTime) -> Self {
        Self(changed_at)
    }

    /// When the password that was judged had been set.
    #[must_use]
    pub fn set_at(self) -> OffsetDateTime {
        self.0
    }
}

/// What a person just proved who they are by.
enum Proof {
    /// Their password, and a factor when they owed one.
    Password(PasswordProof, Option<ServedFactor>),
    /// A link mailed to them then, in a realm that takes them since `since`.
    MailedLink {
        since: OffsetDateTime,
        sent_at: OffsetDateTime,
    },
}

impl Proof {
    /// What a person whose account closed since is refused with: what a
    /// wrong proof of the same kind is.
    fn name_refusal(&self) -> ErrorCode {
        match self {
            Self::Password(_, None) => ErrorCode::SignInFailed,
            Self::Password(
                _,
                Some(ServedFactor::Application { .. } | ServedFactor::RecoveryCode),
            ) => ErrorCode::CodeRejected,
            Self::Password(_, Some(ServedFactor::SecurityKey { .. })) => ErrorCode::KeyRejected,
            Self::MailedLink { .. } => ErrorCode::SignInLinkInvalid,
        }
    }
}

/// Opens a session for a person who just proved who they are: by their
/// password, which `password` tells from any set since, and by `served` when
/// they owed a second factor. Past [`MOST_BROWSER_SESSIONS`] of them, the
/// oldest end, their clients told as [`announce_ended_browser_sessions`] does,
/// every token signed later by a node: a sign-in never waits for a place to
/// sign, nor for a session another request holds, which the next one ends. The
/// caller revokes the refresh tokens they gave once it committed.
///
/// # Errors
///
/// Returns [`ErrorCode::PasswordReplaced`] when another password was set since
/// that one was judged, [`ErrorCode::SecondFactorNowRequired`] when the
/// password alone proved it and the person holds a factor now, set up since
/// theirs were read, and [`ErrorCode::CodeRejected`] or
/// [`ErrorCode::KeyRejected`] when they no longer hold the application, the
/// recovery codes or the key that served: nothing is written. An account
/// closed since is refused with one of these two, or with
/// [`ErrorCode::SignInFailed`] when the password alone proved it. Returns
/// [`ErrorCode::RandomUnavailable`] or the storage failure.
pub async fn open_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    password: PasswordProof,
    served: Option<ServedFactor>,
) -> Result<(Session, SessionTicket, EndedPast), Failure> {
    open_session_proven_by(app, work, person, Proof::Password(password, served)).await
}

/// As [`open_session`], for a person a link mailed at `sent_at` just proved,
/// in a realm that takes links since `since`: the session is opened no
/// earlier.
///
/// # Errors
///
/// Returns [`ErrorCode::SignInLinkInvalid`] when the person set a password
/// since the link was sent or their account closed, and
/// [`ErrorCode::SecondFactorNowRequired`] when they hold a factor: a link alone
/// opens no session of theirs. Otherwise as [`open_session`].
pub(crate) async fn open_session_from_mail(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    since: OffsetDateTime,
    sent_at: OffsetDateTime,
) -> Result<(Session, SessionTicket, EndedPast), Failure> {
    open_session_proven_by(app, work, person, Proof::MailedLink { since, sent_at }).await
}

async fn open_session_proven_by(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    proof: Proof,
) -> Result<(Session, SessionTicket, EndedPast), Failure> {
    let mut secret = vec![0_u8; 32];
    app.random
        .fill(&mut secret)
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    let now = app.now();
    let id = mint_id(app)?;
    // The person is locked before their factors and password are read
    // again: what sets or takes one away, or closes their account, holds them
    // before it reads a session, so it committed before this read, or finds
    // this session.
    let sessions = work
        .end_browser_sessions_past(person, id, MOST_BROWSER_SESSIONS, now)
        .await?
        .ok_or_else(|| Failure::new(proof.name_refusal()))?;
    let (methods, held_since) = read_proof_again(work, person, proof).await?;
    let session = Session {
        id,
        person,
        secret_digest: app.digester.sha256(&secret).to_vec(),
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods,
        // No earlier than its proof is taken since: it lasts no longer for that.
        authenticated_at: held_since.map_or(now, |since| now.max(since)),
        expires_at: now + SESSION_LIFETIME,
    };
    work.insert_session(&session).await?;
    let ticket = SessionTicket {
        session: session.id,
        secret: Secret::new(secret),
    };
    let ending = Ending {
        signing: Signing::Later,
        person,
        sessions: &sessions,
        named: 0,
    };
    let announced = announce_ended_browser_sessions(app, work, ending).await?;
    Ok((
        session,
        ticket,
        EndedPast {
            sessions,
            announced,
        },
    ))
}

/// Revokes, in a unit of its own and in one try, the refresh tokens of
/// `sessions`, once the unit that ended them, or asked them to end, committed:
/// they are refused with their session from then on, so that a failure is
/// said, never answered.
pub(super) async fn revoke_tokens_of_ended_sessions(
    app: &App,
    scope: RealmScope,
    sessions: &[Uuid],
) {
    if sessions.is_empty() {
        return;
    }
    let revoked = async {
        let mut work = app.storage.begin(scope).await?;
        work.revoke_refresh_tokens_of_sessions(sessions, app.now())
            .await?;
        work.commit().await
    };
    if let Err(error) = revoked.await {
        tracing::warn!(
            realm = %scope.realm().as_uuid(),
            sessions = ?sessions,
            code = Failure::from(error).code.slug(),
            "the refresh tokens of ended sessions are left unrevoked, refused with them"
        );
    }
}

/// What proved a sign-in, read again while its person is locked: the methods
/// of its session, and since when it may be opened, the latest of when their
/// password was set, the kind of factor that served is held, and a mailed
/// link is taken.
async fn read_proof_again(
    work: &mut dyn UnitOfWork,
    person: Uuid,
    proof: Proof,
) -> Result<(Vec<AuthenticationMethod>, Option<OffsetDateTime>), Failure> {
    let held = work.read_held_factors(person).await?;
    let set_at = held.password_since;
    let (methods, since) = match proof {
        Proof::MailedLink { sent_at, .. } if set_at.is_some_and(|set_at| sent_at < set_at) => {
            return Err(Failure::new(ErrorCode::SignInLinkInvalid));
        }
        Proof::MailedLink { since, .. } => {
            refuse_a_held_factor(&held)?;
            (vec![AuthenticationMethod::Email], Some(since))
        }
        Proof::Password(password, _) if set_at != Some(password.set_at()) => {
            return Err(Failure::new(ErrorCode::PasswordReplaced));
        }
        Proof::Password(_, None) => {
            refuse_a_held_factor(&held)?;
            (vec![AuthenticationMethod::Password], None)
        }
        Proof::Password(_, Some(served)) => {
            let (method, since) = read_served_factor(work, person, &held, served).await?;
            (vec![AuthenticationMethod::Password, method], since)
        }
    };
    Ok((methods, since.max(set_at)))
}

/// The method of the factor that served, and since when one of its kind is
/// held, while the person still holds it.
async fn read_served_factor(
    work: &mut dyn UnitOfWork,
    person: Uuid,
    held: &HeldFactors,
    served: ServedFactor,
) -> Result<(AuthenticationMethod, Option<OffsetDateTime>), Failure> {
    match served {
        ServedFactor::Application { sealed_secret } => {
            let known = work.read_totp(person).await?;
            let since = known
                .filter(|known| known.sealed_secret == sealed_secret)
                .and_then(|known| known.confirmed_at)
                .ok_or(Failure::new(ErrorCode::CodeRejected))?;
            Ok((AuthenticationMethod::OneTimeCode, Some(since)))
        }
        ServedFactor::SecurityKey { credential_id } => {
            let keys = work.list_security_keys(person).await?;
            if !keys.iter().any(|key| key.credential_id == credential_id) {
                return Err(Failure::new(ErrorCode::KeyRejected));
            }
            // Listed from the oldest: since when she holds a key at all.
            let since = keys.first().map(|key| key.created_at);
            Ok((AuthenticationMethod::SecurityKey, since))
        }
        ServedFactor::RecoveryCode => {
            let since = held.recovery_since.filter(|_| held.holds_any());
            let since = since.ok_or(Failure::new(ErrorCode::CodeRejected))?;
            Ok((AuthenticationMethod::RecoveryCode, Some(since)))
        }
    }
}

/// What was proven alone opens no session of a person who holds a factor.
fn refuse_a_held_factor(held: &HeldFactors) -> Result<(), Failure> {
    if held.holds_any() {
        return Err(Failure::new(ErrorCode::SecondFactorNowRequired));
    }
    Ok(())
}

/// Opens the offline session of one grant, from the session the person
/// signed in with. It keeps what they proved and when: it never says more
/// than the sign-in behind it. Its digest is empty, and nothing hashes to it.
/// It weighs no bound: a grant opens it through `open_offline_grant`.
pub(crate) async fn open_offline_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    from: &Session,
) -> Result<Session, Failure> {
    let session = Session {
        id: mint_id(app)?,
        person: from.person,
        secret_digest: Vec::new(),
        state: SessionState::Active,
        kind: SessionKind::Offline,
        methods: from.methods.clone(),
        authenticated_at: from.authenticated_at,
        expires_at: app.now() + OFFLINE_SESSION_LIFETIME,
    };
    work.insert_session(&session).await?;
    Ok(session)
}

/// As [`find_live_session`], with the factors its person holds: what tells
/// whether the session still answers for them.
pub(crate) async fn read_proven_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<Option<ReadSession>, Failure> {
    let read = work.read_session(ticket.session).await?;
    let presented = app.digester.sha256(ticket.secret.expose());
    // Compared even when there is no session, against a digest nothing matches.
    let expected = read.as_ref().map_or(&[0_u8; 32][..], |known| {
        known.session.secret_digest.as_slice()
    });
    let proven = app.digester.equal_in_constant_time(&presented, expected);
    Ok(read.filter(|known| {
        proven
            && known.session.kind == SessionKind::Browser
            && known.session.state == SessionState::Active
            && known.session.expires_at > app.now()
    }))
}

/// Finds the live session a ticket proves, if there is one, whether or not
/// it answers: what signs out.
///
/// # Errors
///
/// Returns the storage failure. A ticket that proves nothing is `Ok(None)`.
pub(crate) async fn find_live_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<Option<Session>, Failure> {
    Ok(read_proven_session(app, work, ticket)
        .await?
        .map(|read| read.session))
}

pub(crate) fn proves_second_factor(session: &Session) -> bool {
    proves_second_factor_by(&session.methods)
}

/// Whether `methods` prove two factors: something the person holds, and
/// something they know. The mail sent to them counts for neither.
#[deny(clippy::wildcard_enum_match_arm)]
pub(crate) fn proves_second_factor_by(methods: &[AuthenticationMethod]) -> bool {
    let (mut held, mut other) = (false, false);
    for method in methods {
        match method.class() {
            FactorClass::Possession => held = true,
            FactorClass::Knowledge => other = true,
            FactorClass::Mailbox => {}
        }
    }
    held && other
}

/// Whether a session still answers for its person. One the password alone
/// opened stops answering once the person holds a second factor, whenever
/// it was opened and whoever kept it: the password alone would not open it
/// any more. Nor does it answer where the realm asks two factors. One a
/// factor proved answers only while the person holds a factor of that kind,
/// set up no later than the session was opened, and one a recovery code
/// proved while they hold its set, the last code spent or not. One a mailed
/// link opened answers as one the password alone opened does, and only while
/// the realm takes links, since no later than it opened, on a node whose
/// `features` serve them. None opened before the password of its person was
/// last set answers, whatever proved it. One place for the rule: every reader
/// that judges calls it.
pub(crate) fn answers_for_its_person(read: &ReadSession, features: Features) -> bool {
    !read.has_lapsed(features)
        && (proves_second_factor(&read.session)
            || (!read.held.holds_any() && read.policy.second_factor == SecondFactorRule::Optional))
}

/// Finds the live session a ticket proves, when it still answers for its
/// person: what a client may be given a code from.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn find_answering_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<Option<Session>, Failure> {
    Ok(read_answering_session(app, work, ticket)
        .await?
        .map(|read| read.session))
}

/// As [`find_answering_session`], with what the realm asks of every sign-in.
pub(crate) async fn read_answering_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<Option<ReadSession>, Failure> {
    Ok(read_proven_session(app, work, ticket)
        .await?
        .filter(|read| answers_for_its_person(read, app.features)))
}

/// Where the session a sign-in just opened stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignedInStanding {
    Answers,
    /// The person holds no factor, and the realm asks one: they set one up.
    OwesSetUp,
    /// The person holds a factor the session does not prove.
    OwesSecondFactor,
    /// Ended, by a sign-out, past the most sessions a person keeps or from
    /// elsewhere, or expired since it opened, or opened before another
    /// password was set, or proved by a factor its person no longer holds or
    /// a link the realm no longer takes.
    Gone,
}

/// Reads again the session a sign-in just opened, by its ticket, secret
/// compared: a session identifier alone tells nothing.
pub(crate) async fn judge_signed_in_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    ticket: &SessionTicket,
) -> Result<SignedInStanding, Failure> {
    let read = read_proven_session(app, work, ticket).await?;
    let Some(read) = read.filter(|read| !read.has_lapsed(app.features)) else {
        return Ok(SignedInStanding::Gone);
    };
    let standing = if answers_for_its_person(&read, app.features) {
        SignedInStanding::Answers
    } else if !read.held.holds_any() {
        SignedInStanding::OwesSetUp
    } else {
        SignedInStanding::OwesSecondFactor
    };
    Ok(standing)
}

/// Reads the session a code names and its person, when both still stand:
/// the session active, not expired and answering for its person, the person
/// enabled. A code whose session ended gives nothing.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn read_live_subject(
    app: &App,
    work: &mut dyn UnitOfWork,
    session: Uuid,
) -> Result<Option<(Session, Person)>, Failure> {
    let now = app.now();
    let Some(read) = work
        .read_session(session)
        .await?
        .filter(|known| is_live(known, app.features, now))
    else {
        return Ok(None);
    };
    let person = work
        .read_person(read.session.person)
        .await?
        .filter(|person| person.enabled);
    Ok(person.map(|person| (read.session, person)))
}

/// As [`read_live_subject`], with the identifier the session gave the
/// pairwise client `client_id`, read in the same operation; an offline
/// session keeps its own.
///
/// # Errors
///
/// Returns the storage failure.
pub(crate) async fn read_live_subject_for(
    app: &App,
    work: &mut dyn UnitOfWork,
    session: Uuid,
    client_id: &str,
) -> Result<Option<(Session, Person, Option<Uuid>)>, Failure> {
    let now = app.now();
    let Some((read, kept)) = work
        .read_session_seen_by(session, client_id)
        .await?
        .filter(|(known, _)| is_live(known, app.features, now))
    else {
        return Ok(None);
    };
    let person = work
        .read_person(read.session.person)
        .await?
        .filter(|person| person.enabled);
    let given = choose_client_sid(&read.session, kept);
    Ok(person.map(|person| (read.session, person, given)))
}

/// The session and the person a token of `client_id` names by `sid`, when
/// both still stand: for a public client the session of that identifier;
/// for a pairwise one the session that gave it that identifier, or its
/// offline session, and never one it was not given.
///
/// # Errors
///
/// Returns the storage failure.
pub(crate) async fn read_token_subject(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
    subject_type: &SubjectType,
    sid: Uuid,
) -> Result<Option<(Session, Person)>, Failure> {
    if *subject_type == SubjectType::Public {
        return read_live_subject(app, work, sid).await;
    }
    let now = app.now();
    let Some(read) = work
        .find_session_of_client_sid(client_id, sid)
        .await?
        .filter(|known| is_live(known, app.features, now))
    else {
        return Ok(None);
    };
    let person = work
        .read_person(read.session.person)
        .await?
        .filter(|person| person.enabled);
    Ok(person.map(|person| (read.session, person)))
}

/// Whether a session read still stands: active, unexpired, and answering
/// for its person.
fn is_live(known: &ReadSession, features: Features, now: OffsetDateTime) -> bool {
    known.session.state == SessionState::Active
        && known.session.expires_at > now
        && answers_for_its_person(known, features)
}

/// Ends a browser session, and with it every refresh token it gave, tells
/// the clients it served as [`announce_ended_browser_sessions`] does, and
/// returns what it told. A session whose row another request ended meanwhile
/// is left to it, and `None` is returned. One asked to end from elsewhere
/// since `session` was read ends here, its row still active: it is said ended
/// twice. One another request is ending or answering now is refused as busy.
///
/// # Errors
///
/// As [`announce_ended_browser_sessions`].
pub async fn close_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    session: &Session,
    issuer: &str,
) -> Result<Option<EndedSession>, Failure> {
    if !work.end_session(session.id).await? {
        return Ok(None);
    }
    let revoked = work
        .revoke_refresh_tokens_of_session(session.id, app.now())
        .await?;
    let ending = Ending {
        signing: Signing::Now { issuer },
        person: session.person,
        sessions: &[session.id],
        named: MOST_NAMED_SERVED_CLIENTS,
    };
    let announced = announce_ended_browser_sessions(app, work, ending).await?;
    let (untold, deferred) = (announced.untold, announced.deferred);
    let ended = announced.sessions.into_iter().next().unwrap_or_default();
    let named: Vec<&str> = ended
        .served
        .first
        .iter()
        .map(|client| client.client_id.as_str())
        .collect();
    let told = json!({
        "backchannel_clients_untold": untold,
        "backchannel_notices_deferred": deferred,
        "backchannel_notices_queued": ended.notices,
        "clients_served": named,
        "clients_served_count": ended.served.count,
        "person_id": session.person.to_string(),
        "refresh_tokens_revoked": revoked,
        "session_id": session.id.to_string(),
    });
    record_event(app, work, EventKind::SessionEnded, told).await?;
    Ok(Some(ended))
}

/// What the end of a browser session told the clients it served.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndedSession {
    /// The clients it served, the first of them named.
    pub served: ServedClients,
    /// How many of them were written a logout token, to be posted.
    pub notices: u32,
}

/// What the end of browser sessions told the clients they served.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Announced {
    /// Of each session, in the order they were given.
    pub sessions: Vec<EndedSession>,
    /// The clients with an address that were written no logout token and
    /// are not to be: moved to another host since, or whose token could not
    /// be signed, sealed or kept.
    pub untold: u32,
    /// The pairs of a session and its client past the most a request writes:
    /// kept to be signed and written by a node soon after.
    pub deferred: u32,
}

/// When the logout tokens of an ending are signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signing<'a> {
    /// The first [`MOST_NOTICES_PER_REQUEST`] by the request that ends the
    /// sessions, for the realm `issuer` names; the others later.
    Now { issuer: &'a str },
    /// Every one later, by a node: nothing is signed on the way of the
    /// request.
    Later,
}

/// Browser sessions of `person` that end: when their clients are told, and
/// how many of the clients of each are named.
pub(crate) struct Ending<'a> {
    pub signing: Signing<'a>,
    pub person: Uuid,
    pub sessions: &'a [Uuid],
    pub named: u32,
}

/// A client to tell that a session of a person ended.
pub(crate) struct Telling {
    pub session: Uuid,
    pub person: Uuid,
    pub client_id: String,
    pub address: String,
    pub algorithm: SignatureAlgorithm,
    pub public_only: bool,
    pub subject_type: SubjectType,
    /// The identifier the session gave a pairwise client.
    pub client_sid: Option<Uuid>,
}

/// Tells the clients each ended browser session served that it ended, in
/// the unit of work that ends them: each that is enabled and registered a
/// back-channel logout address is written a logout token in the outbox,
/// posted once the unit commits and never without it, unless it registered
/// itself and moved its address since to another host. Every end of a
/// browser session reaches its clients through here, whoever ends it: a
/// sign-out, the setting up of a factor, the removal of one and a
/// sign-in past the most sessions of a person do, as does an end asked
/// from elsewhere, and so must a device taken away, or a new sign-in
/// in the same browser.
///
/// A few statements whatever the number of sessions and clients: one read of
/// the clients served, which keeps the pairs past those told now, one of the
/// keys and one of the data key, and one write. At most
/// [`MOST_NOTICES_PER_REQUEST`] tokens are written now, those of clients an
/// administrator made first, and none when they are signed later; the other
/// pairs are kept, for a node to sign soon after. A request waits for no
/// place to sign: past the tokens it signs on its thread, it signs them all
/// on places free now, or keeps every pair, in one more read. A token that
/// cannot be signed, sealed or kept costs its client alone, and is said: the
/// sessions end, whatever their clients are told, and the clients left
/// untold are counted.
///
/// # Errors
///
/// Returns the storage failure, [`ErrorCode::RandomUnavailable`], or
/// [`ErrorCode::Internal`] for a token or a notice that cannot be written.
pub(crate) async fn announce_ended_browser_sessions(
    app: &App,
    work: &mut dyn UnitOfWork,
    ending: Ending<'_>,
) -> Result<Announced, Failure> {
    let Ending {
        signing,
        person,
        sessions,
        named,
    } = ending;
    if sessions.is_empty() {
        return Ok(Announced::default());
    }
    let told = match signing {
        Signing::Now { .. } => MOST_NOTICES_PER_REQUEST,
        Signing::Later => 0,
    };
    let ended = app.now();
    let keeping = Keeping {
        person,
        ended,
        until: ended + DEFERRED_LIFETIME,
    };
    let served = work
        .list_served_clients(sessions, named, told, Some(keeping))
        .await?;
    let (places, telling): (Vec<usize>, Vec<Telling>) =
        list_telling(&served.to_tell, sessions, person)
            .into_iter()
            .unzip();
    let deferred = u32::try_from(served.kept).unwrap_or(u32::MAX);
    let mut announced = Announced {
        sessions: served
            .sessions
            .into_iter()
            .map(|served| EndedSession { served, notices: 0 })
            .collect(),
        untold: u32::try_from(served.addressed)
            .unwrap_or(u32::MAX)
            .saturating_sub(deferred),
        deferred,
    };
    let Signing::Now { issuer } = signing else {
        return Ok(announced);
    };
    let turn = SigningTurn {
        tenant: work.scope().tenant(),
        deadline: std::time::Instant::now(),
    };
    let ending = NoticeSource::Ending;
    let Ok(written) = write_logout_notices(app, work, issuer, &telling, turn, ending).await? else {
        // No place free now: the pairs it was to tell are kept too.
        let kept = work
            .list_served_clients(sessions, 0, 0, Some(keeping))
            .await?;
        let kept = u32::try_from(kept.kept).unwrap_or(u32::MAX);
        announced.deferred = announced.deferred.saturating_add(kept);
        announced.untold = announced.untold.saturating_sub(kept);
        return Ok(announced);
    };
    for (at, written) in places.into_iter().zip(written) {
        if written {
            announced.sessions[at].notices += 1;
            announced.untold = announced.untold.saturating_sub(1);
        }
    }
    Ok(announced)
}

/// Writes a logout token for each of `telling` in the outbox, as written by
/// `source`, and says which were written. An ending signs up to
/// [`MOST_SIGNED_ON_THE_REQUEST`] in all on the thread of the request; more,
/// and every set of the catch-up whatever its size, are signed, every
/// algorithm together, on the places of `turn`, or none is written, and
/// which were taken is said. A token that cannot be signed, sealed or kept
/// costs its client alone, and is said.
///
/// # Errors
///
/// Returns the storage failure, [`ErrorCode::RandomUnavailable`], or
/// [`ErrorCode::Internal`] for a token or a notice that cannot be written.
pub(crate) async fn write_logout_notices(
    app: &App,
    work: &mut dyn UnitOfWork,
    issuer: &str,
    telling: &[Telling],
    turn: SigningTurn,
    source: NoticeSource,
) -> Result<Result<Vec<bool>, PlacesTaken>, Failure> {
    let mut written = vec![false; telling.len()];
    if telling.is_empty() {
        return Ok(Ok(written));
    }
    let mut algorithms: Vec<SignatureAlgorithm> = Vec::new();
    for client in telling {
        if !algorithms.contains(&client.algorithm) {
            algorithms.push(client.algorithm);
        }
    }
    let scope = work.scope();
    let path = match source {
        NoticeSource::Ending if telling.len() <= MOST_SIGNED_ON_THE_REQUEST => {
            SigningPath::OnTheRequest
        }
        NoticeSource::Ending | NoticeSource::Deferred => SigningPath::OnTheLane(turn),
    };
    let read = DataKeyRead::naming(telling.iter().map(|client| &client.subject_type));
    let keys = open_logout_keys(app, work, &algorithms, read).await?;
    // A client that cannot be told what its identity tokens said is not
    // told: never the person nor the session in their place.
    let (digester, secret) = (app.digester.as_ref(), keys.subject_secret.as_ref());
    let seen: Vec<Option<SeenBy>> = telling
        .iter()
        .map(|client| {
            let (kind, sid) = (&client.subject_type, client.client_sid);
            name_seen_by(
                digester,
                secret,
                scope,
                kind,
                client.person,
                client.session,
                sid,
            )
            .inspect_err(|failure| {
                tracing::warn!(
                    realm = %scope.realm().as_uuid(),
                    code = failure.code.slug(),
                    "a pairwise client is not told a session it served ended"
                );
            })
            .ok()
        })
        .collect();
    let mut of_sets: Vec<Vec<usize>> = Vec::with_capacity(keys.keys.len());
    let mut sets: Vec<LogoutSet> = Vec::with_capacity(keys.keys.len());
    for (algorithm, key) in &keys.keys {
        let mine = telling
            .iter()
            .zip(&seen)
            .enumerate()
            .filter(|(_, (client, seen))| client.algorithm == *algorithm && seen.is_some());
        of_sets.push(mine.clone().map(|(at, _)| at).collect());
        let subjects = mine.filter_map(|(_, (client, seen))| {
            Some(LogoutTokenSubject {
                issuer,
                client_id: &client.client_id,
                seen: seen.as_ref()?,
            })
        });
        let subjects = subjects.collect();
        sets.push(LogoutSet { key, subjects });
    }
    let minted = match mint_logout_tokens(app, path, &sets).await? {
        Ok(minted) => minted,
        Err(taken) => return Ok(Err(taken)),
    };
    for algorithm in &keys.unavailable {
        say_untold(scope, *algorithm, "the realm cannot sign in it now");
    }
    let mut notices: Vec<(usize, LogoutNotice)> = Vec::with_capacity(telling.len());
    for (((algorithm, _), mine), minted) in keys.keys.iter().zip(of_sets).zip(minted) {
        let Some(minted) = minted else {
            say_untold(scope, *algorithm, "a logout token cannot be signed");
            continue;
        };
        for (at, minted) in mine.into_iter().zip(minted) {
            let client = &telling[at];
            let notice = LogoutNotice {
                client_id: client.client_id.clone(),
                address: client.address.clone(),
                token: minted.token,
                expires_at: minted.expires_at,
                public_only: client.public_only,
            };
            notices.push((at, notice));
        }
    }
    let Some(data_key) = keys.data_key else {
        return Ok(Ok(written));
    };
    let (places, notices): (Vec<usize>, Vec<LogoutNotice>) = notices.into_iter().unzip();
    let kept = enqueue_logout_notices(app, work, &data_key, &notices, source).await?;
    for (at, kept) in places.into_iter().zip(kept) {
        written[at] = kept;
    }
    Ok(Ok(written))
}

/// The clients to tell, as the storage chose them, each with its address and
/// the place of its session in `sessions`.
fn list_telling(
    to_tell: &[(usize, ServedClient)],
    sessions: &[Uuid],
    person: Uuid,
) -> Vec<(usize, Telling)> {
    let telling = to_tell.iter().filter_map(|(at, client)| {
        let telling = describe_telling(client, *sessions.get(*at)?, person)?;
        Some((*at, telling))
    });
    telling.collect()
}

/// A client to tell that `session` of `person` ended, when it has an address.
pub(crate) fn describe_telling(
    client: &ServedClient,
    session: Uuid,
    person: Uuid,
) -> Option<Telling> {
    Some(Telling {
        session,
        person,
        client_id: client.client_id.clone(),
        address: client.backchannel_logout_uri.clone()?,
        algorithm: read_logout_algorithm(client),
        public_only: client.self_registered,
        subject_type: client.subject_type.clone(),
        client_sid: client.client_sid,
    })
}

/// The algorithm a client is signed its logout tokens in: that of its
/// identity tokens.
fn read_logout_algorithm(client: &ServedClient) -> SignatureAlgorithm {
    client
        .id_token_signed_response_alg
        .unwrap_or(DEFAULT_ALGORITHM)
}

/// The realm and the algorithm: how many clients it costs is in the event of
/// the end.
fn say_untold(scope: RealmScope, algorithm: SignatureAlgorithm, reason: &'static str) {
    tracing::warn!(
        realm = %scope.realm().as_uuid(),
        algorithm = algorithm.name(),
        reason,
        "the clients a session served in this algorithm are not told it ended"
    );
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use uuid::Uuid;

    use super::{
        AuthenticationMethod, FactorClass, HeldFactors, ReadSession, Session, SessionKind,
        SessionState, SessionTicket, answers_for_its_person, list_methods_without_possession,
    };
    use crate::features::Features;
    use crate::login::assurance::Assurance;
    use crate::login::policy::{SecondFactorRule, SignInPolicy};
    use crate::secret::Secret;
    use crate::testkit::fixtures::serve_sign_in_links;

    /// Every function of the core, out of its tests and doubles, that ends a
    /// session, with its file.
    fn list_session_enders(directory: &Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                if !path.ends_with("testkit") {
                    list_session_enders(&path, found);
                }
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source");
            // Cut at the tests of a file, or before a file of tests.
            let code = text.split("cfg(test)]").next().unwrap_or_default();
            let mut function = String::new();
            for line in code.lines() {
                if let Some((_, rest)) = line.split_once("fn ") {
                    function = rest.split('(').next().unwrap_or_default().to_owned();
                }
                if line.contains(".end_session(")
                    || line.contains(".end_sessions(")
                    || line.contains(".end_sessions_proven_only_by(")
                    || line.contains(".end_sessions_proven_with(")
                    || line.contains(".end_every_session_proven_only_by(")
                    || line.contains(".end_browser_sessions_past(")
                    || line.contains(".end_marked_sessions(")
                {
                    let file = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned());
                    found.push((file.unwrap_or_default(), function.clone()));
                }
            }
        }
    }

    /// The clients a browser session served are told it ended by one
    /// function: whatever ends a session goes through it, and a new way to
    /// end one is added here once it does.
    #[test]
    fn every_end_of_a_session_goes_through_what_tells_its_clients() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut enders = Vec::new();
        list_session_enders(&source, &mut enders);
        enders.sort();
        let closing = "close_sessions_of_factor_change";
        let closing = || ("enroll.rs".to_owned(), closing.to_owned());

        assert_eq!(
            enders,
            [
                closing(),
                closing(),
                closing(),
                closing(),
                closing(),
                ("enroll.rs".to_owned(), "end_held_sessions".to_owned()),
                (
                    "manage.rs".to_owned(),
                    "try_ending_marked_session".to_owned()
                ),
                ("session.rs".to_owned(), "close_session".to_owned()),
                ("session.rs".to_owned(), "open_session_proven_by".to_owned()),
            ]
        );
        for (file, function) in enders {
            let text = std::fs::read_to_string(source.join("login").join(&file)).expect("a source");
            let body = text
                .split(&format!("fn {function}("))
                .nth(1)
                .and_then(|after| after.split("\n}\n").next())
                .expect("its body");
            assert!(
                body.contains("announce_ended_browser_sessions("),
                "{function} tells the clients of what it ends"
            );
        }
    }

    /// What reads a session without judging whether it answers for its
    /// person, and the only functions that call it. A new caller judges what
    /// it reads, or is added here with why it need not.
    const UNJUDGED_READERS: [(&str, &[(&str, &str)]); 7] = [
        (
            "read_proven_session(",
            &[
                (
                    "saffui-core/src/login/enroll.rs",
                    "require_signed_in_person",
                ),
                ("saffui-core/src/login/session.rs", "find_live_session"),
                (
                    "saffui-core/src/login/session.rs",
                    "judge_signed_in_session",
                ),
                ("saffui-core/src/login/session.rs", "read_answering_session"),
            ],
        ),
        (
            "find_live_session(",
            &[
                ("saffui-core/src/oidc/logout.rs", "begin_logout"),
                ("saffui-core/src/oidc/logout.rs", "confirm_logout"),
            ],
        ),
        (
            ".read_session(",
            &[
                ("saffui-core/src/login/enroll.rs", "require_factor_proof"),
                ("saffui-core/src/login/session.rs", "read_live_subject"),
                ("saffui-core/src/login/session.rs", "read_proven_session"),
                ("saffui-core/src/oidc/authorize.rs", "end_orphan_session"),
            ],
        ),
        (
            ".read_session_seen_by(",
            &[("saffui-core/src/login/session.rs", "read_live_subject_for")],
        ),
        (
            ".find_session_of_client_sid(",
            &[("saffui-core/src/login/session.rs", "read_token_subject")],
        ),
        (
            ".list_live_browser_sessions(",
            &[
                ("saffui-core/src/login/manage.rs", "list_my_sessions"),
                ("saffui-core/src/login/manage.rs", "list_person_sessions"),
            ],
        ),
        (
            "judge_signed_in_session(",
            &[("saffui-core/src/oidc/authorize.rs", "answer_signed_in")],
        ),
    ];

    /// The pages of `enroll.rs` that serve a session the realm holds to
    /// setting a factor up.
    const SET_UP_PAGES: [&str; 6] = [
        "begin_key_enrollment",
        "begin_totp_enrollment",
        "confirm_totp_enrollment",
        "describe_enrollment",
        "finish_key_enrollment",
        "list_key_dates",
    ];

    /// The served files where `cfg(test)` marks an item that is not a
    /// module: they are read whole, their items for tests among the code.
    const ITEMS_FOR_TESTS_AMONG_CODE: [&str; 3] = [
        "outbound/src/egress.rs",
        "outbound/src/resolve.rs",
        "store/src/query/bind.rs",
    ];

    fn is_module(line: &str) -> bool {
        let item = line.trim_start_matches("pub(crate) ");
        item.trim_start_matches("pub ").starts_with("mod ")
    }

    /// The code of every crate, by its path under `crates`: out of its tests,
    /// its doubles, and the modules a parent declares for tests only.
    fn list_served_code(crates: &Path) -> Vec<(String, String)> {
        let mut directories: Vec<PathBuf> = std::fs::read_dir(crates)
            .expect("the crates")
            .map(|entry| entry.expect("an entry").path().join("src"))
            .filter(|source| source.is_dir())
            .collect();
        let mut sources = Vec::new();
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(&directory).expect("a directory") {
                let path = entry.expect("an entry").path();
                if path.is_dir() && !path.ends_with("testkit") {
                    directories.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    let text = std::fs::read_to_string(&path).expect("a source");
                    sources.push((path, text));
                }
            }
        }
        let mut for_tests = Vec::new();
        for (path, text) in &sources {
            let parent = path.parent().expect("a directory");
            let stem = path.file_stem().unwrap_or_default();
            let children = if ["mod", "lib", "main"].iter().any(|root| stem == *root) {
                parent.to_path_buf()
            } else {
                parent.join(stem)
            };
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            let first = lines
                .iter()
                .find(|line| !line.is_empty() && !line.starts_with("//!"));
            if first == Some(&"#![cfg(test)]") {
                for_tests.push(path.with_extension(""));
            }
            for pair in lines.windows(2) {
                let declared = pair[1]
                    .strip_suffix(';')
                    .filter(|_| pair[0] == "#[cfg(test)]");
                let module = declared.filter(|line| is_module(line));
                if let Some(name) = module.and_then(|line| line.split("mod ").nth(1)) {
                    for_tests.push(children.join(name));
                }
            }
        }
        let is_for_tests = |path: &Path| {
            let module = path.with_extension("");
            for_tests
                .iter()
                .any(|test| module == *test || path.starts_with(test))
        };
        let (mut served, mut marked) = (Vec::new(), Vec::new());
        for (path, text) in sources.into_iter().filter(|(path, _)| !is_for_tests(path)) {
            let name = path.strip_prefix(crates).expect("under crates");
            let name = name.to_string_lossy().into_owned();
            // The module of tests alone is cut out, from its mark to its
            // closing brace: what stands above it and below it is read.
            let mut code: Vec<&str> = text.lines().collect();
            let start = code.windows(2).position(|pair| {
                pair[0] == "#[cfg(test)]" && is_module(pair[1]) && pair[1].ends_with(" tests {")
            });
            if let Some(start) = start {
                let end = code[start..].iter().position(|line| *line == "}");
                code.drain(start..=start + end.expect("a closing brace"));
            }
            let marks_item = code.windows(2).any(|pair| {
                let marks = pair[0].contains("cfg(test)]") && pair[0].trim() != "#![cfg(test)]";
                marks && !is_module(pair[1].trim())
            });
            if marks_item {
                marked.push(name.clone());
            }
            served.push((name, code.join("\n")));
        }
        marked.sort_unstable();
        assert_eq!(
            marked, ITEMS_FOR_TESTS_AMONG_CODE,
            "cfg(test) out of a module"
        );
        served
    }

    /// The functions of `code` that call `reader`, as a method or by its path,
    /// out of `use` lines, once each. A `use` line that renames it fails: its
    /// calls would go unseen.
    fn list_callers<'a>(code: &'a str, reader: &str) -> Vec<&'a str> {
        let name = reader.trim_start_matches('.').trim_end_matches('(');
        let by_path = format!("::{name}(");
        let mut function = "";
        let mut callers = Vec::new();
        for line in code.lines() {
            if let Some((_, rest)) = line.split_once("fn ") {
                function = rest.split('(').next().unwrap_or_default();
            }
            assert!(!line.contains(&format!("{name} as ")), "{line}");
            let declares = line.contains(&format!("fn {name}("));
            let calls = line.contains(reader) || line.contains(&by_path);
            if !declares && !line.trim_start().starts_with("use ") && calls {
                callers.push(function);
            }
        }
        callers.dedup();
        callers
    }

    /// The session a sign-in or a reader hands on answers for its person
    /// only once judged: these readers do not judge, so who calls them is
    /// frozen, and the gates they keep stay closed to other crates.
    #[test]
    fn only_the_frozen_callers_read_a_session_without_judging_its_answer() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let served = list_served_code(&crates);
        assert!(served.iter().any(|(file, _)| file.starts_with("server/")));
        for (reader, frozen) in UNJUDGED_READERS {
            let mut found: Vec<(&str, &str)> = served
                .iter()
                .flat_map(|(file, code)| {
                    let callers = list_callers(code, reader);
                    callers.into_iter().map(|caller| (file.as_str(), caller))
                })
                .collect();
            found.sort_unstable();
            assert_eq!(found, frozen, "{reader}");
        }
        let code_of = |wanted: &str| {
            let found = served.iter().find(|(file, _)| file == wanted);
            found.map(|(_, code)| code.as_str()).expect("a source")
        };
        let enroll = code_of("saffui-core/src/login/enroll.rs");
        let mut pages = list_callers(enroll, "require_signed_in_person(");
        pages.sort_unstable();
        assert_eq!(pages, SET_UP_PAGES);
        assert!(enroll.contains("\nasync fn require_signed_in_person("));
        let session = code_of("saffui-core/src/login/session.rs");
        assert!(session.contains("\npub(crate) async fn find_live_session("));
        assert!(code_of("crypto/src/sd_jwt/mod.rs").contains("pub enum Refused"));
    }

    fn open_by(methods: &[AuthenticationMethod]) -> Session {
        let now = time::OffsetDateTime::UNIX_EPOCH;
        Session {
            id: Uuid::nil(),
            person: Uuid::nil(),
            secret_digest: Vec::new(),
            state: SessionState::Active,
            kind: SessionKind::Browser,
            methods: methods.to_vec(),
            authenticated_at: now,
            expires_at: now + super::SESSION_LIFETIME,
        }
    }

    #[test]
    fn a_session_of_one_class_reaches_one_factor() {
        use AuthenticationMethod::{Email, OneTimeCode, Password, RecoveryCode, SecurityKey};

        for methods in [
            &[OneTimeCode][..],
            &[OneTimeCode, SecurityKey],
            &[RecoveryCode, SecurityKey],
            // A mailbox is neither what they know nor what they hold.
            &[Email],
            &[Email, OneTimeCode],
            &[Password, Email],
        ] {
            let session = open_by(methods);
            assert_eq!(Assurance::reached_by(&session), Assurance::OneFactor);
        }
        for held in [OneTimeCode, RecoveryCode] {
            let two = open_by(&[Password, held]);
            assert_eq!(Assurance::reached_by(&two), Assurance::TwoFactors);
        }
    }

    #[test]
    fn a_method_proves_nothing_held_unless_it_is_a_possession() {
        let free = list_methods_without_possession();
        for method in AuthenticationMethod::ALL {
            let is_held = method.class() == FactorClass::Possession;
            assert_eq!(free.contains(&method), !is_held, "{method:?}");
        }
        assert_eq!(
            free,
            [AuthenticationMethod::Password, AuthenticationMethod::Email]
        );
    }

    /// A method is read back from the name it is stored under, never from the
    /// value a token carries for it, which two of them share.
    #[test]
    fn each_method_has_a_name_of_its_own_and_the_value_a_token_carries() {
        use AuthenticationMethod::{Email, OneTimeCode, Password, RecoveryCode, SecurityKey};

        let named = [
            (Password, "pwd", "pwd"),
            (OneTimeCode, "otp", "otp"),
            (SecurityKey, "pop", "pop"),
            (RecoveryCode, "recovery_code", "otp"),
            (Email, "email", "email"),
        ];

        assert_eq!(
            named.map(|(method, _, _)| method),
            AuthenticationMethod::ALL
        );
        for (method, name, amr) in named {
            assert_eq!((method.name(), method.amr()), (name, amr));
            assert_eq!(AuthenticationMethod::parse(name), Some(method));
        }
    }

    /// Whether a session answers, where the realm asks nothing more, then
    /// where it asks two factors.
    fn judge(
        methods: &[AuthenticationMethod],
        held: HeldFactors,
        links_since: Option<time::OffsetDateTime>,
        features: Features,
    ) -> [bool; 2] {
        [SecondFactorRule::Optional, SecondFactorRule::Required].map(|second_factor| {
            let read = ReadSession {
                session: open_by(methods),
                held,
                policy: SignInPolicy {
                    second_factor,
                    max_authentication_age: None,
                },
                links_since,
            };
            answers_for_its_person(&read, features)
        })
    }

    #[test]
    fn a_session_of_a_link_answers_while_links_sign_in_since_it_opened() {
        use AuthenticationMethod::{Email, Password};

        let opened = time::OffsetDateTime::UNIX_EPOCH;
        let (before, at) = (Some(opened - time::Duration::MICROSECOND), Some(opened));
        let after = Some(opened + time::Duration::MICROSECOND);
        let (nothing, served) = (HeldFactors::default(), serve_sign_in_links());
        let of = |application_since, keys_since| HeldFactors {
            application_since,
            keys_since,
            ..nothing
        };
        for (links_since, features, answers) in [
            (before, served, [true, false]),
            (at, served, [true, false]),
            (after, served, [false; 2]),
            (None, served, [false; 2]),
            (before, Features::default(), [false; 2]),
        ] {
            let judge = |methods: &[_], held| judge(methods, held, links_since, features);
            let told = format!("{links_since:?} {features:?}");
            assert_eq!(judge(&[Email], nothing), answers, "{told}");
            assert_eq!(judge(&[Password], nothing), [true, false], "{told}");
            for held in [of(before, None), of(after, None), of(None, before)] {
                assert_eq!(judge(&[Email], held), [false; 2], "{told} {held:?}");
            }
        }
    }

    /// What answers by what proved it and what is held since.
    #[test]
    fn a_session_answers_while_each_factor_that_proved_it_is_held_since_it_opened() {
        use AuthenticationMethod::{OneTimeCode, Password, RecoveryCode, SecurityKey};

        let opened = time::OffsetDateTime::UNIX_EPOCH;
        let (before, at) = (Some(opened - time::Duration::MICROSECOND), Some(opened));
        let after = Some(opened + time::Duration::MICROSECOND);
        let every = [Password, OneTimeCode, SecurityKey];
        for (methods, application_since, keys_since, recovery_since, answers) in [
            (&[Password][..], None, None, None, [true, false]),
            (&[Password], before, None, None, [false; 2]),
            (&[Password], None, after, None, [false; 2]),
            (&[Password, OneTimeCode], before, None, None, [true; 2]),
            (&[Password, OneTimeCode], at, after, None, [true; 2]),
            (&[Password, OneTimeCode], after, before, None, [false; 2]),
            (&[Password, OneTimeCode], None, before, before, [false; 2]),
            (&[Password, OneTimeCode], None, None, None, [false; 2]),
            (&[Password, SecurityKey], None, before, None, [true; 2]),
            (&[Password, SecurityKey], after, at, None, [true; 2]),
            (&[Password, SecurityKey], before, after, before, [false; 2]),
            (&[Password, SecurityKey], before, None, None, [false; 2]),
            (&[Password, SecurityKey], None, None, None, [false; 2]),
            (&every, before, before, None, [true; 2]),
            (&every, before, None, None, [false; 2]),
            // A set of codes, spent or not, held beside whatever factor.
            (&[Password, RecoveryCode], before, None, before, [true; 2]),
            (&[Password, RecoveryCode], None, before, at, [true; 2]),
            (&[Password, RecoveryCode], after, None, before, [true; 2]),
            (&[Password, RecoveryCode], before, None, after, [false; 2]),
            (&[Password, RecoveryCode], before, before, None, [false; 2]),
            (&[Password, RecoveryCode], None, None, before, [false; 2]),
            // A set alone is no factor: the password is enough again.
            (&[Password], None, None, before, [true, false]),
            // Of one class: one factor, whatever is held.
            (&[OneTimeCode], before, None, None, [false; 2]),
            (
                &[OneTimeCode, SecurityKey],
                before,
                before,
                None,
                [false; 2],
            ),
            (&[RecoveryCode], before, None, before, [false; 2]),
        ] {
            let held = HeldFactors {
                application_since,
                keys_since,
                recovery_since,
                password_since: None,
            };
            let judged = judge(methods, held, None, Features::default());
            assert_eq!(judged, answers, "{methods:?} {held:?}");
        }
    }

    /// Whatever proved it, a link that proved no password included; and a
    /// person without a password is bound by none.
    #[test]
    fn no_session_opened_before_the_password_of_its_person_was_set_answers() {
        use AuthenticationMethod::{Email, OneTimeCode, Password, RecoveryCode, SecurityKey};

        let opened = time::OffsetDateTime::UNIX_EPOCH;
        let (before, at) = (Some(opened - time::Duration::MICROSECOND), Some(opened));
        let after = Some(opened + time::Duration::MICROSECOND);
        for (methods, application_since, keys_since) in [
            (&[Password][..], None, None),
            (&[Email], None, None),
            (&[Password, OneTimeCode], before, None),
            (&[Password, SecurityKey], None, before),
            (&[Password, RecoveryCode], before, None),
        ] {
            for (password_since, answers) in
                [(None, true), (before, true), (at, true), (after, false)]
            {
                let held = HeldFactors {
                    application_since,
                    keys_since,
                    recovery_since: before,
                    password_since,
                };
                let [optional, _] = judge(methods, held, before, serve_sign_in_links());
                assert_eq!(optional, answers, "{methods:?} {password_since:?}");
            }
        }
        let alone = HeldFactors {
            password_since: before,
            ..HeldFactors::default()
        };
        assert!(!alone.holds_any(), "a password is no factor");
    }

    #[test]
    fn a_ticket_is_read_back_from_the_cookie_it_wrote() {
        let ticket = SessionTicket {
            session: Uuid::from_u128(7),
            secret: Secret::new(vec![9; 32]),
        };

        let read = SessionTicket::parse(&ticket.write()).expect("a ticket");

        assert_eq!(read.session, ticket.session);
        assert_eq!(read.secret.expose(), ticket.secret.expose());
    }

    #[test]
    fn an_identifier_alone_or_a_secret_of_another_length_is_no_ticket() {
        let identifier = Uuid::from_u128(7).to_string();
        for cookie in [
            identifier.clone(),
            format!("{identifier}."),
            format!("{identifier}.c2hvcnQ"),
            "not-a-uuid.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            String::new(),
        ] {
            assert!(SessionTicket::parse(&cookie).is_none(), "{cookie:?}");
        }
    }
}

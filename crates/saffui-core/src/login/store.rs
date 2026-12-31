use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::policy::SignInPolicy;
use super::session::{AuthenticationMethod, HeldFactors, ReadSession, Session, SessionKind};
use crate::claims::store::MailLocales;
use crate::clients::subject::SubjectType;
use crate::events::OutboxMessage;
use crate::ports::crypto::{SignatureAlgorithm, WrappedDataKey};
use crate::ports::storage::StorageError;

/// What became of a client recorded on a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServedRecord {
    Written,
    /// The session had served the client already.
    AlreadyWritten,
    /// The session ended or expired: nothing is written.
    SessionEnded,
}

/// A client a session served, as the ending of the session reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedClient {
    pub client_id: String,
    /// Where the browser loads it when the session ends, if it registered one.
    pub frontchannel_logout_uri: Option<String>,
    /// Where it is posted a logout token when the session ends, if it
    /// registered one.
    pub backchannel_logout_uri: Option<String>,
    /// The algorithm of its identity tokens, and so of its logout tokens.
    /// None: the default of the realm.
    pub id_token_signed_response_alg: Option<SignatureAlgorithm>,
    /// It registered itself: its logout tokens go to the public network alone.
    pub self_registered: bool,
    /// How it is told who the person is.
    pub subject_type: SubjectType,
    /// The session identifier the session gave it, for a pairwise client.
    pub client_sid: Option<Uuid>,
}

/// The clients a session served, the first of them, and how many there are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServedClients {
    /// In the order they were first served, then of their identifiers: a
    /// client served again since it moved its address counts from then.
    pub first: Vec<ServedClient>,
    pub count: u64,
}

/// What the end of sessions reads of the clients they served.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndingClients {
    /// Of each session, in the order they were given.
    pub sessions: Vec<ServedClients>,
    /// The first clients to post a logout token, of every session together:
    /// those an administrator made first, then in the order they were first
    /// served, of their identifiers and of their sessions. Each comes with
    /// the place of its session.
    pub to_tell: Vec<(usize, ServedClient)>,
    /// How many clients the sessions served have an address, told or not.
    pub addressed: u64,
    /// How many of them are to be told, the first ones listed or not.
    pub to_tell_count: u64,
    /// How many pairs of a session and a client to tell, past the first ones
    /// listed, were kept to be told later.
    pub kept: u64,
}

/// For whom the pairs past the first told are kept, as ended when, and
/// until when a node may sign them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keeping {
    pub person: Uuid,
    pub ended: OffsetDateTime,
    pub until: OffsetDateTime,
}

/// A pair of a session and the client it is to tell, kept past the most a
/// request writes, with the person whose session it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredPair {
    pub session: Uuid,
    pub person: Uuid,
    pub client: ServedClient,
}

/// The pairs kept of a realm a node takes, and how many it removed unsigned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeferredPairs {
    pub pairs: Vec<DeferredPair>,
    /// Kept past their lifetime, or of a client gone, disabled, without an
    /// address now, or moved to another host since the session ended.
    pub dropped: u64,
    /// Some were taken, and some read were left past what their client is
    /// allowed: those of other clients may follow.
    pub cut_short: bool,
}

/// How many pairs of each client of the realm a take removes at most:
/// `admin_made` of a client an administrator made, `self_registered` of one
/// that registered itself, but what `named` gives a client of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientAllowances {
    pub admin_made: u32,
    pub self_registered: u32,
    /// A client allowed none is passed over: none of its pairs is read.
    pub named: Vec<(String, u32)>,
}

/// A browser session as the list of the sessions of its person shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBrowserSession {
    pub id: Uuid,
    pub methods: Vec<AuthenticationMethod>,
    pub authenticated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// The first clients it served, in the order of their identifiers.
    pub first_clients: Vec<String>,
    /// How many clients it served, counted no further than asked.
    pub clients_counted: u32,
}

/// The sessions of a person a change of factor ended, and those another
/// request held at that instant, passed over; each with its kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndedOrHeld {
    pub ended: Vec<(Uuid, SessionKind)>,
    pub held: Vec<(Uuid, SessionKind)>,
}

/// What a unit of work takes of a person, and in which order. A unit that
/// takes several of these rows takes them in this order, and never waits,
/// holding one, for one that comes before it:
///
/// 1. the person, by [`SessionStore::lock_person_sessions`];
/// 2. the setup of a factor a session began;
/// 3. the rows of their factors, that of the recovery codes among them, and
///    their password;
/// 4. the counters of her codes;
/// 5. the counters of the brake, the day of the name first; those of the
///    links to sign in in the order of `admit_sign_in_link`, then the pending
///    request, the counter of the realm, and the link of the request; those
///    of the links to set a password in the order of `count_password_reset`,
///    then, in another unit, the counter of the realm;
/// 6. her known browsers;
/// 7. the mark of a session asked to end, then her sessions, then their
///    refresh tokens;
/// 8. the head of the chain, last, with the event.
///
/// The turn to open an offline grant for a person, which no row keeps, comes
/// before all of these. An exchange takes it, and what closes an account, each
/// first in its unit: what waits for it holds nothing.
///
/// A unit that waits for several of these rows takes sessions before their
/// refresh tokens, several sessions the browser ones first, then in the order
/// of their identifiers, and several refresh tokens in that of their digests.
/// A statement that waited for a row and then found it refused holds it still.
/// A lock a row takes on the key of another, as an insertion takes, is not
/// taken here. For that reason [`SessionStore::end_sessions_proven_only_by`]
/// and [`SessionStore::end_sessions_proven_with`] may mark a held session
/// after they took the free ones: the mark waits for nothing but the same
/// mark being written, by a unit that takes neither the person, nor a
/// session, nor a token.
///
/// Two units take the person after other rows, and no other may:
///
/// - a sign-in forgets the counters of its browser and keeps the browser,
///   then takes the person without waiting: it is refused as busy while
///   another unit holds her, and never waits for one that waits for it. One
///   by a recovery code holds by then the row of its set and the counters of
///   the codes and of the brake too;
/// - the proof of an address takes its challenge, then waits for the
///   person: a unit that holds the person never waits for a challenge.
///
/// The key of a link takes them in `FOR KEY SHARE`, which none of these waits
/// for.
///
/// A sign-in by a recovery code counts the notice of it once its session is
/// open, past its place: what takes that counter holds the person, whose own
/// it is, so that nothing waits for it.
///
/// A unit a session reaches with nothing more, no secret and no brake,
/// never takes the person: while it held her, each sign-in of hers would
/// be refused as busy.
///
/// Retention is not in this order. It passes over a session, a refresh
/// token or a counter of the brake another transaction holds, and removes
/// it at a later pass; what goes with a session it removes, it waits for.
#[async_trait]
pub trait SessionStore {
    async fn insert_session(&mut self, session: &Session) -> Result<(), StorageError>;

    /// Reads a session and, in the same operation, since when its person
    /// holds each kind of second factor and the sign-in policy of its realm.
    /// A session asked to end is read as ended.
    async fn read_session(&mut self, id: Uuid) -> Result<Option<ReadSession>, StorageError>;

    /// As [`SessionStore::read_session`], and in the same operation the
    /// identifier the session gave the pairwise client `client_id`, if any.
    async fn read_session_seen_by(
        &mut self,
        id: Uuid,
        client_id: &str,
    ) -> Result<Option<(ReadSession, Option<Uuid>)>, StorageError>;

    /// As [`SessionStore::read_session`], the session that gave `client_id`
    /// the identifier `client_sid`; or the offline session of that
    /// identifier when a refresh token of `client_id` lives in it. One
    /// operation, bound to the client: the identifier given to another, or
    /// that of a browser session itself, finds nothing.
    async fn find_session_of_client_sid(
        &mut self,
        client_id: &str,
        client_sid: Uuid,
    ) -> Result<Option<ReadSession>, StorageError>;

    /// The sign-in policy of the realm, or none when no administrator wrote one.
    async fn read_sign_in_policy(&mut self) -> Result<Option<SignInPolicy>, StorageError>;

    /// Writes the sign-in policy of the realm whole.
    async fn write_sign_in_policy(&mut self, policy: &SignInPolicy) -> Result<(), StorageError>;

    /// Since when a mailed link signs in to the realm. None: it does not.
    async fn read_sign_in_links_since(&mut self) -> Result<Option<OffsetDateTime>, StorageError>;

    /// Takes the row of the sign-in policy of the realm until the commit,
    /// written with the defaults when there is none.
    async fn lock_sign_in_policy(&mut self) -> Result<(), StorageError>;

    /// Writes since when a mailed link signs in to the realm, once its row is
    /// taken: never, or since `opened_at`, put after every session opened and
    /// every link sent in the realm so far. A realm already open keeps the
    /// instant it has.
    async fn write_sign_in_links_since(
        &mut self,
        opened_at: Option<OffsetDateTime>,
    ) -> Result<(), StorageError>;

    /// Ends a session that is still active, and tells whether it did: of two
    /// endings at once, one ends it, the other refused as busy rather than
    /// waiting for it, as is one while an answer to the session is written.
    /// A token of the session written meanwhile does not hold it. It is kept,
    /// ended, until it expires and retention removes it: what it did stays
    /// explainable until then.
    async fn end_session(&mut self, id: Uuid) -> Result<bool, StorageError>;

    /// Ends, in one go, every active session of a person unexpired at `now`
    /// proven by none but `methods`, but `kept`, waiting for none: one another
    /// request holds at that instant is passed over, and said held, as is one
    /// another request ended meanwhile, and asked to end as
    /// [`Self::end_sessions_proven_with`] asks it. A token of a session
    /// written meanwhile does not hold it.
    async fn end_sessions_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        kept: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<EndedOrHeld, StorageError>;

    /// Ends those of `sessions` still active, the browser ones first, then in
    /// the order of their identifiers, waiting for a request that holds one,
    /// and returns them: once none answers any more, what holds them is done
    /// in an instant. One of another person than `person` is left as it is.
    async fn end_sessions(
        &mut self,
        person: Uuid,
        sessions: &[Uuid],
    ) -> Result<Vec<Uuid>, StorageError>;

    /// Ends, in one go, every active session of a person unexpired at `now`
    /// that one of `methods` proved, waiting for none: one another request
    /// holds at that instant is passed over, and said held, as is one another
    /// request ended meanwhile. A held browser session is asked to end in the
    /// same operation, as [`Self::mark_session_ending`] asks it; a mark of it
    /// being written is waited for. No method ends none.
    async fn end_sessions_proven_with(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        now: OffsetDateTime,
    ) -> Result<EndedOrHeld, StorageError>;

    /// Ends every active session of a person unexpired at `now` proven by
    /// none but `methods`, in the order [`SessionStore::end_sessions`] takes
    /// them in, waiting for a request that holds one, and returns each with
    /// its kind: none is passed over, and one another request ended meanwhile
    /// is not returned. The bound the unit of work sets on a wait for a lock
    /// holds for each row held, one after the other; past it, the end is
    /// refused as busy.
    async fn end_every_session_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        now: OffsetDateTime,
    ) -> Result<Vec<(Uuid, SessionKind)>, StorageError>;

    /// Locks a person until the commit, waiting for whoever holds her, as
    /// [`Self::end_browser_sessions_past`] locks her without waiting: a
    /// factor set up or taken away takes it first, as the order of this
    /// trait says, so that of it and a sign-in, either the sign-in reads the
    /// factor or the factor finds the session it opened.
    async fn lock_person_sessions(&mut self, person: Uuid) -> Result<(), StorageError>;

    /// Ends the active browser sessions of a person but `opened` past the
    /// `kept` latest of them all, the oldest first, and returns their
    /// identifiers: `opened` is always kept, written yet or not, and so is
    /// one another request holds at that instant, for the next sign-in. Each
    /// asked to end is ended too, and none of them counts among `kept`. It
    /// takes first a lock of the person held until the commit, or is refused
    /// as busy while another holds it: two sign-ins at once leave `kept`
    /// sessions at most, and those held. Of a person whose account is closed,
    /// or of nobody, it answers nothing and ends nothing.
    async fn end_browser_sessions_past(
        &mut self,
        person: Uuid,
        opened: Uuid,
        kept: u32,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<Uuid>>, StorageError>;

    /// Records, once, that `session` served `client_id`, in one statement:
    /// only while the session is active, not expired at `now` and not asked
    /// to end, read under a lock shared until the commit, so that an ending
    /// in flight is waited for and the session read as it committed. The
    /// line lives as long as its session. A line of a client that moved its
    /// back-channel address since it was written is written again, at `now`.
    async fn record_served_client(
        &mut self,
        session: Uuid,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<ServedRecord, StorageError>;

    /// As [`SessionStore::record_served_client`], and in the same operation,
    /// for a client that is pairwise, the identifier `client_sid` the session
    /// gives it, written once and never changed. Answers the identifier
    /// written, or the one kept: none when another unit wrote it and
    /// committed since this one began, which [`SessionStore::read_client_sid`]
    /// reads again. Answers too, for an address `watched_at`, whether the
    /// session frame watches the client there: enabled, opted in, and with
    /// that redirect URI.
    async fn record_served_client_and_sid(
        &mut self,
        session: Uuid,
        client_id: &str,
        client_sid: Uuid,
        watched_at: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(ServedRecord, Option<Uuid>, bool), StorageError>;

    /// The identifier the session gave the pairwise client `client_id`.
    async fn read_client_sid(
        &mut self,
        session: Uuid,
        client_id: &str,
    ) -> Result<Option<Uuid>, StorageError>;

    /// The clients each of `sessions` served that exist and are enabled: the
    /// first `named` of each, and how many there are, in the order of
    /// `sessions`; and of them all, the first `told` to post a logout token.
    /// With `keeping`, every other pair of a session and a client to tell is
    /// kept, by the same reading: none is told and kept both, nor neither.
    /// One statement, whatever their number. A client is to be posted a token
    /// when it has an address, unless it registered itself and moved its
    /// address to another host after the session served it. A pair kept
    /// already stays as it is.
    async fn list_served_clients(
        &mut self,
        sessions: &[Uuid],
        named: u32,
        told: u32,
        keeping: Option<Keeping>,
    ) -> Result<EndingClients, StorageError>;

    /// Removes the pairs kept of the realm that live no longer than `now`, a
    /// thousand at most, those that expire first; then removes the first
    /// `most` of the others, those of clients an administrator made first,
    /// then `most_self_registered` at most of clients that registered
    /// themselves, each kept longest first, and answers each still to be told
    /// with its client as it is now: one gone, disabled, without an address,
    /// or that registered itself and moved its address since the session
    /// ended is counted with those removed. It reads the first `most` of each
    /// kind of the clients `allowed` lets have any, none that registered
    /// themselves when `most_self_registered` is none, and of each no more
    /// than it lets. A unit that does not commit gives them back; another that
    /// takes them meanwhile waits for it, and finds them gone.
    async fn take_deferred_pairs(
        &mut self,
        most: u32,
        most_self_registered: u32,
        allowed: &ClientAllowances,
        now: OffsetDateTime,
    ) -> Result<DeferredPairs, StorageError>;

    /// Marks the browser session `session` of `person`, active and unexpired at
    /// `now`, as asked to end, while `asking`, when it is named, is active,
    /// unexpired and not asked to end itself; and tells whether it marked it.
    /// From the commit on, every read that decides an answer reads the session
    /// as ended. It waits for no answer, only for another mark of the same
    /// session being written.
    async fn mark_session_ending(
        &mut self,
        person: Uuid,
        session: Uuid,
        asking: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Ends those of `sessions` of `person` that are active, unexpired at `now`
    /// and asked to end, and returns them, in the order of their identifiers.
    ///
    /// Ending a session from elsewhere takes no person, in three units, each in
    /// the order this trait says. The first writes the mark of the session,
    /// which waits for no answer, and takes, last, the head of the chain with
    /// the event. The second takes the sessions it ends, waiting only for the
    /// answers decided before their mark, then the pairs kept for their
    /// clients. The third takes their refresh tokens.
    async fn end_marked_sessions(
        &mut self,
        person: Uuid,
        sessions: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError>;

    /// The `most` browser sessions of `person` opened last that are active,
    /// unexpired at `now` and not asked to end; each with the first `first`
    /// clients it served, in the order of their identifiers, and how many it
    /// served, counted to `counted_to` at most. Whether one still answers for
    /// her is not judged. One statement, which locks nothing.
    async fn list_live_browser_sessions(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
        first: u32,
        counted_to: u32,
    ) -> Result<Vec<LiveBrowserSession>, StorageError>;
}

#[async_trait]
pub trait ThrottleStore {
    /// What a counter holds in the buckets that start at or after `since`.
    async fn count_login_failures(
        &mut self,
        identifier_digest: &[u8],
        since: OffsetDateTime,
    ) -> Result<u32, StorageError>;

    /// Adds one to the bucket of a counter. One operation: two attempts
    /// recorded at once both count.
    async fn record_login_failure(
        &mut self,
        identifier_digest: &[u8],
        bucket_start: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Adds one to the bucket of a counter that starts at `bucket_start`,
    /// unless the buckets that start at or after `since` hold `most` already,
    /// in one operation: of attempts made at once, no more are counted than
    /// the bound lets. Answers whether this one was.
    async fn record_attempt_within(
        &mut self,
        identifier_digest: &[u8],
        bucket_start: OffsetDateTime,
        since: OffsetDateTime,
        most: u32,
    ) -> Result<bool, StorageError>;

    /// Forgets every bucket of a counter: what was proven need not be
    /// counted against any more.
    async fn forget_login_failures(&mut self, identifier_digest: &[u8])
    -> Result<(), StorageError>;
}

/// The authenticator application of a person, as it is kept once a first
/// code confirmed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpAuthenticator {
    pub person: Uuid,
    /// The shared secret, sealed for this person in this realm.
    pub sealed_secret: Vec<u8>,
    /// When a first code proved the application holds the secret. The schema
    /// keeps none without it; it is read, and asked for, all the same.
    pub confirmed_at: Option<OffsetDateTime>,
    /// The last time step a code was accepted for.
    pub last_step: Option<i64>,
    pub created_at: OffsetDateTime,
}

/// A secret shown to a person, waiting for its first code in the session
/// that began the setting up, and in no other. It goes with its session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTotp {
    pub session: Uuid,
    pub person: Uuid,
    /// Sealed for the row of its person, as the application it becomes.
    pub sealed_secret: Vec<u8>,
    pub created_at: OffsetDateTime,
}

/// What a first code made of the secret that waited for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpConfirmation {
    /// The secret is the application of its person from now on.
    Confirmed,
    /// Nothing waits in the session, a secret other than the one judged
    /// does, or the session ended.
    NothingWaits,
    /// The person holds an application already: what waited is removed.
    AlreadyEnrolled,
}

/// Where a person stands with her application, as one read finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpStanding {
    /// She holds a confirmed application.
    pub enrolled: bool,
    /// A secret waits in the session asked about.
    pub pending: bool,
}

/// The set of recovery codes a person holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryCodes {
    /// How many are left: none once the last is spent.
    pub left: u32,
    pub drawn_at: OffsetDateTime,
}

/// A link to set a password, with the mail that carries it and the count of
/// the day of its realm it is mailed under.
pub struct NewResetLink {
    /// Whoever had the address, or an identifier nobody has.
    pub person: Uuid,
    /// The address typed: it must still be theirs, and verified.
    pub address: Zeroizing<String>,
    pub token_digest: Vec<u8>,
    pub expires_at: OffsetDateTime,
    pub mail: OutboxMessage,
    pub counter: Vec<u8>,
    pub bucket_start: OffsetDateTime,
    pub window_start: OffsetDateTime,
    /// How many links the realm may be mailed in the window.
    pub most_mailed: u32,
}

/// What became of a link to set a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetKept {
    Mailed,
    /// Nobody may be mailed one at this address: nothing was written.
    NobodyMailed,
    /// The realm was mailed as many as it may be: nothing was written.
    BudgetSpent,
}

/// Whose password a live link sets, and what the mail that tells them is
/// written and sealed with, read in one go.
pub struct ResetRecipient {
    pub person: Uuid,
    pub address: Zeroizing<String>,
    pub locales: MailLocales,
    /// The latest data key of the realm.
    pub data_key: Option<WrappedDataKey>,
}

#[async_trait]
pub trait AuthenticatorStore {
    /// Keeps the secret shown to a session, in place of the one it was shown
    /// before, in one operation. Answers whether it was kept: none is for a
    /// person who holds an application. What waits in another session of the
    /// person stays as it is.
    async fn write_pending_totp(&mut self, pending: &PendingTotp) -> Result<bool, StorageError>;

    /// The secret that waits in a session, if one does.
    async fn read_pending_totp(
        &mut self,
        session: Uuid,
    ) -> Result<Option<PendingTotp>, StorageError>;

    /// Confirms `judged`, the secret a first code was judged against, with
    /// `step`, the step of that code, in one operation: removes it from its
    /// session as long as it is the one that waits there and the session is
    /// active, and keeps it as the application of its person unless she
    /// holds one. Of two confirmations of one secret, one finds it. Dated at
    /// `now`, or just after the last session of the person, whichever is
    /// later.
    async fn confirm_totp(
        &mut self,
        judged: &PendingTotp,
        step: i64,
        now: OffsetDateTime,
    ) -> Result<TotpConfirmation, StorageError>;

    /// Whether `person` holds a confirmed application, and whether a secret
    /// waits in `session`, in one read that opens no secret.
    async fn read_totp_standing(
        &mut self,
        person: Uuid,
        session: Uuid,
    ) -> Result<TotpStanding, StorageError>;

    async fn read_totp(&mut self, person: Uuid) -> Result<Option<TotpAuthenticator>, StorageError>;

    /// Accepts the time step of a code that signs in, in one operation:
    /// records it, and answers `true`, only when the application is confirmed
    /// and still holds `judged`, the sealed secret the code was judged
    /// against, and no step at or after it was accepted before. Of two uses
    /// of one code, exactly one is accepted; a secret replaced meanwhile
    /// accepts nothing.
    async fn accept_totp_step(
        &mut self,
        person: Uuid,
        judged: &[u8],
        step: i64,
    ) -> Result<bool, StorageError>;

    /// Removes the authenticator of a person. Answers whether there was one.
    async fn delete_totp(&mut self, person: Uuid) -> Result<bool, StorageError>;

    /// Adds one to what is counted against the codes of a person, in one
    /// operation, and answers the count. Two attempts that run beside each
    /// other are both counted, and no two are answered the same.
    async fn count_code_attempt(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
    ) -> Result<u32, StorageError>;

    /// Forgets the codes a person typed, a suspension with them: they set up a
    /// new application, or an administrator let them in.
    async fn clear_code_attempts(&mut self, person: Uuid) -> Result<(), StorageError>;

    /// Forgets the codes a person typed only while they are fewer than
    /// `bound`, in one operation that reads the count it compares.
    async fn clear_code_attempts_below(
        &mut self,
        person: Uuid,
        bound: u32,
    ) -> Result<(), StorageError>;

    /// Since when a person holds a confirmed application, a security key, and
    /// a set of recovery codes, spent or not, and has the password they have.
    /// One operation.
    async fn read_held_factors(&mut self, person: Uuid) -> Result<HeldFactors, StorageError>;

    /// The set of recovery codes a person holds, spent or not.
    async fn read_recovery_codes(
        &mut self,
        person: Uuid,
    ) -> Result<Option<RecoveryCodes>, StorageError>;

    /// Keeps `digests` in place of every code left, drawn at `now`, to the
    /// microsecond. A first set is held since `now`, or just after the last
    /// session of the person, whichever is later; one that takes the place of
    /// another keeps since when that one was held.
    async fn replace_recovery_codes(
        &mut self,
        person: Uuid,
        digests: &[Vec<u8>],
        now: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Removes the code of that digest from the set of its person, in one
    /// operation, and answers whether it was there: of two uses of one code,
    /// one finds it. The set stays held once its last code is spent.
    async fn spend_recovery_code(
        &mut self,
        person: Uuid,
        digest: &[u8],
    ) -> Result<bool, StorageError>;

    /// Removes the set, spent or not. Answers how many codes were left, or
    /// that none was held.
    async fn delete_recovery_codes(&mut self, person: Uuid) -> Result<Option<u32>, StorageError>;

    /// Keeps a link to set the password of a person as it stands, and its
    /// mail, while they are enabled, have a password, and `address` is theirs
    /// and verified, unless the realm was mailed as many as it may be. One
    /// operation, the same whoever has the address, which writes nothing for
    /// nobody. A lock waited for too long fails as
    /// `StorageUnavailable::TimedOut`.
    async fn keep_reset_link(&mut self, link: &NewResetLink) -> Result<ResetKept, StorageError>;

    /// Whose password the link of that digest sets, while
    /// [`Self::replace_password`] would take it at `now`. It locks nothing.
    async fn read_reset_link(
        &mut self,
        token_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<ResetRecipient>, StorageError>;

    /// Replaces the password of a person by the link of that digest, and
    /// answers when it is dated, or nothing for a link that is dead at `now`:
    /// expired, sent for another password than the one they have, or whose
    /// person is disabled or their address not verified. To be called once
    /// the person is held by [`SessionStore::lock_person_sessions`].
    ///
    /// The date is put past every session the person opened and every link to
    /// sign in sent to them: from the commit on, none of them answers. Whoever
    /// writes that date ends the sessions of the person in the same unit, and
    /// tells their clients. A password only hashed again keeps its date. The
    /// row is never taken away: without a date, what it silenced would answer
    /// again.
    async fn replace_password(
        &mut self,
        token_digest: &[u8],
        person: Uuid,
        phc: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, StorageError>;
}

/// A browser a person signed in from, as the realm keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownBrowser {
    pub device: Uuid,
    pub person: Uuid,
    pub expires_at: OffsetDateTime,
}

#[async_trait]
pub trait KnownBrowserStore {
    /// Keeps a browser, or makes a kept one live longer. A browser kept for
    /// another person is left as it was. Of the browsers of the person, all
    /// but the `keep` that expire last are forgotten.
    async fn remember_browser(
        &mut self,
        browser: &KnownBrowser,
        keep: u32,
    ) -> Result<(), StorageError>;

    /// The browsers among `devices` that are kept, whoever for, and that have
    /// not expired at `now`, in one read.
    async fn read_live_browsers(
        &mut self,
        devices: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<Vec<KnownBrowser>, StorageError>;
}

/// A security key of a person, as it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityKey {
    pub credential_id: Vec<u8>,
    pub person: Uuid,
    /// What the adapter keeps of the key: its public half and its counter.
    /// It never leaves in an answer.
    pub record: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

#[async_trait]
pub trait SecurityKeyStore {
    /// Keeps a key. Answers whether it was kept: a key is enrolled once in a
    /// realm, and the same credential a second time is kept for nobody. Dated
    /// at `created_at`, or just after the last session of the person,
    /// whichever is later.
    async fn insert_security_key(&mut self, key: &SecurityKey) -> Result<bool, StorageError>;

    /// The keys of a person, oldest first.
    async fn list_security_keys(&mut self, person: Uuid) -> Result<Vec<SecurityKey>, StorageError>;

    /// Keeps the record of a key after a use, and when it was, in one
    /// operation that compares: answers `true` only when the person still
    /// holds the key as `judged` read it, its record and the instant of its
    /// last use. Of two uses judged against one reading, one is kept, whether
    /// or not the key moved its counter.
    async fn record_key_use(
        &mut self,
        judged: &SecurityKey,
        record: Option<&[u8]>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Removes every key of a person. Answers how many there were.
    async fn delete_security_keys(&mut self, person: Uuid) -> Result<u64, StorageError>;

    /// Keeps what finishes the enrollment `session` started for `person`, in
    /// place of what an earlier start in that session left. What another
    /// session started stays as it is.
    async fn write_key_enrollment(
        &mut self,
        session: Uuid,
        person: Uuid,
        state: &[u8],
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Takes what finishes the enrollment `session` started for `person`:
    /// returns it and removes it, in one operation. Expired at `now`, it is
    /// not returned. What another session started is not reached.
    async fn take_key_enrollment(
        &mut self,
        session: Uuid,
        person: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<u8>>, StorageError>;
}

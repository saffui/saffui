use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::session::{AuthenticationMethod, ReadSession, Session, SessionKind};
use crate::ports::crypto::SignatureAlgorithm;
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
}

/// The sessions of a person a factor ended, and those another request held
/// at that instant, passed over; each with its kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndedOrHeld {
    pub ended: Vec<(Uuid, SessionKind)>,
    pub held: Vec<(Uuid, SessionKind)>,
}

#[async_trait]
pub trait SessionStore {
    async fn insert_session(&mut self, session: &Session) -> Result<(), StorageError>;

    /// Reads a session and, in the same operation, whether its person holds
    /// a second factor now.
    async fn read_session(&mut self, id: Uuid) -> Result<Option<ReadSession>, StorageError>;

    /// Ends a session that is still active, and tells whether it did: of two
    /// endings at once, one ends it, the other refused as busy rather than
    /// waiting for it, as is one while an answer to the session is written.
    /// A token of the session written meanwhile does not hold it. It is kept,
    /// ended, until it expires and retention removes it: what it did stays
    /// explainable until then.
    async fn end_session(&mut self, id: Uuid) -> Result<bool, StorageError>;

    /// Ends, in one go, every active session of a person proven by exactly
    /// `methods`, but `kept`, waiting for none: one another request holds at
    /// that instant is passed over, and said held, as is one another request
    /// ended meanwhile. A token of a session written meanwhile does not hold
    /// it.
    async fn end_sessions_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        kept: Option<Uuid>,
    ) -> Result<EndedOrHeld, StorageError>;

    /// Ends those of `sessions` still active, waiting for a request that
    /// holds one, and returns them: once none answers any more, what holds
    /// them is done in an instant.
    async fn end_sessions(&mut self, sessions: &[Uuid]) -> Result<Vec<Uuid>, StorageError>;

    /// Ends the active browser sessions of a person but `opened` past the
    /// `kept` latest of them all, the oldest first, and returns their
    /// identifiers: `opened` is always kept, and so is one another request
    /// holds at that instant, for the next sign-in. It takes first a lock of
    /// the person held until the commit, or is refused as busy while another
    /// holds it: two sign-ins at once leave `kept` sessions at most, and
    /// those held.
    async fn end_browser_sessions_past(
        &mut self,
        person: Uuid,
        opened: Uuid,
        kept: u32,
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError>;

    /// Records, once, that `session` served `client_id`, in one statement:
    /// only while the session is active and not expired at `now`, read under
    /// a lock shared until the commit, so that an ending in flight is waited
    /// for and the session read as it committed. The line lives as long as
    /// its session. A line of a client that moved its back-channel address
    /// since it was written is written again, at `now`.
    async fn record_served_client(
        &mut self,
        session: Uuid,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<ServedRecord, StorageError>;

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
    /// then kept longest first, and answers each still to be told with its
    /// client as it is now: one gone, disabled, without an address, or that
    /// registered itself and moved its address since the session ended is
    /// counted with those removed. A unit that does not commit gives them
    /// back; another that takes them meanwhile waits for it, and finds them
    /// gone.
    async fn take_deferred_pairs(
        &mut self,
        most: u32,
        now: OffsetDateTime,
    ) -> Result<DeferredPairs, StorageError>;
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

/// The authenticator application of a person, as it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpAuthenticator {
    pub person: Uuid,
    /// The shared secret, sealed for this person in this realm.
    pub sealed_secret: Vec<u8>,
    /// Empty until a first code proved the application holds the secret.
    pub confirmed_at: Option<OffsetDateTime>,
    /// The last time step a code was accepted for.
    pub last_step: Option<i64>,
    pub created_at: OffsetDateTime,
}

/// What a code is accepted for: the first code of a secret confirms it, the
/// later ones sign in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpUse {
    Confirmation,
    SignIn,
}

#[async_trait]
pub trait AuthenticatorStore {
    /// Keeps an authenticator that is not confirmed yet, in place of one
    /// that never was. Answers whether it was kept: a confirmed one is not
    /// replaced.
    async fn write_pending_totp(
        &mut self,
        authenticator: &TotpAuthenticator,
    ) -> Result<bool, StorageError>;

    async fn read_totp(&mut self, person: Uuid) -> Result<Option<TotpAuthenticator>, StorageError>;

    /// Accepts a time step, in one operation: records it, confirms the
    /// authenticator for a confirmation, and answers `true`, only when the
    /// authenticator still holds `judged`, the sealed secret the code was
    /// judged against, is unconfirmed for a confirmation and confirmed for a
    /// sign-in, and no step at or after it was accepted before. Of two uses
    /// of one code, exactly one is accepted; a secret replaced meanwhile
    /// accepts nothing.
    async fn accept_totp_step(
        &mut self,
        person: Uuid,
        judged: &[u8],
        step: i64,
        used_for: TotpUse,
        now: OffsetDateTime,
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

    /// Whether a person holds a second factor: a confirmed authenticator
    /// application, or a security key. One operation.
    async fn holds_second_factor(&mut self, person: Uuid) -> Result<bool, StorageError>;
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
    /// realm, and the same credential a second time is kept for nobody.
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

    /// Keeps what finishes the enrollment a person started, in place of
    /// what an earlier start left.
    async fn write_key_enrollment(
        &mut self,
        person: Uuid,
        state: &[u8],
        expires_at: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Takes what finishes the enrollment of a person: returns it and
    /// removes it, in one operation. Expired at `now`, it is not returned.
    async fn take_key_enrollment(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<u8>>, StorageError>;
}

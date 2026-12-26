//! Refresh tokens. Opaque, kept by their digest, and spent at each use: the
//! answer carries the next one. A token presented twice was copied by
//! someone, so everything that descends from the same grant is revoked.

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::claims::request::ClaimsRequest;
use crate::ports::storage::StorageError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshToken {
    pub token_digest: Vec<u8>,
    /// Every token that descends from one grant to one client.
    pub family: Uuid,
    pub client_id: String,
    pub person: Uuid,
    pub session: Uuid,
    /// What was granted at first. A narrower request narrows the access
    /// token it gets, never this.
    pub scopes: Vec<String>,
    /// The claims the request of the grant named, read again at each use.
    pub claims: Option<ClaimsRequest>,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// A refresh token as it is kept, with what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRefreshToken {
    pub token: RefreshToken,
    pub used_at: Option<OffsetDateTime>,
    /// When the token, or the first token of its family, was revoked: a
    /// family revoked stands revoked for a token written while it was.
    pub revoked_at: Option<OffsetDateTime>,
}

impl StoredRefreshToken {
    /// Tells whether the token could still be spent at `now`.
    #[must_use]
    pub fn is_live(&self, now: OffsetDateTime) -> bool {
        self.used_at.is_none() && self.revoked_at.is_none() && self.token.expires_at > now
    }
}

/// What the tokens of a family still told when it was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndedFamily {
    /// One for the grant, and one for each rotation, counted: only those that
    /// could still be spent, and the latest, are written revoked.
    pub tokens: u64,
    pub last_issued_at: OffsetDateTime,
    /// `None` when none of them was ever spent.
    pub last_used_at: Option<OffsetDateTime>,
}

/// What a revocation of every token of a client for a person took back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedFamilies {
    /// The families it ended: one with a token revoked before is left alone.
    pub families: u64,
    /// The tokens the families it ended still held, counted as
    /// [`EndedFamily::tokens`] counts them.
    pub tokens: u64,
    /// The first of the families it ended, by identifier.
    pub named: Vec<Uuid>,
    /// The offline sessions the client held tokens in for the person, ended
    /// before the families, by identifier.
    pub offline_sessions: Vec<Uuid>,
}

/// What the revocation of every token of a client took back, for whoever
/// it held them for, counted and named up to a bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedClientGrants {
    /// The families it ended: one with a token revoked before is left alone.
    pub families: u64,
    /// The tokens the families it ended still held, counted as
    /// [`EndedFamily::tokens`] counts them.
    pub tokens: u64,
    /// The first of the families it ended, by identifier.
    pub named: Vec<Uuid>,
    /// The offline sessions the client held tokens in, ended before the families.
    pub offline_sessions: u64,
    /// The first of those offline sessions, by identifier.
    pub named_offline_sessions: Vec<Uuid>,
}

#[async_trait]
pub trait RefreshStore {
    async fn insert_refresh_token(&mut self, token: &RefreshToken) -> Result<(), StorageError>;

    /// Spends a token of a client: marks it used and returns it, in one
    /// operation. Of two uses of one token, exactly one gets it. A token
    /// that is used, revoked, expired at `now`, of another client, or of a
    /// family with a revoked token is not returned, and is left as it was.
    async fn spend_refresh_token(
        &mut self,
        token_digest: &[u8],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<RefreshToken>, StorageError>;

    async fn read_refresh_token(
        &mut self,
        token_digest: &[u8],
    ) -> Result<Option<StoredRefreshToken>, StorageError>;

    /// The claims a family names, when it is the grant of `client_id` in
    /// `session` and no revoked token refuses it. None when it named none, or
    /// when no such family is left.
    async fn read_family_claims(
        &mut self,
        family: Uuid,
        session: Uuid,
        client_id: &str,
    ) -> Result<Option<ClaimsRequest>, StorageError>;

    /// Ends the active offline session a family lives in, if it lives in
    /// one, and returns it: it lived for that grant alone. Called before the
    /// family is revoked, so that a session is locked before its tokens.
    async fn end_offline_session_of_family(
        &mut self,
        family: Uuid,
    ) -> Result<Option<Uuid>, StorageError>;

    /// Revokes a family no revoked token refuses yet, in one statement. One
    /// revoked token refuses it whole: only those of its tokens that could
    /// still be spent, and its latest, are written. Says what the family
    /// told, or `None` when it was refused already. A token a rotation writes
    /// while this runs is refused all the same.
    async fn revoke_refresh_family(
        &mut self,
        family: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<EndedFamily>, StorageError>;

    /// Ends the offline sessions a client holds tokens in for a person, then
    /// revokes, as [`Self::revoke_refresh_family`] does, each family of that
    /// client in their sessions: two statements, the sessions locked before
    /// their tokens. Counts what it took back, and names `most` families.
    async fn revoke_refresh_families_of_client(
        &mut self,
        person: Uuid,
        client_id: &str,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<RevokedFamilies, StorageError>;

    /// As [`Self::revoke_refresh_families_of_client`], for every person the
    /// client holds tokens for, and names `most` offline sessions too.
    async fn revoke_every_refresh_family_of_client(
        &mut self,
        client_id: &str,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<RevokedClientGrants, StorageError>;

    /// Takes the turn to open an offline grant for a person, until the
    /// commit, waiting for whoever has it. First in its unit, as
    /// [`crate::login::store::SessionStore`] says.
    async fn take_offline_grant_turn(&mut self, person: Uuid) -> Result<(), StorageError>;

    /// Ends the active offline sessions of a person past two bounds, in one
    /// statement on the sessions alone, and returns those it ended: of those
    /// `client_id` holds a token in, all but the `kept_with_client` that
    /// expire last; then, of the others, whichever client holds them, all but
    /// the `kept` that expire last. Expired at `now`, a session is not counted.
    async fn end_oldest_offline_sessions(
        &mut self,
        person: Uuid,
        client_id: &str,
        kept_with_client: u32,
        kept: u32,
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError>;

    /// Revokes, as [`Self::revoke_refresh_family`] does, each family of a
    /// session that no revoked token refuses yet, in one statement. Returns
    /// how many tokens those families still held.
    async fn revoke_refresh_tokens_of_session(
        &mut self,
        session: Uuid,
        now: OffsetDateTime,
    ) -> Result<u64, StorageError>;

    /// As [`Self::revoke_refresh_tokens_of_session`], for these sessions in
    /// one go.
    async fn revoke_refresh_tokens_of_sessions(
        &mut self,
        sessions: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<u64, StorageError>;
}

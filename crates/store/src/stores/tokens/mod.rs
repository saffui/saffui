//! Refresh tokens.

use async_trait::async_trait;
use saffui_core::claims::request::ClaimsRequest;
use saffui_core::login::session::{SessionKind, SessionState};
use saffui_core::ports::storage::StorageError;
use saffui_core::tokens::store::{
    EndedFamily, RefreshStore, RefreshToken, RevokedClientGrants, RevokedFamilies,
    StoredRefreshToken,
};
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::bind::col;
use crate::query::insert::Insert;
use crate::schema::refresh_tokens;
use crate::stores::claims::{read_kept_claims, write_kept_claims};
use crate::work::PgUnitOfWork;

/// Constant SQL: one statement finds the token and marks it. Of two uses of
/// one token, the second waits for the first, then matches no row. A token of
/// a family revoked while it was being written was never seen by the
/// revocation: the revoked tokens of its family refuse it.
/// The order of the key keeps a plan on its index: `BETWEEN`, where `=` would
/// leave nothing to order, and `VALUES` doubles the list, so that sorting it
/// costs more than its first row. What refuses a token is asked beside `ctid`,
/// never in the lookup: Postgres before 15.15, 16.11 and 17.7 does not check
/// `ctid` again after a wait. Later ones refuse a token written meanwhile,
/// which only a use or a revocation does.
const SPEND_TOKEN: &str = "
    UPDATE refresh_tokens AS token SET used_at = $5
    WHERE ctid = (
          SELECT ctid FROM refresh_tokens, (VALUES (1), (2)) AS twice
          WHERE tenant_id = $1 AND realm_id = $2 AND token_digest BETWEEN $3 AND $3
          ORDER BY token_digest
          LIMIT 1)
      AND client_id = $4 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > $5
      AND (SELECT kin.family_id FROM refresh_tokens AS kin, (VALUES (1), (2)) AS again
           WHERE kin.tenant_id = $1 AND kin.realm_id = $2 AND kin.revoked_at IS NOT NULL
             AND kin.family_id BETWEEN token.family_id AND token.family_id
           ORDER BY kin.family_id
           LIMIT 1) IS NULL
    RETURNING token_digest, family_id, client_id, person_id, session_id, scopes,
              issued_at, expires_at, claims";

/// Constant SQL: a token without a revocation of its own reads as revoked from
/// the first one of its family, so that one written while it ran reads as it is
/// spent. Both are found as a spend finds them, and `WITH TIES` keeps every row
/// of the family.
const READ_TOKEN: &str = "
    SELECT token_digest, family_id, client_id, person_id, session_id, scopes,
           issued_at, expires_at, claims, used_at,
           coalesce(revoked_at, (
               SELECT min(revoked.revoked_at) FROM (
                   SELECT kin.revoked_at FROM refresh_tokens AS kin, (VALUES (1), (2)) AS again
                   WHERE kin.tenant_id = $1 AND kin.realm_id = $2 AND kin.revoked_at IS NOT NULL
                     AND kin.family_id BETWEEN token.family_id AND token.family_id
                   ORDER BY kin.family_id
                   FETCH FIRST ROW WITH TIES) AS revoked))
    FROM refresh_tokens AS token, (VALUES (1), (2)) AS twice
    WHERE tenant_id = $1 AND realm_id = $2 AND token_digest BETWEEN $3 AND $3
    ORDER BY token_digest
    LIMIT 1";

/// Constant SQL: each token of a family keeps what its grant named. One of
/// them is found by the index of live families, and the family is refused
/// by that of revoked ones, as a spend refuses it.
const READ_FAMILY_CLAIMS: &str = "
    SELECT claims FROM refresh_tokens
    WHERE tenant_id = $1 AND realm_id = $2 AND family_id = $3 AND revoked_at IS NULL
      AND session_id = $4 AND client_id = $5
      AND NOT EXISTS (
          SELECT 1 FROM refresh_tokens AS kin
          WHERE kin.tenant_id = $1 AND kin.realm_id = $2
            AND kin.family_id = $3 AND kin.revoked_at IS NOT NULL)
    LIMIT 1";

/// Constant SQL: the session a family lives in is found by a live token of
/// it, and ended when it is offline: it lived for that grant alone.
const END_OFFLINE_SESSION_OF_FAMILY: &str = "
    UPDATE sessions SET state = $5
    WHERE tenant_id = $1 AND realm_id = $2 AND kind = $4 AND state = $6
      AND session_id = (
          SELECT session_id FROM refresh_tokens
          WHERE tenant_id = $1 AND realm_id = $2 AND family_id = $3 AND revoked_at IS NULL
          LIMIT 1)
    RETURNING session_id";

/// Constant SQL: one revoked token refuses its whole family, so only those
/// that could still be spent are written, with the latest. A rotation in
/// flight spends the latest while this waits on it, and the token it writes
/// is out of sight: the latest is written all the same, by its digest.
/// What the family told is summed up from its live tokens, read by their
/// index: they are read, and not written.
const REVOKE_FAMILY: &str = "
    WITH live AS (
        SELECT token_digest, issued_at, count(*) OVER () AS tokens,
               max(used_at) OVER () AS last_used_at
        FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND family_id = $3 AND revoked_at IS NULL
        ORDER BY issued_at DESC
        LIMIT 1),
    taken AS (
        SELECT token_digest FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND family_id = $3 AND revoked_at IS NULL
          AND (used_at IS NULL OR token_digest = (SELECT token_digest FROM live))
          AND NOT EXISTS (
              SELECT 1 FROM refresh_tokens AS kin
              WHERE kin.tenant_id = $1 AND kin.realm_id = $2
                AND kin.family_id = $3 AND kin.revoked_at IS NOT NULL)
        ORDER BY token_digest
        FOR NO KEY UPDATE),
    revoked AS (
        UPDATE refresh_tokens SET revoked_at = $4
        WHERE tenant_id = $1 AND realm_id = $2
          AND token_digest = ANY (ARRAY(SELECT token_digest FROM taken))
        RETURNING 1)
    SELECT tokens, issued_at, last_used_at FROM live WHERE EXISTS (SELECT 1 FROM revoked)";

/// Constant SQL: the offline sessions a client holds tokens in for a person,
/// found by the sessions of the person, each by an index. They end before
/// their tokens are revoked, as `end_grant` of the core ends one grant.
const END_OFFLINE_SESSIONS_OF_CLIENT: &str = "
    WITH taken AS (
        SELECT session_id FROM sessions AS held
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND kind = $6 AND state = $7
          AND EXISTS (
              SELECT 1 FROM refresh_tokens AS token
              WHERE token.tenant_id = $1 AND token.realm_id = $2
                AND token.session_id = held.session_id AND token.client_id = $4)
        ORDER BY session_id
        FOR NO KEY UPDATE)
    UPDATE sessions SET state = $5
    WHERE tenant_id = $1 AND realm_id = $2
      AND session_id = ANY (ARRAY(SELECT session_id FROM taken))
    RETURNING session_id";

/// Constant SQL: the tokens of a person are reached through their sessions,
/// each by an index, and each family of the client is revoked as
/// `REVOKE_FAMILY` revokes one, in the same statement, which answers one row
/// however many families end. A family a revoked token refuses already is
/// left as it was: a family keeps its session, so its tokens are all read here.
/// `(IN (SELECT unnest(ARRAY(...)))) IS TRUE` looks a token up in a hash of the
/// list, however many rows Postgres expects of it.
const REVOKE_FAMILIES_OF_CLIENT: &str = "
    WITH held AS (
        SELECT session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3),
    tokens AS (
        SELECT token_digest, family_id, used_at,
               row_number() OVER (PARTITION BY family_id ORDER BY issued_at DESC) AS place,
               bool_or(revoked_at IS NOT NULL) OVER (PARTITION BY family_id) AS refused
        FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND client_id = $4
          AND session_id = ANY (ARRAY(SELECT session_id FROM held))),
    chosen AS (
        SELECT token_digest FROM tokens WHERE (used_at IS NULL OR place = 1) AND NOT refused),
    taken AS (
        SELECT token_digest FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND client_id = $4
          AND revoked_at IS NULL AND session_id = ANY (ARRAY(SELECT session_id FROM held))
          AND (token_digest IN (SELECT unnest(ARRAY(SELECT token_digest FROM chosen)))) IS TRUE
        ORDER BY token_digest
        FOR NO KEY UPDATE),
    revoked AS (
        UPDATE refresh_tokens SET revoked_at = $5
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND client_id = $4
          AND revoked_at IS NULL AND session_id = ANY (ARRAY(SELECT session_id FROM held))
          AND (token_digest IN (SELECT unnest(ARRAY(SELECT token_digest FROM taken)))) IS TRUE
        RETURNING family_id),
    ended AS (SELECT DISTINCT family_id FROM revoked)
    SELECT (SELECT count(*) FROM ended),
           (SELECT count(*) FROM tokens
            WHERE (family_id IN (SELECT unnest(ARRAY(SELECT family_id FROM ended)))) IS TRUE),
           ARRAY(SELECT family_id FROM ended ORDER BY family_id LIMIT $6)";

/// Constant SQL: the offline sessions a client holds a live token in, for
/// whoever they are, found by the index of its live tokens. They end before
/// their tokens are revoked. It answers one row: how many ended, and the
/// first `$7` of them, however many there were. A session is looked up in a
/// hash of the list, as `REVOKE_FAMILIES_OF_CLIENT` looks a token up, and
/// `EXISTS` leaves the sessions of the realm unread for an empty list.
const END_OFFLINE_SESSIONS_OF_EVERY_PERSON: &str = "
    WITH held AS (
        SELECT session_id FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND revoked_at IS NULL),
    taken AS (
        SELECT session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND kind = $5 AND state = $6
          AND EXISTS (SELECT 1 FROM held)
          AND (session_id IN (SELECT unnest(ARRAY(SELECT session_id FROM held)))) IS TRUE
        ORDER BY session_id
        FOR NO KEY UPDATE),
    ended AS (
        UPDATE sessions SET state = $4
        WHERE tenant_id = $1 AND realm_id = $2 AND EXISTS (SELECT 1 FROM taken)
          AND (session_id IN (SELECT unnest(ARRAY(SELECT session_id FROM taken)))) IS TRUE
        RETURNING session_id)
    SELECT (SELECT count(*) FROM ended),
           ARRAY(SELECT session_id FROM ended ORDER BY session_id LIMIT $7)";

/// Constant SQL: every family of a client is revoked as `REVOKE_FAMILY`
/// revokes one, its live tokens found by their index, in one statement that
/// answers one row however many families end. A family a revoked token
/// refuses already is left as it was, found as a spend finds it.
const REVOKE_FAMILIES_OF_EVERY_PERSON: &str = "
    WITH live AS (
        SELECT token_digest, family_id, used_at,
               row_number() OVER (PARTITION BY family_id ORDER BY issued_at DESC) AS place
        FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND revoked_at IS NULL),
    chosen AS (
        SELECT token_digest FROM live
        WHERE (used_at IS NULL OR place = 1)
          AND (SELECT kin.family_id FROM refresh_tokens AS kin, (VALUES (1), (2)) AS again
               WHERE kin.tenant_id = $1 AND kin.realm_id = $2 AND kin.revoked_at IS NOT NULL
                 AND kin.family_id BETWEEN live.family_id AND live.family_id
               ORDER BY kin.family_id
               LIMIT 1) IS NULL),
    taken AS (
        SELECT token_digest FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND revoked_at IS NULL
          AND (token_digest IN (SELECT unnest(ARRAY(SELECT token_digest FROM chosen)))) IS TRUE
        ORDER BY token_digest
        FOR NO KEY UPDATE),
    revoked AS (
        UPDATE refresh_tokens SET revoked_at = $4
        WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND revoked_at IS NULL
          AND (token_digest IN (SELECT unnest(ARRAY(SELECT token_digest FROM taken)))) IS TRUE
        RETURNING family_id),
    ended AS (SELECT DISTINCT family_id FROM revoked)
    SELECT (SELECT count(*) FROM ended),
           (SELECT count(*) FROM live
            WHERE (family_id IN (SELECT unnest(ARRAY(SELECT family_id FROM ended)))) IS TRUE),
           ARRAY(SELECT family_id FROM ended ORDER BY family_id LIMIT $5)";

/// Constant SQL: each family of these sessions is revoked as `REVOKE_FAMILY`
/// revokes one, in one statement, the tokens found by the index of sessions.
/// It answers how many tokens the families it ended still held, read as the
/// table stood before it ran.
const REVOKE_FAMILIES_OF_SESSIONS: &str = "
    WITH tokens AS (
        SELECT token_digest, family_id, used_at,
               row_number() OVER (PARTITION BY family_id ORDER BY issued_at DESC) AS place,
               bool_or(revoked_at IS NOT NULL) OVER (PARTITION BY family_id) AS refused
        FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = ANY ($4)),
    chosen AS (
        SELECT token_digest FROM tokens WHERE (used_at IS NULL OR place = 1) AND NOT refused),
    taken AS (
        SELECT token_digest FROM refresh_tokens
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = ANY ($4) AND revoked_at IS NULL
          AND (token_digest IN (SELECT unnest(ARRAY(SELECT token_digest FROM chosen)))) IS TRUE
        ORDER BY token_digest
        FOR NO KEY UPDATE),
    revoked AS (
        UPDATE refresh_tokens SET revoked_at = $3
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = ANY ($4) AND revoked_at IS NULL
          AND (token_digest IN (SELECT unnest(ARRAY(SELECT token_digest FROM taken)))) IS TRUE
        RETURNING family_id)
    SELECT count(*) FROM tokens
    WHERE (family_id IN (SELECT unnest(ARRAY(SELECT family_id FROM revoked)))) IS TRUE";

/// Constant SQL: a lock of the transaction on a key hashed from its use, the
/// scope and the person, which nothing else takes.
const TAKE_OFFLINE_GRANT_TURN: &str = "
    SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1::text, 0))";

/// Constant SQL: the offline sessions of a person, newest first, end past the
/// `$9` first of a client, then, of the others, past the `$10` first of all.
/// A session is of one client, that of any of its tokens, read off the first
/// in the order of their index, from the session to itself: `=` lets a plan
/// read the table whole for a session without any.
const END_OLDEST_OFFLINE_SESSIONS: &str = "
    WITH held AS MATERIALIZED (
        SELECT session_id, expires_at, (
                   SELECT token.client_id FROM refresh_tokens AS token
                   WHERE token.tenant_id = $1 AND token.realm_id = $2
                     AND token.session_id BETWEEN sessions.session_id AND sessions.session_id
                   ORDER BY token.session_id
                   LIMIT 1) IS NOT DISTINCT FROM $4 AS here
        FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND kind = $7 AND state = $8 AND expires_at > $5),
    judged AS (
        SELECT session_id, expires_at, here AND row_number() OVER (
                   PARTITION BY here ORDER BY expires_at DESC, session_id) > $9 AS past
        FROM held),
    ranked AS (
        SELECT session_id, past, row_number() OVER (
                   PARTITION BY past ORDER BY expires_at DESC, session_id) AS rank
        FROM judged),
    taken AS (
        SELECT session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND state = $8
          AND session_id = ANY (ARRAY(SELECT session_id FROM ranked WHERE past OR rank > $10))
        ORDER BY session_id
        FOR NO KEY UPDATE)
    UPDATE sessions SET state = $6
    WHERE tenant_id = $1 AND realm_id = $2
      AND session_id = ANY (ARRAY(SELECT session_id FROM taken))
    RETURNING session_id";

/// Reads a token from the first nine columns of a row: what it is, then
/// what became of it follows.
fn read_token_row(row: &Row) -> Result<RefreshToken, StorageError> {
    Ok(RefreshToken {
        token_digest: row.get(0),
        family: row.get(1),
        client_id: row.get(2),
        person: row.get(3),
        session: row.get(4),
        scopes: row.get(5),
        issued_at: row.get(6),
        expires_at: row.get(7),
        claims: read_kept_claims(row.get(8))?,
    })
}

#[async_trait]
impl RefreshStore for PgUnitOfWork {
    async fn insert_refresh_token(&mut self, token: &RefreshToken) -> Result<(), StorageError> {
        let claims = write_kept_claims(token.claims.as_ref());
        let insert = Insert::into(
            refresh_tokens::TABLE,
            vec![
                col(refresh_tokens::TOKEN_DIGEST, &token.token_digest),
                col(refresh_tokens::FAMILY_ID, &token.family),
                col(refresh_tokens::CLIENT_ID, &token.client_id),
                col(refresh_tokens::PERSON_ID, &token.person),
                col(refresh_tokens::SESSION_ID, &token.session),
                col(refresh_tokens::SCOPES, &token.scopes),
                col(refresh_tokens::ISSUED_AT, &token.issued_at),
                col(refresh_tokens::EXPIRES_AT, &token.expires_at),
                col(refresh_tokens::CLAIMS, &claims),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn spend_refresh_token(
        &mut self,
        token_digest: &[u8],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<RefreshToken>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                SPEND_TOKEN,
                &[&tenant, &realm, &token_digest, &client_id, &now],
            )
            .await?;
        rows.first().map(read_token_row).transpose()
    }

    async fn read_refresh_token(
        &mut self,
        token_digest: &[u8],
    ) -> Result<Option<StoredRefreshToken>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_TOKEN, &[&tenant, &realm, &token_digest])
            .await?;
        rows.first()
            .map(|row| {
                Ok(StoredRefreshToken {
                    token: read_token_row(row)?,
                    used_at: row.get(9),
                    revoked_at: row.get(10),
                })
            })
            .transpose()
    }

    async fn read_family_claims(
        &mut self,
        family: Uuid,
        session: Uuid,
        client_id: &str,
    ) -> Result<Option<ClaimsRequest>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                READ_FAMILY_CLAIMS,
                &[&tenant, &realm, &family, &session, &client_id],
            )
            .await?;
        read_kept_claims(rows.first().and_then(|row| row.get(0)))
    }

    async fn end_offline_session_of_family(
        &mut self,
        family: Uuid,
    ) -> Result<Option<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (offline, ended, active) = (
            SessionKind::Offline.name(),
            SessionState::Ended.name(),
            SessionState::Active.name(),
        );
        let rows = self
            .read_raw(
                END_OFFLINE_SESSION_OF_FAMILY,
                &[&tenant, &realm, &family, &offline, &ended, &active],
            )
            .await?;
        Ok(rows.first().map(|row| row.get(0)))
    }

    async fn revoke_refresh_family(
        &mut self,
        family: Uuid,
        now: OffsetDateTime,
    ) -> Result<Option<EndedFamily>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(REVOKE_FAMILY, &[&tenant, &realm, &family, &now])
            .await?;
        rows.first()
            .map(|row| {
                Ok(EndedFamily {
                    tokens: u64::try_from(row.get::<_, i64>(0))
                        .map_err(|_| StorageError::Failed)?,
                    last_issued_at: row.get(1),
                    last_used_at: row.get(2),
                })
            })
            .transpose()
    }

    async fn revoke_refresh_families_of_client(
        &mut self,
        person: Uuid,
        client_id: &str,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<RevokedFamilies, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (offline, ended, active) = (
            SessionKind::Offline.name(),
            SessionState::Ended.name(),
            SessionState::Active.name(),
        );
        let mut offline_sessions: Vec<Uuid> = self
            .read_raw(
                END_OFFLINE_SESSIONS_OF_CLIENT,
                &[
                    &tenant, &realm, &person, &client_id, &ended, &offline, &active,
                ],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        offline_sessions.sort_unstable();
        let rows = self
            .read_raw(
                REVOKE_FAMILIES_OF_CLIENT,
                &[&tenant, &realm, &person, &client_id, &now, &i64::from(most)],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        let count = |column: usize| {
            u64::try_from(row.get::<_, i64>(column)).map_err(|_| StorageError::Failed)
        };
        Ok(RevokedFamilies {
            families: count(0)?,
            tokens: count(1)?,
            named: row.get(2),
            offline_sessions,
        })
    }

    async fn revoke_every_refresh_family_of_client(
        &mut self,
        client_id: &str,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<RevokedClientGrants, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (offline, ended, active) = (
            SessionKind::Offline.name(),
            SessionState::Ended.name(),
            SessionState::Active.name(),
        );
        let most = i64::from(most);
        let sessions = self
            .read_raw(
                END_OFFLINE_SESSIONS_OF_EVERY_PERSON,
                &[
                    &tenant, &realm, &client_id, &ended, &offline, &active, &most,
                ],
            )
            .await?;
        let sessions = sessions.first().ok_or(StorageError::Failed)?;
        let offline_sessions =
            u64::try_from(sessions.get::<_, i64>(0)).map_err(|_| StorageError::Failed)?;
        let named_offline_sessions: Vec<Uuid> = sessions.get(1);
        let rows = self
            .read_raw(
                REVOKE_FAMILIES_OF_EVERY_PERSON,
                &[&tenant, &realm, &client_id, &now, &most],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        let count = |column: usize| {
            u64::try_from(row.get::<_, i64>(column)).map_err(|_| StorageError::Failed)
        };
        Ok(RevokedClientGrants {
            families: count(0)?,
            tokens: count(1)?,
            named: row.get(2),
            offline_sessions,
            named_offline_sessions,
        })
    }

    async fn take_offline_grant_turn(&mut self, person: Uuid) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let turn = format!("offline-grants/{tenant}/{realm}/{person}");
        self.execute_raw(TAKE_OFFLINE_GRANT_TURN, &[&turn])
            .await
            .map(drop)
    }

    async fn end_oldest_offline_sessions(
        &mut self,
        person: Uuid,
        client_id: &str,
        kept_with_client: u32,
        kept: u32,
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (offline, ended, active) = (
            SessionKind::Offline.name(),
            SessionState::Ended.name(),
            SessionState::Active.name(),
        );
        let rows = self
            .read_raw(
                END_OLDEST_OFFLINE_SESSIONS,
                &[
                    &tenant,
                    &realm,
                    &person,
                    &client_id,
                    &now,
                    &ended,
                    &offline,
                    &active,
                    &i64::from(kept_with_client),
                    &i64::from(kept),
                ],
            )
            .await?;
        let mut ended: Vec<Uuid> = rows.iter().map(|row| row.get(0)).collect();
        ended.sort_unstable();
        Ok(ended)
    }

    async fn revoke_refresh_tokens_of_session(
        &mut self,
        session: Uuid,
        now: OffsetDateTime,
    ) -> Result<u64, StorageError> {
        self.revoke_refresh_tokens_of_sessions(&[session], now)
            .await
    }

    async fn revoke_refresh_tokens_of_sessions(
        &mut self,
        sessions: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<u64, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                REVOKE_FAMILIES_OF_SESSIONS,
                &[&tenant, &realm, &now, &sessions],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        u64::try_from(row.get::<_, i64>(0)).map_err(|_| StorageError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use pgcore::APP_ROLE;
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use serde_json::Value;
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{
        END_OFFLINE_SESSIONS_OF_CLIENT, END_OFFLINE_SESSIONS_OF_EVERY_PERSON,
        END_OLDEST_OFFLINE_SESSIONS, READ_TOKEN, REVOKE_FAMILIES_OF_CLIENT,
        REVOKE_FAMILIES_OF_EVERY_PERSON, REVOKE_FAMILIES_OF_SESSIONS, REVOKE_FAMILY, SPEND_TOKEN,
    };

    /// What waits for several tokens, or for several offline sessions, takes
    /// them in the order `SessionStore` says: no plan is trusted with it.
    #[test]
    fn several_tokens_or_offline_sessions_are_locked_in_the_order_the_core_says() {
        for (statement, key) in [
            (REVOKE_FAMILY, "token_digest"),
            (REVOKE_FAMILIES_OF_CLIENT, "token_digest"),
            (REVOKE_FAMILIES_OF_EVERY_PERSON, "token_digest"),
            (REVOKE_FAMILIES_OF_SESSIONS, "token_digest"),
            (END_OFFLINE_SESSIONS_OF_CLIENT, "session_id"),
            (END_OFFLINE_SESSIONS_OF_EVERY_PERSON, "session_id"),
            (END_OLDEST_OFFLINE_SESSIONS, "session_id"),
        ] {
            let words: Vec<&str> = statement.split_whitespace().collect();
            let taken = format!("ORDER BY {key} FOR NO KEY UPDATE)");
            let written = format!("(ARRAY(SELECT {key} FROM taken))");
            for part in [taken, written] {
                assert!(words.join(" ").contains(&part), "{part} in {statement}");
            }
        }
    }

    /// A lookup that asked one of these would let a used or a revoked token be
    /// spent, where Postgres does not check `ctid` again after a wait.
    #[test]
    fn what_refuses_a_token_is_asked_of_the_row_a_spend_writes() {
        let words: Vec<&str> = SPEND_TOKEN.split_whitespace().collect();
        let asked = "token_digest BETWEEN $3 AND $3 ORDER BY token_digest LIMIT 1) \
                     AND client_id = $4 AND used_at IS NULL AND revoked_at IS NULL \
                     AND expires_at > $5 AND";
        assert!(words.join(" ").contains(asked), "{SPEND_TOKEN}");
    }

    /// Twelve offline sessions no client holds a token in, between two of
    /// another person that hold a thousand: each is looked up once and reads
    /// none, planned for any values or for these.
    #[tokio::test]
    async fn the_client_of_an_offline_session_is_read_off_one_token_at_most() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = database.plan("saffui_owner").connect_directly().await;
        let owner = owner.expect("a connection");
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        // Where a page is dear to reach, the order asked for keeps the index.
        let scoped = format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                           set_config('saffui.realm', '{realm}', true),
                           set_config('random_page_cost', '25', true);"
        );
        let planted = format!(
            "{scoped}
             INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
             INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
             INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                  enabled, created_at)
                 SELECT '{tenant}', '{realm}', id, id, false, true, now()
                 FROM unnest(ARRAY['{tenant}', '{realm}']::uuid[]) AS id;
             INSERT INTO sessions
                 SELECT '{tenant}', '{realm}', lpad(n::text, 32, '0')::uuid,
                        CASE WHEN n IN (1, 14) THEN '{tenant}' ELSE '{realm}' END::uuid,
                        '', 'active', now(), now() + interval '1 day', '{{pwd}}', 'offline'
                 FROM generate_series(1, 14) AS n;
             INSERT INTO refresh_tokens
                 SELECT '{tenant}', '{realm}', int4send(n), gen_random_uuid(), 'webapp', '{tenant}',
                        lpad(CASE WHEN n > 500 THEN '14' ELSE '1' END, 32, '0')::uuid,
                        '{{openid}}', now(), now() + interval '1 day'
                 FROM generate_series(1, 1000) AS n;
             COMMIT; ANALYZE sessions, refresh_tokens"
        );
        let planted = owner.batch_execute(&planted).await;
        planted.expect("the sessions of two people");
        let app = database.plan(APP_ROLE).connect_directly().await;
        let app = app.expect("a connection");
        let prepared = format!("PREPARE ending AS {END_OLDEST_OFFLINE_SESSIONS}");
        let prepared = app.batch_execute(&prepared).await;
        prepared.expect("the statement, prepared");
        for mode in ["force_generic_plan", "force_custom_plan"] {
            let begun = format!("{scoped} SET LOCAL plan_cache_mode = {mode}");
            app.batch_execute(&begun).await.expect("a scope");
            let explained = format!(
                "EXPLAIN (ANALYZE, FORMAT JSON) EXECUTE ending
                 ('{tenant}', '{realm}', '{realm}', 'webapp', now(), 'ended', 'offline',
                  'active', 9, 99)"
            );
            let rows = app.query(&explained, &[]).await.expect("a plan");
            app.batch_execute("ROLLBACK").await.expect("a rollback");
            let plan: Value = rows[0].get(0);
            let (mut nodes, mut looked, mut read) = (vec![&plan[0]["Plan"]], 0.0, 0.0);
            while let Some(node) = nodes.pop() {
                nodes.extend(node["Plans"].as_array().into_iter().flatten());
                if node["Relation Name"] == "refresh_tokens" {
                    let count = |name: &str| node[name].as_f64().unwrap_or_default();
                    let loops = count("Actual Loops");
                    looked += loops;
                    read += (count("Actual Rows") + count("Rows Removed by Filter")) * loops;
                }
            }
            assert_eq!((looked, read), (12.0, 0.0), "{mode}: {plan}");
        }
    }

    /// The rows the nodes of a plan read, and those of them that are sessions. No
    /// node may filter by `list`, which it would go through for each row.
    fn count_rows_read(plan: &Value, list: &str) -> (f64, f64) {
        let (mut nodes, mut read, mut sessions) = (vec![&plan[0]["Plan"]], 0.0, 0.0);
        while let Some(node) = nodes.pop() {
            nodes.extend(node["Plans"].as_array().into_iter().flatten());
            let count = |name: &str| node[name].as_f64().unwrap_or_default();
            let removed = count("Rows Removed by Filter") + count("Rows Removed by Join Filter");
            let rows = (count("Actual Rows") + removed) * count("Actual Loops");
            read += rows;
            if node["Relation Name"] == "sessions" {
                sessions += rows;
            }
            let filter = node["Filter"].as_str().unwrap_or_default();
            assert!(!filter.contains(list), "{plan}");
        }
        (read, sessions)
    }

    /// Three thousand families of three tokens and eight thousand offline sessions,
    /// beside 1,500 families refused and a session whose token was: each is
    /// read a few times, in no list, once Postgres has counted one token, then where
    /// pages are cheap and the indexes of digests and of revoked families are made
    /// the tallest, then once it has counted all. Told that two sessions hold them,
    /// it expects many tokens of one person. A spend and a read find their token
    /// alone. No session is read for a client without a live token.
    #[tokio::test]
    async fn what_revokes_spends_or_reads_tokens_reads_each_a_few_times() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = database.plan("saffui_owner").connect_directly().await;
        let owner = owner.expect("a connection");
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let scoped = format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                           set_config('saffui.realm', '{realm}', true),
                           set_config('work_mem', '64kB', true);"
        );
        let tokens = format!(
            "INSERT INTO refresh_tokens
                 SELECT '{tenant}', '{realm}', sha256(int4send(n)),
                        lpad(CASE WHEN n > 9000 THEN 3000 + n % 1500 ELSE n % 3000 END::text,
                             32, '0')::uuid,
                        'webapp', '{realm}', '{realm}', '{{openid}}', to_timestamp(n), 'infinity',
                        CASE WHEN n <= 3000 OR n % 4 = 1 OR (n <= 6000 AND n % 4 > 0) THEN now() END,
                        CASE WHEN n > 10500 THEN to_timestamp(0) END
                 FROM generate_series"
        );
        let planted = format!(
            "{scoped}
             INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
             INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
             INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                  enabled, created_at)
                 VALUES ('{tenant}', '{realm}', '{realm}', 'ada', false, true, now()),
                        ('{tenant}', '{realm}', '{tenant}', 'bob', false, true, now());
             INSERT INTO sessions VALUES ('{tenant}', '{realm}', '{realm}', '{realm}', '\\x00',
                                          'active', now(), 'infinity', '{{pwd}}', 'browser');
             ALTER TABLE sessions SET (autovacuum_enabled = off);
             ALTER TABLE refresh_tokens SET (autovacuum_enabled = off);
             ALTER TABLE refresh_tokens ALTER session_id SET (n_distinct = 2);
             {tokens} (1, 1) AS n; ANALYZE sessions, refresh_tokens;
             INSERT INTO sessions
                 SELECT '{tenant}', '{realm}', md5(n::text)::uuid, '{tenant}', '',
                        CASE n WHEN 1 THEN 'ended' ELSE 'active' END, now(), 'infinity', '{{pwd}}',
                        'offline' FROM generate_series(0, 8001) AS n;
             {tokens} (2, 12000) AS n;
             INSERT INTO refresh_tokens
                 SELECT tenant_id, realm_id, uuid_send(session_id), session_id, 'other', person_id,
                        session_id, '{{openid}}', now(), expires_at, now(),
                        CASE session_id WHEN md5('0')::uuid THEN to_timestamp(0) END
                 FROM sessions WHERE kind = 'offline'; COMMIT"
        );
        let planted = owner.batch_execute(&planted).await;
        planted.expect("the families of a client");
        let written = "SELECT count(*), count(*) FILTER (WHERE issued_at > to_timestamp(6000)),
                              (SELECT count(*) FROM sessions WHERE xmin = pg_current_xact_id()::xid)
                       FROM refresh_tokens WHERE xmin = pg_current_xact_id()::xid";
        let offline = "'other', 'ended', 'offline', 'active', 9";
        let nobody = offline.replace("other", "none");
        let spent = "sha256(int4send(9000)), 'webapp', now()";
        let token = ("token_digest = ANY (", [3_750, 3_000, 0], 12e3 * 50.0);
        let session = ("session_id = ANY (", [0, 0, 8_000], 12e3 * 50.0);
        let alone = ("token_digest = ANY (", [1, 1, 0], 30.0);
        let read_alone = ("token_digest = ANY (", [0; 3], 30.0);
        let none = ("session_id = ANY (", [0; 3], 20_050.0);
        let app = database.plan(APP_ROLE).connect_directly().await;
        let app = app.expect("a connection");
        // Postgres counts neither table on its own: a count of its own that
        // meets this rebuild may deadlock with it.
        let taller = "ALTER INDEX refresh_tokens_pkey SET (fillfactor = 10);
                      ALTER INDEX refresh_tokens_revoked_family SET (fillfactor = 10);
                      REINDEX TABLE refresh_tokens";
        let counted = "ANALYZE sessions, refresh_tokens";
        for (known, page) in [("", 4.0), (taller, 1.1), (counted, 4.0)] {
            owner.batch_execute(known).await.expect("what is known");
            for (statement, (list, ended, most), values) in [
                (REVOKE_FAMILIES_OF_EVERY_PERSON, token, "'webapp', now(), 9"),
                (REVOKE_FAMILIES_OF_CLIENT, token, "ada, 'webapp', now(), 9"),
                (REVOKE_FAMILIES_OF_SESSIONS, token, "now(), ARRAY[ada]"),
                (END_OFFLINE_SESSIONS_OF_EVERY_PERSON, session, offline),
                (END_OFFLINE_SESSIONS_OF_EVERY_PERSON, none, &nobody),
                (SPEND_TOKEN, alone, spent),
                (READ_TOKEN, read_alone, "sha256(int4send(9001))"),
                (READ_TOKEN, read_alone, "sha256('none')"),
            ] {
                let values = values.replace("ada", &format!("'{realm}'::uuid"));
                for mode in ["force_generic_plan", "force_custom_plan"] {
                    let begun = format!(
                        "DEALLOCATE ALL; PREPARE revoking AS {statement};
                         {scoped} SET LOCAL plan_cache_mode = {mode};
                         SET LOCAL random_page_cost = {page}"
                    );
                    app.batch_execute(&begun).await.expect("a scope");
                    let explained = format!(
                        "EXPLAIN (ANALYZE, FORMAT JSON)
                         EXECUTE revoking ('{tenant}', '{realm}', {values})"
                    );
                    let rows = app.query(&explained, &[]).await.expect("a plan");
                    let plan: Value = rows[0].get(0);
                    let written = app.query_one(written, &[]).await.expect("a count");
                    assert_eq!([0, 1, 2].map(|at| written.get::<_, i64>(at)), ended);
                    app.batch_execute("ROLLBACK").await.expect("a rollback");
                    let (read, sessions) = count_rows_read(&plan, list);
                    let told = format!("{known:?}, {mode}: {read} rows, {statement} {plan}");
                    assert!(read < most, "{told}");
                    assert!(ended != [0; 3] || sessions == 0.0, "{sessions}, {told}");
                }
            }
        }
    }

    /// A realm whose families were revoked by the hundred, and one family
    /// that grew a thousand tokens long and never was: whether it was is read
    /// from the revoked tokens alone, not from the length of the family, and
    /// a revocation reads the live tokens alone. Of the times a family was
    /// revoked, its other tokens read the first.
    #[tokio::test]
    async fn whether_a_family_was_revoked_is_read_from_its_revoked_tokens_alone() {
        let database = TestDatabase::create(EMBEDDED).await;
        let mut owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let planting = owner.transaction().await.expect("a transaction");
        planting
            .batch_execute(&format!(
                "SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
                 INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                      enabled, created_at)
                     VALUES ('{tenant}', '{realm}', '{realm}', 'ada', false, true, now());
                 INSERT INTO sessions VALUES ('{tenant}', '{realm}', '{realm}', '{realm}', '\\x00',
                                              'active', now(), now() + interval '1 hour',
                                              '{{pwd}}', 'browser');
                 INSERT INTO refresh_tokens
                     SELECT '{tenant}', '{realm}', int4send(n), uuid_in(md5((n % 1000)::text)::cstring),
                            'webapp', '{realm}', '{realm}', '{{openid}}', now(),
                            now() + interval '1 hour', now(),
                            CASE WHEN n > 1000 THEN to_timestamp(5000 - n) END
                     FROM generate_series(1, 5000) AS n;
                 INSERT INTO refresh_tokens
                     SELECT '{tenant}', '{realm}', int8send(n::bigint), '{tenant}', 'webapp', '{realm}',
                            '{realm}', '{{openid}}', now(), now() + interval '1 hour',
                            CASE WHEN n < 1000 THEN now() END, NULL
                     FROM generate_series(1, 1000) AS n;"
            ))
            .await
            .expect("the tokens of a realm");
        planting.commit().await.expect("a commit");
        owner
            .batch_execute("ANALYZE refresh_tokens")
            .await
            .expect("statistics");
        let digest = 1000_i64.to_be_bytes().to_vec();
        let explain = |statement: &str| format!("EXPLAIN {statement}");

        let spend = owner
            .query(
                &explain(SPEND_TOKEN),
                &[
                    &tenant,
                    &realm,
                    &digest,
                    &"webapp",
                    &OffsetDateTime::now_utc(),
                ],
            )
            .await
            .expect("the plan of a spending");
        let read = owner
            .query(&explain(READ_TOKEN), &[&tenant, &realm, &digest])
            .await
            .expect("the plan of a reading");
        let revoke = owner
            .query(
                &explain(REVOKE_FAMILY),
                &[&tenant, &realm, &tenant, &OffsetDateTime::now_utc()],
            )
            .await
            .expect("the plan of a revocation");

        for (statement, plan, index) in [
            ("spend", spend, "refresh_tokens_revoked_family"),
            ("read", read, "refresh_tokens_revoked_family"),
            ("revoke", revoke, "refresh_tokens_live_family"),
        ] {
            let plan: Vec<String> = plan.iter().map(|row| row.get(0)).collect();
            assert!(
                plan.iter().any(|line| line.contains(index)),
                "{statement} reads {index}: {plan:#?}"
            );
        }

        let scoped = format!(
            "SELECT set_config('saffui.tenant', '{tenant}', false),
                    set_config('saffui.realm', '{realm}', false)"
        );
        owner.batch_execute(&scoped).await.expect("a scope");
        let kin = 1_i32.to_be_bytes().to_vec();
        let read = owner.query_one(READ_TOKEN, &[&tenant, &realm, &kin]).await;
        let first: OffsetDateTime = read.expect("a token of a revoked family").get(10);
        assert_eq!(first.unix_timestamp(), 5000 - 4001);
    }
}

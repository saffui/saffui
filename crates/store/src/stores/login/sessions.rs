use std::collections::HashMap;

use async_trait::async_trait;
use saffui_core::clients::subject::SubjectType;
use saffui_core::login::policy::{SecondFactorRule, SignInPolicy, check_sign_in_policy};
use saffui_core::login::session::{
    AuthenticationMethod, ReadSession, Session, SessionKind, SessionState,
};
use saffui_core::login::store::{
    ClientAllowances, DeferredPair, DeferredPairs, EndedOrHeld, EndingClients, Keeping,
    ServedClient, ServedClients, ServedRecord, SessionStore,
};
use saffui_core::ports::crypto::SignatureAlgorithm;
use saffui_core::ports::storage::StorageError;
use time::{Duration, OffsetDateTime};
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::bind::col;
use crate::query::insert::Insert;
use crate::schema::sessions;
use crate::work::PgUnitOfWork;

/// The service of a client by a session, written only while the session is
/// active and unexpired. Shared until the commit, it waits for an ending in
/// flight, then reads the session again as it committed: of an answer and an
/// ending, either the ending reads the line or the answer is refused. The
/// line keeps the expiry of the session it read. A line of a client that
/// moved its back-channel address since the session last served it takes
/// the instant of this service, which the person allowed: its instant is the
/// latest service that counts, and a line that stays as it was is not
/// locked.
macro_rules! served_record {
    () => {
        "
    WITH live AS (
        SELECT session_id, expires_at FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3
          AND state = $6 AND expires_at > $5
        FOR SHARE),
    inserted AS (
        INSERT INTO session_clients
            (tenant_id, realm_id, session_id, client_id, first_served_at, expires_at)
        SELECT $1, $2, session_id, $4, $5, expires_at FROM live
        ON CONFLICT (tenant_id, realm_id, session_id, client_id) DO NOTHING
        RETURNING 1),
    moved AS (
        UPDATE session_clients AS line
        SET first_served_at = $5
        WHERE line.tenant_id = $1 AND line.realm_id = $2 AND line.session_id = $3
          AND line.client_id = $4 AND EXISTS (SELECT 1 FROM live)
          AND line.first_served_at < (
              SELECT client.backchannel_host_changed_at FROM clients AS client
              WHERE client.tenant_id = $1 AND client.realm_id = $2 AND client.client_id = $4)
        RETURNING 1)"
    };
}

/// Constant SQL: one statement records the service, and answers whether
/// the session was live, and whether a line was written.
const RECORD_SERVED_CLIENT: &str = concat!(
    served_record!(),
    "
    SELECT EXISTS (SELECT 1 FROM live),
           EXISTS (SELECT 1 FROM inserted) OR EXISTS (SELECT 1 FROM moved)"
);

/// Constant SQL: as [`RECORD_SERVED_CLIENT`], and for a pairwise client the
/// session identifier `$7` it is given, written once: the client is read in
/// the same statement. It answers the identifier written, or the one that
/// was there, as this statement sees it: one written by another unit that
/// committed after it began is not seen, and is read again by
/// [`READ_CLIENT_SID`]. Naming no target, the conflict reads no column.
const RECORD_SERVED_CLIENT_AND_SID: &str = concat!(
    served_record!(),
    ",
    given AS (
        INSERT INTO session_client_sids (tenant_id, realm_id, session_id, client_id, client_sid)
        SELECT $1, $2, live.session_id, $4, $7 FROM live
        WHERE EXISTS (
            SELECT 1 FROM clients AS client
            WHERE client.tenant_id = $1 AND client.realm_id = $2 AND client.client_id = $4
              AND client.subject_sector IS NOT NULL)
        ON CONFLICT DO NOTHING
        RETURNING client_sid)
    SELECT EXISTS (SELECT 1 FROM live),
           EXISTS (SELECT 1 FROM inserted) OR EXISTS (SELECT 1 FROM moved),
           COALESCE(
               (SELECT client_sid FROM given),
               (SELECT kept.client_sid FROM session_client_sids AS kept
                WHERE kept.tenant_id = $1 AND kept.realm_id = $2 AND kept.session_id = $3
                  AND kept.client_id = $4)),
           EXISTS (
               SELECT 1 FROM clients AS client
               WHERE client.tenant_id = $1 AND client.realm_id = $2 AND client.client_id = $4
                 AND client.enabled AND client.session_origins IS NOT NULL
                 AND $8::text = ANY (client.redirect_uris))"
);

/// Constant SQL: the session identifier the session `$3` gave the client
/// `$4`, by the key of its row.
const READ_CLIENT_SID: &str = "
    SELECT client_sid FROM session_client_sids
    WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3 AND client_id = $4";

/// A session as [`read_session_row`] reads it and, in the same statement,
/// whether its person holds a second factor now and what the realm asks of
/// every sign-in: both asked at each use of a session, at no trip of their
/// own. The policy is probed once, ahead of the session.
macro_rules! session_read {
    ($rest:literal) => {
        concat!(
            "
    WITH policy AS (
        SELECT p.second_factor_required, p.max_authentication_age
        FROM sign_in_policies AS p
        WHERE p.tenant_id = $1 AND p.realm_id = $2)
    SELECT s.person_id, s.secret_digest, s.state, s.authenticated_at, s.expires_at,
           s.methods, s.kind,
           EXISTS (SELECT 1 FROM totp_authenticators AS t
                   WHERE t.tenant_id = $1 AND t.realm_id = $2
                     AND t.person_id = s.person_id AND t.confirmed_at IS NOT NULL)
           OR EXISTS (SELECT 1 FROM security_keys AS k
                      WHERE k.tenant_id = $1 AND k.realm_id = $2
                        AND k.person_id = s.person_id),
           s.session_id,
           coalesce((SELECT second_factor_required FROM policy), false),
           (SELECT max_authentication_age FROM policy)",
            $rest
        )
    };
}

/// The columns `session_read!` reads, ahead of those of its `$rest`.
const SESSION_READ_COLUMNS: usize = 11;

/// Constant SQL: the session `$3`.
const READ_SESSION: &str = session_read!(
    "
    FROM sessions AS s
    WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.session_id = $3"
);

/// Constant SQL: the session `$3` and, by the key of its row, the
/// identifier it gave the client `$4` when it gave one.
const READ_SESSION_SEEN_BY: &str = session_read!(
    ",
           sid.client_sid
    FROM sessions AS s
    LEFT JOIN session_client_sids AS sid
      ON sid.tenant_id = $1 AND sid.realm_id = $2 AND sid.session_id = s.session_id
     AND sid.client_id = $4
    WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.session_id = $3"
);

/// Constant SQL: the session a token of the client `$3` names by `$4`: the
/// one that gave the client that identifier; or an offline session of that
/// identifier, which keeps its own for its client, when a refresh token of
/// this very client lives in it. Never a session the client was not given.
const FIND_SESSION_OF_CLIENT_SID: &str = session_read!(
    "
    FROM sessions AS s
    WHERE s.tenant_id = $1 AND s.realm_id = $2
      AND s.session_id = (
          SELECT found.session_id FROM (
              (SELECT sid.session_id FROM session_client_sids AS sid
               WHERE sid.tenant_id = $1 AND sid.realm_id = $2 AND sid.client_id = $3
                 AND sid.client_sid = $4)
              UNION ALL
              (SELECT offline.session_id FROM sessions AS offline
               WHERE offline.tenant_id = $1 AND offline.realm_id = $2
                 AND offline.session_id = $4 AND offline.kind = $5
                 AND EXISTS (
                     SELECT 1 FROM refresh_tokens AS token
                     WHERE token.tenant_id = $1 AND token.realm_id = $2
                       AND token.session_id = $4 AND token.client_id = $3))) AS found
          LIMIT 1)"
);

/// The lines of the sessions `$3`, found by the prefix of their key, each
/// joined to its client: one gone or disabled is left out. Each ranked in its
/// session, and among the clients to post a logout token, of all the
/// sessions, in the order they are told: those an administrator made first.
/// A client moved its address after the session served it when the instant
/// is later: one that never moved it has none, and is told.
macro_rules! served_ranked {
    () => {
        "
    WITH served AS (
        SELECT line.session_id, line.first_served_at, client.client_id,
               client.frontchannel_logout_uri, client.backchannel_logout_uri,
               client.id_token_signed_response_alg, client.self_registered,
               client.backchannel_logout_uri IS NOT NULL
                   AND (client.self_registered
                        AND client.backchannel_host_changed_at > line.first_served_at)
                       IS NOT TRUE AS to_tell,
               client.subject_sector, sid.client_sid
        FROM session_clients AS line
        JOIN clients AS client
          ON client.tenant_id = line.tenant_id AND client.realm_id = line.realm_id
         AND client.client_id = line.client_id
        LEFT JOIN session_client_sids AS sid
          ON sid.tenant_id = line.tenant_id AND sid.realm_id = line.realm_id
         AND sid.session_id = line.session_id AND sid.client_id = line.client_id
        WHERE line.tenant_id = $1 AND line.realm_id = $2 AND line.session_id = ANY ($3)
          AND client.enabled),
    ranked AS (
        SELECT served.*,
               row_number() OVER (PARTITION BY session_id
                                  ORDER BY first_served_at, client_id) AS rank,
               count(*) OVER (PARTITION BY session_id) AS counted,
               row_number() OVER (PARTITION BY to_tell
                                  ORDER BY self_registered, first_served_at, client_id,
                                           session_id) AS turn,
               count(backchannel_logout_uri) OVER () AS addressed,
               count(*) FILTER (WHERE to_tell) OVER () AS to_tell_count
        FROM served)"
    };
}

/// Constant SQL: of the lines ranked, a row for each of the first `$4` of
/// each session, and the first of each beyond those, with its rank and how
/// many the session served; a session that served none has no row. Of the
/// clients to post a logout token, a row for each of the first `$5`, with
/// its turn. The others are kept, by the same reading, for the person `$6`
/// when it is named, as ended at `$7` and until `$8`: none is told and kept
/// both, nor neither. Each row says how many have an address, how many are to
/// be told, and how many were kept.
const LIST_SERVED_CLIENTS: &str = concat!(
    served_ranked!(),
    ",
    kept AS (
        INSERT INTO backchannel_deferred
            (tenant_id, realm_id, session_id, client_id, person_id, self_registered, ended_at,
             expires_at)
        SELECT $1, $2, session_id, client_id, $6, self_registered, $7, $8 FROM ranked
        WHERE $6::uuid IS NOT NULL AND to_tell AND turn > $5
        ON CONFLICT DO NOTHING
        RETURNING 1)
    SELECT session_id, counted, client_id, frontchannel_logout_uri, backchannel_logout_uri,
           id_token_signed_response_alg, self_registered, rank,
           CASE WHEN to_tell AND turn <= $5 THEN turn END AS turn, addressed, to_tell_count,
           (SELECT count(*) FROM kept) AS kept, subject_sector, client_sid
    FROM ranked
    WHERE rank <= GREATEST($4::bigint, 1) OR to_tell AND turn <= $5
    ORDER BY session_id, rank"
);

/// Constant SQL: each statement after it in the unit is planned for the
/// values it is given. Past five runs on a connection, a plan made once for
/// any value read every pair of a realm to take a set: some 75 ms a set in a
/// realm of twenty thousand, measured, against under 1 ms.
const PLAN_FOR_THE_VALUES: &str = "SET LOCAL plan_cache_mode = force_custom_plan";

/// Constant SQL: removes `$4` pairs at most of the realm that live no longer
/// than `$3`, those that expire first, by the index of their expiry; and says
/// how many.
const DROP_EXPIRED_PAIRS: &str = "
    WITH dropped AS (
        DELETE FROM backchannel_deferred AS pair
        WHERE pair.tenant_id = $1 AND pair.realm_id = $2
          AND (pair.session_id, pair.client_id) IN (
              SELECT kept.session_id, kept.client_id FROM backchannel_deferred AS kept
              WHERE kept.tenant_id = $1 AND kept.realm_id = $2 AND kept.expires_at <= $3
              ORDER BY kept.expires_at
              LIMIT $4)
        RETURNING 1)
    SELECT count(*) FROM dropped";

/// Constant SQL: removes the first `$4` pairs of the realm that live past
/// `$3`, in the order an ending tells: those of clients an administrator made
/// first, then `$5` at most of clients that registered themselves, each kept
/// longest first; and answers each with its client as it is now, read at
/// the same instant, and whether it is still to be told: one gone, disabled,
/// without an address, or that registered itself and moved its address since
/// the session ended is not. It reads the first `$4` of each kind by the
/// index of that order, none of the second when `$5` is none, past the
/// clients `$6` passes over, and takes of each client those whose rank among
/// its own is within what `$7` and `$8` allow it, or `$9` and `$10` by its
/// kind; each row taken says whether one read was left past that. A removal
/// locks without a right to update: another unit that takes the same pairs
/// waits for this one, then finds them gone.
const TAKE_DEFERRED_PAIRS: &str = "
    WITH allowed AS (
        SELECT candidate.*,
               row_number() OVER (PARTITION BY candidate.client_id
                                  ORDER BY candidate.self_registered, candidate.ended_at,
                                           candidate.session_id) AS rank,
               COALESCE(named.most,
                        CASE WHEN candidate.self_registered THEN $10::bigint
                             ELSE $9::bigint END) AS most
        FROM (
            (SELECT kept.self_registered, kept.ended_at, kept.session_id, kept.client_id
             FROM backchannel_deferred AS kept
             WHERE kept.tenant_id = $1 AND kept.realm_id = $2
               AND NOT kept.self_registered AND kept.expires_at > $3
               AND kept.client_id <> ALL ($6::text[])
             ORDER BY kept.ended_at, kept.session_id, kept.client_id
             LIMIT $4)
            UNION ALL
            (SELECT kept.self_registered, kept.ended_at, kept.session_id, kept.client_id
             FROM backchannel_deferred AS kept
             WHERE kept.tenant_id = $1 AND kept.realm_id = $2
               AND kept.self_registered AND kept.expires_at > $3
               AND kept.client_id <> ALL ($6::text[])
             ORDER BY kept.ended_at, kept.session_id, kept.client_id
             LIMIT CASE WHEN $5::bigint > 0 THEN $4 ELSE 0 END)) AS candidate
        LEFT JOIN unnest($7::text[], $8::bigint[]) AS named (client_id, most)
          ON named.client_id = candidate.client_id),
    chosen AS (
        SELECT allowed.*,
               row_number() OVER (PARTITION BY allowed.self_registered
                                  ORDER BY allowed.ended_at, allowed.session_id,
                                           allowed.client_id) AS turn
        FROM allowed
        WHERE allowed.rank <= allowed.most),
    taken AS (
        DELETE FROM backchannel_deferred AS pair
        WHERE pair.tenant_id = $1 AND pair.realm_id = $2
          AND (pair.session_id, pair.client_id) IN (
              SELECT chosen.session_id, chosen.client_id FROM chosen
              WHERE NOT chosen.self_registered OR chosen.turn <= $5
              ORDER BY chosen.self_registered, chosen.ended_at, chosen.session_id,
                       chosen.client_id
              LIMIT $4)
        RETURNING pair.session_id, pair.client_id, pair.person_id, pair.self_registered,
                  pair.ended_at)
    SELECT taken.session_id, taken.person_id, taken.client_id, client.frontchannel_logout_uri,
           client.backchannel_logout_uri, client.id_token_signed_response_alg,
           client.self_registered,
           client.enabled AND client.backchannel_logout_uri IS NOT NULL
               AND (client.self_registered
                    AND client.backchannel_host_changed_at > taken.ended_at) IS NOT TRUE,
           EXISTS (SELECT 1 FROM allowed WHERE allowed.rank > allowed.most),
           client.subject_sector, sid.client_sid
    FROM taken
    LEFT JOIN clients AS client
      ON client.tenant_id = $1 AND client.realm_id = $2 AND client.client_id = taken.client_id
    LEFT JOIN session_client_sids AS sid
      ON sid.tenant_id = $1 AND sid.realm_id = $2 AND sid.session_id = taken.session_id
     AND sid.client_id = taken.client_id
    ORDER BY taken.self_registered, taken.ended_at, taken.session_id, taken.client_id";

/// How many expired pairs one statement removes: the others wait for the
/// next round.
const EXPIRED_PAIRS_BATCH: i64 = 1_000;

/// Constant SQL: ends the session `$3` while it is `$4`, and returns it. Its
/// row is locked as the update locks it, without waiting: of two endings at
/// once, the second is refused at once, busy, and one after the first finds
/// the session ended. A token of the session written meanwhile holds the row
/// by its key alone, and lets it end.
const END_SESSION: &str = "
    UPDATE sessions SET state = $5
    WHERE tenant_id = $1 AND realm_id = $2
      AND session_id = (
          SELECT session_id FROM sessions
          WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3 AND state = $4
          FOR NO KEY UPDATE NOWAIT)
    RETURNING session_id";

/// Constant SQL: ends the sessions of the person `$3` that are `$4`, proven
/// by the methods `$6` alone, but `$7`, and returns each of them with its
/// kind and whether it ended. Their rows are locked as [`END_SESSION`] locks
/// one, but one another request holds is passed over: it did not end.
const END_SESSIONS_PROVEN_ONLY_BY: &str = "
    WITH wanted AS (
        SELECT session_id, kind FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND state = $4 AND methods = $6 AND session_id IS DISTINCT FROM $7),
    taken AS (
        SELECT session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2
          AND session_id IN (SELECT session_id FROM wanted) AND state = $4
        FOR NO KEY UPDATE SKIP LOCKED),
    ended AS (
        UPDATE sessions SET state = $5
        WHERE tenant_id = $1 AND realm_id = $2
          AND session_id IN (SELECT session_id FROM taken)
        RETURNING session_id)
    SELECT wanted.session_id, wanted.kind,
           wanted.session_id IN (SELECT session_id FROM ended)
    FROM wanted";

/// Constant SQL: ends those of the sessions `$3` that are `$4`, and returns
/// them. Their rows are locked in the order of their identifiers, each
/// another request holds waited for.
const END_SESSIONS: &str = "
    WITH taken AS (
        SELECT session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = ANY ($3) AND state = $4
        ORDER BY session_id
        FOR NO KEY UPDATE)
    UPDATE sessions AS session SET state = $5
    FROM taken
    WHERE session.tenant_id = $1 AND session.realm_id = $2
      AND session.session_id = taken.session_id
    RETURNING session.session_id";

/// Constant SQL: ends the sessions of the person `$3` that are `$4`, proven
/// by the methods `$6` alone, and returns each with its kind. Their rows are
/// locked in the order of their identifiers, each another request holds
/// waited for: one it ended meanwhile is read again, and left out.
const END_EVERY_SESSION_PROVEN_ONLY_BY: &str = "
    WITH taken AS (
        SELECT session_id, kind FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND state = $4 AND methods = $6
        ORDER BY session_id
        FOR NO KEY UPDATE)
    UPDATE sessions AS session SET state = $5
    FROM taken
    WHERE session.tenant_id = $1 AND session.realm_id = $2
      AND session.session_id = taken.session_id
    RETURNING session.session_id, taken.kind";

/// Constant SQL: the person `$3`, locked until the commit, or refused at
/// once, busy, while another holds her: a sign-in never waits for one. What
/// reads the person or refers to it does not take the lock; a change of her
/// attributes or the proof of her address takes it, and waits for this one.
const LOCK_PERSON_SESSIONS: &str = "
    SELECT 1 FROM persons
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
    FOR NO KEY UPDATE NOWAIT";

/// Constant SQL: the person `$3`, locked as [`LOCK_PERSON_SESSIONS`] locks
/// her, waiting for whoever holds her.
const WAIT_FOR_PERSON_SESSIONS: &str = "
    SELECT 1 FROM persons
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
    FOR NO KEY UPDATE";

/// Constant SQL: ends the active browser sessions of the person `$3` but
/// `$9`, unexpired at `$7`, past the `$6` opened last of them, and returns
/// them.
const END_BROWSER_SESSIONS_PAST: &str = "
    UPDATE sessions SET state = $5
    WHERE tenant_id = $1 AND realm_id = $2
      AND session_id IN (
          SELECT session_id FROM sessions
          WHERE tenant_id = $1 AND realm_id = $2 AND state = $4
            AND session_id IN (
                SELECT session_id FROM sessions
                WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
                  AND state = $4 AND kind = $8 AND expires_at > $7 AND session_id <> $9
                ORDER BY authenticated_at DESC, session_id DESC
                OFFSET $6)
          FOR NO KEY UPDATE SKIP LOCKED)
    RETURNING session_id";

fn read_served_record(row: &Row) -> ServedRecord {
    match (row.get(0), row.get(1)) {
        (false, _) => ServedRecord::SessionEnded,
        (true, true) => ServedRecord::Written,
        (true, false) => ServedRecord::AlreadyWritten,
    }
}

/// Constant SQL: what the realm asks of every sign-in.
const READ_SIGN_IN_POLICY: &str = "
    SELECT second_factor_required, max_authentication_age FROM sign_in_policies
    WHERE tenant_id = $1 AND realm_id = $2";

/// Constant SQL: the policy of the realm, written whole.
const WRITE_SIGN_IN_POLICY: &str = "
    INSERT INTO sign_in_policies
        (tenant_id, realm_id, second_factor_required, max_authentication_age)
    VALUES ($1, $2, $3, $4)
    ON CONFLICT (tenant_id, realm_id) DO UPDATE
    SET second_factor_required = EXCLUDED.second_factor_required,
        max_authentication_age = EXCLUDED.max_authentication_age";

/// A sign-in policy from two columns of a row, from `at`. The schema holds
/// its bounds: a value outside them was not written by this binary.
fn read_policy_columns(row: &Row, at: usize) -> Result<SignInPolicy, StorageError> {
    let unreadable = |_: tokio_postgres::Error| StorageError::Failed;
    let required: bool = row.try_get(at).map_err(unreadable)?;
    let seconds: Option<i32> = row.try_get(at + 1).map_err(unreadable)?;
    let policy = SignInPolicy {
        second_factor: if required {
            SecondFactorRule::Required
        } else {
            SecondFactorRule::Optional
        },
        max_authentication_age: seconds.map(|seconds| Duration::seconds(i64::from(seconds))),
    };
    check_sign_in_policy(&policy).map_err(|_| StorageError::Failed)?;
    Ok(policy)
}

/// The schema holds the same rule: a sector unknown here was not written by
/// this binary.
fn read_subject_type(sector: Option<&str>) -> Result<SubjectType, StorageError> {
    SubjectType::read_kept(sector).ok_or(StorageError::Failed)
}

/// A session as [`session_read`] reads it.
fn read_session_row(row: &Row) -> Result<ReadSession, StorageError> {
    let state: String = row.get(2);
    let methods: Vec<String> = row.get(5);
    let kind: String = row.get(6);
    let session = Session {
        id: row.get(8),
        person: row.get(0),
        secret_digest: row.get(1),
        // The schema holds the same list: a name unknown here was not written by this binary.
        state: SessionState::parse(&state).ok_or(StorageError::Failed)?,
        kind: SessionKind::parse(&kind).ok_or(StorageError::Failed)?,
        methods: methods
            .iter()
            .map(|name| AuthenticationMethod::parse(name).ok_or(StorageError::Failed))
            .collect::<Result<_, _>>()?,
        authenticated_at: row.get(3),
        expires_at: row.get(4),
    };
    Ok(ReadSession {
        session,
        person_holds_factor: row.get(7),
        policy: read_policy_columns(row, 9)?,
    })
}

#[async_trait]
impl SessionStore for PgUnitOfWork {
    async fn insert_session(&mut self, session: &Session) -> Result<(), StorageError> {
        let state = session.state.name();
        let kind = session.kind.name();
        let methods: Vec<&str> = session.methods.iter().map(|method| method.name()).collect();
        let insert = Insert::into(
            sessions::TABLE,
            vec![
                col(sessions::SESSION_ID, &session.id),
                col(sessions::PERSON_ID, &session.person),
                col(sessions::SECRET_DIGEST, &session.secret_digest),
                col(sessions::STATE, &state),
                col(sessions::KIND, &kind),
                col(sessions::METHODS, &methods),
                col(sessions::AUTHENTICATED_AT, &session.authenticated_at),
                col(sessions::EXPIRES_AT, &session.expires_at),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn read_session(&mut self, id: Uuid) -> Result<Option<ReadSession>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self.read_raw(READ_SESSION, &[&tenant, &realm, &id]).await?;
        rows.first().map(read_session_row).transpose()
    }

    async fn read_session_seen_by(
        &mut self,
        id: Uuid,
        client_id: &str,
    ) -> Result<Option<(ReadSession, Option<Uuid>)>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_SESSION_SEEN_BY, &[&tenant, &realm, &id, &client_id])
            .await?;
        rows.first()
            .map(|row| Ok((read_session_row(row)?, row.get(SESSION_READ_COLUMNS))))
            .transpose()
    }

    async fn find_session_of_client_sid(
        &mut self,
        client_id: &str,
        sid: Uuid,
    ) -> Result<Option<ReadSession>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let offline = SessionKind::Offline.name();
        let rows = self
            .read_raw(
                FIND_SESSION_OF_CLIENT_SID,
                &[&tenant, &realm, &client_id, &sid, &offline],
            )
            .await?;
        rows.first().map(read_session_row).transpose()
    }

    async fn read_sign_in_policy(&mut self) -> Result<Option<SignInPolicy>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_SIGN_IN_POLICY, &[&tenant, &realm])
            .await?;
        rows.first()
            .map(|row| read_policy_columns(row, 0))
            .transpose()
    }

    async fn write_sign_in_policy(&mut self, policy: &SignInPolicy) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let required = policy.second_factor == SecondFactorRule::Required;
        let seconds = policy
            .max_authentication_age
            .map(|age| i32::try_from(age.whole_seconds()).map_err(|_| StorageError::Failed))
            .transpose()?;
        self.execute_raw(
            WRITE_SIGN_IN_POLICY,
            &[&tenant, &realm, &required, &seconds],
        )
        .await
        .map(|_| ())
    }

    async fn end_session(&mut self, id: Uuid) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let rows = self
            .read_raw(END_SESSION, &[&tenant, &realm, &id, &active, &ended])
            .await?;
        Ok(!rows.is_empty())
    }

    async fn end_sessions_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        kept: Option<Uuid>,
    ) -> Result<EndedOrHeld, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let methods: Vec<&str> = methods.iter().map(|method| method.name()).collect();
        let rows = self
            .read_raw(
                END_SESSIONS_PROVEN_ONLY_BY,
                &[&tenant, &realm, &person, &active, &ended, &methods, &kept],
            )
            .await?;
        let mut found = EndedOrHeld::default();
        for row in &rows {
            let kind: String = row.get(1);
            let kind = SessionKind::parse(&kind).ok_or(StorageError::Failed)?;
            if row.get(2) {
                found.ended.push((row.get(0), kind));
            } else {
                found.held.push((row.get(0), kind));
            }
        }
        Ok(found)
    }

    async fn end_sessions(&mut self, sessions: &[Uuid]) -> Result<Vec<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let rows = self
            .read_raw(END_SESSIONS, &[&tenant, &realm, &sessions, &active, &ended])
            .await?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }

    async fn end_every_session_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
    ) -> Result<Vec<(Uuid, SessionKind)>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let methods: Vec<&str> = methods.iter().map(|method| method.name()).collect();
        let rows = self
            .read_raw(
                END_EVERY_SESSION_PROVEN_ONLY_BY,
                &[&tenant, &realm, &person, &active, &ended, &methods],
            )
            .await?;
        let mut ended = Vec::with_capacity(rows.len());
        for row in &rows {
            let kind: String = row.get(1);
            let kind = SessionKind::parse(&kind).ok_or(StorageError::Failed)?;
            ended.push((row.get(0), kind));
        }
        ended.sort_unstable_by_key(|(session, _)| *session);
        Ok(ended)
    }

    async fn lock_person_sessions(&mut self, person: Uuid) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.read_raw(WAIT_FOR_PERSON_SESSIONS, &[&tenant, &realm, &person])
            .await
            .map(drop)
    }

    async fn record_served_client(
        &mut self,
        session: Uuid,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<ServedRecord, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let active = SessionState::Active.name();
        let rows = self
            .read_raw(
                RECORD_SERVED_CLIENT,
                &[&tenant, &realm, &session, &client_id, &now, &active],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        Ok(read_served_record(row))
    }

    async fn record_served_client_and_sid(
        &mut self,
        session: Uuid,
        client_id: &str,
        drawn: Uuid,
        watched_at: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(ServedRecord, Option<Uuid>, bool), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let active = SessionState::Active.name();
        let rows = self
            .read_raw(
                RECORD_SERVED_CLIENT_AND_SID,
                &[
                    &tenant,
                    &realm,
                    &session,
                    &client_id,
                    &now,
                    &active,
                    &drawn,
                    &watched_at,
                ],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        Ok((read_served_record(row), row.get(2), row.get(3)))
    }

    async fn read_client_sid(
        &mut self,
        session: Uuid,
        client_id: &str,
    ) -> Result<Option<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        Ok(self
            .read_raw(READ_CLIENT_SID, &[&tenant, &realm, &session, &client_id])
            .await?
            .first()
            .map(|row| row.get(0)))
    }

    async fn list_served_clients(
        &mut self,
        sessions: &[Uuid],
        named: u32,
        told: u32,
        keeping: Option<Keeping>,
    ) -> Result<EndingClients, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (limit, told) = (i64::from(named), i64::from(told));
        let person = keeping.map(|keeping| keeping.person);
        let ended = keeping.map(|keeping| keeping.ended);
        let until = keeping.map(|keeping| keeping.until);
        let rows = self
            .read_raw(
                LIST_SERVED_CLIENTS,
                &[
                    &tenant, &realm, &sessions, &limit, &told, &person, &ended, &until,
                ],
            )
            .await?;
        // The schema holds the same list: a name unknown here was not written by this binary.
        let read_algorithm = |name: Option<String>| {
            name.map(|name| SignatureAlgorithm::parse(&name).ok_or(StorageError::Failed))
                .transpose()
        };
        let places: HashMap<Uuid, usize> = sessions
            .iter()
            .enumerate()
            .map(|(at, session)| (*session, at))
            .collect();
        let mut listed = EndingClients {
            sessions: vec![ServedClients::default(); sessions.len()],
            ..EndingClients::default()
        };
        let mut turns: Vec<(i64, usize, ServedClient)> = Vec::new();
        for row in &rows {
            let session: Uuid = row.get(0);
            let counted: i64 = row.get(1);
            let rank: i64 = row.get(7);
            let turn: Option<i64> = row.get(8);
            let addressed: i64 = row.get(9);
            let to_tell_count: i64 = row.get(10);
            let kept: i64 = row.get(11);
            listed.addressed = u64::try_from(addressed).map_err(|_| StorageError::Failed)?;
            listed.to_tell_count =
                u64::try_from(to_tell_count).map_err(|_| StorageError::Failed)?;
            listed.kept = u64::try_from(kept).map_err(|_| StorageError::Failed)?;
            let at = *places.get(&session).ok_or(StorageError::Failed)?;
            let served = listed.sessions.get_mut(at).ok_or(StorageError::Failed)?;
            served.count = u64::try_from(counted).map_err(|_| StorageError::Failed)?;
            let client = ServedClient {
                client_id: row.get(2),
                frontchannel_logout_uri: row.get(3),
                backchannel_logout_uri: row.get(4),
                id_token_signed_response_alg: read_algorithm(row.get(5))?,
                self_registered: row.get(6),
                subject_type: read_subject_type(row.get(12))?,
                client_sid: row.get(13),
            };
            if let Some(turn) = turn {
                turns.push((turn, at, client.clone()));
            }
            // The first of a session past `named`, read for its count alone.
            if rank <= limit {
                served.first.push(client);
            }
        }
        turns.sort_unstable_by_key(|(turn, _, _)| *turn);
        listed.to_tell = turns
            .into_iter()
            .map(|(_, at, client)| (at, client))
            .collect();
        Ok(listed)
    }

    async fn take_deferred_pairs(
        &mut self,
        most: u32,
        most_self_registered: u32,
        allowed: &ClientAllowances,
        now: OffsetDateTime,
    ) -> Result<DeferredPairs, StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.execute_raw(PLAN_FOR_THE_VALUES, &[]).await?;
        let expired = self
            .read_raw(
                DROP_EXPIRED_PAIRS,
                &[&tenant, &realm, &now, &EXPIRED_PAIRS_BATCH],
            )
            .await?;
        let expired: i64 = expired.first().ok_or(StorageError::Failed)?.get(0);
        let mut dropped = u64::try_from(expired).map_err(|_| StorageError::Failed)?;
        let (most, most_self_registered) = (i64::from(most), i64::from(most_self_registered));
        let (named, named_most): (Vec<&str>, Vec<i64>) = allowed
            .named
            .iter()
            .map(|(client_id, most)| (client_id.as_str(), i64::from(*most)))
            .unzip();
        // Empty, never null: against a null array no pair would be read.
        let passed: Vec<&str> = named
            .iter()
            .zip(&named_most)
            .filter_map(|(client_id, most)| (*most == 0).then_some(*client_id))
            .collect();
        let (admin_made, self_registered) = (
            i64::from(allowed.admin_made),
            i64::from(allowed.self_registered),
        );
        let rows = self
            .read_raw(
                TAKE_DEFERRED_PAIRS,
                &[
                    &tenant,
                    &realm,
                    &now,
                    &most,
                    &most_self_registered,
                    &passed,
                    &named,
                    &named_most,
                    &admin_made,
                    &self_registered,
                ],
            )
            .await?;
        let read_algorithm = |name: Option<String>| {
            name.map(|name| SignatureAlgorithm::parse(&name).ok_or(StorageError::Failed))
                .transpose()
        };
        let mut pairs = Vec::with_capacity(rows.len());
        let mut cut_short = false;
        for row in &rows {
            cut_short |= row.get::<_, bool>(8);
            let to_tell: Option<bool> = row.get(7);
            if to_tell != Some(true) {
                dropped += 1;
                continue;
            }
            pairs.push(DeferredPair {
                session: row.get(0),
                person: row.get(1),
                client: ServedClient {
                    client_id: row.get(2),
                    frontchannel_logout_uri: row.get(3),
                    backchannel_logout_uri: row.get(4),
                    id_token_signed_response_alg: read_algorithm(row.get(5))?,
                    self_registered: row.get(6),
                    subject_type: read_subject_type(row.get(9))?,
                    client_sid: row.get(10),
                },
            });
        }
        Ok(DeferredPairs {
            pairs,
            dropped,
            cut_short,
        })
    }

    async fn end_browser_sessions_past(
        &mut self,
        person: Uuid,
        opened: Uuid,
        kept: u32,
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Its own statement: the next one reads the sessions as they are once
        // the lock is held, those another sign-in opened meanwhile included.
        self.read_raw(LOCK_PERSON_SESSIONS, &[&tenant, &realm, &person])
            .await?;
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let browser = SessionKind::Browser.name();
        let others = i64::from(kept.saturating_sub(1));
        let rows = self
            .read_raw(
                END_BROWSER_SESSIONS_PAST,
                &[
                    &tenant, &realm, &person, &active, &ended, &others, &now, &browser, &opened,
                ],
            )
            .await?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }
}

#[cfg(test)]
mod tests {
    use pgcore::APP_ROLE;
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use serde_json::Value;
    use uuid::Uuid;

    use super::{
        END_BROWSER_SESSIONS_PAST, END_EVERY_SESSION_PROVEN_ONLY_BY, END_SESSIONS,
        FIND_SESSION_OF_CLIENT_SID, LOCK_PERSON_SESSIONS, READ_SESSION, READ_SESSION_SEEN_BY,
        SESSION_READ_COLUMNS,
    };

    const SESSION_READS: [&str; 3] = [
        READ_SESSION,
        READ_SESSION_SEEN_BY,
        FIND_SESSION_OF_CLIENT_SID,
    ];

    /// The policy of the realm is probed once, ahead of the session, by the
    /// key of its row: never by the tenant alone.
    #[test]
    fn every_read_of_a_session_probes_the_policy_of_its_realm_once_ahead() {
        for statement in SESSION_READS {
            let words: Vec<&str> = statement.split_whitespace().collect();
            let statement = words.join(" ");
            assert!(statement.starts_with("WITH policy AS ("), "{statement}");
            let probe = "p.tenant_id = $1 AND p.realm_id = $2";
            assert_eq!(statement.matches(probe).count(), 1, "{statement}");
        }
    }

    /// The columns are read by their place: a statement that read one more
    /// or one less would shift every column after it.
    #[tokio::test]
    async fn every_read_of_a_session_gives_the_columns_its_reader_takes() {
        let database = TestDatabase::create(EMBEDDED).await;
        let client = database
            .plan(APP_ROLE)
            .connect_directly()
            .await
            .expect("a connection");
        let mut columns = Vec::new();
        for statement in SESSION_READS {
            let prepared = client.prepare(statement).await.expect("a statement");
            columns.push(prepared.columns().len());
        }
        let read = SESSION_READ_COLUMNS;
        assert_eq!(columns, [read, read + 1, read]);
    }

    /// The removal of the last factor locks the sessions it waits for in the
    /// order of their identifiers: no plan is trusted with it.
    #[test]
    fn the_sessions_a_removal_waits_for_are_locked_in_the_order_of_their_identifiers() {
        let words: Vec<&str> = END_EVERY_SESSION_PROVEN_ONLY_BY
            .split_whitespace()
            .collect();
        let statement = words.join(" ");
        assert!(
            statement.contains("ORDER BY session_id FOR NO KEY UPDATE)"),
            "{statement}"
        );
    }

    /// The end of the sessions a setup left behind waits for them in the
    /// order the removal of the last factor does, and ends none of another realm.
    #[test]
    fn the_sessions_a_setup_left_are_locked_in_the_order_of_their_identifiers() {
        let statement = END_SESSIONS
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            statement.contains("ORDER BY session_id FOR NO KEY UPDATE)")
                && statement.contains("WHERE session.tenant_id = $1 AND session.realm_id = $2"),
            "{statement}"
        );
    }

    /// A sign-in takes its person without waiting for whoever holds her.
    #[test]
    fn a_sign_in_takes_its_person_without_waiting() {
        let statement = LOCK_PERSON_SESSIONS.split_whitespace().collect::<Vec<_>>();
        assert!(
            statement.ends_with(&["FOR", "NO", "KEY", "UPDATE", "NOWAIT"]),
            "{statement:?}"
        );
    }

    /// A scan of a plan: its kind, its table and its index when it names
    /// them, and the rows it read, those it gave and those its filter removed.
    type Scan = (String, String, String, u64);

    /// Every scan of a plan.
    fn list_scans(plan: &Value, scans: &mut Vec<Scan>) {
        if let Some(kind) = plan["Node Type"].as_str()
            && kind.contains("Scan")
        {
            let named = |member: &str| plan[member].as_str().unwrap_or_default().to_owned();
            let given = plan["Actual Rows"].as_u64().unwrap_or_default();
            let removed = plan["Rows Removed by Filter"].as_u64().unwrap_or_default();
            let read = given + removed;
            scans.push((
                kind.to_owned(),
                named("Relation Name"),
                named("Index Name"),
                read,
            ));
        }
        for child in plan["Plans"].as_array().into_iter().flatten() {
            list_scans(child, scans);
        }
    }

    /// A person with forty-nine sessions open and ten thousand ended: the
    /// sessions past the most a person keeps are found by an index that
    /// leads to the open ones, fifty rows read at most, however many ended,
    /// as the statement is planned once for any person.
    #[tokio::test]
    async fn the_sessions_past_the_most_are_found_among_the_open_ones_alone() {
        let database = TestDatabase::create(EMBEDDED).await;
        let (tenant, realm) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let person = Uuid::from_u128(3);
        let owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        owner
            .batch_execute(&format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', now());
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'acme', true, now());
                 INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                      enabled, created_at, attributes)
                 VALUES ('{tenant}', '{realm}', '{person}', 'ada', false, true, now(), '{{}}');
                 INSERT INTO sessions (tenant_id, realm_id, session_id, person_id, secret_digest,
                                       state, authenticated_at, expires_at, methods, kind)
                 SELECT '{tenant}', '{realm}', gen_random_uuid(), '{person}', '\\x00',
                        CASE WHEN g <= 49 THEN 'active' ELSE 'ended' END,
                        now() - g * interval '100 milliseconds',
                        now() + interval '12 hours' - g * interval '100 milliseconds',
                        '{{pwd}}', 'browser'
                 FROM generate_series(1, 10049) AS g;
                 COMMIT;
                 ANALYZE sessions;"
            ))
            .await
            .expect("the sessions of a person");
        let app = database
            .plan(APP_ROLE)
            .connect_directly()
            .await
            .expect("a connection");
        app.batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);
             SET LOCAL plan_cache_mode = force_generic_plan;"
        ))
        .await
        .expect("a scope");
        let statement = format!("EXPLAIN (ANALYZE, FORMAT JSON) {END_BROWSER_SESSIONS_PAST}");
        let (active, ended) = ("active", "ended");
        let (kept, browser, opened) = (49_i64, "browser", Uuid::from_u128(9));
        let now = time::OffsetDateTime::now_utc();
        let rows = app
            .query(
                &statement,
                &[
                    &tenant, &realm, &person, &active, &ended, &kept, &now, &browser, &opened,
                ],
            )
            .await
            .expect("the plan");
        app.batch_execute("ROLLBACK").await.expect("a rollback");

        let plan: Value = rows[0].get(0);
        let mut scans = Vec::new();
        list_scans(&plan[0]["Plan"], &mut scans);
        let of_sessions: Vec<&Scan> = scans
            .iter()
            .filter(|(_, table, index, _)| table == "sessions" || index.starts_with("sessions"))
            .collect();
        assert!(
            of_sessions
                .iter()
                .any(|(_, _, index, _)| index == "sessions_open_of_person"),
            "{scans:?}"
        );
        assert!(
            of_sessions
                .iter()
                .all(|(kind, _, _, rows)| kind != "Seq Scan" && *rows <= 50),
            "{scans:?}"
        );
    }
}

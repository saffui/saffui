use std::collections::HashMap;

use async_trait::async_trait;
use saffui_core::clients::subject::SubjectType;
use saffui_core::login::policy::{SecondFactorRule, SignInPolicy, check_sign_in_policy};
use saffui_core::login::session::{
    AuthenticationMethod, HeldFactors, ReadSession, Session, SessionKind, SessionState,
    compute_oldest_live_opening,
};
use saffui_core::login::store::{
    ClientAllowances, DeferredPair, DeferredPairs, EndedOrHeld, EndingClients, Keeping,
    LiveBrowserSession, ServedClient, ServedClients, ServedRecord, SessionStore,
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
/// locked. A session asked to end is not live, and is not locked.
macro_rules! served_record {
    () => {
        "
    WITH live AS (
        SELECT session_id, expires_at FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3
          AND state = $6 AND expires_at > $5
          AND NOT EXISTS (SELECT 1 FROM session_endings AS asked
                          WHERE asked.tenant_id = $1 AND asked.realm_id = $2
                            AND asked.session_id = $3)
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
/// since when its person holds each kind of second factor and their password,
/// and what the realm asks of every sign-in: all asked at each use of a
/// session, at no trip of their own. The policy is probed once, ahead of the
/// session. A session asked to end is read as ended.
macro_rules! session_read {
    ($rest:literal) => {
        concat!(
            "
    WITH policy AS (
        SELECT p.second_factor_required, p.max_authentication_age, p.sign_in_links_since
        FROM sign_in_policies AS p
        WHERE p.tenant_id = $1 AND p.realm_id = $2)
    SELECT s.person_id, s.secret_digest,
           CASE WHEN EXISTS (SELECT 1 FROM session_endings AS asked
                             WHERE asked.tenant_id = s.tenant_id
                               AND asked.realm_id = s.realm_id
                               AND asked.session_id = s.session_id)
                THEN 'ended' ELSE s.state END,
           s.authenticated_at, s.expires_at,
           s.methods, s.kind,
           ",
            held_since!("s.person_id"),
            ",
           s.session_id,
           coalesce((SELECT second_factor_required FROM policy), false),
           (SELECT max_authentication_age FROM policy),
           (SELECT sign_in_links_since FROM policy)",
            $rest
        )
    };
}

/// The columns `session_read!` reads, ahead of those of its `$rest`.
const SESSION_READ_COLUMNS: usize = 15;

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
/// waits for this one, then finds them gone. The pool has it planned for the
/// values given: a plan made once for any values reads every pair of the realm.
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

/// Constant SQL: ends the sessions of the person `$3` that are `$4`,
/// unexpired at `$8` and proven by none but the methods `$6`, but `$7`, and
/// returns each of them with its kind and whether it ended. Their rows are
/// locked as [`END_SESSION`] locks one, but one another request holds is
/// passed over: it did not end, and, of the kind `$9`, is asked to, as
/// [`MARK_SESSION_ENDING`] asks it. The wanted ones are read in the order of
/// their index by `state`, as [`END_BROWSER_SESSIONS_PAST`] reads them by
/// `kind`: each is there twice, once with `n` at 1. Each is then locked, and
/// written, by its person, its state and its `ctid`.
const END_SESSIONS_PROVEN_ONLY_BY: &str = "
    WITH wanted AS (
        SELECT ctid AS place, session_id, kind, n FROM sessions, (VALUES (1), (2)) AS twice (n)
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND state BETWEEN $4 AND $4 AND session_id IS DISTINCT FROM $7
          AND methods OPERATOR(pg_catalog.<@) $6::pg_catalog.text[]
          AND expires_at > $8
        ORDER BY state FETCH FIRST ROW WITH TIES),
    taken AS (
        SELECT ctid AS place, session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND ctid IN (SELECT place FROM wanted) AND state = $4
        FOR NO KEY UPDATE SKIP LOCKED),
    ended AS (
        UPDATE sessions SET state = $5
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND state = $4
          AND ctid IN (SELECT place FROM taken)
        RETURNING session_id),
    asked AS (
        INSERT INTO session_endings (tenant_id, realm_id, session_id)
        SELECT $1, $2, session_id FROM wanted
        WHERE kind = $9 AND session_id NOT IN (SELECT session_id FROM taken)
        ON CONFLICT DO NOTHING)
    SELECT wanted.session_id, wanted.kind,
           wanted.session_id IN (SELECT session_id FROM ended)
    FROM wanted WHERE n = 1";

/// Constant SQL: ends those of the sessions `$6` of the person `$3` that are
/// `$4`, and returns them. Their rows are locked the browser ones first, then
/// in the order of their identifiers, each another request holds waited for,
/// then written as [`END_EVERY_SESSION_PROVEN_ONLY_BY`] writes them.
const END_SESSIONS: &str = "
    WITH wanted AS (
        SELECT ctid AS place FROM sessions, (VALUES (1), (2)) AS twice
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND state BETWEEN $4 AND $4 AND session_id = ANY ($6)
        ORDER BY state FETCH FIRST ROW WITH TIES),
    taken AS (
        SELECT ctid AS place FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND ctid IN (SELECT place FROM wanted) AND state = $4
        ORDER BY kind, session_id
        FOR NO KEY UPDATE)
    UPDATE sessions AS session SET state = $5
    FROM taken
    WHERE session.tenant_id = $1 AND session.realm_id = $2 AND session.person_id = $3
      AND session.state = $4 AND session.ctid = taken.place
    RETURNING session.session_id";

/// Constant SQL: ends the sessions of the person `$3` that are `$4`,
/// unexpired at `$8` and proven by one of the methods `$6` at least, and
/// returns each of them with its kind and whether it ended. Their rows are
/// locked as [`END_SESSIONS_PROVEN_ONLY_BY`] locks them; one passed over, of
/// the kind `$7`, is asked to end, as [`MARK_SESSION_ENDING`] asks it.
const END_SESSIONS_PROVEN_WITH: &str = "
    WITH wanted AS (
        SELECT ctid AS place, session_id, kind, n FROM sessions, (VALUES (1), (2)) AS twice (n)
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND state BETWEEN $4 AND $4
          AND expires_at > $8
          AND methods OPERATOR(pg_catalog.&&) $6::pg_catalog.text[]
        ORDER BY state FETCH FIRST ROW WITH TIES),
    taken AS (
        SELECT ctid AS place, session_id FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND ctid IN (SELECT place FROM wanted) AND state = $4
        ORDER BY session_id
        FOR NO KEY UPDATE SKIP LOCKED),
    ended AS (
        UPDATE sessions SET state = $5
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND state = $4
          AND ctid IN (SELECT place FROM taken)
        RETURNING session_id),
    asked AS (
        INSERT INTO session_endings (tenant_id, realm_id, session_id)
        SELECT $1, $2, session_id FROM wanted
        WHERE kind = $7 AND session_id NOT IN (SELECT session_id FROM taken)
        ON CONFLICT DO NOTHING)
    SELECT wanted.session_id, wanted.kind,
           wanted.session_id IN (SELECT session_id FROM ended)
    FROM wanted WHERE n = 1";

/// Constant SQL: ends the sessions of the person `$3` that are `$4`,
/// unexpired at `$7` and proven by none but the methods `$6`, and returns each
/// with its kind. Their rows are locked as those of `END_SESSIONS`, each
/// another request holds waited for: one it ended meanwhile is read again,
/// and left out. A row written during the wait has moved, and the end by its
/// `ctid` would miss it if it were still active: it is not, for a request
/// writes no column of a session but its state, to end it. Nor may a migration
/// write a session and leave it active while a node serves.
const END_EVERY_SESSION_PROVEN_ONLY_BY: &str = "
    WITH wanted AS (
        SELECT ctid AS place FROM sessions, (VALUES (1), (2)) AS twice
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND state BETWEEN $4 AND $4 AND methods OPERATOR(pg_catalog.<@) $6::pg_catalog.text[]
          AND expires_at > $7
        ORDER BY state FETCH FIRST ROW WITH TIES),
    taken AS (
        SELECT ctid AS place, kind FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND ctid IN (SELECT place FROM wanted) AND state = $4
        ORDER BY kind, session_id
        FOR NO KEY UPDATE)
    UPDATE sessions AS session SET state = $5
    FROM taken
    WHERE session.tenant_id = $1 AND session.realm_id = $2 AND session.person_id = $3
      AND session.state = $4 AND session.ctid = taken.place
    RETURNING session.session_id, taken.kind";

/// Constant SQL: whether the account of the person `$3` is open, the person
/// locked until the commit, or refused at once, busy, while another holds
/// them: a sign-in never waits for one. What reads the person or refers to
/// them does not take the lock; a change of their attributes or the proof of
/// their address takes it, and waits for this one.
const LOCK_PERSON_SESSIONS: &str = "
    SELECT enabled FROM persons
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
    FOR NO KEY UPDATE NOWAIT";

/// Constant SQL: the person `$3`, locked as [`LOCK_PERSON_SESSIONS`] locks
/// her, waiting for whoever holds her.
const WAIT_FOR_PERSON_SESSIONS: &str = "
    SELECT 1 FROM persons
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
    FOR NO KEY UPDATE";

/// Constant SQL: ends the active browser sessions of the person `$3` but
/// `$9`, opened after `$10` and unexpired at `$7`: each asked to end, and
/// those past the `$6` opened last of the others. Returns them. The open ones
/// are read in the order of their index, by `BETWEEN`, where `=` would leave
/// nothing to order: all tie by their one kind, and `VALUES` doubles them, so
/// that sorting them costs more than the first row. The mark of each is looked
/// up by its key. Each one chosen is locked, its state asked again, then
/// written, all by its `ctid`, so that neither step looks for it in the realm.
const END_BROWSER_SESSIONS_PAST: &str = "
    UPDATE sessions SET state = $5
    FROM (
        SELECT open.ctid FROM (
            SELECT probed.ctid, probed.asked,
                   row_number() OVER (PARTITION BY probed.asked
                                      ORDER BY probed.authenticated_at DESC,
                                               probed.session_id DESC) AS place
            FROM (
                SELECT s.ctid, s.session_id, s.authenticated_at,
                       (SELECT true FROM session_endings AS asked
                        WHERE asked.tenant_id = $1 AND asked.realm_id = $2
                          AND asked.session_id = s.session_id) IS NOT NULL AS asked
                FROM (
                    SELECT ctid, session_id, authenticated_at, n
                    FROM sessions, (VALUES (1), (2)) AS twice (n)
                    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
                      AND state = $4 AND kind BETWEEN $8 AND $8 AND authenticated_at > $10
                      AND expires_at > $7 AND session_id <> $9
                    ORDER BY kind
                    FETCH FIRST ROW WITH TIES) AS s
                WHERE n = 1) AS probed) AS open
        WHERE open.asked OR open.place > $6) AS past,
    LATERAL (
        SELECT ctid FROM sessions
        WHERE tenant_id = $1 AND realm_id = $2 AND ctid = past.ctid AND state = $4
        FOR NO KEY UPDATE SKIP LOCKED) AS taken
    WHERE tenant_id = $1 AND realm_id = $2 AND sessions.ctid = taken.ctid
    RETURNING session_id";

/// Constant SQL: marks the session `$3` of the person `$4`, of the kind `$5`,
/// `$6` and unexpired at `$7`, as asked to end, while `$8`, when it is named,
/// is a session of that person `$6`, unexpired and not asked to end itself.
/// Returns it when it marked it. The key to the session takes it in FOR KEY
/// SHARE, which no answer waits for.
const MARK_SESSION_ENDING: &str = "
    INSERT INTO session_endings (tenant_id, realm_id, session_id)
    SELECT s.tenant_id, s.realm_id, s.session_id FROM sessions AS s
    WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.session_id = $3
      AND s.person_id = $4 AND s.kind = $5 AND s.state = $6 AND s.expires_at > $7
      AND ($8::uuid IS NULL OR EXISTS (
          SELECT 1 FROM sessions AS asking
          WHERE asking.tenant_id = $1 AND asking.realm_id = $2 AND asking.session_id = $8
            AND asking.person_id = $4 AND asking.state = $6 AND asking.expires_at > $7
            AND NOT EXISTS (SELECT 1 FROM session_endings AS asked
                            WHERE asked.tenant_id = $1 AND asked.realm_id = $2
                              AND asked.session_id = $8)))
    ON CONFLICT DO NOTHING
    RETURNING session_id";

/// Constant SQL: ends those of the sessions `$6` of the person `$3` that are
/// `$4`, unexpired at `$7` and asked to end, and returns them. Their rows are
/// locked in the order of their identifiers, each another request holds waited
/// for, then written as [`END_EVERY_SESSION_PROVEN_ONLY_BY`] writes them.
const END_MARKED_SESSIONS: &str = "
    WITH wanted AS (
        SELECT ctid AS place FROM sessions, (VALUES (1), (2)) AS twice
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          AND state BETWEEN $4 AND $4 AND session_id = ANY ($6) AND expires_at > $7
          AND (SELECT true FROM session_endings AS asked
               WHERE asked.tenant_id = $1 AND asked.realm_id = $2
                 AND asked.session_id = sessions.session_id) IS NOT NULL
        ORDER BY state FETCH FIRST ROW WITH TIES),
    taken AS (
        SELECT s.ctid AS place FROM sessions AS s
        WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.person_id = $3
          AND s.ctid IN (SELECT place FROM wanted) AND s.state = $4
        ORDER BY s.session_id
        FOR NO KEY UPDATE)
    UPDATE sessions AS s SET state = $5
    FROM taken
    WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.person_id = $3
      AND s.state = $4 AND s.ctid = taken.place
    RETURNING s.session_id";

/// Constant SQL: the `$8` browser sessions of the person `$3` opened last
/// that are `$4`, opened after `$6`, unexpired at `$7` and not asked to end;
/// each with the first `$9` clients it served by their identifier, and how
/// many it served, counted to `$10` at most: both read on the key of its
/// lines, which stops where asked.
const LIST_LIVE_BROWSER_SESSIONS: &str = "
    SELECT s.session_id, s.methods, s.authenticated_at, s.expires_at,
           ARRAY(SELECT line.client_id FROM session_clients AS line
                 WHERE line.tenant_id = s.tenant_id AND line.realm_id = s.realm_id
                   AND line.session_id = s.session_id
                 ORDER BY line.client_id LIMIT $9),
           (SELECT count(*) FROM (
                SELECT 1 FROM session_clients AS line
                WHERE line.tenant_id = s.tenant_id AND line.realm_id = s.realm_id
                  AND line.session_id = s.session_id
                LIMIT $10) AS counted)
    FROM sessions AS s
    WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.person_id = $3
      AND s.state = $4 AND s.kind = $5
      AND s.authenticated_at > $6 AND s.expires_at > $7
      AND NOT EXISTS (SELECT 1 FROM session_endings AS asked
                      WHERE asked.tenant_id = s.tenant_id AND asked.realm_id = s.realm_id
                        AND asked.session_id = s.session_id)
    ORDER BY s.authenticated_at DESC, s.session_id DESC
    LIMIT $8";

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

/// Constant SQL: since when a mailed link signs in to the realm.
const READ_SIGN_IN_LINKS_SINCE: &str = "
    SELECT sign_in_links_since FROM sign_in_policies
    WHERE tenant_id = $1 AND realm_id = $2";

/// Constant SQL: takes the row of the policy of the realm until the commit,
/// written with the defaults when there is none.
const LOCK_SIGN_IN_POLICY: &str = "
    INSERT INTO sign_in_policies AS policy (tenant_id, realm_id, second_factor_required)
    VALUES ($1::uuid, $2::uuid, false)
    ON CONFLICT (tenant_id, realm_id) DO UPDATE
    SET second_factor_required = policy.second_factor_required";

/// Constant SQL: on a row [`LOCK_SIGN_IN_POLICY`] holds, forgets since when a
/// mailed link signs in when `$3` is null, keeps it when there is one, and
/// writes it otherwise: `$3`, or past every session opened and every link
/// sent in the realm, whatever their state. A statement of its own, it sees
/// what committed while the row was waited for.
const WRITE_SIGN_IN_LINKS_SINCE: &str = "
    UPDATE sign_in_policies AS policy
    SET sign_in_links_since = CASE WHEN $3::timestamptz IS NOT NULL THEN COALESCE(
        policy.sign_in_links_since,
        greatest($3,
            (SELECT max(s.authenticated_at) + interval '1 microsecond' FROM sessions AS s
             WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.authenticated_at >= $3),
            (SELECT max(link.sent_at) + interval '1 microsecond' FROM sign_in_links AS link
             WHERE link.tenant_id = $1 AND link.realm_id = $2 AND link.sent_at >= $3))) END
    WHERE policy.tenant_id = $1::uuid AND policy.realm_id = $2::uuid";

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

/// Reads the sessions an end that waits for none answers: each with its
/// kind, and whether it ended or was held.
fn read_ended_or_held(rows: &[Row]) -> Result<EndedOrHeld, StorageError> {
    let mut found = EndedOrHeld::default();
    for row in rows {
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

/// A session as [`session_read`] reads it.
fn read_session_row(row: &Row) -> Result<ReadSession, StorageError> {
    let state: String = row.get(2);
    let methods: Vec<String> = row.get(5);
    let kind: String = row.get(6);
    let session = Session {
        id: row.get(11),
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
        held: HeldFactors {
            application_since: row.get(7),
            keys_since: row.get(8),
            recovery_since: row.get(9),
            password_since: row.get(10),
        },
        policy: read_policy_columns(row, 12)?,
        links_since: row.get(14),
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

    async fn read_sign_in_links_since(&mut self) -> Result<Option<OffsetDateTime>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_SIGN_IN_LINKS_SINCE, &[&tenant, &realm])
            .await?;
        Ok(rows.first().and_then(|row| row.get(0)))
    }

    async fn lock_sign_in_policy(&mut self) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.execute_raw(LOCK_SIGN_IN_POLICY, &[&tenant, &realm])
            .await
            .map(|_| ())
    }

    async fn write_sign_in_links_since(
        &mut self,
        opened_at: Option<OffsetDateTime>,
    ) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.execute_raw(WRITE_SIGN_IN_LINKS_SINCE, &[&tenant, &realm, &opened_at])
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
        now: OffsetDateTime,
    ) -> Result<EndedOrHeld, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let methods: Vec<&str> = methods.iter().map(|method| method.name()).collect();
        let browser = SessionKind::Browser.name();
        let rows = self
            .read_raw(
                END_SESSIONS_PROVEN_ONLY_BY,
                &[
                    &tenant, &realm, &person, &active, &ended, &methods, &kept, &now, &browser,
                ],
            )
            .await?;
        read_ended_or_held(&rows)
    }

    async fn end_sessions_proven_with(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        now: OffsetDateTime,
    ) -> Result<EndedOrHeld, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let methods: Vec<&str> = methods.iter().map(|method| method.name()).collect();
        let browser = SessionKind::Browser.name();
        let rows = self
            .read_raw(
                END_SESSIONS_PROVEN_WITH,
                &[
                    &tenant, &realm, &person, &active, &ended, &methods, &browser, &now,
                ],
            )
            .await?;
        read_ended_or_held(&rows)
    }

    async fn end_sessions(
        &mut self,
        person: Uuid,
        sessions: &[Uuid],
    ) -> Result<Vec<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let rows = self
            .read_raw(
                END_SESSIONS,
                &[&tenant, &realm, &person, &active, &ended, &sessions],
            )
            .await?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }

    async fn end_every_session_proven_only_by(
        &mut self,
        person: Uuid,
        methods: &[AuthenticationMethod],
        now: OffsetDateTime,
    ) -> Result<Vec<(Uuid, SessionKind)>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let methods: Vec<&str> = methods.iter().map(|method| method.name()).collect();
        let rows = self
            .read_raw(
                END_EVERY_SESSION_PROVEN_ONLY_BY,
                &[&tenant, &realm, &person, &active, &ended, &methods, &now],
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
    ) -> Result<Option<Vec<Uuid>>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // Its own statement: the next one reads the sessions as they are once
        // the lock is held, those another sign-in opened meanwhile included.
        let locked = self
            .read_raw(LOCK_PERSON_SESSIONS, &[&tenant, &realm, &person])
            .await?;
        if !locked.first().is_some_and(|row| row.get(0)) {
            return Ok(None);
        }
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let browser = SessionKind::Browser.name();
        let others = i64::from(kept.saturating_sub(1));
        let opened_after = compute_oldest_live_opening(now);
        let rows = self
            .read_raw(
                END_BROWSER_SESSIONS_PAST,
                &[
                    &tenant,
                    &realm,
                    &person,
                    &active,
                    &ended,
                    &others,
                    &now,
                    &browser,
                    &opened,
                    &opened_after,
                ],
            )
            .await?;
        Ok(Some(rows.iter().map(|row| row.get(0)).collect()))
    }

    async fn mark_session_ending(
        &mut self,
        person: Uuid,
        session: Uuid,
        asking: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (browser, active) = (SessionKind::Browser.name(), SessionState::Active.name());
        let rows = self
            .read_raw(
                MARK_SESSION_ENDING,
                &[
                    &tenant, &realm, &session, &person, &browser, &active, &now, &asking,
                ],
            )
            .await?;
        Ok(!rows.is_empty())
    }

    async fn end_marked_sessions(
        &mut self,
        person: Uuid,
        sessions: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<Vec<Uuid>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, ended) = (SessionState::Active.name(), SessionState::Ended.name());
        let rows = self
            .read_raw(
                END_MARKED_SESSIONS,
                &[&tenant, &realm, &person, &active, &ended, &sessions, &now],
            )
            .await?;
        let mut ended: Vec<Uuid> = rows.iter().map(|row| row.get(0)).collect();
        ended.sort_unstable();
        Ok(ended)
    }

    async fn list_live_browser_sessions(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
        first: u32,
        counted_to: u32,
    ) -> Result<Vec<LiveBrowserSession>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (active, browser) = (SessionState::Active.name(), SessionKind::Browser.name());
        let opened_after = compute_oldest_live_opening(now);
        let (most, first, counted_to) = (i64::from(most), i64::from(first), i64::from(counted_to));
        let rows = self
            .read_raw(
                LIST_LIVE_BROWSER_SESSIONS,
                &[
                    &tenant,
                    &realm,
                    &person,
                    &active,
                    &browser,
                    &opened_after,
                    &now,
                    &most,
                    &first,
                    &counted_to,
                ],
            )
            .await?;
        let mut listed = Vec::with_capacity(rows.len());
        for row in &rows {
            let methods: Vec<String> = row.get(1);
            let counted: i64 = row.get(5);
            listed.push(LiveBrowserSession {
                id: row.get(0),
                // The schema holds the same list: a name unknown here was not written by this binary.
                methods: methods
                    .iter()
                    .map(|name| AuthenticationMethod::parse(name).ok_or(StorageError::Failed))
                    .collect::<Result<_, _>>()?,
                authenticated_at: row.get(2),
                expires_at: row.get(3),
                first_clients: row.get(4),
                clients_counted: u32::try_from(counted).map_err(|_| StorageError::Failed)?,
            });
        }
        Ok(listed)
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

    use std::collections::BTreeSet;
    use std::path::Path;

    use super::{
        END_BROWSER_SESSIONS_PAST, END_EVERY_SESSION_PROVEN_ONLY_BY, END_MARKED_SESSIONS,
        END_SESSIONS, END_SESSIONS_PROVEN_WITH, FIND_SESSION_OF_CLIENT_SID,
        LIST_LIVE_BROWSER_SESSIONS, LOCK_PERSON_SESSIONS, MARK_SESSION_ENDING, READ_SESSION,
        READ_SESSION_SEEN_BY, RECORD_SERVED_CLIENT, RECORD_SERVED_CLIENT_AND_SID,
        SESSION_READ_COLUMNS, SessionKind, compute_oldest_live_opening,
    };
    use crate::stores::login::links::SPEND_SIGN_IN_LINK;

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

    /// What a statement that names the sessions does with a session asked to
    /// end. Each that decides an answer for a session reads its mark in the
    /// statement itself; each that ends or chooses sessions without answering
    /// for them, or dates a factor after them, takes one marked as any other;
    /// each that checks a session again runs in a unit whose read of it read
    /// the mark.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Reading {
        DecidesAnswer,
        EndsOrChooses,
        ChecksAgain,
    }

    /// Every statement out of tests that names the sessions, by file under
    /// `src` and element: the constant, macro or function it is written in.
    const READ_MARKS: &[(&str, &str, Reading)] = {
        use Reading::{ChecksAgain, DecidesAnswer, EndsOrChooses};
        &[
            ("retention.rs", "PURGES", EndsOrChooses),
            (
                "stores/directory/persons.rs",
                "COUNT_EMAIL_ATTEMPT",
                ChecksAgain,
            ),
            (
                "stores/directory/persons.rs",
                "SPEND_EMAIL_CHALLENGE",
                ChecksAgain,
            ),
            (
                "stores/login/authenticators.rs",
                "CONFIRM_TOTP",
                ChecksAgain,
            ),
            ("stores/login/mod.rs", "factor_date", EndsOrChooses),
            (
                "stores/login/sessions.rs",
                "END_BROWSER_SESSIONS_PAST",
                DecidesAnswer,
            ),
            (
                "stores/login/sessions.rs",
                "END_EVERY_SESSION_PROVEN_ONLY_BY",
                EndsOrChooses,
            ),
            (
                "stores/login/sessions.rs",
                "END_MARKED_SESSIONS",
                DecidesAnswer,
            ),
            ("stores/login/sessions.rs", "END_SESSION", EndsOrChooses),
            ("stores/login/sessions.rs", "END_SESSIONS", EndsOrChooses),
            (
                "stores/login/sessions.rs",
                "END_SESSIONS_PROVEN_ONLY_BY",
                EndsOrChooses,
            ),
            (
                "stores/login/sessions.rs",
                "END_SESSIONS_PROVEN_WITH",
                EndsOrChooses,
            ),
            (
                "stores/login/sessions.rs",
                "FIND_SESSION_OF_CLIENT_SID",
                DecidesAnswer,
            ),
            (
                "stores/login/sessions.rs",
                "LIST_LIVE_BROWSER_SESSIONS",
                DecidesAnswer,
            ),
            (
                "stores/login/sessions.rs",
                "MARK_SESSION_ENDING",
                DecidesAnswer,
            ),
            ("stores/login/sessions.rs", "READ_SESSION", DecidesAnswer),
            (
                "stores/login/sessions.rs",
                "READ_SESSION_SEEN_BY",
                DecidesAnswer,
            ),
            (
                "stores/login/sessions.rs",
                "WRITE_SIGN_IN_LINKS_SINCE",
                EndsOrChooses,
            ),
            ("stores/login/sessions.rs", "insert_session", EndsOrChooses),
            ("stores/login/sessions.rs", "served_record", DecidesAnswer),
            (
                "stores/tokens/mod.rs",
                "END_OFFLINE_SESSIONS_OF_CLIENT",
                EndsOrChooses,
            ),
            (
                "stores/tokens/mod.rs",
                "END_OFFLINE_SESSIONS_OF_EVERY_PERSON",
                EndsOrChooses,
            ),
            (
                "stores/tokens/mod.rs",
                "END_OFFLINE_SESSION_OF_FAMILY",
                EndsOrChooses,
            ),
            (
                "stores/tokens/mod.rs",
                "END_OLDEST_OFFLINE_SESSIONS",
                EndsOrChooses,
            ),
            (
                "stores/tokens/mod.rs",
                "REVOKE_FAMILIES_OF_CLIENT",
                EndsOrChooses,
            ),
        ]
    };

    // Inventory of SQL spellings in source, not a parser: quoted identifiers
    // and names assembled across strings or by expansion need manual review.
    fn names_sessions_table(source: &str) -> bool {
        let line = source
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let after_keyword = ["from ", "join ", "update ", "into ", "using ", ", "]
            .iter()
            .any(|keyword| {
                line.match_indices(keyword).any(|(at, _)| {
                    let rest = &line[at + keyword.len()..];
                    let rest = rest.strip_prefix("public.").unwrap_or(rest);
                    rest.strip_prefix("sessions").is_some_and(|after| {
                        !after.starts_with(|next: char| next.is_ascii_alphanumeric() || next == '_')
                    })
                })
            });
        after_keyword || line.contains("sessions::table")
    }

    /// The constant, macro or function a line opens, if it opens one.
    fn name_opened_element(line: &str) -> Option<String> {
        let line = line.trim_start();
        let line = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line);
        let line = line.strip_prefix("async ").unwrap_or(line);
        ["const ", "macro_rules! ", "fn "]
            .iter()
            .find_map(|opener| {
                let rest = line.strip_prefix(opener)?;
                let name: String = rest
                    .chars()
                    .take_while(|next| next.is_ascii_alphanumeric() || *next == '_')
                    .collect();
                Some(name)
            })
    }

    /// Calls `seen` with the file under `root`, the element and the line, for
    /// each line of `directory` out of tests. The module of the schema names
    /// every table and runs nothing.
    fn walk_sources(root: &Path, directory: &Path, seen: &mut impl FnMut(&str, &str, &str)) {
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                if !path.ends_with("schema") {
                    walk_sources(root, &path, seen);
                }
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let file = path.strip_prefix(root).expect("under src");
            let file = file.to_string_lossy().replace('\\', "/");
            let text = std::fs::read_to_string(&path).expect("a source");
            let code = text.split("cfg(test)]").next().unwrap_or_default();
            let mut element = String::new();
            for line in code.lines() {
                if let Some(opened) = name_opened_element(line) {
                    element = opened;
                }
                seen(&file, &element, line);
            }
        }
    }

    fn source_names_sessions(source: &str) -> bool {
        source.contains("sessions::TABLE")
            || source
                .split('"')
                .skip(1)
                .step_by(2)
                .any(names_sessions_table)
    }

    /// The elements of `store/src` whose statements name the sessions.
    fn list_session_statements() -> BTreeSet<(String, String)> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        let mut source = String::new();
        let mut key = (String::new(), String::new());
        walk_sources(&root, &root, &mut |file, element, line| {
            if key.0 != file || key.1 != element {
                if source_names_sessions(&source) {
                    found.insert(key.clone());
                }
                key = (file.to_owned(), element.to_owned());
                source.clear();
            }
            source.push_str(line);
            source.push(' ');
        });
        if source_names_sessions(&source) {
            found.insert(key);
        }
        found
    }

    #[test]
    fn every_statement_that_names_the_sessions_is_classed_by_what_it_does_with_a_mark() {
        let found = list_session_statements();
        let classed: BTreeSet<(String, String)> = READ_MARKS
            .iter()
            .map(|(file, element, _)| ((*file).to_owned(), (*element).to_owned()))
            .collect();

        let unclassed: Vec<_> = found.difference(&classed).collect();
        let gone: Vec<_> = classed.difference(&found).collect();
        assert!(
            unclassed.is_empty(),
            "class these statements: {unclassed:?}"
        );
        assert!(gone.is_empty(), "these statements are gone: {gone:?}");
    }

    /// Each line form a statement names the sessions in is found, and no
    /// other table whose name begins the same.
    #[test]
    fn a_statement_naming_the_sessions_is_found_in_each_form() {
        for named in [
            "FROM sessions AS s",
            "JOIN sessions AS s ON",
            "UPDATE sessions SET state = $5",
            "INSERT INTO sessions VALUES",
            "DELETE FROM public.sessions AS session",
            "FROM public.sessions",
            "sessions::TABLE,",
            "from\n  sessions as s",
            "USING sessions",
            "FROM persons AS p, sessions AS s",
        ] {
            assert!(names_sessions_table(named), "{named}");
        }
        for other in [
            "FROM session_clients",
            "JOIN sessions_open_of_person",
            "INTO session_endings",
            "sessions are ended",
        ] {
            assert!(!names_sessions_table(other), "{other}");
        }
    }

    /// The value of each statement that decides an answer names the marks,
    /// macros expanded; the constants checked are those the source shows
    /// deciding an answer, written alone or on a macro that does.
    #[test]
    fn every_statement_that_decides_an_answer_reads_the_marks() {
        let values = [
            ("END_BROWSER_SESSIONS_PAST", END_BROWSER_SESSIONS_PAST),
            ("END_MARKED_SESSIONS", END_MARKED_SESSIONS),
            ("FIND_SESSION_OF_CLIENT_SID", FIND_SESSION_OF_CLIENT_SID),
            ("LIST_LIVE_BROWSER_SESSIONS", LIST_LIVE_BROWSER_SESSIONS),
            ("MARK_SESSION_ENDING", MARK_SESSION_ENDING),
            ("READ_SESSION", READ_SESSION),
            ("READ_SESSION_SEEN_BY", READ_SESSION_SEEN_BY),
            ("RECORD_SERVED_CLIENT", RECORD_SERVED_CLIENT),
            ("RECORD_SERVED_CLIENT_AND_SID", RECORD_SERVED_CLIENT_AND_SID),
        ];
        let deciding: Vec<&str> = READ_MARKS
            .iter()
            .filter(|(_, _, reading)| *reading == Reading::DecidesAnswer)
            .map(|(_, element, _)| *element)
            .collect();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut expected = BTreeSet::new();
        walk_sources(&root, &root, &mut |_, element, line| {
            let on_macro = deciding
                .iter()
                .any(|named| line.contains(&format!("{named}!(")));
            let constant = element.chars().all(|c| c.is_ascii_uppercase() || c == '_');
            if constant && (deciding.contains(&element) || on_macro) {
                expected.insert(element.to_owned());
            }
        });

        let checked: BTreeSet<String> = values.iter().map(|(name, _)| (*name).to_owned()).collect();
        assert_eq!(checked, expected);
        for (name, value) in values {
            assert!(value.contains("session_endings"), "{name} reads no mark");
        }
    }

    /// The end of the sessions asked to end locks them in the order of
    /// their identifiers: no plan is trusted with it.
    #[test]
    fn the_sessions_asked_to_end_are_locked_in_the_order_of_their_identifiers() {
        let words: Vec<&str> = END_MARKED_SESSIONS.split_whitespace().collect();
        let statement = words.join(" ");
        assert!(
            statement.contains("ORDER BY s.session_id FOR NO KEY UPDATE)"),
            "{statement}"
        );
    }

    /// The removal of the last factor locks the sessions it waits for in the
    /// order `SessionStore` says, `browser` before `offline`: no plan is
    /// trusted with it.
    #[test]
    fn the_sessions_a_removal_waits_for_are_locked_the_browser_ones_first() {
        assert!(SessionKind::Browser.name() < SessionKind::Offline.name());
        let words: Vec<&str> = END_EVERY_SESSION_PROVEN_ONLY_BY
            .split_whitespace()
            .collect();
        let statement = words.join(" ");
        assert!(
            statement.contains("ORDER BY kind, session_id FOR NO KEY UPDATE)"),
            "{statement}"
        );
    }

    #[test]
    fn the_ends_of_what_no_possession_proved_name_the_operator_of_the_system() {
        for statement in [
            super::END_SESSIONS_PROVEN_ONLY_BY,
            super::END_EVERY_SESSION_PROVEN_ONLY_BY,
        ] {
            let told = "methods OPERATOR(pg_catalog.<@) $6::pg_catalog.text[]";
            assert!(statement.contains(told), "{statement}");
            assert_eq!(statement.matches("<@").count(), 1, "{statement}");
        }
    }

    /// The end of the sessions a factor proved waits for none, takes them in
    /// the order of their identifiers, and asks the browser ones alone to
    /// end. The setting up of a factor keeps two of the same guards.
    #[test]
    fn the_sessions_a_factor_proved_are_locked_in_order_and_none_is_waited_for() {
        let words: Vec<&str> = END_SESSIONS_PROVEN_WITH.split_whitespace().collect();
        let statement = words.join(" ");
        for held in [
            "AND state = $4 ORDER BY session_id FOR NO KEY UPDATE SKIP LOCKED)",
            "methods OPERATOR(pg_catalog.&&) $6::pg_catalog.text[]",
            "expires_at > $8",
            "WHERE kind = $7 AND session_id NOT IN (SELECT session_id FROM taken)",
        ] {
            assert!(statement.contains(held), "{held}: {statement}");
        }
        assert_eq!(statement.matches("&&").count(), 1, "{statement}");
        for statement in [END_SESSIONS_PROVEN_WITH, super::END_SESSIONS_PROVEN_ONLY_BY] {
            let words: Vec<&str> = statement.split_whitespace().collect();
            let statement = words.join(" ");
            for held in ["wanted) AND state = $4 ", "taken) ON CONFLICT DO NOTHING) "] {
                assert!(statement.contains(held), "{held}: {statement}");
            }
        }
    }

    /// The end of the sessions a setup left behind waits for them in the
    /// order the removal of the last factor does, and ends none of another realm.
    #[test]
    fn the_sessions_a_setup_left_are_locked_the_browser_ones_first() {
        let statement = END_SESSIONS
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            statement.contains("ORDER BY kind, session_id FOR NO KEY UPDATE)")
                && statement.contains("WHERE session.tenant_id = $1 AND session.realm_id = $2"),
            "{statement}"
        );
    }

    /// The end of the sessions past the most ranks two opened at once by their
    /// identifiers, asks the state of each again as it takes it, and waits for
    /// none.
    #[test]
    fn the_sessions_past_the_most_are_ranked_in_one_order_and_none_is_waited_for() {
        let words: Vec<&str> = END_BROWSER_SESSIONS_PAST.split_whitespace().collect();
        let statement = words.join(" ");
        let ranked = "ORDER BY probed.authenticated_at DESC, probed.session_id DESC)";
        let taken = "ctid = past.ctid AND state = $4 FOR NO KEY UPDATE SKIP LOCKED) AS taken";
        assert!(statement.contains(ranked), "{statement}");
        assert!(statement.contains(taken), "{statement}");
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
    type Scan = (String, String, String, f64);

    /// Every scan of a plan.
    fn list_scans(plan: &Value, scans: &mut Vec<Scan>) {
        if let Some(kind) = plan["Node Type"].as_str()
            && kind.contains("Scan")
        {
            let named = |member: &str| plan[member].as_str().unwrap_or_default().to_owned();
            let count = |member: &str| plan[member].as_f64().unwrap_or_default();
            let each = count("Actual Rows") + count("Rows Removed by Filter");
            scans.push((
                kind.to_owned(),
                named("Relation Name"),
                named("Index Name"),
                each * count("Actual Loops"),
            ));
        }
        for child in plan["Plans"].as_array().into_iter().flatten() {
            list_scans(child, scans);
        }
    }

    /// The tenant, realm and person of the plans, filled by [`fill_person`].
    const PLANNED: (Uuid, Uuid, Uuid) =
        (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));

    /// A realm [`fill_person`] fills alike, once the tables are analyzed.
    const FILLED_AFTER: Uuid = Uuid::from_u128(4);

    /// A person with forty-nine sessions open, three of them asked to end,
    /// each that served twenty clients but two that served 2 000; one opened
    /// just after the oldest a live session can be; two hundred expired and
    /// still active; ten thousand ended, two thousand of them asked to end;
    /// and two thousand other people, with three ended each. The tables are
    /// vacuumed as they are kept. Then the realm `after` is filled alike, and
    /// the index of the open ones made the tallest.
    async fn fill_person(
        database: &TestDatabase,
        now: OffsetDateTime,
        after: Option<Uuid>,
    ) -> tokio_postgres::Client {
        let (tenant, realm, person) = PLANNED;
        let owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        let fill = |realm: Uuid| {
            format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{tenant}', true),
                        set_config('saffui.realm', '{realm}', true);
                 INSERT INTO tenants VALUES ('{tenant}', 'acme', '{now}'::timestamptz) ON CONFLICT DO NOTHING;
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', '{realm}', true, '{now}'::timestamptz);
                 INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                      enabled, created_at, attributes)
                 VALUES ('{tenant}', '{realm}', '{person}', 'ada', false, true, '{now}'::timestamptz, '{{}}');
                 INSERT INTO sessions (tenant_id, realm_id, session_id, person_id, secret_digest,
                                       state, authenticated_at, expires_at, methods, kind)
                 SELECT '{tenant}', '{realm}', uuid_in(lpad(to_hex(g), 32, '0')::cstring),
                        '{person}', '\\x00',
                        CASE WHEN g <= 49 OR g > 10049 THEN 'active' ELSE 'ended' END,
                        CASE WHEN g > 10049 THEN '{now}'::timestamptz - interval '13 hours'
                             WHEN g = 49 THEN '{now}'::timestamptz - interval '12 hours' + interval '10 seconds'
                             ELSE '{now}'::timestamptz - g * interval '100 milliseconds' END,
                        CASE WHEN g > 10049 THEN '{now}'::timestamptz - interval '1 hour'
                             WHEN g = 49 THEN '{now}'::timestamptz + interval '10 seconds'
                             ELSE '{now}'::timestamptz + interval '12 hours' - g * interval '100 milliseconds' END,
                        '{{pwd}}', 'browser'
                 FROM generate_series(1, 10249) AS g;
                 INSERT INTO session_endings
                 SELECT tenant_id, realm_id, session_id FROM sessions
                 WHERE session_id <= '00000000-0000-0000-0000-000000000003'
                    OR session_id BETWEEN '00000000-0000-0000-0000-000000000100'
                                      AND '00000000-0000-0000-0000-0000000008cf';
                 INSERT INTO session_clients
                 SELECT tenant_id, realm_id, session_id, 'client-' || c, '{now}'::timestamptz, expires_at
                 FROM sessions CROSS JOIN generate_series(1, 2000) AS c
                 WHERE session_id IN ('00000000-0000-0000-0000-000000000004',
                                      '00000000-0000-0000-0000-000000000005')
                    OR session_id <= '00000000-0000-0000-0000-000000000031' AND c <= 20;
                 INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified, enabled, created_at, attributes)
                 SELECT '{tenant}', '{realm}', md5('person-' || g)::uuid, 'person-' || g, false, true, '{now}'::timestamptz, '{{}}'
                 FROM generate_series(1, 2000) AS g;
                 INSERT INTO sessions (tenant_id, realm_id, session_id, person_id, secret_digest,
                                       state, authenticated_at, expires_at, methods, kind)
                 SELECT tenant_id, realm_id, md5(person_id::text || g)::uuid, person_id, '\\x00',
                        'ended', '{now}'::timestamptz, '{now}'::timestamptz + interval '12 hours', '{{pwd}}', 'browser'
                 FROM persons CROSS JOIN generate_series(1, 3) AS g WHERE person_id <> '{person}';
                 COMMIT;"
            )
        };
        let analyzed = "VACUUM (ANALYZE) sessions, session_endings, session_clients";
        let taller = "ALTER INDEX sessions_open_of_person SET (fillfactor = 10);
                      REINDEX INDEX sessions_open_of_person";
        // A count of Postgres's own that meets the rebuild may deadlock with it.
        let uncounted = "ALTER TABLE sessions SET (autovacuum_enabled = off)";
        let first = [uncounted.to_owned(), fill(realm), analyzed.to_owned()];
        let second = after.map(|realm| [fill(realm), taller.to_owned()]);
        for batch in first.iter().chain(second.iter().flatten()) {
            owner.batch_execute(batch).await.expect("a realm filled");
        }
        let app = database
            .plan(APP_ROLE)
            .connect_directly()
            .await
            .expect("a connection");
        app.batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);"
        ))
        .await
        .expect("a scope");
        app
    }

    /// Every scan of the plan of `statement`, made for `parameters` and run
    /// with them.
    async fn plan_scans(
        app: &tokio_postgres::Client,
        statement: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Vec<Scan> {
        let explained = format!("EXPLAIN (ANALYZE, FORMAT JSON) {statement}");
        let rows = app.query(&explained, parameters).await.expect("the plan");
        let plan: Value = rows[0].get(0);
        let mut scans = Vec::new();
        list_scans(&plan[0]["Plan"], &mut scans);
        scans
    }

    /// A mark is looked up by its key, never read whole.
    fn assert_marks_found_by_key(scans: &[Scan]) {
        let of_marks: Vec<&Scan> = scans
            .iter()
            .filter(|(_, table, index, _)| {
                table == "session_endings" || index.starts_with("session_endings")
            })
            .collect();
        assert!(!of_marks.is_empty(), "{scans:?}");
        assert!(
            of_marks
                .iter()
                .all(|(kind, _, index, _)| kind != "Seq Scan" && index == "session_endings_pkey"),
            "{scans:?}"
        );
    }

    /// The sessions are found by an index or by where they lie, `most` rows
    /// read at most by each step, however many ended.
    fn assert_open_sessions_read_alone(scans: &[Scan], most: f64) {
        let of_sessions: Vec<&Scan> = scans
            .iter()
            .filter(|(_, table, index, _)| table == "sessions" || index.starts_with("sessions"))
            .collect();
        assert!(!of_sessions.is_empty(), "{scans:?}");
        assert!(
            of_sessions
                .iter()
                .all(|(kind, _, _, rows)| kind != "Seq Scan" && *rows <= most),
            "{scans:?}"
        );
    }

    /// A statement over the sessions of a person, planned for the values given
    /// or for any, gives `told` rows, each step reading `most` at most, all of
    /// it `within` so many pages, whether the statistics tell of the realm or not.
    async fn assert_reads_only_open_sessions(
        app: &tokio_postgres::Client,
        (statement, told, most, within): (&str, f64, f64, u64),
        arguments: &str,
    ) {
        let (tenant, realm, person) = PLANNED;
        for (realm, mode) in [realm, FILLED_AFTER]
            .into_iter()
            .flat_map(|realm| ["force_custom_plan", "force_generic_plan"].map(|mode| (realm, mode)))
        {
            let prepared = format!(
                "SAVEPOINT eviction;
                 SET LOCAL saffui.realm = '{realm}'; SET LOCAL plan_cache_mode = '{mode}';
                 PREPARE eviction AS {statement}"
            );
            app.batch_execute(&prepared).await.expect("a statement");
            let explained = format!(
                "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE eviction (
                     '{tenant}', '{realm}', '{person}', 'active', 'ended', {arguments})"
            );
            let plan = app.query_one(&explained, &[]).await.expect("a plan");
            app.batch_execute("DEALLOCATE eviction; ROLLBACK TO eviction")
                .await
                .expect("a rollback");
            let plan = &plan.get::<_, Value>(0)[0]["Plan"];
            let mut scans = Vec::new();
            list_scans(plan, &mut scans);
            assert_eq!(plan["Actual Rows"].as_f64(), Some(told), "{mode}: {plan}");
            assert_open_sessions_read_alone(&scans, most);
            if statement.contains("FROM session_endings") {
                assert_marks_found_by_key(&scans);
            }
            let pages = ["Shared Hit Blocks", "Shared Read Blocks"].map(|name| plan[name].as_u64());
            let pages: u64 = pages.into_iter().flatten().sum();
            assert!(pages < within, "{realm}, {mode}: {pages} pages: {plan}");
        }
    }

    /// No statistics were ever taken of the people here.
    #[tokio::test]
    async fn the_person_of_a_link_is_found_by_their_key_among_people_never_analyzed() {
        let database = TestDatabase::create(EMBEDDED).await;
        let (now, digest) = (OffsetDateTime::now_utc(), &[0_u8; 32][..]);
        let app = fill_person(&database, now, None).await;
        let (tenant, realm, request) = PLANNED;
        let values: [&(dyn tokio_postgres::types::ToSql + Sync); 5] =
            [&tenant, &realm, &request, &digest, &now];
        let scans = plan_scans(&app, SPEND_SIGN_IN_LINK, &values).await;
        let by_key = scans.iter().any(|(.., index, _)| index == "persons_pkey");
        assert!(by_key, "{scans:?}");
    }

    /// The list reads the open sessions opened since the oldest a live one
    /// can be, a hundred and one at most, and of each three lines and a
    /// hundred and one at most, by the key of the lines alone: the session
    /// opened just after that instant is listed, those asked to end are not.
    /// Each end of several reads the active ones of the person alone, and the
    /// date of a factor their entries in the index and no row, planned for
    /// their values or for any; the read of a session and the record of a
    /// client it served look its mark up by its key.
    #[tokio::test]
    async fn the_statements_over_the_sessions_of_a_person_read_the_open_ones_and_find_marks_by_key()
    {
        let database = TestDatabase::create(EMBEDDED).await;
        let now = time::OffsetDateTime::now_utc();
        let app = fill_person(&database, now, Some(FILLED_AFTER)).await;
        let (tenant, realm, person) = PLANNED;
        let opened_after = compute_oldest_live_opening(now);
        let (most, first, counted_to) = (100_i64, 3_i64, 101_i64);
        let parameters: [&(dyn tokio_postgres::types::ToSql + Sync); 10] = [
            &tenant,
            &realm,
            &person,
            &"active",
            &"browser",
            &opened_after,
            &now,
            &most,
            &first,
            &counted_to,
        ];
        let scans = plan_scans(&app, LIST_LIVE_BROWSER_SESSIONS, &parameters).await;
        let rows = app
            .query(LIST_LIVE_BROWSER_SESSIONS, &parameters)
            .await
            .expect("a list");
        let [marked, second, third, last] = [1, 2, 3, u128::MAX].map(Uuid::from_u128);
        let factor_date = concat!("SELECT $4::text, $5::text, ", factor_date!("$6", "$3"));
        let statements = [
            (END_BROWSER_SESSIONS_PAST, 3.0, 50.0, 400),
            (super::END_SESSIONS_PROVEN_ONLY_BY, 49.0, 249.0, 1_100),
            (END_SESSIONS_PROVEN_WITH, 49.0, 249.0, 1_100),
            (END_EVERY_SESSION_PROVEN_ONLY_BY, 49.0, 249.0, 1_100),
            (END_MARKED_SESSIONS, 3.0, 249.0, 400),
            (END_SESSIONS, 3.0, 249.0, 400),
            (factor_date, 1.0, 0.0, 1_600),
        ];
        let arguments = [
            format!("49, '{now}', 'browser', '{last}', '{opened_after}'"),
            format!("'{{pwd}}', NULL, '{now}', 'browser'"),
            format!("'{{pwd}}', 'browser', '{now}'"),
            format!("'{{pwd}}', '{now}'"),
            format!("'{{{marked}, {second}, {third}}}', '{now}'"),
            format!("'{{{marked}, {second}, {third}}}'"),
            format!("'{now}'"),
        ];
        for (statement, arguments) in statements.into_iter().zip(&arguments) {
            assert_reads_only_open_sessions(&app, statement, arguments).await;
        }
        let read = plan_scans(&app, READ_SESSION, &[&tenant, &realm, &marked]).await;
        let served = plan_scans(
            &app,
            RECORD_SERVED_CLIENT,
            &[&tenant, &realm, &marked, &"portal", &now, &"active"],
        )
        .await;
        assert_marks_found_by_key(&read);
        assert_marks_found_by_key(&served);
        app.batch_execute("ROLLBACK").await.expect("a rollback");

        let listed: Vec<Uuid> = rows.iter().map(|row| row.get(0)).collect();
        assert_eq!(listed.len(), 46, "forty-nine open, three asked to end");
        assert!(
            listed.contains(&Uuid::from_u128(49)),
            "opened just after the oldest"
        );
        let counted: Vec<(Vec<String>, i64)> = rows
            .iter()
            .filter(|row| [Uuid::from_u128(4), Uuid::from_u128(5)].contains(&row.get(0)))
            .map(|row| (row.get(4), row.get(5)))
            .collect();
        let first_three = vec![
            "client-1".to_owned(),
            "client-10".to_owned(),
            "client-100".to_owned(),
        ];
        assert_eq!(
            counted,
            vec![(first_three.clone(), 101), (first_three, 101)]
        );
        for (kind, table, index, read) in &scans {
            if table == "session_clients" || index.starts_with("session_clients") {
                assert_eq!(
                    (kind.as_str(), index.as_str()),
                    ("Index Only Scan", "session_clients_pkey"),
                    "{scans:?}"
                );
                assert!(*read <= 46.0 * 101.0, "{scans:?}");
            }
            if table == "sessions" || index.starts_with("sessions") {
                assert_eq!(index, "sessions_open_of_person", "{scans:?}");
                assert!(*read <= 101.0, "{scans:?}");
            }
        }
        assert_marks_found_by_key(&scans);
    }
}

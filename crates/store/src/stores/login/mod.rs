/// Constant SQL: since when `$person` holds each kind of second factor, a
/// column each: the application, the oldest of the keys, then the recovery
/// codes; and since when they have the password they have.
macro_rules! held_since {
    ($person:literal) => {
        concat!(
            "(SELECT t.confirmed_at FROM totp_authenticators AS t
              WHERE t.tenant_id = $1 AND t.realm_id = $2 AND t.person_id = ",
            $person,
            "),
             (SELECT k.created_at FROM security_keys AS k
              WHERE k.tenant_id = $1 AND k.realm_id = $2 AND k.person_id = ",
            $person,
            " ORDER BY k.created_at LIMIT 1),
             (SELECT r.held_since FROM recovery_codes AS r
              WHERE r.tenant_id = $1 AND r.realm_id = $2 AND r.person_id = ",
            $person,
            "),
             (SELECT c.changed_at FROM password_credentials AS c
              WHERE c.tenant_id = $1 AND c.realm_id = $2 AND c.person_id = ",
            $person,
            ")"
        )
    };
}

/// Constant SQL: the date of a factor `$person` sets up at `$now`. A session
/// opened before `$now` moves nothing and is passed over: the date is past
/// every session of `$person` the realm keeps, whatever its state. They are
/// read in the order of their index by their person, each twice, as
/// `END_BROWSER_SESSIONS_PAST` reads them by their kind.
macro_rules! factor_date {
    ($now:literal, $person:literal) => {
        concat!(
            "greatest(",
            $now,
            "::timestamptz,
                      (SELECT max(late.opened_at) + interval '1 microsecond' FROM (
                           SELECT s.authenticated_at AS opened_at
                           FROM sessions AS s, (VALUES (1), (2)) AS twice
                           WHERE s.tenant_id = $1 AND s.realm_id = $2 AND s.person_id BETWEEN ",
            $person,
            " AND ",
            $person,
            " AND s.authenticated_at >= ",
            $now,
            "::timestamptz
                           ORDER BY s.person_id FETCH FIRST ROW WITH TIES) AS late))"
        )
    };
}

mod authenticators;
mod browsers;
pub(super) mod links;
mod recovery_codes;
pub(super) mod resets;
mod security_keys;
mod sessions;
mod throttle;

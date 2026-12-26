//! The recovery codes of people, a row for each who holds a set, in constant
//! SQL: the statements of the port of authenticators.

/// How many codes are left, and when they were drawn.
pub(super) const READ_RECOVERY_CODES: &str = "
    SELECT pg_catalog.cardinality(digests), drawn_at FROM recovery_codes
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3";

/// The digests `$4`, drawn at `$5`, take the place of every code left. Since
/// when the set is held is written once, with the row.
pub(super) const REPLACE_RECOVERY_CODES: &str = concat!(
    "
    INSERT INTO recovery_codes
        (tenant_id, realm_id, person_id, held_since, drawn_at, digests)
    VALUES ($1, $2, $3, ",
    factor_date!("$5", "$3"),
    ", $5, $4)
    ON CONFLICT (tenant_id, realm_id, person_id) DO UPDATE
        SET drawn_at = EXCLUDED.drawn_at, digests = EXCLUDED.digests"
);

/// Of two uses of one code, the second waits for the row, then reads it again
/// and no longer finds the digest `$4`.
pub(super) const SPEND_RECOVERY_CODE: &str = "
    UPDATE recovery_codes SET digests = pg_catalog.array_remove(digests, $4)
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND $4 = ANY (digests)";

pub(super) const DELETE_RECOVERY_CODES: &str = "
    DELETE FROM recovery_codes
    WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
    RETURNING pg_catalog.cardinality(digests)";

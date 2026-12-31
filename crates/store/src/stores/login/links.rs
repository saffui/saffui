//! The links mailed to sign in, in constant SQL: one statement reads where a
//! request stands, one keeps a link and mails it, one spends it.

use saffui_core::events::MailPurpose;
use saffui_core::oidc::code::{KeptLink, LastLink, LinkCounters, LinkStanding, NewLink, SpentLink};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::stores::directory::read_person_row;
use crate::stores::oidc::read_pending_row;
use crate::work::PgUnitOfWork;

/// The columns [`READ_LINK_STANDING`] reads of the request, ahead of those of
/// its link.
const PENDING_COLUMNS: usize = 18;

/// Constant SQL: the request `$3` unexpired at `$4`, its columns in the order
/// a pending request is read in, its link, since when links sign in to the
/// realm, and what the counters `$5` and `$6` hold since `$7`. An empty name
/// counts nothing, where a null one would be planned as a read of the table.
const READ_LINK_STANDING: &str = "
    SELECT request.browser_digest, request.client_id, request.redirect_uri, request.scopes,
           request.state, request.nonce, request.code_challenge, request.expires_at,
           request.expected_person, request.first_factor_person_id, request.key_proof_state,
           request.key_proof_options, request.consent_prompted, request.consent_session_id,
           request.response_type, request.response_mode, request.claims,
           request.first_factor_password_changed_at,
           link.link_digest IS NULL, link.sends, link.sent_at,
           policy.sign_in_links_since,
           (SELECT COALESCE(sum(failures), 0)::int8 FROM login_failures
            WHERE tenant_id = $1 AND realm_id = $2 AND identifier_digest = $5::bytea
              AND bucket_start >= $7::timestamptz),
           (SELECT COALESCE(sum(failures), 0)::int8 FROM login_failures
            WHERE tenant_id = $1 AND realm_id = $2 AND identifier_digest = $6::bytea
              AND bucket_start >= $7)
    FROM authorization_requests AS request
    LEFT JOIN sign_in_policies AS policy
      ON policy.tenant_id = request.tenant_id AND policy.realm_id = request.realm_id
    LEFT JOIN sign_in_links AS link
      ON link.tenant_id = request.tenant_id AND link.realm_id = request.realm_id
     AND link.request_id = request.request_id
    WHERE request.tenant_id = $1::uuid AND request.realm_id = $2::uuid
      AND request.request_id = $3::uuid AND request.expires_at > $4::timestamptz";

/// Constant SQL: keeps the link `$11` of the request `$3`, sent at `$4`, and
/// writes its mail when it is for somebody, `$10`.
///
/// The request is locked first, against its removal alone: one being taken
/// away is waited for, then found gone, and one that goes further meanwhile
/// waits for nothing. The counter `$5` of the realm grows by `$8`, one or
/// nothing, unless its buckets since `$7` hold `$9` already: it is judged as
/// `RECORD_ATTEMPT_WITHIN` judges one, alike for a link that is mailed and one
/// that is not. The link takes the place of the one before unless that one is
/// spent, was sent after `$14`, or was the `$15`th. The mail is written as the
/// outbox writes any other.
const KEEP_SIGN_IN_LINK: &str = "
    WITH request AS (
        SELECT 1 FROM authorization_requests
        WHERE tenant_id = $1::uuid AND realm_id = $2::uuid AND request_id = $3::uuid
          AND expires_at > $4::timestamptz
          AND first_factor_person_id IS NULL AND consent_session_id IS NULL
        FOR KEY SHARE),
    budget AS (
        INSERT INTO login_failures (tenant_id, realm_id, identifier_digest, bucket_start, failures)
        SELECT $1, $2, $5::bytea, $6::timestamptz, $8::int4 FROM request
        WHERE (SELECT COALESCE(sum(failures), 0) FROM login_failures
               WHERE tenant_id = $1 AND realm_id = $2 AND identifier_digest = $5
                 AND bucket_start >= $7::timestamptz) < $9::int8
        ON CONFLICT (tenant_id, realm_id, identifier_digest, bucket_start)
        DO UPDATE SET failures = login_failures.failures + EXCLUDED.failures
        WHERE login_failures.failures
            + (SELECT COALESCE(sum(earlier.failures), 0) FROM login_failures AS earlier
               WHERE earlier.tenant_id = $1 AND earlier.realm_id = $2
                 AND earlier.identifier_digest = $5
                 AND earlier.bucket_start >= $7 AND earlier.bucket_start < $6) < $9
        RETURNING login_failures.failures
            + (SELECT COALESCE(sum(earlier.failures), 0) FROM login_failures AS earlier
               WHERE earlier.tenant_id = $1 AND earlier.realm_id = $2
                 AND earlier.identifier_digest = $5
                 AND earlier.bucket_start >= $7 AND earlier.bucket_start < $6) AS mailed),
    link AS (
        INSERT INTO sign_in_links (tenant_id, realm_id, request_id, person_id, link_digest,
                                   address_digest, sends, sent_at, expires_at)
        SELECT $1, $2, $3, $10::uuid, $11::bytea, $12::bytea, 1, $4, $13::timestamptz
        FROM budget
        ON CONFLICT (tenant_id, realm_id, request_id) DO UPDATE
        SET person_id = EXCLUDED.person_id, link_digest = EXCLUDED.link_digest,
            address_digest = EXCLUDED.address_digest, sends = sign_in_links.sends + 1,
            sent_at = EXCLUDED.sent_at, expires_at = EXCLUDED.expires_at
        WHERE sign_in_links.link_digest IS NOT NULL
          AND sign_in_links.sent_at <= $14::timestamptz
          AND sign_in_links.sends < $15::int2
        RETURNING person_id),
    mail AS (
        INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                     self_registered, sealed_content, expires_at, deferred,
                                     purpose)
        SELECT $1, $2, $16::uuid, $17::text, NULL, NULL, $18::bytea,
               now() + make_interval(secs => $19::float8), false, $20::text
        FROM link WHERE link.person_id IS NOT NULL)
    SELECT EXISTS (SELECT 1 FROM request), (SELECT mailed::int8 FROM budget),
           EXISTS (SELECT 1 FROM link)";

/// Constant SQL: takes the digest `$4` away from the link of the request
/// `$3`, unexpired at `$5`, and answers what it was kept with and its person
/// as they stand, taken in the order of their key, which leads to its index at
/// nearly every size, even with no statistics. Of two at once, the second waits
/// for the first, then reads the row again and finds no digest.
pub(super) const SPEND_SIGN_IN_LINK: &str = "
    WITH spent AS (
        UPDATE sign_in_links AS link SET link_digest = NULL
        WHERE link.tenant_id = $1::uuid AND link.realm_id = $2::uuid
          AND link.request_id = $3::uuid AND link.link_digest = $4::bytea
          AND link.expires_at > $5::timestamptz
        RETURNING link.person_id, link.address_digest, link.sent_at)
    SELECT person.person_id, person.username, person.email, person.email_verified,
           person.display_name, person.enabled, person.created_at, spent.address_digest,
           spent.sent_at
    FROM spent
    LEFT JOIN LATERAL (
        SELECT * FROM persons
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id >= spent.person_id
        ORDER BY person_id LIMIT 1) AS person ON person.person_id = spent.person_id";

fn read_count(row: &Row, at: usize) -> Result<u32, StorageError> {
    u32::try_from(row.get::<_, i64>(at)).map_err(|_| StorageError::Failed)
}

pub(in crate::stores) async fn read_link_standing(
    work: &mut PgUnitOfWork,
    id: Uuid,
    now: OffsetDateTime,
    counters: Option<&LinkCounters>,
) -> Result<Option<LinkStanding>, StorageError> {
    let (tenant, realm) = work.scope_keys();
    let address = counters.map_or(&[][..], |counters| &counters.address);
    let of_realm = counters.map_or(&[][..], |counters| &counters.realm);
    let since = counters.map_or(now, |counters| counters.window_start);
    let rows = work
        .read_raw(
            READ_LINK_STANDING,
            &[&tenant, &realm, &id, &now, &address, &of_realm, &since],
        )
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let at = PENDING_COLUMNS;
    let link = match (row.get::<_, Option<i16>>(at + 1), row.get(at + 2)) {
        (Some(sends), Some(sent_at)) => Some(LastLink {
            spent: row.get(at),
            sends: u32::try_from(sends).map_err(|_| StorageError::Failed)?,
            sent_at,
        }),
        _ => None,
    };
    Ok(Some(LinkStanding {
        pending: read_pending_row(id, row)?,
        link,
        open_since: row.get(at + 3),
        asked_for_address: read_count(row, at + 4)?,
        mailed_in_realm: read_count(row, at + 5)?,
    }))
}

pub(in crate::stores) async fn keep_sign_in_link(
    work: &mut PgUnitOfWork,
    link: &NewLink,
) -> Result<KeptLink, StorageError> {
    let (tenant, realm) = work.scope_keys();
    let counted = i32::from(link.person.is_some());
    let most_mailed = i64::from(link.most_mailed);
    let most_sends = i16::try_from(link.most_sends).map_err(|_| StorageError::Failed)?;
    let rows = work
        .read_raw(
            KEEP_SIGN_IN_LINK,
            &[
                &tenant,
                &realm,
                &link.request,
                &link.sent_at,
                &link.counter,
                &link.bucket_start,
                &link.window_start,
                &counted,
                &most_mailed,
                &link.person,
                &link.link_digest,
                &link.address_digest,
                &link.expires_at,
                &link.last_sent_by,
                &most_sends,
                &link.mail.id,
                &link.mail.channel.name(),
                &link.mail.sealed_content,
                &link.mail.lifetime.as_seconds_f64(),
                &link.mail.purpose.map(MailPurpose::name),
            ],
        )
        .await?;
    let row = rows.first().ok_or(StorageError::Failed)?;
    if !row.get::<_, bool>(0) {
        return Ok(KeptLink::Gone);
    }
    let Some(mailed) = row.get::<_, Option<i64>>(1) else {
        return Ok(KeptLink::BudgetSpent);
    };
    if !row.get::<_, bool>(2) {
        return Ok(KeptLink::TooSoon);
    }
    let left = u32::try_from(most_mailed - mailed).map_err(|_| StorageError::Failed)?;
    Ok(KeptLink::Kept { budget_left: left })
}

pub(in crate::stores) async fn spend_sign_in_link(
    work: &mut PgUnitOfWork,
    request: Uuid,
    digest: &[u8],
    now: OffsetDateTime,
) -> Result<Option<SpentLink>, StorageError> {
    let (tenant, realm) = work.scope_keys();
    let rows = work
        .read_raw(
            SPEND_SIGN_IN_LINK,
            &[&tenant, &realm, &request, &digest, &now],
        )
        .await?;
    Ok(rows.first().map(|row| SpentLink {
        address_digest: row.get(7),
        sent_at: row.get(8),
        person: row.get::<_, Option<Uuid>>(0).map(|_| read_person_row(row)),
    }))
}

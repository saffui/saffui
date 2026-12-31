//! The links mailed to set a password, in constant SQL: one statement keeps a
//! link and mails it, one reads whose it is, one replaces the password by it.
//! Beside them, the one that writes a password without a link.

use saffui_core::claims::store::MailLocales;
use saffui_core::events::MailPurpose;
use saffui_core::login::store::{NewResetLink, ResetKept, ResetRecipient};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::stores::directory::read_data_key_columns;
use crate::work::PgUnitOfWork;

/// Constant SQL: keeps the link `$9` of the person `$3`, for the password they
/// have, and writes its mail, while `$4` is their verified address and they
/// are enabled, unless the realm was mailed `$8` since `$7`.
///
/// The counter `$5` of the realm grows by one, in its bucket of `$6`, unless
/// its buckets since `$7` hold `$8` already. A link for nobody writes nothing.
/// It answers whether there is somebody, and whether they are mailed. The mail
/// is written as the outbox writes any other.
const KEEP_RESET_LINK: &str = "
    WITH recipient AS (
        SELECT person.person_id, credential.changed_at
        FROM persons AS person
        JOIN password_credentials AS credential
          ON credential.tenant_id = person.tenant_id AND credential.realm_id = person.realm_id
         AND credential.person_id = person.person_id
        WHERE person.tenant_id = $1::uuid AND person.realm_id = $2::uuid
          AND person.person_id = $3::uuid AND person.email = $4::text
          AND person.enabled AND person.email_verified),
    others AS (
        SELECT COALESCE(sum(failures), 0) AS mailed FROM login_failures
        WHERE tenant_id = $1 AND realm_id = $2 AND identifier_digest = $5::bytea
          AND bucket_start >= $7::timestamptz AND bucket_start <> $6::timestamptz),
    budget AS (
        INSERT INTO login_failures (tenant_id, realm_id, identifier_digest, bucket_start, failures)
        SELECT $1, $2, $5, $6, 1 FROM recipient, others
        WHERE others.mailed < $8::int8
        ON CONFLICT (tenant_id, realm_id, identifier_digest, bucket_start)
        DO UPDATE SET failures = login_failures.failures + 1
        WHERE login_failures.failures + (SELECT mailed FROM others) < $8
        RETURNING 1),
    link AS (
        INSERT INTO password_resets (tenant_id, realm_id, token_digest, person_id,
                                     password_changed_at, expires_at)
        SELECT $1, $2, $9::bytea, recipient.person_id, recipient.changed_at, $10::timestamptz
        FROM recipient, budget
        RETURNING 1),
    mail AS (
        INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                     self_registered, sealed_content, expires_at, deferred,
                                     purpose)
        SELECT $1, $2, $11::uuid, $12::text, NULL, NULL, $13::bytea,
               now() + make_interval(secs => $14::float8), false, $15::text
        FROM link)
    SELECT EXISTS (SELECT 1 FROM recipient), EXISTS (SELECT 1 FROM budget)";

/// Constant SQL: whose password the link `$3`, unexpired at `$4`, sets, while
/// it is the one the link was sent for and they are enabled, their address
/// verified; what a mail to them is written and sealed with.
const READ_RESET_LINK: &str = "
    SELECT person.person_id, person.email, person.attributes -> 'locale',
           (SELECT settings -> 'mail_locale' FROM realm_settings
            WHERE tenant_id = $1 AND realm_id = $2),
           data_key.generation, data_key.wrapped
    FROM password_resets AS link
    JOIN password_credentials AS credential
      ON credential.tenant_id = $1 AND credential.realm_id = $2
     AND credential.person_id = link.person_id
     AND credential.changed_at = link.password_changed_at
    JOIN persons AS person
      ON person.tenant_id = $1 AND person.realm_id = $2 AND person.person_id = link.person_id
     AND person.enabled AND person.email_verified
    LEFT JOIN LATERAL (
        SELECT generation, wrapped FROM realm_data_keys
        WHERE tenant_id = $1 AND realm_id = $2
        ORDER BY generation DESC LIMIT 1) AS data_key ON true
    WHERE link.tenant_id = $1 AND link.realm_id = $2 AND link.token_digest = $3
      AND link.expires_at > $4";

/// Constant SQL: the date of a password `$person` is given at `$now`: past
/// every session of theirs the realm keeps, and every link to sign in sent to
/// them, spent or not, whichever node dated it. No index leads from a person
/// to their links: each one the deployment keeps may be read, the person held.
macro_rules! password_date {
    ($now:literal, $person:literal) => {
        concat!(
            "greatest(",
            factor_date!($now, $person),
            ",
                              (SELECT max(sent.sent_at) + interval '1 microsecond'
                               FROM sign_in_links AS sent
                               WHERE sent.tenant_id = $1 AND sent.realm_id = $2
                                 AND sent.person_id = ",
            $person,
            " AND sent.sent_at >= ",
            $now,
            "))"
        )
    };
}

/// Constant SQL: replaces the password of the person `$4` by the hash `$5`,
/// under the terms of `READ_RESET_LINK` for the link `$3` at `$6`, and answers
/// its date, past that of the one before too.
const REPLACE_PASSWORD: &str = concat!(
    "
    UPDATE password_credentials AS credential
    SET phc = $5::text,
        changed_at = greatest(",
    password_date!("$6", "$4"),
    ",
                              credential.changed_at + interval '1 microsecond')
    FROM password_resets AS link, persons AS person
    WHERE link.tenant_id = $1::uuid AND link.realm_id = $2::uuid
      AND link.token_digest = $3::bytea AND link.person_id = $4::uuid
      AND link.expires_at > $6::timestamptz
      AND link.password_changed_at = credential.changed_at
      AND credential.tenant_id = $1 AND credential.realm_id = $2 AND credential.person_id = $4
      AND person.tenant_id = $1 AND person.realm_id = $2 AND person.person_id = $4
      AND person.enabled AND person.email_verified
    RETURNING credential.changed_at"
);

/// Constant SQL: gives the person `$3` the password whose hash is `$4`, at
/// `$5`, whether they have one or none, and answers its date, past that of the
/// one before too.
const WRITE_PASSWORD: &str = concat!(
    "
    INSERT INTO password_credentials AS credential
        (tenant_id, realm_id, person_id, phc, changed_at)
    VALUES ($1::uuid, $2::uuid, $3::uuid, $4::text, ",
    password_date!("$5", "$3"),
    ")
    ON CONFLICT (tenant_id, realm_id, person_id) DO UPDATE
        SET phc = EXCLUDED.phc,
            changed_at = greatest(EXCLUDED.changed_at,
                                  credential.changed_at + interval '1 microsecond')
    RETURNING credential.changed_at"
);

pub(super) async fn keep_reset_link(
    work: &mut PgUnitOfWork,
    link: &NewResetLink,
) -> Result<ResetKept, StorageError> {
    let (tenant, realm) = work.scope_keys();
    let rows = work
        .read_raw(
            KEEP_RESET_LINK,
            &[
                &tenant,
                &realm,
                &link.person,
                &link.address.as_str(),
                &link.counter,
                &link.bucket_start,
                &link.window_start,
                &i64::from(link.most_mailed),
                &link.token_digest,
                &link.expires_at,
                &link.mail.id,
                &link.mail.channel.name(),
                &link.mail.sealed_content,
                &link.mail.lifetime.as_seconds_f64(),
                &link.mail.purpose.map(MailPurpose::name),
            ],
        )
        .await?;
    let row = rows.first().ok_or(StorageError::Failed)?;
    Ok(match (row.get(0), row.get(1)) {
        (false, _) => ResetKept::NobodyMailed,
        (true, false) => ResetKept::BudgetSpent,
        (true, true) => ResetKept::Mailed,
    })
}

pub(super) async fn read_reset_link(
    work: &mut PgUnitOfWork,
    token_digest: &[u8],
    now: OffsetDateTime,
) -> Result<Option<ResetRecipient>, StorageError> {
    let failed = |_| StorageError::Failed;
    let (tenant, realm) = work.scope_keys();
    let rows = work
        .read_raw(READ_RESET_LINK, &[&tenant, &realm, &token_digest, &now])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(ResetRecipient {
        person: row.get(0),
        address: row.try_get::<_, String>(1).map_err(failed)?.into(),
        locales: MailLocales {
            locale: row.try_get(2).map_err(failed)?,
            mail_locale: row.try_get(3).map_err(failed)?,
        },
        data_key: read_data_key_columns(row, 4)?,
    }))
}

pub(super) async fn replace_password(
    work: &mut PgUnitOfWork,
    token_digest: &[u8],
    person: Uuid,
    phc: &str,
    now: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, StorageError> {
    let (tenant, realm) = work.scope_keys();
    let replaced = work
        .read_raw(
            REPLACE_PASSWORD,
            &[&tenant, &realm, &token_digest, &person, &phc, &now],
        )
        .await?;
    Ok(replaced.first().map(|row| row.get(0)))
}

pub(in crate::stores) async fn write_password(
    work: &mut PgUnitOfWork,
    person: Uuid,
    phc: &str,
    now: OffsetDateTime,
) -> Result<OffsetDateTime, StorageError> {
    let (tenant, realm) = work.scope_keys();
    let written = work
        .read_raw(WRITE_PASSWORD, &[&tenant, &realm, &person, &phc, &now])
        .await?;
    let written = written.first().ok_or(StorageError::Failed)?;
    Ok(written.get(0))
}

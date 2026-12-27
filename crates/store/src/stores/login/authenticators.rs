//! The authenticator applications of people, and the secrets that wait in
//! a session for their first code, in constant SQL.

use async_trait::async_trait;
use saffui_core::login::session::{HeldFactors, SessionState};
use saffui_core::login::store::{
    AuthenticatorStore, NewResetLink, PendingTotp, RecoveryCodes, ResetKept, ResetRecipient,
    TotpAuthenticator, TotpConfirmation, TotpStanding,
};
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use super::recovery_codes::{
    DELETE_RECOVERY_CODES, READ_RECOVERY_CODES, REPLACE_RECOVERY_CODES, SPEND_RECOVERY_CODE,
};
use super::resets;
use crate::work::PgUnitOfWork;

/// Constant SQL: removes the secret `$5` that waits in the session `$3` of
/// the person `$4` while the session, hers, is `$8`, and keeps it as her
/// application, confirmed at `$7`, or just after her last session when that
/// is later, with the step `$6`, unless she holds one. Answers whether it
/// waited, and whether it was kept.
const CONFIRM_TOTP: &str = concat!(
    "
    WITH taken AS (
        DELETE FROM totp_enrollments
        WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3 AND person_id = $4
          AND sealed_secret = $5
          AND EXISTS (SELECT 1 FROM sessions AS session
                      WHERE session.tenant_id = $1 AND session.realm_id = $2
                        AND session.session_id = $3 AND session.person_id = $4
                        AND session.state = $8)
        RETURNING created_at),
    kept AS (
        INSERT INTO totp_authenticators
            (tenant_id, realm_id, person_id, sealed_secret, confirmed_at, last_step, created_at)
        SELECT $1, $2, $4, $5, ",
    factor_date!("$7", "$4"),
    ", $6, created_at FROM taken
        ON CONFLICT (tenant_id, realm_id, person_id) DO NOTHING
        RETURNING 1)
    SELECT EXISTS (SELECT 1 FROM taken), EXISTS (SELECT 1 FROM kept)"
);

/// How many codes a row of the recovery codes says are left.
fn read_count(row: &Row) -> Result<u32, StorageError> {
    let left: i32 = row.get(0);
    u32::try_from(left).map_err(|_| StorageError::Failed)
}

#[async_trait]
impl AuthenticatorStore for PgUnitOfWork {
    async fn write_pending_totp(&mut self, pending: &PendingTotp) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // One statement writes the secret of the session, or replaces the one
        // it was shown before. For a person who holds an application it
        // writes nothing.
        let written = self
            .execute_raw(
                "INSERT INTO totp_enrollments
                     (tenant_id, realm_id, session_id, person_id, sealed_secret, created_at)
                 SELECT $1, $2, $3, $4, $5, $6
                 WHERE NOT EXISTS (SELECT 1 FROM totp_authenticators
                                   WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $4
                                     AND confirmed_at IS NOT NULL)
                 ON CONFLICT (tenant_id, realm_id, session_id) DO UPDATE
                     SET sealed_secret = EXCLUDED.sealed_secret,
                         created_at = EXCLUDED.created_at
                     WHERE totp_enrollments.person_id = EXCLUDED.person_id",
                &[
                    &tenant,
                    &realm,
                    &pending.session,
                    &pending.person,
                    &pending.sealed_secret,
                    &pending.created_at,
                ],
            )
            .await?;
        Ok(written == 1)
    }

    async fn read_pending_totp(
        &mut self,
        session: Uuid,
    ) -> Result<Option<PendingTotp>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                "SELECT person_id, sealed_secret, created_at FROM totp_enrollments
                 WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3",
                &[&tenant, &realm, &session],
            )
            .await?;
        Ok(rows.first().map(|row| PendingTotp {
            session,
            person: row.get(0),
            sealed_secret: row.get(1),
            created_at: row.get(2),
        }))
    }

    async fn confirm_totp(
        &mut self,
        judged: &PendingTotp,
        step: i64,
        now: OffsetDateTime,
    ) -> Result<TotpConfirmation, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let active = SessionState::Active.name();
        let rows = self
            .read_raw(
                CONFIRM_TOTP,
                &[
                    &tenant,
                    &realm,
                    &judged.session,
                    &judged.person,
                    &judged.sealed_secret,
                    &step,
                    &now,
                    &active,
                ],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        Ok(match (row.get(0), row.get(1)) {
            (false, _) => TotpConfirmation::NothingWaits,
            (true, true) => TotpConfirmation::Confirmed,
            (true, false) => TotpConfirmation::AlreadyEnrolled,
        })
    }

    async fn read_totp_standing(
        &mut self,
        person: Uuid,
        session: Uuid,
    ) -> Result<TotpStanding, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                "SELECT EXISTS (SELECT 1 FROM totp_authenticators
                                WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
                                  AND confirmed_at IS NOT NULL),
                        EXISTS (SELECT 1 FROM totp_enrollments
                                WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $4)",
                &[&tenant, &realm, &person, &session],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        Ok(TotpStanding {
            enrolled: row.get(0),
            pending: row.get(1),
        })
    }

    async fn read_totp(&mut self, person: Uuid) -> Result<Option<TotpAuthenticator>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                "SELECT sealed_secret, confirmed_at, last_step, created_at
                 FROM totp_authenticators
                 WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3",
                &[&tenant, &realm, &person],
            )
            .await?;
        Ok(rows.first().map(|row| TotpAuthenticator {
            person,
            sealed_secret: row.get(0),
            confirmed_at: row.get(1),
            last_step: row.get(2),
            created_at: row.get(3),
        }))
    }

    async fn accept_totp_step(
        &mut self,
        person: Uuid,
        judged: &[u8],
        step: i64,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // One statement compares the step to the last one and the secret to
        // the one the code was judged against, and records the step. Of two
        // uses of one code, the second waits for the first, then matches no
        // row; a secret replaced meanwhile matches none.
        let accepted = self
            .execute_raw(
                "UPDATE totp_authenticators SET last_step = $4
                 WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
                   AND sealed_secret = $5 AND confirmed_at IS NOT NULL
                   AND (last_step IS NULL OR last_step < $4)",
                &[&tenant, &realm, &person, &step, &judged],
            )
            .await?;
        Ok(accepted == 1)
    }

    async fn delete_totp(&mut self, person: Uuid) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let deleted = self
            .execute_raw(
                "DELETE FROM totp_authenticators
                 WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3",
                &[&tenant, &realm, &person],
            )
            .await?;
        Ok(deleted == 1)
    }

    async fn count_code_attempt(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
    ) -> Result<u32, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // One statement counts and answers. The row stays locked until the
        // unit of work ends: a second attempt of the same person waits for
        // the first to be counted, and each answers a count of its own.
        let rows = self
            .read_raw(
                "INSERT INTO code_attempts (tenant_id, realm_id, person_id, attempts, last_at)
                 VALUES ($1, $2, $3, 1, $4)
                 ON CONFLICT (tenant_id, realm_id, person_id) DO UPDATE SET
                     attempts = least(code_attempts.attempts, 1000000) + 1,
                     last_at = EXCLUDED.last_at
                 RETURNING attempts",
                &[&tenant, &realm, &person, &now],
            )
            .await?;
        let attempts: i32 = rows.first().ok_or(StorageError::Failed)?.get(0);
        u32::try_from(attempts).map_err(|_| StorageError::Failed)
    }

    async fn clear_code_attempts(&mut self, person: Uuid) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.execute_raw(
            "DELETE FROM code_attempts
             WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3",
            &[&tenant, &realm, &person],
        )
        .await
        .map(|_| ())
    }

    async fn clear_code_attempts_below(
        &mut self,
        person: Uuid,
        bound: u32,
    ) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let bound = i32::try_from(bound).map_err(|_| StorageError::Failed)?;
        // One statement compares and forgets: beside an attempt being
        // counted, it waits for the row and compares the count left there.
        self.execute_raw(
            "DELETE FROM code_attempts
             WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3 AND attempts < $4",
            &[&tenant, &realm, &person, &bound],
        )
        .await
        .map(|_| ())
    }

    async fn read_held_factors(&mut self, person: Uuid) -> Result<HeldFactors, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                concat!("SELECT ", held_since!("$3")),
                &[&tenant, &realm, &person],
            )
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        Ok(HeldFactors {
            application_since: row.get(0),
            keys_since: row.get(1),
            recovery_since: row.get(2),
            password_since: row.get(3),
        })
    }

    async fn read_recovery_codes(
        &mut self,
        person: Uuid,
    ) -> Result<Option<RecoveryCodes>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_RECOVERY_CODES, &[&tenant, &realm, &person])
            .await?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(RecoveryCodes {
            left: read_count(row)?,
            drawn_at: row.get(1),
        }))
    }

    async fn replace_recovery_codes(
        &mut self,
        person: Uuid,
        digests: &[Vec<u8>],
        now: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        self.execute_raw(
            REPLACE_RECOVERY_CODES,
            &[&tenant, &realm, &person, &digests, &now],
        )
        .await
        .map(|_| ())
    }

    async fn spend_recovery_code(
        &mut self,
        person: Uuid,
        digest: &[u8],
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let spent = self
            .execute_raw(SPEND_RECOVERY_CODE, &[&tenant, &realm, &person, &digest])
            .await?;
        Ok(spent == 1)
    }

    async fn delete_recovery_codes(&mut self, person: Uuid) -> Result<Option<u32>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(DELETE_RECOVERY_CODES, &[&tenant, &realm, &person])
            .await?;
        rows.first().map(read_count).transpose()
    }

    async fn keep_reset_link(&mut self, link: &NewResetLink) -> Result<ResetKept, StorageError> {
        resets::keep_reset_link(self, link).await
    }

    async fn read_reset_link(
        &mut self,
        token_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<ResetRecipient>, StorageError> {
        resets::read_reset_link(self, token_digest, now).await
    }

    async fn replace_password(
        &mut self,
        token_digest: &[u8],
        person: Uuid,
        phc: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        resets::replace_password(self, token_digest, person, phc, now).await
    }
}

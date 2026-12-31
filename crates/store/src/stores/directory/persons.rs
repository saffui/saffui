use async_trait::async_trait;
use saffui_core::claims::store::MailLocales;
use saffui_core::clients::store::ListWindow;
use saffui_core::directory::Person;
use saffui_core::directory::email::{EmailChallenge, EmailProof};
use saffui_core::directory::store::{
    LinkRecipient, PersonOrder, PersonStore, PersonToTell, StoredPassword,
};
use saffui_core::login::session::SessionState;
use saffui_core::ports::crypto::WrappedDataKey;
use saffui_core::ports::storage::StorageError;
use time::OffsetDateTime;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::query::bind::col;
use crate::query::criteria::Criteria;
use crate::query::ident::Column;
use crate::query::insert::Insert;
use crate::query::list_query::ListQuery;
use crate::query::select::Select;
use crate::query::update::Update;
use crate::schema::{password_credentials, persons};
use crate::stores::login::resets;
use crate::stores::translate_direction;
use crate::work::PgUnitOfWork;

/// What is read of a person, in the order `read_person_row` reads it.
const PERSON: &[Column] = &[
    persons::PERSON_ID,
    persons::USERNAME,
    persons::EMAIL,
    persons::EMAIL_VERIFIED,
    persons::DISPLAY_NAME,
    persons::ENABLED,
    persons::CREATED_AT,
];
const PASSWORD: &[Column] = &[password_credentials::PHC, password_credentials::CHANGED_AT];

/// Constant SQL: whether the account of the person `$3` was open, and `$4`
/// from then on. The row is waited for, then read as its holder left it.
const SET_PERSON_ENABLED: &str = "
    UPDATE persons AS person SET enabled = $4
    FROM (SELECT enabled FROM persons
          WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
          FOR NO KEY UPDATE) AS held
    WHERE person.tenant_id = $1 AND person.realm_id = $2 AND person.person_id = $3
    RETURNING held.enabled";

/// Constant SQL: keeps the challenge of the session `$3` of the person `$4`,
/// or replaces the one the session has, judged on its row as it is locked:
/// unless it was sent after `$9` or is of another person. Of two at once,
/// the second waits for the first, then finds a challenge just sent and
/// writes nothing.
const KEEP_EMAIL_CHALLENGE: &str = "
    INSERT INTO session_email_challenges
        (tenant_id, realm_id, session_id, person_id, address_digest, code_digest, sent_at,
         expires_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
    ON CONFLICT (tenant_id, realm_id, session_id) DO UPDATE
        SET address_digest = EXCLUDED.address_digest,
            code_digest = EXCLUDED.code_digest,
            attempts = 0,
            sent_at = EXCLUDED.sent_at,
            expires_at = EXCLUDED.expires_at
        WHERE session_email_challenges.sent_at <= $9
          AND session_email_challenges.person_id = EXCLUDED.person_id";

/// Constant SQL: counts an attempt at the challenge of the session `$3` of
/// the person `$4`, alive at `$5` with fewer than `$6` counted, while the
/// session, hers, is `$7` and unexpired, and answers what it is judged
/// against. The row stays locked until the unit of work ends: a second
/// attempt waits for the first, then counts from what it left.
const COUNT_EMAIL_ATTEMPT: &str = "
    UPDATE session_email_challenges SET attempts = attempts + 1
    WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3 AND person_id = $4
      AND expires_at > $5 AND attempts < $6
      AND EXISTS (SELECT 1 FROM sessions AS session
                  WHERE session.tenant_id = $1 AND session.realm_id = $2
                    AND session.session_id = $3 AND session.person_id = $4
                    AND session.state = $7 AND session.expires_at > $5)
    RETURNING address_digest, code_digest, attempts";

/// Constant SQL: when the code of the session `$3` was sent.
const READ_EMAIL_CODE_INSTANT: &str = "
    SELECT sent_at FROM session_email_challenges
    WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3";

/// Constant SQL: removes the challenge of the session `$3` of the person
/// `$4` while its code has the digest `$5` and it is alive at `$6`, and the
/// session, hers, is `$7` and unexpired then. Of two that judged one code,
/// the second waits for the first, then finds nothing.
const SPEND_EMAIL_CHALLENGE: &str = "
    DELETE FROM session_email_challenges
    WHERE tenant_id = $1 AND realm_id = $2 AND session_id = $3 AND person_id = $4
      AND code_digest = $5 AND expires_at > $6
      AND EXISTS (SELECT 1 FROM sessions AS session
                  WHERE session.tenant_id = $1 AND session.realm_id = $2
                    AND session.session_id = $3 AND session.person_id = $4
                    AND session.state = $7 AND session.expires_at > $6)";

/// Constant SQL: the person whose address is `$3`, if any, the language of a
/// mail to them, then the one the realm prefers, and the latest data key of
/// the realm, then the columns `$rest`. It answers one row whoever has the
/// address.
macro_rules! recipient_read {
    ($rest:literal) => {
        concat!(
            "
    SELECT person.person_id, person.username, person.email, person.email_verified,
           person.display_name, person.enabled, person.created_at,
           person.attributes -> 'locale',
           (SELECT settings -> 'mail_locale' FROM realm_settings
            WHERE tenant_id = $1 AND realm_id = $2),
           data_key.generation, data_key.wrapped",
            $rest,
            "
    FROM (SELECT 1) AS one
    LEFT JOIN persons AS person
      ON person.tenant_id = $1 AND person.realm_id = $2 AND person.email = $3
    LEFT JOIN LATERAL (
        SELECT generation, wrapped FROM realm_data_keys
        WHERE tenant_id = $1 AND realm_id = $2
        ORDER BY generation DESC LIMIT 1) AS data_key ON true"
        )
    };
}

const READ_LINK_RECIPIENT: &str = recipient_read!("");

/// Constant SQL: as [`READ_LINK_RECIPIENT`], and the unit of work then commits
/// without waiting for the disk. Each statement between this one and that
/// commit ends within 250 ms, whatever it waited for.
const READ_RESET_RECIPIENT: &str = recipient_read!(
    ",
           pg_catalog.set_config('synchronous_commit', 'off', true),
           pg_catalog.set_config('statement_timeout', '250', true)"
);

/// Constant SQL: whom a notice goes to, with the languages a person reads and
/// their realm prefers, the name of the realm and its latest data key. The
/// person is found as `SPEND_TOKEN` finds a token: by their key alone, in a
/// realm no statistics tell of too.
const READ_PERSON_TO_TELL: &str = "
    SELECT person.email, person.email_verified, person.enabled, person.attributes -> 'locale',
           (SELECT settings -> 'mail_locale' FROM realm_settings
            WHERE tenant_id = $1 AND realm_id = $2),
           (SELECT name FROM realms WHERE tenant_id = $1 AND realm_id = $2),
           data_key.generation, data_key.wrapped
    FROM (
        SELECT email, email_verified, enabled, attributes
        FROM persons, (VALUES (1), (2)) AS twice
        WHERE tenant_id = $1 AND realm_id = $2 AND person_id BETWEEN $3 AND $3
        ORDER BY person_id
        LIMIT 1) AS person
    LEFT JOIN LATERAL (
        SELECT generation, wrapped FROM realm_data_keys
        WHERE tenant_id = $1 AND realm_id = $2
        ORDER BY generation DESC LIMIT 1) AS data_key ON true";

/// The latest data key of a realm, read from two columns, the first at `at`.
pub(in crate::stores) fn read_data_key_columns(
    row: &Row,
    at: usize,
) -> Result<Option<WrappedDataKey>, StorageError> {
    let Some(generation) = row.get::<_, Option<i32>>(at) else {
        return Ok(None);
    };
    Ok(Some(WrappedDataKey {
        generation: u32::try_from(generation).map_err(|_| StorageError::Failed)?,
        wrapped: row.get(at + 1),
    }))
}

async fn read_recipient(
    work: &mut PgUnitOfWork,
    statement: &str,
    address: &str,
) -> Result<LinkRecipient, StorageError> {
    let failed = |_| StorageError::Failed;
    let (tenant, realm) = work.scope_keys();
    let rows = work
        .read_raw(statement, &[&tenant, &realm, &address])
        .await?;
    let row = rows.first().ok_or(StorageError::Failed)?;
    Ok(LinkRecipient {
        person: row.get::<_, Option<Uuid>>(0).map(|_| read_person_row(row)),
        locales: MailLocales {
            locale: row.try_get(7).map_err(failed)?,
            mail_locale: row.try_get(8).map_err(failed)?,
        },
        data_key: read_data_key_columns(row, 9)?,
    })
}

/// A person read in the order of [`PERSON`].
pub(in crate::stores) fn read_person_row(row: &Row) -> Person {
    Person {
        id: row.get(0),
        username: row.get(1),
        email: row.get(2),
        email_verified: row.get(3),
        display_name: row.get(4),
        enabled: row.get(5),
        created_at: row.get(6),
    }
}

#[async_trait]
impl PersonStore for PgUnitOfWork {
    async fn insert_person(&mut self, person: &Person) -> Result<(), StorageError> {
        let insert = Insert::into(
            persons::TABLE,
            vec![
                col(persons::PERSON_ID, &person.id),
                col(persons::USERNAME, &person.username),
                col(persons::EMAIL, &person.email),
                col(persons::EMAIL_VERIFIED, &person.email_verified),
                col(persons::DISPLAY_NAME, &person.display_name),
                col(persons::ENABLED, &person.enabled),
                col(persons::CREATED_AT, &person.created_at),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn read_person(&mut self, id: Uuid) -> Result<Option<Person>, StorageError> {
        let select = Select::from(persons::TABLE, PERSON)
            .filter(Criteria::new().where_equal(persons::PERSON_ID, &id))
            .build();
        Ok(self.read_one(&select).await?.as_ref().map(read_person_row))
    }

    async fn read_link_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError> {
        read_recipient(self, READ_LINK_RECIPIENT, address).await
    }

    async fn read_reset_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError> {
        read_recipient(self, READ_RESET_RECIPIENT, address).await
    }

    async fn read_person_to_tell(&mut self, person: Uuid) -> Result<PersonToTell, StorageError> {
        let failed = |_| StorageError::Failed;
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(READ_PERSON_TO_TELL, &[&tenant, &realm, &person])
            .await?;
        let row = rows.first().ok_or(StorageError::Failed)?;
        Ok(PersonToTell {
            address: row.get(0),
            verified: row.get(1),
            enabled: row.get(2),
            locales: MailLocales {
                locale: row.try_get(3).map_err(failed)?,
                mail_locale: row.try_get(4).map_err(failed)?,
            },
            realm: row.get(5),
            data_key: read_data_key_columns(row, 6)?,
        })
    }

    async fn read_person_by_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Person>, StorageError> {
        let select = Select::from(persons::TABLE, PERSON)
            .filter(Criteria::new().where_equal(persons::USERNAME, &username))
            .build();
        Ok(self.read_one(&select).await?.as_ref().map(read_person_row))
    }

    async fn set_person_enabled(
        &mut self,
        person: Uuid,
        enabled: bool,
    ) -> Result<Option<bool>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let written = self
            .read_raw(SET_PERSON_ENABLED, &[&tenant, &realm, &person, &enabled])
            .await?;
        Ok(written.first().map(|row| row.get(0)))
    }

    async fn list_persons(
        &mut self,
        window: ListWindow,
        order: PersonOrder,
    ) -> Result<Vec<Person>, StorageError> {
        // The name is unique in the realm: the order is total.
        let query = match order {
            PersonOrder::Username(direction) => {
                ListQuery::new(window).sorted_by(persons::USERNAME, translate_direction(direction))
            }
        };
        let page = query.select(persons::TABLE, PERSON);
        Ok(self
            .read_all(&page)
            .await?
            .iter()
            .map(read_person_row)
            .collect())
    }

    async fn count_persons_at_most(&mut self, limit: u32) -> Result<u64, StorageError> {
        const COUNT_BOUNDED: &str = "
            SELECT count(*) FROM (
                SELECT 1 FROM persons WHERE tenant_id = $1 AND realm_id = $2 LIMIT $3
            ) AS held";
        let (tenant, realm) = self.scope_keys();
        let counted: i64 = self
            .read_raw(COUNT_BOUNDED, &[&tenant, &realm, &i64::from(limit)])
            .await?
            .first()
            .ok_or(StorageError::Failed)?
            .get(0);
        u64::try_from(counted).map_err(|_| StorageError::Failed)
    }

    async fn count_persons(&mut self) -> Result<u64, StorageError> {
        let total = ListQuery::count(persons::TABLE);
        let counted: i64 = self
            .read_one(&total)
            .await?
            .ok_or(StorageError::Failed)?
            .get(0);
        u64::try_from(counted).map_err(|_| StorageError::Failed)
    }

    async fn insert_password(
        &mut self,
        person: Uuid,
        phc: &str,
        changed_at: OffsetDateTime,
    ) -> Result<(), StorageError> {
        let insert = Insert::into(
            password_credentials::TABLE,
            vec![
                col(password_credentials::PERSON_ID, &person),
                col(password_credentials::PHC, &phc),
                col(password_credentials::CHANGED_AT, &changed_at),
            ],
        )
        .build();
        self.execute(&insert).await.map(|_| ())
    }

    async fn write_password(
        &mut self,
        person: Uuid,
        phc: &str,
        now: OffsetDateTime,
    ) -> Result<OffsetDateTime, StorageError> {
        resets::write_password(self, person, phc, now).await
    }

    async fn read_password(
        &mut self,
        person: Uuid,
    ) -> Result<Option<StoredPassword>, StorageError> {
        let select = Select::from(password_credentials::TABLE, PASSWORD)
            .filter(Criteria::new().where_equal(password_credentials::PERSON_ID, &person))
            .build();
        Ok(self.read_one(&select).await?.map(|row| StoredPassword {
            phc: row.get(0),
            changed_at: row.get(1),
        }))
    }

    async fn replace_email_challenge(
        &mut self,
        challenge: &EmailChallenge,
        sent_until: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let written = self
            .execute_raw(
                KEEP_EMAIL_CHALLENGE,
                &[
                    &tenant,
                    &realm,
                    &challenge.session,
                    &challenge.person,
                    &challenge.address_digest,
                    &challenge.code_digest,
                    &challenge.sent_at,
                    &challenge.expires_at,
                    &sent_until,
                ],
            )
            .await?;
        Ok(written == 1)
    }

    async fn count_email_attempt(
        &mut self,
        session: Uuid,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<Option<EmailProof>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let most = i32::try_from(most).map_err(|_| StorageError::Failed)?;
        let active = SessionState::Active.name();
        let counted = self
            .read_raw(
                COUNT_EMAIL_ATTEMPT,
                &[&tenant, &realm, &session, &person, &now, &most, &active],
            )
            .await?;
        counted
            .first()
            .map(|row| {
                let attempts: i32 = row.get(2);
                Ok(EmailProof {
                    address_digest: row.get(0),
                    code_digest: row.get(1),
                    attempts: u32::try_from(attempts).map_err(|_| StorageError::Failed)?,
                })
            })
            .transpose()
    }

    async fn read_email_code_instant(
        &mut self,
        session: Uuid,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = self
            .read_raw(READ_EMAIL_CODE_INSTANT, &[&tenant, &realm, &session])
            .await?;
        Ok(read.first().map(|row| row.get(0)))
    }

    async fn spend_email_challenge(
        &mut self,
        session: Uuid,
        person: Uuid,
        code_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let active = SessionState::Active.name();
        let spent = self
            .execute_raw(
                SPEND_EMAIL_CHALLENGE,
                &[
                    &tenant,
                    &realm,
                    &session,
                    &person,
                    &code_digest,
                    &now,
                    &active,
                ],
            )
            .await?;
        Ok(spent == 1)
    }

    async fn mark_email_verified(
        &mut self,
        person: Uuid,
        address: &str,
    ) -> Result<bool, StorageError> {
        let unproven = Criteria::new()
            .where_equal(persons::PERSON_ID, &person)
            .where_equal(persons::EMAIL, &address)
            .where_equal(persons::EMAIL_VERIFIED, &false)
            .where_equal(persons::ENABLED, &true);
        let update = Update::table(
            persons::TABLE,
            vec![col(persons::EMAIL_VERIFIED, &true)],
            unproven,
        )
        .build()
        .map_err(|_| StorageError::Failed)?;
        Ok(self.execute(&update).await? == 1)
    }
}

#[cfg(test)]
mod tests {
    use pgcore::APP_ROLE;
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use serde_json::Value;
    use uuid::Uuid;

    use super::READ_PERSON_TO_TELL;

    /// Of sixty thousand people Postgres has not counted, beside a realm of
    /// thirty it has: planned for any values or for these.
    #[tokio::test]
    async fn whom_a_notice_goes_to_is_read_without_another_person_of_a_realm_just_filled() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = database.plan("saffui_owner").connect_directly().await;
        let owner = owner.expect("a connection");
        let [known, tenant, realm] = [1, 2, 3].map(Uuid::from_u128);
        let scope = |realm: Uuid| {
            format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                               set_config('saffui.realm', '{realm}', true);"
            )
        };
        let fill = |realm: Uuid, people: u32| {
            format!(
                "{}
                 INSERT INTO realms VALUES ('{tenant}', '{realm}', 'r{people}', true, now());
                 INSERT INTO persons (tenant_id, realm_id, person_id, username, email_verified,
                                      enabled, created_at)
                     SELECT '{tenant}', '{realm}', md5(n::text)::uuid, n, false, true, now()
                     FROM generate_series(1, {people}) AS n;
                 COMMIT;",
                scope(realm)
            )
        };
        let planted = format!(
            "ALTER TABLE persons SET (autovacuum_enabled = off);
             {} INSERT INTO tenants VALUES ('{tenant}', 'acme', now()); COMMIT;
             {} ANALYZE persons; {}",
            scope(known),
            fill(known, 30),
            fill(realm, 60_000)
        );
        let planted = owner.batch_execute(&planted).await;
        planted.expect("the people of two realms");
        let app = database.plan(APP_ROLE).connect_directly().await;
        let app = app.expect("a connection");
        let prepared = format!("PREPARE telling AS {READ_PERSON_TO_TELL}");
        let prepared = app.batch_execute(&prepared).await;
        prepared.expect("the statement, prepared");
        for mode in ["force_generic_plan", "force_custom_plan"] {
            let begun = format!("{} SET LOCAL plan_cache_mode = {mode}", scope(realm));
            app.batch_execute(&begun).await.expect("a scope");
            let explained = format!(
                "EXPLAIN (ANALYZE, FORMAT JSON)
                 EXECUTE telling ('{tenant}', '{realm}', md5('30000')::uuid)"
            );
            let rows = app.query(&explained, &[]).await.expect("a plan");
            app.batch_execute("ROLLBACK").await.expect("a rollback");
            let plan: Value = rows[0].get(0);
            let (mut nodes, mut read) = (vec![&plan[0]["Plan"]], 0.0);
            while let Some(node) = nodes.pop() {
                nodes.extend(node["Plans"].as_array().into_iter().flatten());
                if node["Relation Name"] == "persons" {
                    let count = |name: &str| node[name].as_f64().unwrap_or_default();
                    let rows = count("Actual Rows") + count("Rows Removed by Filter");
                    read += rows * count("Actual Loops");
                }
            }
            assert!(read > 0.0 && read < 2.0, "{mode}: {plan}");
        }
    }
}

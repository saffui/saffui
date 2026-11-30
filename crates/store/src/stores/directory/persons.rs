use async_trait::async_trait;
use saffui_core::clients::store::ListWindow;
use saffui_core::directory::Person;
use saffui_core::directory::email::{EmailChallenge, EmailProof};
use saffui_core::directory::store::{PersonOrder, PersonStore};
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
const PASSWORD: &[Column] = &[password_credentials::PHC];

fn read_person_row(row: &Row) -> Person {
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

    async fn read_person_by_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Person>, StorageError> {
        let select = Select::from(persons::TABLE, PERSON)
            .filter(Criteria::new().where_equal(persons::USERNAME, &username))
            .build();
        Ok(self.read_one(&select).await?.as_ref().map(read_person_row))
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

    async fn read_password(&mut self, person: Uuid) -> Result<Option<String>, StorageError> {
        let select = Select::from(password_credentials::TABLE, PASSWORD)
            .filter(Criteria::new().where_equal(password_credentials::PERSON_ID, &person))
            .build();
        Ok(self.read_one(&select).await?.map(|row| row.get(0)))
    }

    async fn replace_email_challenge(
        &mut self,
        challenge: &EmailChallenge,
        sent_until: OffsetDateTime,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // One statement writes the challenge or replaces the one there, judged
        // on its row as it is locked: of two at once, the second waits for the
        // first, then finds a challenge just sent and writes nothing.
        let written = self
            .execute_raw(
                "INSERT INTO email_challenges (tenant_id, realm_id, person_id, address_digest,
                                               code_digest, sent_at, expires_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (tenant_id, realm_id, person_id) DO UPDATE
                     SET address_digest = EXCLUDED.address_digest,
                         code_digest = EXCLUDED.code_digest,
                         attempts = 0,
                         sent_at = EXCLUDED.sent_at,
                         expires_at = EXCLUDED.expires_at
                     WHERE email_challenges.sent_at <= $8",
                &[
                    &tenant,
                    &realm,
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
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<Option<EmailProof>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let most = i32::try_from(most).map_err(|_| StorageError::Failed)?;
        // One statement counts and answers, and answers nothing past the bound.
        // The row stays locked until the unit of work ends: a second attempt
        // waits for the first, then counts from what it left.
        let counted = self
            .read_raw(
                "UPDATE email_challenges SET attempts = attempts + 1
                 WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
                   AND expires_at > $4 AND attempts < $5
                 RETURNING address_digest, code_digest, attempts",
                &[&tenant, &realm, &person, &now, &most],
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
        person: Uuid,
    ) -> Result<Option<OffsetDateTime>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let read = self
            .read_raw(
                "SELECT sent_at FROM email_challenges
                 WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3",
                &[&tenant, &realm, &person],
            )
            .await?;
        Ok(read.first().map(|row| row.get(0)))
    }

    async fn spend_email_challenge(
        &mut self,
        person: Uuid,
        code_digest: &[u8],
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // One statement asks and spends: of two that judged one code, the
        // second waits for the first, then finds nothing.
        let spent = self
            .execute_raw(
                "DELETE FROM email_challenges
                 WHERE tenant_id = $1 AND realm_id = $2 AND person_id = $3
                   AND code_digest = $4",
                &[&tenant, &realm, &person, &code_digest],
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
            .where_equal(persons::EMAIL_VERIFIED, &false);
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

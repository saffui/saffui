use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::Person;
use super::email::{EmailChallenge, EmailProof};
use crate::clients::store::{ListDirection, ListWindow};
use crate::ports::storage::StorageError;

/// How a list of people runs: unasked, by username, ascending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonOrder {
    Username(ListDirection),
}

impl Default for PersonOrder {
    fn default() -> Self {
        Self::Username(ListDirection::Ascending)
    }
}

#[async_trait]
pub trait PersonStore {
    /// Fails with `Taken("username")` or `Taken("email")`.
    async fn insert_person(&mut self, person: &Person) -> Result<(), StorageError>;

    async fn read_person(&mut self, id: Uuid) -> Result<Option<Person>, StorageError>;

    async fn read_person_by_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Person>, StorageError>;

    /// The people of the realm in the order asked for, within the window.
    async fn list_persons(
        &mut self,
        window: ListWindow,
        order: PersonOrder,
    ) -> Result<Vec<Person>, StorageError>;

    async fn count_persons(&mut self) -> Result<u64, StorageError>;

    /// Keeps the first password of a person. Nothing replaces it yet.
    async fn insert_password(
        &mut self,
        person: Uuid,
        phc: &str,
        changed_at: OffsetDateTime,
    ) -> Result<(), StorageError>;

    async fn read_password(&mut self, person: Uuid) -> Result<Option<String>, StorageError>;

    /// Keeps a challenge, with no attempt counted, in place of the one its
    /// person had, unless that one was sent after `sent_until`. Answers
    /// whether it was kept. One operation: of two at once, one is.
    async fn replace_email_challenge(
        &mut self,
        challenge: &EmailChallenge,
        sent_until: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Counts an attempt at the challenge of a person and reads what it is
    /// judged against, or nothing when none is alive at `now` or `most` were
    /// counted. One operation: no attempt past `most` is ever judged.
    async fn count_email_attempt(
        &mut self,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<Option<EmailProof>, StorageError>;

    /// When the code a person has now was sent, if they have one. It locks
    /// nothing: whether another may be is judged again where it is kept.
    async fn read_email_code_instant(
        &mut self,
        person: Uuid,
    ) -> Result<Option<OffsetDateTime>, StorageError>;

    /// Spends the challenge of a person, while it is the one whose code has
    /// that digest. Answers whether it was. One operation.
    async fn spend_email_challenge(
        &mut self,
        person: Uuid,
        code_digest: &[u8],
    ) -> Result<bool, StorageError>;

    /// Says the address of a person verified, while it is `address` and is
    /// not said so. Answers whether it was. One operation.
    async fn mark_email_verified(
        &mut self,
        person: Uuid,
        address: &str,
    ) -> Result<bool, StorageError>;
}

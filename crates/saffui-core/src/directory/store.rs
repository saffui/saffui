use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::Person;
use super::email::{EmailChallenge, EmailProof};
use crate::claims::store::MailLocales;
use crate::clients::store::{ListDirection, ListWindow};
use crate::ports::crypto::WrappedDataKey;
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

/// Whom a link to sign in would be mailed to, and what its mail is written
/// and sealed with, read in one go.
#[derive(Debug, PartialEq)]
pub struct LinkRecipient {
    /// Whoever has the address, disabled or unverified too.
    pub person: Option<Person>,
    pub locales: MailLocales,
    /// The latest data key of the realm.
    pub data_key: Option<WrappedDataKey>,
}

#[async_trait]
pub trait PersonStore {
    /// Fails with `Taken("username")` or `Taken("email")`.
    async fn insert_person(&mut self, person: &Person) -> Result<(), StorageError>;

    async fn read_person(&mut self, id: Uuid) -> Result<Option<Person>, StorageError>;

    /// The person whose address is `address`, normalized, with the language
    /// of a mail to them and the key it is sealed under.
    async fn read_link_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError>;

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
    /// Counts at most `limit` rows of the scoped realm.
    async fn count_persons_at_most(&mut self, limit: u32) -> Result<u64, StorageError>;

    /// Keeps the first password of a person. Nothing replaces it yet.
    async fn insert_password(
        &mut self,
        person: Uuid,
        phc: &str,
        changed_at: OffsetDateTime,
    ) -> Result<(), StorageError>;

    async fn read_password(&mut self, person: Uuid) -> Result<Option<String>, StorageError>;

    /// Keeps a challenge in its session, with no attempt counted, in place of
    /// the one the session had, unless that one was sent after `sent_until`
    /// or is of another person. Answers whether it was kept. One operation:
    /// of two at once, one is.
    async fn replace_email_challenge(
        &mut self,
        challenge: &EmailChallenge,
        sent_until: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Counts an attempt at the challenge of a session and reads what it is
    /// judged against, or nothing unless the challenge is of `person`, alive
    /// at `now` with fewer than `most` counted, and the session active and
    /// unexpired then and hers. One operation: no attempt past `most` is ever
    /// judged.
    async fn count_email_attempt(
        &mut self,
        session: Uuid,
        person: Uuid,
        now: OffsetDateTime,
        most: u32,
    ) -> Result<Option<EmailProof>, StorageError>;

    /// When the code a session has now was sent, if it has one. It locks
    /// nothing: whether another may be is judged again where it is kept.
    async fn read_email_code_instant(
        &mut self,
        session: Uuid,
    ) -> Result<Option<OffsetDateTime>, StorageError>;

    /// Spends the challenge of a session, while it is the one of `person`
    /// whose code has that digest, alive at `now`, and the session active and
    /// unexpired then and hers. Answers whether it was. One operation.
    async fn spend_email_challenge(
        &mut self,
        session: Uuid,
        person: Uuid,
        code_digest: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, StorageError>;

    /// Says the address of a person verified, while it is `address` and is
    /// not said so. Answers whether it was. One operation.
    async fn mark_email_verified(
        &mut self,
        person: Uuid,
        address: &str,
    ) -> Result<bool, StorageError>;
}

use std::fmt;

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

/// A person a change of their account is told to, and what its mail is
/// written and sealed with, read in one go.
#[derive(Debug, PartialEq)]
pub struct PersonToTell {
    pub address: Option<String>,
    /// Whether they proved it.
    pub verified: bool,
    pub enabled: bool,
    pub locales: MailLocales,
    /// The name of their realm.
    pub realm: String,
    /// The latest data key of the realm.
    pub data_key: Option<WrappedDataKey>,
}

/// The password of a person, as it is kept.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredPassword {
    pub phc: String,
    /// When it was set, which tells it from any set before or after.
    pub changed_at: OffsetDateTime,
}

// Written by hand: a hash is not to be shown either.
impl fmt::Debug for StoredPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = formatter.debug_struct("StoredPassword");
        shown.field("changed_at", &self.changed_at);
        shown.finish_non_exhaustive()
    }
}

#[async_trait]
pub trait PersonStore {
    /// Fails with `Taken("username")` or `Taken("email")`.
    async fn insert_person(&mut self, person: &Person) -> Result<(), StorageError>;

    async fn read_person(&mut self, id: Uuid) -> Result<Option<Person>, StorageError>;

    /// The person whose address is `address`, normalized, with the language
    /// of a mail to them and the key it is sealed under.
    async fn read_link_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError>;

    /// As [`Self::read_link_recipient`], for a unit of work that runs the same
    /// statements whoever has the address: its commit is set to wait for no disk,
    /// and each statement in between to end within 250 ms, in the same operation.
    async fn read_reset_recipient(&mut self, address: &str) -> Result<LinkRecipient, StorageError>;

    /// The person a change of their account is told to. It locks nothing, and
    /// fails for a person the realm does not have.
    async fn read_person_to_tell(&mut self, person: Uuid) -> Result<PersonToTell, StorageError>;

    async fn read_person_by_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Person>, StorageError>;

    /// Opens or closes the account of a person, taken until the commit even
    /// when that changes nothing. Answers whether it was open, if there is one.
    async fn set_person_enabled(
        &mut self,
        person: Uuid,
        enabled: bool,
    ) -> Result<Option<bool>, StorageError>;

    /// The people of the realm in the order asked for, within the window.
    async fn list_persons(
        &mut self,
        window: ListWindow,
        order: PersonOrder,
    ) -> Result<Vec<Person>, StorageError>;

    async fn count_persons(&mut self) -> Result<u64, StorageError>;
    /// Counts at most `limit` rows of the scoped realm.
    async fn count_persons_at_most(&mut self, limit: u32) -> Result<u64, StorageError>;

    /// Keeps the first password of a person. Whatever replaces it follows
    /// the rule of `AuthenticatorStore::replace_password`.
    async fn insert_password(
        &mut self,
        person: Uuid,
        phc: &str,
        changed_at: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Gives a person another password, or a first one, and answers when it is
    /// dated, by the rule of `AuthenticatorStore::replace_password`. To be
    /// called once [`Self::set_person_enabled`] holds them.
    async fn write_password(
        &mut self,
        person: Uuid,
        phc: &str,
        now: OffsetDateTime,
    ) -> Result<OffsetDateTime, StorageError>;

    async fn read_password(&mut self, person: Uuid)
    -> Result<Option<StoredPassword>, StorageError>;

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

    /// Says the address of a person verified, while it is `address`, is not
    /// said so and their account is open. Answers whether it was. One operation.
    async fn mark_email_verified(
        &mut self,
        person: Uuid,
        address: &str,
    ) -> Result<bool, StorageError>;
}

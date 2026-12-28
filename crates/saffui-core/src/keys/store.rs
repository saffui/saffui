use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{SealedSigningKey, SigningKey};
use crate::ports::crypto::{KeyAlgorithm, WrappedDataKey};
use crate::ports::storage::StorageError;

#[async_trait]
pub trait KeyStore {
    async fn insert_data_key(&mut self, key: &WrappedDataKey) -> Result<(), StorageError>;

    /// The data key of the realm, at its latest generation.
    async fn read_data_key(&mut self) -> Result<Option<WrappedDataKey>, StorageError>;

    /// The data key of the realm, as [`KeyStore::read_data_key`] reads it,
    /// and the sealed secret of its pairwise subjects, in one statement.
    async fn read_data_key_and_subject_secret(
        &mut self,
    ) -> Result<(Option<WrappedDataKey>, Option<Vec<u8>>), StorageError>;

    /// The data keys of the realm at those of `generations` it holds, one
    /// each, in one statement: for the values whose headers name another
    /// generation than the latest read.
    async fn read_data_keys(
        &mut self,
        generations: &[u32],
    ) -> Result<Vec<WrappedDataKey>, StorageError>;

    /// Writes the sealed secret of the realm unless it has one: one written
    /// meanwhile is left as it is, and nothing tells it.
    async fn insert_sealed_subject_secret(
        &mut self,
        sealed: &[u8],
        now: OffsetDateTime,
    ) -> Result<(), StorageError>;

    /// Refused for a second active key of one algorithm.
    async fn insert_signing_key(&mut self, key: &SealedSigningKey) -> Result<(), StorageError>;

    /// The public half of every signing key, oldest first, to administer them.
    /// A realm past [`MAX_SIGNING_KEYS`](super::MAX_SIGNING_KEYS) is a failure.
    async fn list_signing_keys(&mut self) -> Result<Vec<SigningKey<KeyAlgorithm>>, StorageError>;

    /// As [`KeyStore::list_signing_keys`], the keys of tokens alone.
    async fn list_token_keys(&mut self) -> Result<Vec<SigningKey>, StorageError>;

    /// The public half of the key of that `kid`.
    async fn read_signing_key(
        &mut self,
        key_id: &str,
    ) -> Result<Option<SigningKey<KeyAlgorithm>>, StorageError>;

    async fn count_signing_keys(&mut self) -> Result<usize, StorageError>;

    /// The active key of each of `algorithms` the realm has, with its sealed
    /// private half: the one read that carries one, made to sign.
    async fn read_active_keys(
        &mut self,
        algorithms: &[KeyAlgorithm],
    ) -> Result<Vec<SealedSigningKey>, StorageError>;

    /// Takes the keys of the realm until the commit, and returns the latest
    /// generation of its data key: two rotations take turns, and the second
    /// counts what the first kept.
    async fn lock_signing_keys(&mut self) -> Result<Option<WrappedDataKey>, StorageError>;

    /// Retires an active key: it signs nothing more and still verifies.
    /// Answers whether it was active.
    async fn retire_signing_key(&mut self, id: Uuid) -> Result<bool, StorageError>;

    /// Removes a retired key. Answers whether there was one: an active key
    /// is never removed.
    async fn delete_retired_key(&mut self, id: Uuid) -> Result<bool, StorageError>;
}

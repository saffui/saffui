use std::sync::atomic::Ordering;

use async_trait::async_trait;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{HeldReads, MemoryUnitOfWork, State};
use crate::keys::store::KeyStore;
use crate::keys::{KeyStatus, MAX_SIGNING_KEYS, SealedSigningKey, SigningKey};
use crate::ports::crypto::{KeyAlgorithm, WrappedDataKey};
use crate::ports::storage::StorageError;

/// The length of what the database writes `document` as, when it holds
/// strings, objects, arrays and integers, and no float: serde writes no
/// space, and jsonb one after each colon and each comma.
fn measure_jsonb_text(document: &Value) -> usize {
    fn count_spaces(part: &Value) -> usize {
        match part {
            Value::Object(members) => {
                let between = members.len().saturating_sub(1);
                members.len() + between + members.values().map(count_spaces).sum::<usize>()
            }
            Value::Array(items) => {
                let between = items.len().saturating_sub(1);
                between + items.iter().map(count_spaces).sum::<usize>()
            }
            _ => 0,
        }
    }
    document.to_string().len() + count_spaces(document)
}

impl State {
    pub(crate) fn find_latest_data_key(&self, realm: Uuid) -> Option<WrappedDataKey> {
        self.data_keys.get(&realm)?.last().cloned()
    }
}

impl MemoryUnitOfWork {
    fn keep_data_key(&mut self, key: &WrappedDataKey) -> Result<(), StorageError> {
        self.refuse_in_snapshot()?;
        let realm = self.scope.realm().as_uuid();
        // As the primary key does: a generation is written once.
        let newer = self
            .working
            .find_latest_data_key(realm)
            .is_none_or(|known| known.generation < key.generation);
        // As the rules of the table: a bounded length and generation.
        if !newer || key.wrapped.len() > 1_024 || key.generation > 1_000 {
            return Err(StorageError::Failed);
        }
        self.working
            .data_keys
            .entry(realm)
            .or_default()
            .push(key.clone());
        Ok(())
    }

    fn keep_signing_key(&mut self, sealed: &SealedSigningKey) -> Result<(), StorageError> {
        self.refuse_in_snapshot()?;
        let key = &sealed.key;
        // As the rules of the table: a name and two halves of a bounded length.
        if key.key_id.len() > 255
            || sealed.sealed_private_key.len() > 16_384
            || measure_jsonb_text(&key.public_jwk) > 16_384
        {
            return Err(StorageError::Failed);
        }
        let keys = self
            .working
            .signing_keys
            .entry(self.scope.realm().as_uuid())
            .or_default();
        // As the schema does: one active key per algorithm.
        let active = |known: &SigningKey<KeyAlgorithm>| {
            key.status == KeyStatus::Active
                && known.status == KeyStatus::Active
                && known.algorithm == key.algorithm
        };
        if keys.iter().any(|known| {
            known.key.id == key.id || known.key.key_id == key.key_id || active(&known.key)
        }) {
            return Err(StorageError::Failed);
        }
        keys.push(sealed.clone());
        Ok(())
    }

    fn held_keys(&self) -> &[SealedSigningKey] {
        self.working
            .signing_keys
            .get(&self.scope.realm().as_uuid())
            .map_or(&[], Vec::as_slice)
    }

    fn retire_kept_key(&mut self, id: Uuid) -> Result<bool, StorageError> {
        self.refuse_in_snapshot()?;
        let realm = self.scope.realm().as_uuid();
        let active = self.working.signing_keys.get_mut(&realm).and_then(|keys| {
            keys.iter_mut()
                .find(|sealed| sealed.key.id == id && sealed.key.status == KeyStatus::Active)
        });
        let Some(sealed) = active else {
            return Ok(false);
        };
        sealed.key.status = KeyStatus::Retired;
        Ok(true)
    }

    fn delete_kept_key(&mut self, id: Uuid) -> Result<bool, StorageError> {
        self.refuse_in_snapshot()?;
        let realm = self.scope.realm().as_uuid();
        let Some(keys) = self.working.signing_keys.get_mut(&realm) else {
            return Ok(false);
        };
        let before = keys.len();
        keys.retain(|sealed| !(sealed.key.id == id && sealed.key.status == KeyStatus::Retired));
        Ok(keys.len() < before)
    }
}

#[async_trait]
impl KeyStore for MemoryUnitOfWork {
    async fn insert_data_key(&mut self, key: &WrappedDataKey) -> Result<(), StorageError> {
        let outcome = self.keep_data_key(key);
        self.record_refusal(outcome)
    }

    async fn read_data_key(&mut self) -> Result<Option<WrappedDataKey>, StorageError> {
        self.reads.data_keys.fetch_add(1, Ordering::Relaxed);
        let realm = self.scope.realm().as_uuid();
        Ok(self.working.find_latest_data_key(realm))
    }

    async fn read_data_key_and_subject_secret(
        &mut self,
    ) -> Result<(Option<WrappedDataKey>, Option<Vec<u8>>), StorageError> {
        self.reads.data_keys.fetch_add(1, Ordering::Relaxed);
        let realm = self.scope.realm().as_uuid();
        Ok((
            self.working.find_latest_data_key(realm),
            self.working.subject_secrets.get(&realm).cloned(),
        ))
    }

    async fn read_data_keys(
        &mut self,
        generations: &[u32],
    ) -> Result<Vec<WrappedDataKey>, StorageError> {
        self.reads.data_keys.fetch_add(1, Ordering::Relaxed);
        let held = self.working.data_keys.get(&self.scope.realm().as_uuid());
        let asked = |key: &&WrappedDataKey| generations.contains(&key.generation);
        Ok(held.into_iter().flatten().filter(asked).cloned().collect())
    }

    async fn insert_sealed_subject_secret(
        &mut self,
        sealed: &[u8],
        _: OffsetDateTime,
    ) -> Result<(), StorageError> {
        self.reads.subject_secrets.fetch_add(1, Ordering::Relaxed);
        self.refuse_in_snapshot()?;
        // As the schema bounds it.
        if sealed.len() > 256 {
            return self.record_refusal(Err(StorageError::Failed));
        }
        let realm = self.scope.realm().as_uuid();
        self.working
            .subject_secrets
            .entry(realm)
            .or_insert_with(|| sealed.to_vec());
        Ok(())
    }

    async fn insert_signing_key(&mut self, key: &SealedSigningKey) -> Result<(), StorageError> {
        let outcome = self.keep_signing_key(key);
        self.record_refusal(outcome)
    }

    async fn list_signing_keys(&mut self) -> Result<Vec<SigningKey<KeyAlgorithm>>, StorageError> {
        self.reads.signing_keys.fetch_add(1, Ordering::Relaxed);
        HeldReads::wait_while(&self.held_reads, |reads| reads.keys).await;
        let panic = super::lock(&self.held_reads).panic;
        assert!(!panic, "a read of signing keys panicked");
        let held = self.held_keys();
        if held.len() > MAX_SIGNING_KEYS {
            return Err(StorageError::Failed);
        }
        Ok(held.iter().map(|sealed| sealed.key.clone()).collect())
    }

    async fn list_token_keys(&mut self) -> Result<Vec<SigningKey>, StorageError> {
        let held = self.list_signing_keys().await?.into_iter();
        Ok(held.filter_map(SigningKey::into_token_key).collect())
    }

    async fn read_signing_key(
        &mut self,
        key_id: &str,
    ) -> Result<Option<SigningKey<KeyAlgorithm>>, StorageError> {
        Ok(self
            .held_keys()
            .iter()
            .find(|sealed| sealed.key.key_id == key_id)
            .map(|sealed| sealed.key.clone()))
    }

    async fn count_signing_keys(&mut self) -> Result<usize, StorageError> {
        Ok(self.held_keys().len())
    }

    async fn read_active_keys(
        &mut self,
        algorithms: &[KeyAlgorithm],
    ) -> Result<Vec<SealedSigningKey>, StorageError> {
        let active: Vec<SealedSigningKey> = self
            .held_keys()
            .iter()
            .filter(|sealed| {
                sealed.key.status == KeyStatus::Active && algorithms.contains(&sealed.key.algorithm)
            })
            .cloned()
            .collect();
        self.reads
            .private_keys
            .fetch_add(active.len(), Ordering::Relaxed);
        Ok(active)
    }

    async fn lock_signing_keys(&mut self) -> Result<Option<WrappedDataKey>, StorageError> {
        // A unit of work of the double sees no other until it commits.
        self.refuse_in_snapshot()?;
        let realm = self.scope.realm().as_uuid();
        Ok(self.working.find_latest_data_key(realm))
    }

    async fn retire_signing_key(&mut self, id: Uuid) -> Result<bool, StorageError> {
        let outcome = self.retire_kept_key(id);
        self.record_refusal(outcome)
    }

    async fn delete_retired_key(&mut self, id: Uuid) -> Result<bool, StorageError> {
        let outcome = self.delete_kept_key(id);
        self.record_refusal(outcome)
    }
}

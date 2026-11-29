use std::sync::atomic::Ordering;

use async_trait::async_trait;
use uuid::Uuid;

use super::MemoryUnitOfWork;
use crate::clients::store::ListWindow;
use crate::consent::store::ConsentStore;
use crate::consent::{Allowance, Consent, ConsentHold, ConsentTerms, ListedConsent};
use crate::ports::storage::StorageError;

fn read_allowance(held: &Consent) -> Allowance {
    Allowance {
        scopes: held.scopes.clone(),
        claims: held.claims.clone(),
    }
}

/// Adds after `kept`, in their order, those of `asked` it does not hold yet.
fn add_missing(kept: &mut Vec<String>, asked: &[String]) {
    let before = kept.clone();
    kept.extend(asked.iter().filter(|name| !before.contains(name)).cloned());
}

impl MemoryUnitOfWork {
    fn key_consent(&self, person: Uuid, client_id: &str) -> (Uuid, Uuid, String) {
        (self.scope.realm().as_uuid(), person, client_id.to_owned())
    }

    /// The consent of a person to a client, counted as one statement.
    fn find_consent(&self, person: Uuid, client_id: &str) -> Option<&Consent> {
        self.reads.consents.fetch_add(1, Ordering::Relaxed);
        self.working
            .consents
            .get(&self.key_consent(person, client_id))
    }

    /// The consents of a person with the names of their clients, by client,
    /// byte for byte: as a database made under C orders them, as the tests' is.
    fn read_listed_consents(&self, person: Uuid) -> Vec<ListedConsent> {
        let realm = self.scope.realm().as_uuid();
        let clients = self
            .working
            .clients
            .get(&realm)
            .map_or(&[][..], Vec::as_slice);
        self.working
            .consents
            .iter()
            .filter(|((of_realm, of_person, _), _)| *of_realm == realm && *of_person == person)
            .filter_map(|((.., client_id), consent)| {
                let client = clients.iter().find(|known| known.client_id == *client_id)?;
                Some(ListedConsent {
                    consent: consent.clone(),
                    client_name: client.name.clone(),
                })
            })
            .collect()
    }
}

#[async_trait]
impl ConsentStore for MemoryUnitOfWork {
    async fn read_consent(
        &mut self,
        person: Uuid,
        client_id: &str,
    ) -> Result<Option<Consent>, StorageError> {
        Ok(self.find_consent(person, client_id).cloned())
    }

    async fn hold_consent(
        &mut self,
        person: Uuid,
        client_id: &str,
        _hold: ConsentHold,
    ) -> Result<Option<Allowance>, StorageError> {
        // As a read-only transaction refuses a lock. The double serializes
        // nothing, whatever the hold: what is held is what is read.
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        Ok(self.find_consent(person, client_id).map(read_allowance))
    }

    async fn read_consent_terms(
        &mut self,
        person: Uuid,
        client_id: &str,
    ) -> Result<Option<ConsentTerms>, StorageError> {
        let allowed = self.find_consent(person, client_id).map(read_allowance);
        let realm = self.scope.realm().as_uuid();
        Ok(self
            .working
            .clients
            .get(&realm)
            .and_then(|clients| clients.iter().find(|client| client.client_id == client_id))
            .map(|client| ConsentTerms {
                requires_consent: client.requires_consent,
                allowed,
                client_scopes: client.scopes.clone(),
            }))
    }

    async fn add_consent(&mut self, consent: &Consent) -> Result<Allowance, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let key = self.key_consent(consent.person, &consent.client_id);
        let kept = self.working.consents.entry(key).or_insert_with(|| Consent {
            scopes: Vec::new(),
            claims: Vec::new(),
            ..consent.clone()
        });
        // As the statement does: what is added is compared to what was kept before.
        add_missing(&mut kept.scopes, &consent.scopes);
        add_missing(&mut kept.claims, &consent.claims);
        kept.granted_at = consent.granted_at;
        Ok(read_allowance(kept))
    }

    async fn list_consents(
        &mut self,
        person: Uuid,
        window: ListWindow,
    ) -> Result<Vec<ListedConsent>, StorageError> {
        self.reads.pages.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .read_listed_consents(person)
            .into_iter()
            .skip(usize::try_from(window.first).unwrap_or(usize::MAX))
            .take(usize::try_from(window.max).unwrap_or(usize::MAX))
            .collect())
    }

    async fn count_consents(&mut self, person: Uuid) -> Result<u64, StorageError> {
        u64::try_from(self.read_listed_consents(person).len()).map_err(|_| StorageError::Failed)
    }

    async fn delete_consent(
        &mut self,
        person: Uuid,
        client_id: &str,
    ) -> Result<bool, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let key = self.key_consent(person, client_id);
        Ok(self.working.consents.remove(&key).is_some())
    }

    async fn delete_consents_of_client(&mut self, client_id: &str) -> Result<u64, StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let realm = self.scope.realm().as_uuid();
        let before = self.working.consents.len();
        self.working
            .consents
            .retain(|(of, _, client), _| *of != realm || client != client_id);
        u64::try_from(before - self.working.consents.len()).map_err(|_| StorageError::Failed)
    }
}

//! Clients that publish documents, for the tests: what each address answers,
//! each read in its order, and the units of work alive as it was read. A
//! body longer than its kind reads is too long, as the adapter says it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;

use super::memory::MemoryStorage;
use crate::ports::documents::{ApartWork, ClientDocuments, DocumentFailure, DocumentRequest};

type Act = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub struct PublishingClients {
    published: Mutex<HashMap<String, Result<Vec<u8>, DocumentFailure>>>,
    read: Mutex<Vec<(String, usize)>>,
    watched: Option<Arc<MemoryStorage>>,
    before_read: Mutex<Option<Act>>,
}

impl PublishingClients {
    /// Clients that count the units of work `storage` has alive at each read.
    #[must_use]
    pub fn watching(storage: Arc<MemoryStorage>) -> Self {
        Self {
            watched: Some(storage),
            ..Self::default()
        }
    }

    /// Has `url` answer `answer` from now on.
    pub fn publish(&self, url: &str, answer: Result<Vec<u8>, DocumentFailure>) {
        lock(&self.published).insert(url.to_owned(), answer);
    }

    /// Runs `act` as the next read begins, as a hand elsewhere would.
    pub fn act_before_next_read(&self, act: impl FnOnce() + Send + 'static) {
        *lock(&self.before_read) = Some(Box::new(act));
    }

    /// Every address read, in order, with the units of work then alive.
    #[must_use]
    pub fn list_read(&self) -> Vec<(String, usize)> {
        lock(&self.read).clone()
    }
}

fn lock<T>(held: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

#[async_trait]
impl ClientDocuments for PublishingClients {
    async fn read_document(&self, request: DocumentRequest) -> Result<Vec<u8>, DocumentFailure> {
        let url = String::from_utf8_lossy(request.url().expose()).into_owned();
        let live = self
            .watched
            .as_ref()
            .map_or(0, |storage| storage.count_live_units_of_work());
        lock(&self.read).push((url.clone(), live));
        if let Some(act) = lock(&self.before_read).take() {
            act();
        }
        let answer = lock(&self.published)
            .get(&url)
            .cloned()
            .unwrap_or(Err(DocumentFailure::Status(404)))?;
        let longest = usize::try_from(request.kind().most_bytes()).unwrap_or(usize::MAX);
        if answer.len() > longest {
            return Err(DocumentFailure::TooLong);
        }
        Ok(answer)
    }

    /// In line, unlike the port: a caller that gives up stops the work.
    async fn run_apart(&self, work: ApartWork) {
        work.await;
    }
}

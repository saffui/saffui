use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{MemoryStorage, MemoryUnitOfWork, lock};
use crate::events::OutboxMessage;
use crate::events::relay::{
    Claim, Claimed, ClaimedMessage, ExpiredMessage, Relay, Settled, Settlement,
};
use crate::events::store::OutboxStore;
use crate::ports::clock::Clock;
use crate::ports::crypto::WrappedDataKey;
use crate::ports::storage::StorageError;
use crate::testkit::clock::FixedClock;

/// A message as the double keeps it, with the claim that holds it.
#[derive(Clone)]
pub(crate) struct KeptMessage {
    pub(crate) tenant: Uuid,
    pub(crate) realm: Uuid,
    pub(crate) message: OutboxMessage,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) next_attempt_at: OffsetDateTime,
    pub(crate) expires_at: OffsetDateTime,
    pub(crate) attempts: u32,
    /// Until when, and under which token.
    pub(crate) claim: Option<(OffsetDateTime, Uuid)>,
}

impl KeptMessage {
    fn is_held(&self, now: OffsetDateTime) -> bool {
        self.claim.is_some_and(|(until, _)| until > now)
    }
}

/// Read at the precision a database keeps an instant at.
pub(super) fn read_clock(clock: &FixedClock) -> OffsetDateTime {
    let now = clock.now();
    now.replace_nanosecond(now.microsecond() * 1_000)
        .unwrap_or(now)
}

#[async_trait]
impl OutboxStore for MemoryUnitOfWork {
    async fn insert_outbox_message(&mut self, message: &OutboxMessage) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let now = read_clock(&self.clock);
        self.working.outbox.push(KeptMessage {
            tenant: self.scope.tenant().as_uuid(),
            realm: self.scope.realm().as_uuid(),
            message: message.clone(),
            created_at: now,
            next_attempt_at: now,
            expires_at: now + message.lifetime,
            attempts: 0,
            claim: None,
        });
        Ok(())
    }
}

/// The relay works on what committed: the state the units of work share.
#[async_trait]
impl Relay for MemoryStorage {
    async fn claim_message(&self, claim: &Claim) -> Result<Claimed, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let due = state
            .outbox
            .iter_mut()
            .filter(|kept| {
                kept.next_attempt_at <= now
                    && kept.expires_at > now
                    && !kept.is_held(now)
                    && !claim.passed_over.contains(&kept.realm)
            })
            .min_by_key(|kept| kept.next_attempt_at);
        Ok(due.map_or(Claimed::Nothing, |kept| {
            kept.attempts += 1;
            kept.claim = Some((now + claim.held_for, claim.token));
            Claimed::Message(ClaimedMessage {
                tenant: kept.tenant,
                realm: kept.realm,
                id: kept.message.id,
                token: claim.token,
                sealed_content: kept.message.sealed_content.clone(),
                attempts: kept.attempts,
                created_at: kept.created_at,
            })
        }))
    }

    async fn settle_message(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
    ) -> Result<Settled, StorageError> {
        self.check_reachable()?;
        let mut state = lock(&self.state);
        let held = state.outbox.iter().position(|kept| {
            kept.tenant == claimed.tenant
                && kept.realm == claimed.realm
                && kept.message.id == claimed.id
                && kept.claim.is_some_and(|(_, token)| token == claimed.token)
        });
        let Some(held) = held else {
            return Ok(Settled::ClaimLost);
        };
        match settlement {
            Settlement::Removed => {
                state.outbox.remove(held);
            }
            Settlement::Delayed { wait } => {
                let next_attempt_at = read_clock(&self.clock) + wait;
                if next_attempt_at >= state.outbox[held].expires_at {
                    state.outbox.remove(held);
                    return Ok(Settled::NoTimeLeft);
                }
                let kept = &mut state.outbox[held];
                kept.next_attempt_at = next_attempt_at;
                kept.claim = None;
            }
            Settlement::Returned => {
                // Due at once, and behind what already was.
                let mut kept = state.outbox.remove(held);
                kept.next_attempt_at = read_clock(&self.clock);
                kept.claim = None;
                kept.attempts = kept.attempts.saturating_sub(1);
                state.outbox.push(kept);
            }
        }
        Ok(Settled::Written)
    }

    async fn remove_expired_messages(
        &self,
        most: u32,
    ) -> Result<Vec<ExpiredMessage>, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        let mut expired = Vec::new();
        lock(&self.state).outbox.retain(|kept| {
            let goes = kept.expires_at <= now && !kept.is_held(now) && expired.len() < most;
            if goes {
                expired.push(ExpiredMessage {
                    realm: kept.realm,
                    id: kept.message.id,
                });
            }
            !goes
        });
        Ok(expired)
    }

    async fn read_data_key(
        &self,
        _tenant: Uuid,
        realm: Uuid,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        self.check_reachable()?;
        Ok(lock(&self.state).data_keys.get(&realm).cloned())
    }
}

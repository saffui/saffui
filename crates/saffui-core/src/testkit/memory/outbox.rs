use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{MemoryStorage, MemoryUnitOfWork, lock};
use crate::events::backchannel::{
    CatchUpClient, CatchUpRoom, ClaimedNotice, DeferringRealm, NoticeChoice, NoticeClaim,
    NoticeClaimed, NoticeClient, NoticeRelay,
};
use crate::events::relay::{
    Claim, Claimed, ClaimedMessage, ExpiredMessage, Relay, Settled, Settlement, Share,
};
use crate::events::store::OutboxStore;
use crate::events::{Channel, MailPurpose, NoticeSource, OutboxMessage};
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

    fn share(&self) -> Share {
        match self.message.purpose {
            Some(MailPurpose::SecurityNotice) => Share::Notices,
            _ => Share::Codes,
        }
    }

    fn claim(&mut self, claim: &Claim, now: OffsetDateTime) -> Claimed {
        self.attempts += 1;
        self.claim = Some((now + claim.held_for, claim.token));
        Claimed::Message(ClaimedMessage {
            tenant: self.tenant,
            realm: self.realm,
            id: self.message.id,
            token: claim.token,
            sealed_content: self.message.sealed_content.clone(),
            attempts: self.attempts,
            created_at: self.created_at,
        })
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
    async fn insert_outbox_messages(
        &mut self,
        messages: &[OutboxMessage],
    ) -> Result<(), StorageError> {
        let outcome = self.refuse_in_snapshot();
        self.record_refusal(outcome)?;
        let now = read_clock(&self.clock);
        let (tenant, realm) = (self.scope.tenant().as_uuid(), self.scope.realm().as_uuid());
        for message in messages {
            self.working.outbox.push(KeptMessage {
                tenant,
                realm,
                message: message.clone(),
                created_at: now,
                next_attempt_at: now,
                expires_at: now + message.lifetime,
                attempts: 0,
                claim: None,
            });
        }
        Ok(())
    }
}

impl MemoryStorage {
    /// The messages of `channel` the outbox holds once committed, the oldest
    /// first, each with when it expires.
    #[must_use]
    pub fn list_outbox(&self, channel: Channel) -> Vec<(OutboxMessage, OffsetDateTime)> {
        lock(&self.state)
            .outbox
            .iter()
            .filter(|kept| kept.message.channel == channel)
            .map(|kept| (kept.message.clone(), kept.expires_at))
            .collect()
    }

    /// Claims the row of `channel` that `fits` and nobody holds, those that
    /// go `first` before the others, then the one due longest.
    fn claim_row(
        &self,
        claim: &Claim,
        channel: Channel,
        fits: impl Fn(&KeptMessage, OffsetDateTime) -> bool,
        first: impl Fn(&KeptMessage) -> bool,
    ) -> Result<Claimed, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let mut state = lock(&self.state);
        let due = state
            .outbox
            .iter_mut()
            .filter(|kept| {
                kept.message.channel == channel
                    && kept.next_attempt_at <= now
                    && fits(kept, now)
                    && !kept.is_held(now)
                    && !claim.passed_over.contains(&kept.realm)
            })
            .min_by_key(|kept| (!first(kept), kept.next_attempt_at));
        Ok(due.map_or(Claimed::Nothing, |kept| kept.claim(claim, now)))
    }

    /// Settles a claimed row held under its token. One to wait goes instead
    /// when `fits` says it would not be claimed again.
    fn settle_row(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
        fits: impl Fn(OffsetDateTime, OffsetDateTime) -> bool,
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
                if !fits(next_attempt_at, state.outbox[held].expires_at) {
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

    /// Removes the rows of `channel` that nobody holds and that expire within
    /// `left` from now, or expired.
    fn remove_rows_ending_by(
        &self,
        channel: Channel,
        most: u32,
        left: Duration,
    ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError> {
        self.check_reachable()?;
        let now = read_clock(&self.clock);
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        let mut expired = Vec::new();
        lock(&self.state).outbox.retain(|kept| {
            let ends = if left.is_zero() {
                kept.expires_at <= now
            } else {
                kept.expires_at < now + left
            };
            let goes = kept.message.channel == channel
                && ends
                && !kept.is_held(now)
                && expired.len() < most;
            if goes {
                let (realm, id) = (kept.realm, kept.message.id);
                expired.push((kept.share(), ExpiredMessage { realm, id }));
            }
            !goes
        });
        Ok(expired)
    }
}

/// The relay works on what committed: the state the units of work share.
#[async_trait]
impl Relay for MemoryStorage {
    async fn claim_message(&self, share: Share, claim: &Claim) -> Result<Claimed, StorageError> {
        self.claim_row(
            claim,
            Channel::Email,
            |kept, now| kept.expires_at > now && kept.share() == share,
            |_| true,
        )
    }

    async fn settle_message(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
    ) -> Result<Settled, StorageError> {
        self.settle_row(claimed, settlement, |next, expires| next < expires)
    }

    async fn remove_expired_messages(
        &self,
        most: u32,
    ) -> Result<Vec<(Share, ExpiredMessage)>, StorageError> {
        self.remove_rows_ending_by(Channel::Email, most, Duration::ZERO)
    }

    async fn read_data_key(
        &self,
        _tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        self.check_reachable()?;
        self.reads.data_keys.fetch_add(1, Ordering::Relaxed);
        let state = lock(&self.state);
        let mut held = state.data_keys.get(&realm).into_iter().flatten();
        Ok(held.find(|key| key.generation == generation).cloned())
    }
}

/// The notices are claimed while they live as long as a call needs, with the
/// data key of their realm, as Postgres claims them.
#[async_trait]
impl NoticeRelay for MemoryStorage {
    async fn claim_notice(&self, asked: &NoticeClaim<'_>) -> Result<NoticeClaimed, StorageError> {
        let is_admins = |kept: &KeptMessage| {
            kept.message
                .recipient
                .as_ref()
                .is_some_and(|recipient| !recipient.self_registered)
        };
        let is_among = |kept: &KeptMessage, clients: &[NoticeClient]| {
            clients.iter().any(|client| {
                client.realm == kept.realm
                    && kept
                        .message
                        .recipient
                        .as_ref()
                        .map(|recipient| &recipient.client_id)
                        == Some(&client.client_id)
            })
        };
        let is_chosen = |kept: &KeptMessage| match asked.choice {
            NoticeChoice::AdminsFirst | NoticeChoice::ByAge => true,
            NoticeChoice::AmongThese(clients) => is_admins(kept) && is_among(kept, clients),
            NoticeChoice::NoneOfThese(clients) => is_admins(kept) && !is_among(kept, clients),
        };
        let waits = |kept: &KeptMessage| {
            let crowded = asked.crowded;
            let (realms, tenants) = if is_admins(kept) {
                (&crowded.realms, &crowded.tenants)
            } else {
                (
                    &crowded.self_registered_realms,
                    &crowded.self_registered_tenants,
                )
            };
            realms.contains(&kept.realm) || tenants.contains(&kept.tenant)
        };
        let goes_first = |kept: &KeptMessage| match asked.choice {
            NoticeChoice::ByAge => true,
            NoticeChoice::AdminsFirst
            | NoticeChoice::AmongThese(_)
            | NoticeChoice::NoneOfThese(_) => is_admins(kept),
        };
        let claimed = self.claim_row(
            asked.claim,
            Channel::BackchannelLogout,
            |kept, now| now + asked.left <= kept.expires_at && is_chosen(kept) && !waits(kept),
            goes_first,
        )?;
        let Claimed::Message(message) = claimed else {
            return Ok(match claimed {
                Claimed::Undecodable => NoticeClaimed::Undecodable,
                Claimed::Message(_) | Claimed::Nothing => NoticeClaimed::Nothing,
            });
        };
        let state = lock(&self.state);
        let kept = state
            .outbox
            .iter()
            .find(|kept| kept.message.id == message.id);
        let recipient = kept.and_then(|kept| kept.message.recipient.as_ref());
        let client_id = recipient.map(|recipient| recipient.client_id.clone());
        Ok(NoticeClaimed::Notice(ClaimedNotice {
            client_id: client_id.unwrap_or_default(),
            data_key: state.find_latest_data_key(message.realm),
            message,
        }))
    }

    async fn settle_notice(
        &self,
        claimed: &ClaimedMessage,
        settlement: Settlement,
        left: Duration,
    ) -> Result<Settled, StorageError> {
        self.settle_row(claimed, settlement, |next, expires| next + left <= expires)
    }

    async fn remove_expired_notices(
        &self,
        most: u32,
        left: Duration,
    ) -> Result<Vec<ExpiredMessage>, StorageError> {
        let removed = self.remove_rows_ending_by(Channel::BackchannelLogout, most, left)?;
        Ok(removed.into_iter().map(|(_, expired)| expired).collect())
    }

    async fn read_data_key(
        &self,
        tenant: Uuid,
        realm: Uuid,
        generation: u32,
    ) -> Result<Option<WrappedDataKey>, StorageError> {
        Relay::read_data_key(self, tenant, realm, generation).await
    }

    async fn list_deferring_realms(
        &self,
        most: u32,
        room: CatchUpRoom,
    ) -> Result<Vec<DeferringRealm>, StorageError> {
        self.check_reachable()?;
        let state = lock(&self.state);
        // As the statement: the tokens of the catch-up of a tenant of clients
        // an administrator made, to one past room for a set, and of the others
        // to their share.
        let held_by = |tenant: Uuid, self_registered: bool| {
            state.outbox.iter().filter(move |kept| {
                let recipient = kept.message.recipient.as_ref();
                kept.tenant == tenant
                    && recipient.is_some_and(|recipient| {
                        recipient.source == NoticeSource::Deferred
                            && recipient.self_registered == self_registered
                    })
            })
        };
        let count = |tenant: Uuid, self_registered: bool, bound: u32| {
            let held = held_by(tenant, self_registered).count();
            u32::try_from(held).unwrap_or(u32::MAX).min(bound)
        };
        let past_room = room.tokens.saturating_sub(room.set).saturating_add(1);
        // As the statement: the rows counted for the tenant, by the client of
        // the realm they name.
        let count_clients = |tenant: Uuid, realm: Uuid| {
            let mut clients: BTreeMap<String, CatchUpClient> = BTreeMap::new();
            for (itself, bound) in [(false, past_room), (true, room.self_registered)] {
                let counted = held_by(tenant, itself).take(usize::try_from(bound).unwrap_or(0));
                let named = counted.filter(|kept| kept.realm == realm);
                for recipient in named.filter_map(|kept| kept.message.recipient.as_ref()) {
                    let id = recipient.client_id.clone();
                    let client = clients.entry(id.clone()).or_insert(CatchUpClient {
                        client_id: id,
                        self_registered: false,
                        unposted: 0,
                    });
                    client.self_registered |= itself;
                    client.unposted += 1;
                }
            }
            clients.into_values().collect()
        };
        let mut listed: Vec<DeferringRealm> = state
            .deferred_pairs
            .iter()
            .filter(|(_, pairs)| !pairs.is_empty())
            .filter_map(|(realm, _)| state.realms.get(realm))
            .filter(|realm| realm.enabled)
            .map(|realm| {
                let tenant = realm.tenant.as_uuid();
                let self_registered = count(tenant, true, room.self_registered);
                DeferringRealm {
                    name: realm.name.as_str().to_owned(),
                    tenant,
                    unposted: count(tenant, false, past_room) + self_registered,
                    unposted_self_registered: self_registered,
                    clients: count_clients(tenant, realm.id.as_uuid()),
                }
            })
            .collect();
        listed.sort_by(|one, other| one.name.cmp(&other.name));
        let mut ranks: HashMap<Uuid, u32> = HashMap::new();
        let mut ranked: Vec<(bool, u32, DeferringRealm)> = listed
            .into_iter()
            .map(|realm| {
                let rank = ranks.entry(realm.tenant).or_default();
                *rank += 1;
                (room.holds_back(realm.unposted), *rank, realm)
            })
            .collect();
        ranked.sort_by(|one, other| {
            (one.0, one.1, &one.2.name).cmp(&(other.0, other.1, &other.2.name))
        });
        ranked.truncate(usize::try_from(most).unwrap_or(usize::MAX));
        Ok(ranked.into_iter().map(|(_, _, realm)| realm).collect())
    }
}

//! The storage double: the whole state in memory, behind one lock. A unit of
//! work copies the state and swaps its copy in when it commits, so that an
//! abandoned one leaves nothing.
//!
//! The double serializes nothing and enforces no row security: a property
//! held by SQL is proven on Postgres, never here. A commit replaces the whole
//! state, so what another writer changed meanwhile is lost or comes back; but
//! the outbox and the pairs kept, which nodes change while units of work are
//! open: a commit carries the rows it added and removed of them, and leaves
//! the others as they are.

mod audit;
mod claims;
mod clients;
mod consents;
mod deliveries;
mod keys;
mod login;
mod outbox;
mod refresh;
mod roles;
mod tenancy;
mod webhooks;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Poll, Waker};

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

use super::clock::FixedClock;
use super::crypto::{InstantHasher, PredictableCodes, TransparentSealer, TrustingKeys, WeakSigner};
use super::digest::WeakDigester;
use super::random::CountingRandom;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::store::ChainedEvent;
use crate::authz::admin_brake::{AdminBounds, AdminBrake};
use crate::authz::grants::{Membership, RoleGrant};
use crate::authz::policy::Policy;
use crate::authz::relations::{AdmittedRelation, RelationTuple, StoredSchema};
use crate::authz::roles::{Group, Role};
use crate::claims::Mapper;
use crate::clients::Client;
use crate::clients::registration::InitialAccessToken;
use crate::clients::store::ListDirection;
use crate::consent::Consent;
use crate::directory::Person;
use crate::directory::store::StoredPassword;
use crate::events::webhooks::Webhook;
use crate::keys::SealedSigningKey;
use crate::login::session::Session;
use crate::oidc::code::{AuthorizationCode, PendingAuthorization};
use crate::ports::crypto::WrappedDataKey;
use crate::ports::documents::{RegistrationDocuments, SelfRegisteredDocuments};
use crate::ports::storage::{RealmLocation, Storage, StorageError, StorageUnavailable, UnitOfWork};
use crate::settings::{PublicOrigin, Settings};
use crate::tenancy::{Realm, RealmId, RealmName, RealmScope, Tenant};
use crate::tokens::store::StoredRefreshToken;

#[derive(Clone, Default)]
pub(crate) struct State {
    pub(crate) tenants: HashMap<Uuid, Tenant>,
    pub(crate) realms: HashMap<Uuid, Realm>,
    /// The chain of each realm, by realm.
    pub(crate) audit: HashMap<Uuid, Vec<ChainedEvent>>,
    /// Every generation of the data key of each realm, oldest first, by realm.
    pub(crate) data_keys: HashMap<Uuid, Vec<WrappedDataKey>>,
    /// The sealed secret of the pairwise subjects of each realm, by realm.
    pub(crate) subject_secrets: HashMap<Uuid, Vec<u8>>,
    /// The session identifier each pairwise client was given, by realm,
    /// session and client.
    pub(crate) client_sids: HashMap<(Uuid, Uuid, String), Uuid>,
    /// Whether the record of a service misses an identifier given before,
    /// as one written by a unit that began later and committed first.
    pub(crate) client_sids_seen_late: bool,
    /// The signing keys of each realm, oldest first, by realm.
    pub(crate) signing_keys: HashMap<Uuid, Vec<SealedSigningKey>>,
    /// The clients of each realm, by realm.
    pub(crate) clients: HashMap<Uuid, Vec<Client>>,
    /// When a client that registered itself last moved its back-channel
    /// address to another host, by realm and client.
    pub(crate) backchannel_moves: HashMap<(Uuid, String), OffsetDateTime>,
    /// What proves each client, by realm and client.
    pub(crate) client_proofs: HashMap<(Uuid, String), clients::HeldProof>,
    /// When each client was turned off, and the keys it replaced, by realm
    /// and client.
    pub(crate) client_closings: HashMap<(Uuid, String), clients::HeldClosing>,
    /// Until when the identifier of each assertion seen is kept, by realm,
    /// client and identifier.
    pub(crate) client_assertions: HashMap<(Uuid, String, String), OffsetDateTime>,
    /// The people of each realm, by realm.
    pub(crate) persons: HashMap<Uuid, Vec<Person>>,
    /// The password of each person, by person.
    pub(crate) passwords: HashMap<Uuid, StoredPassword>,
    /// The sessions of each realm, by realm.
    pub(crate) sessions: HashMap<Uuid, Vec<Session>>,
    /// The sessions asked to end, by realm.
    pub(crate) session_endings: HashMap<Uuid, HashSet<Uuid>>,
    /// The clients each session served, by realm.
    pub(crate) served_clients: HashMap<Uuid, Vec<ServedLine>>,
    /// The pairs of a session and its client kept past the most a request
    /// writes, by realm.
    pub(crate) deferred_pairs: HashMap<Uuid, Vec<KeptPair>>,
    /// The counters of the brake, by realm, digest and start of bucket.
    pub(crate) login_failures: HashMap<(Uuid, Vec<u8>, OffsetDateTime), u32>,
    /// The requests that wait for their person, by realm.
    pub(crate) pending_authorizations: HashMap<Uuid, Vec<PendingAuthorization>>,
    /// The link last kept for a pending request, by realm and request.
    pub(crate) sign_in_links: HashMap<(Uuid, Uuid), KeptSignInLink>,
    /// The codes of each realm, with what became of them.
    pub(crate) authorization_codes: HashMap<Uuid, Vec<KeptCode>>,
    /// The requests clients pushed, by realm, in the order they came.
    pub(crate) pushed_requests: HashMap<Uuid, Vec<crate::oidc::code::PushedRequest>>,
    /// The browsers people signed in from, by realm.
    pub(crate) known_browsers: HashMap<Uuid, Vec<crate::login::store::KnownBrowser>>,
    /// The refresh tokens of each realm, with what became of them.
    pub(crate) refresh_tokens: HashMap<Uuid, Vec<StoredRefreshToken>>,
    /// The links to set a password, by realm then digest.
    pub(crate) reset_links: HashMap<(Uuid, Vec<u8>), KeptResetLink>,
    /// Whether what a realm was mailed of them today is held by another unit.
    pub(crate) reset_links_busy: bool,
    /// The authenticator of each person, by realm then person.
    pub(crate) totp: HashMap<(Uuid, Uuid), crate::login::store::TotpAuthenticator>,
    /// The secret that waits for its first code, by realm then session.
    pub(crate) totp_enrollments: HashMap<(Uuid, Uuid), crate::login::store::PendingTotp>,
    /// The codes a person typed since their last right one, by realm then person.
    pub(crate) code_attempts: HashMap<(Uuid, Uuid), u32>,
    /// The set of recovery codes a person holds, by realm then person.
    pub(crate) recovery_codes: HashMap<(Uuid, Uuid), KeptRecoveryCodes>,
    /// The security keys of each realm, by realm.
    pub(crate) security_keys: HashMap<Uuid, Vec<crate::login::store::SecurityKey>>,
    /// What finishes an enrollment, its person, and when it expires, by realm
    /// then session.
    pub(crate) key_enrollments: HashMap<(Uuid, Uuid), (Uuid, Vec<u8>, OffsetDateTime)>,
    /// The roles of each realm and of its clients, by realm.
    pub(crate) roles: HashMap<Uuid, Vec<Role>>,
    /// The groups of each realm, by realm.
    pub(crate) groups: HashMap<Uuid, Vec<Group>>,
    /// The grants of roles to people and groups, by realm.
    pub(crate) role_grants: HashMap<Uuid, Vec<RoleGrant>>,
    /// The members of groups, by realm.
    pub(crate) memberships: HashMap<Uuid, Vec<Membership>>,
    /// The schema of relations of each realm, by realm.
    pub(crate) relation_schemas: HashMap<Uuid, StoredSchema>,
    /// The kinds of relations the schema of each realm admits, by realm.
    pub(crate) relation_kinds: HashMap<Uuid, Vec<AdmittedRelation>>,
    /// The relations each realm keeps, by realm.
    pub(crate) relations: HashMap<Uuid, Vec<RelationTuple>>,
    /// The clients that guard each type, by realm: (type, client).
    pub(crate) relation_guards: HashMap<Uuid, Vec<(String, String)>>,
    /// The policies of the clients of each realm, by realm.
    pub(crate) policies: HashMap<Uuid, Vec<Policy>>,
    /// By realm, person and client: ordered by client within a person.
    pub(crate) consents: BTreeMap<(Uuid, Uuid, String), Consent>,
    /// The mappers of the clients of each realm, by realm.
    pub(crate) mappers: HashMap<Uuid, Vec<Mapper>>,
    /// The attributes of a person, by realm then person.
    pub(crate) attributes: HashMap<(Uuid, Uuid), serde_json::Map<String, serde_json::Value>>,
    /// The code sent to prove the address of a person, with the attempts
    /// counted at it, by realm then the session that asked for it.
    pub(crate) email_challenges:
        HashMap<(Uuid, Uuid), (crate::directory::email::EmailChallenge, u32)>,
    /// What waits in the outbox, of every realm.
    pub(crate) outbox: Vec<outbox::KeptMessage>,
    /// The webhooks of each realm, with what is sealed of them, by realm then
    /// place.
    pub(crate) webhooks: HashMap<Uuid, BTreeMap<u64, (Webhook, Vec<u8>)>>,
    /// How the sending to each webhook goes, by realm then webhook.
    pub(crate) webhook_deliveries: HashMap<(Uuid, Uuid), deliveries::KeptDelivery>,
    /// The requests that wait for a claim, of every realm.
    pub(crate) webhook_requests: Vec<deliveries::KeptRequest>,
    /// The settings document of each realm, by realm.
    pub(crate) realm_settings: HashMap<Uuid, serde_json::Value>,
    /// What each realm asks of every sign-in, by realm.
    pub(crate) sign_in_policies: HashMap<Uuid, crate::login::policy::SignInPolicy>,
    /// Since when each realm that takes links to sign in does, by realm.
    pub(crate) sign_in_links_since: HashMap<Uuid, OffsetDateTime>,
    /// The initial access tokens of each realm, with their digests, by realm.
    pub(crate) initial_tokens: HashMap<Uuid, Vec<(InitialAccessToken, Vec<u8>)>>,
    /// The registration of each client that registered itself, by realm
    /// and client.
    pub(crate) registrations: HashMap<(Uuid, String), HeldRegistration>,
}

/// A registration as the double keeps it: its token while it lasts.
#[derive(Clone, Debug)]
pub(crate) struct HeldRegistration {
    pub(crate) token_digest: Option<Vec<u8>>,
    pub(crate) registered_at: OffsetDateTime,
    pub(crate) ended_at: Option<OffsetDateTime>,
}

/// A client a session served, as the double keeps it.
#[derive(Clone, Debug)]
pub(crate) struct ServedLine {
    pub(crate) session: Uuid,
    pub(crate) client_id: String,
    pub(crate) first_served_at: OffsetDateTime,
}

/// A pair of a session and the client it is to tell, kept to be signed.
#[derive(Clone)]
pub(crate) struct KeptPair {
    pub(crate) session: Uuid,
    pub(crate) client_id: String,
    pub(crate) person: Uuid,
    pub(crate) self_registered: bool,
    pub(crate) ended: OffsetDateTime,
    pub(crate) until: OffsetDateTime,
}

/// A code as the double keeps it: spent codes stay, so that a replay is told.
#[derive(Clone)]
pub(crate) struct KeptCode {
    pub(crate) code: AuthorizationCode,
    pub(crate) spent_at: Option<OffsetDateTime>,
    pub(crate) family: Option<Uuid>,
    pub(crate) replayed_at: Option<OffsetDateTime>,
}

/// A link to sign in as the double keeps it: without its digest once spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeptSignInLink {
    pub(crate) person: Option<Uuid>,
    pub(crate) link_digest: Option<Vec<u8>>,
    pub(crate) address_digest: Vec<u8>,
    pub(crate) sends: u32,
    pub(crate) sent_at: OffsetDateTime,
    pub(crate) expires_at: OffsetDateTime,
}

/// A link to set a password as the double keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeptResetLink {
    pub(crate) person: Uuid,
    pub(crate) password_changed_at: OffsetDateTime,
    pub(crate) expires_at: OffsetDateTime,
}

/// The recovery codes of a person as the double keeps them.
#[derive(Clone)]
pub(crate) struct KeptRecoveryCodes {
    pub(crate) held_since: OffsetDateTime,
    pub(crate) drawn_at: OffsetDateTime,
    pub(crate) digests: Vec<Vec<u8>>,
}

/// How often units of work read what a test counts, committed or not.
#[derive(Default)]
pub(crate) struct CountedReads {
    /// What a person allowed a client, by any of its reads.
    pub(crate) consents: AtomicUsize,
    pub(crate) pending_authorizations: AtomicUsize,
    /// A client alone, by its identifier.
    pub(crate) clients: AtomicUsize,
    /// The standing of a client, by its identifier.
    pub(crate) client_standings: AtomicUsize,
    /// A session, by its identifier.
    pub(crate) sessions: AtomicUsize,
    /// The attributes of a person, read without taking them.
    pub(crate) attributes: AtomicUsize,
    /// The roles a person holds at an instant.
    pub(crate) held_roles: AtomicUsize,
    /// The data key of a realm, alone or with the secret of its subjects.
    pub(crate) data_keys: AtomicUsize,
    /// The secret of the subjects of a realm, written: the one write counted.
    pub(crate) subject_secrets: AtomicUsize,
    /// The identifier a session gave a client, read alone.
    pub(crate) client_sids: AtomicUsize,
    /// The private halves of signing keys, one by one.
    pub(crate) private_keys: AtomicUsize,
    /// The signing keys of a realm, all at once.
    pub(crate) signing_keys: AtomicUsize,
    /// A pushed request written, the other write counted.
    pub(crate) pushed_inserts: AtomicUsize,
    /// A page of any list.
    pub(crate) pages: AtomicUsize,
    /// An attempt counted under a counter of the brake, or refused by it.
    pub(crate) attempts: AtomicUsize,
    /// The events each read of a chain asked for.
    pub(crate) events: Mutex<Vec<u32>>,
    /// The statements of a sign-in by link, counters included, in turn.
    pub(crate) link_steps: Mutex<Vec<&'static str>>,
}

#[derive(Default)]
pub struct MemoryStorage {
    state: Arc<Mutex<State>>,
    outage: Mutex<Option<StorageUnavailable>>,
    probes: AtomicUsize,
    /// The reads of the directory of realm names.
    locations: AtomicUsize,
    held_reads: Arc<Mutex<HeldReads>>,
    units_of_work: AtomicUsize,
    /// The units of work opened as a snapshot, among them.
    snapshots: AtomicUsize,
    /// The units of work opened and not yet dropped.
    live_units: Arc<AtomicUsize>,
    reads: Arc<CountedReads>,
    /// How many events each claim of a webhook asked for at most.
    event_reads: Mutex<Vec<u32>>,
    /// A unit of work that records an event of this kind is refused its commit.
    refused_commits: Arc<Mutex<Option<EventKind>>>,
    /// How many of the next webhooks written find their place taken.
    lost_places: Arc<AtomicUsize>,
    /// The clock the outbox is written and judged by, as a database does by
    /// its own.
    clock: Arc<FixedClock>,
    /// A person of a realm given a key as a sign-in locks her.
    key_at_lock: Arc<Mutex<Option<(RealmId, Uuid)>>>,
    /// Why each of the next ends of marked sessions fails, in turn.
    marked_ending_failures: Arc<Mutex<Vec<StorageUnavailable>>>,
    /// What runs as a unit of work that records an event of this kind commits.
    after_commit: Arc<Mutex<Option<(EventKind, Step)>>>,
}

type Step = Box<dyn FnOnce() + Send>;

/// The reads that wait until they are let go: of the location of `names`,
/// and of the signing keys while `keys`. A read of keys panics if `panic`.
/// The ends of sessions asked to end, or held, wait too while
/// `marked_endings`. A factor taken away finds `sessions` held.
#[derive(Default)]
struct HeldReads {
    sessions: Vec<Uuid>,
    names: Vec<String>,
    keys: bool,
    marked_endings: bool,
    panic: bool,
    waiting: Vec<Waker>,
}

impl HeldReads {
    async fn wait_while(reads: &Mutex<Self>, held: impl Fn(&Self) -> bool) {
        std::future::poll_fn(|context| {
            let mut reads = lock(reads);
            if held(&reads) {
                reads.waiting.push(context.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(())
        })
        .await;
    }
}

pub struct MemoryUnitOfWork {
    scope: RealmScope,
    working: State,
    /// The outbox, the pairs and the requests kept as the unit found them.
    began: (
        Vec<outbox::KeptMessage>,
        HashMap<Uuid, Vec<KeptPair>>,
        Vec<deliveries::KeptRequest>,
    ),
    /// The rank of the last event this unit wrote.
    last_event: Option<i64>,
    shared: Arc<Mutex<State>>,
    reads: Arc<CountedReads>,
    /// As on a database, a refused statement ends the transaction: nothing
    /// that follows is kept.
    failed: bool,
    /// Opened as a snapshot: every write is refused.
    read_only: bool,
    live_units: Arc<AtomicUsize>,
    refused_commits: Arc<Mutex<Option<EventKind>>>,
    lost_places: Arc<AtomicUsize>,
    clock: Arc<FixedClock>,
    key_at_lock: Arc<Mutex<Option<(RealmId, Uuid)>>>,
    held_reads: Arc<Mutex<HeldReads>>,
    marked_ending_failures: Arc<Mutex<Vec<StorageUnavailable>>>,
    after_commit: Arc<Mutex<Option<(EventKind, Step)>>>,
}

impl MemoryUnitOfWork {
    /// As a read-only transaction does: a write in a snapshot is refused.
    pub(crate) fn refuse_in_snapshot(&self) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::Failed);
        }
        Ok(())
    }

    pub(crate) fn record_refusal<T>(
        &mut self,
        outcome: Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        self.failed |= outcome.is_err();
        outcome
    }
}

impl MemoryStorage {
    /// An application wired on doubles, and the storage double to steer it.
    ///
    /// # Panics
    ///
    /// Never: the origin it parses is a constant.
    #[must_use]
    pub fn wire() -> (App, Arc<Self>) {
        let (app, storage, _clock) = Self::wire_with_clock();
        (app, storage)
    }

    /// As [`Self::wire`], with the clock the application reads, to move it.
    ///
    /// # Panics
    ///
    /// Never: the origin it parses is a constant.
    #[must_use]
    pub fn wire_with_clock() -> (App, Arc<Self>, Arc<FixedClock>) {
        let storage = Arc::new(Self::default());
        let clock = Arc::clone(&storage.clock);
        // A test calls the plane as often as it likes: a test of the brake sets its own.
        let settings = Settings {
            admin_bounds: AdminBounds::LOOSE,
            ..Settings::reached_directly(
                PublicOrigin::parse("https://id.example.test").expect("a well-formed origin"),
            )
        };
        let app = App {
            features: crate::features::Features::default(),
            admin_brake: Arc::new(AdminBrake::new(settings.admin_bounds)),
            push_pace: Arc::default(),
            settings,
            storage: storage.clone(),
            clock: clock.clone(),
            random: Arc::new(CountingRandom::default()),
            digester: Arc::new(WeakDigester),
            sealer: Arc::new(TransparentSealer),
            signer: Arc::new(WeakSigner::default()),
            hasher: Arc::new(InstantHasher),
            one_time_codes: Arc::new(PredictableCodes::default()),
            security_keys: Arc::new(TrustingKeys::default()),
            documents: Arc::new(crate::testkit::documents::PublishingClients::default()),
            registration_documents: Arc::new(RegistrationDocuments::new(
                crate::testkit::documents::PublishingClients::default(),
            )),
            self_registered_documents: Arc::new(SelfRegisteredDocuments::new(
                crate::testkit::documents::PublishingClients::default(),
            )),
            published_keys: Arc::default(),
            hashing_shares: Arc::new(crate::login::fairness::HashingShares::new(4)),
            decision_shares: Arc::default(),
            key_shares: Arc::default(),
            registration_key_shares: Arc::default(),
            published_key_shares: Arc::default(),
            self_registered_key_shares: Arc::default(),
            decoy_hash: Arc::new(OnceLock::new()),
        };
        (app, storage, clock)
    }

    /// Disables the client of that identifier in every realm, as an operator would.
    pub fn disable_client(&self, client_id: &str) {
        for client in lock(&self.state).clients.values_mut().flatten() {
            if client.client_id == client_id {
                client.enabled = false;
            }
        }
    }

    /// Rewrites the client of that identifier in every realm, as someone
    /// with a hand in the database would.
    pub fn rewrite_client(&self, client_id: &str, rewrite: impl Fn(&mut Client)) {
        for client in lock(&self.state).clients.values_mut().flatten() {
            if client.client_id == client_id {
                rewrite(client);
            }
        }
    }

    /// Removes the client of that identifier from every realm, as someone
    /// with a hand in the database would: the product removes none.
    pub fn remove_client(&self, client_id: &str) {
        for clients in lock(&self.state).clients.values_mut() {
            clients.retain(|client| client.client_id != client_id);
        }
    }

    /// Removes a generation of the data key of a realm, as someone with a
    /// hand in the database would: the product removes none.
    pub fn remove_data_key(&self, realm: Uuid, generation: u32) {
        if let Some(held) = lock(&self.state).data_keys.get_mut(&realm) {
            held.retain(|key| key.generation != generation);
        }
    }

    /// Makes the storage refuse everything with `reason`, as a database that is down.
    pub fn fail_with(&self, reason: StorageUnavailable) {
        *lock(&self.outage) = Some(reason);
    }

    /// Has the storage answer again, after [`Self::fail_with`].
    pub fn recover(&self) {
        *lock(&self.outage) = None;
    }

    /// Has another request hold `session` as a person's factors change: it is
    /// passed over, and its end, asked after, finds it let go.
    pub fn hold_session(&self, session: Uuid) {
        lock(&self.held_reads).sessions.push(session);
    }

    /// Makes the next ends of marked or held sessions fail, one for each of
    /// `reasons`, in turn, as a database that gives up waiting would.
    pub fn fail_marked_endings(&self, reasons: &[StorageUnavailable]) {
        lock(&self.marked_ending_failures).extend_from_slice(reasons);
    }

    /// Refuses the commit of every unit of work that records an event of
    /// `kind`, as a database that loses the link at that commit would.
    pub fn refuse_commits_recording(&self, kind: EventKind) {
        *lock(&self.refused_commits) = Some(kind);
    }

    /// Runs `step` once, as soon as a unit of work that records an event of
    /// `kind` commits: another request served before the next unit begins.
    pub fn run_after_commit_recording(&self, kind: EventKind, step: Step) {
        *lock(&self.after_commit) = Some((kind, step));
    }

    /// Commits `change` as another request would, once the next unit that
    /// records an event of `kind` has committed.
    #[cfg(test)]
    pub(crate) fn change_after_commit_recording(
        &self,
        kind: EventKind,
        change: impl FnOnce(&mut State) + Send + 'static,
    ) {
        let state = Arc::clone(&self.state);
        self.run_after_commit_recording(kind, Box::new(move || change(&mut lock(&state))));
    }

    /// Reads or changes what is committed, as someone with a hand in the
    /// database would.
    #[cfg(test)]
    pub(crate) fn touch_state<T>(&self, touch: impl FnOnce(&mut State) -> T) -> T {
        touch(&mut lock(&self.state))
    }

    /// The statements of sign-ins by link since the last time this was asked.
    #[cfg(test)]
    pub(crate) fn take_link_steps(&self) -> Vec<&'static str> {
        std::mem::take(&mut lock(&self.reads.link_steps))
    }

    /// Makes the next `count` writes of a webhook find the place they aim at
    /// taken by another, as a database tells one that waited for it.
    pub fn take_webhook_places(&self, count: usize) {
        self.lost_places.store(count, Ordering::Relaxed);
    }

    /// Gives `person` of `realm` a security key as a sign-in locks her,
    /// before it reads anything after the lock: what a setting up commits
    /// just before the lock is taken.
    pub fn give_key_as_person_is_locked(&self, realm: RealmId, person: Uuid) {
        *lock(&self.key_at_lock) = Some((realm, person));
    }

    #[must_use]
    pub fn count_probes(&self) -> usize {
        self.probes.load(Ordering::Relaxed)
    }

    /// How many times the directory of realm names was read.
    #[must_use]
    pub fn count_realm_locations(&self) -> usize {
        self.locations.load(Ordering::Relaxed)
    }

    /// Makes every read of the location of `names` wait, counted, until
    /// [`Self::let_reads_go`].
    pub fn hold_locations(&self, names: &[&str]) {
        lock(&self.held_reads).names = names.iter().map(|name| (*name).to_owned()).collect();
    }

    /// Makes every read of signing keys wait until [`Self::let_reads_go`].
    pub fn hold_key_reads(&self) {
        lock(&self.held_reads).keys = true;
    }

    /// Makes every read of signing keys panic, as a fault of the code would.
    pub fn panic_on_key_reads(&self) {
        lock(&self.held_reads).panic = true;
    }

    /// Makes every end of sessions asked to end, or held, wait until
    /// [`Self::let_reads_go`].
    pub fn hold_marked_endings(&self) {
        lock(&self.held_reads).marked_endings = true;
    }

    /// Whether a call has reached a read or an end held here.
    #[must_use]
    pub fn is_reached(&self) -> bool {
        !lock(&self.held_reads).waiting.is_empty()
    }

    pub fn let_reads_go(&self) {
        let waiting = {
            let mut held = lock(&self.held_reads);
            held.names.clear();
            held.keys = false;
            held.marked_endings = false;
            std::mem::take(&mut held.waiting)
        };
        waiting.into_iter().for_each(Waker::wake);
    }

    /// How many times a counter of the brake was asked to count one more.
    #[must_use]
    pub fn count_recorded_attempts(&self) -> usize {
        self.reads.attempts.load(Ordering::Relaxed)
    }

    /// How many pushed requests every realm keeps, expired or not.
    #[must_use]
    pub fn count_pushed_requests(&self) -> usize {
        lock(&self.state)
            .pushed_requests
            .values()
            .map(Vec::len)
            .sum()
    }

    /// How many statements wrote a pushed request, committed or not.
    #[must_use]
    pub fn count_pushed_inserts(&self) -> usize {
        self.reads.pushed_inserts.load(Ordering::Relaxed)
    }

    /// The pushed requests every realm keeps, as they were written.
    #[must_use]
    pub fn read_pushed_requests(&self) -> Vec<crate::oidc::code::PushedRequest> {
        let state = lock(&self.state);
        state.pushed_requests.values().flatten().cloned().collect()
    }

    #[must_use]
    pub fn count_units_of_work(&self) -> usize {
        self.units_of_work.load(Ordering::Relaxed)
    }

    /// How many units of work were opened as a snapshot.
    #[must_use]
    pub fn count_snapshots(&self) -> usize {
        self.snapshots.load(Ordering::Relaxed)
    }

    /// How many units of work are open now: opened, and not yet dropped.
    #[must_use]
    pub fn count_live_units_of_work(&self) -> usize {
        self.live_units.load(Ordering::SeqCst)
    }

    /// How many statements read what a person allowed a client.
    #[must_use]
    pub fn count_consent_reads(&self) -> usize {
        self.reads.consents.load(Ordering::Relaxed)
    }

    /// How many statements read a pending request without taking it.
    #[must_use]
    pub fn count_pending_reads(&self) -> usize {
        self.reads.pending_authorizations.load(Ordering::Relaxed)
    }

    /// How many events each claim of a webhook asked for at most, since the
    /// last time this was asked.
    #[must_use]
    pub fn take_event_reads(&self) -> Vec<u32> {
        std::mem::take(&mut lock(&self.event_reads))
    }

    /// How many statements read a client alone, by its identifier.
    #[must_use]
    pub fn count_client_reads(&self) -> usize {
        self.reads.clients.load(Ordering::Relaxed)
    }

    /// How many statements read a session, by its identifier.
    #[must_use]
    pub fn count_session_reads(&self) -> usize {
        self.reads.sessions.load(Ordering::Relaxed)
    }

    /// How many sessions of `person` are active, in every realm.
    #[must_use]
    pub fn count_active_sessions(&self, person: Uuid) -> usize {
        lock(&self.state)
            .sessions
            .values()
            .flatten()
            .filter(|session| {
                session.person == person
                    && session.state == crate::login::session::SessionState::Active
            })
            .count()
    }

    /// How many statements read the attributes of a person without taking them.
    #[must_use]
    pub fn count_attribute_reads(&self) -> usize {
        self.reads.attributes.load(Ordering::Relaxed)
    }

    /// How many statements read the roles a person holds.
    #[must_use]
    pub fn count_held_role_reads(&self) -> usize {
        self.reads.held_roles.load(Ordering::Relaxed)
    }

    /// How many statements read the data key of a realm.
    #[must_use]
    pub fn count_data_key_reads(&self) -> usize {
        self.reads.data_keys.load(Ordering::Relaxed)
    }

    /// How many statements wrote the secret of the subjects of a realm, or
    /// found one there.
    #[must_use]
    pub fn count_subject_secret_inserts(&self) -> usize {
        self.reads.subject_secrets.load(Ordering::Relaxed)
    }

    /// How many statements read the identifier a session gave a client alone.
    #[must_use]
    pub fn count_client_sid_reads(&self) -> usize {
        self.reads.client_sids.load(Ordering::Relaxed)
    }

    /// How many statements read the standing of a client alone.
    #[must_use]
    pub fn count_client_standing_reads(&self) -> usize {
        self.reads.client_standings.load(Ordering::Relaxed)
    }

    /// Loses the secret of the subjects of every realm, as a database
    /// restored without that table would.
    pub fn forget_subject_secrets(&self) {
        lock(&self.state).subject_secrets.clear();
    }

    /// From now on, the record of the service of a pairwise client misses
    /// the identifier its session gave it already, as a statement of the
    /// database does when another unit wrote it and committed meanwhile.
    pub fn see_client_sids_late(&self) {
        lock(&self.state).client_sids_seen_late = true;
    }

    /// How many statements read the signing keys of a realm.
    #[must_use]
    pub fn count_signing_key_reads(&self) -> usize {
        self.reads.signing_keys.load(Ordering::Relaxed)
    }

    /// How many private halves of signing keys were read.
    #[must_use]
    pub fn count_private_key_reads(&self) -> usize {
        self.reads.private_keys.load(Ordering::Relaxed)
    }

    /// How many statements read a page of a list, whichever list.
    #[must_use]
    pub fn count_page_reads(&self) -> usize {
        self.reads.pages.load(Ordering::Relaxed)
    }

    /// How many events each statement that read a chain asked for, in turn.
    #[must_use]
    pub fn list_event_reads(&self) -> Vec<u32> {
        lock(&self.reads.events).clone()
    }

    #[must_use]
    pub fn count_tenants(&self) -> usize {
        lock(&self.state).tenants.len()
    }

    #[must_use]
    pub fn count_realms(&self) -> usize {
        lock(&self.state).realms.len()
    }

    /// Disables the person of that username in every realm that has one.
    pub fn disable_person(&self, username: &str) {
        for persons in lock(&self.state).persons.values_mut() {
            for person in persons
                .iter_mut()
                .filter(|person| person.username == username)
            {
                person.enabled = false;
            }
        }
    }

    /// Gives the person of that username this address in every realm that
    /// has one, as an operator would: one that changes is to be proven
    /// again. Nothing of the product changes one yet.
    pub fn give_address(&self, username: &str, address: Option<&str>) {
        for persons in lock(&self.state).persons.values_mut() {
            for person in persons
                .iter_mut()
                .filter(|person| person.username == username)
            {
                let given = address.map(str::to_owned);
                person.email_verified &= person.email == given;
                person.email = given;
            }
        }
    }

    /// Ends every session, as if each person had signed out.
    pub fn end_every_session(&self) {
        for sessions in lock(&self.state).sessions.values_mut() {
            for session in sessions {
                session.state = crate::login::session::SessionState::Ended;
            }
        }
    }

    /// Disables the realm of that name, as an operator would.
    pub fn disable_realm(&self, name: &str) {
        for realm in lock(&self.state).realms.values_mut() {
            if realm.name.as_str() == name {
                realm.enabled = false;
            }
        }
    }

    /// The envelopes of the chain of a realm, in order, as JSON.
    ///
    /// # Panics
    ///
    /// Panics when a stored envelope is not JSON, which the double never writes.
    #[must_use]
    pub fn read_audit_envelopes(&self, realm: RealmId) -> Vec<serde_json::Value> {
        lock(&self.state)
            .audit
            .get(&realm.as_uuid())
            .map(|chain| {
                chain
                    .iter()
                    .map(|event| serde_json::from_slice(&event.envelope).expect("a JSON envelope"))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// What is sealed of a webhook, in whichever realm: no unit of work reads
    /// it back.
    #[must_use]
    pub fn read_sealed_target(&self, webhook: Uuid) -> Option<Vec<u8>> {
        lock(&self.state)
            .webhooks
            .values()
            .flat_map(BTreeMap::values)
            .find(|(kept, _)| kept.id == webhook)
            .map(|(_, sealed)| sealed.clone())
    }

    /// The place of a webhook, in whichever realm.
    #[must_use]
    pub fn read_webhook_place(&self, webhook: Uuid) -> Option<u64> {
        lock(&self.state)
            .webhooks
            .values()
            .flatten()
            .find(|(_, (kept, _))| kept.id == webhook)
            .map(|(place, _)| *place)
    }

    /// Until when the identifier `token_id` of an assertion of `client_id`
    /// is kept, in whichever realm.
    #[must_use]
    pub fn read_assertion_kept_until(
        &self,
        client_id: &str,
        token_id: &str,
    ) -> Option<OffsetDateTime> {
        lock(&self.state)
            .client_assertions
            .iter()
            .find(|((_, client, token), _)| client == client_id && token == token_id)
            .map(|(_, kept_until)| *kept_until)
    }

    /// Changes the chain of a realm behind the back of the product, as
    /// someone with a hand in the database would.
    pub fn tamper_with_audit_chain(
        &self,
        realm: RealmId,
        tamper: impl FnOnce(&mut Vec<ChainedEvent>),
    ) {
        tamper(lock(&self.state).audit.entry(realm.as_uuid()).or_default());
    }

    fn open(
        &self,
        scope: RealmScope,
        read_only: bool,
    ) -> Result<Box<dyn UnitOfWork>, StorageError> {
        self.check_reachable()?;
        self.units_of_work.fetch_add(1, Ordering::Relaxed);
        if read_only {
            self.snapshots.fetch_add(1, Ordering::Relaxed);
        }
        self.live_units.fetch_add(1, Ordering::SeqCst);
        let working = lock(&self.state).clone();
        Ok(Box::new(MemoryUnitOfWork {
            scope,
            began: (
                working.outbox.clone(),
                working.deferred_pairs.clone(),
                working.webhook_requests.clone(),
            ),
            last_event: None,
            working,
            shared: Arc::clone(&self.state),
            reads: Arc::clone(&self.reads),
            failed: false,
            live_units: Arc::clone(&self.live_units),
            read_only,
            refused_commits: Arc::clone(&self.refused_commits),
            lost_places: Arc::clone(&self.lost_places),
            clock: Arc::clone(&self.clock),
            key_at_lock: Arc::clone(&self.key_at_lock),
            held_reads: Arc::clone(&self.held_reads),
            marked_ending_failures: Arc::clone(&self.marked_ending_failures),
            after_commit: Arc::clone(&self.after_commit),
        }))
    }

    fn check_reachable(&self) -> Result<(), StorageUnavailable> {
        match *lock(&self.outage) {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }
}

/// The rows `shared` holds once a unit commits: those it holds, but those the
/// unit removed of what it `began` with, and those it added by its end.
fn carry_rows<T: Clone, K: Eq + Hash>(
    began: &[T],
    ended: &[T],
    shared: &[T],
    key: impl Fn(&T) -> K,
) -> Vec<T> {
    let began: HashSet<K> = began.iter().map(&key).collect();
    let ended_keys: HashSet<K> = ended.iter().map(&key).collect();
    let kept = shared.iter().filter(|row| {
        let row = key(row);
        !began.contains(&row) || ended_keys.contains(&row)
    });
    let added = ended.iter().filter(|row| !began.contains(&key(row)));
    kept.chain(added).cloned().collect()
}

/// A test that panicked while holding the lock must not hide its own failure
/// behind a second panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs the order of two rows the way a list asked for. A tie broken after
/// it keeps its own way, as the statement writes it.
fn orient_ordering(ordering: std::cmp::Ordering, direction: ListDirection) -> std::cmp::Ordering {
    match direction {
        ListDirection::Ascending => ordering,
        ListDirection::Descending => ordering.reverse(),
    }
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn probe(&self) -> Result<(), StorageUnavailable> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.check_reachable()
    }

    async fn locate_realm(&self, name: &RealmName) -> Result<Option<RealmLocation>, StorageError> {
        self.locations.fetch_add(1, Ordering::Relaxed);
        let named = |reads: &HeldReads| reads.names.iter().any(|held| held == name.as_str());
        HeldReads::wait_while(&self.held_reads, named).await;
        self.check_reachable()?;
        Ok(lock(&self.state)
            .realms
            .values()
            .find(|realm| realm.name == *name)
            .map(|realm| RealmLocation {
                tenant: realm.tenant,
                realm: realm.id,
                enabled: realm.enabled,
            }))
    }

    async fn begin(&self, scope: RealmScope) -> Result<Box<dyn UnitOfWork>, StorageError> {
        self.open(scope, false)
    }

    async fn begin_snapshot(&self, scope: RealmScope) -> Result<Box<dyn UnitOfWork>, StorageError> {
        // The copy a unit of work starts from is a snapshot already.
        self.open(scope, true)
    }
}

#[async_trait]
impl UnitOfWork for MemoryUnitOfWork {
    fn scope(&self) -> RealmScope {
        self.scope
    }

    async fn commit(mut self: Box<Self>) -> Result<(), StorageError> {
        if self.failed {
            return Err(StorageError::Failed);
        }
        if self.lacks_a_delivery() {
            return Err(StorageError::Failed);
        }
        let refused = *lock(&self.refused_commits);
        if refused.is_some_and(|kind| self.records_event(kind)) {
            return Err(StorageError::Unavailable(StorageUnavailable::Unreachable));
        }
        let after = lock(&self.after_commit).take_if(|(kind, _)| self.records_event(*kind));
        let mut shared = lock(&self.shared);
        let outbox = carry_rows(
            &self.began.0,
            &self.working.outbox,
            &shared.outbox,
            |kept| (kept.realm, kept.message.id),
        );
        let mut realms: HashSet<Uuid> = self.began.1.keys().copied().collect();
        realms.extend(self.working.deferred_pairs.keys());
        realms.extend(shared.deferred_pairs.keys());
        let pairs = realms
            .into_iter()
            .map(|realm| {
                let of = |pairs: &HashMap<Uuid, Vec<KeptPair>>| pairs.get(&realm).cloned();
                let (began, ended, kept) = (
                    of(&self.began.1).unwrap_or_default(),
                    of(&self.working.deferred_pairs).unwrap_or_default(),
                    of(&shared.deferred_pairs).unwrap_or_default(),
                );
                let carried = carry_rows(&began, &ended, &kept, |pair| {
                    (pair.session, pair.client_id.clone())
                });
                (realm, carried)
            })
            .collect();
        // A claim removes what it applies: none comes back with the unit.
        let requests = carry_rows(
            &self.began.2,
            &self.working.webhook_requests,
            &shared.webhook_requests,
            |kept| (kept.realm, kept.webhook, kept.seq),
        );
        *shared = std::mem::take(&mut self.working);
        shared.outbox = outbox;
        shared.deferred_pairs = pairs;
        shared.webhook_requests = requests;
        drop(shared);
        if let Some((_, step)) = after {
            step();
        }
        Ok(())
    }

    /// Holds no connection: dropped, it is abandoned already.
    async fn abandon(self: Box<Self>) {}
}

impl Drop for MemoryUnitOfWork {
    fn drop(&mut self) {
        self.live_units.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryStorage;
    use crate::testkit::contract::chronicle::{
        check_event_pages_contract, check_that_an_envelope_that_is_not_text_is_refused,
    };
    use crate::testkit::contract::deliveries::{
        Deliveries, check_deliveries_contract,
        check_that_no_order_of_two_nodes_loses_or_reorders_an_event,
    };
    use crate::testkit::contract::email::check_email_contract;
    use crate::testkit::contract::outbox::check_outbox_contract;
    use crate::testkit::contract::password_resets::check_password_resets_contract;
    use crate::testkit::contract::recovery_codes::check_recovery_codes_contract;
    use crate::testkit::contract::reopenings::check_reopenings_contract;
    use crate::testkit::contract::sign_in_links::check_sign_in_links_contract;
    use crate::testkit::contract::webhooks::check_webhooks_contract;
    use crate::testkit::contract::{
        check_audit_contract, check_authenticators_contract, check_claims_contract,
        check_client_grants_contract, check_clients_contract, check_codes_contract,
        check_consents_contract, check_ended_sessions_contract, check_grants_contract,
        check_keys_contract, check_known_browsers_contract, check_member_groups_contract,
        check_persons_contract, check_policies_contract, check_refresh_contract,
        check_registration_contract, check_relations_contract, check_roles_contract,
        check_security_keys_contract, check_served_clients_contract, check_sign_in_contract,
        check_tenancy_contract,
    };
    use crate::testkit::drive::complete;

    #[test]
    fn the_double_passes_the_claims_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_claims_contract(&app));
    }

    #[test]
    fn the_double_passes_the_tenancy_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_tenancy_contract(&app));
    }

    #[test]
    fn the_double_passes_the_audit_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_audit_contract(&app));
    }

    #[test]
    fn the_double_passes_the_contract_of_event_pages() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(check_event_pages_contract(&app));
        storage.tamper_with_audit_chain(scope.realm(), |chain| chain[1].envelope[0] = 0xff);
        complete(check_that_an_envelope_that_is_not_text_is_refused(
            &app, scope, 2,
        ));
    }

    #[test]
    fn the_double_passes_the_keys_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_keys_contract(&app));
    }

    #[test]
    fn the_double_passes_the_clients_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_clients_contract(&app));
    }

    #[test]
    fn the_double_passes_the_persons_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_persons_contract(&app));
    }

    #[test]
    fn the_double_passes_the_sign_in_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_sign_in_contract(&app));
    }

    #[test]
    fn the_double_passes_the_codes_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_codes_contract(&app));
    }

    #[test]
    fn the_double_passes_the_known_browsers_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_known_browsers_contract(&app));
    }

    #[test]
    fn the_double_passes_the_authenticators_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_authenticators_contract(&app));
    }

    #[test]
    fn the_double_passes_the_recovery_codes_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_recovery_codes_contract(&app));
    }

    #[test]
    fn the_double_passes_the_served_clients_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_served_clients_contract(&app));
    }

    #[test]
    fn the_double_passes_the_browser_sessions_past_contract() {
        use crate::testkit::contract::check_browser_sessions_past_contract;

        let (app, _storage) = MemoryStorage::wire();
        complete(check_browser_sessions_past_contract(&app));
    }

    #[test]
    fn the_double_passes_the_session_endings_contract() {
        use crate::testkit::contract::check_session_endings_contract;

        let (app, _storage) = MemoryStorage::wire();
        complete(check_session_endings_contract(&app));
    }

    #[test]
    fn the_double_passes_the_ended_sessions_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_ended_sessions_contract(&app));
    }

    #[test]
    fn the_double_passes_the_security_keys_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_security_keys_contract(&app));
    }

    #[test]
    fn the_double_passes_the_roles_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_roles_contract(&app));
    }

    #[test]
    fn the_double_passes_the_grants_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_grants_contract(&app));
    }

    #[test]
    fn the_double_passes_the_relations_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_relations_contract(&app));
    }

    #[test]
    fn the_double_passes_the_policies_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_policies_contract(&app));
    }

    #[test]
    fn the_double_passes_the_member_groups_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_member_groups_contract(&app));
    }

    #[test]
    fn the_double_passes_the_consents_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_consents_contract(&app));
    }

    #[test]
    fn the_double_passes_the_registration_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_registration_contract(&app));
    }

    #[test]
    fn the_double_passes_the_client_grants_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_client_grants_contract(&app));
    }

    #[test]
    fn the_double_passes_the_refresh_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_refresh_contract(&app));
    }

    #[test]
    fn the_double_passes_the_email_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_email_contract(&app));
    }

    #[test]
    fn the_double_passes_the_password_resets_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_password_resets_contract(&app));
    }

    #[test]
    fn the_double_passes_the_sign_in_links_contract() {
        let (app, _storage) = MemoryStorage::wire();
        complete(check_sign_in_links_contract(&app));
    }

    #[test]
    fn the_double_passes_the_webhooks_contract() {
        let (app, _storage, clock) = MemoryStorage::wire_with_clock();
        complete(check_webhooks_contract(&app, clock.as_ref()));
    }

    #[test]
    fn the_double_passes_the_reopenings_contract() {
        let (app, _storage, clock) = MemoryStorage::wire_with_clock();
        complete(check_reopenings_contract(&app, clock.as_ref()));
    }

    #[test]
    fn the_double_passes_the_deliveries_contract() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        complete(check_deliveries_contract(&Deliveries {
            app: &app,
            relay: storage.as_ref(),
            ledger: storage.as_ref(),
            passage: clock.as_ref(),
        }));
    }

    #[test]
    fn no_order_of_two_nodes_over_the_double_loses_or_reorders_an_event() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let deliveries = Deliveries {
            app: &app,
            relay: storage.as_ref(),
            ledger: storage.as_ref(),
            passage: clock.as_ref(),
        };
        complete(check_that_no_order_of_two_nodes_loses_or_reorders_an_event(
            &deliveries,
            40,
            400,
        ));
    }

    #[test]
    fn the_double_passes_the_outbox_contract() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        complete(check_outbox_contract(
            &app,
            storage.as_ref(),
            clock.as_ref(),
        ));
    }

    /// A unit of work that read a notice before the relay settled it, and
    /// commits after: the notice does not come back.
    #[test]
    fn a_notice_settled_while_a_unit_was_open_stays_settled_once_it_commits() {
        use crate::events::Channel;
        use crate::events::backchannel::{
            NoticeChoice, NoticeClaim, NoticeClaimed, NoticeCrowds, NoticeRelay,
        };
        use crate::events::relay::{Claim, Settled, Settlement};
        use crate::ids::mint_id;
        use crate::testkit::contract::notices::keep_pairs_to_tell;
        use crate::testkit::fixtures::create_realm;

        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 1));
        let round =
            crate::events::backchannel::deferred::write_deferred_notices(&app, storage.as_ref());
        assert_eq!(complete(round).map(|round| round.written), Ok(1));
        let work = complete(app.storage.begin(scope)).expect("a unit of work");
        let claim = Claim {
            token: mint_id(&app).expect("an identifier"),
            held_for: time::Duration::seconds(30),
            passed_over: Vec::new(),
        };
        let asked = NoticeClaim {
            claim: &claim,
            left: time::Duration::seconds(15),
            choice: NoticeChoice::AdminsFirst,
            crowded: &NoticeCrowds::default(),
        };
        let Ok(NoticeClaimed::Notice(notice)) = complete(storage.claim_notice(&asked)) else {
            panic!("the notice");
        };
        let left = time::Duration::seconds(15);
        let settled = complete(storage.settle_notice(&notice.message, Settlement::Removed, left));
        assert_eq!(settled, Ok(Settled::Written));

        complete(work.commit()).expect("a commit");

        assert!(storage.list_outbox(Channel::BackchannelLogout).is_empty());
    }

    /// A unit of work takes the pairs a realm keeps; a request keeps another
    /// pair of that realm and commits before it: the pair it kept stays.
    #[test]
    fn a_pair_kept_while_a_unit_took_those_of_its_realm_stays_once_it_commits() {
        use crate::testkit::contract::notices::{
            NO_CLIENT_BOUND, keep_pairs_to_tell, keep_served_pairs, serve_clients_to_tell,
        };
        use crate::testkit::fixtures::create_realm;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 1));
        let kept = complete(serve_clients_to_tell(&app, scope, 1));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let taken = complete(work.take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now()));
        assert_eq!(taken.map(|taken| taken.pairs.len()), Ok(1));
        complete(keep_served_pairs(&app, scope, &kept));

        complete(work.commit()).expect("a commit");

        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let left = complete(work.take_deferred_pairs(10, 10, &NO_CLIENT_BOUND, app.now()))
            .expect("the pairs");
        let told: Vec<&str> = left
            .pairs
            .iter()
            .map(|pair| pair.client.client_id.as_str())
            .collect();
        assert_eq!(told, [kept.clients[0].as_str()]);
    }

    #[test]
    fn the_double_passes_the_subjects_contract() {
        let (app, _) = MemoryStorage::wire();
        complete(crate::testkit::contract::subjects::check_subjects_contract(
            &app,
        ));
    }

    #[test]
    fn the_double_passes_the_notices_contract() {
        use crate::testkit::contract::notices::check_notices_contract;

        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let mail: &dyn crate::events::relay::Relay = storage.as_ref();
        complete(check_notices_contract(
            &app,
            storage.as_ref(),
            mail,
            clock.as_ref(),
        ));
    }
}

//! The pairs of a session and the client it is to tell that an ending kept
//! past the hundred it signs at once, or that a sign-in kept when it ended
//! the oldest session of a person, or held when a factor ended the others. A
//! node signs them soon after, by sets of [`MOST_PAIRS_PER_SET`] of a realm,
//! [`MOST_SETS_PER_REALM`] a round at most, those of clients an
//! administrator made first, each in a unit of work of the realm, as the ending
//! would have: written in the outbox, then posted as any notice. A set waits
//! for its places in the order asked, [`DEFERRED_PATIENCE`] at most, and a
//! request takes one only when it is free now: a place given back goes to the
//! set before any request of the tenant, which keeps its pairs meanwhile.
//!
//! The tokens the rounds wrote for a tenant take its room in the outbox, those
//! of clients that registered themselves to their share alone, read as each
//! round starts, whatever realm or node wrote them, until they leave. Past
//! its room, its pairs wait unsigned, where they live ten minutes, rather
//! than signed in the outbox, where a token lives two. Of that room, a
//! client of a realm holds [`MOST_UNPOSTED_PER_CLIENT`] at most, or
//! [`MOST_UNPOSTED_PER_SELF_REGISTERED`]: past it, a set passes its pairs
//! over and takes those of the other clients.

use std::collections::HashMap;

use uuid::Uuid;

use super::{CatchUpRoom, DeferringRealm, NoticeRelay};
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::events::NoticeSource;
use crate::login::session::{Telling, describe_telling, write_logout_notices};
use crate::login::store::ClientAllowances;
use crate::oidc::discovery::name_issuer;
use crate::ports::crypto::SigningTurn;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};
use crate::tokens::mint::PlacesTaken;

/// The most realms a round looks at: the others wait for the next.
const MOST_REALMS_PER_ROUND: u32 = 100;

/// How many pairs of a realm a set signs: a set holds a place to sign for as
/// long as it signs, a request of the tenant keeping its pairs meanwhile.
pub const MOST_PAIRS_PER_SET: u32 = 25;

/// How long the first set of a realm in a round waits for its places:
/// several times what a request keeps one, a hundred tokens at some 1.6 ms a
/// signature of RSA 3072. Past it, the realms of the tenant wait for the next
/// round, or the round ends when the places of the node were the ones taken.
/// A set waits with its unit of work open: one connection of the node at
/// most. The next sets of the realm take their places at once, or none.
pub const DEFERRED_PATIENCE: std::time::Duration = std::time::Duration::from_secs(1);

/// How many sets of one realm a round signs at most, one after the other
/// while each was full: a realm behind is caught up faster, and the others
/// wait no longer than these for their turn.
pub const MOST_SETS_PER_REALM: u32 = 4;

/// The room of a tenant: the most tokens a round lets the rounds keep of it
/// in the outbox, a set written only while a whole one fits. Two nodes whose
/// rounds cross may each fill it.
pub const MOST_UNPOSTED_PER_TENANT: u32 = 100;

/// Of them, the most of clients that registered themselves: those of clients
/// an administrator made keep the rest as each round reads it, whatever the
/// others do.
pub const MOST_UNPOSTED_SELF_REGISTERED: u32 = 25;

/// Of the room, the most of one client an administrator made, as each round
/// reads it: past it, the other clients of its realm keep the rest.
pub const MOST_UNPOSTED_PER_CLIENT: u32 = 25;

/// Of their share, the most of one client that registered itself.
pub const MOST_UNPOSTED_PER_SELF_REGISTERED: u32 = 5;

const CATCH_UP_ROOM: CatchUpRoom = CatchUpRoom {
    tokens: MOST_UNPOSTED_PER_TENANT,
    self_registered: MOST_UNPOSTED_SELF_REGISTERED,
    set: MOST_PAIRS_PER_SET,
};

/// What one round of the pairs kept did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeferredReport {
    /// Logout tokens written in the outbox.
    pub written: u32,
    /// Pairs removed unsigned: kept past their lifetime, or of a client
    /// gone, disabled, without an address or moved, or whose token could not
    /// be signed, sealed or kept.
    pub dropped: u32,
    /// Realms put off to a later round: no place to sign of their tenant or
    /// of the node came in time, or the storage did not answer. The round
    /// passes over the realms of a tenant without a place, and stops at the
    /// others.
    pub put_off: u32,
    /// Realms of tenants whose room in the outbox takes no whole set: neither
    /// resolved nor given a unit.
    pub held_back: u32,
    /// Realms whose set failed otherwise: said, and passed over.
    pub failed: u32,
    /// Whether a realm was left with its last set full, no place lacking, its
    /// tenant with room for another and the share of clients that registered
    /// themselves unspent by it: the next round may follow at once.
    pub ready: bool,
}

/// The room of a tenant in the outbox as a round goes: the tokens that take
/// it, and what is left of the share of clients that registered themselves.
struct Room {
    taken: u32,
    self_registered: u32,
}

impl Room {
    fn read(realm: &DeferringRealm) -> Self {
        Self {
            taken: realm.unposted,
            self_registered: MOST_UNPOSTED_SELF_REGISTERED
                .saturating_sub(realm.unposted_self_registered),
        }
    }

    fn takes_a_set(&self) -> bool {
        !CATCH_UP_ROOM.holds_back(self.taken)
    }
}

/// What each client of a realm may still be written as a round goes: its
/// bound less its tokens in the outbox as the round read them, less what
/// the sets of the round wrote it since.
struct Allowances(HashMap<String, u32>);

impl Allowances {
    fn read(realm: &DeferringRealm) -> Self {
        let left = realm.clients.iter().map(|client| {
            let bound = bound_client(client.self_registered);
            (
                client.client_id.clone(),
                bound.saturating_sub(client.unposted),
            )
        });
        Self(left.collect())
    }

    fn count_written(&mut self, client_id: &str, self_registered: bool) {
        let left = self
            .0
            .entry(client_id.to_owned())
            .or_insert_with(|| bound_client(self_registered));
        *left = left.saturating_sub(1);
    }

    fn allow_set(&self) -> ClientAllowances {
        ClientAllowances {
            admin_made: MOST_UNPOSTED_PER_CLIENT,
            self_registered: MOST_UNPOSTED_PER_SELF_REGISTERED,
            named: self
                .0
                .iter()
                .map(|(id, left)| (id.clone(), *left))
                .collect(),
        }
    }
}

/// The most tokens of the catch-up of one client the outbox holds.
fn bound_client(self_registered: bool) -> u32 {
    if self_registered {
        MOST_UNPOSTED_PER_SELF_REGISTERED
    } else {
        MOST_UNPOSTED_PER_CLIENT
    }
}

/// Signs and writes the sets of the pairs kept of each realm that keeps
/// some, and removes them, the realms of tenants with room in the outbox
/// first, starting at one drawn at random among them: nodes that run rounds
/// at once start apart. A realm of a tenant without room for a whole set is
/// held back, neither resolved nor given a unit. A realm whose tenant gives
/// its set no place in time is passed over, with the next realms of that
/// tenant; one whose set finds no place of the node in time, or the storage
/// unreachable, ends the round, which a later one takes again; one gone or
/// disabled meanwhile is passed over, and one whose set fails otherwise is
/// said, and passed over.
///
/// # Errors
///
/// Returns the failure of the relay that lists the realms.
pub async fn write_deferred_notices(
    app: &App,
    relay: &dyn NoticeRelay,
) -> Result<DeferredReport, Failure> {
    let listed = relay
        .list_deferring_realms(MOST_REALMS_PER_ROUND, CATCH_UP_ROOM)
        .await?;
    let (mut realms, held): (Vec<DeferringRealm>, Vec<DeferringRealm>) = listed
        .into_iter()
        .partition(|realm| Room::read(realm).takes_a_set());
    let mut report = DeferredReport {
        held_back: u32::try_from(held.len()).unwrap_or(u32::MAX),
        ..DeferredReport::default()
    };
    let mut drawn = [0_u8; 2];
    if !realms.is_empty() && app.random.fill(&mut drawn).is_ok() {
        let start = usize::from(u16::from_le_bytes(drawn)) % realms.len();
        realms.rotate_left(start);
    }
    let mut rooms: HashMap<Uuid, Room> = HashMap::new();
    let mut busy: Vec<Uuid> = Vec::new();
    for realm in realms {
        let room = rooms
            .entry(realm.tenant)
            .or_insert_with(|| Room::read(&realm));
        if !room.takes_a_set() {
            report.held_back += 1;
            continue;
        }
        if busy.contains(&realm.tenant) {
            report.put_off += 1;
            continue;
        }
        let failure = match resolve_realm(app, &realm.name).await {
            Ok((name, scope)) => {
                let mut allowances = Allowances::read(&realm);
                let (written, end) = write_sets_of(app, &name, scope, room, &mut allowances).await;
                report.written += written.written;
                report.dropped += written.dropped;
                report.ready |= written.ready;
                match end {
                    SetsEnd::Done => continue,
                    SetsEnd::Taken(PlacesTaken::OfTheTenant) => {
                        report.put_off += 1;
                        busy.push(realm.tenant);
                        continue;
                    }
                    SetsEnd::Taken(PlacesTaken::OfTheNode) => {
                        report.put_off += 1;
                        break;
                    }
                    SetsEnd::Failed(failure) => failure,
                }
            }
            Err(failure) => failure,
        };
        if failure.code == ErrorCode::StorageUnavailable {
            report.put_off += 1;
            break;
        }
        if failure.code != ErrorCode::RealmNotFound {
            tracing::error!(
                realm = realm.name.as_str(),
                code = failure.code.slug(),
                "the pairs kept of a realm cannot be told now"
            );
            report.failed += 1;
        }
    }
    Ok(report)
}

/// How the sets of a realm ended.
enum SetsEnd {
    /// The last was not full or spent the share of clients that registered
    /// themselves, the room or the most of sets was reached, or a place lacked.
    Done,
    /// The first found the places named taken in time.
    Taken(PlacesTaken),
    Failed(Failure),
}

/// Signs and writes the sets of the pairs of a realm, one after the other
/// while each was full and the room of its tenant takes another,
/// [`MOST_SETS_PER_REALM`] at most, each taking no more pairs of clients
/// that registered themselves than their share has room for, nor of a
/// client than `allowances` lets; takes what they wrote from `room` and
/// from `allowances`, and says what the sets written before an end did. The
/// first waits for its places; the others take them at once or end the sets
/// of the realm, leaving the next round to rest.
async fn write_sets_of(
    app: &App,
    name: &RealmName,
    scope: RealmScope,
    room: &mut Room,
    allowances: &mut Allowances,
) -> (DeferredReport, SetsEnd) {
    let mut report = DeferredReport::default();
    for at in 0..MOST_SETS_PER_REALM {
        let patience = if at == 0 {
            DEFERRED_PATIENCE
        } else {
            std::time::Duration::ZERO
        };
        let allowed = allowances.allow_set();
        let written = write_deferred_of(app, name, scope, patience, room.self_registered, &allowed);
        let set = match written.await {
            Ok(Ok(set)) => set,
            Ok(Err(_)) if at > 0 => {
                report.ready = false;
                break;
            }
            Ok(Err(taken)) => return (report, SetsEnd::Taken(taken)),
            Err(failure) => return (report, SetsEnd::Failed(failure)),
        };
        for (client_id, self_registered) in &set.written_to {
            allowances.count_written(client_id, *self_registered);
        }
        room.taken = room.taken.saturating_add(set.written);
        room.self_registered = room.self_registered.saturating_sub(set.self_registered);
        report.written += set.written;
        report.dropped += set.dropped;
        // Pairs of clients that registered themselves come last: a set that
        // took the last of their share left none of another client behind.
        let share_spent = set.self_registered > 0 && room.self_registered == 0;
        report.ready = set.full && room.takes_a_set() && !share_spent;
        if !report.ready {
            break;
        }
    }
    (report, SetsEnd::Done)
}

/// What one set did.
struct SetWritten {
    written: u32,
    /// Of the tokens written, those of clients that registered themselves.
    self_registered: u32,
    /// The client of each token written, and whether it registered itself.
    written_to: Vec<(String, bool)>,
    dropped: u32,
    /// It took as many pairs as it asked, or left some to the bound of their
    /// client: others are likely kept.
    full: bool,
}

/// Signs and writes a set of the pairs of a realm, `most_self_registered` of
/// clients that registered themselves at most and of each client what
/// `allowed` lets, its places waited for `patience` at most, or gives them
/// back when none came in time.
async fn write_deferred_of(
    app: &App,
    name: &RealmName,
    scope: RealmScope,
    patience: std::time::Duration,
    most_self_registered: u32,
    allowed: &ClientAllowances,
) -> Result<Result<SetWritten, PlacesTaken>, Failure> {
    let issuer = name_issuer(&app.settings, name);
    let mut work = app.storage.begin(scope).await?;
    let taken = work
        .take_deferred_pairs(MOST_PAIRS_PER_SET, most_self_registered, allowed, app.now())
        .await?;
    let telling: Vec<Telling> = taken
        .pairs
        .iter()
        .filter_map(|pair| describe_telling(&pair.client, pair.session, pair.person))
        .collect();
    let turn = SigningTurn {
        tenant: scope.tenant(),
        deadline: std::time::Instant::now() + patience,
    };
    let source = NoticeSource::Deferred;
    let written =
        match write_logout_notices(app, work.as_mut(), &issuer, &telling, turn, source).await? {
            Ok(written) => written,
            Err(taken) => return Ok(Err(taken)),
        };
    work.commit().await?;
    let count = |of: usize| u32::try_from(of).unwrap_or(u32::MAX);
    let written_to: Vec<(String, bool)> = telling
        .iter()
        .zip(&written)
        .filter(|(_, written)| **written)
        .map(|(told, _)| (told.client_id.clone(), told.public_only))
        .collect();
    let self_registered = written_to.iter().filter(|(_, itself)| *itself).count();
    let written = count(written_to.len());
    let unsigned = count(taken.pairs.len()).saturating_sub(written);
    let dropped = u32::try_from(taken.dropped)
        .unwrap_or(u32::MAX)
        .saturating_add(unsigned);
    if dropped > 0 {
        tracing::warn!(
            realm = %scope.realm().as_uuid(),
            dropped,
            "pairs of a session and its client kept to be told were removed untold"
        );
    }
    // A set that took as many as it may leaves some behind, likely; one cut
    // short leaves those of other clients, which the next one reads.
    let full = taken.cut_short
        || count(taken.pairs.len()).saturating_add(count_dropped(taken.dropped))
            >= MOST_PAIRS_PER_SET;
    Ok(Ok(SetWritten {
        written,
        self_registered: count(self_registered),
        written_to,
        dropped,
        full,
    }))
}

fn count_dropped(dropped: u64) -> u32 {
    u32::try_from(dropped).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use uuid::Uuid;

    use super::{
        DEFERRED_PATIENCE, DeferredReport, MOST_PAIRS_PER_SET, MOST_SETS_PER_REALM,
        MOST_UNPOSTED_PER_CLIENT, MOST_UNPOSTED_PER_SELF_REGISTERED, write_deferred_notices,
    };
    use crate::app::App;
    use crate::clients::register::ClientChecker;
    use crate::events::backchannel::enqueue::enqueue_logout_notices;
    use crate::events::backchannel::{
        CatchUpRoom, DeferringRealm, LogoutNotice, NoticeChoice, NoticeClaim, NoticeClaimed,
        NoticeCrowds, NoticeRelay,
    };
    use crate::events::relay::{Claim, ClaimedMessage, ExpiredMessage, Settled, Settlement};
    use crate::events::{Channel, NoticeSource};
    use crate::ids::mint_id;
    use crate::ports::crypto::{
        CryptoFailure, GeneratedSigningKey, KeyCheckLane, KeyMakingFailure, KeyMakingGuard,
        SignatureAlgorithm, SignedSet, Signer, SigningSet, SigningTurn,
    };
    use crate::ports::storage::{StorageError, StorageUnavailable};
    use crate::secret::Secret;
    use crate::tenancy::{RealmScope, TenantId};
    use crate::testkit::contract::notices::{
        keep_pairs_of_client, keep_pairs_to_tell, keep_self_registered_pairs_to_tell,
        register_client_to_tell,
    };
    use crate::testkit::crypto::WeakSigner;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;

    fn report(written: u32, dropped: u32, put_off: u32) -> DeferredReport {
        DeferredReport {
            written,
            dropped,
            put_off,
            ..DeferredReport::default()
        }
    }

    /// The pairs of two realms of two tenants are each written, in their
    /// realm, once.
    #[test]
    fn the_pairs_kept_in_two_tenants_are_each_written_once() {
        let (app, storage) = MemoryStorage::wire();
        for name in ["acme", "globex"] {
            let scope = complete(create_realm(&app, name));
            complete(keep_pairs_to_tell(&app, scope, 1));
        }

        let first = complete(write_deferred_notices(&app, storage.as_ref()));
        let then = complete(write_deferred_notices(&app, storage.as_ref()));

        assert_eq!(first, Ok(report(2, 0, 0)));
        assert_eq!(then, Ok(report(0, 0, 0)), "removed once written");
        assert_eq!(storage.list_outbox(Channel::BackchannelLogout).len(), 2);
    }

    /// Three pairs find no place of the node in time: the realm waits for a
    /// later round, its pairs kept, and the round goes no further; they are
    /// written once a place is free, each set waiting its turn a second at
    /// most.
    #[test]
    fn a_realm_whose_pairs_find_no_place_to_sign_ends_the_round() {
        let (mut app, storage) = MemoryStorage::wire();
        for name in ["acme", "globex"] {
            let scope = complete(create_realm(&app, name));
            complete(keep_pairs_to_tell(&app, scope, 3));
        }
        app.signer = Arc::new(WeakSigner::busy());

        let busy = complete(write_deferred_notices(&app, storage.as_ref()));

        assert_eq!(busy, Ok(report(0, 0, 1)), "the first refusal ends it");
        assert!(storage.list_outbox(Channel::BackchannelLogout).is_empty());
        let signer = Arc::new(WeakSigner::default());
        app.signer = signer.clone();
        let asked = std::time::Instant::now();
        let written = complete(write_deferred_notices(&app, storage.as_ref()));
        assert_eq!(written, Ok(report(6, 0, 0)));
        let turns = signer.list_turns();
        assert_eq!(turns.len(), 2);
        let (earliest, latest) = (
            asked + DEFERRED_PATIENCE,
            std::time::Instant::now() + DEFERRED_PATIENCE,
        );
        assert!(
            turns
                .iter()
                .all(|turn| turn.deadline >= earliest && turn.deadline <= latest),
            "a second from when it asks"
        );
    }

    /// A signer that answers sets of one tenant with no signature at all.
    struct BrokenFor(WeakSigner, TenantId);

    #[async_trait::async_trait]
    impl Signer for BrokenFor {
        fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
            self.0.signs_in(algorithm)
        }

        async fn generate_key(
            &self,
            algorithm: SignatureAlgorithm,
            guard: KeyMakingGuard,
        ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
            self.0.generate_key(algorithm, guard).await
        }

        fn sign(
            &self,
            algorithm: SignatureAlgorithm,
            private_key: &Secret,
            message: &[u8],
        ) -> Result<Vec<u8>, CryptoFailure> {
            self.0.sign(algorithm, private_key, message)
        }

        async fn sign_all(
            &self,
            sets: Vec<SigningSet<'_>>,
            turn: SigningTurn,
        ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
            if turn.tenant == self.1 {
                return Ok(sets.iter().map(|_| Ok(Vec::new())).collect());
            }
            self.0.sign_all(sets, turn).await
        }

        async fn check_client_keys(
            &self,
            keys: Vec<(SignatureAlgorithm, serde_json::Value)>,
            lane: KeyCheckLane,
            guard: KeyMakingGuard,
        ) -> Result<bool, KeyMakingFailure> {
            self.0.check_client_keys(keys, lane, guard).await
        }

        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            public_jwk: &serde_json::Value,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, CryptoFailure> {
            self.0.verify(algorithm, public_jwk, message, signature)
        }
    }

    /// The set of a realm fails: it is said and passed over, and the next
    /// realm is written in the same round, whichever comes first.
    #[test]
    fn a_realm_whose_set_fails_is_passed_over_and_the_round_goes_on() {
        let (mut app, storage) = MemoryStorage::wire();
        let mut scopes = Vec::new();
        for name in ["acme", "globex"] {
            let scope = complete(create_realm(&app, name));
            complete(keep_pairs_to_tell(&app, scope, 3));
            scopes.push(scope);
        }
        app.signer = Arc::new(BrokenFor(WeakSigner::default(), scopes[0].tenant()));

        let round = complete(write_deferred_notices(&app, storage.as_ref()));

        let round = round.expect("a round");
        assert_eq!((round.written, round.failed), (3, 1));
    }

    /// A signer whose places of one tenant are all taken, and how many turns
    /// of that tenant asked them.
    struct TenantHeld(WeakSigner, TenantId, AtomicUsize);

    #[async_trait::async_trait]
    impl Signer for TenantHeld {
        fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
            self.0.signs_in(algorithm)
        }

        async fn generate_key(
            &self,
            algorithm: SignatureAlgorithm,
            guard: KeyMakingGuard,
        ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
            self.0.generate_key(algorithm, guard).await
        }

        fn sign(
            &self,
            algorithm: SignatureAlgorithm,
            private_key: &Secret,
            message: &[u8],
        ) -> Result<Vec<u8>, CryptoFailure> {
            self.0.sign(algorithm, private_key, message)
        }

        async fn sign_all(
            &self,
            sets: Vec<SigningSet<'_>>,
            turn: SigningTurn,
        ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
            if turn.tenant == self.1 {
                self.2.fetch_add(1, Ordering::SeqCst);
                return Err(KeyMakingFailure::TenantBusy);
            }
            self.0.sign_all(sets, turn).await
        }

        async fn check_client_keys(
            &self,
            keys: Vec<(SignatureAlgorithm, serde_json::Value)>,
            lane: KeyCheckLane,
            guard: KeyMakingGuard,
        ) -> Result<bool, KeyMakingFailure> {
            self.0.check_client_keys(keys, lane, guard).await
        }

        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            public_jwk: &serde_json::Value,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, CryptoFailure> {
            self.0.verify(algorithm, public_jwk, message, signature)
        }
    }

    /// The places of one tenant are all taken: its realm is passed over, and
    /// a realm of another tenant is written its sets at each round, whichever
    /// comes first, its tokens posted between two.
    #[test]
    fn a_tenant_whose_places_are_taken_holds_up_no_other_tenant() {
        let (mut app, storage) = MemoryStorage::wire();
        let held = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, held, 75));
        let other = complete(create_realm(&app, "globex"));
        complete(keep_pairs_to_tell(&app, other, 300));
        let signer = TenantHeld(WeakSigner::default(), held.tenant(), AtomicUsize::new(0));
        app.signer = Arc::new(signer);

        for round in 0..3 {
            let report = complete(write_deferred_notices(&app, storage.as_ref()));

            let report = report.expect("a round");
            assert_eq!(report.written, 100, "round {round}: {report:?}");
            post_notices(&app, &storage, 100);
        }
    }

    /// The places of a tenant are taken: a round asks them for one set of
    /// that tenant, and passes over the others.
    #[test]
    fn a_tenant_without_a_place_is_asked_once_a_round() {
        let (mut app, storage) = MemoryStorage::wire();
        let held = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, held, 3));
        let signer = TenantHeld(WeakSigner::default(), held.tenant(), AtomicUsize::new(0));
        let signer = Arc::new(signer);
        app.signer = signer.clone();
        // The same realm listed twice stands for two realms of one tenant.
        let relay = ListingBesides(Arc::clone(&storage), "acme");

        let round = complete(write_deferred_notices(&app, &relay));

        assert_eq!(round, Ok(report(0, 0, 2)));
        assert_eq!(signer.2.load(Ordering::SeqCst), 1);
    }

    /// A set of pairs of clients removed since is full though it writes
    /// nothing, and takes none of the room of its tenant: the next set of the
    /// realm follows in the round. A round says it left a full set behind
    /// whichever realm left it, the last or not.
    #[test]
    fn a_set_that_only_removed_pairs_is_followed_by_the_next_in_the_round() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        for client_id in complete(keep_pairs_to_tell(&app, scope, 25)) {
            storage.remove_client(&client_id);
        }
        clock.advance(std::time::Duration::from_secs(1));
        complete(keep_pairs_to_tell(&app, scope, 1));
        for name in ["globex", "initech"] {
            let other = complete(create_realm(&app, name));
            complete(keep_pairs_to_tell(&app, other, 3));
        }
        let behind = complete(create_realm(&app, "umbrella"));
        for client_id in complete(keep_pairs_to_tell(&app, behind, 100)) {
            storage.remove_client(&client_id);
        }
        clock.advance(std::time::Duration::from_secs(1));
        complete(keep_pairs_to_tell(&app, behind, 25));

        let round = complete(write_deferred_notices(&app, storage.as_ref()));

        let round = round.expect("a round");
        assert_eq!((round.written, round.dropped), (1 + 3 + 3, 25 + 100));
        assert!(round.ready, "umbrella left a full set behind");
    }

    /// A relay that lists a realm besides those that keep pairs, first.
    struct ListingBesides(Arc<MemoryStorage>, &'static str);

    #[async_trait::async_trait]
    impl NoticeRelay for ListingBesides {
        async fn claim_notice(
            &self,
            claim: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            self.0.claim_notice(claim).await
        }

        async fn settle_notice(
            &self,
            claimed: &ClaimedMessage,
            settlement: Settlement,
            left: time::Duration,
        ) -> Result<Settled, StorageError> {
            self.0.settle_notice(claimed, settlement, left).await
        }

        async fn remove_expired_notices(
            &self,
            most: u32,
            left: time::Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            self.0.remove_expired_notices(most, left).await
        }

        async fn list_deferring_realms(
            &self,
            most: u32,
            room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            let listed = self.0.list_deferring_realms(most, room).await?;
            let named = listed.iter().find(|realm| realm.name == self.1);
            let besides = named.cloned().unwrap_or_else(|| DeferringRealm {
                name: self.1.to_owned(),
                tenant: Uuid::nil(),
                unposted: 0,
                unposted_self_registered: 0,
                clients: Vec::new(),
            });
            Ok(std::iter::once(besides).chain(listed).collect())
        }
    }

    /// A relay that lists one realm, whatever the storage holds, and has no
    /// notice.
    struct ListingOne(DeferringRealm);

    #[async_trait::async_trait]
    impl NoticeRelay for ListingOne {
        async fn claim_notice(
            &self,
            _claim: &NoticeClaim<'_>,
        ) -> Result<NoticeClaimed, StorageError> {
            Ok(NoticeClaimed::Nothing)
        }

        async fn settle_notice(
            &self,
            _claimed: &ClaimedMessage,
            _settlement: Settlement,
            _left: time::Duration,
        ) -> Result<Settled, StorageError> {
            Ok(Settled::ClaimLost)
        }

        async fn remove_expired_notices(
            &self,
            _most: u32,
            _left: time::Duration,
        ) -> Result<Vec<ExpiredMessage>, StorageError> {
            Ok(Vec::new())
        }

        async fn list_deferring_realms(
            &self,
            _most: u32,
            _room: CatchUpRoom,
        ) -> Result<Vec<DeferringRealm>, StorageError> {
            Ok(vec![self.0.clone()])
        }
    }

    /// A realm listed whose tenant has no room for a set is held back
    /// unresolved: a storage that answers nothing puts nothing off.
    #[test]
    fn a_realm_of_a_tenant_without_room_is_held_back_unresolved() {
        let (app, storage) = MemoryStorage::wire();
        storage.fail_with(StorageUnavailable::Unreachable);
        let full = DeferringRealm {
            name: "acme".to_owned(),
            tenant: Uuid::from_u128(1),
            unposted: 100,
            unposted_self_registered: 0,
            clients: Vec::new(),
        };

        let round = complete(write_deferred_notices(&app, &ListingOne(full)));

        let held_back = DeferredReport {
            held_back: 1,
            ..DeferredReport::default()
        };
        assert_eq!(round, Ok(held_back));
    }

    /// A realm gone or disabled since it was listed is passed over, and
    /// counts as no failure.
    #[test]
    fn a_realm_gone_since_it_was_listed_is_passed_over() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 1));
        let relay = ListingBesides(Arc::clone(&storage), "gone");

        let round = complete(write_deferred_notices(&app, &relay));

        assert_eq!(round, Ok(report(1, 0, 0)));
    }

    /// A set takes twenty-five pairs at most; a round takes the sets of a
    /// realm one after the other while each was full and its tenant has room
    /// for another, four at most, and says when it left a full one behind.
    #[test]
    fn a_round_takes_four_full_sets_of_a_realm_at_most_while_its_tenant_has_room() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        for client_id in complete(keep_pairs_to_tell(&app, scope, 125)) {
            storage.remove_client(&client_id);
        }
        let removed = complete(write_deferred_notices(&app, storage.as_ref()));
        let removed_then = complete(write_deferred_notices(&app, storage.as_ref()));
        complete(keep_pairs_to_tell(&app, scope, 125));

        let first = complete(write_deferred_notices(&app, storage.as_ref()));
        post_notices(&app, &storage, 100);
        let then = complete(write_deferred_notices(&app, storage.as_ref()));

        assert_eq!((MOST_PAIRS_PER_SET, MOST_SETS_PER_REALM), (25, 4));
        let left = DeferredReport {
            ready: true,
            ..report(0, 100, 0)
        };
        assert_eq!(removed, Ok(left), "four full sets, one left behind");
        assert_eq!(removed_then, Ok(report(0, 25, 0)), "the one left");
        assert_eq!(first, Ok(report(100, 0, 0)), "its room spent");
        assert_eq!(then, Ok(report(25, 0, 0)), "the one left, then none");
    }

    /// A pair kept a second short of its lifetime is still written.
    #[test]
    fn a_pair_kept_short_of_its_lifetime_is_written() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 1));
        clock.advance(std::time::Duration::from_secs(599));

        let round = complete(write_deferred_notices(&app, storage.as_ref()));

        assert_eq!(round, Ok(report(1, 0, 0)));
    }

    /// Posts `count` of the notices of the outbox, as the senders of a node
    /// would: each leaves it.
    fn post_notices(app: &App, storage: &MemoryStorage, count: usize) {
        for _ in 0..count {
            let claim = Claim {
                token: mint_id(app).expect("an identifier"),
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
                panic!("a notice to post");
            };
            let left = time::Duration::seconds(15);
            let settled =
                complete(storage.settle_notice(&notice.message, Settlement::Removed, left));
            assert_eq!(settled, Ok(Settled::Written));
        }
    }

    /// A round writes the room of a tenant, a hundred tokens, and none is
    /// posted: a round after it, of this node or of one that starts, writes
    /// nothing for that tenant and opens no unit. The outbox keeps its room.
    #[test]
    fn a_round_writes_nothing_for_a_tenant_whose_room_the_outbox_holds() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 150));

        let first = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        let units = storage.count_units_of_work();
        let then = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!(first.written, 100);
        let held_back = DeferredReport {
            held_back: 1,
            ..DeferredReport::default()
        };
        assert_eq!(then, held_back, "its room is taken");
        assert_eq!(storage.count_units_of_work(), units, "no unit for it");
        assert_eq!(storage.list_outbox(Channel::BackchannelLogout).len(), 100);
    }

    /// The room of a tenant opens as its tokens leave the outbox, and a round
    /// writes a set only once a whole set fits: not at twenty places, at
    /// twenty-five.
    #[test]
    fn a_round_writes_a_set_of_a_tenant_once_a_whole_set_fits_its_room() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 125));
        let first = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        assert_eq!(first.written, 100);

        post_notices(&app, &storage, 20);
        let short = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        post_notices(&app, &storage, 5);
        let fits = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!((short.written, short.held_back), (0, 1), "twenty places");
        assert_eq!(fits.written, 25, "twenty-five places");
    }

    /// Thirty tokens of a round wait in the outbox: the next round writes
    /// the sets of a realm while a whole one fits in the room of its tenant,
    /// two of them, and holds it back after.
    #[test]
    fn the_sets_of_a_realm_stop_once_the_room_of_its_tenant_takes_no_whole_one() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 30));
        let first = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        complete(keep_pairs_to_tell(&app, scope, 100));

        let next = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        let last = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!(first.written, 30);
        assert_eq!((next.written, next.ready), (50, false), "seventy places");
        assert_eq!((last.written, last.held_back), (0, 1), "twenty places");
    }

    /// Three hundred tokens a request wrote wait in the outbox of a tenant:
    /// the first round writes fifty pairs kept, all of them.
    #[test]
    fn the_tokens_a_request_wrote_take_none_of_the_room_of_the_catch_up() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let notices: Vec<LogoutNotice> = (0..300)
            .map(|at| LogoutNotice {
                client_id: format!("ended-{at}"),
                address: "https://rp.saffui.github.io/backchannel".to_owned(),
                token: "a.logout.token".to_owned(),
                expires_at: 0,
                public_only: false,
            })
            .collect();
        complete(async {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let key = work.read_data_key().await.expect("a read").expect("a key");
            let ending = NoticeSource::Ending;
            let written = enqueue_logout_notices(&app, work.as_mut(), &key, &notices, ending);
            let written = written.await.expect("the notices");
            assert!(written.iter().all(|written| *written));
            work.commit().await.expect("a commit");
        });
        complete(keep_pairs_to_tell(&app, scope, 50));

        let round = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!(round.written, 50);
    }

    /// Two realms of one tenant share its room, read once a round: the
    /// second is given what the first left, here nothing.
    #[test]
    fn the_realms_of_a_tenant_share_its_room_in_a_round() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 150));
        // The same realm listed twice stands for two realms of one tenant.
        let relay = ListingBesides(Arc::clone(&storage), "acme");

        let round = complete(write_deferred_notices(&app, &relay)).expect("a round");

        assert_eq!((round.written, round.held_back), (100, 1));
        assert_eq!(storage.list_outbox(Channel::BackchannelLogout).len(), 100);
    }

    /// A hundred clients that registered themselves and never answer, and as
    /// many more as sessions are ended: a round writes their share alone, and
    /// a pair of a client an administrator made kept after them is written by
    /// the next round.
    #[test]
    fn clients_that_registered_themselves_take_their_share_of_the_room_alone() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_self_registered_pairs_to_tell(&app, scope, 100));
        let units = storage.count_units_of_work();

        let first = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        let units = storage.count_units_of_work() - units;
        complete(keep_self_registered_pairs_to_tell(&app, scope, 100));
        let partner = complete(keep_pairs_to_tell(&app, scope, 1));
        let next = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!((first.written, first.ready), (25, false), "their share");
        assert_eq!(units, 1, "no set after the one that spent their share");
        assert_eq!(
            next.written, 1,
            "the pair of a client an administrator made"
        );
        let written = storage.list_outbox(Channel::BackchannelLogout);
        let told = written
            .iter()
            .filter_map(|(message, _)| message.recipient.as_ref());
        assert!(
            told.into_iter()
                .any(|recipient| recipient.client_id == partner[0])
        );
    }

    /// Writes `count` tokens of the catch-up for `client_id` in the outbox of
    /// the realm of `scope`, as a round of another node writes them.
    fn write_tokens_of(app: &App, scope: RealmScope, client_id: &str, count: usize, itself: bool) {
        let notices: Vec<LogoutNotice> = (0..count)
            .map(|_| LogoutNotice {
                client_id: client_id.to_owned(),
                address: "https://rp.saffui.github.io/backchannel".to_owned(),
                token: "a.logout.token".to_owned(),
                expires_at: 0,
                public_only: itself,
            })
            .collect();
        complete(async {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            let key = work.read_data_key().await.expect("a read").expect("a key");
            let deferred = NoticeSource::Deferred;
            let written = enqueue_logout_notices(app, work.as_mut(), &key, &notices, deferred);
            let written = written.await.expect("the notices");
            assert!(written.iter().all(|written| *written));
            work.commit().await.expect("a commit");
        });
    }

    /// How many tokens of `client_id` the outbox holds.
    fn count_tokens_of(storage: &MemoryStorage, client_id: &str) -> usize {
        let held = storage.list_outbox(Channel::BackchannelLogout);
        let recipients = held
            .iter()
            .filter_map(|(message, _)| message.recipient.as_ref());
        recipients
            .filter(|recipient| recipient.client_id == client_id)
            .count()
    }

    /// A hundred pairs of one client, none of its tokens in the outbox: a
    /// round writes twenty-five of them, the next none while those wait, and
    /// as many as left once some did.
    #[test]
    fn a_round_writes_twenty_five_tokens_of_one_client_at_most() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let administrator = ClientChecker::Administrator(scope.tenant());
        let one = complete(register_client_to_tell(&app, scope, administrator));
        complete(keep_pairs_of_client(&app, scope, &one, 100));

        let first = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        let held = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        post_notices(&app, &storage, 10);
        let then = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!(MOST_UNPOSTED_PER_CLIENT, 25);
        assert_eq!((first.written, held.written, then.written), (25, 0, 10));
        assert_eq!(count_tokens_of(&storage, &one), 25);
    }

    /// The tokens of a client in the outbox count to its bound, whichever
    /// node wrote them: at twenty-five a round passes it over and writes the
    /// pair of another client kept after its own; at twenty-four, one more
    /// of its own.
    #[test]
    fn a_client_is_passed_over_from_its_twenty_fifth_token_whoever_wrote_it() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        let administrator = ClientChecker::Administrator(scope.tenant());
        let failing = complete(register_client_to_tell(&app, scope, administrator));
        complete(keep_pairs_of_client(&app, scope, &failing, 10));
        write_tokens_of(&app, scope, &failing, 25, false);
        clock.advance(std::time::Duration::from_secs(1));
        let other = complete(keep_pairs_to_tell(&app, scope, 1)).remove(0);

        let passed = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");
        post_notices(&app, &storage, 1);
        let served = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!(passed.written, 1, "the other alone");
        assert_eq!(count_tokens_of(&storage, &other), 1);
        assert_eq!(served.written, 1, "one of its own at twenty-four");
        assert_eq!(count_tokens_of(&storage, &failing), 25);
    }

    /// A client that registered itself keeps a hundred pairs ahead of the one
    /// of another such client: a round writes five of the first, then the
    /// other, in the share of those clients.
    #[test]
    fn a_client_that_registered_itself_takes_five_tokens_of_their_share_at_most() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        let itself = ClientChecker::Registration(scope.realm());
        let failing = complete(register_client_to_tell(&app, scope, itself));
        complete(keep_pairs_of_client(&app, scope, &failing, 100));
        clock.advance(std::time::Duration::from_secs(1));
        let other = complete(keep_self_registered_pairs_to_tell(&app, scope, 1)).remove(0);

        let round = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        let held = (
            count_tokens_of(&storage, &failing),
            count_tokens_of(&storage, &other),
        );
        assert_eq!(MOST_UNPOSTED_PER_SELF_REGISTERED, 5);
        assert_eq!((round.written, held), (5 + 1, (5, 1)));
    }

    /// Two clients an administrator made hold twenty-five tokens each, and
    /// those that registered themselves their share: the room left takes a
    /// set, and a round writes in it the pair of another client kept after
    /// theirs.
    #[test]
    fn a_pair_of_another_client_is_written_while_two_hold_their_bound_and_the_share_is_full() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        let administrator = ClientChecker::Administrator(scope.tenant());
        for _ in 0..2 {
            let failing = complete(register_client_to_tell(&app, scope, administrator));
            complete(keep_pairs_of_client(&app, scope, &failing, 30));
            write_tokens_of(&app, scope, &failing, 25, false);
        }
        write_tokens_of(&app, scope, "itself", 25, true);
        clock.advance(std::time::Duration::from_secs(1));
        let other = complete(keep_pairs_to_tell(&app, scope, 1)).remove(0);

        let round = complete(write_deferred_notices(&app, storage.as_ref())).expect("a round");

        assert_eq!(round.written, 1);
        assert_eq!(count_tokens_of(&storage, &other), 1);
    }

    /// A pair kept ten minutes unsigned is removed untold, and counted.
    #[test]
    fn a_pair_kept_past_its_lifetime_is_removed_untold() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 1));
        clock.advance(std::time::Duration::from_mins(10));

        let round = complete(write_deferred_notices(&app, storage.as_ref()));

        assert_eq!(round, Ok(report(0, 1, 0)));
        assert!(storage.list_outbox(Channel::BackchannelLogout).is_empty());
    }
}

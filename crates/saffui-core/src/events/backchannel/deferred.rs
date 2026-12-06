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

use super::NoticeRelay;
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::login::session::{Telling, describe_telling, write_logout_notices};
use crate::oidc::discovery::name_issuer;
use crate::ports::crypto::SigningTurn;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope, TenantId};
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
    /// Realms whose set failed otherwise: said, and passed over.
    pub failed: u32,
    /// Whether a realm was left with its last set full, none ended for want
    /// of a place: another is likely ready, the next round may follow at once.
    pub ready: bool,
}

/// Signs and writes a set of the pairs kept of each realm that keeps some,
/// and removes them, starting at a realm drawn at random among them: nodes
/// that run rounds at once start apart. A realm whose tenant gives its set
/// no place in time is passed over, with the next realms of that tenant; one
/// whose set finds no place of the node in time, or the storage unreachable,
/// ends the round, which a later one takes again; one gone or disabled
/// meanwhile is passed over, and one whose set fails otherwise is said, and
/// passed over.
///
/// # Errors
///
/// Returns the failure of the relay that lists the realms.
pub async fn write_deferred_notices(
    app: &App,
    relay: &dyn NoticeRelay,
) -> Result<DeferredReport, Failure> {
    write_deferred_notices_by(app, relay, MOST_SETS_PER_REALM).await
}

/// As [`write_deferred_notices`], `most_sets` sets of a realm at most: one
/// while the senders of the node are behind.
///
/// # Errors
///
/// Returns the failure of the relay that lists the realms.
pub async fn write_deferred_notices_by(
    app: &App,
    relay: &dyn NoticeRelay,
    most_sets: u32,
) -> Result<DeferredReport, Failure> {
    let mut realms = relay.list_deferring_realms(MOST_REALMS_PER_ROUND).await?;
    let mut drawn = [0_u8; 2];
    if !realms.is_empty() && app.random.fill(&mut drawn).is_ok() {
        let start = usize::from(u16::from_le_bytes(drawn)) % realms.len();
        realms.rotate_left(start);
    }
    let mut report = DeferredReport::default();
    let mut held: Vec<TenantId> = Vec::new();
    for realm in realms {
        let failure = match resolve_realm(app, &realm).await {
            Ok((_, scope)) if held.contains(&scope.tenant()) => {
                report.put_off += 1;
                continue;
            }
            Ok((name, scope)) => {
                let (written, end) = write_sets_of(app, &name, scope, most_sets).await;
                report.written += written.written;
                report.dropped += written.dropped;
                report.ready |= written.ready;
                match end {
                    SetsEnd::Done => continue,
                    SetsEnd::Taken(PlacesTaken::OfTheTenant) => {
                        report.put_off += 1;
                        held.push(scope.tenant());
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
                realm,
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
    /// The last was not full, the most were written, or a set after the
    /// first found no place at once.
    Done,
    /// The first found the places named taken in time.
    Taken(PlacesTaken),
    Failed(Failure),
}

/// Signs and writes the sets of the pairs of a realm, one after the other
/// while each was full, `most_sets` at most, and says what the sets written
/// before an end did. The first waits for its places; the others take them
/// at once or end the sets of the realm, leaving the next round to rest.
async fn write_sets_of(
    app: &App,
    name: &RealmName,
    scope: RealmScope,
    most_sets: u32,
) -> (DeferredReport, SetsEnd) {
    let mut report = DeferredReport::default();
    for at in 0..most_sets {
        let patience = if at == 0 {
            DEFERRED_PATIENCE
        } else {
            std::time::Duration::ZERO
        };
        let set = match write_deferred_of(app, name, scope, patience).await {
            Ok(Ok(set)) => set,
            Ok(Err(_)) if at > 0 => {
                report.ready = false;
                break;
            }
            Ok(Err(taken)) => return (report, SetsEnd::Taken(taken)),
            Err(failure) => return (report, SetsEnd::Failed(failure)),
        };
        report.written += set.written;
        report.dropped += set.dropped;
        report.ready = set.ready;
        if !set.ready {
            break;
        }
    }
    (report, SetsEnd::Done)
}

/// Signs and writes a set of the pairs of a realm, its places waited for
/// `patience` at most, or gives them back when none came in time.
async fn write_deferred_of(
    app: &App,
    name: &RealmName,
    scope: RealmScope,
    patience: std::time::Duration,
) -> Result<Result<DeferredReport, PlacesTaken>, Failure> {
    let issuer = name_issuer(&app.settings, name);
    let mut work = app.storage.begin(scope).await?;
    let taken = work
        .take_deferred_pairs(MOST_PAIRS_PER_SET, app.now())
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
    let written = match write_logout_notices(app, work.as_mut(), &issuer, &telling, turn).await? {
        Ok(written) => written,
        Err(taken) => return Ok(Err(taken)),
    };
    work.commit().await?;
    let count = |of: usize| u32::try_from(of).unwrap_or(u32::MAX);
    let written = count(written.iter().filter(|written| **written).count());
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
    // A set that took as many as it may leaves some behind, likely.
    let ready =
        count(taken.pairs.len()).saturating_add(count_dropped(taken.dropped)) >= MOST_PAIRS_PER_SET;
    Ok(Ok(DeferredReport {
        written,
        dropped,
        ready,
        ..DeferredReport::default()
    }))
}

fn count_dropped(dropped: u64) -> u32 {
    u32::try_from(dropped).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        DEFERRED_PATIENCE, DeferredReport, MOST_PAIRS_PER_SET, MOST_SETS_PER_REALM,
        write_deferred_notices,
    };
    use crate::events::Channel;
    use crate::events::backchannel::{NoticeClaim, NoticeClaimed, NoticeRelay};
    use crate::events::relay::{ClaimedMessage, ExpiredMessage, Settled, Settlement};
    use crate::ports::crypto::{
        CryptoFailure, GeneratedSigningKey, KeyCheckLane, KeyMakingFailure, KeyMakingGuard,
        SignatureAlgorithm, SignedSet, Signer, SigningSet, SigningTurn,
    };
    use crate::ports::storage::StorageError;
    use crate::secret::Secret;
    use crate::tenancy::TenantId;
    use crate::testkit::contract::notices::keep_pairs_to_tell;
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
    /// comes first.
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
    /// nothing: the next set of the realm follows in the round. A round says
    /// it left a full set behind whichever realm left it, the last or not.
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
        complete(keep_pairs_to_tell(&app, behind, 125));

        let round = complete(write_deferred_notices(&app, storage.as_ref()));

        let round = round.expect("a round");
        assert_eq!((round.written, round.dropped), (1 + 3 + 3 + 100, 25));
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

        async fn list_deferring_realms(&self, most: u32) -> Result<Vec<String>, StorageError> {
            let mut realms = vec![self.1.to_owned()];
            realms.extend(self.0.list_deferring_realms(most).await?);
            Ok(realms)
        }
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
    /// realm one after the other while each was full, four at most, and says
    /// when it left a full one behind.
    #[test]
    fn a_round_takes_four_full_sets_of_a_realm_at_most_and_says_it_left_some() {
        let (app, storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(keep_pairs_to_tell(&app, scope, 125));

        let first = complete(write_deferred_notices(&app, storage.as_ref()));
        let then = complete(write_deferred_notices(&app, storage.as_ref()));

        assert_eq!((MOST_PAIRS_PER_SET, MOST_SETS_PER_REALM), (25, 4));
        let left = DeferredReport {
            ready: true,
            ..report(100, 0, 0)
        };
        assert_eq!(first, Ok(left), "four full sets, one left behind");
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

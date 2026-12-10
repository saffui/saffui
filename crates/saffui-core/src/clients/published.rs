//! The keys a client publishes at its `jwks_uri`, read by this node and kept
//! in its memory alone: fresh five minutes and read again apart in their last
//! thirty seconds, a read going out at most once in thirty seconds, by one
//! request at a time while the others are told the node is busy. What a read
//! begun for a request keeps serves the next. A set is checked before it
//! serves, on a lane of its own and one set at a time by a tenant, and not
//! again when read the same. A read that fails keeps nothing; one the node
//! turns away for its load is told so, and holds back no read it never sent.
//! A set read that finds no place to be checked waits out its thirty seconds
//! for a request to check it, and is never read twice for that. The sets of
//! clients that registered themselves are read, checked and kept apart:
//! another reader, another lane under a share of their realm, and a part of
//! the memory that never takes the place of a set of another client.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::Poll;
use std::time::Duration;

use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::assertion::{choose_client_key, read_published_key_set};
use super::{AssertionAlgorithm, Client, KeptProof, read_named_client_with_proof};
use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::events::webhooks::target::Destination;
use crate::ports::crypto::{KeyCheckLane, KeyMakingFailure, KeyMakingGuard};
use crate::ports::documents::{ApartWork, DocumentKind, DocumentRequest};
use crate::ports::storage::UnitOfWork;
use crate::tenancy::{RealmId, RealmScope, TenantId};

/// How long a set read serves, from the start of its read.
const FRESH_FOR: Duration = Duration::from_mins(5);

/// How long after a read went out no other goes, whatever came of it.
const READ_AGAIN_AFTER: Duration = Duration::from_secs(30);

/// How old a set is read again while it serves on: that read ends, or its
/// thirty seconds do, as the set stops serving.
const READ_AHEAD_AFTER: Duration = FRESH_FOR.saturating_sub(READ_AGAIN_AFTER);

/// The most sets a node keeps, of a tenant, and of a realm: an entry holds
/// 25 KiB at most as measured, 41 with a set waiting to be checked, 82 MiB in all.
const MOST_SETS: usize = 2_048;
const MOST_SETS_OF_A_TENANT: usize = MOST_SETS / 2;
const MOST_SETS_OF_A_REALM: usize = 256;

/// Of those, the most sets of clients that registered themselves: the rest
/// stays to the clients an administrator made.
const MOST_SELF_REGISTERED_SETS: usize = 512;
const MOST_SELF_REGISTERED_SETS_OF_A_TENANT: usize = 256;
const MOST_SELF_REGISTERED_SETS_OF_A_REALM: usize = 64;

/// Who made the client whose set is kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SetOrigin {
    Administered,
    SelfRegistered,
}

/// Where a set is read and for whom: two clients, or two realms, that name
/// one address are two sets. No `Debug`: the address may carry a token.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Place {
    tenant: TenantId,
    realm: RealmId,
    client: Uuid,
    url: String,
    origin: SetOrigin,
}

#[derive(Default)]
struct Kept {
    /// The set last read and checked, and when that read began.
    set: Option<(Value, Duration)>,
    /// When the last read that went out began: set once it did.
    tried_at: Option<Duration>,
    reading: bool,
    /// The set that read went out for, written once reduced, to be checked in
    /// its thirty seconds: dropped at the first look past them, or with the entry.
    unchecked: Option<Box<str>>,
    /// The digest of the set last checked.
    checked: Option<[u8; 32]>,
}

impl Kept {
    /// Whether thirty seconds passed since a read went out, if one did.
    fn may_be_read_again(&self, now: Duration) -> bool {
        self.tried_at
            .is_none_or(|at| now.saturating_sub(at) >= READ_AGAIN_AFTER)
    }
}

/// The sets of published keys this node read.
#[derive(Default)]
pub struct PublishedKeys {
    kept: Mutex<HashMap<Place, Kept>>,
}

/// What the node holds of a key a client signed with.
pub(crate) enum PublishedKey {
    /// The key, from a set read less than five minutes ago; and a turn to
    /// read that set again apart, in its last thirty seconds.
    Found(Value, Option<ReadTurn>),
    /// None: the set is to be read now on this turn, or checked as it was
    /// read in its thirty seconds.
    Read(ReadTurn),
    /// None, while another request reads or checks the set.
    Busy,
    /// None, and a read of the set went out less than thirty seconds ago.
    Missing,
}

/// The one read of a set at a time: given back when dropped, whatever
/// became of the read.
pub(crate) struct ReadTurn {
    keys: Arc<PublishedKeys>,
    place: Place,
    began: Duration,
    /// The set to check in place of a read.
    unchecked: Option<Box<str>>,
}

impl Drop for ReadTurn {
    fn drop(&mut self) {
        self.change(|kept| kept.reading = false);
    }
}

/// How the read of a set ended, for the request that waits for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadEnd {
    /// Kept, or refused for what it read or how it was answered.
    Done,
    /// Turned away for the load of the node.
    Busy,
}

impl PublishedKeys {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Place, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The key of `place` that verifies what was signed in an algorithm under
    /// a key identifier, from a set read less than five minutes before `now`;
    /// with a turn to read the set when no read goes on and none went out in
    /// thirty seconds: at once when it holds no key that signed, apart when
    /// it serves thirty seconds more at most. Within them, the turn checks
    /// the set that read went out for, if it waits to be.
    fn find_or_read(
        self: &Arc<Self>,
        place: &Place,
        signed: (AssertionAlgorithm, Option<&str>),
        now: Duration,
    ) -> PublishedKey {
        let mut kept = self.lock();
        if !kept.contains_key(place) {
            if !make_room(&mut kept, place, now) {
                return PublishedKey::Busy;
            }
            kept.insert(place.clone(), Kept::default());
        }
        let Some(entry) = kept.get_mut(place) else {
            return PublishedKey::Busy;
        };
        if entry.may_be_read_again(now) {
            entry.unchecked = None;
        }
        let found = find_fresh_key(entry, signed, now);
        let may_read = !entry.reading && entry.may_be_read_again(now);
        let due = entry
            .set
            .as_ref()
            .is_some_and(|(_, read_at)| now.saturating_sub(*read_at) >= READ_AHEAD_AFTER);
        match (found, may_read) {
            (Some(key), true) if due => {
                PublishedKey::Found(key, Some(self.begin_read(entry, place, now)))
            }
            (Some(key), _) => PublishedKey::Found(key, None),
            (None, true) => PublishedKey::Read(self.begin_read(entry, place, now)),
            (None, false) if entry.reading => PublishedKey::Busy,
            (None, false) => match (entry.unchecked.take(), entry.tried_at) {
                (Some(unchecked), Some(read_at)) => {
                    let mut turn = self.begin_read(entry, place, read_at);
                    turn.unchecked = Some(unchecked);
                    PublishedKey::Read(turn)
                }
                _ => PublishedKey::Missing,
            },
        }
    }

    fn begin_read(self: &Arc<Self>, entry: &mut Kept, place: &Place, began: Duration) -> ReadTurn {
        entry.reading = true;
        ReadTurn {
            keys: Arc::clone(self),
            place: place.clone(),
            began,
            unchecked: None,
        }
    }
}

fn find_fresh_key(
    entry: &Kept,
    signed: (AssertionAlgorithm, Option<&str>),
    now: Duration,
) -> Option<Value> {
    let (set, read_at) = entry.set.as_ref()?;
    if now.saturating_sub(*read_at) >= FRESH_FOR {
        return None;
    }
    choose_client_key(set, signed.0, signed.1).cloned()
}

/// Makes room for the set of `coming`: when its realm, its tenant or the node
/// holds its most, the one read longest ago of them goes, unless it is being
/// read or a read of it went out in thirty seconds. A set of a client that
/// registered itself has its own bounds too, and takes the place of its like
/// alone; one of a client an administrator made takes the place of such a
/// set first. Whether there is room.
fn make_room(kept: &mut HashMap<Place, Kept>, coming: &Place, now: Duration) -> bool {
    type Within<'a> = &'a dyn Fn(&Place) -> bool;
    let of_realm = |place: &Place| place.realm == coming.realm;
    let of_tenant = |place: &Place| place.tenant == coming.tenant;
    let of_node = |_: &Place| true;
    let bounds: [(Within, usize, usize); 3] = [
        (
            &of_realm,
            MOST_SETS_OF_A_REALM,
            MOST_SELF_REGISTERED_SETS_OF_A_REALM,
        ),
        (
            &of_tenant,
            MOST_SETS_OF_A_TENANT,
            MOST_SELF_REGISTERED_SETS_OF_A_TENANT,
        ),
        (&of_node, MOST_SETS, MOST_SELF_REGISTERED_SETS),
    ];
    let fits = |kept: &HashMap<Place, Kept>, within: &dyn Fn(&Place) -> bool, most| {
        kept.keys().filter(|place| within(place)).count() < most
    };
    bounds
        .into_iter()
        .all(|(within, most, most_self_registered)| {
            let self_registered =
                |place: &Place| within(place) && place.origin == SetOrigin::SelfRegistered;
            match coming.origin {
                SetOrigin::SelfRegistered => {
                    (fits(kept, &self_registered, most_self_registered)
                        || evict_oldest(kept, self_registered, now))
                        && (fits(kept, within, most) || evict_oldest(kept, self_registered, now))
                }
                SetOrigin::Administered => {
                    fits(kept, within, most)
                        || evict_oldest(kept, self_registered, now)
                        || evict_oldest(kept, within, now)
                }
            }
        })
}

/// Takes away the set read longest ago of those `within` names that may be
/// read again and is not being read. Whether one went.
fn evict_oldest(
    kept: &mut HashMap<Place, Kept>,
    within: impl Fn(&Place) -> bool,
    now: Duration,
) -> bool {
    let oldest = kept
        .iter()
        .filter(|(place, entry)| within(place) && !entry.reading && entry.may_be_read_again(now))
        .min_by_key(|(_, entry)| entry.tried_at)
        .map(|(place, _)| place.clone());
    oldest.is_some_and(|place| kept.remove(&place).is_some())
}

impl ReadTurn {
    fn change(&self, change: impl FnOnce(&mut Kept)) {
        if let Some(kept) = self.keys.lock().get_mut(&self.place) {
            change(kept);
        }
    }

    fn was_checked(&self, digest: &[u8; 32]) -> bool {
        self.keys
            .lock()
            .get(&self.place)
            .is_some_and(|kept| kept.checked.as_ref() == Some(digest))
    }

    /// Opens the thirty seconds of this read, once it went out.
    fn went_out(&self) {
        self.change(|kept| kept.tried_at = Some(self.began));
    }

    /// Keeps the set read on this turn.
    fn keep(&self, set: Value, digest: [u8; 32]) {
        self.change(|kept| {
            kept.set = Some((set, self.began));
            kept.checked = Some(digest);
        });
    }
}

/// Where the keys of `client` are kept by this node, when it publishes them.
fn place_of(scope: RealmScope, client: &Client) -> Option<Place> {
    Some(Place {
        tenant: scope.tenant(),
        realm: scope.realm(),
        client: client.id,
        url: client.jwks_uri.clone()?,
        origin: if client.self_registered {
            SetOrigin::SelfRegistered
        } else {
            SetOrigin::Administered
        },
    })
}

/// Reads the keys of `client` on `turn`, as work to run apart, and where it
/// tells how it ended: read at their address, judged, checked unless they
/// were already, then kept. A failure is written in the journal with the
/// host alone, and keeps nothing. Turned away for the load of the node
/// before it went out, it opens no thirty seconds; after, they hold, and
/// what it read waits in them to be checked on a turn that reads nothing.
fn read_published_keys(
    app: &App,
    scope: RealmScope,
    client: &Client,
    mut turn: ReadTurn,
) -> (ApartWork, Arc<OnceLock<ReadEnd>>) {
    let url = &turn.place.url;
    let host = Destination::parse(url).map_or_else(String::new, |found| found.describe());
    let request = DocumentRequest::for_client(client, scope, url, DocumentKind::KeySet);
    let registered: Vec<AssertionAlgorithm> =
        [client.auth_signing_alg, client.request_object_signing_alg]
            .into_iter()
            .flatten()
            .collect();
    let (app, ended) = (app.clone(), Arc::new(OnceLock::new()));
    let told = Arc::clone(&ended);
    let reader = app.choose_client_documents(client);
    let work = async move {
        let refused = |why: &str| {
            tracing::warn!(host, why, "published keys were not taken");
            ReadEnd::Done
        };
        let end = async {
            let body = if let Some(written) = turn.unchecked.take() {
                written.into_string().into_bytes()
            } else {
                let read = reader.read_document(request).await;
                if read.as_ref().is_err_and(|failure| failure.is_busy()) {
                    return ReadEnd::Busy;
                }
                turn.went_out();
                match read {
                    Ok(body) => body,
                    Err(failure) => return refused(&failure.to_string()),
                }
            };
            let Some(keys) = read_published_key_set(&body, &registered) else {
                return refused("the set is not one of public keys a client registers");
            };
            let set =
                json!({ "keys": keys.iter().map(|(_, key)| key.clone()).collect::<Vec<_>>() });
            let written = set.to_string();
            let digest = app.digester.sha256(written.as_bytes());
            if !turn.was_checked(&digest) {
                let share: Option<(KeyCheckLane, KeyMakingGuard)> = match turn.place.origin {
                    SetOrigin::Administered => app
                        .published_key_shares
                        .take(scope.tenant())
                        .map(|share| (KeyCheckLane::Published, Box::new(share) as KeyMakingGuard)),
                    SetOrigin::SelfRegistered => app
                        .self_registered_key_shares
                        .take(scope.realm())
                        .map(|share| {
                            (
                                KeyCheckLane::SelfRegistered,
                                Box::new(share) as KeyMakingGuard,
                            )
                        }),
                };
                let checked = match share {
                    Some((lane, share)) => app.signer.check_client_keys(keys, lane, share).await,
                    None => Err(KeyMakingFailure::TenantBusy),
                };
                match checked {
                    Ok(true) => {}
                    Ok(false) => return refused("a key is not one a verification reads"),
                    Err(KeyMakingFailure::Busy | KeyMakingFailure::TenantBusy) => {
                        let written = written.into_boxed_str();
                        turn.change(|kept| kept.unchecked = Some(written));
                        return ReadEnd::Busy;
                    }
                    Err(failure @ KeyMakingFailure::Failed) => {
                        return refused(&failure.to_string());
                    }
                }
            }
            turn.keep(set, digest);
            ReadEnd::Done
        };
        let _ = told.set(end.await);
    };
    (Box::pin(work), ended)
}

/// Has the set of `turn` read again apart, and leaves it: the set it may
/// replace serves meanwhile.
async fn read_ahead(app: &App, scope: RealmScope, client: &Client, turn: Option<ReadTurn>) {
    let Some(turn) = turn else {
        return;
    };
    let (work, _) = read_published_keys(app, scope, client, turn);
    let reader = app.choose_client_documents(client);
    let mut started = reader.run_apart(work);
    // Polled once, the task has begun; left, it runs to its end.
    std::future::poll_fn(|context| {
        let _ = started.as_mut().poll(context);
        Poll::Ready(())
    })
    .await;
}

/// Proves what `client`, read with `kept` in `work`, signed in an algorithm
/// under a key identifier by a key it publishes: one this node read less
/// than five minutes ago, or one it reads now, `work` left first. The client
/// is then read again in a new unit, and taken only as it was, at the same
/// address. Returns the client, `kept` with that one key, and the unit the
/// request goes on in; nothing when no key is found. A client that publishes
/// no keys is returned as it came.
///
/// # Errors
///
/// As [`find_published_key`], or the storage failure.
pub(crate) async fn prove_with_published_key(
    app: &App,
    scope: RealmScope,
    work: Box<dyn UnitOfWork>,
    found: (Client, KeptProof),
    signed: (AssertionAlgorithm, Option<&str>),
) -> Result<Option<(Client, KeptProof, Box<dyn UnitOfWork>)>, Failure> {
    let (client, kept) = found;
    if client.jwks_uri.is_none() {
        return Ok(Some((client, kept, work)));
    }
    let mut held = Some(work);
    let Some(key) = find_published_key(app, scope, &client, signed, &mut held).await? else {
        return Ok(None);
    };
    if let Some(work) = held {
        return Ok(Some((client, with_key(kept, key), work)));
    }
    let mut work = app.storage.begin(scope).await?;
    let again = read_named_client_with_proof(work.as_mut(), &client.client_id).await?;
    Ok(again
        .filter(|(again, _)| again.id == client.id && again.jwks_uri == client.jwks_uri)
        .map(|(again, kept)| (again, with_key(kept, key), work)))
}

/// Finds, or reads, the key of `client` that verifies what it signed. The
/// unit of work `held` goes first when the keys are read: no connection waits
/// on the network.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientDocumentsBusy`] while another request reads the
/// keys, or when the node is too busy to read or check them.
pub(crate) async fn find_published_key(
    app: &App,
    scope: RealmScope,
    client: &Client,
    signed: (AssertionAlgorithm, Option<&str>),
    held: &mut Option<Box<dyn UnitOfWork>>,
) -> Result<Option<Value>, Failure> {
    let Some(place) = place_of(scope, client) else {
        return Ok(None);
    };
    let now = app.clock.read_monotonic();
    let turn = match app.published_keys.find_or_read(&place, signed, now) {
        PublishedKey::Found(key, ahead) => {
            read_ahead(app, scope, client, ahead).await;
            return Ok(Some(key));
        }
        PublishedKey::Read(turn) => turn,
        PublishedKey::Busy => return Err(keys_busy()),
        PublishedKey::Missing => return Ok(None),
    };
    drop(held.take());
    let (work, ended) = read_published_keys(app, scope, client, turn);
    let reader = app.choose_client_documents(client);
    reader.run_apart(work).await;
    // A read whose task did not end, its runtime stopping, kept nothing.
    if ended.get() != Some(&ReadEnd::Done) {
        return Err(keys_busy());
    }
    let now = app.clock.read_monotonic();
    let kept = app.published_keys.lock();
    Ok(kept
        .get(&place)
        .and_then(|entry| find_fresh_key(entry, signed, now)))
}

/// `kept`, with the one key a verification is to read.
pub(crate) fn with_key(kept: KeptProof, key: Value) -> KeptProof {
    let mut set = Map::new();
    set.insert("keys".to_owned(), Value::Array(vec![key]));
    KeptProof {
        jwks: Some(Value::Object(set)),
        ..kept
    }
}

fn keys_busy() -> Failure {
    Failure::with_detail(
        ErrorCode::ClientDocumentsBusy,
        "the published keys of a client are being read, or the node is too busy to",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use uuid::Uuid;

    use super::{
        FRESH_FOR, MOST_SELF_REGISTERED_SETS_OF_A_REALM, MOST_SETS, MOST_SETS_OF_A_REALM,
        MOST_SETS_OF_A_TENANT, Place, PublishedKey, PublishedKeys, READ_AGAIN_AFTER,
        READ_AHEAD_AFTER, SetOrigin,
    };
    use crate::clients::{AssertionAlgorithm, Client};
    use crate::tenancy::{RealmId, TenantId};

    const SIGNED: (AssertionAlgorithm, Option<&str>) = (
        AssertionAlgorithm::Signed(crate::ports::crypto::SignatureAlgorithm::Es256),
        Some("k"),
    );

    fn place(tenant: usize, realm: usize, client: usize) -> Place {
        place_of(SetOrigin::Administered, tenant, realm, client)
    }

    fn place_of(origin: SetOrigin, tenant: usize, realm: usize, client: usize) -> Place {
        let number = |at: usize| Uuid::from_u128(u128::try_from(at).expect("a number"));
        Place {
            tenant: TenantId::from_uuid(number(tenant)),
            realm: RealmId::from_uuid(number(realm)),
            client: number(client),
            url: "https://keys.example.org/jwks".to_owned(),
            origin,
        }
    }

    /// Reads the set of `place` at `now`, and keeps one key there.
    fn read(keys: &Arc<PublishedKeys>, place: &Place, now: Duration) {
        let PublishedKey::Read(turn) = keys.find_or_read(place, SIGNED, now) else {
            panic!("no turn to read a set");
        };
        turn.went_out();
        turn.keep(json!({ "keys": [{ "kid": "k", "alg": "ES256" }] }), [0; 32]);
    }

    #[test]
    fn one_request_at_a_time_reads_a_set_again_in_its_last_thirty_seconds_while_it_serves() {
        let keys = Arc::new(PublishedKeys::default());
        let ask = |place: &Place, now| keys.find_or_read(place, SIGNED, now);
        let (at, now) = (place(1, 1, 1), Duration::from_secs(1_000));
        let PublishedKey::Read(turn) = ask(&at, now) else {
            panic!("a first read");
        };
        assert!(matches!(ask(&at, now), PublishedKey::Busy));
        turn.went_out();
        drop(turn);
        let missing = matches!(ask(&at, now), PublishedKey::Missing);
        assert!(missing, "a read that went out is not tried again at once");
        let mut url = place(1, 1, 1);
        url.url.push('/');
        for other in [place(1, 2, 1), place(1, 1, 2), place(2, 1, 1), url] {
            assert!(matches!(ask(&other, now), PublishedKey::Read(_)));
        }

        let read_at = now + READ_AGAIN_AFTER;
        read(&keys, &at, read_at);
        let early = ask(&at, read_at + READ_AGAIN_AFTER);
        let early = matches!(early, PublishedKey::Found(_, None));
        assert!(early, "not read again before its last thirty seconds");
        let due = read_at + READ_AHEAD_AFTER;
        let PublishedKey::Found(_, Some(_ahead)) = ask(&at, due) else {
            panic!("read again in its last thirty seconds");
        };
        let served = matches!(ask(&at, due), PublishedKey::Found(_, None));
        assert!(served, "served while it is read again");
        let stale = matches!(ask(&at, read_at + FRESH_FOR), PublishedKey::Busy);
        assert!(stale, "never served past five minutes");
    }

    #[test]
    fn a_set_checked_after_its_read_serves_five_minutes_from_when_that_read_began() {
        let keys = Arc::new(PublishedKeys::default());
        let (at, read_at) = (place(1, 1, 1), Duration::from_secs(1_000));
        let set = json!({ "keys": [{ "kid": "k", "alg": "ES256" }] });
        let PublishedKey::Read(turn) = keys.find_or_read(&at, SIGNED, read_at) else {
            panic!("a first read");
        };
        turn.went_out();
        turn.change(|kept| kept.unchecked = Some(set.to_string().into()));
        drop(turn);
        let checked_at = read_at + Duration::from_secs(20);
        let PublishedKey::Read(turn) = keys.find_or_read(&at, SIGNED, checked_at) else {
            panic!("a turn to check the set that read went out for");
        };
        turn.keep(set, [0; 32]);
        drop(turn);
        let served = keys.find_or_read(&at, SIGNED, checked_at);
        let served = matches!(served, PublishedKey::Found(_, None));
        assert!(served, "served once checked");
        let stale = keys.find_or_read(&at, SIGNED, read_at + FRESH_FOR);
        let stale = matches!(stale, PublishedKey::Read(_));
        assert!(stale, "past five minutes from its read, not its check");
    }

    #[test]
    fn a_node_keeps_so_many_sets_of_a_realm_and_of_a_tenant_and_takes_none_away_in_its_thirty_seconds()
     {
        let keys = Arc::new(PublishedKeys::default());
        let tick = |count: usize| Duration::from_millis(u64::try_from(count).expect("a count"));
        let held = |place: &Place| keys.lock().contains_key(place);
        for client in 0..MOST_SETS_OF_A_REALM {
            read(&keys, &place(0, 0, client), tick(client));
        }
        let now = tick(MOST_SETS_OF_A_REALM);
        let coming = place(0, 0, MOST_SETS_OF_A_REALM);
        assert!(
            matches!(keys.find_or_read(&coming, SIGNED, now), PublishedKey::Busy),
            "none read in thirty seconds goes"
        );
        let later = now + READ_AGAIN_AFTER;
        let PublishedKey::Read(_reading) =
            keys.find_or_read(&place(0, 0, 0), (SIGNED.0, Some("j")), later)
        else {
            panic!("a read for a key it does not hold");
        };
        read(&keys, &coming, later);
        assert!(
            held(&place(0, 0, 0)) && !held(&place(0, 0, 1)),
            "the oldest of the realm that is not being read went"
        );

        for at in MOST_SETS_OF_A_REALM..MOST_SETS_OF_A_TENANT {
            read(&keys, &place(0, at / MOST_SETS_OF_A_REALM, at), later);
        }
        read(&keys, &place(0, 99, 0), later + READ_AGAIN_AFTER);
        assert!(!held(&place(0, 0, 2)), "the oldest of the tenant went");
        for at in 0..MOST_SETS_OF_A_TENANT {
            read(&keys, &place(1, 100 + at / MOST_SETS_OF_A_REALM, at), later);
        }
        assert_eq!(keys.lock().len(), MOST_SETS);
        read(&keys, &place(2, 200, 0), later + READ_AGAIN_AFTER);
        assert!(!held(&place(0, 0, 3)), "the oldest of the node went");
        assert_eq!(keys.lock().len(), MOST_SETS);
    }

    #[test]
    fn sets_of_clients_that_registered_themselves_take_no_place_of_another_client() {
        let keys = Arc::new(PublishedKeys::default());
        let held = |place: &Place| keys.lock().contains_key(place);
        let registered = |client| place_of(SetOrigin::SelfRegistered, 0, 0, client);
        let now = Duration::from_secs(1_000);
        let administered = place(0, 0, 1_000);
        read(&keys, &administered, now);
        let tick =
            |count: usize| now + Duration::from_millis(u64::try_from(count + 1).expect("a count"));
        for client in 0..MOST_SELF_REGISTERED_SETS_OF_A_REALM {
            read(&keys, &registered(client), tick(client));
        }
        let coming = registered(MOST_SELF_REGISTERED_SETS_OF_A_REALM);
        let at = tick(MOST_SELF_REGISTERED_SETS_OF_A_REALM);
        let refused = matches!(keys.find_or_read(&coming, SIGNED, at), PublishedKey::Busy);
        assert!(refused, "past its part, while each of its like is read");
        let another = place(0, 0, 999);
        read(&keys, &another, at);
        assert!(
            held(&another),
            "a realm full of them takes in another client"
        );

        let later = now + READ_AGAIN_AFTER;
        let filled = MOST_SETS_OF_A_REALM - MOST_SELF_REGISTERED_SETS_OF_A_REALM;
        for client in 1_001..999 + filled {
            read(&keys, &place(0, 0, client), later);
        }
        assert_eq!(keys.lock().len(), MOST_SETS_OF_A_REALM);
        let past = later + READ_AGAIN_AFTER;
        read(&keys, &coming, past);
        assert!(
            held(&coming) && !held(&registered(0)) && held(&administered),
            "it takes the place of its like alone, older ones of another kind stay"
        );
        read(&keys, &place(0, 0, 5_000), past);
        assert!(
            !held(&registered(1)) && held(&administered),
            "another client takes the place of one of them first"
        );
        assert_eq!(keys.lock().len(), MOST_SETS_OF_A_REALM);
        let last = registered(MOST_SELF_REGISTERED_SETS_OF_A_REALM + 1);
        read(&keys, &last, past + READ_AGAIN_AFTER);
        assert!(
            held(&last) && !held(&registered(2)) && held(&administered),
            "below its part, in a full realm, it still takes the place of its like alone"
        );
    }

    #[test]
    fn keys_a_client_that_registered_itself_publishes_are_read_and_checked_apart_and_spend_nothing()
    {
        use crate::clients::ClientAuthMethod;
        use crate::oidc::scenario::Scenario;
        use crate::ports::crypto::{KeyCheckLane, SignatureAlgorithm, Signer};
        use crate::ports::documents::SelfRegisteredDocuments;
        use crate::testkit::crypto::WeakSigner;
        use crate::testkit::documents::PublishingClients;
        use crate::testkit::drive::complete;

        const KEYS: &str = "https://keys.saffui.github.io/jwks";
        let mut scenario = Scenario::start();
        let signer = Arc::new(WeakSigner::default());
        scenario.app.signer = signer.clone();
        let (administered, registered) = (
            Arc::new(PublishingClients::default()),
            Arc::new(PublishingClients::default()),
        );
        scenario.app.documents = administered.clone();
        let reader = SelfRegisteredDocuments::new(Arc::clone(&registered));
        scenario.app.self_registered_documents = Arc::new(reader);
        let key = complete(signer.generate_key(SignatureAlgorithm::Es256, Box::new(())));
        let key = key.expect("a key");
        let set = json!({ "keys": [key.public_jwk] }).to_string().into_bytes();
        administered.publish(KEYS, Ok(set.clone()));
        registered.publish(KEYS, Ok(set));
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let mut client = complete(work.read_client("billing"))
            .ok()
            .flatten()
            .expect("billing");
        drop(work);
        client.auth_method = ClientAuthMethod::PrivateKeyJwt;
        client.auth_signing_alg = Some(SIGNED.0);
        client.jwks_uri = Some(KEYS.to_owned());
        let mine = Client {
            self_registered: true,
            ..client.clone()
        };
        let named = (SIGNED.0, Some(key.key_id.as_str()));
        let find = |client: &Client| {
            complete(super::find_published_key(
                &scenario.app,
                scenario.scope,
                client,
                named,
                &mut None,
            ))
        };

        let tenant = scenario
            .app
            .published_key_shares
            .take(scenario.scope.tenant());
        let units = scenario.storage.count_units_of_work();
        assert!(
            matches!(find(&mine), Ok(Some(_))),
            "its tenant checks another set"
        );
        assert_eq!(
            scenario.storage.count_units_of_work(),
            units,
            "nothing counted"
        );
        assert_eq!(signer.list_checks(), [KeyCheckLane::SelfRegistered]);
        assert_eq!(registered.list_public_only(), [true]);
        assert!(administered.list_read().is_empty());
        drop(tenant);
        let realm = scenario
            .app
            .self_registered_key_shares
            .take(scenario.scope.realm());
        let other = Client {
            id: Uuid::from_u128(7),
            ..mine.clone()
        };
        assert!(find(&other).is_err(), "its realm checks another set");
        assert!(
            matches!(find(&client), Ok(Some(_))),
            "another client is checked"
        );
        let lanes = [KeyCheckLane::SelfRegistered, KeyCheckLane::Published];
        assert_eq!(signer.list_checks(), lanes);
        assert_eq!(administered.list_public_only(), [false]);
        drop(realm);
    }
}

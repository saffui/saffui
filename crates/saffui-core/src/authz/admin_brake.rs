//! The brake of the administration plane, one per node, shared by all its
//! workers. Before any connection, an address passes at its pace. A call not
//! yet authenticated holds one of a few places from the read of its realm to
//! the end of its check, and its network half of them at most, rounded up:
//! the callers of one network leave the rest to those of others, those of
//! two can hold them all, two IPv4 addresses while checks wait for the
//! database, and below 8 connections, by default, one network holds the one
//! place. An authenticated call holds a place of its tenant and one of the
//! plane until it is answered, and its realm passes at its pace. A place is
//! taken at once or refused at once, never waited for, and every rule is
//! given the instant: none reads a clock.

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hash, RandomState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::egress::read_well_known_carried;
use crate::error::ErrorCode;
use crate::tenancy::{RealmName, RealmScope, TenantId};

/// The places of the table of addresses, the two low bytes of a digest:
/// a fixed size, whatever the callers. Addresses that share a place share
/// its pace.
const ADDRESS_PLACES: usize = 1 << 16;

/// How often the paces of realms whose burst is whole again are forgotten.
const FORGET_REALMS_EVERY: Duration = Duration::from_secs(1);

/// How often, at most, the journal tells what one brake refused.
pub const REFUSALS_TOLD_EVERY: Duration = Duration::from_mins(1);

/// How many examples a line of the journal names.
const MOST_EXAMPLES: usize = 3;

/// How long an authenticated call may take to send its body: 64 KiB in that
/// time is a link of 6 KiB a second, a schema of relations at its bound one
/// of 40 KiB a second.
const BODY_DEADLINE: Duration = Duration::from_secs(10);

const ADDRESS_PACE: Pace = Pace {
    per_second: 5,
    burst: 4,
};
const REALM_PACE: Pace = Pace {
    per_second: 10,
    burst: 10,
};

/// A rate and the burst it lets through at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    pub per_second: u32,
    pub burst: u32,
}

/// What the brake lets through on one node: a deployment of several nodes
/// lets each through as much.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminBounds {
    pub address: Pace,
    /// Calls between the read of their realm and the end of their check.
    pub unauthenticated: u32,
    /// Calls authenticated and not yet answered, all tenants together.
    pub calls: u32,
    pub calls_per_tenant: u32,
    pub realm: Pace,
    /// How long an authenticated call may take to send its body, its places
    /// held meanwhile.
    pub body_deadline: Duration,
}

impl AdminBounds {
    /// Bounds a test never meets, unless it sets one of its own.
    #[cfg(feature = "testkit")]
    pub const LOOSE: Self = Self {
        address: Pace {
            per_second: 1_000_000,
            burst: 1_000_000,
        },
        unauthenticated: 1_000,
        calls: 1_000,
        calls_per_tenant: 1_000,
        realm: Pace {
            per_second: 1_000_000,
            burst: 1_000_000,
        },
        body_deadline: BODY_DEADLINE,
    };

    /// The bounds of a node whose pool holds `connections`: half of them for
    /// the plane, a quarter for the calls not yet authenticated and for one
    /// tenant, one at least, and a burst of an address within what its
    /// network may hold.
    #[must_use]
    pub fn for_pool(connections: usize) -> Self {
        let part = |of: usize| u32::try_from(connections / of).unwrap_or(u32::MAX).max(1);
        let bounds = Self {
            address: ADDRESS_PACE,
            unauthenticated: part(4),
            calls: part(2),
            calls_per_tenant: part(4),
            realm: REALM_PACE,
            body_deadline: BODY_DEADLINE,
        };
        Self {
            address: Pace {
                burst: ADDRESS_PACE.burst.min(bounds.places_per_network()),
                ..ADDRESS_PACE
            },
            ..bounds
        }
    }

    /// The places among the calls not yet authenticated that one network
    /// may hold: half of them, rounded up.
    #[must_use]
    pub const fn places_per_network(&self) -> u32 {
        self.unauthenticated.div_ceil(2)
    }
}

impl Default for AdminBounds {
    /// The bounds of a node with the pool of the default settings.
    fn default() -> Self {
        Self::for_pool(20)
    }
}

/// Each brake, as the journal names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Brake {
    Address,
    Unauthenticated,
    /// The places among the calls not yet authenticated one network holds.
    Network,
    Tenant,
    Plane,
    Realm,
}

/// A call the brake refused, and when to try again, in whole seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrakeRefusal {
    pub code: ErrorCode,
    pub retry_after: u64,
    /// What the journal tells now: once a period at most for each brake.
    pub told: Option<RefusalsTold>,
}

/// What one brake refused since the journal last told it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalsTold {
    pub brake: Brake,
    pub count: u64,
    /// Since the line before, or zero for the first line of the brake.
    pub since_seconds: u64,
    pub examples: Vec<String>,
}

#[derive(Default)]
struct Refusals {
    told_at: Option<Duration>,
    count: u64,
    examples: Vec<String>,
}

impl Refusals {
    /// Counts a refusal, and gives what to tell when the last line is a
    /// period old, or when none was written yet.
    fn note_refusal(
        &mut self,
        brake: Brake,
        example: String,
        now: Duration,
    ) -> Option<RefusalsTold> {
        self.count += 1;
        if self.examples.len() < MOST_EXAMPLES && !self.examples.contains(&example) {
            self.examples.push(example);
        }
        if self
            .told_at
            .is_some_and(|at| now.saturating_sub(at) < REFUSALS_TOLD_EVERY)
        {
            return None;
        }
        let since = self
            .told_at
            .map_or(Duration::ZERO, |at| now.saturating_sub(at));
        self.told_at = Some(now);
        Some(RefusalsTold {
            brake,
            count: std::mem::take(&mut self.count),
            since_seconds: since.as_secs(),
            examples: std::mem::take(&mut self.examples),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum CountedAddress {
    Unknown,
    Alone([u8; 4]),
    /// The leading segments of an IPv6 address, the others zero.
    Prefix([u16; 4]),
}

impl CountedAddress {
    /// An IPv4 address is counted as itself, written in IPv6 or carried
    /// under the well-known prefix `64:ff9b::/96`; an IPv6 address by its
    /// /64; every caller whose address is unknown as one address.
    fn read(address: Option<IpAddr>) -> Self {
        match address.map(|address| address.to_canonical()) {
            None => Self::Unknown,
            Some(IpAddr::V4(address)) => Self::Alone(address.octets()),
            Some(IpAddr::V6(address)) => read_well_known_carried(address).map_or_else(
                || {
                    let [a, b, c, d, ..] = address.segments();
                    Self::Prefix([a, b, c, d])
                },
                |carried| Self::Alone(carried.octets()),
            ),
        }
    }

    /// The network it belongs to: the /48 of an IPv6 address, an IPv4
    /// address alone.
    fn find_network(self) -> Self {
        match self {
            Self::Prefix([a, b, c, _]) => Self::Prefix([a, b, c, 0]),
            alone => alone,
        }
    }

    fn write_example(self) -> String {
        match self {
            Self::Unknown => "unknown".to_owned(),
            Self::Alone(octets) => Ipv4Addr::from(octets).to_string(),
            Self::Prefix([a, b, c, d]) => format!("{a:x}:{b:x}:{c:x}:{d:x}::/64"),
        }
    }
}

#[derive(Default)]
struct Places {
    unauthenticated: u32,
    /// A network is kept while it holds a place, and no longer.
    networks: HashMap<CountedAddress, u32>,
    calls: u32,
    /// A tenant is kept while one of its calls holds a place, and no longer.
    tenants: HashMap<TenantId, u32>,
}

#[derive(Default)]
struct RealmPaces {
    /// When the burst of each realm is whole again, in nanoseconds: a realm
    /// whose burst is whole is the same as one never seen.
    whole_at: HashMap<RealmScope, u64>,
    forgotten_at: u64,
}

pub struct AdminBrake {
    bounds: AdminBounds,
    /// Drawn once, as the node starts: nobody outside can tell which
    /// addresses share a place.
    keys: RandomState,
    addresses: Mutex<Box<[u64]>>,
    places: Mutex<Places>,
    realms: Mutex<RealmPaces>,
    refusals: Mutex<HashMap<Brake, Refusals>>,
}

/// A place among the calls not yet authenticated. Given back when dropped.
pub struct UnauthenticatedPlace {
    brake: Arc<AdminBrake>,
    network: CountedAddress,
}

/// The places an authenticated call holds, of its tenant and of the plane,
/// until the last of its clones is dropped: when the call is answered or
/// cut, or when work it handed to another thread ends.
#[derive(Clone)]
pub struct AdminHold(Option<Arc<HeldPlaces>>);

struct HeldPlaces {
    brake: Arc<AdminBrake>,
    tenant: TenantId,
}

impl AdminHold {
    /// What a call holds before the guard gives it its places.
    pub const NONE: Self = Self(None);
}

impl fmt::Debug for AdminHold {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = if self.0.is_some() { "held" } else { "none" };
        write!(formatter, "AdminHold({held})")
    }
}

impl AdminBrake {
    #[must_use]
    pub fn new(bounds: AdminBounds) -> Self {
        Self {
            bounds,
            keys: RandomState::new(),
            addresses: Mutex::new(vec![0; ADDRESS_PLACES].into_boxed_slice()),
            places: Mutex::default(),
            realms: Mutex::default(),
            refusals: Mutex::default(),
        }
    }

    #[must_use]
    pub fn body_deadline(&self) -> Duration {
        self.bounds.body_deadline
    }

    /// Lets a call from `address` pass at `now`, or refuses it. Every call
    /// whose address is unknown shares one pace, never let by.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AdminRequestsTooFrequent`] past the pace of the
    /// address.
    pub fn pace_address(&self, address: Option<IpAddr>, now: Duration) -> Result<(), BrakeRefusal> {
        let counted = CountedAddress::read(address);
        let place = self.find_address_place(counted);
        let paced = pass_pace(&mut lock(&self.addresses)[place], self.bounds.address, now);
        paced.map_err(|wait| {
            self.refuse_too_frequent(Brake::Address, counted.write_example(), wait, now)
        })
    }

    /// Takes a place for a call not yet authenticated from `address`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AdminBusy`] while every place is held, or the
    /// part of its network.
    pub fn take_unauthenticated_place(
        self: &Arc<Self>,
        address: Option<IpAddr>,
        now: Duration,
    ) -> Result<UnauthenticatedPlace, BrakeRefusal> {
        let counted = CountedAddress::read(address);
        let network = counted.find_network();
        let full = {
            let mut places = lock(&self.places);
            let of_network = places.networks.get(&network).copied().unwrap_or(0);
            if places.unauthenticated >= self.bounds.unauthenticated {
                Brake::Unauthenticated
            } else if of_network >= self.bounds.places_per_network() {
                Brake::Network
            } else {
                places.unauthenticated += 1;
                places.networks.insert(network, of_network + 1);
                return Ok(UnauthenticatedPlace {
                    brake: Arc::clone(self),
                    network,
                });
            }
        };
        Err(self.refuse_busy(full, counted.write_example(), now))
    }

    /// Takes the places of an authenticated call of `scope`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AdminBusy`] while its tenant, or the plane,
    /// holds every place it may.
    pub fn hold_call(
        self: &Arc<Self>,
        scope: RealmScope,
        now: Duration,
    ) -> Result<AdminHold, BrakeRefusal> {
        let tenant = scope.tenant();
        let full = {
            let mut places = lock(&self.places);
            let of_tenant = places.tenants.get(&tenant).copied().unwrap_or(0);
            if of_tenant >= self.bounds.calls_per_tenant {
                Brake::Tenant
            } else if places.calls >= self.bounds.calls {
                Brake::Plane
            } else {
                places.calls += 1;
                places.tenants.insert(tenant, of_tenant + 1);
                return Ok(AdminHold(Some(Arc::new(HeldPlaces {
                    brake: Arc::clone(self),
                    tenant,
                }))));
            }
        };
        Err(self.refuse_busy(full, tenant.as_uuid().to_string(), now))
    }

    /// Lets an authenticated call of the realm `scope` pass at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AdminRequestsTooFrequent`] past the pace of the
    /// realm.
    pub fn pace_realm(
        &self,
        scope: RealmScope,
        name: &RealmName,
        now: Duration,
    ) -> Result<(), BrakeRefusal> {
        let paced = {
            let mut realms = lock(&self.realms);
            let at = read_nanoseconds(now);
            if at.saturating_sub(realms.forgotten_at) >= read_nanoseconds(FORGET_REALMS_EVERY) {
                realms.whole_at.retain(|_, whole_at| *whole_at > at);
                realms.forgotten_at = at;
            }
            pass_pace(
                realms.whole_at.entry(scope).or_insert(0),
                self.bounds.realm,
                now,
            )
        };
        paced.map_err(|wait| {
            self.refuse_too_frequent(Brake::Realm, name.as_str().to_owned(), wait, now)
        })
    }

    fn find_address_place(&self, counted: CountedAddress) -> usize {
        let [low, high, ..] = self.keys.hash_one(counted).to_le_bytes();
        usize::from(u16::from_le_bytes([low, high]))
    }

    fn refuse_too_frequent(
        &self,
        brake: Brake,
        example: String,
        wait: Duration,
        now: Duration,
    ) -> BrakeRefusal {
        BrakeRefusal {
            code: ErrorCode::AdminRequestsTooFrequent,
            retry_after: wait
                .as_nanos()
                .div_ceil(1_000_000_000)
                .try_into()
                .unwrap_or(u64::MAX)
                .max(1),
            told: self.note_refusal(brake, example, now),
        }
    }

    fn refuse_busy(&self, brake: Brake, example: String, now: Duration) -> BrakeRefusal {
        BrakeRefusal {
            code: ErrorCode::AdminBusy,
            retry_after: 1,
            told: self.note_refusal(brake, example, now),
        }
    }

    fn note_refusal(&self, brake: Brake, example: String, now: Duration) -> Option<RefusalsTold> {
        lock(&self.refusals)
            .entry(brake)
            .or_default()
            .note_refusal(brake, example, now)
    }
}

impl Default for AdminBrake {
    fn default() -> Self {
        Self::new(AdminBounds::default())
    }
}

impl Drop for UnauthenticatedPlace {
    fn drop(&mut self) {
        let mut places = lock(&self.brake.places);
        places.unauthenticated = places.unauthenticated.saturating_sub(1);
        give_back(&mut places.networks, &self.network);
    }
}

impl Drop for HeldPlaces {
    fn drop(&mut self) {
        let mut places = lock(&self.brake.places);
        places.calls = places.calls.saturating_sub(1);
        give_back(&mut places.tenants, &self.tenant);
    }
}

/// Gives back one place `key` holds, and forgets `key` once it holds none.
fn give_back<K: Hash + Eq>(counts: &mut HashMap<K, u32>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

/// Lets one call pass at `now` against `whole_at`, the instant its burst is
/// whole again, both in nanoseconds; or tells how long until one would.
fn pass_pace(whole_at: &mut u64, pace: Pace, now: Duration) -> Result<(), Duration> {
    let now = read_nanoseconds(now);
    let interval = 1_000_000_000 / u64::from(pace.per_second.max(1));
    let next = (*whole_at).max(now).saturating_add(interval);
    let latest = now.saturating_add(interval.saturating_mul(u64::from(pace.burst)));
    if next > latest {
        return Err(Duration::from_nanos(next - latest));
    }
    *whole_at = next;
    Ok(())
}

fn read_nanoseconds(instant: Duration) -> u64 {
    u64::try_from(instant.as_nanos()).unwrap_or(u64::MAX)
}

/// A thread that panicked while holding a lock left whole counts: each
/// change is made under the lock, in one piece.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;

    use uuid::Uuid;

    use super::{AdminBounds, AdminBrake, Brake, Pace, REFUSALS_TOLD_EVERY, lock, pass_pace};
    use crate::error::ErrorCode;
    use crate::tenancy::{RealmId, RealmName, RealmScope, TenantId};

    const SECOND: Duration = Duration::from_secs(1);

    fn bounds() -> AdminBounds {
        AdminBounds {
            address: Pace {
                per_second: 2,
                burst: 3,
            },
            unauthenticated: 2,
            calls: 3,
            calls_per_tenant: 2,
            realm: Pace {
                per_second: 1,
                burst: 2,
            },
            body_deadline: SECOND,
        }
    }

    fn scope(tenant: u128, realm: u128) -> RealmScope {
        RealmScope::bind(
            TenantId::from_uuid(Uuid::from_u128(tenant)),
            RealmId::from_uuid(Uuid::from_u128(realm)),
        )
    }

    fn read(address: &str) -> Option<IpAddr> {
        address.parse().ok()
    }

    #[test]
    fn a_pace_lets_its_burst_through_at_once_then_one_call_an_interval() {
        let pace = Pace {
            per_second: 4,
            burst: 2,
        };
        let mut whole_at = 0;
        let at = |millis| SECOND + Duration::from_millis(millis);

        assert_eq!(pass_pace(&mut whole_at, pace, at(0)), Ok(()));
        assert_eq!(pass_pace(&mut whole_at, pace, at(0)), Ok(()));
        assert_eq!(
            pass_pace(&mut whole_at, pace, at(0)),
            Err(Duration::from_millis(250)),
            "past the burst, the wait until one more passes"
        );
        assert_eq!(
            pass_pace(&mut whole_at, pace, at(249)),
            Err(Duration::from_millis(1))
        );
        assert_eq!(pass_pace(&mut whole_at, pace, at(250)), Ok(()));
        assert_eq!(
            pass_pace(&mut whole_at, pace, at(10_000)),
            Ok(()),
            "a pace long unused is whole"
        );
        assert_eq!(pass_pace(&mut whole_at, pace, at(10_000)), Ok(()));
        assert!(
            pass_pace(&mut whole_at, pace, at(10_000)).is_err(),
            "and no more than whole"
        );
    }

    #[test]
    fn an_address_passes_at_its_pace_and_waits_whole_seconds_one_at_least() {
        let brake = AdminBrake::new(bounds());
        let caller = read("203.0.113.7");

        for _ in 0..3 {
            assert_eq!(brake.pace_address(caller, SECOND), Ok(()));
        }
        let refused = brake
            .pace_address(caller, SECOND)
            .expect_err("past the burst");
        assert_eq!(refused.code, ErrorCode::AdminRequestsTooFrequent);
        assert_eq!(refused.retry_after, 1, "half a second is told as one");
        assert_eq!(brake.pace_address(caller, SECOND + SECOND / 2), Ok(()));
    }

    #[test]
    fn an_ipv6_caller_is_paced_by_its_64_and_an_unknown_address_is_paced_too() {
        let brake = AdminBrake::new(bounds());
        for last in 1..=3 {
            let caller = read(&format!("2001:db8:1:2::{last}"));
            assert_eq!(brake.pace_address(caller, SECOND), Ok(()), "{last}");
        }
        assert!(
            brake
                .pace_address(read("2001:db8:1:2:ffff::9"), SECOND)
                .is_err(),
            "the same /64"
        );

        for _ in 0..3 {
            assert_eq!(brake.pace_address(None, SECOND), Ok(()));
        }
        assert!(
            brake.pace_address(None, SECOND).is_err(),
            "a call whose address is unknown is braked as any other"
        );

        for _ in 0..3 {
            assert_eq!(brake.pace_address(read("203.0.113.7"), SECOND), Ok(()));
        }
        for written in ["64:ff9b::203.0.113.7", "::ffff:203.0.113.7"] {
            assert!(
                brake.pace_address(read(written), SECOND).is_err(),
                "{written} is paced as the IPv4 address it carries"
            );
        }
        assert_eq!(
            brake.pace_address(read("64:ff9b::198.51.100.1"), SECOND),
            Ok(()),
            "and not as one /64 shared by every address a gateway carries"
        );
    }

    #[test]
    fn an_address_that_shares_no_place_keeps_its_own_pace() {
        let brake = AdminBrake::new(bounds());
        let busy = read("203.0.113.7");
        let place_of = |address| brake.find_address_place(super::CountedAddress::read(address));
        let busy_place = place_of(busy);
        // The places are drawn as the node starts: one is found that differs.
        let other = (1..=254)
            .map(|last| format!("198.51.100.{last}"))
            .find(|address| place_of(read(address)) != busy_place)
            .expect("an address of another place");
        for _ in 0..3 {
            brake.pace_address(busy, SECOND).expect("within the burst");
        }
        assert!(brake.pace_address(busy, SECOND).is_err());

        assert_eq!(brake.pace_address(read(&other), SECOND), Ok(()), "{other}");
    }

    #[test]
    fn a_call_not_yet_authenticated_takes_a_place_at_once_or_is_busy_at_once() {
        let brake = Arc::new(AdminBrake::new(AdminBounds {
            unauthenticated: 3,
            ..bounds()
        }));
        let take = |address: &str| brake.take_unauthenticated_place(read(address), SECOND);
        let refused_by = |address: &str| {
            let refused = take(address).err().expect("a refusal");
            let told = refused.told.map(|told| told.brake);
            (refused.code, refused.retry_after, told)
        };

        let first = take("2001:db8:7:1::1").expect("a place");
        let second = take("2001:db8:7:2::1").expect("a second place of the network");
        assert_eq!(
            refused_by("2001:db8:7:3::1"),
            (ErrorCode::AdminBusy, 1, Some(Brake::Network)),
            "one /48 holds half the places, rounded up"
        );
        let other = take("203.0.113.7").expect("a place of another network");
        assert_eq!(
            refused_by("198.51.100.9"),
            (ErrorCode::AdminBusy, 1, Some(Brake::Unauthenticated)),
            "every place is held"
        );
        drop(first);
        let again = take("2001:db8:7:3::1").expect("a place given back");
        drop((second, other, again));
        let places = lock(&brake.places);
        assert!(
            places.unauthenticated == 0 && places.networks.is_empty(),
            "a network at zero is forgotten"
        );
    }

    #[test]
    fn a_network_is_the_48_of_an_ipv6_address_neither_a_56_nor_a_32() {
        let brake = Arc::new(AdminBrake::new(AdminBounds {
            unauthenticated: 4,
            ..bounds()
        }));
        let take = |address: &str| brake.take_unauthenticated_place(read(address), SECOND);

        let held = [take("2001:db8:7:1::1"), take("2001:db8:7:2::1")];
        assert!(held.iter().all(Result::is_ok), "two places of one network");
        assert!(take("2001:db8:7:100::1").is_err(), "another /56 of the /48");
        assert!(take("2001:db8:8::1").is_ok(), "another /48 of the /32");
    }

    #[test]
    fn a_call_that_finds_every_place_held_is_told_so_though_its_network_holds_its_part() {
        let brake = Arc::new(AdminBrake::new(AdminBounds {
            unauthenticated: 2,
            ..bounds()
        }));
        let take = |address: &str| brake.take_unauthenticated_place(read(address), SECOND);

        let held = [take("2001:db8:7:1::1"), take("203.0.113.7")];
        assert!(
            held.iter().all(Result::is_ok),
            "every place, one of the network"
        );
        let told = take("2001:db8:7:2::1")
            .err()
            .and_then(|refused| refused.told);
        assert_eq!(told.map(|told| told.brake), Some(Brake::Unauthenticated));
    }

    #[test]
    fn a_tenant_holds_its_part_of_the_plane_and_the_plane_its_whole() {
        let brake = Arc::new(AdminBrake::new(bounds()));
        let busy = |held: Result<_, super::BrakeRefusal>| held.err().map(|refused| refused.code);

        let first = brake.hold_call(scope(1, 10), SECOND).expect("a place");
        let second = brake
            .hold_call(scope(1, 11), SECOND)
            .expect("another realm of the tenant");
        let other = brake
            .hold_call(scope(2, 20), SECOND)
            .expect("another tenant");
        let told = |held: Result<_, super::BrakeRefusal>| {
            held.err()
                .and_then(|refused| refused.told.map(|told| told.brake))
        };
        assert_eq!(
            told(brake.hold_call(scope(1, 12), SECOND)),
            Some(Brake::Tenant),
            "the tenant holds its part, whatever realm calls, and the plane is told second"
        );
        assert_eq!(
            told(brake.hold_call(scope(3, 30), SECOND)),
            Some(Brake::Plane),
            "the plane is whole"
        );
        assert_eq!(
            busy(brake.hold_call(scope(3, 30), SECOND)),
            Some(ErrorCode::AdminBusy)
        );
        let copy = first.clone();
        drop(first);
        assert!(
            brake.hold_call(scope(3, 30), SECOND).is_err(),
            "a clone still holds"
        );
        drop(copy);
        let again = brake
            .hold_call(scope(3, 30), SECOND)
            .expect("the last clone gave back");
        drop((second, other, again));
        let places = lock(&brake.places);
        assert!(
            places.calls == 0 && places.tenants.is_empty(),
            "a tenant at zero is forgotten"
        );
    }

    #[test]
    fn work_handed_to_another_thread_keeps_the_places_until_it_ends() {
        let brake = Arc::new(AdminBrake::new(bounds()));
        let hold = brake.hold_call(scope(1, 10), SECOND).expect("a place");
        let (release, wait) = mpsc::channel::<()>();
        let work = {
            let hold = hold.clone();
            std::thread::spawn(move || {
                wait.recv().expect("released");
                drop(hold);
            })
        };
        drop(hold);

        assert_eq!(lock(&brake.places).calls, 1, "the work holds its place");
        release.send(()).expect("the work waits");
        work.join().expect("the work ends");
        assert_eq!(lock(&brake.places).calls, 0);
    }

    #[test]
    fn a_realm_passes_at_its_pace_and_one_whose_burst_is_whole_is_forgotten() {
        let brake = AdminBrake::new(bounds());
        let name = RealmName::parse("acme").expect("a name");
        let acme = scope(1, 10);

        for _ in 0..2 {
            assert_eq!(brake.pace_realm(acme, &name, SECOND), Ok(()));
        }
        let refused = brake
            .pace_realm(acme, &name, SECOND)
            .expect_err("past the burst");
        assert_eq!(
            (refused.code, refused.retry_after),
            (ErrorCode::AdminRequestsTooFrequent, 1)
        );
        assert_eq!(
            brake.pace_realm(scope(1, 11), &name, SECOND),
            Ok(()),
            "a realm of its own"
        );
        assert_eq!(lock(&brake.realms).whole_at.len(), 2);

        brake
            .pace_realm(scope(1, 11), &name, 10 * SECOND)
            .expect("a pace long unused");
        assert_eq!(
            lock(&brake.realms)
                .whole_at
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [scope(1, 11)],
            "the realm whose burst is whole is forgotten"
        );
    }

    #[test]
    fn each_brake_is_told_once_a_period_with_its_count_and_three_examples() {
        let brake = AdminBrake::new(AdminBounds {
            address: Pace {
                per_second: 1,
                burst: 1,
            },
            ..bounds()
        });
        let refused = std::cell::Cell::new(0);
        // Twice at once: the second is past a burst of one. Two addresses
        // may share a place: the refusals are counted as they come.
        let call_twice = |address: &str, now| {
            let calls = [
                brake.pace_address(read(address), now),
                brake.pace_address(read(address), now),
            ];
            refused.set(refused.get() + calls.iter().filter(|call| call.is_err()).count());
            calls.into_iter().find_map(Result::err).expect("refused")
        };

        let first = call_twice("203.0.113.1", SECOND)
            .told
            .expect("the first is told");
        assert_eq!(
            (
                first.brake,
                first.count,
                first.since_seconds,
                first.examples
            ),
            (Brake::Address, 1, 0, vec!["203.0.113.1".to_owned()])
        );
        for last in [2, 2, 3, 4, 5, 6] {
            let refusal = call_twice(&format!("203.0.113.{last}"), SECOND + SECOND / 2);
            assert_eq!(refusal.told, None, "within the period");
        }
        let realm = RealmName::parse("acme").expect("a name");
        for _ in 0..2 {
            brake
                .pace_realm(scope(1, 10), &realm, SECOND)
                .expect("within the burst");
        }
        let other = brake
            .pace_realm(scope(1, 10), &realm, SECOND)
            .expect_err("refused");
        assert!(other.told.is_some(), "another brake is told apart");

        let period = SECOND + REFUSALS_TOLD_EVERY;
        let within = call_twice(
            "203.0.113.1",
            period.saturating_sub(Duration::from_millis(1)),
        );
        assert_eq!(within.told, None);
        // Every refusal but the first is told now, and this one with them.
        let since = u64::try_from(refused.get()).expect("a count");
        let told = call_twice("203.0.113.1", period)
            .told
            .expect("a period after the first");
        assert_eq!(told.count, since, "every refusal since the first line");
        assert_eq!(told.since_seconds, REFUSALS_TOLD_EVERY.as_secs());
        assert_eq!(
            told.examples,
            ["203.0.113.2", "203.0.113.3", "203.0.113.4"],
            "an address refused twice is one example"
        );
    }

    #[test]
    fn the_bounds_of_a_node_follow_the_size_of_its_pool() {
        let of = |connections| {
            let bounds = AdminBounds::for_pool(connections);
            (
                bounds.calls,
                bounds.unauthenticated,
                bounds.calls_per_tenant,
                bounds.address,
                bounds.realm,
            )
        };
        let pace = |per_second, burst| Pace { per_second, burst };

        assert_eq!(of(20), (10, 5, 5, pace(5, 3), pace(10, 10)));
        assert_eq!(of(40).3, pace(5, 4));
        assert_eq!(
            of(8),
            (4, 2, 2, pace(5, 1), pace(10, 10)),
            "a burst within the places of a network"
        );
        assert_eq!(of(1), (1, 1, 1, pace(5, 1), pace(10, 10)), "one at least");
        let small = AdminBounds::for_pool(7);
        assert_eq!(
            small.places_per_network(),
            small.unauthenticated,
            "below 8 connections, one network holds every place before the check"
        );
    }
}

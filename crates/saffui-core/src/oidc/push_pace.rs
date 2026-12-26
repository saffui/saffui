//! The pace pushed requests pass at on one node, shared by all its workers.
//! A push passes the pace of its client, then the pace of its realm. A client
//! refused at its own pace takes nothing of its realm's. Nothing here reads a
//! clock or a database: each push is given the instant.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use uuid::Uuid;

use crate::authz::admin_brake::Pace;
use crate::tenancy::RealmScope;

/// The pace of the pushes of one realm on a node, unless the node sets
/// another: the clients that registered themselves have as much again.
pub const REALM_PUSH_PACE: Pace = Pace {
    per_second: 10,
    burst: 20,
};

/// A client passes at this share of the pace of its realm: its interval is
/// so many times longer, its burst as many times smaller, one at least.
const CLIENT_SHARE_OF_REALM: u64 = 5;

/// How often the paces whose burst is whole again are forgotten.
const FORGET_EVERY: Duration = Duration::from_secs(1);

/// The instant each pace is whole again, in nanoseconds of the clock of the
/// node: past it, a key holds nothing and is forgotten.
#[derive(Default)]
struct Paces {
    /// By realm, and whether its clients registered themselves.
    realms: HashMap<(RealmScope, bool), u64>,
    /// By realm and row of the client.
    clients: HashMap<(RealmScope, Uuid), u64>,
    forgotten_at: u64,
}

/// The paces of pushes on this node: made once, shared by every worker.
#[derive(Default)]
pub struct PushPace {
    paces: Mutex<Paces>,
}

/// Who a push is of, as its pace counts it.
#[derive(Clone, Copy, Debug)]
pub struct Pusher {
    pub scope: RealmScope,
    /// The row of the client.
    pub client: Uuid,
    pub self_registered: bool,
}

impl PushPace {
    /// Lets one push of `pusher` pass at `now`, its realm at `pace`: the pace
    /// of the client, then that of the realm. Refused by either, it is
    /// refused; refused by its client's, it takes nothing of its realm's.
    pub fn pass_push(&self, pusher: Pusher, pace: Pace, now: Duration) -> bool {
        let now = read_nanoseconds(now);
        let interval = 1_000_000_000 / u64::from(pace.per_second.max(1));
        let client_burst = (u64::from(pace.burst) / CLIENT_SHARE_OF_REALM).max(1);
        let mut paces = lock(&self.paces);
        if now.saturating_sub(paces.forgotten_at) >= read_nanoseconds(FORGET_EVERY) {
            paces.realms.retain(|_, whole_at| *whole_at > now);
            paces.clients.retain(|_, whole_at| *whole_at > now);
            paces.forgotten_at = now;
        }
        let of_client = paces
            .clients
            .entry((pusher.scope, pusher.client))
            .or_insert(0);
        let client_interval = interval.saturating_mul(CLIENT_SHARE_OF_REALM);
        if !pass_interval(of_client, client_interval, client_burst, now) {
            return false;
        }
        let of_realm = paces
            .realms
            .entry((pusher.scope, pusher.self_registered))
            .or_insert(0);
        pass_interval(of_realm, interval, u64::from(pace.burst), now)
    }

    /// Gives back what a push took of the pace of its realm, when the realm
    /// holds it still: a push the database refuses its client leaves the
    /// pace of its neighbours whole.
    pub fn give_back_realm(&self, pusher: Pusher, pace: Pace) {
        let interval = 1_000_000_000 / u64::from(pace.per_second.max(1));
        let mut paces = lock(&self.paces);
        if let Some(whole_at) = paces
            .realms
            .get_mut(&(pusher.scope, pusher.self_registered))
        {
            *whole_at = whole_at.saturating_sub(interval);
        }
    }
}

/// Lets one push pass at `now` against `whole_at`, the instant its burst of
/// `burst` is whole again at one per `interval`, all in nanoseconds.
fn pass_interval(whole_at: &mut u64, interval: u64, burst: u64, now: u64) -> bool {
    let next = (*whole_at).max(now).saturating_add(interval);
    if next > now.saturating_add(interval.saturating_mul(burst)) {
        return false;
    }
    *whole_at = next;
    true
}

fn read_nanoseconds(instant: Duration) -> u64 {
    u64::try_from(instant.as_nanos()).unwrap_or(u64::MAX)
}

/// A thread that panicked while holding the lock left whole paces: each
/// change is made under it, in one piece.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use uuid::Uuid;

    use super::{PushPace, Pusher, REALM_PUSH_PACE, lock};
    use crate::tenancy::{RealmId, RealmScope, TenantId};

    fn pusher(realm: u128, client: u128, self_registered: bool) -> Pusher {
        Pusher {
            scope: RealmScope::bind(
                TenantId::from_uuid(Uuid::from_u128(1)),
                RealmId::from_uuid(Uuid::from_u128(realm)),
            ),
            client: Uuid::from_u128(client),
            self_registered,
        }
    }

    /// Pushes of `who` every `step` from 0 to `seconds`, both pushed at,
    /// and how many passed.
    fn push_for(pace: &PushPace, who: Pusher, step: Duration, seconds: u64) -> usize {
        let steps = Duration::from_secs(seconds).as_nanos() / step.as_nanos();
        (0..=u32::try_from(steps).expect("a few steps"))
            .filter(|at| pace.pass_push(who, REALM_PUSH_PACE, step * *at))
            .count()
    }

    #[test]
    fn a_client_alone_passes_at_a_fifth_of_its_realm_and_its_burst() {
        let pace = PushPace::default();
        let passed = push_for(&pace, pusher(10, 1, false), Duration::from_millis(10), 10);
        // Two a second after a burst of four, at 0 s and at 10 s included.
        assert_eq!(passed, 24);
    }

    #[test]
    fn a_flooding_client_leaves_its_neighbour_its_pace() {
        let pace = PushPace::default();
        let (flooder, neighbour) = (pusher(10, 1, false), pusher(10, 2, false));
        let mut refused = 0;
        for tick in 0..60_000_u32 {
            let now = Duration::from_millis(10) * tick;
            pace.pass_push(flooder, REALM_PUSH_PACE, now);
            if tick % 100 == 0 && !pace.pass_push(neighbour, REALM_PUSH_PACE, now) {
                refused += 1;
            }
        }
        assert_eq!(refused, 0);
    }

    #[test]
    fn clients_at_their_pace_leave_another_key_and_another_realm_theirs() {
        let pace = PushPace::default();
        let at = Duration::from_millis(100);
        for client in 1..=5 {
            for _ in 0..4 {
                pace.pass_push(pusher(10, client, false), REALM_PUSH_PACE, at);
            }
        }
        assert!(!pace.pass_push(pusher(10, 6, false), REALM_PUSH_PACE, at));
        assert!(pace.pass_push(pusher(10, 7, true), REALM_PUSH_PACE, at));
        assert!(pace.pass_push(pusher(11, 6, false), REALM_PUSH_PACE, at));
    }

    #[test]
    fn a_token_given_back_lets_another_client_of_the_realm_pass() {
        let pace = PushPace::default();
        let at = Duration::from_millis(100);
        for client in 1..=5 {
            for _ in 0..4 {
                let who = pusher(10, client, false);
                if pace.pass_push(who, REALM_PUSH_PACE, at) && client == 5 {
                    pace.give_back_realm(who, REALM_PUSH_PACE);
                }
            }
        }
        assert!(pace.pass_push(pusher(10, 6, false), REALM_PUSH_PACE, at));
    }

    /// How many paces the node holds, of clients and of realms.
    fn count_paces(pace: &PushPace) -> (usize, usize) {
        let paces = lock(&pace.paces);
        (paces.clients.len(), paces.realms.len())
    }

    #[test]
    fn paces_whose_burst_is_whole_again_are_forgotten() {
        let pace = PushPace::default();
        for client in 0..100 {
            pace.pass_push(
                pusher(10 + client % 10, client, false),
                REALM_PUSH_PACE,
                Duration::ZERO,
            );
        }
        assert_eq!(count_paces(&pace), (100, 10));
        // A client whose burst is four is whole again two seconds after one push.
        pace.pass_push(
            pusher(99, 1, false),
            REALM_PUSH_PACE,
            Duration::from_millis(2_100),
        );
        assert_eq!(count_paces(&pace), (1, 1));
    }
}

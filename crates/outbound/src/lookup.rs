//! The addresses of a name, as the resolver of the system answers them. It can
//! neither be bounded nor stopped: each question is asked on a thread of its
//! own, which is left behind when nothing answers it, and as many are asked at
//! once as they have places: a place is given back once its thread is answered.
//! A question of a crowd counts for its crowd from the moment it is asked until
//! it is answered, past its call or not: a crowd with as many such questions
//! as it may have asks no other, and holds that many places at most.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use saffui_core::ports::delivery::CrowdKind;

use crate::link::Waits;

type Lookup = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// How many questions of a realm may be unanswered at once, unless an egress
/// says more: past them, it asks no other until one is answered.
pub(crate) const MOST_LOOKUPS_OF_A_REALM: usize = 2;
/// How many questions of a tenant may be unanswered at once.
pub(crate) const MOST_LOOKUPS_OF_A_TENANT: usize = 8;

/// Those who ask names together, and how many of their questions may be
/// unanswered at once.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Crowd {
    pub(crate) kind: CrowdKind,
    pub(crate) key: u128,
    pub(crate) most: usize,
}

/// How many questions of each crowd are unanswered, a realm and a tenant
/// counted apart whatever their keys.
type Crowds = Arc<Mutex<HashMap<(CrowdKind, u128), usize>>>;

pub(crate) struct Lookups {
    lookup: Arc<Lookup>,
    /// How many threads ask, until they were answered, and how many may.
    asking: Arc<AtomicUsize>,
    places: usize,
    crowds: Crowds,
}

/// Frees the place of the thread that asks, however it ends.
struct Asking(Arc<AtomicUsize>);

impl Drop for Asking {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// A question of a crowd: it counts for its crowd until it is dropped, by
/// the thread that asks once it is answered, or before it was asked.
pub(crate) struct InCrowd {
    crowds: Crowds,
    crowd: (CrowdKind, u128),
}

impl Drop for InCrowd {
    fn drop(&mut self) {
        let mut crowds = self.crowds.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = crowds.get_mut(&self.crowd) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                crowds.remove(&self.crowd);
            }
        }
    }
}

impl Lookups {
    /// Those of the system, as many at once as `places`.
    pub(crate) fn of_the_system(places: usize) -> Self {
        Self::asking(
            |name, port| Ok((name, port).to_socket_addrs()?.collect()),
            places,
        )
    }

    pub(crate) fn asking(
        lookup: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
        places: usize,
    ) -> Self {
        Self {
            lookup: Arc::new(lookup),
            asking: Arc::default(),
            places,
            crowds: Arc::default(),
        }
    }

    /// The same questions, asked on as many places as `places`, apart from
    /// these: what one waits for keeps no place of the other.
    pub(crate) fn apart(&self, places: usize) -> Self {
        Self {
            lookup: Arc::clone(&self.lookup),
            asking: Arc::default(),
            places,
            crowds: Arc::default(),
        }
    }

    /// A turn of `crowd`, or none while as many of its questions are
    /// unanswered as may be.
    pub(crate) fn join_crowd(&self, crowd: Crowd) -> Option<InCrowd> {
        let mut crowds = self.crowds.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (crowd.kind, crowd.key);
        let count = crowds.entry(key).or_default();
        if *count >= crowd.most {
            return None;
        }
        *count += 1;
        Some(InCrowd {
            crowds: Arc::clone(&self.crowds),
            crowd: key,
        })
    }

    fn take_place(&self) -> Option<Asking> {
        let one_more = |asking: usize| (asking < self.places).then_some(asking + 1);
        self.asking
            .fetch_update(Ordering::Acquire, Ordering::Relaxed, one_more)
            .ok()
            .map(|_| Asking(Arc::clone(&self.asking)))
    }

    /// The addresses of `name`, in the order they are answered. Fails at once,
    /// with `ResourceBusy`, while every place is taken. The turns of crowds are
    /// held until the thread is answered, past the call or not.
    pub(crate) fn find(
        &self,
        name: String,
        port: u16,
        waits: &Waits,
        crowds: Vec<InCrowd>,
    ) -> io::Result<Vec<SocketAddr>> {
        let asking = self.take_place().ok_or(io::ErrorKind::ResourceBusy)?;
        let lookup = Arc::clone(&self.lookup);
        let (answer, answered) = mpsc::channel();
        thread::Builder::new()
            .name("saffui-resolver".to_owned())
            .spawn(move || {
                let found = lookup(&name, port);
                // Before it answers: whoever reads the answer may ask again.
                drop(asking);
                drop(crowds);
                let _ = answer.send(found);
            })?;
        loop {
            let slice = waits.take_slice()?;
            match answered.recv_timeout(slice) {
                // Why is in the text alone, which quotes the name.
                Ok(found) => return found.map_err(|_| io::ErrorKind::NotFound.into()),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::NotFound.into());
                }
            }
        }
    }
}

/// Alternates the two families (RFC 8305, section 4), each in its order: from
/// IPv6 or not as `leads` says, or else from that of the first.
pub(crate) fn alternate_families(
    addresses: Vec<SocketAddr>,
    leads: Option<bool>,
) -> Vec<SocketAddr> {
    let leads = leads.or(addresses.first().map(SocketAddr::is_ipv6));
    let (first, second): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| Some(address.is_ipv6()) == leads);
    (0..first.len().max(second.len()))
        .flat_map(|turn| [first.get(turn), second.get(turn)])
        .flatten()
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use saffui_core::ports::delivery::CrowdKind;

    use super::{Crowd, Lookups};
    use crate::link::Waits;

    fn wait_for(patience: Duration) -> Waits {
        Waits {
            deadline: Instant::now() + patience,
            dropped: Arc::default(),
        }
    }

    const PATIENT: Duration = Duration::from_secs(30);
    const HURRIED: Duration = Duration::from_millis(100);

    /// As many questions as there are places may hang for as long as they
    /// like: the next is not asked, whatever it is, and is once one is answered.
    #[test]
    fn no_question_more_than_there_are_places_is_asked_until_one_is_answered() {
        let asked = Arc::new(AtomicUsize::new(0));
        let (release, held) = mpsc::channel::<()>();
        let held = Mutex::new(held);
        let counted = Arc::clone(&asked);
        let lookups = Lookups::asking(
            move |_, _| {
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = held.lock().expect("who asks").recv();
                Ok(Vec::new())
            },
            3,
        );
        let find = |patience| {
            let found = lookups.find("a.b.".to_owned(), 1, &wait_for(patience), Vec::new());
            found.map_err(|error| error.kind())
        };
        for _ in 0..3 {
            assert_eq!(find(HURRIED), Err(ErrorKind::TimedOut));
        }
        let started = Instant::now();
        for _ in 0..20 {
            assert_eq!(find(PATIENT), Err(ErrorKind::ResourceBusy));
        }
        assert!(started.elapsed() < Duration::from_secs(5), "at once");
        assert_eq!(asked.load(Ordering::SeqCst), 3, "no other thread asks");

        release.send(()).expect("a thread that was left behind");
        let deadline = Instant::now() + PATIENT;
        while find(HURRIED) == Err(ErrorKind::ResourceBusy) {
            assert!(Instant::now() < deadline, "it is never asked again");
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(find(PATIENT), Err(ErrorKind::ResourceBusy), "one place");
        drop(release);
    }

    /// A realm and a tenant of one identifier are two crowds: the turns of the
    /// tenant leave the realm its own.
    #[test]
    fn a_realm_and_a_tenant_of_one_identifier_count_their_questions_apart() {
        let lookups = Lookups::asking(|_, _| Ok(Vec::new()), 16);
        let crowd = |kind| Crowd {
            kind,
            key: 7,
            most: 2,
        };
        let tenant = crowd(CrowdKind::Tenant);
        let _turns = [(); 2].map(|()| lookups.join_crowd(tenant).expect("a turn"));
        assert!(lookups.join_crowd(crowd(CrowdKind::Realm)).is_some());
    }

    #[test]
    fn a_question_is_asked_as_it_is_written_and_answered_in_its_order() {
        let answer: Vec<SocketAddr> = ["192.0.2.2:8443", "[2001:db8::1]:8443", "192.0.2.1:8443"]
            .map(|one| one.parse().expect("an address"))
            .to_vec();
        let answered = answer.clone();
        let lookups = Lookups::asking(
            move |name, port| {
                assert_eq!((name, port), ("hooks.saffui.github.io.", 8443));
                Ok(answered.clone())
            },
            16,
        );
        for _ in 0..50 {
            let name = "hooks.saffui.github.io.".to_owned();
            let found = lookups.find(name, 8443, &wait_for(PATIENT), Vec::new());
            assert_eq!(found.expect("addresses"), answer);
        }
    }
}

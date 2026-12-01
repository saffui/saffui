//! The addresses of a relay that is named, in the order they are tried. The
//! resolver of the system cannot be bounded nor stopped: it is asked on a
//! thread of its own, which is left behind when it does not answer, and no
//! other is started until it does.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use saffui_core::ports::transport::HostName;

use crate::link::Waits;

/// The most addresses of a relay that are tried for one message.
const MOST_ADDRESSES: usize = 4;

/// The most addresses that are known to have been tried for nothing: what a
/// resolver that answers others each time leaves behind.
const MOST_FAILED: usize = 16;

/// How long the address that took the last message stays first, from the first
/// it refuses: a mailbox that is full is no reason to leave it for everybody,
/// a minute of nothing but refusals is.
const REFUSALS_PATIENCE: Duration = Duration::from_mins(1);

type Lookup = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// What became of a message at the last of the addresses it was tried at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    Taken,
    /// Not taken once its recipient was named, which may be why.
    Refused,
    /// Not taken, whoever it was for.
    Failed,
    /// Nobody waited for it to the end.
    Dropped,
}

/// A message, as far as the next one learns from it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Attempt<'a> {
    /// The addresses it was tried at, in their order.
    pub(crate) tried: &'a [SocketAddr],
    pub(crate) fate: Fate,
    /// Whether its time ran out at the last of them, which had accepted it.
    pub(crate) cut_short: bool,
}

/// Where the last message that was taken was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Taken {
    address: SocketAddr,
    /// When it first refused one since.
    refuses_since: Option<Instant>,
}

/// What the messages before say of the addresses. It orders the next attempt
/// alone: who the relay is, its certificate proves each time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Known {
    taken: Option<Taken>,
    /// Those tried for nothing since, the one tried longest ago first.
    failed: Vec<SocketAddr>,
}

pub(crate) struct Resolver {
    lookup: Arc<Lookup>,
    /// Held by the thread that asks, until it was answered.
    asking: Arc<AtomicBool>,
    /// Of addresses that stay the same, where one takes mail and sixteen at
    /// most do not, no more messages fail in a row than there are others.
    known: Mutex<Known>,
}

/// Frees the place of the thread that asks, however it ends.
struct Asking(Arc<AtomicBool>);

impl Drop for Asking {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Resolver {
    /// The resolver of the system.
    pub(crate) fn of_the_system() -> Self {
        Self::asking(|name, port| Ok((name, port).to_socket_addrs()?.collect()))
    }

    pub(crate) fn asking(
        lookup: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            lookup: Arc::new(lookup),
            asking: Arc::default(),
            known: Mutex::default(),
        }
    }

    /// Learns from what became of a message, `now`.
    pub(crate) fn learn(&self, attempt: Attempt<'_>, now: Instant) {
        let mut known = self.lock_known();
        *known = learn_attempt(std::mem::take(&mut *known), attempt, now);
    }

    fn lock_known(&self) -> MutexGuard<'_, Known> {
        // Whatever became of who held it, it only orders what is tried.
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds the addresses of `name` to try, in their order. Fails at once as
    /// long as a thread that was left behind still asks.
    pub(crate) fn find_addresses(
        &self,
        name: &HostName,
        port: u16,
        waits: &Waits,
    ) -> io::Result<Vec<SocketAddr>> {
        if self.asking.swap(true, Ordering::Acquire) {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        let asking = Asking(Arc::clone(&self.asking));
        let (lookup, name) = (Arc::clone(&self.lookup), name.clone());
        let (answer, answered) = mpsc::channel();
        thread::Builder::new()
            .name("saffui-resolver".to_owned())
            .spawn(move || {
                let found = lookup(name.as_str(), port);
                // Before it answers: whoever reads the answer may ask again.
                drop(asking);
                let _ = answer.send(found);
            })?;
        loop {
            match answered.recv_timeout(waits.take_slice()?) {
                Ok(found) => {
                    // Why is in the text alone, which quotes the name.
                    let found = found.map_err(|_| io::ErrorKind::NotFound)?;
                    return Ok(order_addresses(found, &self.lock_known()));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::NotFound.into());
                }
            }
        }
    }
}

/// What is known once that became of a message.
fn learn_attempt(mut known: Known, attempt: Attempt<'_>, now: Instant) -> Known {
    let Some((last, before)) = attempt.tried.split_last() else {
        return known;
    };
    match attempt.fate {
        Fate::Dropped => return known,
        Fate::Taken => {
            let taken = Taken {
                address: *last,
                refuses_since: None,
            };
            return Known {
                taken: Some(taken),
                failed: Vec::new(),
            };
        }
        Fate::Refused => {
            if let Some(taken) = known.taken.as_mut().filter(|taken| taken.address == *last) {
                let since = *taken.refuses_since.get_or_insert(now);
                if now.saturating_duration_since(since) < REFUSALS_PATIENCE {
                    return known;
                }
            }
        }
        Fate::Failed => {}
    }
    // Cut short behind others, it had less time than a message is given: it is
    // not set behind them, and the next reaches it before them.
    let blamed = if attempt.cut_short && !before.is_empty() {
        before
    } else {
        attempt.tried
    };
    for address in blamed {
        known.failed.retain(|failed| failed != address);
        known.failed.push(*address);
    }
    let oldest = known.failed.len().saturating_sub(MOST_FAILED);
    known.failed.drain(..oldest);
    known.taken = known
        .taken
        .filter(|taken| !attempt.tried.contains(&taken.address));
    known
}

/// The addresses that are tried: the one that took the last message taken,
/// those that were not tried since, then those that were, the oldest first.
fn order_addresses(found: Vec<SocketAddr>, known: &Known) -> Vec<SocketAddr> {
    let taken = known.taken.map(|taken| taken.address);
    let (mut ordered, rest): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|address| Some(*address) == taken);
    let (late, fresh): (Vec<_>, Vec<_>) = rest
        .into_iter()
        .partition(|address| known.failed.contains(address));
    // Whether they start in IPv6: not as the one that failed last, and as the
    // one that takes where the name leads to others by now.
    let leads = match (known.failed.last(), taken) {
        (Some(failed), _) => Some(!failed.is_ipv6()),
        (None, Some(taken)) if ordered.is_empty() => Some(taken.is_ipv6()),
        (None, _) => None,
    };
    ordered.extend(alternate_families(fresh, leads));
    ordered.extend(known.failed.iter().filter(|failed| late.contains(failed)));
    ordered.truncate(MOST_ADDRESSES);
    ordered
}

/// Alternates the two families (RFC 8305, section 4), each in its order: from
/// IPv6 or not as `leads` says, or else from that of the first.
fn alternate_families(addresses: Vec<SocketAddr>, leads: Option<bool>) -> Vec<SocketAddr> {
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
    use std::io::{self, ErrorKind};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use saffui_core::ports::transport::HostName;

    use super::{Attempt, Fate, Known, Resolver, Taken, learn_attempt, order_addresses};
    use crate::link::Waits;

    fn ask(resolver: &Resolver, patience: Duration) -> Result<Vec<SocketAddr>, ErrorKind> {
        let waits = Waits {
            deadline: Instant::now() + patience,
            dropped: Arc::default(),
        };
        ask_until(resolver, &waits)
    }

    fn ask_until(resolver: &Resolver, waits: &Waits) -> Result<Vec<SocketAddr>, ErrorKind> {
        let name = HostName::parse("mail.example.test").expect("a name");
        let found = resolver.find_addresses(&name, 465, waits);
        found.map_err(|error| error.kind())
    }

    const PATIENT: Duration = Duration::from_secs(30);
    const HURRIED: Duration = Duration::from_secs(1);

    fn read_addresses(written: &[&str]) -> Vec<SocketAddr> {
        let read = written.iter().map(|one| one.parse().expect("an address"));
        read.collect()
    }

    /// Four addresses of one family and two of the other.
    const EVERYTHING: [&str; 6] = [
        "[::a]:1",
        "[::b]:1",
        "[::c]:1",
        "[::d]:1",
        "0.0.0.1:1",
        "0.0.0.2:1",
    ];

    /// What is known once a message was taken at `taken`, if one was, and
    /// others were tried for nothing since at `failed`.
    fn know(taken: Option<&str>, failed: &[&str]) -> Known {
        Known {
            taken: taken.map(|taken| Taken {
                address: taken.parse().expect("an address"),
                refuses_since: None,
            }),
            failed: read_addresses(failed),
        }
    }

    #[test]
    fn four_addresses_are_tried_the_one_that_takes_then_the_untried_then_the_tried() {
        let [a6, b6, c6, d6, a4, b4] = EVERYTHING;
        let six = &EVERYTHING[..];
        for (found, taken, failed, tried) in [
            (six, None, &[][..], &[a6, a4, b6, b4][..]),
            (&[a4, b4, a6, b6], None, &[], &[a4, a6, b4, b6]),
            (&[a6, b6, c6, d6, a4], None, &[], &[a6, a4, b6, c6]),
            (&[a6, b6], None, &[], &[a6, b6]),
            (&[], None, &[], &[]),
            // The one that takes leads, if it was found, and the rest in turn.
            (six, Some(b4), &[], &[b4, a6, a4, b6]),
            (six, Some(a6), &[], &[a6, b6, a4, c6]),
            (&[a4, a6, b6], Some(a4), &[], &[a4, a6, b6]),
            (&[a6, b6], Some(a4), &[], &[a6, b6]),
            (&[], Some(a4), &[], &[]),
            (&[a6], Some(a6), &[a6], &[a6]),
            // The untried, from the family the last one tried is not of.
            (six, None, &[a6], &[a4, b6, b4, c6]),
            (six, None, &[a4], &[a6, b4, b6, c6]),
            (six, None, &[a4, a6], &[b4, b6, c6, d6]),
            (six, None, &[a6, a4], &[b6, b4, c6, d6]),
            (&[a6, b6, c6], None, &[a6], &[b6, c6, a6]),
            (&[a6, b6, a4], None, &[a4], &[a6, b6, a4]),
            (&[a4, b4], None, &[a6], &[a4, b4]),
            (&[b4, a6, b6], None, &[a4], &[a6, b4, b6]),
            // The tried come last, the one tried longest ago first.
            (&[a6, b6, c6], None, &[c6, a6], &[b6, c6, a6]),
            (&[a6, b6, c6], None, &[b6, c6, a6], &[b6, c6, a6]),
            (&[a6, a4, b4], None, &[b4, a6], &[a4, b4, a6]),
            (six, None, &[b4, a4, d6, a6], &[b6, c6, b4, a4]),
            (six, None, &[d6, b4, c6, a6, a4, b6], &[d6, b4, c6, a6]),
            (six, None, &[a6, b6, c6, d6], &[a4, b4, a6, b6]),
            // All three at once, and who is known and was not found left out.
            (six, Some(c6), &[a4, b6], &[c6, b4, a6, d6]),
            (&[a6, c6, a4], Some(c6), &[a4, b6], &[c6, a6, a4]),
            (&[a6, c6, a4], Some(c6), &[c6, a6, a4], &[c6, a6, a4]),
            (&[a6, c6, a4], Some(b6), &[d6, b4, a4], &[a6, c6, a4]),
            // Where the one that takes is not found, its family leads, unless
            // others failed since.
            (&[a6, b6, a4], Some(b4), &[], &[a4, a6, b6]),
            (&[a4, b4, a6], Some(b6), &[], &[a6, a4, b4]),
            (&[a6, b6], Some(b4), &[], &[a6, b6]),
            (&[a6, b6, a4], Some(b4), &[d6], &[a4, a6, b6]),
            (&[a4, a6, b6], Some(c6), &[d6], &[a4, a6, b6]),
            (&[a6, a4, b4], Some(d6), &[b6], &[a4, a6, b4]),
            (&[a4, a6, b4], Some(d6), &[b6, c6], &[a4, a6, b4]),
        ] {
            let known = know(taken, failed);
            let ordered = order_addresses(read_addresses(found), &known);
            assert_eq!(
                ordered,
                read_addresses(tried),
                "{found:?} {taken:?} {failed:?}"
            );
        }
    }

    fn learn(known: &Known, tried: &[&str], fate: Fate, now: Instant) -> Known {
        let attempt = Attempt {
            tried: &read_addresses(tried),
            fate,
            cut_short: false,
        };
        learn_attempt(known.clone(), attempt, now)
    }

    #[test]
    fn what_became_of_a_message_is_learnt_for_the_next() {
        let [a6, b6, c6, d6, a4, _] = EVERYTHING;
        let now = Instant::now();
        let before = know(Some(a6), &[b6, c6]);

        for fate in [Fate::Taken, Fate::Refused, Fate::Failed, Fate::Dropped] {
            assert_eq!(learn(&before, &[], fate, now), before, "{fate:?}");
        }
        for tried in [&[a6][..], &[a6, d6], &[d6]] {
            assert_eq!(learn(&before, tried, Fate::Dropped, now), before);
        }
        for tried in [&[a6][..], &[b6], &[a6, d6, b6]] {
            let taken = know(tried.last().copied(), &[]);
            assert_eq!(learn(&before, tried, Fate::Taken, now), taken, "{tried:?}");
        }
        for (tried, taken, failed) in [
            // All that were tried, in their order, each of them once.
            (&[d6][..], Some(a6), &[b6, c6, d6][..]),
            (&[d6, a4], Some(a6), &[b6, c6, d6, a4]),
            (&[b6], Some(a6), &[c6, b6]),
            (&[d6, b6], Some(a6), &[c6, d6, b6]),
            (&[c6, b6], Some(a6), &[c6, b6]),
            (&[d6, d6], Some(a6), &[b6, c6, d6]),
            // The one that takes is forgotten as soon as it is one of them.
            (&[a6], None, &[b6, c6, a6]),
            (&[a6, d6], None, &[b6, c6, a6, d6]),
            (&[a6, d6, b6], None, &[c6, a6, d6, b6]),
            (&[d6, b6, a6], None, &[c6, d6, b6, a6]),
        ] {
            let learnt = learn(&before, tried, Fate::Failed, now);
            assert_eq!(learnt, know(taken, failed), "{tried:?}");
            if tried != [a6] && tried != [d6, b6, a6] {
                let learnt = learn(&before, tried, Fate::Refused, now);
                assert_eq!(learnt, know(taken, failed), "{tried:?}");
            }
        }
        let refused = learn(&Known::default(), &[a6], Fate::Refused, now);
        assert_eq!(refused, know(None, &[a6]));
    }

    /// The minute runs from the first it refuses since it took one.
    #[test]
    fn the_address_that_takes_is_left_once_it_refused_every_message_for_a_minute() {
        let [a6, b6, c6, ..] = EVERYTHING;
        let started = Instant::now();
        let after = |seconds| started + Duration::from_secs(seconds);
        let refusing_since = |seconds| {
            let mut known = know(Some(a6), &[b6]);
            let taken = known.taken.as_mut().expect("the one that takes");
            taken.refuses_since = Some(after(seconds));
            known
        };
        let refuse = |known: &Known, seconds| learn(known, &[a6], Fate::Refused, after(seconds));
        let never_refused = know(Some(a6), &[b6]);
        let left = know(None, &[b6, a6]);

        assert_eq!(refuse(&never_refused, 5_000), refusing_since(5_000));
        for seconds in [100, 101, 159] {
            let kept = refuse(&refusing_since(100), seconds);
            assert_eq!(kept, refusing_since(100), "{seconds}");
        }
        for seconds in [160, 161, 5_000] {
            assert_eq!(refuse(&refusing_since(100), seconds), left, "{seconds}");
        }
        // Behind another it refuses all the same.
        let behind = learn(&refusing_since(100), &[c6, a6], Fate::Refused, after(159));
        assert_eq!(behind, refusing_since(100));
        let behind = learn(&refusing_since(100), &[c6, a6], Fate::Refused, after(160));
        assert_eq!(behind, know(None, &[b6, c6, a6]));
        // A message that is taken between two that are not starts it again.
        let known = refuse(&never_refused, 0);
        let known = learn(&known, &[a6], Fate::Taken, after(50));
        assert_eq!(known, know(Some(a6), &[]));
        let known = refuse(&known, 70);
        assert_eq!(refuse(&known, 129), known);
        assert_eq!(refuse(&known, 130), know(None, &[a6]));
        // What another refuses says nothing of it, nor what nobody waited for.
        let elsewhere = learn(&refusing_since(100), &[c6], Fate::Refused, after(159));
        assert_eq!(elsewhere.taken, refusing_since(100).taken);
        let dropped = learn(&never_refused, &[a6], Fate::Dropped, after(0));
        assert_eq!(dropped, never_refused);
        // A failure is none of the recipient's.
        let failed = learn(&refusing_since(100), &[a6], Fate::Failed, after(100));
        assert_eq!(failed, left);
    }

    /// It had less time than a message is given: only those before it had all
    /// they wanted.
    #[test]
    fn an_address_whose_time_others_took_is_not_set_behind_them() {
        let [a6, b6, c6, d6, ..] = EVERYTHING;
        let now = Instant::now();
        let before = know(Some(a6), &[b6]);
        for (tried, fate, taken, failed) in [
            (&[c6, d6][..], Fate::Failed, Some(a6), &[b6, c6][..]),
            (&[c6, d6], Fate::Refused, Some(a6), &[b6, c6]),
            (&[c6, b6], Fate::Failed, Some(a6), &[b6, c6]),
            (&[a6, d6], Fate::Failed, None, &[b6, a6]),
            (&[c6, a6], Fate::Failed, None, &[b6, c6]),
            (&[a6, c6, d6], Fate::Failed, None, &[b6, a6, c6]),
            // Tried alone, it had all the time there is.
            (&[c6], Fate::Failed, Some(a6), &[b6, c6]),
            (&[c6], Fate::Refused, Some(a6), &[b6, c6]),
            (&[a6], Fate::Failed, None, &[b6, a6]),
        ] {
            let attempt = Attempt {
                tried: &read_addresses(tried),
                fate,
                cut_short: true,
            };
            let learnt = learn_attempt(before.clone(), attempt, now);
            assert_eq!(learnt, know(taken, failed), "{tried:?} {fate:?}");
        }
        for (tried, fate) in [(&[][..], Fate::Failed), (&[c6, d6], Fate::Dropped)] {
            let attempt = Attempt {
                tried: &read_addresses(tried),
                fate,
                cut_short: true,
            };
            assert_eq!(learn_attempt(before.clone(), attempt, now), before);
        }
        // Refused less than a minute where the last was taken, it changes nothing.
        let attempt = Attempt {
            tried: &read_addresses(&[c6, a6]),
            fate: Fate::Refused,
            cut_short: true,
        };
        let learnt = learn_attempt(before.clone(), attempt, now);
        assert_eq!(learnt.failed, before.failed);
        assert_eq!(
            learnt.taken.map(|taken| taken.refuses_since),
            Some(Some(now))
        );
    }

    #[test]
    fn sixteen_addresses_are_known_to_have_failed_and_the_oldest_is_forgotten() {
        let at = |number: u16| SocketAddr::from(([127, 0, 0, 1], number));
        let fail = |known, tried: &[SocketAddr]| {
            let attempt = Attempt {
                tried,
                fate: Fate::Failed,
                cut_short: false,
            };
            learn_attempt(known, attempt, Instant::now())
        };
        let sixteen = (1..=16).fold(Known::default(), |known, one| fail(known, &[at(one)]));
        assert_eq!(sixteen.failed, (1..=16).map(at).collect::<Vec<_>>());

        let more = fail(sixteen.clone(), &[at(17)]);
        assert_eq!(more.failed, (2..=17).map(at).collect::<Vec<_>>());
        let four: Vec<_> = (17..=20).map(at).collect();
        let more = fail(sixteen, &four);
        assert_eq!(more.failed, (5..=20).map(at).collect::<Vec<_>>());
    }

    /// How an address treats whoever tries it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Conduct {
        /// In as many seconds, if it is given more.
        TakesIn(u32),
        Fails,
        IsMute,
        RefusesConnections,
        RefusesMessages,
        FallsSilent,
        FallsSilentOnceNamed,
    }

    const TAKES: Conduct = Conduct::TakesIn(0);
    const CONDUCTS: [Conduct; 8] = [
        TAKES,
        Conduct::TakesIn(2),
        Conduct::Fails,
        Conduct::IsMute,
        Conduct::RefusesConnections,
        Conduct::RefusesMessages,
        Conduct::FallsSilent,
        Conduct::FallsSilentOnceNamed,
    ];

    /// The relays of a name, as a conversation meets them: what each of them
    /// does, how long a message is given, and what is known of them so far.
    struct Relays {
        conducts: Vec<(SocketAddr, Conduct)>,
        seconds: u32,
        known: Known,
        now: Instant,
    }

    impl Relays {
        fn of(conducts: Vec<(SocketAddr, Conduct)>, seconds: u32) -> Self {
            Self {
                conducts,
                seconds,
                known: Known::default(),
                now: Instant::now(),
            }
        }

        /// Hands a message over as `TcpLink` and a conversation do, a command
        /// given a minute: how many of `ordered` it was tried at, what became
        /// of it, whether its time ran out there, and how long it took.
        fn hand_over(&self, ordered: &[SocketAddr]) -> (usize, Fate, bool, u32) {
            let mut left = self.seconds;
            for (tried, address) in (1..).zip(ordered) {
                if left == 0 {
                    return (tried - 1, Fate::Failed, false, self.seconds);
                }
                let mut conducts = self.conducts.iter();
                let (_, conduct) = conducts
                    .find(|(known, _)| known == address)
                    .expect("its conduct");
                let spent = self.seconds - left;
                let (fate, takes) = match conduct {
                    Conduct::IsMute => {
                        left -= left.min(5);
                        continue;
                    }
                    Conduct::RefusesConnections => continue,
                    Conduct::TakesIn(takes) if *takes < left => (Fate::Taken, *takes),
                    Conduct::TakesIn(_) => return (tried, Fate::Failed, true, self.seconds),
                    Conduct::Fails => (Fate::Failed, 0),
                    Conduct::RefusesMessages => (Fate::Refused, 0),
                    Conduct::FallsSilent => (Fate::Failed, left.min(60)),
                    Conduct::FallsSilentOnceNamed => (Fate::Refused, left.min(60)),
                };
                return (tried, fate, takes == left, spent + takes);
            }
            (ordered.len(), Fate::Failed, false, self.seconds - left)
        }

        /// Hands the next message over, the name answered as `found`, and
        /// learns from it. Returns whether it was taken.
        fn take_next(&mut self, found: Vec<SocketAddr>) -> bool {
            let ordered = order_addresses(found, &self.known);
            let (tried, fate, cut_short, took) = self.hand_over(&ordered);
            let attempt = Attempt {
                tried: &ordered[..tried],
                fate,
                cut_short,
            };
            self.known = learn_attempt(std::mem::take(&mut self.known), attempt, self.now);
            self.now += Duration::from_secs(10 + u64::from(took));
            fate == Fate::Taken
        }

        /// How many messages fail before one is taken, which the next is too.
        fn count_failures(&mut self, answer: impl Fn(usize) -> Vec<SocketAddr>) -> usize {
            let failures = (0..30).take_while(|message| !self.take_next(answer(*message)));
            let failures = failures.count();
            assert!(self.take_next(answer(failures + 1)), "{:?}", self.conducts);
            failures
        }
    }

    /// The ways a resolver orders the same addresses at each question.
    type Answer = fn(usize, &[SocketAddr]) -> Vec<SocketAddr>;

    fn turn(message: usize, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut turned = addresses.to_vec();
        turned.rotate_left(message % addresses.len().max(1));
        turned
    }

    const ANSWERS: [Answer; 5] = [
        |_, addresses| addresses.to_vec(),
        turn,
        |message, addresses| {
            let mut turned = addresses.to_vec();
            turned.rotate_right(message % addresses.len());
            turned
        },
        |message, addresses| {
            let (v6, v4): (Vec<_>, Vec<_>) = addresses.iter().partition(|one| one.is_ipv6());
            [turn(message, &v6), turn(message, &v4)].concat()
        },
        |message, addresses| {
            let mut shuffled = addresses.to_vec();
            let mut drawn = 7 + 40_503 * message;
            for place in (1..shuffled.len()).rev() {
                drawn = (drawn * 75 + 74) % 65_537;
                shuffled.swap(place, drawn % (place + 1));
            }
            shuffled
        },
    ];

    /// As many addresses of each family.
    fn list_addresses(v6: usize, v4: usize) -> Vec<SocketAddr> {
        let v6 = (1..=v6).map(|number| format!("[::{number}]:1"));
        let v4 = (1..=v4).map(|number| format!("1.0.0.{number}:1"));
        let written = v6.chain(v4);
        written
            .map(|one| one.parse().expect("an address"))
            .collect()
    }

    /// The `drawn`th way as many addresses may treat whoever tries them, of
    /// those where one takes.
    fn draw_conducts(addresses: &[SocketAddr], drawn: usize) -> Option<Vec<(SocketAddr, Conduct)>> {
        let mut left = drawn;
        let draw = |address: &SocketAddr| {
            let conduct = CONDUCTS[left % CONDUCTS.len()];
            left /= CONDUCTS.len();
            (*address, conduct)
        };
        let conducts: Vec<_> = addresses.iter().map(draw).collect();
        let takes = |(_, conduct): &_| matches!(conduct, Conduct::TakesIn(_));
        conducts.iter().any(takes).then_some(conducts)
    }

    /// Whatever each of the others does, in whatever order they are answered,
    /// and however long a message is given. Of five and six addresses, some
    /// hundreds of the ways they may treat it.
    #[test]
    fn a_message_is_taken_after_no_more_failures_than_there_are_other_addresses() {
        for (v6, v4) in (1..16).map(|pair| (pair / 4, pair % 4)) {
            let addresses = list_addresses(v6, v4);
            let count = addresses.len();
            let ways = CONDUCTS.len().pow(u32::try_from(count).expect("a few"));
            let step = if count > 4 { (ways / 600) | 1 } else { 1 };
            for drawn in (0..ways).step_by(step) {
                let Some(conducts) = draw_conducts(&addresses, drawn) else {
                    continue;
                };
                for (answer, seconds) in ANSWERS
                    .iter()
                    .flat_map(|answer| [5, 6, 8, 12, 120].map(|seconds| (answer, seconds)))
                {
                    let mut relays = Relays::of(conducts.clone(), seconds);
                    let failures = relays.count_failures(|message| answer(message, &addresses));
                    assert!(failures < count, "{conducts:?} {seconds}");
                }
            }
        }
    }

    /// Whatever was learnt before, of these addresses and of others the name
    /// leads to no more. The one that took the last may refuse for a minute.
    #[test]
    fn a_message_is_taken_as_soon_whatever_was_known_before_it() {
        let mut seed = 11_usize;
        let mut draw = |below: usize| {
            seed = (seed * 1_103_515_245 + 12_345) % (1 << 31);
            (seed >> 16) % below
        };
        let strangers = list_addresses(9, 0).split_off(4);
        for (v6, v4) in (3..21).map(|pair| (pair / 5, pair % 5)) {
            let addresses = list_addresses(v6, v4);
            if !(3..=4).contains(&addresses.len()) {
                continue;
            }
            let known = [&addresses[..], &strangers].concat();
            let ways = CONDUCTS
                .len()
                .pow(u32::try_from(addresses.len()).expect("a few"));
            for _ in 0..12_000 {
                let Some(conducts) = draw_conducts(&addresses, draw(ways)) else {
                    continue;
                };
                let answer = ANSWERS[draw(ANSWERS.len())];
                let taken = known.get(draw(2 * known.len())).copied();
                let mut failed = ANSWERS[4](draw(100), &known);
                failed.retain(|_| draw(2) == 0);
                let mut relays = Relays::of(conducts, [5, 6, 8, 12, 120][draw(5)]);
                relays.known = Known {
                    taken: taken.map(|address| Taken {
                        address,
                        refuses_since: None,
                    }),
                    failed,
                };
                let before = relays.known.clone();

                let failures = relays.count_failures(|message| answer(message, &addresses));

                let refuses = relays.conducts.iter().any(|(address, conduct)| {
                    Some(*address) == taken
                        && [Conduct::RefusesMessages, Conduct::FallsSilentOnceNamed]
                            .contains(conduct)
                });
                let most = addresses.len() - 1 + if refuses { 7 } else { 0 };
                assert!(failures <= most, "{:?} {before:?}", relays.conducts);
            }
        }
    }

    /// Answered in turn, two that fail do not keep the next from the third.
    #[test]
    fn an_address_of_the_other_family_is_reached_whoever_leads_each_answer() {
        let addresses = list_addresses(2, 1);
        let [a, b, c] = addresses[..] else {
            unreachable!("three addresses")
        };
        let conducts = vec![(a, Conduct::Fails), (b, Conduct::Fails), (c, TAKES)];
        for seconds in [5, 120] {
            for first in 0..2 {
                let mut relays = Relays::of(conducts.clone(), seconds);
                let taken = [0, 1, 2, 3].map(|message| {
                    let leads = (first + message) % 2 == 0;
                    relays.take_next(if leads { vec![a, b, c] } else { vec![b, a, c] })
                });
                assert_eq!(taken, [false, true, true, true]);
            }
        }
    }

    /// Addresses nobody answered before are no reason to try the family that
    /// failed again, nor is one of the other that took a message since.
    #[test]
    fn a_family_that_leads_nowhere_is_left_though_its_addresses_change_at_each_question() {
        for conduct in CONDUCTS.into_iter().filter(|conduct| *conduct != TAKES) {
            for (seconds, v6_first) in [(5, true), (5, false), (120, true), (120, false)] {
                let at = |message: usize| {
                    let mut found: Vec<_> = (0..5)
                        .map(|place| match place {
                            0..3 => format!("[::{message}:{place}]:1"),
                            _ => format!("1.0.{message}.{place}:1"),
                        })
                        .map(|written| written.parse::<SocketAddr>().expect("an address"))
                        .collect();
                    if !v6_first {
                        found.rotate_left(3);
                    }
                    found
                };
                let conducts = (0..12).flat_map(at).map(|address| {
                    let treats = if address.is_ipv6() { conduct } else { TAKES };
                    (address, treats)
                });
                let mut relays = Relays::of(conducts.collect(), seconds);

                let taken: Vec<_> = (0..12)
                    .map(|message| relays.take_next(at(message)))
                    .collect();

                let reached = match conduct {
                    Conduct::TakesIn(_) | Conduct::RefusesConnections => true,
                    Conduct::IsMute => seconds > 5,
                    _ => false,
                };
                assert_eq!(taken[0], reached || !v6_first, "{conduct:?} {seconds}");
                assert!(
                    taken[1..].iter().all(|taken| *taken),
                    "{conduct:?} {seconds}"
                );
            }
        }
    }

    #[test]
    fn a_name_is_found_at_the_addresses_it_is_answered_as_what_is_known_of_them_says() {
        let addresses = read_addresses(&["192.0.2.2:465", "[2001:db8::1]:465", "192.0.2.1:465"]);
        let answered = addresses.clone();
        let resolver = Resolver::asking(move |name, port| {
            assert_eq!((name, port), ("mail.example.test", 465));
            Ok(answered.clone())
        });
        let [a, b, c] = addresses[..] else {
            unreachable!("three addresses")
        };

        for _ in 0..50 {
            assert_eq!(ask(&resolver, PATIENT), Ok(vec![a, b, c]));
        }
        let now = Instant::now();
        let after = |tried: SocketAddr, fate, seconds| {
            let attempt = Attempt {
                tried: &[tried],
                fate,
                cut_short: false,
            };
            resolver.learn(attempt, now + Duration::from_secs(seconds));
            ask(&resolver, PATIENT)
        };
        assert_eq!(after(a, Fate::Failed, 0), Ok(vec![b, c, a]));
        assert_eq!(after(b, Fate::Failed, 0), Ok(vec![c, a, b]));
        assert_eq!(after(c, Fate::Taken, 0), Ok(vec![c, a, b]));
        assert_eq!(after(c, Fate::Refused, 100), Ok(vec![c, a, b]));
        assert_eq!(after(c, Fate::Refused, 159), Ok(vec![c, a, b]));
        assert_eq!(after(c, Fate::Refused, 160), Ok(vec![b, a, c]));
    }

    #[test]
    fn the_resolver_of_the_system_knows_this_machine() {
        let name = HostName::parse("localhost").expect("a name");
        let waits = Waits {
            deadline: Instant::now() + PATIENT,
            dropped: Arc::default(),
        };

        let found = Resolver::of_the_system().find_addresses(&name, 25, &waits);

        let found = found.expect("addresses");
        assert!(!found.is_empty());
        assert!(
            found
                .iter()
                .all(|address| address.ip().is_loopback() && address.port() == 25)
        );
    }

    /// One thread may be stuck for as long as it likes: the next message is
    /// not given another to wait for.
    #[test]
    fn a_resolver_that_does_not_answer_is_left_behind_once_and_asked_again_when_it_did() {
        let asked = Arc::new(AtomicUsize::new(0));
        let (release, held) = mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let counted = Arc::clone(&asked);
        let resolver = Resolver::asking(move |_, _| {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = held.lock().expect("the first to ask").recv();
            }
            Ok(Vec::new())
        });
        let started = Instant::now();

        assert_eq!(ask(&resolver, HURRIED), Err(ErrorKind::TimedOut));

        let waited = started.elapsed();
        assert!(waited >= HURRIED && waited < PATIENT, "{waited:?}");
        let started = Instant::now();
        for _ in 0..20 {
            assert_eq!(ask(&resolver, PATIENT), Err(ErrorKind::ResourceBusy));
        }
        assert!(started.elapsed() < Duration::from_secs(5), "at once");
        assert_eq!(asked.load(Ordering::SeqCst), 1, "no other thread asks");

        release.send(()).expect("the thread that was left behind");
        let deadline = Instant::now() + PATIENT;
        while ask(&resolver, PATIENT) != Ok(Vec::new()) {
            assert!(Instant::now() < deadline, "it is never asked again");
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_resolver_is_not_waited_for_once_the_message_is_dropped() {
        let (release, held) = mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let resolver = Resolver::asking(move |_, _| {
            let _ = held.lock().expect("who asks").recv();
            Ok(Vec::new())
        });
        let waits = Waits {
            deadline: Instant::now() + PATIENT,
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let dropped = Arc::clone(&waits.dropped);
        let dropping = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            dropped.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();

        let found = ask_until(&resolver, &waits);

        assert_eq!(found, Err(ErrorKind::ConnectionAborted));
        assert!(started.elapsed() < Duration::from_secs(5));
        dropping.join().expect("who dropped it");
        drop(release);
    }

    #[test]
    fn a_name_nobody_knows_or_a_thread_that_panics_is_no_address_and_the_next_is_asked() {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let resolver =
            Resolver::asking(
                move |name, _| match counted.fetch_add(1, Ordering::SeqCst) {
                    0 => Err(io::Error::other(format!("{name} is unknown"))),
                    1 => panic!("a resolver that panics"),
                    _ => Ok(Vec::new()),
                },
            );

        assert_eq!(ask(&resolver, PATIENT), Err(ErrorKind::NotFound));
        assert_eq!(ask(&resolver, PATIENT), Err(ErrorKind::NotFound));
        let deadline = Instant::now() + PATIENT;
        while ask(&resolver, PATIENT) != Ok(Vec::new()) {
            assert!(Instant::now() < deadline, "it is never asked again");
        }
    }
}

//! Where a call leaves the deployment for a place an administrator named. It
//! is the only one that opens such a link, and it judges each time where it
//! leads: the name as it is written, then every address it resolves to. What
//! is connected to is an address that was judged, and nothing resolves the
//! name again. The other end then proves that it is who the URL names.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use saffui_core::egress::{EgressRanges, Reach, admits_host, judge_address};
use saffui_core::events::webhooks::target::Destination;
use saffui_core::ports::delivery::{CallFailure, CrowdKind};
use saffui_core::ports::transport::{HandshakeFailure, SecureStream, SecureTransport, ServerName};
use saffui_core::settings::PublicOrigin;
use saffui_core::tenancy::{RealmId, TenantId};

use crate::link::{TcpLink, Waits};
use crate::lookup::{
    Crowd, Lookups, MOST_LOOKUPS_OF_A_REALM, MOST_LOOKUPS_OF_A_TENANT, alternate_families,
};

/// How many names are asked for at once by the calls of a node. A resolver
/// that does not answer keeps its place until it does.
const MOST_LOOKUPS: usize = 16;

/// The most addresses of a name that are tried, and how long they are waited
/// for, taken together.
const MOST_ADDRESSES: usize = 4;
const ADDRESSES_PATIENCE: Duration = Duration::from_secs(10);

/// Who vouches for what a call reaches.
#[derive(Clone)]
pub struct EgressTransports {
    /// The authorities of the system alone: for the public network, where
    /// those a deployment adds have nobody to vouch for.
    pub public: Arc<dyn SecureTransport>,
    /// Those a deployment adds as well: for where the operator opened a range.
    pub opened: Arc<dyn SecureTransport>,
}

/// Judges an address: whether it may be called, and why.
type Judge = fn(IpAddr, &EgressRanges) -> Option<Reach>;

pub struct Egress {
    ranges: EgressRanges,
    /// The same, with no range opened: for a call to the public network alone.
    public_ranges: EgressRanges,
    /// Where the public reaches this deployment: it does not call itself.
    origin: PublicOrigin,
    transports: EgressTransports,
    lookups: Lookups,
    /// How many names of a realm it asks at once.
    most_of_a_realm: usize,
    judge: Judge,
    /// How long the addresses of a name are waited for, taken together.
    addresses_patience: Duration,
}

impl Egress {
    #[must_use]
    pub fn new(ranges: EgressRanges, origin: PublicOrigin, transports: EgressTransports) -> Self {
        let public_ranges = ranges.restrict_to_public_network();
        Self {
            ranges,
            public_ranges,
            origin,
            transports,
            lookups: Lookups::of_the_system(MOST_LOOKUPS),
            most_of_a_realm: MOST_LOOKUPS_OF_A_REALM,
            judge: judge_address,
            addresses_patience: ADDRESSES_PATIENCE,
        }
    }

    /// One whose names lead where a test says, and whose addresses are judged
    /// as it says.
    #[cfg(test)]
    pub(crate) fn for_a_test(
        ranges: EgressRanges,
        lookup: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
        transports: EgressTransports,
        judge: Judge,
    ) -> Self {
        let origin = PublicOrigin::parse("https://id.saffui.github.io").expect("an origin");
        Self {
            lookups: Lookups::asking(lookup, MOST_LOOKUPS),
            judge,
            ..Self::new(ranges, origin, transports)
        }
    }

    /// The same egress, whose names are asked on places of its own, as many
    /// as `places`, and `most_of_a_realm` of a realm at once: what it waits
    /// for keeps no place of this one.
    #[must_use]
    pub fn apart(&self, places: usize, most_of_a_realm: usize) -> Self {
        Self {
            ranges: self.ranges.clone(),
            public_ranges: self.public_ranges.clone(),
            origin: self.origin.clone(),
            transports: EgressTransports {
                public: Arc::clone(&self.transports.public),
                opened: Arc::clone(&self.transports.opened),
            },
            lookups: self.lookups.apart(places),
            most_of_a_realm,
            judge: self.judge,
            addresses_patience: self.addresses_patience,
        }
    }

    /// The crowds a name of that realm is asked in: its realm, then its tenant.
    pub(crate) fn list_crowds(&self, tenant: TenantId, realm: RealmId) -> [Crowd; 2] {
        [
            Crowd {
                kind: CrowdKind::Realm,
                key: realm.as_uuid().as_u128(),
                most: self.most_of_a_realm,
            },
            Crowd {
                kind: CrowdKind::Tenant,
                key: tenant.as_uuid().as_u128(),
                most: MOST_LOOKUPS_OF_A_TENANT,
            },
        ]
    }

    /// Opens a link to where a URL leads, over which the other end proved who
    /// it is, and tells the address that was judged and connected to. Every
    /// wait of it is one of `waits`. With `public_only`, no range the operator
    /// opened is: the name and every address are judged as the public
    /// network alone admits them. A name of `crowds` is not asked while as
    /// many of one of them as may are unanswered, in their calls or past them.
    pub(crate) fn open(
        &self,
        url: &str,
        waits: &Waits,
        public_only: bool,
        crowds: &[Crowd],
    ) -> Result<(Box<dyn SecureStream>, SocketAddr), CallFailure> {
        let ranges = if public_only {
            &self.public_ranges
        } else {
            &self.ranges
        };
        let destination = Destination::parse(url).ok_or(CallFailure::Unreadable)?;
        if !admits_host(&destination.host, ranges) || destination.is_of_origin(&self.origin) {
            return Err(CallFailure::AddressRefused);
        }
        let found = self.find_addresses(&destination, waits, crowds)?;
        let reaches: Option<Vec<Reach>> = found
            .iter()
            .map(|address| (self.judge)(address.ip(), ranges))
            .collect();
        // One that is refused refuses the name: whoever answers for it would
        // only have to be asked again.
        let reaches = reaches.ok_or(CallFailure::AddressRefused)?;
        let transport = if reaches.iter().all(|reach| *reach == Reach::Opened) {
            &self.transports.opened
        } else {
            &self.transports.public
        };
        let mut addresses = alternate_families(found, None);
        addresses.truncate(MOST_ADDRESSES);
        let (link, address) = self.connect(&addresses, waits)?;
        let stream = transport
            .shake_hands(Box::new(link), &destination.host)
            .map_err(judge_handshake)?;
        Ok((stream, address))
    }

    fn find_addresses(
        &self,
        destination: &Destination,
        waits: &Waits,
        crowds: &[Crowd],
    ) -> Result<Vec<SocketAddr>, CallFailure> {
        let name = match &destination.host {
            ServerName::Address(address) => {
                return Ok(vec![SocketAddr::new(*address, destination.port)]);
            }
            // Its last dot written, it is that name and no other: the node may
            // have names of its own to search it under.
            ServerName::Name(name) => format!("{}.", name.as_str()),
        };
        let crowds = crowds
            .iter()
            .map(|crowd| {
                self.lookups
                    .join_crowd(*crowd)
                    .ok_or(CallFailure::Crowded(crowd.kind))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let found = self.lookups.find(name, destination.port, waits, crowds);
        let found = found.map_err(|error| match error.kind() {
            io::ErrorKind::ResourceBusy => CallFailure::Busy,
            io::ErrorKind::NotFound => CallFailure::NameUnknown,
            _ => judge_link(&error),
        })?;
        if found.is_empty() {
            return Err(CallFailure::NameUnknown);
        }
        Ok(found)
    }

    /// Connects to the first of the addresses that accepts, unless the node
    /// itself would be the other end.
    fn connect(
        &self,
        addresses: &[SocketAddr],
        waits: &Waits,
    ) -> Result<(TcpLink, SocketAddr), CallFailure> {
        let patience = share_patience(self.addresses_patience, addresses.len());
        let (tried, link) = TcpLink::connect(addresses, patience, waits.clone());
        let link = link.map_err(|error| judge_link(&error))?;
        let address = tried
            .checked_sub(1)
            .and_then(|last| addresses.get(last).copied())
            .ok_or(CallFailure::AddressRefused)?;
        let local = link
            .read_local_address()
            .map_err(|error| judge_link(&error))?;
        // A public address of this machine leads inside as any private one.
        let is_public = (self.judge)(address.ip(), &self.ranges) == Some(Reach::Public);
        if is_public && local.to_canonical() == address.ip().to_canonical() {
            return Err(CallFailure::AddressRefused);
        }
        Ok((link, address))
    }
}

/// The ranges of a test that opens `permit`, and closes and declares none.
#[cfg(test)]
pub(crate) fn open_ranges(permit: &[&str]) -> EgressRanges {
    let read = |written: &&str| saffui_core::settings::AddressRange::parse(written);
    EgressRanges {
        permit: permit
            .iter()
            .map(|range| read(range).expect("a range"))
            .collect(),
        refuse: Vec::new(),
        nat64: Vec::new(),
    }
}

/// How long each of as many addresses is waited for, at most: no link waits
/// for one longer than it does for any.
fn share_patience(patience: Duration, addresses: usize) -> Duration {
    patience / u32::try_from(addresses.max(1)).unwrap_or(u32::MAX)
}

/// Why a link failed. One whose call nobody waits for any more fails too, and
/// nobody reads why.
pub(crate) fn judge_link(error: &io::Error) -> CallFailure {
    match error.kind() {
        io::ErrorKind::TimedOut => CallFailure::TimedOut,
        kind => CallFailure::Link(kind),
    }
}

fn judge_handshake(failure: HandshakeFailure) -> CallFailure {
    match failure {
        HandshakeFailure::Link(kind) => judge_link(&kind.into()),
        HandshakeFailure::HybridLink(io::ErrorKind::TimedOut) => CallFailure::HybridTimedOut,
        HandshakeFailure::HybridLink(kind) => CallFailure::HybridLink(kind),
        _ => CallFailure::Handshake(failure),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Read};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    use saffui_core::egress::{EgressRanges, Nat64Prefix, Reach, judge_address};
    use saffui_core::ports::delivery::CallFailure;
    use saffui_core::ports::transport::{HandshakeFailure, HostName, ServerName};
    use saffui_core::settings::PublicOrigin;
    use tokio::net::TcpSocket;

    use super::{Egress, EgressTransports, Judge, judge_handshake, open_ranges, share_patience};
    use crate::link::Waits;
    use crate::testing::{Veil, start_receiver};

    /// The two transports of a node, and who each was asked for.
    #[derive(Clone, Default)]
    struct Veils {
        public: Arc<Veil>,
        opened: Arc<Veil>,
    }

    impl Veils {
        fn lend(&self) -> EgressTransports {
            EgressTransports {
                public: self.public.clone(),
                opened: self.opened.clone(),
            }
        }

        fn count_asked(&self) -> (usize, usize) {
            let count = |veil: &Veil| veil.asked.lock().expect("the names").len();
            (count(&self.public), count(&self.opened))
        }
    }

    fn wait_for(patience: Duration) -> Waits {
        Waits {
            deadline: Instant::now() + patience,
            dropped: Arc::default(),
        }
    }

    const PATIENT: Duration = Duration::from_secs(30);

    fn open(egress: &Egress, url: &str) -> Result<SocketAddr, CallFailure> {
        let opened = egress.open(url, &wait_for(PATIENT), false, &[]);
        opened.map(|(_, address)| address)
    }

    /// A listener nobody is to be connected to.
    fn listen_to_nobody() -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        listener.set_nonblocking(true).expect("a setting");
        listener
    }

    fn was_left_alone(listener: &TcpListener) -> bool {
        let accepted = listener.accept().map(|_| ()).map_err(|error| error.kind());
        accepted == Err(ErrorKind::WouldBlock)
    }

    const LOOPBACK: &[&str] = &["127.0.0.0/8"];

    /// Public in a test, which reaches this machine alone.
    fn judge_public(address: IpAddr, _ranges: &EgressRanges) -> Option<Reach> {
        address.is_loopback().then_some(Reach::Public)
    }

    /// The first address is public, and the others are opened.
    fn judge_half(address: IpAddr, _ranges: &EgressRanges) -> Option<Reach> {
        let reach = if address == IpAddr::from([127, 0, 0, 1]) {
            Reach::Opened
        } else {
            Reach::Public
        };
        address.is_loopback().then_some(reach)
    }

    #[test]
    fn what_this_deployment_does_not_call_is_connected_to_by_no_one() {
        let listener = listen_to_nobody();
        let port = listener.local_addr().expect("an address").port();
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let lookup = move |_: &str, port| {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        };
        let veils = Veils::default();
        let none = open_ranges(&[]);
        let closed = Egress::for_a_test(none, lookup.clone(), veils.lend(), judge_address);
        let opened = Egress::for_a_test(open_ranges(LOOPBACK), lookup, veils.lend(), judge_address);
        for (url, failure) in [
            (
                format!("https://127.0.0.1:{port}/"),
                CallFailure::AddressRefused,
            ),
            (
                format!("https://localhost:{port}/"),
                CallFailure::AddressRefused,
            ),
            (
                format!("https://hooks.example:{port}/"),
                CallFailure::AddressRefused,
            ),
            (
                format!("http://hooks.saffui.github.io:{port}/"),
                CallFailure::Unreadable,
            ),
            (
                format!("https://2130706433:{port}/"),
                CallFailure::Unreadable,
            ),
            (String::new(), CallFailure::Unreadable),
        ] {
            assert_eq!(open(&closed, &url), Err(failure), "{url}");
        }
        for (url, failure) in [
            // Opened or not, it does not call itself.
            (
                "https://id.saffui.github.io/in".to_owned(),
                CallFailure::AddressRefused,
            ),
            (
                "https://ID.saffui.github.io:443/".to_owned(),
                CallFailure::AddressRefused,
            ),
            (
                format!("https://hooks.example:{port}/"),
                CallFailure::AddressRefused,
            ),
            (
                format!("https://10.0.0.1:{port}/"),
                CallFailure::AddressRefused,
            ),
        ] {
            assert_eq!(open(&opened, &url), Err(failure), "{url}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 0, "no name was asked for");
        // A name is judged by what it resolves to as well.
        let url = format!("https://hooks.saffui.github.io:{port}/");
        assert_eq!(open(&closed, &url), Err(CallFailure::AddressRefused));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert!(was_left_alone(&listener));
        assert_eq!(veils.count_asked(), (0, 0));
    }

    /// The gateways the operator declares carry the calls to the public
    /// network alone as the others.
    #[test]
    fn a_call_to_the_public_network_alone_reads_what_a_declared_gateway_carries() {
        let ranges = EgressRanges {
            nat64: vec![Nat64Prefix::parse("2a00:1450:122::/48").expect("a prefix")],
            ..EgressRanges::default()
        };
        let origin = PublicOrigin::parse("https://id.saffui.github.io").expect("an origin");
        let egress = Egress::new(ranges, origin, Veils::default().lend());
        // 10.1.2.3, then 8.8.8.8.
        for (carrying, reach) in [
            ("2a00:1450:122:a01:2:300::", None),
            ("2a00:1450:122:808:8:800::", Some(Reach::Public)),
        ] {
            let address = carrying.parse().expect("an address");
            assert_eq!(
                judge_address(address, &egress.public_ranges),
                reach,
                "{address}"
            );
        }
    }

    #[test]
    fn a_lane_apart_reads_the_same_gateways() {
        let ranges = EgressRanges {
            nat64: vec![Nat64Prefix::parse("2a00:1450:122::/48").expect("a prefix")],
            ..EgressRanges::default()
        };
        let origin = PublicOrigin::parse("https://id.saffui.github.io").expect("an origin");
        let egress = Egress::new(ranges, origin, Veils::default().lend());

        let apart = egress.apart(1, 1);

        assert_eq!(
            (&apart.ranges, &apart.public_ranges),
            (&egress.ranges, &egress.public_ranges),
            "a lane apart reads the same gateways"
        );
    }

    /// Resolved or written, an address under a declared gateway is refused by
    /// what it carries. Undeclared, the same call goes on to connect, where its
    /// wait, dropped already, ends it before anything is sent.
    #[test]
    fn a_call_under_a_declared_gateway_is_refused_by_what_it_carries_and_goes_on_without_it() {
        // 10.1.2.3 under the gateway, public without it, in a block no registry
        // is given: a call wrongly let through leads nowhere.
        let carrying: IpAddr = "3ffe:1450:122:a01:2:300::".parse().expect("an address");
        let lookup = move |_: &str, port| Ok(vec![SocketAddr::new(carrying, port)]);
        let mut declared = open_ranges(&[]);
        let undeclared = declared.clone();
        declared.nat64 = vec![Nat64Prefix::parse("3ffe:1450:122::/48").expect("a prefix")];
        let veils = Veils::default();
        let egress = Egress::for_a_test(declared, lookup, veils.lend(), judge_address);
        // Such a call gives up after a millisecond.
        let egress = Egress {
            addresses_patience: Duration::from_millis(1),
            ..egress
        };
        let undeclared = Egress::for_a_test(undeclared, lookup, veils.lend(), judge_address);
        let patient = wait_for(PATIENT);
        let dropped = Waits {
            dropped: Arc::new(AtomicBool::new(true)),
            ..wait_for(PATIENT)
        };
        let name = "https://hooks.saffui.github.io/";
        let literal = "https://[3ffe:1450:122:a01:2:300::]/";
        let (refused, aborted) = (
            CallFailure::AddressRefused,
            CallFailure::Link(ErrorKind::ConnectionAborted),
        );
        for public_only in [true, false] {
            let call = |egress: &Egress, url: &str, waits: &Waits| {
                let opened = egress.open(url, waits, public_only, &[]);
                opened.map(|(_, address)| address)
            };
            let called = [
                call(&egress, name, &patient),
                call(&egress, literal, &dropped),
                call(&undeclared, literal, &dropped),
            ];
            let expected = [Err(refused), Err(refused), Err(aborted)];
            assert_eq!(called, expected, "{carrying}, public only {public_only}");
        }
        assert_eq!(veils.count_asked(), (0, 0));
    }

    /// With its last dot: the node searches it under no name of its own.
    #[test]
    fn a_name_is_asked_for_whole_once_for_each_call() {
        let (address, connected) = start_receiver(drop);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&asked);
        let lookup = move |name: &str, port: u16| {
            kept.lock()
                .expect("the names")
                .push((name.to_owned(), port));
            Ok(vec![address])
        };
        let veils = Veils::default();
        let egress = Egress::for_a_test(open_ranges(LOOPBACK), lookup, veils.lend(), judge_address);

        for _ in 0..2 {
            let opened = open(&egress, "https://Hooks.saffui.github.io:8443/in");
            assert_eq!(opened, Ok(address));
        }
        let literal = format!("https://127.0.0.1:{}/", address.port());
        assert_eq!(open(&egress, &literal), Ok(address));

        let name = ("Hooks.saffui.github.io.".to_owned(), 8443);
        assert_eq!(*asked.lock().expect("the names"), [name.clone(), name]);
        assert_eq!(connected.load(Ordering::SeqCst), 3);
        // Who must prove itself is who was written, dot or not.
        let named = HostName::parse("Hooks.saffui.github.io").expect("a name");
        let expected = [
            ServerName::Name(named.clone()),
            ServerName::Name(named),
            ServerName::Address(address.ip()),
        ];
        assert_eq!(*veils.opened.asked.lock().expect("the names"), expected);
    }

    /// Whoever answers for a name may answer another address each time: each
    /// call judges those it was answered, and connects to no other.
    #[test]
    fn a_name_that_leads_inside_from_its_second_answer_on_is_refused_from_then_on() {
        let (address, connected) = start_receiver(drop);
        let calls = AtomicUsize::new(0);
        let lookup = move |_: &str, port| {
            Ok(vec![match calls.fetch_add(1, Ordering::SeqCst) {
                0 => address,
                _ => SocketAddr::from(([10, 0, 0, 1], port)),
            }])
        };
        let veils = Veils::default();
        let egress = Egress::for_a_test(open_ranges(LOOPBACK), lookup, veils.lend(), judge_address);

        let url = "https://hooks.saffui.github.io/";
        assert_eq!(open(&egress, url), Ok(address));
        assert_eq!(open(&egress, url), Err(CallFailure::AddressRefused));
        assert_eq!(connected.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn one_address_that_is_refused_refuses_its_name_wherever_it_comes() {
        let listener = listen_to_nobody();
        let own = listener.local_addr().expect("an address");
        for inside in [
            "10.0.0.1:8443",
            "[::1]:8443",
            "[::ffff:10.0.0.1]:8443",
            "169.254.169.254:8443",
        ] {
            let inside: SocketAddr = inside.parse().expect("an address");
            for answer in [
                vec![own, inside],
                vec![inside, own],
                vec![own, own, own, own, inside],
            ] {
                let lookup = move |_: &str, _| Ok(answer.clone());
                let veils = Veils::default();
                let ranges = open_ranges(LOOPBACK);
                let egress = Egress::for_a_test(ranges, lookup, veils.lend(), judge_address);

                let opened = open(&egress, "https://hooks.saffui.github.io/");

                assert_eq!(opened, Err(CallFailure::AddressRefused), "{inside}");
            }
        }
        assert!(was_left_alone(&listener));
    }

    /// The authorities a deployment adds vouch for what it opened, and for
    /// nobody else: half of a name is not enough.
    #[test]
    fn the_authorities_of_the_deployment_are_asked_where_every_address_is_one_it_opened() {
        let (address, _) = start_receiver(drop);
        let other = SocketAddr::from(([127, 0, 0, 2], address.port()));
        for (answer, judge, asked) in [
            (vec![address], judge_address as Judge, (0, 1)),
            (vec![address, address], judge_address, (0, 1)),
            (vec![address, other], judge_half, (1, 0)),
        ] {
            let lookup = move |_: &str, _| Ok(answer.clone());
            let veils = Veils::default();
            let egress = Egress::for_a_test(open_ranges(LOOPBACK), lookup, veils.lend(), judge);
            let opened = open(&egress, "https://hooks.saffui.github.io/");
            assert_eq!(opened, Ok(address));
            assert_eq!(veils.count_asked(), asked);
        }
    }

    /// A public address this machine answers at leads inside as any private one.
    #[test]
    fn a_node_that_would_be_the_other_end_says_nothing_to_itself() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let (tell, told) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let mut heard = Vec::new();
            let _ = stream.read_to_end(&mut heard);
            let _ = tell.send(heard);
        });
        let veils = Veils::default();
        let lookup = move |_: &str, _| Ok(vec![address]);
        let egress = Egress::for_a_test(open_ranges(&[]), lookup, veils.lend(), judge_public);

        let opened = open(&egress, "https://hooks.saffui.github.io/");

        assert_eq!(opened, Err(CallFailure::AddressRefused));
        assert_eq!(told.recv_timeout(PATIENT), Ok(Vec::new()), "not a byte");
        assert_eq!(veils.count_asked(), (0, 0));
    }

    /// Addresses of this machine that let nobody connect: their ports are
    /// bound for as long as the sockets are held, so that no other test takes
    /// one, and listen to nobody. Some systems refuse a connection there, and
    /// others answer nothing.
    struct Refusing(Vec<TcpSocket>);

    impl Refusing {
        fn reserve(&mut self, v6: bool) -> SocketAddr {
            let (socket, loopback) = if v6 {
                (TcpSocket::new_v6(), "[::1]:0")
            } else {
                (TcpSocket::new_v4(), "127.0.0.1:0")
            };
            let socket = socket.expect("a socket");
            socket
                .bind(loopback.parse().expect("an address"))
                .expect("a port");
            let address = socket.local_addr().expect("an address");
            self.0.push(socket);
            address
        }
    }

    /// What a connection to such an address comes to on this system.
    fn find_refusal(refusing: &mut Refusing) -> CallFailure {
        let address = refusing.reserve(false);
        let met = TcpStream::connect_timeout(&address, Duration::from_millis(200));
        match met.map(drop).map_err(|error| error.kind()) {
            Err(ErrorKind::ConnectionRefused) => CallFailure::Link(ErrorKind::ConnectionRefused),
            other => {
                let silent = [ErrorKind::TimedOut, ErrorKind::WouldBlock].map(Err);
                assert!(silent.contains(&other), "{other:?}");
                CallFailure::TimedOut
            }
        }
    }

    #[test]
    fn a_refusing_address_keeps_its_port_from_any_other_test() {
        let mut refusing = Refusing(Vec::new());
        for v6 in [false, true] {
            let address = refusing.reserve(v6);
            assert!(TcpListener::bind(address).is_err(), "{address}");
            let met = TcpStream::connect_timeout(&address, Duration::from_millis(200));
            assert!(met.is_err(), "{address}");
        }
    }

    /// It is asked for four, the two families in turn, and no fifth.
    #[test]
    fn four_addresses_are_tried_the_two_families_in_turn() {
        let (address, _) = start_receiver(drop);
        let mut refusing = Refusing(Vec::new());
        let refusal = find_refusal(&mut refusing);
        let four = [(); 6].map(|()| refusing.reserve(false));
        let six = [(); 6].map(|()| refusing.reserve(true));
        for (answer, opened) in [
            (vec![four[0], four[1], four[2], address], true),
            (vec![four[0], four[1], four[2], four[3], address], false),
            // Behind two of its family, it comes second.
            (vec![six[0], six[1], six[2], six[3], address], true),
            (vec![six[4], six[5], six[0], four[4], address], true),
            (
                vec![six[1], six[2], six[3], four[4], four[5], address],
                false,
            ),
        ] {
            let told = format!("{answer:?}");
            let lookup = move |_: &str, _| Ok(answer.clone());
            let veils = Veils::default();
            let ranges = open_ranges(&["127.0.0.0/8", "::1"]);
            let egress = Egress::for_a_test(ranges, lookup, veils.lend(), judge_address);
            // Where an address answers nothing, a second for the four.
            let egress = Egress {
                addresses_patience: Duration::from_secs(1),
                ..egress
            };
            let expected = if opened { Ok(address) } else { Err(refusal) };
            let reached = open(&egress, "https://hooks.saffui.github.io/");
            assert_eq!(reached, expected, "{told}");
        }
    }

    #[test]
    fn the_addresses_of_a_name_share_ten_seconds() {
        let share = |count| share_patience(super::ADDRESSES_PATIENCE, count);
        let seconds = [1, 2, 3, 4].map(|count| share(count).as_millis());
        assert_eq!(seconds, [10_000, 5_000, 3_333, 2_500]);
        assert_eq!(share(0), Duration::from_secs(10));
    }

    #[test]
    fn a_name_nobody_answers_for_one_that_fails_and_one_too_many_are_told_apart() {
        let veils = Veils::default();
        let url = "https://hooks.saffui.github.io/";
        let ask = |lookup: fn(&str, u16) -> io::Result<Vec<SocketAddr>>| {
            let ranges = open_ranges(LOOPBACK);
            let egress = Egress::for_a_test(ranges, lookup, veils.lend(), judge_address);
            open(&egress, url)
        };
        assert_eq!(ask(|_, _| Ok(Vec::new())), Err(CallFailure::NameUnknown));
        let unknown = |name: &str, _| Err(io::Error::other(format!("{name} is unknown")));
        assert_eq!(ask(unknown), Err(CallFailure::NameUnknown));

        let (release, held) = mpsc::channel::<()>();
        let held = Mutex::new(held);
        let mute = move |_: &str, _| {
            let _ = held.lock().expect("who asks").recv();
            Ok(Vec::new())
        };
        let egress = Egress::for_a_test(open_ranges(LOOPBACK), mute, veils.lend(), judge_address);
        for _ in 0..16 {
            let opened = egress.open(url, &wait_for(Duration::from_millis(50)), false, &[]);
            let failure = opened.map(|_| ()).expect_err("no address");
            assert_eq!(failure, CallFailure::TimedOut);
        }
        assert_eq!(open(&egress, url), Err(CallFailure::Busy), "the node's own");
        // A literal address asks for nothing.
        let (address, _) = start_receiver(drop);
        let literal = format!("https://127.0.0.1:{}/", address.port());
        assert_eq!(open(&egress, &literal), Ok(address));
        drop(release);
    }

    #[test]
    fn a_handshake_that_fails_says_so_and_one_that_hangs_is_out_of_time() {
        let failing = Arc::new(Veil {
            fails: Some(HandshakeFailure::Untrusted),
            ..Veil::default()
        });
        let transports = EgressTransports {
            public: failing.clone(),
            opened: failing,
        };
        let (address, _) = start_receiver(drop);
        let lookup = |_: &str, _| Ok(Vec::new());
        let egress = Egress::for_a_test(open_ranges(LOOPBACK), lookup, transports, judge_address);
        let url = format!("https://127.0.0.1:{}/", address.port());
        let failure = CallFailure::Handshake(HandshakeFailure::Untrusted);
        assert_eq!(open(&egress, &url), Err(failure));
        let judge = |kind| judge_handshake(HandshakeFailure::HybridLink(kind));
        let cut = ErrorKind::UnexpectedEof;
        assert_eq!(judge(cut), CallFailure::HybridLink(cut));
        assert_eq!(judge(ErrorKind::TimedOut), CallFailure::HybridTimedOut);

        // In clear: whoever answers says nothing this transport takes.
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let url = format!("https://{}/", listener.local_addr().expect("an address"));
        let veils = Veils::default();
        let egress = Egress::for_a_test(open_ranges(LOOPBACK), lookup, veils.lend(), judge_address);
        let started = Instant::now();
        let opened = egress.open(&url, &wait_for(Duration::from_millis(300)), false, &[]);
        assert_eq!(opened.map(|_| ()).err(), Some(CallFailure::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

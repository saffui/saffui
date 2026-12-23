//! Where this deployment may be told to call. Whoever administers a realm
//! names the receiver: a name or an address inside the network the deployment
//! runs in would make it ask, in its own name, what only it can reach. The
//! rule is one for what is written and for what a name resolves to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ports::transport::{HostName, ServerName};
use crate::settings::AddressRange;

/// Every block of the registry of IANA of the IPv4 addresses kept for a use
/// (2025-10-09), whatever it says of their reach, and multicast.
const SPECIAL_V4: [(Ipv4Addr, u32); 18] = [
    (Ipv4Addr::UNSPECIFIED, 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 31, 196, 0), 24),
    (Ipv4Addr::new(192, 52, 193, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(192, 175, 48, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Where a cloud answers the machines it runs, and tells each what it may do:
/// of no registry, and as public as any other seen from elsewhere.
const CLOUD_ANSWERS_AT: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// The only IPv6 addresses handed out to the public network.
const GLOBAL_UNICAST: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The blocks of the registry of IPv6 (2025-10-09) among them.
const SPECIAL_V6: [(Ipv6Addr, u32); 5] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// Where a gateway carries an IPv4 address in an IPv6 one (RFC 6052).
const NAT64: (Ipv6Addr, u32) = (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);

/// Names that lead to no server of the public network, and all under each.
const RESERVED_NAMES: [&str; 8] = [
    "alt",
    "arpa",
    "example",
    "example.com",
    "example.net",
    "example.org",
    "invalid",
    "onion",
];

/// Names that lead inside, as far as they lead anywhere, and all under each.
const PRIVATE_NAMES: [&str; 5] = ["home.arpa", "internal", "local", "localhost", "test"];

/// What the operator says of the addresses a call may go to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressRanges {
    /// Opened, beside the public addresses.
    pub permit: Vec<AddressRange>,
    /// Closed, though they are public or opened.
    pub refuse: Vec<AddressRange>,
}

fn is_in_v4((start, prefix): (Ipv4Addr, u32), address: Ipv4Addr) -> bool {
    (start.to_bits() ^ address.to_bits()) >> (32 - prefix) == 0
}

fn is_in_v6((start, prefix): (Ipv6Addr, u32), address: Ipv6Addr) -> bool {
    (start.to_bits() ^ address.to_bits()) >> (128 - prefix) == 0
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    address != CLOUD_ANSWERS_AT && !SPECIAL_V4.iter().any(|block| is_in_v4(*block, address))
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    is_in_v6(GLOBAL_UNICAST, address) && !SPECIAL_V6.iter().any(|block| is_in_v6(*block, address))
}

/// The IPv4 address a gateway hands a call for this one to, if it does.
pub(crate) fn read_carried(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [.., a, b, c, d] = address.octets();
    is_in_v6(NAT64, address).then(|| Ipv4Addr::new(a, b, c, d))
}

fn is_in_any(ranges: &[AddressRange], address: IpAddr) -> bool {
    ranges.iter().any(|range| range.contains(address))
}

/// Why an address may be called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// It is of the public network, whether or not a range opens it too.
    Public,
    /// It is not, and the operator opened it.
    Opened,
}

/// Judges whether an address may be called, and why: it is public, or in a
/// range the operator opened, and in none they closed. An IPv4 address written
/// in IPv6 (`::ffff:a.b.c.d`) is judged as itself. One a gateway carries is
/// closed by what closes it or what carries it, and takes a range for each to
/// be opened.
#[must_use]
pub fn judge_address(address: IpAddr, ranges: &EgressRanges) -> Option<Reach> {
    let (opened, closed) = (
        |address| is_in_any(&ranges.permit, address),
        |address| is_in_any(&ranges.refuse, address),
    );
    let address = address.to_canonical();
    let carried = match address {
        IpAddr::V4(_) => None,
        IpAddr::V6(itself) => read_carried(itself).map(IpAddr::V4),
    };
    // Where the call ends.
    let reached = carried.unwrap_or(address);
    if closed(address) || closed(reached) {
        return None;
    }
    let public = match reached {
        IpAddr::V4(itself) => is_public_v4(itself),
        IpAddr::V6(itself) => is_public_v6(itself),
    };
    if public {
        Some(Reach::Public)
    } else if opened(address) && opened(reached) {
        Some(Reach::Opened)
    } else {
        None
    }
}

/// Whether an address may be called, whyever it may.
#[must_use]
pub fn admits_address(address: IpAddr, ranges: &EgressRanges) -> bool {
    judge_address(address, ranges).is_some()
}

/// Whether `name`, in lower case, is one of `names` or under one of them.
fn is_under_any(name: &str, names: &[&str]) -> bool {
    names.iter().any(|above| {
        name.strip_suffix(above)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

/// Whether a name may be called, judged by itself: what it resolves to is
/// judged apart. A name that leads inside, one of a single label included, is
/// read only where the operator opened a range.
#[must_use]
pub fn admits_name(name: &HostName, ranges: &EgressRanges) -> bool {
    let name = name.as_str().to_ascii_lowercase();
    let opened = !ranges.permit.is_empty();
    if is_under_any(&name, &PRIVATE_NAMES) {
        return opened;
    }
    !is_under_any(&name, &RESERVED_NAMES) && (name.contains('.') || opened)
}

/// Whether a host may be called, however it is written.
#[must_use]
pub fn admits_host(host: &ServerName, ranges: &EgressRanges) -> bool {
    match host {
        ServerName::Name(name) => admits_name(name, ranges),
        ServerName::Address(address) => admits_address(*address, ranges),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{EgressRanges, Reach, admits_address, admits_name, judge_address};
    use crate::ports::transport::HostName;
    use crate::settings::AddressRange;

    fn read_ranges(permit: &[&str], refuse: &[&str]) -> EgressRanges {
        let [permit, refuse] = [permit, refuse].map(|written| {
            written
                .iter()
                .map(|range| AddressRange::parse(range).expect("a range"))
                .collect()
        });
        EgressRanges { permit, refuse }
    }

    fn judge(written: &str, permit: &[&str], refuse: &[&str]) -> bool {
        let address = written.parse().expect("an address");
        admits_address(address, &read_ranges(permit, refuse))
    }

    fn admits(written: &str, permit: &[&str]) -> bool {
        judge(written, permit, &[])
    }

    /// The first address of each block of IPv4, and its last.
    const BLOCKS_V4: [(&str, &str); 19] = [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("168.63.129.16", "168.63.129.16"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.0.0.0", "192.0.0.255"),
        ("192.0.2.0", "192.0.2.255"),
        ("192.31.196.0", "192.31.196.255"),
        ("192.52.193.0", "192.52.193.255"),
        ("192.88.99.0", "192.88.99.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("192.175.48.0", "192.175.48.255"),
        ("198.18.0.0", "198.19.255.255"),
        ("198.51.100.0", "198.51.100.255"),
        ("203.0.113.0", "203.0.113.255"),
        ("224.0.0.0", "239.255.255.255"),
        ("240.0.0.0", "255.255.255.255"),
    ];

    /// Those of each block among the IPv6 addresses that are handed out.
    const BLOCKS_V6: [(&str, &str); 5] = [
        ("2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ("2620:4f:8000::", "2620:4f:8000:ffff:ffff:ffff:ffff:ffff"),
        ("3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ];

    #[test]
    fn every_special_block_of_ipv4_is_refused_to_its_two_ends_and_not_one_address_past_them() {
        for (first, last) in BLOCKS_V4 {
            assert!(!admits(first, &[]), "{first}");
            assert!(!admits(last, &[]), "{last}");
        }
        for written in [
            "1.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "168.63.129.15",
            "168.63.129.17",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "191.255.255.255",
            "192.0.1.0",
            "192.0.1.255",
            "192.0.3.0",
            "192.31.195.255",
            "192.31.197.0",
            "192.52.192.255",
            "192.52.194.0",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "192.175.47.255",
            "192.175.49.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
        ] {
            assert!(admits(written, &[]), "{written}");
        }
    }

    /// Every block of the two registries, by its ends, each entry they hold
    /// inside another included.
    #[test]
    fn every_special_block_of_ipv6_is_refused_to_its_two_ends() {
        for (first, last) in [
            ("::", "::"),
            ("::1", "::1"),
            ("64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"),
            ("100::", "100::ffff:ffff:ffff:ffff"),
            ("100:0:0:1::", "100:0:0:1:ffff:ffff:ffff:ffff"),
            ("2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:1::1", "2001:1::3"),
            ("2001:2::", "2001:2:0:ffff:ffff:ffff:ffff:ffff"),
            ("2001:3::", "2001:3:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:4:112::", "2001:4:112:ffff:ffff:ffff:ffff:ffff"),
            ("2001:10::", "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:20::", "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:30::", "2001:3f:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2620:4f:8000::", "2620:4f:8000:ffff:ffff:ffff:ffff:ffff"),
            ("3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            assert!(!admits(first, &[]), "{first}");
            assert!(!admits(last, &[]), "{last}");
        }
        // Nor what is written in no registry, and handed out to nobody.
        for written in [
            "::127.0.0.1",
            "::10.0.0.1",
            "::ffff:0:8.8.8.8",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::",
            "fec0::1",
            "ff02::1",
            "ff0e::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(!admits(written, &[]), "{written}");
        }
    }

    #[test]
    fn an_address_one_past_the_end_of_a_special_block_of_ipv6_is_public() {
        for written in [
            "2000::",
            "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2003::",
            "2620:4f:7fff:ffff:ffff:ffff:ffff:ffff",
            "2620:4f:8001::",
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff:1000::",
            "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2606:4700:4700::1111",
            "2a00:1450::1",
        ] {
            assert!(admits(written, &[]), "{written}");
        }
    }

    #[test]
    fn an_ipv4_address_written_in_ipv6_is_judged_by_the_address_it_carries() {
        for (carried, public) in [
            ("8.8.8.8", true),
            ("127.0.0.1", false),
            ("169.254.169.254", false),
            ("10.0.0.1", false),
            ("192.88.99.1", false),
            ("224.0.0.1", false),
        ] {
            for written in [format!("::ffff:{carried}"), format!("64:ff9b::{carried}")] {
                assert_eq!(admits(&written, &[]), public, "{written}");
            }
        }
        // One bit more or less than the prefix of a gateway is none.
        for written in [
            "64:ff9b::1:808:808",
            "64:ff9a::808:808",
            "64:ff9b:8000::808:808",
        ] {
            assert!(!admits(written, &[]), "{written}");
        }
    }

    #[test]
    fn a_range_the_operator_opened_admits_what_it_holds_and_nothing_else() {
        let permit = ["10.1.0.0/16", "127.0.0.1", "fd00::/8", "::1"];
        for opened in [
            "10.1.0.0",
            "10.1.255.255",
            "::ffff:10.1.2.3",
            "127.0.0.1",
            "fd12::7",
            "::1",
        ] {
            assert!(!admits(opened, &[]), "{opened}");
            assert!(admits(opened, &permit), "{opened}");
        }
        for refused in [
            "10.0.255.255",
            "10.2.0.0",
            "127.0.0.2",
            "fc00::1",
            "::2",
            "169.254.169.254",
        ] {
            assert!(!admits(refused, &permit), "{refused}");
        }
        assert!(admits("8.8.8.8", &permit), "what is public stays so");
        assert!(admits("168.63.129.16", &["168.63.129.16"]));
    }

    /// Of what a gateway carries, a range may name either half: it is opened
    /// when one names each.
    #[test]
    fn an_address_a_gateway_carries_is_opened_by_one_range_for_each_of_the_two() {
        for (address, permit, admitted) in [
            ("64:ff9b::10.1.0.1", &["10.1.0.0/16"][..], false),
            ("64:ff9b::10.1.0.1", &["64:ff9b::/96"], false),
            ("64:ff9b::10.1.0.1", &["64:ff9b::10.1.0.1"], false),
            ("64:ff9b::10.1.0.1", &["::/8"], false),
            ("64:ff9b::10.1.0.1", &["64:ff9b::/96", "10.1.0.0/16"], true),
            (
                "64:ff9b::10.1.0.1",
                &["10.1.0.1", "64:ff9b::10.1.0.1"],
                true,
            ),
            ("64:ff9b::10.1.0.1", &["10.2.0.0/16", "64:ff9b::/96"], false),
            (
                "64:ff9b::10.1.0.1",
                &["10.1.0.0/16", "64:ff9b:1::/48"],
                false,
            ),
            ("64:ff9b::127.0.0.1", &["127.0.0.0/8"], false),
            ("64:ff9b::168.63.129.16", &["64:ff9b::/96"], false),
            // Past the block of the gateway, an address carries none.
            ("64:ff9b::1:10.1.0.1", &["64:ff9b::/32"], true),
            ("64:ff9b:1::10.1.0.1", &["10.0.0.0/8"], false),
        ] {
            assert_eq!(admits(address, permit), admitted, "{address} {permit:?}");
        }
        for public in ["64:ff9b::8.8.8.8", "64:ff9b::808:808"] {
            assert!(admits(public, &[]), "{public}");
            assert!(admits(public, &["10.0.0.0/8"]), "{public}");
        }
    }

    #[test]
    fn a_range_the_operator_closed_is_called_by_no_one_whatever_opens_it() {
        for (address, permit, refuse, admitted) in [
            ("8.8.8.8", &[][..], &["8.0.0.0/8"][..], false),
            ("::ffff:8.8.8.8", &[], &["8.0.0.0/8"], false),
            ("8.8.8.8", &["8.8.8.0/24"], &["8.0.0.0/8"], false),
            ("8.8.8.8", &["8.8.8.8"], &["8.8.8.8"], false),
            ("8.8.8.9", &[], &["8.8.8.8"], true),
            ("10.1.2.3", &["10.1.0.0/16"], &["10.1.2.0/24"], false),
            ("10.1.3.3", &["10.1.0.0/16"], &["10.1.2.0/24"], true),
            ("2a00:1450::1", &[], &["2a00:1450::/32"], false),
            ("2a00:1451::1", &[], &["2a00:1450::/32"], true),
            ("::1", &["::1"], &["::/8"], false),
            // By what is carried, and by what carries it.
            ("64:ff9b::8.8.8.8", &[], &["8.8.8.0/24"], false),
            ("64:ff9b::8.8.8.8", &[], &["64:ff9b::/96"], false),
            ("64:ff9b::8.8.8.8", &[], &["::/8"], false),
            (
                "64:ff9b::8.8.8.8",
                &["::/8", "8.0.0.0/8"],
                &["8.8.8.8"],
                false,
            ),
            (
                "64:ff9b::8.8.8.8",
                &["::/8", "8.0.0.0/8"],
                &["64:ff9b::8.8.8.8"],
                false,
            ),
            ("64:ff9b::8.8.8.8", &[], &["8.8.4.0/24", "10.0.0.0/8"], true),
            ("8.8.8.8", &[], &["64:ff9b::/96"], true),
            (
                "64:ff9b::10.1.0.1",
                &["64:ff9b::/96", "10.1.0.0/16"],
                &["10.1.0.0/24"],
                false,
            ),
            (
                "64:ff9b::10.1.0.1",
                &["64:ff9b::/96", "10.1.0.0/16"],
                &["64:ff9b::10.1.0.0/120"],
                false,
            ),
            // An IPv4 address is none of those an IPv6 range holds.
            ("8.8.8.8", &[], &["808:808::/32", "::/8"], true),
        ] {
            assert_eq!(
                judge(address, permit, refuse),
                admitted,
                "{address}, {permit:?} opened and {refuse:?} closed"
            );
        }
    }

    /// Which authorities vouch for a receiver depends on it: one that is
    /// public is not let in by those a deployment adds because a range holds it.
    #[test]
    fn an_address_is_public_though_a_range_opens_it_and_opened_only_where_it_is_not_public() {
        let judge = |written: &str, permit: &[&str], refuse: &[&str]| {
            let address = written.parse().expect("an address");
            judge_address(address, &read_ranges(permit, refuse))
        };
        for (address, permit, refuse, reach) in [
            ("8.8.8.8", &[][..], &[][..], Some(Reach::Public)),
            ("8.8.8.8", &["8.0.0.0/8"], &[], Some(Reach::Public)),
            ("::ffff:8.8.8.8", &["8.0.0.0/8"], &[], Some(Reach::Public)),
            ("2a00:1450::1", &["2a00::/16"], &[], Some(Reach::Public)),
            (
                "64:ff9b::8.8.8.8",
                &["64:ff9b::/96", "8.0.0.0/8"],
                &[],
                Some(Reach::Public),
            ),
            ("10.1.2.3", &["10.1.0.0/16"], &[], Some(Reach::Opened)),
            (
                "::ffff:10.1.2.3",
                &["10.1.0.0/16"],
                &[],
                Some(Reach::Opened),
            ),
            ("::1", &["::1"], &[], Some(Reach::Opened)),
            (
                "64:ff9b::10.1.0.1",
                &["64:ff9b::/96", "10.1.0.0/16"],
                &[],
                Some(Reach::Opened),
            ),
            ("10.1.2.3", &[], &[], None),
            ("64:ff9b::10.1.0.1", &["10.1.0.0/16"], &[], None),
            ("64:ff9b::10.1.0.1", &["64:ff9b::/96"], &[], None),
            ("8.8.8.8", &["8.8.8.8"], &["8.8.8.8"], None),
            ("10.1.2.3", &["10.1.0.0/16"], &["10.1.2.0/24"], None),
            ("64:ff9b::8.8.8.8", &[], &["8.8.8.8"], None),
        ] {
            assert_eq!(
                judge(address, permit, refuse),
                reach,
                "{address} {permit:?}"
            );
        }
    }

    /// The same numbers at each run, spread over their 64 bits.
    struct Numbers(u64);

    impl Numbers {
        fn draw(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut word = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            word ^ (word >> 31)
        }

        fn draw_wide(&mut self) -> u128 {
            u128::from(self.draw()) << 64 | u128::from(self.draw())
        }

        /// An address anywhere, or one of the three on an end of a block.
        fn draw_near(&mut self, ends: &[u128]) -> u128 {
            let word = self.draw();
            if word.is_multiple_of(2) {
                return self.draw_wide();
            }
            let end = usize::try_from(word >> 8).expect("64 bits") % ends.len();
            ends[end]
                .wrapping_add(u128::from((word >> 1) % 3))
                .wrapping_sub(1)
        }
    }

    /// The rule written another way: by the ends of the blocks, as numbers.
    #[test]
    fn an_address_drawn_anywhere_is_judged_as_the_ends_of_the_blocks_say() {
        const GATEWAY: u128 = 0x64_ff9b << 96;
        let bits_v4 = |written: &str| written.parse::<Ipv4Addr>().expect("IPv4").to_bits();
        let bits_v6 = |written: &str| written.parse::<Ipv6Addr>().expect("IPv6").to_bits();
        let v4 = BLOCKS_V4.map(|(first, last)| [first, last].map(|end| u128::from(bits_v4(end))));
        let v6 = BLOCKS_V6.map(|(first, last)| [first, last].map(bits_v6));
        let is_in = |blocks: &[[u128; 2]], address: u128| {
            blocks
                .iter()
                .any(|[first, last]| (*first..=*last).contains(&address))
        };
        let (ends_v4, mut ends_v6) = (v4.concat(), v6.concat());
        ends_v6.extend([1 << 125, (2 << 125) - 1]);
        let none = EgressRanges::default();
        let mut numbers = Numbers(0);
        let mut seen = [[0_u32; 2]; 2];
        for _ in 0..50_000 {
            let drawn = u32::try_from(numbers.draw_near(&ends_v4) & 0xffff_ffff).expect("32 bits");
            let public = !is_in(&v4, u128::from(drawn));
            let address = Ipv4Addr::from_bits(drawn);
            let carried = Ipv6Addr::from_bits(GATEWAY | u128::from(drawn));
            assert_eq!(admits_address(address.into(), &none), public, "{address}");
            assert_eq!(admits_address(carried.into(), &none), public, "{carried}");
            let mapped = address.to_ipv6_mapped();
            assert_eq!(admits_address(mapped.into(), &none), public, "{mapped}");
            seen[0][usize::from(public)] += 1;

            let drawn = numbers.draw_near(&ends_v6);
            let public = drawn >> 125 == 1 && !is_in(&v6, drawn);
            let address = Ipv6Addr::from_bits(drawn);
            assert_eq!(admits_address(address.into(), &none), public, "{address}");
            seen[1][usize::from(public)] += 1;
        }
        assert!(seen.concat().iter().all(|seen| *seen > 5_000), "{seen:?}");
    }

    fn reads(written: &str, permit: &[&str]) -> bool {
        let name = HostName::parse(written).expect("a name");
        admits_name(&name, &read_ranges(permit, &[]))
    }

    #[test]
    fn a_name_that_leads_to_no_public_server_is_refused_with_all_under_it_whatever_is_open() {
        for name in [
            "invalid",
            "example",
            "example.com",
            "example.net",
            "example.org",
            "onion",
            "alt",
            "arpa",
        ] {
            for written in [
                name.to_owned(),
                format!("hooks.{name}"),
                format!("a.b.{name}"),
                name.to_ascii_uppercase(),
                format!("Hooks.{}", name.to_ascii_uppercase()),
            ] {
                assert!(!reads(&written, &[]), "{written}");
                assert!(!reads(&written, &["10.0.0.0/8"]), "{written}");
            }
        }
        for under_arpa in ["10.in-addr.arpa", "ip6.arpa", "service.arpa"] {
            assert!(!reads(under_arpa, &["10.0.0.0/8"]), "{under_arpa}");
        }
    }

    #[test]
    fn a_name_that_leads_inside_is_read_only_where_the_operator_opened_a_range() {
        for name in [
            "localhost",
            "local",
            "internal",
            "test",
            "home.arpa",
            "metadata.google.internal",
            "printer.local",
            "hooks.localhost",
            "router.home.arpa",
            "hooks.test",
            "HOOKS.Internal",
            "Router.HOME.arpa",
            // One label, whichever.
            "hooks",
            "HOOKS",
            "com",
            "net",
            "org",
        ] {
            assert!(!reads(name, &[]), "{name}");
            assert!(reads(name, &["10.0.0.0/8"]), "{name}");
        }
    }

    #[test]
    fn a_name_is_under_another_by_its_labels_and_not_by_its_letters() {
        for name in [
            "hooks.saffui.github.io",
            "HOOKS.Saffui.GitHub.io",
            "xn--bcher-kva.saffui.github.io",
            "example.com.saffui.github.io",
            "localhost.saffui.github.io",
            "internal.saffui.github.io",
            // Their last label exists nowhere, and ends as a reserved one does.
            "hooks.contest",
            "hooks.harpa",
            "hooks.anexample",
            "hooks.mylocalhost",
            "hooks.notinternal",
        ] {
            assert!(reads(name, &[]), "{name}");
            assert!(reads(name, &["10.0.0.0/8"]), "{name}");
        }
        for single in ["mylocalhost", "contest", "anexample"] {
            assert!(!reads(single, &[]), "{single}: one label");
            assert!(reads(single, &["10.0.0.0/8"]), "{single}");
        }
    }

    /// A closed range says nothing of a name: what it resolves to is judged.
    #[test]
    fn a_name_is_read_as_before_where_the_operator_closed_a_range() {
        let closed = read_ranges(&[], &["10.0.0.0/8"]);
        for (written, read) in [
            ("hooks.saffui.github.io", true),
            ("hooks", false),
            ("hooks.internal", false),
            ("hooks.example", false),
        ] {
            let name = HostName::parse(written).expect("a name");
            assert_eq!(admits_name(&name, &closed), read, "{written}");
        }
    }
}

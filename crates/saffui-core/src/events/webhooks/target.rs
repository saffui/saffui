//! The URL of a webhook, read by a grammar narrower than that of any reader
//! of URLs: in what it takes, each of them finds the same host and the same
//! port. The path and the query go as they were written.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ports::transport::{HostName, ServerName};
use crate::settings::{PublicOrigin, read_port};

/// The longest URL, in bytes.
const LONGEST_URL: usize = 2_000;

/// The port of `https`, written or left out, and the one of `http`.
const HTTPS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;

/// Where a URL leads: nothing of its path nor of its query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    pub host: ServerName,
    pub port: u16,
}

impl Destination {
    /// Reads where an `https` URL leads: a host, a port that may be left out,
    /// and a path and a query that are passed over once they are known to be
    /// written as RFC 3986 says. Neither a user nor a fragment is read.
    #[must_use]
    pub fn parse(url: &str) -> Option<Self> {
        if url.len() > LONGEST_URL {
            return None;
        }
        let rest = url.strip_prefix("https://")?;
        let end = rest.find('/').unwrap_or(rest.len());
        let (authority, path_and_query) = rest.split_at(end);
        is_path_and_query(path_and_query)
            .then(|| read_authority(authority, HTTPS_PORT))
            .flatten()
    }

    /// Whether the public reaches this deployment there, in clear or not: a
    /// webhook of its own would have it call itself for each of its calls.
    #[must_use]
    pub fn is_of_origin(&self, origin: &PublicOrigin) -> bool {
        let (scheme, authority) = origin
            .as_str()
            .split_once("://")
            .unwrap_or(("", origin.as_str()));
        let port = if scheme == "http" {
            HTTP_PORT
        } else {
            HTTPS_PORT
        };
        read_authority(authority, port).is_some_and(|own| own.describe() == self.describe())
    }

    /// The host as it is shown and audited: in one spelling, with its port
    /// when it is not the one of `https`.
    #[must_use]
    pub fn describe(&self) -> String {
        let host = match &self.host {
            ServerName::Name(name) => name.as_str().to_ascii_lowercase(),
            ServerName::Address(IpAddr::V4(address)) => address.to_string(),
            ServerName::Address(IpAddr::V6(address)) => format!("[{address}]"),
        };
        match self.port {
            HTTPS_PORT => host,
            port => format!("{host}:{port}"),
        }
    }
}

/// Reads a host and its port, `default` when none is written.
fn read_authority(authority: &str, default: u16) -> Option<Destination> {
    let (host, after) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        (read_v6(inside)?, after)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        let (host, after) = authority.split_at(end);
        (read_host(host)?, after)
    };
    let port = if after.is_empty() {
        default
    } else {
        read_port(after.strip_prefix(':')?)?
    };
    Some(Destination { host, port })
}

/// An IPv4 address written in IPv6 is refused: it is written as itself.
fn read_v6(inside: &str) -> Option<ServerName> {
    let address: Ipv6Addr = inside.parse().ok()?;
    address
        .to_ipv4_mapped()
        .is_none()
        .then_some(ServerName::Address(IpAddr::V6(address)))
}

fn read_host(host: &str) -> Option<ServerName> {
    match host.parse::<Ipv4Addr>() {
        Ok(address) => Some(ServerName::Address(IpAddr::V4(address))),
        Err(_) => HostName::parse(host).map(ServerName::Name),
    }
}

/// Whether a segment of a path stands for this one, or for the one above,
/// escaped or not: a reader may take it out, with what precedes it.
fn is_dot_segment(segment: &str) -> bool {
    let read = segment.to_ascii_lowercase().replace("%2e", ".");
    read == "." || read == ".."
}

/// Whether what follows the authority is a path and a query: the characters
/// of a segment (RFC 3986, section 3.3), `/`, and from the query on `?`.
fn is_path_and_query(written: &str) -> bool {
    let path = written.split_once('?').map_or(written, |(path, _)| path);
    if path.split('/').any(is_dot_segment) {
        return false;
    }
    let mut bytes = written.bytes();
    while let Some(byte) = bytes.next() {
        let readable = if byte == b'%' {
            [bytes.next(), bytes.next()]
                .iter()
                .all(|digit| digit.is_some_and(|digit| digit.is_ascii_hexdigit()))
        } else {
            byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&byte)
        };
        if !readable {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::Destination;
    use crate::settings::PublicOrigin;

    /// What is shown of where a URL leads, when it is read.
    fn read(url: &str) -> Option<String> {
        Destination::parse(url).map(|destination| destination.describe())
    }

    #[test]
    fn a_url_is_read_as_a_host_and_a_port_shown_in_one_spelling() {
        for (url, shown) in [
            ("https://hooks.saffui.github.io", "hooks.saffui.github.io"),
            ("https://hooks.saffui.github.io/", "hooks.saffui.github.io"),
            (
                "https://HOOKS.Saffui.GitHub.Io/Path",
                "hooks.saffui.github.io",
            ),
            ("https://hooks", "hooks"),
            (
                "https://xn--bcher-kva.saffui.github.io/",
                "xn--bcher-kva.saffui.github.io",
            ),
            ("https://1.saffui.github.io/", "1.saffui.github.io"),
            (
                "https://hooks.saffui.github.io:443/",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io:1/",
                "hooks.saffui.github.io:1",
            ),
            (
                "https://hooks.saffui.github.io:65535",
                "hooks.saffui.github.io:65535",
            ),
            ("https://8.8.8.8/", "8.8.8.8"),
            ("https://8.8.8.8:8443/", "8.8.8.8:8443"),
            ("https://255.255.255.255", "255.255.255.255"),
            // Read, and judged elsewhere.
            ("https://169.254.169.254/", "169.254.169.254"),
            ("https://127.0.0.1/", "127.0.0.1"),
            ("https://localhost/", "localhost"),
            ("https://[::1]/", "[::1]"),
            ("https://[64:ff9b::a9fe:a9fe]/", "[64:ff9b::a9fe:a9fe]"),
            ("https://[2A00:1450:0:0::1]/", "[2a00:1450::1]"),
            ("https://[2a00:1450::1]:443", "[2a00:1450::1]"),
            ("https://[2a00:1450::1]:8443/?a", "[2a00:1450::1]:8443"),
            ("https://[64:ff9b::8.8.8.8]/", "[64:ff9b::808:808]"),
            // The path and the query, each by its own characters.
            ("https://hooks.saffui.github.io/?", "hooks.saffui.github.io"),
            (
                "https://hooks.saffui.github.io/?to=ops",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io//a",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io/-._~!$&'()*+,;=:@?-._~!$&'()*+,;=:@/?",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io/%41%0d%fF?%00",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io/ada@evil.example/",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io/?@evil.example/",
                "hooks.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io/https://evil.example",
                "hooks.saffui.github.io",
            ),
        ] {
            assert_eq!(read(url).as_deref(), Some(shown), "{url}");
        }
    }

    /// A reader that takes such a segment out sends to another path than the
    /// one that was written.
    #[test]
    fn a_segment_of_one_or_two_dots_is_in_no_path_however_it_is_written() {
        for dots in [
            ".", "..", "%2e", "%2E", ".%2e", "%2e.", "%2E%2e", "%2e%2E", "%2e%2e",
        ] {
            for path in [
                format!("/{dots}"),
                format!("/{dots}/"),
                format!("/{dots}?a"),
                format!("//{dots}/"),
                format!("/a/{dots}"),
                format!("/a/{dots}/b"),
                format!("/a/{dots}?"),
            ] {
                let url = format!("https://hooks.saffui.github.io{path}");
                assert_eq!(read(&url), None, "{url}");
            }
        }
        for path in [
            "/...",
            "/.a",
            "/a.",
            "/..a/b..",
            "/%2e%2e%2e",
            "/%2ea",
            "/%252e",
            "/..%2fa",
            "/.;/",
            "/?.",
            "/?a=/../b",
            "/a?/./%2e%2e/",
            "/a?/../b?c",
        ] {
            let url = format!("https://hooks.saffui.github.io{path}");
            assert!(read(&url).is_some(), "{url}");
        }
    }

    fn refuse_each(urls: &[&str]) {
        for url in urls {
            assert_eq!(read(url), None, "{url:?}");
        }
    }

    #[test]
    fn a_scheme_a_user_or_a_host_that_two_readers_could_read_apart_is_no_url() {
        refuse_each(&[
            "",
            "https://",
            "https:///",
            "https://?",
            "https:/hooks.saffui.github.io",
            "https:hooks.saffui.github.io",
            "//hooks.saffui.github.io",
            "hooks.saffui.github.io",
            // Another scheme, or this one spelled otherwise.
            "http://hooks.saffui.github.io/",
            "HTTPS://hooks.saffui.github.io/",
            "Https://hooks.saffui.github.io/",
            "httpss://hooks.saffui.github.io/",
            "ftp://hooks.saffui.github.io/",
            " https://hooks.saffui.github.io/",
            "https://hooks.saffui.github.io/ ",
            // A user, however it is written.
            "https://a@b/",
            "https://a:b@hooks.saffui.github.io/",
            "https://@hooks.saffui.github.io/",
            "https://a\\@b/",
            "https://hooks.saffui.github.io\\@evil.example/",
            "https://hooks.saffui.github.io\\.evil.example/",
            "https://hooks.saffui.github.io/\\",
            // A fragment.
            "https://hooks.saffui.github.io/#a",
            "https://hooks.saffui.github.io#a",
            "https://hooks.saffui.github.io/?a#",
            "https://hooks.saffui.github.io#@evil.example/",
            // An address written as no one writes one.
            "https://2130706433/",
            "https://0x7f.1/",
            "https://0x7f000001/",
            "https://127.1/",
            "https://127.0.0.01/",
            "https://0177.0.0.1/",
            "https://127.0.0.1./",
            "https://256.0.0.1/",
            "https://1.2.3/",
            "https://1.2.3.4.5/",
            "https://1.2.3.4a:1.5/",
            "https://[127.0.0.1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:7f00:1]/",
            "https://[::ffff:8.8.8.8]/",
            "https://[fe80::1%25eth0]/",
            "https://[fe80::1%eth0]/",
            "https://[v1.fe80::a]/",
            "https://[]/",
            "https://[::1/",
            "https://::1]/",
            "https://::1/",
            "https://[::1]a/",
            "https://[::1]443/",
            "https://[::1][::1]/",
            "https://a[::1]/",
            // A name that is none.
            "https://hooks.saffui.github.io./",
            "https://.hooks.saffui.github.io/",
            "https://hooks..saffui.github.io/",
            "https://-hooks.saffui.github.io/",
            "https://hooks-.saffui.github.io/",
            "https://xn--/",
            "https://xn--.saffui.github.io/",
            "https://hooks_1.saffui.github.io/",
            "https://*.saffui.github.io/",
            "https://h%6foks.saffui.github.io/",
            "https://b\u{fc}cher.saffui.github.io/",
            "https://hooks\u{3002}saffui.github.io/",
            "https://hooks.saffui.github.io\0/",
            "https://hooks.saffui.github.io,evil.example/",
            "https://hooks.saffui.github.io;evil.example/",
            "https://hooks.saffui.github.io&evil.example/",
            "https://hooks .saffui.github.io/",
        ]);
    }

    #[test]
    fn a_port_is_a_number_from_1_to_65535_in_one_spelling() {
        refuse_each(&[
            "https://hooks.saffui.github.io:/",
            "https://hooks.saffui.github.io:",
            "https://hooks.saffui.github.io:0/",
            "https://hooks.saffui.github.io:00443/",
            "https://hooks.saffui.github.io:0443/",
            "https://hooks.saffui.github.io:65536/",
            "https://hooks.saffui.github.io:4294967739/",
            "https://hooks.saffui.github.io:+443/",
            "https://hooks.saffui.github.io:-1/",
            "https://hooks.saffui.github.io: 443/",
            "https://hooks.saffui.github.io:443:443/",
            "https://hooks.saffui.github.io:https/",
            "https://hooks.saffui.github.io:443a/",
            "https://[::1]:/",
            "https://[::1]:0/",
        ]);
    }

    #[test]
    fn a_query_follows_a_path() {
        refuse_each(&[
            "https://hooks.saffui.github.io?",
            "https://hooks.saffui.github.io?to=ops",
            "https://hooks.saffui.github.io?/",
            "https://hooks.saffui.github.io:8443?a",
            "https://8.8.8.8?a",
            "https://[2a00:1450::1]?a",
            "https://[2a00:1450::1]:8443?a",
        ]);
    }

    #[test]
    fn a_path_or_a_query_holds_the_characters_of_rfc_3986_and_whole_escapes() {
        refuse_each(&[
            "https://hooks.saffui.github.io/a b",
            "https://hooks.saffui.github.io/\t",
            "https://hooks.saffui.github.io/\r",
            "https://hooks.saffui.github.io/\n",
            "https://hooks.saffui.github.io/\r\nHost: evil.example",
            "https://hooks.saffui.github.io/\u{7f}",
            "https://hooks.saffui.github.io/\u{e9}",
            "https://hooks.saffui.github.io/\"",
            "https://hooks.saffui.github.io/<",
            "https://hooks.saffui.github.io/>",
            "https://hooks.saffui.github.io/[",
            "https://hooks.saffui.github.io/]",
            "https://hooks.saffui.github.io/^",
            "https://hooks.saffui.github.io/`",
            "https://hooks.saffui.github.io/{",
            "https://hooks.saffui.github.io/|",
            "https://hooks.saffui.github.io/}",
            "https://hooks.saffui.github.io/?a b",
            "https://hooks.saffui.github.io/?\t",
            "https://hooks.saffui.github.io/?[",
            "https://hooks.saffui.github.io/%zz",
            "https://hooks.saffui.github.io/%4",
            "https://hooks.saffui.github.io/%",
            "https://hooks.saffui.github.io/%4?1",
            "https://hooks.saffui.github.io/%?41",
            "https://hooks.saffui.github.io/?%zz",
            "https://hooks.saffui.github.io/?%g0",
            "https://hooks.saffui.github.io/?%0g",
            "https://hooks.saffui.github.io/%%41",
        ]);
    }

    /// The same host and the same port, whatever the scheme and the spelling.
    #[test]
    fn a_url_that_leads_where_the_public_reaches_this_deployment_is_told() {
        for (origin, urls, others) in [
            (
                "https://id.saffui.github.io",
                &[
                    "https://id.saffui.github.io",
                    "https://id.saffui.github.io/in?a",
                    "https://ID.saffui.github.io:443/",
                ][..],
                &[
                    "https://id.saffui.github.io:8443/",
                    "https://id.saffui.github.io:80/",
                    "https://hooks.saffui.github.io/",
                    "https://saffui.github.io/",
                    "https://in.id.saffui.github.io/",
                ][..],
            ),
            (
                "https://id.saffui.github.io:8443",
                &["https://id.saffui.github.io:8443/"],
                &["https://id.saffui.github.io/"],
            ),
            (
                "https://8.8.8.8",
                &["https://8.8.8.8/", "https://8.8.8.8:443/"],
                &["https://8.8.4.4/", "https://8.8.8.8:8443/"],
            ),
            (
                "https://[2a00:1450::1]:8443",
                &["https://[2A00:1450:0:0::1]:8443/"],
                &["https://[2a00:1450::1]/", "https://[2a00:1450::2]:8443/"],
            ),
            (
                "http://localhost:8080",
                &["https://localhost:8080/", "https://LOCALHOST:8080/"],
                &["https://localhost/", "https://localhost:80/"],
            ),
            (
                "http://localhost",
                &["https://localhost:80/"],
                &["https://localhost/", "https://localhost:443/"],
            ),
            (
                "http://127.0.0.1:443",
                &["https://127.0.0.1/", "https://127.0.0.1:443/"],
                &["https://127.0.0.1:80/", "https://127.0.0.2/"],
            ),
            ("http://[::1]", &["https://[::1]:80/"], &["https://[::1]/"]),
        ] {
            let own = PublicOrigin::parse(origin).expect("an origin");
            let is_own = |url: &&str| {
                let destination = Destination::parse(url).expect("a URL");
                destination.is_of_origin(&own)
            };
            for url in urls {
                assert!(is_own(url), "{origin} {url}");
            }
            for url in others {
                assert!(!is_own(url), "{origin} {url}");
            }
        }
    }

    #[test]
    fn a_url_is_at_most_two_thousand_bytes() {
        let write = |bytes: usize| {
            let start = "https://hooks.saffui.github.io/";
            format!("{start}{}", "a".repeat(bytes - start.len()))
        };

        assert_eq!(
            read(&write(2_000)).as_deref(),
            Some("hooks.saffui.github.io")
        );
        assert_eq!(read(&write(2_001)), None);
    }

    #[test]
    fn the_longest_name_is_read_with_its_port() {
        let name = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(name.len(), 253);

        let shown = read(&format!("https://{name}:65535/")).expect("the longest name");

        assert_eq!(shown, format!("{name}:65535"));
        assert!(shown.len() <= 270, "what the storage holds of a host");
        assert_eq!(read(&format!("https://{name}d/")), None);
    }
}

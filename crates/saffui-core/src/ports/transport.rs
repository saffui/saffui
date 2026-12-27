//! What is said to a server outside the deployment over a link nobody else
//! reads. Whoever calls opens the connection and decides how long it waits;
//! the adapter shakes hands over it, and gives a stream back only once the
//! other end proved, by a certificate, that it is the server that was asked
//! for.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::time::Instant;

/// The longest name, written without its last dot, and the longest of its
/// labels (RFC 1035, section 2.3.4).
const NAME_MAX_BYTES: usize = 253;
const LABEL_MAX_BYTES: usize = 63;

/// Whether this is a label of a name of the DNS, in ASCII.
pub(super) fn is_label(written: &str) -> bool {
    (1..=LABEL_MAX_BYTES).contains(&written.len())
        && !written.starts_with('-')
        && !written.ends_with('-')
        && written
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The name of a server: labels in ASCII, an internationalized one in its
/// encoded form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostName(String);

impl HostName {
    /// Reads a name. What a resolver reads as an address written otherwise
    /// (`127.1`, `0x7f000001`, `2130706433`) is none: its last label is a
    /// number.
    #[must_use]
    pub fn parse(written: &str) -> Option<Self> {
        let top = written.rsplit('.').next().unwrap_or_default();
        let hexadecimal = top.strip_prefix("0x").or_else(|| top.strip_prefix("0X"));
        let number = top.bytes().all(|byte| byte.is_ascii_digit())
            || hexadecimal.is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let readable =
            written.len() <= NAME_MAX_BYTES && written.split('.').all(is_label) && !number;
        readable.then(|| Self(written.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Who the other end must prove it is: what the operator wrote, never what a
/// resolver answered (RFC 9525, section 6.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerName {
    Name(HostName),
    Address(IpAddr),
}

/// A connection that bounds its own waits. Out of time, it fails with
/// `TimedOut`, and never with `WouldBlock` nor `NotConnected`: a library
/// takes either for an attempt to make again.
pub trait Connection: Read + Write + Send {
    /// Bounds every wait from here on: what is not read or written by then
    /// fails, however little at a time the other end sends or takes.
    fn bound_waits(&mut self, deadline: Instant);
}

impl<C: Connection + ?Sized> Connection for Box<C> {
    fn bound_waits(&mut self, deadline: Instant) {
        (**self).bound_waits(deadline);
    }
}

/// A connection over which the other end proved who it is. Its waits are
/// those of the connection below.
pub trait SecureStream: Connection {}

/// Why a handshake gave no stream. It carries nothing of what the other end
/// wrote: neither its certificate nor the text of an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeFailure {
    #[error("no authority this node trusts vouches for its certificate")]
    Untrusted,
    #[error("its certificate, or one that vouches for it, expired or is not valid yet")]
    OutOfValidity,
    #[error("its certificate is for another name")]
    AnotherName,
    /// Whatever no other variant says of a chain: too weak, too long, for
    /// another purpose, or through a certificate that is no authority's.
    #[error("its certificate is not one a server may prove itself by")]
    Unfit,
    #[error("it speaks no version of TLS this node accepts")]
    Version,
    #[error("the two ends did not agree")]
    Refused,
    #[error("{0}")]
    Link(io::ErrorKind),
    /// As `Link`, where the other end answered nothing to a hybrid key
    /// exchange: a device on the way may drop a first message that long.
    #[error("{0}, after a hybrid key exchange was offered (hybrid-links)")]
    HybridLink(io::ErrorKind),
}

pub trait SecureTransport: Send + Sync {
    /// Shakes hands over a connection nothing was said on yet, or nothing
    /// that is believed afterwards.
    ///
    /// # Errors
    ///
    /// Returns why the other end is not known to be `server`. Nothing but
    /// the handshake was sent to it.
    fn shake_hands(
        &self,
        connection: Box<dyn Connection>,
        server: &ServerName,
    ) -> Result<Box<dyn SecureStream>, HandshakeFailure>;
}

#[cfg(test)]
mod tests {
    use super::HostName;

    #[test]
    fn a_name_is_labels_of_letters_digits_and_hyphens() {
        for written in [
            "localhost",
            "mail.example.org",
            "MAIL.Example.org",
            "mail-1.example.org",
            "xn--bcher-kva.example",
            "1.example.org",
            "mail.0xample",
            // To the byte: a label and a name of the longest.
            &format!("{}.example", "a".repeat(63)),
            &write_name_of(253),
        ] {
            let read = HostName::parse(written).expect("a name");
            assert_eq!(read.as_str(), written);
        }
    }

    /// A name of that many bytes, each of its labels within its own bound.
    fn write_name_of(bytes: usize) -> String {
        let name = [50, 50, 50, 50, bytes - 204].map(|length| "a".repeat(length));
        let name = name.join(".");
        assert_eq!(name.len(), bytes);
        name
    }

    #[test]
    fn neither_an_address_however_written_nor_what_ends_a_name_is_one() {
        for written in [
            "",
            ".",
            "mail.example.org.",
            ".example.org",
            "mail..org",
            "-mail.example.org",
            "mail-.example.org",
            "mail_1.example.org",
            "ma il.example.org",
            "mail.example.org\r\n",
            "mail.example.org\0",
            "*.example.org",
            "m\u{e9}l.example.org",
            "mail.example.org/x",
            "ada@mail.example.org",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "0X7F000001",
            "mail.0x",
            "::1",
            "[::1]",
            &format!("{}.example", "a".repeat(64)),
            &write_name_of(254),
        ] {
            assert!(HostName::parse(written).is_none(), "{written:?}");
        }
    }
}

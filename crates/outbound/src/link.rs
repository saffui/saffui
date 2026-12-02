//! The connection to a relay or to the receiver of a webhook. Each of its
//! waits ends: at the deadline it was last given, or once nobody waits for
//! what is sent any more. It bounds them itself, under TLS as in clear: a
//! handshake reads as often as it likes.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use saffui_core::ports::transport::Connection;

/// How long one address is waited for. Nothing hears meanwhile that the
/// message was dropped: a node that drained waits for it no longer than that.
const ADDRESS_PATIENCE: Duration = Duration::from_secs(5);

/// How long a wait for the other end goes on before it looks at whether the
/// message was dropped meanwhile.
const WAIT_SLICE: Duration = Duration::from_millis(200);

/// What a wait for the other end is bounded by.
#[derive(Clone)]
pub(crate) struct Waits {
    pub(crate) deadline: Instant,
    /// Set once whoever asked for the message no longer waits for it.
    pub(crate) dropped: Arc<AtomicBool>,
}

impl Waits {
    /// How long the next wait may last: a slice of what is left. A message
    /// that was dropped is told by an error no retry takes for its own.
    pub(crate) fn take_slice(&self) -> io::Result<Duration> {
        if self.dropped.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(WAIT_SLICE))
    }
}

pub(crate) struct TcpLink {
    stream: TcpStream,
    waits: Waits,
}

impl TcpLink {
    /// Connects to the first of `addresses` that accepts, each waited for as
    /// long as a command may take and no longer than one address is. Says how
    /// many of them were tried, in their order, whatever came of it.
    pub(crate) fn connect(
        addresses: &[SocketAddr],
        command: Duration,
        waits: Waits,
    ) -> (usize, io::Result<Self>) {
        Self::connect_by(TcpStream::connect_timeout, addresses, command, waits)
    }

    fn connect_by(
        open: impl Fn(&SocketAddr, Duration) -> io::Result<TcpStream>,
        addresses: &[SocketAddr],
        command: Duration,
        waits: Waits,
    ) -> (usize, io::Result<Self>) {
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for (tried, address) in addresses.iter().enumerate() {
            if let Err(over) = waits.take_slice() {
                return (tried, Err(over));
            }
            let left = waits.deadline.saturating_duration_since(Instant::now());
            match open(address, plan_wait(command, left)) {
                Ok(stream) => {
                    let set = stream.set_nodelay(true);
                    return (tried + 1, set.map(|()| Self { stream, waits }));
                }
                Err(error) => last = error,
            }
        }
        (addresses.len(), Err(last))
    }

    /// The address this end speaks from.
    pub(crate) fn read_local_address(&self) -> io::Result<IpAddr> {
        Ok(self.stream.local_addr()?.ip())
    }
}

/// How long an address is waited for, of what is `left` of the message.
fn plan_wait(command: Duration, left: Duration) -> Duration {
    // A wait of nothing is refused by the system as no wait at all.
    let wait = ADDRESS_PATIENCE.min(command).min(left);
    wait.max(Duration::from_millis(1))
}

/// Whether a wait ended because its slice did, or a signal arrived.
fn is_slice_over<T>(moved: &io::Result<T>) -> bool {
    moved.as_ref().is_err_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
        )
    })
}

impl Read for TcpLink {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let wait = self.waits.take_slice()?;
            self.stream.set_read_timeout(Some(wait))?;
            let read = self.stream.read(buffer);
            if !is_slice_over(&read) {
                return read;
            }
        }
    }
}

impl Write for TcpLink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            let wait = self.waits.take_slice()?;
            self.stream.set_write_timeout(Some(wait))?;
            let written = self.stream.write(bytes);
            if !is_slice_over(&written) {
                return written;
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Connection for TcpLink {
    fn bound_waits(&mut self, deadline: Instant) {
        self.waits.deadline = deadline;
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{TcpLink, Waits, plan_wait};

    fn wait_for(patience: Duration) -> Waits {
        Waits {
            deadline: Instant::now() + patience,
            dropped: Arc::default(),
        }
    }

    /// An address nothing listens at.
    fn find_closed_port() -> SocketAddr {
        let gone = TcpListener::bind("127.0.0.1:0").expect("a port");
        gone.local_addr().expect("an address")
    }

    const LONG: Duration = Duration::from_mins(1);

    #[test]
    fn the_first_address_that_accepts_is_spoken_to() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let open = listener.local_addr().expect("an address");
        let closed = find_closed_port();
        for (addresses, reached) in [
            (vec![open], Ok(1)),
            (vec![closed, closed, open, closed], Ok(3)),
            (vec![closed], Err(1)),
            (vec![closed, closed], Err(2)),
        ] {
            let (tried, connected) = TcpLink::connect(&addresses, LONG, wait_for(LONG));
            match connected {
                Ok(_) => {
                    assert_eq!(reached, Ok(tried), "{addresses:?}");
                    listener.accept().expect("a connection");
                }
                Err(error) => {
                    assert_eq!(reached, Err(tried), "{addresses:?}");
                    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
                }
            }
        }
        let (tried, nowhere) = TcpLink::connect(&[], LONG, wait_for(LONG));
        assert_eq!(tried, 0);
        assert_eq!(
            nowhere.err().map(|error| error.kind()),
            Some(ErrorKind::NotFound)
        );
    }

    /// Each address is what its port says: `1` is mute, for as long as it is
    /// waited for, `2` refuses, and `3` is dropped while it is waited for.
    #[test]
    fn an_address_is_tried_once_its_connection_started_and_not_before() {
        let patience = Duration::from_millis(300);
        for (ports, command, tried, kind) in [
            (&[1, 2][..], LONG, 1, ErrorKind::TimedOut),
            (&[2, 1, 2], LONG, 2, ErrorKind::TimedOut),
            (&[2, 2, 2], LONG, 3, ErrorKind::ConnectionRefused),
            (&[1, 2], patience / 10, 2, ErrorKind::ConnectionRefused),
            (&[2, 3, 2], LONG, 2, ErrorKind::ConnectionAborted),
            (&[3], LONG, 1, ErrorKind::ConnectionRefused),
        ] {
            let waits = wait_for(patience);
            let dropped = Arc::clone(&waits.dropped);
            let open = |address: &SocketAddr, wait: Duration| {
                match address.port() {
                    1 => thread::sleep(wait),
                    3 => dropped.store(true, Ordering::Relaxed),
                    _ => {}
                }
                Err(ErrorKind::ConnectionRefused.into())
            };
            let addresses: Vec<_> = ports
                .iter()
                .map(|port| SocketAddr::from(([127, 0, 0, 1], *port)))
                .collect();

            let (counted, connected) = TcpLink::connect_by(open, &addresses, command, waits);

            let failed = connected.err().map(|error| error.kind());
            assert_eq!((counted, failed), (tried, Some(kind)), "{ports:?}");
        }
    }

    #[test]
    fn no_address_is_tried_once_the_message_is_out_of_time_or_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let open = listener.local_addr().expect("an address");
        listener.set_nonblocking(true).expect("a setting");
        let dropped = Waits {
            dropped: Arc::new(AtomicBool::new(true)),
            ..wait_for(LONG)
        };
        for (waits, kind) in [
            (wait_for(Duration::ZERO), ErrorKind::TimedOut),
            (dropped, ErrorKind::ConnectionAborted),
        ] {
            let (tried, connected) = TcpLink::connect(&[open], LONG, waits);
            assert_eq!(tried, 0);
            assert_eq!(connected.err().map(|error| error.kind()), Some(kind));
        }
        assert!(listener.accept().is_err(), "no connection was opened");
    }

    #[test]
    fn an_address_is_waited_for_a_few_seconds_of_what_the_message_is_given() {
        let seconds = Duration::from_secs;
        for (command, left, waited) in [(60, 120, 5), (300, 300, 5), (4, 120, 4), (60, 1, 1)] {
            let wait = plan_wait(seconds(command), seconds(left));
            assert_eq!(wait, seconds(waited), "{command} {left}");
        }
        assert!(!plan_wait(LONG, Duration::ZERO).is_zero());
    }
}

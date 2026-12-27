//! Calls to a webhook as the node makes them, over TLS, to receivers of this
//! machine: who is told, what each answer comes to, and when a call ends.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crypto::adapters::soft_server::{Certified, SoftAuthority, SoftServer, SoftStream, Speech};
use crypto::adapters::tls::OpensslTransport;
use outbound::egress::{Egress, EgressTransports};
use outbound::webhook::HttpsCaller;
use saffui_core::egress::EgressRanges;
use saffui_core::ports::delivery::{CallFailure, WebhookAnswer, WebhookCaller, WebhookRequest};
use saffui_core::ports::transport::HandshakeFailure;
use saffui_core::secret::Secret;
use saffui_core::settings::{AddressRange, PublicOrigin};
use saffui_core::tenancy::{RealmId, TenantId};
use uuid::Uuid;

use crate::support::receiver::{TakenRequest, start_receiver};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PATIENCE: Duration = Duration::from_secs(10);

/// A caller of a deployment that opened the loopback, and added `authority`
/// to those of its system, when it did.
fn wire_caller(permit: &[&str], authority: Option<&SoftAuthority>) -> HttpsCaller {
    let trust = |added: &[Vec<u8>]| OpensslTransport::trusting(added, true).expect("a transport");
    let added: Vec<Vec<u8>> = authority.iter().map(|added| added.write_der()).collect();
    let transports = EgressTransports {
        public: Arc::new(trust(&[])),
        opened: Arc::new(trust(&added)),
    };
    let read = |range: &&str| AddressRange::parse(range).expect("a range");
    let ranges = EgressRanges {
        permit: permit.iter().map(read).collect(),
        refuse: Vec::new(),
        nat64: Vec::new(),
    };
    let origin = PublicOrigin::parse("https://id.saffui.github.io").expect("an origin");
    HttpsCaller::new(Arc::new(Egress::new(ranges, origin, transports)))
}

const OPENED: &[&str] = &["127.0.0.1/32"];

fn post(caller: &HttpsCaller, url: &str) -> Result<WebhookAnswer, CallFailure> {
    let request = WebhookRequest {
        url: Secret::new(url.as_bytes().to_vec()),
        headers: [
            (
                "content-type",
                "application/cloudevents+json; charset=utf-8",
            ),
            ("user-agent", "saffui"),
            ("webhook-id", "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69"),
            ("webhook-timestamp", "1767268800"),
            ("webhook-signature", "v1,c2lnbmF0dXJl"),
        ]
        .map(|(name, value)| (name, value.to_owned()))
        .into(),
        body: b"{}".to_vec(),
        tenant: TenantId::from_uuid(Uuid::from_u128(1)),
        realm: RealmId::from_uuid(Uuid::from_u128(2)),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(caller.post_webhook(request))
}

/// A receiver its authority certified as the loopback, that answers so.
fn start_certified(
    authority: &SoftAuthority,
    speech: Speech,
    answer: impl Fn(&mut SoftStream) + Send + Sync + 'static,
) -> (SocketAddr, mpsc::Receiver<TakenRequest>) {
    let server = authority.certify(&Certified::by_addresses(&[LOOPBACK]), speech);
    start_receiver(server, move |_, stream| answer(stream))
}

fn answered(status: u16, retry_after: Option<&str>) -> WebhookAnswer {
    WebhookAnswer {
        status,
        retry_after: retry_after.map(str::to_owned),
    }
}

#[test]
fn a_receiver_that_proves_who_it_is_is_posted_to_in_either_version_and_names_nobody_in_clear() {
    let authority = SoftAuthority::make("an authority");
    let caller = wire_caller(OPENED, Some(&authority));
    for (speech, version) in [(Speech::Tls12, "TLSv1.2"), (Speech::Tls13, "TLSv1.3")] {
        let (address, requests) = start_certified(&authority, speech, |stream| {
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
        });

        let posted = post(&caller, &format!("https://{address}/in?key=T0KEN"));

        assert_eq!(posted, Ok(answered(204, None)));
        let taken = requests.recv_timeout(PATIENCE).expect("a request");
        assert_eq!(taken.version, version);
        assert_eq!(taken.line, "POST /in?key=T0KEN HTTP/1.1");
        assert_eq!(taken.read_header("host"), address.to_string());
        assert_eq!(taken.body, "{}");
        assert_eq!(taken.server_name, None, "an address is asked for by nobody");
    }
}

#[test]
fn what_a_receiver_answers_over_tls_is_told_and_nothing_of_its_body_is() {
    let authority = SoftAuthority::make("an authority");
    let caller = wire_caller(OPENED, Some(&authority));
    let (inside, led) = start_certified(&authority, Speech::Tls13, |_| {});
    for (status, headers, expected) in [
        (200, "content-length: 2\r\n\r\nok", Ok(answered(200, None))),
        (204, "\r\n", Ok(answered(204, None))),
        (
            301,
            &*format!("location: https://{inside}/\r\ncontent-length: 0\r\n\r\n"),
            Ok(answered(301, None)),
        ),
        (410, "content-length: 0\r\n\r\n", Ok(answered(410, None))),
        (
            429,
            "retry-after: 120\r\ncontent-length: 0\r\n\r\n",
            Ok(answered(429, Some("120"))),
        ),
        (500, "\r\nuntil the end", Ok(answered(500, None))),
        (
            200,
            &*format!("{}\r\n", "a: b\r\n".repeat(65)),
            Err(CallFailure::Protocol),
        ),
        (
            200,
            &*format!("a: {}\r\n\r\n", "b".repeat(20_000)),
            Err(CallFailure::Protocol),
        ),
    ] {
        let answer = format!("HTTP/1.1 {status} X\r\n{headers}");
        let (address, _requests) = start_certified(&authority, Speech::Tls13, move |stream| {
            let _ = stream.write_all(answer.as_bytes());
        });
        assert_eq!(post(&caller, &format!("https://{address}/")), expected);
    }
    assert!(led.try_recv().is_err(), "a redirection is followed nowhere");
}

#[test]
fn a_body_of_a_gibibyte_is_neither_waited_for_nor_read() {
    let authority = SoftAuthority::make("an authority");
    let caller = wire_caller(OPENED, Some(&authority));
    let told = Arc::new(AtomicU64::new(0));
    let (left, gone) = mpsc::channel();
    let counted = Arc::clone(&told);
    let (address, _requests) = start_certified(&authority, Speech::Tls13, move |stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1073741824\r\n\r\n");
        let piece = vec![7; 1 << 16];
        while counted.load(Ordering::SeqCst) < 1 << 30 && stream.write_all(&piece).is_ok() {
            counted.fetch_add(1 << 16, Ordering::SeqCst);
        }
        let _ = left.send(());
    });
    let started = Instant::now();

    assert_eq!(
        post(&caller, &format!("https://{address}/")),
        Ok(answered(200, None))
    );

    assert!(started.elapsed() < Duration::from_secs(10));
    gone.recv_timeout(PATIENCE).expect("the link is left");
    let told = told.load(Ordering::SeqCst);
    // What the two ends hold between them, and no more.
    assert!(told < 1 << 26, "{told} bytes");
}

/// The fifteen seconds of a call hold for all of it, whatever keeps coming.
#[test]
fn a_receiver_that_never_ends_its_answer_is_waited_for_fifteen_seconds() {
    let endless: [fn(&mut SoftStream); 4] = [
        |stream| {
            let _ = stream.read_to_end(&mut Vec::new());
        },
        |stream| {
            for byte in b"HTTP/1.1 200 OK\r\na: b\r\n".iter().cycle() {
                if stream.write_all(&[*byte]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_secs(1));
            }
        },
        |stream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\na: ");
            while stream.write_all(b"b").is_ok() {
                thread::sleep(Duration::from_millis(100));
            }
        },
        |stream| {
            while stream
                .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                .is_ok()
            {
                thread::sleep(Duration::from_millis(100));
            }
        },
    ];
    let authority = Arc::new(SoftAuthority::make("an authority"));
    let calls: Vec<_> = endless
        .into_iter()
        .map(|treat| {
            let authority = Arc::clone(&authority);
            thread::spawn(move || {
                let caller = wire_caller(OPENED, Some(&authority));
                let (address, _requests) = start_certified(&authority, Speech::Tls13, treat);
                let started = Instant::now();
                let posted = post(&caller, &format!("https://{address}/"));
                (posted, started.elapsed())
            })
        })
        .collect();
    for (number, call) in calls.into_iter().enumerate() {
        let (posted, took) = call.join().expect("a call");
        assert_eq!(posted, Err(CallFailure::TimedOut), "{number}");
        assert!(took >= Duration::from_secs(15), "{number}: {took:?}");
        assert!(took < Duration::from_secs(18), "{number}: {took:?}");
    }
}

/// A receiver nobody vouches for, or that another name does, is told nothing:
/// neither where it was posted to nor what.
#[test]
fn a_receiver_that_does_not_prove_who_it_is_is_told_nothing() {
    let authority = SoftAuthority::make("an authority");
    let stranger = SoftAuthority::make("a stranger");
    let other = [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
    let own = Certified::by_addresses(&[LOOPBACK]);
    let servers: [(SoftServer, HandshakeFailure); 5] = [
        (
            authority.certify(&Certified::by_addresses(&other), Speech::Tls13),
            HandshakeFailure::AnotherName,
        ),
        (
            authority.certify(&Certified::by_names(&["127.0.0.1"]), Speech::Tls13),
            HandshakeFailure::AnotherName,
        ),
        (
            stranger.certify(&own, Speech::Tls13),
            HandshakeFailure::Untrusted,
        ),
        (
            SoftServer::vouch_for_itself(&own, Speech::Tls13),
            HandshakeFailure::Untrusted,
        ),
        (
            authority.certify(
                &Certified {
                    lives: (-7_200, -3_600),
                    ..own
                },
                Speech::Tls13,
            ),
            HandshakeFailure::OutOfValidity,
        ),
    ];
    let caller = wire_caller(OPENED, Some(&authority));
    for (server, failure) in servers {
        let (address, requests) = start_receiver(server, |_, _| {});
        let posted = post(&caller, &format!("https://{address}/"));
        assert_eq!(posted, Err(CallFailure::Handshake(failure)));
        assert!(requests.try_recv().is_err(), "{failure:?}");
    }
}

/// The authorities a deployment adds vouch for the range it opened alone.
#[test]
fn a_receiver_under_an_authority_of_the_deployment_is_met_where_a_range_was_opened() {
    let authority = SoftAuthority::make("an authority");
    let (address, requests) = start_certified(&authority, Speech::Tls13, |stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
    });
    let url = format!("https://{address}/");
    for (permit, added, expected) in [
        (OPENED, Some(&authority), Ok(answered(200, None))),
        (
            OPENED,
            None,
            Err(CallFailure::Handshake(HandshakeFailure::Untrusted)),
        ),
        (&[][..], Some(&authority), Err(CallFailure::AddressRefused)),
        (
            &["127.0.0.2/32"][..],
            Some(&authority),
            Err(CallFailure::AddressRefused),
        ),
    ] {
        let told = expected.is_ok();
        assert_eq!(
            post(&wire_caller(permit, added), &url),
            expected,
            "{permit:?}"
        );
        assert_eq!(requests.try_recv().is_ok(), told, "{permit:?}");
    }
}

#[test]
fn a_receiver_that_speaks_http_in_clear_is_told_nothing_of_the_request() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let (tell, told) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection");
        let _ = stream.set_read_timeout(Some(PATIENCE));
        let mut heard = vec![0; 4_096];
        let read = stream.read(&mut heard).unwrap_or(0);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
        let _ = stream.read_to_end(&mut heard);
        let _ = tell.send(heard[..read].to_vec());
    });
    let caller = wire_caller(OPENED, None);

    let posted = post(&caller, &format!("https://{address}/in/T0KEN"));

    let refused = matches!(
        posted,
        Err(CallFailure::Handshake(
            HandshakeFailure::Version | HandshakeFailure::Refused
        ))
    );
    assert!(refused, "{posted:?}");
    let heard = told.recv_timeout(PATIENCE).expect("what it heard");
    // The start of a handshake (RFC 8446, section 5.1), and no request.
    assert_eq!(heard.first(), Some(&22));
    for hidden in [&b"T0KEN"[..], b"POST", b"webhook"] {
        assert!(!heard.windows(hidden.len()).any(|part| part == hidden));
    }
}

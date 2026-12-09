//! The documents a client publishes, read by HTTPS at an address it
//! registered: one GET over a link judged and secured as a webhook's,
//! answered 200 with a body of the type and within the length its kind
//! reads, in five seconds from the name to the last byte, nothing
//! decompressed. A reader takes a place of the node and one of the tenant at
//! once, or refuses the read: a read waits behind no other. The reader of
//! what tokens need takes 32 and 16 of them; the reader of what a
//! registration names, which an unknown caller may set off, has an egress of
//! its own and takes 4 and 1. Names are asked two at a time by a realm and
//! eight by a tenant, past their reads or not.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use saffui_core::ports::delivery::CallFailure;
use saffui_core::ports::documents::{ApartWork, ClientDocuments, DocumentFailure, DocumentRequest};
use saffui_core::tenancy::TenantId;
use ureq::Error;
use ureq::http::header::{CONNECTION, CONTENT_TYPE};

use crate::egress::Egress;
use crate::link::Waits;
use crate::lookup::{Crowd, MOST_IN_A_CROWD};
use crate::webhook::{MOST_HEADERS, call_on_a_thread, judge_error, make_agent};

/// How long a read may take, from its name to the last byte of its body.
pub const READ_PATIENCE: Duration = Duration::from_secs(5);

/// The most reads of a node at once, and of one tenant.
const MOST_READS: usize = 32;
const MOST_READS_OF_A_TENANT: usize = 16;

/// The same, for the documents registrations name.
const MOST_REGISTRATION_READS: usize = 4;
const MOST_REGISTRATION_READS_OF_A_TENANT: usize = 1;

/// The most names of one tenant unanswered at once.
const MOST_LOOKUPS_OF_A_TENANT: usize = 8;

/// Reads what clients publish, by HTTPS.
pub struct HttpsDocumentReader {
    egress: Arc<Egress>,
    places: Arc<Places>,
    patience: Duration,
}

impl HttpsDocumentReader {
    /// A reader that goes out by `egress`, which it shares with nothing else.
    #[must_use]
    pub fn new(egress: Egress) -> Self {
        Self::with_places(egress, MOST_READS, MOST_READS_OF_A_TENANT)
    }

    /// A reader of the documents registrations name, that goes out by
    /// `egress`, which it shares with nothing else.
    #[must_use]
    pub fn for_registrations(egress: Egress) -> Self {
        Self::with_places(
            egress,
            MOST_REGISTRATION_READS,
            MOST_REGISTRATION_READS_OF_A_TENANT,
        )
    }

    fn with_places(egress: Egress, most: usize, most_of_a_tenant: usize) -> Self {
        Self {
            egress: Arc::new(egress),
            places: Arc::new(Places {
                held: Mutex::default(),
                most,
                most_of_a_tenant,
            }),
            patience: READ_PATIENCE,
        }
    }
}

/// The reads in flight, of the node and of each tenant, and how many each
/// may hold.
struct Places {
    held: Mutex<(usize, HashMap<TenantId, usize>)>,
    most: usize,
    most_of_a_tenant: usize,
}

/// A read in flight, given back when the thread that reads is done.
struct Place {
    places: Arc<Places>,
    tenant: TenantId,
}

impl Places {
    /// A place of the node and one of the share of `tenant`, both at once,
    /// or none.
    fn take(self: &Arc<Self>, tenant: TenantId) -> Option<Place> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let (node, tenants) = &mut *held;
        let share = tenants.get(&tenant).copied().unwrap_or_default();
        if *node >= self.most || share >= self.most_of_a_tenant {
            return None;
        }
        tenants.insert(tenant, share + 1);
        *node += 1;
        Some(Place {
            places: Arc::clone(self),
            tenant,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = self
            .places
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (node, tenants) = &mut *held;
        *node = node.saturating_sub(1);
        if let Some(share) = tenants.get_mut(&self.tenant) {
            *share = share.saturating_sub(1);
            if *share == 0 {
                tenants.remove(&self.tenant);
            }
        }
    }
}

#[async_trait]
impl ClientDocuments for HttpsDocumentReader {
    async fn read_document(&self, request: DocumentRequest) -> Result<Vec<u8>, DocumentFailure> {
        let place = self
            .places
            .take(request.tenant())
            .ok_or(DocumentFailure::Busy)?;
        let egress = Arc::clone(&self.egress);
        call_on_a_thread(self.patience, move |waits| {
            // Held by the thread: one its caller left keeps its place to its end.
            let _held = place;
            read_on_a_link(&egress, &request, waits)
        })
        .await
    }

    async fn run_apart(&self, work: ApartWork) {
        // A task whose handle is dropped goes on.
        let _ = tokio::spawn(work).await;
    }
}

/// Reads a document over a link of its own, once where it leads is judged.
fn read_on_a_link(
    egress: &Egress,
    request: &DocumentRequest,
    waits: &Waits,
) -> Result<Vec<u8>, DocumentFailure> {
    let url = std::str::from_utf8(request.url().expose()).map_err(|_| CallFailure::Unreadable)?;
    let crowds = [
        Crowd {
            key: request.realm().as_uuid().as_u128(),
            most: MOST_IN_A_CROWD,
        },
        Crowd {
            key: request.tenant().as_uuid().as_u128(),
            most: MOST_LOOKUPS_OF_A_TENANT,
        },
    ];
    let (stream, address) = egress.open(url, waits, request.is_public_only(), &crowds)?;
    let agent = make_agent(stream, address, waits);
    let mut answer = agent
        .get(url)
        .header(CONNECTION, "close")
        .call()
        .map_err(|error| judge_error(&error))?;
    if answer.headers().len() > MOST_HEADERS {
        return Err(CallFailure::Protocol.into());
    }
    let status = answer.status().as_u16();
    if status != 200 {
        return Err(DocumentFailure::Status(status));
    }
    let kind = request.kind();
    let named = answer
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|named| named.to_str().ok());
    if !named.is_some_and(|named| kind.admits_media_type(named)) {
        return Err(DocumentFailure::MediaType);
    }
    let body = answer.body_mut().with_config().limit(kind.most_bytes());
    body.read_to_vec().map_err(|error| match error {
        Error::BodyExceedsLimit(_) => DocumentFailure::TooLong,
        other => judge_error(&other).into(),
    })
}

/// Reads nothing: for a command that serves no request.
pub struct RefusingDocuments;

#[async_trait]
impl ClientDocuments for RefusingDocuments {
    async fn read_document(&self, _request: DocumentRequest) -> Result<Vec<u8>, DocumentFailure> {
        Err(CallFailure::AddressRefused.into())
    }

    async fn run_apart(&self, work: ApartWork) {
        work.await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use saffui_core::clients::Client;
    use saffui_core::egress::judge_address;
    use saffui_core::ports::delivery::CallFailure;
    use saffui_core::ports::documents::{
        ClientDocuments, DocumentFailure, DocumentKind, DocumentRequest,
    };
    use saffui_core::tenancy::TenantId;
    use saffui_core::testkit::drive::complete;
    use saffui_core::testkit::fixtures::{create_realm, create_service_client};
    use saffui_core::testkit::memory::MemoryStorage;
    use uuid::Uuid;

    use super::{
        HttpsDocumentReader, MOST_READS, MOST_READS_OF_A_TENANT, MOST_REGISTRATION_READS,
        MOST_REGISTRATION_READS_OF_A_TENANT, Places,
    };
    use crate::egress::{Egress, EgressTransports};
    use crate::testing::{Veil, VeiledEnd, start_receiver};

    const URL: &str = "https://app.saffui.github.io:8443/requests/one?x=1";

    /// A request of a client of a realm of its own, which registered itself
    /// or not.
    fn ask(url: &str, kind: DocumentKind, self_registered: bool) -> DocumentRequest {
        let (app, _) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        complete(create_service_client(&app, scope, "service", &[]));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let read = complete(work.read_client("service")).expect("a read");
        let client = Client {
            self_registered,
            ..read.expect("the service")
        };
        DocumentRequest::for_client(&client, scope, url, kind)
    }

    /// A reader whose names all lead to `address`, opened to the loopback.
    fn read_from(address: SocketAddr, patience: Duration) -> HttpsDocumentReader {
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let lookup = move |_: &str, _| Ok(vec![address]);
        let egress = Egress::for_a_test(&["127.0.0.0/8"], lookup, transports, judge_address);
        HttpsDocumentReader {
            patience,
            ..HttpsDocumentReader::new(egress)
        }
    }

    /// What comes of a client that answers `answer` once it heard a request.
    async fn read_answered(
        answer: Vec<u8>,
        kind: DocumentKind,
    ) -> Result<Vec<u8>, DocumentFailure> {
        let (address, _) = start_receiver(move |mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(&answer);
        });
        let reader = read_from(address, Duration::from_secs(20));
        reader.read_document(ask(URL, kind, false)).await
    }

    fn answer(head: &str, body: &[u8]) -> Vec<u8> {
        [format!("HTTP/1.1 {head}\r\n\r\n").as_bytes(), body].concat()
    }

    #[tokio::test]
    async fn a_document_is_one_get_of_its_path_asking_for_nothing_compressed() {
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end: VeiledEnd| {
            let heard = end.hear_request();
            let _ = end.say(&answer(
                "200 OK\r\nContent-Type: application/oauth-authz-req+jwt\r\nContent-Length: 5",
                b"a.b.c",
            ));
            let _ = tell.lock().expect("who waits").send(heard);
        });
        let reader = read_from(address, Duration::from_secs(20));

        let read = reader
            .read_document(ask(URL, DocumentKind::RequestObject, false))
            .await;

        assert_eq!(read, Ok(b"a.b.c".to_vec()));
        let heard = told
            .recv_timeout(Duration::from_secs(20))
            .expect("a request");
        let mut lines: Vec<&str> = heard.lines().collect();
        assert_eq!(lines.remove(0), "GET /requests/one?x=1 HTTP/1.1");
        lines.sort_unstable();
        assert_eq!(
            lines,
            ["", "connection: close", "host: app.saffui.github.io:8443"]
        );
    }

    #[tokio::test]
    async fn only_an_answer_of_200_of_the_type_and_within_the_length_of_its_kind_is_a_document() {
        use DocumentFailure::{Call, MediaType, Status, TooLong};
        use DocumentKind::{KeySet, RequestObject};

        let (inside, connected) = start_receiver(drop);
        let typed = |kind: &str, body: &[u8]| {
            let head = format!(
                "200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}",
                body.len()
            );
            answer(&head, body)
        };
        let jwt = "application/oauth-authz-req+jwt";
        let (longest, longer) = (vec![b'a'; 16 * 1024], vec![b'a'; 16 * 1024 + 1]);
        let chunk = format!("200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: {jwt}");
        let chunked = [
            format!("{:x}\r\n", longer.len()).as_bytes(),
            &longer,
            b"\r\n0\r\n\r\n",
        ]
        .concat();
        let moved = format!("302 X\r\nLocation: https://127.0.0.1:{}/", inside.port());
        let zipped = format!("200 OK\r\nContent-Type: {jwt}\r\nContent-Encoding: gzip");
        let gzip = b"\x1f\x8b\x08\x00";
        let crowded = format!("200 OK\r\nContent-Type: {jwt}{}", "\r\na: b".repeat(64));
        let crowded = answer(&crowded, b"");
        for (answered, kind, read) in [
            (answer(&moved, b""), RequestObject, Err(Status(302))),
            (answer("404 X", b""), RequestObject, Err(Status(404))),
            (typed("text/html", b"a.b.c"), RequestObject, Err(MediaType)),
            (
                answer("200 OK\r\nContent-Length: 1", b"a"),
                RequestObject,
                Err(MediaType),
            ),
            (
                typed("application/json", b"{}"),
                RequestObject,
                Err(MediaType),
            ),
            (
                typed("Application/JWT; q=1", b"a"),
                RequestObject,
                Ok(b"a".to_vec()),
            ),
            (
                typed("application/jwk-set+json", b"{}"),
                KeySet,
                Ok(b"{}".to_vec()),
            ),
            (typed(jwt, &longest), RequestObject, Ok(longest.clone())),
            (typed(jwt, &longer), RequestObject, Err(TooLong)),
            (answer(&chunk, &chunked), RequestObject, Err(TooLong)),
            (answer(&zipped, gzip), RequestObject, Ok(gzip.to_vec())),
            (crowded, RequestObject, Err(Call(CallFailure::Protocol))),
        ] {
            let told: String = String::from_utf8_lossy(&answered)
                .chars()
                .take(60)
                .collect();
            assert_eq!(read_answered(answered, kind).await, read, "{told}");
        }
        assert_eq!(connected.load(Ordering::SeqCst), 0, "no redirection");
    }

    #[tokio::test]
    async fn a_document_that_keeps_coming_is_given_up_at_the_end_of_its_time() {
        let (address, _) = start_receiver(|mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/jwt\r\nContent-Length: 1000\r\n\r\n",
            );
            while end.say(b"a").is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        let reader = read_from(address, Duration::from_millis(600));
        let started = Instant::now();

        let read = reader
            .read_document(ask(URL, DocumentKind::RequestObject, false))
            .await;

        assert_eq!(read, Err(DocumentFailure::Call(CallFailure::TimedOut)));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_read_its_caller_left_holds_its_place_until_its_thread_is_done() {
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let (address, _) = start_receiver(move |mut end: VeiledEnd| {
            end.hear_request();
            let _ = released.lock().expect("the release").recv();
        });
        let reader = read_from(address, Duration::from_secs(20));
        let read = reader.read_document(ask(URL, DocumentKind::KeySet, false));

        let left = tokio::time::timeout(Duration::from_millis(200), read).await;

        assert!(left.is_err(), "still reading");
        let held = reader.places.held.lock().expect("the places").0;
        assert_eq!(held, 1, "held by the thread that reads");
        drop(release);
    }

    #[tokio::test]
    async fn a_client_that_registered_itself_is_read_on_the_public_network_alone() {
        let (address, connected) = start_receiver(drop);
        let reader = read_from(address, Duration::from_secs(20));

        let read = reader
            .read_document(ask(URL, DocumentKind::KeySet, true))
            .await;

        assert_eq!(
            read,
            Err(DocumentFailure::Call(CallFailure::AddressRefused))
        );
        assert_eq!(connected.load(Ordering::SeqCst), 0);
    }

    fn place_reads(most: usize, most_of_a_tenant: usize) -> Arc<Places> {
        Arc::new(Places {
            held: Mutex::default(),
            most,
            most_of_a_tenant,
        })
    }

    #[test]
    fn a_node_reads_thirty_two_documents_at_once_and_a_tenant_sixteen_of_them() {
        let places = place_reads(MOST_READS, MOST_READS_OF_A_TENANT);
        let tenant = |number| TenantId::from_uuid(Uuid::from_u128(number));
        let mut held: Vec<_> = (0..MOST_READS_OF_A_TENANT)
            .map(|_| places.take(tenant(1)).expect("a place"))
            .collect();
        assert!(places.take(tenant(1)).is_none(), "its share is full");
        held.extend(
            (0..MOST_READS - MOST_READS_OF_A_TENANT)
                .map(|_| places.take(tenant(2)).expect("a place")),
        );
        assert!(places.take(tenant(3)).is_none(), "the node is full");
        let counted = places.held.lock().expect("the places").1.len();
        assert_eq!(counted, 2, "a tenant turned away is not counted");
        held.pop();
        assert!(
            places.take(tenant(3)).is_some(),
            "a place given back is free"
        );
    }

    #[test]
    fn a_node_reads_four_documents_of_registrations_at_once_and_a_tenant_one() {
        let reader = |most, of_a_tenant| place_reads(most, of_a_tenant);
        let places = reader(MOST_REGISTRATION_READS, MOST_REGISTRATION_READS_OF_A_TENANT);
        let tenant = |number| TenantId::from_uuid(Uuid::from_u128(number));
        let held: Vec<_> = (1..=4)
            .map(|number| places.take(tenant(number)).expect("a place"))
            .collect();
        assert!(places.take(tenant(5)).is_none(), "the node is full");
        drop(held);
        let first = places.take(tenant(1)).expect("a place");
        assert!(places.take(tenant(1)).is_none(), "its share is full");
        drop(first);
    }
}

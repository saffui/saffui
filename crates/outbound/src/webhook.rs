//! Webhooks, posted over HTTP/1.1 to whoever their URL names, once it proved
//! who it is. A call is a link of its own, judged and secured before anything
//! is written: no proxy of the environment has a part in it, no redirection is
//! followed, nothing is kept for the next one, and nothing of the body of an
//! answer is read. Names are asked two at a time by a realm and eight by a
//! tenant, past their calls or not.

use std::fmt;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use saffui_core::ports::delivery::{CallFailure, WebhookAnswer, WebhookCaller, WebhookRequest};
use saffui_core::ports::transport::SecureStream;
use saffui_core::secret::Secret;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::http::header::{CONNECTION, RETRY_AFTER};
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
};
use ureq::{Agent, Error};

use crate::egress::{Egress, judge_link};
use crate::link::Waits;
use crate::lookup::Crowd;

/// How long a call may take, from its name to the head of its answer: its
/// resolution, its connection, its handshake and its answer, taken together.
pub const CALL_PATIENCE: Duration = Duration::from_secs(15);

/// The longest head of an answer, and the most headers it holds.
const MOST_HEAD_BYTES: usize = 16 * 1024;
pub(crate) const MOST_HEADERS: usize = 64;

/// What is read of an answer at once: more than its head may be, so that one
/// that is too long is told.
const INPUT_BYTES: usize = 2 * MOST_HEAD_BYTES;
const OUTPUT_BYTES: usize = 16 * 1024;

/// Posts to webhooks by HTTPS.
pub struct HttpsCaller {
    egress: Arc<Egress>,
    patience: Duration,
}

impl HttpsCaller {
    /// A caller that goes out by `egress`, which others may share.
    #[must_use]
    pub fn new(egress: Arc<Egress>) -> Self {
        Self {
            egress,
            patience: CALL_PATIENCE,
        }
    }
}

/// Tells the thread that makes a call that nobody waits for it any more, when
/// the one that did goes.
struct Waiting(Arc<AtomicBool>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[async_trait]
impl WebhookCaller for HttpsCaller {
    fn budget(&self) -> Duration {
        self.patience
    }

    async fn post_webhook(&self, request: WebhookRequest) -> Result<WebhookAnswer, CallFailure> {
        let egress = Arc::clone(&self.egress);
        let crowds = self.egress.list_crowds(request.tenant, request.realm);
        call_on_a_thread(self.patience, move |waits| {
            post_request(
                &egress,
                &request.url,
                &request.headers,
                &request.body,
                waits,
                false,
                &crowds,
            )
        })
        .await
    }
}

/// Runs a call on a blocking thread, each of its waits bounded `patience`
/// from now: a thread that is waited for is a part of it. The thread is told
/// once nobody waits for it any more.
pub(crate) async fn call_on_a_thread<T, E>(
    patience: Duration,
    call: impl FnOnce(&Waits) -> Result<T, E> + Send + 'static,
) -> Result<T, E>
where
    T: Send + 'static,
    E: From<CallFailure> + Send + 'static,
{
    let dropped = Arc::new(AtomicBool::new(false));
    let waiting = Waiting(Arc::clone(&dropped));
    let deadline = Instant::now() + patience;
    let called = tokio::task::spawn_blocking(move || call(&Waits { deadline, dropped })).await;
    drop(waiting);
    called.unwrap_or_else(|_| Err(CallFailure::Abandoned.into()))
}

/// Posts `headers` and `body` to where `url` leads, once it is judged, on
/// the public network alone when `public_only` says so, its name asked as
/// one of `crowds`, and the other end proved who it is.
pub(crate) fn post_request(
    egress: &Egress,
    url: &Secret,
    headers: &[(&'static str, String)],
    body: &[u8],
    waits: &Waits,
    public_only: bool,
    crowds: &[Crowd],
) -> Result<WebhookAnswer, CallFailure> {
    let url = std::str::from_utf8(url.expose()).map_err(|_| CallFailure::Unreadable)?;
    let (stream, address) = egress.open(url, waits, public_only, crowds)?;
    exchange(stream, address, url, headers, body, waits).map_err(|error| judge_error(&error))
}

/// Sends a request over a link that is ready, and reads the head of its answer.
fn exchange(
    stream: Box<dyn SecureStream>,
    address: SocketAddr,
    url: &str,
    headers: &[(&'static str, String)],
    body: &[u8],
    waits: &Waits,
) -> Result<WebhookAnswer, Error> {
    let agent = make_agent(stream, address, waits);
    let mut post = agent.post(url).header(CONNECTION, "close");
    for (name, value) in headers {
        post = post.header(*name, value);
    }
    let answer = post.send(body)?;
    let headers = answer.headers();
    if headers.len() > MOST_HEADERS {
        return Err(Error::LargeResponseHeader(headers.len(), MOST_HEADERS));
    }
    let retry_after = headers
        .get(RETRY_AFTER)
        .and_then(|asked| asked.to_str().ok());
    Ok(WebhookAnswer {
        status: answer.status().as_u16(),
        retry_after: retry_after.map(str::to_owned),
    })
}

/// An agent that makes its one call over a link that is ready, and over no
/// other: no proxy, no redirection followed, nothing said that the request
/// does not, nothing decompressed, every wait one of `waits`.
pub(crate) fn make_agent(
    stream: Box<dyn SecureStream>,
    address: SocketAddr,
    waits: &Waits,
) -> Agent {
    let transport = SecuredTransport {
        stream: Mutex::new(stream),
        buffers: LazyBuffers::new(INPUT_BYTES, OUTPUT_BYTES),
        waits: waits.clone(),
    };
    let left = waits.deadline.saturating_duration_since(Instant::now());
    let config = Config::builder()
        // Not those of the environment, which are the default.
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .https_only(true)
        .max_idle_connections(0)
        .max_idle_connections_per_host(0)
        .max_response_header_size(MOST_HEAD_BYTES)
        .timeout_global(Some(left))
        // Nothing is said that the request does not.
        .user_agent("")
        .accept("")
        .accept_encoding("")
        .build();
    let ready = ReadyTransport(Mutex::new(Some(transport)));
    Agent::with_parts(config, ready, JudgedAddress(address))
}

/// Why nothing was answered. Nothing of what was read is kept.
pub(crate) fn judge_error(error: &Error) -> CallFailure {
    match error {
        Error::Io(error) => judge_link(error),
        Error::Timeout(_) => judge_link(&io::ErrorKind::TimedOut.into()),
        _ => CallFailure::Protocol,
    }
}

/// The address that was judged, and nothing else: the name is resolved once.
#[derive(Debug)]
struct JudgedAddress(SocketAddr);

impl Resolver for JudgedAddress {
    fn resolve(
        &self,
        _uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let mut addresses = self.empty();
        addresses.push(self.0);
        Ok(addresses)
    }
}

/// The link that was opened, taken once: no other is.
struct ReadyTransport(Mutex<Option<SecuredTransport>>);

impl fmt::Debug for ReadyTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReadyTransport(..)")
    }
}

impl Connector<()> for ReadyTransport {
    type Out = SecuredTransport;

    fn connect(
        &self,
        _details: &ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<SecuredTransport>, Error> {
        Ok(self.0.lock().unwrap_or_else(PoisonError::into_inner).take())
    }
}

/// A link the other end proved itself over, which bounds its own waits.
struct SecuredTransport {
    /// Behind a lock it never waits for: a transport is shared between threads
    /// as far as its type goes, and a stream is not.
    stream: Mutex<Box<dyn SecureStream>>,
    buffers: LazyBuffers,
    waits: Waits,
}

impl fmt::Debug for SecuredTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecuredTransport(..)")
    }
}

impl Transport for SecuredTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, _timeout: NextTimeout) -> Result<(), Error> {
        let stream = self
            .stream
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        stream.bound_waits(self.waits.deadline);
        let output = self.buffers.output().get(..amount).unwrap_or_default();
        stream.write_all(output)?;
        stream.flush()?;
        Ok(())
    }

    fn await_input(&mut self, _timeout: NextTimeout) -> Result<bool, Error> {
        let stream = self
            .stream
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        stream.bound_waits(self.waits.deadline);
        let read = stream.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(read);
        Ok(read > 0)
    }

    /// It is never kept for another call.
    fn is_open(&mut self) -> bool {
        false
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use saffui_core::app::App;
    use saffui_core::authz::admin::authorize_admin_call;
    use saffui_core::authz::capability::Capability;
    use saffui_core::egress::judge_address;
    use saffui_core::events::webhooks::deliver::{Courier, Looked, Tally, Turn};
    use saffui_core::events::webhooks::manage::create_webhook;
    use saffui_core::events::webhooks::target::Destination;
    use saffui_core::events::webhooks::turns::Lane;
    use saffui_core::ports::delivery::{
        CallFailure, CrowdKind, WebhookAnswer, WebhookCaller, WebhookRequest,
    };
    use saffui_core::ports::transport::ServerName;
    use saffui_core::secret::Secret;
    use saffui_core::tenancy::{RealmId, RealmScope, TenantId};
    use saffui_core::testkit::fixtures::{create_administrator, create_person, create_realm};
    use saffui_core::testkit::memory::MemoryStorage;
    use ureq::http::Uri;
    use uuid::Uuid;

    use super::{CALL_PATIENCE, HttpsCaller};
    use crate::egress::{Egress, EgressTransports, open_ranges};
    use crate::testing::{Veil, VeiledEnd, start_receiver};

    const BODY: &str = r#"{"specversion":"1.0"}"#;

    /// A caller whose names all lead to `address`.
    fn call_to(address: SocketAddr, patience: Duration) -> HttpsCaller {
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let lookup = move |_: &str, _| Ok(vec![address]);
        let ranges = open_ranges(&["127.0.0.0/8"]);
        let egress = Egress::for_a_test(ranges, lookup, transports, judge_address);
        HttpsCaller {
            patience,
            ..HttpsCaller::new(Arc::new(egress))
        }
    }

    fn write_request(url: &str) -> WebhookRequest {
        write_request_of(url, number(1, 2))
    }

    /// The tenant and the realm these numbers name.
    fn number(tenant: u128, realm: u128) -> (TenantId, RealmId) {
        let (tenant, realm) = (Uuid::from_u128(tenant), Uuid::from_u128(realm));
        (TenantId::from_uuid(tenant), RealmId::from_uuid(realm))
    }

    /// A request to `url` of a webhook of that tenant and realm.
    fn write_request_of(url: &str, (tenant, realm): (TenantId, RealmId)) -> WebhookRequest {
        WebhookRequest {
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
            body: BODY.as_bytes().to_vec(),
            tenant,
            realm,
        }
    }

    const URL: &str = "https://hooks.saffui.github.io:8443/in?key=T0KEN";
    const PATIENT: Duration = Duration::from_secs(20);

    async fn post(address: SocketAddr, url: &str) -> Result<WebhookAnswer, CallFailure> {
        let caller = call_to(address, PATIENT);
        caller.post_webhook(write_request(url)).await
    }

    /// What comes of a receiver that says `answer` once it heard a request.
    async fn post_to(answer: impl Into<Vec<u8>>) -> Result<WebhookAnswer, CallFailure> {
        let answer = answer.into();
        let (address, _) = start_receiver(move |mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(&answer);
        });
        post(address, URL).await
    }

    fn answered(status: u16, retry_after: Option<&str>) -> WebhookAnswer {
        WebhookAnswer {
            status,
            retry_after: retry_after.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn a_request_is_posted_with_its_headers_those_of_the_protocol_and_no_other() {
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end| {
            let heard = end.hear_request();
            let _ = end.say(b"HTTP/1.1 204 No Content\r\n\r\n");
            let _ = tell.lock().expect("who waits").send(heard);
        });
        for (url, target, host) in [
            (URL, "/in?key=T0KEN", "hooks.saffui.github.io:8443"),
            (
                "https://HOOKS.saffui.github.io:443/%2Fa/?",
                "/%2Fa/?",
                "HOOKS.saffui.github.io",
            ),
            (
                "https://hooks.saffui.github.io",
                "/",
                "hooks.saffui.github.io",
            ),
        ] {
            assert_eq!(post(address, url).await, Ok(answered(204, None)), "{url}");

            let heard = told.recv_timeout(PATIENT).expect("a request");
            let (said, body) = heard.split_once("\r\n\r\n").expect("a head");
            assert_eq!(body, BODY, "the bytes that were signed");
            let mut lines = said.lines();
            assert_eq!(lines.next(), Some(&*format!("POST {target} HTTP/1.1")));
            let mut said: Vec<&str> = lines.collect();
            said.sort_unstable();
            let host = format!("host: {host}");
            let mut expected = vec![
                "connection: close",
                "content-length: 21",
                "content-type: application/cloudevents+json; charset=utf-8",
                "user-agent: saffui",
                "webhook-id: 0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69",
                "webhook-signature: v1,c2lnbmF0dXJl",
                "webhook-timestamp: 1767268800",
                &host,
            ];
            expected.sort_unstable();
            assert_eq!(said, expected);
        }
    }

    #[tokio::test]
    async fn the_status_of_an_answer_is_told_whatever_it_is_with_the_delay_it_asks_for() {
        for status in [
            101, 200, 201, 202, 204, 301, 304, 400, 404, 410, 429, 500, 503, 999,
        ] {
            let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n");
            assert_eq!(
                post_to(answer).await,
                Ok(answered(status, None)),
                "{status}"
            );
        }
        for (asked, told) in [
            ("Retry-After: 120", Some("120")),
            ("retry-after:   soon  ", Some("soon")),
            (
                "RETRY-AFTER: Sun, 06 Nov 1994 08:49:37 GMT",
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
            ),
            ("Retry-After: \u{e9}", None),
            ("X-Retry-After: 5", None),
        ] {
            let answer = format!("HTTP/1.1 429 X\r\n{asked}\r\nContent-Length: 0\r\n\r\n");
            assert_eq!(post_to(answer).await, Ok(answered(429, told)), "{asked}");
        }
        // Whatever its body is sent by, or whether it ends.
        for rest in [
            "Content-Length: 2\r\n\r\nok",
            "Content-Length: 2\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            "\r\nuntil the end",
        ] {
            let answer = format!("HTTP/1.1 200 OK\r\n{rest}");
            assert_eq!(post_to(answer).await, Ok(answered(200, None)), "{rest:?}");
        }
        let old = post_to("HTTP/1.0 200 OK\r\n\r\n").await;
        assert_eq!(old, Ok(answered(200, None)));
    }

    #[tokio::test]
    async fn what_is_no_answer_of_http_is_one_of_nobody() {
        for answer in [
            "hello\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 099 X\r\n\r\n",
            "HTTP/1.1 20 X\r\n\r\n",
            "HTTP/1.1 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno header\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        ] {
            let failed = post_to(answer).await;
            assert_eq!(failed, Err(CallFailure::Protocol), "{answer:?}");
        }
        for cut in ["", "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 OK\r\nA: b\r\n"] {
            let failed = post_to(cut).await;
            let cut_short = CallFailure::Link(ErrorKind::UnexpectedEof);
            assert_eq!(failed, Err(cut_short), "{cut:?}");
        }
    }

    /// No part of the head is kept past these, and nothing past the head.
    #[tokio::test]
    async fn the_head_of_an_answer_is_sixteen_kibibytes_and_sixty_four_headers_at_most() {
        let of_headers = |count: usize| {
            let headers = "a: b\r\n".repeat(count);
            format!("HTTP/1.1 200 OK\r\n{headers}\r\n")
        };
        assert_eq!(post_to(of_headers(64)).await, Ok(answered(200, None)));
        for count in [65, 100, 128, 129, 1_000] {
            let failed = post_to(of_headers(count)).await;
            assert_eq!(failed, Err(CallFailure::Protocol), "{count}");
        }
        let of_bytes = |bytes: usize| {
            let frame = "HTTP/1.1 200 OK\r\na: \r\n\r\n".len();
            let value = "b".repeat(bytes - frame);
            format!("HTTP/1.1 200 OK\r\na: {value}\r\n\r\n")
        };
        assert_eq!(post_to(of_bytes(16_384)).await, Ok(answered(200, None)));
        for bytes in [16_385, 20_000, 100_000] {
            let failed = post_to(of_bytes(bytes)).await;
            assert_eq!(failed, Err(CallFailure::Protocol), "{bytes}");
        }
    }

    /// Where it would lead is a receiver that counts who connects.
    #[tokio::test]
    async fn a_redirection_is_an_answer_and_is_followed_nowhere() {
        let (inside, connected) = start_receiver(drop);
        for status in [300, 301, 302, 303, 307, 308] {
            for body in [
                "Content-Length: 0\r\n\r\n",
                "Content-Length: 5\r\n\r\nhello",
            ] {
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nLocation: https://127.0.0.1:{}/\r\n{body}",
                    inside.port()
                );
                assert_eq!(
                    post_to(answer).await,
                    Ok(answered(status, None)),
                    "{status}"
                );
            }
        }
        assert_eq!(connected.load(Ordering::SeqCst), 0);
    }

    /// Each call is a link of its own, left when it was answered.
    #[tokio::test]
    async fn a_link_serves_one_call() {
        let (address, connected) = start_receiver(|mut end| {
            end.hear_request();
            let _ =
                end.say(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n");
            end.wait_for_the_end();
        });
        let caller = call_to(address, PATIENT);
        for calls in 1..=3 {
            let posted = caller.post_webhook(write_request(URL)).await;
            assert_eq!(posted, Ok(answered(200, None)));
            assert_eq!(connected.load(Ordering::SeqCst), calls);
        }
    }

    /// An egress whose names under `held.saffui.github.io` are not answered
    /// until the returned sender is dropped; every other leads to `address`.
    fn wire_held(address: SocketAddr) -> (Arc<Egress>, mpsc::Sender<()>) {
        let (let_go, holding) = mpsc::channel::<()>();
        let holding = Mutex::new(holding);
        let lookup = move |name: &str, _| {
            if name.ends_with(".held.saffui.github.io.") {
                let _ = holding.lock().expect("the hold").recv();
            }
            Ok(vec![address])
        };
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let egress = Egress::for_a_test(
            open_ranges(&["127.0.0.0/8"]),
            lookup,
            transports,
            judge_address,
        );
        (Arc::new(egress), let_go)
    }

    /// Posts by `egress` to a name nobody answers for each of these, in calls
    /// given up past a fifth of a second.
    async fn hold(egress: &Arc<Egress>, whose: impl IntoIterator<Item = (TenantId, RealmId)>) {
        let hurried = Arc::new(HttpsCaller {
            patience: Duration::from_millis(200),
            ..HttpsCaller::new(Arc::clone(egress))
        });
        let holding: Vec<_> = (whose.into_iter().enumerate())
            .map(|(at, whose)| {
                let caller = Arc::clone(&hurried);
                let url = format!("https://{at}.held.saffui.github.io/in");
                let request = write_request_of(&url, whose);
                tokio::spawn(async move { caller.post_webhook(request).await })
            })
            .collect();
        for held in holding {
            let ended = held.await.expect("a call");
            assert_eq!(ended, Err(CallFailure::TimedOut), "a name nobody answers");
        }
    }

    /// A receiver that answers 204 to whatever it hears.
    fn receive_all() -> SocketAddr {
        let (address, _) = start_receiver(|mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(b"HTTP/1.1 204 No Content\r\n\r\n");
        });
        address
    }

    /// Names nobody answers outlive their calls: two of a realm keep its
    /// webhooks waiting, eight of a tenant those of each of its realms, and
    /// the others are posted.
    #[tokio::test]
    async fn the_names_of_a_realm_are_asked_two_at_a_time_and_those_of_a_tenant_eight() {
        let (egress, let_go) = wire_held(receive_all());
        // Two names of realm 1 of tenant 100, and one of each of eight realms
        // of tenant 200.
        let of_tenant = (10..18).map(|realm| number(200, realm));
        hold(&egress, [number(100, 1); 2].into_iter().chain(of_tenant)).await;
        let caller = HttpsCaller::new(egress);
        let post =
            |tenant, realm| caller.post_webhook(write_request_of(URL, number(tenant, realm)));

        let crowded = |kind| Err(CallFailure::Crowded(kind));
        assert_eq!(post(100, 1).await, crowded(CrowdKind::Realm));
        assert_eq!(post(200, 20).await, crowded(CrowdKind::Tenant));
        let posted = Ok(answered(204, None));
        assert_eq!(post(100, 3).await, posted, "another realm of the tenant");
        assert_eq!(post(300, 1_000).await, posted, "another tenant");
        drop(let_go);
    }

    /// Opens `count` webhooks in a realm of its own, which ask for the people
    /// who are made.
    async fn open_webhooks(app: &App, realm: &str, count: usize) -> RealmScope {
        let opens = [Capability::EgressWrite, Capability::AuditRead];
        let scope = create_realm(app, realm).await;
        let token = create_administrator(app, realm, scope, "operator", &opens).await;
        let caller = authorize_admin_call(app, realm, Some(&token), Capability::EgressWrite);
        let caller = caller.await.expect("an administrator");
        for _ in 0..count {
            let kinds = ["person.created".to_owned()];
            let created = create_webhook(app, &caller, URL, &kinds).await;
            created.expect("a webhook");
        }
        scope
    }

    /// Makes a person of that name in each realm, and goes round the heads
    /// once, then sends until nothing waits.
    async fn go_round(app: &App, courier: &Courier, realms: &[RealmScope], name: &str) -> Tally {
        for scope in realms {
            create_person(app, *scope, name, "a passphrase of hers").await;
        }
        let stopping = AtomicBool::new(false);
        assert_eq!(courier.look(None).await, Ok(Looked::Round));
        for _ in 0..100 {
            if courier.send_next(Lane::Any, &stopping).await == Ok(Turn::Nothing) {
                return courier.take_tally();
            }
        }
        panic!("it never ends");
    }

    /// A realm of twenty webhooks, two names of which nobody answers past
    /// their calls, is claimed once a round, at no failure: another realm is
    /// sent to in the same round.
    #[tokio::test]
    async fn twenty_webhooks_of_a_realm_whose_names_are_held_leave_another_realm_its_rounds() {
        let (egress, let_go) = wire_held(receive_all());
        let (app, storage) = MemoryStorage::wire();
        let held = open_webhooks(&app, "acme", 20).await;
        let realms = [held, open_webhooks(&app, "globex", 1).await];
        let caller = Arc::new(HttpsCaller::new(Arc::clone(&egress)));
        let courier = Courier::new(app.clone(), storage, caller);
        let before = go_round(&app, &courier, &realms, "ada").await;

        hold(&egress, [(held.tenant(), held.realm()); 2]).await;

        let after = go_round(&app, &courier, &realms, "bob").await;
        assert_eq!(before.sent, 21, "{before:?}");
        let tally = Tally {
            sent: 1,
            crowded: 1,
            ..Tally::default()
        };
        assert_eq!(after, tally, "one claim of the realm held, and none failed");
        drop(let_go);
    }

    #[tokio::test]
    async fn a_body_of_a_gibibyte_is_not_waited_for_nor_read() {
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end| {
            end.hear_request();
            let _ = end.say(b"HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\n\r\n");
            let piece = vec![7; 1 << 16];
            let mut pieces = 0_u32;
            while pieces < 1 << 14 && end.say(&piece).is_ok() {
                pieces += 1;
            }
            let _ = tell.lock().expect("who waits").send(pieces);
        });
        let started = Instant::now();

        assert_eq!(post(address, URL).await, Ok(answered(200, None)));

        assert!(started.elapsed() < Duration::from_secs(10));
        // What the buffers of the two ends took, and no more.
        let pieces = told.recv_timeout(PATIENT).expect("a count");
        assert!(pieces < 1 << 10, "{pieces} pieces of 64 KiB");
    }

    /// The head is all a call waits for: a body that stops coming is no reason
    /// to wait.
    #[tokio::test]
    async fn a_body_that_stops_coming_is_not_waited_for() {
        let (address, _) = start_receiver(|mut end| {
            end.hear_request();
            let _ = end.say(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nten bytes!");
            end.wait_for_the_end();
        });
        let started = Instant::now();

        assert_eq!(post(address, URL).await, Ok(answered(200, None)));

        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Whatever keeps coming, the call ends when it is over: none of these is
    /// silent for as long as any wait lasts.
    #[tokio::test]
    async fn an_answer_that_never_ends_is_waited_for_no_longer_than_a_call() {
        let treats: [fn(VeiledEnd); 5] = [
            // Nothing at all.
            |mut end| {
                end.hear_request();
                end.wait_for_the_end();
            },
            // A byte of the status at a time, then of a header.
            |mut end| {
                end.hear_request();
                for byte in b"HTTP/1.1 200 OK\r\n".iter().cycle() {
                    if end.say(&[*byte]).is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            },
            |mut end| {
                end.hear_request();
                let _ = end.say(b"HTTP/1.1 200 OK\r\na: ");
                while end.say(b"b").is_ok() {
                    thread::sleep(Duration::from_millis(20));
                }
            },
            // Answers that only announce another.
            |mut end| {
                end.hear_request();
                while end
                    .say(b"HTTP/1.1 103 Early Hints\r\nlink: x\r\n\r\n")
                    .is_ok()
                {
                    thread::sleep(Duration::from_millis(20));
                }
            },
            |mut end| {
                end.hear_request();
                while end.say(b"HTTP/1.1 102 Processing\r\n\r\n").is_ok() {
                    thread::sleep(Duration::from_millis(1));
                }
            },
        ];
        for (number, treat) in treats.into_iter().enumerate() {
            let (address, _) = start_receiver(treat);
            let caller = call_to(address, Duration::from_millis(600));
            let started = Instant::now();

            let posted = caller.post_webhook(write_request(URL)).await;

            assert_eq!(posted, Err(CallFailure::TimedOut), "{number}");
            let took = started.elapsed();
            assert!(took >= Duration::from_millis(600), "{number}: {took:?}");
            assert!(took < Duration::from_secs(5), "{number}: {took:?}");
        }
    }

    #[tokio::test]
    async fn answers_that_announce_another_without_a_pause_are_read_no_longer_than_a_call() {
        let (address, _) = start_receiver(|mut end| {
            end.hear_request();
            let many = b"HTTP/1.1 103 Early Hints\r\nlink: x\r\n\r\n".repeat(1_000);
            while end.say(&many).is_ok() {}
        });
        let caller = call_to(address, Duration::from_secs(2));
        let started = Instant::now();

        let posted = caller.post_webhook(write_request(URL)).await;

        let ended = [CallFailure::Protocol, CallFailure::TimedOut].map(Err);
        assert!(ended.contains(&posted), "{posted:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        // A few of them come before an answer as any.
        let few =
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 X\r\n\r\n";
        assert_eq!(post_to(few).await, Ok(answered(204, None)));
    }

    /// Whatever the environment says, a call leaves by the link that was
    /// judged: run again in a process that has it, for it is read once.
    #[tokio::test]
    async fn no_proxy_of_the_environment_has_a_part_in_a_call() {
        const OWN: &str = "webhook::tests::no_proxy_of_the_environment_has_a_part_in_a_call";
        const PROXIED: &str = "SAFFUI_TEST_PROXIED";
        let names = ["HTTPS_PROXY", "ALL_PROXY", "HTTP_PROXY"];
        if std::env::var_os(PROXIED).is_none() {
            for name in names
                .map(str::to_owned)
                .iter()
                .chain(&names.map(str::to_lowercase))
            {
                let own = std::env::current_exe().expect("this process");
                let mut again = std::process::Command::new(own);
                for other in names {
                    again.env_remove(other).env_remove(other.to_lowercase());
                }
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
                listener.set_nonblocking(true).expect("a setting");
                let proxy = format!("http://{}", listener.local_addr().expect("an address"));
                let ran = again
                    .args([OWN, "--exact"])
                    .env(PROXIED, name)
                    .env(name, proxy)
                    .output()
                    .expect("this test, again");
                let told = String::from_utf8_lossy(&ran.stdout).into_owned();
                assert!(told.contains("1 passed"), "{name}: {told}");
                let reached = listener.accept().map(|_| ()).map_err(|error| error.kind());
                assert_eq!(reached, Err(ErrorKind::WouldBlock), "{name}");
            }
            return;
        }
        let name = std::env::var(PROXIED).expect("what is set");
        let set = ureq::Proxy::try_from_env();
        assert!(set.is_some(), "{name} is read by none: nothing is proven");
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end| {
            let heard = end.hear_request();
            let _ = end.say(b"HTTP/1.1 204 No Content\r\n\r\n");
            let _ = tell.lock().expect("who waits").send(heard);
        });

        let posted = post(address, URL).await;

        assert_eq!(posted, Ok(answered(204, None)), "{name}");
        let heard = told.recv_timeout(PATIENT).expect("a request");
        // As a server is asked, never as a proxy is.
        assert!(
            heard.starts_with("POST /in?key=T0KEN HTTP/1.1\r\n"),
            "{heard}"
        );
    }

    /// The thread of a call is left by the caller at once, and leaves the link
    /// soon after: a runtime that goes waits for neither a minute.
    #[test]
    fn a_call_nobody_waits_for_is_given_up() {
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end| {
            end.hear_request();
            end.wait_for_the_end();
            let _ = tell.lock().expect("who waits").send(());
        });
        let caller = call_to(address, Duration::from_mins(1));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let started = Instant::now();

        runtime.block_on(async {
            let posting = caller.post_webhook(write_request(URL));
            let waited = tokio::time::timeout(Duration::from_millis(300), posting).await;
            assert!(waited.is_err(), "the receiver says nothing");
        });
        drop(runtime);

        assert_eq!(told.recv_timeout(PATIENT), Ok(()));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_url_that_is_no_text_or_no_url_is_called_by_nobody() {
        let (address, connected) = start_receiver(drop);
        let caller = call_to(address, PATIENT);
        for url in [&b"\xff\xfe"[..], b"", b"http://hooks.saffui.github.io/"] {
            let request = WebhookRequest {
                url: Secret::new(url.to_vec()),
                ..write_request(URL)
            };
            let posted = caller.post_webhook(request).await;
            assert_eq!(posted, Err(CallFailure::Unreadable));
        }
        assert_eq!(connected.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_budget_of_a_caller_is_what_a_call_may_take() {
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let lookup = |_: &str, _| Ok(Vec::new());
        let egress = Egress::for_a_test(open_ranges(&[]), lookup, transports, judge_address);
        let caller = HttpsCaller::new(Arc::new(egress));
        assert_eq!(caller.budget(), Duration::from_secs(15));
        assert_eq!(caller.budget(), CALL_PATIENCE);
    }

    /// What judged a URL and what posts to it are two readers: the host, the
    /// port, the path and the query are the same to both, in all that the
    /// first takes.
    #[test]
    fn the_library_that_calls_reads_a_url_as_the_rule_that_judged_it() {
        let mut compared = 0;
        let mut compare = |url: &str| {
            let Some(destination) = Destination::parse(url) else {
                return;
            };
            let uri: Uri = url
                .parse()
                .unwrap_or_else(|_| panic!("{url} is one to one alone"));
            let host = uri.host().expect("a host");
            let read = match &destination.host {
                ServerName::Name(name) => name.as_str() == host,
                ServerName::Address(address) => {
                    let inside = host.trim_start_matches('[').trim_end_matches(']');
                    inside.parse() == Ok(*address)
                }
            };
            assert!(read, "{url}: {host}");
            assert_eq!(uri.port_u16().unwrap_or(443), destination.port, "{url}");
            assert_eq!(uri.scheme_str(), Some("https"), "{url}");
            let rest = &url["https://".len()..];
            let written = rest.find('/').map_or("/", |start| &rest[start..]);
            let said = uri
                .path_and_query()
                .map(ureq::http::uri::PathAndQuery::as_str);
            assert_eq!(said, Some(written), "{url}");
            compared += 1;
        };
        for code in 0..=255_u8 {
            let byte = char::from(code);
            for url in [
                format!("https://a.b/{byte}"),
                format!("https://a.b/x?{byte}"),
                format!("https://a{byte}b.c/"),
                format!("https://a.b:{byte}/"),
                format!("https://a.b/%4{byte}"),
                format!("https://a.b{byte}"),
            ] {
                compare(&url);
            }
        }
        let mut seed = 7_u64;
        let mut draw = |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).expect("31 bits") % below
        };
        let hosts = [
            "a.b",
            "A.B",
            "xn--a.b",
            "8.8.8.8",
            "[::1]",
            "[2A00:1450:0:0::1]",
            "localhost",
        ];
        let pieces: Vec<&str> = "a Z 0 - . _ ~ ! $ & ' ( ) * + , ; = : @ / ? %41 %2F %25 %00"
            .split(' ')
            .collect();
        for _ in 0..20_000 {
            let mut url = format!("https://{}", hosts[draw(hosts.len())]);
            match draw(3) {
                0 => {}
                1 => url.push_str(":443"),
                _ => url = format!("{url}:{}", 1 + draw(65_535)),
            }
            if draw(5) > 0 {
                url.push('/');
                for _ in 0..draw(12) {
                    url.push_str(pieces[draw(pieces.len())]);
                }
            }
            compare(&url);
        }
        compare(&format!("https://a.b/{}", "x".repeat(1_988)));
        assert!(compared > 10_000, "{compared} URLs: it reads nothing");
    }
}

//! Logout tokens, posted to the clients a session served as webhooks are: each
//! call judged where it leads, on the public network alone for a client that
//! registered itself, secured, and given ten seconds for everything, its
//! resolution included. Nothing of an answer is read but its status. A node
//! asks the names of logout notices on each of its lanes apart, and on the
//! lane of any client those of clients that registered themselves apart from
//! the others: on places of their own, one for each sender and as many more
//! as a tenant may hold, so that whatever the names of one tenant hold, each
//! sender has a place. On each, a tenant asks eight names at once, and a realm
//! one for each sender of its lane, two at least.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use saffui_core::events::webhooks::turns::Lane;
use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};

use crate::egress::Egress;
use crate::lookup::{MOST_LOOKUPS_OF_A_REALM, MOST_LOOKUPS_OF_A_TENANT};
use crate::webhook::{call_on_a_thread, post_request};

/// How long a call may take, from its name to the head of its answer: a
/// notice is claimed only while that much is left of its token.
pub const LOGOUT_CALL_PATIENCE: Duration = Duration::from_secs(10);

/// Posts logout tokens by HTTPS.
pub struct HttpsLogoutCaller {
    /// Of the senders of any client, of the same for clients that registered
    /// themselves, and of the quick one.
    any: Arc<Egress>,
    self_registered: Arc<Egress>,
    quick: Arc<Egress>,
    patience: Duration,
}

impl HttpsLogoutCaller {
    /// A caller of the senders of `lanes` that goes out as `egress` does,
    /// each lane asking its names on places of its own, apart from the
    /// webhooks: one for each of its senders, and those a tenant may hold. A
    /// realm asks one name at once for each sender of the lane, two at least.
    #[must_use]
    pub fn for_lanes(egress: &Egress, lanes: &[Lane]) -> Self {
        let apart = |wanted: Lane| {
            let senders = lanes.iter().filter(|lane| **lane == wanted).count();
            let places = senders + MOST_LOOKUPS_OF_A_TENANT;
            Arc::new(egress.apart(places, senders.max(MOST_LOOKUPS_OF_A_REALM)))
        };
        Self {
            any: apart(Lane::Any),
            self_registered: apart(Lane::Any),
            quick: apart(Lane::Quick),
            patience: LOGOUT_CALL_PATIENCE,
        }
    }
}

#[async_trait]
impl LogoutCaller for HttpsLogoutCaller {
    fn budget(&self) -> Duration {
        self.patience
    }

    async fn post_logout(&self, request: LogoutRequest) -> Result<u16, CallFailure> {
        let egress = Arc::clone(match request.lane {
            Lane::Any if request.public_only => &self.self_registered,
            Lane::Any => &self.any,
            Lane::Quick => &self.quick,
        });
        let crowds = egress.list_crowds(request.tenant, request.realm);
        let answered = call_on_a_thread(self.patience, move |waits| {
            post_request(
                &egress,
                &request.url,
                &request.headers,
                &request.body,
                waits,
                request.public_only,
                &crowds,
            )
        })
        .await?;
        Ok(answered.status)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    use saffui_core::app::App;
    use saffui_core::egress::judge_address;
    use saffui_core::events::NoticeSource;
    use saffui_core::events::backchannel::enqueue::enqueue_logout_notices;
    use saffui_core::events::backchannel::pace::NoticePaces;
    use saffui_core::events::backchannel::send::{
        NoticePassEnd, NoticeReport, NoticeSender, run_notice_pass,
    };
    use saffui_core::events::backchannel::{LogoutNotice, NoticeLane};
    use saffui_core::events::relay::{Parts, PassBounds};
    use saffui_core::events::webhooks::turns::Lane;
    use saffui_core::ports::delivery::{CallFailure, CrowdKind, LogoutCaller, LogoutRequest};
    use saffui_core::secret::Secret;
    use saffui_core::tenancy::{RealmId, RealmScope, TenantId};
    use saffui_core::testkit::fixtures::create_realm;
    use saffui_core::testkit::memory::MemoryStorage;
    use tokio::task::JoinHandle;
    use uuid::Uuid;

    use super::{HttpsLogoutCaller, LOGOUT_CALL_PATIENCE};
    use crate::egress::{Egress, EgressTransports, open_ranges};
    use crate::testing::{Veil, VeiledEnd, start_receiver};

    const URL: &str = "https://rp.saffui.github.io:8443/backchannel?token=T0KEN";

    /// The senders of a node: three of any client, one of the quick ones.
    const LANES: [Lane; 4] = [Lane::Any, Lane::Any, Lane::Any, Lane::Quick];

    /// A caller whose names all lead to `address`.
    fn call_to(address: SocketAddr) -> HttpsLogoutCaller {
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let lookup = move |_: &str, _| Ok(vec![address]);
        let ranges = open_ranges(&["127.0.0.0/8"]);
        let egress = Egress::for_a_test(ranges, lookup, transports, judge_address);
        HttpsLogoutCaller::for_lanes(&egress, &LANES)
    }

    /// The tenant and the realm these numbers name.
    fn number(tenant: u128, realm: u128) -> (TenantId, RealmId) {
        let (tenant, realm) = (Uuid::from_u128(tenant), Uuid::from_u128(realm));
        (TenantId::from_uuid(tenant), RealmId::from_uuid(realm))
    }

    fn write_request() -> LogoutRequest {
        let (tenant, realm) = number(1, 2);
        LogoutRequest {
            url: Secret::new(URL.as_bytes().to_vec()),
            headers: [
                ("content-type", "application/x-www-form-urlencoded"),
                ("user-agent", "saffui"),
            ]
            .map(|(name, value)| (name, value.to_owned())),
            body: b"logout_token=a.b.c".to_vec(),
            public_only: false,
            lane: Lane::Any,
            tenant,
            realm,
        }
    }

    /// A client that registered itself: what the operator opened is closed to
    /// it, whatever its name leads to.
    #[tokio::test]
    async fn a_request_for_the_public_network_alone_is_refused_an_opened_range_and_posts_nothing() {
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end: VeiledEnd| {
            let heard = end.hear_request();
            let _ = end.say(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = tell.lock().expect("who waits").send(heard);
        });
        let caller = call_to(address);

        for url in [URL, "https://127.0.0.1:8443/backchannel"] {
            let request = LogoutRequest {
                url: Secret::new(url.as_bytes().to_vec()),
                public_only: true,
                ..write_request()
            };
            let answered = caller.post_logout(request).await;
            assert_eq!(answered, Err(CallFailure::AddressRefused), "{url}");
        }

        assert!(
            told.recv_timeout(Duration::from_millis(300)).is_err(),
            "nothing reached the receiver"
        );
        assert_eq!(
            caller.post_logout(write_request()).await,
            Ok(200),
            "opened to the others"
        );
    }

    /// Holds `count` places of `caller` with calls of the senders of any
    /// client to names under `held`, which are not answered until they are
    /// let go: each of a tenant of its own.
    fn hold_places(
        caller: &Arc<HttpsLogoutCaller>,
        held: &str,
        count: u128,
    ) -> Vec<JoinHandle<()>> {
        (0..count)
            .map(|at| {
                let url = format!("https://{at}.{held}/out");
                post_apart(caller, write_request_to(&url, number(100 + at, 100 + at)))
            })
            .collect()
    }

    /// Names that are never answered hold the places of the logout calls, and
    /// those alone: the webhooks of the node ask theirs, and the other way.
    /// The senders of any client have eleven: one for each of the three, and
    /// the eight a tenant may hold.
    #[tokio::test]
    async fn the_logout_calls_ask_names_on_places_of_their_own() {
        let (address, _) = start_receiver(|mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let (let_notices_go, notices_held) = mpsc::channel::<()>();
        let (let_webhooks_go, webhooks_held) = mpsc::channel::<()>();
        let held = Mutex::new((notices_held, webhooks_held));
        let lookup = move |name: &str, _| {
            if name.ends_with(".notices.saffui.github.io.") {
                let _ = held.lock().expect("the holds").0.recv();
            } else if name.ends_with(".webhooks.saffui.github.io.") {
                let _ = held.lock().expect("the holds").1.recv();
            }
            Ok(vec![address])
        };
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let ranges = open_ranges(&["127.0.0.0/8"]);
        let webhooks = Egress::for_a_test(ranges, lookup, transports, judge_address);
        let notices = Arc::new(HttpsLogoutCaller::for_lanes(&webhooks, &LANES));
        // Sixteen places, as the webhooks have.
        let webhooks = Arc::new(HttpsLogoutCaller::for_lanes(&webhooks, &[Lane::Any; 8]));
        let settle = || tokio::time::sleep(Duration::from_millis(300));

        let mut holding = hold_places(&notices, "notices.saffui.github.io", 10);
        settle().await;
        let answered = notices.post_logout(write_request()).await;
        assert_eq!(answered, Ok(200), "an eleventh place");
        holding.extend(hold_places(&notices, "more.notices.saffui.github.io", 1));
        settle().await;
        assert_eq!(
            notices.post_logout(write_request()).await,
            Err(CallFailure::Busy),
            "eleven places, all held"
        );
        assert_eq!(
            webhooks.post_logout(write_request()).await,
            Ok(200),
            "those of the webhooks are free"
        );
        drop(let_notices_go);
        for held in holding {
            let _ = held.await;
        }

        let holding = hold_places(&webhooks, "webhooks.saffui.github.io", 16);
        settle().await;
        assert_eq!(
            webhooks.post_logout(write_request()).await,
            Err(CallFailure::Busy),
            "sixteen, all held"
        );
        assert_eq!(
            notices.post_logout(write_request()).await,
            Ok(200),
            "those of the logout calls are free"
        );
        drop(let_webhooks_go);
        for held in holding {
            let _ = held.await;
        }
    }

    /// A caller as a node wires it, whose names under `held` are not
    /// answered until the returned sender is dropped.
    fn wire_held(held: &'static str) -> (Arc<HttpsLogoutCaller>, mpsc::Sender<()>) {
        let (address, _) = start_receiver(|mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let (let_go, holding) = mpsc::channel::<()>();
        let holding = Mutex::new(holding);
        let lookup = move |name: &str, _| {
            if name.ends_with(held) {
                let _ = holding.lock().expect("the hold").recv();
            }
            Ok(vec![address])
        };
        let transports = EgressTransports {
            public: Arc::new(Veil::default()),
            opened: Arc::new(Veil::default()),
        };
        let ranges = open_ranges(&["127.0.0.0/8"]);
        let egress = Egress::for_a_test(ranges, lookup, transports, judge_address);
        (
            Arc::new(HttpsLogoutCaller::for_lanes(&egress, &LANES)),
            let_go,
        )
    }

    /// A caller on the places and crowds of `caller`, whose calls are given
    /// up past a fifth of a second.
    fn hurry(caller: &HttpsLogoutCaller) -> Arc<HttpsLogoutCaller> {
        Arc::new(HttpsLogoutCaller {
            any: Arc::clone(&caller.any),
            self_registered: Arc::clone(&caller.self_registered),
            quick: Arc::clone(&caller.quick),
            patience: Duration::from_millis(200),
        })
    }

    /// Posts to `url` by `caller`, in a task of its own.
    fn post_apart(caller: &Arc<HttpsLogoutCaller>, request: LogoutRequest) -> JoinHandle<()> {
        let caller = Arc::clone(caller);
        tokio::spawn(async move {
            let _ = caller.post_logout(request).await;
        })
    }

    /// A request to `url` of a client of that tenant and realm. The receiver
    /// of these tests is of a range the operator opened.
    fn write_request_to(url: &str, (tenant, realm): (TenantId, RealmId)) -> LogoutRequest {
        LogoutRequest {
            url: Secret::new(url.as_bytes().to_vec()),
            tenant,
            realm,
            ..write_request()
        }
    }

    /// Posts on `lane` to a name under `tag` nobody answers for each of these,
    /// of clients that registered themselves when `public_only` says so, in
    /// calls given up past a fifth of a second.
    async fn hold(
        caller: &HttpsLogoutCaller,
        (lane, public_only): (Lane, bool),
        tag: &str,
        whose: impl IntoIterator<Item = (TenantId, RealmId)>,
    ) {
        let hurried = hurry(caller);
        let holding: Vec<_> = (whose.into_iter().enumerate())
            .map(|(at, whose)| {
                let url = format!("https://{at}.{tag}.held.saffui.github.io/out");
                let request = LogoutRequest {
                    lane,
                    public_only,
                    ..write_request_to(&url, whose)
                };
                let caller = Arc::clone(&hurried);
                tokio::spawn(async move { caller.post_logout(request).await })
            })
            .collect();
        for held in holding {
            let ended = held.await.expect("a call");
            assert_eq!(ended, Err(CallFailure::TimedOut), "a name nobody answers");
        }
    }

    /// Names nobody answers outlive their calls, of clients an administrator
    /// made as of any: one for each sender of a lane keep the notices of their
    /// realm waiting on it, eight of a tenant those of each of its realms, and
    /// each lane leaves a place to the others.
    #[tokio::test]
    async fn the_names_of_a_realm_are_asked_one_for_each_sender_and_those_of_a_tenant_eight() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        // Three names of realm 1 of tenant 100 on the lane of any client, and
        // one of each of eight realms of tenant 200 on the quick one.
        hold(&caller, (Lane::Any, false), "realm", [number(100, 1); 3]).await;
        let tenant = (10..18).map(|realm| number(200, realm));
        hold(&caller, (Lane::Quick, false), "quick", tenant).await;
        let post = |lane, tenant, realm| {
            let request = LogoutRequest {
                lane,
                ..write_request_to(URL, number(tenant, realm))
            };
            caller.post_logout(request)
        };

        let crowded = |kind| Err(CallFailure::Crowded(kind));
        assert_eq!(post(Lane::Any, 100, 1).await, crowded(CrowdKind::Realm));
        assert_eq!(post(Lane::Quick, 200, 20).await, crowded(CrowdKind::Tenant));
        assert_eq!(post(Lane::Any, 100, 3).await, Ok(200));
        assert_eq!(
            post(Lane::Any, 200, 20).await,
            Ok(200),
            "crowds of each lane"
        );
        assert_eq!(post(Lane::Quick, 300, 1_000).await, Ok(200));
        drop(let_go);
    }

    /// Names of clients that registered themselves are asked on places and in
    /// crowds of their own: as many of a realm nobody answers as may be keep
    /// those of the realm waiting, and none an administrator made.
    #[tokio::test]
    async fn names_of_clients_that_registered_themselves_keep_none_an_administrator_made_waiting() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        hold(&caller, (Lane::Any, true), "itself", [number(1, 1); 3]).await;
        let itself = LogoutRequest {
            public_only: true,
            ..write_request_to(URL, number(1, 1))
        };

        let crowded = caller.post_logout(itself).await;

        assert_eq!(crowded, Err(CallFailure::Crowded(CrowdKind::Realm)));
        let admins = caller.post_logout(write_request_to(URL, number(1, 1)));
        assert_eq!(admins.await, Ok(200));
        drop(let_go);
    }

    /// The three senders of any client may each ask a name of one realm at
    /// once: with names answered in 50 ms, no call is refused for its realm.
    #[tokio::test]
    async fn the_three_senders_of_any_client_ask_names_of_one_realm_side_by_side() {
        let (address, _) = start_receiver(|mut end: VeiledEnd| {
            end.hear_request();
            let _ = end.say(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let lookup = move |_: &str, _| {
            std::thread::sleep(Duration::from_millis(50));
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
        let caller = Arc::new(HttpsLogoutCaller::for_lanes(&egress, &LANES));

        for _ in 0..5 {
            let calls = [(); 3].map(|()| {
                let caller = Arc::clone(&caller);
                tokio::spawn(async move { caller.post_logout(write_request()).await })
            });
            for call in calls {
                assert_eq!(call.await.expect("a call"), Ok(200));
            }
        }
    }

    /// Writes a notice of a client an administrator made for each of
    /// `clients`, in the realm of `scope`, posted under its name on `host`.
    async fn write_notices(app: &App, scope: RealmScope, host: &str, clients: &[&str]) {
        let notices: Vec<LogoutNotice> = (clients.iter())
            .map(|client| LogoutNotice {
                client_id: (*client).to_owned(),
                address: format!("https://{client}.{host}/out"),
                token: "a.logout.token".to_owned(),
                expires_at: app.now().unix_timestamp() + 120,
                public_only: false,
            })
            .collect();
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let key = work.read_data_key().await.expect("a read").expect("a key");
        let ending = NoticeSource::Ending;
        let written = enqueue_logout_notices(app, work.as_mut(), &key, &notices, ending).await;
        assert!(written.expect("the notices").iter().all(|written| *written));
        work.commit().await.expect("a commit");
    }

    /// Runs a pass of a sender of any client, as long as there is a notice
    /// due.
    async fn run_pass(
        app: &App,
        storage: &MemoryStorage,
        caller: &HttpsLogoutCaller,
    ) -> NoticeReport {
        let paces = NoticePaces::default();
        let lane = NoticeLane::AdminsFirst;
        let stopping = AtomicBool::new(false);
        let bounds = PassBounds {
            budget: Duration::from_mins(1),
            stopping: &stopping,
        };
        let sender = NoticeSender {
            lane,
            paces: &paces,
        };
        let mut parts = Parts::default();
        let pass = run_notice_pass(app, storage, caller, sender, bounds, &mut parts);
        pass.await.expect("a pass")
    }

    /// Four notices of each of three clients an administrator made in one
    /// realm, more than the senders of any client have places, at names nobody
    /// answers: three of them are asked, one for each sender, and a notice of
    /// another tenant has a place.
    #[tokio::test]
    async fn the_names_of_one_realm_nobody_answers_leave_another_tenant_a_place() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let caller = hurry(&caller);
        let (app, storage) = MemoryStorage::wire();
        let mute = create_realm(&app, "acme").await;
        let clients = ["one", "two", "three"].map(|client| [client; 4]).concat();
        write_notices(&app, mute, "held.saffui.github.io", &clients).await;
        let first = run_pass(&app, &storage, &caller).await;
        let other = create_realm(&app, "globex").await;
        write_notices(&app, other, "rp.saffui.github.io", &["four"]).await;

        let second = run_pass(&app, &storage, &caller).await;

        assert_eq!((first.delayed, first.end), (3, NoticePassEnd::NothingDue));
        assert_eq!((second.taken, second.end), (1, NoticePassEnd::NothingDue));
        drop(let_go);
    }

    /// Names that are never answered hold the places of the three senders of
    /// any client: the sender of the quick ones asks its own on places of its
    /// own.
    #[tokio::test]
    async fn names_that_are_never_answered_keep_no_place_of_the_quick_sender() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let holding = hold_places(&caller, "held.saffui.github.io", 11);
        tokio::time::sleep(Duration::from_millis(300)).await;

        let quick = LogoutRequest {
            lane: Lane::Quick,
            ..write_request()
        };
        let answered = caller.post_logout(quick).await;

        assert_eq!(answered, Ok(200));
        drop(let_go);
        for held in holding {
            let _ = held.await;
        }
    }

    /// Three names of a realm that are never answered, one for each sender of
    /// any client, outlive their calls: the notices of that realm wait, those
    /// of another realm are posted; once the names are answered, the realm is
    /// posted again.
    #[tokio::test]
    async fn three_names_of_a_realm_past_their_calls_keep_its_own_waiting_until_answered() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let caller = hurry(&caller);
        let holding: Vec<JoinHandle<()>> = (0..3)
            .map(|at| {
                let url = format!("https://{at}.held.saffui.github.io/out");
                post_apart(&caller, write_request_to(&url, number(1, 1)))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let crowded = caller
            .post_logout(write_request_to(URL, number(1, 1)))
            .await;

        assert_eq!(
            crowded,
            Err(CallFailure::Crowded(CrowdKind::Realm)),
            "three of the realm past their calls"
        );
        let answered = caller
            .post_logout(write_request_to(URL, number(1, 2)))
            .await;
        assert_eq!(answered, Ok(200), "another realm");
        drop(let_go);
        for held in holding {
            let _ = held.await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let again = caller
            .post_logout(write_request_to(URL, number(1, 1)))
            .await;
        assert_eq!(again, Ok(200), "once they are answered");
    }

    /// One name of a realm past its call is not enough, even on the lane of
    /// the quick sender alone: the notices of that realm are posted beside it.
    #[tokio::test]
    async fn one_name_of_a_realm_past_its_call_keeps_none_of_its_own_waiting() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let caller = hurry(&caller);
        let quick = |url| LogoutRequest {
            lane: Lane::Quick,
            ..write_request_to(url, number(1, 1))
        };
        let holding = post_apart(&caller, quick("https://0.held.saffui.github.io/out"));
        tokio::time::sleep(Duration::from_millis(500)).await;

        let answered = caller.post_logout(quick(URL)).await;

        assert_eq!(answered, Ok(200));
        drop(let_go);
        let _ = holding.await;
    }

    /// Three names of the realm that are not answered yet, though their calls
    /// still wait for them, keep the other notices of the realm waiting: a
    /// name counts from the moment it is asked.
    #[tokio::test]
    async fn three_names_of_a_realm_in_their_calls_keep_its_own_waiting() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let holding: Vec<JoinHandle<()>> = (0..3)
            .map(|at| {
                let url = format!("https://{at}.held.saffui.github.io/out");
                post_apart(&caller, write_request_to(&url, number(1, 1)))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let crowded = caller
            .post_logout(write_request_to(URL, number(1, 1)))
            .await;

        assert_eq!(crowded, Err(CallFailure::Crowded(CrowdKind::Realm)));
        drop(let_go);
        for held in holding {
            let _ = held.await;
        }
    }

    #[tokio::test]
    async fn a_logout_token_is_posted_with_the_headers_of_its_request_and_its_status_told() {
        let (tell, told) = mpsc::channel();
        let tell = Mutex::new(tell);
        let (address, _) = start_receiver(move |mut end: VeiledEnd| {
            let heard = end.hear_request();
            let _ = end.say(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\n\r\n{}");
            let _ = tell.lock().expect("who waits").send(heard);
        });

        let answered = call_to(address).post_logout(write_request()).await;

        assert_eq!(answered, Ok(400), "the status, and nothing of the body");
        let heard = told
            .recv_timeout(Duration::from_secs(20))
            .expect("a request");
        let (said, body) = heard.split_once("\r\n\r\n").expect("a head");
        assert_eq!(body, "logout_token=a.b.c");
        let mut lines = said.lines();
        assert_eq!(lines.next(), Some("POST /backchannel?token=T0KEN HTTP/1.1"));
        let mut said: Vec<&str> = lines.collect();
        said.sort_unstable();
        assert_eq!(
            said,
            [
                "connection: close",
                "content-length: 18",
                "content-type: application/x-www-form-urlencoded",
                "host: rp.saffui.github.io:8443",
                "user-agent: saffui",
            ]
        );
    }

    #[tokio::test]
    async fn a_receiver_that_holds_the_call_is_given_up_after_ten_seconds() {
        let (address, _) = start_receiver(|mut end: VeiledEnd| {
            end.hear_request();
            end.wait_for_the_end();
        });
        let caller = call_to(address);
        let started = Instant::now();

        let answered = caller.post_logout(write_request()).await;

        assert_eq!(answered, Err(CallFailure::TimedOut));
        let took = started.elapsed();
        assert!(
            took >= LOGOUT_CALL_PATIENCE && took < LOGOUT_CALL_PATIENCE + Duration::from_secs(2),
            "{took:?}"
        );
        assert_eq!(caller.budget(), Duration::from_secs(10));
    }
}

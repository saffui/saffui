//! Logout tokens, posted to the clients a session served as webhooks are: each
//! call judged where it leads, on the public network alone for a client that
//! registered itself, secured, and given ten seconds for everything, its
//! resolution included. Nothing of an answer is read but its status. Each
//! lane of senders asks its names on places of its own, as many as it has
//! senders, and the clients of a realm that registered themselves wait while
//! two of their names are unanswered, in their calls or past them: a realm
//! holds two places at most.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use saffui_core::events::webhooks::turns::Lane;
use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};

use crate::egress::Egress;
use crate::lookup::{Crowd, MOST_IN_A_CROWD};
use crate::webhook::{call_on_a_thread, post_request};

/// How long a call may take, from its name to the head of its answer: a
/// notice is claimed only while that much is left of its token.
pub const LOGOUT_CALL_PATIENCE: Duration = Duration::from_secs(10);

/// Posts logout tokens by HTTPS.
pub struct HttpsLogoutCaller {
    /// Of the senders of any client, and of the quick one.
    any: Arc<Egress>,
    quick: Arc<Egress>,
    patience: Duration,
}

impl HttpsLogoutCaller {
    /// A caller of the senders of `lanes` that goes out as `egress` does,
    /// each lane asking its names on as many places of its own as it has
    /// senders, apart from the webhooks.
    #[must_use]
    pub fn for_lanes(egress: &Egress, lanes: &[Lane]) -> Self {
        let count = |wanted: Lane| lanes.iter().filter(|lane| **lane == wanted).count();
        Self {
            any: Arc::new(egress.apart(count(Lane::Any))),
            quick: Arc::new(egress.apart(count(Lane::Quick))),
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
            Lane::Any => &self.any,
            Lane::Quick => &self.quick,
        });
        let crowd = request.crowd.map(|realm| Crowd {
            key: realm.as_u128(),
            most: MOST_IN_A_CROWD,
        });
        let answered = call_on_a_thread(self.patience, move |waits| {
            post_request(
                &egress,
                &request.url,
                &request.headers,
                &request.body,
                waits,
                request.public_only,
                crowd.as_slice(),
            )
        })
        .await?;
        Ok(answered.status)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant};

    use saffui_core::egress::judge_address;
    use saffui_core::events::webhooks::turns::Lane;
    use saffui_core::ports::delivery::{CallFailure, LogoutCaller, LogoutRequest};
    use saffui_core::secret::Secret;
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

    fn write_request() -> LogoutRequest {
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
            crowd: None,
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
    /// let go.
    fn hold_places(
        caller: &Arc<HttpsLogoutCaller>,
        held: &str,
        count: usize,
    ) -> Vec<JoinHandle<()>> {
        (0..count)
            .map(|at| {
                let url = format!("https://{at}.{held}/out");
                post_apart(caller, write_request_to(&url, None))
            })
            .collect()
    }

    /// Names that are never answered hold the places of the logout calls, and
    /// those alone: the webhooks of the node ask theirs, and the other way.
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
        let webhooks = Arc::new(HttpsLogoutCaller::for_lanes(&webhooks, &[Lane::Any; 16]));
        let settle = || tokio::time::sleep(Duration::from_millis(300));

        let holding = hold_places(&notices, "notices.saffui.github.io", 3);
        settle().await;
        assert_eq!(
            notices.post_logout(write_request()).await,
            Err(CallFailure::Busy),
            "three places, all held"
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

    /// Posts to `url` by `caller`, in a task of its own.
    fn post_apart(caller: &Arc<HttpsLogoutCaller>, request: LogoutRequest) -> JoinHandle<()> {
        let caller = Arc::clone(caller);
        tokio::spawn(async move {
            let _ = caller.post_logout(request).await;
        })
    }

    /// A request to `url`, of the crowd of the realm `crowd` names. The
    /// receiver of these tests is of a range the operator opened.
    fn write_request_to(url: &str, crowd: Option<u128>) -> LogoutRequest {
        LogoutRequest {
            url: Secret::new(url.as_bytes().to_vec()),
            crowd: crowd.map(Uuid::from_u128),
            ..write_request()
        }
    }

    /// Names that are never answered hold the places of the three senders of
    /// any client: the sender of the quick ones asks its own on a place of its
    /// own.
    #[tokio::test]
    async fn names_that_are_never_answered_keep_no_place_of_the_quick_sender() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let holding: Vec<JoinHandle<()>> = (0..4)
            .map(|at| {
                let url = format!("https://{at}.held.saffui.github.io/out");
                post_apart(&caller, write_request_to(&url, None))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let quick = LogoutRequest {
            lane: Lane::Quick,
            ..write_request_to(URL, None)
        };
        let answered = caller.post_logout(quick).await;

        assert_eq!(answered, Ok(200));
        drop(let_go);
        for held in holding {
            let _ = held.await;
        }
    }

    /// Two names of a realm that are never answered outlive their calls: the
    /// clients of that realm that registered themselves wait, those of another
    /// realm are posted on the place left; once the names are answered, the
    /// realm is posted again.
    #[tokio::test]
    async fn two_names_of_a_realm_past_their_calls_keep_its_own_waiting_until_answered() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let mut caller = Arc::into_inner(caller).expect("the one caller");
        caller.patience = Duration::from_millis(200);
        let caller = Arc::new(caller);
        let holding: Vec<JoinHandle<()>> = (0..2)
            .map(|at| {
                let url = format!("https://{at}.held.saffui.github.io/out");
                post_apart(&caller, write_request_to(&url, Some(1)))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let crowded = caller.post_logout(write_request_to(URL, Some(1))).await;

        assert_eq!(
            crowded,
            Err(CallFailure::Crowded),
            "two of the realm past their calls"
        );
        let answered = caller.post_logout(write_request_to(URL, Some(2))).await;
        assert_eq!(answered, Ok(200), "another realm");
        drop(let_go);
        for held in holding {
            let _ = held.await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let again = caller.post_logout(write_request_to(URL, Some(1))).await;
        assert_eq!(again, Ok(200), "once they are answered");
    }

    /// Three names of a realm that are never answered: two take places, the
    /// third is not asked, and a client of another realm is posted on the
    /// place left.
    #[tokio::test]
    async fn the_names_of_one_realm_take_two_places_and_leave_one_to_the_others() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let holding: Vec<JoinHandle<()>> = (0..3)
            .map(|at| {
                let url = format!("https://{at}.held.saffui.github.io/out");
                post_apart(&caller, write_request_to(&url, Some(1)))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let answered = caller.post_logout(write_request_to(URL, Some(2))).await;

        assert_eq!(answered, Ok(200), "a client of another realm");
        drop(let_go);
        for held in holding {
            let _ = held.await;
        }
    }

    /// One name of a realm past its call is not enough: the clients of that
    /// realm that registered themselves are posted beside it.
    #[tokio::test]
    async fn one_name_of_a_realm_past_its_call_keeps_none_of_its_own_waiting() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let mut caller = Arc::into_inner(caller).expect("the one caller");
        caller.patience = Duration::from_millis(200);
        let caller = Arc::new(caller);
        let holding = post_apart(
            &caller,
            write_request_to("https://0.held.saffui.github.io/out", Some(1)),
        );
        tokio::time::sleep(Duration::from_millis(500)).await;

        let answered = caller.post_logout(write_request_to(URL, Some(1))).await;

        assert_eq!(answered, Ok(200));
        drop(let_go);
        let _ = holding.await;
    }

    /// Two names of the realm that are not answered yet, though their calls
    /// still wait for them, keep the other clients of the realm that
    /// registered themselves waiting: a name counts from the moment it is
    /// asked.
    #[tokio::test]
    async fn two_names_of_a_realm_in_their_calls_keep_its_own_waiting() {
        let (caller, let_go) = wire_held(".held.saffui.github.io.");
        let holding: Vec<JoinHandle<()>> = (0..2)
            .map(|at| {
                let url = format!("https://{at}.held.saffui.github.io/out");
                post_apart(&caller, write_request_to(&url, Some(1)))
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let crowded = caller.post_logout(write_request_to(URL, Some(1))).await;

        assert_eq!(crowded, Err(CallFailure::Crowded));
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

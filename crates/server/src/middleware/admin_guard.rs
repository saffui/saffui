//! The guard of the administration plane. It does three things, in this
//! order: it authenticates the caller, confines it to the realm of the
//! path, and checks the capability the route requires. All of it happens
//! before the handler is called, so before anything of the body is read,
//! and behind the brake of the plane, whose order is that of `admit_call`.
//!
//! A route says what it requires in its own macro, beside its verb and its
//! path: `wrap = "RequireCapability(Capability::RealmRead)"`.

use std::future::{Ready, ready};
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use actix_web::body::EitherBody;
use actix_web::dev::{Payload, Service, ServiceRequest, ServiceResponse, Transform, forward_ready};
use actix_web::error::PayloadError;
use actix_web::rt::time::{Sleep, sleep};
use actix_web::web::Bytes;
use actix_web::{HttpMessage, HttpRequest, HttpResponse, web};
use futures_util::Stream;
use futures_util::future::LocalBoxFuture;
use saffui_core::app::App as Product;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call, screen_admin_token};
use saffui_core::authz::admin_brake::{BrakeRefusal, RefusalsTold};
use saffui_core::authz::capability::Capability;
use saffui_core::error::{ErrorCode, Failure};

use crate::error::{render_brake_refusal, render_failure};
use crate::extract::bearer::read_bearer_token;
use crate::middleware::caller_address::read_caller_address;

/// What a route of the administration plane requires of its caller.
pub(crate) struct RequireCapability(pub(crate) Capability);

impl<S, B> Transform<S, ServiceRequest> for RequireCapability
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Transform = AdminGuard<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AdminGuard {
            service: Rc::new(service),
            required: self.0,
        }))
    }
}

pub(crate) struct AdminGuard<S> {
    service: Rc<S>,
    required: Capability,
}

impl<S, B> Service<ServiceRequest> for AdminGuard<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = actix_web::Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, mut request: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let required = self.required;
        Box::pin(async move {
            let product = request.app_data::<web::Data<Product>>().cloned();
            let realm = request.match_info().get("realm").map(str::to_owned);
            let decided = match (product, realm) {
                (Some(product), Some(realm)) => {
                    let admitted = admit_call(&product, request.request(), &realm, required).await;
                    admitted.map(|caller| (caller, product.admin_brake.body_deadline()))
                }
                // A route of this plane that names no realm is a fault of the mounting.
                _ => Err(Refused::Failed(Failure::with_detail(
                    ErrorCode::Internal,
                    "an administration route without a realm or without the application",
                ))),
            };
            match decided {
                Ok((caller, body_deadline)) => {
                    // The handler reads who is calling from here and from nowhere else.
                    request.extensions_mut().insert(caller);
                    let body = TimedBody {
                        body: request.take_payload(),
                        deadline: Box::pin(sleep(body_deadline)),
                    };
                    request.set_payload(Payload::Stream {
                        payload: Box::pin(body),
                    });
                    service
                        .call(request)
                        .await
                        .map(ServiceResponse::map_into_left_body)
                }
                // The handler is never called: nothing of the body is read.
                Err(refused) => Ok(request
                    .into_response(render_refusal(&refused))
                    .map_into_right_body()),
            }
        })
    }
}

enum Refused {
    Failed(Failure),
    Braked(BrakeRefusal),
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

impl From<BrakeRefusal> for Refused {
    fn from(refusal: BrakeRefusal) -> Self {
        Self::Braked(refusal)
    }
}

/// Lets a call through the brake and the check, in this order: the pace of
/// its address, before any connection; a token that cannot be one of the
/// realm, refused unread; a place among the calls not yet authenticated,
/// held from the read of the realm to the end of the check; the check
/// itself; the places of its tenant and of the plane, which the caller holds
/// until it is answered; the pace of its realm. A stranger never reaches a
/// place of a tenant, and so learns nothing of which realms share one.
async fn admit_call(
    product: &web::Data<Product>,
    request: &HttpRequest,
    realm: &str,
    required: Capability,
) -> Result<AdminCaller, Refused> {
    let brake = &product.admin_brake;
    let token = read_bearer_token(request);
    let address = read_caller_address(product, request);
    brake.pace_address(address, product.clock.read_monotonic())?;
    screen_admin_token(&product.settings, realm, token.as_deref(), product.now())?;
    let unauthenticated =
        brake.take_unauthenticated_place(address, product.clock.read_monotonic())?;
    // A task of its own: a call cut meanwhile still waits for the connection
    // of its check to be back in the pool before it gives its place back.
    let (app, realm) = (web::Data::clone(product), realm.to_owned());
    let checked = actix_web::rt::spawn(async move {
        let checked = authorize_admin_call(&app, &realm, token.as_deref(), required).await;
        drop(unauthenticated);
        checked
    });
    let mut caller = checked.await.map_err(|_| {
        Failure::with_detail(ErrorCode::Internal, "the check of a call ended unanswered")
    })??;
    let now = product.clock.read_monotonic();
    caller.hold = brake.hold_call(caller.scope, now)?;
    brake.pace_realm(caller.scope, &caller.realm, now)?;
    Ok(caller)
}

fn render_refusal(refused: &Refused) -> HttpResponse {
    match refused {
        Refused::Failed(failure) => render_failure(failure),
        Refused::Braked(refusal) => {
            if let Some(told) = &refusal.told {
                say_refusals(told);
            }
            render_brake_refusal(refusal)
        }
    }
}

/// Tells the journal what one brake refused since its last line.
fn say_refusals(told: &RefusalsTold) {
    tracing::warn!(
        brake = ?told.brake,
        count = told.count,
        since_seconds = told.since_seconds,
        examples = ?told.examples,
        "the brake of the administration plane refused calls"
    );
}

/// The body of a call the guard let through, which holds its places while
/// it comes: past its deadline, it is cut, and the call refused as one whose
/// body cannot be read.
struct TimedBody {
    body: Payload,
    deadline: Pin<Box<Sleep>>,
}

impl Stream for TimedBody {
    type Item = Result<Bytes, PayloadError>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.deadline.as_mut().poll(context).is_ready() {
            let late = io::Error::new(io::ErrorKind::TimedOut, "the body came too slowly");
            return Poll::Ready(Some(Err(PayloadError::Io(late))));
        }
        Pin::new(&mut self.body).poll_next(context)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{self, Write as _};
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use actix_web::dev::Payload;
    use actix_web::error::PayloadError;
    use actix_web::http::StatusCode;
    use actix_web::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
    use actix_web::rt::time::{sleep, timeout};
    use actix_web::{App, HttpResponse, test, web};
    use saffui_core::authz::admin_brake::{AdminBounds, AdminBrake};
    use saffui_core::authz::capability::Capability;
    use saffui_core::testkit::fixtures::{create_administrator, create_realm};
    use saffui_core::testkit::memory::MemoryStorage;
    use tracing::field::Field;
    use tracing::span::{Attributes, Id, Record};

    use super::RequireCapability;
    use crate::extract::admin::Caller;

    const TICK: Duration = Duration::from_millis(1);

    /// What the held routes and the test tell each other.
    #[derive(Default)]
    struct Gate {
        open: AtomicBool,
        inside: AtomicUsize,
        most_inside: AtomicUsize,
    }

    impl Gate {
        async fn wait_open(&self) {
            while !self.open.load(Ordering::SeqCst) {
                sleep(TICK).await;
            }
        }
    }

    /// Holds the call, and its places, until the gate opens.
    async fn hold_call(gate: web::Data<Gate>, _caller: Caller) -> HttpResponse {
        let inside = gate.inside.fetch_add(1, Ordering::SeqCst) + 1;
        gate.most_inside.fetch_max(inside, Ordering::SeqCst);
        gate.wait_open().await;
        gate.inside.fetch_sub(1, Ordering::SeqCst);
        HttpResponse::NoContent().finish()
    }

    /// Answers at once, and leaves to a thread work that holds the places
    /// until the gate opens.
    async fn hand_work(gate: web::Data<Gate>, caller: Caller) -> HttpResponse {
        let hold = caller.hold.clone();
        std::thread::spawn(move || {
            while !gate.open.load(Ordering::SeqCst) {
                std::thread::sleep(TICK);
            }
            drop(hold);
            gate.inside.fetch_add(1, Ordering::SeqCst);
        });
        HttpResponse::NoContent().finish()
    }

    async fn read_body(_caller: Caller, _body: web::Json<serde_json::Value>) -> HttpResponse {
        HttpResponse::NoContent().finish()
    }

    /// Every line told the journal, its fields written in order.
    #[derive(Clone, Default)]
    struct Journal(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Journal {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = String::new();
            event.record(&mut |field: &Field, value: &dyn fmt::Debug| {
                write!(line, "{}={value:?} ", field.name()).expect("written");
            });
            self.0.lock().expect("the journal").push(line);
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    /// The realm `acme`, a token of it, and a brake of one tenant place.
    async fn start(calls_per_tenant: u32) -> (saffui_core::app::App, String) {
        let (mut product, _storage) = MemoryStorage::wire();
        let scope = create_realm(&product, "acme").await;
        let token =
            create_administrator(&product, "acme", scope, "operator", &Capability::ALL).await;
        product.admin_brake = Arc::new(AdminBrake::new(AdminBounds {
            calls_per_tenant,
            ..AdminBounds::LOOSE
        }));
        (product, token)
    }

    macro_rules! mount {
        ($product:expr, $gate:expr) => {
            test::init_service(
                App::new()
                    .app_data(web::Data::new($product.clone()))
                    .app_data($gate.clone())
                    .app_data(
                        web::JsonConfig::default()
                            .error_handler(crate::error::refuse_unreadable_json),
                    )
                    .service(
                        web::scope("/admin/v1/realms/{realm}")
                            .wrap(RequireCapability(Capability::RealmRead))
                            .route("/held", web::get().to(hold_call))
                            .route("/handed", web::get().to(hand_work))
                            .route("/body", web::post().to(read_body)),
                    ),
            )
            .await
        };
    }

    fn ask(path: &str, token: &str) -> test::TestRequest {
        test::TestRequest::get()
            .uri(&format!("/admin/v1/realms/acme/{path}"))
            .insert_header((AUTHORIZATION, format!("Bearer {token}")))
    }

    #[actix_web::test]
    async fn two_hundred_calls_of_a_tenant_never_hold_more_than_its_share() {
        let (product, token) = start(3).await;
        let gate = web::Data::new(Gate::default());
        let app = Rc::new(mount!(product, gate));

        let calls: Vec<_> = (0..200)
            .map(|_| {
                let (app, request) = (Rc::clone(&app), ask("held", &token).to_request());
                actix_web::rt::spawn(async move {
                    let response = test::call_service(&*app, request).await;
                    let retry_after = response.headers().get(RETRY_AFTER).cloned();
                    (response.status(), retry_after)
                })
            })
            .collect();
        // Until each call is held or answered, however many the brake let in.
        while gate.inside.load(Ordering::SeqCst)
            + calls.iter().filter(|call| call.is_finished()).count()
            < 200
        {
            sleep(TICK).await;
        }
        gate.open.store(true, Ordering::SeqCst);
        let mut answered = Vec::new();
        for call in calls {
            answered.push(call.await.expect("answered"));
        }

        assert_eq!(gate.most_inside.load(Ordering::SeqCst), 3);
        let busy = answered
            .iter()
            .filter(|(status, _)| *status == StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            busy.clone()
                .all(|(_, retry_after)| retry_after.as_ref().is_some_and(|told| told == "1"))
        );
        assert_eq!(busy.count(), 197);
        let served = answered
            .iter()
            .filter(|(status, _)| *status == StatusCode::NO_CONTENT);
        assert_eq!(served.count(), 3);
    }

    #[actix_web::test]
    async fn a_call_cut_while_it_is_served_gives_its_places_back() {
        let (product, token) = start(1).await;
        let gate = web::Data::new(Gate::default());
        let app = mount!(product, gate);

        let cut = timeout(
            Duration::from_millis(50),
            test::call_service(&app, ask("held", &token).to_request()),
        )
        .await;
        assert!(cut.is_err(), "the call was held, then cut");
        assert_eq!(gate.inside.load(Ordering::SeqCst), 1);
        gate.open.store(true, Ordering::SeqCst);

        let next = test::call_service(&app, ask("held", &token).to_request()).await;
        assert_eq!(next.status(), StatusCode::NO_CONTENT, "the place came back");
    }

    #[actix_web::test]
    async fn a_call_cut_while_its_token_is_checked_gives_its_place_back_after_its_connection() {
        let (mut product, storage) = MemoryStorage::wire();
        let scope = create_realm(&product, "acme").await;
        let token =
            create_administrator(&product, "acme", scope, "operator", &Capability::ALL).await;
        product.admin_brake = Arc::new(AdminBrake::new(AdminBounds {
            unauthenticated: 1,
            ..AdminBounds::LOOSE
        }));
        let gate = web::Data::new(Gate::default());
        gate.open.store(true, Ordering::SeqCst);
        let app = mount!(product, gate);
        storage.hold_key_reads();

        let cut = timeout(
            Duration::from_millis(50),
            test::call_service(&app, ask("held", &token).to_request()),
        );
        assert!(cut.await.is_err(), "cut while its token is checked");
        let busy = timeout(
            Duration::from_secs(1),
            test::call_service(&app, ask("held", &token).to_request()),
        );
        let busy = busy.await.expect("refused at once").status();
        assert_eq!(busy, StatusCode::SERVICE_UNAVAILABLE, "the check holds it");
        storage.let_reads_go();
        let (brake, now) = (&product.admin_brake, product.clock.read_monotonic());
        let given_back = async {
            while brake.take_unauthenticated_place(None, now).is_err() {
                sleep(TICK).await;
            }
        };
        timeout(Duration::from_secs(5), given_back)
            .await
            .expect("the place came back");
        assert_eq!(
            storage.count_live_units_of_work(),
            0,
            "after the unit of work of the check"
        );
    }

    #[actix_web::test]
    async fn a_check_that_panics_is_a_failure_of_the_node_and_gives_its_place_back() {
        let (mut product, storage) = MemoryStorage::wire();
        let scope = create_realm(&product, "acme").await;
        let token =
            create_administrator(&product, "acme", scope, "operator", &Capability::ALL).await;
        product.admin_brake = Arc::new(AdminBrake::new(AdminBounds {
            unauthenticated: 1,
            ..AdminBounds::LOOSE
        }));
        let gate = web::Data::new(Gate::default());
        let app = mount!(product, gate);
        storage.panic_on_key_reads();

        let failed = test::call_service(&app, ask("held", &token).to_request()).await;
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let problem: serde_json::Value = test::read_body_json(failed).await;
        assert_eq!(problem["code"], "platform.internal");
        let (brake, now) = (&product.admin_brake, product.clock.read_monotonic());
        let again = brake.take_unauthenticated_place(None, now);
        assert!(again.is_ok(), "the place came back");
    }

    #[actix_web::test]
    async fn a_body_that_does_not_come_in_time_is_refused_told_and_its_places_come_back() {
        let journal = Journal::default();
        let _told = tracing::subscriber::set_default(journal.clone());
        let (mut product, token) = start(1).await;
        product.admin_brake = Arc::new(AdminBrake::new(AdminBounds {
            calls_per_tenant: 1,
            body_deadline: Duration::from_millis(50),
            ..AdminBounds::LOOSE
        }));
        let gate = web::Data::new(Gate::default());
        let app = mount!(product, gate);
        let never = futures_util::stream::pending::<Result<web::Bytes, PayloadError>>();
        let never: Payload = Payload::Stream {
            payload: Box::pin(never),
        };
        let (request, _) = test::TestRequest::post()
            .uri("/admin/v1/realms/acme/body")
            .insert_header((AUTHORIZATION, format!("Bearer {token}")))
            .insert_header((CONTENT_TYPE, "application/json"))
            .to_request()
            .replace_payload(never);

        let refused = timeout(Duration::from_secs(5), test::call_service(&app, request))
            .await
            .expect("refused once the deadline passed");
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let problem: serde_json::Value = test::read_body_json(refused).await;
        assert_eq!(problem["code"], "platform.request_invalid");
        let told = "message=a body did not come in time realm=\"acme\" \
                    route=\"/admin/v1/realms/{realm}/body\" "
            .to_owned();
        let lines = journal.0.lock().expect("the journal").clone();
        assert!(lines.contains(&told), "{lines:?}");
        gate.open.store(true, Ordering::SeqCst);
        let next = test::call_service(&app, ask("held", &token).to_request()).await;
        assert_eq!(next.status(), StatusCode::NO_CONTENT, "the place came back");
    }

    #[actix_web::test]
    async fn work_handed_to_a_thread_keeps_the_places_of_its_call_until_it_ends() {
        let (product, token) = start(1).await;
        let gate = web::Data::new(Gate::default());
        let app = mount!(product, gate);

        // An answer holds its request, and the request its caller: each is
        // dropped as soon as its status is read.
        let handed = test::call_service(&app, ask("handed", &token).to_request())
            .await
            .status();
        assert_eq!(handed, StatusCode::NO_CONTENT, "answered at once");
        let next = test::call_service(&app, ask("handed", &token).to_request())
            .await
            .status();
        assert_eq!(
            next,
            StatusCode::SERVICE_UNAVAILABLE,
            "the work holds the place"
        );
        gate.open.store(true, Ordering::SeqCst);
        while gate.inside.load(Ordering::SeqCst) < 1 {
            sleep(TICK).await;
        }

        let after = test::call_service(&app, ask("handed", &token).to_request())
            .await
            .status();
        assert_eq!(
            after,
            StatusCode::NO_CONTENT,
            "the work ended, its place came back"
        );
    }
}

//! The brake of the administration plane, in front of the routes it guards:
//! in process, and on real listeners for the workers of a node.

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use actix_web::http::StatusCode;
use actix_web::http::header::{AUTHORIZATION, RETRY_AFTER};
use actix_web::rt::System;
use actix_web::rt::time::{sleep, timeout};
use actix_web::{App, test, web};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use saffui_core::app::App as Product;
use saffui_core::authz::admin_brake::{AdminBounds, AdminBrake, Pace};
use saffui_core::authz::capability::Capability;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};
use server::api::config::register_data_plane;
use server::serve::{PlaneAddresses, ShutdownOptions, bind_planes_with};

struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    code: Value,
}

/// A brake that lets everything through but what `change` bounds.
fn brake(change: impl FnOnce(&mut AdminBounds)) -> Arc<AdminBrake> {
    let mut bounds = AdminBounds::LOOSE;
    change(&mut bounds);
    Arc::new(AdminBrake::new(bounds))
}

/// A token of the form of one the realm issued, signed by nobody.
fn forge_token(realm: &str, expires_at: i64) -> String {
    let claims =
        json!({ "iss": format!("https://id.example.test/realms/{realm}"), "exp": expires_at });
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    format!("eyJhbGciOiJFUzI1NiJ9.{claims}.c2lnbmVk")
}

async fn read_realm(product: &Product, realm: &str, token: &str, peer: Option<&str>) -> Answer {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let mut request = test::TestRequest::get()
        .uri(&format!("/admin/v1/realms/{realm}"))
        .insert_header((AUTHORIZATION, format!("Bearer {token}")));
    if let Some(peer) = peer {
        request = request.peer_addr(peer.parse().expect("an address"));
    }
    let response = test::call_service(&app, request.to_request()).await;
    let retry_after = response.headers().get(RETRY_AFTER);
    let retry_after = retry_after
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let status = response.status();
    let body: Value =
        serde_json::from_slice(&test::read_body(response).await).unwrap_or(Value::Null);
    Answer {
        status,
        retry_after,
        code: body["code"].clone(),
    }
}

fn read_whole_seconds(answer: &Answer) -> u64 {
    let told = answer.retry_after.as_deref().expect("a Retry-After");
    let seconds = told.parse().expect("whole seconds");
    assert!(seconds >= 1, "{told}");
    seconds
}

#[actix_web::test]
async fn a_token_that_cannot_be_one_of_the_realm_is_refused_before_any_connection() {
    let (product, storage) = MemoryStorage::wire();
    create_realm(&product, "acme").await;
    let (now, later) = (
        product.now().unix_timestamp(),
        product.now().unix_timestamp() + 300,
    );
    let before = (
        storage.count_realm_locations(),
        storage.count_units_of_work(),
    );

    for (realm, token) in [
        ("acme", forge_token("globex", later)),
        ("acme", forge_token("acme", now)),
        ("acme", "not.a.token".to_owned()),
        ("nowhere", forge_token("acme", later)),
    ] {
        let answer = read_realm(&product, realm, &token, None).await;
        assert_eq!(
            (answer.status, answer.code),
            (
                StatusCode::UNAUTHORIZED,
                json!("auth.admin_authentication_failed")
            ),
            "{realm} {token}"
        );
    }
    let after = (
        storage.count_realm_locations(),
        storage.count_units_of_work(),
    );
    assert_eq!(
        after, before,
        "neither the realm nor a unit of work was read"
    );

    let checked = read_realm(&product, "acme", &forge_token("acme", later), None).await;
    assert_eq!(checked.status, StatusCode::UNAUTHORIZED);
    assert!(
        storage.count_realm_locations() > before.0,
        "a token that may be one is checked whole"
    );
}

#[actix_web::test]
async fn an_address_past_its_burst_is_refused_with_429_before_any_connection() {
    let (mut product, storage) = MemoryStorage::wire();
    create_realm(&product, "acme").await;
    let later = product.now().unix_timestamp() + 300;

    // A call whose address is unknown is braked as any other.
    for peer in [Some("203.0.113.9:4000"), None] {
        product.admin_brake = brake(|bounds| {
            bounds.address = Pace {
                per_second: 1,
                burst: 2,
            };
        });
        for realm in ["acme", "nowhere"] {
            let answer = read_realm(&product, realm, &forge_token(realm, later), peer).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{peer:?} {realm}");
        }
        let located = storage.count_realm_locations();
        for realm in ["acme", "nowhere"] {
            let answer = read_realm(&product, realm, &forge_token(realm, later), peer).await;
            assert_eq!(
                (answer.status, &answer.code),
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    &json!("auth.admin_requests_too_frequent")
                ),
                "{peer:?} {realm}"
            );
            assert_eq!(read_whole_seconds(&answer), 1);
        }
        assert_eq!(storage.count_realm_locations(), located, "{peer:?}");
    }

    product.admin_brake = brake(|bounds| {
        bounds.address = Pace {
            per_second: 1,
            burst: 1,
        };
    });
    let peer = Some("198.51.100.4:4000");
    let screened = read_realm(&product, "acme", "not.a.token", peer).await;
    let paced = read_realm(&product, "acme", "not.a.token", peer).await;
    assert_eq!(
        (screened.status, paced.status),
        (StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS),
        "a token refused unread still spends the pace of its address"
    );
}

#[actix_web::test]
async fn a_call_that_finds_every_unauthenticated_place_held_is_busy_at_once() {
    let (mut product, storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", &Capability::ALL).await;
    product.admin_brake = brake(|bounds| bounds.unauthenticated = 1);
    let held = product
        .admin_brake
        .take_unauthenticated_place(None, product.clock.read_monotonic())
        .expect("the one place");
    let located = storage.count_realm_locations();

    let busy = read_realm(&product, "acme", &token, None).await;
    assert_eq!(
        (busy.status, busy.retry_after.as_deref(), busy.code),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("1"),
            json!("auth.admin_busy")
        )
    );
    assert_eq!(
        storage.count_realm_locations(),
        located,
        "busy before the read of the realm"
    );
    drop(held);
    assert_eq!(
        read_realm(&product, "acme", &token, None).await.status,
        StatusCode::OK
    );
}

/// Calls with forged tokens from each of `peers` on four tenants, the read
/// of whose realms waits, with the defaults of a pool of 20: five places for
/// the calls not yet authenticated, three of them for one network. Gives the
/// calls refused at once, how the administrator of a fifth tenant from
/// another network is answered meanwhile, then the others once let go.
async fn call_while_networks_check(
    peers: &[String],
    held: usize,
) -> (Vec<StatusCode>, Answer, Vec<StatusCode>) {
    let (mut product, storage) = MemoryStorage::wire();
    for realm in ["r1", "r2", "r3", "r4"] {
        create_realm(&product, realm).await;
    }
    let scope = create_realm(&product, "r5").await;
    let token = create_administrator(&product, "r5", scope, "operator", &Capability::ALL).await;
    product.admin_brake = Arc::new(AdminBrake::new(AdminBounds::for_pool(20)));
    let later = product.now().unix_timestamp() + 300;
    let app = Rc::new(
        test::init_service(
            App::new().configure(register_data_plane(web::Data::new(product.clone()))),
        )
        .await,
    );
    let call = |realm: &str, token: &str, peer: &str| {
        let request = test::TestRequest::get()
            .uri(&format!("/admin/v1/realms/{realm}"))
            .insert_header((AUTHORIZATION, format!("Bearer {token}")))
            .peer_addr(format!("[{peer}]:4000").parse().expect("an address"))
            .to_request();
        let app = Rc::clone(&app);
        async move { test::call_service(&*app, request).await.status() }
    };
    storage.hold_locations(&["r1", "r2", "r3", "r4"]);
    let located = storage.count_realm_locations();
    let answered = Rc::new(RefCell::new(Vec::new()));
    let checking: Vec<_> = (0..peers.len())
        .map(|index| {
            let realm = format!("r{}", index % 4 + 1);
            let checked = call(&realm, &forge_token(&realm, later), &peers[index]);
            let answered = Rc::clone(&answered);
            actix_web::rt::spawn(async move {
                let status = checked.await;
                answered.borrow_mut().push(status);
                status
            })
        })
        .collect();
    let refused = peers.len() - held;
    let refused_and_held = async {
        while answered.borrow().len() < refused || storage.count_realm_locations() < located + held
        {
            sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(Duration::from_secs(5), refused_and_held)
        .await
        .expect("every call refused or held");
    assert_eq!(storage.count_realm_locations(), located + held);
    let at_once = answered.borrow().clone();

    let administrator = timeout(
        Duration::from_secs(5),
        read_realm(&product, "r5", &token, Some("198.51.100.9:4000")),
    );
    let administrator = administrator.await.expect("answered while the others wait");
    storage.let_reads_go();
    for waited in checking {
        waited.await.expect("answered");
    }
    let checked = answered.borrow()[refused..].to_vec();
    (at_once, administrator, checked)
}

#[actix_web::test]
async fn the_calls_of_one_network_still_checking_leave_places_to_the_administrators_of_others() {
    let peers: Vec<_> = (1..=8)
        .map(|subnet| format!("2001:db8:7:{subnet}::1"))
        .collect();
    let (at_once, administrator, checked) = call_while_networks_check(&peers, 3).await;

    assert_eq!(at_once, [StatusCode::SERVICE_UNAVAILABLE; 5]);
    assert_eq!(administrator.status, StatusCode::OK);
    assert_eq!(checked, [StatusCode::UNAUTHORIZED; 3]);
}

/// Half the places for each network, rounded up: two of them hold all five.
#[actix_web::test]
async fn the_calls_of_two_networks_still_checking_keep_every_administrator_busy() {
    let peers = [
        "2001:db8:7:1::1",
        "2001:db8:7:2::1",
        "2001:db8:7:3::1",
        "2001:db8:8:1::1",
        "2001:db8:8:2::1",
    ]
    .map(String::from);
    let (at_once, administrator, checked) = call_while_networks_check(&peers, 5).await;

    assert!(at_once.is_empty(), "{at_once:?}");
    assert_eq!(
        (administrator.status, administrator.code),
        (StatusCode::SERVICE_UNAVAILABLE, json!("auth.admin_busy"))
    );
    assert_eq!(checked, [StatusCode::UNAUTHORIZED; 5]);
}

#[actix_web::test]
async fn a_tenant_or_a_plane_whose_places_are_held_is_busy_and_a_stranger_never_learns_it() {
    let (mut product, _storage) = MemoryStorage::wire();
    let acme = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", acme, "operator", &Capability::ALL).await;
    let globex = create_realm(&product, "globex").await;
    let other =
        create_administrator(&product, "globex", globex, "operator", &Capability::ALL).await;
    let forged = forge_token("acme", product.now().unix_timestamp() + 300);
    let now = product.clock.read_monotonic();

    product.admin_brake = brake(|bounds| bounds.calls_per_tenant = 1);
    let held = product
        .admin_brake
        .hold_call(acme, now)
        .expect("the tenant's place");
    let busy = read_realm(&product, "acme", &token, None).await;
    assert_eq!(
        (busy.status, busy.retry_after.as_deref(), busy.code),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("1"),
            json!("auth.admin_busy")
        )
    );
    let stranger = read_realm(&product, "acme", &forged, None).await;
    assert_eq!(
        stranger.status,
        StatusCode::UNAUTHORIZED,
        "checked before any place of a tenant"
    );
    assert_eq!(
        read_realm(&product, "globex", &other, None).await.status,
        StatusCode::OK
    );
    drop(held);
    assert_eq!(
        read_realm(&product, "acme", &token, None).await.status,
        StatusCode::OK
    );

    product.admin_brake = brake(|bounds| bounds.calls = 1);
    let held = product
        .admin_brake
        .hold_call(acme, now)
        .expect("the plane's place");
    let busy = read_realm(&product, "globex", &other, None).await;
    assert_eq!(
        (busy.status, busy.code),
        (StatusCode::SERVICE_UNAVAILABLE, json!("auth.admin_busy"))
    );
    drop(held);
}

#[actix_web::test]
async fn a_realm_past_its_burst_is_refused_with_429_and_paces_again_as_time_goes() {
    let (mut product, _storage, clock) = MemoryStorage::wire_with_clock();
    let acme = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", acme, "operator", &Capability::ALL).await;
    let globex = create_realm(&product, "globex").await;
    let other =
        create_administrator(&product, "globex", globex, "operator", &Capability::ALL).await;
    product.admin_brake = brake(|bounds| {
        bounds.realm = Pace {
            per_second: 1,
            burst: 2,
        };
    });

    for _ in 0..2 {
        assert_eq!(
            read_realm(&product, "acme", &token, None).await.status,
            StatusCode::OK
        );
    }
    let refused = read_realm(&product, "acme", &token, None).await;
    assert_eq!(
        (refused.status, &refused.code),
        (
            StatusCode::TOO_MANY_REQUESTS,
            &json!("auth.admin_requests_too_frequent")
        )
    );
    assert_eq!(read_whole_seconds(&refused), 1);
    assert_eq!(
        read_realm(&product, "globex", &other, None).await.status,
        StatusCode::OK
    );
    clock.advance(Duration::from_secs(1));
    assert_eq!(
        read_realm(&product, "acme", &token, None).await.status,
        StatusCode::OK
    );
}

/// Each connection is handed to the next worker: were each to keep a brake
/// of its own, an address would pass once per worker.
#[actix_web::test]
async fn every_worker_of_a_node_paces_an_address_on_one_budget() {
    let workers = thread::available_parallelism().map_or(1, usize::from);
    assert!(workers >= 2, "{workers} worker: the test proves nothing");
    let stop = Arc::new(AtomicBool::new(false));
    let (announce, announced) = mpsc::channel();
    let serving = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            System::new().block_on(async move {
                let (mut product, _storage) = MemoryStorage::wire();
                create_realm(&product, "acme").await;
                product.admin_brake = brake(|bounds| {
                    bounds.address = Pace {
                        per_second: 1,
                        burst: 1,
                    };
                });
                let any_port = SocketAddr::from(([127, 0, 0, 1], 0));
                let asked = PlaneAddresses {
                    data: any_port,
                    ops: any_port,
                };
                let options = ShutdownOptions {
                    drain_delay_seconds: 0,
                    drain_timeout_seconds: 1,
                };
                let product = web::Data::new(product);
                let mount = register_data_plane(product.clone());
                let planes = bind_planes_with(asked, options, product, mount)
                    .map_err(|refused| refused.source)?;
                let _ = announce.send(planes.addresses.data);
                planes
                    .run_until(async {
                        while !stop.load(Ordering::SeqCst) {
                            sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
            })
        })
    };
    let address = announced
        .recv_timeout(Duration::from_secs(10))
        .expect("bound in time");
    let token = forge_token("acme", i64::MAX);

    let statuses: Vec<String> = (0..2 * workers)
        .map(|_| {
            let mut stream = TcpStream::connect(address).expect("a connection");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("a timeout");
            write!(
                stream,
                "GET /admin/v1/realms/acme HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .expect("sent");
            let mut response = String::new();
            stream.read_to_string(&mut response).expect("an answer");
            response.split(' ').nth(1).unwrap_or_default().to_owned()
        })
        .collect();
    stop.store(true, Ordering::SeqCst);
    serving.join().expect("the planes stop").expect("served");

    assert_eq!(statuses[0], "401", "{statuses:?}");
    assert!(
        statuses[1..].iter().all(|status| status == "429"),
        "{statuses:?}"
    );
}

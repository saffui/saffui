//! What the end of browser sessions costs the database: as many statements
//! whatever the number of clients it tells, of sessions it ends, and of
//! pairs it keeps past the hundred it signs at once; counted on the wire
//! between the pool and Postgres.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use pgcore::APP_ROLE;
use pgcore::connect::plan_connection;
use pgcore::pool::{PoolSettings, build_pool};
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::error::ErrorCode;
use saffui_core::login::enroll::{begin_totp_enrollment, confirm_totp_enrollment};
use saffui_core::login::session::SessionTicket;
use saffui_core::oidc::logout::confirm_logout;
use saffui_core::ports::crypto::{
    CryptoFailure, GeneratedSigningKey, KeyCheckLane, KeyMakingFailure, KeyMakingGuard,
    SignatureAlgorithm, SignedSet, Signer, SigningSet, SigningTurn,
};
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::crypto::{PredictableCodes, WeakSigner};
use saffui_core::testkit::fixtures::{
    Application, CodeFlow, create_person, create_realm, register_application, run_code_flow,
};
use store::PgStorage;

use crate::support;

const CALLBACK: &str = "https://app.example.org/cb";
const PASSWORD: &str = "correct horse battery";
const POSTED: &str = "https://rp.saffui.github.io/backchannel";

/// Counts the statements that cross it: each simple query, and each sync of
/// the extended protocol, is one round trip.
pub(super) struct Counted {
    address: SocketAddr,
    statements: Arc<AtomicUsize>,
    /// Each simple query, and the name of each statement run, in order.
    pub(super) sent: Arc<Mutex<Vec<String>>>,
}

/// What a message of a frontend runs, if anything: its text, or the name it
/// was prepared under, after that of its portal.
fn read_statement(message: &[u8]) -> Option<String> {
    let part = match message[0] {
        b'Q' => 0,
        b'B' => 1,
        _ => return None,
    };
    let named = message[5..].split(|byte| *byte == 0).nth(part)?;
    Some(String::from_utf8_lossy(named).into_owned())
}

/// Reads one message of a frontend, its type first unless it is the first.
fn read_message(stream: &mut TcpStream, first: bool) -> Option<Vec<u8>> {
    let mut head = vec![0; if first { 4 } else { 5 }];
    stream.read_exact(&mut head).ok()?;
    let length = u32::from_be_bytes(head[head.len() - 4..].try_into().ok()?);
    let mut body = vec![0; usize::try_from(length).ok()?.checked_sub(4)?];
    stream.read_exact(&mut body).ok()?;
    head.extend(body);
    Some(head)
}

fn start_counting(target: SocketAddr) -> Counted {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("an address");
    let statements = Arc::new(AtomicUsize::new(0));
    let sent = Arc::<Mutex<Vec<String>>>::default();
    let (counted, kept) = (Arc::clone(&statements), Arc::clone(&sent));
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let Ok(server) = TcpStream::connect(target) else {
                continue;
            };
            let (mut from_server, mut to_client) = (
                server.try_clone().expect("the server"),
                client.try_clone().expect("the client"),
            );
            thread::spawn(move || {
                let _ = std::io::copy(&mut from_server, &mut to_client);
                let _ = to_client.shutdown(Shutdown::Both);
            });
            let (counted, kept) = (Arc::clone(&counted), Arc::clone(&kept));
            thread::spawn(move || {
                let (mut client, mut server) = (client, server);
                let mut first = true;
                while let Some(message) = read_message(&mut client, first) {
                    if !first && (message[0] == b'S' || message[0] == b'Q') {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    if !first && let Some(statement) = read_statement(&message) {
                        kept.lock().expect("no panic").push(statement);
                    }
                    first = false;
                    if server.write_all(&message).is_err() {
                        break;
                    }
                }
                let _ = server.shutdown(Shutdown::Both);
            });
        }
    });
    Counted {
        address,
        statements,
        sent,
    }
}

/// A product on Postgres whose pool reaches it through `counted`.
pub(super) async fn wire_counted() -> (App, TestDatabase, Counted) {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let written = database.connection_string(APP_ROLE);
    let port = written
        .split_whitespace()
        .find_map(|part| part.strip_prefix("port="))
        .and_then(|port| port.parse().ok())
        .expect("the port of the cluster");
    let counted = start_counting(SocketAddr::from(([127, 0, 0, 1], port)));
    let through = written.replace(
        &format!("port={port}"),
        &format!("port={}", counted.address.port()),
    );
    let plan = plan_connection(&through, None, None).expect("a plan");
    let pool = build_pool(&plan, PoolSettings::default()).expect("a pool");
    let window = pgcore::migrate::window::SchemaWindow::of_exactly(pgcore::migrate::EMBEDDED);
    app.storage = Arc::new(PgStorage::new(pool, window));
    (app, database, counted)
}

/// Signs `ada` in through the portal, for a session of her own.
async fn sign_in(app: &App) -> SessionTicket {
    let flow = CodeFlow {
        realm: "acme",
        client_id: "portal",
        client_secret: None,
        redirect_uri: CALLBACK,
        scope: "openid",
        username: "ada",
        password: PASSWORD,
    };
    run_code_flow(app, flow).await.ticket
}

/// A realm with `ada`, the portal she signs in through, and `clients`
/// applications posted at an address: written by the superuser, the trigger
/// that keeps them as an administrator made them lifted, as the same in each
/// tree measured.
async fn prepare(app: &App, database: &TestDatabase, clients: usize) -> RealmScope {
    let scope = create_realm(app, "acme").await;
    create_person(app, scope, "ada", PASSWORD).await;
    for client_id in
        std::iter::once("portal".to_owned()).chain((0..clients).map(|at| format!("posted-{at:03}")))
    {
        let application = Application {
            client_id: &client_id,
            redirect_uri: CALLBACK,
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: false,
        };
        register_application(app, scope, application).await;
    }
    support::run_as_superuser(
        database,
        &format!(
            "SET session_replication_role = replica;
             UPDATE clients SET backchannel_logout_uri = '{POSTED}' WHERE client_id <> 'portal'"
        ),
    )
    .await;
    scope
}

/// Writes that each session served each client but the portal.
async fn serve(database: &TestDatabase, sessions: &[&SessionTicket], clients: usize) {
    let mut statements = String::new();
    for ticket in sessions {
        let _ = write!(
            statements,
            "INSERT INTO session_clients (tenant_id, realm_id, session_id, client_id,
                                          first_served_at, expires_at)
             SELECT session.tenant_id, session.realm_id, session.session_id, client.client_id,
                    now(), session.expires_at
             FROM sessions AS session, clients AS client
             WHERE session.session_id = '{}' AND client.client_id LIKE 'posted-%'
               AND client.client_id < 'posted-{clients:03}';",
            ticket.session
        );
    }
    support::run_as_superuser(database, &statements).await;
}

/// How many statements a sign-out sends that tells `clients` clients.
async fn count_sign_out(clients: usize) -> usize {
    let (app, database, counted) = wire_counted().await;
    prepare(&app, &database, clients).await;
    let ticket = sign_in(&app).await;
    serve(&database, &[&ticket], clients).await;

    let before = counted.statements.load(Ordering::SeqCst);
    confirm_logout(&app, "acme", &ticket)
        .await
        .expect("a sign-out");
    counted.statements.load(Ordering::SeqCst) - before
}

/// How many statements the setting up of a factor sends that ends `ended`
/// sessions, each served by `clients` clients.
async fn count_factor_set_up(ended: usize, clients: usize) -> usize {
    let (app, database, counted) = wire_counted().await;
    prepare(&app, &database, clients).await;
    let mut others = Vec::with_capacity(ended);
    for _ in 0..ended {
        others.push(sign_in(&app).await);
    }
    serve(&database, &others.iter().collect::<Vec<_>>(), clients).await;
    let owner = sign_in(&app).await;
    let secret = begin_totp_enrollment(&app, "acme", Some(&owner))
        .await
        .expect("a secret to enroll")
        .typed_secret;
    let seconds = u64::try_from(app.now().unix_timestamp()).expect("after 1970");
    let code = PredictableCodes::compute_from_text(&secret, seconds);

    let before = counted.statements.load(Ordering::SeqCst);
    let password = Secret::new(PASSWORD.as_bytes().to_vec());
    let confirmed = confirm_totp_enrollment(&app, "acme", Some(&owner), password, &code, None, &[]);
    confirmed.await.expect("a factor set up");
    counted.statements.load(Ordering::SeqCst) - before
}

/// A sign-out that tells one client, ten or a hundred, and a factor that
/// ends one session or ten of a client each, or forty or forty-five of three
/// clients each: as many statements each, the pairs past the hundred kept by
/// the statement that reads them, whatever it keeps.
#[tokio::test]
async fn the_end_of_sessions_sends_as_many_statements_whatever_it_tells() {
    let mut sign_outs = Vec::new();
    for clients in [1, 10, 100] {
        sign_outs.push((clients, count_sign_out(clients).await));
    }
    let mut set_ups = Vec::new();
    for (ended, clients) in [(1, 1), (10, 1), (40, 3), (45, 3)] {
        set_ups.push((ended * clients, count_factor_set_up(ended, clients).await));
    }
    if let Ok(out) = std::env::var("SAFFUI_STATEMENTS_OUT") {
        let said = format!(
            "sign-out (clients, statements): {sign_outs:?}\nfactor (pairs, statements): {set_ups:?}\n"
        );
        std::fs::write(out, said).expect("written");
    }

    assert!(
        sign_outs
            .iter()
            .all(|(_, counted)| *counted == sign_outs[0].1),
        "{sign_outs:?}"
    );
    assert!(
        set_ups.iter().all(|(_, counted)| *counted == set_ups[0].1),
        "{set_ups:?}"
    );
}

/// A signer whose turns each take 300 ms on the one place of a share, taken
/// at once or not at all, as a node of a small pool cuts it: what signs on it
/// holds its unit of work and its connection.
struct SlowSigner(WeakSigner, Arc<tokio::sync::Semaphore>);

impl SlowSigner {
    fn new() -> Self {
        Self(
            WeakSigner::default(),
            Arc::new(tokio::sync::Semaphore::new(1)),
        )
    }
}

#[async_trait::async_trait]
impl Signer for SlowSigner {
    fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
        self.0.signs_in(algorithm)
    }

    async fn generate_key(
        &self,
        algorithm: SignatureAlgorithm,
        guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
        self.0.generate_key(algorithm, guard).await
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        self.0.sign(algorithm, private_key, message)
    }

    async fn sign_all(
        &self,
        sets: Vec<SigningSet<'_>>,
        turn: SigningTurn,
    ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
        let place = Arc::clone(&self.1).try_acquire_owned();
        let _place = place.map_err(|_| KeyMakingFailure::TenantBusy)?;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        self.0.sign_all(sets, turn).await
    }

    async fn check_client_keys(
        &self,
        keys: Vec<(SignatureAlgorithm, serde_json::Value)>,
        lane: KeyCheckLane,
        guard: KeyMakingGuard,
    ) -> Result<bool, KeyMakingFailure> {
        self.0.check_client_keys(keys, lane, guard).await
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_jwk: &serde_json::Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure> {
        self.0.verify(algorithm, public_jwk, message, signature)
    }
}

/// Eight sign-outs of one tenant at once, each of three clients, on a pool of
/// four connections, while a turn takes 300 ms on the one place of the share:
/// one signs, the others keep their pairs at once and end all the same, and
/// a unit of another tenant opens at once.
#[tokio::test]
async fn sign_outs_that_find_no_place_keep_their_pairs_and_leave_the_pool_to_another_tenant() {
    let pool = PoolSettings {
        max_size: 4,
        ..PoolSettings::default()
    };
    let (mut app, database) = support::wire_on_postgres(pool).await;
    app.signer = Arc::new(SlowSigner::new());
    prepare(&app, &database, 3).await;
    let mut tickets = Vec::new();
    for _ in 0..8 {
        tickets.push(sign_in(&app).await);
    }
    serve(&database, &tickets.iter().collect::<Vec<_>>(), 3).await;
    let elsewhere = create_realm(&app, "globex").await;
    let app = Arc::new(app);
    let ending: Vec<_> = tickets
        .into_iter()
        .map(|ticket| {
            let app = Arc::clone(&app);
            tokio::spawn(async move {
                let ended = confirm_logout(&app, "acme", &ticket).await;
                ended.map(|_| ()).map_err(|failure| failure.code)
            })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let started = std::time::Instant::now();
    let work = app.storage.begin(elsewhere).await.expect("a unit");
    let took = started.elapsed();

    drop(work);
    let mut ended = Vec::new();
    for one in ending {
        ended.push(one.await.expect("a sign-out"));
    }
    assert!(took < std::time::Duration::from_millis(50), "{took:?}");
    assert!(ended.iter().all(Result::is_ok), "{ended:?}");
    let kept = count_kept_pairs(&database).await;
    assert!(
        kept >= 3 && kept % 3 == 0,
        "{kept}: those that found no place"
    );
}

/// Eight confirmations of one session at once, on a pool of four connections,
/// while its tokens take 300 ms to sign: the first ends it, the others are
/// told at once that the node is busy, holding no connection, and a unit of
/// another tenant opens at once.
#[tokio::test]
async fn endings_of_one_session_wait_for_no_other_and_leave_the_pool_to_another_tenant() {
    let pool = PoolSettings {
        max_size: 4,
        ..PoolSettings::default()
    };
    let (mut app, database) = support::wire_on_postgres(pool).await;
    app.signer = Arc::new(SlowSigner::new());
    prepare(&app, &database, 3).await;
    let ticket = sign_in(&app).await;
    serve(&database, &[&ticket], 3).await;
    let elsewhere = create_realm(&app, "globex").await;
    let app = Arc::new(app);
    let cookie = ticket.write();
    let ending: Vec<_> = (0..8)
        .map(|_| {
            let app = Arc::clone(&app);
            let ticket = SessionTicket::parse(&cookie).expect("a ticket");
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let ended = confirm_logout(&app, "acme", &ticket).await;
                (
                    ended.map(|_| ()).map_err(|failure| failure.code),
                    started.elapsed(),
                )
            })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let started = std::time::Instant::now();
    let work = app.storage.begin(elsewhere).await.expect("a unit");
    let took = started.elapsed();

    drop(work);
    let mut answered = Vec::new();
    for one in ending {
        answered.push(one.await.expect("a confirmation"));
    }
    assert!(took < std::time::Duration::from_millis(50), "{took:?}");
    let ended = answered.iter().filter(|(ended, _)| ended.is_ok()).count();
    assert_eq!(ended, 1, "{answered:?}");
    let busy = answered.iter().filter(|(ended, waited)| {
        *ended == Err(ErrorCode::StorageUnavailable)
            && *waited < std::time::Duration::from_millis(200)
    });
    assert_eq!(busy.count(), 7, "{answered:?}");
}

/// A session the password alone opened, with a live refresh token, is held
/// by an answer in flight that serves it a client for the first time, while
/// ada sets up her factor: the factor is set up all the same, the token is
/// revoked, the held session answers no more from the commit on, and once
/// the answer is done it is ended and every client it served is told, that
/// one included.
#[tokio::test]
async fn a_factor_set_up_while_a_session_is_held_passes_it_over_then_ends_it() {
    use saffui_core::login::session::{SessionState, find_answering_session, read_live_subject};

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = prepare(&app, &database, 3).await;
    let held = sign_in(&app).await;
    serve(&database, &[&held], 2).await;
    let token = keep_a_refresh_token(&app, scope, held.session).await;
    let owner = sign_in(&app).await;
    let secret = begin_totp_enrollment(&app, "acme", Some(&owner))
        .await
        .expect("a secret to enroll")
        .typed_secret;
    let seconds = u64::try_from(app.now().unix_timestamp()).expect("after 1970");
    let code = PredictableCodes::compute_from_text(&secret, seconds);
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let holding = holder.record_served_client(held.session, "posted-002", app.now());
    assert!(holding.await.is_ok(), "the session held");
    let app = Arc::new(app);
    let started = std::time::Instant::now();
    let setting_up = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let password = Secret::new(PASSWORD.as_bytes().to_vec());
            let set_up =
                confirm_totp_enrollment(&app, "acme", Some(&owner), password, &code, None, &[]);
            set_up.await.map_err(|failure| failure.code)
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let answering = find_answering_session(&app, work.as_mut(), &held).await;
    let subject = read_live_subject(&app, work.as_mut(), held.session).await;
    drop(work);
    let waits = !setting_up.is_finished();
    holder.commit().await.expect("a commit");
    let set_up = setting_up.await.expect("the setting up");
    let took = started.elapsed();

    assert_eq!(set_up, Ok(()));
    assert!(answering.expect("a read").is_none(), "no answer to it");
    assert!(subject.expect("a read").is_none(), "no token from it");
    assert!(waits, "its end waits for the answer in flight");
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(held.session).await.expect("a read");
    assert_eq!(
        read.map(|read| read.session.state),
        Some(SessionState::Ended)
    );
    assert_eq!(
        count_kept_pairs(&database).await,
        3,
        "its clients are told, that of the answer included"
    );
    let stored = work.read_refresh_token(&token).await.expect("a read");
    assert!(stored.expect("its token").revoked_at.is_some(), "revoked");
    let superuser = support::connect(&database, "postgres").await;
    let envelope: String = superuser
        .query_one(
            "SELECT convert_from(envelope, 'UTF8') FROM audit_events
             WHERE kind = 'authenticator.enrolled'",
            &[],
        )
        .await
        .expect("the enrollment in the chain")
        .get(0);
    let told: serde_json::Value = serde_json::from_str(&envelope).expect("an envelope");
    assert_eq!(told["payload"]["sessions_held"], 1);
    let named = [held.session.to_string()];
    assert_eq!(
        told["payload"]["held_session_ids"],
        serde_json::json!(named)
    );
    let marks = "SELECT session_id FROM session_endings";
    let marked = superuser.query_one(marks, &[]).await.expect("one mark");
    assert_eq!(marked.get::<_, uuid::Uuid>(0), held.session, "asked to end");
}

/// A refresh token of `session`, live, kept in its own family; its digest.
async fn keep_a_refresh_token(app: &App, scope: RealmScope, session: uuid::Uuid) -> Vec<u8> {
    use saffui_core::tokens::store::RefreshToken;

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(session).await.expect("a read");
    let person = read.expect("the session").session.person;
    let token = RefreshToken {
        token_digest: vec![9; 32],
        family: uuid::Uuid::from_u128(77),
        client_id: "portal".to_owned(),
        person,
        session,
        scopes: vec!["openid".to_owned()],
        claims: None,
        issued_at: app.now(),
        expires_at: app.now() + time::Duration::minutes(30),
    };
    work.insert_refresh_token(&token).await.expect("a token");
    work.commit().await.expect("a commit");
    token.token_digest
}

/// The same with a security key: set up, the held session ended once its
/// answer is done, and its clients told.
#[tokio::test]
async fn a_key_set_up_while_a_session_is_held_passes_it_over_then_ends_it() {
    use saffui_core::login::enroll::{begin_key_enrollment, finish_key_enrollment};
    use saffui_core::login::session::SessionState;
    use saffui_core::testkit::crypto::TrustingKeys;

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = prepare(&app, &database, 3).await;
    let held = sign_in(&app).await;
    serve(&database, &[&held], 2).await;
    let owner = sign_in(&app).await;
    let password = Secret::new(PASSWORD.as_bytes().to_vec());
    let options = begin_key_enrollment(&app, "acme", Some(&owner), password, None, &[]).await;
    let answer = TrustingKeys::answer_enrollment(&options.expect("a started enrollment"), "k1");
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let holding = holder.record_served_client(held.session, "posted-002", app.now());
    assert!(holding.await.is_ok(), "the session held");
    let app = Arc::new(app);
    let setting_up = {
        let app = Arc::clone(&app);
        tokio::spawn(async move {
            let set_up = finish_key_enrollment(&app, "acme", Some(&owner), &answer);
            set_up.await.map_err(|failure| failure.code)
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let waits = !setting_up.is_finished();
    holder.commit().await.expect("a commit");

    assert_eq!(setting_up.await.expect("the setting up"), Ok(()));
    assert!(waits, "its end waits for the answer in flight");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(held.session).await.expect("a read");
    let state = read.map(|read| read.session.state);
    assert_eq!(state, Some(SessionState::Ended));
    assert_eq!(count_kept_pairs(&database).await, 3, "its clients are told");
}

/// The oldest of fifty sessions is held by an answer to it in flight: a
/// sign-in past the most passes it over at once, and the next sign-in, once
/// the answer is done, ends it.
#[tokio::test]
async fn a_sign_in_past_the_most_passes_over_a_held_session_and_the_next_ends_it() {
    use saffui_core::login::session::{MOST_BROWSER_SESSIONS, SessionState};

    // On the clock of the machine: the sessions are opened in the order told.
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = prepare(&app, &database, 0).await;
    let oldest = sign_in(&app).await;
    for _ in 1..MOST_BROWSER_SESSIONS {
        sign_in(&app).await;
    }
    let mut holder = app.storage.begin(scope).await.expect("a unit of work");
    let holding = holder.record_served_client(oldest.session, "portal", app.now());
    assert!(holding.await.is_ok(), "the session held");

    let started = std::time::Instant::now();
    sign_in(&app).await;
    let took = started.elapsed();

    let passed_over = read_state(&app, scope, oldest.session).await;
    holder.commit().await.expect("a commit");
    sign_in(&app).await;
    let ended = read_state(&app, scope, oldest.session).await;

    assert!(took < std::time::Duration::from_millis(200), "{took:?}");
    assert_eq!(passed_over, Some(SessionState::Active), "passed over");
    assert_eq!(ended, Some(SessionState::Ended), "the next ends it");
}

/// The state of `session`, as a unit reads it.
async fn read_state(
    app: &App,
    scope: RealmScope,
    session: uuid::Uuid,
) -> Option<saffui_core::login::session::SessionState> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let read = work.read_session(session).await.expect("a read");
    read.map(|read| read.session.state)
}

/// How many pairs of a session and its client are kept, read past row
/// security.
async fn count_kept_pairs(database: &TestDatabase) -> i64 {
    let superuser = support::connect(database, "postgres").await;
    let row = superuser
        .query_one("SELECT count(*) FROM backchannel_deferred", &[])
        .await
        .expect("a count");
    row.get(0)
}

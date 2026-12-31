//! An application wired on a database of its own, and sessions opened on
//! that database by hand.

pub mod locks;

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use deadpool_postgres::Timeouts;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::migrate::window::SchemaWindow;
use pgcore::pool::{PoolSettings, build_pool};
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::error::Failure;
use saffui_core::events::webhooks::StopReason;
use saffui_core::login::session::{self, EndedPast, ServedFactor, Session, SessionTicket};
use saffui_core::ports::documents::{RegistrationDocuments, SelfRegisteredDocuments};
use saffui_core::ports::storage::UnitOfWork;
use saffui_core::settings::{PublicOrigin, Settings};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::clock::{FixedClock, MachineClock};
use saffui_core::testkit::contract::deliveries::{DeliveryRow, Ledger};
use saffui_core::testkit::contract::outbox::Passage;
use saffui_core::testkit::crypto::{
    InstantHasher, PredictableCodes, TransparentSealer, TrustingKeys, WeakSigner,
};
use saffui_core::testkit::digest::WeakDigester;
use saffui_core::testkit::fixtures::prove_password_of;
use saffui_core::testkit::random::CountingRandom;
use store::PgStorage;
use store::notice_relay::PgNoticeRelay;
use store::relay::PgRelay;
use store::webhook_relay::PgWebhookRelay;
use tokio_postgres::Client;
use uuid::Uuid;

/// Opens a session as the core does, for a person who just proved the
/// password they have, one given to them when they have none.
pub async fn open_session(
    app: &App,
    work: &mut dyn UnitOfWork,
    person: Uuid,
    served: Option<ServedFactor>,
) -> Result<(Session, SessionTicket, EndedPast), Failure> {
    let password = prove_password_of(app, work, person).await;
    session::open_session(app, work, person, password, served).await
}

pub async fn wire_on_postgres(pool: PoolSettings) -> (App, TestDatabase) {
    let database = TestDatabase::create(EMBEDDED).await;
    let pool = build_pool(&database.plan(APP_ROLE), pool).expect("a pool");
    let app = App {
        features: saffui_core::features::Features::default(),
        settings: Settings::reached_directly(
            PublicOrigin::parse("https://id.example.test").expect("an origin"),
        ),
        storage: Arc::new(PgStorage::new(pool, SchemaWindow::of_exactly(EMBEDDED))),
        clock: Arc::new(FixedClock::default()),
        // Each test has a database of its own: identifiers need only differ within one.
        random: Arc::new(CountingRandom::default()),
        digester: Arc::new(WeakDigester),
        sealer: Arc::new(TransparentSealer),
        signer: Arc::new(WeakSigner::default()),
        hasher: Arc::new(InstantHasher),
        one_time_codes: Arc::new(PredictableCodes::default()),
        security_keys: Arc::new(TrustingKeys::default()),
        documents: Arc::new(saffui_core::testkit::documents::PublishingClients::default()),
        registration_documents: Arc::new(RegistrationDocuments::new(
            saffui_core::testkit::documents::PublishingClients::default(),
        )),
        self_registered_documents: Arc::new(SelfRegisteredDocuments::new(
            saffui_core::testkit::documents::PublishingClients::default(),
        )),
        published_keys: Arc::default(),
        hashing_shares: Arc::new(saffui_core::login::fairness::HashingShares::new(4)),
        decision_shares: Arc::default(),
        key_shares: Arc::default(),
        registration_key_shares: Arc::default(),
        published_key_shares: Arc::default(),
        self_registered_key_shares: Arc::default(),
        admin_brake: Arc::default(),
        push_pace: Arc::default(),
        decoy_hash: Arc::new(OnceLock::new()),
    };
    (app, database)
}

/// `app` on a pool of its own, which waits `patience` at most, for the one
/// call a test measures: what comes before goes through `app`. `patience`
/// bounds the opening of a connection too, so one is open already.
pub async fn wait_at_most(app: &App, database: &TestDatabase, patience: Duration) -> App {
    let settings = PoolSettings {
        wait_timeout: patience,
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), settings).expect("a pool");
    let opened = pool.timeout_get(&Timeouts::default()).await;
    drop(opened.expect("a connection"));
    App {
        storage: Arc::new(PgStorage::new(pool, SchemaWindow::of_exactly(EMBEDDED))),
        ..app.clone()
    }
}

/// As [`wire_on_postgres`], on the clock of the machine: the database judges
/// its outbox by the same one.
pub async fn wire_on_the_clock_of_postgres() -> (App, TestDatabase) {
    let (mut app, database) = wire_on_postgres(PoolSettings::default()).await;
    app.clock = Arc::new(MachineClock::default());
    (app, database)
}

/// Fails unless the clock of `app` stands more than ten minutes from the one
/// of the database, which a test that keeps the clock of its node needs.
pub async fn assert_clock_away(app: &App, database: &TestDatabase) {
    let away: bool = connect(database, "saffui_owner")
        .await
        .query_one(
            "SELECT abs(extract(epoch FROM now() - $1)) > 600",
            &[&app.clock.now()],
        )
        .await
        .expect("the two clocks")
        .get(0);
    assert!(
        away,
        "the clock of the node stands near the one of the database"
    );
}

/// Every instant of the outbox is moved back: what the database finds is an
/// outbox that waited that long. The owner is bound by row security as any
/// role, unless it lifts it, in a transaction that puts it back.
pub struct AgedOutbox<'a>(pub &'a TestDatabase);

#[async_trait::async_trait]
impl Passage for AgedOutbox<'_> {
    async fn let_pass(&self, time: time::Duration) {
        connect(self.0, "saffui_owner")
            .await
            .batch_execute(&format!(
                "BEGIN;
                 ALTER TABLE outbox_messages NO FORCE ROW LEVEL SECURITY;
                 UPDATE outbox_messages
                 SET next_attempt_at = next_attempt_at - make_interval(secs => {0}),
                     expires_at = expires_at - make_interval(secs => {0}),
                     created_at = created_at - make_interval(secs => {0}),
                     claimed_until = claimed_until - make_interval(secs => {0});
                 ALTER TABLE outbox_messages FORCE ROW LEVEL SECURITY;
                 COMMIT;",
                time.as_seconds_f64()
            ))
            .await
            .expect("an outbox that waited");
    }
}

/// Every webhook is moved back, as [`AgedOutbox`] moves what waits: the
/// database writes the instant of one itself.
pub struct AgedWebhooks<'a>(pub &'a TestDatabase);

#[async_trait::async_trait]
impl Passage for AgedWebhooks<'_> {
    async fn let_pass(&self, time: time::Duration) {
        connect(self.0, "saffui_owner")
            .await
            .batch_execute(&format!(
                "BEGIN;
                 ALTER TABLE webhooks NO FORCE ROW LEVEL SECURITY;
                 UPDATE webhooks SET created_at = created_at - make_interval(secs => {});
                 ALTER TABLE webhooks FORCE ROW LEVEL SECURITY;
                 COMMIT;",
                time.as_seconds_f64()
            ))
            .await
            .expect("webhooks opened before");
    }
}

/// Every client is turned off earlier, as [`AgedOutbox`] moves what waits.
pub struct AgedClosings<'a>(pub &'a TestDatabase);

#[async_trait::async_trait]
impl Passage for AgedClosings<'_> {
    async fn let_pass(&self, time: time::Duration) {
        connect(self.0, "saffui_owner")
            .await
            .batch_execute(&format!(
                "BEGIN;
                 ALTER TABLE clients NO FORCE ROW LEVEL SECURITY;
                 UPDATE clients SET disabled_at = disabled_at - make_interval(secs => {});
                 ALTER TABLE clients FORCE ROW LEVEL SECURITY;
                 COMMIT;",
                time.as_seconds_f64()
            ))
            .await
            .expect("clients turned off before");
    }
}

/// Every delivery is moved back, as [`AgedOutbox`] moves what waits.
pub struct AgedDeliveries<'a>(pub &'a TestDatabase);

#[async_trait::async_trait]
impl Passage for AgedDeliveries<'_> {
    async fn let_pass(&self, time: time::Duration) {
        connect(self.0, "saffui_owner")
            .await
            .batch_execute(&format!(
                "BEGIN;
                 ALTER TABLE webhook_deliveries NO FORCE ROW LEVEL SECURITY;
                 UPDATE webhook_deliveries
                 SET due_at = due_at - make_interval(secs => {0}),
                     claimed_until = claimed_until - make_interval(secs => {0});
                 ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
                 COMMIT;",
                time.as_seconds_f64()
            ))
            .await
            .expect("deliveries that waited");
    }
}

/// Reads the deliveries as the role that relays sees them, whole, and changes
/// a realm as the maintenance role does.
pub struct PgLedger {
    relay: Client,
    maintenance: Client,
}

impl PgLedger {
    pub async fn open(database: &TestDatabase) -> Self {
        Self {
            relay: connect(database, pgcore::RELAY_ROLE).await,
            maintenance: connect(database, pgcore::MAINTENANCE_ROLE).await,
        }
    }
}

#[async_trait::async_trait]
impl Ledger for PgLedger {
    async fn read_row(&self, webhook: uuid::Uuid) -> Option<DeliveryRow> {
        let row = self
            .relay
            .query_opt(
                "SELECT cursor, failures, claim_token, coalesce(claimed_until > now(), false),
                        disabled_because,
                        LEAST(replay_after, (SELECT min(rank) FROM webhook_requests AS request
                                             WHERE request.webhook_id = $1
                                               AND request.kind = 'replay')),
                        EXISTS (SELECT FROM webhook_requests AS request
                                WHERE request.webhook_id = $1 AND request.kind <> 'pass'),
                        replay_until, stepped_at, failing_rank,
                        EXISTS (SELECT FROM webhook_requests AS request
                                WHERE request.webhook_id = $1 AND request.kind = 'pass')
                 FROM webhook_deliveries WHERE webhook_id = $1",
                &[&webhook],
            )
            .await
            .expect("a delivery, or none")?;
        let stopped: Option<&str> = row.get(4);
        Some(DeliveryRow {
            cursor: row.get(0),
            failures: u8::try_from(row.get::<_, i16>(1)).expect("a few"),
            token: row.get(2),
            held: row.get(3),
            stopped: stopped.map(|name| StopReason::parse(name).expect("a reason")),
            replay_after: row.get(5),
            resume_asked: row.get(6),
            replay_until: row.get(7),
            stepped_at: row.get(8),
            failing_rank: row.get(9),
            pass_asked: row.get(10),
        })
    }

    async fn put_off_row(&self, webhook: uuid::Uuid, wait: time::Duration) {
        let put_off = self
            .relay
            .execute(
                "UPDATE webhook_deliveries SET due_at = now() + make_interval(secs => $2)
                 WHERE webhook_id = $1",
                &[&webhook, &wait.as_seconds_f64()],
            )
            .await;
        assert_eq!(put_off.expect("a change"), 1);
    }

    async fn disable_realm(&self, realm: uuid::Uuid) {
        let disabled = self
            .maintenance
            .execute(
                "UPDATE realms SET enabled = false WHERE realm_id = $1",
                &[&realm],
            )
            .await;
        assert_eq!(disabled.expect("a change"), 1);
    }
}

/// What the relay is granted, and nothing else, as a migration would write it
/// for `role`.
pub fn write_relay_grants(role: &str) -> String {
    format!(
        "GRANT SELECT, DELETE, UPDATE (attempts, next_attempt_at, claimed_until, claim_token)
             ON outbox_messages TO {role};
         GRANT SELECT ON realm_data_keys TO {role};
         GRANT SELECT, UPDATE (cursor, failures, due_at, claimed_until, claim_token, last_status,
                               disabled_because, replay_after, stepped_at, replay_until,
                               failing_rank, signals_taken)
             ON webhook_deliveries TO {role};
         GRANT SELECT (tenant_id, realm_id, webhook_id, seq, kind, rank), DELETE
             ON webhook_requests TO {role};
         GRANT SELECT (tenant_id, realm_id, webhook_id, sealed_target, kinds, audience)
             ON webhooks TO {role};
         GRANT SELECT (tenant_id, realm_id, seq) ON audit_chain_heads TO {role};
         GRANT SELECT (tenant_id, realm_id, seq, kind, envelope) ON audit_events TO {role};
         GRANT SELECT (tenant_id, realm_id, name, enabled) ON realms TO {role};
         GRANT SELECT (tenant_id, realm_id) ON backchannel_deferred TO {role};"
    )
}

/// The tables retention reads and removes the rows of, whole.
const PURGED_TABLES: &str = "authorization_requests, authorization_codes, refresh_tokens, session_clients, sessions, \
     known_browsers, login_failures, key_enrollments, \
     client_assertions, client_registrations, clients";

/// What retention is granted, and nothing else, as the migrations write it
/// for `role`.
pub fn write_retention_grants(role: &str) -> String {
    format!(
        "GRANT SELECT, DELETE ON {PURGED_TABLES} TO {role};
         GRANT DELETE, SELECT (ctid, expires_at)
             ON outbox_messages, pushed_requests, password_resets TO {role};
         GRANT UPDATE (tenant_id) ON sessions, refresh_tokens, login_failures TO {role};
         GRANT SELECT (tenant_id, realm_id, session_id, expires_at) ON backchannel_deferred
             TO {role};"
    )
}

/// A relay under `role`, as patient as the one of a node.
pub fn open_relay(database: &TestDatabase, role: &str) -> PgRelay {
    PgRelay::new(database.plan(role), Duration::from_secs(15))
}

/// What sends to webhooks under `role`, over a link of its own.
pub fn open_webhook_relay(database: &TestDatabase, role: &str) -> PgWebhookRelay {
    PgWebhookRelay::new(database.plan(role), Duration::from_secs(15))
}

/// What posts logout tokens under `role`, over a link of its own.
pub fn open_notice_relay(database: &TestDatabase, role: &str) -> PgNoticeRelay {
    PgNoticeRelay::new(database.plan(role), Duration::from_secs(15))
}

/// Runs statements as the superuser of the cluster, in a session of their
/// own, ended when they are: a database it still reaches is not dropped, and
/// would keep what a test that fails gave to a role.
pub async fn run_as_superuser(database: &TestDatabase, statements: &str) {
    let superuser = connect(database, "postgres").await;
    let ran = superuser.batch_execute(statements).await;
    drop(superuser);
    let observer = connect(database, "saffui_owner").await;
    let count = "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND usename = 'postgres'";
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let row = observer.query_one(count, &[]).await.expect("a count");
        if row.get::<_, i64>(0) == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "the session of the superuser");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    ran.expect("statements of the superuser");
}

pub async fn connect(database: &TestDatabase, role: &str) -> Client {
    database
        .plan(role)
        .connect_directly()
        .await
        .expect("a connection")
}

/// A transaction of the owner in the realm of `scope`, left open.
pub async fn begin_as_owner(database: &TestDatabase, scope: RealmScope) -> Client {
    begin_as(database, "saffui_owner", scope).await
}

/// As [`begin_as_owner`], of the role `role`.
pub async fn begin_as(database: &TestDatabase, role: &str, scope: RealmScope) -> Client {
    let session = connect(database, role).await;
    session
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true)",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a scoped transaction");
    session
}

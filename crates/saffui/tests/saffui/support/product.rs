//! The product in process, on a database of its own, with the adapters of
//! the provider: what the binary wires, without its command line. This is
//! the one crate that sees the store and the cryptography together.

use std::sync::Arc;
use std::time::Duration;

use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::otp::ProviderOneTimeCodes;
use crypto::adapters::password::BoundedPasswordHasher;
use crypto::adapters::seal::EnvelopeSealer;
use crypto::adapters::sign::JoseSigner;
use crypto::adapters::webauthn::WebauthnSecurityKeys;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::migrate::window::SchemaWindow;
use pgcore::pool::{PoolSettings, build_pool};
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::authz::admin_brake::{AdminBounds, AdminBrake};
use saffui_core::login::fairness::HashingShares;
use saffui_core::ports::documents::{RegistrationDocuments, SelfRegisteredDocuments};
use saffui_core::ports::storage::Storage;
use saffui_core::secret::Secret;
use saffui_core::settings::{PublicOrigin, Settings};
use saffui_core::tenancy::RealmScope;
use saffui_core::tenancy::realm::{NewRealm, provision_first_realm};
use saffui_core::tenancy::resolve::resolve_realm;
use saffui_core::testkit::clock::FixedClock;
use saffui_core::testkit::random::CountingRandom;
use store::PgStorage;

/// The root key the product of a test runs under, unless a test names another.
pub const ROOT_KEY: [u8; 32] = [7; 32];

/// The product on `database`, under `root_key`.
pub fn wire_app(database: &TestDatabase, root_key: &Secret) -> App {
    let pool = build_pool(&database.plan(APP_ROLE), PoolSettings::default()).expect("a pool");
    let provider = open_provider().expect("a provider");
    let hasher = BoundedPasswordHasher::new(Arc::clone(&provider), 2).expect("a hasher");
    // Cut from the hasher itself, as the binary does.
    let hashing_shares = HashingShares::new(hasher.count_workers());
    App {
        features: saffui_core::features::Features::default(),
        settings: Settings::reached_directly(
            PublicOrigin::parse("https://id.example.test").expect("an origin"),
        ),
        storage: Arc::new(PgStorage::new(pool, SchemaWindow::of_exactly(EMBEDDED))),
        clock: Arc::new(FixedClock::default()),
        random: Arc::new(CountingRandom::default()),
        digester: Arc::new(ProviderDigester::new(Arc::clone(&provider))),
        sealer: Arc::new(EnvelopeSealer::new(Arc::clone(&provider), root_key).expect("a sealer")),
        hasher: Arc::new(hasher),
        one_time_codes: Arc::new(ProviderOneTimeCodes::new(Arc::clone(&provider))),
        security_keys: Arc::new(WebauthnSecurityKeys::for_origin("https://id.example.test")),
        documents: Arc::new(saffui_core::testkit::documents::PublishingClients::default()),
        registration_documents: Arc::new(RegistrationDocuments::new(
            saffui_core::testkit::documents::PublishingClients::default(),
        )),
        self_registered_documents: Arc::new(SelfRegisteredDocuments::new(
            saffui_core::testkit::documents::PublishingClients::default(),
        )),
        published_keys: Arc::default(),
        hashing_shares: Arc::new(hashing_shares),
        decision_shares: Arc::default(),
        key_shares: Arc::default(),
        registration_key_shares: Arc::default(),
        published_key_shares: Arc::default(),
        self_registered_key_shares: Arc::default(),
        // Its clock stands still: under the defaults a test would be paced for good.
        admin_brake: Arc::new(AdminBrake::new(AdminBounds::LOOSE)),
        push_pace: Arc::default(),
        signer: Arc::new(JoseSigner::new(provider)),
        decoy_hash: Arc::new(std::sync::OnceLock::new()),
    }
}

/// Storage on `database` of one connection, waited for a second at most: a
/// request that held it would leave every other none.
pub fn store_on_one_connection(database: &TestDatabase) -> Arc<dyn Storage> {
    let settings = PoolSettings {
        max_size: 1,
        wait_timeout: Duration::from_secs(1),
        ..PoolSettings::default()
    };
    let pool = build_pool(&database.plan(APP_ROLE), settings).expect("a pool");
    Arc::new(PgStorage::new(pool, SchemaWindow::of_exactly(EMBEDDED)))
}

/// The product on a migrated database of its own.
pub async fn wire_on_postgres() -> (App, TestDatabase) {
    let database = TestDatabase::create(EMBEDDED).await;
    let app = wire_app(&database, &Secret::new(ROOT_KEY.to_vec()));
    (app, database)
}

pub async fn create_realm(app: &App, name: &str) -> RealmScope {
    provision_first_realm(
        app,
        NewRealm {
            tenant_name: "Acme",
            realm_name: name,
        },
    )
    .await
    .expect("a realm");
    resolve_realm(app, name)
        .await
        .expect("the realm resolves")
        .1
}

/// The statement that sets `scope` for the transaction, for a hand in the database.
pub fn scope_statement(scope: RealmScope) -> String {
    format!(
        "SELECT set_config('saffui.tenant', '{}', true), set_config('saffui.realm', '{}', true)",
        scope.tenant().as_uuid(),
        scope.realm().as_uuid()
    )
}

pub async fn connect_as(database: &TestDatabase, role: &str) -> tokio_postgres::Client {
    database
        .plan(role)
        .connect_directly()
        .await
        .expect("a connection")
}

//! What only SQL holds of the sign-in policy of a realm: who reads and
//! writes it, a realm that reads its own alone, a sign-in that reads it
//! again after another request changed it, and two changes at once.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use pgcore::migrate::{EMBEDDED, apply_pending};
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::audit::EventKind;
use saffui_core::audit::append::record_event;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::error::ErrorCode;
use saffui_core::login::policy::{SecondFactorRule, SignInPolicy, change_sign_in_policy};
use saffui_core::oidc::authorize::{
    Authorization, AuthorizationParameters, SignInAnswer, SignInStep, TypedSignIn,
    begin_authorization, finish_sign_in,
};
use saffui_core::oidc::response::ResponseType;
use saffui_core::ports::storage::{
    RealmLocation, Storage, StorageError, StorageUnavailable, UnitOfWork,
};
use saffui_core::secret::Secret;
use saffui_core::settings::SignInPolicySwitch;
use saffui_core::tenancy::{RealmName, RealmScope};
use saffui_core::testkit::fixtures::{
    Application, create_administrator, create_person, create_realm, register_answered_application,
};
use serde_json::json;
use tokio::sync::Notify;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::support::locks::{ON_A_ROW, race_two_writers, wait_for_waiter};
use crate::support::{self, connect};

const CALLBACK: &str = "https://app.example.org/cb";
const PASSWORD: &str = "correct horse battery";
/// The challenge of RFC 7636, appendix B: never spent here.
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REQUIRED: SignInPolicy = SignInPolicy {
    second_factor: SecondFactorRule::Required,
    max_authentication_age: None,
};

/// The realm `acme` on a node opened to sign-in policies, the person `ada`,
/// the public client `portal`, and an operator that writes realms.
async fn open_node(pool: PoolSettings) -> (App, TestDatabase, RealmScope, AdminCaller) {
    let (mut app, database) = support::wire_on_postgres(pool).await;
    app.settings.sign_in_policy = SignInPolicySwitch::Open;
    let scope = create_realm(&app, "acme").await;
    create_person(&app, scope, "ada", PASSWORD).await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: CALLBACK,
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: false,
    };
    let answered = [ResponseType::Code, ResponseType::IdToken];
    register_answered_application(&app, scope, portal, &answered).await;
    let capability = Capability::RealmWrite;
    let token = create_administrator(&app, "acme", scope, "operator", &[capability]).await;
    let operator = authorize_admin_call(&app, "acme", Some(&token), capability).await;
    (app, database, scope, operator.expect("an operator"))
}

/// A connection of `role` in the scope of `scope`, its transaction open.
async fn open_scoped(database: &TestDatabase, role: &str, scope: RealmScope) -> Client {
    let keys = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    open_under(database, role, keys).await
}

/// A connection of `role` under the keys of a realm, its transaction open.
async fn open_under(database: &TestDatabase, role: &str, (tenant, realm): (Uuid, Uuid)) -> Client {
    let client = connect(database, role).await;
    client
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{tenant}', true),
                           set_config('saffui.realm', '{realm}', true)"
        ))
        .await
        .expect("a scoped transaction");
    client
}

async fn count(client: &Client, query: &str) -> i64 {
    client.query_one(query, &[]).await.expect("a count").get(0)
}

fn change(
    app: &App,
    caller: &AdminCaller,
    policy: SignInPolicy,
) -> impl Future<Output = Result<SignInPolicy, ErrorCode>> + Send + 'static {
    let (app, caller) = (app.clone(), caller.clone());
    async move {
        let changed = change_sign_in_policy(&app, &caller, policy).await;
        changed.map_err(|failure| failure.code)
    }
}

/// What each role holds on the policies, whatever an operator granted by
/// default on the tables made from then on: the role that serves reads and
/// writes each column and changes no key; no role removes a policy, and no
/// other role holds anything.
#[tokio::test]
async fn the_role_that_serves_alone_reads_and_writes_a_policy_and_none_removes_it() {
    let before = EMBEDDED
        .iter()
        .position(|migration| migration.name == "0111_sign_in_policies")
        .expect("the migration");
    let database = TestDatabase::create(&EMBEDDED[..before]).await;
    let owner = connect(&database, "saffui_owner").await;
    owner
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES GRANT ALL ON TABLES TO PUBLIC, {APP_ROLE},
                 {MAINTENANCE_ROLE}, {RETENTION_ROLE}, {RELAY_ROLE}"
        ))
        .await
        .expect("what each table grants once it is made");
    apply_pending(&database.plan("saffui_owner"), EMBEDDED)
        .await
        .expect("the migration");

    let columns = [
        "tenant_id",
        "realm_id",
        "second_factor_required",
        "max_authentication_age",
    ];
    for role in [
        APP_ROLE,
        MAINTENANCE_ROLE,
        RETENTION_ROLE,
        RELAY_ROLE,
        "public",
    ] {
        for column in columns {
            for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
                let held: bool = owner
                    .query_one(
                        "SELECT has_column_privilege($1, 'sign_in_policies', $2, $3)",
                        &[&role, &column, &privilege],
                    )
                    .await
                    .expect("a privilege")
                    .get(0);
                let is_key = column.ends_with("_id");
                let granted = role == APP_ROLE
                    && (["SELECT", "INSERT"].contains(&privilege)
                        || privilege == "UPDATE" && !is_key);
                assert_eq!(held, granted, "{role}: {privilege} ({column})");
            }
        }
        for privilege in ["DELETE", "TRUNCATE", "TRIGGER"] {
            let held: bool = owner
                .query_one(
                    "SELECT has_table_privilege($1, 'sign_in_policies', $2)",
                    &[&role, &privilege],
                )
                .await
                .expect("a privilege")
                .get(0);
            assert!(!held, "{role}: {privilege}");
        }
    }
}

#[tokio::test]
async fn a_realm_reads_its_own_policy_alone_and_writes_none_for_another() {
    let (app, database, scope, operator) = open_node(PoolSettings::default()).await;
    change(&app, &operator, REQUIRED).await.expect("a policy");
    let globex = create_realm(&app, "globex").await;
    // The fixtures give each realm a tenant of its own: one more realm of
    // the tenant of `acme` is written by hand.
    let (tenant, sibling) = (scope.tenant().as_uuid(), Uuid::from_u128(11));
    connect(&database, "saffui_owner")
        .await
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{sibling}', true);
             INSERT INTO realms (tenant_id, realm_id, name, enabled, created_at)
                 VALUES (saffui_current_tenant(), saffui_current_realm(), 'acme-2', true, now());
             COMMIT"
        ))
        .await
        .expect("a realm of the same tenant");

    let unscoped = connect(&database, APP_ROLE).await;
    assert_eq!(
        count(&unscoped, "SELECT count(*) FROM sign_in_policies").await,
        0
    );
    let elsewhere = (globex.tenant().as_uuid(), globex.realm().as_uuid());
    for keys in [elsewhere, (tenant, sibling)] {
        let scoped = open_under(&database, APP_ROLE, keys).await;
        let read = count(&scoped, "SELECT count(*) FROM sign_in_policies").await;
        assert_eq!(read, 0, "{keys:?}");
        let planted = scoped
            .execute(
                "INSERT INTO sign_in_policies (tenant_id, realm_id, second_factor_required)
                 VALUES ($1, $2, true)",
                &[&scope.tenant().as_uuid(), &scope.realm().as_uuid()],
            )
            .await
            .expect_err("a policy of another realm");
        let refused = Some(&SqlState::INSUFFICIENT_PRIVILEGE);
        assert_eq!(planted.code(), refused, "{keys:?}");
    }
}

/// The storage of a node whose unit of work of a rank waits, before it
/// opens, until it is let go: a request stopped between two of its units.
struct HeldStorage {
    inner: Arc<dyn Storage>,
    begun: AtomicUsize,
    held: AtomicUsize,
    reached: Notify,
    let_go: Notify,
}

#[async_trait]
impl Storage for HeldStorage {
    async fn probe(&self) -> Result<(), StorageUnavailable> {
        self.inner.probe().await
    }

    async fn locate_realm(&self, name: &RealmName) -> Result<Option<RealmLocation>, StorageError> {
        self.inner.locate_realm(name).await
    }

    async fn begin(&self, scope: RealmScope) -> Result<Box<dyn UnitOfWork>, StorageError> {
        let rank = self.begun.fetch_add(1, Ordering::SeqCst) + 1;
        if rank == self.held.load(Ordering::SeqCst) {
            self.reached.notify_one();
            self.let_go.notified().await;
        }
        self.inner.begin(scope).await
    }

    async fn begin_snapshot(&self, scope: RealmScope) -> Result<Box<dyn UnitOfWork>, StorageError> {
        self.inner.begin_snapshot(scope).await
    }
}

/// Signs `ada` in with her password for a request of `portal` answered by
/// `response_type`, and counts the units of work the sign-in opened.
async fn sign_in(
    app: &App,
    held: &HeldStorage,
    response_type: &str,
) -> (Result<SignInStep, ErrorCode>, usize) {
    let parameters = AuthorizationParameters {
        response_type: Some(response_type),
        client_id: Some("portal"),
        redirect_uri: Some(CALLBACK),
        scope: Some("openid"),
        nonce: Some("a-nonce"),
        code_challenge: (response_type == "code").then_some(CHALLENGE),
        code_challenge_method: (response_type == "code").then_some("S256"),
        ..AuthorizationParameters::default()
    };
    let begun = begin_authorization(app, "acme", parameters, None).await;
    let Ok(Authorization::SignInRequired {
        request,
        browser_secret,
    }) = begun
    else {
        panic!("a person without a session signs in: {begun:?}");
    };
    let before = held.begun.load(Ordering::SeqCst);
    let typed = TypedSignIn {
        answer: SignInAnswer::Password {
            name: "ada",
            password: Secret::new(PASSWORD.as_bytes().to_vec()),
        },
        caller: None,
        known_browsers: &[],
    };
    let step = finish_sign_in(app, "acme", request, &browser_secret, typed).await;
    let units = held.begun.load(Ordering::SeqCst) - before;
    (step.map_err(|failure| failure.code), units)
}

/// A sign-in that opened its session reads it again in the unit that would
/// answer: a second factor the realm asked meanwhile sends the person to
/// set one up, and no code nor token is given.
#[tokio::test]
async fn a_second_factor_asked_while_a_session_opens_sends_its_person_to_set_one_up() {
    let (app, database, scope, _) = open_node(PoolSettings::default()).await;
    for response_type in ["code", "id_token"] {
        let held = Arc::new(HeldStorage {
            inner: Arc::clone(&app.storage),
            begun: AtomicUsize::new(0),
            held: AtomicUsize::new(usize::MAX),
            reached: Notify::new(),
            let_go: Notify::new(),
        });
        let node = App {
            storage: Arc::clone(&held) as Arc<dyn Storage>,
            ..app.clone()
        };
        let (answered, units) = sign_in(&node, &held, response_type).await;
        assert!(
            matches!(answered, Ok(SignInStep::Finished(_))),
            "{answered:?}"
        );
        // Held at the last unit of the next sign-in: the one that answers.
        let reading = open_scoped(&database, APP_ROLE, scope).await;
        let sessions = count(&reading, "SELECT count(*) FROM sessions").await;
        let last = held.begun.load(Ordering::SeqCst) + units;
        held.held.store(last + 1, Ordering::SeqCst);
        let signing_in = {
            let (node, held) = (node.clone(), Arc::clone(&held));
            tokio::spawn(async move { sign_in(&node, &held, response_type).await.0 })
        };
        let reached = tokio::time::timeout(Duration::from_secs(3), held.reached.notified());
        reached.await.expect("the sign-in stops before it answers");
        drop(reading);
        let reading = open_scoped(&database, APP_ROLE, scope).await;
        let opened = count(&reading, "SELECT count(*) FROM sessions").await;
        assert_eq!(opened, sessions + 1, "its session is open");

        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        work.write_sign_in_policy(&REQUIRED)
            .await
            .expect("a policy");
        work.commit().await.expect("a commit");
        held.let_go.notify_one();

        let answered = signing_in.await.expect("the sign-in");
        assert!(
            matches!(answered, Ok(SignInStep::SecondFactorSetUpRequired(_))),
            "{response_type}: {answered:?}"
        );
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let optional = SignInPolicy::default();
        work.write_sign_in_policy(&optional)
            .await
            .expect("a policy");
        work.commit().await.expect("a commit");
    }
}

/// Of two changes of a policy no row held yet, the second waits for the
/// first and writes over it: the row is what the last event says.
#[tokio::test]
async fn two_first_policies_written_at_once_leave_what_the_last_event_says() {
    let (app, database, scope, operator) = open_node(PoolSettings::default()).await;
    let second = SignInPolicy {
        max_authentication_age: Some(time::Duration::hours(1)),
        ..SignInPolicy::default()
    };

    let (waited, first, written) = race_two_writers(
        &database,
        "LOCK TABLE audit_chain_heads IN SHARE MODE",
        change(&app, &operator, REQUIRED),
        change(&app, &operator, second),
    )
    .await;

    assert!(waited, "the second waits for the row of the first");
    assert_eq!((first, written), (Ok(REQUIRED), Ok(second)));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    assert_eq!(work.read_sign_in_policy().await, Ok(Some(second)));
    let maintenance = connect(&database, MAINTENANCE_ROLE).await;
    let envelope: String = maintenance
        .query_one(
            "SELECT convert_from(envelope, 'UTF8') FROM audit_events
             WHERE kind = 'realm.settings_changed' ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .expect("the last change in the chain")
        .get(0);
    let told: serde_json::Value = serde_json::from_str(&envelope).expect("an envelope of JSON");
    assert_eq!(told["payload"]["max_authentication_age"], json!(3600));
    assert_eq!(told["payload"]["second_factor"], "optional");
}

/// A change that waits for the row of its policy holds nothing of the chain
/// of the realm: another request records its event meanwhile.
#[tokio::test]
async fn a_change_that_waits_for_its_policy_lets_the_realm_record_meanwhile() {
    let pool = PoolSettings {
        wait_timeout: Duration::from_secs(1),
        ..PoolSettings::default()
    };
    let (app, database, scope, operator) = open_node(pool).await;
    change(&app, &operator, SignInPolicy::default())
        .await
        .expect("a policy");
    let holding = open_scoped(&database, APP_ROLE, scope).await;
    holding
        .batch_execute("SELECT 1 FROM sign_in_policies FOR UPDATE")
        .await
        .expect("the row held");
    let observer = connect(&database, APP_ROLE).await;
    let changing = tokio::spawn(change(&app, &operator, REQUIRED));
    assert!(wait_for_waiter(&observer, ON_A_ROW, &changing).await);

    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let recorded = record_event(
        &app,
        work.as_mut(),
        EventKind::RealmSettingsChanged,
        json!({}),
    )
    .await;
    assert_eq!(recorded.map_err(|failure| failure.code), Ok(()));
    work.commit().await.expect("a commit");

    holding
        .batch_execute("COMMIT")
        .await
        .expect("the row let go");
    assert_eq!(changing.await.expect("the change"), Ok(REQUIRED));
}

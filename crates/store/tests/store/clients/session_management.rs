//! What only SQL holds of the clients the session frame watches: their
//! origins are written once, for a client an administrator made, within the
//! bounds of the schema, and the role that serves updates none of them; and
//! two admissions of a realm count its clients one after the other, disabled
//! ones too.

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::clients::manage::{SessionManagement, create_client_with_session_management};
use saffui_core::clients::register::NewClient;
use saffui_core::clients::subject::WantedSubject;
use saffui_core::error::ErrorCode;
use saffui_core::features::Features;
use saffui_core::oidc::session_management::read_frame_origins;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use tokio_postgres::error::SqlState;

use crate::support::locks::race_two_writers;
use crate::support::{self, connect};

/// A process on Postgres that serves the frame.
async fn serve_frame() -> (App, TestDatabase) {
    let (mut app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    app.features =
        Features::read("+session-management", &app.settings.public_origin).expect("served");
    (app, database)
}

/// The realm `realm`, and an administrator of it who writes clients.
async fn name_administrator(app: &App, realm: &str) -> AdminCaller {
    let scope = create_realm(app, realm).await;
    let caller = Capability::ClientWrite;
    let token = create_administrator(app, realm, scope, "operator", &[caller]).await;
    authorize_admin_call(app, realm, Some(&token), caller)
        .await
        .expect("an administrator")
}

type Admitted = Result<(), (ErrorCode, Option<String>)>;

/// Has `caller` make `client_id`, opted in, sending people back to
/// `callbacks`.
async fn watch(app: &App, caller: &AdminCaller, client_id: &str, callbacks: &[String]) -> Admitted {
    let scopes = ["openid".to_owned()];
    let wanted = NewClient {
        client_id,
        name: client_id,
        scopes: &scopes,
        capabilities: &[],
        redirect_uris: callbacks,
        post_logout_redirect_uris: &[],
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        response_types: &[],
        public: true,
        requires_consent: false,
        id_token_signed_response_alg: None,
        auth_method: None,
        jwks: None,
        jwks_uri: None,
        request_uris: &[],
        initiate_login_uri: None,
        auth_signing_alg: None,
        request_object_signing_alg: None,
        require_signed_request_object: false,
        require_pkce: true,
        require_pushed_authorization_requests: false,
        created_by: None,
        subject: WantedSubject::Public,
    };
    create_client_with_session_management(app, caller, wanted, SessionManagement::On)
        .await
        .map(|_| ())
        .map_err(|failure| (failure.code, failure.detail))
}

fn refuse_past_bounds() -> Admitted {
    Err((ErrorCode::SessionFrameLimitReached, None))
}

/// An origin of `length` bytes, the `index`th of its length.
fn write_origin(index: usize, length: usize) -> String {
    let mut host = format!("h{index:02}");
    while host.len() < length - 8 {
        host.push(if host.len() % 60 == 59 { '.' } else { 'a' });
    }
    format!("https://{host}")
}

fn call_back_at(origins: &[String]) -> Vec<String> {
    origins
        .iter()
        .map(|origin| format!("{origin}/cb"))
        .collect()
}

/// Writes a client as the role that serves writes one, with `origins` as an
/// array literal of SQL, in a transaction it rolls back. Answers the
/// constraint that refused it.
async fn write_as_served(
    database: &TestDatabase,
    scope: RealmScope,
    self_registered: bool,
    origins: &str,
) -> Option<String> {
    let served = connect(database, APP_ROLE).await;
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    served
        .batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{tenant}', true),
                    set_config('saffui.realm', '{realm}', true);"
        ))
        .await
        .expect("a scope");
    let written = served
        .execute(
            "INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name,
                 allows_client_credentials, scopes, enabled, created_at,
                 allows_authorization_code, redirect_uris, post_logout_redirect_uris,
                 requires_consent, auth_method, self_registered, session_origins)
             VALUES ($1, $2, gen_random_uuid(), 'probe', 'Probe', false, '{}', true, now(),
                 true, ARRAY['https://app.example.org/cb'], '{}', false, 'none', $3,
                 $4::text::text[])",
            &[&tenant, &realm, &self_registered, &origins],
        )
        .await;
    served.batch_execute("ROLLBACK").await.expect("a rollback");
    match written {
        Ok(_) => None,
        Err(error) => {
            let refused = error.as_db_error().expect("refused by the database");
            assert_eq!(*refused.code(), SqlState::CHECK_VIOLATION, "{refused:?}");
            refused.constraint().map(str::to_owned)
        }
    }
}

#[tokio::test]
async fn the_schema_keeps_origins_for_a_client_an_administrator_made_and_within_their_bounds() {
    let (app, database) = serve_frame().await;
    let scope = create_realm(&app, "acme").await;
    let literal = |origins: &[String]| format!("{{{}}}", origins.join(","));
    let many =
        |count: usize| -> Vec<String> { (0..count).map(|index| write_origin(index, 24)).collect() };
    let mut long: Vec<String> = (0..12).map(|index| write_origin(index, 255)).collect();
    long[0] = write_origin(0, 256);

    for (self_registered, origins, refused) in [
        (false, literal(&many(1)), None),
        (false, literal(&many(64)), None),
        (false, literal(&long), None),
        (
            true,
            literal(&many(1)),
            Some("clients_session_origins_admin_only"),
        ),
        (
            false,
            "{}".to_owned(),
            Some("clients_session_origins_bounded"),
        ),
        (
            false,
            literal(&many(65)),
            Some("clients_session_origins_bounded"),
        ),
        (
            false,
            "{https://a.example.org,NULL}".to_owned(),
            Some("clients_session_origins_bounded"),
        ),
        (
            false,
            "{{https://a.example.org},{https://b.example.org}}".to_owned(),
            Some("clients_session_origins_bounded"),
        ),
    ] {
        assert_eq!(
            write_as_served(&database, scope, self_registered, &origins)
                .await
                .as_deref(),
            refused,
            "{origins}"
        );
    }
    long[1] = write_origin(1, 256);
    assert_eq!(
        write_as_served(&database, scope, false, &literal(&long))
            .await
            .as_deref(),
        Some("clients_session_origins_bounded"),
        "3073 bytes"
    );
    let validated: i64 = connect(&database, APP_ROLE)
        .await
        .query_one(
            "SELECT count(*) FROM pg_constraint WHERE convalidated AND conname IN
             ('clients_session_origins_admin_only', 'clients_session_origins_bounded')",
            &[],
        )
        .await
        .expect("the rules")
        .get(0);
    assert_eq!(validated, 2, "the rows written before them are checked too");
}

#[tokio::test]
async fn the_role_that_serves_writes_the_origins_of_a_client_and_updates_none() {
    let (app, database) = serve_frame().await;
    let caller = name_administrator(&app, "acme").await;
    watch(
        &app,
        &caller,
        "watched",
        &call_back_at(&[write_origin(0, 24)]),
    )
    .await
    .expect("admitted");
    let served = connect(&database, APP_ROLE).await;
    let may = |privilege: &'static str| {
        let served = &served;
        async move {
            served
                .query_one(
                    "SELECT has_column_privilege('public.clients', 'session_origins', $1)",
                    &[&privilege],
                )
                .await
                .expect("a privilege")
                .get::<_, bool>(0)
        }
    };
    assert!(may("INSERT").await);
    assert!(may("SELECT").await);
    assert!(
        !may("UPDATE").await,
        "never updated by the role that serves"
    );
}

#[tokio::test]
async fn a_realm_admits_its_clients_opted_in_within_its_bounds_disabled_ones_counted() {
    let (app, _database) = serve_frame().await;
    let acme = name_administrator(&app, "acme").await;
    let shared = call_back_at(&[write_origin(0, 24)]);
    for index in 0..32 {
        let client_id = format!("watched-{index:02}");
        watch(&app, &acme, &client_id, &shared)
            .await
            .expect("admitted");
    }
    let mut work = app.storage.begin(acme.scope).await.expect("a unit of work");
    assert_eq!(work.disable_client("watched-00").await, Ok(true));
    work.commit().await.expect("a commit");
    assert_eq!(
        watch(&app, &acme, "one-too-many", &shared).await,
        refuse_past_bounds(),
        "33 clients, one of them disabled"
    );
    let served = read_frame_origins(&app, "acme").await.expect("the frame");
    assert_eq!(
        served.into_iter().collect::<Vec<_>>(),
        [write_origin(0, 24)]
    );
}

#[tokio::test]
async fn of_two_administrators_who_opt_in_the_32nd_client_of_a_realm_one_is_refused() {
    let (app, database) = serve_frame().await;
    let caller = name_administrator(&app, "acme").await;
    let shared = call_back_at(&[write_origin(0, 24)]);
    for index in 0..31 {
        let client_id = format!("watched-{index:02}");
        watch(&app, &caller, &client_id, &shared)
            .await
            .expect("admitted");
    }
    let (first, second) = (app.clone(), app.clone());
    let (first_caller, second_caller) = (caller.clone(), caller.clone());
    let (first_callbacks, second_callbacks) = (shared.clone(), shared.clone());
    let (waited, won, refused) = Box::pin(race_two_writers(
        &database,
        "LOCK TABLE public.clients IN SHARE MODE",
        async move { watch(&first, &first_caller, "first", &first_callbacks).await },
        async move { watch(&second, &second_caller, "second", &second_callbacks).await },
    ))
    .await;

    assert!(
        waited,
        "the second waits while the first owns the admission"
    );
    assert_eq!(won, Ok(()));
    assert_eq!(refused, refuse_past_bounds());
    let mut work = app
        .storage
        .begin(caller.scope)
        .await
        .expect("an inspection");
    assert_eq!(
        work.read_session_clients(33).await.map(|kept| kept.len()),
        Ok(32)
    );
}

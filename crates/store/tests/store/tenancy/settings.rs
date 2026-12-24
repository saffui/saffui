//! What only SQL holds of the settings of a realm, taken by whoever creates
//! or writes them: a quota written while a person is created judges the next
//! creation in either order, a writer cancelled while it holds the row lets
//! the other judge without it, two sections written at once both stay, a
//! creation that holds the row waits for a table as long as any other, and
//! a count stops at its bound and holds what is disabled.
//! The language of mail and the quotas, written at once, both stay too.

use std::time::{Duration, Instant};

use pgcore::APP_ROLE;
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::directory::Person;
use saffui_core::directory::create::{NewPerson, create_person};
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::ids::mint_id;
use saffui_core::tenancy::RealmScope;
use saffui_core::tenancy::settings::{
    RegistrationPolicy, WantedSettings, change_mail_locale, change_realm_quotas,
    change_realm_settings,
};
use saffui_core::testkit::fixtures::{create_administrator, create_realm};
use serde_json::{Value, json};

use crate::support::locks::{
    ON_A_TABLE, cancel_the_first_of_two_writers, race_two_writers, wait_for_waiter,
};
use crate::support::{self, connect};

/// Stops a creation once it holds the settings and counted, before it writes.
const PERSONS_HELD: &str = "LOCK TABLE public.persons IN SHARE MODE";
/// Stops a writer of the settings once it wrote them, before it records it.
const CHAIN_HELD: &str = "LOCK TABLE public.audit_events IN SHARE MODE";

#[derive(Clone, Copy, Debug)]
enum First {
    Creation,
    Quota,
}

#[derive(Clone, Copy, Debug)]
enum Section {
    Registration,
    Quotas,
}

#[derive(Clone, Copy, Debug)]
enum Written {
    Language,
    Quotas,
}

/// The realm `name` with one person, `ada`, an operator who writes its
/// settings, and `quota` people at most when one is given.
async fn prepare_realm(app: &App, name: &str, quota: Option<u32>) -> (RealmScope, AdminCaller) {
    let scope = create_realm(app, name).await;
    let token = create_administrator(app, name, scope, "operator", &[Capability::RealmWrite]).await;
    let caller = authorize_admin_call(app, name, Some(&token), Capability::RealmWrite)
        .await
        .expect("an operator");
    create(app, scope, "ada").await.expect("ada");
    change_realm_quotas(app, &caller, quota, None)
        .await
        .expect("the quota");
    (scope, caller)
}

async fn create(app: &App, scope: RealmScope, username: &str) -> Result<Person, Failure> {
    let wanted = NewPerson {
        username,
        email: None,
        display_name: None,
        password: None,
        created_by: None,
    };
    create_person(app, scope, wanted).await
}

async fn count_people(app: &App, scope: RealmScope) -> u64 {
    let mut work = app.storage.begin(scope).await.expect("a read");
    work.count_persons().await.expect("a count")
}

async fn read_document(app: &App, scope: RealmScope) -> Value {
    let mut work = app.storage.begin(scope).await.expect("a read");
    work.read_realm_settings()
        .await
        .expect("a read")
        .expect("the settings")
}

async fn count_changes(database: &TestDatabase, scope: RealmScope) -> i64 {
    connect(database, pgcore::MAINTENANCE_ROLE)
        .await
        .query_one(
            "SELECT count(*) FROM audit_events
             WHERE realm_id = $1 AND kind = 'realm.settings_changed'",
            &[&scope.realm().as_uuid()],
        )
        .await
        .expect("a count")
        .get(0)
}

#[tokio::test]
async fn a_quota_written_while_a_person_is_created_judges_the_next_creation_in_either_order() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let cases = [
        (First::Creation, None),
        (First::Quota, None),
        (First::Creation, Some(5)),
        (First::Quota, Some(5)),
    ];
    for (at, (first, before)) in cases.into_iter().enumerate() {
        let name = format!("realm-{at}");
        let (scope, caller) = prepare_realm(&app, &name, before).await;
        let (creating, writing) = (app.clone(), app.clone());
        let creation = async move { create(&creating, scope, "bob").await.map(|_| ()) };
        let quota = async move {
            change_realm_quotas(&writing, &caller, Some(1), None)
                .await
                .map(|settings| settings.max_persons)
        };
        let (waited, created, written) = match first {
            First::Creation => race_two_writers(&database, PERSONS_HELD, creation, quota).await,
            First::Quota => {
                let (waited, written, created) =
                    race_two_writers(&database, CHAIN_HELD, quota, creation).await;
                (waited, created, written)
            }
        };
        assert!(
            waited,
            "{first:?} {before:?}: the second waits for the first"
        );
        assert_eq!(written, Ok(Some(1)), "{first:?} {before:?}");
        match first {
            First::Creation => assert_eq!(created, Ok(()), "{before:?}"),
            First::Quota => assert_eq!(
                created.map_err(|failure| failure.code),
                Err(ErrorCode::RealmQuotaReached),
                "{before:?}: the creation counts under the quota it waited for"
            ),
        }
        assert_eq!(
            create(&app, scope, "carol")
                .await
                .map_err(|failure| failure.code),
            Err(ErrorCode::RealmQuotaReached),
            "{first:?} {before:?}"
        );
        let expected = match first {
            First::Creation => 2,
            First::Quota => 1,
        };
        assert_eq!(count_people(&app, scope).await, expected, "{first:?}");
    }
}

#[tokio::test]
async fn a_writer_cancelled_while_it_holds_the_settings_lets_the_other_judge_without_it() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    for (at, first) in [First::Quota, First::Creation].into_iter().enumerate() {
        let name = format!("realm-{at}");
        let (scope, caller) = prepare_realm(&app, &name, None).await;
        let changes = count_changes(&database, scope).await;
        let (creating, writing) = (app.clone(), app.clone());
        let creation = async move { create(&creating, scope, "bob").await.map(|_| ()) };
        let quota = async move {
            change_realm_quotas(&writing, &caller, Some(1), None)
                .await
                .map(|settings| settings.max_persons)
        };
        let unavailable = ErrorCode::StorageUnavailable;
        match first {
            First::Quota => {
                let (waited, written, created) =
                    cancel_the_first_of_two_writers(&database, CHAIN_HELD, quota, creation).await;
                assert!(waited, "the creation waits for the quota");
                assert_eq!(written.map_err(|failure| failure.code), Err(unavailable));
                assert_eq!(created, Ok(()), "no quota was kept to refuse it");
                assert_eq!(read_document(&app, scope).await.get("max_persons"), None);
                assert_eq!(count_changes(&database, scope).await, changes);
                assert_eq!(count_people(&app, scope).await, 2);
            }
            First::Creation => {
                let (waited, created, written) =
                    cancel_the_first_of_two_writers(&database, PERSONS_HELD, creation, quota).await;
                assert!(waited, "the quota waits for the creation");
                assert_eq!(created.map_err(|failure| failure.code), Err(unavailable));
                assert_eq!(written, Ok(Some(1)), "the quota is written over one person");
                assert_eq!(count_people(&app, scope).await, 1);
                assert_eq!(
                    create(&app, scope, "carol")
                        .await
                        .map_err(|failure| failure.code),
                    Err(ErrorCode::RealmQuotaReached)
                );
            }
        }
    }
}

#[tokio::test]
async fn two_sections_written_at_once_both_stay_beside_a_member_this_version_does_not_know() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    for (at, first, stored) in [
        (0, Section::Registration, None),
        (
            1,
            Section::Quotas,
            Some(json!({ "future": { "version": 2 } })),
        ),
    ] {
        let name = format!("realm-{at}");
        let (scope, caller) = prepare_realm(&app, &name, None).await;
        let realm = scope.realm().as_uuid();
        let reset = stored.as_ref().map_or_else(
            || format!("DELETE FROM realm_settings WHERE realm_id = '{realm}'"),
            |document| {
                format!(
                    "UPDATE realm_settings SET settings = '{document}' WHERE realm_id = '{realm}'"
                )
            },
        );
        support::run_as_superuser(&database, &reset).await;
        let (opening, capping) = ((app.clone(), caller.clone()), (app.clone(), caller));
        let registration = async move {
            let wanted = WantedSettings {
                registration: RegistrationPolicy::Open,
                registrable_scopes: Some(vec!["openid".to_owned()]),
                max_registered_clients: None,
                max_redirect_uris: None,
                max_daily_registrations: None,
                registrable_response_types: None,
                registered_clients_pkce: None,
            };
            let written = change_realm_settings(&opening.0, &opening.1, wanted).await;
            written.map(|_| ()).map_err(|failure| failure.code)
        };
        let quotas = async move {
            let written = change_realm_quotas(&capping.0, &capping.1, Some(3), Some(4)).await;
            written.map(|_| ()).map_err(|failure| failure.code)
        };
        let (waited, one, other) = match first {
            Section::Registration => {
                race_two_writers(&database, CHAIN_HELD, registration, quotas).await
            }
            Section::Quotas => race_two_writers(&database, CHAIN_HELD, quotas, registration).await,
        };
        assert!(waited, "{first:?}: the second waits for the first");
        assert_eq!((one, other), (Ok(()), Ok(())), "{first:?}");
        let mut expected = json!({
            "registration": "open",
            "registrable_scopes": ["openid"],
            "max_registered_clients": 100,
            "max_redirect_uris": 5,
            "max_daily_registrations": 100,
            "max_persons": 3,
            "max_clients": 4,
        });
        if let Some(Value::Object(members)) = stored {
            expected.as_object_mut().expect("an object").extend(members);
        }
        assert_eq!(read_document(&app, scope).await, expected, "{first:?}");
    }
}

#[tokio::test]
async fn the_language_of_mail_and_the_quotas_written_at_once_both_stay_and_are_both_told() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    for (at, first) in [(0, Written::Language), (1, Written::Quotas)] {
        let name = format!("realm-{at}");
        let (scope, caller) = prepare_realm(&app, &name, None).await;
        let told = count_changes(&database, scope).await;
        let (speaking, capping) = ((app.clone(), caller.clone()), (app.clone(), caller));
        let language = async move {
            let written = change_mail_locale(&speaking.0, &speaking.1, Some("fr")).await;
            written.map(|_| ()).map_err(|failure| failure.code)
        };
        let quotas = async move {
            let written = change_realm_quotas(&capping.0, &capping.1, Some(3), Some(4)).await;
            written.map(|_| ()).map_err(|failure| failure.code)
        };
        let (waited, one, other) = match first {
            Written::Language => race_two_writers(&database, CHAIN_HELD, language, quotas).await,
            Written::Quotas => race_two_writers(&database, CHAIN_HELD, quotas, language).await,
        };
        assert!(waited, "{first:?}: the second waits for the first");
        assert_eq!((one, other), (Ok(()), Ok(())), "{first:?}");
        assert_eq!(
            read_document(&app, scope).await,
            json!({ "max_persons": 3, "max_clients": 4, "mail_locale": "fr" }),
            "{first:?}"
        );
        assert_eq!(count_changes(&database, scope).await, told + 2, "{first:?}");
    }
}

/// The second the settings are waited for is theirs alone: once it holds
/// their row, written before or by itself, a creation waits for a table as
/// long as its unit of work does.
#[tokio::test]
async fn a_creation_that_holds_the_settings_waits_for_a_table_as_long_as_its_unit_of_work() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let operator = connect(&database, "saffui_owner").await;
    let observer = connect(&database, APP_ROLE).await;
    for (name, written) in [("acme", false), ("globex", true)] {
        let scope = create_realm(&app, name).await;
        if written {
            let mut work = app.storage.begin(scope).await.expect("a unit of work");
            work.write_realm_settings(&json!({})).await.expect("a row");
            work.commit().await.expect("a commit");
        }
        operator
            .batch_execute(&format!("BEGIN; {PERSONS_HELD}"))
            .await
            .expect("the table held");
        let started = Instant::now();
        let creating = app.clone();
        let creation =
            tokio::spawn(async move { create(&creating, scope, "ada").await.map(|_| ()) });
        assert!(
            wait_for_waiter(&observer, ON_A_TABLE, &creation).await,
            "{name}: the creation reaches the table"
        );
        tokio::time::sleep(Duration::from_millis(1_500).saturating_sub(started.elapsed())).await;
        operator
            .batch_execute("ROLLBACK")
            .await
            .expect("the table let go");
        let created = creation.await.expect("the creation");
        assert_eq!(
            created.map_err(|failure| failure.code),
            Ok(()),
            "{name}: a second and a half on the table, after the settings"
        );
        assert!(started.elapsed() >= Duration::from_millis(1_500), "{name}");
    }
}

/// What an admission counts stops at its bound, and holds every record of
/// the realm, a disabled one as any other.
#[tokio::test]
async fn the_counts_of_an_admission_stop_at_their_bound_and_hold_disabled_records() {
    use saffui_core::clients::register::{NewServiceClient, register_service_client};

    let (app, _database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, caller) = prepare_realm(&app, "acme", None).await;
    create(&app, scope, "bob").await.expect("bob");
    let mut work = app.storage.begin(scope).await.expect("a unit");
    let carol = Person {
        id: mint_id(&app).expect("an identifier"),
        username: "carol".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: false,
        created_at: app.now(),
    };
    work.insert_person(&carol).await.expect("a disabled person");
    for client_id in ["one", "two"] {
        let wanted = NewServiceClient {
            client_id,
            name: client_id,
            scopes: &[],
            capabilities: &[],
        };
        register_service_client(&app, work.as_mut(), wanted)
            .await
            .expect("a client");
    }
    assert_eq!(work.disable_client("two").await, Ok(true));
    work.commit().await.expect("kept");

    let mut work = app.storage.begin(scope).await.expect("a read");
    let people = (
        work.count_persons_at_most(2).await,
        work.count_persons_at_most(10).await,
    );
    assert_eq!(people, (Ok(2), Ok(3)), "ada, bob, and carol disabled");
    let clients = (
        work.count_clients_at_most(2).await,
        work.count_clients_at_most(10).await,
    );
    assert_eq!(clients, (Ok(2), Ok(3)), "operator, one, and two disabled");
    let registering = work.count_clients_for_registration(app.now(), 2).await;
    assert_eq!(registering.map(|(_, total)| total), Ok(2));
    drop(work);
    change_realm_quotas(&app, &caller, Some(3), None)
        .await
        .expect("the quota");
    assert_eq!(
        create(&app, scope, "dave")
            .await
            .map_err(|failure| failure.code),
        Err(ErrorCode::RealmQuotaReached),
        "a disabled person holds her place"
    );
}

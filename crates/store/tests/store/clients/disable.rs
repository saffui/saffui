//! What only a database shows of a client that is stopped: a change it asked
//! for meanwhile waits for the head of the chain, then is judged; what it was
//! opening is named; and the wait for its row is bounded, whether one holds it
//! or many share it one after the other.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use saffui_core::app::App;
use saffui_core::authz::admin::{AdminCaller, authorize_admin_call};
use saffui_core::authz::capability::Capability;
use saffui_core::authz::roles::{NewRole, create_role};
use saffui_core::clients::disable::{
    disable_client, disable_client_as_operator, revoke_capabilities_as_operator,
};
use saffui_core::clients::manage::rotate_client_secret;
use saffui_core::error::ErrorCode;
use saffui_core::events::webhooks::manage::create_webhook;
use saffui_core::ports::storage::{StorageError, StorageUnavailable, UnitOfWork};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{create_administrator, create_realm};

use crate::support::locks::{ON_A_ROW, count_waiters, race_two_writers, wait_for_waiter};
use crate::support::{self, connect};

/// Stops a change once it holds the head of the chain, before its event.
const CHAIN_HELD: &str = "LOCK TABLE public.audit_events IN SHARE MODE";
const HELD: [Capability; 3] = [
    Capability::ClientWrite,
    Capability::EgressWrite,
    Capability::AuditRead,
];

async fn name(app: &App, scope: RealmScope, client_id: &str) -> AdminCaller {
    let token = create_administrator(app, "acme", scope, client_id, &HELD).await;
    authorize_admin_call(app, "acme", Some(&token), Capability::ClientWrite)
        .await
        .expect("an administrator")
}

/// The realm `acme`, and two of its administrators: `operator` and `portal`.
async fn prepare() -> (App, TestDatabase, AdminCaller, AdminCaller) {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "acme").await;
    let operator = name(&app, scope, "operator").await;
    let portal = name(&app, scope, "portal").await;
    (app, database, operator, portal)
}

async fn disable(app: App, caller: AdminCaller) -> Result<Vec<uuid::Uuid>, ErrorCode> {
    disable_client(&app, &caller, "portal")
        .await
        .map(|left| left.webhooks)
        .map_err(|failure| failure.code)
}

async fn rotate(app: App, caller: AdminCaller, client_id: &str) -> Result<(), ErrorCode> {
    rotate_client_secret(&app, &caller, client_id)
        .await
        .map(|_| ())
        .map_err(|failure| failure.code)
}

/// The kinds of the last `count` events, the oldest first.
async fn read_last_kinds(database: &TestDatabase, count: i64) -> Vec<String> {
    let reader = connect(database, MAINTENANCE_ROLE).await;
    let last = "SELECT kind FROM (SELECT kind, seq FROM audit_events ORDER BY seq DESC LIMIT $1)
                AS last ORDER BY seq";
    let rows = reader.query(last, &[&count]).await.expect("the chain");
    rows.iter().map(|row| row.get(0)).collect()
}

#[tokio::test]
async fn a_change_a_client_asked_for_as_it_was_stopped_is_refused_and_leaves_nothing() {
    for (kind, refused) in [
        ("client.disabled", ErrorCode::AdminAuthenticationFailed),
        ("client.capabilities_revoked", ErrorCode::CapabilityMissing),
    ] {
        let (app, database, operator, portal) = prepare().await;
        let stopping = {
            let app = app.clone();
            async move {
                if kind == "client.disabled" {
                    return disable(app, operator).await.map(|_| ());
                }
                revoke_capabilities_as_operator(&app, "acme", "portal", &[Capability::AuditRead])
                    .await
                    .map(|_| ())
                    .map_err(|failure| failure.code)
            }
        };
        let changing = async move {
            let wanted = NewRole {
                name: "reader",
                description: None,
                client_id: None,
            };
            let made = create_role(&app, &portal, wanted).await;
            made.map(|_| ()).map_err(|failure| failure.code)
        };

        let (waited, stopped, changed) =
            race_two_writers(&database, CHAIN_HELD, stopping, changing).await;

        assert!(waited, "{kind}: the change waits for the chain");
        assert_eq!((stopped, changed), (Ok(()), Err(refused)));
        assert_eq!(read_last_kinds(&database, 1).await, [kind]);
    }
}

#[tokio::test]
async fn two_administrators_who_change_each_other_or_themselves_at_once_both_do() {
    let (app, database, operator, portal) = prepare().await;

    let (waited, first, second) = race_two_writers(
        &database,
        CHAIN_HELD,
        rotate(app.clone(), operator.clone(), "portal"),
        rotate(app.clone(), portal, "operator"),
    )
    .await;
    assert!(waited, "the second waits for the first");
    assert_eq!((first, second), (Ok(()), Ok(())), "each the other");

    let twice = || rotate(app.clone(), operator.clone(), "operator");
    let (waited, first, second) = race_two_writers(&database, CHAIN_HELD, twice(), twice()).await;
    assert!(waited, "the second waits for the first");
    assert_eq!((first, second), (Ok(()), Ok(())), "one itself, twice");
}

#[tokio::test]
async fn a_webhook_a_client_was_opening_as_it_was_turned_off_is_named() {
    let (app, database, operator, portal) = prepare().await;
    let opening = {
        let app = app.clone();
        async move {
            let kinds = ["person.created".to_owned()];
            let opened = create_webhook(&app, &portal, "https://hooks.saffui.github.io/in", &kinds);
            opened.await.map(|(webhook, _)| webhook.id)
        }
    };

    let closing = disable(app.clone(), operator.clone());
    let (waited, opened, left) = race_two_writers(&database, CHAIN_HELD, opening, closing).await;

    assert!(waited, "the closing waits for the chain");
    assert_eq!(left, Ok(vec![opened.expect("a webhook")]));
    let owner = connect(&database, "saffui_owner").await;
    let stop = "ALTER TABLE webhook_deliveries NO FORCE ROW LEVEL SECURITY;
                UPDATE webhook_deliveries SET disabled_because = 'gone'";
    owner.batch_execute(stop).await.expect("it, stopped");
    assert_eq!(
        disable(app, operator).await,
        left,
        "stopped, it is named too"
    );
}

async fn share(app: &App, scope: RealmScope) -> Box<dyn UnitOfWork> {
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let shared = work.read_client_for_share("portal").await.expect("a read");
    assert!(shared.expect("the client").enabled);
    work
}

/// Shares the row of `portal` until `stop`, three seconds at most: one unit
/// after the other, each before the last lets go.
async fn share_in_turn(
    app: App,
    scope: RealmScope,
    first: Box<dyn UnitOfWork>,
    stop: Arc<AtomicBool>,
) {
    let begun = Instant::now();
    let mut held = first;
    while !stop.load(Ordering::Relaxed) && begun.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let next = share(&app, scope).await;
        std::mem::replace(&mut held, next).abandon().await;
    }
}

#[tokio::test]
async fn a_client_shared_without_end_is_waited_for_within_the_bound_and_turned_off_once_let_go() {
    let (app, database, operator, _portal) = prepare().await;
    let scope = operator.scope;
    let observer = connect(&database, APP_ROLE).await;
    let before = read_last_kinds(&database, 100).await;
    let stop = Arc::new(AtomicBool::new(false));
    let first = share(&app, scope).await;
    let sharing = tokio::spawn(share_in_turn(app.clone(), scope, first, Arc::clone(&stop)));
    let mut taking = app.storage.begin(scope).await.expect("a unit of work");
    let bound = Duration::from_secs(1);
    let refused = taking.read_client_for_update_within("portal", bound).await;
    stop.store(true, Ordering::Relaxed);
    let timed_out = StorageError::Unavailable(StorageUnavailable::TimedOut);
    assert_eq!(refused, Err(timed_out), "within the bound");
    drop(taking);
    sharing.await.expect("those who share it");
    assert_eq!(read_last_kinds(&database, 100).await, before);

    // The bound holds for that read alone: what the unit does next waits for
    // longer than it.
    let bound = Duration::from_millis(200);
    let mut holding = app.storage.begin(scope).await.expect("a unit of work");
    let held = holding.read_client_for_update("operator").await;
    held.expect("a read").expect("the client");
    let mut taking = app.storage.begin(scope).await.expect("a unit of work");
    let waiting = tokio::spawn(async move {
        let first = taking.read_client_for_update_within("portal", bound).await;
        first.expect("a read").expect("the client, still on");
        taking.read_client_for_update("operator").await
    });
    assert!(wait_for_waiter(&observer, ON_A_ROW, &waiting).await);
    tokio::time::sleep(bound * 2).await;
    drop(holding);
    assert!(matches!(waiting.await.expect("a wait"), Ok(Some(_))));

    assert_eq!(disable(app.clone(), operator).await, Ok(Vec::new()));
    let mut next = app.storage.begin(scope).await.expect("a unit of work");
    let shared = next.read_client_for_share("portal").await.expect("a read");
    assert!(!shared.expect("the client").enabled, "no page is answered");
}

#[tokio::test]
async fn a_command_waits_for_one_who_holds_a_client_for_longer_than_a_route_does() {
    let (app, database, operator, _portal) = prepare().await;
    let observer = connect(&database, APP_ROLE).await;
    let mut holding = app.storage.begin(operator.scope).await.expect("a unit");
    let held = holding.read_client_for_update("portal").await;
    held.expect("a read").expect("the client");
    // Each waits as long as it says, where any other lock is given up sooner.
    let app = support::wait_at_most(&app, &database, Duration::from_secs(4)).await;
    let commands = {
        let app = app.clone();
        tokio::spawn(async move {
            tokio::join!(
                disable_client_as_operator(&app, "acme", "portal"),
                revoke_capabilities_as_operator(&app, "acme", "portal", &HELD),
            )
        })
    };
    while !commands.is_finished() && count_waiters(&observer, ON_A_ROW).await < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let refused = disable(app.clone(), operator).await;
    drop(holding);

    assert_eq!(refused, Err(ErrorCode::StorageUnavailable));
    let (disabled, revoked) = commands.await.expect("the commands");
    disabled.expect("turned off after a longer wait");
    revoked.expect("emptied after a longer wait");
}

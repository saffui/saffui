//! What stops a client: an administrator who holds all it holds turns it
//! off, and the operator does so to any, or takes its capabilities back.
//! What the client opened stays: it is named, for someone to delete.

use std::time::Duration;

use serde_json::{Value, json};
use uuid::Uuid;

use super::Client;
use super::manage::{lock_client_in_reach, name_capabilities, take_client};
use super::store::CapabilityHolder;
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::capability::Capability;
use crate::authz::roles::{describe_actor, describe_operator};
use crate::error::{ErrorCode, Failure};
use crate::ports::storage::UnitOfWork;
use crate::tenancy::resolve::resolve_realm;

/// How long a command waits for the row of a client, whoever holds it: nobody
/// waits for its answer as for one of a route. It waits for nothing else that
/// long: the head of the chain is waited for as by any change.
pub(super) const COMMAND_PATIENCE: Duration = Duration::from_mins(1);

/// What a client that was stopped leaves open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeftOpen {
    /// The webhooks and the signal streams it made, the oldest first.
    pub webhooks: Vec<Uuid>,
    /// The initial access tokens it made that still let a client register.
    pub initial_access_tokens: Vec<Uuid>,
}

/// Turns a client off for an administrator who holds every capability of it,
/// and returns what it leaves open now. Of a client that is off already,
/// nothing is written.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientIsCaller`] for the client that asks,
/// [`ErrorCode::ClientNotFound`], [`ErrorCode::CapabilityMissing`] for a
/// client that holds a capability the caller does not,
/// [`ErrorCode::ClientRegisteredItself`], or the storage failure. One that
/// comes once the client is off keeps it off: asked again, it is told.
pub async fn disable_client(
    app: &App,
    caller: &AdminCaller,
    client_id: &str,
) -> Result<LeftOpen, Failure> {
    if client_id == caller.client.client_id {
        return Err(Failure::new(ErrorCode::ClientIsCaller));
    }
    let mut work = app.storage.begin(caller.scope).await?;
    let client = lock_client_in_reach(work.as_mut(), caller, client_id).await?;
    if turn_client_off(app, work.as_mut(), &client, describe_actor(caller)).await? {
        commit_admin_change(work, caller).await?;
    } else {
        work.abandon().await;
    }
    let mut work = app.storage.begin_snapshot(caller.scope).await?;
    read_what_is_left_open(app, work.as_mut(), client_id).await
}

/// As [`disable_client`], asked by the operator for a client of the realm of
/// that name, whatever it holds. Also returns the other clients of the realm
/// that are on and hold a capability, as things stand once it is off.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmNotFound`], [`ErrorCode::ClientNotFound`],
/// [`ErrorCode::ClientRegisteredItself`], or the storage failure.
pub async fn disable_client_as_operator(
    app: &App,
    realm: &str,
    client_id: &str,
) -> Result<(LeftOpen, Vec<CapabilityHolder>), Failure> {
    let (_name, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin(scope).await?;
    let client = take_client(work.as_mut(), client_id, COMMAND_PATIENCE).await?;
    if turn_client_off(app, work.as_mut(), &client, describe_operator()).await? {
        work.commit().await?;
    } else {
        work.abandon().await;
    }
    let mut work = app.storage.begin_snapshot(scope).await?;
    let left = read_what_is_left_open(app, work.as_mut(), client_id).await?;
    Ok((left, work.list_capability_holders().await?))
}

/// Turns off a client whose row is taken, and writes its event. Answers
/// whether it was on. The commit is left to whoever asked.
async fn turn_client_off(
    app: &App,
    work: &mut dyn UnitOfWork,
    client: &Client,
    actor: Value,
) -> Result<bool, Failure> {
    // Its registration ends with it, which retention removes later.
    if client.self_registered {
        return Err(Failure::new(ErrorCode::ClientRegisteredItself));
    }
    if !work.disable_client(&client.client_id).await? {
        return Ok(false);
    }
    let told = json!({ "actor": actor, "client_id": client.client_id });
    record_event(app, work, EventKind::ClientDisabled, told).await?;
    Ok(true)
}

/// Takes capabilities back from a client of the realm of that name, as the
/// operator asks, the last one too. Returns those it still holds, and what it
/// leaves open now. One that holds none of `revoked` is left as it is.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmNotFound`], [`ErrorCode::ClientNotFound`], or
/// the storage failure.
pub async fn revoke_capabilities_as_operator(
    app: &App,
    realm: &str,
    client_id: &str,
    revoked: &[Capability],
) -> Result<(Vec<Capability>, LeftOpen), Failure> {
    let (_name, scope) = resolve_realm(app, realm).await?;
    let mut work = app.storage.begin(scope).await?;
    let client = take_client(work.as_mut(), client_id, COMMAND_PATIENCE).await?;
    let (taken, held): (Vec<Capability>, Vec<Capability>) = client
        .capabilities
        .iter()
        .partition(|capability| revoked.contains(capability));
    if taken.is_empty() {
        work.abandon().await;
    } else {
        if !work.write_client_capabilities(client_id, &held).await? {
            return Err(Failure::new(ErrorCode::ClientNotFound));
        }
        let told = json!({
            "actor": describe_operator(),
            "capabilities": name_capabilities(&held),
            "client_id": client_id,
            "revoked": name_capabilities(&taken),
        });
        let kind = EventKind::ClientCapabilitiesRevoked;
        record_event(app, work.as_mut(), kind, told).await?;
        work.commit().await?;
    }
    let mut work = app.storage.begin_snapshot(scope).await?;
    let left = read_what_is_left_open(app, work.as_mut(), client_id).await?;
    Ok((held, left))
}

/// Reads what a client leaves open, once it was stopped: what it was opening
/// meanwhile is there, or was refused.
async fn read_what_is_left_open(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<LeftOpen, Failure> {
    let webhooks = work.list_webhooks().await?.into_iter();
    let made = webhooks.filter(|listed| listed.webhook.created_by == client_id);
    Ok(LeftOpen {
        webhooks: made.map(|listed| listed.webhook.id).collect(),
        initial_access_tokens: work
            .list_live_initial_access_tokens_of(client_id, app.now())
            .await?,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::{
        CapabilityHolder, LeftOpen, disable_client, disable_client_as_operator,
        revoke_capabilities_as_operator,
    };
    use crate::audit::EventKind;
    use crate::authz::admin::AdminCaller;
    use crate::authz::capability::Capability;
    use crate::clients::Client;
    use crate::clients::registration::create_initial_access_token;
    use crate::error::ErrorCode;
    use crate::events::webhooks::manage::{create_signal_stream, create_webhook};
    use crate::oidc::scenario::Scenario;
    use crate::ports::storage::StorageUnavailable;
    use crate::testkit::drive::complete;

    const OPENING: [Capability; 3] = [
        Capability::EgressWrite,
        Capability::AuditRead,
        Capability::RealmWrite,
    ];

    /// What the chain says of the events of `kind`, oldest first.
    fn read_told(scenario: &Scenario, kind: &str) -> Vec<Value> {
        let chain = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter();
        chain
            .filter(|event| event["kind"] == kind)
            .map(|event| event["payload"].clone())
            .collect()
    }

    fn read_client(scenario: &Scenario, client_id: &str) -> Client {
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        let read = complete(work.read_client(client_id)).expect("a read");
        read.expect("the client")
    }

    /// Opens a webhook, a signal stream and an initial access token.
    fn leave_open(scenario: &Scenario, caller: &AdminCaller) -> LeftOpen {
        let app = &scenario.app;
        let kinds = ["session.ended".to_owned()];
        let url = "https://hooks.saffui.github.io/T0KEN";
        let (webhook, _) = complete(create_webhook(app, caller, url, &kinds)).expect("a webhook");
        let audience = "https://receiver.example.org";
        let stream = complete(create_signal_stream(app, caller, url, &kinds, audience));
        let (token, _) =
            complete(create_initial_access_token(app, caller, 2, 3600)).expect("a token");
        let mut webhooks = vec![webhook.id, stream.expect("a stream").id];
        webhooks.sort_unstable();
        LeftOpen {
            webhooks,
            initial_access_tokens: vec![token.id],
        }
    }

    #[test]
    fn a_client_is_turned_off_once_by_an_administrator_who_holds_all_it_holds() {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::ClientWrite, Capability::UserRead]);
        let clerk = scenario.name_administrator("clerk", &[Capability::ClientWrite]);
        scenario.name_administrator("portal", &[Capability::UserRead]);
        let register = |client: &mut Client| client.self_registered = true;
        scenario.storage.rewrite_client("billing", register);
        let disable = |caller, client_id| {
            complete(disable_client(&scenario.app, caller, client_id))
                .map_err(|failure| failure.code)
        };
        let chain = scenario.read_event_kinds();

        for (caller, client_id, refused) in [
            (&operator, "operator", ErrorCode::ClientIsCaller),
            (&clerk, "portal", ErrorCode::CapabilityMissing),
            (&operator, "billing", ErrorCode::ClientRegisteredItself),
            (&operator, "nobody", ErrorCode::ClientNotFound),
            (&operator, "not an identifier", ErrorCode::ClientNotFound),
        ] {
            assert_eq!(disable(caller, client_id), Err(refused), "{client_id}");
        }
        assert_eq!(scenario.read_event_kinds(), chain, "nothing was written");
        assert!(read_client(&scenario, "portal").enabled);

        assert_eq!(disable(&operator, "portal"), Ok(LeftOpen::default()));
        assert_eq!(disable(&operator, "portal"), Ok(LeftOpen::default()));
        assert!(!read_client(&scenario, "portal").enabled);
        assert_eq!(
            read_told(&scenario, "client.disabled"),
            [json!({ "actor": { "client_id": "operator" }, "client_id": "portal" })],
            "off already, it is not turned off again"
        );
    }

    #[test]
    fn the_operator_turns_off_any_client_but_one_that_registered_itself() {
        let scenario = Scenario::start();
        scenario.name_operator(&Capability::ALL);
        let register = |client: &mut Client| client.self_registered = true;
        scenario.storage.rewrite_client("billing", register);
        scenario.name_administrator("clerk", &[Capability::UserRead]);
        let storage = Arc::clone(&scenario.storage);
        let given = |clerk: &mut Client| clerk.capabilities = OPENING.to_vec();
        let give = Box::new(move || storage.rewrite_client("clerk", given));
        let kind = EventKind::ClientDisabled;
        scenario.storage.run_after_commit_recording(kind, give);
        let clerk = CapabilityHolder {
            client_id: "clerk".to_owned(),
            capabilities: OPENING.to_vec(),
        };
        let told = (LeftOpen::default(), vec![clerk]);
        let disable = |realm, client_id| {
            complete(disable_client_as_operator(&scenario.app, realm, client_id))
                .map_err(|failure| failure.code)
        };

        for (realm, client_id, refused) in [
            ("globex", "operator", ErrorCode::RealmNotFound),
            ("acme", "nobody", ErrorCode::ClientNotFound),
            ("acme", "billing", ErrorCode::ClientRegisteredItself),
        ] {
            assert_eq!(disable(realm, client_id), Err(refused));
        }
        assert_eq!(disable("acme", "operator"), Ok(told.clone()));
        assert_eq!(disable("acme", "operator"), Ok(told), "asked again");
        assert!(!read_client(&scenario, "operator").enabled);
        assert_eq!(
            read_told(&scenario, "client.disabled"),
            [json!({ "actor": { "operator": "command line" }, "client_id": "operator" })]
        );
    }

    #[test]
    fn a_client_turned_off_is_answered_with_what_it_left_open_and_nothing_of_another() {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&Capability::ALL);
        let portal = scenario.name_administrator("portal", &OPENING);
        leave_open(&scenario, &operator);
        let left = leave_open(&scenario, &portal);
        let (app, storage) = (&scenario.app, Arc::clone(&scenario.storage));
        let lose = Box::new(move || storage.fail_with(StorageUnavailable::Unreachable));
        let kind = EventKind::ClientDisabled;
        scenario.storage.run_after_commit_recording(kind, lose);

        let unread = complete(disable_client(app, &operator, "portal"));
        scenario.storage.recover();

        assert_eq!(
            unread.map_err(|failure| failure.code),
            Err(ErrorCode::StorageUnavailable)
        );
        assert!(
            !read_client(&scenario, "portal").enabled,
            "off all the same"
        );
        assert_eq!(
            complete(disable_client(app, &operator, "portal")),
            Ok(left),
            "asked again, it is told"
        );
    }

    #[test]
    fn the_operator_takes_back_what_a_client_holds_and_the_chain_says_what_went() {
        let scenario = Scenario::start();
        let portal = scenario.name_administrator("portal", &OPENING);
        let left = leave_open(&scenario, &portal);
        let revoke = |client_id, revoked: &[Capability]| {
            complete(revoke_capabilities_as_operator(
                &scenario.app,
                "acme",
                client_id,
                revoked,
            ))
            .map_err(|failure| failure.code)
        };
        let two = [Capability::AuditRead, Capability::EgressWrite];
        let last = [Capability::RealmWrite];

        assert_eq!(
            revoke("portal", &[Capability::KeyWrite]),
            Ok((OPENING.to_vec(), left.clone())),
            "it held none of it"
        );
        assert_eq!(
            revoke("webapp", &Capability::ALL),
            Ok((Vec::new(), LeftOpen::default())),
            "an application holds none"
        );
        assert!(read_told(&scenario, "client.capabilities_revoked").is_empty());
        assert_eq!(revoke("portal", &two), Ok((last.to_vec(), left.clone())));
        scenario.storage.disable_client("portal");
        assert_eq!(revoke("portal", &last), Ok((Vec::new(), left)));
        assert_eq!(revoke("nobody", &last), Err(ErrorCode::ClientNotFound));

        assert!(read_client(&scenario, "portal").capabilities.is_empty());
        let actor = json!({ "operator": "command line" });
        assert_eq!(
            read_told(&scenario, "client.capabilities_revoked"),
            [
                json!({
                    "actor": actor,
                    "capabilities": ["realm:write"],
                    "client_id": "portal",
                    "revoked": ["egress:write", "audit:read"],
                }),
                json!({
                    "actor": actor,
                    "capabilities": [],
                    "client_id": "portal",
                    "revoked": ["realm:write"],
                }),
            ]
        );
    }
}

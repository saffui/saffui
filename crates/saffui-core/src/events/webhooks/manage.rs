use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::kinds::read_kinds;
use super::request::{KEY_BYTES, SECRET_PREFIX};
use super::target::Destination;
use super::{
    DeliveryState, Enabled, MOST_WEBHOOKS, NewWebhook, PassFound, ProgressReach, RequestFound,
    Webhook, WebhookTarget, locate_target,
};
use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{AdminCaller, commit_admin_change};
use crate::authz::capability::{Capability, check_capabilities_held};
use crate::authz::roles::describe_actor;
use crate::egress::admits_host;
use crate::error::{ErrorCode, Failure};
use crate::events::signals::sign::SIGNAL_ALGORITHM;
use crate::events::signals::{SignalTarget, is_audience, read_stream_kinds};
use crate::features::Feature;
use crate::ids::mint_id;
use crate::keys::rotate::list_active_algorithms;
use crate::oidc::discovery::name_issuer;
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;

/// How many times a creation aims at a place, while others take the one it
/// aimed at.
const MOST_TRIES: u32 = 64;

/// Draws the secret of a webhook, 256 bits in base64 after its prefix.
fn draw_secret(app: &App) -> Result<Secret, Failure> {
    let mut drawn = Zeroizing::new([0_u8; KEY_BYTES]);
    app.random
        .fill(&mut drawn[..])
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    let mut written = SECRET_PREFIX.to_owned();
    STANDARD.encode_string(&drawn[..], &mut written);
    Ok(Secret::new(written.into_bytes()))
}

/// Seals the target of a webhook for its row, under the data key of the realm.
async fn seal_target(
    app: &App,
    work: &mut dyn UnitOfWork,
    webhook: Uuid,
    target: &impl Serialize,
) -> Result<Vec<u8>, Failure> {
    let unavailable = |detail: &str| Failure::with_detail(ErrorCode::CryptoUnavailable, detail);
    let scope = work.scope();
    let data_key = work
        .read_data_key()
        .await?
        .ok_or_else(|| unavailable("the realm has no data key"))?;
    let place = locate_target(scope.tenant().as_uuid(), scope.realm().as_uuid(), webhook);
    let written = serde_json::to_vec(target).map(Secret::new).map_err(|_| {
        Failure::with_detail(ErrorCode::Internal, "a target that cannot be written")
    })?;
    app.sealer
        .seal(&data_key, &place, &written)
        .map_err(|_| unavailable("a target cannot be sealed"))
}

async fn refuse_past_the_last(work: &mut dyn UnitOfWork) -> Result<(), Failure> {
    if work.count_webhooks().await? >= MOST_WEBHOOKS {
        return Err(Failure::new(ErrorCode::WebhookLimitReached));
    }
    Ok(())
}

/// Writes a webhook at a place of the realm, and returns when. What it aims
/// at may be taken by the time it gets there: it then aims at the next.
async fn insert_at_a_place(
    work: &mut dyn UnitOfWork,
    webhook: &NewWebhook<'_>,
) -> Result<OffsetDateTime, Failure> {
    for _ in 0..MOST_TRIES {
        if let Some(created_at) = work.insert_webhook(webhook).await? {
            return Ok(created_at);
        }
        refuse_past_the_last(work).await?;
    }
    Err(Failure::new(ErrorCode::Conflict))
}

/// Refuses what a node that does not serve webhooks is asked to send to one.
/// A signal stream, the row that has an audience, is not of it: such a node
/// goes on feeding streams.
fn require_sending(app: &App, signal_stream: bool) -> Result<(), Failure> {
    if signal_stream {
        return Ok(());
    }
    app.features.require(Feature::Webhooks)
}

/// Refuses a URL that leads where this deployment does not call, or to itself.
fn refuse_address(app: &App, destination: &Destination) -> Result<(), Failure> {
    let settings = &app.settings;
    if !admits_host(&destination.host, &settings.egress)
        || destination.is_of_origin(&settings.public_origin)
    {
        return Err(Failure::new(ErrorCode::WebhookAddressRefused));
    }
    Ok(())
}

/// Opens a webhook: the realm is to send the events of `kinds` to `url`.
/// Returns it with the secret that will sign them: the one time it is shown.
/// No name is resolved. Asked by an administrator of a tenant, a resolution
/// would tell what the network of the deployment holds, and send a word of
/// theirs out of it: what a name leads to is judged where it is called.
///
/// # Errors
///
/// Returns [`ErrorCode::CapabilityMissing`] for a caller who does not read
/// the chain the webhook would send, [`ErrorCode::FeatureOff`] on a node that
/// serves no webhook, [`ErrorCode::WebhookInvalid`] for a URL or kinds that
/// cannot be read, [`ErrorCode::WebhookAddressRefused`] for a URL that leads
/// where this deployment does not call, or to itself,
/// [`ErrorCode::WebhookLimitReached`], [`ErrorCode::Conflict`] when others
/// take each place it aims at, or the failure of the storage, of the sealer
/// or of the random source.
pub async fn create_webhook(
    app: &App,
    caller: &AdminCaller,
    url: &str,
    kinds: &[String],
) -> Result<(Webhook, Secret), Failure> {
    check_capabilities_held(&caller.client.capabilities, &[Capability::AuditRead])?;
    app.features.require(Feature::Webhooks)?;
    let (Some(destination), Some(kinds)) = (Destination::parse(url), read_kinds(kinds)) else {
        return Err(Failure::new(ErrorCode::WebhookInvalid));
    };
    refuse_address(app, &destination)?;
    let secret = draw_secret(app)?;
    let shown = std::str::from_utf8(secret.expose())
        .map_err(|_| Failure::with_detail(ErrorCode::Internal, "a secret that is not text"))?;
    let target = WebhookTarget { url, secret: shown };
    let opening = Opening {
        host: destination.describe(),
        kinds,
        audience: None,
    };
    let webhook = write_opening(app, caller, opening, &target).await?;
    Ok((webhook, secret))
}

/// Opens a signal stream: the realm is to push to `url` what the events of
/// `kinds` say, as security event tokens for `audience`. It asks for the
/// events of its own life too: its creation has a verification event pushed
/// first. The issuer of the realm is refused as its audience, for it is that
/// of its access tokens.
///
/// # Errors
///
/// As [`create_webhook`]: [`ErrorCode::WebhookInvalid`] for a kind that says
/// nothing to a stream or an audience that cannot be one too, and
/// [`ErrorCode::KeyAlgorithmUnavailable`] for a realm that signs nothing in
/// RS256. A stream is no part of the `webhooks` capability, so
/// [`ErrorCode::FeatureOff`] is never its answer: a node that serves no
/// webhook opens a stream all the same.
pub async fn create_signal_stream(
    app: &App,
    caller: &AdminCaller,
    url: &str,
    kinds: &[String],
    audience: &str,
) -> Result<Webhook, Failure> {
    check_capabilities_held(&caller.client.capabilities, &[Capability::AuditRead])?;
    let read = (Destination::parse(url), read_stream_kinds(kinds));
    let (Some(destination), Some(kinds)) = read else {
        return Err(Failure::new(ErrorCode::WebhookInvalid));
    };
    if !is_audience(audience) || audience == name_issuer(&app.settings, &caller.realm) {
        return Err(Failure::new(ErrorCode::WebhookInvalid));
    }
    refuse_address(app, &destination)?;
    let opening = Opening {
        host: destination.describe(),
        kinds,
        audience: Some(audience),
    };
    write_opening(app, caller, opening, &SignalTarget { url }).await
}

/// What is asked of a webhook or of a signal stream, once it is judged.
struct Opening<'a> {
    host: String,
    kinds: Vec<&'static str>,
    audience: Option<&'a str>,
}

/// Writes a webhook with its delivery and its event, its target sealed.
async fn write_opening(
    app: &App,
    caller: &AdminCaller,
    opening: Opening<'_>,
    target: &impl Serialize,
) -> Result<Webhook, Failure> {
    let id = mint_id(app)?;
    let created_by = caller.client.client_id.as_str();
    let mut work = app.storage.begin(caller.scope).await?;
    refuse_past_the_last(work.as_mut()).await?;
    let mut told = json!({
        "actor": describe_actor(caller),
        "host": opening.host,
        "kinds": opening.kinds,
        "webhook_id": id.to_string(),
    });
    if let Some(audience) = opening.audience {
        let keys = work.list_token_keys().await?;
        if !list_active_algorithms(app.signer.as_ref(), &keys).contains(&SIGNAL_ALGORITHM) {
            return Err(Failure::new(ErrorCode::KeyAlgorithmUnavailable));
        }
        told["audience"] = json!(audience);
    }
    let sealed_target = seal_target(app, work.as_mut(), id, target).await?;
    let written = NewWebhook {
        id,
        host: &opening.host,
        sealed_target: &sealed_target,
        kinds: &opening.kinds,
        audience: opening.audience,
        created_by,
    };
    let created_at = insert_at_a_place(work.as_mut(), &written).await?;
    // Last, but for the one statement that reads what it wrote: the head of
    // the chain stays locked from the event to the commit, and every token of
    // the realm waits for it.
    record_event(app, work.as_mut(), EventKind::WebhookCreated, told).await?;
    let started = work.start_webhook_delivery(id).await?;
    commit_admin_change(work, caller).await?;
    let reach = ProgressReach::read_by(&caller.client.capabilities);
    Ok(Webhook {
        id,
        kinds: opening.kinds.into_iter().map(str::to_owned).collect(),
        audience: opening.audience.map(str::to_owned),
        created_by: created_by.to_owned(),
        created_at,
        host: opening.host,
        delivery: DeliveryState::default(),
        progress: reach.keep(started),
    })
}

/// Lists the webhooks of the realm of the caller, the oldest first, with how
/// far the sending to each went for a caller who reads the chain.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn list_webhooks(app: &App, caller: &AdminCaller) -> Result<Vec<Webhook>, Failure> {
    let mut work = app.storage.begin_snapshot(caller.scope).await?;
    let reach = ProgressReach::read_by(&caller.client.capabilities);
    let listed = work.list_webhooks().await?.into_iter();
    let shown = listed.map(|listed| Webhook {
        progress: reach.keep(listed.progress),
        ..listed.webhook
    });
    Ok(shown.collect())
}

/// Closes a webhook. The chain says where it led.
///
/// # Errors
///
/// Returns [`ErrorCode::WebhookNotFound`] or the storage failure.
pub async fn delete_webhook(app: &App, caller: &AdminCaller, webhook: Uuid) -> Result<(), Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    let host = work
        .read_webhook_host(webhook)
        .await?
        .ok_or_else(|| Failure::new(ErrorCode::WebhookNotFound))?;
    let told = json!({
        "actor": describe_actor(caller),
        "host": host,
        "webhook_id": webhook.to_string(),
    });
    // Not last, as for an enable: a removal that waits for the head holds no
    // delivery. One that finds nothing to remove is given up with its event.
    record_event(app, work.as_mut(), EventKind::WebhookDeleted, told).await?;
    if work.delete_webhook(webhook).await?.is_none() {
        return Err(Failure::new(ErrorCode::WebhookNotFound));
    }
    commit_admin_change(work, caller).await?;
    Ok(())
}

/// Asks that a webhook be sent to again, from the event it was at: a stop
/// does not forget a replay no claim took yet, which goes back once a replay
/// under way is over. The next claim of a node forgets its failures, lifts
/// its stop and has it due at once; an attempt under way is counted as it
/// ends. Nothing is lost, and all that came since goes. Nothing is written of
/// one that nothing holds, nor of one a request waits for already.
///
/// # Errors
///
/// Returns [`ErrorCode::CapabilityMissing`] for a caller who does not read the
/// chain the webhook sends, [`ErrorCode::FeatureOff`] for a webhook on a node
/// that sends to none, [`ErrorCode::WebhookNotFound`] or the storage failure.
pub async fn enable_webhook(app: &App, caller: &AdminCaller, webhook: Uuid) -> Result<(), Failure> {
    check_capabilities_held(&caller.client.capabilities, &[Capability::AuditRead])?;
    let mut work = app.storage.begin(caller.scope).await?;
    let host = match work.read_enable(webhook).await? {
        None => return Err(Failure::new(ErrorCode::WebhookNotFound)),
        Some(enabled) => {
            require_sending(app, enabled.streams_signals())?;
            match enabled {
                Enabled::Unchanged { .. } => return Ok(()),
                Enabled::Asked { host, .. } => host,
            }
        }
    };
    let told = json!({
        "actor": describe_actor(caller),
        "host": host,
        "webhook_id": webhook.to_string(),
    });
    // Unlike elsewhere, the event does not come last: the storage writes the
    // request only at the head this unit holds, its own event and no other.
    // What the request finds then decides, and a unit that writes no request
    // is given up whole, its event with it.
    record_event(app, work.as_mut(), EventKind::WebhookEnabled, told).await?;
    let found = work.request_resume(webhook).await?;
    match found {
        RequestFound {
            written: Some(_), ..
        } => commit_admin_change(work, caller).await?,
        RequestFound { present: false, .. } => {
            return Err(Failure::new(ErrorCode::WebhookNotFound));
        }
        // Asked meanwhile by another unit, which took the head first.
        RequestFound { .. } => {}
    }
    Ok(())
}

/// Has a webhook sent again, in order, every event it asks for after rank
/// `after` of the chain: what its receiver lost, or all it was sent since its
/// sending started. A claim moves its cursor back there and never forward,
/// so that what was not sent yet is sent all the same: the next one, or the
/// first once a replay under way reached the head it read. Of two asked
/// before a claim takes them, the one that goes back further stays, and one
/// that moves nothing back is taken at once. An enable is asked with it and
/// applied by the next claim: one that was stopped is enabled, its failures
/// forgotten. A replay after a rank no lower than one in wait is covered by
/// it. A webhook holds at most 64 replays in wait: one more is refused until
/// a node has taken them. Each replay is in the chain, which also has every
/// node look at the realm again.
///
/// # Errors
///
/// Returns [`ErrorCode::CapabilityMissing`] for a caller who does not read the
/// chain the webhook sends, [`ErrorCode::FeatureOff`] for a webhook on a node
/// that sends to none, [`ErrorCode::WebhookNotFound`],
/// [`ErrorCode::WebhookReplayInvalid`] for a rank before where its sending
/// started or past the last of the chain,
/// [`ErrorCode::WebhookReplaysWaiting`] while every place in wait is taken,
/// or the storage failure.
pub async fn replay_webhook(
    app: &App,
    caller: &AdminCaller,
    webhook: Uuid,
    after: i64,
) -> Result<(), Failure> {
    check_capabilities_held(&caller.client.capabilities, &[Capability::AuditRead])?;
    let mut work = app.storage.begin(caller.scope).await?;
    let span = work
        .read_replay_span(webhook, after)
        .await?
        .ok_or_else(|| Failure::new(ErrorCode::WebhookNotFound))?;
    require_sending(app, span.signal_stream)?;
    if !span.ranks.contains(&after) {
        return Err(Failure::new(ErrorCode::WebhookReplayInvalid));
    }
    // Refused before its event: a refusal takes no head of the realm, which
    // every event of it waits for.
    if span.full {
        return Err(Failure::new(ErrorCode::WebhookReplaysWaiting));
    }
    let told = json!({
        "actor": describe_actor(caller),
        "after": after,
        "host": span.host,
        "webhook_id": webhook.to_string(),
    });
    // As for an enable: the request after its event, and given up with it.
    record_event(app, work.as_mut(), EventKind::WebhookReplayed, told).await?;
    let found = work.request_replay(webhook, after).await?;
    match found {
        RequestFound {
            written: Some(_), ..
        }
        | RequestFound {
            present: true,
            covered: true,
            ..
        } => commit_admin_change(work, caller).await?,
        RequestFound { present: false, .. } => {
            return Err(Failure::new(ErrorCode::WebhookNotFound));
        }
        // The places were taken since they were read.
        RequestFound { capped: true, .. } => {
            return Err(Failure::new(ErrorCode::WebhookReplaysWaiting));
        }
        RequestFound { .. } => {
            return Err(Failure::with_detail(
                ErrorCode::Internal,
                "a replay neither written, covered nor refused",
            ));
        }
    }
    Ok(())
}

/// Asks that a webhook be sent no more the event at `rank`, which its
/// receiver keeps refusing, so that what follows goes. Only the rank it fails
/// at is let go, and never the others: the next claim of a node judges it
/// again, on what the webhook became since, and drops a pass that applies no
/// more. Asked again while it waits, it writes nothing. One passed is in the
/// chain, and a replay that goes back before it has it sent again. Of a signal
/// stream, only the signal that fails is let go, named in the event by its
/// place among those of its own: the others are sent.
///
/// # Errors
///
/// Returns [`ErrorCode::CapabilityMissing`] for a caller who does not read the
/// chain the webhook sends, [`ErrorCode::FeatureOff`] for a webhook on a node
/// that sends to none, [`ErrorCode::WebhookNotFound`],
/// [`ErrorCode::WebhookPassInvalid`] for a rank the webhook does not fail at,
/// while another waits or once a 410 stopped it, or the storage failure.
pub async fn pass_webhook(
    app: &App,
    caller: &AdminCaller,
    webhook: Uuid,
    rank: i64,
) -> Result<(), Failure> {
    check_capabilities_held(&caller.client.capabilities, &[Capability::AuditRead])?;
    let mut work = app.storage.begin(caller.scope).await?;
    let state = work
        .read_pass(webhook, rank)
        .await?
        .ok_or_else(|| Failure::new(ErrorCode::WebhookNotFound))?;
    require_sending(app, state.signal_stream)?;
    // Answered before the event, which would take the head of the realm.
    match state.waiting {
        Some(waiting) if waiting == rank => return Ok(()),
        None if state.admitted => {}
        Some(_) | None => return Err(Failure::new(ErrorCode::WebhookPassInvalid)),
    }
    let mut told = json!({
        "actor": describe_actor(caller),
        "host": state.host,
        "rank": rank,
        "webhook_id": webhook.to_string(),
    });
    if let Some(signal) = state.signal {
        told["signal"] = json!(signal);
    }
    // As for an enable: the request after its event, and given up with it.
    record_event(app, work.as_mut(), EventKind::WebhookPassed, told).await?;
    match work.request_pass(webhook, rank).await? {
        PassFound {
            written: Some(_), ..
        } => commit_admin_change(work, caller).await?,
        PassFound { present: false, .. } => {
            return Err(Failure::new(ErrorCode::WebhookNotFound));
        }
        // Asked meanwhile by another unit, which took the head first.
        PassFound {
            waiting: Some(waiting),
            ..
        } if waiting == rank => {}
        PassFound { .. } => return Err(Failure::new(ErrorCode::WebhookPassInvalid)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{
        create_webhook, delete_webhook, enable_webhook, list_webhooks, pass_webhook, replay_webhook,
    };
    use crate::audit::EventKind;
    use crate::authz::admin::{AdminCaller, authorize_admin_call};
    use crate::authz::capability::Capability;
    use crate::egress::EgressRanges;
    use crate::error::ErrorCode;
    use crate::events::webhooks::deliver::{
        Claimed, ClaimedWebhook, Courier, Looked, Settled, Settlement, Turn, WebhookClaim,
        WebhookRelay,
    };
    use crate::events::webhooks::turns::{Lane, WebhookKey};
    use crate::events::webhooks::{MOST_WEBHOOKS, StopReason, Webhook, WebhookTarget};
    use crate::oidc::scenario::Scenario;
    use crate::ports::crypto::SealPlace;
    use crate::ports::random::{Random, RandomUnavailable};
    use crate::secret::Secret;
    use crate::settings::{AddressRange, PublicOrigin};
    use crate::testkit::delivery::RecordingCaller;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_administrator, create_realm};

    const URL: &str =
        "https://Hooks.saffui.github.io:8443/in/T0KEN-of-the-path?key=T0KEN-of-the-query";

    /// The realm `acme`, and an administrator who opens webhooks in it.
    fn start() -> (Scenario, AdminCaller) {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::EgressWrite, Capability::AuditRead]);
        (scenario, operator)
    }

    fn open(
        scenario: &Scenario,
        caller: &AdminCaller,
        url: &str,
        kinds: &[&str],
    ) -> Result<(Webhook, Secret), ErrorCode> {
        let kinds: Vec<String> = kinds.iter().map(|&kind| kind.to_owned()).collect();
        complete(create_webhook(&scenario.app, caller, url, &kinds)).map_err(|failure| failure.code)
    }

    fn close(scenario: &Scenario, caller: &AdminCaller, webhook: Uuid) -> Result<(), ErrorCode> {
        complete(delete_webhook(&scenario.app, caller, webhook)).map_err(|failure| failure.code)
    }

    fn list(scenario: &Scenario, caller: &AdminCaller) -> Vec<Webhook> {
        complete(list_webhooks(&scenario.app, caller)).expect("a list")
    }

    fn list_ids(scenario: &Scenario, caller: &AdminCaller) -> Vec<Uuid> {
        let listed = list(scenario, caller);
        listed.iter().map(|webhook| webhook.id).collect()
    }

    /// The events of webhooks in the chain of the realm, oldest first.
    fn read_events(scenario: &Scenario) -> Vec<Value> {
        scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .filter(|event| {
                event["kind"]
                    .as_str()
                    .is_some_and(|kind| kind.starts_with("webhook."))
            })
            .collect()
    }

    #[test]
    fn a_webhook_is_opened_under_a_secret_of_256_bits_shown_this_once() {
        let (scenario, operator) = start();

        let (webhook, secret) = open(
            &scenario,
            &operator,
            URL,
            &["webhook.deleted", "person.created"],
        )
        .expect("a webhook");

        assert_eq!(webhook.host, "hooks.saffui.github.io:8443");
        assert_eq!(webhook.kinds, ["person.created", "webhook.deleted"]);
        assert_eq!(webhook.created_by, "operator");
        let shown = std::str::from_utf8(secret.expose()).expect("text");
        let drawn = shown.strip_prefix("whsec_").expect("its prefix");
        assert_eq!(drawn.len(), 44, "padded");
        assert_eq!(STANDARD.decode(drawn).expect("base64").len(), 32);
        let (_, another) =
            open(&scenario, &operator, URL, &["person.created"]).expect("another webhook");
        assert_ne!(another.expose(), secret.expose(), "each its own");
        assert!(list_ids(&scenario, &operator).contains(&webhook.id));
    }

    #[test]
    fn its_url_and_its_secret_are_sealed_together_for_its_own_row() {
        let (scenario, operator) = start();
        let app = &scenario.app;
        let (webhook, secret) =
            open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let shown = std::str::from_utf8(secret.expose()).expect("text");

        let sealed = scenario
            .storage
            .read_sealed_target(webhook.id)
            .expect("what is sealed of it");
        let key = complete(async {
            let mut work = app.storage.begin(scenario.scope).await?;
            work.read_data_key().await
        })
        .expect("a read")
        .expect("the data key of the realm");
        let place = SealPlace {
            tenant: scenario.scope.tenant().as_uuid(),
            realm: scenario.scope.realm().as_uuid(),
            purpose: "webhook-target",
            row: webhook.id,
        };
        let opened = app
            .sealer
            .open(&key, &place, &sealed)
            .expect("sealed for its row");
        let written = std::str::from_utf8(opened.expose()).expect("text");
        assert_eq!(written, format!(r#"{{"url":"{URL}","secret":"{shown}"}}"#));
        let read: WebhookTarget<'_> = serde_json::from_str(written).expect("a target");
        assert_eq!((read.url, read.secret), (URL, shown));
        let wider = written.replace('}', r#","then":"x"}"#);
        assert!(
            serde_json::from_str::<WebhookTarget<'_>>(&wider).is_err(),
            "a member nobody knows is not passed over"
        );
        for moved in [
            SealPlace {
                row: Uuid::nil(),
                ..place
            },
            SealPlace {
                realm: Uuid::nil(),
                ..place
            },
            SealPlace {
                purpose: "outbox-message",
                ..place
            },
        ] {
            assert!(app.sealer.open(&key, &moved, &sealed).is_err(), "{moved:?}");
        }
    }

    #[test]
    fn the_chain_says_who_opened_and_closed_what_and_neither_its_url_nor_its_secret() {
        let (scenario, operator) = start();
        let (webhook, secret) = open(
            &scenario,
            &operator,
            URL,
            &["realm.created", "person.created"],
        )
        .expect("a webhook");
        assert_eq!(close(&scenario, &operator, webhook.id), Ok(()));

        let events = read_events(&scenario);

        let [opened, closed] = &events[..] else {
            panic!("two events: {events:?}");
        };
        assert_eq!(opened["kind"], "webhook.created");
        assert_eq!(
            opened["payload"],
            json!({
                "actor": { "client_id": "operator" },
                "host": "hooks.saffui.github.io:8443",
                "kinds": ["person.created", "realm.created"],
                "webhook_id": webhook.id.to_string(),
            })
        );
        assert_eq!(closed["kind"], "webhook.deleted");
        assert_eq!(
            closed["payload"],
            json!({
                "actor": { "client_id": "operator" },
                "host": "hooks.saffui.github.io:8443",
                "webhook_id": webhook.id.to_string(),
            })
        );
        let shown = std::str::from_utf8(secret.expose()).expect("text");
        for event in scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
        {
            for kept in [URL, "T0KEN", shown, &shown["whsec_".len()..]] {
                assert!(!event.to_string().contains(kept), "{event}");
            }
        }
    }

    /// A webhook sends the chain: whoever may not read it opens none.
    #[test]
    fn a_webhook_is_opened_by_whoever_reads_the_chain_and_closed_by_whoever_may_open_one() {
        let scenario = Scenario::start();
        let blind = scenario.name_operator(&[Capability::EgressWrite, Capability::RealmWrite]);

        for url in [URL, "http://hooks.saffui.github.io/", "https://127.0.0.1/"] {
            assert_eq!(
                open(&scenario, &blind, url, &["person.created"]).map(|_| ()),
                Err(ErrorCode::CapabilityMissing),
                "{url}: nothing is said of what was asked"
            );
        }
        assert!(list(&scenario, &blind).is_empty());
        assert!(read_events(&scenario).is_empty());

        scenario.give_capability(&blind, Capability::AuditRead);
        let reader = AdminCaller {
            client: crate::clients::Client {
                capabilities: vec![Capability::EgressWrite, Capability::AuditRead],
                ..blind.client.clone()
            },
            ..blind.clone()
        };
        let (webhook, _) = open(&scenario, &reader, URL, &["person.created"]).expect("a webhook");
        assert_eq!(list(&scenario, &blind)[0].progress, None);
        assert_eq!(list(&scenario, &reader)[0].progress, webhook.progress);
        assert_eq!(close(&scenario, &blind, webhook.id), Ok(()));
        assert!(list(&scenario, &blind).is_empty());
    }

    #[test]
    fn a_url_or_kinds_that_do_not_read_are_refused_and_what_leads_inside_is_refused_apart() {
        let (scenario, operator) = start();
        let kinds = &["person.created"][..];
        let long = format!("https://hooks.saffui.github.io/{}", "a".repeat(1_970));
        assert_eq!(long.len(), 2_001);

        for (url, kinds) in [
            ("http://hooks.saffui.github.io/", kinds),
            ("https://a@hooks.saffui.github.io/", kinds),
            ("https://2130706433/", kinds),
            ("https://[::ffff:127.0.0.1]/", kinds),
            (&long, kinds),
            (URL, &[]),
            (URL, &["person"]),
            (URL, &["person.created", "person.created"]),
            // Read whole before anything is judged.
            ("https://127.0.0.1/", &["person"]),
        ] {
            assert_eq!(
                open(&scenario, &operator, url, kinds).map(|_| ()),
                Err(ErrorCode::WebhookInvalid),
                "{url} {kinds:?}"
            );
        }
        for url in [
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.7:8443/",
            "https://[::1]/",
            "https://[64:ff9b::a9fe:a9fe]/",
            "https://localhost/",
            "https://LOCALHOST/",
            "https://hooks/",
            "https://metadata.google.internal/",
            "https://hooks.example/",
            "https://hooks.onion/",
        ] {
            assert_eq!(
                open(&scenario, &operator, url, kinds).map(|_| ()),
                Err(ErrorCode::WebhookAddressRefused),
                "{url}"
            );
        }
        assert!(read_events(&scenario).is_empty());
        assert!(list(&scenario, &operator).is_empty());
        for url in ["https://8.8.8.8/", "https://[2a00:1450::1]/"] {
            assert!(open(&scenario, &operator, url, kinds).is_ok(), "{url}");
        }
    }

    /// 32 bytes that are each another, whatever else is drawn before.
    struct Scripted;

    impl Random for Scripted {
        fn fill(&self, buffer: &mut [u8]) -> Result<(), RandomUnavailable> {
            for (byte, value) in buffer.iter_mut().zip(1..) {
                *byte = value;
            }
            Ok(())
        }
    }

    #[test]
    fn the_secret_shown_is_every_byte_that_was_drawn_for_it_in_order() {
        let (mut scenario, operator) = start();
        scenario.app.random = Arc::new(Scripted);

        let (_, secret) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");

        assert_eq!(
            std::str::from_utf8(secret.expose()),
            Ok("whsec_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=")
        );
    }

    #[test]
    fn a_range_the_operator_opened_is_called_over_https_and_one_they_closed_is_not() {
        let (mut scenario, operator) = start();
        scenario.app.settings.egress = EgressRanges {
            permit: vec![AddressRange::parse("10.1.0.0/16").expect("a range")],
            refuse: vec![AddressRange::parse("8.8.8.0/24").expect("a range")],
            nat64: Vec::new(),
        };
        let decide = |url: &str| {
            open(&scenario, &operator, url, &["person.created"]).map(|(webhook, _)| webhook.host)
        };

        assert_eq!(
            decide("https://10.1.2.3:8443/"),
            Ok("10.1.2.3:8443".to_owned())
        );
        assert_eq!(decide("https://hooks/"), Ok("hooks".to_owned()));
        assert_eq!(
            decide("https://hooks.internal/"),
            Ok("hooks.internal".to_owned())
        );
        for refused in [
            "https://10.2.0.1/",
            "https://127.0.0.1/",
            "https://[64:ff9b::10.1.2.3]/",
            "https://hooks.example/",
            "https://8.8.8.8/",
        ] {
            assert_eq!(
                decide(refused),
                Err(ErrorCode::WebhookAddressRefused),
                "{refused}"
            );
        }
        assert_eq!(
            decide("http://10.1.2.3/"),
            Err(ErrorCode::WebhookInvalid),
            "the scheme is never lifted"
        );
    }

    /// Whatever the operator opened: it would call itself for each call.
    #[test]
    fn a_url_that_leads_back_to_this_deployment_is_refused_as_one_that_leads_inside() {
        let (mut scenario, operator) = start();
        let kinds = &["person.created"][..];
        let decide = |scenario: &Scenario, url: &str| {
            open(scenario, &operator, url, kinds).map(|(webhook, _)| webhook.host)
        };
        for (origin, own, other) in [
            (
                "https://id.saffui.github.io",
                "https://ID.saffui.github.io:443/in",
                "https://id.saffui.github.io:8443/in",
            ),
            (
                "http://localhost:8080",
                "https://localhost:8080/",
                "https://localhost/",
            ),
        ] {
            scenario.app.settings.public_origin = PublicOrigin::parse(origin).expect("an origin");
            scenario.app.settings.egress.permit =
                vec![AddressRange::parse("127.0.0.0/8").expect("a range")];
            assert_eq!(
                decide(&scenario, own),
                Err(ErrorCode::WebhookAddressRefused),
                "{own}"
            );
            assert!(decide(&scenario, other).is_ok(), "{other}");
        }
    }

    /// Has the next attempt at a webhook fail, for good if it is told so.
    fn fail(scenario: &Scenario, webhook: Uuid, gone: bool) {
        let scope = scenario.scope;
        complete(async {
            let mut work = scenario.app.storage.begin(scope).await.expect("a unit");
            let told = json!({});
            let kind = EventKind::PersonCreated;
            crate::audit::append::record_event(&scenario.app, work.as_mut(), kind, told)
                .await
                .expect("an event");
            work.commit().await.expect("a commit");
            let claim = WebhookClaim {
                key: WebhookKey {
                    tenant: scope.tenant().as_uuid(),
                    realm: scope.realm().as_uuid(),
                    webhook,
                },
                token: Uuid::from_u128(7),
                held_for: time::Duration::minutes(1),
            };
            let claimed = scenario.storage.claim_webhook(&claim).await;
            let Ok(Claimed::Webhook(claimed)) = claimed else {
                panic!("a webhook that is due: {claimed:?}");
            };
            let failed = Settlement::PutOff {
                status: Some(500),
                waits: [time::Duration::ZERO; 9],
                gone,
                rank: (!gone).then_some(claimed.head),
            };
            let settled = scenario.storage.settle_webhook(&claimed, failed).await;
            settled.expect("a settlement");
        });
    }

    fn enable(scenario: &Scenario, caller: &AdminCaller, webhook: Uuid) -> Result<(), ErrorCode> {
        complete(enable_webhook(&scenario.app, caller, webhook)).map_err(|failure| failure.code)
    }

    /// The next claim of a node applies what was asked.
    #[test]
    fn a_webhook_that_failed_or_was_stopped_is_enabled_and_the_chain_says_by_whom() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let state = |scenario: &Scenario| list(scenario, &operator)[0].delivery;
        for gone in [false, true] {
            fail(&scenario, webhook.id, gone);
            let failed = state(&scenario);
            assert_eq!(failed.failures, 1);
            let events = read_events(&scenario).len();

            assert_eq!(enable(&scenario, &operator, webhook.id), Ok(()));

            assert_eq!(state(&scenario), failed, "until a node claims it");
            let row = scenario.storage.read_delivery(webhook.id);
            assert!(row.expect("a delivery").resume_asked);
            let claimed = claim(&scenario, webhook.id);
            let returned = scenario
                .storage
                .settle_webhook(&claimed, Settlement::Returned);
            assert!(complete(returned).is_ok());
            assert_eq!(
                (state(&scenario).failures, state(&scenario).stopped),
                (0, None)
            );
            let written = read_events(&scenario);
            assert_eq!(written.len(), events + 1);
            let said = written.last().expect("an event");
            assert_eq!(said["kind"], "webhook.enabled");
            assert_eq!(
                said["payload"],
                json!({
                    "actor": { "client_id": "operator" },
                    "host": "hooks.saffui.github.io:8443",
                    "webhook_id": webhook.id.to_string(),
                })
            );
            // Nothing holds it any more: nothing more is written.
            assert_eq!(enable(&scenario, &operator, webhook.id), Ok(()));
            assert_eq!(read_events(&scenario).len(), events + 1);
        }
    }

    #[test]
    fn a_webhook_is_enabled_with_its_event_and_never_without_it() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        fail(&scenario, webhook.id, true);
        scenario
            .storage
            .refuse_commits_recording(EventKind::WebhookEnabled);

        assert_eq!(
            enable(&scenario, &operator, webhook.id),
            Err(ErrorCode::StorageUnavailable)
        );

        let row = scenario.storage.read_delivery(webhook.id);
        assert!(!row.expect("a delivery").resume_asked, "nothing asked");
    }

    /// It sends the chain from then on: whoever may not read it enables none.
    #[test]
    fn a_webhook_is_enabled_by_whoever_reads_the_chain_in_its_realm() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        fail(&scenario, webhook.id, true);
        let blind = AdminCaller {
            client: crate::clients::Client {
                capabilities: vec![Capability::EgressWrite],
                ..operator.client.clone()
            },
            ..operator.clone()
        };

        for id in [webhook.id, Uuid::nil()] {
            assert_eq!(
                enable(&scenario, &blind, id),
                Err(ErrorCode::CapabilityMissing)
            );
        }
        assert_eq!(
            enable(&scenario, &operator, Uuid::nil()),
            Err(ErrorCode::WebhookNotFound)
        );
        let events = read_events(&scenario);
        assert!(
            events
                .iter()
                .all(|event| event["kind"] != "webhook.enabled")
        );
        let row = scenario.storage.read_delivery(webhook.id);
        assert!(!row.expect("a delivery").resume_asked, "nothing asked");
        assert_eq!(enable(&scenario, &operator, webhook.id), Ok(()));
    }

    /// The last thing a creation writes: what its own event says of it is
    /// never sent to it.
    #[test]
    fn a_webhook_is_sent_what_comes_after_the_event_that_opened_it() {
        let (scenario, operator) = start();
        let (webhook, _) =
            open(&scenario, &operator, URL, &["webhook.created"]).expect("a webhook");

        let cursor = scenario
            .storage
            .read_delivery(webhook.id)
            .expect("a delivery")
            .cursor;

        let events = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        assert_eq!(usize::try_from(cursor), Ok(events.len()));
        let last = events.last().expect("an event");
        assert_eq!(last["kind"], "webhook.created");
        assert_eq!(last["payload"]["webhook_id"], webhook.id.to_string());
    }

    #[test]
    fn a_realm_holds_twenty_webhooks_and_one_closed_gives_its_place() {
        let (scenario, operator) = start();
        let decide = || open(&scenario, &operator, URL, &["person.created"]);
        let (first, _) = decide().expect("a webhook");
        for _ in 1..MOST_WEBHOOKS {
            decide().expect("a webhook");
        }
        let events = read_events(&scenario).len();
        assert_eq!(events, 20);

        assert_eq!(
            decide().map(|_| ()),
            Err(ErrorCode::WebhookLimitReached),
            "and not one more"
        );

        assert_eq!(
            read_events(&scenario).len(),
            events,
            "what was refused is in no chain"
        );
        assert_eq!(list(&scenario, &operator).len(), 20);
        assert_eq!(close(&scenario, &operator, first.id), Ok(()));
        assert!(decide().is_ok());
    }

    /// Twenty are read before anything is opened or sealed for one more.
    #[test]
    fn a_webhook_past_the_last_is_refused_before_the_key_of_the_realm_is_read() {
        let (scenario, operator) = start();
        let decide = || open(&scenario, &operator, URL, &["person.created"]).map(|_| ());
        for _ in 0..MOST_WEBHOOKS {
            decide().expect("a webhook");
        }
        let keys = scenario.storage.count_data_key_reads();

        assert_eq!(decide(), Err(ErrorCode::WebhookLimitReached));

        assert_eq!(scenario.storage.count_data_key_reads(), keys);
    }

    #[test]
    fn a_webhook_takes_the_lowest_place_that_is_free() {
        let (scenario, operator) = start();
        let decide = || {
            let (webhook, _) =
                open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
            let place = scenario.storage.read_webhook_place(webhook.id);
            (webhook.id, place.expect("a place"))
        };
        let opened: Vec<(Uuid, u64)> = (0..5).map(|_| decide()).collect();
        let given: Vec<u64> = opened.iter().map(|(_, place)| *place).collect();
        assert_eq!(given, [1, 2, 3, 4, 5]);

        for closed in [3, 1] {
            assert_eq!(close(&scenario, &operator, opened[closed].0), Ok(()));
        }

        assert_eq!([decide().1, decide().1, decide().1], [2, 4, 6]);
    }

    /// What another takes meanwhile is told by the storage alone, so that
    /// the next place is aimed at: up to 64 times, and not one more.
    #[test]
    fn a_webhook_whose_place_is_taken_meanwhile_aims_at_the_next_sixty_four_times_at_most() {
        for (taken, expected) in [
            (0, Ok(())),
            (1, Ok(())),
            (63, Ok(())),
            (64, Err(ErrorCode::Conflict)),
            (65, Err(ErrorCode::Conflict)),
        ] {
            let (scenario, operator) = start();
            scenario.storage.take_webhook_places(taken);

            let outcome = open(&scenario, &operator, URL, &["person.created"]).map(|_| ());

            assert_eq!(outcome, expected, "{taken}");
            assert_eq!(read_events(&scenario).len(), usize::from(expected.is_ok()));
            assert_eq!(
                list(&scenario, &operator).len(),
                usize::from(expected.is_ok())
            );
        }
    }

    #[test]
    fn a_webhook_is_there_with_its_event_and_never_without_it() {
        let (scenario, operator) = start();
        scenario
            .storage
            .refuse_commits_recording(EventKind::WebhookCreated);

        assert_eq!(
            open(&scenario, &operator, URL, &["person.created"]).map(|_| ()),
            Err(ErrorCode::StorageUnavailable)
        );

        assert!(list(&scenario, &operator).is_empty());
        assert!(read_events(&scenario).is_empty());
        scenario
            .storage
            .refuse_commits_recording(EventKind::WebhookDeleted);
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        assert_eq!(
            close(&scenario, &operator, webhook.id),
            Err(ErrorCode::StorageUnavailable)
        );
        assert_eq!(list(&scenario, &operator), [webhook], "nor closed without");
    }

    #[test]
    fn a_webhook_is_closed_once_and_in_its_realm() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");

        assert_eq!(
            close(&scenario, &operator, Uuid::nil()),
            Err(ErrorCode::WebhookNotFound)
        );
        assert_eq!(close(&scenario, &operator, webhook.id), Ok(()));
        assert_eq!(
            close(&scenario, &operator, webhook.id),
            Err(ErrorCode::WebhookNotFound)
        );
        let kinds: Vec<Value> = read_events(&scenario)
            .iter()
            .map(|event| event["kind"].clone())
            .collect();
        assert_eq!(kinds, ["webhook.created", "webhook.deleted"]);
    }

    #[test]
    fn webhooks_are_listed_the_oldest_first_in_a_snapshot() {
        let (scenario, operator) = start();
        let (older, _) = open(
            &scenario,
            &operator,
            "https://a.saffui.github.io/",
            &["person.created"],
        )
        .expect("a webhook");
        scenario.clock.advance(std::time::Duration::from_secs(1));
        let (newer, _) = open(
            &scenario,
            &operator,
            "https://b.saffui.github.io/",
            &["person.created"],
        )
        .expect("a webhook");
        let snapshots = scenario.storage.count_snapshots();

        assert_eq!(list_ids(&scenario, &operator), [older.id, newer.id]);

        assert_eq!(scenario.storage.count_snapshots(), snapshots + 1);
    }

    fn replay(
        scenario: &Scenario,
        caller: &AdminCaller,
        webhook: Uuid,
        after: i64,
    ) -> Result<(), ErrorCode> {
        let replayed = replay_webhook(&scenario.app, caller, webhook, after);
        complete(replayed).map_err(|failure| failure.code)
    }

    /// The rank of the last event a webhook was sent, or that opened it.
    fn read_cursor(scenario: &Scenario, webhook: Uuid) -> i64 {
        let delivery = scenario.storage.read_delivery(webhook);
        delivery.expect("a delivery").cursor
    }

    fn read_head(scenario: &Scenario) -> i64 {
        let head = scenario.storage.read_head(scenario.scope.realm().as_uuid());
        head.expect("a chain")
    }

    /// Claims a webhook that is due, as a node does.
    fn claim(scenario: &Scenario, webhook: Uuid) -> ClaimedWebhook {
        let claim = WebhookClaim {
            key: WebhookKey {
                tenant: scenario.scope.tenant().as_uuid(),
                realm: scenario.scope.realm().as_uuid(),
                webhook,
            },
            token: Uuid::from_u128(8),
            held_for: time::Duration::minutes(1),
        };
        match complete(scenario.storage.claim_webhook(&claim)) {
            Ok(Claimed::Webhook(claimed)) => claimed,
            other => panic!("a webhook that is due: {other:?}"),
        }
    }

    /// Writes that a person was made, under a name.
    fn make_person(scenario: &Scenario, name: &str) {
        complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            let told = json!({ "username": name });
            crate::audit::append::record_event(
                &scenario.app,
                work.as_mut(),
                EventKind::PersonCreated,
                told,
            )
            .await?;
            work.commit().await?;
            Ok::<(), crate::error::Failure>(())
        })
        .expect("an event");
    }

    #[test]
    fn a_webhook_is_replayed_from_a_rank_and_the_chain_says_by_whom_and_from_where() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let start = read_cursor(&scenario, webhook.id);
        make_person(&scenario, "ada");
        let claimed = claim(&scenario, webhook.id);
        let taken = Settlement::Taken {
            cursor: claimed.head,
            status: 204,
            held_for: None,
        };
        let settled = complete(scenario.storage.settle_webhook(&claimed, taken));
        assert!(settled.is_ok(), "{settled:?}");
        let sent = read_cursor(&scenario, webhook.id);
        assert!(sent > start, "an event taken");
        fail(&scenario, webhook.id, true);
        let events = read_events(&scenario).len();

        assert_eq!(replay(&scenario, &operator, webhook.id, start), Ok(()));

        let row = scenario.storage.read_delivery(webhook.id);
        let row = row.expect("a delivery");
        let held = (row.cursor, row.failures, row.stopped, row.token);
        let stopped = (sent, 1, Some(StopReason::Gone), None);
        assert_eq!(held, stopped, "asked, and nothing moved");
        let asked = (row.replay_after, row.resume_asked);
        assert_eq!(asked, (Some(start), true), "for the next claim");
        let written = read_events(&scenario);
        assert_eq!(written.len(), events + 1);
        let said = written.last().expect("an event");
        assert_eq!(said["kind"], "webhook.replayed");
        assert_eq!(
            said["payload"],
            json!({
                "actor": { "client_id": "operator" },
                "after": start,
                "host": "hooks.saffui.github.io:8443",
                "webhook_id": webhook.id.to_string(),
            })
        );
        // Each is said, whatever it changes.
        assert_eq!(replay(&scenario, &operator, webhook.id, start), Ok(()));
        assert_eq!(read_events(&scenario).len(), events + 2);
    }

    /// What happened before it was opened is never sent to it, a rank the
    /// chain has not reached yet is no rank, and a replay moves no cursor
    /// forward: the event that failed is sent all the same.
    #[test]
    fn a_replay_from_before_its_webhook_or_past_the_chain_is_refused_and_writes_nothing() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let start = read_cursor(&scenario, webhook.id);
        fail(&scenario, webhook.id, false);
        let head = read_head(&scenario);
        let before = scenario.storage.read_delivery(webhook.id);
        let events = read_events(&scenario).len();

        for after in [start - 1, head + 1, 0, -1, i64::MIN, i64::MAX] {
            assert_eq!(
                replay(&scenario, &operator, webhook.id, after),
                Err(ErrorCode::WebhookReplayInvalid),
                "{after}"
            );
        }

        assert_eq!(scenario.storage.read_delivery(webhook.id), before);
        assert_eq!(read_events(&scenario).len(), events);
        for after in [head, start] {
            assert_eq!(replay(&scenario, &operator, webhook.id, after), Ok(()));
            let claimed = claim(&scenario, webhook.id);
            assert_eq!(claimed.cursor, start, "{after}");
            let returned = complete(
                scenario
                    .storage
                    .settle_webhook(&claimed, Settlement::Returned),
            );
            assert!(returned.is_ok(), "{after}: {returned:?}");
        }
    }

    /// It sends the chain again: whoever may not read it replays none, and a
    /// webhook of another realm is none.
    #[test]
    fn a_webhook_is_replayed_by_whoever_reads_the_chain_in_its_realm() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let start = read_cursor(&scenario, webhook.id);
        let blind = AdminCaller {
            client: crate::clients::Client {
                capabilities: vec![Capability::EgressWrite],
                ..operator.client.clone()
            },
            ..operator.clone()
        };
        let capabilities = [Capability::EgressWrite, Capability::AuditRead];
        let globex = complete(create_realm(&scenario.app, "globex"));
        let stranger = complete(async {
            let app = &scenario.app;
            let token = create_administrator(app, "globex", globex, "operator", &capabilities);
            let token = token.await;
            authorize_admin_call(app, "globex", Some(&token), Capability::EgressWrite).await
        })
        .expect("an administrator of another realm");

        for after in [start, -1] {
            for id in [webhook.id, Uuid::nil()] {
                let refused = replay(&scenario, &blind, id, after);
                assert_eq!(refused, Err(ErrorCode::CapabilityMissing), "{after}");
            }
            for (caller, id) in [(&operator, Uuid::nil()), (&stranger, webhook.id)] {
                let refused = replay(&scenario, caller, id, after);
                assert_eq!(refused, Err(ErrorCode::WebhookNotFound), "{after}");
            }
        }

        assert!(
            read_events(&scenario)
                .iter()
                .all(|event| event["kind"] != "webhook.replayed")
        );
        assert_eq!(replay(&scenario, &operator, webhook.id, start), Ok(()));
    }

    #[test]
    fn a_webhook_is_replayed_with_its_event_and_never_without_it() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let start = read_cursor(&scenario, webhook.id);
        fail(&scenario, webhook.id, true);
        let stopped = scenario.storage.read_delivery(webhook.id);
        scenario
            .storage
            .refuse_commits_recording(EventKind::WebhookReplayed);

        assert_eq!(
            replay(&scenario, &operator, webhook.id, start),
            Err(ErrorCode::StorageUnavailable)
        );

        assert_eq!(scenario.storage.read_delivery(webhook.id), stopped);
    }

    /// What the receiver lost is sent as it was the first time: the same
    /// events in the same order, each under its identifier and with its body.
    /// A node that found the realm clean looks at it again.
    #[test]
    fn a_webhook_replayed_is_sent_again_each_event_it_asks_for_after_the_rank_as_it_was() {
        let (scenario, operator) = start();
        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        let start = read_cursor(&scenario, webhook.id);
        let caller = Arc::new(RecordingCaller::default());
        let courier = Courier::new(
            scenario.app.clone(),
            scenario.storage.clone(),
            caller.clone(),
        );
        let go_round = || {
            assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
            let stopping = std::sync::atomic::AtomicBool::new(false);
            while complete(courier.send_next(Lane::Any, &stopping)) != Ok(Turn::Nothing) {}
            caller.take_posted()
        };
        make_person(&scenario, "ada");
        make_person(&scenario, "bob");
        let first = go_round();
        assert_eq!(first.len(), 2);
        for _ in 0..2 {
            assert!(go_round().is_empty(), "clean, and kept so");
        }
        let id = |request: &crate::ports::delivery::WebhookRequest| {
            let found = request
                .headers
                .iter()
                .find(|(name, _)| *name == "webhook-id");
            found.map(|(_, value)| value.clone())
        };
        let rank = |request: &crate::ports::delivery::WebhookRequest| {
            let body: Value = serde_json::from_slice(&request.body).expect("JSON");
            body["chainseq"].as_str().expect("a rank").parse::<i64>()
        };

        assert_eq!(replay(&scenario, &operator, webhook.id, start), Ok(()));

        let again = go_round();
        assert_eq!(again.len(), 2);
        for (first, again) in first.iter().zip(&again) {
            assert_eq!(first.body, again.body);
            assert_eq!(id(first), id(again));
        }
        assert!(go_round().is_empty(), "once");
        let ada = rank(&first[0]).expect("a rank");
        assert_eq!(replay(&scenario, &operator, webhook.id, ada), Ok(()));
        let after_ada = go_round();
        assert_eq!(after_ada.len(), 1);
        assert_eq!(after_ada[0].body, first[1].body, "bob alone");
    }

    fn pass(
        scenario: &Scenario,
        caller: &AdminCaller,
        webhook: Uuid,
        rank: i64,
    ) -> Result<(), ErrorCode> {
        let passed = pass_webhook(&scenario.app, caller, webhook, rank);
        complete(passed).map_err(|failure| failure.code)
    }

    /// A webhook that fails at the rank it is told with.
    fn open_failing(scenario: &Scenario, operator: &AdminCaller) -> (Uuid, i64) {
        let opened = open(scenario, operator, URL, &["person.created"]);
        let (webhook, _) = opened.expect("a webhook");
        fail(scenario, webhook.id, false);
        (webhook.id, read_head(scenario))
    }

    #[test]
    fn the_rank_a_webhook_fails_at_is_passed_and_the_chain_says_by_whom_once() {
        let (scenario, operator) = start();
        let (webhook, rank) = open_failing(&scenario, &operator);
        let events = read_events(&scenario).len();

        assert_eq!(pass(&scenario, &operator, webhook, rank), Ok(()));

        let shown = list(&scenario, &operator)[0].progress.expect("a progress");
        let asked = (shown.reached_rank, shown.failing_rank, shown.pass_asked);
        assert_eq!(asked, (rank - 1, Some(rank), true), "for the next claim");
        assert!(!shown.resume_asked, "nothing else");
        let written = read_events(&scenario);
        assert_eq!(written.len(), events + 1);
        let said = written.last().expect("an event");
        assert_eq!(said["kind"], "webhook.passed");
        assert_eq!(
            said["payload"],
            json!({
                "actor": { "client_id": "operator" },
                "host": "hooks.saffui.github.io:8443",
                "rank": rank,
                "webhook_id": webhook.to_string(),
            })
        );
        // It waits: asked again, nothing more is written.
        assert_eq!(pass(&scenario, &operator, webhook, rank), Ok(()));
        assert_eq!(read_events(&scenario).len(), events + 1);
        assert_eq!(claim(&scenario, webhook).cursor, rank);
    }

    /// A pass that waits is told first, even of a webhook a 410 stopped since,
    /// and holds the one place there is.
    #[test]
    fn a_rank_a_webhook_does_not_fail_at_is_not_passed_and_nothing_is_written() {
        let (scenario, operator) = start();
        let (webhook, rank) = open_failing(&scenario, &operator);
        let refuse = |rank: i64| {
            let events = read_events(&scenario).len();
            let refused = pass(&scenario, &operator, webhook, rank);
            assert_eq!(refused, Err(ErrorCode::WebhookPassInvalid), "{rank}");
            assert_eq!(read_events(&scenario).len(), events, "{rank}");
        };
        for other in [rank - 1, rank + 1, 0, -1, i64::MIN, i64::MAX] {
            refuse(other);
        }
        let claimed = claim(&scenario, webhook);
        assert_eq!(pass(&scenario, &operator, webhook, rank), Ok(()));
        refuse(rank + 1);
        let gone = Settlement::PutOff {
            status: Some(410),
            waits: [time::Duration::ZERO; 9],
            gone: true,
            rank: None,
        };
        let settled = complete(scenario.storage.settle_webhook(&claimed, gone));
        assert_eq!(settled, Ok(Settled::Stopped(StopReason::Gone)));
        let events = read_events(&scenario).len();
        assert_eq!(pass(&scenario, &operator, webhook, rank), Ok(()));
        assert_eq!(read_events(&scenario).len(), events, "it waits still");

        let (webhook, _) = open(&scenario, &operator, URL, &["person.created"]).expect("a webhook");
        fail(&scenario, webhook.id, true);
        let refused = pass(&scenario, &operator, webhook.id, read_head(&scenario));
        assert_eq!(refused, Err(ErrorCode::WebhookPassInvalid), "gone");
    }

    /// It names an event of the chain: whoever may not read it passes none,
    /// and is not told whether the webhook is there.
    #[test]
    fn an_event_is_passed_by_whoever_reads_the_chain_with_its_event_and_never_without_it() {
        let (scenario, operator) = start();
        let (webhook, rank) = open_failing(&scenario, &operator);
        let mut blind = operator.clone();
        blind.client.capabilities = vec![Capability::EgressWrite];
        for (caller, id, refused) in [
            (&blind, webhook, ErrorCode::CapabilityMissing),
            (&blind, Uuid::nil(), ErrorCode::CapabilityMissing),
            (&operator, Uuid::nil(), ErrorCode::WebhookNotFound),
        ] {
            assert_eq!(pass(&scenario, caller, id, rank), Err(refused), "{id}");
        }
        scenario
            .storage
            .refuse_commits_recording(EventKind::WebhookPassed);

        let refused = pass(&scenario, &operator, webhook, rank);

        assert_eq!(refused, Err(ErrorCode::StorageUnavailable));
        let shown = list(&scenario, &operator)[0].progress.expect("a progress");
        assert!(!shown.pass_asked, "nothing asked");
    }
}

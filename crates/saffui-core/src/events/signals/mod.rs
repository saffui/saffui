//! Signal streams: a stream is a webhook that has an audience. Each event of
//! the chain it asks for that says something to its receiver becomes a
//! security event token (RFC 8417) as the Shared Signals Framework 1.0 writes
//! one, as it is sent: signed by the realm, and pushed alone (RFC 8935). Its
//! order, its retries, its stop, its replays and its passes are those of a
//! webhook.

pub mod sign;
pub mod translate;

use serde::{Deserialize, Serialize};

use super::webhooks::kinds::read_kinds;
use super::webhooks::turns::WebhookKey;
use crate::ports::delivery::WebhookRequest;
use crate::secret::Secret;
use crate::tenancy::{RealmId, TenantId};

/// The longest audience a stream may have, by the rule of the table.
pub const MOST_AUDIENCE_BYTES: usize = 512;

/// What is kept sealed of a signal stream, for the same use and in the same
/// place as the target of a webhook. Its member needs no escape in JSON.
// No `Debug`: a URL often carries a token of its own.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignalTarget<'a> {
    pub url: &'a str,
}

/// Whether a stream may have that audience, as far as its text goes.
#[must_use]
pub fn is_audience(text: &str) -> bool {
    (1..=MOST_AUDIENCE_BYTES).contains(&text.len())
        && text.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The names of the kinds a stream asks for, sorted: those asked, each one
/// that says something to a stream, and those of the stream itself, asked or
/// not. None is asked twice.
#[must_use]
pub fn read_stream_kinds(asked: &[String]) -> Option<Vec<&'static str>> {
    let mut names = read_kinds(asked)?;
    if !names.iter().all(|name| translate::says_something(name)) {
        return None;
    }
    names.extend(translate::OWN_KINDS.map(crate::audit::EventKind::name));
    names.sort_unstable();
    names.dedup();
    Some(names)
}

/// The request that pushes a token to the receiver of a stream (RFC 8935,
/// section 2.1).
pub(crate) fn write_push(
    stream: WebhookKey,
    target: &SignalTarget<'_>,
    token: String,
) -> WebhookRequest {
    WebhookRequest {
        url: Secret::new(target.url.as_bytes().to_vec()),
        headers: vec![
            ("content-type", "application/secevent+jwt".to_owned()),
            ("accept", "application/json".to_owned()),
            ("user-agent", "saffui".to_owned()),
        ],
        body: token.into_bytes(),
        tenant: TenantId::from_uuid(stream.tenant),
        realm: RealmId::from_uuid(stream.realm),
    }
}

#[cfg(test)]
mod tests {
    use std::ops::Range;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{SignalTarget, is_audience, read_stream_kinds};
    use crate::app::App;
    use crate::audit::EventKind;
    use crate::audit::append::record_event;
    use crate::authz::admin::{AdminCaller, authorize_admin_call};
    use crate::authz::capability::Capability;
    use crate::authz::decide::{DecisionRequest, decide};
    use crate::clients::assertion::{is_request_object_type, read_assertion};
    use crate::error::ErrorCode;
    use crate::events::webhooks::deliver::{Courier, Looked, Tally, Turn};
    use crate::events::webhooks::manage::{
        create_signal_stream, create_webhook, enable_webhook, list_webhooks, pass_webhook,
        replay_webhook,
    };
    use crate::events::webhooks::turns::Lane;
    use crate::events::webhooks::{NewWebhook, StopReason, Webhook};
    use crate::ids::mint_id;
    use crate::keys::jwks::{open_signing_key, publish_key_set};
    use crate::keys::rotate::rotate_signing_key_as_operator;
    use crate::login::session::close_session;
    use crate::oidc::authorize::{AuthorizationParameters, begin_authorization};
    use crate::oidc::introspect::introspect_token;
    use crate::oidc::logout::{Logout, LogoutParameters, begin_logout};
    use crate::oidc::revoke::revoke_token;
    use crate::oidc::scenario::{CALLBACK, ISSUER, PASSWORD, Scenario, VERIFIER};
    use crate::oidc::userinfo::read_user_info;
    use crate::ports::crypto::{KeyMakingFailure, SignatureAlgorithm};
    use crate::ports::delivery::{CallFailure, WebhookAnswer, WebhookCaller, WebhookRequest};
    use crate::ports::storage::StorageUnavailable;
    use crate::tenancy::RealmScope;
    use crate::testkit::contract::deliveries::DeliveryRow;
    use crate::testkit::crypto::WeakSigner;
    use crate::testkit::delivery::RecordingCaller;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{
        Application, create_administrator, create_person, create_realm, register_application,
        sign_client_assertion,
    };
    use crate::testkit::memory::MemoryStorage;
    use crate::tokens::EVENT_TOKEN_TYPE;
    use crate::tokens::jws::sign_compact;

    const URL: &str = "https://signals.saffui.github.io/events?key=T0KEN";
    const AUDIENCE: &str = "https://signals.example.test";
    const REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    const VERIFIED: &str = "https://schemas.openid.net/secevent/ssf/event-type/verification";
    const UPDATED: &str = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";

    /// The realm `acme`, an administrator who opens streams in it, and a node
    /// that sends to them.
    struct Scene {
        scenario: Scenario,
        operator: AdminCaller,
        caller: Arc<RecordingCaller>,
        courier: Courier,
    }

    /// A signal as its receiver reads it, its signature checked under the key
    /// it names among those the realm publishes.
    struct ReadSignal {
        header: Value,
        claims: Value,
    }

    impl ReadSignal {
        /// The one event it says.
        fn name_event(&self) -> &str {
            let events = self.claims["events"].as_object().expect("events");
            assert_eq!(events.len(), 1, "one event a token");
            events.keys().next().expect("an event")
        }
    }

    impl Scene {
        fn start() -> Self {
            let scenario = Scenario::start();
            let operator =
                scenario.name_operator(&[Capability::EgressWrite, Capability::AuditRead]);
            let caller = Arc::new(RecordingCaller::default());
            let app = scenario.app.clone();
            let courier = Courier::new(app, scenario.storage.clone(), caller.clone());
            Self {
                scenario,
                operator,
                caller,
                courier,
            }
        }

        /// A node that sends the same webhooks as another application does.
        fn send_as(&self, app: App) -> Courier {
            Courier::new(app, self.scenario.storage.clone(), self.caller.clone())
        }

        fn try_open(&self, kinds: &[&str], audience: &str) -> Result<Webhook, ErrorCode> {
            let kinds: Vec<String> = kinds.iter().map(|&kind| kind.to_owned()).collect();
            let app = &self.scenario.app;
            let opened = create_signal_stream(app, &self.operator, URL, &kinds, audience);
            complete(opened).map_err(|failure| failure.code)
        }

        fn open(&self) -> Uuid {
            let opened = self.try_open(&["session.ended"], AUDIENCE);
            opened.expect("a stream").id
        }

        /// Opens a stream and has its verification taken.
        fn open_verified(&self) -> Uuid {
            let stream = self.open();
            self.go_round();
            assert_eq!(self.caller.take_posted().len(), 1);
            stream
        }

        /// As [`Self::open_verified`], for another kind of the people.
        fn open_for(&self, kind: &str) -> Uuid {
            let stream = self.try_open(&[kind], AUDIENCE).expect("a stream").id;
            self.go_round();
            assert_eq!(self.name_told(), ["verification"]);
            stream
        }

        /// Writes the opening of a session that ended those, and tells its
        /// rank.
        fn open_ending(&self, ended: Range<u128>) -> i64 {
            let ended: Vec<Uuid> = ended.map(Uuid::from_u128).collect();
            let told = json!({ "person_id": Uuid::max(), "ended_session_ids": ended });
            self.record(EventKind::SessionOpened, told)
        }

        /// Writes an event of that payload, and tells its rank.
        fn record(&self, kind: EventKind, told: Value) -> i64 {
            let (app, scope) = (&self.scenario.app, self.scenario.scope);
            complete(async {
                let mut work = app.storage.begin(scope).await.expect("a unit");
                let recorded = record_event(app, work.as_mut(), kind, told).await;
                recorded.expect("an event");
                work.commit().await.expect("a commit");
            });
            self.read_head()
        }

        /// The session each signal sent since says ended, and 0 for one that
        /// says something else.
        fn take_ended(&self) -> Vec<u128> {
            let read = |signal: &ReadSignal| {
                let session = signal.claims["sub_id"]["session"]["id"].as_str();
                session.map_or(0, |session| {
                    Uuid::parse_str(session).expect("an identifier").as_u128()
                })
            };
            self.take_signals().iter().map(read).collect()
        }

        /// Signs `ada` in, then out, and tells the rank of the end.
        fn end_a_session(&self) -> i64 {
            let ticket = self.scenario.sign_in("openid").ticket;
            self.scenario.end_session(&ticket);
            self.read_head()
        }

        fn read_head(&self) -> i64 {
            let realm = self.scenario.scope.realm().as_uuid();
            self.scenario.storage.read_head(realm).expect("a chain")
        }

        fn read_row(&self, webhook: Uuid) -> DeliveryRow {
            let row = self.scenario.storage.read_delivery(webhook);
            row.expect("a delivery")
        }

        fn go_round(&self) -> Vec<Turn> {
            go_round_with(&self.courier)
        }

        fn take_signals(&self) -> Vec<ReadSignal> {
            let posted = self.caller.take_posted();
            posted.iter().map(|request| self.read(request)).collect()
        }

        fn read(&self, request: &WebhookRequest) -> ReadSignal {
            let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).expect("base64url");
            let read =
                |part: &str| -> Value { serde_json::from_slice(&decode(part)).expect("JSON") };
            let token = std::str::from_utf8(&request.body).expect("a token");
            let (signed, signature) = token.rsplit_once('.').expect("a signature");
            let (header, claims) = signed.split_once('.').expect("two parts");
            let header = read(header);
            let app = &self.scenario.app;
            let published = complete(publish_key_set(app, self.scenario.scope)).expect("keys");
            let key = published
                .keys
                .iter()
                .find(|key| key["kid"] == header["kid"]);
            let key = key.expect("a key the realm publishes");
            assert_eq!(key["alg"], "RS256");
            let checked = app.signer.verify(
                SignatureAlgorithm::Rs256,
                key,
                signed.as_bytes(),
                &decode(signature),
            );
            assert_eq!(checked, Ok(true), "signed by the realm");
            ReadSignal {
                header,
                claims: read(claims),
            }
        }

        /// The events of the signals sent since, by the last part of their name.
        fn name_told(&self) -> Vec<String> {
            let name = |signal: &ReadSignal| {
                let name = signal.name_event().rsplit('/').next();
                name.unwrap_or_default().to_owned()
            };
            self.take_signals().iter().map(name).collect()
        }

        fn advance(&self, seconds: u64) {
            let clock = &self.scenario.clock;
            clock.advance(std::time::Duration::from_secs(seconds));
        }
    }

    fn go_round_with(courier: &Courier) -> Vec<Turn> {
        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
        let mut turns = Vec::new();
        while let Some(turn) = send_one(courier, Lane::Any) {
            turns.push(turn);
            assert!(turns.len() < 100, "it never ends");
        }
        turns
    }

    fn send_one(courier: &Courier, lane: Lane) -> Option<Turn> {
        let turn = complete(courier.send_next(lane, &AtomicBool::new(false)));
        Some(turn.expect("a turn")).filter(|turn| *turn != Turn::Nothing)
    }

    #[test]
    fn a_stream_asks_for_kinds_that_say_something_to_it_and_for_those_of_its_own_life() {
        let read = |asked: &[&str]| {
            let asked: Vec<String> = asked.iter().map(|&kind| kind.to_owned()).collect();
            read_stream_kinds(&asked)
        };
        let whole = vec![
            "session.ended",
            "webhook.created",
            "webhook.enabled",
            "webhook.passed",
            "webhook.replayed",
        ];

        assert_eq!(read(&["session.ended"]), Some(whole.clone()));
        let named = ["webhook.passed", "session.ended"];
        assert_eq!(read(&named), Some(whole), "asked, and there once");
        for refused in [
            &[][..],
            &["session.ended", "session.ended"],
            &["session.ended", "person.created"],
            &["webhook.deleted"],
            &["session.*"],
        ] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
        for (audience, taken) in [("a", true), ("", false), ("a b", false), ("\u{e9}", false)] {
            assert_eq!(is_audience(audience), taken, "{audience}");
        }
        assert!(is_audience(&"~".repeat(512)) && !is_audience(&"~".repeat(513)));
    }

    #[test]
    fn a_stream_is_pushed_a_verification_event_then_the_end_of_each_session_signed_in_rs256() {
        let scene = Scene::start();
        scene.end_a_session();
        let opened = scene.try_open(&["session.ended"], AUDIENCE);
        let stream = opened.expect("a stream");
        let head = scene.read_head();
        let progress = stream.progress.expect("told to a reader of the chain");
        assert_eq!((progress.start_rank, progress.head_rank), (head - 1, head));

        assert_eq!(scene.go_round(), [Turn::Taken]);

        let posted = scene.caller.take_posted();
        let [first] = &posted[..] else {
            panic!("nothing of before it: {}", posted.len());
        };
        assert_eq!(first.url.expose(), URL.as_bytes());
        let headers = [
            ("content-type", "application/secevent+jwt".to_owned()),
            ("accept", "application/json".to_owned()),
            ("user-agent", "saffui".to_owned()),
        ];
        assert_eq!(first.headers, headers);
        let first = scene.read(first);
        assert_eq!(first.header["typ"], "secevent+jwt");
        assert_eq!(first.header["alg"], "RS256");
        assert_eq!(first.header.as_object().map(serde_json::Map::len), Some(3));
        let id = stream.id.to_string();
        assert_eq!(first.name_event(), VERIFIED);
        assert_eq!(
            first.claims["sub_id"],
            json!({ "format": "opaque", "id": id })
        );
        assert_eq!(first.claims["events"][VERIFIED], json!({}));

        let ticket = scene.scenario.sign_in("openid").ticket;
        scene.scenario.end_session(&ticket);
        let ended = scene.scenario.app.now().unix_timestamp();
        assert_eq!(scene.go_round(), [Turn::Taken]);

        let signals = scene.take_signals();
        let [signal] = &signals[..] else {
            panic!("one: {}", signals.len());
        };
        let mut names: Vec<&String> = signal.claims.as_object().expect("claims").keys().collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["aud", "events", "iat", "iss", "jti", "sub_id", "txn"]
        );
        assert_eq!(signal.claims["iss"], ISSUER);
        assert_eq!(signal.claims["aud"], AUDIENCE);
        assert_eq!(signal.claims["iat"], ended);
        let person = scene.scenario.find_ada().to_string();
        let subject = json!({
            "format": "complex",
            "user": { "format": "iss_sub", "iss": ISSUER, "sub": person },
            "session": { "format": "opaque", "id": ticket.session.to_string() },
        });
        assert_eq!(signal.claims["sub_id"], subject);
        assert_eq!(signal.claims["events"][REVOKED]["event_timestamp"], ended);
        assert_eq!(scene.read_row(stream.id).cursor, scene.read_head());
        assert_eq!(scene.go_round(), [], "once");
    }

    /// A sign-out that is not committed is in no chain, and says nothing.
    #[test]
    fn a_session_whose_end_was_abandoned_is_not_said_ended() {
        let scene = Scene::start();
        scene.open_verified();
        let scenario = &scene.scenario;
        let ticket = scenario.sign_in("openid").ticket;
        complete(async {
            let mut work = scenario.app.storage.begin(scenario.scope).await?;
            let session = work.read_session(ticket.session).await?;
            let session = session.expect("the session").session;
            close_session(&scenario.app, work.as_mut(), &session, ISSUER).await
        })
        .expect("an end that is not kept");

        scene.go_round();
        assert_eq!(scene.name_told(), [""; 0]);

        scenario.end_session(&ticket);
        scene.go_round();
        assert_eq!(scene.name_told(), ["session-revoked"]);
    }

    /// Each gesture of an administrator on a stream is said to it, at its
    /// place in the chain, and never to the stream beside it.
    #[test]
    fn a_stream_is_told_that_it_was_enabled_replayed_or_passed_and_nothing_of_its_neighbour() {
        for (gesture, told) in [
            ("enable", &["session-revoked", "stream-updated"][..]),
            ("replay", &["session-revoked", "stream-updated"]),
            ("pass", &["stream-updated"]),
        ] {
            let scene = Scene::start();
            let stream = scene.open_verified();
            let app = &scene.scenario.app;
            let rank = scene.end_a_session();
            scene.caller.answer_next(500);
            scene.go_round();
            assert_eq!(scene.name_told(), ["session-revoked"], "refused");
            let neighbour = scene.open();

            complete(async {
                match gesture {
                    "enable" => enable_webhook(app, &scene.operator, stream).await,
                    "replay" => replay_webhook(app, &scene.operator, stream, rank - 1).await,
                    _ => pass_webhook(app, &scene.operator, stream, rank).await,
                }
            })
            .expect(gesture);
            scene.go_round();

            let signals = scene.take_signals();
            let subject = |webhook: Uuid| webhook.to_string();
            let (of_neighbour, of_stream): (Vec<_>, Vec<_>) = signals
                .iter()
                .partition(|signal| signal.claims["sub_id"]["id"] == subject(neighbour));
            let names: Vec<&str> = of_neighbour.iter().map(|told| told.name_event()).collect();
            assert_eq!(names, [VERIFIED], "{gesture}: its own opening alone");
            let names: Vec<&str> = of_stream
                .iter()
                .map(|signal| signal.name_event().rsplit('/').next().unwrap_or_default())
                .collect();
            assert_eq!(names, told, "{gesture}");
            let last = of_stream.last().expect("a signal");
            assert_eq!(last.claims["sub_id"]["id"], subject(stream), "{gesture}");
            let event = &last.claims["events"][UPDATED];
            assert_eq!(*event, json!({ "status": "enabled" }), "{gesture}");
            for webhook in [stream, neighbour] {
                assert_eq!(scene.read_row(webhook).cursor, scene.read_head());
            }
        }
    }

    /// Twenty minutes later, and after the key of the realm changed: the same
    /// signal, signed when it leaves. A receiver that takes no `iat` older than
    /// five minutes takes each.
    #[test]
    fn a_signal_sent_again_is_the_same_but_for_when_and_by_which_key_it_is_signed() {
        let scene = Scene::start();
        let stream = scene.open_verified();
        let app = &scene.scenario.app;
        let rank = scene.end_a_session();
        let happened = app.now().unix_timestamp();
        scene.caller.answer_next(500);
        scene.go_round();
        scene.advance(1_200);
        scene.go_round();
        complete(rotate_signing_key_as_operator(
            app,
            "acme",
            SignatureAlgorithm::Rs256,
        ))
        .expect("another key");
        complete(replay_webhook(app, &scene.operator, stream, rank - 1)).expect("a replay");
        scene.advance(60);
        scene.go_round();

        let mut signals = scene.take_signals();
        assert_eq!(signals.len(), 4, "the last tells the replay");
        signals.pop();
        let signed: Vec<i64> = signals
            .iter_mut()
            .map(|signal| signal.claims["iat"].take().as_i64().expect("an instant"))
            .collect();
        assert_eq!(signed, [happened, happened + 1_200, happened + 1_260]);
        let [refused, taken, replayed] = &signals[..] else {
            panic!("three");
        };
        assert_eq!(refused.claims, taken.claims);
        assert_eq!(refused.claims, replayed.claims);
        assert_eq!(
            refused.claims["events"][REVOKED]["event_timestamp"],
            happened
        );
        assert_eq!(refused.header, taken.header);
        assert_ne!(refused.header["kid"], replayed.header["kid"], "the new key");
    }

    /// The realm `acme` again, as it is in the scene, but for what `break_it`
    /// does: what sends it has the webhooks of the scene, and this to sign.
    fn make_lacking(break_it: impl FnOnce(&mut App, &MemoryStorage)) -> App {
        let mut twin = Scenario::start();
        break_it(&mut twin.app, &twin.storage);
        twin.app
    }

    /// A webhook that asks for the people who are made, in the realm of the
    /// caller.
    fn open_webhook(app: &App, caller: &AdminCaller) {
        let kinds = ["person.created".to_owned()];
        complete(create_webhook(app, caller, URL, &kinds)).expect("a webhook");
    }

    /// The realm of that name, of another tenant, and an administrator of it.
    fn make_beside(app: &App, realm: &str) -> (RealmScope, AdminCaller) {
        let scope = complete(create_realm(app, realm));
        let holds = &[Capability::EgressWrite, Capability::AuditRead];
        let made = create_administrator(app, realm, scope, "operator", holds);
        let token = complete(made);
        let caller = authorize_admin_call(app, realm, Some(&token), Capability::EgressWrite);
        (scope, complete(caller).expect("an administrator"))
    }

    /// Another tenant, whose realm has an administrator and a webhook.
    fn open_beside(scene: &Scene) -> RealmScope {
        let app = &scene.scenario.app;
        let (globex, caller) = make_beside(app, "globex");
        open_webhook(app, &caller);
        globex
    }

    /// Opens a stream in the realm of the caller.
    fn open_stream(app: &App, caller: &AdminCaller) -> Uuid {
        let kinds = ["session.ended".to_owned()];
        let opened = create_signal_stream(app, caller, URL, &kinds, AUDIENCE);
        complete(opened).expect("a stream").id
    }

    /// Whatever a node lacks to sign, the stream is given back and counts no
    /// failure; an ordinary webhook of its realm and one of another tenant are
    /// sent to in the same round.
    #[test]
    fn what_a_node_lacks_to_sign_costs_a_stream_no_failure_and_the_others_nothing() {
        type Break = fn(&mut App, &MemoryStorage);
        const GIVEN_BACK: Tally = Tally {
            sent: 2,
            failed: 0,
            given_back: 1,
            stopped: 0,
            lost: 0,
            missed: 0,
            crowded: 0,
            signing: 0,
        };
        let apart = Tally {
            given_back: 0,
            signing: 1,
            ..GIVEN_BACK
        };
        let cases: [(&str, Break, Tally); 6] = [
            (
                "the places of its tenant",
                |app, _| {
                    let scope = complete(crate::tenancy::resolve::resolve_realm(app, "acme"));
                    let tenant = scope.expect("the realm").1.tenant();
                    let busy = KeyMakingFailure::TenantBusy;
                    app.signer = Arc::new(WeakSigner::refusing_tenant(tenant, busy, busy));
                },
                apart,
            ),
            (
                "the places of the node",
                |app, _| app.signer = Arc::new(WeakSigner::busy()),
                GIVEN_BACK,
            ),
            (
                "the storage",
                |_, storage| storage.fail_with(StorageUnavailable::Unreachable),
                GIVEN_BACK,
            ),
            (
                "the realm, closed since the claim",
                |_, storage| storage.disable_realm("acme"),
                GIVEN_BACK,
            ),
            (
                "the realm that is claimed",
                |app, _| {
                    let (another, _) = MemoryStorage::wire();
                    complete(create_realm(&another, "first"));
                    complete(create_realm(&another, "acme"));
                    *app = another;
                },
                GIVEN_BACK,
            ),
            (
                "the key",
                |app, _| app.signer = Arc::new(WeakSigner::refusing(SignatureAlgorithm::Rs256)),
                GIVEN_BACK,
            ),
        ];
        for (lacking, break_it, expected) in cases {
            let scene = Scene::start();
            let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
            let stream = scene.open();
            // Due before the others, so that they come after what it lacks.
            scene.advance(1);
            open_webhook(app, &scene.operator);
            let globex = open_beside(&scene);
            for scope in [scope, globex] {
                complete(create_person(app, scope, "bob", PASSWORD));
            }
            let courier = scene.send_as(make_lacking(break_it));

            let turns = go_round_with(&courier);

            assert_eq!(turns, [Turn::Taken; 3], "{lacking}");
            assert_eq!(courier.take_tally(), expected, "{lacking}");
            let posted = scene.caller.take_posted();
            let realms: Vec<_> = posted.iter().map(|request| request.realm).collect();
            assert!(realms.contains(&scope.realm()), "{lacking}: {realms:?}");
            assert!(realms.contains(&globex.realm()), "{lacking}: {realms:?}");
            let row = scene.read_row(stream);
            assert_eq!((row.failures, row.token), (0, None), "{lacking}");
            // Of a node that lacks nothing, at its next round.
            scene.go_round();
            assert_eq!(scene.name_told(), ["verification"], "{lacking}");
        }
    }

    /// Eight streams of as many realms, and a webhook due after them: one
    /// stream tries for the round, the others go back, and no sender rests.
    #[test]
    fn a_node_that_signs_for_no_realm_tries_once_a_round_and_sends_to_the_webhooks_in_each() {
        let mute = || make_lacking(|_, storage| storage.fail_with(StorageUnavailable::TimedOut));
        for (lacking, tries) in [(None, 1), (Some(mute()), 0)] {
            let scene = Scene::start();
            let app = &scene.scenario.app;
            let streams = [0, 1, 2, 3, 4, 5, 6, 7]
                .map(|number| open_stream(app, &make_beside(app, &format!("realm-{number}")).1));
            scene.advance(1);
            let globex = open_beside(&scene);
            let signer = Arc::new(WeakSigner::busy());
            let mut lacks = lacking.unwrap_or_else(|| app.clone());
            lacks.signer = signer.clone();
            let courier = scene.send_as(lacks);

            for round in 1..=3 {
                complete(create_person(
                    app,
                    globex,
                    &format!("bob-{round}"),
                    PASSWORD,
                ));
                assert_eq!(go_round_with(&courier), [Turn::Taken; 9], "{round}");

                assert_eq!(count_round(&courier), [1, 1, 7, 0], "{round}");
                assert_eq!(scene.caller.take_posted()[0].realm, globex.realm());
                assert_eq!(signer.list_turns().len(), tries * round);
            }
            let row = scene.read_row(streams[7]);
            assert_eq!((row.failures, row.token), (0, None));
        }
    }

    /// Streams sent to, given back and said, given back unsaid, and failed.
    fn count_round(courier: &Courier) -> [u32; 4] {
        let tally = courier.take_tally();
        [tally.sent, tally.given_back, tally.signing, tally.failed]
    }

    /// The streams of a realm whose key does not sign are tried for once a
    /// round, and one of a busy tenant that finds the node full at once tells
    /// nothing of the node: that of another realm is sent what it waits for.
    #[test]
    fn what_a_tenant_is_refused_to_sign_stops_no_stream_of_another() {
        use KeyMakingFailure::{Busy, Failed, TenantBusy};
        for (waited, at_once, told) in [(Failed, Failed, 1), (TenantBusy, Busy, 0)] {
            let scene = Scene::start();
            let mut app = scene.scenario.app.clone();
            scene.open();
            scene.open();
            scene.advance(1);
            let (globex, caller) = make_beside(&app, "globex");
            open_stream(&app, &caller);
            let tenant = scene.scenario.scope.tenant();
            app.signer = Arc::new(WeakSigner::refusing_tenant(tenant, waited, at_once));
            let courier = scene.send_as(app);

            assert_eq!(go_round_with(&courier), [Turn::Taken; 3], "{waited}");

            assert_eq!(count_round(&courier), [1, told, 2 - told, 0], "{waited}");
            assert_eq!(scene.caller.take_posted()[0].realm, globex.realm());
        }
    }

    /// The first stream of a tenant waits a second for a place, and tells the
    /// round that none came: the others ask for one that is free, or for none.
    #[test]
    fn a_tenant_whose_places_to_sign_are_taken_is_waited_for_once_a_round() {
        let scene = Scene::start();
        let streams = [(); 3].map(|()| scene.open());
        let tenant = scene.scenario.scope.tenant();
        let busy = KeyMakingFailure::TenantBusy;
        let signer = Arc::new(WeakSigner::refusing_tenant(tenant, busy, busy));
        let mut app = scene.scenario.app.clone();
        app.signer = signer.clone();
        let courier = scene.send_as(app);

        for round in 1..=2 {
            assert_eq!(go_round_with(&courier), [Turn::Taken; 3]);
            assert_eq!(courier.take_tally().signing, 3);
            let turns = signer.list_turns();
            let of_round = &turns[(round - 1) * 3..];
            let last = of_round[2].deadline;
            assert!(of_round[0].deadline > last, "round {round}: a second");
            assert!(of_round[1].deadline <= last, "round {round}: none");
        }
        for stream in streams {
            assert_eq!(scene.read_row(stream).failures, 0);
        }
    }

    /// No token is signed that is not sent: a sender that has one call left
    /// signs one.
    #[test]
    fn as_many_signals_are_signed_as_the_part_of_the_realm_leaves_calls() {
        let scene = Scene::start();
        let signer = Arc::new(WeakSigner::default());
        let mut app = scene.scenario.app.clone();
        app.signer = signer.clone();
        let courier = scene.send_as(app);
        scene.open();
        for _ in 0..24 {
            scene.end_a_session();
        }
        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
        let mut calls = 0;

        // A whole part, then what the sender that keeps to the quick realms
        // makes of one that is spent, then the next part.
        for (lane, sent) in [
            (Lane::Any, 10),
            (Lane::Quick, 1),
            (Lane::Quick, 1),
            (Lane::Any, 10),
        ] {
            assert_eq!(send_one(&courier, lane), Some(Turn::Taken));
            calls += sent;
            assert_eq!(scene.caller.take_posted().len(), sent, "{lane:?}");
            assert_eq!(signer.count_signed_in_turns(), calls, "{lane:?}");
        }
        // Three are left, refused, then refused and taken once it had failed:
        // a stream that fails is signed for one at a time.
        for (status, signed) in [(500, 3), (500, 1), (202, 3)] {
            scene.advance(3_600);
            scene.caller.answer_next(status);
            go_round_with(&courier);
            calls += signed;
            assert_eq!(signer.count_signed_in_turns(), calls, "{status}");
        }
    }

    /// A pass is cancelled by an event asked for before the one it names: one
    /// that says nothing is gone past before any call, and holds none up.
    #[test]
    fn a_refused_signal_is_passed_although_an_event_that_says_nothing_came_before_it() {
        let scene = Scene::start();
        let stream = scene.open_verified();
        open_webhook(&scene.scenario.app, &scene.operator);
        let rank = scene.end_a_session();
        scene.end_a_session();
        scene.caller.answer_next(500);
        scene.go_round();
        assert_eq!(scene.name_told(), ["session-revoked"], "refused");
        let row = scene.read_row(stream);
        assert_eq!((row.cursor, row.failing_rank), (rank - 1, Some(rank)));

        let app = &scene.scenario.app;
        complete(pass_webhook(app, &scene.operator, stream, rank)).expect("a pass");
        scene.go_round();

        assert_eq!(scene.name_told(), ["session-revoked", "stream-updated"]);
        assert_eq!(scene.read_row(stream).cursor, scene.read_head());
    }

    /// Takes a second to answer its first call, and none for the others.
    struct SlowOnce {
        caller: Arc<RecordingCaller>,
        answered: AtomicBool,
    }

    #[async_trait]
    impl WebhookCaller for SlowOnce {
        fn budget(&self) -> std::time::Duration {
            self.caller.budget()
        }

        async fn post_webhook(&self, call: WebhookRequest) -> Result<WebhookAnswer, CallFailure> {
            if !self.answered.swap(true, Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            self.caller.post_webhook(call).await
        }
    }

    /// No other event follows, so that nothing but the place kept has the rest
    /// of it said.
    #[test]
    fn each_session_of_a_long_event_is_said_once_and_another_realm_goes_between_its_parts() {
        let scene = Scene::start();
        let app = &scene.scenario.app;
        let stream = scene.open_for("session.opened");
        let globex = open_beside(&scene);
        let rank = scene.open_ending(1..26);
        complete(create_person(app, globex, "bob", PASSWORD));
        let slow = SlowOnce {
            caller: scene.caller.clone(),
            answered: AtomicBool::default(),
        };
        let courier = Courier::new(app.clone(), scene.scenario.storage.clone(), Arc::new(slow));
        assert_eq!(complete(courier.look(None)), Ok(Looked::Round));
        let mut said = 0;

        // The quick sender leaves a slow realm at once. Of one that is slow, a
        // sender signs a signal at a time; of one that is not, a part.
        for (lane, sent) in [
            (Lane::Quick, Some(1)),
            (Lane::Any, None),
            (Lane::Any, Some(1)),
            (Lane::Any, Some(8)),
            (Lane::Any, Some(10)),
            (Lane::Any, Some(5)),
        ] {
            assert_eq!(send_one(&courier, lane), Some(Turn::Taken), "{said}");
            let Some(sent) = sent else {
                assert_eq!(scene.caller.take_posted()[0].realm, globex.realm());
                continue;
            };
            let expected: Vec<u128> = (said + 1..=said + sent).collect();
            assert_eq!(scene.take_ended(), expected);
            said += sent;
            let left = i64::from(said < 25);
            assert_eq!(scene.read_row(stream).cursor, rank - left, "{said}");
        }
        assert_eq!(send_one(&courier, Lane::Any), None);
        assert_eq!(scene.go_round(), [], "once");
    }

    /// Wherever it stands in its event, a signal is tried ten times, then
    /// stops its stream. Started again, the stream goes on from it; passed, it
    /// goes alone, named in the chain, and those after it are said.
    #[test]
    fn a_signal_always_refused_stops_its_stream_whatever_its_place_and_is_passed_alone() {
        let scene = Scene::start();
        let app = &scene.scenario.app;
        let stream = scene.open_for("session.opened");
        let rank = scene.open_ending(1..11);
        for status in [[202; 6], [500; 6], [500; 6]].concat().iter().take(16) {
            scene.caller.answer_next(*status);
        }

        for _ in 0..12 {
            scene.go_round();
            scene.advance(200_000);
        }

        let said = [&[1, 2, 3, 4, 5, 6][..], &[7; 10]].concat();
        assert_eq!(scene.take_ended(), said);
        let row = scene.read_row(stream);
        assert_eq!((row.cursor, row.failures), (rank - 1, 10));
        assert_eq!(row.stopped, Some(StopReason::Failures));

        scene.caller.answer_next(500);
        complete(enable_webhook(app, &scene.operator, stream)).expect("a start");
        scene.go_round();
        assert_eq!(scene.take_ended(), [7], "no signal taken is said again");
        complete(pass_webhook(app, &scene.operator, stream, rank)).expect("a pass");
        let realm = scene.scenario.scope.realm();
        let written = scene.scenario.storage.read_audit_envelopes(realm);
        let passed = &written.last().expect("an event")["payload"];
        assert_eq!(
            (&passed["rank"], &passed["signal"]),
            (&json!(rank), &json!(6))
        );
        scene.go_round();
        assert_eq!(scene.take_ended(), [8, 9, 10, 0, 0], "then both gestures");
        assert_eq!(scene.read_row(stream).cursor, scene.read_head());
    }

    /// Nothing is left of an event whose last signal was passed: the next is
    /// said from its first.
    #[test]
    fn the_event_after_one_whose_last_signal_was_passed_is_said_whole() {
        let scene = Scene::start();
        let app = &scene.scenario.app;
        let stream = scene.open_for("session.opened");
        let rank = scene.open_ending(1..3);
        scene.open_ending(3..5);
        for status in [202, 500] {
            scene.caller.answer_next(status);
        }
        scene.go_round();
        assert_eq!(scene.take_ended(), [1, 2]);

        complete(pass_webhook(app, &scene.operator, stream, rank)).expect("a pass");
        scene.go_round();

        assert_eq!(scene.take_ended(), [3, 4, 0]);
        assert_eq!(scene.read_row(stream).cursor, scene.read_head());
    }

    /// Most sessions open without ending one: a hundred of them are gone past
    /// in the turn of ten calls.
    #[test]
    fn the_events_that_say_nothing_before_one_that_does_are_gone_past_at_once() {
        let scene = Scene::start();
        scene.open_for("session.opened");
        for _ in 0..90 {
            scene.open_ending(0..0);
        }
        scene.open_ending(1..2);

        assert_eq!(scene.go_round(), [Turn::Taken; 2], "past them, then a call");

        assert_eq!(scene.take_ended(), [1]);
    }

    /// A hundred are read to go past those that say nothing. In the middle of
    /// one, or of a stream that fails, the event at hand has the turn, and the
    /// rest would be read again.
    #[test]
    fn as_many_events_are_read_as_a_turn_may_go_past() {
        let scene = Scene::start();
        scene.open_for("session.opened");
        let _ = scene.scenario.storage.take_event_reads();
        scene.open_ending(1..13);
        scene.open_ending(13..14);
        for status in [&[202; 11][..], &[500, 202, 500]].concat() {
            scene.caller.answer_next(status);
        }

        for (said, read) in [
            ((1..13).collect::<Vec<u128>>(), &[100, 10][..]),
            (vec![12, 13], &[10, 100]),
            (vec![13], &[10]),
        ] {
            scene.go_round();
            assert_eq!(scene.take_ended(), said);
            let storage = &scene.scenario.storage;
            assert_eq!(storage.take_event_reads(), read, "{said:?}");
            scene.advance(3_600);
        }
    }

    /// The rest of an event half said waits for a node that knows the kind of
    /// its factor: this one neither goes past it nor counts a failure.
    #[test]
    fn a_kind_of_factor_this_node_does_not_know_holds_the_rest_of_its_event() {
        let scene = Scene::start();
        let stream = scene.open_for("authenticator.enrolled");
        let told = json!({
            "kind": "totp",
            "person_id": Uuid::max(),
            "ended_session_ids": [Uuid::from_u128(1)],
        });
        let rank = scene.record(EventKind::AuthenticatorEnrolled, told);
        for status in [202, 500] {
            scene.caller.answer_next(status);
        }
        scene.go_round();
        assert_eq!(
            scene.take_ended(),
            [0, 1],
            "the factor, taken, then a refusal"
        );
        let name_factor = |known: &str, now: &str| {
            let (storage, realm) = (&scene.scenario.storage, scene.scenario.scope.realm());
            storage.tamper_with_audit_chain(realm, |chain| {
                let event = chain.iter_mut().find(|event| event.seq == rank);
                let envelope = &mut event.expect("the factor").envelope;
                *envelope = String::from_utf8_lossy(envelope)
                    .replace(known, now)
                    .into_bytes();
            });
        };
        name_factor("totp", "of_tomorrow");
        scene.courier.take_tally();
        scene.advance(3_600);

        scene.go_round();

        let tally = scene.courier.take_tally();
        assert_eq!((tally.sent, tally.failed, tally.given_back), (0, 0, 1));
        let row = scene.read_row(stream);
        assert_eq!((row.cursor, row.failures), (rank - 1, 1));
        name_factor("of_tomorrow", "totp");
        scene.go_round();
        assert_eq!(scene.take_ended(), [1], "from where it was");
    }

    /// Ten sessions offline of each of six clients, beside those of the
    /// browsers: an event names each, and each is said.
    #[test]
    fn each_session_offline_a_factor_ends_is_said_after_the_factor() {
        let scene = Scene::start();
        let scenario = &scene.scenario;
        let clients = ["one", "two", "three", "four", "five", "six"];
        for client_id in clients {
            let client = Application {
                client_id,
                redirect_uri: CALLBACK,
                post_logout_redirect_uri: None,
                public: true,
                requires_consent: true,
            };
            complete(register_application(&scenario.app, scenario.scope, client));
        }
        let mut offline = Vec::new();
        for client in clients.repeat(10) {
            let granted = scenario.sign_in_and_consent(client, "openid offline_access");
            let identity = granted.tokens.id_token.expect("an identity token");
            let claims = identity.split('.').nth(1).expect("claims");
            let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
            let claims: Value = serde_json::from_slice(&claims).expect("JSON");
            let session = claims["sid"].as_str().expect("a session");
            offline.push(Uuid::parse_str(session).expect("an identifier").as_u128());
        }
        scene.open_for("authenticator.enrolled");

        scenario.enroll_authenticator(&scenario.sign_in("openid").ticket);
        scene.go_round();

        let said = scene.take_ended();
        assert_eq!(said[0], 0, "the factor first");
        assert!(offline.iter().all(|session| said.contains(session)));
        let written = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm());
        let enrolled = &written.last().expect("an event")["payload"];
        let named = enrolled["ended_session_ids"].as_array().expect("sessions");
        assert_eq!(enrolled["sessions_ended"], json!(named.len()));
        assert_eq!(said.len(), 1 + named.len(), "each once");
    }

    /// Nothing of it was sent, and nothing of it is left once it is passed.
    #[test]
    fn an_event_that_cannot_be_read_is_passed_whole() {
        let scene = Scene::start();
        let stream = scene.open_verified();
        let rank = scene.end_a_session();
        scene.end_a_session();
        let (storage, realm) = (&scene.scenario.storage, scene.scenario.scope.realm());
        storage.tamper_with_audit_chain(realm, |chain| {
            let event = chain.iter_mut().find(|event| event.seq == rank);
            event.expect("the first").envelope = br#"{"kind":"session.ended"}"#.to_vec();
        });
        scene.go_round();
        assert_eq!(scene.name_told(), [""; 0]);
        assert_eq!(scene.read_row(stream).failing_rank, Some(rank));

        let app = &scene.scenario.app;
        complete(pass_webhook(app, &scene.operator, stream, rank)).expect("a pass");
        scene.go_round();

        assert_eq!(scene.name_told(), ["session-revoked", "stream-updated"]);
        assert_eq!(scene.read_row(stream).cursor, scene.read_head());
    }

    /// What comes before an event no node reads leaves; it fails at its turn,
    /// once, and holds what follows it.
    #[test]
    fn an_event_that_cannot_be_read_fails_once_what_came_before_it_was_sent() {
        let scene = Scene::start();
        let stream = scene.open_verified();
        scene.courier.take_tally();
        let ranks = [(); 4].map(|()| scene.end_a_session());
        let realm = scene.scenario.scope.realm();
        scene
            .scenario
            .storage
            .tamper_with_audit_chain(realm, |chain| {
                let event = chain.iter_mut().find(|event| event.seq == ranks[2]);
                event.expect("the third").envelope = br#"{"kind":"session.ended"}"#.to_vec();
            });

        scene.go_round();

        assert_eq!(scene.name_told(), ["session-revoked"; 2]);
        let tally = scene.courier.take_tally();
        assert_eq!((tally.sent, tally.failed, tally.given_back), (2, 1, 0));
        let row = scene.read_row(stream);
        assert_eq!((row.cursor, row.failures), (ranks[2] - 1, 1));
        assert_eq!(row.failing_rank, Some(ranks[2]));
    }

    /// A stream opened by a newer node may ask for more than this one says.
    #[test]
    fn a_kind_this_node_does_not_know_is_left_to_one_that_does() {
        let scene = Scene::start();
        let (app, scope) = (&scene.scenario.app, scene.scenario.scope);
        let stream = mint_id(app).expect("an identifier");
        complete(async {
            let mut work = app.storage.begin(scope).await.expect("a unit");
            let written = NewWebhook {
                id: stream,
                host: "signals.saffui.github.io",
                sealed_target: b"sealed",
                kinds: &["person.created"],
                audience: Some(AUDIENCE),
                created_by: "operator",
            };
            work.insert_webhook(&written).await.expect("a webhook");
            work.start_webhook_delivery(stream).await.expect("a start");
            work.commit().await.expect("a commit");
        });
        complete(create_person(app, scope, "bob", PASSWORD));
        let row = scene.read_row(stream);

        assert_eq!(scene.go_round(), [Turn::Taken], "and the sender goes on");

        let tally = scene.courier.take_tally();
        assert_eq!((tally.sent, tally.failed, tally.given_back), (0, 0, 1));
        assert_eq!(scene.read_row(stream), row, "neither gone past nor counted");
    }

    /// Answers each call as its receiver would, and counts the units of work
    /// that are open meanwhile.
    struct WatchingCaller {
        storage: Arc<MemoryStorage>,
        open: Mutex<Vec<usize>>,
    }

    #[async_trait]
    impl WebhookCaller for WatchingCaller {
        fn budget(&self) -> std::time::Duration {
            std::time::Duration::from_secs(15)
        }

        async fn post_webhook(&self, _: WebhookRequest) -> Result<WebhookAnswer, CallFailure> {
            let open = self.storage.count_live_units_of_work();
            self.open.lock().expect("a list").push(open);
            Ok(WebhookAnswer {
                status: 202,
                retry_after: None,
            })
        }
    }

    /// The pool that serves sign-ins is that of the key: a place to sign is
    /// waited for a second, a call lasts fifteen, and neither holds any of it.
    #[test]
    fn no_unit_of_work_is_open_while_a_signal_is_signed_or_a_receiver_called() {
        let scene = Scene::start();
        let storage = &scene.scenario.storage;
        let caller = Arc::new(WatchingCaller {
            storage: storage.clone(),
            open: Mutex::default(),
        });
        let mut app = scene.scenario.app.clone();
        app.signer = Arc::new(WeakSigner::apart_from(storage.clone()));
        let courier = Courier::new(app, storage.clone(), caller.clone());
        scene.open();
        scene.end_a_session();

        go_round_with(&courier);

        assert_eq!(*caller.open.lock().expect("a list"), [0, 0]);
    }

    #[test]
    fn a_stream_is_refused_an_audience_that_is_its_realm_and_a_realm_without_its_key() {
        let mut scene = Scene::start();
        let count = |scene: &Scene| {
            let app = &scene.scenario.app;
            complete(list_webhooks(app, &scene.operator))
                .expect("a list")
                .len()
        };
        let before = scene.read_head();
        for (kinds, audience) in [
            (&["session.ended"][..], ISSUER),
            (&["session.ended"], ""),
            (&["session.ended"], "a b"),
            (&["person.created"], AUDIENCE),
            (&[], AUDIENCE),
        ] {
            let refused = scene.try_open(kinds, audience).map(|_| ());
            assert_eq!(refused, Err(ErrorCode::WebhookInvalid), "{audience}");
        }
        let signer = std::mem::replace(
            &mut scene.scenario.app.signer,
            Arc::new(WeakSigner::refusing(SignatureAlgorithm::Rs256)),
        );
        let refused = scene.try_open(&["session.ended"], AUDIENCE).map(|_| ());
        assert_eq!(refused, Err(ErrorCode::KeyAlgorithmUnavailable));
        assert_eq!((count(&scene), scene.read_head()), (0, before));

        scene.scenario.app.signer = signer;
        scene.open();
        assert_eq!(count(&scene), 1);
    }

    /// The realm signs a signal with the key of its tokens: whatever reads one
    /// is handed a signal, then a token it takes with the type of a signal,
    /// then that token as it is.
    #[test]
    fn nothing_that_reads_a_token_of_the_realm_takes_a_signal_for_one() {
        type Reader<'a> = &'a dyn Fn(&str) -> bool;

        let scene = Scene::start();
        let scenario = &scene.scenario;
        let (app, scope) = (&scenario.app, scenario.scope);
        scene.open_verified();
        scene.end_a_session();
        scene.go_round();
        let posted = scene.caller.take_posted();
        let signal = String::from_utf8(posted[0].body.clone()).expect("a token");
        assert_eq!(scene.read(&posted[0]).name_event(), REVOKED);
        let retype = |token: &str| {
            let claims = token.split('.').nth(1).expect("claims");
            let claims = URL_SAFE_NO_PAD.decode(claims).expect("base64url");
            let claims: Value = serde_json::from_slice(&claims).expect("JSON");
            complete(async {
                let mut work = app.storage.begin(scope).await.expect("a unit");
                let opened = open_signing_key(app, work.as_mut(), SignatureAlgorithm::Rs256);
                let (key, private_key) = opened.await.expect("a key");
                let signer = app.signer.as_ref();
                sign_compact(signer, &key, &private_key, EVENT_TOKEN_TYPE, &claims)
            })
            .expect("a token")
        };

        let signed_in = scenario.sign_in("openid");
        let access = signed_in.tokens.access_token;
        let identity = signed_in.tokens.id_token.expect("an identity token");
        let holds = &[Capability::AuditRead];
        let admin = complete(create_administrator(app, "acme", scope, "auditor", holds));
        let ticket = Some(&signed_in.ticket);
        let as_billing = || Some("billing");
        let proof = || scenario.present_service_secret();
        let readers: [(&str, &str, Reader<'_>); 7] = [
            ("userinfo", &access, &|token| {
                complete(read_user_info(app, "acme", token)).is_ok()
            }),
            ("introspection", &access, &|token| {
                let told = introspect_token(app, "acme", as_billing(), proof(), Some(token));
                complete(told).expect("an answer").active
            }),
            // It says that it takes back no access token, when it knows one.
            ("revocation", &access, &|token| {
                complete(revoke_token(
                    app,
                    "acme",
                    as_billing(),
                    proof(),
                    Some(token),
                ))
                .is_err()
            }),
            ("a decision", &access, &|token| {
                let request = DecisionRequest {
                    subject_token: Some(token),
                    action: "read",
                    resource_type: "invoice",
                    resource_id: None,
                    attributes: &serde_json::Map::new(),
                };
                let secret = Some(scenario.copy_service_secret());
                let decided = decide(app, "acme", as_billing(), secret, request);
                complete(decided).expect("an answer").reason != "subject_unknown"
            }),
            ("the administration plane", &admin, &|token| {
                let asked = authorize_admin_call(app, "acme", Some(token), Capability::AuditRead);
                complete(asked).is_ok()
            }),
            ("a hint to authorize", &identity, &|token| {
                let challenge = URL_SAFE_NO_PAD.encode(app.digester.sha256(VERIFIER.as_bytes()));
                let asked = AuthorizationParameters {
                    response_type: Some("code"),
                    client_id: Some("webapp"),
                    redirect_uri: Some(CALLBACK),
                    scope: Some("openid"),
                    code_challenge: Some(&challenge),
                    code_challenge_method: Some("S256"),
                    id_token_hint: Some(token),
                    ..AuthorizationParameters::default()
                };
                complete(begin_authorization(app, "acme", asked, ticket)).is_ok()
            }),
            // Last: the one it takes ends the session.
            ("a hint to sign out", &identity, &|token| {
                let asked = LogoutParameters {
                    id_token_hint: Some(token),
                    ..LogoutParameters::default()
                };
                let ended = complete(begin_logout(app, "acme", asked, ticket));
                matches!(ended, Ok(Logout::SignedOut { .. }))
            }),
        ];
        for (reader, token, takes) in readers {
            assert!(!takes(&signal), "{reader}: a signal");
            assert!(!takes(&retype(token)), "{reader}: by its type alone");
            assert!(takes(token), "{reader}: its own token");
        }

        // What a client signs, under its own keys.
        let secret = scenario.copy_service_secret();
        let assertion = sign_client_assertion(app, "billing", &secret, ISSUER, "a-token");
        assert!(read_assertion(&assertion).is_some());
        assert!(read_assertion(&signal).is_none());
        assert!(!is_request_object_type(EVENT_TOKEN_TYPE));
    }

    /// Its URL carries a token of its own.
    #[test]
    fn the_url_of_a_stream_is_sealed_and_only_its_host_and_its_audience_are_said() {
        let scene = Scene::start();
        let stream = scene.open();
        let app = &scene.scenario.app;
        let listed = complete(list_webhooks(app, &scene.operator)).expect("a list");
        assert_eq!(listed[0].audience.as_deref(), Some(AUDIENCE));
        assert!(!format!("{listed:?}").contains("T0KEN"));

        let told = scene
            .scenario
            .storage
            .read_audit_envelopes(scene.scenario.scope.realm());

        let created = told.last().expect("an event");
        let expected = json!({
            "actor": { "client_id": "operator" },
            "audience": AUDIENCE,
            "host": "signals.saffui.github.io",
            "kinds": [
                "session.ended", "webhook.created", "webhook.enabled", "webhook.passed",
                "webhook.replayed",
            ],
            "webhook_id": stream.to_string(),
        });
        assert_eq!(created["payload"], expected);
        for event in told {
            assert!(!event.to_string().contains("T0KEN"), "{event}");
        }
        let written = serde_json::to_string(&SignalTarget { url: URL }).expect("JSON");
        assert_eq!(written, format!(r#"{{"url":"{URL}"}}"#));
        let wider = written.replace('}', r#","secret":"x"}"#);
        assert!(serde_json::from_str::<SignalTarget<'_>>(&wider).is_err());
    }
}

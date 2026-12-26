//! What an event of the chain says to a signal stream: a function of the
//! stream and of the envelope alone, so that each attempt and each replay says
//! the same under the same `jti`. Nothing of a payload goes out but what is
//! named here.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::{Builder, Uuid};

use crate::audit::EventKind;
use crate::events::webhooks::kinds::KINDS;
use crate::instant::read_instant;
use crate::ports::crypto::Digester;

/// The kinds of the people of the realm that a stream may ask for.
const ASKED_KINDS: [EventKind; 1] = [EventKind::SessionEnded];

/// The kinds that tell of the stream itself, which every stream asks for.
pub(super) const OWN_KINDS: [EventKind; 4] = [
    EventKind::WebhookCreated,
    EventKind::WebhookEnabled,
    EventKind::WebhookReplayed,
    EventKind::WebhookPassed,
];

/// CAEP 1.0, section 3.1, and SSF 1.0, sections 8.1.4 and 8.1.5.
const SESSION_REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
const VERIFICATION: &str = "https://schemas.openid.net/secevent/ssf/event-type/verification";
const STREAM_UPDATED: &str = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";

/// Whether an event of the kind of that name says something to a stream.
pub(super) fn says_something(name: &str) -> bool {
    let mut spoken = ASKED_KINDS.iter().chain(&OWN_KINDS);
    spoken.any(|kind| kind.name() == name)
}

/// The stream an event is translated for.
pub(crate) struct StreamSeen<'a> {
    pub(crate) id: Uuid,
    /// The issuer of its realm.
    pub(crate) issuer: &'a str,
    pub(crate) audience: &'a str,
}

/// The claims of a signal, but the instant it is signed. No `sub` and no
/// `exp`: nothing that reads a token takes it for one (RFC 8417, section 4).
#[derive(Serialize)]
pub(crate) struct SignalClaims {
    iss: String,
    aud: String,
    jti: Uuid,
    /// The event of the chain it says: the same for each stream told of it.
    txn: Uuid,
    sub_id: Value,
    events: Value,
}

/// What an event of the chain says to a stream.
pub(crate) enum Said {
    /// Nothing: its kind is known, and it is not for this stream.
    Nothing,
    Signal(SignalClaims),
}

/// Why nothing is known of what an event says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untranslated {
    Unreadable,
    /// Asked for by a node that knows it, and this one does not.
    UnknownKind,
}

#[derive(Deserialize)]
struct ReadEvent {
    id: String,
    kind: String,
    ts: String,
    payload: Value,
}

/// Says what an event of the chain tells a stream.
pub(crate) fn translate_event(
    digester: &dyn Digester,
    stream: &StreamSeen<'_>,
    envelope: &[u8],
) -> Result<Said, Untranslated> {
    let read: ReadEvent = serde_json::from_slice(envelope).map_err(|_| Untranslated::Unreadable)?;
    let id = Uuid::parse_str(&read.id).map_err(|_| Untranslated::Unreadable)?;
    let kind = KINDS.into_iter().find(|kind| kind.name() == read.kind);
    let (sub_id, uri, event) = match kind {
        Some(EventKind::SessionEnded) => {
            let subject = json!({
                "format": "complex",
                "user": {
                    "format": "iss_sub",
                    "iss": stream.issuer,
                    "sub": read_identifier(&read.payload, "person_id")?.to_string(),
                },
                "session": {
                    "format": "opaque",
                    "id": read_identifier(&read.payload, "session_id")?.to_string(),
                },
            });
            (subject, SESSION_REVOKED, describe_end(&read)?)
        }
        Some(
            kind @ (EventKind::WebhookCreated
            | EventKind::WebhookEnabled
            | EventKind::WebhookReplayed
            | EventKind::WebhookPassed),
        ) => {
            if read_identifier(&read.payload, "webhook_id")? != stream.id {
                return Ok(Said::Nothing);
            }
            let subject = json!({ "format": "opaque", "id": stream.id.to_string() });
            if kind == EventKind::WebhookCreated {
                (subject, VERIFICATION, json!({}))
            } else {
                (subject, STREAM_UPDATED, json!({ "status": "enabled" }))
            }
        }
        _ => return Err(Untranslated::UnknownKind),
    };
    Ok(Said::Signal(SignalClaims {
        iss: stream.issuer.to_owned(),
        aud: stream.audience.to_owned(),
        jti: name_signal(digester, stream.id, id),
        txn: id,
        sub_id,
        events: json!({ uri: event }),
    }))
}

fn read_identifier(payload: &Value, member: &str) -> Result<Uuid, Untranslated> {
    payload[member]
        .as_str()
        .and_then(|text| Uuid::parse_str(text).ok())
        .ok_or(Untranslated::Unreadable)
}

/// Says when a session ended and, where its event names who asked, that it was
/// the person or an administrator: never which.
fn describe_end(read: &ReadEvent) -> Result<Value, Untranslated> {
    let ended = read_instant(&read.ts).ok_or(Untranslated::Unreadable)?;
    let actor = &read.payload["actor"];
    let (initiator, reason) = if actor["client_id"].is_string() {
        (Some("admin"), "An administrator ended the session.")
    } else if actor["person_id"].is_string() {
        (
            Some("user"),
            "The person ended the session from another one.",
        )
    } else {
        (None, "The session ended.")
    };
    let mut event = json!({
        "event_timestamp": ended.unix_timestamp(),
        "reason_admin": { "en": reason },
    });
    if let Some(initiator) = initiator {
        event["initiating_entity"] = json!(initiator);
    }
    Ok(event)
}

/// The identifier of the signal of an event: the first 16 bytes of a SHA-256
/// over the stream, the event and the place of the signal among those of its
/// event, written as a UUID of version 8 (RFC 9562, section 5.8).
fn name_signal(digester: &dyn Digester, stream: Uuid, event: Uuid) -> Uuid {
    // An event says one thing at most: its signal is the first.
    let place = 0_u32.to_be_bytes();
    let input = [&stream.as_bytes()[..], event.as_bytes(), &place].concat();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digester.sha256(&input)[..16]);
    Builder::from_custom_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{Said, StreamSeen, Untranslated, says_something, translate_event};
    use crate::audit::EventKind;
    use crate::events::webhooks::kinds::KINDS;
    use crate::testkit::digest::WeakDigester;

    const STREAM: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69";
    const EVENT: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a70";
    const PERSON: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a71";
    const SESSION: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a72";
    const ISSUER: &str = "https://id.example.test/realms/acme";
    const AUDIENCE: &str = "https://signals.example.test";
    /// 2026-12-01T09:30:00Z.
    const HAPPENED: i64 = 1_796_117_400;

    fn id(text: &str) -> Uuid {
        Uuid::parse_str(text).expect("an identifier")
    }

    fn write(event: &str, kind: &str, payload: &Value) -> Vec<u8> {
        let ts = "2026-12-01T09:30:00.987654Z";
        let envelope = json!({
            "id": event, "kind": kind, "payload": payload, "realm": "r", "ts": ts, "v": 1,
        });
        envelope.to_string().into_bytes()
    }

    /// What an envelope tells a stream: its claims, `null` for nothing, or why
    /// nothing is known of it.
    fn tell(stream: &str, envelope: &[u8]) -> Result<Value, Untranslated> {
        let stream = StreamSeen {
            id: id(stream),
            issuer: ISSUER,
            audience: AUDIENCE,
        };
        match translate_event(&WeakDigester, &stream, envelope)? {
            Said::Nothing => Ok(Value::Null),
            Said::Signal(claims) => Ok(serde_json::to_value(claims).expect("claims")),
        }
    }

    fn tell_kind(kind: EventKind, payload: &Value) -> Result<Value, Untranslated> {
        tell(STREAM, &write(EVENT, kind.name(), payload))
    }

    /// Whole: a claim more is one a reader of tokens may take for its own, and
    /// a member more is one the chain said and this plane never promised.
    #[test]
    fn each_event_becomes_these_claims_and_no_other() {
        let revoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
        let verified = "https://schemas.openid.net/secevent/ssf/event-type/verification";
        let updated = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";
        let end = |actor: Value| {
            json!({
                "actor": actor,
                "clients_served": 3,
                "note": "T0KEN",
                "person_id": PERSON,
                "session_id": SESSION,
            })
        };
        let session = json!({
            "format": "complex",
            "user": { "format": "iss_sub", "iss": ISSUER, "sub": PERSON },
            "session": { "format": "opaque", "id": SESSION },
        });
        let stream = json!({ "format": "opaque", "id": STREAM });
        let own = json!({ "webhook_id": STREAM, "host": "T0KEN", "after": 3 });
        let enabled = json!({ "status": "enabled" });
        for (kind, payload, sub_id, uri, event) in [
            (
                EventKind::SessionEnded,
                end(Value::Null),
                &session,
                revoked,
                json!({
                    "event_timestamp": HAPPENED,
                    "reason_admin": { "en": "The session ended." },
                }),
            ),
            (
                EventKind::SessionEnded,
                end(json!({ "client_id": "operator" })),
                &session,
                revoked,
                json!({
                    "event_timestamp": HAPPENED,
                    "initiating_entity": "admin",
                    "reason_admin": { "en": "An administrator ended the session." },
                }),
            ),
            (
                EventKind::SessionEnded,
                end(json!({ "person_id": PERSON, "session_id": EVENT })),
                &session,
                revoked,
                json!({
                    "event_timestamp": HAPPENED,
                    "initiating_entity": "user",
                    "reason_admin": { "en": "The person ended the session from another one." },
                }),
            ),
            (
                EventKind::WebhookCreated,
                own.clone(),
                &stream,
                verified,
                json!({}),
            ),
            (
                EventKind::WebhookEnabled,
                own.clone(),
                &stream,
                updated,
                enabled.clone(),
            ),
            (
                EventKind::WebhookReplayed,
                own.clone(),
                &stream,
                updated,
                enabled.clone(),
            ),
            (EventKind::WebhookPassed, own, &stream, updated, enabled),
        ] {
            let mut told = tell_kind(kind, &payload).expect("a signal");
            let jti = told["jti"].take();
            let expected = json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "jti": null,
                "txn": EVENT,
                "sub_id": sub_id,
                "events": { uri: event },
            });
            assert_eq!(told, expected, "{}: {payload}", kind.name());
            let jti = id(jti.as_str().expect("a text"));
            assert_eq!(jti.get_version_num(), 8, "{jti}");
        }
    }

    /// The host of a webhook, and that there is one, is told to whoever reads
    /// the chain: not to the receiver of a stream beside it.
    #[test]
    fn what_happens_to_another_webhook_says_nothing_to_a_stream() {
        for kind in super::OWN_KINDS {
            let other = json!({ "webhook_id": SESSION });
            assert_eq!(tell_kind(kind, &other), Ok(Value::Null), "{}", kind.name());
        }
    }

    /// The kinds a stream may ask for and those the translation knows are two
    /// lists of code: a kind of one that is not in the other would be asked for
    /// and never said.
    #[test]
    fn a_stream_may_ask_for_the_kinds_that_are_translated_and_for_no_other() {
        let payload = json!({
            "webhook_id": STREAM, "person_id": PERSON, "session_id": SESSION,
        });
        let mut translated = 0;
        for kind in KINDS {
            let told = tell_kind(kind, &payload);
            if says_something(kind.name()) {
                assert!(told.is_ok_and(|told| told.is_object()), "{}", kind.name());
                translated += 1;
            } else {
                assert_eq!(told, Err(Untranslated::UnknownKind), "{}", kind.name());
            }
        }
        assert_eq!(translated, 5, "the end of a session, and the stream itself");
        assert_eq!(
            tell(STREAM, &write(EVENT, "session.of_tomorrow", &payload)),
            Err(Untranslated::UnknownKind)
        );
    }

    #[test]
    fn an_event_that_lacks_what_its_signal_says_is_unreadable_and_never_silent() {
        let whole = json!({ "person_id": PERSON, "session_id": SESSION });
        let ended = EventKind::SessionEnded.name();
        assert!(tell(STREAM, &write(EVENT, ended, &whole)).is_ok());
        let undated = String::from_utf8(write(EVENT, ended, &whole))
            .expect("text")
            .replace("2026-12-01T", "yesterday ");
        for envelope in [
            b"{".to_vec(),
            undated.into_bytes(),
            write("e", ended, &whole),
            write(EVENT, ended, &json!({ "session_id": SESSION })),
            write(EVENT, ended, &json!({ "person_id": PERSON })),
            write(
                EVENT,
                ended,
                &json!({ "person_id": 7, "session_id": SESSION }),
            ),
            write(EVENT, "webhook.created", &json!({})),
        ] {
            let told = tell(STREAM, &envelope);
            let written = String::from_utf8_lossy(&envelope);
            assert_eq!(told, Err(Untranslated::Unreadable), "{written}");
        }
    }

    /// A receiver knows a signal it took by its `jti`: one event told again is
    /// the same, and two streams of one receiver never share one.
    #[test]
    fn a_signal_is_named_after_its_stream_and_its_event_and_after_nothing_else() {
        let payload = json!({ "person_id": PERSON, "session_id": SESSION });
        let name = |stream: &str, event: &str| {
            let told = tell(stream, &write(event, "session.ended", &payload));
            told.expect("a signal")["jti"].clone()
        };

        let named = name(STREAM, EVENT);

        assert_eq!(name(STREAM, EVENT), named, "each time it is told");
        assert_ne!(name(STREAM, PERSON), named, "of another event");
        assert_ne!(name(PERSON, EVENT), named, "to another stream");
    }
}

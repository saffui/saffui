//! What an event of the chain says to a signal stream: a list, function of the
//! stream and of the envelope alone, so that each attempt and each replay says
//! the same at the same place under the same `jti`. Nothing of a payload goes
//! out but what is named here.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::{Builder, Uuid};

use crate::audit::EventKind;
use crate::events::webhooks::kinds::KINDS;
use crate::instant::read_instant;
use crate::login::session::FactorKind;
use crate::ports::crypto::Digester;

/// The kinds of the people of the realm that a stream may ask for.
const ASKED_KINDS: [EventKind; 8] = [
    EventKind::SessionOpened,
    EventKind::SessionEnded,
    EventKind::AuthenticatorEnrolled,
    EventKind::AuthenticatorRemoved,
    EventKind::KeyCopySuspected,
    EventKind::PersonPasswordReset,
    EventKind::PersonDisabled,
    EventKind::PersonEnabled,
];

/// The kinds that tell of the stream itself, which every stream asks for.
pub(super) const OWN_KINDS: [EventKind; 4] = [
    EventKind::WebhookCreated,
    EventKind::WebhookEnabled,
    EventKind::WebhookReplayed,
    EventKind::WebhookPassed,
];

/// CAEP 1.0, sections 3.1 and 3.3, RISC 1.0, sections 2.3, 2.4 and 2.7, and
/// SSF 1.0, sections 8.1.4 and 8.1.5.
const SESSION_REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
const CREDENTIAL_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/credential-change";
const CREDENTIAL_COMPROMISE: &str =
    "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
const ACCOUNT_DISABLED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
const ACCOUNT_ENABLED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-enabled";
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

/// One thing an event says, before it is written for a stream.
#[derive(Clone, Copy)]
enum Signal {
    /// The session of a person answers no more.
    SessionRevoked {
        person: Uuid,
        session: Uuid,
        /// The person, an administrator or a rule, when it is known.
        by: Option<&'static str>,
        why: &'static str,
    },
    CredentialChange {
        person: Uuid,
        credential: &'static str,
        change: &'static str,
        by: Option<&'static str>,
    },
    CredentialCompromise {
        person: Uuid,
        credential: &'static str,
    },
    AccountDisabled {
        person: Uuid,
    },
    AccountEnabled {
        person: Uuid,
    },
    Verification,
    StreamUpdated,
}

/// Why nothing is known of what an event says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Untranslated {
    Unreadable,
    /// Of a kind, or of a kind of factor, that a newer node knows and this one
    /// does not.
    UnknownKind,
}

#[derive(Deserialize)]
struct ReadEvent {
    id: String,
    kind: String,
    ts: String,
    payload: Value,
}

/// Says what an event of the chain tells a stream, from the place `first` of
/// its list on, `most` signals at most: none for one that is not for it.
pub(crate) fn translate_event(
    digester: &dyn Digester,
    stream: &StreamSeen<'_>,
    envelope: &[u8],
    first: u32,
    most: usize,
) -> Result<Vec<SignalClaims>, Untranslated> {
    let read: ReadEvent = serde_json::from_slice(envelope).map_err(|_| Untranslated::Unreadable)?;
    let id = Uuid::parse_str(&read.id).map_err(|_| Untranslated::Unreadable)?;
    let kind = KINDS.into_iter().find(|kind| kind.name() == read.kind);
    let kind = kind.ok_or(Untranslated::UnknownKind)?;
    let signals = list_signals(stream.id, kind, &read.payload)?;
    let happened = read_instant(&read.ts).ok_or(Untranslated::Unreadable)?;
    let placed = (0_u32..).zip(signals).filter(|(place, _)| *place >= first);
    let written = placed.take(most).map(|(place, signal)| {
        let (sub_id, uri, event) = signal.write(stream, happened.unix_timestamp());
        SignalClaims {
            iss: stream.issuer.to_owned(),
            aud: stream.audience.to_owned(),
            jti: name_signal(digester, stream.id, id, place),
            txn: id,
            sub_id,
            events: json!({ uri: event }),
        }
    });
    Ok(written.collect())
}

/// What an event says: the credential or the account closed, then the sessions
/// that ended, then those that were held, each as its event lists them, then
/// the account reopened. A stream keeps its place on that list, whose order
/// never changes.
fn list_signals(
    stream: Uuid,
    kind: EventKind,
    payload: &Value,
) -> Result<Vec<Signal>, Untranslated> {
    let person = || read_identifier(&payload["person_id"]);
    Ok(match kind {
        EventKind::SessionEnded => {
            let (by, why) = tell_who_ended(&payload["actor"]);
            vec![Signal::SessionRevoked {
                person: person()?,
                session: read_identifier(&payload["session_id"])?,
                by,
                why,
            }]
        }
        EventKind::SessionOpened => {
            let why = "The person opened more sessions than a realm keeps.";
            list_revoked(payload, "policy", why)?
        }
        EventKind::AuthenticatorEnrolled => {
            let changed = Signal::CredentialChange {
                person: person()?,
                credential: name_credential(read_factor_kind(payload)?),
                change: "create",
                by: None,
            };
            let why = "The person set up a second factor.";
            [vec![changed], list_revoked(payload, "policy", why)?].concat()
        }
        EventKind::AuthenticatorRemoved => {
            let factor = read_factor_kind(payload)?;
            let changed = Signal::CredentialChange {
                person: person()?,
                credential: name_credential(factor),
                change: "revoke",
                by: Some("admin"),
            };
            let why = match factor {
                FactorKind::Application | FactorKind::SecurityKey => {
                    "An administrator took a second factor of the person away."
                }
                FactorKind::RecoveryCodes => {
                    "An administrator voided the recovery codes of the person."
                }
            };
            [vec![changed], list_revoked(payload, "admin", why)?].concat()
        }
        EventKind::PersonPasswordReset => {
            let changed = Signal::CredentialChange {
                person: person()?,
                credential: "password",
                change: "update",
                by: Some("user"),
            };
            let why = "The person set a new password.";
            [vec![changed], list_revoked(payload, "policy", why)?].concat()
        }
        EventKind::PersonDisabled => {
            let closed = Signal::AccountDisabled { person: person()? };
            let why = "An administrator closed the account of the person.";
            [vec![closed], list_revoked(payload, "admin", why)?].concat()
        }
        EventKind::PersonEnabled => {
            let person = person()?;
            let changed = Signal::CredentialChange {
                person,
                credential: "password",
                change: "update",
                by: Some("admin"),
            };
            let replaced = payload["password_replaced"] == true;
            let why = "An administrator reopened the account of the person.";
            let revoked = list_revoked(payload, "admin", why)?;
            let first = replaced.then_some(changed).into_iter();
            let reopened = [Signal::AccountEnabled { person }];
            first.chain(revoked).chain(reopened).collect()
        }
        EventKind::KeyCopySuspected => vec![Signal::CredentialCompromise {
            person: person()?,
            credential: name_credential(FactorKind::SecurityKey),
        }],
        EventKind::WebhookCreated
        | EventKind::WebhookEnabled
        | EventKind::WebhookReplayed
        | EventKind::WebhookPassed => {
            if read_identifier(&payload["webhook_id"])? != stream {
                return Ok(Vec::new());
            }
            vec![if kind == EventKind::WebhookCreated {
                Signal::Verification
            } else {
                Signal::StreamUpdated
            }]
        }
        _ => return Err(Untranslated::UnknownKind),
    })
}

/// Each session an event names as ended, then each it names as held: none of
/// them answers any more once the event is there. One it only counts is not
/// told, nor is the person said to have none left.
fn list_revoked(
    payload: &Value,
    by: &'static str,
    why: &'static str,
) -> Result<Vec<Signal>, Untranslated> {
    let mut revoked = Vec::new();
    for member in ["ended_session_ids", "held_session_ids"] {
        let named = match &payload[member] {
            Value::Null => continue,
            Value::Array(named) => named,
            _ => return Err(Untranslated::Unreadable),
        };
        for session in named {
            revoked.push(Signal::SessionRevoked {
                person: read_identifier(&payload["person_id"])?,
                session: read_identifier(session)?,
                by: Some(by),
                why,
            });
        }
    }
    Ok(revoked)
}

fn read_identifier(member: &Value) -> Result<Uuid, Untranslated> {
    member
        .as_str()
        .and_then(|text| Uuid::parse_str(text).ok())
        .ok_or(Untranslated::Unreadable)
}

fn read_factor_kind(payload: &Value) -> Result<FactorKind, Untranslated> {
    let name = payload["kind"].as_str().ok_or(Untranslated::Unreadable)?;
    let mut kinds = FactorKind::ALL.into_iter();
    kinds
        .find(|kind| kind.name() == name)
        .ok_or(Untranslated::UnknownKind)
}

/// The `credential_type` of a factor (CAEP 1.0, section 3.3, which admits a
/// value of ours for what it has no name for): none is sent without one.
fn name_credential(kind: FactorKind) -> &'static str {
    match kind {
        FactorKind::Application => "app",
        FactorKind::SecurityKey => "webauthn",
        FactorKind::RecoveryCodes => "recovery-code",
    }
}

/// Says, where the end of a session names who asked, that it was the person or
/// an administrator: never which.
fn tell_who_ended(actor: &Value) -> (Option<&'static str>, &'static str) {
    if actor["client_id"].is_string() {
        (Some("admin"), "An administrator ended the session.")
    } else if actor["person_id"].is_string() {
        (
            Some("user"),
            "The person ended the session from another one.",
        )
    } else {
        (None, "The session ended.")
    }
}

impl Signal {
    /// Its subject, its type and its event, which happened at that instant.
    fn write(self, stream: &StreamSeen<'_>, happened: i64) -> (Value, &'static str, Value) {
        let name_person = |person: Uuid| {
            json!({
                "format": "iss_sub",
                "iss": stream.issuer,
                "sub": person.to_string(),
            })
        };
        let (subject, uri, mut event, by) = match self {
            Self::SessionRevoked {
                person,
                session,
                by,
                why,
            } => (
                json!({
                    "format": "complex",
                    "user": name_person(person),
                    "session": { "format": "opaque", "id": session.to_string() },
                }),
                SESSION_REVOKED,
                json!({ "event_timestamp": happened, "reason_admin": { "en": why } }),
                by,
            ),
            Self::CredentialChange {
                person,
                credential,
                change,
                by,
            } => (
                name_person(person),
                CREDENTIAL_CHANGE,
                json!({
                    "change_type": change,
                    "credential_type": credential,
                    "event_timestamp": happened,
                }),
                by,
            ),
            Self::CredentialCompromise { person, credential } => (
                name_person(person),
                CREDENTIAL_COMPROMISE,
                json!({ "credential_type": credential, "event_timestamp": happened }),
                None,
            ),
            // No instant: RISC gives these two none, and no reason is known.
            Self::AccountDisabled { person } => {
                (name_person(person), ACCOUNT_DISABLED, json!({}), None)
            }
            Self::AccountEnabled { person } => {
                (name_person(person), ACCOUNT_ENABLED, json!({}), None)
            }
            Self::Verification => (name_stream(stream), VERIFICATION, json!({}), None),
            Self::StreamUpdated => {
                let enabled = json!({ "status": "enabled" });
                (name_stream(stream), STREAM_UPDATED, enabled, None)
            }
        };
        if let Some(by) = by {
            event["initiating_entity"] = json!(by);
        }
        (subject, uri, event)
    }
}

fn name_stream(stream: &StreamSeen<'_>) -> Value {
    json!({ "format": "opaque", "id": stream.id.to_string() })
}

/// The identifier of the signal of an event: the first 16 bytes of a SHA-256
/// over the stream, the event and the place of the signal among those of its
/// event, written as a UUID of version 8 (RFC 9562, section 5.8).
fn name_signal(digester: &dyn Digester, stream: Uuid, event: Uuid, place: u32) -> Uuid {
    let input = [
        &stream.as_bytes()[..],
        event.as_bytes(),
        &place.to_be_bytes(),
    ]
    .concat();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digester.sha256(&input)[..16]);
    Builder::from_custom_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{StreamSeen, Untranslated, says_something, translate_event};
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

    /// What an envelope tells a stream: the claims of each of its signals from
    /// that place on, or why nothing is known of it.
    fn tell_from(
        stream: &str,
        envelope: &[u8],
        first: u32,
        most: usize,
    ) -> Result<Vec<Value>, Untranslated> {
        let stream = StreamSeen {
            id: id(stream),
            issuer: ISSUER,
            audience: AUDIENCE,
        };
        let told = translate_event(&WeakDigester, &stream, envelope, first, most)?;
        let write = |claims| serde_json::to_value(claims).expect("claims");
        Ok(told.into_iter().map(write).collect())
    }

    fn tell(stream: &str, envelope: &[u8]) -> Result<Vec<Value>, Untranslated> {
        tell_from(stream, envelope, 0, usize::MAX)
    }

    fn tell_kind(kind: EventKind, payload: &Value) -> Result<Vec<Value>, Untranslated> {
        tell(STREAM, &write(EVENT, kind.name(), payload))
    }

    fn name_session(session: &str) -> Value {
        json!({
            "format": "complex",
            "user": { "format": "iss_sub", "iss": ISSUER, "sub": PERSON },
            "session": { "format": "opaque", "id": session },
        })
    }

    /// Whole: a claim more is one a reader of tokens may take for its own, and
    /// a member more is one the chain said and this plane never promised.
    #[test]
    fn each_event_becomes_these_claims_and_no_other() {
        let revoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
        let verified = "https://schemas.openid.net/secevent/ssf/event-type/verification";
        let updated = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";
        let compromised =
            "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
        let end = |actor: Value| {
            json!({
                "actor": actor,
                "clients_served": 3,
                "note": "T0KEN",
                "person_id": PERSON,
                "session_id": SESSION,
            })
        };
        let person = json!({ "format": "iss_sub", "iss": ISSUER, "sub": PERSON });
        let session = name_session(SESSION);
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
                EventKind::KeyCopySuspected,
                json!({ "person_id": PERSON }),
                &person,
                compromised,
                json!({ "credential_type": "webauthn", "event_timestamp": HAPPENED }),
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
            let mut told = tell_kind(kind, &payload).expect("signals");
            assert_eq!(told.len(), 1, "{}", kind.name());
            let jti = told[0]["jti"].take();
            let expected = json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "jti": null,
                "txn": EVENT,
                "sub_id": sub_id,
                "events": { uri: event },
            });
            assert_eq!(told[0], expected, "{}: {payload}", kind.name());
            let jti = id(jti.as_str().expect("a text"));
            assert_eq!(jti.get_version_num(), 8, "{jti}");
        }
    }

    /// The order is a contract: a stream keeps its place on the list, across
    /// the versions of the node.
    #[test]
    fn a_change_of_factor_is_told_then_each_session_ended_then_each_held() {
        const HELD: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a73";
        const KEPT: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a74";
        let change = |change: &str, credential: &str| {
            json!({ "https://schemas.openid.net/secevent/caep/event-type/credential-change": {
                "change_type": change,
                "credential_type": credential,
                "event_timestamp": HAPPENED,
            } })
        };
        let by_an_administrator = |mut events: Value| {
            let of_it = events.as_object_mut().expect("events").values_mut();
            of_it.for_each(|event| event["initiating_entity"] = json!("admin"));
            events
        };
        let revoked = |by: &str, why: &str| {
            json!({ "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                "event_timestamp": HAPPENED,
                "initiating_entity": by,
                "reason_admin": { "en": why },
            } })
        };
        let set_up = revoked("policy", "The person set up a second factor.");
        let taken = "An administrator took a second factor of the person away.";
        let taken = revoked("admin", taken);
        let voided = "An administrator voided the recovery codes of the person.";
        let past = "The person opened more sessions than a realm keeps.";
        let (enrolled, removed) = (
            EventKind::AuthenticatorEnrolled,
            EventKind::AuthenticatorRemoved,
        );
        for (kind, factor, changed, ended) in [
            (
                enrolled,
                "totp",
                Some(change("create", "app")),
                set_up.clone(),
            ),
            (
                enrolled,
                "security_key",
                Some(change("create", "webauthn")),
                set_up.clone(),
            ),
            (
                enrolled,
                "recovery_codes",
                Some(change("create", "recovery-code")),
                set_up,
            ),
            (
                removed,
                "totp",
                Some(by_an_administrator(change("revoke", "app"))),
                taken.clone(),
            ),
            (
                removed,
                "security_key",
                Some(by_an_administrator(change("revoke", "webauthn"))),
                taken,
            ),
            (
                removed,
                "recovery_codes",
                Some(by_an_administrator(change("revoke", "recovery-code"))),
                revoked("admin", voided),
            ),
            (
                EventKind::SessionOpened,
                "T0KEN",
                None,
                revoked("policy", past),
            ),
        ] {
            let payload = json!({
                "actor": { "client_id": "T0KEN" },
                "kind": factor,
                "person_id": PERSON,
                "session_id": KEPT,
                "ended_session_ids": [SESSION, EVENT],
                "held_session_ids": [HELD],
                // Counted beyond those it names: not told, nor made up for.
                "sessions_ended": 7,
                "ended_sessions": 7,
                "sessions_held": 2,
            });
            let person = json!({ "format": "iss_sub", "iss": ISSUER, "sub": PERSON });
            let sessions = [SESSION, EVENT, HELD];
            let ended = sessions.map(|session| (name_session(session), ended.clone()));
            let expected: Vec<(Value, Value)> = changed
                .map(|changed| (person, changed))
                .into_iter()
                .chain(ended)
                .collect();

            let told = tell_kind(kind, &payload).expect("signals");

            let read = |said: &Value| (said["sub_id"].clone(), said["events"].clone());
            let told: Vec<(Value, Value)> = told.iter().map(read).collect();
            assert_eq!(told, expected, "{}: {factor}", kind.name());
        }
    }

    #[test]
    fn a_new_password_is_told_then_each_session_ended_then_each_held() {
        let payload = json!({
            "person_id": PERSON,
            "ended_session_ids": [SESSION],
            "held_session_ids": [EVENT],
        });
        let changed = json!({ super::CREDENTIAL_CHANGE: {
            "change_type": "update",
            "credential_type": "password",
            "event_timestamp": HAPPENED,
            "initiating_entity": "user",
        } });
        let revoked = json!({ super::SESSION_REVOKED: {
            "event_timestamp": HAPPENED,
            "initiating_entity": "policy",
            "reason_admin": { "en": "The person set a new password." },
        } });

        let told = tell_kind(EventKind::PersonPasswordReset, &payload).expect("signals");

        let read = |said: &Value| (said["sub_id"].clone(), said["events"].clone());
        let told: Vec<(Value, Value)> = told.iter().map(read).collect();
        let person = json!({ "format": "iss_sub", "iss": ISSUER, "sub": PERSON });
        let (ended, held) = (name_session(SESSION), name_session(EVENT));
        let expected = [(person, changed), (ended, revoked.clone()), (held, revoked)];
        assert_eq!(told, expected);
    }

    /// As many sessions as a person may have, one of them held: closed, the
    /// account is told first, and reopened, last, wherever it is taken up.
    #[test]
    fn an_account_is_told_closed_before_its_sessions_and_reopened_after_them() {
        let sessions: Vec<String> = (1..=150)
            .map(|rank| Uuid::from_u128(rank).to_string())
            .collect();
        let payload = json!({
            "actor": { "client_id": "T0KEN" },
            "person_id": PERSON,
            "ended_session_ids": sessions[..149],
            "held_session_ids": sessions[149..],
        });
        let person = json!({ "format": "iss_sub", "iss": ISSUER, "sub": PERSON });
        let (closed, reopened) = (EventKind::PersonDisabled, EventKind::PersonEnabled);
        for (kind, uri, at, done) in [
            (closed, "account-disabled", 0, "closed"),
            (reopened, "account-enabled", 150, "reopened"),
        ] {
            let why = format!("An administrator {done} the account of the person.");
            let revoked = json!({ super::SESSION_REVOKED: {
                "event_timestamp": HAPPENED,
                "initiating_entity": "admin",
                "reason_admin": { "en": why },
            } });
            let of_session = |session: &String| (name_session(session), revoked.clone());
            let mut expected: Vec<(Value, Value)> = sessions.iter().map(of_session).collect();
            let uri = format!("https://schemas.openid.net/secevent/risc/event-type/{uri}");
            expected.insert(at, (person.clone(), json!({ uri: {} })));

            let event = write(EVENT, kind.name(), &payload);
            let whole = tell(STREAM, &event).expect("signals");

            let read = |said: &Value| (said["sub_id"].clone(), said["events"].clone());
            let told: Vec<(Value, Value)> = whole.iter().map(read).collect();
            assert_eq!(told, expected, "{}", kind.name());
            for (first, taken) in [(0, 0..10), (1, 1..11), (145, 145..151)] {
                let taken_up = tell_from(STREAM, &event, first, 10).expect("signals");
                assert_eq!(taken_up, whole[taken], "{} from {first}", kind.name());
            }
        }
    }

    /// The reopening is told last, as for an account that keeps its password.
    #[test]
    fn a_password_set_as_an_account_reopens_is_told_before_what_ended() {
        let mut payload = json!({
            "person_id": PERSON,
            "ended_session_ids": [SESSION],
            "password_replaced": true,
        });
        let changed = json!({ super::CREDENTIAL_CHANGE: {
            "event_timestamp": HAPPENED,
            "initiating_entity": "admin",
            "credential_type": "password",
            "change_type": "update",
        } });
        let read = |payload: &Value| -> Vec<(Value, Value)> {
            let told = tell_kind(EventKind::PersonEnabled, payload).expect("signals");
            let read = |said: &Value| (said["sub_id"].clone(), said["events"].clone());
            told.iter().map(read).collect()
        };

        let told = read(&payload);

        let person = json!({ "format": "iss_sub", "iss": ISSUER, "sub": PERSON });
        assert_eq!(told[0], (person, changed));
        assert_eq!(told[1].0, name_session(SESSION));
        assert_eq!(told.len(), 3);
        payload["password_replaced"] = json!(false);
        assert_eq!(read(&payload), told[1..], "one that is kept is not told");
    }

    /// The sessions held are named by the events of some versions alone, and
    /// most sessions open without ending one.
    #[test]
    fn an_event_that_names_no_session_tells_of_none() {
        for (kind, factor, signals) in [
            (EventKind::AuthenticatorEnrolled, "totp", 1),
            (EventKind::AuthenticatorRemoved, "security_key", 1),
            (EventKind::PersonPasswordReset, "none", 1),
            (EventKind::PersonDisabled, "none", 1),
            (EventKind::PersonEnabled, "none", 1),
            (EventKind::SessionOpened, "none", 0),
        ] {
            let bare = json!({ "kind": factor, "person_id": PERSON, "sessions_ended": 3 });
            let told = tell_kind(kind, &bare).map(|told| told.len());
            assert_eq!(told, Ok(signals), "{}", kind.name());
        }
    }

    /// The place counts every signal of the event, whatever was sent of it: a
    /// signal told later is the same, under the same `jti`.
    #[test]
    fn a_list_taken_up_at_a_place_goes_on_with_the_same_signals() {
        let opened = write(
            EVENT,
            EventKind::SessionOpened.name(),
            &json!({ "person_id": PERSON, "ended_session_ids": [SESSION, EVENT, STREAM, PERSON] }),
        );
        let whole = tell(STREAM, &opened).expect("signals");
        let named: HashSet<&str> = whole
            .iter()
            .filter_map(|said| said["jti"].as_str())
            .collect();
        assert_eq!(named.len(), 4, "each under a name of its own");
        for (first, most, told) in [(0, 4, 0..4), (1, 2, 1..3), (3, 9, 3..4), (4, 9, 4..4)] {
            let taken_up = tell_from(STREAM, &opened, first, most).expect("signals");
            assert_eq!(taken_up, whole[told], "from {first}");
        }
    }

    /// The host of a webhook, and that there is one, is told to whoever reads
    /// the chain: not to the receiver of a stream beside it.
    #[test]
    fn what_happens_to_another_webhook_says_nothing_to_a_stream() {
        for kind in super::OWN_KINDS {
            let other = json!({ "webhook_id": SESSION });
            assert_eq!(tell_kind(kind, &other), Ok(Vec::new()), "{}", kind.name());
        }
    }

    /// The kinds a stream may ask for and those the translation knows are two
    /// lists of code: a kind of one that is not in the other would be asked for
    /// and never said.
    #[test]
    fn a_stream_may_ask_for_the_kinds_that_are_translated_and_for_no_other() {
        let payload = json!({
            "webhook_id": STREAM, "person_id": PERSON, "session_id": SESSION, "kind": "totp",
            "ended_session_ids": [EVENT],
        });
        let mut translated = 0;
        for kind in KINDS {
            let told = tell_kind(kind, &payload);
            if says_something(kind.name()) {
                assert!(told.is_ok_and(|told| !told.is_empty()), "{}", kind.name());
                translated += 1;
            } else {
                assert_eq!(told, Err(Untranslated::UnknownKind), "{}", kind.name());
            }
        }
        let what = "sessions, factors, passwords, accounts, and the stream itself";
        assert_eq!(translated, 12, "{what}");
        assert_eq!(
            tell(STREAM, &write(EVENT, "session.of_tomorrow", &payload)),
            Err(Untranslated::UnknownKind)
        );
        let later = json!({ "person_id": PERSON, "kind": "of_tomorrow" });
        for kind in [
            EventKind::AuthenticatorEnrolled,
            EventKind::AuthenticatorRemoved,
        ] {
            let told = tell_kind(kind, &later);
            assert_eq!(told, Err(Untranslated::UnknownKind), "{}", kind.name());
        }
    }

    #[test]
    fn an_event_that_lacks_what_its_signal_says_is_unreadable_and_never_silent() {
        let whole = json!({ "person_id": PERSON, "session_id": SESSION });
        let ended = EventKind::SessionEnded.name();
        assert!(tell(STREAM, &write(EVENT, ended, &whole)).is_ok());
        let undated = String::from_utf8(write(EVENT, ended, &whole))
            .expect("text")
            .replace("2026-12-01T", "yesterday ");
        let (opened, enrolled) = (
            EventKind::SessionOpened.name(),
            EventKind::AuthenticatorEnrolled.name(),
        );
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
            write(EVENT, "authenticator.key_copy_suspected", &json!({})),
            write(EVENT, enrolled, &json!({ "person_id": PERSON })),
            write(EVENT, enrolled, &json!({ "person_id": PERSON, "kind": 7 })),
            write(EVENT, enrolled, &json!({ "kind": "totp" })),
            write(EVENT, opened, &json!({ "ended_session_ids": [SESSION] })),
            write(
                EVENT,
                opened,
                &json!({ "person_id": PERSON, "ended_session_ids": SESSION }),
            ),
            write(
                EVENT,
                opened,
                &json!({ "person_id": PERSON, "ended_session_ids": [SESSION, "s"] }),
            ),
            write(
                EVENT,
                opened,
                &json!({ "person_id": PERSON, "held_session_ids": [null] }),
            ),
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
            told.expect("a signal")[0]["jti"].clone()
        };

        let named = name(STREAM, EVENT);

        assert_eq!(name(STREAM, EVENT), named, "each time it is told");
        assert_ne!(name(STREAM, PERSON), named, "of another event");
        assert_ne!(name(PERSON, EVENT), named, "to another stream");
    }
}

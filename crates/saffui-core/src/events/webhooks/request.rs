//! What a webhook is sent: an event of the chain as a structured `CloudEvent`
//! (`CloudEvents` 1.0.2), signed as Standard Webhooks 1.0.0 says. It is written
//! once, and what is signed is what is sent.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::WebhookTarget;
use super::turns::WebhookKey;
use crate::ports::crypto::{CryptoFailure, Digester};
use crate::ports::delivery::WebhookRequest;
use crate::secret::Secret;
use crate::tenancy::{RealmId, TenantId};

/// What a secret starts with, so that whoever finds one knows what it is.
pub(super) const SECRET_PREFIX: &str = "whsec_";
/// What it stands for, once its prefix is off and its base64 read.
pub(super) const KEY_BYTES: usize = 32;

const CONTENT_TYPE: &str = "application/cloudevents+json; charset=utf-8";
const USER_AGENT: &str = "saffui";

/// What is read of an envelope: its payload is copied, and the rest of it stays
/// in the deployment.
#[derive(Deserialize)]
struct ReadEnvelope {
    id: String,
    kind: String,
    ts: String,
    #[serde(rename = "payload")]
    _payload: IgnoredAny,
}

/// A `CloudEvent` but for its data, its members in the order they are sent in.
/// A rank is on 64 bits and an integer of a `CloudEvent` on 32: it is text.
#[derive(Serialize)]
struct CloudEventHead<'a> {
    specversion: &'static str,
    id: &'a str,
    source: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    time: &'a str,
    datacontenttype: &'static str,
    chainseq: String,
}

/// Why nothing is sent of an event or of a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    #[error("an event of the chain cannot be read by this node")]
    Event,
    #[error("the target of a webhook cannot be read by this node")]
    Target,
    #[error("the signature of a webhook cannot be made")]
    Signature,
}

/// An event as it is sent, the same at each attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EventBody {
    /// The identifier of the event, which a receiver knows a duplicate by.
    id: String,
    body: Vec<u8>,
}

/// Finds the bytes of the payload of an envelope. After a comma, its name is
/// that of a member; where no other object was opened, that of the envelope.
fn find_payload(envelope: &str) -> Option<&str> {
    let (_, rest) = envelope
        .split_once(",\"payload\":")
        .filter(|(before, _)| before.rfind('{') == Some(0))?;
    let mut values = serde_json::Deserializer::from_str(rest).into_iter::<IgnoredAny>();
    values.next()?.ok()?;
    rest.get(..values.byte_offset())
}

/// Writes the event of rank `seq` of the chain of `issuer`. Its data is the
/// payload as the chain has it, to the byte.
pub(super) fn write_event(
    issuer: &str,
    seq: i64,
    envelope: &[u8],
) -> Result<EventBody, Unwritable> {
    let envelope = str::from_utf8(envelope).map_err(|_| Unwritable::Event)?;
    let read: ReadEnvelope = serde_json::from_str(envelope).map_err(|_| Unwritable::Event)?;
    let payload = find_payload(envelope).ok_or(Unwritable::Event)?;
    let head = CloudEventHead {
        specversion: "1.0",
        id: &read.id,
        source: issuer,
        kind: &read.kind,
        time: &read.ts,
        datacontenttype: "application/json",
        chainseq: seq.to_string(),
    };
    let mut body = serde_json::to_vec(&head).map_err(|_| Unwritable::Event)?;
    // Its closing brace: the data comes last.
    body.pop();
    body.extend_from_slice(b",\"data\":");
    body.extend_from_slice(payload.as_bytes());
    body.push(b'}');
    Ok(EventBody { id: read.id, body })
}

/// Reads the key a secret stands for: every byte that was drawn for it.
fn read_key(secret: &str) -> Option<Secret> {
    let written = secret.strip_prefix(SECRET_PREFIX)?;
    // A byte more than it holds: what is longer is told, and no buffer that
    // grows leaves a copy of it behind.
    let mut key = Zeroizing::new([0_u8; KEY_BYTES + 3]);
    let read = STANDARD.decode_slice(written, &mut key[..]).ok()?;
    (read == KEY_BYTES).then(|| Secret::new(key[..KEY_BYTES].to_vec()))
}

/// Signs what a webhook is sent: `v1` of Standard Webhooks, over the
/// identifier, the instant of the attempt and the body.
///
/// # Errors
///
/// Fails when the library cannot compute it.
pub fn sign_content(
    digester: &dyn Digester,
    key: &Secret,
    id: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<String, CryptoFailure> {
    let content = [id.as_bytes(), b".", timestamp.as_bytes(), b".", body].concat();
    let mut signature = "v1,".to_owned();
    STANDARD.encode_string(digester.hmac_sha256(key, &content)?, &mut signature);
    Ok(signature)
}

/// Writes the request of one attempt at `webhook`, made `now`.
pub(super) fn write_request(
    digester: &dyn Digester,
    webhook: WebhookKey,
    target: &WebhookTarget<'_>,
    event: &EventBody,
    now: OffsetDateTime,
) -> Result<WebhookRequest, Unwritable> {
    let key = read_key(target.secret).ok_or(Unwritable::Target)?;
    let timestamp = now.unix_timestamp().to_string();
    let signature = sign_content(digester, &key, &event.id, &timestamp, &event.body)
        .map_err(|_| Unwritable::Signature)?;
    Ok(WebhookRequest {
        url: Secret::new(target.url.as_bytes().to_vec()),
        headers: vec![
            ("content-type", CONTENT_TYPE.to_owned()),
            ("user-agent", USER_AGENT.to_owned()),
            ("webhook-id", event.id.clone()),
            ("webhook-timestamp", timestamp),
            ("webhook-signature", signature),
        ],
        body: event.body.clone(),
        tenant: TenantId::from_uuid(webhook.tenant),
        realm: RealmId::from_uuid(webhook.realm),
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    use super::{Unwritable, WebhookTarget, read_key, sign_content, write_event, write_request};
    use crate::audit::canonical::canonicalize;
    use crate::events::webhooks::turns::WebhookKey;
    use crate::ports::crypto::Digester;
    use crate::secret::Secret;
    use crate::tenancy::{RealmId, TenantId};
    use crate::testkit::digest::WeakDigester;

    const ISSUER: &str = "https://id.example.test/realms/acme";
    const ID: &str = "0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69";
    const SECRET: &str = "whsec_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    fn write_envelope(payload: &Value) -> Vec<u8> {
        canonicalize(&json!({
            "id": ID,
            "tenant_id": "00000000-0000-0000-0000-0000000000aa",
            "realm_id": "00000000-0000-0000-0000-0000000000bb",
            "kind": "person.created",
            "ts": "2026-01-01T12:00:00.123456Z",
            "payload": payload,
        }))
        .expect("an envelope")
    }

    #[test]
    fn an_event_is_a_structured_cloud_event_of_these_bytes_and_no_other() {
        let envelope = write_envelope(&json!({ "username": "ada", "person_id": "p" }));

        let event = write_event(ISSUER, 7, &envelope).expect("an event");

        let expected = concat!(
            r#"{"specversion":"1.0","id":"0198c2f4-7a3e-7c11-9b6e-2f1d3c4b5a69","#,
            r#""source":"https://id.example.test/realms/acme","type":"person.created","#,
            r#""time":"2026-01-01T12:00:00.123456Z","datacontenttype":"application/json","#,
            r#""chainseq":"7","data":{"person_id":"p","username":"ada"}}"#,
        );
        assert_eq!(String::from_utf8(event.body), Ok(expected.to_owned()));
        assert_eq!(event.id, ID);
    }

    /// A rank is written whole, and what says whose it is inside stays there.
    #[test]
    fn a_rank_past_32_bits_is_written_whole_and_neither_tenant_nor_realm_nor_hash_is() {
        let event = write_event(ISSUER, i64::MAX, &write_envelope(&json!({}))).expect("an event");

        let read: Value = serde_json::from_slice(&event.body).expect("JSON");
        assert_eq!(read["chainseq"], "9223372036854775807");
        let names: Vec<&str> = read
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        let mut expected = [
            "specversion",
            "id",
            "source",
            "type",
            "time",
            "datacontenttype",
            "chainseq",
            "data",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);
        let written = String::from_utf8(event.body).expect("text");
        for kept in ["tenant", "realm_id", "hash", "0000000000aa", "0000000000bb"] {
            assert!(!written.contains(kept), "{written}");
        }
    }

    /// Whatever the payload holds, its bytes are those the chain hashed.
    #[test]
    fn the_data_of_an_event_is_its_payload_to_the_byte() {
        for payload in [
            json!({}),
            json!(null),
            json!([1, -2, 9_007_199_254_740_991_i64, true, null, ""]),
            json!({ "b": 1, "a": { "d": [], "c": {} } }),
            json!({ "text": "\u{1}\t\r\n\"\\/\u{7f}\u{e9}\u{1f600}</script>" }),
            // Sorted as the canonical form sorts them, which is not by bytes.
            json!({ "\u{1f600}": 1, "\u{fb33}": 2, "a": 3, "\"": 4 }),
        ] {
            let canonical = canonicalize(&payload).expect("a canonical form");

            let event = write_event(ISSUER, 1, &write_envelope(&payload)).expect("an event");

            let written = [br#""chainseq":"1","data":"#, &canonical[..], b"}"].concat();
            assert!(event.body.ends_with(&written), "{payload}");
        }
    }

    /// None of it is written again: a number keeps its digits, and members
    /// their order.
    #[test]
    fn the_data_of_an_event_is_copied_and_not_read() {
        for payload in ["1.50", "1e999", r#"{"b":[ 1 ],"a":"\u0061"}"#] {
            let envelope = format!(r#"{{"id":"a","kind":"k","payload":{payload},"ts":"t"}}"#);

            let event = write_event(ISSUER, 1, envelope.as_bytes()).expect("an event");

            let written = format!(r#""chainseq":"1","data":{payload}}}"#);
            assert!(event.body.ends_with(written.as_bytes()), "{payload}");
        }
    }

    #[test]
    fn a_text_that_holds_the_name_of_the_payload_is_not_taken_for_it() {
        for text in ["payload", r#""payload":1"#, r#"a","payload":1,"b":""#] {
            let payload = json!({ "a": 1, "payload": text });
            let envelope = canonicalize(&json!({
                "a\"payload": 0, "id": text, "kind": text, "payload": payload, "ts": "t",
            }))
            .expect("an envelope");

            let event = write_event(ISSUER, 1, &envelope).expect("an event");

            let read: Value = serde_json::from_slice(&event.body).expect("JSON");
            assert_eq!((&read["id"], &read["type"]), (&json!(text), &json!(text)));
            assert_eq!(read["data"], payload);
        }
    }

    #[test]
    fn what_the_issuer_and_the_envelope_hold_is_escaped_as_text() {
        let envelope = canonicalize(&json!({
            "id": "a\"b", "kind": "k\\", "ts": "\n", "payload": 1,
        }))
        .expect("an envelope");

        let event = write_event("https://i\"/", 1, &envelope).expect("an event");

        let read: Value = serde_json::from_slice(&event.body).expect("JSON");
        assert_eq!(read["id"], "a\"b");
        assert_eq!(read["type"], "k\\");
        assert_eq!(read["time"], "\n");
        assert_eq!(read["source"], "https://i\"/");
        assert_eq!(read["data"], 1);
    }

    #[test]
    fn an_envelope_this_node_does_not_read_is_no_event() {
        for envelope in [
            &b""[..],
            b"not json",
            b"[]",
            br#"{"id":"a","kind":"k","ts":"t"}"#,
            br#"{"id":"a","kind":"k","payload":{}}"#,
            br#"{"id":1,"kind":"k","ts":"t","payload":{}}"#,
            br#"{"id":"a","kind":"k","payload" :{},"ts":"t"}"#,
            br#"{"id":"a","kind":"k","payload":1,"payload":2,"ts":"t"}"#,
            br#"{"a":{"b":0,"payload":1},"id":"a","kind":"k","payload":2,"ts":"t"}"#,
            b"{\"id\":\"a\",\"kind\":\"k\",\"payload\":\"\xff\",\"ts\":\"t\"}",
        ] {
            let written = write_event(ISSUER, 1, envelope);
            assert_eq!(written, Err(Unwritable::Event), "{envelope:?}");
        }
        let whole = write_envelope(&json!({ "a": [1, "b"] }));
        for end in 0..whole.len() {
            let written = write_event(ISSUER, 1, &whole[..end]);
            assert_eq!(written, Err(Unwritable::Event), "cut at {end}");
        }
    }

    fn write(secret: &str, now: i64) -> Result<Vec<(&'static str, String)>, Unwritable> {
        let event = write_event(ISSUER, 7, &write_envelope(&json!({}))).expect("an event");
        let target = WebhookTarget {
            url: "https://hooks.saffui.github.io/in?key=T0KEN",
            secret,
        };
        let now = OffsetDateTime::from_unix_timestamp(now).expect("an instant");
        let now = now + time::Duration::milliseconds(999);
        let id = |number| uuid::Uuid::from_u128(number);
        let webhook = WebhookKey {
            tenant: id(1),
            realm: id(2),
            webhook: id(3),
        };
        write_request(&WeakDigester, webhook, &target, &event, now).map(|request| {
            assert_eq!(request.body, event.body, "what is signed is what is sent");
            assert_eq!(request.url.expose(), target.url.as_bytes());
            let whose = (TenantId::from_uuid(id(1)), RealmId::from_uuid(id(2)));
            assert_eq!((request.tenant, request.realm), whose);
            request.headers
        })
    }

    #[test]
    fn a_request_carries_these_five_headers_and_is_signed_over_what_it_carries() {
        let key = Secret::new((1..=32).collect());
        let event = write_event(ISSUER, 7, &write_envelope(&json!({}))).expect("an event");
        let signed = |instant: &str| {
            let content = [format!("{ID}.{instant}.").as_bytes(), &event.body].concat();
            let tag = WeakDigester.hmac_sha256(&key, &content).expect("a tag");
            format!("v1,{}", STANDARD.encode(tag))
        };

        for (now, instant) in [(1_767_268_800, "1767268800"), (1, "1")] {
            let headers = write(SECRET, now).expect("a request");

            let expected = [
                (
                    "content-type",
                    "application/cloudevents+json; charset=utf-8",
                ),
                ("user-agent", "saffui"),
                ("webhook-id", ID),
                ("webhook-timestamp", instant),
                ("webhook-signature", &signed(instant)),
            ];
            let read: Vec<(&str, &str)> = headers
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            assert_eq!(read, expected);
        }
    }

    #[test]
    fn the_key_is_the_32_bytes_a_secret_stands_for_and_nothing_else_is_one() {
        let read = |secret: &str| read_key(secret).map(|key| key.expose().to_vec());
        assert_eq!(read(SECRET), Some((1..=32).collect()));
        for secret in [
            "",
            "whsec_",
            &SECRET["whsec_".len()..],
            &SECRET.replace("whsec_", "WHSEC_"),
            &format!("whsec_{SECRET}"),
            &SECRET[..SECRET.len() - 1],
            &format!("{SECRET} "),
            &format!("whsec_{}", STANDARD.encode([7; 31])),
            &format!("whsec_{}", STANDARD.encode([7; 33])),
            &format!("whsec_{}", STANDARD.encode([7; 36])),
            &format!("whsec_{}", STANDARD.encode([7; 64])),
            "whsec_----------------------------------------____",
        ] {
            assert_eq!(read(secret), None, "{secret}");
            assert_eq!(write(secret, 1), Err(Unwritable::Target), "{secret}");
        }
    }

    /// Two requests whose parts fall otherwise are not signed alike.
    #[test]
    fn what_is_signed_tells_its_three_parts_apart_by_a_dot() {
        let key = Secret::new(vec![7; 32]);
        let sign = |id: &str, instant: &str, body: &[u8]| {
            sign_content(&WeakDigester, &key, id, instant, body).expect("a signature")
        };
        let whole = WeakDigester.hmac_sha256(&key, b"a.1.b").expect("a tag");
        assert_eq!(
            sign("a", "1", b"b"),
            format!("v1,{}", STANDARD.encode(whole))
        );
        assert_ne!(sign("a", "1", b"b"), sign("a", "11", b"b"));
        assert_ne!(sign("a", "1", b"b"), sign("a", "1", b"bb"));
        assert_ne!(sign("a", "1", b"b"), sign("aa", "1", b"b"));
    }
}

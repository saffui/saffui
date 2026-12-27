//! A journey through the real binary: a session that ends reaches the receiver
//! of a signal stream, pushed over TLS as a token it checks with the keys the
//! realm publishes. One it refuses comes again, and one that is passed does
//! not. An event that says several things is pushed as so many tokens.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pgcore::migrate::EMBEDDED;
use saffui_core::ports::crypto::SignatureAlgorithm;
use serde_json::{Value, json};

use super::backchannel::sign_out;
use super::{
    ask_operator_token, prepare_realm_with_operator, set_up_authenticator, sign_in_for_tokens,
    verify_as_published,
};
use crate::support::jws::decode_part;
use crate::support::receiver::TakenRequest;
use crate::support::{database, node, read_json};
use crate::webhook_delivery::{Operator, Receiver};
use crate::webhooks::{list_written_forms, read_every_row};

pub(super) const AUDIENCE: &str = "https://signals.example.test";

/// Longer than a node rests between two looks.
const PATIENCE: Duration = Duration::from_secs(20);

/// Checks a push in the order `docs/admin-api.md` tells its receiver to, and
/// returns its claims with the one event they say.
pub(super) fn read_signal(node: &node::Node, request: &TakenRequest) -> (Value, String, Value) {
    let content_type = request.read_header("content-type");
    assert_eq!(content_type, "application/secevent+jwt");
    assert_eq!(request.read_header("accept"), "application/json");
    let (header, claims) = verify_as_published(node, &request.body, SignatureAlgorithm::Rs256);
    assert_eq!(header["typ"], "secevent+jwt");
    let issuer = format!("{}/realms/acme", node::PUBLIC_ORIGIN);
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["aud"], AUDIENCE);
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let signed = claims["iat"].as_u64().expect("an instant");
    let age = now.expect("a clock").as_secs().abs_diff(signed);
    assert!(age <= 300, "signed {age} seconds away");
    let events = claims["events"].as_object().expect("events");
    let (uri, event) = events.iter().next().expect("an event");
    let name = uri.rsplit('/').next().expect("a name").to_owned();
    let event = event.clone();
    (claims, name, event)
}

/// Signs `ada` in, then out, and tells what her identity token said.
fn end_a_session(node: &node::Node) -> Value {
    let (tokens, session) = sign_in_for_tokens(node);
    let identity = tokens["id_token"].as_str().expect("an identity token");
    sign_out(node, &session, identity);
    decode_part(identity.split('.').nth(1).expect("claims"))
}

#[test]
fn the_end_of_a_session_reaches_the_receiver_of_a_stream_until_it_takes_it_or_it_is_passed() {
    let database = database::create_database(EMBEDDED);
    let receiver = Receiver::start();
    let (node, operator) =
        prepare_realm_with_operator(&database, receiver.write_command(&database));
    let bearer = ask_operator_token(&node, &operator);
    let admin = Operator {
        node: &node,
        realm: "acme",
        token: bearer.trim_start_matches("Bearer ").to_owned(),
    };
    let url = receiver.write_url("/signals?key=T0KEN-of-the-query");
    let wanted = json!({ "url": url, "kinds": ["session.ended"], "audience": AUDIENCE });
    let opened = admin.ask("POST", "signal-streams", &wanted.to_string());
    assert_eq!(opened.status, 201, "{}", opened.body);
    let stream = read_json(&opened.body)["id"]
        .as_str()
        .expect("one")
        .to_owned();

    let first = receiver.take();
    assert_eq!(first.line, "POST /signals?key=T0KEN-of-the-query HTTP/1.1");
    let (claims, name, event) = read_signal(&node, &first);
    assert_eq!((name.as_str(), event), ("verification", json!({})));
    assert_eq!(
        claims["sub_id"],
        json!({ "format": "opaque", "id": stream })
    );

    // What a webhook opened beside it writes in the chain says nothing to it,
    // and stands before what is refused.
    admin.open(&receiver.write_url("/events"), &["role.created"]);
    receiver.answer(500);
    let ended = end_a_session(&node);
    let refused = receiver.take();
    receiver.answer(202);
    let (claims, name, event) = read_signal(&node, &refused);
    assert_eq!(name, "session-revoked");
    let subject = json!({
        "format": "complex",
        "user": { "format": "iss_sub", "iss": ended["iss"], "sub": ended["sub"] },
        "session": { "format": "opaque", "id": ended["sid"] },
    });
    assert_eq!(claims["sub_id"], subject);
    let (again, name, same) = read_signal(&node, &receiver.take());
    assert_eq!((name.as_str(), same), ("session-revoked", event));
    assert_eq!(again["jti"], claims["jti"], "the same signal");
    assert!(
        again["iat"].as_u64() > claims["iat"].as_u64(),
        "signed as it left"
    );

    receiver.answer(500);
    end_a_session(&node);
    let (passed, ..) = read_signal(&node, &receiver.take());
    assert_ne!(passed["jti"], claims["jti"], "of another session");
    admin.pass_failing(&stream, 0);
    receiver.answer(202);
    let updated = loop {
        let (claims, name, event) = read_signal(&node, &receiver.take());
        if name == "stream-updated" {
            break event;
        }
        // Its next attempt was due before the pass was asked.
        assert_eq!(claims["jti"], passed["jti"]);
    };
    assert_eq!(updated, json!({ "status": "enabled" }));
    receiver.take_nothing();

    let shown = admin.show();
    assert_eq!(shown["audience"], AUDIENCE);
    assert_eq!(
        shown["progress"]["reached_rank"],
        shown["progress"]["head_rank"]
    );
    let rows = read_every_row(&database);
    for kept in ["T0KEN-of-the-query", refused.body.as_str()] {
        assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
        for form in list_written_forms(kept.as_bytes()) {
            let row = rows.iter().find(|row| row.contains(&form));
            assert_eq!(row, None, "{kept}");
        }
    }
}

#[test]
fn a_factor_set_up_is_pushed_as_its_change_then_the_end_of_each_other_session() {
    let database = database::create_database(EMBEDDED);
    let receiver = Receiver::start();
    let (node, operator) =
        prepare_realm_with_operator(&database, receiver.write_command(&database));
    let bearer = ask_operator_token(&node, &operator);
    let admin = Operator {
        node: &node,
        realm: "acme",
        token: bearer.trim_start_matches("Bearer ").to_owned(),
    };
    let (url, kinds) = (receiver.write_url("/signals"), ["authenticator.enrolled"]);
    let wanted = json!({ "url": url, "kinds": kinds, "audience": AUDIENCE });
    let opened = admin.ask("POST", "signal-streams", &wanted.to_string());
    assert_eq!(opened.status, 201, "{}", opened.body);
    let (_, name, _) = read_signal(&node, &receiver.take());
    assert_eq!(name, "verification");
    let others = [(); 2].map(|()| {
        let (tokens, _) = sign_in_for_tokens(&node);
        let identity = tokens["id_token"].as_str().expect("an identity token");
        decode_part(identity.split('.').nth(1).expect("claims"))
    });

    set_up_authenticator(&node);

    let person = json!({ "format": "iss_sub", "iss": others[0]["iss"], "sub": others[0]["sub"] });
    let (changed, name, event) = read_signal(&node, &receiver.take());
    assert_eq!(name, "credential-change");
    assert_eq!(changed["sub_id"], person);
    assert_eq!(event["change_type"], "create");
    assert_eq!(event["credential_type"], "app");
    let mut ended = [(); 2].map(|()| {
        let (claims, name, event) = read_signal(&node, &receiver.take());
        assert_eq!(name, "session-revoked");
        assert_eq!(event["initiating_entity"], "policy");
        assert_eq!(claims["sub_id"]["user"], person);
        assert_eq!(claims["txn"], changed["txn"], "of one event");
        assert_ne!(claims["jti"], changed["jti"], "and each its own");
        claims["sub_id"]["session"]["id"].to_string()
    });
    ended.sort_unstable();
    let mut expected = others.map(|identity| identity["sid"].to_string());
    expected.sort_unstable();
    assert_eq!(ended, expected);
    receiver.take_nothing();
    let progress = &admin.show()["progress"];
    assert_eq!(progress["reached_rank"], progress["head_rank"]);
}

/// An administrator of `acme` over `node`, by the secret of `operator`.
fn administer<'a>(node: &'a node::Node, operator: &str) -> Operator<'a> {
    let bearer = ask_operator_token(node, operator);
    Operator {
        node,
        realm: "acme",
        token: bearer.trim_start_matches("Bearer ").to_owned(),
    }
}

/// How far the sending to the webhook `id` of `acme` went, as its realm shows
/// it.
fn show_webhook(admin: &Operator<'_>, id: &str) -> Value {
    let listed = admin.ask("GET", "webhooks", "");
    assert_eq!(listed.status, 200, "{}", listed.body);
    let items = read_json(&listed.body)["items"].clone();
    let items = items.as_array().expect("the channels of the realm");
    let shown = items
        .iter()
        .find(|item| item["id"] == json!(id))
        .expect("the webhook is still shown");
    shown["progress"].clone()
}

/// A journey through the real binary: a node told to serve no webhook goes on
/// opening and feeding the signal streams of a realm, sends nothing to its
/// webhooks, and leaves each of them where it was; a node that serves them
/// sends what waited.
#[test]
fn a_node_without_webhooks_still_sends_signals_and_sends_what_waited_once_it_serves_them() {
    let database = database::create_database(EMBEDDED);
    let receiver = Receiver::start();
    let (first, operator) =
        prepare_realm_with_operator(&database, receiver.write_command(&database));
    let webhook =
        administer(&first, &operator).open(&receiver.write_url("/events"), &["person.created"]);
    assert_eq!(first.stop().0, Some(0), "the node that opened it stopped");

    let mut command = receiver.write_command(&database);
    command.env("SAFFUI_FEATURES", "-webhooks");
    let node = node::Node::start(command, &database);
    let said = node.wait_for_journal_line(&["webhooks is off:"], PATIENCE);
    assert!(
        said.is_some_and(|line| line.contains("This node ")),
        "the node says what it no longer does"
    );
    let admin = administer(&node, &operator);
    let wanted = json!({ "url": receiver.write_url("/events"), "kinds": ["person.created"] });
    let refused = admin.ask("POST", "webhooks", &wanted.to_string());
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(
        read_json(&refused.body)["code"],
        json!("platform.feature_off")
    );

    // A stream of the same realm is opened and fed, and the event the webhook
    // asks for waits.
    let url = receiver.write_url("/signals");
    let wanted = json!({ "url": url, "kinds": ["session.ended"], "audience": AUDIENCE });
    let opened = admin.ask("POST", "signal-streams", &wanted.to_string());
    assert_eq!(opened.status, 201, "{}", opened.body);
    let (_, name, _) = read_signal(&node, &receiver.take());
    assert_eq!(name, "verification");
    let mut backlog = Vec::new();
    for name in ["grace", "hugo"] {
        let made = admin.ask("POST", "users", &json!({ "username": name }).to_string());
        assert_eq!(made.status, 201, "{}", made.body);
        backlog.push(read_json(&made.body)["id"].clone());
    }
    end_a_session(&node);
    let (_, name, _) = read_signal(&node, &receiver.take());
    assert_eq!(name, "session-revoked");
    receiver.take_nothing();

    let shown = show_webhook(&admin, &webhook.0);
    assert!(
        shown["reached_rank"].as_i64() < shown["head_rank"].as_i64(),
        "{shown}"
    );
    let bound = shown["head_rank"].clone();
    assert_eq!(node.stop().0, Some(0), "the node that sent to none stopped");

    // A node that serves them sends what waited, to the webhook alone.
    let last = node::Node::start(receiver.write_command(&database), &database);
    for person in backlog {
        let sent = receiver.take();
        assert!(sent.line.starts_with("POST /events "), "{}", sent.line);
        let event = read_json(&sent.body);
        assert_eq!(event["type"], "person.created", "{}", sent.body);
        assert_eq!(event["data"]["person_id"], person, "in order");
    }
    receiver.take_nothing();
    let shown = show_webhook(&administer(&last, &operator), &webhook.0);
    assert!(
        shown["reached_rank"].as_i64() >= bound.as_i64(),
        "{shown}: past everything that waited"
    );
}

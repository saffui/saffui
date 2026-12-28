//! Journeys through the real binary: what happens in a realm reaches the
//! webhooks that ask for it, over TLS, signed and in order, from whichever
//! node; what is not taken is tried again, what is refused for good stops, and
//! an administrator has it sent again.

use std::io::Read as _;
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crypto::adapters::soft_server::{Certified, SoftAuthority, Speech};
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{MAINTENANCE_ROLE, RELAY_ROLE};
use serde_json::{Value, json};

use crate::support::mail::PrivateFile;
use crate::support::receiver::{TakenRequest, answer_status, start_receiver};
use crate::support::{self, database, http, node, read_json};
use crate::webhooks::{
    bootstrap_realm, call, get_token_of, list_written_forms, read_every_row, run,
};

/// The longest rest of a node between two looks, and as long again.
const PATIENCE: Duration = Duration::from_secs(20);

/// The place of the status a receiver keeps answering, and 0 for none: it
/// then says nothing until it is told one.
type Answers = Arc<AtomicU16>;

/// A receiver of the loopback, an authority the nodes trust, and the settings
/// that lead a node to it.
pub(crate) struct Receiver {
    address: SocketAddr,
    requests: mpsc::Receiver<TakenRequest>,
    answers: Answers,
    roots: PrivateFile,
}

impl Receiver {
    pub(crate) fn start() -> Self {
        let authority = SoftAuthority::make("the authority of the deployment");
        let own = ["127.0.0.1".parse().expect("an address")];
        let server = authority.certify(&Certified::by_addresses(&own), Speech::Tls13);
        let answers = Answers::new(AtomicU16::new(204));
        let told = Arc::clone(&answers);
        let (taken, requests) = mpsc::channel();
        let (address, _) = start_receiver(server, move |request, stream| {
            // Read before the test holds the request: it may then ask for
            // another answer, which is for the next one.
            let mut status = told.load(Ordering::SeqCst);
            let _ = taken.send(request.clone());
            let asked = Instant::now();
            while status == 0 && asked.elapsed() < PATIENCE {
                std::thread::sleep(Duration::from_millis(10));
                status = told.load(Ordering::SeqCst);
            }
            answer_status(stream, status);
        });
        Self {
            address,
            requests,
            answers,
            roots: PrivateFile::write(&authority.write_pem()),
        }
    }

    pub(crate) fn answer(&self, status: u16) {
        self.answers.store(status, Ordering::SeqCst);
    }

    pub(crate) fn write_url(&self, rest: &str) -> String {
        format!("https://{}{rest}", self.address)
    }

    /// The command of a node that relays, and reaches this receiver.
    pub(crate) fn write_command(&self, database: &TestDatabase) -> Command {
        let mut command = support::saffui_command();
        command
            .env_remove("SAFFUI_RELAY")
            .env(
                "SAFFUI_RELAY_DATABASE_URL",
                database.connection_string(RELAY_ROLE),
            )
            .env("SAFFUI_EGRESS_PERMIT", "127.0.0.1/32")
            .env("SAFFUI_TRUST_ROOTS", self.roots.refer());
        command
    }

    fn start_node(&self, database: &TestDatabase) -> node::Node {
        node::Node::start(self.write_command(database), database)
    }

    pub(crate) fn take(&self) -> TakenRequest {
        self.requests.recv_timeout(PATIENCE).expect("a request")
    }

    /// What it is sent within a few seconds, when it is to be sent nothing.
    pub(crate) fn take_nothing(&self) {
        let taken = self.requests.recv_timeout(Duration::from_secs(3));
        assert!(taken.is_err(), "{taken:?}");
    }
}

/// An administrator of a realm, and the node they ask.
pub(crate) struct Operator<'a> {
    pub(crate) node: &'a node::Node,
    pub(crate) realm: &'static str,
    pub(crate) token: String,
}

impl<'a> Operator<'a> {
    fn sign_in(node: &'a node::Node, realm: &'static str, secret: &str) -> Self {
        Self {
            node,
            realm,
            token: get_token_of(node, realm, secret),
        }
    }

    pub(crate) fn ask(&self, method: &str, path: &str, body: &str) -> http::Answer {
        let path = format!("/admin/v1/realms/{}/{path}", self.realm);
        call(self.node, method, &path, &self.token, body)
    }

    /// Opens a webhook, and returns its identifier and its secret.
    pub(crate) fn open(&self, url: &str, kinds: &[&str]) -> (String, String) {
        let wanted = json!({ "url": url, "kinds": kinds });
        let opened = self.ask("POST", "webhooks", &wanted.to_string());
        assert_eq!(opened.status, 201, "{}", opened.body);
        let opened = read_json(&opened.body);
        let read = |member: &str| opened[member].as_str().expect("text").to_owned();
        (read("id"), read("secret"))
    }

    fn make_person(&self, name: &str) {
        let made = self.ask("POST", "users", &json!({ "username": name }).to_string());
        assert_eq!(made.status, 201, "{}", made.body);
    }

    /// What the list shows of the first webhook of the realm.
    pub(crate) fn show(&self) -> Value {
        let listed = self.ask("GET", "webhooks", "");
        assert_eq!(listed.status, 200, "{}", listed.body);
        read_json(&listed.body)["items"][0].clone()
    }

    /// Waits until the list shows of it what is waited for.
    fn wait_until_shown(&self, is_so: impl Fn(&Value) -> bool) -> Value {
        let started = Instant::now();
        loop {
            let shown = self.show();
            if is_so(&shown) {
                return shown;
            }
            assert!(started.elapsed() < PATIENCE, "{shown}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn enable(&self, id: &str) {
        let enabled = self.ask("POST", &format!("webhooks/{id}/enable"), "");
        assert_eq!(enabled.status, 204, "{}", enabled.body);
    }

    fn replay(&self, id: &str, after: i64) -> http::Answer {
        let wanted = json!({ "after": after }).to_string();
        self.ask("POST", &format!("webhooks/{id}/replay"), &wanted)
    }

    /// Passes the rank the list comes to show as failing past `after`.
    pub(crate) fn pass_failing(&self, id: &str, after: i64) -> i64 {
        let read = |shown: &Value| shown["progress"]["failing_rank"].as_i64();
        let shown = self.wait_until_shown(|shown| read(shown) > Some(after));
        let rank = read(&shown).expect("a rank");
        let wanted = json!({ "rank": rank }).to_string();
        let passed = self.ask("POST", &format!("webhooks/{id}/pass"), &wanted);
        assert_eq!(passed.status, 204, "{}", passed.body);
        rank
    }
}

/// SHA-256 (FIPS 180-4), by another hand than the one that signs.
fn digest(message: &[u8]) -> [u8; 32] {
    // The first 32 bits of the fractional parts of the cube roots, and of the
    // square roots, of the first primes.
    let is_prime = |number: &u32| (2..*number).all(|factor| !number.is_multiple_of(factor));
    let primes: Vec<u32> = (2..).filter(is_prime).take(64).collect();
    let fraction = |root: f64| {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a fraction of 32 bits, as the standard writes it"
        )]
        let word = (root.fract() * 4_294_967_296.0) as u32;
        word
    };
    let round: Vec<u32> = primes
        .iter()
        .map(|prime| fraction(f64::from(*prime).cbrt()))
        .collect();
    let mut state: Vec<u32> = primes[..8]
        .iter()
        .map(|prime| fraction(f64::from(*prime).sqrt()))
        .collect();
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend((message.len() as u64 * 8).to_be_bytes());
    for block in padded.chunks(64) {
        let mut words: Vec<u32> = block
            .chunks(4)
            .map(|word| u32::from_be_bytes(word.try_into().expect("a word")))
            .collect();
        for at in 16..64 {
            let (near, far) = (words[at - 2], words[at - 15]);
            let mixed_near = near.rotate_right(17) ^ near.rotate_right(19) ^ (near >> 10);
            let mixed_far = far.rotate_right(7) ^ far.rotate_right(18) ^ (far >> 3);
            let sum = words[at - 16]
                .wrapping_add(mixed_far)
                .wrapping_add(words[at - 7])
                .wrapping_add(mixed_near);
            words.push(sum);
        }
        let mut turned = state.clone();
        for at in 0..64 {
            let (first, fifth) = (turned[0], turned[4]);
            let chosen = (fifth & turned[5]) ^ (!fifth & turned[6]);
            let mixed = fifth.rotate_right(6) ^ fifth.rotate_right(11) ^ fifth.rotate_right(25);
            let step = turned[7]
                .wrapping_add(mixed)
                .wrapping_add(chosen)
                .wrapping_add(round[at])
                .wrapping_add(words[at]);
            let most = (first & turned[1]) ^ (first & turned[2]) ^ (turned[1] & turned[2]);
            let spread = first.rotate_right(2) ^ first.rotate_right(13) ^ first.rotate_right(22);
            turned.rotate_right(1);
            turned[4] = turned[4].wrapping_add(step);
            turned[0] = step.wrapping_add(spread).wrapping_add(most);
        }
        for (word, turned) in state.iter_mut().zip(turned) {
            *word = word.wrapping_add(turned);
        }
    }
    let mut digested = [0; 32];
    for (place, word) in digested.chunks_mut(4).zip(state) {
        place.copy_from_slice(&word.to_be_bytes());
    }
    digested
}

/// HMAC-SHA256 (RFC 2104) under a key no longer than a block.
fn sign(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = key.to_vec();
    block.resize(64, 0);
    let padded = |pad: u8| -> Vec<u8> { block.iter().map(|byte| byte ^ pad).collect() };
    let inner = digest(&[&padded(0x36)[..], message].concat());
    digest(&[&padded(0x5c)[..], &inner].concat())
}

#[test]
fn the_verifier_of_these_journeys_answers_published_vectors() {
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    // FIPS 180-2, appendix B.1, and RFC 4231, test case 2.
    assert_eq!(
        hex(&digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sign(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

/// Verifies a request as `docs/admin-api.md` tells its receiver to, and
/// returns what it says.
fn verify(request: &TakenRequest, secret: &str) -> Value {
    let key = STANDARD.decode(secret.strip_prefix("whsec_").expect("its prefix"));
    let (id, timestamp) = (
        request.read_header("webhook-id"),
        request.read_header("webhook-timestamp"),
    );
    let content = format!("{id}.{timestamp}.{}", request.body);
    let signature = sign(&key.expect("base64"), content.as_bytes());
    assert_eq!(
        request.read_header("webhook-signature"),
        format!("v1,{}", STANDARD.encode(signature))
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock");
    let sent_at: u64 = timestamp.parse().expect("seconds");
    assert!(now.as_secs().abs_diff(sent_at) <= 60, "{timestamp}");
    let event = read_json(&request.body);
    assert_eq!(event["id"], id);
    event
}

/// What a receiver is sent of an event, beside `data`.
fn name_members(value: &Value) -> Vec<&str> {
    let members = value.as_object().expect("an object");
    members.keys().map(String::as_str).collect()
}

/// The chain of a realm, as it is kept: the rank and the envelope of each.
fn read_chain(database: &TestDatabase, realm: &str) -> Vec<(i64, Value)> {
    run(async {
        let rows = database
            .plan(MAINTENANCE_ROLE)
            .connect_directly()
            .await
            .expect("a connection")
            .query(
                "SELECT seq, convert_from(envelope, 'UTF8') FROM audit_events
                 WHERE realm_id::text = $1 ORDER BY seq",
                &[&realm],
            )
            .await
            .expect("the chain");
        rows.iter()
            .map(|row| (row.get(0), read_json(row.get(1))))
            .collect()
    })
}

/// What a hand changes of every delivery, under the role of the relay.
fn change_deliveries(database: &TestDatabase, set: &str) {
    run(async {
        database
            .plan(RELAY_ROLE)
            .connect_directly()
            .await
            .expect("a connection")
            .batch_execute(&format!("UPDATE webhook_deliveries SET {set}"))
            .await
            .expect("a change");
    });
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn what_happens_in_a_realm_reaches_its_webhook_signed_once_in_order_and_no_neighbor_does() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let globex = bootstrap_realm(&database, "globex");
    let receiver = Receiver::start();
    // Without a mail relay: webhooks are sent to all the same.
    let nodes = [
        receiver.start_node(&database),
        receiver.start_node(&database),
    ];
    let here = Operator::sign_in(&nodes[0], "acme", &acme.secret);
    let there = Operator::sign_in(&nodes[1], "globex", &globex.secret);
    let wanted = ["person.created", "role.created", "webhook.created"];
    here.make_person("before");
    let url = receiver.write_url("/acme/T0KEN-of-the-path?key=T0KEN-of-the-query");
    let (_, secret) = here.open(&url, &wanted);
    let (_, their_secret) = there.open(&receiver.write_url("/globex"), &wanted);

    // More than one claim sends, of two kinds, beside one it did not ask for.
    for number in 0..12 {
        here.make_person(&format!("ada-{number}"));
        if number == 5 {
            let role = json!({ "name": "reader" }).to_string();
            assert_eq!(here.ask("POST", "roles", &role).status, 201);
            let group = json!({ "name": "readers" }).to_string();
            assert_eq!(here.ask("POST", "groups", &group).status, 201);
        }
    }
    there.make_person("grace");

    let mut ours = Vec::new();
    let mut theirs = Vec::new();
    while ours.len() < 13 || theirs.is_empty() {
        let taken = receiver.take();
        if taken.line == "POST /globex HTTP/1.1" {
            theirs.push(taken);
        } else {
            assert_eq!(
                taken.line,
                "POST /acme/T0KEN-of-the-path?key=T0KEN-of-the-query HTTP/1.1"
            );
            ours.push(taken);
        }
    }
    receiver.take_nothing();
    assert_eq!((ours.len(), theirs.len()), (13, 1), "each of them once");

    // What the chain says of each, from what followed the webhook on.
    let chain = read_chain(&database, &acme.realm);
    let opened_at = chain
        .iter()
        .find(|(_, event)| event["kind"] == "webhook.created")
        .map(|(seq, _)| *seq)
        .expect("its own creation");
    let sent: Vec<_> = chain
        .iter()
        .filter(|(seq, event)| *seq > opened_at && wanted.iter().any(|kind| event["kind"] == *kind))
        .collect();
    assert_eq!(sent.len(), 13);
    for (request, (seq, kept)) in ours.iter().zip(sent) {
        let mut headers: Vec<&str> = request.headers.iter().map(|(name, _)| &**name).collect();
        headers.sort_unstable();
        assert_eq!(
            headers,
            [
                "connection",
                "content-length",
                "content-type",
                "host",
                "user-agent",
                "webhook-id",
                "webhook-signature",
                "webhook-timestamp"
            ]
        );
        assert_eq!(request.read_header("user-agent"), "saffui");
        assert_eq!(
            request.read_header("content-type"),
            "application/cloudevents+json; charset=utf-8"
        );
        let event = verify(request, &secret);
        assert_eq!(
            event,
            json!({
                "specversion": "1.0",
                "id": kept["id"],
                "source": format!("{}/realms/acme", node::PUBLIC_ORIGIN),
                "type": kept["kind"],
                "time": kept["ts"],
                "datacontenttype": "application/json",
                "chainseq": seq.to_string(),
                "data": kept["payload"],
            })
        );
    }
    let event = verify(&theirs[0], &their_secret);
    assert_eq!(
        event["source"],
        format!("{}/realms/globex", node::PUBLIC_ORIGIN)
    );
    assert_eq!(event["type"], "person.created");
    assert_eq!(
        name_members(&event),
        [
            "chainseq",
            "data",
            "datacontenttype",
            "id",
            "source",
            "specversion",
            "time",
            "type"
        ]
    );
    let shown = here.wait_until_shown(|shown| shown["last_status"] == 204);
    assert_eq!(
        (&shown["enabled"], &shown["failures"]),
        (&json!(true), &json!(0))
    );

    // Neither the URL nor the secret is in clear, in the database or the
    // journals, whatever was sent.
    let drawn = secret.strip_prefix("whsec_").expect("its prefix");
    let octets = STANDARD.decode(drawn).expect("base64");
    let rows = read_every_row(&database);
    for hidden in [
        url.as_bytes(),
        b"T0KEN-of-the-path",
        b"T0KEN-of-the-query",
        secret.as_bytes(),
        drawn.as_bytes(),
        &octets,
    ] {
        for form in list_written_forms(hidden) {
            let lower = form.to_ascii_lowercase();
            let shown = rows
                .iter()
                .find(|row| row.to_ascii_lowercase().contains(&lower));
            assert_eq!(shown, None, "{form}");
            for node in &nodes {
                assert_eq!(node.count_journal_lines(&[&form]), 0, "{form}");
            }
        }
    }
    // Said when the round ends, by whichever sent.
    let said = nodes.iter().any(|node| {
        let parts = ["INFO", "webhook round done", "sent="];
        let round = Duration::from_secs(8);
        node.wait_for_journal_line(&parts, round).is_some()
    });
    assert!(said, "what was sent is said");
}

/// An event is sent until it is taken: again by the node that failed, under
/// the same identifier and the same body, at another instant.
#[test]
fn an_event_that_was_not_taken_is_sent_again_and_none_goes_before_it() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    let (_, secret) = here.open(&receiver.write_url("/"), &["person.created"]);
    receiver.answer(503);

    here.make_person("ada");
    let first = receiver.take();
    let shown = here.wait_until_shown(|shown| shown["failures"] == 1);
    assert_eq!(shown["last_status"], 503, "{shown}");
    assert_eq!(shown["enabled"], true);
    assert!(shown["next_attempt_at"].is_string(), "{shown}");
    receiver.answer(200);
    here.make_person("bob");

    let (again, next) = (receiver.take(), receiver.take());
    for header in ["webhook-id", "content-type"] {
        assert_eq!(again.read_header(header), first.read_header(header));
    }
    assert_eq!(again.body, first.body);
    let seconds = |request: &TakenRequest| -> u64 {
        let written = request.read_header("webhook-timestamp");
        written.parse().expect("seconds")
    };
    let waited = seconds(&again) - seconds(&first);
    assert!((4..=20).contains(&waited), "{waited} seconds");
    assert_ne!(
        again.read_header("webhook-signature"),
        first.read_header("webhook-signature")
    );
    let events = [&first, &next].map(|request| verify(request, &secret));
    verify(&again, &secret);
    assert_ne!(events[0]["id"], events[1]["id"]);
    let shown = here.wait_until_shown(|shown| shown["failures"] == 0);
    assert!(shown.get("next_attempt_at").is_none(), "{shown}");
    receiver.take_nothing();
}

/// A node that dies in a call leaves what it claimed to another, once the
/// claim runs out: sent twice, under one identifier, and lost to nobody.
#[test]
fn a_node_killed_in_a_call_leaves_its_event_to_another() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let dying = receiver.start_node(&database);
    let here = Operator::sign_in(&dying, "acme", &acme.secret);
    let (_, secret) = here.open(&receiver.write_url("/"), &["person.created"]);
    receiver.answer(0);
    here.make_person("ada");
    here.make_person("bob");
    let first = receiver.take();

    drop(dying);
    let node = receiver.start_node(&database);
    receiver.answer(204);

    // Held for the time of a call and a minute, whoever comes.
    receiver.take_nothing();
    change_deliveries(&database, "claimed_until = now()");
    let (again, next) = (receiver.take(), receiver.take());
    assert_eq!(again.body, first.body);
    assert_eq!(
        again.read_header("webhook-id"),
        first.read_header("webhook-id")
    );
    verify(&again, &secret);
    let rank = |request: &TakenRequest| -> i64 {
        let written = verify(request, &secret)["chainseq"].clone();
        written
            .as_str()
            .and_then(|it| it.parse().ok())
            .expect("a rank")
    };
    assert!(rank(&next) > rank(&again));
    receiver.take_nothing();
    drop(node);
}

/// A node asked to stop lets the call at hand end, and settles it: what
/// follows is the next node's, and what was taken is not sent again.
#[test]
fn a_node_told_to_stop_settles_the_call_at_hand_and_makes_no_other() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    let (_, secret) = here.open(&receiver.write_url("/"), &["person.created"]);
    receiver.answer(0);
    here.make_person("ada");
    here.make_person("bob");
    let first = verify(&receiver.take(), &secret);

    node.ask_to_stop();
    std::thread::sleep(Duration::from_millis(500));
    receiver.answer(204);
    let (code, _) = node.stop();

    assert_eq!(code, Some(0));
    receiver.take_nothing();
    let node = receiver.start_node(&database);
    let second = verify(&receiver.take(), &secret);
    assert_ne!(second["id"], first["id"], "what was taken is settled");
    receiver.take_nothing();
    drop(node);
}

#[test]
fn a_webhook_that_is_gone_or_dead_is_stopped_and_one_that_is_enabled_is_sent_all_that_came() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    let (id, secret) = here.open(
        &receiver.write_url("/T0KEN"),
        &["person.created", "webhook.enabled"],
    );
    receiver.answer(410);
    here.make_person("ada");
    let mut first = receiver.take();

    for (reason, status) in [("gone", 410), ("failures", 500)] {
        let shown = here.wait_until_shown(|shown| shown["enabled"] == false);
        assert_eq!(shown["disabled_because"], reason, "{shown}");
        assert_eq!(shown["last_status"], status);
        assert!(shown.get("next_attempt_at").is_none(), "{shown}");
        let said = node.wait_for_journal_line(
            &[
                "WARN",
                "a webhook is stopped",
                &format!("reason=\"{reason}\""),
                &id,
            ],
            PATIENCE,
        );
        let said = said.unwrap_or_else(|| panic!("{reason}: it is said"));
        assert!(said.contains(&acme.realm), "{said}");
        assert!(!said.contains("127.0.0.1"), "nor where it led: {said}");

        here.make_person(&format!("while-{reason}"));
        receiver.take_nothing();
        receiver.answer(204);
        here.enable(&id);
        // The one it was stopped at, what came since, and that it was enabled.
        let mut came = vec![receiver.take(), receiver.take(), receiver.take()];
        assert_eq!(came[0].body, first.body, "the same event");
        let kinds: Vec<Value> = came
            .iter()
            .map(|request| verify(request, &secret)["type"].clone())
            .collect();
        let expected = ["person.created", "person.created", "webhook.enabled"];
        assert_eq!(kinds, expected);
        let told = verify(&came.remove(2), &secret)["data"].clone();
        assert_eq!(
            told,
            json!({
                "actor": { "client_id": "operator" },
                "host": receiver.address.to_string(),
                "webhook_id": id,
            })
        );
        let shown = here.wait_until_shown(|shown| shown["last_status"] == 204);
        assert_eq!(
            (&shown["enabled"], &shown["failures"]),
            (&json!(true), &json!(0))
        );
        // Nothing holds it: nothing is written, and nothing more is sent.
        here.enable(&id);
        receiver.take_nothing();

        // Nine attempts in a row failed, as a hand writes it: this is the tenth.
        if reason == "gone" {
            receiver.answer(500);
            change_deliveries(&database, "failures = 9");
            here.make_person("grace");
            first = receiver.take();
        }
    }
    assert_eq!(node.count_journal_lines(&["T0KEN"]), 0);
    let verified = here.ask("GET", "audit/verification", "");
    assert_eq!(
        read_json(&verified.body)["intact"],
        true,
        "{}",
        verified.body
    );
}

/// What a receiver lost is sent again from a rank, each event as it was the
/// first time, and the replay is said after them; what happened before the
/// webhook is never sent.
#[test]
fn a_webhook_replayed_is_sent_again_what_came_after_the_rank_as_it_was_and_never_before() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    here.make_person("before");
    let kinds = ["person.created", "webhook.replayed"];
    let (id, secret) = here.open(&receiver.write_url("/T0KEN"), &kinds);
    here.make_person("ada");
    here.make_person("bob");
    let first = [receiver.take(), receiver.take()];
    let reached = |shown: &Value| {
        let progress = &shown["progress"];
        progress["reached_rank"] == progress["head_rank"] && progress["resume_asked"] == false
    };
    let sent = here.wait_until_shown(reached)["progress"].clone();
    let chain = read_chain(&database, &acme.realm);
    let opened = chain
        .iter()
        .find(|(_, event)| event["kind"] == "webhook.created");
    let start = opened.map(|(rank, _)| *rank).expect("its creation");
    assert_eq!(sent["start_rank"], start, "{sent}");
    assert!(sent["stepped_at"].is_string(), "{sent}");

    let refused = here.replay(&id, start - 1);
    assert_eq!(refused.status, 400, "{}", refused.body);
    let code = read_json(&refused.body)["code"].clone();
    assert_eq!(code, "realm.webhook_replay_invalid");
    receiver.take_nothing();
    let replayed = here.replay(&id, start);
    assert_eq!(replayed.status, 204, "{}", replayed.body);

    let again = [receiver.take(), receiver.take()];
    for (first, again) in first.iter().zip(&again) {
        assert_eq!(again.body, first.body, "as it was");
        let id = |request: &TakenRequest| request.read_header("webhook-id").to_owned();
        assert_eq!(id(again), id(first));
        verify(again, &secret);
    }
    let said = verify(&receiver.take(), &secret);
    assert_eq!(said["type"], "webhook.replayed");
    assert_eq!(
        said["data"],
        json!({
            "actor": { "client_id": "operator" },
            "after": start,
            "host": receiver.address.to_string(),
            "webhook_id": id,
        })
    );
    receiver.take_nothing();
    let again = here.wait_until_shown(reached)["progress"].clone();
    assert_ne!(again["stepped_at"], sent["stepped_at"], "{again}");
    assert_eq!(node.count_journal_lines(&["T0KEN"]), 0);
}

/// What a receiver always refuses is let go one event at a time, and what
/// follows is sent at once: refused as well, the event that says so is as far
/// from the end of the chain as the first was.
#[test]
fn an_event_a_receiver_always_refuses_is_passed_alone_and_the_next_is_sent_at_once() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    let kinds = ["person.created", "webhook.passed"];
    let (id, secret) = here.open(&receiver.write_url("/T0KEN"), &kinds);
    receiver.answer(422);
    here.make_person("ada");
    let refused = verify(&receiver.take(), &secret);

    let ada = here.pass_failing(&id, 0);
    assert_eq!(refused["chainseq"], ada.to_string());
    let said = verify(&receiver.take(), &secret);
    assert_eq!(said["type"], "webhook.passed");
    assert_eq!(
        said["data"],
        json!({
            "actor": { "client_id": "operator" },
            "host": receiver.address.to_string(),
            "rank": ada,
            "webhook_id": id,
        })
    );
    let passed = here.pass_failing(&id, ada);
    assert_eq!(said["chainseq"], passed.to_string());
    let next = receiver.take();
    assert_eq!(verify(&next, &secret)["data"]["rank"], passed);

    receiver.answer(204);
    here.enable(&id);
    assert_eq!(receiver.take().body, next.body, "neither of the two passed");
    receiver.take_nothing();
    let sent = here.wait_until_shown(|shown| shown["last_status"] == 204);
    assert_eq!(sent["progress"].get("failing_rank"), None, "{sent}");
    assert_eq!(sent["progress"]["pass_asked"], false, "{sent}");
    assert_eq!(node.count_journal_lines(&["T0KEN"]), 0);
}

/// Where a webhook leads is judged each time: one that was opened while a
/// range was is sent nothing once it is closed, and the list tells no more of
/// it than of a receiver that is mute.
#[test]
fn a_node_that_closed_a_range_calls_nobody_there_and_shows_no_reason() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let opening = receiver.start_node(&database);
    let here = Operator::sign_in(&opening, "acme", &acme.secret);
    here.open(&receiver.write_url("/"), &["person.created"]);
    drop(opening);

    let mut command = receiver.write_command(&database);
    command.env_remove("SAFFUI_EGRESS_PERMIT");
    let node = node::Node::start(command, &database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    here.make_person("ada");

    let shown = here.wait_until_shown(|shown| shown["failures"] == 1);
    assert!(shown.get("last_status").is_none(), "{shown}");
    assert!(!shown.to_string().contains("refused"), "{shown}");
    let said = node.wait_for_journal_line(
        &[
            "WARN",
            "a webhook did not take an event",
            "it leads where this deployment does not call",
        ],
        PATIENCE,
    );
    let said = said.expect("the node says why");
    assert!(!said.contains("127.0.0.1"), "{said}");
    receiver.take_nothing();
}

/// The authorities a deployment adds vouch for the range it opened: a node
/// that was given none trusts nobody there.
#[test]
fn a_node_given_no_authority_of_the_deployment_tells_its_receiver_nothing() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let mut command = receiver.write_command(&database);
    command.env_remove("SAFFUI_TRUST_ROOTS");
    let node = node::Node::start(command, &database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    here.open(&receiver.write_url("/"), &["person.created"]);

    here.make_person("ada");

    let shown = here.wait_until_shown(|shown| shown["failures"] == 1);
    assert!(shown.get("last_status").is_none(), "{shown}");
    let said = node.wait_for_journal_line(
        &[
            "WARN",
            "a webhook did not take an event",
            "no authority this node trusts",
        ],
        PATIENCE,
    );
    assert!(said.is_some(), "the node says why");
    receiver.take_nothing();
}

/// As a device on the way that drops so long a first message would have it.
#[test]
fn a_cut_link_is_said_in_one_line_that_adds_the_hybrid_exchange_it_offered() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("https://{}/", listener.local_addr().expect("an address"));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let _ = stream.expect("a connection").read(&mut [0; 4096]);
        }
    });
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    let (webhook, _) = here.open(&url, &["person.created"]);

    here.make_person("ada");

    here.wait_until_shown(|shown| shown["failures"] == 1);
    let failed = "a webhook did not take an event";
    let said = node.wait_for_journal_line(&["WARN", failed], PATIENCE);
    let said = said.expect("the node says why");
    let offered = if support::offers_hybrid() {
        ", after a hybrid key exchange was offered (hybrid-links)"
    } else {
        ""
    };
    let line = format!(
        "WARN saffui_core::events::webhooks::deliver: {failed} realm={} webhook={webhook} cause=it is not reached: unexpected end of file{offered}",
        acme.realm
    );
    assert_eq!(said.split_once(' ').expect("a time").1.trim(), line);
    assert_eq!(node.count_journal_lines(&[failed]), 1);
}

#[test]
fn a_node_that_does_not_relay_says_so_and_sends_nothing_to_webhooks() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let mut command = receiver.write_command(&database);
    command.env("SAFFUI_RELAY", "off");
    let off = node::Node::start(command, &database);
    assert!(
        off.wait_for_journal_line(
            &["WARN", "SAFFUI_RELAY is off", "nothing to webhooks"],
            PATIENCE
        )
        .is_some()
    );
    let here = Operator::sign_in(&off, "acme", &acme.secret);
    let (_, secret) = here.open(&receiver.write_url("/"), &["person.created"]);
    here.make_person("ada");
    receiver.take_nothing();
    receiver.take_nothing();

    // What waits goes as soon as a node relays.
    let relaying = receiver.start_node(&database);

    let event = verify(&receiver.take(), &secret);
    assert_eq!(event["type"], "person.created");
    drop(relaying);
}

/// What was claimed of a webhook deleted in the call is settled by nobody:
/// the node says that another took it, or that it was deleted.
#[test]
fn a_webhook_deleted_while_it_is_called_is_said_lost_with_both_causes() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let here = Operator::sign_in(&node, "acme", &acme.secret);
    let (id, _) = here.open(&receiver.write_url("/"), &["person.created"]);
    receiver.answer(0);
    here.make_person("ada");
    receiver.take();

    let deleted = here.ask("DELETE", &format!("webhooks/{id}"), "");
    assert_eq!(deleted.status, 204, "{}", deleted.body);
    receiver.answer(204);

    let parts = ["WARN", "taken by another node, or the webhook deleted", &id];
    let said = node.wait_for_journal_line(&parts, PATIENCE);
    assert!(said.is_some(), "the claim lost is said");
    receiver.take_nothing();
}

/// The names of the realms, in the order of their keys: the order a node
/// goes round them in.
fn read_realm_order(database: &TestDatabase) -> Vec<String> {
    run(async {
        let rows = database
            .plan(RELAY_ROLE)
            .connect_directly()
            .await
            .expect("a connection")
            .query("SELECT name FROM realms ORDER BY tenant_id, realm_id", &[])
            .await
            .expect("the realms");
        rows.iter().map(|row| row.get(0)).collect()
    })
}

/// A realm whose look keeps failing, a row of it holding an instant past what
/// a node reads, keeps no realm after it waiting: the node says which, and
/// sends to the next.
#[test]
fn a_realm_that_cannot_be_looked_at_is_said_and_keeps_none_after_it_waiting() {
    let database = database::create_database(EMBEDDED);
    let acme = bootstrap_realm(&database, "acme");
    let globex = bootstrap_realm(&database, "globex");
    let order = read_realm_order(&database);
    let ((first, unread), (second, sent)) = if order[0] == "acme" {
        (("acme", acme), ("globex", globex))
    } else {
        (("globex", globex), ("acme", acme))
    };
    let receiver = Receiver::start();
    let node = receiver.start_node(&database);
    let there = Operator::sign_in(&node, first, &unread.secret);
    there.open(&receiver.write_url("/"), &["role.granted"]);
    // As a hand writes it: the first day of the year 10000.
    let realm = &unread.realm;
    change_deliveries(
        &database,
        &format!("due_at = '10000-01-01 00:00:00+00' WHERE realm_id = '{realm}'"),
    );
    there.make_person("ada");
    let here = Operator::sign_in(&node, second, &sent.secret);
    here.open(&receiver.write_url("/"), &["person.created"]);
    here.make_person("bob");

    let taken = receiver.take();

    let body = read_json(&taken.body);
    let source = format!("{}/realms/{second}", node::PUBLIC_ORIGIN);
    assert_eq!(body["source"], source.as_str(), "{body}");
    let parts = ["ERROR", "could not be looked at", &unread.realm];
    let said = node.wait_for_journal_line(&parts, PATIENCE);
    assert!(said.is_some(), "the realm that keeps failing is said");
}

//! The audit chain as whoever keeps a copy of it reads it: its signed head
//! and its events, on Postgres, while others write, and after a hand in the
//! database.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::audit::EventKind;
use saffui_core::audit::append::record_event;
use saffui_core::audit::verify::{ChainVerdict, verify_chain};
use saffui_core::chronicle::head::sign_audit_head;
use saffui_core::chronicle::page::list_events;
use saffui_core::ports::crypto::{Digester, HeadAlgorithm, SignatureAlgorithm, Signer};
use saffui_core::testkit::contract::chronicle::{
    check_event_pages_contract, check_that_an_envelope_that_is_not_text_is_refused,
};
use serde_json::{Value, json};

use crate::audit::append_event;
use crate::support::jws::decode_part;
use crate::support::product::{connect_as, create_realm, scope_statement, wire_on_postgres};
use crate::support::{self, database, http, node, read_json};
use crate::webhooks::{Bootstrapped, OWNER, bootstrap_realm, call, get_token_of, run};

const AUDIT: &str = "/admin/v1/realms/acme/audit";

#[tokio::test]
async fn postgres_passes_the_contract_of_event_pages() {
    let (app, database) = wire_on_postgres().await;
    let scope = check_event_pages_contract(&app).await;

    // What the table generates from an envelope refuses one that is not text.
    connect_as(&database, OWNER)
        .await
        .batch_execute(&format!(
            "BEGIN; {};
             ALTER TABLE audit_events ALTER COLUMN event_id DROP EXPRESSION,
                 ALTER COLUMN kind DROP EXPRESSION, ALTER COLUMN occurred_at DROP EXPRESSION;
             UPDATE audit_events SET envelope = set_byte(envelope, 0, 255) WHERE seq = 2;
             COMMIT;",
            scope_statement(scope)
        ))
        .await
        .expect("a hand in the database");

    check_that_an_envelope_that_is_not_text_is_refused(&app, scope, 2).await;
}

/// The rank and the hash a head says.
fn read_position(token: &str) -> (i64, String) {
    let claims = decode_part(token.split('.').nth(1).expect("claims"));
    let hash = claims["hash"].as_str().expect("a hash").to_owned();
    (claims["seq"].as_i64().expect("a rank"), hash)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_and_pages_read_while_events_are_written_say_what_was_kept() {
    const WRITERS: usize = 4;
    const EVENTS_EACH: usize = 25;
    let (app, _database) = wire_on_postgres().await;
    let scope = create_realm(&app, "busy").await;

    let mut writers = Vec::new();
    for writer in 0..WRITERS {
        let app = app.clone();
        writers.push(tokio::spawn(async move {
            for event in 0..EVENTS_EACH {
                append_event(&app, scope, json!({ "writer": writer, "event": event })).await;
            }
        }));
    }
    let (mut heads, mut copied) = (Vec::new(), Vec::new());
    let mut all_written = false;
    loop {
        heads.push(sign_audit_head(&app, scope).await.expect("a head"));
        let after = copied.last().map(|(seq, _)| *seq);
        let page = list_events(&app, scope, after, Some(7))
            .await
            .expect("a page");
        if page.is_empty() && all_written {
            break;
        }
        assert!(page.iter().all(|event| event.seq > after.unwrap_or(0)));
        copied.extend(
            page.iter()
                .map(|event| (event.seq, URL_SAFE_NO_PAD.encode(&event.hash))),
        );
        all_written = writers.iter().all(tokio::task::JoinHandle::is_finished);
    }
    for writer in writers {
        writer.await.expect("a writer that finished");
    }

    let ranks: Vec<i64> = copied.iter().map(|(seq, _)| *seq).collect();
    let events = i64::try_from(3 + WRITERS * EVENTS_EACH).expect("a count");
    assert_eq!(ranks, (1..=events).collect::<Vec<_>>(), "each event, once");
    assert_eq!(
        verify_chain(&app, scope).await,
        Ok(ChainVerdict::Intact { events })
    );
    let positions: BTreeSet<_> = heads
        .iter()
        .map(|head| read_position(&head.token))
        .collect();
    assert!(positions.len() > 1, "heads were signed while they wrote");
    for position in positions {
        assert!(copied.contains(&position), "{position:?} was never written");
    }
}

#[tokio::test]
async fn a_head_does_not_wait_for_an_event_that_is_not_committed_and_does_not_say_it() {
    let (app, _database) = wire_on_postgres().await;
    let scope = create_realm(&app, "held").await;
    // Holds the last rank of the chain until it commits.
    let mut writer = app.storage.begin(scope).await.expect("a unit of work");
    record_event(&app, writer.as_mut(), EventKind::RealmCreated, json!({}))
        .await
        .expect("an event");

    let signed = tokio::time::timeout(Duration::from_secs(2), sign_audit_head(&app, scope));
    let signed = signed
        .await
        .expect("no wait for the writer")
        .expect("a head");
    assert_eq!(read_position(&signed.token).0, 3);

    writer.commit().await.expect("a commit");
    let signed = sign_audit_head(&app, scope).await.expect("a head");
    assert_eq!(read_position(&signed.token).0, 4);
}

/// Runs `sql` on the realm, as the owner of the tables.
pub(crate) fn change_by_hand(database: &TestDatabase, made: &Bootstrapped, sql: &str) {
    run(async {
        connect_as(database, OWNER)
            .await
            .batch_execute(&format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{}', true),
                        set_config('saffui.realm', '{}', true);
                 {sql}; COMMIT;",
                made.tenant, made.realm
            ))
            .await
            .expect("a hand in the database");
    });
}

pub(crate) fn read_audit(node: &node::Node, token: &str, what: &str) -> http::Answer {
    call(node, "GET", &format!("{AUDIT}/{what}"), token, "")
}

#[test]
fn a_node_signs_no_head_its_last_event_contradicts_and_tells_its_journal_of_each() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_realm(&database, "acme");
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token_of(&node, "acme", &made.secret);

    // The head looks at the last event alone: a change before it is not seen.
    let alter = "UPDATE audit_events SET envelope = envelope || '\\x20'::bytea";
    change_by_hand(&database, &made, &format!("{alter} WHERE seq = 2"));
    assert_eq!(read_audit(&node, &token, "head").status, 200);
    let whole = read_audit(&node, &token, "verification");
    assert_eq!(read_json(&whole.body)["broken_at"], 2, "{}", whole.body);

    let last = "seq = (SELECT max(seq) FROM audit_events)";
    let point_head = |back: u8| {
        format!(
            "UPDATE audit_chain_heads SET (seq, hash) =
                 (SELECT seq, hash FROM audit_events ORDER BY seq DESC OFFSET {back} LIMIT 1)"
        )
    };
    // Nor is an event taken away with its head: the head is one of before, and
    // its rank tells whoever holds a later one.
    let sign = || {
        let signed = read_audit(&node, &token, "head");
        assert_eq!(signed.status, 200, "{}", signed.body);
        read_position(read_json(&signed.body)["head"].as_str().expect("a head")).0
    };
    let rank = sign();
    let take = format!("DELETE FROM audit_events WHERE {last}");
    change_by_hand(&database, &made, &format!("{take}; {}", point_head(0)));
    assert_eq!(sign(), rank - 1);

    let mend = "UPDATE audit_events SET envelope =
         substring(envelope FROM 1 FOR octet_length(envelope) - 1)";
    let tampers = [
        (
            "its last event altered",
            format!("{alter} WHERE {last}"),
            Some(format!("{mend} WHERE {last}")),
        ),
        (
            "another hash in its head",
            "UPDATE audit_chain_heads SET hash = sha256(hash)".to_owned(),
            Some(point_head(0)),
        ),
        ("its head a rank back", point_head(1), Some(point_head(0))),
        ("its last event removed", take, None),
        (
            "the rank of an event removed, and the hash of the next, in its head",
            "DELETE FROM audit_events WHERE seq = (SELECT max(seq) - 1 FROM audit_events);
             UPDATE audit_chain_heads SET (seq, hash) =
                 (SELECT seq - 1, hash FROM audit_events ORDER BY seq DESC LIMIT 1)"
                .to_owned(),
            None,
        ),
    ];
    let refusals = tampers.len();
    for (what, change, undo) in tampers {
        change_by_hand(&database, &made, &change);
        let refused = read_audit(&node, &token, "head");
        assert_eq!(refused.status, 409, "{what}: {}", refused.body);
        assert_eq!(
            read_json(&refused.body)["code"],
            "realm.audit_chain_broken",
            "{what}"
        );
        if let Some(undo) = undo {
            change_by_hand(&database, &made, &undo);
            assert_eq!(read_audit(&node, &token, "head").status, 200, "{what}");
        }
    }

    let count = || {
        node.count_journal_lines(&[
            "ERROR",
            "realm.audit_chain_broken",
            &made.tenant,
            &made.realm,
        ])
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while count() < refusals && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(count(), refusals, "one line of the journal for each");
}

fn read_rank(event: &Value) -> i64 {
    event["seq"].as_i64().expect("a rank")
}

/// Reads the pages of the chain from its first event, `max` events each,
/// until one is empty.
pub(crate) fn copy_events(node: &node::Node, token: &str, max: u32) -> Vec<Value> {
    let mut copied: Vec<Value> = Vec::new();
    loop {
        let after = copied.last().map_or(0, read_rank);
        let page = read_audit(node, token, &format!("events?after={after}&max={max}"));
        assert_eq!(page.status, 200, "{}", page.body);
        let items = read_json(&page.body)["items"].take();
        let Value::Array(items) = items else {
            panic!("no list: {}", page.body)
        };
        if items.is_empty() {
            return copied;
        }
        assert!(read_rank(&items[0]) > after, "a page goes forward");
        copied.extend(items);
    }
}

#[test]
fn a_head_is_signed_twice_where_it_is_served_once_an_administrator_made_the_key() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_realm(&database, "acme");
    let mut serving = support::saffui_command();
    serving.env("SAFFUI_FEATURES", "+double-signed-heads");
    let node = node::Node::start(serving, &database);
    let token = get_token_of(&node, "acme", &made.secret);
    let keys = "/admin/v1/realms/acme/keys";
    let made = call(&node, "POST", keys, &token, r#"{"alg":"ML-DSA-87"}"#);
    let signer = JoseSigner::new(open_provider().expect("a provider"));
    let lacking = ["WARN", "does not carry ML-DSA-87"];
    let Some(heads) = signer.heads() else {
        let said = node.wait_for_journal_line(&lacking, Duration::from_secs(10));
        assert!(said.is_some(), "the node says why");
        assert_eq!(made.status, 400, "the library carries none");
        return;
    };
    assert_eq!(made.status, 201, "{}", made.body);
    assert_eq!(node.count_journal_lines(&lacking), 0);

    let told = read_audit(&node, &token, "head?pq=1");
    assert_eq!(told.status, 200, "{}", told.body);
    let told = read_json(&told.body);
    assert_eq!(told["pq_key"], read_json(&made.body)["public_jwk"]);
    let read = |member: &str| told[member].as_str().expect("a head");
    let claims = |member| read(member).split('.').nth(1).expect("claims");
    assert_eq!(claims("head"), claims("pq_head"));
    let named = decode_part(claims("head"));
    assert_eq!(named["pq_kid"], told["pq_key"]["kid"]);
    let (second, signature) = read("pq_head").rsplit_once('.').expect("three parts");
    let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    let algorithm = HeadAlgorithm::MlDsa87;
    let verified = heads.verify(algorithm, &told["pq_key"], second.as_bytes(), &signature);
    assert_eq!(verified, Ok(true));
    let published = http::get(node.data, "/realms/acme/oauth2/jwks").expect("an answer");
    assert!(!published.body.contains("ML-DSA"), "{}", published.body);
}

#[test]
fn a_copy_of_the_chain_holds_link_by_link_up_to_a_head_the_published_key_verifies() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_realm(&database, "acme");
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token_of(&node, "acme", &made.secret);
    let source = "// Tr\u{e9}sorerie \"\u{1f511}\" \\ 1\ndefinition user {}";
    let schema = json!({ "source": source }).to_string();
    let path = "/admin/v1/realms/acme/relations/schema";
    let written = call(&node, "PUT", path, &token, &schema);
    assert_eq!(written.status, 200, "{}", written.body);

    let answered = read_audit(&node, &token, "head");
    assert_eq!(answered.status, 200, "{}", answered.body);
    let answered = read_json(&answered.body);
    let copied = copy_events(&node, &token, 2);

    // As whoever holds the copy does, with what the realm publishes and no
    // code that wrote the chain: the head first.
    let jws = answered["head"].as_str().expect("a head");
    let (signed, signature) = jws.rsplit_once('.').expect("three parts");
    let (header, claims) = signed.split_once('.').expect("three parts");
    let (header, claims) = (decode_part(header), decode_part(claims));
    let published = http::get(node.data, "/realms/acme/oauth2/jwks").expect("an answer");
    let published = read_json(&published.body);
    let mut keys = published["keys"].as_array().expect("keys").iter();
    let key = keys.find(|key| key["kid"] == header["kid"]);
    assert_eq!(key, Some(&answered["key"]), "the key the realm publishes");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "audit-head+jwt");
    let provider = open_provider().expect("a provider");
    let verified = JoseSigner::new(std::sync::Arc::clone(&provider)).verify(
        SignatureAlgorithm::Es256,
        &answered["key"],
        signed.as_bytes(),
        &URL_SAFE_NO_PAD.decode(signature).expect("base64url"),
    );
    assert_eq!(verified, Ok(true));

    // Then each link, from the first.
    let digester = ProviderDigester::new(provider);
    let mut previous = [0; 32];
    for (event, rank) in copied.iter().zip(1_u64..) {
        assert_eq!(event["seq"], rank);
        let envelope = event["envelope"].as_str().expect("a text");
        let linked = [&previous[..], &rank.to_be_bytes(), envelope.as_bytes()].concat();
        previous = digester.sha256(&linked);
        assert_eq!(event["hash"], URL_SAFE_NO_PAD.encode(previous), "{rank}");
        let named = read_json(envelope);
        assert_eq!(named["tenant_id"], made.tenant);
        assert_eq!(named["realm_id"], made.realm);
    }
    let last = copied.last().expect("an event");
    let told = read_json(last["envelope"].as_str().expect("a text"));
    assert_eq!(
        told["payload"]["source"], source,
        "the event says all of it"
    );
    let position = |of: &Value| (of["seq"].clone(), of["hash"].clone());
    assert_eq!(
        position(&claims),
        position(last),
        "the head is the last copied"
    );
    assert_eq!(claims["tenant_id"], made.tenant);
    assert_eq!(claims["realm_id"], made.realm);
}

//! Journeys through the real binary: an administrator opens a webhook, lists
//! it and closes it, and the chain says so; what it was opened with is in
//! clear neither in the database nor in the journal; and the operator says
//! which ranges a webhook may lead to beside the public addresses.

use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};
use saffui_core::ports::crypto::SealPlace;
use saffui_core::secret::Secret;
use saffui_core::tenancy::resolve::resolve_realm;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::relay::refuse_to_serve;
use crate::support::http::read_header;
use crate::support::product::wire_app;
use crate::support::{self, database, http, node, read_json};

const PATIENCE: Duration = Duration::from_secs(10);
pub(crate) const OWNER: &str = "saffui_owner";
const WEBHOOKS: &str = "/admin/v1/realms/acme/webhooks";
const URL: &str = "https://Hooks.saffui.github.io:8443/in/T0KEN-of-the-path?key=T0KEN-of-the-query";

/// What `bootstrap` tells of a realm and its administrator `operator`.
pub(crate) struct Bootstrapped {
    pub(crate) tenant: String,
    pub(crate) realm: String,
    /// The key that signs the heads of its audit chain.
    pub(crate) kid: String,
    pub(crate) secret: String,
}

fn bootstrap_with_administrator(database: &TestDatabase) -> Bootstrapped {
    bootstrap_realm(database, "acme")
}

pub(crate) fn bootstrap_realm(database: &TestDatabase, realm: &str) -> Bootstrapped {
    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", realm])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    let told = String::from_utf8(created.stdout).expect("text");
    assert_eq!(created.status.code(), Some(0), "{told}");
    let read = |what: &str| {
        told.lines()
            .find_map(|line| line.strip_prefix(what))
            .expect("told once")
            .to_owned()
    };
    Bootstrapped {
        tenant: read("tenant "),
        realm: read("realm "),
        kid: read("kid "),
        secret: read("client_secret "),
    }
}

fn get_token(node: &node::Node, secret: &str) -> String {
    get_token_of(node, "acme", secret)
}

pub(crate) fn get_token_of(node: &node::Node, realm: &str, secret: &str) -> String {
    let basic = format!("Basic {}", STANDARD.encode(format!("operator:{secret}")));
    let answer = http::send_request(
        node.data,
        "POST",
        &format!("/realms/{realm}/oauth2/token"),
        &[
            ("Authorization", &basic),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    assert_eq!(answer.status, 200, "{}", answer.body);
    read_json(&answer.body)["access_token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

pub(crate) fn call(
    node: &node::Node,
    method: &str,
    path: &str,
    token: &str,
    body: &str,
) -> http::Answer {
    let bearer = format!("Bearer {token}");
    let head = [
        ("Content-Type", "application/json"),
        ("Authorization", bearer.as_str()),
    ];
    http::send_request(node.data, method, path, &head, body).expect("an answer")
}

fn open(node: &node::Node, token: &str, url: &str) -> http::Answer {
    let wanted = json!({ "url": url, "kinds": ["person.created", "client.created"] });
    call(node, "POST", WEBHOOKS, token, &wanted.to_string())
}

/// What a refusal says of itself: its status and its code.
fn read_refusal(answer: &http::Answer) -> (u16, String) {
    assert!(!answer.body.contains("T0KEN"), "{}", answer.body);
    let code = read_json(&answer.body)["code"].clone();
    (answer.status, code.as_str().expect("a code").to_owned())
}

pub(crate) fn run<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(work)
}

/// Every row of every table of the product, each written as text, whatever
/// the realm it is of: the owner lifts row security for the time of the read.
pub(crate) fn read_every_row(database: &TestDatabase) -> Vec<String> {
    run(async {
        let mut owner = database
            .plan(OWNER)
            .connect_directly()
            .await
            .expect("a connection");
        let work = owner.transaction().await.expect("a transaction");
        let tables: Vec<String> = work
            .query(
                "SELECT relname::text FROM pg_class
                 WHERE relkind IN ('r', 'p') AND relnamespace = 'public'::regnamespace",
                &[],
            )
            .await
            .expect("the tables")
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert!(tables.len() > 30, "the scan reads nothing: {tables:?}");
        let mut rows = Vec::new();
        for table in tables {
            work.batch_execute(&format!("ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY"))
                .await
                .expect("row security lifted");
            let read = work
                .query(&format!("SELECT '{table} ' || t::text FROM {table} t"), &[])
                .await
                .expect("every column of every row");
            rows.extend(read.iter().map(|row| row.get::<_, String>(0)));
        }
        work.rollback().await.expect("row security put back");
        rows
    })
}

/// A text as a row or a line would hold it: as it is, or its bytes in
/// hexadecimal or in base64.
pub(crate) fn list_written_forms(written: &[u8]) -> Vec<String> {
    use std::fmt::Write as _;

    let mut forms = vec![written.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })];
    // At each of the three places of a group it may start at.
    for start in 0..3 {
        let group = &written[start..start + (written.len() - start) / 3 * 3];
        forms.push(STANDARD.encode(group));
    }
    forms.extend(std::str::from_utf8(written).map(str::to_owned));
    forms
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey, read from top to bottom"
)]
fn an_administrator_opens_lists_and_closes_a_webhook_whose_url_and_secret_are_in_clear_nowhere() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, &made.secret);

    let opened = open(&node, &token, URL);
    assert_eq!(opened.status, 201, "{}", opened.body);
    assert_eq!(read_header(&opened, "cache-control"), Some("no-store"));
    let opened = read_json(&opened.body);
    assert_eq!(opened["host"], "hooks.saffui.github.io:8443");
    assert_eq!(opened["created_by"], "operator");
    assert_eq!(opened["kinds"], json!(["client.created", "person.created"]));
    let secret = opened["secret"].as_str().expect("the secret").to_owned();
    let drawn = secret.strip_prefix("whsec_").expect("its prefix");
    let octets = STANDARD.decode(drawn).expect("base64");
    assert_eq!(octets.len(), 32);
    let id = opened["id"].as_str().expect("an identifier").to_owned();
    let another = read_json(&open(&node, &token, URL).body);
    assert_ne!(another["secret"], opened["secret"], "each its own");

    // Refused, and in no journal either.
    for (url, code) in [
        (
            "http://hooks.saffui.github.io/T0KEN",
            "realm.webhook_invalid",
        ),
        (
            "https://T0KEN@hooks.saffui.github.io/",
            "realm.webhook_invalid",
        ),
        (
            "https://169.254.169.254/T0KEN",
            "realm.webhook_address_refused",
        ),
        ("https://localhost/T0KEN", "realm.webhook_address_refused"),
    ] {
        let refused = read_refusal(&open(&node, &token, url));
        assert_eq!(refused, (400, code.to_owned()), "{url}");
    }
    let unknown = call(&node, "POST", WEBHOOKS, &token, r#"{"T0KEN": "T0KEN"}"#);
    assert_eq!(
        read_refusal(&unknown),
        (400, "platform.request_invalid".to_owned())
    );

    // In the database, the host in clear, and what else it was opened with sealed.
    let rows = read_every_row(&database);
    let kept: Vec<&String> = rows
        .iter()
        .filter(|row| row.starts_with("webhooks ") && row.contains(&id))
        .collect();
    let [kept] = kept[..] else {
        panic!("one row: {kept:?}");
    };
    assert!(kept.contains("hooks.saffui.github.io:8443"), "{kept}");
    let hidden = [
        URL.as_bytes(),
        b"T0KEN-of-the-path",
        b"T0KEN-of-the-query",
        secret.as_bytes(),
        drawn.as_bytes(),
        &octets,
    ];
    for hidden in hidden {
        for form in list_written_forms(hidden) {
            let shown = rows.iter().find(|row| {
                row.to_ascii_lowercase()
                    .contains(&form.to_ascii_lowercase())
            });
            assert_eq!(shown, None, "{form}");
        }
    }
    let app = wire_app(&database, &Secret::new(support::ROOT_KEY_BYTES.to_vec()));
    let row = Uuid::parse_str(&id).expect("an identifier");
    let (sealed, scope, key) = run(async {
        let (_name, scope) = resolve_realm(&app, "acme").await.expect("the realm");
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let key = work.read_data_key().await.expect("a read");
        let owner = database
            .plan(OWNER)
            .connect_directly()
            .await
            .expect("a connection");
        owner
            .batch_execute(&format!(
                "BEGIN; SELECT set_config('saffui.tenant', '{}', true),
                        set_config('saffui.realm', '{}', true)",
                made.tenant, made.realm
            ))
            .await
            .expect("a scoped transaction");
        let read = "SELECT sealed_target FROM webhooks WHERE webhook_id = $1";
        let sealed: Vec<u8> = owner.query_one(read, &[&row]).await.expect("it").get(0);
        (sealed, scope, key.expect("the data key of the realm"))
    });
    let place = SealPlace {
        tenant: scope.tenant().as_uuid(),
        realm: scope.realm().as_uuid(),
        purpose: "webhook-target",
        row,
    };
    let opened_target = app
        .sealer
        .open(&key, &place, &sealed)
        .expect("under the root key of the node, for its row");
    assert_eq!(
        read_json(std::str::from_utf8(opened_target.expose()).expect("text")),
        json!({ "url": URL, "secret": secret })
    );
    let elsewhere = SealPlace {
        row: Uuid::nil(),
        ..place
    };
    assert!(app.sealer.open(&key, &elsewhere, &sealed).is_err());

    // Listed without what is shown once, closed once, and said in the chain.
    let listed = call(&node, "GET", WEBHOOKS, &token, "");
    assert_eq!(listed.status, 200, "{}", listed.body);
    for hidden in ["T0KEN", drawn] {
        assert!(!listed.body.contains(hidden), "{}", listed.body);
    }
    let listed = read_json(&listed.body);
    assert_eq!(listed["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(listed["items"][0]["id"], id.as_str());
    let path = format!("{WEBHOOKS}/{id}");
    let closed = call(&node, "DELETE", &path, &token, "");
    assert_eq!(closed.status, 204, "{}", closed.body);
    let again = read_refusal(&call(&node, "DELETE", &path, &token, ""));
    assert_eq!(again, (404, "realm.webhook_not_found".to_owned()));
    let verified = call(
        &node,
        "GET",
        "/admin/v1/realms/acme/audit/verification",
        &token,
        "",
    );
    assert_eq!(
        read_json(&verified.body)["intact"],
        true,
        "{}",
        verified.body
    );
    let said: Vec<Value> = run(async {
        database
            .plan(MAINTENANCE_ROLE)
            .connect_directly()
            .await
            .expect("a connection")
            .query(
                "SELECT convert_from(envelope, 'UTF8') FROM audit_events
                 WHERE kind LIKE 'webhook.%' ORDER BY seq",
                &[],
            )
            .await
            .expect("the chain")
            .iter()
            .map(|row| read_json(row.get(0)))
            .collect()
    });
    let kinds: Vec<&Value> = said.iter().map(|event| &event["kind"]).collect();
    assert_eq!(
        kinds,
        ["webhook.created", "webhook.created", "webhook.deleted"]
    );
    assert_eq!(
        said[0]["payload"],
        json!({
            "actor": { "client_id": "operator" },
            "host": "hooks.saffui.github.io:8443",
            "kinds": ["client.created", "person.created"],
            "webhook_id": id,
        })
    );
    assert_eq!(
        said[2]["payload"],
        json!({
            "actor": { "client_id": "operator" },
            "host": "hooks.saffui.github.io:8443",
            "webhook_id": id,
        })
    );

    // Whatever a read left of them, the journal holds none.
    assert!(
        node.wait_for_journal_line(&["a JSON body could not be read"], PATIENCE)
            .is_some(),
        "what the node says of a body it does not read"
    );
    for hidden in hidden.into_iter().flat_map(list_written_forms) {
        assert_eq!(node.count_journal_lines(&[&hidden]), 0, "{hidden}");
    }
    assert_eq!(node.count_journal_lines(&["T0KEN"]), 0);
}

/// A capability that came after every client of a realm reaches one by the
/// operator of the deployment alone: no client hands out what none holds.
#[test]
fn the_operator_gives_an_administrator_made_before_webhooks_the_right_to_open_one() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);
    run(async {
        database
            .plan(OWNER)
            .connect_directly()
            .await
            .expect("a connection")
            .batch_execute(&format!(
                "BEGIN;
                 SELECT set_config('saffui.tenant', '{}', true),
                        set_config('saffui.realm', '{}', true);
                 UPDATE clients SET capabilities = array_remove(capabilities, 'egress:write');
                 COMMIT",
                made.tenant, made.realm
            ))
            .await
            .expect("an administrator as one was made before");
    });
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, &made.secret);
    let refused = read_refusal(&open(&node, &token, URL));
    assert_eq!(refused, (403, "auth.capability_missing".to_owned()));
    let handed_out = call(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        &token,
        &json!({ "client_id": "other", "capabilities": ["egress:write"] }).to_string(),
    );
    assert_eq!(
        read_refusal(&handed_out),
        (403, "auth.capability_missing".to_owned()),
        "nor does it hand out what it does not hold"
    );

    let granted = support::saffui_command()
        .args(["operator", "grant", "--realm", "acme"])
        .args(["--client", "operator", "--capability", "egress:write"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .env_remove("SAFFUI_ROOT_KEY")
        .output()
        .expect("the saffui binary starts");

    let told = String::from_utf8_lossy(&granted.stdout);
    assert_eq!(granted.status.code(), Some(0), "{told}");
    assert!(told.contains(",realm:write,egress:write\n"), "{told}");
    let opened = open(&node, &token, URL);
    assert_eq!(opened.status, 201, "{}", opened.body);
}

/// The command of a node whose webhooks may lead to `permit` too, and never
/// to `refuse`.
fn write_egress_command(permit: &str, refuse: &str) -> Command {
    let mut command = support::saffui_command();
    command.env("SAFFUI_EGRESS_PERMIT", permit);
    command.env("SAFFUI_EGRESS_REFUSE", refuse);
    command
}

/// What an administrator is answered who opens a webhook at `url`.
fn decide(node: &node::Node, token: &str, url: &str) -> (u16, String) {
    let answer = open(node, token, url);
    if answer.status == 201 {
        (201, String::new())
    } else {
        read_refusal(&answer)
    }
}

fn opened() -> (u16, String) {
    (201, String::new())
}

fn refused() -> (u16, String) {
    (400, "realm.webhook_address_refused".to_owned())
}

#[test]
fn a_webhook_leads_to_a_range_the_operator_opened_and_the_node_says_which_it_opened() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);

    let node = node::Node::start(write_egress_command("10.1.0.0/16, ::1", ""), &database);
    let said = node.wait_for_journal_line(&["WARN", "SAFFUI_EGRESS_PERMIT"], PATIENCE);
    let said = said.expect("what is opened is said");
    for told in [
        "opens 10.1.0.0/16, ::1/128 to",
        "the public addresses stay open",
        "names that lead inside are read",
    ] {
        assert!(said.contains(told), "{said}");
    }
    assert_eq!(node.count_journal_lines(&["SAFFUI_EGRESS_REFUSE"]), 0);
    let token = get_token(&node, &made.secret);
    for (url, expected) in [
        ("https://10.1.2.3/T0KEN", opened()),
        ("https://[::1]:8443/T0KEN", opened()),
        ("https://hooks.internal/T0KEN", opened()),
        ("https://8.8.8.8/T0KEN", opened()),
        ("https://10.2.0.1/T0KEN", refused()),
        ("https://127.0.0.1/T0KEN", refused()),
        ("https://[64:ff9b::10.1.2.3]/T0KEN", refused()),
        ("https://hooks.example/T0KEN", refused()),
        (
            "http://10.1.2.3/T0KEN",
            (400, "realm.webhook_invalid".to_owned()),
        ),
    ] {
        assert_eq!(decide(&node, &token, url), expected, "{url}");
    }
    drop(node);

    for told in [None, Some(""), Some(" , ")] {
        let mut command = support::saffui_command();
        if let Some(told) = told {
            command.env("SAFFUI_EGRESS_PERMIT", told);
            command.env("SAFFUI_EGRESS_REFUSE", told);
        }
        let node = node::Node::start(command, &database);
        // Said after what is opened: once it is there, that would be.
        assert!(
            node.wait_for_journal_line(&["SAFFUI_RETENTION is off"], PATIENCE)
                .is_some()
        );
        assert_eq!(node.count_journal_lines(&["SAFFUI_EGRESS"]), 0);
        for url in ["https://10.1.2.3/T0KEN", "https://hooks.internal/T0KEN"] {
            assert_eq!(decide(&node, &token, url), refused(), "{told:?}: {url}");
        }
    }
}

#[test]
fn a_webhook_leads_to_no_range_the_operator_closed_and_the_node_says_which_it_closed() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);

    let command = write_egress_command("8.8.0.0/16", "8.8.8.0/24, 2a00:1450::/32");
    let node = node::Node::start(command, &database);
    let said = node.wait_for_journal_line(&["WARN", "SAFFUI_EGRESS_REFUSE"], PATIENCE);
    let said = said.expect("what is closed is said");
    assert!(
        said.contains("closes 8.8.8.0/24, 2a00:1450::/32 to"),
        "{said}"
    );
    let token = get_token(&node, &made.secret);
    for (url, expected) in [
        ("https://8.8.8.8/T0KEN", refused()),
        ("https://[64:ff9b::8.8.8.8]/T0KEN", refused()),
        ("https://[2a00:1450::1]/T0KEN", refused()),
        ("https://8.8.4.4/T0KEN", opened()),
        ("https://[64:ff9b::8.8.4.4]/T0KEN", opened()),
        ("https://[2606:4700:4700::1111]/T0KEN", opened()),
        ("https://hooks.saffui.github.io/T0KEN", opened()),
    ] {
        assert_eq!(decide(&node, &token, url), expected, "{url}");
    }
}

#[test]
fn a_webhook_under_a_declared_gateway_leads_where_what_it_carries_may_and_the_node_says_so() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_with_administrator(&database);

    let mut command = support::saffui_command();
    command.env("SAFFUI_EGRESS_NAT64", "2a00:1450:122::/48");
    let node = node::Node::start(command, &database);
    let said = node.wait_for_journal_line(&["WARN", "SAFFUI_EGRESS_NAT64"], PATIENCE);
    let said = said.expect("what is declared is said");
    assert!(said.contains("gateways 2a00:1450:122::/48: an"), "{said}");
    let token = get_token(&node, &made.secret);
    for (url, expected) in [
        ("https://[2a00:1450:122:808:8:800::]/T0KEN", opened()),
        ("https://[2a00:1450:122:a01:2:300::]/T0KEN", refused()),
        // 8.8.8.8, bits 64 to 71 set, then its suffix: undeclared, both are public.
        ("https://[2a00:1450:122:808:108:800::]/T0KEN", refused()),
        ("https://[2a00:1450:122:808:8:801::]/T0KEN", refused()),
        ("https://[2a00:1450:123:a01:2:300::]/T0KEN", opened()),
    ] {
        assert_eq!(decide(&node, &token, url), expected, "{url}");
    }
    drop(node);

    for (written, said) in [
        (
            "64:ff9b::/64",
            "SAFFUI_EGRESS_NAT64: \"64:ff9b::/64\": it holds 64:ff9b::/96",
        ),
        (
            "2a00:1450::/32, 2a00:1450:122::/48",
            "SAFFUI_EGRESS_NAT64: \"2a00:1450:122::/48\" and 2a00:1450::/32: one holds",
        ),
        (
            "fe80::/64",
            "SAFFUI_EGRESS_NAT64: \"fe80::/64\": a prefix of gateways is in 2000::/3,",
        ),
    ] {
        let settings = [("SAFFUI_RELAY", "off"), ("SAFFUI_EGRESS_NAT64", written)];
        let (code, told) = refuse_to_serve(&database, &settings);
        assert_eq!(code, Some(2), "{written}: {told}");
        assert!(told.contains(said), "{written}: {told}");
        assert!(!told.contains("listening"), "{written}: {told}");
    }
}

#[test]
fn ranges_that_cannot_be_read_are_refused_with_code_2_by_the_setting_and_what_is_wrong() {
    let database = database::create_database(EMBEDDED);
    for (written, said) in [
        (
            "10.0.0.1/8",
            "SAFFUI_EGRESS_PERMIT: \"10.0.0.1/8\": the address has bits set past its prefix",
        ),
        (
            "10.0.0.0/8, 0.0.0.0/0",
            "SAFFUI_EGRESS_PERMIT: \"0.0.0.0/0\": a prefix shorter than 8 bits",
        ),
        (
            "::/0",
            "SAFFUI_EGRESS_PERMIT: \"::/0\": a prefix shorter than 8 bits",
        ),
        (
            "localhost",
            "SAFFUI_EGRESS_PERMIT: \"localhost\": expected an address",
        ),
        (
            "true",
            "SAFFUI_EGRESS_PERMIT: \"true\": expected an address",
        ),
        (
            "::ffff:10.0.0.0/104",
            "SAFFUI_EGRESS_PERMIT: \"::ffff:10.0.0.0/104\": expected an address",
        ),
        (
            "10.0.0.1 10.0.0.2",
            "SAFFUI_EGRESS_PERMIT: \"10.0.0.1 10.0.0.2\"",
        ),
        ("\u{1b}[31m", "SAFFUI_EGRESS_PERMIT: \"\\u{1b}[31m\""),
    ] {
        let (code, told) = refuse_to_serve(
            &database,
            &[("SAFFUI_RELAY", "off"), ("SAFFUI_EGRESS_PERMIT", written)],
        );
        assert_eq!(code, Some(2), "{written}: {told}");
        assert!(told.contains(said), "{written}: {told}");
        assert!(!told.contains("listening"), "{written}: {told}");
        assert!(!told.contains('\u{1b}'), "{told:?}");
    }
    let (code, told) = refuse_to_serve(
        &database,
        &[("SAFFUI_RELAY", "off"), ("SAFFUI_EGRESS_REFUSE", "::/0")],
    );
    assert_eq!(code, Some(2), "{told}");
    let said = "SAFFUI_EGRESS_REFUSE: \"::/0\": a prefix shorter than 8 bits";
    assert!(told.contains(said), "{told}");
    assert!(!told.contains("listening"), "{told}");
}

//! Journeys through the real binary: an operator administers its realm over
//! the network, by hand and with the command line, and nothing else does.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpListener;
use std::process::Output;
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::authz::relations::schema::SCHEMA_MAX_BYTES;
use serde_json::json;

use crate::support::{self, database, http, node, read_json};

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
const JSON: (&str, &str) = ("Content-Type", "application/json");

/// Creates the realm `acme` with an administrator `operator`, and returns its secret.
fn bootstrap_with_administrator(database: &TestDatabase) -> String {
    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    String::from_utf8(created.stdout)
        .expect("text")
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is printed once")
        .to_owned()
}

fn get_token(node: &node::Node, client_id: &str, secret: &str) -> String {
    let basic = format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")));
    let answer = http::send_request(
        node.data,
        "POST",
        "/realms/acme/oauth2/token",
        &[("Authorization", &basic), FORM],
        "grant_type=client_credentials",
    )
    .expect("an answer");
    assert_eq!(answer.status, 200, "{}", answer.body);
    read_json(&answer.body)["access_token"]
        .as_str()
        .expect("a token")
        .to_owned()
}

fn call(
    node: &node::Node,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> http::Answer {
    let bearer = token.map(|token| format!("Bearer {token}"));
    let mut head = vec![JSON];
    if let Some(bearer) = &bearer {
        head.push(("Authorization", bearer));
    }
    http::send_request(node.data, method, path, &head, body).expect("an answer")
}

#[test]
fn an_operator_administers_its_realm_and_a_client_it_created_does_not() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, "operator", &secret);

    let realm = call(&node, "GET", "/admin/v1/realms/acme", Some(&token), "");
    assert_eq!(realm.status, 200, "{}", realm.body);
    assert_eq!(
        read_json(&realm.body)["issuer"],
        "http://localhost:8080/realms/acme"
    );

    let wanted = json!({ "client_id": "billing", "scopes": ["invoices:read"] }).to_string();
    let created = call(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        Some(&token),
        &wanted,
    );
    assert_eq!(created.status, 201, "{}", created.body);
    let billing_secret = read_json(&created.body)["client_secret"]
        .as_str()
        .expect("the secret of the new client")
        .to_owned();

    // The new client is a client like any other: it gets tokens, and they open nothing here.
    let billing_token = get_token(&node, "billing", &billing_secret);
    let refused = call(
        &node,
        "GET",
        "/admin/v1/realms/acme",
        Some(&billing_token),
        "",
    );
    assert_eq!(refused.status, 401);

    let listed = call(
        &node,
        "GET",
        "/admin/v1/realms/acme/clients?count=true",
        Some(&token),
        "",
    );
    let page = read_json(&listed.body);
    assert_eq!(page["total"], 2);
    assert_eq!(page["items"][0]["client_id"], "billing");

    let verdict = call(
        &node,
        "GET",
        "/admin/v1/realms/acme/audit/verification",
        Some(&token),
        "",
    );
    let report = read_json(&verdict.body);
    assert_eq!(report["intact"], true, "{}", verdict.body);
    // Realm, its two keys, operator, its token, the client it created, that
    // client's token.
    assert_eq!(report["events"], 7);
}

#[test]
fn an_operator_reads_a_list_in_the_order_it_asks_and_one_that_grows_page_after_page() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, "operator", &secret);
    let read_items = |answer: &http::Answer| -> Vec<serde_json::Value> {
        assert_eq!(answer.status, 200, "{}", answer.body);
        read_json(&answer.body)["items"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| panic!("items: {}", answer.body))
    };

    for client_id in ["zeta", "alpha"] {
        let wanted = json!({ "client_id": client_id }).to_string();
        let created = call(
            &node,
            "POST",
            "/admin/v1/realms/acme/clients",
            Some(&token),
            &wanted,
        );
        assert_eq!(created.status, 201, "{}", created.body);
    }
    let sorted = call(
        &node,
        "GET",
        "/admin/v1/realms/acme/clients?sort=client_id:desc",
        Some(&token),
        "",
    );
    let named: Vec<serde_json::Value> = read_items(&sorted)
        .iter()
        .map(|client| client["client_id"].clone())
        .collect();
    assert_eq!(named, [json!("zeta"), json!("operator"), json!("alpha")]);

    let schema = json!({
        "source": "definition user {}\ndefinition document {\n  relation reader: user\n}"
    })
    .to_string();
    let written = call(
        &node,
        "PUT",
        "/admin/v1/realms/acme/relations/schema",
        Some(&token),
        &schema,
    );
    assert_eq!(written.status, 200, "{}", written.body);
    for reader in ["ada", "bob", "eve"] {
        let kept = call(
            &node,
            "PUT",
            &format!("/admin/v1/realms/acme/relations/document:q3/reader/user:{reader}"),
            Some(&token),
            "",
        );
        assert_eq!(kept.status, 204, "{}", kept.body);
    }
    let mut readers = Vec::new();
    for first in [0, 2] {
        let page = call(
            &node,
            "GET",
            &format!(
                "/admin/v1/realms/acme/relations/document:q3/reader?first={first}&max=2&count=true"
            ),
            Some(&token),
            "",
        );
        assert_eq!(read_json(&page.body)["total"], 3, "{}", page.body);
        readers.extend(read_items(&page));
    }
    assert_eq!(
        readers,
        [json!("user:ada"), json!("user:bob"), json!("user:eve")]
    );
    let refused = call(
        &node,
        "GET",
        "/admin/v1/realms/acme/relations/document:q3/reader?page=2",
        Some(&token),
        "",
    );
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(read_json(&refused.body)["code"], "platform.request_invalid");
}

/// A schema of as many types as its source holds, each named as short as a
/// type may be, is judged against the policies of the realm: refused while a
/// policy guards the last of them, written once none does.
#[test]
fn a_schema_of_every_type_its_bound_allows_is_judged_against_the_policies() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, "operator", &secret);
    let tails: Vec<char> = ('a'..='z').chain('0'..='9').chain(['_']).collect();
    let mut level: Vec<String> = ('a'..='z').map(String::from).collect();
    let mut names = level.clone();
    for _ in 0..2 {
        level = level
            .iter()
            .flat_map(|name| tails.iter().map(move |tail| format!("{name}{tail}")))
            .collect();
        names.extend(level.iter().cloned());
    }
    let (mut source, mut last) = (String::new(), String::new());
    for name in names {
        let definition = format!("definition {name}{{}}");
        if source.len() + definition.len() > SCHEMA_MAX_BYTES {
            break;
        }
        source.push_str(&definition);
        last = name;
    }

    let (roles, role) = ("/admin/v1/realms/acme/roles", json!({ "name": "approver" }));
    let role = call(&node, "POST", roles, Some(&token), &role.to_string());
    assert_eq!(role.status, 201, "{}", role.body);
    let guard = json!({
        "name": "guard",
        "resource_type": last,
        "action": "approve",
        "effect": "deny",
        "conditions": [{ "role": read_json(&role.body)["id"] }],
    });
    let policies = "/admin/v1/realms/acme/clients/operator/policies";
    let policy = call(&node, "POST", policies, Some(&token), &guard.to_string());
    assert_eq!(policy.status, 201, "{}", policy.body);
    let path = "/admin/v1/realms/acme/relations/schema";
    let schema = json!({ "source": source }).to_string();
    let refused = call(&node, "PUT", path, Some(&token), &schema);
    assert_eq!(refused.status, 409, "{}", refused.body);
    let code = read_json(&refused.body)["code"].clone();
    assert_eq!(code, "authz.resource_type_taken");
    let policy = read_json(&policy.body)["id"].as_str().map(str::to_owned);
    let policy = format!("{policies}/{}", policy.expect("an identifier"));
    let removed = call(&node, "DELETE", &policy, Some(&token), "");
    assert_eq!(removed.status, 204, "{}", removed.body);
    let written = call(&node, "PUT", path, Some(&token), &schema);
    assert_eq!(written.status, 200, "{}", written.body);
}

#[test]
fn a_refusal_over_the_network_is_a_problem_and_repeats_nothing_that_was_sent() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, "operator", &secret);
    let type_of = |code: &str| format!("{}{code}", api::PROBLEM_TYPE_BASE);

    let anonymous = call(&node, "GET", "/admin/v1/realms/acme", None, "");
    assert_eq!(anonymous.status, 401);
    assert_eq!(
        http::read_header(&anonymous, "content-type"),
        Some("application/problem+json"),
        "{}",
        anonymous.head
    );
    let problem = read_json(&anonymous.body);
    assert_eq!(problem["type"], type_of("auth.admin_authentication_failed"));
    assert_eq!(problem["status"], 401);

    // A value sent where a list is read: the parser repeats it in its text.
    let misplaced = "misplaced-value-7f3a9c";
    let mistaken = json!({ "client_id": "billing", "scopes": misplaced }).to_string();
    let refused = call(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        Some(&token),
        &mistaken,
    );
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(
        read_json(&refused.body)["type"],
        type_of("platform.request_invalid")
    );
    assert!(!refused.body.contains(misplaced), "{}", refused.body);
    let told = node
        .wait_for_journal_line(&["a JSON body could not be read"], Duration::from_secs(10))
        .expect("the journal says where the body stopped reading");
    assert!(
        told.contains("category=Data") && told.contains("line=1"),
        "{told}"
    );
    assert_eq!(
        node.wait_for_journal_line(&[misplaced], Duration::ZERO),
        None,
        "the journal repeats nothing that was sent"
    );
}

#[test]
fn an_unreadable_body_is_journaled_under_its_realm_and_route_for_an_administrator_alone() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token(&node, "operator", &secret);
    let unreadable = "a JSON body could not be read";

    // The Basic scheme is there, and not yet proven, when the body is read.
    let unproven = [("Authorization", "Basic eDp5"), JSON];
    for body in [r#"{"x":1}"#, "{"].repeat(10) {
        let answer = http::send_request(
            node.data,
            "POST",
            "/realms/acme/authz/decide",
            &unproven,
            body,
        )
        .expect("an answer");
        assert_eq!(answer.status, 400, "{}", answer.body);
        assert_eq!(read_json(&answer.body)["error"], "invalid_request");
    }
    let refused = call(
        &node,
        "POST",
        "/admin/v1/realms/acme/clients",
        Some(&token),
        r#"{"x":1}"#,
    );
    assert_eq!(refused.status, 400, "{}", refused.body);

    // Once the line of the last request is read, those of the requests before it are too.
    let told = node
        .wait_for_journal_line(&[unreadable, r#"realm="acme""#], Duration::from_secs(10))
        .expect("the journal names the realm of the administrator");
    for said in [
        r#"route="/admin/v1/realms/{realm}/clients""#,
        "category=Data",
    ] {
        assert!(told.contains(said), "{said} in {told}");
    }
    assert_eq!(
        node.count_journal_lines(&[unreadable]),
        1,
        "a caller nobody admitted wrote to the journal"
    );
}

#[test]
fn the_administration_plane_answers_nobody_without_a_token_and_is_not_on_the_operations_plane() {
    let database = database::create_database(EMBEDDED);
    bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);

    let anonymous = call(&node, "GET", "/admin/v1/realms/acme", None, "");
    assert_eq!(anonymous.status, 401);
    assert!(
        anonymous
            .head
            .to_lowercase()
            .contains("www-authenticate: bearer"),
        "{}",
        anonymous.head
    );

    let on_ops = http::get(node.ops, "/admin/v1/realms/acme").expect("an answer");
    assert_eq!(on_ops.status, 404);
}

#[test]
fn a_caller_past_the_pace_of_its_address_is_refused_with_429_and_the_journal_says_so() {
    let database = database::create_database(EMBEDDED);
    bootstrap_with_administrator(&database);
    let mut command = support::saffui_command();
    command
        .env("SAFFUI_ADMIN_ADDRESS_RATE", "1")
        .env("SAFFUI_ADMIN_ADDRESS_BURST", "1");
    let node = node::Node::start(command, &database);
    let issuer = format!("{}/realms/acme", node::PUBLIC_ORIGIN);
    let claims = URL_SAFE_NO_PAD.encode(json!({ "iss": issuer, "exp": i64::MAX }).to_string());
    let forged = format!("eyJhbGciOiJFUzI1NiJ9.{claims}.c2lnbmVk");

    let checked = call(&node, "GET", "/admin/v1/realms/acme", Some(&forged), "");
    assert_eq!(checked.status, 401, "{}", checked.body);
    let paced = call(&node, "GET", "/admin/v1/realms/acme", Some(&forged), "");
    assert_eq!(paced.status, 429, "{}", paced.body);
    assert_eq!(
        read_json(&paced.body)["code"],
        "auth.admin_requests_too_frequent"
    );
    let retry_after = http::read_header(&paced, "Retry-After").expect("a Retry-After");
    let seconds: u64 = retry_after.parse().expect("whole seconds");
    assert!(seconds >= 1, "{retry_after}");

    let told = node
        .wait_for_journal_line(
            &["the brake of the administration plane refused calls"],
            Duration::from_secs(10),
        )
        .expect("the journal says what the brake refused");
    for said in ["brake=Address", "count=1", "127.0.0.1"] {
        assert!(told.contains(said), "{said} in {told}");
    }
}

/// Creates the realm `globex` with a client `billing` that may not administer it.
fn bootstrap_without_administrator(database: &TestDatabase) -> String {
    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Globex", "--realm", "globex"])
        .args(["--client", "billing", "--scope", "invoices:read"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(created.status.code(), Some(0));
    String::from_utf8(created.stdout)
        .expect("text")
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is printed once")
        .to_owned()
}

/// Runs `saffui realm show` as `client_id`, its secret given by reference.
fn show_realm(server: &str, realm: &str, client_id: &str, secret: &str) -> Output {
    support::saffui_command()
        .args(["realm", "show", "--realm", realm, "--server", server])
        .env("SAFFUI_CLIENT_ID", client_id)
        .env("SAFFUI_CLIENT_SECRET", "env://SECRET_OF_THE_CLIENT")
        .env("SECRET_OF_THE_CLIENT", secret)
        .output()
        .expect("the saffui binary starts")
}

#[test]
fn an_operator_reads_its_realm_over_the_network_with_the_command_line() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);

    let shown = show_realm(
        &format!("http://{}", node.data),
        "acme",
        "operator",
        &secret,
    );

    let stdout = String::from_utf8_lossy(&shown.stdout);
    assert_eq!(
        shown.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    assert!(
        stdout.starts_with("name acme\nissuer http://localhost:8080/realms/acme\nenabled true\n"),
        "{stdout}"
    );
}

#[test]
fn a_refusal_of_the_node_is_told_in_the_exit_code() {
    let database = database::create_database(EMBEDDED);
    let secret = bootstrap_with_administrator(&database);
    let billing = bootstrap_without_administrator(&database);
    let node = node::Node::start(support::saffui_command(), &database);
    let server = format!("http://{}", node.data);

    let wrong_secret = show_realm(&server, "acme", "operator", "not-the-secret");
    assert_eq!(wrong_secret.status.code(), Some(3), "authentication failed");
    let unknown_realm = show_realm(&server, "nowhere", "operator", &secret);
    assert_eq!(
        unknown_realm.status.code(),
        Some(3),
        "an unknown realm is told alike"
    );
    let not_an_administrator = show_realm(&server, "globex", "billing", &billing);
    assert_eq!(
        not_an_administrator.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&not_an_administrator.stderr)
    );
}

#[test]
fn a_node_elsewhere_or_named_and_a_secret_given_as_a_value_are_refused_before_anything_is_sent() {
    // A name would go to the resolver of the system, which may answer anything.
    for elsewhere in [
        "http://10.0.0.1:8080",
        "http://localhost:9",
        "http://[localhost]:9",
        "http://[127.0.0.1]:9",
    ] {
        let refused = show_realm(elsewhere, "acme", "operator", "s3cret");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{elsewhere}: {stderr}");
        assert!(stderr.contains("loopback"), "{elsewhere}: {stderr}");
    }

    let as_value = support::saffui_command()
        .args([
            "realm",
            "show",
            "--realm",
            "acme",
            "--server",
            "http://127.0.0.1:9",
        ])
        .env("SAFFUI_CLIENT_ID", "operator")
        .env("SAFFUI_CLIENT_SECRET", "s3cret")
        .output()
        .expect("the saffui binary starts");
    let stderr = String::from_utf8_lossy(&as_value.stderr);
    assert_eq!(as_value.status.code(), Some(2));
    assert!(stderr.contains("SAFFUI_CLIENT_SECRET"), "{stderr}");
    assert!(
        !stderr.contains("s3cret"),
        "the value is not repeated: {stderr}"
    );
}

#[test]
fn a_command_line_with_no_client_named_asks_for_authentication() {
    let anonymous = support::saffui_command()
        .args(["realm", "show", "--realm", "acme"])
        .args(["--server", "http://127.0.0.1:9"])
        .env_remove("SAFFUI_CLIENT_ID")
        .env_remove("SAFFUI_CLIENT_SECRET")
        .output()
        .expect("the saffui binary starts");
    let stderr = String::from_utf8_lossy(&anonymous.stderr);
    assert_eq!(anonymous.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("SAFFUI_CLIENT_ID"), "{stderr}");
}

#[test]
fn the_command_line_goes_through_no_proxy_its_environment_names() {
    let proxy = TcpListener::bind("127.0.0.1:0").expect("a port");
    proxy.set_nonblocking(true).expect("non-blocking");
    let proxy_url = format!("http://{}", proxy.local_addr().expect("an address"));
    // A node that refuses whoever asks, so the command ends at once.
    let node = TcpListener::bind("127.0.0.1:0").expect("a port");
    let server = format!("http://{}", node.local_addr().expect("an address"));
    thread::spawn(move || {
        let Ok((stream, _)) = node.accept() else {
            return;
        };
        // The whole request is read first: closing on unread bytes would reset the link.
        let mut reader = BufReader::new(stream);
        let mut length = 0;
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
            let lowered = line.to_ascii_lowercase();
            if let Some(value) = lowered.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap_or(0);
            }
            line.clear();
        }
        let mut body = vec![0; length];
        let _ = reader.read_exact(&mut body);
        let _ = reader.into_inner().write_all(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    });

    let mut command = support::saffui_command();
    for variable in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        command.env(variable, &proxy_url);
    }
    let refused = command
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["realm", "show", "--realm", "acme", "--server", &server])
        .env("SAFFUI_CLIENT_ID", "operator")
        .env("SAFFUI_CLIENT_SECRET", "env://SECRET_OF_THE_CLIENT")
        .env("SECRET_OF_THE_CLIENT", "s3cret")
        .output()
        .expect("the saffui binary starts");

    assert_eq!(
        refused.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let reached = proxy.accept().map(|_| ());
    assert_eq!(
        reached.map_err(|error| error.kind()),
        Err(ErrorKind::WouldBlock),
        "the secret went to the proxy"
    );
}

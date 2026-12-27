//! The session frame through the real binary: what `SAFFUI_FEATURES` a
//! node starts with, the frame it then serves, and the `session_state` the
//! real digest computes.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::oidc::session_management::{SessionRecipient, compute_session_state};
use saffui_core::ports::crypto::Digester;

use crate::support::http::{self, read_header};
use crate::support::node::read_address;
use crate::support::{database, read_json, saffui_command};

const ORIGIN: &str = "https://id.example.test";

/// What every refusal of the variable starts with, whatever its cause.
const REFUSED: &str = "SAFFUI_FEATURES item ";

/// The exit code of `serve`, and what it wrote, with no database to reach.
fn serve_with(features: &str, origin: &str) -> (Option<i32>, String) {
    let ran = saffui_command()
        .arg("serve")
        .env("SAFFUI_PUBLIC_ORIGIN", origin)
        .env("SAFFUI_FEATURES", features)
        .stdin(Stdio::null())
        .output()
        .expect("the saffui binary runs");
    (
        ran.status.code(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
    )
}

#[test]
fn a_node_refuses_as_a_usage_error_what_it_cannot_serve() {
    for (features, origin, told) in [
        ("+unknown", ORIGIN, "1 names no capability of this release"),
        (
            "-par,-unknown",
            ORIGIN,
            "2 names no capability of this release",
        ),
        ("session-management", ORIGIN, "1 is neither +name nor -name"),
        ("+par,", ORIGIN, "2 is neither +name nor -name"),
        ("+ par", ORIGIN, "1 is neither +name nor -name"),
        (
            "+session-management,+session-management",
            ORIGIN,
            "2 names a capability the list already names",
        ),
        (
            "+par,-par",
            ORIGIN,
            "2 names a capability the list already names",
        ),
        (
            "+session-management",
            "http://localhost:8080",
            "1 turns on a capability that asks for an https public origin",
        ),
    ] {
        let (code, journal) = serve_with(features, origin);

        assert_eq!(code, Some(2), "{features} on {origin}: {journal}");
        assert!(
            journal.contains(&format!("{REFUSED}{told}")),
            "{features} on {origin}: {journal}"
        );
    }
    let (code, journal) = serve_with("-par,-authorization", "http://localhost:8080");
    assert_eq!(code, Some(2), "no database to reach: {journal}");
    assert!(
        !journal.contains(REFUSED),
        "turning one off never asks for TLS: {journal}"
    );

    let (code, journal) = serve_with("+session-management", ORIGIN);
    assert_eq!(code, Some(2), "no database to reach: {journal}");
    assert!(!journal.contains(REFUSED), "served: {journal}");
}

#[test]
fn the_session_state_is_the_sha256_of_the_client_its_origin_the_marker_and_the_salt() {
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let recipient = SessionRecipient {
        client_id: "portal".to_owned(),
        origin: "https://app.example.org".to_owned(),
    };

    let state = compute_session_state(
        &digester,
        &recipient,
        "AAECAwQFBgcICQoLDA0ODw",
        "AQEBAQEBAQEBAQEBAQEBAQ",
    );

    // printf '%s' 'portal https://app.example.org AAECAwQFBgcICQoLDA0ODw AQEBAQEBAQEBAQEBAQEBAQ' | shasum -a 256
    assert_eq!(
        state,
        "e81c11fafd8daa08508a48e704eb4859e9aa47d8ae310a48fe0b7a14e46fceab.AQEBAQEBAQEBAQEBAQEBAQ"
    );
}

/// A node that serves the frame, on an HTTPS origin, killed when it drops.
struct FramedNode {
    process: Child,
    data: SocketAddr,
}

impl Drop for FramedNode {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl FramedNode {
    fn start(database: &TestDatabase) -> Self {
        let mut process = saffui_command()
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--ops-listen",
                "127.0.0.1:0",
            ])
            .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
            .env("SAFFUI_PUBLIC_ORIGIN", ORIGIN)
            .env("SAFFUI_FEATURES", "+session-management")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the saffui binary starts");
        let mut journal = BufReader::new(process.stderr.take().expect("standard error is piped"));
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let _ = journal.read_line(&mut line);
            let _ = sender.send(line);
            let mut rest = String::new();
            while journal.read_line(&mut rest).is_ok_and(|read| read > 0) {
                rest.clear();
            }
        });
        let line = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("the node wrote a first line in time");
        assert!(
            line.contains(" listening "),
            "the node did not start: {line:?}"
        );
        Self {
            data: read_address(&line, "data="),
            process,
        }
    }
}

#[test]
fn a_node_told_to_serve_the_frame_publishes_it_and_runs_its_script_alone() {
    let database = database::create_database(EMBEDDED);
    let created = saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", ORIGIN)
        .output()
        .expect("the saffui binary runs");
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let framed = FramedNode::start(&database);

    let discovery =
        http::get(framed.data, "/realms/acme/.well-known/openid-configuration").expect("an answer");
    assert_eq!(
        read_json(&discovery.body)["check_session_iframe"],
        "https://id.example.test/realms/acme/oauth2/check-session"
    );
    let frame = http::get(framed.data, "/realms/acme/oauth2/check-session").expect("an answer");
    assert_eq!(frame.status, 200, "{}", frame.body);
    let script = frame
        .body
        .split_once("<script>")
        .and_then(|(_, rest)| rest.split_once("</script>"))
        .map(|(script, _)| script)
        .expect("the script of the frame");
    let digester = ProviderDigester::new(open_provider().expect("a provider"));
    let hash = STANDARD.encode(digester.sha256(script.as_bytes()));
    assert_eq!(
        read_header(&frame, "content-security-policy"),
        Some(
            format!(
                "default-src 'none'; script-src 'sha256-{hash}'; form-action 'none'; \
                 base-uri 'none'; frame-ancestors 'none'"
            )
            .as_str()
        )
    );
}

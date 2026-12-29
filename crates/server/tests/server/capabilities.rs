//! A handler of the administration plane that declares no capability would
//! have no guard in front of it. This reads the sources: each verb macro it
//! finds under `endpoints/admin` carries the guard and the capability it
//! requires, and mounts its handler under the version of the plane and a realm.

use std::fs;
use std::path::Path;

use super::mounted::read_code_lines;

const VERBS: [&str; 5] = ["#[get(", "#[post(", "#[put(", "#[delete(", "#[patch("];
const GUARD: &str = "wrap = \"RequireCapability(Capability::";

/// Each verb macro of a source, as written, with the function under it.
/// The formatter breaks a long macro over several lines: it is read whole.
pub(super) fn collect_handlers(source: &str) -> Vec<(String, String)> {
    let mut handlers = Vec::new();
    let mut written: Option<String> = None;
    let mut closed = false;
    for line in read_code_lines(source) {
        if VERBS.iter().any(|verb| line.starts_with(verb)) {
            closed = line.ends_with(")]");
            written = Some(line.to_owned());
        } else if let Some(macro_text) = written.as_mut().filter(|_| !closed) {
            macro_text.push(' ');
            macro_text.push_str(line);
            closed = line.ends_with(")]");
        } else if let Some((_, after)) = line.split_once("async fn ")
            && let Some(macro_text) = written.take()
        {
            let name: String = after
                .chars()
                .take_while(|character| character.is_alphanumeric() || *character == '_')
                .collect();
            handlers.push((name, macro_text));
        }
    }
    handlers
}

#[test]
fn every_handler_of_the_administration_plane_declares_the_capability_it_requires() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/rest/endpoints/admin");
    let mut seen = 0;
    for entry in fs::read_dir(&folder).expect("the admin endpoints exist") {
        let path = entry.expect("a readable entry").path();
        let source = fs::read_to_string(&path).expect("a readable source");
        for (name, written) in collect_handlers(&source) {
            seen += 1;
            assert!(
                written.contains(GUARD),
                "{}: {name} declares no capability (found {written:?})",
                path.display()
            );
        }
    }
    assert!(
        seen >= 2,
        "the scan found {seen} handlers: it reads nothing"
    );
}

/// What leaves a realm leaves through a channel that only one capability
/// opens, shows and closes, and that no other does.
#[test]
fn every_handler_that_opens_shows_or_closes_a_channel_out_of_a_realm_requires_egress_write() {
    const EGRESS: &str = "wrap = \"RequireCapability(Capability::EgressWrite)\"";
    /// What a path names when it leads to a channel.
    const CHANNELS: [&str; 2] = ["signal-streams", "webhooks"];
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/rest/endpoints/admin");
    let mut channels = Vec::new();
    for entry in fs::read_dir(&folder).expect("the admin endpoints exist") {
        let source = fs::read_to_string(entry.expect("a readable entry").path());
        for (name, written) in collect_handlers(&source.expect("a readable source")) {
            let mounted = read_mounted_path(&written).expect("a path");
            let leads_out = mounted.split('/').any(|part| CHANNELS.contains(&part));
            assert_eq!(
                written.contains(EGRESS),
                leads_out,
                "{name} at {mounted}: a channel, or the right to one, without the other"
            );
            if leads_out {
                channels.push(name);
            }
        }
    }
    channels.sort_unstable();
    assert_eq!(
        channels,
        [
            "create_signal_stream",
            "create_webhook",
            "delete_webhook",
            "enable_webhook",
            "list_webhooks",
            "pass_webhook",
            "replay_webhook"
        ]
    );
}

/// A use case judges whoever asks for a change again before it commits: a
/// route that changes something hands them over, and not their realm alone.
#[test]
fn every_route_that_changes_something_hands_over_who_asks() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/rest/endpoints/admin");
    let mut seen = 0;
    for entry in fs::read_dir(&folder).expect("the admin endpoints exist") {
        let source = fs::read_to_string(entry.expect("a readable entry").path());
        let source = source.expect("a readable source");
        for (name, written) in collect_handlers(&source) {
            if written.starts_with("#[get(") {
                continue;
            }
            seen += 1;
            let body = source
                .split(&format!("fn {name}("))
                .nth(1)
                .and_then(|after| after.split("\n}\n").next())
                .expect("its body");
            let hands_over = body.contains("(*caller).clone()")
                || body
                    .split("&caller")
                    .skip(1)
                    .any(|after| !after.starts_with('.'));
            assert!(hands_over, "{name} hands over no caller");
        }
    }
    assert!(seen >= 48, "{seen} routes that change something seen");
}

/// The path a verb macro mounts its handler at: its first string.
pub(super) fn read_mounted_path(written: &str) -> Option<&str> {
    let (_, after) = written.split_once('"')?;
    Some(after.split_once('"')?.0)
}

/// A route of the plane outside its version and its realm would be a
/// contract nobody wrote: a break to come once the version is declared stable.
#[test]
fn every_handler_of_the_administration_plane_is_mounted_under_its_version_and_its_realm() {
    const PREFIX: &str = "/admin/v1/realms/{realm}";
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/rest/endpoints/admin");
    let mut seen = 0;
    for entry in fs::read_dir(&folder).expect("the admin endpoints exist") {
        let path = entry.expect("a readable entry").path();
        let source = fs::read_to_string(&path).expect("a readable source");
        for (name, written) in collect_handlers(&source) {
            seen += 1;
            let mounted = read_mounted_path(&written);
            assert!(
                mounted.is_some_and(
                    |mounted| mounted == PREFIX || mounted.starts_with(&format!("{PREFIX}/"))
                ),
                "{}: {name} is mounted at {mounted:?}",
                path.display()
            );
        }
    }
    assert!(
        seen >= 2,
        "the scan found {seen} handlers: it reads nothing"
    );
}

#[test]
fn a_mounted_path_is_read_from_a_macro_written_on_one_line_or_several() {
    assert_eq!(
        read_mounted_path(
            r#"#[get("/admin/v1/realms/{realm}", wrap = "RequireCapability(Capability::RealmRead)")]"#
        ),
        Some("/admin/v1/realms/{realm}")
    );
    let handlers = collect_handlers(
        r#"
#[get(
    "/admin/v2/realms/{realm}/clients",
    wrap = "RequireCapability(Capability::ClientRead)"
)]
pub async fn list_clients(caller: Caller) -> HttpResponse {
}
"#,
    );
    assert_eq!(
        read_mounted_path(&handlers[0].1),
        Some("/admin/v2/realms/{realm}/clients"),
        "a route of another version is seen as one"
    );
    assert_eq!(read_mounted_path("#[get(realm)]"), None);
}

#[test]
fn the_scan_tells_a_handler_that_declares_its_capability_from_one_that_does_not() {
    const SOURCE: &str = r#"
#[get("/admin/v1/realms/{realm}", wrap = "RequireCapability(Capability::RealmRead)")]
pub async fn read_realm(caller: Caller, product: web::Data<Product>) -> HttpResponse {
}

#[get(
    "/admin/v1/realms/{realm}/clients",
    wrap = "RequireCapability(Capability::ClientRead)"
)]
pub async fn list_clients(caller: Caller) -> HttpResponse {
}

#[post("/admin/v1/realms/{realm}/open")]
pub async fn leave_open(
    product: web::Data<Product>,
) -> HttpResponse {
}

#[get(
    "/admin/v1/realms/{realm}/unguarded",
    // wrap = "RequireCapability(Capability::ClientRead)"
)]
pub async fn leave_unguarded(caller: Caller) -> HttpResponse {
}

#[get("/admin/v1/realms/{realm}/said")] // wrap = "RequireCapability(Capability::ClientRead)")]
pub async fn leave_said(caller: Caller) -> HttpResponse {
}

pub async fn help_without_a_macro(product: web::Data<Product>) -> HttpResponse {
}
"#;

    let handlers = collect_handlers(SOURCE);

    assert_eq!(handlers.len(), 5);
    assert_eq!(handlers[0].0, "read_realm");
    assert!(handlers[0].1.contains(GUARD));
    assert_eq!(handlers[1].0, "list_clients");
    assert!(
        handlers[1].1.contains(GUARD),
        "a macro broken over several lines is read whole: {:?}",
        handlers[1]
    );
    assert_eq!(handlers[2].0, "leave_open");
    assert!(
        !handlers[2].1.contains(GUARD),
        "a route without a declared capability is seen as open: {:?}",
        handlers[2]
    );
    for (name, written) in &handlers[3..] {
        assert!(
            !written.contains(GUARD),
            "{name}: a guard in a comment is no guard: {written:?}"
        );
    }
}

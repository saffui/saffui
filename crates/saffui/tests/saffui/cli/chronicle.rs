//! Journeys through the real binary: a copy of an audit chain, made of what
//! a node answered, is verified away from it.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use crypto::adapters::digest::ProviderDigester;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use crypto::jose::jwk::Jwk;
use crypto::thumbprint::jwk_sha256_thumbprint;
use pgcore::migrate::EMBEDDED;
use saffui_core::chronicle::walk::read_head_key;
use saffui_core::ports::crypto::{SignatureAlgorithm, Signer};
use serde_json::{Value, json};

use crate::chronicle::{change_by_hand, copy_events, read_audit};
use crate::support::{self, database, node};
use crate::webhooks::{Bootstrapped, bootstrap_realm, call, get_token_of, run};

/// A folder of one test, removed with it.
struct Folder(PathBuf);

impl Folder {
    fn create(name: &str) -> Self {
        let name = format!("saffui-chronicle-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).expect("a folder");
        Self(path)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).expect("a file");
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `chronicle verify` with nothing at all in its environment.
fn prepare(file: &Path, kid: &str) -> Command {
    let mut command = support::saffui_command();
    command.env_clear().args(["chronicle", "verify"]).arg(file);
    command.args(["--key", kid]);
    command
}

/// `chronicle export` of the realm of `made`, by its operator.
fn prepare_export(node: &node::Node, made: &Bootstrapped, file: &Path, secret: &str) -> Command {
    let mut command = support::saffui_command();
    command.args(["chronicle", "export", "--realm=acme", "--key", &made.kid]);
    command.arg("--to").arg(file).env("SECRET", secret);
    command.env("SAFFUI_SERVER", format!("http://{}", node.data));
    command.env("SAFFUI_CLIENT_ID", "operator");
    command.env("SAFFUI_CLIENT_SECRET", "env://SECRET");
    command
}

/// The exit code, and what is told on stdout and on stderr.
fn verify(command: &mut Command) -> (Option<i32>, String, String) {
    let ran = command.output().expect("the saffui binary starts");
    let read = |told| String::from_utf8(told).expect("text");
    (ran.status.code(), read(ran.stdout), read(ran.stderr))
}

/// A name no key has, that starts as an option does.
fn write_other_kid() -> String {
    format!("-{}", "A".repeat(42))
}

#[test]
fn a_copy_of_what_a_node_answered_is_verified_with_nothing_but_the_kid_of_its_key() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_realm(&database, "acme");
    let node = node::Node::start(support::saffui_command(), &database);
    let token = get_token_of(&node, "acme", &made.secret);
    // An event as deep as a request may make it.
    let deep = (1..128).rev().find(|depth| {
        let value = format!("{}{}", "[".repeat(*depth), "]".repeat(*depth));
        let condition = format!(
            r#"{{"attribute":{{"left":{{"value":{value}}},"operator":"present"}}}}"#
        );
        let policy = format!(
            r#"{{"name":"deep","resource_type":"r","action":"a","effect":"deny","conditions":[{condition}]}}"#
        );
        let path = "/admin/v1/realms/acme/clients/operator/policies";
        call(&node, "POST", path, &token, &policy).status == 201
    });
    assert!(deep.is_some_and(|depth| depth > 100), "{deep:?}");

    let head = read_audit(&node, &token, "head").body;
    let events = copy_events(&node, &token, 100);
    drop(node);
    let count = events.len();
    let header = json!({ "saffui_chronicle": 1, "tenant_id": made.tenant, "realm_id": made.realm });
    let lines: Vec<String> = [header]
        .iter()
        .chain(&events)
        .map(Value::to_string)
        .collect();
    let unsigned = lines.join("\n") + "\n";
    let whole = format!("{unsigned}{head}\n");
    let folder = Folder::create("copy");
    let file = folder.write("copy.jsonl", &whole);

    let (code, told, error) = verify(&mut prepare(&file, &made.kid));
    let (tenant, realm, kid) = (&made.tenant, &made.realm, &made.kid);
    let signed = format!(
        "tenant_id {tenant}\nrealm_id {realm}\nevents {count}\nsigned_to {count}\nkid {kid}\nsigned_at 20"
    );
    let tells =
        |told: &str, verdict: &str| told.starts_with(&format!("verdict {verdict}\n{signed}"));
    assert!(tells(&told, "holds"), "{told}{error}");
    assert_eq!((code, error.as_str()), (Some(0), ""));
    let broken = |reason: &str, at_seq: usize, signed_to: usize| {
        format!("verdict broken\nreason {reason}\nat_seq {at_seq}\nsigned_to {signed_to}\n")
    };
    // Its last line cut, then one that is none: what is signed is told.
    let torn = folder.write("torn.jsonl", &format!("{whole}{{\"se"));
    let (code, told, _) = verify(&mut prepare(&torn, kid));
    assert!(tells(&told, "unfinished"), "{told}");
    assert_eq!(code, Some(1));
    let ended = folder.write("ended.jsonl", &format!("{whole}{{}}\n"));
    let (code, told, _) = verify(&mut prepare(&ended, kid));
    let expected = broken("unreadable", count + 1, count);
    assert_eq!((code, told), (Some(4), expected));

    let changed = whole.replacen("key.created", "key.removed", 1);
    let changed = folder.write("changed.jsonl", &changed);
    let (code, told, _) = verify(&mut prepare(&changed, kid));
    assert_eq!((code, told), (Some(4), broken("altered", 2, 0)));

    let cut = folder.write("cut.jsonl", &unsigned);
    let (code, told, _) = verify(&mut prepare(&cut, kid));
    let expected = format!("events {count}\nsigned_to 0\n");
    assert_eq!(code, Some(1));
    assert!(
        told.starts_with("verdict unfinished\n") && told.ends_with(&expected),
        "{told}"
    );

    let (code, told, _) = verify(&mut prepare(&file, &write_other_kid()));
    let expected = broken("key_not_named", count, 0) + &format!("kid {kid}\n");
    assert_eq!((code, told), (Some(4), expected));

    let continued = verify(prepare(&file, kid).arg("--continues").arg(&cut));
    assert_eq!(continued.0, Some(0), "{continued:?}");
    let compared = format!("\ncompared {count}\n");
    assert!(continued.1.ends_with(&compared), "{continued:?}");
    let mut other = lines.clone();
    other[2].clone_from(&lines[3]);
    let other = folder.write("other.jsonl", &(other.join("\n") + "\n"));
    let (code, told, _) = verify(prepare(&file, kid).arg("--continues").arg(&other));
    let expected = broken("not_continued", 2, 0) + "compared 1\n";
    assert_eq!((code, told), (Some(4), expected));

    // A verdict nobody reads is no success.
    let (reader, closed) = io::pipe().expect("a pipe");
    drop(reader);
    let unread = prepare(&file, kid).stdout(closed).status();
    assert_eq!(unread.expect("the saffui binary starts").code(), Some(1));

    let writer = File::open(&file).expect("the copy");
    writer.lock().expect("a lock");
    let (code, told, error) = verify(&mut prepare(&file, kid));
    assert_eq!((code, told.as_str()), (Some(2), ""));
    assert!(error.contains("another command holds this file"), "{error}");
}

#[test]
fn a_copy_grows_by_exports_until_a_hand_in_the_database_contradicts_it() {
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_realm(&database, "acme");
    let node = node::Node::start(support::saffui_command(), &database);
    let folder = Folder::create("export");
    let file = folder.0.join("copy.jsonl");
    let prepare_export = |file: &Path, secret: &str| prepare_export(&node, &made, file, secret);
    let export = |file: &Path, secret: &str| {
        let (code, told, error) = verify(&mut prepare_export(file, secret));
        assert!(!error.contains(secret), "{error}");
        (code, told, error)
    };
    let read = || fs::read_to_string(&file).expect("a copy");

    let (code, told, error) = export(&file, &made.secret);
    let held = read().matches("\"seq\":").count();
    let (tenant, realm, kid) = (&made.tenant, &made.realm, &made.kid);
    let expected = format!(
        "verdict extended\ntenant_id {tenant}\nrealm_id {realm}\nevents {held}\nadded {held}\nkid {kid}\nsigned_at 20"
    );
    assert!(told.starts_with(&expected), "{told}{error}");
    let access = fs::metadata(&file).expect("a file").permissions();
    assert_eq!((code, access.mode() & 0o777), (Some(0), 0o600));

    // The last event it holds, then one it does not: hashed again alone.
    let signed = read();
    for (rank, reason, at_seq) in [(held, "rewritten", held), (held + 1, "altered", held + 2)] {
        let forge = |from: &str, to: &str| {
            let text = format!("replace(convert_from(envelope, 'UTF8'), '{from}', '{to}')");
            let set = |what: &str| format!("UPDATE audit_events SET {what} WHERE seq = {rank};");
            let envelope = set(&format!("envelope = convert_to({text}, 'UTF8')"));
            let hash = set("hash = sha256(prev_hash || int8send(seq) || envelope)");
            change_by_hand(&database, &made, &(envelope + &hash));
        };
        forge("\"ts\":\"2", "\"ts\":\"1");
        let (code, told, _) = export(&file, &made.secret);
        let expected = format!("reason {reason}\nat_seq {at_seq}\nsigned_to {held}\n");
        let reason = told.strip_prefix("verdict diverged\n");
        assert_eq!((code, reason), (Some(4), Some(&*expected)));
        assert_eq!(read(), signed);
        forge("\"ts\":\"1", "\"ts\":\"2");
    }
    let (code, told, error) = export(&file, &made.secret);
    assert_eq!(code, Some(0), "{told}{error}");
    assert!(read().starts_with(&signed));
    assert_eq!(verify(&mut prepare(&file, kid)).0, Some(0));
    assert_eq!(export(&file, "wrong").0, Some(3));
    // An outcome nobody reads is no success.
    let (reader, closed) = io::pipe().expect("a pipe");
    drop(reader);
    let unread = prepare_export(&file, &made.secret).stdout(closed).status();
    assert_eq!(unread.expect("the saffui binary starts").code(), Some(1));

    let (stranger, link) = (folder.write("notes", "c2VjcmV0"), folder.0.join("link"));
    let loose = folder.write("loose", &signed);
    fs::set_permissions(&stranger, fs::Permissions::from_mode(0o600)).expect("a mode");
    symlink("absent", &link).expect("a link");
    let holder = File::open(&file).expect("the copy");
    holder.lock().expect("a lock");
    for refused in [&stranger, &link, &file, &loose] {
        // Judged before the secret is sent.
        let (code, told, error) = export(refused, "wrong");
        assert_eq!((code, told.as_str()), (Some(2), ""), "{refused:?}: {error}");
    }
    assert_eq!(fs::read_to_string(&stranger).expect("notes"), "c2VjcmV0");
}

#[test]
fn a_copy_keeps_both_signatures_of_a_head_and_is_judged_by_the_keys_that_are_named() {
    if JoseSigner::new(open_provider().expect("a provider"))
        .heads()
        .is_none()
    {
        // The journey of the head itself fails where a node should sign twice.
        return;
    }
    let database = database::create_database(EMBEDDED);
    let made = bootstrap_realm(&database, "acme");
    let mut serving = support::saffui_command();
    serving.env("SAFFUI_FEATURES", "+double-signed-heads");
    let node = node::Node::start(serving, &database);
    let token = get_token_of(&node, "acme", &made.secret);
    let keys = "/admin/v1/realms/acme/keys";
    let answered = call(&node, "POST", keys, &token, r#"{"alg":"ML-DSA-87"}"#);
    let second = support::read_json(&answered.body)["kid"].to_string();
    let second = second.trim_matches('"');
    let folder = Folder::create("twice");
    let file = folder.0.join("copy.jsonl");
    let both = ["--pq-key", second];
    let export = |node: &node::Node, named: &[&str]| {
        let (code, told, _) = verify(prepare_export(node, &made, &file, &made.secret).args(named));
        (code, told)
    };
    let judge = |named: &[&str]| {
        let (code, told, _) = verify(prepare(&file, &made.kid).args(named));
        (code, told)
    };
    let named = format!("\npq_kid {second}\n");
    let not_named = format!("\npq_key_not_named {second}\n");
    for (keys, expected) in [(&both[..], &named), (&[], &not_named)] {
        for (code, told) in [export(&node, keys), judge(keys)] {
            assert!(code == Some(0) && told.ends_with(expected), "{told}");
        }
    }

    // A node that signs once: the copy goes on, unless both are asked for.
    drop(node);
    let node = node::Node::start(support::saffui_command(), &database);
    let missing = "\nreason pq_signature_missing\n";
    let (code, told) = export(&node, &both);
    assert!(code == Some(4) && told.contains(missing), "{told}");
    assert_eq!(judge(&both).0, Some(0), "the refused head is not written");
    for (code, told) in [export(&node, &[]), judge(&[])] {
        assert!(code == Some(0) && !told.contains("pq_"), "{told}");
    }
    let (code, told) = judge(&both);
    assert!(code == Some(4) && told.contains(missing), "{told}");

    // The same events in the format of one signature: only the realm counts.
    let copy = fs::read_to_string(&file).expect("a copy");
    let events = copy.lines().filter(|line| !line.starts_with("{\"head"));
    let events: Vec<&str> = events.collect();
    let kept = events.join("\n").replacen(":2,", ":1,", 1) + "\n";
    let kept = folder.write("kept.jsonl", &kept);
    let (code, told) = judge(&["--continues", &kept.to_string_lossy()]);
    let compared = format!("\ncompared {}\n", events.len() - 1);
    assert!(code == Some(0) && told.ends_with(&compared), "{told}");
}

/// A copy in the format of one signature a head, that a version before the
/// other format exported in two times.
const RECORDED: &str = include_str!("format-1.jsonl");

#[test]
fn a_copy_an_earlier_version_made_is_told_byte_for_byte_as_it_was() {
    let folder = Folder::create("recorded");
    let file = folder.write("copy.jsonl", RECORDED);
    let kid = "DbH_qAo1KnHrUfA82Lqx81QAXEcf0bLFKIlVtKM4xfk";
    let holds = format!(
        "verdict holds\n\
         tenant_id 01a2bbde-fa57-774b-b2b2-5f1047b61f98\n\
         realm_id 01a2bbde-fa57-72b4-8f7a-c213eca1e42f\n\
         events 6\nsigned_to 6\nkid {kid}\nsigned_at 2026-12-28T08:58:06Z\n"
    );
    let told = verify(&mut prepare(&file, kid));
    assert_eq!(told, (Some(0), holds, String::new()));
    let broken =
        format!("verdict broken\nreason key_not_named\nat_seq 6\nsigned_to 0\nkid {kid}\n");
    let error = "error: at rank 6: the last signed head is under a key that was not named\n";
    let told = verify(&mut prepare(&file, &write_other_kid()));
    assert_eq!(told, (Some(4), broken, error.to_owned()));
}

#[test]
fn a_file_that_is_no_copy_and_a_kid_that_is_none_are_misuse() {
    let folder = Folder::create("misuse");
    let header = "{\"saffui_chronicle\":1,\"tenant_id\":\"t\",\"realm_id\":\"r\"}\n";
    let (copy, secret) = (
        folder.write("copy", header),
        folder.write("secret", "c2VjcmV0"),
    );
    let kid = write_other_kid();
    let cases = [
        prepare(&folder.0.join("absent"), &kid),
        prepare(&secret, &kid),
        prepare(&copy, "3xk"),
    ];
    for mut command in cases {
        let (code, told, error) = verify(&mut command);
        assert_eq!((code, told.as_str()), (Some(2), ""), "{command:?}: {error}");
        assert!(!error.contains("c2VjcmV0"), "{error}");
    }
    // What opens and does not read may read another time.
    assert_eq!(verify(&mut prepare(&folder.0, &kid)).0, Some(1));

    // Another realm to compare with, then what a file says of its realm: it
    // adds no line to the verdict.
    let written = header.replace("\"r\"", "\"r\\nverdict holds\\u001b[2J\"");
    let other = folder.write("other", &written);
    let compared = verify(prepare(&copy, &kid).arg("--continues").arg(&other));
    assert_eq!(compared.0, Some(2), "{compared:?}");
    let (code, told, _) = verify(&mut prepare(&other, &kid));
    let expected = "verdict unfinished\ntenant_id t\nrealm_id r\\u{a}verdict holds\\u{1b}[2J\n\
                    events 0\nsigned_to 0\n";
    assert_eq!((code, told.as_str()), (Some(1), expected));
}

#[test]
fn a_key_of_heads_has_the_name_the_library_gives_it() {
    let provider = open_provider().expect("a provider");
    let signer = JoseSigner::new(Arc::clone(&provider));
    let made = signer.generate_key(SignatureAlgorithm::Es256, Box::new(()));
    let made = run(made).expect("a key");
    let digester = ProviderDigester::new(Arc::clone(&provider));
    let of_the_curve = json!({
        "kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    });
    for jwk in [&made.public_jwk, &of_the_curve] {
        let named = read_head_key(&digester, jwk).expect("a key").key_id;
        let members = jwk.as_object().expect("members").clone();
        let read = Jwk::from_map(members).expect("a key");
        let expected = jwk_sha256_thumbprint(provider.as_ref(), &read).expect("a name");
        assert_eq!(named, expected);
    }
    let named = read_head_key(&digester, &made.public_jwk).expect("a key");
    assert_eq!(named.key_id, made.key_id);
}

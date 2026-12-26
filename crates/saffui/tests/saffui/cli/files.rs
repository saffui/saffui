//! Journeys through the real binary: what a variable that names a file must
//! name before any command starts.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use crypto::adapters::soft_server::SoftAuthority;

use crate::support;

/// Every command, with what it needs to be parsed.
const COMMANDS: [&[&str]; 7] = [
    &["serve"],
    &["migrate"],
    &["bootstrap", "--tenant", "acme", "--realm", "acme"],
    &["realm", "show", "--realm", "acme"],
    &[
        "operator",
        "grant",
        "--realm",
        "acme",
        "--client",
        "c",
        "--capability",
        "key:write",
    ],
    &["chronicle", "verify", "copy.jsonl", "--key", KID],
    &["chronicle", "export", "--realm=a", "--to=b", "--key", KID],
];
const KID: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";

/// Runs a command to its end, or kills it after ten seconds.
fn run_bounded(arguments: &[&str], configure: impl FnOnce(&mut Command)) -> (Option<i32>, String) {
    let mut command = support::saffui_command();
    command
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    configure(&mut command);
    let mut child = command.spawn().expect("the saffui binary starts");
    let deadline = Instant::now() + Duration::from_secs(10);
    while child
        .try_wait()
        .expect("the process can be polled")
        .is_none()
    {
        if Instant::now() > deadline {
            let _ = child.kill();
            break;
        }
        sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().expect("what it wrote");
    let told = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.code(), told)
}

#[test]
fn no_command_starts_while_the_library_is_asked_to_log_the_secrets_of_its_links() {
    for arguments in COMMANDS {
        let (code, told) = run_bounded(arguments, |command| {
            command.env("SSLKEYLOGFILE", "/dev/null");
        });

        assert_eq!(code, Some(2), "{arguments:?}: {told}");
        assert!(
            told.starts_with("error: SSLKEYLOGFILE is set"),
            "{arguments:?}: {told}"
        );
    }
}

/// Read by the library the first time it is used, here to read the
/// authorities each command is given, a pipe nobody writes to would hold the
/// command up for ever.
#[test]
fn no_command_starts_when_the_settings_of_the_library_are_no_ordinary_file() {
    let written = |name: &str| {
        let name = format!("saffui-library-{name}-{}", std::process::id());
        std::env::temp_dir().join(name)
    };
    let (pipe, authorities) = (written("conf"), written("roots.pem"));
    let made = Command::new("mkfifo").arg(&pipe).status();
    assert!(made.is_ok_and(|made| made.success()), "a pipe");
    fs::write(&authorities, SoftAuthority::make("roots").write_pem()).expect("authorities");
    fs::set_permissions(&authorities, fs::Permissions::from_mode(0o644)).expect("a mode");
    let roots = format!("file://{}", authorities.display());
    let link = "host=127.0.0.1 port=1 user=saffui";
    for arguments in COMMANDS {
        let (code, told) = run_bounded(arguments, |command| {
            command
                .env("OPENSSL_CONF", &pipe)
                .env("SAFFUI_TRUST_ROOTS", &roots)
                .env("SAFFUI_DATABASE_CA_FILE", &authorities)
                .env("SAFFUI_DATABASE_TLS", "verify-full")
                .env("SAFFUI_DATABASE_URL", link)
                .env("SAFFUI_MIGRATION_DATABASE_URL", link)
                .env("SAFFUI_PUBLIC_ORIGIN", "http://localhost:8080");
        });

        let refused = format!(
            "error: OPENSSL_CONF: {} is no ordinary file\n",
            pipe.display()
        );
        assert_eq!((code, told), (Some(2), refused), "{arguments:?}");
    }
    let _ = (fs::remove_file(&pipe), fs::remove_file(&authorities));
}

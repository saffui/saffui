//! Journeys through the real binary: what a variable that names a file must
//! name before any command starts, and what the library must answer.

use std::env::consts::DLL_SUFFIX;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use crypto::adapters::{has_library_provider, soft_server::SoftAuthority};

use crate::support;

/// Every command, with what it needs to be parsed.
const COMMANDS: [&[&str]; 10] = [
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
    &["operator", "rotate-key", "--realm=a", "--alg=ES256"],
    &["operator", "disable-client", "--realm=a", "--client=c"],
    &[
        "operator",
        "revoke",
        "--realm=a",
        "--client=c",
        "--capability=key:write",
    ],
    &["chronicle", "verify", "copy.jsonl", "--key", KID],
    &["chronicle", "export", "--realm=a", "--to=b", "--key", KID],
];
pub(super) const KID: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";

/// Runs a command to its end, or kills it after ten seconds.
pub(super) fn run_bounded(
    arguments: &[&str],
    configure: impl FnOnce(&mut Command),
) -> (Option<i32>, String) {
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

/// Settings of the library that activate `base`, which holds no algorithm.
const NO_ALGORITHM: &str = "openssl_conf = library\n[library]\nproviders = named\n\
                            [named]\nbase = active\n[active]\nactivate = 1\n";
/// Settings that name `fips` a module which has no digest. Some systems ship
/// that module in a package of its own.
const NO_DIGEST: &str = "openssl_conf = library\n[library]\nproviders = named\n\
                         [named]\nfips = module\n[module]\nmodule = legacySUFFIX\n";

/// Settings the library refuses to start under, and what is told of each. One
/// use of it before it opens leaves another reason under the second.
const REFUSALS: &[(&str, &str)] = if cfg!(feature = "fips-strict") {
    &[
        (
            NO_ALGORITHM,
            "the FIPS provider of OpenSSL cannot be loaded: ",
        ),
        (
            NO_DIGEST,
            "the FIPS provider of OpenSSL does not give SHA-2, ",
        ),
    ]
} else {
    &[(
        NO_ALGORITHM,
        "the cryptographic library failed its self-test on SHA-2 digests\n",
    )]
};

fn write_library_settings(name: &str, settings: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("saffui-{name}-{}", std::process::id()));
    fs::write(&path, settings.replace("SUFFIX", DLL_SUFFIX)).expect("a file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("a mode");
    path
}

#[test]
fn every_command_opens_the_library_before_it_reads_a_setting() {
    let help = support::saffui_command().arg("--help").output();
    let help = String::from_utf8(help.expect("the help").stdout).expect("a text");
    let listed = help.lines().skip_while(|line| *line != "Commands:").skip(1);
    let listed = listed.take_while(|line| !line.is_empty());
    let mut listed: Vec<&str> = listed
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    listed.retain(|name| *name != "help");
    let mut tried: Vec<&str> = COMMANDS.iter().map(|command| command[0]).collect();
    tried.dedup();
    assert_eq!(listed, tried, "a command is not tried here");
    for (settings, told) in REFUSALS {
        if *settings == NO_DIGEST && !has_library_provider("legacy") {
            eprintln!("not tried: the order of the opening, without the module `legacy`");
            continue;
        }
        let path = write_library_settings("refused-library", settings);
        for arguments in COMMANDS {
            let (code, stderr) = run_bounded(arguments, |command| {
                command.env("OPENSSL_CONF", &path);
            });
            let expected = format!("error: {told}");
            assert!(stderr.starts_with(&expected), "{arguments:?}: {stderr}");
            assert_eq!((code, stderr.lines().count()), (Some(1), 1), "{stderr}");
        }
        let _ = fs::remove_file(path);
    }
}

#[test]
fn what_the_command_line_answers_by_itself_asks_nothing_of_the_library() {
    let path = write_library_settings("unasked-library", NO_ALGORITHM);
    let lines: [(&[&str], i32, &str); 5] = [
        (&["--help"], 0, "Commands:"),
        (&["--version"], 0, "saffui "),
        (&[], 2, "Usage: "),
        (&["--nope"], 2, "'--nope'"),
        (&["realm"], 2, "Usage: "),
    ];
    for (arguments, code, told) in lines {
        let run = |settings: Option<&PathBuf>| {
            let mut command = support::saffui_command();
            command.args(arguments);
            command.envs(settings.map(|path| ("OPENSSL_CONF", path)));
            command.output().expect("the saffui binary starts")
        };
        let answered = run(Some(&path));
        assert_eq!(answered, run(None), "{arguments:?}");
        let text = [answered.stdout, answered.stderr].concat();
        let text = String::from_utf8(text).expect("a text");
        assert_eq!(answered.status.code(), Some(code), "{text}");
        assert!(text.contains(told), "{text}");
    }
    let _ = fs::remove_file(path);
}

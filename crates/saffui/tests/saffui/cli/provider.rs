//! Journeys through the real binary: the cryptographic library a deployment
//! chooses, and the commands that read its choice.

use super::files::{KID, run_bounded};

/// The commands that seal, sign or draw for a deployment.
const CHOOSING: [&str; 6] = [
    "serve",
    "bootstrap --tenant=acme --realm=acme",
    "operator grant --realm=acme --client=c --capability=key:write",
    "operator rotate-key --realm=acme --alg=ES256",
    "operator disable-client --realm=acme --client=c",
    "operator revoke --realm=acme --client=c --capability=key:write",
];
/// The others, and how each ends past the last setting it reads.
const OTHERS: [(&str, i32, &str); 4] = [
    ("migrate", 1, "cannot migrate: "),
    ("realm show --realm=acme", 1, "the node cannot be reached: "),
    (
        "chronicle verify tests/saffui/cli/format-1.jsonl",
        4,
        "at rank 6: ",
    ),
    (
        "chronicle export --realm=acme --to=new.jsonl",
        1,
        "the node cannot be reached: ",
    ),
];
const DATABASE: &str = "host=127.0.0.1 port=1 user=saffui";
const VARIABLE: &str = "SAFFUI_CRYPTO_PROVIDER";
const OPTION: &str = "--crypto-provider";
const CARRIED: &str = if cfg!(feature = "aws-lc") {
    "openssl or aws-lc"
} else {
    "openssl"
};

/// Runs a command whose other settings can be read, on a database and a node
/// that are not there: its exit code, and the error it ends with.
fn run(command: &str, variable: Option<&str>, option: Option<&str>) -> (Option<i32>, String) {
    let option = option.map(|value| format!("{OPTION}={value}"));
    let key = command.starts_with("chronicle").then_some(["--key", KID]);
    let arguments = command.split(' ').chain(key.into_iter().flatten());
    let arguments: Vec<&str> = arguments.chain(option.as_deref()).collect();
    let (code, told) = run_bounded(&arguments, |command| {
        command
            .env("SAFFUI_PUBLIC_ORIGIN", "http://localhost:8080")
            .env("SAFFUI_LISTEN", "127.0.0.1:0")
            .env("SAFFUI_OPS_LISTEN", "127.0.0.1:0")
            .env("SAFFUI_DATABASE_URL", DATABASE)
            .env("SAFFUI_MIGRATION_DATABASE_URL", DATABASE)
            .env("SAFFUI_SERVER", "http://127.0.0.1:1")
            .env("SAFFUI_CLIENT_ID", "operator")
            .env("SAFFUI_CLIENT_SECRET", "env://SECRET")
            .env("SECRET", "none")
            .envs(variable.map(|value| (VARIABLE, value)));
    });
    let told = told.lines().find(|line| line.starts_with("error: "));
    (code, told.unwrap_or_default().to_owned())
}

#[test]
fn a_library_this_binary_does_not_carry_is_refused_with_code_2_and_those_it_carries_named() {
    for command in CHOOSING {
        for unknown in ["", "OpenSSL", "AWS-LC", "none"] {
            for (setting, refused) in [
                (VARIABLE, run(command, Some(unknown), None)),
                (OPTION, run(command, Some("openssl"), Some(unknown))),
            ] {
                let told = format!(
                    "error: {setting}: {unknown:?} is no cryptographic library this binary carries: expected {CARRIED}"
                );
                assert_eq!(refused, (Some(2), told), "{command}");
            }
        }
    }
}

#[test]
fn a_deployment_that_says_nothing_has_openssl_and_opens_either_it_names() {
    for command in CHOOSING {
        let unsaid = run(command, None, None);
        assert_eq!(unsaid.0, Some(1), "{command}: {}", unsaid.1);
        assert!(unsaid.1.contains("database"), "{command}: {}", unsaid.1);

        assert_eq!(run(command, Some("openssl"), None), unsaid, "{command}");
        let aws_lc = run(command, Some("aws-lc"), None);
        let carried = cfg!(feature = "aws-lc");
        assert_eq!(aws_lc == unsaid, carried, "{command}: {}", aws_lc.1);
        let written = run(command, Some("none"), Some("openssl"));
        assert_eq!(written, unsaid, "{command}: the option is read first");
    }
}

#[test]
fn a_command_that_neither_seals_nor_signs_reads_no_choice_of_a_library() {
    for (command, code, reached) in OTHERS {
        let unsaid = run(command, None, None);
        assert_eq!(unsaid.0, Some(code), "{command}: {}", unsaid.1);
        assert!(unsaid.1.contains(reached), "{command}: {}", unsaid.1);
        assert_eq!(run(command, Some("none"), None), unsaid, "{command}");
        let (code, told) = run(command, None, Some("openssl"));
        assert_eq!(code, Some(2), "{command}: {told}");
        assert!(told.contains(OPTION), "{command}: {told}");
    }
}

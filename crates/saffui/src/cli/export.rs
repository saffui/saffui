//! `saffui chronicle export`: copy the audit chain of a realm, up to a head
//! its node signs, to a file that grows.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use api::{AuditEvents, AuditHead};
use clap::Args;
use saffui_core::chronicle::record::{CopiedEvent, CopiedHead, MOST_LINE_BYTES};
use saffui_core::chronicle::walk::NamedKeys;
use saffui_core::instant::write_instant;
use saffui_core::ports::clock::Clock;
use saffui_core::tenancy::RealmName;

use crate::cli::api_client::{ANSWER_LIMIT, AdminSession, CALL_PATIENCE, CallFailure};
use crate::cli::chronicle::{list_second_key, read_key_id};
use crate::cli::kept_copy::{CopyError, EventSource, ExtendedCopy, KeptCopy};
use crate::cli::output::neutralize;
use crate::cli::serve::read_variable;
use crate::config::client::{
    CLIENT_ID, CLIENT_SECRET, ClientCredentials, ClientSettingError, SERVER, resolve_credentials,
    resolve_server,
};
use crate::wiring::{SystemClock, WiringError, wire_verification};

/// How far apart two calls start: under the pace an address keeps for long,
/// so that a node never refuses one, and leaves room for the others.
const CALL_SPACING: Duration = Duration::from_millis(250);
/// How many times a busy node is called again, and the most waited each time.
const MOST_WAITS: u32 = 10;
const LONGEST_WAIT: Duration = Duration::from_secs(30);
/// How long a page may take: a mebibyte and more, maybe through a slow tunnel.
const PAGE_PATIENCE: Duration = Duration::from_mins(1);

#[derive(Args)]
#[command(after_help = format!(
    "The client is named by {CLIENT_ID}, and its secret by {CLIENT_SECRET}, a reference: file:///path or env://NAME.\n\
     The secret is sent to whatever listens on that port: run this on a machine no other account uses.\n\
     Exit codes: 0 the file ends at a head signed now, 1 not known: run it again, 2 an option or a setting written wrong, or a file that is no export of this realm, is held by another command or may be read by others, 3 authentication missing or failed, 4 the chain no longer continues the file (verdict diverged), or refused, 5 a node that has no such routes, 6 a second signature that the library here does not check."
))]
pub(crate) struct ExportOptions {
    /// The name of the realm.
    #[arg(long, value_name = "NAME")]
    realm: String,
    /// The file to make, or to go on with.
    #[arg(long, value_name = "FILE")]
    to: PathBuf,
    /// The kid of a key that may sign the head of the chain, noted elsewhere
    /// than in the file. Repeat it for each one.
    #[arg(long = "key", value_name = "KID", required = true)]
    #[arg(allow_hyphen_values = true, value_parser = read_key_id)]
    keys: Vec<String>,
    /// The same for a key of the second signature of the head: the node has to
    /// give one. The answer that made that key says its kid.
    #[arg(long = "pq-key", value_name = "KID")]
    #[arg(allow_hyphen_values = true, value_parser = read_key_id)]
    pq_keys: Vec<String>,
    #[arg(
        long,
        value_name = "URL",
        help = format!("Where a node answers, as http://127.0.0.1:PORT or http://[::1]:PORT [env: {SERVER}]")
    )]
    server: Option<String>,
}

#[derive(Debug, thiserror::Error)]
enum ExportError {
    #[error("--realm: {0}")]
    Realm(&'static str),
    #[error(transparent)]
    Setting(#[from] ClientSettingError),
    #[error(transparent)]
    Wiring(#[from] WiringError),
    #[error(transparent)]
    Copy(#[from] CopyError),
}

impl ExportError {
    fn exit_status(&self) -> u8 {
        match self {
            Self::Setting(
                ClientSettingError::ClientMissing | ClientSettingError::SecretMissing,
            ) => 3,
            Self::Realm(_) | Self::Setting(_) => 2,
            Self::Wiring(_) => 1,
            Self::Copy(error) => error.exit_status(),
        }
    }
}

/// Runs `chronicle export` to its end and returns the exit code of the process.
pub(crate) fn run_command(options: &ExportOptions) -> ExitCode {
    let exported = export_chain(options);
    let told = io::stdout().write_all(tell_outcome(&exported).as_bytes());
    match exported {
        Ok(_) if told.is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            let _ = writeln!(io::stderr(), "error: {error}");
            ExitCode::from(error.exit_status())
        }
    }
}

fn export_chain(options: &ExportOptions) -> Result<ExtendedCopy, ExportError> {
    let realm = RealmName::parse(&options.realm)
        .map_err(|failure| ExportError::Realm(failure.code.message()))?;
    let server = resolve_server(options.server.as_deref(), read_variable)?;
    let credentials = resolve_credentials(read_variable)?;
    let (digester, signer) = wire_verification()?;
    let clock = SystemClock(Instant::now());
    let named = NamedKeys {
        first: &options.keys,
        second: &options.pq_keys,
    };
    // The copy first: a file that is no export of its own sends no secret.
    let copy = KeptCopy::open(&options.to, named, &clock, &digester, &signer)?;
    let session = AdminSession::sign_in(server, realm, &credentials).map_err(CopyError::from)?;
    let mut source = NodeSource {
        session,
        credentials: &credentials,
        clock: &clock,
        wait: &thread::sleep,
        called: None,
    };
    Ok(copy.extend(&mut source)?)
}

/// One pair a line: what comes from the node or the file is escaped.
fn tell_outcome(exported: &Result<ExtendedCopy, ExportError>) -> String {
    let mut told = String::new();
    let mut tell = |name: &str, value: &str| {
        let _ = writeln!(told, "{name} {}", neutralize(value));
    };
    match exported {
        Ok(copy) => {
            tell("verdict", "extended");
            tell("tenant_id", &copy.header.tenant_id);
            tell("realm_id", &copy.header.realm_id);
            tell("events", &copy.head.seq.to_string());
            tell("added", &copy.added.to_string());
            tell("kid", &copy.head.key_id);
            tell("signed_at", &write_instant(copy.head.signed_at));
            if let Some((name, key_id)) = list_second_key(&copy.head) {
                tell(name, key_id);
            }
        }
        Err(ExportError::Copy(CopyError::Diverged { found, set_aside })) => {
            tell("verdict", "diverged");
            tell("reason", found.reason.name());
            if let Some((name, key_id)) = found.reason.unnamed_key() {
                tell(name, key_id);
            }
            tell("at_seq", &found.at_seq.to_string());
            tell("signed_to", &found.signed_to.to_string());
            match set_aside {
                Some(Ok(path)) => tell("set_aside", &path.to_string_lossy()),
                Some(Err(error)) => tell("not_set_aside", &error.to_string()),
                None => {}
            }
        }
        Err(_) => {}
    }
    told
}

/// The chain of a realm as its node answers it.
struct NodeSource<'a> {
    session: AdminSession,
    credentials: &'a ClientCredentials,
    clock: &'a dyn Clock,
    wait: &'a dyn Fn(Duration),
    /// When the last call started, by the clock that never goes back.
    called: Option<Duration>,
}

impl NodeSource<'_> {
    /// Reads an answer at the pace a node allows.
    fn read(&mut self, path: &str, limit: u64, patience: Duration) -> Result<String, CallFailure> {
        let (mut waits, mut renewed) = (0, false);
        loop {
            if let Some(called) = self.called {
                let since = self.clock.read_monotonic().saturating_sub(called);
                (self.wait)(CALL_SPACING.saturating_sub(since));
            }
            self.called = Some(self.clock.read_monotonic());
            match self.session.read(path, limit, patience) {
                Err(CallFailure::Busy(_, wait)) if waits < MOST_WAITS => {
                    waits += 1;
                    (self.wait)(wait.min(LONGEST_WAIT));
                }
                // A token lives a few minutes, less than a long export.
                Err(CallFailure::Unauthenticated) if !renewed => {
                    self.session.renew(self.credentials)?;
                    renewed = true;
                }
                answered => return answered,
            }
        }
    }
}

impl EventSource for NodeSource<'_> {
    fn ask_head(&mut self, twice: bool) -> Result<CopiedHead, CallFailure> {
        let asked = if twice { "?pq=1" } else { "" };
        let path = format!("/audit/head{asked}");
        let answer = self.read(&path, ANSWER_LIMIT, CALL_PATIENCE)?;
        let read: AuditHead = serde_json::from_str(&answer).map_err(|_| CallFailure::Unreadable)?;
        // Both of the second pair or neither, which is all that is asked once.
        let (has_head, has_key) = (read.pq_head.is_some(), read.pq_key.is_some());
        if has_head != has_key || has_head && !twice {
            return Err(CallFailure::Unreadable);
        }
        Ok(CopiedHead {
            head: read.head,
            key: read.key,
            pq_head: read.pq_head,
            pq_key: read.pq_key,
        })
    }

    fn read_events(&mut self, after: i64) -> Result<Vec<CopiedEvent>, CallFailure> {
        let path = format!("/audit/events?after={after}&max=500");
        let answer = self.read(&path, MOST_LINE_BYTES as u64, PAGE_PATIENCE)?;
        let read = serde_json::from_str(&answer).map_err(|_| CallFailure::Unreadable);
        let AuditEvents { items } = read?;
        let events = items.into_iter().map(|event| CopiedEvent {
            seq: event.seq,
            hash: event.hash,
            envelope: event.envelope,
        });
        Ok(events.collect())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use saffui_core::chronicle::walk::{BreakReason, ChronicleBreak};
    use saffui_core::secret::Secret;
    use saffui_core::tenancy::RealmName;
    use saffui_core::testkit::clock::FixedClock;

    use super::{NodeSource, tell_outcome};
    use crate::cli::api_client::tests::serve_answers;
    use crate::cli::api_client::{AdminSession, CallFailure};
    use crate::cli::kept_copy::{CopyError, EventSource};
    use crate::config::client::{ClientCredentials, resolve_server};

    const TOKEN: (&str, &str) = ("200 OK", r#"{"access_token":"t0ken"}"#);
    const HEAD: (&str, &str) = ("200 OK", r#"{"head":"h","key":{}}"#);
    const TWICE: (&str, &str) = (
        "200 OK",
        r#"{"head":"h","key":{},"pq_head":"p","pq_key":{}}"#,
    );
    const EXPIRED: (&str, &str) = ("401 Unauthorized", "");

    /// Asks for a head signed twice then, 100 ms later, once, of a node that
    /// gives these answers. Returns the end, each wait, and the later calls.
    fn ask(answers: &[(&str, &str)]) -> (String, Vec<u128>, Vec<String>) {
        let answers = [&[TOKEN], answers].concat();
        let answers = answers.iter().map(|(status, body)| {
            let more = format!("Connection: close\r\nContent-Length: {}", body.len());
            format!("HTTP/1.1 {status}\r\n{more}\r\n\r\n{body}")
        });
        let (node, calls) = serve_answers(answers.map(String::into_bytes).collect());
        let server = resolve_server(Some(&format!("http://{node}")), |_| None).expect("a node");
        let credentials = ClientCredentials {
            client_id: "operator".to_owned(),
            secret: Secret::new(b"s3cret".to_vec()),
        };
        let realm = RealmName::parse("acme").expect("a realm name");
        let (clock, waited) = (FixedClock::default(), RefCell::new(Vec::new()));
        let mut source = NodeSource {
            session: AdminSession::sign_in(server, realm, &credentials).expect("a session"),
            credentials: &credentials,
            clock: &clock,
            wait: &|time| {
                clock.advance(time);
                waited.borrow_mut().push(time.as_millis());
            },
            called: None,
        };
        let told = source.ask_head(true).and_then(|_| {
            clock.advance(Duration::from_millis(100));
            source.ask_head(false)
        });
        let refuse = |refused: CallFailure| format!("{} {refused}", refused.exit_status());
        let told = told.map_or_else(refuse, |head| head.head);
        (told, waited.take(), calls.try_iter().skip(1).collect())
    }

    #[test]
    fn a_node_is_called_at_its_pace_and_a_busy_one_a_few_times_more_and_never_for_long() {
        let later = ("429 Slow\r\nRetry-After: 99999999", "");
        let busy = ("503 Busy\r\nRetry-After: 2", "");
        let (told, waited, calls) = ask(&[HEAD, busy, later, HEAD]);
        assert_eq!((told.as_str(), calls.len()), ("h", 4));
        assert_eq!(waited, [150, 2_000, 0, 30_000, 0]);
        for (call, asked) in [(0, "?pq=1"), (1, "")] {
            let expected = format!("GET /admin/v1/realms/acme/audit/head{asked} HTTP/1.1\r\n");
            assert!(calls[call].starts_with(&expected), "{}", calls[call]);
        }
        assert!(calls[0].contains("Bearer t0ken\r\n"), "{}", calls[0]);
        let (told, waited, calls) = ask(&[later; 11]);
        assert_eq!(told, "1 the node answered 429, and to come back later");
        assert_eq!((waited.iter().sum::<u128>(), calls.len()), (300_000, 11));
    }

    #[test]
    fn a_divergence_is_told_in_whole_lines() {
        let tell = |set_aside| {
            let found = ChronicleBreak {
                reason: BreakReason::KeyNotNamed { key_id: "k".into() },
                at_seq: 7,
                signed_to: 3,
            };
            tell_outcome(&Err(CopyError::Diverged { found, set_aside }.into()))
        };
        let expected = "verdict diverged\nreason key_not_named\nkid k\nat_seq 7\nsigned_to 3\n";
        let told = tell(Some(Ok("a\nb".into())));
        assert_eq!(told, format!("{expected}set_aside a\\u{{a}}b\n"));
        let told = tell(Some(Err(std::io::ErrorKind::StorageFull.into())));
        assert_eq!(told, format!("{expected}not_set_aside no storage space\n"));
    }

    #[test]
    fn a_token_that_expired_is_asked_for_again_once() {
        let (told, _, calls) = ask(&[HEAD, EXPIRED, TOKEN, HEAD]);
        assert_eq!((told.as_str(), calls.len()), ("h", 4));
        let (told, _, calls) = ask(&[HEAD, EXPIRED, TOKEN, EXPIRED]);
        assert!(told.starts_with("3 ") && calls.len() == 4, "{told}");
    }

    #[test]
    fn an_answer_that_is_no_head_says_how_the_command_ends() {
        let unread = "1 the node answered what this command";
        for (status, body, expected) in [
            ("409 Conflict", "", "4 refused: the node finds that its"),
            ("200 OK", "{}", unread),
            ("200 OK", r#"{"head":"h","key":{},"pq_head":"p"}"#, unread),
            ("200 OK", r#"{"head":"h","key":{},"pq_key":{}}"#, unread),
        ] {
            let (told, _, calls) = ask(&[(status, body)]);
            assert!(told.starts_with(expected) && calls.len() == 1, "{told}");
        }
        // The second pair is read where it was asked for, and nowhere else.
        assert_eq!(ask(&[TWICE, HEAD]).0, "h");
        assert!(ask(&[TWICE, TWICE]).0.starts_with(unread));
    }
}

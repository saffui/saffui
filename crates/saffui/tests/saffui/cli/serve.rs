//! Journeys through the real binary: `serve`, from its settings to its exit.

use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::mem;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::mpsc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use crypto::adapters::soft_server::SoftAuthority;
use pgcore::migrate::{EMBEDDED, Migration};
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};

use crate::support::node::{Node, read_address};
use crate::support::{self, database, offers_hybrid};

/// Longer than anything here should take, so that a hang fails instead of lasting.
const PATIENCE: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(20);

/// Port 0 leaves the choice to the system, and the journal says what it chose:
/// no test picks a port that another could be given.
const ANY_PORT: &str = "127.0.0.1:0";
/// The role the migrations run as, which owns every table.
const OWNER: &str = "saffui_owner";
/// What a node warns of when its plane has one place before the check.
const ONE_PLACE: &str = "the callers of one network can hold the one place";

/// A running `serve`. It is killed when the test ends, passed or failed.
struct Serve {
    process: Child,
    /// Standard error, where the journal goes. `None` once a test has closed it.
    journal: Option<BufReader<ChildStderr>>,
    /// What was already read from it.
    heard: String,
    /// The database it serves from, dropped after the process.
    database: Option<TestDatabase>,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Serve {
    /// Starts `serve` on a migrated database of its own, as the serving role.
    fn spawn(configure: impl FnOnce(&mut Command)) -> Self {
        let database = database::create_database(EMBEDDED);
        let url = database.connection_string(APP_ROLE);
        let mut serving = Self::spawn_without_database(|command| {
            command.env("SAFFUI_DATABASE_URL", url);
            configure(command);
        });
        serving.database = Some(database);
        serving
    }

    fn spawn_without_database(configure: impl FnOnce(&mut Command)) -> Self {
        let mut command = support::saffui_command();
        command
            .arg("serve")
            .env("SAFFUI_PUBLIC_ORIGIN", "http://localhost:8080")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        configure(&mut command);
        let mut process = command.spawn().expect("the saffui binary starts");
        let journal = process.stderr.take().map(BufReader::new);
        Self {
            process,
            journal,
            heard: String::new(),
            database: None,
        }
    }

    /// The first line of the journal. A thread reads it, so that a process which
    /// writes nothing fails the test after `PATIENCE` instead of hanging it.
    fn read_first_line(&mut self) -> String {
        let mut journal = self.journal.take().expect("standard error is open");
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let _ = journal.read_line(&mut line);
            let _ = sender.send((line, journal));
        });
        let (line, journal) = receiver
            .recv_timeout(PATIENCE)
            .expect("serve wrote a first line in time");
        self.journal = Some(journal);
        self.heard.push_str(&line);
        line
    }

    fn send_signal(&self, name: &str) {
        let sent = Command::new("kill")
            .args(["-s", name, &self.process.id().to_string()])
            .status()
            .expect("the kill command runs");
        assert!(sent.success(), "kill -s {name} failed");
    }

    /// The exit code, and everything the process wrote on standard error.
    fn wait_for_exit(mut self) -> (Option<i32>, String) {
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
            if let Some(status) = self.process.try_wait().expect("the process can be polled") {
                break status;
            }
            assert!(Instant::now() < deadline, "serve did not exit in time");
            sleep(PAUSE);
        };
        let mut journal = mem::take(&mut self.heard);
        if let Some(mut unread) = self.journal.take() {
            unread
                .read_to_string(&mut journal)
                .expect("standard error is text");
        }
        (status.code(), journal)
    }
}

/// Starts `serve` on a free port per plane, with `drain_delay` seconds of
/// delay, all given the way `pass_settings` decides. Returns the data address,
/// then the ops one, as the `listening` line of the journal names them.
fn start_serve(
    pass_settings: fn(&mut Command, &str),
    drain_delay: &str,
) -> (Serve, SocketAddr, SocketAddr) {
    let mut serving = Serve::spawn(|command| pass_settings(command, drain_delay));
    let line = serving.read_first_line();
    assert!(
        line.contains(" listening "),
        "serve did not say that it listens: {line:?}"
    );
    let (data, ops) = (read_address(&line, "data="), read_address(&line, "ops="));
    (serving, data, ops)
}

fn pass_as_options(command: &mut Command, drain_delay: &str) {
    command.args(["--listen", ANY_PORT, "--ops-listen", ANY_PORT]);
    command.args(["--drain-delay", drain_delay]);
}

fn pass_as_variables(command: &mut Command, drain_delay: &str) {
    command
        .env("SAFFUI_LISTEN", ANY_PORT)
        .env("SAFFUI_OPS_LISTEN", ANY_PORT)
        .env("SAFFUI_DRAIN_DELAY", drain_delay);
}

/// Each line of a journal without its timestamp: the level, the target, the message.
fn read_journal_lines(journal: &str) -> Vec<&str> {
    journal
        .lines()
        .map(|line| line.split_once(' ').map_or(line, |(_, rest)| rest).trim())
        .collect()
}

/// What a whole run stopped by `signal` writes: these lines and no other.
fn tell_whole_run(data: SocketAddr, ops: SocketAddr, signal: &str) -> [String; 9] {
    let links = if offers_hybrid() {
        "INFO saffui::cli::serve: the TLS links this node opens to webhooks, signal streams, clients and its mail relay offer a hybrid key exchange first, X25519MLKEM768"
    } else {
        "WARN saffui::cli::serve: the TLS links this node opens agree their keys on an elliptic curve alone: the TLS library knows no hybrid group, which OpenSSL has from 3.5 on, or its configuration admits none"
    };
    let library = crypto::adapters::name_link_library();
    [
        format!("INFO saffui::cli::serve: listening data={data} ops={ops}"),
        // Told nothing, these nodes serve what the registry has on by
        // default: no stable capability is off, so none costs a warning.
        r#"INFO saffui::cli::serve: features on="authorization,par,webhooks,hybrid-links" off="session-management,email-sign-in,double-signed-heads""#
            .to_owned(),
        format!(
            "INFO saffui::cli::serve: cryptography library=\"openssl\" version={library:?} links={library:?} left_to_openssl=[]"
        ),
        links.to_owned(),
        // These nodes are told neither to purge nor to relay, and no relay
        // of mail is named to them: they say what that costs.
        "WARN saffui::cli::serve: SAFFUI_RETENTION is off: expired rows are not purged".to_owned(),
        "WARN saffui::cli::serve: SAFFUI_RELAY is off: this node sends nothing of the outbox, no logout token, and nothing to webhooks"
            .to_owned(),
        "INFO saffui::cli::serve: SAFFUI_SMTP_URL is not set: no mail is sent, and what needs one is refused"
            .to_owned(),
        format!("INFO saffui::cli::serve: shutdown requested signal=\"{signal}\""),
        "INFO saffui::cli::serve: shutdown complete".to_owned(),
    ]
}

/// One `GET` on a connection of its own: the status code, or why there is none.
fn request_status(address: SocketAddr, path: &str) -> io::Result<u16> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut status_line = String::new();
    BufReader::new(stream).read_line(&mut status_line)?;
    status_line
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other(format!("not a status line: {status_line:?}")))
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        sleep(PAUSE);
    }
}

/// Runs `serve` with `taken_option` on an address that already listens.
fn assert_taken_address_is_refused(taken_option: &str, free_option: &str) {
    let taken = TcpListener::bind(ANY_PORT).expect("a free port");
    let address = taken.local_addr().expect("a bound address").to_string();

    let refused = Serve::spawn(|command| {
        command.args([taken_option, &address, free_option, ANY_PORT]);
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert!(
        stderr.contains(&format!("cannot listen on {address}")),
        "{address} is not named: {stderr}"
    );
}

#[test]
fn sigterm_fails_readiness_first_serves_through_the_drain_delay_then_exits_with_0() {
    // Long enough for a loaded machine to reach the data plane before the delay is over.
    const DRAIN_DELAY: Duration = Duration::from_secs(4);
    let (serving, data, ops) = start_serve(pass_as_options, &DRAIN_DELAY.as_secs().to_string());

    let signaled_at = Instant::now();
    serving.send_signal("TERM");

    wait_until("readiness reports 503 after SIGTERM", || {
        request_status(ops, "/readyz").ok() == Some(503)
    });
    assert_eq!(
        request_status(data, "/livez").ok(),
        Some(404),
        "the data plane must still answer once readiness has failed, and never serve a probe"
    );

    let (code, journal) = serving.wait_for_exit();
    assert_eq!(code, Some(0), "journal was: {journal}");
    assert!(
        signaled_at.elapsed() >= DRAIN_DELAY,
        "serve exited before its drain delay was over"
    );
    assert_eq!(
        read_journal_lines(&journal),
        tell_whole_run(data, ops, "SIGTERM"),
        "journal was: {journal}"
    );
}

#[test]
fn sigint_asks_for_the_same_shutdown_and_exits_with_0() {
    let (serving, data, ops) = start_serve(pass_as_options, "0");

    serving.send_signal("INT");

    let (code, journal) = serving.wait_for_exit();
    assert_eq!(code, Some(0), "journal was: {journal}");
    assert_eq!(
        read_journal_lines(&journal),
        tell_whole_run(data, ops, "SIGINT"),
        "journal was: {journal}"
    );
}

#[test]
fn every_setting_is_read_from_the_environment_when_no_option_is_given() {
    let (serving, data, ops) = start_serve(pass_as_variables, "0");

    // Port 0 came from the variables: the defaults would have bound 8080 and 8081.
    assert_ne!(data.port(), 8080, "SAFFUI_LISTEN was not read");
    assert_ne!(ops.port(), 8081, "SAFFUI_OPS_LISTEN was not read");
    assert_eq!(
        request_status(data, "/livez").ok(),
        Some(404),
        "the data plane does not answer where the journal says"
    );
    assert_eq!(
        request_status(ops, "/livez").ok(),
        Some(200),
        "the operations plane does not answer where the journal says"
    );

    let signaled_at = Instant::now();
    serving.send_signal("TERM");
    let (code, journal) = serving.wait_for_exit();
    assert_eq!(code, Some(0), "journal was: {journal}");
    assert!(
        signaled_at.elapsed() < Duration::from_secs(5),
        "SAFFUI_DRAIN_DELAY was not read: serve waited for its default delay"
    );
}

#[test]
fn one_address_for_both_planes_is_refused_with_code_2_and_both_settings_named() {
    let refused = Serve::spawn(|command| {
        command.args([
            "--listen",
            "127.0.0.1:8080",
            "--ops-listen",
            "127.0.0.1:8080",
        ]);
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    for setting in [
        "--listen",
        "SAFFUI_LISTEN",
        "--ops-listen",
        "SAFFUI_OPS_LISTEN",
    ] {
        assert!(stderr.contains(setting), "{setting} is not named: {stderr}");
    }
}

#[test]
fn a_root_key_absent_or_given_as_a_value_is_refused_with_code_2() {
    for (reference, said) in [
        (None, "SAFFUI_ROOT_KEY is required"),
        (Some("c2VjcmV0"), "must start with file:// or env://"),
    ] {
        let refused = Serve::spawn(|command| {
            command.env_remove("SAFFUI_ROOT_KEY");
            if let Some(reference) = reference {
                command.env("SAFFUI_ROOT_KEY", reference);
            }
        });

        let (code, stderr) = refused.wait_for_exit();
        assert_eq!(code, Some(2), "stderr was: {stderr}");
        assert!(stderr.contains(said), "{said:?} is not said: {stderr}");
        assert!(!stderr.contains("c2VjcmV0"), "the value is not repeated");
    }
}

#[test]
fn an_unreadable_address_is_named_on_stderr_and_exits_with_2() {
    let refused = Serve::spawn(|command| {
        command.env("SAFFUI_OPS_LISTEN", "nowhere");
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    for named in ["SAFFUI_OPS_LISTEN", "nowhere"] {
        assert!(stderr.contains(named), "{named} is not named: {stderr}");
    }
}

#[test]
fn an_unreadable_drain_delay_is_named_on_stderr_and_exits_with_2() {
    let refused = Serve::spawn(|command| {
        command.args(["--drain-delay", "soon"]);
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    for named in ["--drain-delay", "soon"] {
        assert!(stderr.contains(named), "{named} is not named: {stderr}");
    }
}

#[test]
fn a_number_of_password_hashers_out_of_bounds_is_named_on_stderr_and_exits_with_2() {
    let refused = Serve::spawn(|command| {
        command.env("SAFFUI_PASSWORD_HASHERS", "0");
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains("SAFFUI_PASSWORD_HASHERS: \"0\""),
        "the setting is not named: {stderr}"
    );
}

#[test]
fn a_bound_per_address_out_of_bounds_is_named_on_stderr_and_exits_with_2() {
    for variable in [
        "SAFFUI_SIGN_IN_ATTEMPTS_PER_ADDRESS",
        "SAFFUI_PENDING_SIGN_INS_PER_ADDRESS",
        "SAFFUI_REGISTRATIONS_PER_ADDRESS",
    ] {
        let refused = Serve::spawn(|command| {
            command.env(variable, "1001");
        });

        let (code, stderr) = refused.wait_for_exit();
        assert_eq!(code, Some(2), "stderr was: {stderr}");
        assert!(
            stderr.contains(&format!("{variable}: \"1001\"")),
            "the setting is not named: {stderr}"
        );
    }
}

#[test]
fn a_share_of_the_administration_plane_above_half_the_pool_exits_with_2() {
    let refused = Serve::spawn(|command| {
        command
            .env("SAFFUI_DATABASE_POOL_SIZE", "8")
            .env("SAFFUI_ADMIN_CALLS", "5");
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains(
            "SAFFUI_ADMIN_CALLS is 5, at most half of the database pool and one at least, \
             4 on this node"
        ),
        "the setting is not named: {stderr}"
    );
}

#[test]
fn a_node_says_each_bound_its_variable_set_and_a_node_at_the_defaults_says_none() {
    let database = database::create_database(EMBEDDED);
    let raised = [
        ("SAFFUI_SIGN_IN_ATTEMPTS_PER_ADDRESS", "300"),
        ("SAFFUI_PENDING_SIGN_INS_PER_ADDRESS", "400"),
        ("SAFFUI_REGISTRATIONS_PER_ADDRESS", "200"),
        ("SAFFUI_PUSHES_PER_CLIENT", "1201"),
        ("SAFFUI_PUSHES_PER_REALM", "11"),
    ];
    let mut command = support::saffui_command();
    command.envs(raised);
    let node = Node::start(command, &database);
    for (variable, bound) in raised {
        let said = format!("{variable} is {bound} in every realm of this node");
        assert!(
            node.wait_for_journal_line(&["WARN", &said], PATIENCE)
                .is_some(),
            "{said}"
        );
    }
    drop(node);

    let node = Node::start(support::saffui_command(), &database);
    // Said after the bounds: once it is there, a bound would be too.
    assert!(
        node.wait_for_journal_line(&["SAFFUI_RETENTION is off"], PATIENCE)
            .is_some(),
        "the line said after the bounds"
    );
    assert_eq!(
        node.wait_for_journal_line(&["in every realm of this node"], Duration::ZERO),
        None,
        "a node at the defaults says no bound"
    );
    let told = node.wait_for_journal_line(&[ONE_PLACE], Duration::ZERO);
    assert_eq!(told, None, "a pool of 20 has more than one place");
}

#[test]
fn a_node_whose_plane_has_one_place_before_the_check_says_one_network_can_hold_it() {
    let database = database::create_database(EMBEDDED);
    for (connections, one_place) in [("8", false), ("4", true)] {
        let mut command = support::saffui_command();
        command.env("SAFFUI_DATABASE_POOL_SIZE", connections);
        let node = Node::start(command, &database);
        let after = node.wait_for_journal_line(&["SAFFUI_RETENTION is off"], PATIENCE);
        assert!(after.is_some(), "the line said after the bounds");
        let told = node.wait_for_journal_line(&["WARN", ONE_PLACE], Duration::ZERO);
        assert_eq!(told.is_some(), one_place, "a pool of {connections}");
    }
}

#[test]
fn a_node_says_once_which_links_trust_the_authorities_the_library_is_told_of() {
    let database = database::create_database(EMBEDDED);
    let written = |name: &str| {
        let name = format!("saffui-roots-{name}-{}", std::process::id());
        std::env::temp_dir().join(name)
    };
    let (file, folder) = (written("file.pem"), written("folder"));
    fs::write(&file, SoftAuthority::make("roots").write_pem()).expect("authorities");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("a mode");
    fs::create_dir(&folder).expect("a folder");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).expect("a mode");
    let mut command = support::saffui_command();
    command
        .env("SSL_CERT_FILE", &file)
        .env("SSL_CERT_DIR", &folder);

    let node = Node::start(command, &database);
    node.ask_to_stop();
    let stopped = node.wait_for_journal_line(&["shutdown complete"], PATIENCE);

    let links = "outgoing calls trust the authorities it names, \
                 and so does a verified link to the database, which names no CA file";
    let said = [("SSL_CERT_FILE", &file), ("SSL_CERT_DIR", &folder)].map(|(variable, path)| {
        let said = format!("{variable} is {}: {links}", path.display());
        node.count_journal_lines(&["WARN", &said])
    });
    drop(node);
    let _ = (fs::remove_file(&file), fs::remove_dir(&folder));
    assert!(stopped.is_some(), "the node stopped");
    assert_eq!(said, [1, 1], "each said once");
}

#[test]
fn a_variable_that_is_not_unicode_is_refused_with_code_2_and_does_not_pass_for_absent() {
    let refused = Serve::spawn(|command| {
        command.env("SAFFUI_LISTEN", OsString::from_vec(vec![0xff]));
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains("SAFFUI_LISTEN"),
        "the variable is not named: {stderr}"
    );
}

#[test]
fn a_control_character_in_an_unreadable_value_reaches_stderr_escaped() {
    let refused = Serve::spawn(|command| {
        command.args(["--drain-delay", "\u{1b}[31msoon"]);
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr:?}");
    assert!(
        !stderr.contains('\u{1b}'),
        "the escape character reached standard error: {stderr:?}"
    );
    assert!(
        stderr.contains("\\u{1b}"),
        "the value is not shown escaped: {stderr:?}"
    );
}

#[test]
fn a_data_address_already_taken_is_named_on_stderr_and_exits_with_1() {
    assert_taken_address_is_refused("--listen", "--ops-listen");
}

#[test]
fn an_operations_address_already_taken_is_named_on_stderr_and_exits_with_1() {
    assert_taken_address_is_refused("--ops-listen", "--listen");
}

#[test]
fn serve_help_shows_the_variable_and_the_default_of_every_setting() {
    let output = support::saffui_command()
        .args(["serve", "--help"])
        .output()
        .expect("the saffui binary starts");
    // The help wraps its lines: the breaks are not part of what it says.
    let help = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    assert_eq!(output.status.code(), Some(0));
    for shown in [
        "[env: SAFFUI_LISTEN] [default: 127.0.0.1:8080]",
        "[env: SAFFUI_OPS_LISTEN] [default: 127.0.0.1:8081]",
        "[env: SAFFUI_DRAIN_DELAY] [default: 5]",
    ] {
        assert!(help.contains(shown), "{shown:?} is not in the help: {help}");
    }
}

#[test]
fn a_journal_nobody_reads_does_not_end_the_process_before_its_shutdown() {
    let (mut serving, _data, _ops) = start_serve(pass_as_options, "0");
    // With the reading end closed, every later write to standard error fails.
    drop(serving.journal.take());

    serving.send_signal("TERM");

    let (code, _) = serving.wait_for_exit();
    assert_eq!(code, Some(0), "a failed journal write must not be fatal");
}

#[test]
fn serve_without_a_database_connection_string_exits_with_2_and_names_the_variable() {
    let refused = Serve::spawn_without_database(|command| {
        command.args(["--listen", ANY_PORT, "--ops-listen", ANY_PORT]);
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains("SAFFUI_DATABASE_URL is required"),
        "{stderr}"
    );
}

#[test]
fn serve_refuses_to_start_when_nothing_answers_at_the_database_address() {
    let refused = Serve::spawn_without_database(|command| {
        command.args(["--listen", ANY_PORT, "--ops-listen", ANY_PORT]);
        command.env(
            "SAFFUI_DATABASE_URL",
            "host=127.0.0.1 port=1 user=saffui_app dbname=saffui",
        );
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert!(
        stderr.contains("refusing to serve: the database cannot serve: nothing answers"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("listening"),
        "nothing was announced: {stderr}"
    );
}

#[test]
fn serve_refuses_to_start_under_a_role_that_bypasses_row_security() {
    let database = database::create_database(EMBEDDED);
    let refused = Serve::spawn_without_database(|command| {
        command.args(["--listen", ANY_PORT, "--ops-listen", ANY_PORT]);
        command.env(
            "SAFFUI_DATABASE_URL",
            database.connection_string(MAINTENANCE_ROLE),
        );
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert!(
        stderr.contains("the role saffui_maintenance bypasses row security"),
        "{stderr}"
    );
}

#[test]
fn serve_refuses_to_start_under_the_owner_of_the_tables() {
    let database = database::create_database(EMBEDDED);
    let refused = Serve::spawn_without_database(|command| {
        command.args(["--listen", ANY_PORT, "--ops-listen", ANY_PORT]);
        command.env("SAFFUI_DATABASE_URL", database.connection_string(OWNER));
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert!(
        stderr.contains("the role saffui_owner has the privileges of an owner"),
        "{stderr}"
    );
}

#[test]
fn serve_refuses_to_start_on_a_schema_ahead_of_what_it_knows() {
    let beyond = Migration {
        version: i32::try_from(EMBEDDED.len()).expect("a small count") + 1,
        name: "a_migration_from_the_future",
        sql: "CREATE TABLE from_the_future (id integer PRIMARY KEY);",
    };
    let migrations: Vec<Migration> = EMBEDDED.iter().copied().chain([beyond]).collect();
    let database = database::create_database(&migrations);
    let refused = Serve::spawn_without_database(|command| {
        command.args(["--listen", ANY_PORT, "--ops-listen", ANY_PORT]);
        command.env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE));
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(1), "stderr was: {stderr}");
    assert!(
        stderr.contains("the database schema is ahead of this binary"),
        "{stderr}"
    );
}

#[test]
fn readiness_fails_once_the_database_is_gone_and_liveness_holds() {
    let (mut serving, _data, ops) = start_serve(pass_as_options, "0");
    assert_eq!(request_status(ops, "/readyz").ok(), Some(200));

    // Dropping the database closes every session of the node and refuses the next.
    drop(serving.database.take());

    wait_until("readiness fails", || {
        request_status(ops, "/readyz").ok() == Some(503)
    });
    assert_eq!(
        request_status(ops, "/livez").ok(),
        Some(200),
        "a database that is gone must not get the process restarted"
    );
}

#[test]
fn serve_without_a_public_origin_exits_with_2_and_names_both_ways_to_give_it() {
    let refused = Serve::spawn(|command| {
        command.env_remove("SAFFUI_PUBLIC_ORIGIN");
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    for named in ["--public-origin", "SAFFUI_PUBLIC_ORIGIN"] {
        assert!(stderr.contains(named), "{named} is not named: {stderr}");
    }
}

#[test]
fn a_public_origin_in_clear_to_a_remote_host_is_refused_with_code_2() {
    let refused = Serve::spawn(|command| {
        command.args(["--public-origin", "http://id.example.org"]);
    });

    let (code, stderr) = refused.wait_for_exit();
    assert_eq!(code, Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains("http is accepted for this machine only"),
        "{stderr}"
    );
}

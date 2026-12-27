//! A serving node on a database a test owns, killed when the test ends.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use pgcore::APP_ROLE;
use pgcore::testkit::TestDatabase;

pub const PUBLIC_ORIGIN: &str = "http://localhost:8080";

/// How long a node that is asked to stop is waited for: past it, it never
/// will.
const STOP_PATIENCE: Duration = Duration::from_mins(1);

pub struct Node {
    process: Child,
    journal: Arc<Mutex<Vec<String>>>,
    pub data: SocketAddr,
    pub ops: SocketAddr,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Node {
    /// Starts `serve` on free ports and waits until it says where it listens.
    pub fn start(command: Command, database: &TestDatabase) -> Self {
        Self::start_draining(command, database, 0)
    }

    /// As [`Self::start`], one that goes on serving for as many seconds once
    /// it is asked to stop.
    pub fn start_draining(mut command: Command, database: &TestDatabase, seconds: u32) -> Self {
        command
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--ops-listen",
                "127.0.0.1:0",
            ])
            .args(["--drain-delay", &seconds.to_string()])
            .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // A journey calls the plane faster than an operator would, unless it
        // sets the pace: the brake has tests of its own.
        for (variable, default) in [
            ("SAFFUI_PUBLIC_ORIGIN", PUBLIC_ORIGIN),
            ("SAFFUI_ADMIN_ADDRESS_RATE", "1000"),
            ("SAFFUI_ADMIN_REALM_RATE", "1000"),
        ] {
            if !command.get_envs().any(|(set, _)| set == variable) {
                command.env(variable, default);
            }
        }
        let mut process = command.spawn().expect("the saffui binary starts");
        let mut journal = BufReader::new(process.stderr.take().expect("standard error is piped"));

        // A thread reads, so that a node that says nothing fails the test instead of hanging it.
        let (sender, receiver) = mpsc::channel();
        let kept = Arc::new(Mutex::new(Vec::new()));
        let lines = Arc::clone(&kept);
        thread::spawn(move || {
            let mut line = String::new();
            let _ = journal.read_line(&mut line);
            let _ = sender.send(line);
            // Keeps reading: a node whose journal nobody drains would block on a full pipe.
            let mut rest = String::new();
            while journal.read_line(&mut rest).is_ok_and(|read| read > 0) {
                lines
                    .lock()
                    .expect("the journal of the node")
                    .push(std::mem::take(&mut rest));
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
            ops: read_address(&line, "ops="),
            journal: kept,
            process,
        }
    }

    /// Asks the node to stop, and returns its exit code once it did, and how
    /// long it took. One that does not is killed, and fails the test.
    pub fn stop(mut self) -> (Option<i32>, Duration) {
        let asked = Instant::now();
        self.ask_to_stop();
        loop {
            let stopped = self.process.try_wait().expect("a node that was started");
            if let Some(stopped) = stopped {
                return (stopped.code(), asked.elapsed());
            }
            assert!(asked.elapsed() < STOP_PATIENCE, "the node did not stop");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Asks the node to stop, and waits for nothing.
    pub fn ask_to_stop(&self) {
        let sent = Command::new("kill")
            .args(["-s", "TERM", &self.process.id().to_string()])
            .status()
            .expect("the kill command runs");
        assert!(sent.success(), "the signal was not sent");
    }

    /// Waits up to `patience` for a line of the journal that holds every one of `parts`.
    pub fn wait_for_journal_line(&self, parts: &[&str], patience: Duration) -> Option<String> {
        let deadline = Instant::now() + patience;
        loop {
            let found = self
                .journal
                .lock()
                .expect("the journal of the node")
                .iter()
                .find(|line| parts.iter().all(|part| line.contains(part)))
                .cloned();
            if found.is_some() || Instant::now() >= deadline {
                return found;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// How many lines of the journal read so far hold every one of `parts`.
    pub fn count_journal_lines(&self, parts: &[&str]) -> usize {
        self.journal
            .lock()
            .expect("the journal of the node")
            .iter()
            .filter(|line| parts.iter().all(|part| line.contains(part)))
            .count()
    }
}

/// The address a journal line gives after `key`, as in `data=127.0.0.1:8080`.
pub fn read_address(line: &str, key: &str) -> SocketAddr {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(key))
        .and_then(|address| address.parse().ok())
        .unwrap_or_else(|| panic!("no {key} address in {line:?}"))
}

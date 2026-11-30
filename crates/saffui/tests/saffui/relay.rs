//! Journeys through the real binary: a node is given the role of the relay,
//! or told not to relay, and refuses to serve otherwise; what waits in the
//! outbox reaches the mail relay it is named, and what cannot is said in the
//! journal, without the address it was for.

use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::events::MailContent;
use saffui_core::events::outbox::enqueue_mail;
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;

use crate::support::mail::{Recipients, SLOW_ANSWER, TakenMail, start_mail_relay};
use crate::support::product::{create_realm, wire_app};
use crate::support::{self, database, http, node};

const PATIENCE: Duration = Duration::from_secs(10);

/// Starts `serve` with these settings, and returns its exit code and what
/// it wrote, for a node that refuses before it serves.
fn refuse_to_serve(database: &TestDatabase, settings: &[(&str, &str)]) -> (Option<i32>, String) {
    let mut command = support::saffui_command();
    command
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--ops-listen",
            "127.0.0.1:0",
        ])
        .env_remove("SAFFUI_RELAY")
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN);
    for (name, value) in settings {
        command.env(name, value);
    }
    let mut node = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the saffui binary starts");
    let deadline = Instant::now() + PATIENCE;
    while node.try_wait().expect("a node that was started").is_none() {
        if Instant::now() >= deadline {
            node.kill().expect("a node that serves is stopped");
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let refused = node.wait_with_output().expect("what it wrote");
    (
        refused.status.code(),
        String::from_utf8_lossy(&refused.stderr).into_owned(),
    )
}

#[test]
fn a_node_told_nothing_of_the_relay_or_given_a_role_unfit_for_it_does_not_serve() {
    let database = database::create_database(EMBEDDED);

    let (code, said) = refuse_to_serve(&database, &[]);
    assert_eq!(code, Some(2), "{said}");
    assert!(
        said.contains("SAFFUI_RELAY_DATABASE_URL is required"),
        "{said}"
    );
    assert!(!said.contains("listening"), "{said}");

    let (code, said) = refuse_to_serve(&database, &[("SAFFUI_RELAY", "perhaps")]);
    assert_eq!(code, Some(2), "{said}");
    assert!(said.contains("SAFFUI_RELAY: expected on or off"), "{said}");

    // The two others that bypass row security do other work.
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE] {
        let link = database.connection_string(role);
        let (code, said) = refuse_to_serve(&database, &[("SAFFUI_RELAY_DATABASE_URL", &link)]);
        assert_eq!(code, Some(1), "{role}: {said}");
        assert!(
            said.contains("refusing to serve: the relay link cannot relay"),
            "{role}: {said}"
        );
        assert!(!said.contains("listening"), "{role}: {said}");
    }
}

#[test]
fn a_node_given_the_relay_role_serves_and_one_told_off_says_it_does_not_relay() {
    let database = database::create_database(EMBEDDED);
    let mut relaying = support::saffui_command();
    relaying.env_remove("SAFFUI_RELAY").env(
        "SAFFUI_RELAY_DATABASE_URL",
        database.connection_string(RELAY_ROLE),
    );
    let relaying = node::Node::start(relaying, &database);
    let ready = http::get(relaying.ops, "/readyz").expect("an answer");
    assert_eq!(ready.status, 200, "{}", ready.body);
    // Said after the line of a node told off: once it is there, that would be.
    assert!(
        relaying
            .wait_for_journal_line(&["SAFFUI_SMTP_URL is not set"], PATIENCE)
            .is_some(),
        "no mail relay is named, and the node says what that costs"
    );
    assert_eq!(relaying.count_journal_lines(&["SAFFUI_RELAY is off"]), 0);
    drop(relaying);

    let told_off = node::Node::start(support::saffui_command(), &database);
    assert!(
        told_off
            .wait_for_journal_line(&["WARN", "SAFFUI_RELAY is off"], PATIENCE)
            .is_some()
    );
}

#[test]
fn a_mail_relay_this_build_does_not_reach_is_refused_with_code_2_and_not_repeated() {
    let database = database::create_database(EMBEDDED);
    let from = ("SAFFUI_MAIL_FROM", "no-reply@example.test");
    for (relay, said) in [
        ("smtps://mail.example.test:465", "not served yet"),
        (
            "smtp://mail.example.test:587?tls=required",
            "not served yet",
        ),
        ("smtp://mail.example.test:25", "on this machine alone"),
        ("smtp://10.0.0.1:25", "on this machine alone"),
        ("smtp://localhost:25", "on this machine alone"),
        ("smtp://ada:hunter2@127.0.0.1:25", "no credentials"),
    ] {
        let (code, told) = refuse_to_serve(
            &database,
            &[("SAFFUI_RELAY", "off"), ("SAFFUI_SMTP_URL", relay), from],
        );
        assert_eq!(code, Some(2), "{relay}: {told}");
        assert!(told.contains("SAFFUI_SMTP_URL"), "{relay}: {told}");
        assert!(told.contains(said), "{relay}: {told}");
        assert!(!told.contains("hunter2"), "{told}");
    }
    for (settings, named) in [
        (
            vec![("SAFFUI_SMTP_URL", "smtp://127.0.0.1:25")],
            "SAFFUI_MAIL_FROM is required",
        ),
        (vec![from], "SAFFUI_SMTP_URL is not"),
        (
            vec![
                ("SAFFUI_SMTP_URL", "smtp://127.0.0.1:25"),
                ("SAFFUI_MAIL_FROM", "saffui <no-reply@example.test>"),
            ],
            "SAFFUI_MAIL_FROM: expected an address alone",
        ),
        (
            vec![
                ("SAFFUI_SMTP_URL", "smtp://127.0.0.1:25"),
                from,
                ("SAFFUI_MAIL_COMMAND_TIMEOUT", "301"),
            ],
            "SAFFUI_MAIL_COMMAND_TIMEOUT: \"301\" is not a whole number of seconds from 1 to 300",
        ),
        (
            vec![
                ("SAFFUI_SMTP_URL", "smtp://127.0.0.1:25"),
                from,
                ("SAFFUI_MAIL_MESSAGE_TIMEOUT", "soon"),
            ],
            "SAFFUI_MAIL_MESSAGE_TIMEOUT: \"soon\"",
        ),
    ] {
        let (code, told) = refuse_to_serve(&database, &settings);
        assert_eq!(code, Some(2), "{settings:?}: {told}");
        assert!(told.contains(named), "{settings:?}: {told}");
    }
}

/// The product in process, on the database and under the root key of a node
/// to come, with the realm `acme`.
fn prepare_outbox(database: &TestDatabase) -> (App, RealmScope) {
    run(async {
        let app = wire_app(database, &Secret::new(support::ROOT_KEY_BYTES.to_vec()));
        let scope = create_realm(&app, "acme").await;
        (app, scope)
    })
}

fn run<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(work)
}

/// Writes a message for `ada` in the outbox, sealed as the node will open it.
fn enqueue(app: &App, scope: RealmScope) {
    enqueue_for(app, scope, time::Duration::minutes(10));
}

fn enqueue_for(app: &App, scope: RealmScope, lifetime: time::Duration) {
    run(async {
        let mut work = app.storage.begin(scope).await.expect("a unit of work");
        let content = MailContent {
            to: "ada@example.org".to_owned(),
            subject: "Your code".to_owned(),
            text: "Your code is 123456.\n".to_owned(),
        };
        enqueue_mail(app, work.as_mut(), &content, lifetime)
            .await
            .expect("a message");
        work.commit().await.expect("a commit");
    });
}

pub(crate) fn count_waiting(database: &TestDatabase) -> i64 {
    run(async {
        database
            .plan(RELAY_ROLE)
            .connect_directly()
            .await
            .expect("a connection")
            .query_one("SELECT count(*) FROM outbox_messages", &[])
            .await
            .expect("a count")
            .get(0)
    })
}

/// The command of a node that relays to a mail relay of the loopback at `relay`.
pub(crate) fn write_relaying_command(database: &TestDatabase, relay: SocketAddr) -> Command {
    let mut command = support::saffui_command();
    command
        .env_remove("SAFFUI_RELAY")
        .env(
            "SAFFUI_RELAY_DATABASE_URL",
            database.connection_string(RELAY_ROLE),
        )
        .env("SAFFUI_SMTP_URL", format!("smtp://{relay}"))
        .env("SAFFUI_MAIL_FROM", "no-reply@id.example.test");
    command
}

fn start_relaying(database: &TestDatabase, relay: SocketAddr) -> node::Node {
    node::Node::start(write_relaying_command(database, relay), database)
}

#[test]
fn what_waits_in_the_outbox_reaches_the_mail_relay_of_the_node_and_leaves_the_outbox() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    assert_eq!(count_waiting(&database), 1);
    let (relay, mails) = start_mail_relay(Recipients::Taken);

    let node = start_relaying(&database, relay);

    let mail = mails.recv_timeout(PATIENCE).expect("the message, in time");
    assert_eq!(
        mail.commands,
        [
            "EHLO [127.0.0.1]",
            "MAIL FROM:<no-reply@id.example.test>",
            "RCPT TO:<ada@example.org>",
            "DATA"
        ]
    );
    assert_eq!(mail.read_header("From"), Some("<no-reply@id.example.test>"));
    assert_eq!(mail.read_header("To"), Some("<ada@example.org>"));
    assert_eq!(mail.read_header("Subject"), Some("Your code"));
    assert!(
        mail.read_header("Message-ID")
            .is_some_and(|id| id.ends_with("@id.example.test>")),
        "{}",
        mail.head
    );
    assert_eq!(mail.text, "Your code is 123456.\r\n");
    assert!(
        node.wait_for_journal_line(&["INFO", "relay pass done", "sent=1"], PATIENCE)
            .is_some()
    );
    assert_eq!(count_waiting(&database), 0);

    // Written while the node runs: a pass comes within seconds.
    enqueue(&app, scope);
    // The longest rest of the relay, and little more.
    let second = mails
        .recv_timeout(Duration::from_secs(8))
        .expect("the next message");
    assert_ne!(
        second.read_header("Message-ID"),
        mail.read_header("Message-ID")
    );
    assert_eq!(node.count_journal_lines(&["ada@example.org"]), 0);
    assert_eq!(node.count_journal_lines(&["123456"]), 0);
}

#[test]
fn a_message_given_up_leaves_the_outbox_and_the_journal_says_which_and_not_to_whom() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    // The answer quotes the address: nothing of its text is kept.
    let (relay, _mails) = start_mail_relay(Recipients::Refused);

    let node = start_relaying(&database, relay);

    let realm = format!("realm={}", scope.realm().as_uuid());
    let said = node
        .wait_for_journal_line(&["WARN", "given up", &realm, "message_id="], PATIENCE)
        .expect("the message given up is said");
    assert!(said.contains("RCPT TO was refused with 550"), "{said}");
    for kept in ["ada@example.org", "no such mailbox", "123456", "Your code"] {
        assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
    }
    assert!(
        node.wait_for_journal_line(&["relay pass done", "given_up=1"], PATIENCE)
            .is_some()
    );
    assert_eq!(count_waiting(&database), 0);
}

#[test]
fn a_node_with_no_mail_relay_or_one_that_is_down_leaves_the_message_waiting() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    let mut unnamed = support::saffui_command();
    unnamed.env_remove("SAFFUI_RELAY").env(
        "SAFFUI_RELAY_DATABASE_URL",
        database.connection_string(RELAY_ROLE),
    );
    let unnamed = node::Node::start(unnamed, &database);
    assert!(
        unnamed
            .wait_for_journal_line(&["SAFFUI_SMTP_URL is not set"], PATIENCE)
            .is_some()
    );
    // Its first pass runs at once: given the time of a dozen.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(unnamed.count_journal_lines(&["relay pass"]), 0);
    drop(unnamed);
    assert_eq!(count_waiting(&database), 1, "nothing is claimed");

    let gone = TcpListener::bind("127.0.0.1:0").expect("a port");
    let nobody = gone.local_addr().expect("an address");
    drop(gone);
    let node = start_relaying(&database, nobody);
    let said = node
        .wait_for_journal_line(&["WARN", "waits for another attempt"], PATIENCE)
        .expect("an attempt that failed is said");
    assert!(said.contains("the link failed at the connection"), "{said}");
    assert!(
        node.wait_for_journal_line(&["relay pass done", "given_back=1"], PATIENCE)
            .is_some()
    );
    assert_eq!(node.count_journal_lines(&["ada@example.org"]), 0);
    assert_eq!(count_waiting(&database), 1);
}

/// The command of a node that relays under a root key of its own, which
/// opens nothing the others sealed.
fn write_blind_command(database: &TestDatabase, relay: SocketAddr) -> Command {
    let mut command = write_relaying_command(database, relay);
    command
        .env("SAFFUI_ROOT_KEY", "env://ANOTHER_ROOT_KEY")
        .env(
            "ANOTHER_ROOT_KEY",
            "YW5vdGhlci1qb3VybmV5LXJvb3Qta2V5LTMyYnl0ZXM=",
        );
    command
}

/// Another node may send it: what this one cannot open it leaves there, and
/// says why, once for the whole realm. The two live on.
#[test]
fn a_node_under_another_root_key_keeps_no_message_from_one_that_opens_them() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    for _ in 0..10 {
        enqueue(&app, scope);
    }
    let (relay, mails) = start_mail_relay(Recipients::Taken);

    let stranger = node::Node::start(write_blind_command(&database, relay), &database);
    let said = stranger
        .wait_for_journal_line(&["WARN", "waits for another attempt"], PATIENCE)
        .expect("a message it cannot open is said");
    assert!(
        said.contains("it does not open under the keys this node reads"),
        "{said}"
    );
    assert!(
        stranger
            .wait_for_journal_line(&["relay pass done", "given_back=1 "], PATIENCE)
            .is_some(),
        "one of ten is claimed, and the realm is passed over"
    );
    let lines = stranger.count_journal_lines(&["WARN", "waits for another attempt"]);
    assert_eq!(lines, 1, "one line for a pass");
    assert_eq!(count_waiting(&database), 10);

    let _able = start_relaying(&database, relay);
    // Its first pass, or the next if the other holds one just then.
    receive_mails(&mails, 10, Duration::from_secs(15));
    wait_for_empty_outbox(&database);
}

/// Waits for as many messages, each of which was for `ada`.
fn receive_mails(mails: &mpsc::Receiver<TakenMail>, expected: usize, patience: Duration) {
    let deadline = Instant::now() + patience;
    for received in 0..expected {
        let left = deadline.saturating_duration_since(Instant::now());
        let mail = mails
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("{received} messages of {expected}"));
        assert_eq!(mail.read_header("To"), Some("<ada@example.org>"));
    }
}

/// Waits until what was taken is settled.
fn wait_for_empty_outbox(database: &TestDatabase) {
    let deadline = Instant::now() + PATIENCE;
    while count_waiting(database) > 0 {
        assert!(Instant::now() < deadline, "a message is left");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Two nodes pass over one outbox for as long as both live. What the one
/// claims and cannot send is due at once: the other takes it.
#[test]
fn every_message_leaves_while_the_mail_relay_of_one_node_of_two_is_down() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    let gone = TcpListener::bind("127.0.0.1:0").expect("a port");
    let nobody = gone.local_addr().expect("an address");
    drop(gone);
    enqueue(&app, scope);
    let unable = start_relaying(&database, nobody);
    assert!(
        unable
            .wait_for_journal_line(&["relay pass done", "given_back=1"], PATIENCE)
            .is_some()
    );
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let _able = start_relaying(&database, relay);

    // Over more than a rest of both.
    for _ in 0..9 {
        std::thread::sleep(Duration::from_millis(700));
        enqueue(&app, scope);
    }

    // The longest rest, twice: a message the other held in a pass leaves in the next.
    receive_mails(&mails, 10, Duration::from_secs(15));
    wait_for_empty_outbox(&database);
}

/// The requests in flight have the drain to end, and so has the message at
/// hand: no other is claimed from the signal on.
#[test]
fn a_node_that_drains_claims_no_message_more() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    // Longer than the wait between two passes: one would come.
    let command = write_relaying_command(&database, relay);
    let node = node::Node::start_draining(command, &database, 7);
    node.ask_to_stop();
    assert!(
        node.wait_for_journal_line(&["shutdown requested"], PATIENCE)
            .is_some()
    );

    enqueue(&app, scope);

    assert!(
        node.wait_for_journal_line(&["shutdown complete"], PATIENCE)
            .is_some(),
        "it drains, then stops"
    );
    assert!(mails.try_recv().is_err(), "nothing was sent meanwhile");
    assert_eq!(count_waiting(&database), 1);
    let claimed = run(async {
        database
            .plan(RELAY_ROLE)
            .connect_directly()
            .await
            .expect("a connection")
            .query_one("SELECT attempts FROM outbox_messages", &[])
            .await
            .expect("the message")
            .get::<_, i32>(0)
    });
    assert_eq!(claimed, 0, "nor claimed");
}

/// Another node may relay: it is accepted, and said.
#[test]
fn a_node_that_accepts_mail_and_does_not_relay_says_that_another_must() {
    let database = database::create_database(EMBEDDED);
    let mut command = support::saffui_command();
    command
        .env("SAFFUI_SMTP_URL", "smtp://127.0.0.1:25")
        .env("SAFFUI_MAIL_FROM", "no-reply@id.example.test");

    let node = node::Node::start(command, &database);

    let said = node.wait_for_journal_line(
        &["WARN", "SAFFUI_SMTP_URL is set and SAFFUI_RELAY is off"],
        PATIENCE,
    );
    let said = said.expect("what accepts and does not send is said");
    assert!(
        said.contains("mail is accepted here, and sent by another node or by none"),
        "{said}"
    );
    assert_eq!(node.count_journal_lines(&["SAFFUI_SMTP_URL is not set"]), 0);
}

#[test]
fn the_codes_of_a_realm_are_bounded_by_a_whole_number_a_node_says_when_it_is_not_its_default() {
    let database = database::create_database(EMBEDDED);
    for refused in ["0", "100001", "many"] {
        let (code, said) = refuse_to_serve(
            &database,
            &[
                ("SAFFUI_RELAY", "off"),
                ("SAFFUI_EMAIL_CODES_PER_REALM", refused),
            ],
        );
        assert_eq!(code, Some(2), "{refused}: {said}");
        assert!(
            said.contains("is not a whole number from 1 to 100000"),
            "{refused}: {said}"
        );
    }
    let mut command = support::saffui_command();
    command.env("SAFFUI_EMAIL_CODES_PER_REALM", "7");

    let node = node::Node::start(command, &database);

    let said = node.wait_for_journal_line(
        &[
            "WARN",
            "SAFFUI_EMAIL_CODES_PER_REALM is 7 in every realm of this node",
        ],
        PATIENCE,
    );
    let said = said.expect("a bound that is not its default is said");
    assert!(said.contains("where the default is 5000"), "{said}");
}

#[test]
fn a_message_that_would_expire_before_its_next_attempt_is_given_up_and_the_journal_says_so() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    // The next attempt would come thirty seconds after the first.
    enqueue_for(&app, scope, time::Duration::seconds(25));
    // This one expired before it was claimed: it is counted apart.
    enqueue_for(&app, scope, time::Duration::milliseconds(1));
    let (relay, _mails) = start_mail_relay(Recipients::PutOff);

    let node = start_relaying(&database, relay);

    let put_off = "it would expire before its next attempt: RCPT TO was put off with 451";
    for reason in [put_off, "reason=it expired"] {
        assert!(
            node.wait_for_journal_line(&["WARN", "given up", "message_id=", reason], PATIENCE)
                .is_some(),
            "{reason}"
        );
    }
    let done = ["relay pass done", "given_up=1 expired=1"];
    assert!(node.wait_for_journal_line(&done, PATIENCE).is_some());
    assert_eq!(count_waiting(&database), 0);
}

/// A minute by default for a command and two for a message: the node is told
/// a second of either, the other unsaid.
#[test]
fn a_mail_relay_that_does_not_answer_is_waited_for_as_long_as_the_node_is_told() {
    for variable in ["SAFFUI_MAIL_COMMAND_TIMEOUT", "SAFFUI_MAIL_MESSAGE_TIMEOUT"] {
        let database = database::create_database(EMBEDDED);
        let (app, scope) = prepare_outbox(&database);
        enqueue(&app, scope);
        let (relay, _mails) = start_mail_relay(Recipients::Ignored);
        let mut command = write_relaying_command(&database, relay);
        command.env(variable, "1");

        let node = node::Node::start(command, &database);

        let said = node
            .wait_for_journal_line(&["WARN", "waits for another attempt"], PATIENCE)
            .expect("an attempt that timed out is said");
        assert!(said.contains("timed out"), "{variable}: {said}");
    }
}

/// Waits until a node claimed a message.
fn wait_for_claim(database: &TestDatabase) {
    let count_claimed = || {
        run(async {
            database
                .plan(RELAY_ROLE)
                .connect_directly()
                .await
                .expect("a connection")
                .query_one(
                    "SELECT count(*) FROM outbox_messages WHERE claim_token IS NOT NULL",
                    &[],
                )
                .await
                .expect("a count")
                .get::<_, i64>(0)
        })
    };
    let deadline = Instant::now() + PATIENCE;
    while count_claimed() == 0 {
        assert!(Instant::now() < deadline, "nothing was claimed");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Cut short, it would be claimed until its claim ran out, and sent twice if
/// the mail relay had taken it.
#[test]
fn a_node_told_to_stop_sends_the_message_at_hand_and_no_other_before_it_does() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    enqueue(&app, scope);
    let (relay, mails) = start_mail_relay(Recipients::TakenSlowly);
    let node = start_relaying(&database, relay);
    wait_for_claim(&database);

    let (code, took) = node.stop();

    assert_eq!(code, Some(0));
    assert!(took < SLOW_ANSWER * 4, "{took:?}");
    receive_mails(&mails, 1, Duration::ZERO);
    assert!(
        mails.try_recv().is_err(),
        "the other waits for another node"
    );
    assert_eq!(count_waiting(&database), 1, "what was sent is settled");
}

/// A command may wait a minute for its answer. The node drains for twenty
/// seconds at most after the delay it is told, and the relay has no more.
#[test]
fn a_node_told_to_stop_waits_for_a_mail_relay_that_does_not_answer_until_it_drained() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    let (relay, _mails) = start_mail_relay(Recipients::Ignored);
    let command = write_relaying_command(&database, relay);
    let node = node::Node::start_draining(command, &database, 10);
    wait_for_claim(&database);
    // It drains from when it is asked to, not from when it started.
    std::thread::sleep(Duration::from_secs(1));

    let (code, took) = node.stop();

    assert_eq!(code, Some(0));
    let drain = Duration::from_secs(10 + 20);
    // The delay is in it once: counted again, ten seconds more would pass.
    let late = drain + Duration::from_secs(9);
    assert!(took >= drain && took < late, "{took:?}");
    assert_eq!(count_waiting(&database), 1, "its claim runs out by itself");
}

//! Journeys through the real binary: a node is given the role of the relay,
//! or told not to relay, and refuses to serve otherwise; what waits in the
//! outbox reaches the mail relay it is named, and what cannot is said in the
//! journal, without the address it was for.

use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crypto::adapters::soft_server::{Certified, Intermediate, SoftAuthority, Speech};
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::events::MailContent;
use saffui_core::events::outbox::enqueue_mail;
use saffui_core::secret::Secret;
use saffui_core::tenancy::RealmScope;

use crate::support::mail::{
    PrivateFile, Recipients, SLOW_ANSWER, SMTP_PASSWORD, SMTP_USER, Secured, Start, TakenMail,
    list_written_forms, start_mail_relay, start_secured_relay,
};
use crate::support::product::{create_realm, wire_app};
use crate::support::{self, database, http, node};
use crate::tenancy::run_as;

const PATIENCE: Duration = Duration::from_secs(10);
const AS_NOTICES: &str = "UPDATE outbox_messages SET purpose = 'security_notice'";

/// Starts `serve` with these settings, and returns its exit code and what
/// it wrote, for a node that refuses before it serves.
pub(crate) fn refuse_to_serve(
    database: &TestDatabase,
    settings: &[(&str, &str)],
) -> (Option<i32>, String) {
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
fn a_setting_of_mail_that_cannot_be_used_is_refused_with_code_2_and_not_repeated() {
    let database = database::create_database(EMBEDDED);
    let from = ("SAFFUI_MAIL_FROM", "no-reply@example.test");
    for (relay, said) in [
        ("mail.example.test:465", "expected smtps://host:port"),
        ("smtp://mail.example.test", "expected smtps://host:port"),
        ("smtp://0x7f.1:25", "expected smtps://host:port"),
        (
            "smtp://mail.example.test:587?tls=required",
            "without parameters",
        ),
        ("smtp://ada:hunter2@127.0.0.1:25", "without credentials"),
        (
            "smtps://ada:hunter2@mail.example.test:465",
            "without credentials",
        ),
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

#[test]
fn credentials_and_authorities_that_cannot_be_used_are_refused_with_code_2_and_not_repeated() {
    let database = database::create_database(EMBEDDED);
    let from = ("SAFFUI_MAIL_FROM", "no-reply@example.test");
    let (open, submissions) = (
        ("SAFFUI_SMTP_URL", "smtp://127.0.0.1:25"),
        ("SAFFUI_SMTP_URL", "smtps://mail.example.test:465"),
    );
    let user = ("SAFFUI_SMTP_USER", "hunter2");
    let password = ("SAFFUI_SMTP_PASSWORD", "env://SMTP_SECRET");
    let held = ("SMTP_SECRET", "hunter2");
    let roots = PrivateFile::write(b"hunter2");
    let roots = roots.refer();
    let under = SoftAuthority::make("a root").certify_authority("under", Intermediate::Sound);
    let under = PrivateFile::write(&under.write_pem());
    let under = under.refer();
    for (settings, named) in [
        (
            vec![open, from, user, password, held],
            "SAFFUI_SMTP_USER and SAFFUI_SMTP_PASSWORD are set and SAFFUI_SMTP_URL names a relay reached in clear",
        ),
        (
            vec![submissions, from, user],
            "SAFFUI_SMTP_USER is set and SAFFUI_SMTP_PASSWORD is not",
        ),
        (
            vec![submissions, from, password, held],
            "SAFFUI_SMTP_PASSWORD is set and SAFFUI_SMTP_USER is not",
        ),
        (
            vec![submissions, from, user, ("SAFFUI_SMTP_PASSWORD", "hunter2")],
            "SAFFUI_SMTP_PASSWORD: the reference must start with file:// or env://",
        ),
        (
            vec![submissions, from, user, password],
            "SAFFUI_SMTP_PASSWORD: the variable it names is not set",
        ),
        // A password that reads as the name of a variable.
        (
            vec![
                submissions,
                from,
                user,
                ("SAFFUI_SMTP_PASSWORD", "env://HUNTER2"),
            ],
            "SAFFUI_SMTP_PASSWORD: the variable it names is not set",
        ),
        (
            vec![submissions, from, user, password, ("SMTP_SECRET", "")],
            "SAFFUI_SMTP_PASSWORD: the password is not 1 to 255 printable ASCII characters",
        ),
        (
            vec![user],
            "SAFFUI_SMTP_USER is set and SAFFUI_SMTP_URL is not",
        ),
        (
            vec![submissions, from, ("SAFFUI_TRUST_ROOTS", "/hunter2")],
            "SAFFUI_TRUST_ROOTS: the reference must start with file://",
        ),
        (
            vec![submissions, from, ("SAFFUI_TRUST_ROOTS", &roots)],
            "SAFFUI_TRUST_ROOTS: the file it names holds no certificate",
        ),
        (
            vec![submissions, from, ("SAFFUI_TRUST_ROOTS", &under)],
            "SAFFUI_TRUST_ROOTS: the file it names holds an authority its own key did not sign: only a root is trusted",
        ),
        // Read whatever it is of use to.
        (
            vec![("SAFFUI_TRUST_ROOTS", "file:///no/such/hunter2")],
            "SAFFUI_TRUST_ROOTS: the file it names cannot be read",
        ),
    ] {
        let (code, told) = refuse_to_serve(&database, &settings);
        assert_eq!(code, Some(2), "{settings:?}: {told}");
        assert!(told.contains(named), "{settings:?}: {told}");
        assert!(!told.to_ascii_lowercase().contains("hunter2"), "{told}");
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

/// The body of the message [`enqueue`] writes, as it leaves.
const BODY: &str = "WW91ciBjb2RlIGlzIDEyMzQ1Ni4NCg==";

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
    write_command_to(database, &format!("smtp://{relay}"))
}

/// The command of a node that relays to the mail relay `url` names.
pub(crate) fn write_command_to(database: &TestDatabase, url: &str) -> Command {
    let mut command = support::saffui_command();
    command
        .env_remove("SAFFUI_RELAY")
        .env(
            "SAFFUI_RELAY_DATABASE_URL",
            database.connection_string(RELAY_ROLE),
        )
        .env("SAFFUI_SMTP_URL", url)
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
    assert_eq!(mail.body, [BODY]);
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
    for kept in ["ada@example.org", "123456", BODY] {
        assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
    }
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
    let given_up = ["WARN", "given up", "share=Codes", &realm, "message_id="];
    let said = node
        .wait_for_journal_line(&given_up, PATIENCE)
        .expect("the message given up is said");
    assert!(said.contains("RCPT TO was refused with 550"), "{said}");
    for kept in [
        "ada@example.org",
        "no such mailbox",
        "123456",
        BODY,
        "Your code",
    ] {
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
    run_as(&database, "postgres", AS_NOTICES);

    let gone = TcpListener::bind("127.0.0.1:0").expect("a port");
    let nobody = gone.local_addr().expect("an address");
    drop(gone);
    let node = start_relaying(&database, nobody);
    let waits = ["WARN", "waits for another attempt", "share=Notices"];
    let said = node
        .wait_for_journal_line(&waits, PATIENCE)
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

/// Two nodes pass over one outbox while the one sends. What the other claims
/// and cannot send is due at once: the one takes it.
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
    receive_mails(&mails, 1, Duration::from_secs(15));

    // Until the one that is down met what the other sends, in a pass of its
    // own while that one sends: its rest is twice as long by then.
    let given_back = ["relay pass done", "given_back=1"];
    let met_before = unable.count_journal_lines(&given_back);
    let deadline = Instant::now() + Duration::from_mins(1);
    let mut written = 0;
    while unable.count_journal_lines(&given_back) == met_before {
        assert!(Instant::now() < deadline, "the two never met");
        enqueue(&app, scope);
        written += 1;
        std::thread::sleep(Duration::from_millis(700));
    }
    enqueue(&app, scope);

    // The longest rest, twice: a message the other held in a pass leaves in the next.
    receive_mails(&mails, written + 1, Duration::from_secs(15));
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
fn what_a_realm_is_mailed_is_bounded_by_a_whole_number_a_node_says_when_it_is_not_its_default() {
    let database = database::create_database(EMBEDDED);
    let mut command = support::saffui_command();
    let bounds = [
        ("SAFFUI_EMAIL_CODES_PER_REALM", "100000", "100001", "5000"),
        (
            "SAFFUI_SIGN_IN_LINKS_PER_REALM",
            "1000000",
            "1000001",
            "1000",
        ),
    ];
    for (variable, most, too_many, _) in bounds {
        for refused in ["0", too_many, "many"] {
            let (code, said) =
                refuse_to_serve(&database, &[("SAFFUI_RELAY", "off"), (variable, refused)]);
            assert_eq!(code, Some(2), "{refused}: {said}");
            let told =
                format!("{variable}: \"{refused}\" is not a whole number from 1 to {most}\n");
            assert!(said.contains(&told), "{refused}: {said}");
        }
        command.env(variable, "7");
    }

    let node = node::Node::start(command, &database);

    for (variable, _, _, default) in bounds {
        let told = format!("{variable} is 7 in every realm of this node");
        let said = node.wait_for_journal_line(&["WARN", &told], PATIENCE);
        let said = said.expect("a bound that is not its default is said");
        let default = format!("where the default is {default}");
        assert!(said.contains(&default), "{said}");
    }
}

#[test]
fn a_message_that_would_expire_before_its_next_attempt_is_given_up_and_the_journal_says_so() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    // The next attempt would come thirty seconds after the first.
    enqueue_for(&app, scope, time::Duration::seconds(25));
    // This one expired before it was claimed: it is counted apart.
    enqueue_for(&app, scope, time::Duration::milliseconds(1));
    run_as(&database, "postgres", AS_NOTICES);
    let (relay, _mails) = start_mail_relay(Recipients::PutOff);

    let node = start_relaying(&database, relay);

    let put_off = "it would expire before its next attempt: RCPT TO was put off with 451";
    for reason in [put_off, "reason=it expired"] {
        let given_up = ["WARN", "given up", "share=Notices", "message_id=", reason];
        assert!(
            node.wait_for_journal_line(&given_up, PATIENCE).is_some(),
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
    let authority = SoftAuthority::make("the authority of the operator");
    let roots = PrivateFile::write(&authority.write_pem());
    for variable in ["SAFFUI_MAIL_COMMAND_TIMEOUT", "SAFFUI_MAIL_MESSAGE_TIMEOUT"] {
        for over_tls in [false, true] {
            let database = database::create_database(EMBEDDED);
            let (app, scope) = prepare_outbox(&database);
            enqueue(&app, scope);
            let mut command = if over_tls {
                let secured = Secured {
                    server: authority.certify(&Certified::by_names(&["localhost"]), Speech::Tls13),
                    start: Start::AtOnce,
                    mechanisms: "PLAIN",
                };
                let (relay, _mails, _) = start_secured_relay(Recipients::Ignored, secured);
                let url = format!("smtps://localhost:{}", relay.port());
                write_secured_command(&database, &url, SMTP_PASSWORD, Some(&roots))
            } else {
                let (relay, _mails) = start_mail_relay(Recipients::Ignored);
                write_relaying_command(&database, relay)
            };
            command.env(variable, "1");

            let node = node::Node::start(command, &database);

            let said = node
                .wait_for_journal_line(&["WARN", "waits for another attempt"], PATIENCE)
                .expect("an attempt that timed out is said");
            assert!(said.contains("timed out"), "{variable}: {said}");
        }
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

/// The command of a node that relays over TLS to the mail relay `url` names,
/// and tells it who it is with `password`.
fn write_secured_command(
    database: &TestDatabase,
    url: &str,
    password: &str,
    roots: Option<&PrivateFile>,
) -> Command {
    let mut command = write_command_to(database, url);
    command
        .env("SAFFUI_SMTP_USER", SMTP_USER)
        .env("SAFFUI_SMTP_PASSWORD", "env://SMTP_PASSWORD_OF_THE_JOURNEY")
        .env("SMTP_PASSWORD_OF_THE_JOURNEY", password);
    if let Some(roots) = roots {
        command.env("SAFFUI_TRUST_ROOTS", roots.refer());
    }
    command
}

const WRONG_PASSWORD: &str = "a password nobody takes";

#[test]
fn a_message_reaches_a_relay_over_tls_whatever_its_version_its_start_and_its_mechanism() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    let authority = SoftAuthority::make("the authority of the operator");
    let roots = PrivateFile::write(&authority.write_pem());
    for (speech, version) in [(Speech::Tls12, "TLSv1.2"), (Speech::Tls13, "TLSv1.3")] {
        for (start, scheme) in [(Start::AtOnce, "smtps"), (Start::WhenAsked, "smtp")] {
            for mechanism in ["PLAIN", "LOGIN"] {
                let secured = Secured {
                    server: authority.certify(&Certified::by_names(&["localhost"]), speech),
                    start,
                    mechanisms: mechanism,
                };
                let (relay, mails, told) = start_secured_relay(Recipients::Taken, secured);
                enqueue(&app, scope);
                let url = format!("{scheme}://localhost:{}", relay.port());
                let command = write_secured_command(&database, &url, SMTP_PASSWORD, Some(&roots));

                let _node = node::Node::start(command, &database);

                let mail = mails.recv_timeout(PATIENCE).expect("the message, in time");
                let commands = [
                    "EHLO id.example.test",
                    &format!("AUTH {mechanism}"),
                    "MAIL FROM:<no-reply@id.example.test>",
                    "RCPT TO:<ada@example.org>",
                    "DATA",
                ];
                assert_eq!(mail.commands, commands, "{version} {scheme}");
                assert_eq!(mail.text, "Your code is 123456.\r\n");
                let told = told.lock().expect("what it was told");
                assert_eq!(told.versions, [version], "{scheme} {mechanism}");
                wait_for_empty_outbox(&database);
            }
        }
    }
}

/// The message is given back, and the relay told nothing of it nor of who
/// the node is, whatever made it fail: the journal says which.
#[test]
fn a_relay_that_does_not_prove_who_it_is_is_told_nothing_and_the_journal_says_why() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    let authority = SoftAuthority::make("the authority of the operator");
    let roots = PrivateFile::write(&authority.write_pem());
    let stranger = PrivateFile::write(&SoftAuthority::make("another").write_pem());
    let sound = Certified::by_names(&["localhost"]);
    let expired = Certified {
        lives: (-7_200, -60),
        ..sound
    };
    for (roots, certified, speech, host, why) in [
        (
            None,
            sound,
            Speech::Tls13,
            "localhost",
            "no authority this node trusts vouches for its certificate",
        ),
        (
            Some(&stranger),
            sound,
            Speech::Tls12,
            "localhost",
            "no authority this node trusts vouches for its certificate",
        ),
        (
            Some(&roots),
            sound,
            Speech::Tls13,
            "127.0.0.1",
            "its certificate is for another name",
        ),
        (
            Some(&roots),
            Certified::by_names(&["mail.example.test"]),
            Speech::Tls13,
            "localhost",
            "its certificate is for another name",
        ),
        (
            Some(&roots),
            expired,
            Speech::Tls13,
            "localhost",
            "its certificate, or one that vouches for it, expired or is not valid yet",
        ),
        (
            Some(&roots),
            sound,
            Speech::Tls11,
            "localhost",
            "it speaks no version of TLS this node accepts",
        ),
    ] {
        for start in [Start::AtOnce, Start::WhenAsked] {
            // Written in digits, the loopback is reached in clear.
            if start == Start::WhenAsked && host != "localhost" {
                continue;
            }
            let secured = Secured {
                server: authority.certify(&certified, speech),
                start,
                mechanisms: "PLAIN LOGIN",
            };
            let (relay, _mails, told) = start_secured_relay(Recipients::Taken, secured);
            let scheme = match start {
                Start::AtOnce => "smtps",
                Start::WhenAsked => "smtp",
            };
            let url = format!("{scheme}://{host}:{}", relay.port());
            let command = write_secured_command(&database, &url, WRONG_PASSWORD, roots);

            let node = node::Node::start(command, &database);

            let said = node
                .wait_for_journal_line(&["WARN", "waits for another attempt"], PATIENCE)
                .expect("an attempt that failed is said");
            let expected = format!("the relay did not prove who it is: {why}");
            assert!(said.contains(&expected), "{url}: {said}");
            assert!(
                node.wait_for_journal_line(&["relay pass done", "given_back=1"], PATIENCE)
                    .is_some()
            );
            assert_eq!(count_waiting(&database), 1);
            let told = told.lock().expect("what it was told");
            assert_eq!(told.under_tls, Vec::<String>::new(), "{why}");
            let expected: &[&str] = match start {
                Start::AtOnce => &[],
                Start::WhenAsked => &["EHLO id.example.test\r\n", "STARTTLS\r\n"],
            };
            assert_eq!(told.in_clear, expected, "{why}");
            for kept in list_written_forms(WRONG_PASSWORD) {
                assert_eq!(node.count_journal_lines(&[&kept]), 0, "{kept}");
            }
            for kept in ["ada@example.org", BODY] {
                assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
            }
        }
    }
}

#[test]
fn a_relay_that_offers_no_tls_or_takes_no_credentials_is_handed_nothing_and_the_journal_says_why() {
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    enqueue(&app, scope);
    let authority = SoftAuthority::make("the authority of the operator");
    let roots = PrivateFile::write(&authority.write_pem());
    let start_over_tls = |mechanisms| {
        let secured = Secured {
            server: authority.certify(&Certified::by_names(&["localhost"]), Speech::Tls13),
            start: Start::AtOnce,
            mechanisms,
        };
        start_secured_relay(Recipients::Taken, secured)
    };
    let (clear, _clear_mails) = start_mail_relay(Recipients::Taken);
    let (mute, _mute_mails, _) = start_over_tls("CRAM-MD5 XOAUTH2");
    let (strict, _strict_mails, told) = start_over_tls("PLAIN");
    for (url, why) in [
        (
            format!("smtp://localhost:{}", clear.port()),
            "the relay offers no STARTTLS, and is told nothing in clear",
        ),
        (
            format!("smtps://localhost:{}", mute.port()),
            "the relay offers no way to authenticate that this node knows",
        ),
        (
            format!("smtps://localhost:{}", strict.port()),
            "the relay refused the credentials of this node",
        ),
    ] {
        let command = write_secured_command(&database, &url, WRONG_PASSWORD, Some(&roots));

        let node = node::Node::start(command, &database);

        let said = node
            .wait_for_journal_line(&["WARN", "waits for another attempt"], PATIENCE)
            .expect("an attempt that failed is said");
        assert!(said.contains(why), "{said}");
        assert!(
            node.wait_for_journal_line(&["relay pass done", "given_back=1"], PATIENCE)
                .is_some()
        );
        assert_eq!(count_waiting(&database), 1, "{why}");
        // Nor the text of the other end, nor the address.
        for kept in ["not who you say", "ada@example", BODY] {
            assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
        }
        for kept in list_written_forms(WRONG_PASSWORD) {
            assert_eq!(node.count_journal_lines(&[&kept]), 0, "{kept}");
        }
    }
    let told = told.lock().expect("what it was told");
    assert_eq!(told.under_tls[1], "AUTH PLAIN\r\n");
    let mail = told.under_tls.iter().any(|line| line.starts_with("MAIL"));
    assert!(!mail, "{:?}", told.under_tls);
}

/// The store of the system is named to the node by the library it reads it
/// with, as an operator may.
#[test]
fn the_authorities_a_node_is_given_are_trusted_beside_those_of_its_system() {
    let [system, operator] = ["the system", "the operator"].map(SoftAuthority::make);
    let under = operator.certify_authority("under the operator", Intermediate::Sound);
    let of_the_system = PrivateFile::write(&system.write_pem());
    let of_the_operator = PrivateFile::write(&operator.write_pem());
    let database = database::create_database(EMBEDDED);
    let (app, scope) = prepare_outbox(&database);
    for (authority, roots) in [
        (&system, None),
        (&system, Some(&of_the_operator)),
        (&operator, Some(&of_the_operator)),
        (&under, Some(&of_the_operator)),
    ] {
        let secured = Secured {
            server: authority.certify(&Certified::by_names(&["localhost"]), Speech::Tls13),
            start: Start::AtOnce,
            mechanisms: "",
        };
        let (relay, mails, _) = start_secured_relay(Recipients::Taken, secured);
        enqueue(&app, scope);
        let url = format!("smtps://localhost:{}", relay.port());
        let mut command = write_command_to(&database, &url);
        command.env("SSL_CERT_FILE", of_the_system.path());
        if let Some(roots) = roots {
            command.env("SAFFUI_TRUST_ROOTS", roots.refer());
        }

        let node = node::Node::start(command, &database);

        let mail = mails.recv_timeout(PATIENCE).expect("the message, in time");
        assert_eq!(mail.commands[1], "MAIL FROM:<no-reply@id.example.test>");
        let described = ["INFO", "TLS at once, without credentials: it must take"];
        assert!(node.wait_for_journal_line(&described, PATIENCE).is_some());
        assert_eq!(node.count_journal_lines(&described), 1);
        wait_for_empty_outbox(&database);
    }
}

/// One that is down keeps no node from serving.
#[test]
fn a_node_reaches_its_mail_relay_when_it_has_a_message_and_not_before() {
    let database = database::create_database(EMBEDDED);
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    listener.set_nonblocking(true).expect("a setting");
    let relay = listener.local_addr().expect("an address");
    for url in [
        format!("smtps://localhost:{}", relay.port()),
        format!("smtp://{relay}"),
    ] {
        let node = node::Node::start(write_command_to(&database, &url), &database);

        let ready = http::get(node.ops, "/readyz").expect("an answer");
        assert_eq!(ready.status, 200, "{}", ready.body);
        // Its first pass runs at once: given the time of a dozen.
        std::thread::sleep(Duration::from_millis(500));
        assert!(listener.accept().is_err(), "{url}: a connection was opened");
    }
}

/// Three pairs kept in each of two realms of two tenants, on the signer of
/// the product, which gives a tenant one place: a round signs and writes them
/// all, each in its realm, once.
#[tokio::test]
async fn the_pairs_kept_in_two_tenants_are_signed_by_the_product_each_once() {
    use saffui_core::events::Channel;
    use saffui_core::events::backchannel::deferred::write_deferred_notices;
    use saffui_core::testkit::contract::notices::keep_pairs_to_tell;
    use store::notice_relay::PgNoticeRelay;

    let database = TestDatabase::create(EMBEDDED).await;
    let app = wire_app(&database, &Secret::new(support::ROOT_KEY_BYTES.to_vec()));
    let mut scopes = Vec::new();
    for name in ["acme", "globex"] {
        let scope = create_realm(&app, name).await;
        keep_pairs_to_tell(&app, scope, 3).await;
        scopes.push(scope);
    }
    assert_ne!(scopes[0].tenant(), scopes[1].tenant(), "two tenants");
    let relay = PgNoticeRelay::new(database.plan(RELAY_ROLE), Duration::from_secs(15));

    let round = write_deferred_notices(&app, &relay).await.expect("a round");
    let again = write_deferred_notices(&app, &relay).await.expect("a round");

    assert_eq!((round.written, round.put_off, round.failed), (6, 0, 0));
    assert_eq!(again.written, 0, "removed once written");
    let relay_session = crate::support::product::connect_as(&database, RELAY_ROLE).await;
    let written: i64 = relay_session
        .query_one(
            "SELECT count(*) FROM outbox_messages WHERE channel = $1",
            &[&Channel::BackchannelLogout.name()],
        )
        .await
        .expect("a count")
        .get(0);
    assert_eq!(written, 6);
}

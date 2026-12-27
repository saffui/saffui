//! Journeys through the real binary: a person signed in asks for a code,
//! receives it from the mail relay of the node, types it back, and is told
//! verified to the applications of the realm.

use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use crypto::adapters::soft_server::{Certified, SoftAuthority, Speech};
use pgcore::RELAY_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use saffui_core::testkit::delivery::find_unlisted_markup;

use crate::login::{
    PASSWORD, VERIFIER, ask_operator_token, exchange_code, prepare_realm_with_operator,
    read_passwords_and_events, sign_in, verify_with_published_keys,
};
use crate::relay::{count_waiting, write_command_to, write_relaying_command};
use crate::support::http::{read_header, read_parameter};
use crate::support::mail::{
    PrivateFile, Recipients, SMTP_PASSWORD, SMTP_USER, Secured, Start, TakenMail,
    list_written_forms, start_mail_relay, start_secured_relay,
};
use crate::support::product::connect_as;
use crate::support::{self, database, http, node, read_json};

const PAGE: &str = "/realms/acme/account/email";
const SEND: &str = "/realms/acme/account/email/code";
const CONFIRM: &str = "/realms/acme/account/email/confirm";

/// Signs `ada` in. Returns the cookie of her session, and the claims of the
/// identity token the application is given.
fn sign_in_and_read_identity(node: &node::Node) -> (String, serde_json::Value) {
    let (back, session) = sign_in(node, PASSWORD);
    let location = read_header(&back, "location").expect("a location");
    let code = read_parameter(location, "code").expect("a code");
    let granted = read_json(&exchange_code(node, &code, VERIFIER).body);
    let token = granted["id_token"].as_str().expect("an identity token");
    let (_, claims) = verify_with_published_keys(node, token);
    (session.expect("a session cookie"), claims)
}

fn post(node: &node::Node, path: &str, session: &str, form: &str) -> http::Answer {
    let head = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Cookie", session),
        ("Origin", node::PUBLIC_ORIGIN),
    ];
    http::send_request(node.data, "POST", path, &head, form).expect("an answer")
}

fn show(node: &node::Node, session: &str) -> http::Answer {
    http::send_request(node.data, "GET", PAGE, &[("Cookie", session)], "").expect("an answer")
}

fn read_code(mail: &TakenMail) -> String {
    let (_, rest) = mail.text.split_once("Your code is ").expect("a code");
    let (code, _) = rest.split_once('.').expect("its end");
    assert_eq!(code.len(), 8, "{code}");
    assert!(code.bytes().all(|byte| byte.is_ascii_digit()), "{code}");
    code.to_owned()
}

/// Has `ada` prove their address by a code, from a session of their password.
pub(crate) fn verify_address(node: &node::Node, mails: &mpsc::Receiver<TakenMail>) {
    let session = sign_in(node, PASSWORD).1.expect("a session cookie");
    post(node, SEND, &session, "");
    let mail = mails.recv_timeout(Duration::from_secs(10));
    let code = read_code(&mail.expect("the message, in time"));
    let confirmed = post(node, CONFIRM, &session, &format!("code={code}"));
    assert_eq!(confirmed.status, 200, "{}", confirmed.body);
}

fn mistype(code: &str) -> &'static str {
    if code == "00000000" {
        "00000001"
    } else {
        "00000000"
    }
}

fn list_event_kinds(database: &TestDatabase) -> Vec<String> {
    read_passwords_and_events(database).1
}

/// Makes the code that was sent a minute older, as the owner of the tables: a
/// hand in the database, behind the product.
fn let_a_minute_pass(database: &TestDatabase) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async {
            connect_as(database, "saffui_owner")
                .await
                .batch_execute(
                    "BEGIN;
                     SELECT set_config('saffui.tenant', tenant_id::text, true),
                            set_config('saffui.realm', realm_id::text, true)
                     FROM realm_directory WHERE name = 'acme';
                     UPDATE session_email_challenges SET sent_at = sent_at - interval '1 minute';
                     COMMIT",
                )
                .await
                .expect("a minute");
        });
}

#[test]
fn a_person_receives_a_code_types_it_back_and_is_verified_in_what_the_realm_issues() {
    let database = database::create_database(EMBEDDED);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let command = write_relaying_command(&database, relay);
    prove_an_address(&database, command, &mails);
}

/// The same, through a relay that proves who it is and is told who the node
/// is, in each way and each version it may be. Neither the user nor the
/// password is said by the node, and nothing but `EHLO` and `STARTTLS` is
/// told in clear.
#[test]
fn the_code_reaches_the_person_through_a_relay_over_tls_that_is_told_the_credentials_of_the_node() {
    let authority = SoftAuthority::make("the authority of the operator");
    let roots = PrivateFile::write(&authority.write_pem());
    let password = PrivateFile::write(format!("{SMTP_PASSWORD}\n").as_bytes());
    for (scheme, start, speech, version, mechanisms, mechanism) in [
        (
            "smtps",
            Start::AtOnce,
            Speech::Tls13,
            "TLSv1.3",
            "LOGIN PLAIN",
            "AUTH PLAIN",
        ),
        (
            "smtp",
            Start::WhenAsked,
            Speech::Tls12,
            "TLSv1.2",
            "XOAUTH2 LOGIN",
            "AUTH LOGIN",
        ),
    ] {
        let database = database::create_database(EMBEDDED);
        let secured = Secured {
            server: authority.certify(&Certified::by_names(&["localhost"]), speech),
            start,
            mechanisms,
        };
        let (relay, mails, told) = start_secured_relay(Recipients::Taken, secured);
        let url = format!("{scheme}://localhost:{}", relay.port());
        let mut command = write_command_to(&database, &url);
        command
            .env("SAFFUI_TRUST_ROOTS", roots.refer())
            .env("SAFFUI_SMTP_USER", SMTP_USER)
            .env("SAFFUI_SMTP_PASSWORD", password.refer());

        let (node, mail) = prove_an_address(&database, command, &mails);

        assert_eq!(mail.commands[1], mechanism);
        let told = told.lock().expect("what it was told");
        assert_eq!(told.versions, [version]);
        match start {
            Start::AtOnce => assert!(told.in_clear.is_empty(), "{:?}", told.in_clear),
            Start::WhenAsked => {
                assert_eq!(told.in_clear, ["EHLO id.example.test\r\n", "STARTTLS\r\n"]);
            }
        }
        assert_eq!(told.under_tls[0], "EHLO id.example.test\r\n");
        let mut lines = told.in_clear.iter().chain(&told.under_tls);
        assert!(!lines.any(|line| line.contains("127.0.0.1")), "its address");
        for kept in list_written_forms(SMTP_PASSWORD) {
            assert_eq!(node.count_journal_lines(&[&kept]), 0, "{kept}");
        }
        let described = match start {
            Start::AtOnce => "TLS at once, with credentials",
            Start::WhenAsked => "STARTTLS required, with credentials",
        };
        let described = ["INFO", "mail goes to localhost:", described];
        let patience = Duration::from_secs(10);
        assert!(node.wait_for_journal_line(&described, patience).is_some());
        assert_eq!(node.count_journal_lines(&described), 1);
    }
}

/// The journey of a code on a node that `command` starts: asked for, received
/// by the relay `mails` come from, typed back. Returns the message.
fn prove_an_address(
    database: &TestDatabase,
    command: Command,
    mails: &mpsc::Receiver<TakenMail>,
) -> (node::Node, TakenMail) {
    let (node, operator) = prepare_realm_with_operator(database, command);
    let (session, identity) = sign_in_and_read_identity(&node);
    assert_eq!(identity["email"], "ada@example.org");
    assert_eq!(identity["email_verified"], false);

    let offered = show(&node, &session);
    assert_eq!(offered.status, 200, "{}", offered.body);
    assert!(
        offered.body.contains("ada@example.org is not verified."),
        "{}",
        offered.body
    );
    let asked = post(&node, SEND, &session, "");
    assert_eq!(asked.status, 200, "{}", asked.body);

    let mail = mails
        .recv_timeout(Duration::from_secs(10))
        .expect("the message, in time");
    assert_eq!(mail.read_header("To"), Some("<ada@example.org>"));
    assert_eq!(mail.read_header("Subject"), Some("Your verification code"));
    let code = read_code(&mail);
    assert_eq!(mail.read_header("Content-Language"), Some("en"));
    let html = mail.html.as_ref().expect("an HTML alternative");
    assert!(html.contains("<html lang=\"en\">") && html.contains(&code));
    assert!(html.contains(node::PUBLIC_ORIGIN));
    assert_eq!(find_unlisted_markup(html), None);
    assert!(mail.text.contains(node::PUBLIC_ORIGIN), "{}", mail.text);
    assert!(mail.text.contains("It was asked for on "), "{}", mail.text);
    assert!(
        !asked.body.contains(&code),
        "the code is in the message alone"
    );

    let wrong = mistype(&code);
    let refused = post(&node, CONFIRM, &session, &format!("code={wrong}"));
    assert_eq!(refused.status, 401, "{}", refused.body);
    let confirmed = post(&node, CONFIRM, &session, &format!("code={code}"));
    assert_eq!(confirmed.status, 200, "{}", confirmed.body);
    assert!(
        confirmed.body.contains("Your email address is verified."),
        "{}",
        confirmed.body
    );
    let shown = show(&node, &session);
    assert!(
        shown.body.contains("ada@example.org is verified."),
        "{}",
        shown.body
    );
    let spent = post(&node, CONFIRM, &session, &format!("code={code}"));
    assert_eq!(spent.status, 409, "{}", spent.body);

    let (_, identity) = sign_in_and_read_identity(&node);
    assert_eq!(identity["email"], "ada@example.org");
    assert_eq!(identity["email_verified"], true);

    let kinds = list_event_kinds(database);
    let told = kinds
        .iter()
        .filter(|kind| *kind == "person.email_verified")
        .count();
    assert_eq!(told, 1, "{kinds:?}");
    let bearer = ask_operator_token(&node, &operator);
    let verdict = http::send_request(
        node.data,
        "GET",
        "/admin/v1/realms/acme/audit/verification",
        &[("Authorization", &bearer)],
        "",
    )
    .expect("an answer");
    let report = read_json(&verdict.body);
    assert_eq!(report["intact"], true, "{}", verdict.body);
    assert_eq!(
        report["events"].as_u64(),
        // The token of the operator was issued since the kinds were read.
        u64::try_from(kinds.len()).ok().map(|events| events + 1)
    );
    assert!(
        node.wait_for_journal_line(&["relay pass done", "sent=1"], Duration::from_secs(10))
            .is_some()
    );
    for kept in ["ada@example.org", code.as_str(), "Your code"] {
        assert_eq!(node.count_journal_lines(&[kept]), 0, "{kept}");
    }
    // Nor the code as it leaves.
    for line in &mail.body {
        assert_eq!(node.count_journal_lines(&[line]), 0, "{line}");
    }
    assert_eq!(count_waiting(database), 0);
    assert_eq!(
        node.count_journal_lines(&["a realm was sent every code"]),
        0,
        "4 999 are left"
    );
    (node, mail)
}

#[test]
fn a_realm_preference_sends_a_french_alternative_that_proves_the_address() {
    use base64::Engine as _;

    let database = database::create_database(EMBEDDED);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let command = write_relaying_command(&database, relay);
    let (node, operator) = prepare_realm_with_operator(&database, command);
    let bearer = ask_operator_token(&node, &operator);
    let changed = http::send_request(
        node.data,
        "PUT",
        "/admin/v1/realms/acme/settings/mail",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        r#"{"mail_locale":"fr"}"#,
    )
    .expect("an answer");
    assert_eq!(changed.status, 200, "{}", changed.body);
    let (session, _) = sign_in_and_read_identity(&node);
    assert_eq!(post(&node, SEND, &session, "").status, 200);
    let mail = mails
        .recv_timeout(Duration::from_secs(10))
        .expect("the mail");
    assert_eq!(mail.read_header("Content-Language"), Some("fr"));
    let subject = mail.read_header("Subject").expect("a subject");
    let encoded = subject
        .strip_prefix("=?utf-8?B?")
        .and_then(|word| word.strip_suffix("?="))
        .expect("an RFC 2047 word");
    let subject = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("base64");
    assert_eq!(
        String::from_utf8(subject).expect("UTF-8"),
        "Votre code de v\u{e9}rification"
    );
    let (code, _) = mail
        .text
        .strip_prefix("Votre code est ")
        .and_then(|text| text.split_once('.'))
        .expect("the code is in the text part");
    let html = mail.html.as_ref().expect("an HTML part");
    assert!(html.contains("<html lang=\"fr\">") && html.contains(code));
    assert_eq!(find_unlisted_markup(html), None);
    assert_eq!(
        post(&node, CONFIRM, &session, &format!("code={code}")).status,
        200
    );
}

/// Two sign-ins of `ada`: each is sent a code of its own, and the code of the
/// first is refused in the second and proves her address in the first.
#[test]
fn a_code_is_taken_in_the_sign_in_that_asked_for_it_alone() {
    let database = database::create_database(EMBEDDED);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let command = write_relaying_command(&database, relay);
    let (node, operator) = prepare_realm_with_operator(&database, command);
    let (first, _) = sign_in_and_read_identity(&node);
    let (second, _) = sign_in_and_read_identity(&node);
    let mut codes = Vec::new();
    for session in [&first, &second] {
        let asked = post(&node, SEND, session, "");
        assert_eq!(asked.status, 200, "{}", asked.body);
        let mail = mails
            .recv_timeout(Duration::from_secs(10))
            .expect("its message, in time");
        codes.push(read_code(&mail));
    }

    let taken = post(&node, CONFIRM, &second, &format!("code={}", codes[0]));
    assert_eq!(taken.status, 401, "{}", taken.body);
    let proven = post(&node, CONFIRM, &first, &format!("code={}", codes[0]));
    assert_eq!(proven.status, 200, "{}", proven.body);

    let (_, identity) = sign_in_and_read_identity(&node);
    assert_eq!(identity["email_verified"], true);
    let kinds = list_event_kinds(&database);
    let proofs = kinds.iter().filter(|kind| *kind == "person.email_verified");
    assert_eq!(proofs.count(), 1, "{kinds:?}");
    let bearer = ask_operator_token(&node, &operator);
    let verdict = http::send_request(
        node.data,
        "GET",
        "/admin/v1/realms/acme/audit/verification",
        &[("Authorization", &bearer)],
        "",
    )
    .expect("an answer");
    assert_eq!(read_json(&verdict.body)["intact"], true, "{}", verdict.body);
}

/// Nothing is drawn, kept nor sent for a message that would never leave; and
/// a code another node may have sent is still taken.
#[test]
fn a_deployment_that_names_no_mail_relay_says_so_and_sends_no_code() {
    let database = database::create_database(EMBEDDED);
    let mut command = support::saffui_command();
    command.env_remove("SAFFUI_RELAY").env(
        "SAFFUI_RELAY_DATABASE_URL",
        database.connection_string(RELAY_ROLE),
    );
    let (node, _) = prepare_realm_with_operator(&database, command);
    let (session, _) = sign_in_and_read_identity(&node);

    for answer in [show(&node, &session), post(&node, SEND, &session, "")] {
        assert_eq!(answer.status, 503, "{}", answer.body);
        assert!(
            answer.body.contains("No message can be sent from here."),
            "{}",
            answer.body
        );
    }
    assert_eq!(count_waiting(&database), 0);
    let typed = post(&node, CONFIRM, &session, "code=00000000");
    assert_eq!(typed.status, 401, "{}", typed.body);
}

/// One code is left to the realm: it is sent, and typed wrong until it is
/// spent. The chain says it was, and the journal that no other is sent for
/// now, once.
#[test]
fn the_last_code_of_the_day_of_a_realm_is_said_and_so_is_a_code_typed_wrong_to_its_end() {
    let database = database::create_database(EMBEDDED);
    let (relay, mails) = start_mail_relay(Recipients::Taken);
    let mut command = write_relaying_command(&database, relay);
    command.env("SAFFUI_EMAIL_CODES_PER_REALM", "1");
    let (node, operator) = prepare_realm_with_operator(&database, command);
    let (session, _) = sign_in_and_read_identity(&node);

    assert_eq!(post(&node, SEND, &session, "").status, 200);
    let mail = mails
        .recv_timeout(Duration::from_secs(10))
        .expect("the message, in time");
    let code = read_code(&mail);
    let too_soon = post(&node, SEND, &session, "");
    assert_eq!(too_soon.status, 429, "{}", too_soon.body);
    assert!(
        too_soon
            .body
            .contains("A code was sent less than a minute ago."),
        "told before the codes of the realm: {}",
        too_soon.body
    );
    let_a_minute_pass(&database);
    for _ in 0..3 {
        let refused = post(&node, SEND, &session, "");
        assert_eq!(refused.status, 429, "{}", refused.body);
        assert!(
            refused
                .body
                .contains("As many codes as may be in a day were asked for here."),
            "{}",
            refused.body
        );
    }
    let told = [
        "WARN",
        "a realm was sent every code it may be in a day",
        "codes=1",
    ];
    assert!(
        node.wait_for_journal_line(&told, Duration::from_secs(5))
            .is_some()
    );
    assert_eq!(node.count_journal_lines(&told), 1, "once, not per refusal");

    for _ in 0..5 {
        let form = format!("code={}", mistype(&code));
        assert_eq!(post(&node, CONFIRM, &session, &form).status, 401);
    }
    let late = post(&node, CONFIRM, &session, &format!("code={code}"));
    assert_eq!(late.status, 401, "{}", late.body);
    let kinds = list_event_kinds(&database);
    let count = |name: &str| kinds.iter().filter(|kind| *kind == name).count();
    assert_eq!(count("person.email_code_exhausted"), 1, "{kinds:?}");
    assert_eq!(count("person.email_verified"), 0, "{kinds:?}");
    let bearer = ask_operator_token(&node, &operator);
    let verdict = http::send_request(
        node.data,
        "GET",
        "/admin/v1/realms/acme/audit/verification",
        &[("Authorization", &bearer)],
        "",
    )
    .expect("an answer");
    let report = read_json(&verdict.body);
    assert_eq!(report["intact"], true, "{}", verdict.body);
}

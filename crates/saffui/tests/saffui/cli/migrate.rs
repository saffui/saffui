//! Journeys through the real binary: `migrate`, then a node that serves from
//! what it left; and what the link of `migrate`, `bootstrap` and `operator`
//! to the database trusts.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use crypto::adapters::soft_server::SoftAuthority;
use pgcore::APP_ROLE;
use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;

use crate::support::{self, database};

const OWNER: &str = "saffui_owner";

fn run_migrate(configure: impl FnOnce(&mut Command)) -> Output {
    let mut command = support::saffui_command();
    command.arg("migrate");
    configure(&mut command);
    command.output().expect("the saffui binary starts")
}

#[test]
fn migrate_without_a_connection_string_exits_with_2_and_names_the_variable() {
    let refused = run_migrate(|_| {});

    assert_eq!(refused.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("SAFFUI_MIGRATION_DATABASE_URL is required"),
        "{stderr}"
    );
}

#[test]
fn migrate_brings_an_empty_database_to_the_schema_a_node_then_serves_from() {
    let database = database::create_database(&[]);
    let as_owner = |command: &mut Command| {
        command.env(
            "SAFFUI_MIGRATION_DATABASE_URL",
            database.connection_string(OWNER),
        );
    };

    let first = run_migrate(as_owner);
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        String::from_utf8_lossy(&first.stdout).starts_with("schema at version "),
        "the run says where the schema stands"
    );

    let second = run_migrate(as_owner);
    assert_eq!(second.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&second.stdout).contains("nothing to apply"),
        "a second run applies nothing"
    );

    let mut serving = support::saffui_command()
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--ops-listen",
            "127.0.0.1:0",
        ])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", "http://localhost:8080")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the saffui binary starts");
    let mut first_line = String::new();
    BufReader::new(serving.stderr.take().expect("standard error is piped"))
        .read_line(&mut first_line)
        .expect("a first line of the journal");
    let _ = serving.kill();
    let _ = serving.wait();
    assert!(
        first_line.contains(" listening "),
        "a node serves from the migrated schema: {first_line:?}"
    );
}

/// The server tells the rule that refused and, apart, every value of the row
/// it refused: who migrates is told the first alone.
#[tokio::test]
async fn a_migration_that_fails_names_the_rule_that_refused_and_no_value_of_the_row() {
    let (last, before) = EMBEDDED.split_last().expect("the migrations");
    let version = last.version;
    let database = TestDatabase::create(before).await;
    database
        .plan(OWNER)
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!(
            "ALTER TABLE schema_migrations
                 ADD COLUMN note text NOT NULL DEFAULT 'a value of the row',
                 ADD CONSTRAINT \"migrations\u{1b}ended\" CHECK (version < {version})"
        ))
        .await
        .expect("a row the server refuses");

    let stopped = run_migrate(|command| {
        command.env(
            "SAFFUI_MIGRATION_DATABASE_URL",
            database.connection_string(OWNER),
        );
    });

    assert_eq!(stopped.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&stopped.stderr);
    let told = format!(
        "migration {version} failed and was rolled back: 23514 new row for relation \
         \"schema_migrations\" violates check constraint \"migrations\\u{{1b}}ended\""
    );
    assert!(stderr.contains(&told), "{stderr}");
    assert!(!stderr.contains("a value of the row"), "{stderr}");
}

#[tokio::test]
async fn migrate_refuses_where_everyone_may_create_until_its_command_is_run() {
    let database = TestDatabase::create(&[]).await;
    let owner = database.plan(OWNER);
    let session = owner.connect_directly().await.expect("a connection");
    let grant = "GRANT CREATE ON SCHEMA public TO PUBLIC";
    session.batch_execute(grant).await.expect(grant);
    let link = database.connection_string(OWNER);
    let migrate = || {
        run_migrate(|command| {
            command.env("SAFFUI_MIGRATION_DATABASE_URL", &link);
        })
    };

    let refused = migrate();

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    let command =
        "SET ROLE pg_database_owner; REVOKE CREATE ON SCHEMA public FROM PUBLIC; RESET ROLE;";
    let told = format!(
        "error: cannot migrate: PUBLIC may create objects in SCHEMA public, \
         granted by pg_database_owner: run {command}\n"
    );
    assert_eq!(stderr, told);
    session.batch_execute(command).await.expect(command);
    assert_eq!(migrate().status.code(), Some(0));
}

#[test]
fn migrate_refuses_a_remote_host_without_a_tls_mode() {
    let refused = run_migrate(|command| {
        command.env(
            "SAFFUI_MIGRATION_DATABASE_URL",
            "host=db.example.internal user=saffui_owner password=hunter2 dbname=saffui",
        );
    });

    assert_eq!(refused.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("say the TLS mode"), "{stderr}");
    assert!(
        !stderr.contains("hunter2"),
        "the password is never repeated"
    );
}

/// Runs `arguments` with a CA file that holds one authority, the library told
/// of another, against a server of each: the link to the database ends at the
/// server of the first alone.
fn assert_the_ca_file_alone_is_trusted(arguments: &[&str]) {
    let [named, other] = ["named", "other"].map(SoftAuthority::make);
    let written = |name: &str| {
        let name = format!("saffui-{}-{name}-{}", arguments[0], std::process::id());
        std::env::temp_dir().join(name)
    };
    let files = ["named.pem", "other.pem", "openssl.cnf", "capped.cnf"].map(written);
    let [named_file, other_file, settings, capped] = &files;
    let library = format!(
        "openssl_conf = library\n[library]\nssl_conf = links\n[links]\n\
         system_default = defaults\n[defaults]\nVerifyCAFile = {}\n",
        other_file.display()
    );
    let capped_library = format!("{library}MaxProtocol = TLSv1.2\n");
    let contents = [
        named.write_pem(),
        other.write_pem(),
        library.into_bytes(),
        capped_library.into_bytes(),
    ];
    for (path, content) in files.iter().zip(contents) {
        fs::write(path, content).expect("a file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).expect("a mode");
    }
    let end = |variable: &str, value: &PathBuf, serving: &SoftAuthority| {
        let (port, told) = database::answer_as_a_database(serving);
        let link = format!("host=localhost hostaddr=127.0.0.1 port={port} user={OWNER}");
        let ran = support::saffui_command()
            .args(arguments)
            .env("SAFFUI_MIGRATION_DATABASE_URL", &link)
            .env("SAFFUI_DATABASE_URL", &link)
            .env("SAFFUI_PUBLIC_ORIGIN", "http://localhost:8080")
            .env("SAFFUI_DATABASE_TLS", "verify-full")
            .env("SAFFUI_DATABASE_CA_FILE", named_file)
            .env(variable, value)
            .output()
            .expect("the saffui binary starts");
        let stderr = String::from_utf8_lossy(&ran.stderr);
        let said = format!("{arguments:?}, nothing answers past TLS: {stderr}");
        assert_eq!(ran.status.code(), Some(1), "{said}");
        told.recv_timeout(Duration::from_secs(10))
    };
    // The other authority, as the library is told of it: a file of its own,
    // or one its settings name. The second guards a rule of the library, and
    // no line of saffui.
    let told_of_other = [("SSL_CERT_FILE", other_file), ("OPENSSL_CONF", settings)];
    let ended = told_of_other.map(|(variable, value)| {
        (
            variable,
            [&named, &other].map(|serving| end(variable, value, serving)),
        )
    });
    // The same settings, capped below the version the server speaks: what
    // stops the link proves that they reach it.
    let capped_ended = end("OPENSSL_CONF", capped, &named);
    let _ = files.map(fs::remove_file);

    for (variable, ended) in ended {
        assert_eq!(
            ended,
            [Ok(true), Ok(false)],
            "{arguments:?}, {variable}: the server of the named authority alone"
        );
    }
    assert_eq!(
        capped_ended,
        Ok(false),
        "{arguments:?}, OPENSSL_CONF: the settings are read"
    );
}

#[test]
fn migrate_trusts_the_ca_file_it_names_and_it_alone() {
    assert_the_ca_file_alone_is_trusted(&["migrate"]);
}

#[test]
fn bootstrap_trusts_the_ca_file_it_names_and_it_alone() {
    assert_the_ca_file_alone_is_trusted(&["bootstrap", "--tenant", "acme", "--realm", "acme"]);
}

#[test]
fn operator_trusts_the_ca_file_it_names_and_it_alone() {
    assert_the_ca_file_alone_is_trusted(&[
        "operator",
        "grant",
        "--realm",
        "acme",
        "--client",
        "c",
        "--capability",
        "key:write",
    ]);
}

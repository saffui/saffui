//! What a row of the outbox may hold, and which role writes and reads what
//! of it.

use pgcore::{APP_ROLE, RELAY_ROLE};
use saffui_core::directory::email::EmailChallenge;
use saffui_core::events::relay::{Relay, RelayReport};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::contract::outbox::Passage;
use saffui_core::testkit::delivery::{RecordingMailer, run_unhurried_pass};
use saffui_core::testkit::fixtures::{create_person, create_realm};
use time::Duration;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;

use super::{OWNER, count_waiting, enqueue, prepare};
use crate::support::{self, connect};

async fn open_scope(session: &Client, scope: RealmScope) {
    session
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true)",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a scoped transaction");
}

/// The role that serves writes in the outbox of its realm, and nothing else:
/// it reads no message back, its own included, and changes and removes none.
#[tokio::test]
async fn the_role_that_serves_writes_the_outbox_of_its_realm_and_reads_none_of_it_back() {
    let (app, database, acme) = prepare(1).await;
    let globex = create_realm(&app, "globex").await;
    let session = connect(&database, APP_ROLE).await;

    for statement in [
        "SELECT count(*) FROM outbox_messages",
        "SELECT message_id FROM outbox_messages",
        "SELECT purpose FROM outbox_messages",
        "UPDATE outbox_messages SET next_attempt_at = now() + interval '1 hour'",
        "UPDATE outbox_messages SET attempts = 0",
        "DELETE FROM outbox_messages",
        "INSERT INTO outbox_messages SELECT * FROM outbox_messages",
        "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, sealed_content,
                                      expires_at)
         VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 'email', '',
                 now() + interval '1 minute') RETURNING sealed_content",
        "TRUNCATE outbox_messages",
    ] {
        open_scope(&session, acme).await;
        let refused = session
            .execute(statement, &[])
            .await
            .expect_err("a statement the serving role may not run");
        session.batch_execute("ROLLBACK").await.expect("a rollback");
        assert_eq!(
            refused.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{statement}: {refused}"
        );
    }
    // Nor what the relay keeps of a row, the instants the database writes
    // included: it would decide for how long and how often it is tried.
    for (column, value) in [
        ("attempts", "2147483647"),
        ("next_attempt_at", "'-infinity'"),
        ("claimed_until", "'infinity'"),
        ("claim_token", "gen_random_uuid()"),
        ("created_at", "'20000-01-01'"),
    ] {
        open_scope(&session, acme).await;
        let refused = session
            .batch_execute(&format!(
                "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel,
                                              sealed_content, expires_at, {column})
                 VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(),
                         'email', '', now() + interval '1 minute', {value})"
            ))
            .await
            .expect_err("a column the serving role may not write");
        session.batch_execute("ROLLBACK").await.expect("a rollback");
        assert_eq!(
            refused.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{column}: {refused}"
        );
    }
    let write = "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, client_id,
                                              self_registered, sealed_content, expires_at)
                 VALUES ($1, $2, gen_random_uuid(), $3,
                         CASE WHEN $3 = 'backchannel-logout' THEN 'posted' END,
                         CASE WHEN $3 = 'backchannel-logout' THEN false END, '',
                         now() + interval '1 minute')";
    let (tenant, realm) = (acme.tenant().as_uuid(), acme.realm().as_uuid());
    let foreign = (globex.tenant().as_uuid(), globex.realm().as_uuid());
    for (tenant, realm, channel, code) in [
        (
            foreign.0,
            foreign.1,
            "email",
            SqlState::INSUFFICIENT_PRIVILEGE,
        ),
        (tenant, foreign.1, "email", SqlState::INSUFFICIENT_PRIVILEGE),
        (foreign.0, realm, "email", SqlState::INSUFFICIENT_PRIVILEGE),
        (tenant, realm, "sms", SqlState::CHECK_VIOLATION),
    ] {
        open_scope(&session, acme).await;
        let refused = session
            .execute(write, &[&tenant, &realm, &channel])
            .await
            .expect_err("a row of another scope, or of no channel");
        session.batch_execute("ROLLBACK").await.expect("a rollback");
        assert_eq!(refused.code(), Some(&code), "{refused}");
    }
    for channel in ["email", "backchannel-logout"] {
        open_scope(&session, acme).await;
        let written = session.execute(write, &[&tenant, &realm, &channel]).await;
        assert_eq!(written.expect("a row of its realm"), 1, "{channel}");
        session.batch_execute("ROLLBACK").await.expect("a rollback");
    }
    assert_eq!(count_waiting(&database).await, 1, "as it was");
}

/// What the relay role reads, and all it reads: what its work takes.
const READ_BY_THE_RELAY: [(&str, &[&str]); 7] = [
    ("audit_chain_heads", &["tenant_id", "realm_id", "seq"]),
    (
        "audit_events",
        &["tenant_id", "realm_id", "seq", "kind", "envelope"],
    ),
    ("realms", &["tenant_id", "realm_id", "name", "enabled"]),
    // Which realms keep pairs to tell, and nothing of the pairs.
    ("backchannel_deferred", &["tenant_id", "realm_id"]),
    (
        "webhooks",
        &[
            "tenant_id",
            "realm_id",
            "webhook_id",
            "sealed_target",
            "kinds",
            "audience",
        ],
    ),
    (
        "webhook_requests",
        &["tenant_id", "realm_id", "webhook_id", "seq", "kind", "rank"],
    ),
    // Whole.
    ("outbox_messages realm_data_keys webhook_deliveries", &[]),
];

#[tokio::test]
async fn the_relay_role_reads_what_it_sends_and_the_keys_it_opens_it_with_and_nothing_else() {
    let (_app, database, _scope) = prepare(1).await;
    let owner = connect(&database, OWNER).await;
    let columns: Vec<(String, String)> = owner
        .query(
            "SELECT class.relname::text, attribute.attname::text
             FROM pg_class AS class JOIN pg_attribute AS attribute ON attrelid = class.oid
             WHERE class.relkind IN ('r', 'p', 'v', 'm') AND attribute.attnum > 0
               AND NOT attribute.attisdropped AND class.relnamespace = 'public'::regnamespace
             ORDER BY class.relname, attribute.attnum",
            &[],
        )
        .await
        .expect("the columns of every table")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert!(columns.len() > 200, "the scan reads {}", columns.len());
    let relay = connect(&database, RELAY_ROLE).await;
    for (table, column) in &columns {
        let named = |held: &&(&str, &[&str])| held.0.split(' ').any(|name| name == table);
        let held = READ_BY_THE_RELAY.iter().find(named);
        let reads =
            held.is_some_and(|(_, some)| some.is_empty() || some.contains(&column.as_str()));
        let read = relay
            .query(&format!("SELECT \"{column}\" FROM {table} LIMIT 1"), &[])
            .await;
        assert_eq!(read.is_ok(), reads, "{table}.{column}");
        for statement in [
            format!("INSERT INTO {table} DEFAULT VALUES"),
            format!("INSERT INTO {table} (\"{column}\") VALUES (DEFAULT)"),
            format!("TRUNCATE {table}"),
        ] {
            let refused = relay.execute(&statement, &[]).await.expect_err("a write");
            assert_eq!(
                refused.code(),
                Some(&SqlState::INSUFFICIENT_PRIVILEGE),
                "{statement}"
            );
        }
    }
    let appended = relay
        .query("SELECT saffui_append_audit_event('')", &[])
        .await
        .expect_err("the function that writes the chain");
    assert_eq!(appended.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
}

/// A row of a channel this relay does not know was written by a later node:
/// it is neither sent as mail nor removed, and waits for one that knows it.
#[tokio::test]
async fn a_message_of_a_channel_this_relay_does_not_know_is_left_to_one_that_does() {
    let (app, database, scope) = prepare(0).await;
    connect(&database, OWNER)
        .await
        .batch_execute("ALTER TABLE outbox_messages DROP CONSTRAINT outbox_messages_channel_known")
        .await
        .expect("a channel of a later version");
    let session = connect(&database, APP_ROLE).await;
    open_scope(&session, scope).await;
    session
        .execute(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, sealed_content,
                                          expires_at)
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 'later',
                     '', now() + interval '10 minutes')",
            &[],
        )
        .await
        .expect("a message of a later version");
    session.batch_execute("COMMIT").await.expect("a commit");
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    assert_eq!(
        run_unhurried_pass(&app, &relay, Some(&mailer)).await,
        Ok(RelayReport::default())
    );
    assert_eq!(
        {
            let passage = support::AgedOutbox(&database);
            passage.let_pass(Duration::hours(1)).await;
            relay.remove_expired_messages(10).await
        },
        Ok(Vec::new())
    );
    assert_eq!(count_waiting(&database).await, 1);
}

/// Each column of a row as the owner would write it, but one: the rules bind
/// whoever writes, the owner included.
async fn write_row(
    owner: &Client,
    scope: RealmScope,
    column: &str,
    value: &str,
) -> Option<Refusal> {
    write_row_with(owner, scope, &[(column, value)]).await
}

/// As [`write_row`], with each of `values` in place of what the row says.
async fn write_row_with(
    owner: &Client,
    scope: RealmScope,
    values: &[(&str, &str)],
) -> Option<Refusal> {
    let written = |named: &str, value: &'static str| (named.to_owned(), value.to_owned());
    let mut row = vec![
        written("tenant_id", "saffui_current_tenant()"),
        written("realm_id", "saffui_current_realm()"),
        written("message_id", "gen_random_uuid()"),
        written("channel", "'email'"),
        written("purpose", "NULL"),
        written("client_id", "NULL"),
        written("self_registered", "NULL"),
        written("sealed_content", "'\\x00'"),
        written("attempts", "0"),
        written("next_attempt_at", "now()"),
        written("expires_at", "now() + interval '1 minute'"),
        written("claimed_until", "NULL"),
        written("claim_token", "NULL"),
        written("created_at", "now()"),
        written("deferred", "false"),
    ];
    for (named, kept) in &mut row {
        if let Some((_, value)) = values.iter().find(|(column, _)| column == named) {
            (*value).clone_into(kept);
        }
    }
    let (columns, values): (Vec<String>, Vec<String>) = row.into_iter().unzip();
    open_scope(owner, scope).await;
    let written = owner
        .batch_execute(&format!(
            "INSERT INTO outbox_messages ({}) VALUES ({})",
            columns.join(", "),
            values.join(", ")
        ))
        .await;
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
    written.err().map(|refused| {
        let told = refused.as_db_error().expect("an error of the database");
        (told.code().clone(), told.constraint().map(str::to_owned))
    })
}

/// What a row was refused with, and the rule that refused it.
type Refusal = (SqlState, Option<String>);

fn broken(rule: &str) -> Refusal {
    (SqlState::CHECK_VIOLATION, Some(rule.to_owned()))
}

/// A notice names its client, of an identifier's length at most, and whether
/// it registered itself; a mail neither.
#[tokio::test]
async fn a_notice_names_its_client_and_whether_it_registered_itself_and_a_mail_neither() {
    let (_app, database, scope) = prepare(0).await;
    let owner = connect(&database, OWNER).await;

    let (notice, mail, rule) = (
        "'backchannel-logout'",
        "'email'",
        "outbox_messages_client_of_notices",
    );
    for (channel, client, itself, refused) in [
        (notice, "'posted'", "false", None),
        (notice, "'posted'", "true", None),
        (notice, "repeat('a', 64)", "false", None),
        (notice, "NULL", "false", Some(rule)),
        (notice, "'posted'", "NULL", Some(rule)),
        (notice, "repeat('a', 65)", "false", Some(rule)),
        (mail, "'posted'", "NULL", Some(rule)),
        (mail, "NULL", "false", Some(rule)),
    ] {
        let values = [
            ("channel", channel),
            ("client_id", client),
            ("self_registered", itself),
        ];
        let written = write_row_with(&owner, scope, &values).await;
        assert_eq!(
            written,
            refused.map(broken),
            "{channel} for {client}, {itself}"
        );
    }
}

/// Only a notice is written by the catch-up: a mail it would count is
/// refused, whoever writes it.
#[tokio::test]
async fn only_a_notice_is_written_by_the_catch_up() {
    let (_app, database, scope) = prepare(0).await;
    let owner = connect(&database, OWNER).await;

    let (notice, mail, rule) = (
        "'backchannel-logout'",
        "'email'",
        "outbox_messages_deferred_notices",
    );
    for (channel, client, itself, deferred, refused) in [
        (notice, "'posted'", "false", "true", None),
        (notice, "'posted'", "true", "true", None),
        (notice, "'posted'", "false", "false", None),
        (mail, "NULL", "NULL", "false", None),
        (mail, "NULL", "NULL", "true", Some(rule)),
    ] {
        let values = [
            ("channel", channel),
            ("client_id", client),
            ("self_registered", itself),
            ("deferred", deferred),
        ];
        let written = write_row_with(&owner, scope, &values).await;
        assert_eq!(
            written,
            refused.map(broken),
            "{channel} written by the catch-up: {deferred}"
        );
    }
}

/// The longer life is for the notices alone, and a purpose, of those known,
/// for mail alone. A node of the version before says none.
#[tokio::test]
async fn a_notice_may_wait_for_a_day_and_any_other_message_for_an_hour() {
    let (_app, database, scope) = prepare(0).await;
    let owner = connect(&database, OWNER).await;
    let life = Some("outbox_messages_life_bounded");
    let known = Some("outbox_messages_purpose_known");
    let (notice, a_day) = (("purpose", "'security_notice'"), "now() + interval '1 day'");
    let past_a_day = "now() + interval '1 day 1 second'";
    let (link, made) = (("purpose", "'sign_in_link'"), ("self_registered", "false"));
    let (logout, client) = (
        ("channel", "'backchannel-logout'"),
        ("client_id", "'posted'"),
    );

    for (values, refused) in [
        (&[notice, ("expires_at", a_day)][..], None),
        (&[("purpose", "NULL")], None),
        (&[notice, ("expires_at", past_a_day)], life),
        (&[link, ("expires_at", a_day)], life),
        (&[("purpose", "NULL"), ("expires_at", a_day)], life),
        (&[("purpose", "'later'")], known),
        (&[notice, logout, client, made], known),
    ] {
        let written = write_row_with(&owner, scope, values).await;
        assert_eq!(written, refused.map(broken), "{values:?}");
    }
}

/// How a relay of the version before claims: it knows no purpose.
const CLAIM_OF_THE_VERSION_BEFORE: &str = "
    WITH due AS MATERIALIZED (
        SELECT tenant_id, realm_id, message_id FROM public.outbox_messages
        WHERE next_attempt_at <= now() AND expires_at - interval '0' > now() AND channel = 'email'
          AND (claimed_until IS NULL OR claimed_until <= now())
        ORDER BY next_attempt_at
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    )
    UPDATE public.outbox_messages AS message
    SET attempts = LEAST(message.attempts, 999) + 1,
        claimed_until = now() + interval '3 minutes', claim_token = message.message_id
    FROM due
    WHERE message.tenant_id = due.tenant_id AND message.realm_id = due.realm_id
      AND message.message_id = due.message_id
    RETURNING message.message_id";

/// One left running while the nodes are replaced takes a notice in its turn,
/// and settles it as this version does.
#[tokio::test]
async fn a_relay_of_the_version_before_claims_and_settles_a_notice() {
    let (_app, database, _scope) = prepare(1).await;
    let superuser = connect(&database, "postgres").await;
    let as_notice = "UPDATE outbox_messages SET purpose = 'security_notice',
                                                expires_at = created_at + interval '1 day'";
    superuser.batch_execute(as_notice).await.expect("a notice");

    let session = connect(&database, RELAY_ROLE).await;
    let claimed = session.query_one(CLAIM_OF_THE_VERSION_BEFORE, &[]).await;
    let claimed: uuid::Uuid = claimed.expect("the notice").get(0);

    let settle = "DELETE FROM public.outbox_messages WHERE claim_token = $1";
    let settled = session.execute(settle, &[&claimed]).await;
    assert_eq!(settled.expect("a settlement"), 1);
}

/// Whoever writes a row, the relay reads it: no column holds what would stop
/// a pass, nor a row what would last.
#[tokio::test]
async fn no_row_is_larger_older_or_tried_more_often_than_the_relay_takes() {
    let (_app, database, scope) = prepare(0).await;
    let owner = connect(&database, OWNER).await;

    for (column, value) in [
        ("attempts", "0"),
        ("attempts", "1000"),
        ("sealed_content", "decode(repeat('00', 16384), 'hex')"),
        ("expires_at", "now() + interval '1 microsecond'"),
        ("expires_at", "now() + interval '1 hour'"),
    ] {
        let written = write_row(&owner, scope, column, value).await;
        assert_eq!(written, None, "{column} = {value}");
    }
    for (column, value, rule) in [
        ("channel", "'sms'", "outbox_messages_channel_known"),
        ("attempts", "-1", "outbox_messages_attempts_bounded"),
        ("attempts", "1001", "outbox_messages_attempts_bounded"),
        ("attempts", "2147483647", "outbox_messages_attempts_bounded"),
        (
            "sealed_content",
            "decode(repeat('00', 16385), 'hex')",
            "outbox_messages_content_bounded",
        ),
        (
            "next_attempt_at",
            "'-infinity'",
            "outbox_messages_instants_finite",
        ),
        (
            "next_attempt_at",
            "'infinity'",
            "outbox_messages_instants_finite",
        ),
        ("expires_at", "'infinity'", "outbox_messages_life_bounded"),
        ("expires_at", "now()", "outbox_messages_life_bounded"),
        (
            "expires_at",
            "now() + interval '1 hour 1 microsecond'",
            "outbox_messages_life_bounded",
        ),
        ("created_at", "'-infinity'", "outbox_messages_life_bounded"),
        (
            "created_at",
            "'20000-01-01'",
            "outbox_messages_life_bounded",
        ),
        // A claim is whole: until when, and under which token.
        ("claimed_until", "now()", "outbox_messages_claim_whole"),
        (
            "claim_token",
            "gen_random_uuid()",
            "outbox_messages_claim_whole",
        ),
    ] {
        let written = write_row(&owner, scope, column, value).await;
        assert_eq!(written, Some(broken(rule)), "{column} = {value}");
    }
    // A claim that never ends, whole as it is: the rule on instants refuses it.
    open_scope(&owner, scope).await;
    let endless = owner
        .batch_execute(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, sealed_content,
                                          expires_at, claimed_until, claim_token)
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 'email',
                     '', now() + interval '1 minute', 'infinity', gen_random_uuid())",
        )
        .await
        .expect_err("a claim without an end");
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
    let rule = endless.as_db_error().and_then(|told| told.constraint());
    assert_eq!(rule, Some("outbox_messages_instants_finite"));
    // Nor is it of a realm that is not: row security lets whoever is scoped
    // to it write there.
    open_scope(&owner, scope).await;
    let stray = owner
        .batch_execute(
            "SELECT set_config('saffui.realm', gen_random_uuid()::text, true);
             INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, sealed_content,
                                          expires_at)
             VALUES (saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 'email',
                     '', now() + interval '1 minute')",
        )
        .await
        .expect_err("a row of no realm");
    assert_eq!(stray.code(), Some(&SqlState::FOREIGN_KEY_VIOLATION));
}

/// The role that serves, taken over, fills the outbox of the realm it is
/// bound to with rows nobody can read. Those of the others leave all the same.
#[tokio::test]
async fn rows_nobody_reads_in_one_realm_keep_no_message_of_another_from_leaving() {
    let (app, database, acme) = prepare(0).await;
    let globex = create_realm(&app, "globex").await;
    let session = connect(&database, APP_ROLE).await;
    open_scope(&session, acme).await;
    session
        .batch_execute(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, sealed_content,
                                          expires_at)
             SELECT saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(), 'email',
                    decode(repeat('00', 16384), 'hex'), now() + interval '1 hour'
             FROM generate_series(1, 300)",
        )
        .await
        .expect("rows nobody reads");
    session.batch_execute("COMMIT").await.expect("a commit");
    enqueue(&app, globex, "ada@example.org").await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    let report = report.expect("a pass");
    assert_eq!((report.sent, report.given_back), (1, 1));
    assert_eq!(mailer.read_handed()[0].to.as_str(), "ada@example.org");
}

/// As many realms as it takes to fill a pass, had each the part of one that
/// is read: the message of the thirteenth leaves in the first.
#[tokio::test]
async fn rows_nobody_reads_in_a_dozen_realms_keep_no_message_of_another_from_leaving() {
    let (app, database, _scope) = prepare(0).await;
    let session = connect(&database, APP_ROLE).await;
    for number in 0..12 {
        let scope = create_realm(&app, &format!("unread-{number}")).await;
        open_scope(&session, scope).await;
        session
            .batch_execute(
                "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel,
                                              sealed_content, expires_at)
                 SELECT saffui_current_tenant(), saffui_current_realm(), gen_random_uuid(),
                        'email', '', now() + interval '10 minutes'
                 FROM generate_series(1, 50)",
            )
            .await
            .expect("rows nobody reads");
        session.batch_execute("COMMIT").await.expect("a commit");
    }
    let last = create_realm(&app, "last").await;
    enqueue(&app, last, "ada@example.org").await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    let report = report.expect("a pass");
    assert_eq!((report.sent, report.given_back), (1, 12));
    assert_eq!(mailer.read_handed()[0].to.as_str(), "ada@example.org");
}

/// The role that serves writes no key longer than one is. A hand in the
/// database may, and what it wrote is none: the messages of the realm sealed
/// under the one before still open, and those of the others leave in the
/// same pass.
#[tokio::test]
async fn a_key_of_two_megabytes_in_one_realm_stops_the_messages_of_none() {
    let (app, database, acme) = prepare(1).await;
    let globex = create_realm(&app, "globex").await;
    enqueue(&app, globex, "globex@example.org").await;
    let too_long = "INSERT INTO realm_data_keys (tenant_id, realm_id, generation, wrapped)
                    VALUES (saffui_current_tenant(), saffui_current_realm(), 2147483647,
                            decode(repeat('00', 2000000), 'hex'))";
    let session = connect(&database, APP_ROLE).await;
    open_scope(&session, acme).await;
    let refused = session
        .batch_execute(too_long)
        .await
        .expect_err("a key the role that serves may not write");
    assert_eq!(refused.code(), Some(&SqlState::CHECK_VIOLATION));
    session.batch_execute("ROLLBACK").await.expect("a rollback");
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, acme).await;
    owner
        .batch_execute(&format!(
            "ALTER TABLE realm_data_keys DROP CONSTRAINT realm_data_keys_wrapped_bounded,
                                          DROP CONSTRAINT realm_data_keys_generation_bounded;
             {too_long}; COMMIT"
        ))
        .await
        .expect("a hand in the database");
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    assert_eq!(report.map(|report| report.sent), Ok(2));
    for (asked, read) in [(1, Some(1)), (2_147_483_647, None)] {
        let key = relay
            .read_data_key(acme.tenant().as_uuid(), acme.realm().as_uuid(), asked)
            .await;
        let generation = key.map(|key| key.map(|key| key.generation));
        assert_eq!(generation, Ok(read), "{asked}");
    }
}

/// A hand in the database is bound by none of the rules a role is: a row
/// that does not decode is said, held, and passed over.
#[tokio::test]
async fn a_row_the_relay_cannot_decode_stops_no_pass() {
    let (app, database, acme) = prepare(0).await;
    let globex = create_realm(&app, "globex").await;
    enqueue(&app, acme, "far@example.org").await;
    enqueue(&app, acme, "worn@example.org").await;
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, acme).await;
    owner
        .batch_execute(
            "ALTER TABLE outbox_messages DROP CONSTRAINT outbox_messages_life_bounded;
             WITH one AS (SELECT message_id FROM outbox_messages ORDER BY next_attempt_at LIMIT 1)
             UPDATE outbox_messages SET created_at = '20000-01-01', attempts = 7
             FROM one WHERE outbox_messages.message_id = one.message_id;
             UPDATE outbox_messages SET attempts = 1000 WHERE attempts = 0;
             COMMIT;",
        )
        .await
        .expect("a hand in the database");
    enqueue(&app, globex, "ada@example.org").await;
    let relay = support::open_relay(&database, RELAY_ROLE);
    let mailer = RecordingMailer::default();

    let report = run_unhurried_pass(&app, &relay, Some(&mailer)).await;

    // Claimed once more, what was tried as often as it may be is still taken.
    assert_eq!(report.map(|report| report.sent), Ok(2));
    let told: Vec<String> = mailer
        .read_handed()
        .iter()
        .map(|mail| mail.to.as_str().to_owned())
        .collect();
    assert_eq!(told, ["worn@example.org", "ada@example.org"]);
    let held: i64 = connect(&database, RELAY_ROLE)
        .await
        .query_one(
            "SELECT count(*) FROM outbox_messages WHERE claimed_until > now() AND attempts = 8",
            &[],
        )
        .await
        .expect("a count")
        .get(0);
    assert_eq!(held, 1, "the row it cannot decode is left held");
}

/// A code nobody typed back goes with its person, by her sessions.
#[tokio::test]
async fn the_challenge_of_a_person_goes_with_them() {
    use crate::support::open_session;

    let (app, database, scope) = prepare(0).await;
    let ada = create_person(&app, scope, "ada", "correct horse battery").await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let opened = open_session(&app, work.as_mut(), ada.id, None).await;
    let now = app.now();
    let challenge = EmailChallenge {
        session: opened.expect("a session").0.id,
        person: ada.id,
        address_digest: vec![1; 32],
        code_digest: vec![2; 32],
        sent_at: now,
        expires_at: now + Duration::minutes(10),
    };
    let kept = work.replace_email_challenge(&challenge, now).await;
    assert_eq!(kept, Ok(true));
    work.commit().await.expect("a commit");
    let owner = connect(&database, OWNER).await;
    open_scope(&owner, scope).await;
    let count = async || -> i64 {
        owner
            .query_one("SELECT count(*) FROM session_email_challenges", &[])
            .await
            .expect("a count")
            .get(0)
    };
    assert_eq!(count().await, 1);

    owner
        .batch_execute("DELETE FROM password_credentials; DELETE FROM persons")
        .await
        .expect("a person removed");

    assert_eq!(count().await, 0);
    owner.batch_execute("ROLLBACK").await.expect("a rollback");
}

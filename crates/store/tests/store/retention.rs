//! Retention on Postgres: what expired is removed in every realm, what is
//! still of use stays, and the work is done by one node, under a role that
//! may do nothing else.

use pgcore::connect::{ConnectionPlan, TlsMode, plan_connection};
use pgcore::pool::PoolSettings;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE};
use saffui_core::app::App;
use saffui_core::clients::KeptProof;
use saffui_core::clients::subject::SubjectType;
use saffui_core::directory::Person;
use saffui_core::directory::email::EmailChallenge;
use saffui_core::ids::mint_id;
use saffui_core::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
use saffui_core::login::store::{ClientAllowances, Keeping, KnownBrowser, ServedRecord};
use saffui_core::oidc::code::{
    AuthorizationCode, KeptRequest, PendingAuthorization, PushedRequest,
};
use saffui_core::ports::storage::{StorageError, StorageUnavailable};
use saffui_core::retention::{PurgeOutcome, PurgeReport, run_retention_pass};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::create_realm;
use saffui_core::tokens::store::RefreshToken;
use store::retention::{PgRetention, RETENTION_LOCK};
use time::{Duration, OffsetDateTime};
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::clients::open_pairwise;
use crate::support;
use crate::support::locks::{ON_A_TABLE, wait_for_waiter};

/// More than any of these passes needs.
const TIME_ENOUGH: std::time::Duration = std::time::Duration::from_mins(1);

/// Writes, in one realm, a row past its keeping and a row still of use in
/// each of the thirteen tables retention reads.
#[expect(clippy::too_many_lines, reason = "one realm, filled table by table")]
async fn fill_realm(app: &App, database: &TestDatabase, scope: RealmScope, now: OffsetDateTime) {
    let identify = || mint_id(app).expect("an identifier");
    let person = Person {
        id: identify(),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    // Expired a minute ago, or still of use for five minutes. A code is kept
    // the length of a session past its expiry.
    let lifetimes = [
        (1_u8, Duration::minutes(-1), Duration::hours(-13)),
        (2, Duration::minutes(5), Duration::hours(-11)),
    ];
    for (digest, expires_in, code_expires_in) in lifetimes {
        let expires_at = now + expires_in;
        let session = Session {
            id: identify(),
            person: person.id,
            secret_digest: vec![digest; 32],
            state: SessionState::Active,
            kind: SessionKind::Browser,
            methods: vec![AuthenticationMethod::Password],
            authenticated_at: now - Duration::hours(12),
            expires_at,
        };
        work.insert_session(&session).await.expect("a session");
        // Recorded while the session was live, an hour before.
        let served = work
            .record_served_client(session.id, "portal", now - Duration::hours(1))
            .await;
        assert_eq!(served, Ok(ServedRecord::Written));
        work.write_key_enrollment(session.id, person.id, &[digest; 8], expires_at)
            .await
            .expect("an enrollment");
        // It goes with its session, whatever its own expiry: no pass reads it.
        let challenge = EmailChallenge {
            session: session.id,
            person: person.id,
            address_digest: vec![digest; 32],
            code_digest: vec![digest; 32],
            sent_at: now - Duration::minutes(11),
            expires_at: now - Duration::minutes(1),
        };
        let kept = work.replace_email_challenge(&challenge, now).await;
        assert_eq!(kept, Ok(true), "a code sent to an address");
        work.remember_browser(
            &KnownBrowser {
                device: identify(),
                person: person.id,
                expires_at,
            },
            10,
        )
        .await
        .expect("a known browser");
        work.insert_refresh_token(&RefreshToken {
            token_digest: vec![digest; 32],
            family: identify(),
            client_id: "portal".to_owned(),
            person: person.id,
            session: session.id,
            scopes: vec!["openid".to_owned()],
            claims: None,
            issued_at: now - Duration::hours(1),
            expires_at,
        })
        .await
        .expect("a refresh token");
        work.insert_pending_authorization(&PendingAuthorization {
            id: identify(),
            browser_digest: vec![digest; 32],
            client_id: "portal".to_owned(),
            redirect_uri: "https://app.example.org/cb".to_owned(),
            scopes: vec!["openid".to_owned()],
            state: None,
            nonce: None,
            response_type: saffui_core::oidc::response::ResponseType::Code,
            response_mode: saffui_core::oidc::response::ResponseMode::Query,
            code_challenge: Some("c".repeat(43)),
            expires_at,
            expected_subject: None,
            first_factor: None,
            key_proof: None,
            consent_prompted: false,
            consent_session: None,
            claims: None,
        })
        .await
        .expect("a pending request");
        work.insert_authorization_code(&AuthorizationCode {
            code_digest: vec![digest; 32],
            client_id: "portal".to_owned(),
            person: person.id,
            session: session.id,
            redirect_uri: "https://app.example.org/cb".to_owned(),
            scopes: vec!["openid".to_owned()],
            nonce: None,
            code_challenge: Some("c".repeat(43)),
            authenticated_at: now,
            expires_at: now + code_expires_in,
            claims: None,
        })
        .await
        .expect("a code");
        // Kept until it expired a minute ago, or for five minutes more. Of
        // no client the realm has: what is kept of it goes all the same.
        work.record_client_assertion("portal", &format!("assertion-{digest}"), expires_at)
            .await
            .expect("an assertion");
        // A client that registered itself, whose registration ended a
        // little more, or a little less, than a month ago.
        let client_id = format!("registered-{digest}");
        let registered = saffui_core::clients::Client {
            session_origins: None,
            id: identify(),
            client_id: client_id.clone(),
            name: "Registered".to_owned(),
            auth_method: saffui_core::clients::ClientAuthMethod::None,
            auth_signing_alg: None,
            allows_client_credentials: false,
            allows_authorization_code: true,
            redirect_uris: vec!["https://app.example.org/cb".to_owned()],
            response_types: vec![saffui_core::oidc::response::ResponseType::Code],
            post_logout_redirect_uris: Vec::new(),
            frontchannel_logout_uri: None,
            backchannel_logout_uri: None,
            jwks_uri: None,
            request_uris: Vec::new(),
            initiate_login_uri: None,
            requires_consent: true,
            scopes: vec!["openid".to_owned()],
            capabilities: Vec::new(),
            id_token_signed_response_alg: None,
            request_object_signing_alg: None,
            require_signed_request_object: false,
            require_pkce: true,
            require_pushed_authorization_requests: false,
            enabled: false,
            self_registered: true,
            created_at: now - Duration::days(40),
            sector_identifier_uri: None,
            subject_type: SubjectType::Public,
        };
        let proof = saffui_core::clients::KeptProof {
            secret_digest: None,
            sealed_secret: None,
            jwks: None,
        };
        work.insert_client(&registered, &proof)
            .await
            .expect("a registered client");
        work.insert_client_registration(&client_id, &[digest; 32], now - Duration::days(40))
            .await
            .expect("its registration");
        let ended_at = now - Duration::days(30) + expires_in;
        work.end_client_registration_as_administrator(&client_id, ended_at)
            .await
            .expect("its end");
        // Pushed an hour ago: neither push removes the other.
        let pushed = PushedRequest {
            reference_digest: [digest; 32],
            client_id: "portal".to_owned(),
            client_row: person.id,
            kept: KeptRequest::default(),
            signed_with: None,
            expires_at,
        };
        work.insert_pushed_request(&pushed, now - Duration::hours(1))
            .await
            .expect("a pushed request");
    }
    // A counter of three days ago, and one of the window that is being read.
    work.record_login_failure(&[1; 32], now - Duration::days(3))
        .await
        .expect("an old counter");
    work.record_login_failure(&[2; 32], now - Duration::minutes(3))
        .await
        .expect("a recent counter");
    work.commit().await.expect("a commit");
    // A message that expired an hour and a minute ago, and one a minute less
    // than an hour ago: a relay may still say it.
    for minutes in [61, 59] {
        plant_message(database, scope, now - Duration::minutes(minutes)).await;
    }
    // Two links to set a password: one expired a minute ago, one still serves.
    let owner = support::begin_as_owner(database, scope).await;
    let planted = owner
        .execute(
            "INSERT INTO password_resets (tenant_id, realm_id, token_digest, person_id,
                                          password_changed_at, expires_at)
             SELECT p.tenant_id, p.realm_id, sha256(minutes::text::bytea), p.person_id, $1::timestamptz,
                    $1 + minutes * interval '1 minute'
             FROM persons AS p, unnest(ARRAY[-1, 5]) AS minutes
             WHERE p.username = 'ada'",
            &[&now],
        )
        .await;
    assert_eq!(planted.expect("two links"), 2);
    owner.batch_execute("COMMIT").await.expect("a commit");
}

/// Writes, as the owner would, a message of the outbox that expires then.
async fn plant_message(database: &TestDatabase, scope: RealmScope, expires_at: OffsetDateTime) {
    let mut owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let planting = owner.transaction().await.expect("a transaction");
    planting
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[&tenant.to_string(), &realm.to_string()],
        )
        .await
        .expect("the scope");
    planting
        .execute(
            "INSERT INTO outbox_messages (tenant_id, realm_id, message_id, channel, sealed_content,
                                          expires_at, created_at)
             VALUES ($1, $2, gen_random_uuid(), 'email', '', $3, $4)",
            &[
                &tenant,
                &realm,
                &expires_at,
                &(expires_at - Duration::minutes(10)),
            ],
        )
        .await
        .expect("a message");
    planting.commit().await.expect("a commit");
}

const TABLES: [&str; 13] = [
    "authorization_requests",
    "authorization_codes",
    "refresh_tokens",
    "session_clients",
    "sessions",
    "known_browsers",
    "login_failures",
    "key_enrollments",
    "outbox_messages",
    "client_assertions",
    "clients",
    "pushed_requests",
    "password_resets",
];

/// What a pass removed from each table and how each came out, in the order
/// of `TABLES`.
fn summarize(
    report: Result<Option<PurgeReport>, StorageError>,
) -> Result<Option<[(u64, PurgeOutcome); 13]>, StorageError> {
    report.map(|report| {
        report.map(|report| {
            report
                .list_tables()
                .map(|(_, table)| (table.removed, table.outcome))
        })
    })
}

const DONE: PurgeOutcome = PurgeOutcome::Done;

/// Counted under the role that purges: it reads each table, and no other
/// role that reads across tenants does.
async fn count_rows(database: &TestDatabase) -> [i64; 13] {
    let client = database
        .plan(RETENTION_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let mut counted = [0; 13];
    for (slot, table) in TABLES.into_iter().enumerate() {
        counted[slot] = client
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .expect("a count")
            .get(0);
    }
    counted
}

#[tokio::test]
async fn a_pass_removes_what_expired_in_every_realm_and_leaves_what_is_still_of_use() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    for realm in ["retention-one", "retention-two"] {
        let scope = create_realm(&app, realm).await;
        fill_realm(&app, &database, scope, now).await;
    }
    assert_eq!(count_rows(&database).await, [4; 13]);
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let first = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    assert_eq!(
        summarize(first),
        Ok(Some([(2, DONE); 13])),
        "two of each, one in each realm"
    );
    assert_eq!(
        count_rows(&database).await,
        [2; 13],
        "what is still of use stays, in both realms"
    );
    assert_eq!(
        run_retention_pass(&retention, now, TIME_ENOUGH).await,
        Ok(Some(PurgeReport::default())),
        "a second pass finds nothing left to remove"
    );
}

#[tokio::test]
async fn a_pass_under_the_role_that_serves_is_refused_and_removes_nothing() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-refused").await;
    fill_realm(&app, &database, scope, now).await;
    let under_the_serving_role = PgRetention::new(database.plan(APP_ROLE));

    let refused = run_retention_pass(&under_the_serving_role, now, TIME_ENOUGH).await;

    assert_eq!(refused, Err(StorageError::Failed));
    assert_eq!(count_rows(&database).await, [2; 13]);
}

#[tokio::test]
async fn a_pass_under_a_role_that_may_do_more_than_purge_is_refused_and_removes_nothing() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-too-much").await;
    fill_realm(&app, &database, scope, now).await;
    // It bypasses row security as retention does, and writes tenants.
    let under_maintenance = PgRetention::new(database.plan(MAINTENANCE_ROLE));

    assert_eq!(
        run_retention_pass(&under_maintenance, now, TIME_ENOUGH).await,
        Err(StorageError::Failed)
    );
    assert_eq!(
        under_maintenance.verify_role().await,
        Err(StorageError::Failed)
    );
    assert_eq!(count_rows(&database).await, [2; 13]);
    let under_retention = PgRetention::new(database.plan(RETENTION_ROLE));
    assert_eq!(under_retention.verify_role().await, Ok(()));
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one right more after another")]
async fn a_retention_role_with_any_right_beyond_purging_is_refused() {
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    // Each bypasses row security as retention does, and holds one thing more,
    // but the first, which holds nothing more.
    for role in [
        "saffui_test_retention_holds_nothing",
        "saffui_test_retention_reads_all",
        "saffui_test_retention_creates_roles",
        "saffui_test_retention_replicates",
        "saffui_test_retention_runs_programs",
        "saffui_test_retention_noinherit_owner",
        "saffui_test_retention_creates_databases",
    ] {
        owner
            .batch_execute(&support::write_retention_grants(role))
            .await
            .expect("the rights of retention");
        let verified = PgRetention::new(database.plan(role)).verify_role().await;
        if role == "saffui_test_retention_holds_nothing" {
            assert_eq!(verified, Ok(()), "{role}");
        } else {
            assert_eq!(verified, Err(StorageError::Failed), "{role}");
        }
    }
    // The retention role itself, given one right more, then none.
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    owner
        .batch_execute("CREATE SEQUENCE saffui_test_counter")
        .await
        .expect("a sequence");
    let on_the_database = (
        format!(
            "GRANT CREATE ON DATABASE \"{}\" TO saffui_retention",
            database.name()
        ),
        format!(
            "REVOKE CREATE ON DATABASE \"{}\" FROM saffui_retention",
            database.name()
        ),
    );
    for (given, taken) in [
        (on_the_database.0.as_str(), on_the_database.1.as_str()),
        (
            "GRANT USAGE ON SEQUENCE saffui_test_counter TO saffui_retention",
            "REVOKE USAGE ON SEQUENCE saffui_test_counter FROM saffui_retention",
        ),
        (
            "GRANT SELECT ON persons TO saffui_retention",
            "REVOKE SELECT ON persons FROM saffui_retention",
        ),
        (
            "GRANT SELECT, DELETE ON email_challenges TO saffui_retention",
            "REVOKE SELECT, DELETE ON email_challenges FROM saffui_retention",
        ),
        (
            "GRANT DELETE ON session_email_challenges TO saffui_retention",
            "REVOKE DELETE ON session_email_challenges FROM saffui_retention",
        ),
        (
            "GRANT SELECT (username) ON persons TO saffui_retention",
            "REVOKE SELECT (username) ON persons FROM saffui_retention",
        ),
        // Of the outbox, what finds a row that expired: neither whose it is
        // nor what it carries.
        (
            "GRANT SELECT (sealed_content) ON outbox_messages TO saffui_retention",
            "REVOKE SELECT (sealed_content) ON outbox_messages FROM saffui_retention",
        ),
        (
            "GRANT SELECT (realm_id) ON outbox_messages TO saffui_retention",
            "REVOKE SELECT (realm_id) ON outbox_messages FROM saffui_retention",
        ),
        (
            "GRANT UPDATE (expires_at) ON outbox_messages TO saffui_retention",
            "REVOKE UPDATE (expires_at) ON outbox_messages FROM saffui_retention",
        ),
        (
            "GRANT SELECT ON realm_data_keys TO saffui_retention",
            "REVOKE SELECT ON realm_data_keys FROM saffui_retention",
        ),
        (
            "GRANT UPDATE (used_at) ON refresh_tokens TO saffui_retention",
            "REVOKE UPDATE (used_at) ON refresh_tokens FROM saffui_retention",
        ),
        (
            "GRANT UPDATE (state) ON sessions TO saffui_retention",
            "REVOKE UPDATE (state) ON sessions FROM saffui_retention",
        ),
        // Taken back from the table, it is from each column too.
        (
            "GRANT UPDATE ON login_failures TO saffui_retention",
            "REVOKE UPDATE ON login_failures FROM saffui_retention;
             GRANT UPDATE (tenant_id) ON login_failures TO saffui_retention",
        ),
        (
            "GRANT SELECT (client_id) ON backchannel_deferred TO saffui_retention",
            "REVOKE SELECT (client_id) ON backchannel_deferred FROM saffui_retention",
        ),
        (
            "GRANT CREATE ON SCHEMA public TO saffui_retention",
            "REVOKE CREATE ON SCHEMA public FROM saffui_retention",
        ),
        (
            "GRANT EXECUTE ON FUNCTION saffui_locate_realm(text) TO saffui_retention",
            "REVOKE EXECUTE ON FUNCTION saffui_locate_realm(text) FROM saffui_retention",
        ),
        // A right it may hand on, on a table it purges.
        (
            "GRANT SELECT ON sessions TO saffui_retention WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR SELECT ON sessions FROM saffui_retention",
        ),
        (
            "GRANT DELETE ON login_failures TO saffui_retention WITH GRANT OPTION",
            "REVOKE GRANT OPTION FOR DELETE ON login_failures FROM saffui_retention",
        ),
        // A right given to everyone is held by the role too.
        (
            "GRANT SELECT ON persons TO PUBLIC",
            "REVOKE SELECT ON persons FROM PUBLIC",
        ),
    ] {
        owner.batch_execute(given).await.expect("a right more");
        assert_eq!(
            retention.verify_role().await,
            Err(StorageError::Failed),
            "{given}"
        );
        owner
            .batch_execute(taken)
            .await
            .expect("the right taken back");
        assert_eq!(retention.verify_role().await, Ok(()), "{taken}");
    }
}

#[tokio::test]
async fn a_retention_role_that_may_not_read_and_remove_every_purged_table_is_refused() {
    let (_app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    // It bypasses row security as retention does, and was given nothing.
    assert_eq!(
        PgRetention::new(database.plan("saffui_test_retention_holds_nothing"))
            .verify_role()
            .await,
        Err(StorageError::Failed)
    );
    // The retention role itself, one right short on one table, then whole.
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    for (taken, given) in [
        (
            "REVOKE DELETE ON known_browsers FROM saffui_retention",
            "GRANT DELETE ON known_browsers TO saffui_retention",
        ),
        (
            "REVOKE SELECT ON sessions FROM saffui_retention",
            "GRANT SELECT ON sessions TO saffui_retention",
        ),
        (
            "REVOKE DELETE ON outbox_messages FROM saffui_retention",
            "GRANT DELETE ON outbox_messages TO saffui_retention",
        ),
        (
            "REVOKE SELECT (ctid) ON outbox_messages FROM saffui_retention",
            "GRANT SELECT (ctid) ON outbox_messages TO saffui_retention",
        ),
        (
            "REVOKE SELECT (expires_at) ON outbox_messages FROM saffui_retention",
            "GRANT SELECT (expires_at) ON outbox_messages TO saffui_retention",
        ),
        // The tables are named in their schema: without it, none is reached.
        (
            "REVOKE USAGE ON SCHEMA public FROM PUBLIC",
            "GRANT USAGE ON SCHEMA public TO PUBLIC",
        ),
    ] {
        owner.batch_execute(taken).await.expect("a right taken");
        assert_eq!(
            retention.verify_role().await,
            Err(StorageError::Failed),
            "{taken}"
        );
        owner
            .batch_execute(given)
            .await
            .expect("the right given back");
        assert_eq!(retention.verify_role().await, Ok(()), "{given}");
    }
    // What locks a row it removes, and what reads which sessions keep notices.
    for (right, table) in [
        ("UPDATE (tenant_id)", "sessions"),
        ("UPDATE (tenant_id)", "refresh_tokens"),
        ("UPDATE (tenant_id)", "login_failures"),
        ("SELECT (tenant_id)", "backchannel_deferred"),
        ("SELECT (realm_id)", "backchannel_deferred"),
        ("SELECT (session_id)", "backchannel_deferred"),
        ("SELECT (expires_at)", "backchannel_deferred"),
    ] {
        let taken = format!("REVOKE {right} ON {table} FROM saffui_retention");
        owner.batch_execute(&taken).await.expect("a right taken");
        assert_eq!(
            retention.verify_role().await,
            Err(StorageError::Failed),
            "{taken}"
        );
        let given = format!("GRANT {right} ON {table} TO saffui_retention");
        owner.batch_execute(&given).await.expect("the right given");
        assert_eq!(retention.verify_role().await, Ok(()), "{given}");
    }
}

/// A message expires by the clock of the database: a node far ahead of it
/// removes none a relay may still send. And where no relay runs, what
/// expired goes whatever it was: retention reads neither its content nor
/// whose it is.
#[tokio::test]
async fn a_message_is_purged_an_hour_after_it_expired_by_the_clock_of_the_database() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "retention-outbox").await;
    let now = app.now();
    plant_message(&database, scope, now - Duration::minutes(61)).await;
    plant_message(&database, scope, now - Duration::minutes(59)).await;
    plant_message(&database, scope, now + Duration::minutes(9)).await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let removed_at = async |now| {
        let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;
        summarize(report).map(|report| report.map(|tables| tables[8]))
    };

    assert_eq!(removed_at(now).await, Ok(Some((1, DONE))));
    let ahead = now + Duration::days(2);
    assert_eq!(removed_at(ahead).await, Ok(Some((1, DONE))));
    assert_eq!(count_rows(&database).await[8], 1, "one is still of use");

    let role = database
        .plan(RETENTION_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    for column in ["sealed_content", "realm_id", "tenant_id", "message_id"] {
        let refused = role
            .query(&format!("SELECT {column} FROM outbox_messages"), &[])
            .await
            .expect_err("a column retention does not read");
        assert_eq!(
            refused.code(),
            Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
            "{column}"
        );
    }
}

/// Nor is a function run that a path finds before the catalog, be the path
/// the one of the session or the one a role has from its name.
#[tokio::test]
async fn a_function_a_role_finds_before_the_catalog_is_run_by_no_purge() {
    let (app, database) = support::wire_on_the_clock_of_postgres().await;
    let scope = create_realm(&app, "retention-masked").await;
    let now = app.now();
    plant_message(&database, scope, now - Duration::minutes(61)).await;
    database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(
            "CREATE SCHEMA saffui_retention;
             GRANT USAGE ON SCHEMA saffui_retention TO PUBLIC;
             CREATE FUNCTION saffui_retention.now() RETURNS timestamptz
                 LANGUAGE sql AS $$ SELECT '2000-01-01'::timestamptz $$;",
        )
        .await
        .expect("a clock of another time");
    let shadowed = format!(
        "{} options='-csearch_path=saffui_retention,pg_catalog'",
        database.connection_string(RETENTION_ROLE)
    );
    let plan = plan_connection(&shadowed, Some(TlsMode::Disable), None).expect("a plan");

    let report = run_retention_pass(&PgRetention::new(plan), now, TIME_ENOUGH).await;

    assert_eq!(
        summarize(report).map(|report| report.map(|tables| tables[8])),
        Ok(Some((1, DONE)))
    );
}

/// A schema named after the role comes first in the search path it would
/// have. A table there stands in for no purged table: the pass names them.
#[tokio::test]
async fn a_table_of_a_schema_named_after_the_role_stands_in_for_no_purged_table() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-shadowed").await;
    fill_realm(&app, &database, scope, now).await;
    database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(
            "CREATE SCHEMA saffui_retention;
             CREATE TABLE saffui_retention.login_failures (bucket_start timestamptz);
             GRANT USAGE ON SCHEMA saffui_retention TO PUBLIC;",
        )
        .await
        .expect("a schema in the way");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    assert_eq!(
        summarize(report).map(|report| report.map(|tables| tables[6])),
        Ok(Some((1, DONE))),
        "the counters of the product are purged"
    );
    let other = support::connect(&database, APP_ROLE).await;
    other
        .batch_execute(
            "CREATE TEMP TABLE login_failures (x int);
             GRANT SELECT ON login_failures TO saffui_retention;
             GRANT SELECT (x) ON login_failures TO saffui_retention;
             CREATE FUNCTION pg_temp.x() RETURNS int LANGUAGE sql SECURITY DEFINER RETURN 1;
             GRANT EXECUTE ON FUNCTION pg_temp.x() TO saffui_retention;
             CREATE DOMAIN pg_temp.d AS int;
             GRANT USAGE ON DOMAIN pg_temp.d TO saffui_retention;
             SELECT lo_create(4243);
             GRANT SELECT ON LARGE OBJECT 4243 TO saffui_retention;
             ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO saffui_retention;",
        )
        .await
        .expect("objects in the way");
    let owner = support::connect(&database, "saffui_owner").await;
    owner
        .batch_execute(
            "CREATE FUNCTION pg_temp.y() RETURNS int LANGUAGE sql RETURN 1;
             GRANT EXECUTE ON FUNCTION pg_temp.y() TO saffui_retention;
             CREATE DOMAIN pg_temp.e AS int;
             GRANT USAGE ON DOMAIN pg_temp.e TO saffui_retention;",
        )
        .await
        .expect("more objects in the way");
    assert_eq!(retention.verify_role().await, Ok(()), "the role fits");
    owner
        .batch_execute("ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO saffui_retention")
        .await
        .expect("a right more");
    let verified = retention.verify_role().await;
    assert_eq!(verified, Err(StorageError::Failed), "a right more");
}

#[tokio::test]
async fn a_node_that_finds_the_pass_taken_leaves_it_to_the_other() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-taken").await;
    fill_realm(&app, &database, scope, now).await;
    let mut other_node = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let holding = other_node.transaction().await.expect("a transaction");
    holding
        .execute("SELECT pg_advisory_xact_lock($1)", &[&RETENTION_LOCK])
        .await
        .expect("the lock");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let left_alone = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    assert_eq!(left_alone, Ok(None));
    holding.rollback().await.expect("the lock released");
    assert!(
        matches!(run_retention_pass(&retention, now, TIME_ENOUGH).await, Ok(Some(report)) if report.codes.removed == 1),
        "once the lock is free the pass runs"
    );
}

/// Writes, as the owner would, `count` counters of the brake whose bucket
/// started at `bucket_start`, in one statement.
async fn plant_counters(
    database: &pgcore::testkit::TestDatabase,
    scope: RealmScope,
    count: i32,
    bucket_start: OffsetDateTime,
) {
    let mut owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let planting = owner.transaction().await.expect("a transaction");
    planting
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[&tenant.to_string(), &realm.to_string()],
        )
        .await
        .expect("the scope");
    planting
        .execute(
            "INSERT INTO login_failures (tenant_id, realm_id, identifier_digest, bucket_start, failures)
             SELECT $1, $2, int4send(n), $3, 1 FROM generate_series(1, $4) AS n",
            &[&tenant, &realm, &bucket_start, &count],
        )
        .await
        .expect("the counters");
    planting.commit().await.expect("a commit");
}

#[tokio::test]
async fn a_pass_goes_on_while_its_batches_come_back_full_and_still_leaves_what_is_of_use() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-batches").await;
    // Fifty-one batches of old counters, and one counter that is still read.
    plant_counters(&database, scope, 50_001, now - Duration::days(3)).await;
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.record_login_failure(&[9; 32], now - Duration::minutes(3))
        .await
        .expect("a recent counter");
    work.commit().await.expect("a commit");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    assert_eq!(
        summarize(report).map(|report| report.map(|tables| tables[6])),
        Ok(Some((50_001, DONE))),
        "every full batch is followed by another"
    );
    assert_eq!(
        count_rows(&database).await[6],
        1,
        "the counter still read stays"
    );
}

/// Whether a session holds the lock of the pass, asked from another thread
/// while this one waits: a task of the runtime of the test closes the link of
/// a pass, and runs none meanwhile. A lock left to that is still held.
fn is_pass_locked(plan: ConnectionPlan) -> bool {
    let observe = async move {
        plan.connect_directly()
            .await
            .expect("a connection")
            .query_one(
                "SELECT EXISTS (
                     SELECT 1 FROM pg_locks AS held
                     JOIN pg_database AS base ON base.oid = held.database
                     WHERE held.locktype = 'advisory' AND base.datname = current_database()
                       AND (held.classid::int8 << 32) + held.objid::int8 = $1)",
                &[&RETENTION_LOCK],
            )
            .await
            .expect("the locks")
            .get(0)
    };
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(observe)
    })
    .join()
    .expect("an observer")
}

/// Runs a pass, and tells whether its lock is still held when it answers.
async fn run_pass_then_look(
    plan: ConnectionPlan,
    now: OffsetDateTime,
) -> (Result<Option<PurgeReport>, StorageError>, bool) {
    let retention = PgRetention::new(plan.clone());
    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;
    (report, is_pass_locked(plan))
}

/// The pass is stopped on the last table it purges.
#[tokio::test]
async fn a_pass_holds_its_lock_to_its_last_table_and_gives_it_back_before_it_answers() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let plan = database.plan(RETENTION_ROLE);
    let observer = support::connect(&database, RETENTION_ROLE).await;
    let operator = support::connect(&database, "saffui_owner").await;
    operator
        .batch_execute("BEGIN; LOCK TABLE client_registrations")
        .await
        .expect("the table held");
    let pass = tokio::spawn(run_pass_then_look(plan.clone(), app.now()));
    assert!(
        wait_for_waiter(&observer, ON_A_TABLE, &pass).await,
        "the pass reaches its last table"
    );

    assert!(is_pass_locked(plan), "a table is left to purge");
    operator
        .batch_execute("ROLLBACK")
        .await
        .expect("the table let go");
    let (report, still_locked) = pass.await.expect("the pass");

    assert_eq!(report, Ok(Some(PurgeReport::default())));
    assert!(!still_locked, "given back when the pass answers");
}

#[tokio::test]
async fn a_pass_that_cannot_ask_for_its_lock_is_a_failure() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    support::run_as_superuser(
        &database,
        "REVOKE EXECUTE ON FUNCTION pg_try_advisory_lock(int8) FROM PUBLIC",
    )
    .await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, app.now(), TIME_ENOUGH).await;

    assert_eq!(report, Err(StorageError::Failed));
}

#[tokio::test]
async fn a_lock_that_cannot_be_given_back_takes_nothing_from_its_pass_and_goes_with_its_link() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    support::run_as_superuser(
        &database,
        "REVOKE EXECUTE ON FUNCTION pg_advisory_unlock(int8) FROM PUBLIC",
    )
    .await;
    let plan = database.plan(RETENTION_ROLE);

    let (report, still_locked) = run_pass_then_look(plan.clone(), app.now()).await;

    assert_eq!(report, Ok(Some(PurgeReport::default())));
    assert!(still_locked, "nothing gave it back");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while is_pass_locked(plan.clone()) {
        assert!(std::time::Instant::now() < deadline, "its link closes");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_pass_that_spent_its_time_leaves_the_rest_to_the_next_one() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-out-of-time").await;
    plant_counters(&database, scope, 1_001, now - Duration::days(3)).await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let counters = |report| summarize(report).map(|report| report.map(|tables| tables[6]));

    // Out of time from the start: each table gets its one batch.
    let first = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        counters(first),
        Ok(Some((1_000, PurgeOutcome::RowsLeft))),
        "one batch, and the rows left are said"
    );
    let next = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        counters(next),
        Ok(Some((1, DONE))),
        "the next pass goes on from there"
    );
}

#[tokio::test]
async fn a_table_that_fails_is_reported_and_the_pass_goes_on_with_the_others() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-one-fails").await;
    fill_realm(&app, &database, scope, now).await;
    let owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    // Every removal of a code fails, as a statement that times out would.
    owner
        .batch_execute(
            "CREATE FUNCTION saffui_test_refuse() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
             CREATE TRIGGER saffui_test_refuse BEFORE DELETE ON authorization_codes
                 FOR EACH ROW EXECUTE FUNCTION saffui_test_refuse();",
        )
        .await
        .expect("a refusing trigger");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    let mut all_but_codes = [(1, DONE); 13];
    all_but_codes[1] = (0, PurgeOutcome::Failed);
    assert_eq!(
        summarize(report),
        Ok(Some(all_but_codes)),
        "the codes are said failed, the others are purged"
    );
    assert_eq!(
        count_rows(&database).await,
        [1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
        "both codes stay"
    );
}

/// Writes, in one realm, a person and two sessions that expired an hour
/// ago: one that was refreshed `refreshed` times and has its tokens still,
/// and one that never had any. Returns the first.
async fn plant_expired_sessions(
    app: &App,
    scope: RealmScope,
    now: OffsetDateTime,
    refreshed: u32,
) -> Session {
    let identify = || mint_id(app).expect("an identifier");
    let person = Person {
        id: identify(),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let expired = |digest| Session {
        id: identify(),
        person: person.id,
        secret_digest: vec![digest; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(13),
        expires_at: now - Duration::hours(1),
    };
    let (refreshed_session, bare) = (expired(1), expired(2));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    work.insert_session(&refreshed_session)
        .await
        .expect("a session");
    work.insert_session(&bare).await.expect("a session");
    let family = identify();
    for digest in 0..=refreshed {
        work.insert_refresh_token(&RefreshToken {
            token_digest: digest.to_be_bytes().to_vec(),
            family,
            client_id: "portal".to_owned(),
            person: person.id,
            session: refreshed_session.id,
            scopes: vec!["openid".to_owned()],
            claims: None,
            issued_at: now - Duration::hours(2),
            expires_at: refreshed_session.expires_at,
        })
        .await
        .expect("a refresh token");
    }
    work.commit().await.expect("a commit");
    refreshed_session
}

async fn count_session_and_tokens(client: &Client, session: &Session) -> (i64, i64) {
    let row = client
        .query_one(
            "SELECT (SELECT count(*) FROM sessions WHERE session_id = $1),
                    (SELECT count(*) FROM refresh_tokens WHERE session_id = $1)",
            &[&session.id],
        )
        .await
        .expect("a count");
    (row.get(0), row.get(1))
}

#[tokio::test]
async fn only_the_sessions_that_still_have_refresh_tokens_wait_for_them() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-sessions-wait").await;
    // Refreshed a thousand times: its tokens fill more than a batch.
    plant_expired_sessions(&app, scope, now, 1_000).await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let tokens_and_sessions =
        |report| summarize(report).map(|report| report.map(|tables| (tables[2], tables[4])));

    let first = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        tokens_and_sessions(first),
        Ok(Some(((1_000, PurgeOutcome::RowsLeft), (1, DONE)))),
        "a token is left: its session waits, and the one without any goes"
    );
    let next = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        tokens_and_sessions(next),
        Ok(Some(((1, DONE), (1, DONE)))),
        "its last token gone, the session goes"
    );
}

#[tokio::test]
async fn while_refresh_tokens_fail_no_session_that_has_some_is_purged() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-tokens-fail").await;
    let refreshed = plant_expired_sessions(&app, scope, now, 3).await;
    // A batch of refresh tokens fails, as a statement that times out would.
    // A token a session would take along is let through: what holds the
    // session back is the pass, not this trigger.
    let owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(
            "CREATE FUNCTION saffui_test_refuse() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN
                     IF pg_trigger_depth() = 1 THEN RAISE EXCEPTION 'refused'; END IF;
                     RETURN OLD;
                 END $$;
             CREATE TRIGGER saffui_test_refuse BEFORE DELETE ON refresh_tokens
                 FOR EACH ROW EXECUTE FUNCTION saffui_test_refuse();",
        )
        .await
        .expect("a refusing trigger");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    assert_eq!(
        summarize(report).map(|report| report.map(|tables| (tables[2], tables[4]))),
        Ok(Some(((0, PurgeOutcome::Failed), (1, DONE)))),
        "the session without tokens goes, the other waits"
    );
    let maintenance = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    assert_eq!(
        count_session_and_tokens(&maintenance, &refreshed).await,
        (1, 4),
        "the session that has tokens stays, and its tokens with it"
    );
}

/// The clients a session that expired served go before it, by batches, and
/// the session waits for the last of them: a session still live keeps its own.
#[tokio::test]
async fn the_clients_a_session_served_go_in_batches_before_it_and_a_live_one_keeps_its_own() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-served").await;
    let identify = || mint_id(&app).expect("an identifier");
    let person = Person {
        id: identify(),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let session = |digest, expires_in| Session {
        id: identify(),
        person: person.id,
        secret_digest: vec![digest; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(13),
        expires_at: now + expires_in,
    };
    let (expired, live) = (
        session(1, Duration::hours(-1)),
        session(2, Duration::hours(1)),
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    work.insert_session(&expired).await.expect("a session");
    work.insert_session(&live).await.expect("a session");
    work.commit().await.expect("a commit");
    // A batch of the live one first, then more than a batch for the one that
    // expired, as the owner would write them: a pass that took lines by their
    // order alone would find the live ones, and stop.
    let mut owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let planting = owner.transaction().await.expect("a transaction");
    planting
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[&tenant.to_string(), &realm.to_string()],
        )
        .await
        .expect("the scope");
    for (session, count) in [(&live, 1_000), (&expired, 1_001)] {
        planting
            .execute(
                "INSERT INTO session_clients
                     (tenant_id, realm_id, session_id, client_id, first_served_at, expires_at)
                 SELECT $1, $2, $3, 'client-' || n, $4, $6 FROM generate_series(1, $5) AS n",
                &[
                    &tenant,
                    &realm,
                    &session.id,
                    &(now - Duration::hours(2)),
                    &count,
                    &session.expires_at,
                ],
            )
            .await
            .expect("the clients it served");
    }
    planting.commit().await.expect("a commit");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let served_and_sessions =
        |report| summarize(report).map(|report| report.map(|tables| (tables[3], tables[4])));

    let first = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        served_and_sessions(first),
        Ok(Some(((1_000, PurgeOutcome::RowsLeft), (0, DONE)))),
        "a line is left: its session waits"
    );
    let next = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        served_and_sessions(next),
        Ok(Some(((1, DONE), (1, DONE)))),
        "its last line gone, the session goes"
    );
    let maintenance = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let left: Vec<(uuid::Uuid, i64)> = maintenance
        .query(
            "SELECT session_id, count(*) FROM session_clients GROUP BY session_id",
            &[],
        )
        .await
        .expect("the lines")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(left, [(live.id, 1_000)], "the live session keeps its lines");
}

/// A session ended a little before its end keeps, past it, the pairs it is
/// to tell and the identifier it gave each pairwise client: its lines go at
/// its end while it waits for its refresh token, and the round still tells
/// each client the session as it knew it. Then the identifiers go with it.
#[tokio::test]
async fn a_session_that_waits_for_its_token_keeps_the_sids_its_round_tells() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let (scope, north, held) = open_pairwise(&app).await;
    let now = app.now();
    let identify = || mint_id(&app).expect("an identifier");
    let session = Session {
        id: identify(),
        secret_digest: vec![4; 32],
        expires_at: now + Duration::minutes(5),
        ..held
    };
    let refresh = RefreshToken {
        token_digest: vec![9; 32],
        family: identify(),
        client_id: north.client_id.clone(),
        person: session.person,
        session: session.id,
        scopes: north.scopes.clone(),
        claims: None,
        issued_at: now,
        expires_at: now + Duration::hours(1),
    };
    let proof = KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks: None,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_session(&session).await.expect("a session");
    work.insert_refresh_token(&refresh).await.expect("a token");
    let mut given = Vec::new();
    for at in 0..101 {
        let client = saffui_core::clients::Client {
            id: identify(),
            client_id: format!("north-{at:03}"),
            backchannel_logout_uri: Some("https://docs.example.org/logout".to_owned()),
            ..north.clone()
        };
        work.insert_client(&client, &proof).await.expect("a client");
        let served =
            work.record_served_client_and_sid(session.id, &client.client_id, identify(), None, now);
        let sid = served.await.expect("served").1.expect("a sid");
        given.push((client.client_id, sid));
    }
    work.end_session(session.id).await.expect("ended");
    let until = now + Duration::minutes(10);
    let keeping = Keeping {
        person: session.person,
        ended: now,
        until,
    };
    let ended = [session.id];
    let ended = work.list_served_clients(&ended, 0, 0, Some(keeping)).await;
    assert_eq!(ended.expect("kept").kept, 101);
    work.commit().await.expect("a commit");

    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let past_its_end = now + Duration::minutes(6);
    let pass = run_retention_pass(&retention, past_its_end, TIME_ENOUGH).await;
    assert!(matches!(pass, Ok(Some(_))), "{pass:?}");
    let maintenance = database.plan(MAINTENANCE_ROLE).connect_directly().await;
    let lines = "SELECT count(*) FROM session_clients WHERE session_id = $1";
    let lines = maintenance
        .expect("a connection")
        .query_one(lines, &[&session.id])
        .await;
    assert_eq!(
        lines.expect("a count").get::<_, i64>(0),
        0,
        "its lines went"
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    let allowed = ClientAllowances {
        admin_made: 200,
        ..ClientAllowances::default()
    };
    let taken = work
        .take_deferred_pairs(200, 0, &allowed, past_its_end)
        .await;
    let taken = taken.expect("the pairs").pairs;
    work.commit().await.expect("a commit");
    let mut told: Vec<(String, uuid::Uuid)> = taken
        .into_iter()
        .map(|pair| {
            (
                pair.client.client_id,
                pair.client.client_sid.expect("its sid"),
            )
        })
        .collect();
    told.sort();
    assert_eq!(told, given);

    let pass = run_retention_pass(&retention, until + Duration::hours(1), TIME_ENOUGH).await;
    assert!(matches!(pass, Ok(Some(_))), "{pass:?}");
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    for (client_id, _) in &given {
        let sid = work.read_client_sid(session.id, client_id).await;
        assert_eq!(sid, Ok(None), "gone with the session");
    }
}

/// Sessions go in the order they expired, a batch at a time, after their
/// lines: a batch held back by sessions whose lines are still there ends the
/// table for the pass, though a session that expired after them has none,
/// and the next pass goes on from there.
#[tokio::test]
async fn expired_sessions_go_in_the_order_they_expired_and_a_batch_held_back_ends_the_pass() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-in-order").await;
    let identify = || mint_id(&app).expect("an identifier");
    let person = Person {
        id: identify(),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let session = |digest: u16, expired_for: Duration| Session {
        id: identify(),
        person: person.id,
        secret_digest: digest.to_be_bytes().repeat(16),
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(13),
        expires_at: now - expired_for,
    };
    // Written the last to expire first, so that the order of the rows is not
    // the order they expired in: each of these served two clients, and the
    // session written after them, which expired last, none.
    let served: Vec<Session> = (1..=1_500_u16)
        .map(|at| session(at, Duration::hours(1) + Duration::seconds(i64::from(at))))
        .collect();
    let later = session(0, Duration::minutes(30));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    for session in served.iter().chain([&later]) {
        work.insert_session(session).await.expect("a session");
    }
    work.commit().await.expect("a commit");
    let mut owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let planting = owner.transaction().await.expect("a transaction");
    planting
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[&tenant.to_string(), &realm.to_string()],
        )
        .await
        .expect("the scope");
    planting
        .execute(
            "INSERT INTO session_clients
                 (tenant_id, realm_id, session_id, client_id, first_served_at, expires_at)
             SELECT tenant_id, realm_id, session_id, 'client-' || n, $1, expires_at
             FROM sessions CROSS JOIN generate_series(1, 2) AS n
             WHERE session_id <> $2",
            &[&(now - Duration::hours(2)), &later.id],
        )
        .await
        .expect("the clients they served");
    planting.commit().await.expect("a commit");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let served_and_sessions =
        |report| summarize(report).map(|report| report.map(|tables| (tables[3], tables[4])));

    let first = run_retention_pass(&retention, now, std::time::Duration::ZERO).await;
    assert_eq!(
        served_and_sessions(first),
        Ok(Some(((1_000, PurgeOutcome::RowsLeft), (500, DONE)))),
        "the lines of the first five hundred go, then those sessions alone"
    );
    let maintenance = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let left = maintenance
        .query_one(
            "SELECT count(*) FILTER (WHERE expires_at < $1),
                    count(*) FILTER (WHERE session_id = $2)
             FROM sessions",
            &[
                &(now - Duration::hours(1) - Duration::seconds(1_000)),
                &later.id,
            ],
        )
        .await
        .expect("a count");
    assert_eq!(
        (left.get::<_, i64>(0), left.get::<_, i64>(1)),
        (0, 1),
        "the first to expire went, and the one that waited for nothing stays"
    );
    let next = run_retention_pass(&retention, now, TIME_ENOUGH).await;
    assert_eq!(
        served_and_sessions(next),
        Ok(Some(((2_000, DONE), (1_001, DONE)))),
        "the next pass goes on from there"
    );
}

/// Makes every statement that removes from `table` wait `seconds` first.
async fn slow_down_removals(database: &pgcore::testkit::TestDatabase, table: &str, seconds: f64) {
    database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!(
            "CREATE FUNCTION saffui_test_slow() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN PERFORM pg_sleep({seconds}); RETURN NULL; END $$;
             CREATE TRIGGER saffui_test_slow BEFORE DELETE ON {table}
                 FOR EACH STATEMENT EXECUTE FUNCTION saffui_test_slow();"
        ))
        .await
        .expect("a slow trigger");
}

/// Writes, as the owner would, `count` pending requests that expired.
async fn plant_expired_requests(
    database: &pgcore::testkit::TestDatabase,
    scope: RealmScope,
    count: i32,
    now: OffsetDateTime,
) {
    let mut owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let planting = owner.transaction().await.expect("a transaction");
    planting
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[&tenant.to_string(), &realm.to_string()],
        )
        .await
        .expect("the scope");
    planting
        .execute(
            "INSERT INTO authorization_requests (tenant_id, realm_id, request_id, browser_digest,
                 client_id, redirect_uri, scopes, code_challenge, consent_prompted, expires_at)
             SELECT $1, $2, gen_random_uuid(), int4send(n), 'portal', 'https://app.example.org/cb',
                    '{}', 'c', false, $3
             FROM generate_series(1, $4) AS n",
            &[&tenant, &realm, &(now - Duration::minutes(1)), &count],
        )
        .await
        .expect("the requests");
    planting.commit().await.expect("a commit");
}

/// Pending requests are written without signing in: anybody can flood them.
/// The pass gives them their part and goes on, so that the tables after them
/// still empty.
#[tokio::test]
async fn a_table_anybody_can_fill_spends_its_own_part_of_the_pass_and_no_more() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-flooded").await;
    // More requests than the whole pass could remove, at half a second a batch.
    plant_expired_requests(&database, scope, 7_001, now).await;
    slow_down_removals(&database, "authorization_requests", 0.5).await;
    plant_counters(&database, scope, 2_001, now - Duration::days(3)).await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, std::time::Duration::from_secs(3)).await;

    let report = summarize(report)
        .expect("a pass")
        .expect("the lock was free");
    assert_eq!(
        report[0].1,
        PurgeOutcome::RowsLeft,
        "the requests spend their part"
    );
    assert!(report[0].0 < 6_000, "and not the whole pass: {report:?}");
    assert_eq!(
        report[6],
        (2_001, DONE),
        "the counters, after the requests, still get their part of what is left: {report:?}"
    );
}

#[tokio::test]
async fn a_pass_whose_every_table_fails_is_a_failure() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-all-fail").await;
    fill_realm(&app, &database, scope, now).await;
    // Each statement fails, whether it finds rows or not.
    let triggers = TABLES
        .map(|table| {
            format!(
                "CREATE TRIGGER saffui_test_refuse BEFORE DELETE ON {table}
                     FOR EACH STATEMENT EXECUTE FUNCTION saffui_test_refuse();"
            )
        })
        .concat();
    database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(&format!(
            "CREATE FUNCTION saffui_test_refuse() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
             {triggers}"
        ))
        .await
        .expect("refusing triggers");

    assert_eq!(
        run_pass_then_look(database.plan(RETENTION_ROLE), now).await,
        (Err(StorageError::Failed), false),
        "a pass that removed nothing anywhere failed, and gave its lock back"
    );
}

#[tokio::test]
async fn a_pass_whose_link_closes_is_a_failure_and_stops_there() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-link-closes").await;
    fill_realm(&app, &database, scope, now).await;
    // The first removal ends the session that runs it.
    database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection")
        .batch_execute(
            "CREATE FUNCTION saffui_test_hang_up() RETURNS trigger LANGUAGE plpgsql
                 AS $$ BEGIN PERFORM pg_terminate_backend(pg_backend_pid()); RETURN OLD; END $$;
             CREATE TRIGGER saffui_test_hang_up BEFORE DELETE ON authorization_requests
                 FOR EACH ROW EXECUTE FUNCTION saffui_test_hang_up();",
        )
        .await
        .expect("a trigger that hangs up");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    assert_eq!(
        run_retention_pass(&retention, now, TIME_ENOUGH).await,
        Err(StorageError::Unavailable(StorageUnavailable::Unreachable)),
        "a pass that lost its link failed"
    );
    assert_eq!(
        count_rows(&database).await,
        [2; 13],
        "nothing was removed after the link closed"
    );
}

/// A browser kept again while a batch waits on it lives longer: the batch
/// that found it expired asks again, and leaves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_made_to_live_longer_while_its_batch_waits_stays() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    keep_a_browser_again_while_its_batch_waits(&app, &database).await;
}

/// Asking again is what read committed does: the pass says its level.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_made_to_live_longer_while_its_batch_waits_stays_under_a_repeatable_read_default() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    database.default_transactions_to_repeatable_read().await;
    keep_a_browser_again_while_its_batch_waits(&app, &database).await;
}

/// Keeps the browser that expired again while the batch of browsers waits
/// on it, and checks that the pass leaves it.
async fn keep_a_browser_again_while_its_batch_waits(
    app: &App,
    database: &pgcore::testkit::TestDatabase,
) {
    use std::time::{Duration as Wait, Instant};

    let now = app.now();
    let scope = create_realm(app, "retention-kept-again").await;
    fill_realm(app, database, scope, now).await;
    // The browser that expired is kept again, in a transaction still open.
    let mut owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    let keeping = owner.transaction().await.expect("a transaction");
    keeping
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[
                &scope.tenant().as_uuid().to_string(),
                &scope.realm().as_uuid().to_string(),
            ],
        )
        .await
        .expect("the scope");
    let kept_again = keeping
        .execute(
            "UPDATE known_browsers SET expires_at = $1 WHERE expires_at < $2",
            &[&(now + Duration::days(30)), &now],
        )
        .await
        .expect("a browser kept again");
    assert_eq!(kept_again, 1, "the browser that expired");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let pass = tokio::spawn(async move { run_retention_pass(&retention, now, TIME_ENOUGH).await });
    // Seen by the sessions of retention, which wait on the row held here.
    let observer = database
        .plan(RETENTION_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let deadline = Instant::now() + Wait::from_secs(10);
    loop {
        let waiting: i64 = observer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
                &[],
            )
            .await
            .expect("a count")
            .get(0);
        if waiting > 0 || pass.is_finished() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the batch never waited on the row"
        );
        tokio::time::sleep(Wait::from_millis(10)).await;
    }
    assert!(
        !pass.is_finished(),
        "the batch of browsers waits on the row"
    );
    keeping.commit().await.expect("a commit");

    let report = pass.await.expect("the pass");

    assert_eq!(
        summarize(report).map(|report| report.map(|tables| tables[5])),
        Ok(Some((0, DONE))),
        "the browser kept again is not removed"
    );
    assert_eq!(count_rows(database).await[5], 2, "both browsers stay");
}

/// An offline session lives far longer than one of a browser, and goes at
/// its end as one does, with its tokens. Ended before, it is kept until then.
#[tokio::test]
async fn an_offline_session_is_purged_at_its_end_with_its_tokens_and_kept_until_then() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-offline").await;
    let identify = || mint_id(&app).expect("an identifier");
    let person = Person {
        id: identify(),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let offline = |state, ends_in| Session {
        id: identify(),
        person: person.id,
        secret_digest: Vec::new(),
        state,
        kind: SessionKind::Offline,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::days(90),
        expires_at: now + ends_in,
    };
    let past = offline(SessionState::Active, Duration::minutes(-1));
    let ended_early = offline(SessionState::Ended, Duration::days(30));
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    for (digest, session) in [(1_u8, &past), (2, &ended_early)] {
        work.insert_session(session).await.expect("a session");
        work.insert_refresh_token(&RefreshToken {
            token_digest: vec![digest; 32],
            family: identify(),
            client_id: "portal".to_owned(),
            person: person.id,
            session: session.id,
            scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
            claims: None,
            issued_at: now - Duration::days(1),
            expires_at: session.expires_at,
        })
        .await
        .expect("a refresh token");
    }
    work.commit().await.expect("a commit");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    run_retention_pass(&retention, now, TIME_ENOUGH)
        .await
        .expect("a pass")
        .expect("this node's pass");

    let maintenance = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    assert_eq!(
        count_session_and_tokens(&maintenance, &past).await,
        (0, 0),
        "past its end, with its tokens"
    );
    assert_eq!(
        count_session_and_tokens(&maintenance, &ended_early).await,
        (1, 1),
        "ended before its end, kept until then"
    );
}

/// The role of retention removes a client that registered itself and was
/// turned off, and a registration that ended, and no other, whatever
/// statement it runs. A pass chooses only such clients: it removes the one
/// whose registration ended a month ago, with its registration and what
/// hangs on it by its keys, and leaves one a hand in the database left on.
#[tokio::test]
#[expect(clippy::too_many_lines, reason = "one realm, read from top to bottom")]
async fn retention_removes_a_client_whose_registration_ended_and_no_other() {
    use saffui_core::authz::roles::Role;
    use saffui_core::clients::{Client, ClientAuthMethod, KeptProof};
    use saffui_core::consent::Consent;
    use saffui_core::testkit::fixtures::{Application, register_application};
    use tokio_postgres::error::SqlState;

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-clients").await;
    let portal = Application {
        client_id: "portal",
        redirect_uri: "https://app.example.org/cb",
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: true,
    };
    register_application(&app, scope, portal).await;
    let retired = Application {
        client_id: "retired",
        redirect_uri: "https://app.example.org/cb",
        post_logout_redirect_uri: None,
        public: true,
        requires_consent: true,
    };
    register_application(&app, scope, retired).await;
    let identify = || mint_id(&app).expect("an identifier");
    let ada = Person {
        id: identify(),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let registered = |client_id: &str, enabled: bool| Client {
        session_origins: None,
        id: identify(),
        client_id: client_id.to_owned(),
        name: client_id.to_owned(),
        auth_method: ClientAuthMethod::None,
        auth_signing_alg: None,
        allows_client_credentials: false,
        allows_authorization_code: true,
        redirect_uris: vec!["https://app.example.org/cb".to_owned()],
        response_types: vec![saffui_core::oidc::response::ResponseType::Code],
        post_logout_redirect_uris: Vec::new(),
        frontchannel_logout_uri: None,
        backchannel_logout_uri: None,
        jwks_uri: None,
        request_uris: Vec::new(),
        initiate_login_uri: None,
        requires_consent: true,
        scopes: vec!["openid".to_owned()],
        capabilities: Vec::new(),
        id_token_signed_response_alg: None,
        request_object_signing_alg: None,
        require_signed_request_object: false,
        require_pkce: true,
        require_pushed_authorization_requests: false,
        enabled,
        self_registered: true,
        created_at: now - Duration::days(40),
        sector_identifier_uri: None,
        subject_type: SubjectType::Public,
    };
    let nothing = || KeptProof {
        secret_digest: None,
        sealed_secret: None,
        jwks: None,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&ada).await.expect("a person");
    // Live, ended and turned off, and ended but left on by a hand in the
    // database: the product turns off every client whose registration ends.
    for (client_id, digest, enabled, ended) in [
        ("live", 1_u8, true, false),
        ("ended", 2, false, true),
        ("left-on", 3, true, true),
    ] {
        work.insert_client(&registered(client_id, enabled), &nothing())
            .await
            .expect("a client that registered itself");
        work.insert_client_registration(client_id, &[digest; 32], now - Duration::days(40))
            .await
            .expect("its registration");
        if ended {
            work.end_client_registration_as_administrator(client_id, now - Duration::days(31))
                .await
                .expect("its end");
        }
    }
    for client_id in ["live", "ended"] {
        work.add_consent(&Consent {
            person: ada.id,
            client_id: client_id.to_owned(),
            scopes: vec!["openid".to_owned()],
            claims: Vec::new(),
            granted_at: now,
        })
        .await
        .expect("a consent");
        let role = Role {
            id: identify(),
            client_id: Some(client_id.to_owned()),
            name: "reader".to_owned(),
            description: None,
            created_at: now,
        };
        assert_eq!(work.insert_role(&role).await, Ok(true));
    }
    work.commit().await.expect("a commit");
    // An administrator made it, and the owner of the tables turned it off.
    let owner = database
        .plan("saffui_owner")
        .connect_directly()
        .await
        .expect("a connection");
    owner
        .batch_execute(&format!(
            "BEGIN; SELECT set_config('saffui.tenant', '{}', true), \
             set_config('saffui.realm', '{}', true)",
            scope.tenant().as_uuid(),
            scope.realm().as_uuid()
        ))
        .await
        .expect("a scoped transaction");
    let turned_off = owner
        .execute(
            "UPDATE clients SET enabled = false WHERE client_id = 'retired'",
            &[],
        )
        .await
        .expect("a client turned off");
    owner.batch_execute("COMMIT").await.expect("a commit");
    assert_eq!(turned_off, 1, "retired is off");

    let retention_link = database
        .plan(RETENTION_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    for client_id in ["portal", "retired", "live", "left-on"] {
        let refused = retention_link
            .execute("DELETE FROM clients WHERE client_id = $1", &[&client_id])
            .await
            .expect_err("a client retention may not remove");
        assert_eq!(
            refused.code(),
            Some(&SqlState::CHECK_VIOLATION),
            "{client_id}: {refused}"
        );
    }
    let refused = retention_link
        .execute(
            "DELETE FROM client_registrations WHERE client_id = 'live'",
            &[],
        )
        .await
        .expect_err("a registration that lasts");
    assert_eq!(
        refused.code(),
        Some(&SqlState::CHECK_VIOLATION),
        "{refused}"
    );
    assert_eq!(
        refused
            .as_db_error()
            .map(tokio_postgres::error::DbError::message),
        Some("only a registration that ended is removed")
    );
    retention_link
        .batch_execute("BEGIN")
        .await
        .expect("a transaction");
    let removed = retention_link
        .execute("DELETE FROM clients WHERE client_id = 'ended'", &[])
        .await
        .expect("a client whose registration ended");
    let registrations_left: i64 = retention_link
        .query_one(
            "SELECT count(*) FROM client_registrations WHERE client_id = 'ended'",
            &[],
        )
        .await
        .expect("a count")
        .get(0);
    retention_link
        .batch_execute("ROLLBACK")
        .await
        .expect("a rollback");
    assert_eq!(
        (removed, registrations_left),
        (1, 0),
        "its registration goes with it"
    );
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    assert_eq!(
        summarize(report).map(|tables| tables.map(|tables| tables[10])),
        Ok(Some((1, DONE))),
        "the client whose registration ended, and its batch done"
    );
    let maintenance = database
        .plan(MAINTENANCE_ROLE)
        .connect_directly()
        .await
        .expect("a connection");
    let list = async |statement: &str| -> Vec<String> {
        maintenance
            .query(statement, &[&scope.realm().as_uuid()])
            .await
            .expect("a list")
            .iter()
            .map(|row| row.get(0))
            .collect()
    };
    assert_eq!(
        list("SELECT client_id FROM clients WHERE realm_id = $1 ORDER BY client_id").await,
        ["left-on", "live", "portal", "retired"]
    );
    assert_eq!(
        list("SELECT client_id FROM client_registrations WHERE realm_id = $1 ORDER BY client_id")
            .await,
        ["left-on", "live"]
    );
    for table in ["consents", "roles"] {
        assert_eq!(
            list(&format!(
                "SELECT client_id FROM {table} WHERE realm_id = $1 AND client_id IS NOT NULL \
                 ORDER BY client_id"
            ))
            .await,
            ["live"],
            "{table}: gone with their client, kept for the other"
        );
    }
}

/// The secret shown for an application and the code sent to prove an
/// address go with their session once the session expired, under the role
/// that purges, which is granted no right on either, whatever their own
/// expiry. A challenge of a key goes once it expires, whatever its session.
#[tokio::test]
async fn a_secret_shown_and_a_code_sent_go_with_their_session_and_a_key_challenge_when_it_expires()
{
    use saffui_core::login::store::PendingTotp;

    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-waiting").await;
    let person = Person {
        id: mint_id(&app).expect("an identifier"),
        username: "ada".to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: now,
    };
    let open = |digest: u8, expires_at: OffsetDateTime| Session {
        id: mint_id(&app).expect("an identifier"),
        person: person.id,
        secret_digest: vec![digest; 32],
        state: SessionState::Active,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: now - Duration::hours(12),
        expires_at,
    };
    let (expired, live) = (
        open(1, now - Duration::minutes(1)),
        open(2, now + Duration::hours(1)),
    );
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    for (session, challenge_expires_at) in [
        (&expired, now + Duration::minutes(5)),
        (&live, now - Duration::minutes(1)),
    ] {
        work.insert_session(session).await.expect("a session");
        let shown = PendingTotp {
            session: session.id,
            person: person.id,
            sealed_secret: vec![3; 24],
            created_at: now - Duration::hours(1),
        };
        assert_eq!(work.write_pending_totp(&shown).await, Ok(true));
        work.write_key_enrollment(session.id, person.id, &[4; 8], challenge_expires_at)
            .await
            .expect("a challenge");
        let sent = EmailChallenge {
            session: session.id,
            person: person.id,
            address_digest: vec![5; 32],
            code_digest: vec![6; 32],
            sent_at: challenge_expires_at - Duration::minutes(10),
            expires_at: challenge_expires_at,
        };
        assert_eq!(work.replace_email_challenge(&sent, now).await, Ok(true));
    }
    work.commit().await.expect("a commit");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    let report = report.expect("a pass").expect("the lock of the pass");
    assert!(
        report
            .list_tables()
            .iter()
            .all(|(_, table)| table.outcome == DONE),
        "{report:?}"
    );
    assert_eq!(report.sessions.removed, 1);
    assert_eq!(
        report.key_enrollments.removed, 1,
        "the challenge that expired"
    );
    let superuser = support::connect(&database, "postgres").await;
    let left = async |table: &str| -> Vec<uuid::Uuid> {
        let statement = format!("SELECT session_id FROM {table}");
        let rows = superuser.query(&statement, &[]).await.expect("a read");
        rows.iter().map(|row| row.get(0)).collect()
    };
    assert_eq!(left("totp_enrollments").await, [live.id]);
    assert_eq!(
        left("session_email_challenges").await,
        [live.id],
        "a code expired, of a session still live"
    );
    assert_eq!(
        left("key_enrollments").await,
        [expired.id],
        "a challenge not expired yet, whatever its session"
    );
}

/// Holds the first row of `table` in a transaction of its own, as a reader of
/// its key does: a pass removes the other row past its keeping without
/// waiting, and the next one removes the first once it is let go.
async fn pass_over_a_held_row(app: &App, database: &TestDatabase, scope: RealmScope, table: &str) {
    let slot = TABLES.iter().position(|name| *name == table);
    let slot = slot.expect("a purged table");
    let holding = support::begin_as_owner(database, scope).await;
    let first_row = format!("SELECT 1 FROM {table} ORDER BY ctid LIMIT 1 FOR KEY SHARE");
    let held = holding.query(&first_row, &[]).await;
    assert_eq!(held.map(|rows| rows.len()).ok(), Some(1), "{table}");
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));
    let removed = |report| summarize(report).map(|report| report.map(|tables| tables[slot]));

    let bound = std::time::Duration::from_secs(8);
    let first = run_retention_pass(&retention, app.now(), TIME_ENOUGH);
    let first = tokio::time::timeout(bound, first).await.map(removed);
    holding.batch_execute("ROLLBACK").await.expect("a rollback");
    let next = run_retention_pass(&retention, app.now(), TIME_ENOUGH).await;

    assert_eq!(first, Ok(Ok(Some((1, DONE)))), "{table}: the other row");
    assert_eq!(
        removed(next),
        Ok(Some((1, DONE))),
        "{table}: the row let go"
    );
}

#[tokio::test]
async fn a_pass_passes_over_a_session_another_transaction_holds_and_removes_it_next() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "retention-held-session").await;
    plant_expired_sessions(&app, scope, app.now(), 0).await;
    pass_over_a_held_row(&app, &database, scope, "sessions").await;
}

#[tokio::test]
async fn a_pass_passes_over_a_counter_another_transaction_holds_and_removes_it_next() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "retention-held-counter").await;
    plant_counters(&database, scope, 2, app.now() - Duration::days(3)).await;
    pass_over_a_held_row(&app, &database, scope, "login_failures").await;
}

#[tokio::test]
async fn a_pass_passes_over_a_refresh_token_another_transaction_holds_and_removes_it_next() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let scope = create_realm(&app, "retention-held-token").await;
    plant_expired_sessions(&app, scope, app.now(), 1).await;
    pass_over_a_held_row(&app, &database, scope, "refresh_tokens").await;
}

/// What retention may update to lock a row is its tenant, which takes no
/// other value: each row refers to its realm, a realm belongs to one tenant
/// alone, and nothing runs on an update or rewrites it.
#[tokio::test]
async fn the_column_retention_may_update_takes_no_other_value() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-tenant").await;
    let other = create_realm(&app, "retention-tenant-other").await;
    plant_expired_sessions(&app, scope, now, 0).await;
    plant_counters(&database, scope, 1, now).await;
    let retention = database.plan(RETENTION_ROLE).connect_directly().await;
    let retention = retention.expect("a connection");
    let refused = |written: Result<u64, tokio_postgres::Error>| {
        written.map_err(|refused| refused.code().cloned())
    };

    for table in ["sessions", "refresh_tokens", "login_failures"] {
        let moved = retention
            .execute(
                &format!(
                    "UPDATE public.{table} SET tenant_id = $1
                     WHERE ctid = (SELECT ctid FROM public.{table} LIMIT 1)"
                ),
                &[&other.tenant().as_uuid()],
            )
            .await;
        let elsewhere = Err(Some(SqlState::FOREIGN_KEY_VIOLATION));
        assert_eq!(refused(moved), elsewhere, "{table}");
        let written = retention
            .execute(
                &format!("UPDATE public.{table} SET realm_id = realm_id WHERE false"),
                &[],
            )
            .await;
        let denied = Err(Some(SqlState::INSUFFICIENT_PRIVILEGE));
        assert_eq!(refused(written), denied, "{table}");
    }
    let catalog = retention
        .query_one(
            "SELECT (SELECT count(*) FROM pg_trigger
                     WHERE tgrelid = ANY (held.tables) AND NOT tgisinternal),
                    (SELECT count(*) FROM pg_constraint
                     WHERE conrelid = ANY (held.tables) AND contype = 'f'
                       AND (condeferrable OR NOT convalidated)),
                    (SELECT count(*) FROM pg_rewrite WHERE ev_class = ANY (held.tables)),
                    (SELECT count(*) FROM pg_constraint
                     WHERE conrelid = 'public.realms'::regclass AND contype IN ('p', 'u')
                       AND conkey = ARRAY[(SELECT attnum FROM pg_attribute
                                           WHERE attrelid = 'public.realms'::regclass
                                             AND attname = 'realm_id')])
             FROM (SELECT '{public.sessions,public.refresh_tokens,public.login_failures}'
                          ::regclass[] AS tables) AS held",
            &[],
        )
        .await
        .expect("the catalog");
    let counted: [i64; 4] = [0, 1, 2, 3].map(|column| catalog.get(column));
    assert_eq!(
        counted,
        [0, 0, 0, 1],
        "triggers, keys checked late, rules, a realm alone"
    );
}

/// Writes in `scope` the ended session `id` of a person of its own, expired
/// at `expires_at`, and, with `told_until`, a pair that tells `portal` of its
/// end until then.
async fn plant_told_session(
    app: &App,
    database: &TestDatabase,
    scope: RealmScope,
    id: Uuid,
    (expires_at, told_until): (OffsetDateTime, Option<OffsetDateTime>),
) {
    let person = Person {
        id: mint_id(app).expect("an identifier"),
        username: format!("ada-{}", id.as_u128()),
        email: None,
        email_verified: false,
        display_name: None,
        enabled: true,
        created_at: expires_at - Duration::days(1),
    };
    let session = Session {
        id,
        person: person.id,
        secret_digest: vec![1; 32],
        state: SessionState::Ended,
        kind: SessionKind::Browser,
        methods: vec![AuthenticationMethod::Password],
        authenticated_at: expires_at - Duration::hours(12),
        expires_at,
    };
    let mut work = app.storage.begin(scope).await.expect("a unit of work");
    work.insert_person(&person).await.expect("a person");
    work.insert_session(&session).await.expect("a session");
    work.commit().await.expect("a commit");
    let Some(told_until) = told_until else {
        return;
    };
    let owner = database.plan("saffui_owner").connect_directly().await;
    let mut owner = owner.expect("a connection");
    let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
    let planting = owner.transaction().await.expect("a transaction");
    planting
        .execute(
            "SELECT set_config('saffui.tenant', $1, true), set_config('saffui.realm', $2, true)",
            &[&tenant.to_string(), &realm.to_string()],
        )
        .await
        .expect("the scope");
    planting
        .execute(
            "INSERT INTO backchannel_deferred (tenant_id, realm_id, session_id, client_id,
                 person_id, self_registered, ended_at, expires_at)
             VALUES ($1, $2, $3, 'portal', $4, false, $5, $6)",
            &[
                &tenant,
                &realm,
                &id,
                &person.id,
                &(told_until - Duration::minutes(10)),
                &told_until,
            ],
        )
        .await
        .expect("a pair");
    planting.commit().await.expect("a commit");
}

/// Expired an hour ago, a session stays while a pair of it is live or expired
/// less than an hour ago, and its pair with it. A session of the same
/// identifier in another realm keeps none of this one.
#[tokio::test]
async fn a_pass_keeps_a_session_whose_clients_may_still_be_told() {
    let (app, database) = support::wire_on_postgres(PoolSettings::default()).await;
    let now = app.now();
    let scope = create_realm(&app, "retention-told").await;
    let elsewhere = create_realm(&app, "retention-told-elsewhere").await;
    let ids = [1, 2, 3].map(Uuid::from_u128);
    let expired = now - Duration::hours(1);
    plant_told_session(&app, &database, scope, ids[0], (expired, None)).await;
    let told = Some(now - Duration::minutes(59));
    plant_told_session(&app, &database, scope, ids[1], (expired, told)).await;
    let told = Some(now - Duration::minutes(61));
    plant_told_session(&app, &database, scope, ids[2], (expired, told)).await;
    let live = (now + Duration::hours(1), Some(now + Duration::minutes(10)));
    plant_told_session(&app, &database, elsewhere, ids[0], live).await;
    let retention = PgRetention::new(database.plan(RETENTION_ROLE));

    let report = run_retention_pass(&retention, now, TIME_ENOUGH).await;

    let sessions = summarize(report).map(|report| report.map(|tables| tables[4]));
    assert_eq!(sessions, Ok(Some((2, DONE))));
    let reader = database.plan(RETENTION_ROLE).connect_directly().await;
    let reader = reader.expect("a connection");
    for table in ["sessions", "backchannel_deferred"] {
        let left = reader
            .query(
                &format!("SELECT session_id FROM {table} ORDER BY session_id"),
                &[],
            )
            .await
            .expect("a read");
        let left: Vec<Uuid> = left.iter().map(|row| row.get(0)).collect();
        assert_eq!(left, [ids[0], ids[1]], "{table}");
    }
}

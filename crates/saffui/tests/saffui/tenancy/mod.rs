//! Journeys through the real binary: a realm is created by `bootstrap`, and a
//! node then answers for it.

use std::process::Output;
use std::time::Duration;

use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};

use crate::support::{self, database, http, jwk, node};

/// The role the migrations run as, which owns every table.
const OWNER: &str = "saffui_owner";

fn bootstrap_over(connection: &str, tenant: &str, realm: &str) -> Output {
    support::saffui_command()
        .args(["bootstrap", "--tenant", tenant, "--realm", realm])
        .env("SAFFUI_DATABASE_URL", connection)
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts")
}

fn bootstrap(database: &TestDatabase, tenant: &str, realm: &str) -> Output {
    bootstrap_over(&database.connection_string(APP_ROLE), tenant, realm)
}

/// Runs `sql` as `role`, from a test that has no runtime.
fn run_as(database: &TestDatabase, role: &str, sql: &str) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime for the statements")
        .block_on(async {
            database
                .plan(role)
                .connect_directly()
                .await
                .expect("a connection")
                .batch_execute(sql)
                .await
                .expect("the statements ran");
        });
}

/// Reads the first column of each row `sql` returns, as `role`.
fn read_as(database: &TestDatabase, role: &str, sql: &str) -> Vec<String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime for the statement")
        .block_on(async {
            database
                .plan(role)
                .connect_directly()
                .await
                .expect("a connection")
                .query(sql, &[])
                .await
                .expect("the statement ran")
                .iter()
                .map(|row| row.get(0))
                .collect()
        })
}

#[test]
fn a_bootstrapped_realm_has_its_creation_and_its_first_keys_first_in_its_chain() {
    let database = database::create_database(EMBEDDED);

    let created = bootstrap(&database, "Acme", "acme");
    assert_eq!(created.status.code(), Some(0));

    // The maintenance role reads across scopes: the chain as it is stored.
    let chain = read_as(
        &database,
        MAINTENANCE_ROLE,
        "SELECT seq || ' ' || kind FROM audit_events ORDER BY seq",
    );
    assert_eq!(chain, ["1 realm.created", "2 key.created", "3 key.created"]);
    let head = read_as(
        &database,
        MAINTENANCE_ROLE,
        "SELECT h.seq::text FROM audit_chain_heads h \
         JOIN audit_events e USING (tenant_id, realm_id, seq) WHERE h.hash = e.hash",
    );
    assert_eq!(head, ["3"], "the head is the last event written");
}

#[test]
fn a_first_client_is_told_with_its_secret_once_and_only_its_digest_is_kept() {
    let database = database::create_database(EMBEDDED);

    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "billing", "--scope", "invoices:read"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let stdout = String::from_utf8_lossy(&created.stdout);
    assert!(stdout.contains("client billing\n"), "{stdout}");
    let secret = stdout
        .lines()
        .find_map(|line| line.strip_prefix("client_secret "))
        .expect("the secret is told");
    assert_eq!(secret.len(), 43, "256 bits in base64url");

    let kept = read_as(
        &database,
        MAINTENANCE_ROLE,
        "SELECT client_id || ' ' || length(secret_digest) || ' ' || array_to_string(scopes, ',') \
         FROM clients",
    );
    assert_eq!(kept, ["billing 32 invoices:read"]);
    let in_clear = read_as(
        &database,
        MAINTENANCE_ROLE,
        &format!(
            "SELECT client_id FROM clients WHERE position('{secret}'::bytea in secret_digest) > 0"
        ),
    );
    assert!(in_clear.is_empty(), "the secret is kept nowhere");
}

#[test]
fn an_administrator_is_given_every_capability_and_the_admin_scope() {
    let database = database::create_database(EMBEDDED);

    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(created.status.code(), Some(0));

    let kept = read_as(
        &database,
        MAINTENANCE_ROLE,
        "SELECT array_to_string(scopes, ',') || ' ' || array_to_string(capabilities, ',') \
         FROM clients",
    );
    assert_eq!(
        kept,
        [
            "admin realm:read,client:read,client:write,audit:read,user:read,user:write,role:read,role:write,policy:read,policy:write,key:read,key:write,realm:write,egress:write"
        ]
    );
}

#[test]
fn a_scope_or_the_admin_flag_without_a_client_is_a_usage_error() {
    let database = database::create_database(EMBEDDED);

    for without_client in [&["--scope", "x"][..], &["--admin"][..]] {
        let refused = support::saffui_command()
            .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
            .args(without_client)
            .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
            .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
            .output()
            .expect("the saffui binary starts");

        assert_eq!(refused.status.code(), Some(2), "{without_client:?}");
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the document a realm publishes, written out whole"
)]
fn a_bootstrapped_realm_is_published_by_a_node_on_its_data_plane_only() {
    let database = database::create_database(EMBEDDED);

    let created = bootstrap(&database, "Acme", "acme");
    let stdout = String::from_utf8_lossy(&created.stdout);
    assert_eq!(
        created.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(
        stdout.contains("issuer http://localhost:8080/realms/acme\n"),
        "the issuer is told: {stdout}"
    );

    let node = node::Node::start(support::saffui_command(), &database);
    let path = "/realms/acme/.well-known/openid-configuration";

    let published = http::get(node.data, path).expect("an answer");
    assert_eq!(published.status, 200, "{}", published.body);
    assert!(
        published
            .head
            .to_lowercase()
            .contains("content-type: application/json"),
        "{}",
        published.head
    );
    assert_eq!(
        published.body,
        concat!(
            r#"{"issuer":"http://localhost:8080/realms/acme","#,
            r#""authorization_endpoint":"http://localhost:8080/realms/acme/oauth2/authorize","#,
            r#""token_endpoint":"http://localhost:8080/realms/acme/oauth2/token","#,
            r#""userinfo_endpoint":"http://localhost:8080/realms/acme/oauth2/userinfo","#,
            r#""jwks_uri":"http://localhost:8080/realms/acme/oauth2/jwks","#,
            r#""introspection_endpoint":"http://localhost:8080/realms/acme/oauth2/introspect","#,
            r#""revocation_endpoint":"http://localhost:8080/realms/acme/oauth2/revoke","#,
            r#""end_session_endpoint":"http://localhost:8080/realms/acme/oauth2/logout","#,
            r#""response_types_supported":["code","id_token","id_token token","code id_token","#,
            r#""code token","code id_token token"],"#,
            r#""grant_types_supported":["authorization_code","implicit","client_credentials","#,
            r#""refresh_token"],"#,
            r#""subject_types_supported":["public"],"#,
            r#""id_token_signing_alg_values_supported":["ES256","RS256"],"#,
            r#""token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","#,
            r#""client_secret_jwt","private_key_jwt","none"],"#,
            r#""token_endpoint_auth_signing_alg_values_supported":["HS256","ES256","ES384","RS256","#,
            r#""PS256","EdDSA"],"#,
            r#""introspection_endpoint_auth_methods_supported":["client_secret_basic","#,
            r#""client_secret_post","client_secret_jwt","private_key_jwt"],"#,
            r#""introspection_endpoint_auth_signing_alg_values_supported":["HS256","ES256","ES384","#,
            r#""RS256","PS256","EdDSA"],"#,
            r#""revocation_endpoint_auth_methods_supported":["client_secret_basic","#,
            r#""client_secret_post","client_secret_jwt","private_key_jwt","none"],"#,
            r#""revocation_endpoint_auth_signing_alg_values_supported":["HS256","ES256","ES384","#,
            r#""RS256","PS256","EdDSA"],"#,
            r#""code_challenge_methods_supported":["S256"],"#,
            r#""scopes_supported":["openid","profile","email","roles","offline_access"],"#,
            r#""claims_supported":["sub","iss","auth_time","acr","amr","sid","#,
            r#""preferred_username","name","given_name","family_name","middle_name","#,
            r#""nickname","profile","picture","website","gender","birthdate","zoneinfo","#,
            r#""locale","email","email_verified"],"#,
            r#""acr_values_supported":["1","2"],"#,
            r#""authorization_response_iss_parameter_supported":true,"#,
            r#""response_modes_supported":["query","fragment","form_post"],"#,
            r#""request_object_signing_alg_values_supported":["HS256","ES256","ES384","RS256","#,
            r#""PS256","EdDSA"],"#,
            r#""request_parameter_supported":true,"#,
            r#""request_uri_parameter_supported":true,"#,
            r#""require_request_uri_registration":true,"#,
            r#""claims_parameter_supported":true,"#,
            r#""frontchannel_logout_supported":true,"#,
            r#""frontchannel_logout_session_supported":true,"#,
            r#""backchannel_logout_supported":true,"#,
            r#""backchannel_logout_session_supported":true}"#,
        )
    );

    // The key set holds the public half of the first keys, and nothing private.
    let keys = http::get(node.data, "/realms/acme/oauth2/jwks").expect("an answer");
    assert_eq!(keys.status, 200, "{}", keys.body);
    for member in [
        r#""kty":"EC""#,
        r#""crv":"P-256""#,
        r#""alg":"ES256""#,
        r#""kty":"RSA""#,
        r#""e":"AQAB""#,
        r#""alg":"RS256""#,
        r#""use":"sig""#,
    ] {
        assert!(keys.body.contains(member), "{member} in {}", keys.body);
    }
    let published: serde_json::Value = serde_json::from_str(&keys.body).expect("JSON");
    for key in published["keys"].as_array().expect("keys") {
        assert!(jwk::holds_public_members_only(key), "{key}");
    }

    let unknown =
        http::get(node.data, "/realms/nobody/.well-known/openid-configuration").expect("an answer");
    assert_eq!(unknown.status, 404);
    assert!(
        unknown.body.contains(r#""code":"realm.not_found""#),
        "{}",
        unknown.body
    );

    let on_ops = http::get(node.ops, path).expect("an answer");
    assert_eq!(on_ops.status, 404, "the operations plane serves no realm");
}

#[test]
fn a_realm_name_is_given_once_and_a_name_that_cannot_be_used_is_a_usage_error() {
    let database = database::create_database(EMBEDDED);
    assert_eq!(bootstrap(&database, "Acme", "acme").status.code(), Some(0));

    let taken = bootstrap(&database, "Globex", "acme");
    assert_eq!(taken.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&taken.stderr),
        "error: This realm name is already taken.\n"
    );

    let unusable = bootstrap(&database, "Globex", "Globex Prod");
    assert_eq!(unusable.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unusable.stderr).starts_with("error: A realm name is 1 to 63"),
        "the rule is told"
    );
}

#[test]
fn bootstrap_refuses_a_database_that_was_not_migrated() {
    let database = database::create_database(&[]);

    let refused = bootstrap(&database, "Acme", "acme");

    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("migrations are pending"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
}

#[test]
fn bootstrap_refuses_to_write_under_a_role_that_row_security_does_not_bind() {
    let database = database::create_database(EMBEDDED);
    // A superuser lowered by a setting of its connection is still one.
    let lowered = format!(
        "{} options='-c role={APP_ROLE}'",
        database.connection_string("postgres")
    );

    for (connection, role, reason) in [
        (
            database.connection_string(MAINTENANCE_ROLE),
            MAINTENANCE_ROLE,
            "bypasses row security",
        ),
        (
            database.connection_string(OWNER),
            OWNER,
            "has the privileges of an owner",
        ),
        (lowered, "postgres", "bypasses row security"),
    ] {
        let refused = bootstrap_over(&connection, "Acme", "acme");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(1), "{role}: {stderr}");
        assert!(
            stderr.contains(&format!("refusing to write: the role {role} {reason}")),
            "{stderr}"
        );
    }
    assert_eq!(
        bootstrap(&database, "Acme", "acme").status.code(),
        Some(0),
        "the refused runs wrote nothing that takes the name"
    );
}

#[test]
fn bootstrap_refuses_to_write_where_its_role_may_create() {
    let database = database::create_database(EMBEDDED);
    let odd = "CREATE SCHEMA \"els\u{1b}[2J\"; GRANT CREATE ON SCHEMA \"els\u{1b}[2J\"";
    run_as(&database, OWNER, &format!("{odd} TO {APP_ROLE}"));

    let refused = bootstrap(&database, "Acme", "acme");

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    let told = format!("write: {APP_ROLE} may create objects in SCHEMA \"els\\u{{1b}}[2J\",");
    assert!(stderr.contains(&told), "{stderr}");
}

#[test]
fn bootstrap_tells_its_journal_why_a_write_failed() {
    let database = database::create_database(EMBEDDED);
    run_as(
        &database,
        OWNER,
        &format!("REVOKE INSERT ON tenants FROM {APP_ROLE}"),
    );

    let failed = bootstrap(&database, "Acme", "acme");

    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(failed.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("a statement failed") && stderr.contains("42501"),
        "the journal says why: {stderr}"
    );
}

#[test]
fn bootstrap_tells_its_journal_why_the_role_cannot_be_read() {
    let database = database::create_database(EMBEDDED);
    run_as(
        &database,
        "postgres",
        "REVOKE SELECT ON pg_catalog.pg_roles FROM PUBLIC",
    );

    let refused = bootstrap(&database, "Acme", "acme");

    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the role of the database link cannot be read")
            && stderr.contains("42501")
            && stderr.contains("permission denied"),
        "the journal says why: {stderr}"
    );
    assert!(
        stderr.contains("refusing to write: the role of the database link cannot be read"),
        "the refusal says what failed: {stderr}"
    );
}

#[test]
fn a_node_tells_its_journal_why_the_realm_directory_cannot_be_read() {
    let database = database::create_database(EMBEDDED);
    assert_eq!(bootstrap(&database, "Acme", "acme").status.code(), Some(0));
    let node = node::Node::start(support::saffui_command(), &database);
    run_as(
        &database,
        OWNER,
        &format!("REVOKE EXECUTE ON FUNCTION saffui_locate_realm(text) FROM {APP_ROLE}"),
    );

    let answer =
        http::get(node.data, "/realms/acme/.well-known/openid-configuration").expect("an answer");

    assert_eq!(answer.status, 503, "{}", answer.body);
    assert!(
        node.wait_for_journal_line(
            &[
                "the realm directory cannot be read",
                "42501",
                "permission denied"
            ],
            Duration::from_secs(5)
        )
        .is_some(),
        "the journal says why the directory cannot be read"
    );
}

#[test]
fn a_node_reads_the_realm_directory_of_the_product_whatever_schema_bears_its_name() {
    let database = database::create_database(EMBEDDED);
    assert_eq!(bootstrap(&database, "Acme", "acme").status.code(), Some(0));
    // A schema that bears the name of the serving role comes first by default:
    // its directory would answer acme for every name.
    run_as(
        &database,
        "postgres",
        &format!(
            "CREATE SCHEMA {APP_ROLE};
             GRANT USAGE ON SCHEMA {APP_ROLE} TO {APP_ROLE};
             CREATE FUNCTION {APP_ROLE}.saffui_locate_realm(text)
                 RETURNS TABLE (tenant_id uuid, realm_id uuid, enabled boolean)
                 LANGUAGE sql AS 'SELECT * FROM public.saffui_locate_realm(''acme'')';"
        ),
    );
    let node = node::Node::start(support::saffui_command(), &database);

    let answer =
        http::get(node.data, "/realms/nobody/.well-known/openid-configuration").expect("an answer");

    assert_eq!(answer.status, 404, "{}", answer.body);
    assert!(
        answer.body.contains(r#""code":"realm.not_found""#),
        "the directory found no realm: {}",
        answer.body
    );
}

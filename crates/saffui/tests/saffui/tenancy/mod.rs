//! Journeys through the real binary: a realm is created by `bootstrap`, and a
//! node then answers for it.

use std::process::Output;
use std::time::{Duration, Instant};

use pgcore::migrate::EMBEDDED;
use pgcore::testkit::TestDatabase;
use pgcore::{APP_ROLE, MAINTENANCE_ROLE};

use crate::support::{self, database, http, jwk, node};
use crate::webhooks::{bootstrap_realm, get_token_of};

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
pub(crate) fn run_as(database: &TestDatabase, role: &str, sql: &str) {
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
fn a_first_administrator_is_given_every_capability_but_that_of_the_operator_alone() {
    let database = database::create_database(EMBEDDED);

    let created = support::saffui_command()
        .args(["bootstrap", "--tenant", "Acme", "--realm", "acme"])
        .args(["--client", "operator", "--admin"])
        .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
        .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
        .output()
        .expect("the saffui binary starts");
    assert_eq!(created.status.code(), Some(0));

    let read_kept = || {
        read_as(
            &database,
            MAINTENANCE_ROLE,
            "SELECT array_to_string(scopes, ',') || ' ' || array_to_string(capabilities, ',') \
             FROM clients",
        )
    };
    let kept = "admin realm:read,client:read,client:write,audit:read,user:read,user:write,role:read,role:write,policy:read,policy:write,key:read,key:write,realm:write,egress:write";
    assert_eq!(read_kept(), [kept]);
    for (command, kept) in [
        ("grant", format!("{kept},password:write")),
        ("revoke", kept.to_owned()),
    ] {
        let done = support::saffui_command()
            .args(["operator", command, "--realm", "acme"])
            .args(["--client", "operator", "--capability", "password:write"])
            .env("SAFFUI_DATABASE_URL", database.connection_string(APP_ROLE))
            .env("SAFFUI_PUBLIC_ORIGIN", node::PUBLIC_ORIGIN)
            .output()
            .expect("the saffui binary starts");
        assert_eq!(done.status.code(), Some(0), "{command}");
        assert_eq!(read_kept(), [kept], "{command}");
    }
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
            r#""pushed_authorization_request_endpoint":"#,
            r#""http://localhost:8080/realms/acme/oauth2/par","#,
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
            r#""backchannel_logout_session_supported":true,"#,
            r#""require_pushed_authorization_requests":false}"#,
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

/// A full realm refuses one more person. Settings the node cannot use refuse
/// it too, and the journal names the realm and the part of the settings,
/// never what the document holds, for an administrator and not for anyone.
#[test]
fn a_full_realm_refuses_a_person_and_settings_it_cannot_use_are_named_in_the_journal_only() {
    let database = database::create_database(EMBEDDED);
    let (node, operator) =
        crate::login::prepare_realm_with_operator(&database, support::saffui_command());
    let bearer = crate::login::ask_operator_token(&node, &operator);
    let head = [
        ("Content-Type", "application/json"),
        ("Authorization", bearer.as_str()),
    ];
    let send = |method, path, body: &str| {
        http::send_request(node.data, method, path, &head, body).expect("an answer")
    };
    let quotas = send(
        "PUT",
        "/admin/v1/realms/acme/settings/quotas",
        r#"{"max_persons":1}"#,
    );
    assert_eq!(quotas.status, 200, "{}", quotas.body);
    let person = r#"{"username":"bob"}"#;
    let refused = send("POST", "/admin/v1/realms/acme/users", person);
    assert_eq!(refused.status, 403, "ada fills the realm: {}", refused.body);
    assert_eq!(
        support::read_json(&refused.body)["code"],
        "realm.quota_reached"
    );

    run_as(
        &database,
        "postgres",
        r#"UPDATE realm_settings SET settings = '{"max_persons": "only-the-owner-knows"}'"#,
    );
    let refused = send("POST", "/admin/v1/realms/acme/users", person);
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert_eq!(
        support::read_json(&refused.body)["code"],
        "realm.settings_unreadable"
    );
    let scope = read_as(
        &database,
        "postgres",
        "SELECT 'tenant=' || tenant_id || ' realm=' || realm_id FROM realm_settings",
    );
    let line = node
        .wait_for_journal_line(
            &[
                &scope[0],
                "category=quotas",
                "code=realm.settings_unreadable",
            ],
            Duration::from_secs(5),
        )
        .expect("the journal names the realm and the part of its settings");
    assert!(!line.contains("only-the-owner-knows"), "{line}");

    let named = ["code=realm.settings_unreadable"];
    let before = node.count_journal_lines(&named);
    let anyone = [("Content-Type", "application/json")];
    for _ in 0..20 {
        let refused = http::send_request(
            node.data,
            "POST",
            "/realms/acme/oauth2/register",
            &anyone,
            "{}",
        )
        .expect("an answer");
        assert_eq!(refused.status, 403, "as a closed realm: {}", refused.body);
    }
    let refused = send("POST", "/admin/v1/realms/acme/users", person);
    assert_eq!(refused.status, 409, "{}", refused.body);
    let deadline = Instant::now() + Duration::from_secs(5);
    while node.count_journal_lines(&named) == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        node.count_journal_lines(&named),
        before + 1,
        "the administrator is named, the twenty requests anyone can send are not"
    );
}

/// Fifty calls at once of one tenant, while the settings of its realm are
/// held, take the places of a tenant and no more: each is served, refused
/// at once or paced within two seconds, and another tenant is served.
#[test]
fn a_flood_of_one_tenant_takes_its_places_only_and_another_tenant_is_served() {
    const FILL: &str = "INSERT INTO clients SELECT (jsonb_populate_record(c, jsonb_build_object(
        'client_row_id', gen_random_uuid(), 'client_id', 'copy-' || n))).* FROM clients c,
        generate_series(2, 10000) n, realms r WHERE r.name = 'acme' AND c.realm_id = r.realm_id;
        UPDATE realm_settings s SET settings = '{\"max_clients\": 10000}' FROM realms r
        WHERE r.name = 'acme' AND s.realm_id = r.realm_id";
    const HOLD: &str = "BEGIN; SELECT 1 FROM realm_settings JOIN realms USING (tenant_id, realm_id)
        WHERE name = 'acme' FOR UPDATE OF realm_settings; SELECT pg_sleep(0.8); COMMIT";
    const HELD: &str = "SELECT count(*)::text FROM pg_stat_activity WHERE wait_event = 'PgSleep'";
    const WAITING: &str = "SELECT count(*)::text FROM pg_stat_activity WHERE wait_event_type =
        'Lock' AND usename = 'saffui_app' AND datname = current_database()";
    let database = database::create_database(EMBEDDED);
    let secrets = ["acme", "globex"].map(|name| (name, bootstrap_realm(&database, name).secret));
    run_as(&database, "postgres", FILL);
    let read_count = |sql| read_as(&database, "postgres", sql)[0].parse::<u32>().ok();
    for (method, path, body, served) in [
        ("POST", "users", r#"{"username":"flood-#"}"#, 201),
        ("PUT", "settings/quotas", r#"{"max_clients":10000}"#, 200),
        ("POST", "clients", r#"{"client_id":"flood-#"}"#, 403),
    ] {
        let pace = if served == 403 { "1000" } else { "10" };
        let acme = format!("acme/{path}");
        let mut command = support::saffui_command();
        command.env("SAFFUI_TRUSTED_PROXIES", "127.0.0.0/8");
        command.env("SAFFUI_ADMIN_ADDRESS_RATE", "5");
        command.env("SAFFUI_ADMIN_REALM_RATE", pace);
        command.env("SAFFUI_ADMIN_REALM_BURST", pace);
        let node = node::Node::start(command, &database);
        let [flooding, other] = secrets
            .each_ref()
            .map(|(name, secret)| format!("Bearer {}", get_token_of(&node, name, secret)));
        let send = |method, path: &str, bearer: &str, address: &str, body: &str| {
            let head = [("Authorization", bearer), ("X-Forwarded-For", address)];
            let head = [head.as_slice(), &[("Content-Type", "application/json")]].concat();
            let path = format!("/admin/v1/realms/{path}");
            let started = Instant::now();
            let answer = http::send_request(node.data, method, &path, &head, body);
            (answer.expect("an answer, none lost"), started.elapsed())
        };
        std::thread::scope(|threads| {
            let holding = threads.spawn(|| run_as(&database, "postgres", HOLD));
            while read_count(HELD) == Some(0) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let sampler = threads.spawn(move || {
                let mut most = None;
                while !holding.is_finished() {
                    most = most.max(read_count(WAITING));
                }
                most
            });
            let (send, flooding, acme) = (&send, &flooding, acme.as_str());
            let calls: Vec<_> = (0..50)
                .map(|i| (format!("198.51.100.{i}"), body.replace('#', &i.to_string())))
                .map(|(from, body)| {
                    threads.spawn(move || send(method, acme, flooding, &from, &body))
                })
                .collect();
            std::thread::sleep(Duration::from_millis(200));
            let witness = format!(r#"{{"username":"witness-{served}"}}"#);
            let (witness, _) = send("POST", "globex/users", &other, "203.0.113.9", &witness);
            for (answer, took) in calls.into_iter().map(|call| call.join().expect("a call")) {
                let paced = answer.head.to_lowercase().contains("retry-after:");
                let code = support::read_json(&answer.body)["code"].clone();
                let kept = match answer.status {
                    503 => paced && code == "auth.admin_busy",
                    429 => paced,
                    status => status == served,
                };
                assert!(kept && took.as_secs() < 2, "{took:?} {}", answer.body);
            }
            assert_eq!(witness.status, 201, "{path}: {}", witness.body);
            assert_eq!(sampler.join().expect("a sampler"), Some(5), "{path}");
        });
    }
}

use actix_web::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WARNING, WWW_AUTHENTICATE,
};
use actix_web::http::{Method, StatusCode};
use actix_web::{App, test, web};
use saffui_core::authz::capability::Capability;
use saffui_core::testkit::fixtures::{create_administrator, create_person, create_realm};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};
use server::api::config::register_data_plane;

pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) challenge: Option<String>,
    pub(crate) warning: Option<String>,
    /// What a cache is told of the answer: `Cache-Control`, then `Pragma`.
    pub(crate) caching: (Option<String>, Option<String>),
    pub(crate) body: Value,
    /// The body as it was sent.
    pub(crate) text: String,
}

pub(crate) async fn call(
    product: &saffui_core::app::App,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Answer {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let mut request = test::TestRequest::default().method(method).uri(path);
    if let Some(token) = token {
        request = request.insert_header((AUTHORIZATION, format!("Bearer {token}")));
    }
    if let Some(body) = body {
        request = request
            .insert_header((CONTENT_TYPE, "application/json"))
            .set_payload(body.to_owned());
    }
    let response = test::call_service(&app, request.to_request()).await;
    let read = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let (status, challenge, warning) = (response.status(), read(WWW_AUTHENTICATE), read(WARNING));
    let caching = (read(CACHE_CONTROL), read(PRAGMA));
    let bytes = test::read_body(response).await;
    Answer {
        status,
        challenge,
        warning,
        caching,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// The realm `acme` and a token of a client granted `capabilities` in it.
pub(crate) async fn start(capabilities: &[Capability]) -> (saffui_core::app::App, String) {
    let (product, _storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", capabilities).await;
    (product, token)
}

#[actix_web::test]
async fn an_administrator_reads_its_realm() {
    let (product, token) = start(&[Capability::RealmRead]).await;

    let answer = call(
        &product,
        Method::GET,
        "/admin/v1/realms/acme",
        Some(&token),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["name"], "acme");
    assert_eq!(answer.body["issuer"], "https://id.example.test/realms/acme");
    assert_eq!(answer.body["enabled"], true);
}

#[actix_web::test]
async fn a_call_without_a_token_or_with_a_broken_one_is_challenged_with_401() {
    let (product, _token) = start(&Capability::ALL).await;

    for token in [None, Some("not.a.token")] {
        let answer = call(&product, Method::GET, "/admin/v1/realms/acme", token, None).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.challenge.as_deref(), Some("Bearer"));
        assert_eq!(answer.body["code"], "auth.admin_authentication_failed");
    }
}

#[actix_web::test]
async fn a_token_reaches_only_the_realm_that_minted_it_and_an_unknown_realm_answers_the_same() {
    let (product, token) = start(&Capability::ALL).await;
    let globex = create_realm(&product, "globex").await;
    create_administrator(&product, "globex", globex, "operator", &Capability::ALL).await;

    for realm in ["globex", "nowhere"] {
        let path = format!("/admin/v1/realms/{realm}");
        let answer = call(&product, Method::GET, &path, Some(&token), None).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            answer.body["code"], "auth.admin_authentication_failed",
            "{path}"
        );
    }
}

#[actix_web::test]
async fn a_capability_the_route_does_not_require_opens_nothing() {
    let (product, token) = start(&[Capability::AuditRead]).await;

    let answer = call(
        &product,
        Method::GET,
        "/admin/v1/realms/acme",
        Some(&token),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.body["code"], "auth.capability_missing");
    assert_eq!(
        answer.challenge, None,
        "a forbidden caller is not challenged"
    );
}

#[actix_web::test]
async fn an_administrator_asks_whether_the_audit_chain_of_its_realm_is_whole() {
    let (product, token) = start(&[Capability::AuditRead]).await;

    let answer = call(
        &product,
        Method::GET,
        "/admin/v1/realms/acme/audit/verification",
        Some(&token),
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["intact"], true);
    // The realm, its two keys, the administrator, and the token it was given.
    assert_eq!(answer.body["events"], 5);
    assert!(answer.warning.is_none());
}

#[actix_web::test]
async fn a_missing_capability_is_refused_with_403_before_the_body_is_read() {
    let (product, token) = start(&[Capability::ClientRead]).await;
    let path = "/admin/v1/realms/acme/clients";

    // Not JSON at all: a guard that ran after the body would answer 400.
    let refused = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some("{not json"),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], "auth.capability_missing");

    let (product, token) = start(&[Capability::ClientWrite]).await;
    let unreadable = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some("{not json"),
    )
    .await;
    assert_eq!(
        unreadable.status,
        StatusCode::BAD_REQUEST,
        "with the capability, the body is read and refused"
    );
    assert_eq!(unreadable.body["code"], "platform.request_invalid");
}

#[actix_web::test]
async fn a_created_client_is_shown_its_secret_once_then_listed_without_it() {
    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let wanted = json!({ "client_id": "billing", "scopes": ["invoices:read"] }).to_string();

    let created = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["client"]["client_id"], "billing");
    assert_eq!(
        created.caching,
        (Some("no-store".to_owned()), Some("no-cache".to_owned())),
        "the one showing of a secret is kept by no cache"
    );
    assert!(
        created.body["client_secret"]
            .as_str()
            .is_some_and(|secret| secret.len() >= 43),
        "256 bits of secret, shown once"
    );

    let again = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "client.identifier_taken");

    let one = call(
        &product,
        Method::GET,
        &format!("{path}/billing"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.body["scopes"], json!(["invoices:read"]));
    let listed = call(
        &product,
        Method::GET,
        &format!("{path}?count=true"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["total"], 2);
    assert_eq!(listed.body["items"][0]["client_id"], "billing");
    assert_eq!(listed.body["items"][1]["client_id"], "operator");
    let secret = created.body["client_secret"].as_str().expect("a secret");
    let names_a_secret = listed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .flat_map(|item| item.as_object().expect("an object").keys())
        .any(|name| name.contains("secret") || name.contains("digest"));
    assert!(
        !names_a_secret && !listed.body.to_string().contains(secret),
        "nothing about a secret is ever listed: {}",
        listed.body
    );
    assert_eq!(
        listed.body["items"][0]["token_endpoint_auth_method"],
        "client_secret_basic"
    );

    let missing = call(
        &product,
        Method::GET,
        &format!("{path}/nobody"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body["code"], "client.not_found");
}

#[actix_web::test]
async fn nobody_grants_a_capability_they_do_not_hold_and_an_unknown_one_does_not_exist() {
    let (product, token) = start(&[Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let ask = |capability: &str| {
        json!({ "client_id": "helper", "capabilities": [capability] }).to_string()
    };

    let escalation = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&ask("audit:read")),
    )
    .await;
    assert_eq!(escalation.status, StatusCode::FORBIDDEN);
    assert_eq!(escalation.body["code"], "auth.capability_missing");

    let unknown = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&ask("client:*")),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.body["code"], "client.capability_unknown");

    let held = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&ask("client:write")),
    )
    .await;
    assert_eq!(held.status, StatusCode::CREATED, "{}", held.body);

    let given = [Capability::ClientWrite, Capability::PasswordWrite];
    let (other, holder) = start(&given).await;
    let wanted = ask("password:write");
    let operators = call(&other, Method::POST, path, Some(&holder), Some(&wanted)).await;
    assert_eq!(operators.status, StatusCode::FORBIDDEN);
    assert_eq!(operators.body["code"], "client.capability_from_operator");

    let extra_field = json!({ "client_id": "other", "is_admin": true }).to_string();
    let refused = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&extra_field),
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "an unknown field is not ignored"
    );
}

/// Naming where a client is posted its logout tokens takes `egress:write`
/// beside the capability of the route: the node will post there.
#[actix_web::test]
async fn a_logout_address_is_named_by_whoever_may_send_out_of_the_deployment_and_shown() {
    let posted = "https://app.saffui.github.io/backchannel?token=T0KEN";
    let ask = |client_id: &str, posted: &str| {
        json!({
            "client_id": client_id,
            "redirect_uris": ["https://app.saffui.github.io/cb"],
            "backchannel_logout_uri": posted,
        })
        .to_string()
    };
    let path = "/admin/v1/realms/acme/clients";

    for held in [
        &[Capability::ClientWrite][..],
        &[Capability::ClientWrite, Capability::ClientRead],
        &[Capability::ClientWrite, Capability::AuditRead],
    ] {
        let (product, token) = start(held).await;
        let refused = call(
            &product,
            Method::POST,
            path,
            Some(&token),
            Some(&ask("app", posted)),
        )
        .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{held:?}");
        assert_eq!(refused.body["code"], "auth.capability_missing", "{held:?}");
    }
    let (product, token) = start(&[Capability::EgressWrite]).await;
    let refused = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&ask("app", posted)),
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::FORBIDDEN,
        "the route asks client:write"
    );

    let both = [
        Capability::ClientRead,
        Capability::ClientWrite,
        Capability::EgressWrite,
    ];
    let (product, token) = start(&both).await;
    let created = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&ask("app", posted)),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["client"]["backchannel_logout_uri"], posted);
    let read = call(
        &product,
        Method::GET,
        &format!("{path}/app"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(read.body["backchannel_logout_uri"], posted);
    let plain = call(
        &product,
        Method::GET,
        &format!("{path}/operator"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        plain.body["backchannel_logout_uri"],
        Value::Null,
        "said, and null"
    );
    for (address, why) in [
        ("http://app.saffui.github.io/out", "in clear"),
        (
            "https://127.0.0.1/out",
            "where this deployment does not call",
        ),
        ("https://app.saffui.github.io/out#here", "a fragment"),
    ] {
        let refused = call(
            &product,
            Method::POST,
            path,
            Some(&token),
            Some(&ask("other", address)),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{why}");
        assert_eq!(refused.body["code"], "client.metadata_invalid", "{why}");
    }
}

#[actix_web::test]
async fn a_list_is_lowered_to_500_without_a_header_and_refused_past_an_offset_of_100000() {
    let (product, token) = start(&[Capability::ClientRead]).await;
    let path = "/admin/v1/realms/acme/clients";

    let default = call(&product, Method::GET, path, Some(&token), None).await;
    assert_eq!(
        (default.body["first"].clone(), default.body["max"].clone()),
        (json!(0), json!(100))
    );
    assert!(
        default.body.get("total").is_none(),
        "the count is computed only when asked"
    );
    assert_eq!(default.warning, None);

    let cut = call(
        &product,
        Method::GET,
        &format!("{path}?max=9000"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(cut.status, StatusCode::OK);
    assert_eq!(cut.body["max"], 500, "the window applied says it");
    assert_eq!(cut.warning, None, "and nothing else does");

    let too_far = call(
        &product,
        Method::GET,
        &format!("{path}?first=100001"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(too_far.status, StatusCode::BAD_REQUEST);
    assert_eq!(too_far.body["code"], "platform.list_offset_too_large");

    let unreadable = call(
        &product,
        Method::GET,
        &format!("{path}?max=many"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
    assert_eq!(unreadable.body["code"], "platform.request_invalid");
}

#[actix_web::test]
async fn an_administrator_creates_a_person_and_lists_them_without_their_password() {
    let (product, token) = start(&[Capability::UserRead, Capability::UserWrite]).await;
    let path = "/admin/v1/realms/acme/users";
    let wanted = json!({
        "username": " Ada ",
        "email": "Ada@Example.org",
        "password": "correct horse battery",
    })
    .to_string();

    let created = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["username"], "ada");
    assert_eq!(created.body["email"], "ada@example.org");

    let again = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "user.username_taken");

    let listed = call(
        &product,
        Method::GET,
        &format!("{path}?count=true"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["total"], 1);
    assert_eq!(listed.body["items"][0]["username"], "ada");
    let told = listed.body.to_string();
    assert!(
        !told.contains("password") && !told.contains("correct horse"),
        "nothing about a password is ever listed: {told}"
    );
}

#[actix_web::test]
async fn an_administrator_unlocks_a_person_by_name_and_a_reader_may_not() {
    let (product, token) = start(&[Capability::UserWrite]).await;
    let wanted = json!({ "username": "ada", "password": "correct horse battery" }).to_string();
    let created = call(
        &product,
        Method::POST,
        "/admin/v1/realms/acme/users",
        Some(&token),
        Some(&wanted),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let unlocked = call(
        &product,
        Method::POST,
        "/admin/v1/realms/acme/users/ada/unlock",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(unlocked.status, StatusCode::NO_CONTENT, "{}", unlocked.body);
    let unknown = call(
        &product,
        Method::POST,
        "/admin/v1/realms/acme/users/nobody/unlock",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.body["code"], "user.not_found");

    let (product, token) = start(&[Capability::UserRead]).await;
    let refused = call(
        &product,
        Method::POST,
        "/admin/v1/realms/acme/users/ada/unlock",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

/// The body is required at the reopening, so that what this version cannot
/// do is refused, and never passed over by an account reopened without it.
#[actix_web::test]
async fn an_administrator_closes_an_account_and_reopens_it_with_a_body_it_can_read_alone() {
    let (product, storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let writes = [
        Capability::UserRead,
        Capability::UserWrite,
        Capability::PasswordWrite,
    ];
    let support = create_administrator(&product, "acme", scope, "support", &writes).await;
    let writer = create_administrator(&product, "acme", scope, "writer", &writes[..2]).await;
    let reader = create_administrator(&product, "acme", scope, "reader", &writes[..1]).await;
    let ada = create_person(&product, scope, "ada", "correct horse battery").await;
    let (ada, nobody) = (ada.id.to_string(), uuid::Uuid::nil().to_string());
    let users = "/admin/v1/realms/acme/users";
    let ask = async |token: &str, person: &str, verb: &str, body: Option<&str>| {
        let path = format!("{users}/{person}/{verb}");
        let answer = call(&product, Method::POST, &path, Some(token), body).await;
        (answer.status.as_u16(), answer.body["code"].clone())
    };
    let is_open = async || {
        let listed = call(&product, Method::GET, users, Some(&writer), None).await;
        listed.body["items"][0]["enabled"] == true
    };

    for (verb, body) in [("disable", None), ("enable", Some("{}"))] {
        let refused = ask(&reader, &ada, verb, body).await;
        assert_eq!(refused, (403, json!("auth.capability_missing")), "{verb}");
        for unknown in [&nobody, "ada"] {
            let refused = ask(&writer, unknown, verb, body).await;
            assert_eq!(refused, (404, json!("user.not_found")), "{verb} {unknown}");
        }
    }
    assert!(is_open().await, "nothing above closed it");
    for was_open in [true, false] {
        let closed = ask(&writer, &ada, "disable", None).await;
        assert_eq!(closed, (204, Value::Null));
        assert!(!is_open().await);
        let mut chain = storage.read_audit_envelopes(scope.realm());
        let told = chain.pop().expect("an event");
        assert_eq!(told["kind"], "person.disabled");
        assert_eq!(told["payload"]["was_open"], was_open);
    }
    let next = r#"{"password": "a horse with another battery"}"#;
    let refused = ask(&writer, &ada, "enable", Some(next)).await;
    assert_eq!(refused, (403, json!("auth.capability_missing")));
    let unread = (400, "platform.request_invalid");
    for (body, (status, code)) in [
        (None, (415, "platform.media_type_unsupported")),
        (Some(""), unread),
        (Some("[]"), unread),
        (Some("null"), unread),
        (Some(r#"{"password": null}"#), unread),
        (Some(r#"{"password": 12345678}"#), unread),
        (Some(r#"{"passwords": "12345678"}"#), unread),
        (Some(&next.replace('}', r#", "notify": true}"#)), unread),
        (
            Some(r#"{"password": "12345678", "password": "12345678"}"#),
            unread,
        ),
        (
            Some(r#"{"password": "short"}"#),
            (400, "user.password_unacceptable"),
        ),
    ] {
        let refused = ask(&support, &ada, "enable", body).await;
        assert_eq!(refused, (status, json!(code)), "{body:?}");
        assert!(!is_open().await, "{body:?} reopens nothing");
    }
    let (done, open) = ((204, Value::Null), (409, json!("user.already_enabled")));
    for (body, answer) in [("{}", &done), ("{}", &done), (next, &open)] {
        assert_eq!(&ask(&support, &ada, "enable", Some(body)).await, answer);
        assert!(is_open().await);
    }
    assert_eq!(ask(&support, &ada, "disable", None).await, done);
    assert_eq!(ask(&support, &ada, "enable", Some(next)).await, done);
    assert!(is_open().await);
}

#[actix_web::test]
async fn reading_people_does_not_let_one_create_them_and_a_field_nobody_reads_is_refused() {
    let (product, token) = start(&[Capability::UserRead]).await;
    let path = "/admin/v1/realms/acme/users";
    let wanted = json!({ "username": "ada" }).to_string();

    let refused = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let (product, token) = start(&[Capability::UserWrite]).await;
    let more = json!({ "username": "ada", "is_admin": true }).to_string();
    let unread = call(&product, Method::POST, path, Some(&token), Some(&more)).await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST, "{}", unread.body);
    let short = json!({ "username": "ada", "password": "short" }).to_string();
    let weak = call(&product, Method::POST, path, Some(&token), Some(&short)).await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert_eq!(weak.body["code"], "user.password_unacceptable");
}

#[actix_web::test]
async fn an_administrator_registers_an_application_that_holds_no_secret_and_no_capability() {
    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let start = "https://app.example.org/start";
    let wanted = json!({
        "client_id": "webapp",
        "scopes": ["openid"],
        "redirect_uris": ["https://app.example.org/callback"],
        "public": true,
        "initiate_login_uri": start,
    })
    .to_string();

    let created = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["client"]["public"], true);
    assert_eq!(
        created.body["client"]["redirect_uris"],
        json!(["https://app.example.org/callback"])
    );
    assert!(
        created.body.get("client_secret").is_none(),
        "a public application is given no secret: {}",
        created.body
    );
    let read = call(
        &product,
        Method::GET,
        &format!("{path}/webapp"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(read.body["initiate_login_uri"], start, "{}", read.body);
    let plain = json!({
        "client_id": "plain",
        "redirect_uris": ["https://app.example.org/callback"],
        "initiate_login_uri": "http://app.example.org/start",
    })
    .to_string();
    let refused = call(&product, Method::POST, path, Some(&token), Some(&plain)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);

    let lending = json!({
        "client_id": "portal",
        "redirect_uris": ["https://portal.example.org/callback"],
        "capabilities": ["client:read"],
    })
    .to_string();
    let refused = call(&product, Method::POST, path, Some(&token), Some(&lending)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
}

#[actix_web::test]
async fn an_administrator_lets_a_confidential_application_off_its_verifier_and_no_other() {
    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let create = |wanted: Value| {
        let product = product.clone();
        let token = token.clone();
        async move {
            call(
                &product,
                Method::POST,
                path,
                Some(&token),
                Some(&wanted.to_string()),
            )
            .await
        }
    };

    let held = create(json!({
        "client_id": "held",
        "redirect_uris": ["https://app.example.org/callback"],
    }))
    .await;
    assert_eq!(held.status, StatusCode::CREATED, "{}", held.body);
    assert_eq!(held.body["client"]["require_pkce"], true, "left out");
    let let_off = create(json!({
        "client_id": "portal",
        "redirect_uris": ["https://app.example.org/callback"],
        "require_pkce": false,
    }))
    .await;
    assert_eq!(let_off.status, StatusCode::CREATED, "{}", let_off.body);
    assert_eq!(
        let_off.body["client"]["require_pkce"], false,
        "the client is shown let off"
    );
    let read = call(
        &product,
        Method::GET,
        &format!("{path}/portal"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(read.body["require_pkce"], false, "{}", read.body);

    for (refused, code) in [
        (
            json!({
                "client_id": "spa",
                "redirect_uris": ["https://app.example.org/callback"],
                "public": true,
                "require_pkce": false,
            }),
            "client.metadata_invalid",
        ),
        (
            json!({
                "client_id": "native",
                "redirect_uris": ["http://127.0.0.1:8080/callback"],
                "require_pkce": false,
            }),
            "client.metadata_invalid",
        ),
        (
            json!({ "client_id": "billing", "require_pkce": false }),
            "platform.request_invalid",
        ),
    ] {
        let answer = create(refused.clone()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(answer.body["code"], code, "{refused}: {}", answer.body);
        assert!(
            !answer.body.to_string().contains("require_pkce"),
            "the detail of a refusal stays in the journal: {}",
            answer.body
        );
    }
}

#[actix_web::test]
async fn an_administrator_names_where_an_application_is_loaded_at_a_sign_out_and_reads_it_back() {
    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let address = "https://app.example.org/signed-out?from=idp";
    let wanted = json!({
        "client_id": "webapp",
        "scopes": ["openid"],
        "redirect_uris": ["https://app.example.org/callback"],
        "frontchannel_logout_uri": address,
    })
    .to_string();

    let created = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["client"]["frontchannel_logout_uri"], address);
    let read = call(
        &product,
        Method::GET,
        &format!("{path}/webapp"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        read.body["frontchannel_logout_uri"], address,
        "{}",
        read.body
    );

    for (refused, why) in [
        (
            json!({
                "client_id": "elsewhere",
                "redirect_uris": ["https://app.example.org/callback"],
                "frontchannel_logout_uri": "https://elsewhere.example.org/out",
            }),
            "on no origin it sends people back to",
        ),
        (
            json!({
                "client_id": "billing",
                "scopes": ["invoices:read"],
                "frontchannel_logout_uri": "https://app.example.org/out",
            }),
            "a service has no session to be told of",
        ),
        (
            json!({
                "client_id": "flagged",
                "redirect_uris": ["https://app.example.org/callback"],
                "frontchannel_logout_session_required": true,
            }),
            "a field this version does not read",
        ),
    ] {
        let answer = call(
            &product,
            Method::POST,
            path,
            Some(&token),
            Some(&refused.to_string()),
        )
        .await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{why}: {}",
            answer.body
        );
    }
    let plain = json!({
        "client_id": "plain",
        "redirect_uris": ["https://app.example.org/callback"],
    })
    .to_string();
    let created = call(&product, Method::POST, path, Some(&token), Some(&plain)).await;
    assert_eq!(
        created.body["client"]["frontchannel_logout_uri"],
        Value::Null,
        "{}",
        created.body
    );
}

#[actix_web::test]
async fn an_administrator_turns_a_secret_over_and_the_old_one_proves_nothing_from_then_on() {
    use saffui_core::clients::authenticate::PresentedSecret;
    use saffui_core::oidc::token::{TokenRequest, grant_token};
    use saffui_core::secret::Secret;

    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let created = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&json!({ "client_id": "billing", "scopes": ["invoices:read"] }).to_string()),
    )
    .await;
    let old = created.body["client_secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let application = json!({
        "client_id": "webapp",
        "redirect_uris": ["https://app.example.org/callback"],
        "public": true,
    });
    call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&application.to_string()),
    )
    .await;
    let ask = async |secret: &str| {
        let request = TokenRequest {
            grant_type: Some("client_credentials"),
            client_id: Some("billing"),
            client_secret: Some(PresentedSecret::Basic(Secret::new(
                secret.as_bytes().to_vec(),
            ))),
            ..TokenRequest::default()
        };
        grant_token(&product, "acme", request).await.is_ok()
    };

    let rotated = call(
        &product,
        Method::POST,
        &format!("{path}/billing/secret"),
        Some(&token),
        None,
    )
    .await;

    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    assert_eq!(
        rotated.caching,
        (Some("no-store".to_owned()), Some("no-cache".to_owned()))
    );
    let new = rotated.body["client_secret"]
        .as_str()
        .expect("the new secret, shown once");
    assert_ne!(new, old);
    assert!(ask(new).await, "the new secret proves the client");
    assert!(!ask(&old).await, "the old one proves nothing");
    for (client_id, status, code) in [
        ("webapp", StatusCode::CONFLICT, "client.has_no_secret"),
        ("nobody", StatusCode::NOT_FOUND, "client.not_found"),
    ] {
        let refused = call(
            &product,
            Method::POST,
            &format!("{path}/{client_id}/secret"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(refused.status, status, "{client_id}");
        assert_eq!(refused.body["code"], code, "{client_id}");
    }
    let (product, reader) = start(&[Capability::ClientRead]).await;
    let refused = call(
        &product,
        Method::POST,
        &format!("{path}/operator/secret"),
        Some(&reader),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], "auth.capability_missing");
}

#[actix_web::test]
async fn a_client_is_turned_off_by_its_name_and_the_answer_names_what_it_left_open() {
    let (product, storage) = MemoryStorage::wire();
    let scope = create_realm(&product, "acme").await;
    let mut tokens = Vec::new();
    for (client_id, capabilities) in [
        ("operator", Capability::ALL.as_slice()),
        ("clerk", &[Capability::ClientWrite]),
        ("portal", &Capability::ALL),
        ("registered", &[]),
    ] {
        let token = create_administrator(&product, "acme", scope, client_id, capabilities).await;
        tokens.push(token);
    }
    let [operator, clerk, portal, _registered] = &tokens[..] else {
        panic!("four clients");
    };
    storage.rewrite_client("registered", |client| client.self_registered = true);
    let realm = "/admin/v1/realms/acme";
    let open = async |path: &str, body: Value| {
        let (path, body) = (format!("{realm}/{path}"), body.to_string());
        let opened = call(&product, Method::POST, &path, Some(portal), Some(&body)).await;
        assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
        opened.body["id"].clone()
    };
    let url = "https://hooks.saffui.github.io/in";
    let webhook = open(
        "webhooks",
        json!({ "url": url, "kinds": ["person.created"] }),
    )
    .await;
    let token = open(
        "initial-access-tokens",
        json!({ "uses": 1, "expires_in": 60 }),
    )
    .await;
    let disable = async |token: &str, client_id: &str| {
        let path = format!("{realm}/clients/{client_id}/disable");
        call(&product, Method::POST, &path, Some(token), None).await
    };

    for (token, client_id, status, code) in [
        (operator, "operator", 409, "client.is_caller"),
        (operator, "registered", 409, "client.registered_itself"),
        (operator, "nobody", 404, "client.not_found"),
        (clerk, "portal", 403, "auth.capability_missing"),
    ] {
        let refused = disable(token, client_id).await;
        assert_eq!(refused.status.as_u16(), status, "{client_id}");
        assert_eq!(refused.body["code"], code, "{client_id}");
    }
    for _ in 0..2 {
        let answer = disable(operator, "portal").await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(
            answer.body,
            json!({
                "client_id": "portal",
                "enabled": false,
                "webhooks": [webhook],
                "initial_access_tokens": [token],
            }),
            "the same again, and no host"
        );
    }
    assert_eq!(
        disable(portal, "operator").await.status,
        StatusCode::UNAUTHORIZED,
        "the token it held"
    );
}

#[actix_web::test]
async fn a_client_of_a_key_gives_it_inline_and_names_its_method_and_algorithm_by_name() {
    use saffui_core::ports::crypto::SignatureAlgorithm;

    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let key = product
        .signer
        .generate_key(SignatureAlgorithm::Es256, Box::new(()))
        .await
        .expect("a key");
    let keyed = |changes: Value| {
        let mut wanted = json!({
            "client_id": "keyed",
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_signing_alg": "ES256",
            "jwks": { "keys": [key.public_jwk.clone()] },
        });
        for (name, value) in changes.as_object().expect("an object") {
            wanted[name] = value.clone();
        }
        wanted.to_string()
    };

    for (changes, code) in [
        (
            json!({ "token_endpoint_auth_method": "tls_client_auth" }),
            "client.auth_method_invalid",
        ),
        (
            json!({ "token_endpoint_auth_signing_alg": "HS512" }),
            "realm.algorithm_unknown",
        ),
    ] {
        let refused = call(
            &product,
            Method::POST,
            path,
            Some(&token),
            Some(&keyed(changes.clone())),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{changes}");
        assert_eq!(refused.body["code"], code, "{changes}");
    }
    let created = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&keyed(json!({}))),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert!(
        created.body.get("client_secret").is_none(),
        "a client of a key keeps no secret: {}",
        created.body
    );
    assert_eq!(
        created.body["client"]["token_endpoint_auth_method"],
        "private_key_jwt"
    );
    assert_eq!(
        created.body["client"]["token_endpoint_auth_signing_alg"],
        "ES256"
    );
}

#[actix_web::test]
async fn an_administrator_who_may_send_out_names_where_an_application_publishes_its_keys_and_requests()
 {
    let path = "/admin/v1/realms/acme/clients";
    let published = |changes: Value| {
        let mut wanted = json!({
            "client_id": "published",
            "redirect_uris": ["https://app.example.org/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_signing_alg": "ES256",
            "jwks_uri": "https://keys.saffui.github.io/jwks",
            "request_object_signing_alg": "ES256",
            "request_uris": ["https://app.saffui.github.io/requests/one"],
        });
        for (name, value) in changes.as_object().expect("an object") {
            wanted[name] = value.clone();
        }
        wanted.to_string()
    };
    let post = async |product: &saffui_core::app::App, token: &str, changes: Value| {
        call(
            product,
            Method::POST,
            path,
            Some(token),
            Some(&published(changes)),
        )
        .await
    };
    // The node reads there for the client: whoever names it may send out.
    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let refused = post(&product, &token, json!({})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], "auth.capability_missing");

    let (product, token) = start(&[
        Capability::ClientRead,
        Capability::ClientWrite,
        Capability::EgressWrite,
    ])
    .await;
    let too_many: Vec<String> = (0..11)
        .map(|at| format!("https://app.saffui.github.io/requests/{at}"))
        .collect();
    for (changes, code) in [
        (
            json!({ "jwks": { "keys": [{ "kty": "EC" }] } }),
            "client.jwks_invalid",
        ),
        (
            json!({ "token_endpoint_auth_signing_alg": null }),
            "client.jwks_invalid",
        ),
        (
            json!({ "jwks_uri": "http://keys.saffui.github.io/jwks" }),
            "client.metadata_invalid",
        ),
        (
            json!({ "request_uris": ["https://app.saffui.github.io/requests/one#part"] }),
            "client.metadata_invalid",
        ),
        (
            json!({ "request_uris": too_many }),
            "client.metadata_invalid",
        ),
        (
            json!({ "request_object_signing_alg": null }),
            "client.metadata_invalid",
        ),
        (
            json!({ "redirect_uris": [], "capabilities": ["client:read"] }),
            "client.jwks_invalid",
        ),
    ] {
        let refused = post(&product, &token, changes.clone()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{changes}");
        assert_eq!(refused.body["code"], code, "{changes}");
    }
    let created = post(&product, &token, json!({})).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["client"]["jwks_uri"],
        "https://keys.saffui.github.io/jwks"
    );
    assert_eq!(
        created.body["client"]["request_uris"],
        json!(["https://app.saffui.github.io/requests/one"])
    );
}

#[actix_web::test]
async fn an_administrator_names_how_an_application_signs_its_requests_and_whether_it_must() {
    use saffui_core::ports::crypto::SignatureAlgorithm;

    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let key = product
        .signer
        .generate_key(SignatureAlgorithm::Es256, Box::new(()))
        .await
        .expect("a key");
    let application = |changes: Value| {
        let mut wanted = json!({
            "client_id": "signing",
            "redirect_uris": ["https://app.example.org/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": { "keys": [key.public_jwk.clone()] },
            "request_object_signing_alg": "ES256",
            "require_signed_request_object": true,
        });
        for (name, value) in changes.as_object().expect("an object") {
            wanted[name] = value.clone();
        }
        wanted.to_string()
    };

    for (changes, code) in [
        (
            json!({ "request_object_signing_alg": "none" }),
            "realm.algorithm_unknown",
        ),
        (
            json!({ "request_object_signing_alg": "HS256" }),
            "client.auth_method_invalid",
        ),
        (
            json!({ "request_object_signing_alg": null }),
            "platform.request_invalid",
        ),
    ] {
        let refused = call(
            &product,
            Method::POST,
            path,
            Some(&token),
            Some(&application(changes.clone())),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{changes}");
        assert_eq!(refused.body["code"], code, "{changes}");
    }
    let created = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&application(json!({}))),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["client"]["request_object_signing_alg"],
        "ES256"
    );
    assert_eq!(
        created.body["client"]["require_signed_request_object"],
        true
    );
    let read = call(
        &product,
        Method::GET,
        &format!("{path}/signing"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(read.body["request_object_signing_alg"], "ES256");
    assert_eq!(read.body["require_signed_request_object"], true);
}

#[actix_web::test]
async fn an_administrator_moves_a_secret_between_the_header_and_the_form_and_nowhere_else() {
    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let created = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&json!({ "client_id": "billing", "scopes": ["invoices:read"] }).to_string()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let change = async |method: &str| {
        call(
            &product,
            Method::PUT,
            &format!("{path}/billing/auth-method"),
            Some(&token),
            Some(&json!({ "token_endpoint_auth_method": method }).to_string()),
        )
        .await
    };

    let moved = change("client_secret_post").await;

    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(
        moved.body["token_endpoint_auth_method"],
        "client_secret_post"
    );
    assert!(
        moved.body.get("client_secret").is_none(),
        "nothing is drawn, nothing is shown: {}",
        moved.body
    );
    for method in [
        "none",
        "client_secret_jwt",
        "private_key_jwt",
        "tls_client_auth",
    ] {
        let refused = change(method).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{method}");
        assert_eq!(
            refused.body["code"], "client.auth_method_invalid",
            "{method}"
        );
    }
    let with_more = call(
        &product,
        Method::PUT,
        &format!("{path}/billing/auth-method"),
        Some(&token),
        Some(r#"{"token_endpoint_auth_method":"client_secret_post","x":1}"#),
    )
    .await;
    assert_eq!(
        with_more.status,
        StatusCode::BAD_REQUEST,
        "a member nobody reads: {}",
        with_more.body
    );
}

/// Asks the decision point of `acme`, as a client that sends `body` of
/// `content_type`, with `authorization` when it sends one.
async fn ask_decision(
    product: &saffui_core::app::App,
    authorization: Option<String>,
    content_type: &str,
    body: String,
) -> (StatusCode, Value) {
    let app = test::init_service(
        App::new().configure(register_data_plane(web::Data::new(product.clone()))),
    )
    .await;
    let mut request = test::TestRequest::default()
        .method(Method::POST)
        .uri("/realms/acme/authz/decide")
        .insert_header((CONTENT_TYPE, content_type.to_owned()))
        .set_payload(body);
    if let Some(authorization) = authorization {
        request = request.insert_header((AUTHORIZATION, authorization));
    }
    let response = test::call_service(&app, request.to_request()).await;
    let status = response.status();
    let bytes = test::read_body(response).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[actix_web::test]
async fn a_client_moved_to_the_form_is_not_heard_at_the_decision_point() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let (product, token) = start(&[Capability::ClientRead, Capability::ClientWrite]).await;
    let path = "/admin/v1/realms/acme/clients";
    let created = call(
        &product,
        Method::POST,
        path,
        Some(&token),
        Some(&json!({ "client_id": "billing" }).to_string()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let secret = created.body["client_secret"]
        .as_str()
        .expect("a secret, shown once")
        .to_owned();
    let basic = || {
        Some(format!(
            "Basic {}",
            STANDARD.encode(format!("billing:{secret}"))
        ))
    };
    let question =
        json!({ "subject_token": "t", "action": "read", "resource": { "type": "document" } });
    let (status, body) =
        ask_decision(&product, basic(), "application/json", question.to_string()).await;
    assert_eq!(status, StatusCode::OK, "heard in the Basic scheme: {body}");

    let moved = call(
        &product,
        Method::PUT,
        &format!("{path}/billing/auth-method"),
        Some(&token),
        Some(&json!({ "token_endpoint_auth_method": "client_secret_post" }).to_string()),
    )
    .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);

    for (authorization, content_type, body, how) in [
        (
            basic(),
            "application/json",
            question.to_string(),
            "in the Basic scheme",
        ),
        (
            None,
            "application/x-www-form-urlencoded",
            format!("client_id=billing&client_secret={secret}"),
            "in the form",
        ),
    ] {
        let (status, answer) = ask_decision(&product, authorization, content_type, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{how}: {answer}");
        assert_eq!(answer["error"], "invalid_client", "{how}");
    }
}

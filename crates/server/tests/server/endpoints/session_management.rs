//! The session frame in process: served, and published, while the process
//! serves it; the marker a browser keeps beside its session, drawn, kept
//! and taken back; and the `session_state` an answer to a watched client
//! carries, computed on it.

use actix_web::http::header::COOKIE;
use actix_web::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use saffui_core::app::App;
use saffui_core::authz::capability::Capability;
use saffui_core::features::Features;
use saffui_core::login::policy::{SecondFactorRule, SignInPolicy};
use saffui_core::oidc::session_management::{SessionRecipient, compute_session_state};
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{
    Application, create_administrator, create_person, create_realm, register_application,
    register_watched_application,
};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};

use super::admin::call;
use super::consent::read_shown;
use super::login::{Answer, get, post};

const CALLBACK: &str = "https://app.example.test/callback";
const GOODBYE: &str = "https://app.example.test/goodbye";
const ORIGIN: &str = "https://app.example.test";
const PASSWORD: &str = "correct horse battery";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const MARKER: &str = "__Host-saffui_browser_state_acme";
const SESSION: &str = "__Host-saffui_session_acme=";

/// A process that serves the frame, the realm `acme`, the person `ada`,
/// `watched`, opted in, `asking`, opted in and asking her consent, and
/// `plain`.
async fn start() -> (App, RealmScope) {
    let (mut product, _storage) = MemoryStorage::wire();
    product.features =
        Features::read("+session-management", &product.settings.public_origin).expect("served");
    let scope = create_realm(&product, "acme").await;
    create_person(&product, scope, "ada", PASSWORD).await;
    let application = |client_id, requires_consent| Application {
        client_id,
        redirect_uri: CALLBACK,
        post_logout_redirect_uri: Some(GOODBYE),
        public: true,
        requires_consent,
    };
    for (client_id, requires_consent) in [("watched", false), ("asking", true)] {
        let watched = application(client_id, requires_consent);
        register_watched_application(&product, scope, watched, &[])
            .await
            .expect("watched");
    }
    register_application(&product, scope, application("plain", false)).await;
    (product, scope)
}

/// The same process, once it no longer serves the frame.
fn stop_serving(product: &App) -> App {
    let mut stopped = product.clone();
    stopped.features = Features::default();
    stopped
}

fn write_authorize_path(product: &App, client_id: &str, more: &str) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(product.digester.sha256(VERIFIER.as_bytes()));
    format!(
        "/realms/acme/oauth2/authorize?response_type=code&client_id={client_id}\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&scope=openid\
         &state=xyz&nonce=n-1&code_challenge={challenge}&code_challenge_method=S256{more}"
    )
}

/// Signs `ada` in for `client_id`, from a browser that holds `held`: the
/// answer, and the cookie of its flow.
async fn sign_in(product: &App, client_id: &str, held: Option<&str>) -> (Answer, String) {
    let (answer, flow) = submit_password(product, client_id, held).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    (answer, flow)
}

/// Submits the password of `ada` for `client_id`, wherever it leads.
async fn submit_password(product: &App, client_id: &str, held: Option<&str>) -> (Answer, String) {
    let sent = get(product, &write_authorize_path(product, client_id, ""), &[]).await;
    let request = sent.read_location_parameter("request").expect("a request");
    let flow = sent
        .read_cookie("__Host-saffui_flow_")
        .expect("a flow cookie");
    let cookies = held.map_or(flow.clone(), |held| format!("{flow}; {held}"));
    let form = format!("request={request}&username=ada&password=correct+horse+battery");
    let answer = post(
        product,
        "/realms/acme/login",
        &[(COOKIE.as_str(), &cookies)],
        &form,
    )
    .await;
    (answer, flow)
}

/// The `Set-Cookie` of the marker an answer writes.
fn read_marker_change(answer: &Answer) -> Option<&str> {
    let named = format!("{MARKER}=");
    let mut written = answer
        .cookies
        .iter()
        .filter(|cookie| cookie.starts_with(&named));
    let first = written.next().map(String::as_str);
    assert!(written.next().is_none(), "{:?}", answer.cookies);
    first
}

/// The marker an answer sets, as a browser sends it back.
fn read_set_marker(answer: &Answer) -> String {
    let written = read_marker_change(answer).expect("a marker");
    let (held, attributes) = written.split_once(';').expect("attributes");
    assert_eq!(attributes, " Path=/; Secure; SameSite=None", "{written}");
    held.to_owned()
}

fn is_marker_expired(answer: &Answer) -> bool {
    read_marker_change(answer)
        == Some(&*format!(
            "{MARKER}=; Path=/; Secure; SameSite=None; Max-Age=0"
        ))
}

/// Whether the `session_state` of an answer to `client_id` is computed on
/// `held`, the marker as a browser sends it, or on none.
fn is_state_on(product: &App, answer: &Answer, client_id: &str, held: Option<&str>) -> bool {
    let state = answer
        .read_location_parameter("session_state")
        .expect("a session state");
    let (_, salt) = state.split_once('.').expect("a salt");
    let recipient = SessionRecipient {
        client_id: client_id.to_owned(),
        origin: ORIGIN.to_owned(),
    };
    let marker = held.map_or("", |held| &held[MARKER.len() + 1..]);
    state == compute_session_state(product.digester.as_ref(), &recipient, marker, salt)
}

#[actix_web::test]
async fn the_frame_is_served_and_published_while_the_process_serves_it() {
    let (product, _) = start().await;
    let frame = get(&product, "/realms/acme/oauth2/check-session", &[]).await;

    assert_eq!(frame.status, StatusCode::OK, "{}", frame.body);
    let script = frame
        .body
        .split_once("<script>")
        .and_then(|(_, rest)| rest.split_once("</script>"))
        .map(|(script, _)| script)
        .expect("the script of the frame");
    let hash = STANDARD.encode(product.digester.sha256(script.as_bytes()));
    // No test runs the script: a change to it is read again before this hash.
    assert_eq!(hash, "g4SXX0SQ5XonhfrAV6dOXWHYgixAZR18vIvb1pf4sAM=");
    assert_eq!(
        frame.read_header("content-security-policy"),
        Some(
            format!(
                "default-src 'none'; script-src 'sha256-{hash}'; form-action 'none'; \
                 base-uri 'none'; frame-ancestors {ORIGIN}"
            )
            .as_str()
        ),
        "the frame runs its script alone, in the pages of its watched origins alone"
    );
    assert_eq!(frame.read_header("x-frame-options"), Some("DENY"));
    assert_eq!(frame.read_header("referrer-policy"), Some("no-referrer"));
    assert_eq!(frame.read_header("cache-control"), Some("no-store"));
    assert!(frame.cookies.is_empty(), "{:?}", frame.cookies);
    assert!(frame.body.contains(&format!(r#"data-cookie="{MARKER}""#)));
    assert!(frame.body.contains(&format!(r#"data-origin="{ORIGIN}""#)));
    assert_eq!(frame.body.matches("data-origin=").count(), 1, "one origin");
    let discovery = get(
        &product,
        "/realms/acme/.well-known/openid-configuration",
        &[],
    )
    .await;
    let published: Value = serde_json::from_str(&discovery.body).expect("JSON");
    assert_eq!(
        published["check_session_iframe"],
        "https://id.example.test/realms/acme/oauth2/check-session"
    );

    let scope = create_realm(&product, "empty").await;
    create_person(&product, scope, "ada", PASSWORD).await;
    let frame = get(&product, "/realms/empty/oauth2/check-session", &[]).await;
    let policy = frame
        .read_header("content-security-policy")
        .unwrap_or_default();
    assert!(policy.ends_with("frame-ancestors 'none'"), "{policy}");

    let stopped = stop_serving(&product);
    let frame = get(&stopped, "/realms/acme/oauth2/check-session", &[]).await;
    assert_eq!(frame.status, StatusCode::NOT_FOUND);
    let discovery = get(
        &stopped,
        "/realms/acme/.well-known/openid-configuration",
        &[],
    )
    .await;
    let published: Value = serde_json::from_str(&discovery.body).expect("JSON");
    assert!(
        published.get("check_session_iframe").is_none(),
        "{published}"
    );
}

#[actix_web::test]
async fn a_sign_in_gives_the_browser_a_marker_that_a_session_keeps_and_a_new_one_replaces() {
    let (product, _) = start().await;

    let (first, _) = sign_in(&product, "watched", None).await;
    let marker = read_set_marker(&first);
    assert!(is_state_on(&product, &first, "watched", Some(&marker)));

    let session = first.read_cookie(SESSION).expect("a session");
    let held = format!("{session}; {marker}");
    let again = get(
        &product,
        &write_authorize_path(&product, "watched", ""),
        &[(COOKIE.as_str(), &held)],
    )
    .await;
    assert_eq!(again.status, StatusCode::SEE_OTHER, "{}", again.body);
    assert_eq!(
        read_marker_change(&again),
        None,
        "the session keeps its marker"
    );
    assert!(is_state_on(&product, &again, "watched", Some(&marker)));

    let (plain, _) = sign_in(&product, "plain", Some(&marker)).await;
    let renewed = read_set_marker(&plain);
    assert_ne!(renewed, marker, "a new session, a new marker");
    assert_eq!(plain.read_location_parameter("session_state"), None);
    let (consent, flow) = sign_in(&product, "asking", Some(&renewed)).await;
    assert!(
        consent
            .location
            .as_deref()
            .is_some_and(|location| location.starts_with("/realms/acme/consent?request=")),
        "{:?}",
        consent.location
    );
    let asked = read_set_marker(&consent);
    assert_ne!(asked, renewed, "on to the consent, a new session too");
    let request = consent
        .read_location_parameter("request")
        .expect("a request");
    let session = consent.read_cookie(SESSION).expect("a session");
    let cookies = format!("{flow}; {session}; {asked}");
    let sent = [(COOKIE.as_str(), cookies.as_str())];
    let page = get(
        &product,
        &format!("/realms/acme/consent?request={request}"),
        &sent,
    )
    .await;
    let form = format!(
        "request={request}&decision=allow&shown={}",
        read_shown(&page.body)
    );
    let allowed = post(&product, "/realms/acme/consent", &sent, &form).await;
    assert_eq!(allowed.status, StatusCode::SEE_OTHER, "{}", allowed.body);
    assert_eq!(read_marker_change(&allowed), None, "kept from the sign-in");
    assert!(is_state_on(&product, &allowed, "asking", Some(&asked)));

    let (unwatched, _) = sign_in(&product, "plain", None).await;
    assert_eq!(
        read_marker_change(&unwatched),
        None,
        "nothing to watch, nothing drawn"
    );
}

/// A sign-in sent to set a second factor up makes a session as well: the
/// marker of the one before it goes, as at any sign-in.
#[actix_web::test]
async fn a_sign_in_sent_to_set_a_factor_up_replaces_the_marker_the_browser_held() {
    let (product, scope) = start().await;
    let (first, _) = sign_in(&product, "watched", None).await;
    let marker = read_set_marker(&first);
    let required = SignInPolicy {
        second_factor: SecondFactorRule::Required,
        ..SignInPolicy::default()
    };
    let mut work = product.storage.begin(scope).await.expect("a unit");
    work.write_sign_in_policy(&required)
        .await
        .expect("a policy");
    work.commit().await.expect("a commit");

    let (held_to_it, _) = submit_password(&product, "watched", Some(&marker)).await;

    assert_eq!(held_to_it.status, StatusCode::OK, "{}", held_to_it.body);
    assert!(held_to_it.read_cookie(SESSION).is_some(), "a session");
    assert_ne!(read_set_marker(&held_to_it), marker);
    let (none_held, _) = submit_password(&product, "watched", None).await;
    assert_eq!(read_marker_change(&none_held), None, "nothing drawn");
}

#[actix_web::test]
async fn a_refusal_to_a_watched_client_carries_a_state_and_never_a_marker_of_its_own() {
    let (product, _) = start().await;

    let refused = get(
        &product,
        &write_authorize_path(&product, "watched", "&prompt=none"),
        &[],
    )
    .await;

    assert_eq!(
        refused.read_location_parameter("error").as_deref(),
        Some("login_required")
    );
    assert!(is_state_on(&product, &refused, "watched", None));
    assert_eq!(read_marker_change(&refused), None, "{:?}", refused.cookies);
}

#[actix_web::test]
async fn a_process_that_no_longer_serves_the_frame_takes_the_marker_back_at_a_new_session() {
    let (product, _) = start().await;
    let (first, _) = sign_in(&product, "watched", None).await;
    let marker = read_set_marker(&first);
    let session = first.read_cookie(SESSION).expect("a session");
    let stopped = stop_serving(&product);

    let held = format!("{session}; {marker}");
    let kept = get(
        &stopped,
        &write_authorize_path(&stopped, "watched", ""),
        &[(COOKIE.as_str(), &held)],
    )
    .await;
    assert_eq!(kept.status, StatusCode::SEE_OTHER, "{}", kept.body);
    assert_eq!(read_marker_change(&kept), None);
    assert_eq!(kept.read_location_parameter("session_state"), None);

    let (renewed, _) = sign_in(&stopped, "watched", Some(&marker)).await;
    assert!(is_marker_expired(&renewed), "{:?}", renewed.cookies);
    assert_eq!(renewed.read_location_parameter("session_state"), None);
}

/// Exchanges the code of `watched` an answer carries for an identity token.
async fn exchange(product: &App, answered: &Answer) -> String {
    let code = answered.read_location_parameter("code").expect("a code");
    let form = format!(
        "grant_type=authorization_code&client_id=watched&code={code}\
         &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&code_verifier={VERIFIER}"
    );
    let tokens = post(product, "/realms/acme/oauth2/token", &[], &form).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let tokens: Value = serde_json::from_str(&tokens.body).expect("JSON");
    tokens["id_token"].as_str().expect("a token").to_owned()
}

#[actix_web::test]
async fn each_sign_out_takes_the_marker_back_and_a_confirmation_keeps_it_until_it_is_given() {
    let (product, _) = start().await;
    let signed_in = || async {
        let (answer, _) = sign_in(&product, "watched", None).await;
        let held = format!(
            "{}; {}",
            answer.read_cookie(SESSION).expect("a session"),
            read_set_marker(&answer)
        );
        (held, exchange(&product, &answer).await)
    };

    let (held, identity) = signed_in().await;
    let away = get(
        &product,
        &format!(
            "/realms/acme/oauth2/logout?id_token_hint={identity}\
             &post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fgoodbye"
        ),
        &[(COOKIE.as_str(), &held)],
    )
    .await;
    assert_eq!(away.status, StatusCode::SEE_OTHER, "{}", away.body);
    assert!(is_marker_expired(&away), "sent on: {:?}", away.cookies);

    let (held, identity) = signed_in().await;
    let shown = get(
        &product,
        &format!("/realms/acme/oauth2/logout?id_token_hint={identity}"),
        &[(COOKIE.as_str(), &held)],
    )
    .await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    assert!(is_marker_expired(&shown), "shown: {:?}", shown.cookies);

    let (held, _) = signed_in().await;
    let asked = get(
        &product,
        "/realms/acme/oauth2/logout",
        &[(COOKIE.as_str(), &held)],
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert_eq!(
        read_marker_change(&asked),
        None,
        "kept until the person confirms"
    );
    let confirmed = post(
        &product,
        "/realms/acme/oauth2/logout/confirm",
        &[(COOKIE.as_str(), &held)],
        "",
    )
    .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    assert!(
        is_marker_expired(&confirmed),
        "confirmed: {:?}",
        confirmed.cookies
    );

    let (held, identity) = signed_in().await;
    let session = held.split("; ").next().expect("the session");
    let without = get(
        &product,
        &format!("/realms/acme/oauth2/logout?id_token_hint={identity}"),
        &[(COOKIE.as_str(), session)],
    )
    .await;
    assert_eq!(
        read_marker_change(&without),
        None,
        "no marker, nothing taken back"
    );

    let (held, identity) = signed_in().await;
    let session = held.split("; ").next().expect("the session");
    let unreadable = format!("{session}; {MARKER}=written-elsewhere");
    let logout = format!("/realms/acme/oauth2/logout?id_token_hint={identity}");
    let taken = get(&product, &logout, &[(COOKIE.as_str(), &unreadable)]).await;
    assert!(is_marker_expired(&taken), "unreadable: {:?}", taken.cookies);
}

#[actix_web::test]
async fn a_sign_out_that_sends_no_session_leaves_the_marker_as_it_is() {
    let (product, _) = start().await;
    let marker = format!("{MARKER}=AAAAAAAAAAAAAAAAAAAAAA");
    let logout = "/realms/acme/oauth2/logout";
    let kept = get(&product, logout, &[(COOKIE.as_str(), &marker)]).await;
    assert_eq!(read_marker_change(&kept), None, "no session cookie");

    let ticket = format!("{}.{}", uuid::Uuid::nil(), "A".repeat(43));
    let over = format!("{SESSION}{ticket}; {marker}");
    let taken = get(&product, logout, &[(COOKIE.as_str(), &over)]).await;
    assert!(is_marker_expired(&taken), "a ticket of no live session");
}

#[actix_web::test]
async fn an_administrator_sees_which_clients_are_watched_and_what_the_process_serves() {
    let (product, scope) = start().await;
    let capabilities = [
        Capability::ClientWrite,
        Capability::ClientRead,
        Capability::RealmRead,
    ];
    let token = create_administrator(&product, "acme", scope, "operator", &capabilities).await;
    let read = |client_id: &'static str| {
        let (product, token) = (&product, &token);
        async move {
            let path = format!("/admin/v1/realms/acme/clients/{client_id}");
            call(product, Method::GET, &path, Some(token), None)
                .await
                .body
        }
    };
    assert_eq!(read("watched").await["session_management_enabled"], true);
    assert_eq!(read("plain").await["session_management_enabled"], false);
    let settings = call(
        &product,
        Method::GET,
        "/admin/v1/realms/acme/settings",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        settings.body["features"],
        json!([
            "authorization",
            "par",
            "webhooks",
            "hybrid-links",
            "session-management"
        ])
    );

    let wanted = json!({
        "client_id": "opted-in",
        "redirect_uris": [CALLBACK],
        "public": true,
        "session_management_enabled": true,
    })
    .to_string();
    let path = "/admin/v1/realms/acme/clients";
    let uris: Vec<_> = (0..65).map(|i| format!("https://o{i}.test/cb")).collect();
    let alone = wanted.replace(&json!([CALLBACK]).to_string(), &json!(uris).to_string());
    let malformed = call(&product, Method::POST, path, Some(&token), Some(&alone)).await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST, "65 of its own");
    assert_eq!(malformed.body["code"], "client.metadata_invalid");
    let created = call(&product, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["client"]["session_management_enabled"], true);
    for index in 0..29 {
        let more = wanted.replace("opted-in", &format!("more-{index:02}"));
        let made = call(&product, Method::POST, path, Some(&token), Some(&more)).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    }
    let full = wanted.replace("opted-in", "one-too-many");
    let past = call(&product, Method::POST, path, Some(&token), Some(&full)).await;
    assert_eq!(past.status, StatusCode::CONFLICT, "the 33rd: {}", past.body);
    assert_eq!(past.body["code"], "client.session_frame_limit_reached");

    let stopped = stop_serving(&product);
    let settings = call(
        &stopped,
        Method::GET,
        "/admin/v1/realms/acme/settings",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(
        settings.body["features"],
        json!(["authorization", "par", "webhooks", "hybrid-links"])
    );
    let wanted = wanted.replace("opted-in", "refused");
    let refused = call(&stopped, Method::POST, path, Some(&token), Some(&wanted)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["code"], "client.metadata_invalid");
}

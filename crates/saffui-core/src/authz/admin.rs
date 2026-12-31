//! The guard of the administration plane. In order: authenticate the token,
//! confine it to the realm that minted it, then check the capability. Each
//! step refuses by default.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::OffsetDateTime;

use super::admin_brake::AdminHold;
use super::capability::{Capability, check_capabilities_held};
use crate::app::App;
use crate::clients::Client;
use crate::error::{ErrorCode, Failure};
use crate::oidc::discovery::name_issuer;
use crate::ports::storage::UnitOfWork;
use crate::settings::Settings;
use crate::tenancy::resolve::resolve_realm;
use crate::tenancy::{RealmName, RealmScope};
use crate::tokens::verify::verify_access_token;

/// The scope a token must carry to reach the administration plane at all.
pub const ADMIN_SCOPE: &str = "admin";

/// The longest token the plane reads, in bytes.
const MOST_TOKEN_BYTES: usize = 8 * 1024;

/// Who is calling the administration plane, once the guard let it through.
#[derive(Clone, Debug)]
pub struct AdminCaller {
    pub realm: RealmName,
    pub scope: RealmScope,
    pub client: Client,
    /// The places the call holds on the brake of the plane.
    pub hold: AdminHold,
}

/// Refuses, without reading anything, a token that cannot be an access
/// token of the realm `realm` at `now`: none, one longer than the plane
/// reads, one that is not three parts in base64url, or whose claims do not
/// name the issuer of that realm and an expiry still to come. Its signature
/// is not checked: what passes is checked whole by [`authorize_admin_call`].
///
/// # Errors
///
/// Returns [`ErrorCode::AdminAuthenticationFailed`], as that check does.
pub fn screen_admin_token(
    settings: &Settings,
    realm: &str,
    bearer_token: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), Failure> {
    let refused = || Failure::new(ErrorCode::AdminAuthenticationFailed);
    let token = bearer_token
        .filter(|token| token.len() <= MOST_TOKEN_BYTES)
        .ok_or_else(refused)?;
    let realm = RealmName::parse(realm).map_err(|_| refused())?;
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(refused());
    };
    let encoded = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    if !encoded(header) || !encoded(signature) {
        return Err(refused());
    }
    let claims: serde_json::Value = URL_SAFE_NO_PAD
        .decode(claims)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(refused)?;
    let issued_here = claims["iss"].as_str() == Some(name_issuer(settings, &realm).as_str());
    let unexpired = claims["exp"]
        .as_i64()
        .is_some_and(|expires_at| expires_at > now.unix_timestamp());
    if issued_here && unexpired {
        Ok(())
    } else {
        Err(refused())
    }
}

/// Lets a call through, or refuses it.
///
/// The realm of the path is not looked up to be compared: the token must
/// name the issuer of that very realm, and be signed by its keys. A token
/// minted by one realm therefore reaches no other, whatever it claims.
///
/// # Errors
///
/// Returns [`ErrorCode::AdminAuthenticationFailed`] when there is no token,
/// when the realm does not exist, or when the token is not a valid access
/// token of this realm carrying the `admin` scope: all answer alike. Returns
/// [`ErrorCode::CapabilityMissing`] when the authenticated client is not
/// granted the capability. Returns the storage failure otherwise.
pub async fn authorize_admin_call(
    app: &App,
    realm: &str,
    bearer_token: Option<&str>,
    required: Capability,
) -> Result<AdminCaller, Failure> {
    let unauthenticated = || Failure::new(ErrorCode::AdminAuthenticationFailed);
    let token = bearer_token.ok_or_else(unauthenticated)?;
    let (realm_name, scope) =
        resolve_realm(app, realm)
            .await
            .map_err(|failure| match failure.code {
                ErrorCode::RealmNotFound => unauthenticated(),
                _ => failure,
            })?;

    let mut work = app.storage.begin(scope).await?;
    let checked = check_admin_client(app, work.as_mut(), &realm_name, token, required).await;
    // The check writes nothing. Its connection is back in the pool, or
    // thrown away, before the call goes on or is refused: the place the
    // brake gave the check holds that connection to its end.
    work.abandon().await;
    Ok(AdminCaller {
        realm: realm_name,
        scope,
        client: checked?,
        hold: AdminHold::NONE,
    })
}

/// Checks that `token` is an access token of `realm` for the plane, and
/// reads the client it was issued to, which must hold `required`.
async fn check_admin_client(
    app: &App,
    work: &mut dyn UnitOfWork,
    realm: &RealmName,
    token: &str,
    required: Capability,
) -> Result<Client, Failure> {
    let unauthenticated = || Failure::new(ErrorCode::AdminAuthenticationFailed);
    let issuer = name_issuer(&app.settings, realm);
    let claims = verify_access_token(app, work, &issuer, token)
        .await
        .map_err(|failure| match failure.code {
            ErrorCode::TokenInvalid => unauthenticated(),
            _ => failure,
        })?;
    // A token issued for a person carries their session. People hold no
    // right on this plane: the capabilities read below are those of a client,
    // and they are not lent to whoever signed in through it. A token made for
    // a resource server too could be replayed here by that server.
    if claims.session.is_some()
        || !claims.scopes.iter().any(|scope| scope == ADMIN_SCOPE)
        || claims.audiences != [issuer.as_str()]
    {
        return Err(unauthenticated());
    }

    // The grants are read now, from the storage, and not from the token: a
    // capability taken away stops working at once, not when the token expires.
    let client = work
        .read_client(&claims.client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(unauthenticated)?;
    if !client.capabilities.contains(&required) {
        return Err(Failure::new(ErrorCode::CapabilityMissing));
    }
    Ok(client)
}

/// Judges the client that asked for a change again, once its event is
/// written, then commits. The event holds the head of the chain, as does the
/// one of whoever stops that client: what is read here stands until the commit.
pub(crate) async fn commit_admin_change(
    mut work: Box<dyn UnitOfWork>,
    caller: &AdminCaller,
) -> Result<(), Failure> {
    let known = &caller.client;
    let client = work
        .read_client(&known.client_id)
        .await?
        .filter(|client| client.enabled && client.id == known.id)
        .ok_or_else(|| Failure::new(ErrorCode::AdminAuthenticationFailed))?;
    check_capabilities_held(&client.capabilities, &known.capabilities)?;
    Ok(work.commit().await?)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use uuid::Uuid;

    use super::{AdminCaller, authorize_admin_call, screen_admin_token};
    use crate::app::App;
    use crate::authz::capability::Capability;
    use crate::authz::roles::{NewRole, create_role};
    use crate::clients::authenticate::PresentedSecret;
    use crate::clients::register::NewServiceClient;
    use crate::directory::create::{NewPerson, create_person};
    use crate::error::ErrorCode;
    use crate::keys::rotate::rotate_signing_key;
    use crate::login::manage::end_person_session;
    use crate::login::unlock::unlock_person;
    use crate::oidc::scenario::Scenario;
    use crate::oidc::token::{TokenRequest, grant_token};
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::secret::Secret;
    use crate::tenancy::RealmScope;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_realm, register_holder};
    use crate::testkit::memory::MemoryStorage;

    fn register(
        app: &App,
        scope: RealmScope,
        client_id: &str,
        scopes: &[&str],
        capabilities: &[Capability],
    ) -> Secret {
        let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        let wanted = NewServiceClient {
            client_id,
            name: "An operator",
            scopes: &scopes,
            capabilities,
        };
        complete(register_holder(app, scope, wanted))
    }

    fn get_token(app: &App, realm: &str, client_id: &str, secret: &Secret) -> String {
        let request = TokenRequest {
            grant_type: Some("client_credentials"),
            scope: None,
            client_id: Some(client_id),
            client_secret: Some(PresentedSecret::Basic(Secret::new(
                secret.expose().to_vec(),
            ))),
            ..TokenRequest::default()
        };
        complete(grant_token(app, realm, request))
            .expect("a token")
            .access_token
    }

    fn decide(
        app: &App,
        realm: &str,
        token: Option<&str>,
        required: Capability,
    ) -> Result<String, ErrorCode> {
        complete(authorize_admin_call(app, realm, token, required))
            .map(|caller| caller.client.client_id)
            .map_err(|failure| failure.code)
    }

    #[test]
    fn a_client_granted_a_capability_is_let_through_for_it_and_for_no_other() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let secret = register(
            &app,
            scope,
            "operator",
            &["admin"],
            &[Capability::ClientRead],
        );
        let token = get_token(&app, "acme", "operator", &secret);

        assert_eq!(
            decide(&app, "acme", Some(&token), Capability::ClientRead),
            Ok("operator".to_owned())
        );
        assert_eq!(
            decide(&app, "acme", Some(&token), Capability::ClientWrite),
            Err(ErrorCode::CapabilityMissing)
        );
    }

    #[test]
    fn a_token_of_one_realm_reaches_no_other_realm() {
        let (app, _storage) = MemoryStorage::wire();
        let acme = complete(create_realm(&app, "acme"));
        let globex = complete(create_realm(&app, "globex"));
        let secret = register(&app, acme, "operator", &["admin"], &Capability::ALL);
        // The same identifier exists over there, with every capability.
        register(&app, globex, "operator", &["admin"], &Capability::ALL);
        let token = get_token(&app, "acme", "operator", &secret);

        assert_eq!(
            decide(&app, "globex", Some(&token), Capability::RealmRead),
            Err(ErrorCode::AdminAuthenticationFailed)
        );
    }

    #[test]
    fn no_token_a_broken_token_an_unknown_realm_and_a_token_without_the_admin_scope_answer_alike() {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let secret = register(&app, scope, "operator", &["admin"], &Capability::ALL);
        let plain = register(&app, scope, "billing", &["invoices:read"], &Capability::ALL);
        let token = get_token(&app, "acme", "operator", &secret);
        let without_admin = get_token(&app, "acme", "billing", &plain);
        let refused = Err(ErrorCode::AdminAuthenticationFailed);

        assert_eq!(decide(&app, "acme", None, Capability::RealmRead), refused);
        assert_eq!(
            decide(&app, "acme", Some("not.a.token"), Capability::RealmRead),
            refused
        );
        assert_eq!(
            decide(&app, "nowhere", Some(&token), Capability::RealmRead),
            refused
        );
        assert_eq!(
            decide(&app, "acme", Some(&without_admin), Capability::RealmRead),
            refused,
            "capabilities without the admin scope open nothing"
        );
    }

    #[test]
    fn a_client_disabled_after_its_token_was_minted_is_refused_at_once() {
        let (app, storage, clock) = MemoryStorage::wire_with_clock();
        let scope = complete(create_realm(&app, "acme"));
        let secret = register(&app, scope, "operator", &["admin"], &Capability::ALL);
        let token = get_token(&app, "acme", "operator", &secret);
        assert!(decide(&app, "acme", Some(&token), Capability::RealmRead).is_ok());

        storage.disable_client("operator");
        assert_eq!(
            decide(&app, "acme", Some(&token), Capability::RealmRead),
            Err(ErrorCode::AdminAuthenticationFailed),
            "the token has not expired, and it opens nothing"
        );

        clock.advance(Duration::from_secs(301));
        assert_eq!(
            decide(&app, "acme", Some(&token), Capability::RealmRead),
            Err(ErrorCode::AdminAuthenticationFailed)
        );
    }

    #[test]
    fn a_token_issued_for_a_person_opens_nothing_whatever_its_client_may_do() {
        use crate::clients::subject::SeenBy;
        use crate::ids::mint_id;
        use crate::login::session::{AuthenticationMethod, Session, SessionKind, SessionState};
        use crate::oidc::discovery::name_issuer;
        use crate::tenancy::RealmName;
        use crate::tokens::DEFAULT_ALGORITHM;
        use crate::tokens::mint::{
            AccessTokenSubject, TokenSubject, mint_access_token, open_minting_key,
        };

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        register(&app, scope, "operator", &["admin"], &Capability::ALL);
        let issuer = name_issuer(&app.settings, &RealmName::parse("acme").expect("a name"));
        let person = mint_id(&app).expect("an identifier").to_string();
        let scopes = ["admin".to_owned()];
        // What a person would hold had they signed in through that client.
        let now = app.now();
        let session = Session {
            id: mint_id(&app).expect("an identifier"),
            person: uuid::Uuid::parse_str(&person).expect("an identifier"),
            secret_digest: vec![1; 32],
            state: SessionState::Active,
            kind: SessionKind::Browser,
            methods: vec![AuthenticationMethod::Password],
            authenticated_at: now,
            expires_at: now + time::Duration::hours(1),
        };
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let key = complete(open_minting_key(&app, work.as_mut(), DEFAULT_ALGORITHM))
            .expect("the key of the realm");
        let seen = SeenBy::named(session.person, session.id);
        let lent = mint_access_token(
            &app,
            &key,
            AccessTokenSubject {
                issuer: &issuer,
                subject: TokenSubject::Person(&seen),
                client_id: "operator",
                scopes: &scopes,
                session: Some(&session),
                family: None,
                claims: None,
            },
        )
        .expect("a token");
        complete(work.commit()).expect("a commit");

        for capability in Capability::ALL {
            assert_eq!(
                decide(&app, "acme", Some(&lent.token), capability),
                Err(ErrorCode::AdminAuthenticationFailed),
                "{capability:?}"
            );
        }
    }

    #[test]
    fn an_administrator_given_an_audience_keeps_the_plane_and_its_other_tokens_carry_it() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        use crate::claims::manage::create_mapper;
        use crate::claims::{ClaimTarget, MapperKind, NewMapper};

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let secret = register(
            &app,
            scope,
            "operator",
            &["admin", "invoices:read"],
            &Capability::ALL,
        );
        let token = get_token(&app, "acme", "operator", &secret);
        let caller = complete(authorize_admin_call(
            &app,
            "acme",
            Some(&token),
            Capability::ClientWrite,
        ))
        .expect("an administrator");
        let audience = NewMapper {
            name: "api",
            kind: MapperKind::Audience {
                audience: "https://api.example.org".to_owned(),
            },
            claim: None,
            targets: &[ClaimTarget::AccessToken],
            scope: None,
        };
        complete(create_mapper(&app, &caller, "operator", audience)).expect("a mapper");

        let for_the_plane = get_token(&app, "acme", "operator", &secret);
        let for_invoices = complete(grant_token(
            &app,
            "acme",
            TokenRequest {
                grant_type: Some("client_credentials"),
                scope: Some("invoices:read"),
                client_id: Some("operator"),
                client_secret: Some(PresentedSecret::Basic(Secret::new(
                    secret.expose().to_vec(),
                ))),
                ..TokenRequest::default()
            },
        ))
        .expect("a token")
        .access_token;

        assert_eq!(
            decide(&app, "acme", Some(&for_the_plane), Capability::RealmRead),
            Ok("operator".to_owned()),
            "a token with the admin scope is for the realm alone"
        );
        let payload = for_invoices.split('.').nth(1).expect("a compact token");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
                .expect("claims");
        assert_eq!(
            claims["aud"],
            serde_json::json!([
                "https://id.example.test/realms/acme",
                "https://api.example.org"
            ])
        );
    }

    #[test]
    fn a_token_made_for_a_resource_server_too_opens_nothing_on_the_plane() {
        use crate::keys::jwks::open_signing_key;
        use crate::ports::crypto::SignatureAlgorithm;
        use crate::tokens::ACCESS_TOKEN_TYPE;
        use crate::tokens::jws::sign_compact;

        const ISSUER: &str = "https://id.example.test/realms/acme";
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        register(&app, scope, "operator", &["admin"], &Capability::ALL);
        let now = app.now().unix_timestamp();
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let (key, private_key) = complete(open_signing_key(
            &app,
            work.as_mut(),
            SignatureAlgorithm::Es256,
        ))
        .expect("the key of the realm");
        drop(work);
        let sign = |audience: serde_json::Value| {
            let claims = serde_json::json!({
                "iss": ISSUER,
                "sub": "operator",
                "aud": audience,
                "client_id": "operator",
                "scope": "admin",
                "iat": now,
                "exp": now + 300,
                "jti": "a-token-made-elsewhere",
            });
            sign_compact(
                app.signer.as_ref(),
                &key,
                &private_key,
                ACCESS_TOKEN_TYPE,
                &claims,
            )
            .expect("a token")
        };

        assert_eq!(
            decide(
                &app,
                "acme",
                Some(&sign(serde_json::json!([
                    ISSUER,
                    "https://api.example.org"
                ]))),
                Capability::RealmRead
            ),
            Err(ErrorCode::AdminAuthenticationFailed),
            "the resource server it was also made for could replay it here"
        );
        assert_eq!(
            decide(
                &app,
                "acme",
                Some(&sign(serde_json::json!(ISSUER))),
                Capability::RealmRead
            ),
            Ok("operator".to_owned())
        );
    }

    #[test]
    fn a_token_that_cannot_be_one_of_the_realm_is_refused_unread_and_one_that_may_be_passes() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use serde_json::json;

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let secret = register(&app, scope, "operator", &["admin"], &Capability::ALL);
        let token = get_token(&app, "acme", "operator", &secret);
        let now = app.now();
        let screen = |realm: &str, token: Option<&str>| {
            screen_admin_token(&app.settings, realm, token, now).map_err(|failure| failure.code)
        };
        let forge = |claims: serde_json::Value| {
            let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
            format!("eyJhbGciOiJFUzI1NiJ9.{claims}.c2lnbmVk")
        };
        let issuer = "https://id.example.test/realms/acme";
        let later = now.unix_timestamp() + 300;
        let well_formed = forge(json!({ "iss": issuer, "exp": later }));
        let pad =
            |token: &str, length: usize| format!("{token}{}", "A".repeat(length - token.len()));

        assert_eq!(
            screen("acme", Some(&token)),
            Ok(()),
            "a token the check accepts"
        );
        assert_eq!(
            screen("acme", Some(&well_formed)),
            Ok(()),
            "left to the check"
        );
        assert_eq!(
            screen("acme", Some(&pad(&well_formed, 8 * 1024))),
            Ok(()),
            "8 KiB, no more"
        );
        for (why, written) in [
            (
                "another issuer",
                forge(json!({ "iss": "https://id.example.test/realms/globex", "exp": later })),
            ),
            (
                "expired",
                forge(json!({ "iss": issuer, "exp": now.unix_timestamp() })),
            ),
            ("no expiry", forge(json!({ "iss": issuer }))),
            ("two parts", "eyJhbGciOiJFUzI1NiJ9.e30".to_owned()),
            ("four parts", format!("{well_formed}.e30")),
            ("not base64url", well_formed.replace("c2lnbmVk", "c2ln+mVk")),
            (
                "header not base64url",
                well_formed.replacen("eyJ", "ey+J", 1),
            ),
            ("claims not JSON", "e30.bm90IGpzb24.c2lnbmVk".to_owned()),
            ("too long", pad(&well_formed, 8 * 1024 + 1)),
        ] {
            assert_eq!(
                screen("acme", Some(&written)),
                Err(ErrorCode::AdminAuthenticationFailed),
                "{why}"
            );
        }
        assert_eq!(
            screen("acme", None),
            Err(ErrorCode::AdminAuthenticationFailed)
        );
        assert_eq!(
            screen("Not A Name", Some(&token)),
            Err(ErrorCode::AdminAuthenticationFailed),
            "a name no realm can have"
        );
    }

    /// A change of each shape a use case commits in, all asked by `caller`.
    fn ask_changes(
        scenario: &Scenario,
        caller: &AdminCaller,
        session: Uuid,
    ) -> [Result<(), ErrorCode>; 5] {
        let app = &scenario.app;
        let role = NewRole {
            name: "auditor",
            client_id: None,
            description: None,
        };
        let person = NewPerson {
            username: "grace",
            email: None,
            display_name: None,
            password: None,
            created_by: Some(caller),
        };
        let ada = scenario.find_ada();
        [
            complete(create_role(app, caller, role)).map(drop),
            complete(rotate_signing_key(app, caller, SignatureAlgorithm::Es256)).map(drop),
            complete(end_person_session(app, caller, ada, session)),
            complete(create_person(app, caller.scope, person)).map(drop),
            complete(unlock_person(app, caller, "ada")),
        ]
        .map(|asked| asked.map_err(|failure| failure.code))
    }

    #[test]
    fn a_change_asked_by_a_client_turned_off_since_the_guard_is_refused_and_leaves_nothing() {
        let scenario = Scenario::start();
        let session = scenario.sign_in("openid").ticket.session;
        let caller = scenario.name_operator(&[Capability::ClientWrite]);
        let read_chain = || {
            scenario
                .storage
                .read_audit_envelopes(scenario.scope.realm())
        };
        let chain = read_chain();
        let refused = [Err(ErrorCode::AdminAuthenticationFailed); 5];

        scenario.storage.disable_client("operator");
        assert_eq!(ask_changes(&scenario, &caller, session), refused);
        scenario.storage.rewrite_client("operator", |client| {
            client.enabled = true;
            client.id = Uuid::nil();
        });
        assert_eq!(
            ask_changes(&scenario, &caller, session),
            refused,
            "another client of that name"
        );
        assert_eq!(read_chain(), chain);

        let id = caller.client.id;
        let come_back = |client: &mut crate::clients::Client| client.id = id;
        scenario.storage.rewrite_client("operator", come_back);
        assert_eq!(
            ask_changes(&scenario, &caller, session),
            [Ok(()); 5],
            "nothing was kept of what was refused"
        );
    }

    #[test]
    fn a_change_asked_by_a_client_that_lost_any_capability_since_the_guard_is_refused() {
        let scenario = Scenario::start();
        let session = scenario.sign_in("openid").ticket.session;
        let caller = scenario.name_operator(&[Capability::ClientWrite, Capability::AuditRead]);
        let read_chain = || {
            scenario
                .storage
                .read_audit_envelopes(scenario.scope.realm())
        };
        let chain = read_chain();

        // None of these changes asks for it: what the guard saw is what stands.
        scenario.storage.rewrite_client("operator", |client| {
            client.capabilities = vec![Capability::ClientWrite];
        });

        assert_eq!(
            ask_changes(&scenario, &caller, session),
            [Err(ErrorCode::CapabilityMissing); 5]
        );
        assert_eq!(read_chain(), chain);
        scenario.give_capability(&caller, Capability::UserWrite);
        scenario.give_capability(&caller, Capability::AuditRead);
        assert_eq!(
            ask_changes(&scenario, &caller, session),
            [Ok(()); 5],
            "one given more since is let through"
        );
    }

    /// A function of the source: its name, and its text from its signature on.
    struct Function {
        name: String,
        text: String,
    }

    impl Function {
        fn is_handed_its_caller(&self) -> bool {
            let signature = self.text.split('{').next().unwrap_or_default();
            signature.contains("AdminCaller")
        }

        /// Where it first calls the function `name` by its name.
        fn find_call(&self, name: &str) -> Option<usize> {
            let is_named = |before: char| before.is_alphanumeric() || "_.".contains(before);
            self.text
                .match_indices(&format!("{name}("))
                .map(|(at, _)| at)
                .find(|at| !self.text[..*at].ends_with(is_named))
        }
    }

    /// The functions served from `directory`, as the formatter writes them:
    /// one ends at a brace as far in as it starts, or has no body.
    fn collect_functions(directory: &Path, found: &mut Vec<Function>) {
        const BEFORE_FN: [&str; 6] = ["", "pub", "pub(crate)", "pub(super)", "async", "const"];
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() && !path.ends_with("testkit") {
                collect_functions(&path, found);
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source");
            // The tests of a file are left out, and a file of tests.
            let mut lines = text.lines().take_while(|line| *line != "#![cfg(test)]");
            while let Some(line) = lines.next() {
                if line == "#[cfg(test)]" && lines.next().is_some_and(|next| next.ends_with('{')) {
                    lines.by_ref().find(|line| *line == "}");
                }
                let written = line.trim_start();
                let Some((before, after)) = written.split_once("fn ") else {
                    continue;
                };
                let within = before.strip_prefix("pub(in ");
                let within = within.and_then(|path| path.split_once(' '));
                let before = within.map_or(before, |(_path, rest)| rest);
                if !before.split(' ').all(|word| BEFORE_FN.contains(&word)) {
                    continue;
                }
                let name = after.split(['(', '<']).next().unwrap_or_default();
                let end = format!("{}}}", &line[..line.len() - written.len()]);
                let mut text = line.to_owned();
                // An empty body, and not an empty arm in one.
                while !(text.ends_with("{}") && text.matches('{').count() == 1)
                    && (text.contains('{') || !text.ends_with(';'))
                {
                    let Some(next) = lines.next() else { break };
                    text = text + "\n" + next;
                    if next == end {
                        break;
                    }
                }
                let name = name.to_owned();
                found.push(Function { name, text });
            }
        }
    }

    /// Whoever asks for a change is judged again as it commits. A use case
    /// that commits alone, or through a function that is not handed who asks,
    /// is refused here.
    #[test]
    fn every_change_of_an_administrator_commits_through_what_judges_them_again() {
        const JUDGES: &str = "commit_admin_change";
        // What writes the event of a use case in its place.
        const RECORDS: [&str; 5] = [
            "record_event",
            "register_client",
            "turn_client_off",
            "turn_key_over",
            "withdraw_consent",
        ];
        let mut functions = Vec::new();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        collect_functions(&source, &mut functions);
        functions.retain(|function| function.name != JUDGES);
        let (handed, others): (Vec<_>, Vec<_>) = functions
            .iter()
            .partition(|function| function.is_handed_its_caller());
        let commits = |function: &&&Function| function.text.contains(".commit()");
        let name = |function: &&Function| function.name.clone();

        let alone: Vec<String> = handed.iter().filter(commits).map(name).collect();
        assert_eq!(alone, Vec::<String>::new(), "commit without judging");
        let mut through = Vec::new();
        for function in &handed {
            for called in others.iter().filter(commits) {
                if function.find_call(&called.name).is_some() {
                    through.push((function.name.as_str(), called.name.as_str()));
                }
            }
        }
        through.sort_unstable();
        assert_eq!(
            through,
            [
                // Writes nothing: it reads the settings of the realm.
                (
                    "create_client_with_session_management",
                    "read_sector_document"
                ),
                // Judges the administrator its `Asker` carries.
                ("end_person_session", "end_session_from_elsewhere"),
            ]
        );
        let mut seen = 0;
        for function in &functions {
            let Some(judged) = function.find_call(JUDGES) else {
                continue;
            };
            seen += 1;
            let mut recorded = RECORDS.iter().filter_map(|one| function.find_call(one));
            assert!(
                recorded.any(|recorded| recorded < judged),
                "{} is judged before its event holds the chain",
                function.name
            );
        }
        assert_eq!(seen, 49, "the use cases of an administrator");
    }

    /// One function refuses what the operator alone gives: each way a client
    /// comes to hold a capability, in any crate, is named here.
    #[test]
    fn a_capability_is_written_where_it_is_judged_and_nowhere_else() {
        const DOORS: [&str; 4] = [
            "insert_checked_client",
            "insert_client",
            "insert_new_client",
            "write_client_capabilities",
        ];
        let mut functions = Vec::new();
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for member in std::fs::read_dir(crates).expect("the crates") {
            let source = member.expect("a crate").path().join("src");
            if source.is_dir() {
                collect_functions(&source, &mut functions);
            }
        }
        let mut callers = Vec::new();
        for door in DOORS {
            for function in functions.iter().filter(|function| function.name != door) {
                let calls = function.text.matches(&format!("{door}(")).count();
                let caller = (door, function.name.as_str());
                callers.extend(std::iter::repeat_n(caller, calls));
            }
        }
        callers.sort_unstable();
        assert_eq!(
            callers,
            [
                ("insert_checked_client", "register_client"),
                ("insert_checked_client", "register_dynamic_client"),
                ("insert_client", "insert_new_client"),
                ("insert_new_client", "insert_checked_client"),
                (
                    "write_client_capabilities",
                    "grant_capabilities_as_operator"
                ),
                (
                    "write_client_capabilities",
                    "revoke_capabilities_as_operator"
                ),
            ]
        );
    }
}

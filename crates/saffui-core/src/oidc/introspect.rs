//! Token introspection (RFC 7662): a client asks whether a token still
//! stands, and what it says.

use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use super::discovery::name_issuer;
use super::errors::OAuthFailure;
use crate::app::App;
use crate::authz::grants::{ROLES_SCOPE, RoleClaims, name_client_held_for, read_role_claims};
use crate::clients::authenticate::{PresentedProof, authenticate_client, read_client_proof};
use crate::clients::subject::{SeenBy, SubjectType, name_seen_by};
use crate::clients::{Client, read_enabled_client_standing};
use crate::error::{ErrorCode, Failure};
use crate::keys::subjects::read_subject_secret;
use crate::login::session::{read_live_subject_for, read_token_subject};
use crate::ports::storage::UnitOfWork;
use crate::tenancy::resolve::resolve_realm;
use crate::tokens::verify::verify_access_token;

/// What is said of a token. Of a token that does not stand, only that.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Introspection {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// A text for one audience, a list for more (RFC 7662, section 2.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<&'static str>,
    /// The roles the person holds now, not those the token was made with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_access: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_access: Option<Value>,
}

/// Tells a client whether a token stands. An access token stands while it
/// verifies and its client is enabled and, when a person is behind it,
/// while their session lasts. A refresh token is told only to the client it
/// was issued to, and so is any token to a client that registered itself.
///
/// # Errors
///
/// Returns [`ErrorCode::ClientAuthenticationFailed`] for a caller that does
/// not prove itself as a confidential client, [`ErrorCode::RequestInvalid`]
/// for two proofs at once or when no token is presented,
/// [`ErrorCode::HeldTooMany`] for a token that asks for the roles of a
/// person who holds them by more ways than are read, or the storage
/// failure. A token that does not stand is not an error: it is an
/// answer.
pub async fn introspect_token(
    app: &App,
    realm: &str,
    client_id: Option<&str>,
    presented: PresentedProof<'_>,
    token: Option<&str>,
) -> Result<Introspection, OAuthFailure> {
    let proof = read_client_proof(presented)?;
    let (realm_name, scope) = resolve_realm(app, realm).await?;
    let issuer = name_issuer(&app.settings, &realm_name);
    let (client, mut work) = authenticate_client(app, scope, client_id, proof, &issuer).await?;
    let token = token.ok_or(ErrorCode::RequestInvalid)?;
    let now = app.now();

    match verify_access_token(app, work.as_mut(), &issuer, token).await {
        Ok(claims) => {
            // Nobody of the realm vetted it: it learns of its own tokens only.
            if client.self_registered && claims.client_id != client.client_id {
                return Ok(Introspection::default());
            }
            let Some(standing) = read_enabled_client_standing(work.as_mut(), &claims.client_id)
                .await
                .map_err(Failure::from)?
            else {
                return Ok(Introspection::default());
            };
            let person = match claims.session {
                None => None,
                Some(sid) => {
                    let (client_id, kind) = (&claims.client_id, &standing.subject_type);
                    let read = read_token_subject(app, work.as_mut(), client_id, kind, sid);
                    let Some((_, person)) = read.await? else {
                        return Ok(Introspection::default());
                    };
                    Some(person.id)
                }
            };
            // Read now: a role taken away since the token was made is not
            // said, so that a service that asks learns of it at once.
            let asked = claims.scopes.iter().any(|scope| scope == ROLES_SCOPE);
            let roles = match person {
                Some(person) if asked => {
                    let read = read_role_claims(work.as_mut(), person, &claims.client_id, now)
                        .await
                        .map_err(|failure| name_client_held_for(failure, &claims.client_id))?;
                    Some(read)
                }
                _ => None,
            };
            // An answer that says roles stands no longer than the first of
            // them: a cache that keeps it until `exp` keeps no role past its end.
            let expires_at = roles
                .as_ref()
                .and_then(|roles| roles.until)
                .map_or(claims.expires_at, |until| {
                    until.unix_timestamp().min(claims.expires_at)
                });
            // The roles of an application are told to it alone.
            let told_to_its_client = client.client_id == claims.client_id;
            return Ok(Introspection {
                active: true,
                scope: Some(claims.scopes.join(" ")),
                sub: Some(claims.subject),
                iss: Some(issuer),
                aud: Some(match claims.audiences.as_slice() {
                    [one] => Value::String(one.clone()),
                    all => serde_json::json!(all),
                }),
                exp: Some(expires_at),
                iat: Some(claims.issued_at),
                jti: Some(claims.token_id),
                sid: claims.session.map(|session| session.to_string()),
                token_type: Some("Bearer"),
                realm_access: roles.as_ref().map(RoleClaims::write_realm_access),
                resource_access: roles
                    .as_ref()
                    .filter(|_| told_to_its_client)
                    .map(|roles| roles.write_resource_access(&claims.client_id)),
                client_id: Some(claims.client_id),
            });
        }
        Err(failure) if failure.code == ErrorCode::TokenInvalid => {}
        Err(failure) => return Err(failure.into()),
    }

    let digest = app.digester.sha256(token.as_bytes());
    let stored = work
        .read_refresh_token(&digest)
        .await
        .map_err(Failure::from)?
        .filter(|stored| stored.is_live(now) && stored.token.client_id == client.client_id);
    let Some(stored) = stored else {
        return Ok(Introspection::default());
    };
    let Some(seen) =
        read_refresh_subject(app, work.as_mut(), &client, stored.token.session).await?
    else {
        return Ok(Introspection::default());
    };
    Ok(Introspection {
        active: true,
        scope: Some(stored.token.scopes.join(" ")),
        client_id: Some(stored.token.client_id),
        sub: Some(seen.subject().to_owned()),
        iss: Some(issuer),
        exp: Some(stored.token.expires_at.unix_timestamp()),
        iat: Some(stored.token.issued_at.unix_timestamp()),
        jti: None,
        sid: Some(seen.sid().to_string()),
        token_type: None,
        ..Introspection::default()
    })
}

/// Who the refresh tokens of `client` in `session` are of, as its other
/// tokens say it; none once the session no longer stands.
async fn read_refresh_subject(
    app: &App,
    work: &mut dyn UnitOfWork,
    client: &Client,
    session: Uuid,
) -> Result<Option<SeenBy>, Failure> {
    let read = read_live_subject_for(app, work, session, &client.client_id).await?;
    let Some((_, person, given)) = read else {
        return Ok(None);
    };
    let secret = match client.subject_type {
        SubjectType::Public => None,
        SubjectType::Pairwise(_) => read_subject_secret(app, work).await?,
    };
    let (digester, kind, scope) = (app.digester.as_ref(), &client.subject_type, work.scope());
    let seen = name_seen_by(
        digester,
        secret.as_ref(),
        scope,
        kind,
        person.id,
        session,
        given,
    )?;
    Ok(Some(seen))
}

#[cfg(test)]
mod tests {
    use super::{Introspection, introspect_token};
    use crate::clients::authenticate::{PresentedProof, PresentedSecret};
    use crate::oidc::errors::OAuthError;
    use crate::oidc::scenario::Scenario;
    use crate::secret::Secret;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{CodeFlow, create_application, run_code_flow};

    /// A secret presented in the Basic scheme, as `billing` registered it.
    fn in_basic(secret: Option<Secret>) -> PresentedProof<'static> {
        PresentedProof {
            secret: secret.map(PresentedSecret::Basic),
            ..PresentedProof::default()
        }
    }

    fn ask(scenario: &Scenario, token: &str) -> Introspection {
        complete(introspect_token(
            &scenario.app,
            "acme",
            Some("billing"),
            in_basic(Some(scenario.copy_service_secret())),
            Some(token),
        ))
        .expect("an answer")
    }

    #[test]
    fn a_client_is_told_what_an_access_token_says_while_its_session_lasts() {
        let scenario = Scenario::start();
        let signed_in = scenario.sign_in("openid email");

        let told = ask(&scenario, &signed_in.tokens.access_token);

        assert!(told.active);
        assert_eq!(told.scope.as_deref(), Some("openid email"));
        assert_eq!(told.client_id.as_deref(), Some("webapp"));
        assert_eq!(told.token_type, Some("Bearer"));
        assert_eq!(
            told.iss.as_deref(),
            Some("https://id.example.test/realms/acme")
        );
        assert_eq!(
            told.exp.zip(told.iat).map(|(exp, iat)| exp - iat),
            Some(300)
        );
        assert!(told.sub.is_some() && told.sid.is_some() && told.jti.is_some());
        assert_eq!(
            told.aud,
            Some(serde_json::json!("https://id.example.test/realms/acme"))
        );

        scenario.end_session(&signed_in.ticket);
        assert_eq!(
            ask(&scenario, &signed_in.tokens.access_token),
            Introspection::default(),
            "a token whose session ended does not stand, and nothing is said of it"
        );
    }

    #[test]
    fn a_client_is_told_every_audience_of_a_token_the_realm_first() {
        use crate::authz::capability::Capability;
        use crate::claims::manage::create_mapper;
        use crate::claims::{ClaimTarget, MapperKind, NewMapper};

        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::ClientWrite]);
        let audience = NewMapper {
            name: "api",
            kind: MapperKind::Audience {
                audience: "https://api.example.org".to_owned(),
            },
            claim: None,
            targets: &[ClaimTarget::AccessToken],
            scope: None,
        };
        complete(create_mapper(&scenario.app, &operator, "webapp", audience)).expect("a mapper");
        let signed_in = scenario.sign_in("openid");

        let told = ask(&scenario, &signed_in.tokens.access_token);

        assert_eq!(
            told.aud,
            Some(serde_json::json!([
                "https://id.example.test/realms/acme",
                "https://api.example.org"
            ]))
        );
    }

    #[test]
    fn a_refresh_token_is_told_only_to_its_client_and_only_while_it_can_be_spent() {
        let scenario = Scenario::start();
        let secret = complete(create_application(
            &scenario.app,
            scenario.scope,
            "backend",
            "https://backend.example.org/callback",
            false,
        ))
        .expect("a secret");
        let flow = CodeFlow {
            realm: "acme",
            client_id: "backend",
            client_secret: Some(&secret),
            redirect_uri: "https://backend.example.org/callback",
            scope: "openid",
            username: "ada",
            password: crate::oidc::scenario::PASSWORD,
        };
        let refresh = complete(run_code_flow(&scenario.app, flow))
            .tokens
            .refresh_token
            .expect("a refresh token");
        let ask_as_owner = || {
            complete(introspect_token(
                &scenario.app,
                "acme",
                Some("backend"),
                in_basic(Some(Secret::new(secret.expose().to_vec()))),
                Some(&refresh),
            ))
            .expect("an answer")
        };

        let told = ask_as_owner();
        assert!(told.active);
        assert_eq!(told.client_id.as_deref(), Some("backend"));
        assert_eq!(told.scope.as_deref(), Some("openid"));
        assert_eq!(told.token_type, None);
        assert_eq!(
            ask(&scenario, &refresh),
            Introspection::default(),
            "another client learns nothing of a refresh token"
        );
        assert_eq!(ask(&scenario, "not-a-token"), Introspection::default());

        scenario.storage.end_every_session();
        assert_eq!(ask_as_owner(), Introspection::default());
    }

    #[test]
    fn only_a_client_with_its_secret_may_ask() {
        let scenario = Scenario::start();
        let token = scenario.sign_in("openid").tokens.access_token;
        let ask_as = |client_id: Option<&str>, secret: Option<&str>| {
            complete(introspect_token(
                &scenario.app,
                "acme",
                client_id,
                in_basic(secret.map(|secret| Secret::new(secret.as_bytes().to_vec()))),
                Some(&token),
            ))
            .map_err(|failure| failure.error)
        };

        assert_eq!(ask_as(None, None), Err(OAuthError::InvalidClient));
        assert_eq!(ask_as(Some("webapp"), None), Err(OAuthError::InvalidClient));
        assert_eq!(
            ask_as(Some("billing"), Some("not-the-secret")),
            Err(OAuthError::InvalidClient)
        );
        let without_token = complete(introspect_token(
            &scenario.app,
            "acme",
            Some("billing"),
            in_basic(Some(scenario.copy_service_secret())),
            None,
        ));
        assert_eq!(
            without_token.map_err(|failure| failure.error),
            Err(OAuthError::InvalidRequest)
        );
    }
}

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::jws::{join_signature, sign_compact, write_signing_input};
use super::store::RefreshToken;
use super::{
    ACCESS_TOKEN_LIFETIME_SECONDS, ACCESS_TOKEN_TYPE, FAMILY_CLAIM, IDENTITY_TOKEN_TYPE,
    IssuedAccessToken, LOGOUT_TOKEN_LIFETIME, LOGOUT_TOKEN_TYPE,
};
use crate::app::App;
use crate::authz::admin::ADMIN_SCOPE;
use crate::claims::request::ClaimsRequest;
use crate::claims::rules::WrittenClaims;
use crate::clients::subject::SeenBy;
use crate::error::{ErrorCode, Failure};
use crate::ids::{draw_random_id, mint_id};
use crate::keys::SigningKey;
use crate::keys::jwks::{DataKeyRead, open_signing_keys_and_secret, open_signing_keys_apart};
use crate::login::assurance::{Assurance, RequiredLevel};
use crate::login::session::{AuthenticationMethod, Session, proves_second_factor_by};
use crate::ports::crypto::{
    CryptoFailure, Digester, KeyMakingFailure, SignatureAlgorithm, SignedSet, SigningSet,
    SigningTurn, WrappedDataKey,
};
use crate::ports::storage::UnitOfWork;
use crate::secret::Secret;

/// How long an identity token is good for: long enough to be read once.
const IDENTITY_TOKEN_LIFETIME_SECONDS: u64 = 300;

/// Whom an access token is for: a person, as its client is told of them,
/// or a client that acts as itself.
#[derive(Clone, Copy)]
pub enum TokenSubject<'a> {
    Person(&'a SeenBy),
    Service(&'a str),
}

#[derive(Clone, Copy)]
pub struct AccessTokenSubject<'a> {
    pub issuer: &'a str,
    pub subject: TokenSubject<'a>,
    pub client_id: &'a str,
    pub scopes: &'a [String],
    /// The session behind the token, when a person is.
    pub session: Option<&'a Session>,
    /// The family of refresh tokens of the grant, when it named claims for
    /// userinfo: what finds them again. None for any other grant.
    pub family: Option<Uuid>,
    /// What the evaluator wrote for this token: claims, audiences, and how
    /// long what it says stands.
    pub claims: Option<&'a WrittenClaims>,
}

#[derive(Clone, Copy)]
pub struct IdentityTokenSubject<'a> {
    pub issuer: &'a str,
    /// The person and the session, as the client is told of them.
    pub seen: &'a SeenBy,
    pub client_id: &'a str,
    /// What the evaluator wrote for this token.
    pub claims: &'a WrittenClaims,
    pub nonce: Option<&'a str>,
    /// The session behind the token: when the person proved who they are,
    /// and with what.
    pub session: &'a Session,
    /// What the request required of the level of its sign-in.
    pub required_level: &'a RequiredLevel,
    /// What came back beside the token from the authorization endpoint: the
    /// token says their hashes, `at_hash` and `c_hash`, and so binds them.
    pub access_token: Option<&'a str>,
    pub code: Option<&'a str>,
}

/// A key of the realm, opened once for every token of one answer it signs.
pub struct MintingKey {
    key: SigningKey,
    private_key: Secret,
}

/// Opens the key the realm signs in `algorithm` with.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the realm cannot sign in
/// it, or the storage failure.
pub async fn open_minting_key(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithm: SignatureAlgorithm,
) -> Result<MintingKey, Failure> {
    let (key, _) = open_minting_keys(app, work, algorithm, algorithm).await?;
    Ok(key)
}

/// Opens the keys of one answer: the key of its access token, and the key
/// of its identity token when that one is signed in another algorithm, in
/// one read of the keys and one of the data key.
///
/// # Errors
///
/// As [`open_minting_key`].
pub async fn open_minting_keys(
    app: &App,
    work: &mut dyn UnitOfWork,
    access: SignatureAlgorithm,
    identity: SignatureAlgorithm,
) -> Result<(MintingKey, Option<MintingKey>), Failure> {
    let (access, identity, _) =
        open_minting_keys_and_secret(app, work, access, identity, DataKeyRead::Alone).await?;
    Ok((access, identity))
}

/// As [`open_minting_keys`], and the secret of the pairwise subjects of the
/// realm when `read` asks for it, read with the data key: the same two reads.
///
/// # Errors
///
/// As [`open_minting_key`].
pub(crate) async fn open_minting_keys_and_secret(
    app: &App,
    work: &mut dyn UnitOfWork,
    access: SignatureAlgorithm,
    identity: SignatureAlgorithm,
    read: DataKeyRead,
) -> Result<(MintingKey, Option<MintingKey>, Option<Secret>), Failure> {
    let algorithms: &[SignatureAlgorithm] = if identity == access {
        &[access]
    } else {
        &[access, identity]
    };
    let (opened, secret) = open_signing_keys_and_secret(app, work, algorithms, read).await?;
    let mut opened = opened
        .into_iter()
        .map(|(key, private_key)| MintingKey { key, private_key });
    let access_key = opened
        .next()
        .ok_or_else(|| Failure::new(ErrorCode::Internal))?;
    Ok((access_key, opened.next(), secret))
}

fn sign_claims(
    app: &App,
    key: &MintingKey,
    token_type: &str,
    claims: &impl Serialize,
) -> Result<String, Failure> {
    sign_compact(
        app.signer.as_ref(),
        &key.key,
        &key.private_key,
        token_type,
        claims,
    )
    .map_err(|_| Failure::with_detail(ErrorCode::CryptoUnavailable, "a token cannot be signed"))
}

/// When a token issued at `issued_at` expires. A token that says a role
/// lives no longer than the role.
fn settle_expiry(issued_at: i64, lifetime_seconds: u64, until: Option<OffsetDateTime>) -> i64 {
    let lifetime_ends = issued_at.saturating_add_unsigned(lifetime_seconds);
    until.map_or(lifetime_ends, |until| {
        until.unix_timestamp().min(lifetime_ends)
    })
}

/// Adds what the evaluator wrote beside the claims of the protocol: a claim
/// already written stays as it is.
fn add_evaluated_claims(claims: &mut Value, written: &WrittenClaims) {
    let Some(claims) = claims.as_object_mut() else {
        return;
    };
    for (name, value) in &written.claims {
        claims.entry(name.clone()).or_insert_with(|| value.clone());
    }
}

/// Mints an access token signed by the key of the realm.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the key does not sign, or
/// [`ErrorCode::RandomUnavailable`].
pub fn mint_access_token(
    app: &App,
    key: &MintingKey,
    subject: AccessTokenSubject<'_>,
) -> Result<IssuedAccessToken, Failure> {
    let issued_at = app.now().unix_timestamp();
    let expires_at = settle_expiry(
        issued_at,
        ACCESS_TOKEN_LIFETIME_SECONDS,
        subject.claims.and_then(|written| written.until),
    );
    let scope = subject.scopes.join(" ");
    // For the realm that issued it, named first, then for what the mappers
    // name. A token for the administration plane is for the realm alone.
    let mut audiences = vec![subject.issuer];
    let for_the_plane = subject.scopes.iter().any(|scope| scope == ADMIN_SCOPE);
    if let Some(written) = subject.claims.filter(|_| !for_the_plane) {
        let named = written.audiences.iter().map(String::as_str);
        audiences.extend(named.filter(|audience| *audience != subject.issuer));
    }
    let audience = match audiences.as_slice() {
        [issuer] => json!(issuer),
        all => json!(all),
    };
    let (sub, sid) = match subject.subject {
        TokenSubject::Person(seen) => (seen.subject(), Some(seen.sid())),
        TokenSubject::Service(client_id) => (client_id, None),
    };
    let mut claims = json!({
        "iss": subject.issuer,
        "sub": sub,
        "aud": audience,
        "client_id": subject.client_id,
        "scope": scope,
        "iat": issued_at,
        "exp": expires_at,
        "jti": mint_id(app)?.to_string(),
    });
    if let Some(sid) = sid {
        claims["sid"] = Value::String(sid.to_string());
    }
    if let Some(session) = subject.session {
        // What a resource server weighs before an action that asks for more
        // (RFC 9068, section 2.2.1).
        claims["auth_time"] = json!(session.authenticated_at.unix_timestamp());
        // What the sign-in reached, whatever a request named: the level an
        // identity token names is said to its client alone.
        claims["acr"] = json!(Assurance::reached_by(session).name());
    }
    // An identifier, never an authority: a family named by a token is only
    // read for the token that names it, once verified, in the session and
    // for the client the token names.
    if let Some(family) = subject.family {
        claims[FAMILY_CLAIM] = Value::String(family.to_string());
    }
    if let Some(written) = subject.claims {
        add_evaluated_claims(&mut claims, written);
    }
    Ok(IssuedAccessToken {
        token: sign_claims(app, key, ACCESS_TOKEN_TYPE, &claims)?,
        expires_in: u64::try_from(expires_at - issued_at).unwrap_or(0),
        scope,
    })
}

/// Mints the identity token of a person for one client. What it says of the
/// person beyond who they are and how they proved it is what the evaluator
/// wrote for it.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the key does not sign, or
/// when the hash of a value it binds cannot be made.
pub fn mint_identity_token(
    app: &App,
    key: &MintingKey,
    subject: IdentityTokenSubject<'_>,
) -> Result<String, Failure> {
    let issued_at = app.now().unix_timestamp();
    let mut claims = json!({
        "iss": subject.issuer,
        "sub": subject.seen.subject(),
        "aud": subject.client_id,
        "iat": issued_at,
        "exp": settle_expiry(issued_at, IDENTITY_TOKEN_LIFETIME_SECONDS, subject.claims.until),
        // When the person proved who they are, not when this token was made.
        "auth_time": subject.session.authenticated_at.unix_timestamp(),
        "sid": subject.seen.sid().to_string(),
    });
    if let Some(nonce) = subject.nonce {
        claims["nonce"] = Value::String(nonce.to_owned());
    }
    // In the algorithm of the key that signs: a verifier reads it from the
    // header, and hashes in it.
    let algorithm = key.key.algorithm;
    if let Some(access_token) = subject.access_token {
        claims["at_hash"] = json!(write_half_hash(
            app.digester.as_ref(),
            algorithm,
            access_token
        )?);
    }
    if let Some(code) = subject.code {
        claims["c_hash"] = json!(write_half_hash(app.digester.as_ref(), algorithm, code)?);
    }
    claims["amr"] = write_methods(&subject.session.methods);
    claims["acr"] = write_level(subject.session, subject.required_level);
    add_evaluated_claims(&mut claims, subject.claims);
    sign_claims(app, key, IDENTITY_TOKEN_TYPE, &claims)
}

/// Who a logout token tells of the end of a session, and to whom.
#[derive(Clone, Copy)]
pub struct LogoutTokenSubject<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    /// The person and the session that ended, as the client was told of
    /// them in its identity tokens.
    pub seen: &'a SeenBy,
}

/// What a logout token says, in the order it says it.
#[derive(Serialize)]
struct LogoutClaims<'a> {
    iss: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    jti: String,
    sub: String,
    sid: String,
    events: LogoutEvents,
}

/// The one event a logout token names, with nothing in it.
#[derive(Serialize)]
struct LogoutEvents {
    #[serde(rename = "http://schemas.openid.net/event/backchannel-logout")]
    backchannel_logout: EmptyObject,
}

/// Written `{}`.
#[derive(Serialize)]
struct EmptyObject {}

/// How many logout tokens a request signs on its own thread in all, whatever
/// their algorithms, as `/token` signs its own: a sign-out of one or two
/// clients takes no place.
pub const MOST_SIGNED_ON_THE_REQUEST: usize = 2;

/// Which places to sign a turn that waits for none found taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacesTaken {
    /// Those of the share of its tenant: another tenant may find one.
    OfTheTenant,
    OfTheNode,
}

/// Where a request signs its logout tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningPath {
    /// On its own thread, without a place: a few at most.
    OnTheRequest,
    /// Away from the threads that serve requests, on the places of `turn`.
    OnTheLane(SigningTurn),
}

/// The subjects of the logout tokens one key signs.
pub struct LogoutSet<'a> {
    pub key: &'a MintingKey,
    pub subjects: Vec<LogoutTokenSubject<'a>>,
}

/// A logout token, and when it expires: its `exp`.
pub struct MintedLogoutToken {
    pub token: String,
    pub expires_at: i64,
}

/// Mints the logout tokens that tell clients a session they served ended
/// (OpenID Connect Back-Channel Logout 1.0, section 2.4), signed as their
/// identity tokens are: never with a `nonce`, so that none is read as one.
/// Each of `sets` is signed under its key by the way `path` says: on the
/// thread of the request, or every set on the places of the turn, taken
/// once for them all: all are signed, or none. A set whose key does not sign
/// is `None`, and costs its subjects alone.
///
/// # Errors
///
/// Returns [`ErrorCode::RandomUnavailable`], or [`ErrorCode::Internal`] for
/// signatures that do not match their tokens.
pub async fn mint_logout_tokens(
    app: &App,
    path: SigningPath,
    sets: &[LogoutSet<'_>],
) -> Result<Result<Vec<Option<Vec<MintedLogoutToken>>>, PlacesTaken>, Failure> {
    let issued_at = app.now().unix_timestamp();
    let expires_at = issued_at.saturating_add(LOGOUT_TOKEN_LIFETIME.whole_seconds());
    let mut inputs: Vec<Option<Vec<String>>> = Vec::with_capacity(sets.len());
    for set in sets {
        let mut written = Vec::with_capacity(set.subjects.len());
        for subject in &set.subjects {
            let claims = LogoutClaims {
                iss: subject.issuer,
                aud: subject.client_id,
                iat: issued_at,
                exp: expires_at,
                // Nothing of when it was made: tokens of several clients
                // made at once would tie them together.
                jti: draw_random_id(app)?.to_string(),
                sub: subject.seen.subject().to_owned(),
                sid: subject.seen.sid().to_string(),
                events: LogoutEvents {
                    backchannel_logout: EmptyObject {},
                },
            };
            written.push(write_signing_input(&set.key.key, LOGOUT_TOKEN_TYPE, &claims).ok());
        }
        inputs.push(written.into_iter().collect());
    }
    let signed: Vec<SignedSet> = match path {
        SigningPath::OnTheRequest => sets
            .iter()
            .zip(&inputs)
            .map(|(set, inputs)| {
                let inputs = inputs.as_ref().ok_or(CryptoFailure)?;
                let algorithm = set.key.key.algorithm;
                let signatures = inputs.iter().map(|input| {
                    app.signer
                        .sign(algorithm, &set.key.private_key, input.as_bytes())
                });
                signatures.collect()
            })
            .collect(),
        SigningPath::OnTheLane(turn) => {
            let signing: Vec<SigningSet> = sets
                .iter()
                .zip(&inputs)
                .map(|(set, inputs)| SigningSet {
                    algorithm: set.key.key.algorithm,
                    private_key: &set.key.private_key,
                    messages: inputs
                        .iter()
                        .flatten()
                        .map(|input| input.as_bytes().to_vec())
                        .collect(),
                })
                .collect();
            // Nothing to sign takes no place.
            if signing.iter().all(|set| set.messages.is_empty()) {
                return Ok(Ok(sets.iter().map(|_| None).collect()));
            }
            match app.signer.sign_all(signing, turn).await {
                Ok(signed) => signed,
                Err(KeyMakingFailure::TenantBusy) => return Ok(Err(PlacesTaken::OfTheTenant)),
                Err(KeyMakingFailure::Busy) => return Ok(Err(PlacesTaken::OfTheNode)),
                Err(KeyMakingFailure::Failed) => vec![Err(CryptoFailure); sets.len()],
            }
        }
    };
    if signed.len() != sets.len() {
        return Err(Failure::new(ErrorCode::Internal));
    }
    let mut minted = Vec::with_capacity(sets.len());
    for (inputs, signed) in inputs.into_iter().zip(signed) {
        let (Some(inputs), Ok(signatures)) = (inputs, signed) else {
            minted.push(None);
            continue;
        };
        if signatures.len() != inputs.len() {
            return Err(Failure::new(ErrorCode::Internal));
        }
        let tokens = inputs.into_iter().zip(signatures);
        let tokens = tokens.map(|(input, signature)| MintedLogoutToken {
            token: join_signature(input, &signature),
            expires_at,
        });
        minted.push(Some(tokens.collect()));
    }
    Ok(Ok(minted))
}

/// The keys a realm signs logout tokens with, and the data key they were
/// opened by.
pub struct LogoutKeys {
    pub data_key: Option<WrappedDataKey>,
    /// The secret of the pairwise subjects of the realm, when it was asked
    /// for and opens.
    pub subject_secret: Option<Secret>,
    /// One for each algorithm asked that the realm signs in now.
    pub keys: Vec<(SignatureAlgorithm, MintingKey)>,
    /// Those it cannot sign in now.
    pub unavailable: Vec<SignatureAlgorithm>,
}

/// Opens the keys of `algorithms`, each apart, in one read of the keys and
/// one of the data key: one the realm cannot sign in now costs its own
/// algorithm alone. The secret of the pairwise subjects is read with the
/// data key when `read` asks for it.
///
/// # Errors
///
/// Returns the storage failure.
pub async fn open_logout_keys(
    app: &App,
    work: &mut dyn UnitOfWork,
    algorithms: &[SignatureAlgorithm],
    read: DataKeyRead,
) -> Result<LogoutKeys, Failure> {
    let opened = open_signing_keys_apart(app, work, algorithms, read).await?;
    let mut keys = LogoutKeys {
        data_key: opened.data_key,
        subject_secret: opened.subject_secret,
        keys: Vec::with_capacity(opened.keys.len()),
        unavailable: Vec::new(),
    };
    for (algorithm, opened) in opened.keys {
        match opened {
            Some((key, private_key)) => {
                keys.keys.push((algorithm, MintingKey { key, private_key }));
            }
            None => keys.unavailable.push(algorithm),
        }
    }
    Ok(keys)
}

/// The left half of the digest a signature in `algorithm` is made over, in
/// base64url: what an identity token says of a value it came back beside
/// (OpenID Connect Core 1.0, sections 3.2.2.9 and 3.3.2.11).
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the digest cannot be made.
pub fn write_half_hash(
    digester: &dyn Digester,
    algorithm: SignatureAlgorithm,
    value: &str,
) -> Result<String, Failure> {
    let unavailable =
        |_| Failure::with_detail(ErrorCode::CryptoUnavailable, "a hash cannot be made");
    let digest = match algorithm {
        SignatureAlgorithm::Es256 | SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256 => {
            digester.sha256(value.as_bytes()).to_vec()
        }
        SignatureAlgorithm::Es384 => digester
            .sha384(value.as_bytes())
            .map_err(unavailable)?
            .to_vec(),
        // Ed25519 signs over SHA-512.
        SignatureAlgorithm::EdDsa => digester
            .sha512(value.as_bytes())
            .map_err(unavailable)?
            .to_vec(),
    };
    Ok(URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2]))
}

/// The level an identity token says its sign-in reached: never more than it
/// did, and one the request named when it required some (OpenID Connect Core
/// 1.0, section 5.5.1.1).
fn write_level(session: &Session, required: &RequiredLevel) -> Value {
    json!(required.name_reached(Assurance::reached_by(session)).name())
}

/// Names what proved the person (RFC 8176), and says when it took two factors.
fn write_methods(methods: &[AuthenticationMethod]) -> Value {
    let mut names: Vec<&str> = methods.iter().map(|method| method.amr()).collect();
    if proves_second_factor_by(methods) {
        names.push("mfa");
    }
    json!(names)
}

/// The longest a refresh token lives. It never outlives its session.
pub const REFRESH_TOKEN_LIFETIME: Duration = Duration::days(30);

pub struct RefreshGrant<'a> {
    /// The family the new token belongs to: every token of one grant.
    pub family: Uuid,
    pub client_id: &'a str,
    pub session: &'a Session,
    pub scopes: &'a [String],
    /// The claims the request of the grant named.
    pub claims: Option<&'a ClaimsRequest>,
}

/// Mints a refresh token, keeps its digest, and returns the token itself:
/// the one time it exists outside the client.
///
/// # Errors
///
/// Returns [`ErrorCode::RandomUnavailable`] or the storage failure.
pub async fn issue_refresh_token(
    app: &App,
    work: &mut dyn UnitOfWork,
    grant: RefreshGrant<'_>,
) -> Result<String, Failure> {
    let mut random = [0_u8; 32];
    app.random
        .fill(&mut random)
        .map_err(|_| Failure::new(ErrorCode::RandomUnavailable))?;
    let token = URL_SAFE_NO_PAD.encode(random);
    let now = app.now();
    work.insert_refresh_token(&RefreshToken {
        token_digest: app.digester.sha256(token.as_bytes()).to_vec(),
        family: grant.family,
        client_id: grant.client_id.to_owned(),
        person: grant.session.person,
        session: grant.session.id,
        scopes: grant.scopes.to_vec(),
        claims: grant.claims.cloned(),
        issued_at: now,
        expires_at: (now + REFRESH_TOKEN_LIFETIME).min(grant.session.expires_at),
    })
    .await?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use super::{
        AccessTokenSubject, LogoutSet, LogoutTokenSubject, MintedLogoutToken, MintingKey,
        PlacesTaken, SigningPath, TokenSubject, mint_access_token, mint_logout_tokens,
        open_minting_key, write_methods,
    };
    use crate::app::App;
    use crate::claims::rules::WrittenClaims;
    use crate::clients::subject::SeenBy;
    use crate::ports::crypto::SignatureAlgorithm;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::create_realm;
    use crate::testkit::memory::MemoryStorage;
    use crate::tokens::DEFAULT_ALGORITHM;
    use crate::tokens::jws::verify_compact;

    const ISSUER: &str = "https://id.example.test/realms/acme";

    #[test]
    fn mfa_is_said_of_two_classes_and_never_of_two_methods_of_one() {
        use crate::login::session::AuthenticationMethod::{
            OneTimeCode, Password, RecoveryCode, SecurityKey,
        };

        assert_eq!(write_methods(&[OneTimeCode]), json!(["otp"]));
        assert_eq!(
            write_methods(&[OneTimeCode, SecurityKey]),
            json!(["otp", "pop"])
        );
        for code in [OneTimeCode, RecoveryCode] {
            let two = write_methods(&[Password, code]);
            assert_eq!(two, json!(["pwd", "otp", "mfa"]), "{code:?}");
        }
    }

    fn open_key() -> (App, MintingKey) {
        open_key_in(DEFAULT_ALGORITHM)
    }

    fn open_key_in(algorithm: SignatureAlgorithm) -> (App, MintingKey) {
        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let key = complete(open_minting_key(&app, work.as_mut(), algorithm))
            .expect("the key of the realm");
        (app, key)
    }

    /// The header and the claims of a compact token, as they were written.
    fn read_written(token: &str) -> (String, String) {
        let mut parts = token.split('.');
        let mut decode = || {
            let part = parts.next().expect("a part");
            String::from_utf8(URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("text")
        };
        (decode(), decode())
    }

    /// The logout tokens of `subjects` under `key`, signed on the request.
    fn mint_on_the_request<'a>(
        app: &App,
        key: &'a MintingKey,
        subjects: Vec<LogoutTokenSubject<'a>>,
    ) -> Vec<MintedLogoutToken> {
        let sets = [LogoutSet { key, subjects }];
        let minted = complete(mint_logout_tokens(app, SigningPath::OnTheRequest, &sets));
        let minted = minted
            .expect("logout tokens")
            .expect("signed on the request");
        minted.into_iter().next().flatten().expect("its set")
    }

    /// Two sets of two algorithms are signed under one turn: together, a set
    /// whose key does not sign costing itself alone, or neither when the
    /// places of the turn are taken; a turn with nothing to sign takes none.
    #[test]
    fn the_sets_of_one_turn_are_signed_together_or_none_is() {
        use std::sync::Arc;

        use crate::ports::crypto::SigningTurn;
        use crate::testkit::crypto::WeakSigner;

        let (mut app, scope) = {
            let (app, _storage) = MemoryStorage::wire();
            let scope = complete(create_realm(&app, "acme"));
            (app, scope)
        };
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let es256 = complete(open_minting_key(&app, work.as_mut(), DEFAULT_ALGORITHM));
        let es256 = es256.expect("a key");
        let rs256 = complete(open_minting_key(
            &app,
            work.as_mut(),
            SignatureAlgorithm::Rs256,
        ));
        let rs256 = rs256.expect("a key");
        let seen = SeenBy::named(uuid::Uuid::from_u128(7), uuid::Uuid::from_u128(9));
        let subject = LogoutTokenSubject {
            issuer: ISSUER,
            client_id: "webapp",
            seen: &seen,
        };
        let sets = [
            LogoutSet {
                key: &es256,
                subjects: vec![subject; 2],
            },
            LogoutSet {
                key: &rs256,
                subjects: vec![subject],
            },
        ];
        let path = SigningPath::OnTheLane(SigningTurn {
            tenant: scope.tenant(),
            deadline: std::time::Instant::now(),
        });

        app.signer = Arc::new(WeakSigner::refusing(SignatureAlgorithm::Rs256));
        let minted = complete(mint_logout_tokens(&app, path, &sets)).expect("tokens");
        let minted = minted.expect("its places");
        let counted: Vec<Option<usize>> = minted
            .iter()
            .map(|set| set.as_ref().map(Vec::len))
            .collect();
        assert_eq!(counted, [Some(2), None]);
        app.signer = Arc::new(WeakSigner::busy());
        let taken = complete(mint_logout_tokens(&app, path, &sets)).expect("tokens");
        assert_eq!(taken.map(|_| ()), Err(PlacesTaken::OfTheNode));
        let signer = Arc::new(WeakSigner::default());
        app.signer = signer.clone();
        let none = complete(mint_logout_tokens(&app, path, &[])).expect("no token");
        assert_eq!(none.map(|minted| minted.len()), Ok(0));
        let empty = [LogoutSet {
            key: &es256,
            subjects: Vec::new(),
        }];
        let none = complete(mint_logout_tokens(&app, path, &empty)).expect("no token");
        assert_eq!(none.map(|minted| minted.len()), Ok(1));
        assert!(
            signer.list_turns().is_empty(),
            "nothing to sign takes no place"
        );
    }

    fn mint_logout(app: &App, key: &MintingKey) -> String {
        let seen = SeenBy::named(uuid::Uuid::from_u128(7), uuid::Uuid::from_u128(9));
        let subject = LogoutTokenSubject {
            issuer: ISSUER,
            client_id: "webapp",
            seen: &seen,
        };
        let minted = mint_on_the_request(app, key, vec![subject]);
        let [minted] = &minted[..] else {
            panic!("one token");
        };
        assert_eq!(minted.expires_at, app.now().unix_timestamp() + 120);
        minted.token.clone()
    }

    /// The claims of an access token of the service `billing`, minted with
    /// what the evaluator wrote.
    fn mint_with(app: &App, key: &MintingKey, written: &WrittenClaims) -> Value {
        let scopes = ["invoices:read".to_owned()];
        let minted = mint_access_token(
            app,
            key,
            AccessTokenSubject {
                issuer: ISSUER,
                subject: TokenSubject::Service("billing"),
                client_id: "billing",
                scopes: &scopes,
                session: None,
                family: None,
                claims: Some(written),
            },
        )
        .expect("a token");
        let payload = minted.token.split('.').nth(1).expect("a compact token");
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
            .expect("claims")
    }

    #[test]
    fn a_logout_token_says_who_ended_which_session_in_this_order_and_never_a_nonce() {
        let (app, key) = open_key();

        let token = mint_logout(&app, &key);

        let (header, written) = read_written(&token);
        assert_eq!(
            header,
            format!(
                r#"{{"alg":"ES256","kid":"{}","typ":"logout+jwt"}}"#,
                key.key.key_id
            )
        );
        let claims: Value = serde_json::from_str(&written).expect("claims");
        let jti = claims["jti"].as_str().expect("an identifier");
        assert!(uuid::Uuid::parse_str(jti).is_ok(), "{jti}");
        let iat = app.now().unix_timestamp();
        assert_eq!(
            written,
            format!(
                concat!(
                    r#"{{"iss":"{ISSUER}","aud":"webapp","iat":{iat},"exp":{exp},"jti":"{jti}","#,
                    r#""sub":"{person}","sid":"{session}","#,
                    r#""events":{{"http://schemas.openid.net/event/backchannel-logout":{{}}}}}}"#
                ),
                ISSUER = ISSUER,
                iat = iat,
                exp = iat + 120,
                jti = jti,
                person = uuid::Uuid::from_u128(7),
                session = uuid::Uuid::from_u128(9),
            ),
            "each claim once, in this order, and nothing else"
        );
        assert!(
            claims.get("nonce").is_none(),
            "never read as an identity token"
        );
        let verified = verify_compact(app.signer.as_ref(), &token, std::slice::from_ref(&key.key));
        let verified = verified.expect("signed by the key of the realm");
        assert_eq!(verified.token_type.as_deref(), Some("logout+jwt"));
    }

    #[test]
    fn a_logout_token_is_signed_in_the_algorithm_asked_and_each_is_another() {
        let (app, key) = open_key_in(SignatureAlgorithm::Rs256);
        let seen = SeenBy::named(uuid::Uuid::from_u128(7), uuid::Uuid::from_u128(9));
        let subject = |client_id| LogoutTokenSubject {
            issuer: ISSUER,
            client_id,
            seen: &seen,
        };

        let minted = mint_on_the_request(&app, &key, vec![subject("webapp"), subject("billing")]);
        let [first, second] = &minted[..] else {
            panic!("a token for each, in their order");
        };
        let (first, second) = (first.token.clone(), second.token.clone());
        let audience = |token: &str| {
            let claims: Value = serde_json::from_str(&read_written(token).1).expect("claims");
            claims["aud"].clone()
        };
        assert_eq!(
            (audience(&first), audience(&second)),
            (json!("webapp"), json!("billing"))
        );

        assert!(read_written(&first).0.starts_with(r#"{"alg":"RS256","#));
        let keys = std::slice::from_ref(&key.key);
        assert!(verify_compact(app.signer.as_ref(), &first, keys).is_some());
        let jti = |token: &str| {
            let claims: Value = serde_json::from_str(&read_written(token).1).expect("claims");
            claims["jti"].clone()
        };
        assert_ne!(jti(&first), jti(&second), "an identifier of its own");
    }

    #[test]
    fn a_half_hash_is_the_left_half_of_the_digest_the_algorithm_signs_over() {
        use base64::Engine as _;

        use super::write_half_hash;
        use crate::ports::crypto::{Digester, SignatureAlgorithm};
        use crate::testkit::digest::WeakDigester;

        let half =
            |algorithm| write_half_hash(&WeakDigester, algorithm, "a-token").expect("a hash");
        let left = |digest: &[u8]| URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2]);

        let sha256 = left(&WeakDigester.sha256(b"a-token"));
        for algorithm in [
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::Rs256,
            SignatureAlgorithm::Ps256,
        ] {
            assert_eq!(half(algorithm), sha256, "{algorithm:?}");
        }
        assert_eq!(
            half(SignatureAlgorithm::Es384),
            left(&WeakDigester.sha384(b"a-token").expect("a digest"))
        );
        assert_eq!(
            half(SignatureAlgorithm::EdDsa),
            left(&WeakDigester.sha512(b"a-token").expect("a digest")),
            "Ed25519 signs over SHA-512"
        );
        assert_eq!(half(SignatureAlgorithm::Es384).len(), 32);
    }

    #[test]
    fn a_claim_the_evaluator_wrote_never_replaces_one_of_the_protocol() {
        let (app, key) = open_key();
        let written = WrittenClaims {
            claims: json!({
                "sub": "someone-else",
                "client_id": "console",
                "scope": "admin",
                "dept": "audit",
            })
            .as_object()
            .cloned()
            .expect("an object"),
            ..WrittenClaims::default()
        };

        let claims = mint_with(&app, &key, &written);

        assert_eq!(claims["sub"], "billing");
        assert_eq!(claims["client_id"], "billing");
        assert_eq!(claims["scope"], "invoices:read");
        assert_eq!(
            claims["dept"], "audit",
            "what the protocol does not write is added"
        );
    }

    #[test]
    fn an_access_token_is_for_its_realm_first_then_for_each_audience_once() {
        let (app, key) = open_key();
        let audiences_of = |named: &[&str]| {
            let written = WrittenClaims {
                audiences: named
                    .iter()
                    .map(|audience| (*audience).to_owned())
                    .collect(),
                ..WrittenClaims::default()
            };
            mint_with(&app, &key, &written)["aud"].clone()
        };

        assert_eq!(audiences_of(&[]), json!(ISSUER), "one audience is a text");
        assert_eq!(
            audiences_of(&["https://a.example.org", "https://b.example.org"]),
            json!([ISSUER, "https://a.example.org", "https://b.example.org"])
        );
        assert_eq!(
            audiences_of(&[ISSUER, "https://a.example.org"]),
            json!([ISSUER, "https://a.example.org"]),
            "the realm is named once"
        );
        assert_eq!(audiences_of(&[ISSUER]), json!(ISSUER));
    }

    #[test]
    fn a_token_for_the_administration_plane_is_for_its_realm_alone() {
        let (app, key) = open_key();
        let written = WrittenClaims {
            audiences: vec!["https://api.example.org".to_owned()],
            ..WrittenClaims::default()
        };
        let scopes = ["admin".to_owned(), "invoices:read".to_owned()];

        let minted = mint_access_token(
            &app,
            &key,
            AccessTokenSubject {
                issuer: ISSUER,
                subject: TokenSubject::Service("operator"),
                client_id: "operator",
                scopes: &scopes,
                session: None,
                family: None,
                claims: Some(&written),
            },
        )
        .expect("a token");

        let payload = minted.token.split('.').nth(1).expect("a compact token");
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url"))
                .expect("claims");
        assert_eq!(claims["aud"], json!(ISSUER));
    }
}

//! Client assertions (RFC 7523): a JWT a client signs, with its secret or
//! one of its keys, to prove itself to the realm, once.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use time::{Duration, OffsetDateTime};

use super::AssertionAlgorithm;
use crate::audit::canonical::canonicalize;
use crate::ports::crypto::{Digester, SignatureAlgorithm};

/// The only type of assertion read (RFC 7523, section 2.2).
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The largest assertion read, in bytes.
const MAX_ASSERTION_BYTES: usize = 8 * 1024;

/// The longest an assertion may live: its identifier is kept that long.
pub const MAX_ASSERTION_LIFETIME: Duration = Duration::hours(1);

/// How far ahead of this node the clock of a client, or of another node,
/// may be.
pub const CLOCK_SKEW: Duration = Duration::seconds(30);

/// The most keys a client registers, and the most bytes their set takes.
const MAX_CLIENT_KEYS: usize = 10;
const MAX_KEY_SET_BYTES: usize = 16 * 1024;

/// The members of a JWK that carry private key material.
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// The longest member a verification reads in a key, base64url written: an
/// RSA modulus of 4096 bits is 683 characters.
const MAX_KEY_MEMBER_CHARS: usize = 1_024;

/// The one type a request object may name (RFC 9101, section 10.8).
const REQUEST_OBJECT_TYPE: &str = "oauth-authz-req+jwt";

/// An assertion as it was written, not yet believed.
// No `Debug`: it is the assertion, signature included.
pub struct ReadAssertion {
    pub algorithm: AssertionAlgorithm,
    pub key_id: Option<String>,
    /// What `iss` and `sub` both say: the client that signed.
    pub client_id: String,
    pub token_id: String,
    /// `aud`, as written: judged by [`is_issuer_audience`] alone.
    pub audience: Value,
    pub expires_at: OffsetDateTime,
    pub issued_at: Option<OffsetDateTime>,
    pub not_before: Option<OffsetDateTime>,
    /// The header and the claims, as they were signed.
    pub signing_input: String,
    pub signature: Vec<u8>,
}

/// Reads an instant a claim may leave out. A claim of the wrong type is a
/// fault, never an absence.
fn read_instant(claims: &Value, name: &str) -> Result<Option<OffsetDateTime>, ()> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_i64()
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
            .map(Some)
            .ok_or(()),
    }
}

/// Whether a header names the type of a request object: as itself, or
/// under `application/`, in any case (RFC 7515, section 4.1.9).
pub(crate) fn is_request_object_type(named: &str) -> bool {
    let subtype = match named.split_once('/') {
        Some((top, subtype)) if top.eq_ignore_ascii_case("application") => subtype,
        Some(_) => return false,
        None => named,
    };
    subtype.eq_ignore_ascii_case(REQUEST_OBJECT_TYPE)
}

/// Reads an assertion without believing anything in it: what it names only
/// tells which client to check it against. A header with `crit` or the type
/// of a request object, an algorithm that is not served, `iss` unlike
/// `sub`, a claim of the wrong type, or claims of an authorization request
/// are no assertion.
#[must_use]
pub fn read_assertion(text: &str) -> Option<ReadAssertion> {
    if text.len() > MAX_ASSERTION_BYTES {
        return None;
    }
    let mut parts = text.split('.');
    let (header, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let read_json = |part: &str| -> Option<Value> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let (header_json, claims_json) = (read_json(header)?, read_json(claims)?);
    if header_json.get("crit").is_some() {
        return None;
    }
    // A client signs its request objects with the same key, and anyone who
    // read the address of one holds it: neither kind is read as the other,
    // typed or not (RFC 8725, sections 3.11 and 3.12).
    if header_json
        .get("typ")
        .and_then(Value::as_str)
        .is_some_and(is_request_object_type)
        || claims_json.get("response_type").is_some()
        || claims_json.get("redirect_uri").is_some()
    {
        return None;
    }
    let algorithm = AssertionAlgorithm::parse(header_json.get("alg")?.as_str()?)?;
    let key_id = match header_json.get("kid") {
        None => None,
        Some(kid) => Some(kid.as_str()?.to_owned()),
    };
    let client_id = claims_json.get("iss")?.as_str()?;
    if claims_json.get("sub")?.as_str()? != client_id {
        return None;
    }
    let token_id = claims_json.get("jti")?.as_str()?;
    if !(1..=255).contains(&token_id.len()) {
        return None;
    }
    Some(ReadAssertion {
        algorithm,
        key_id,
        client_id: client_id.to_owned(),
        token_id: token_id.to_owned(),
        audience: claims_json.get("aud")?.clone(),
        expires_at: read_instant(&claims_json, "exp").ok()??,
        issued_at: read_instant(&claims_json, "iat").ok()?,
        not_before: read_instant(&claims_json, "nbf").ok()?,
        signing_input: text[..header.len() + 1 + claims.len()].to_owned(),
        signature: URL_SAFE_NO_PAD.decode(signature).ok()?,
    })
}

/// Whether an assertion is addressed to the realm: its issuer, as one
/// string. A list, or the address of an endpoint, is refused: an assertion
/// a client made for one audience is never taken for another.
#[must_use]
pub fn is_issuer_audience(audience: &Value, issuer: &str) -> bool {
    audience.as_str() == Some(issuer)
}

/// Whether the claims of an assertion stand at `now`, for the realm of
/// `issuer`: not expired, not living past the hour, not made in the future.
#[must_use]
pub fn check_assertion_claims(read: &ReadAssertion, issuer: &str, now: OffsetDateTime) -> bool {
    read.expires_at > now
        && read.expires_at <= now + MAX_ASSERTION_LIFETIME
        && read
            .issued_at
            .is_none_or(|issued| issued <= now + CLOCK_SKEW)
        && read
            .not_before
            .is_none_or(|start| start <= now + CLOCK_SKEW)
        && is_issuer_audience(&read.audience, issuer)
}

/// Whether an assertion is signed in the algorithm its client registered,
/// when it registered one.
#[must_use]
pub fn fits_registered_algorithm(
    registered: Option<AssertionAlgorithm>,
    read: &ReadAssertion,
) -> bool {
    registered.is_none_or(|algorithm| algorithm == read.algorithm)
}

/// Chooses the key of a client that verifies what it signed in `algorithm`:
/// the one `key_id` names, or the only key when it names none. A key kept
/// for another algorithm is never chosen.
#[must_use]
pub fn choose_client_key<'a>(
    jwks: &'a Value,
    algorithm: AssertionAlgorithm,
    key_id: Option<&str>,
) -> Option<&'a Value> {
    let keys = jwks.get("keys")?.as_array()?;
    let fits = |key: &&Value| key.get("alg").and_then(Value::as_str) == Some(algorithm.name());
    match key_id {
        Some(kid) => keys
            .iter()
            .filter(fits)
            .find(|key| key.get("kid").and_then(Value::as_str) == Some(kid)),
        None if keys.len() == 1 => keys.first().filter(fits),
        None => None,
    }
}

/// The algorithm a key verifies in: the one it names, or the one its type
/// and curve allow. An RSA key, which two allow, takes the one the client
/// registered, or RS256: it is never read for both.
fn name_key_algorithm(
    key: &Map<String, Value>,
    registered: Option<AssertionAlgorithm>,
) -> Option<SignatureAlgorithm> {
    if let Some(named) = key.get("alg") {
        return SignatureAlgorithm::parse(named.as_str()?);
    }
    let read = |name: &str| key.get(name).and_then(Value::as_str);
    match (read("kty")?, read("crv")) {
        ("EC", Some("P-256")) => Some(SignatureAlgorithm::Es256),
        ("EC", Some("P-384")) => Some(SignatureAlgorithm::Es384),
        ("OKP", Some("Ed25519")) => Some(SignatureAlgorithm::EdDsa),
        ("RSA", _) => match registered {
            Some(AssertionAlgorithm::Signed(
                algorithm @ (SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256),
            )) => Some(algorithm),
            _ => Some(SignatureAlgorithm::Rs256),
        },
        _ => None,
    }
}

/// Reads the key set a client registers: one to ten keys in 16 KiB, none
/// with a member a private key carries, each named by the one algorithm it
/// verifies in and written with it. What the signer reads of each key is
/// for the signer to say.
#[must_use]
pub fn read_key_set(
    jwks: &Value,
    registered: Option<AssertionAlgorithm>,
) -> Option<Vec<(SignatureAlgorithm, Value)>> {
    let keys = jwks.get("keys")?.as_array()?;
    if !(1..=MAX_CLIENT_KEYS).contains(&keys.len()) || jwks.to_string().len() > MAX_KEY_SET_BYTES {
        return None;
    }
    keys.iter()
        .map(|key| {
            let mut members = key.as_object()?.clone();
            if PRIVATE_MEMBERS
                .iter()
                .any(|name| members.contains_key(*name))
            {
                return None;
            }
            let algorithm = name_key_algorithm(&members, registered)?;
            members.insert("alg".to_owned(), Value::from(algorithm.name()));
            Some((algorithm, Value::Object(members)))
        })
        .collect()
}

/// Whether a key of `jwks` is kept to verify in `algorithm`.
pub(super) fn holds_key_in(jwks: &Value, algorithm: AssertionAlgorithm) -> bool {
    let keys = jwks["keys"].as_array().into_iter().flatten();
    keys.into_iter().any(|key| key["alg"] == algorithm.name())
}

/// The number that makes each key of `jwks`, as the database picks it: `n` of
/// an RSA key, `x` of another, whatever else is written beside it.
pub(crate) fn list_key_numbers(jwks: &Value) -> impl Iterator<Item = Vec<u8>> {
    let keys = jwks["keys"].as_array().into_iter().flatten();
    keys.filter_map(|key| {
        let number = if key["kty"] == "RSA" { "n" } else { "x" };
        key[number].as_str().map(decode_number)
    })
}

/// A number of a key as it compares, however it is written: decoded, without
/// the zeros in front.
pub(crate) fn decode_number(written: &str) -> Vec<u8> {
    let decoded = URL_SAFE_NO_PAD.decode(written);
    let number = decoded.unwrap_or_else(|_| written.as_bytes().to_vec());
    number.into_iter().skip_while(|byte| *byte == 0).collect()
}

/// The thumbprint of a key: the digest of the members its type requires, and
/// of nothing written beside them (RFC 7638, section 3).
pub(super) fn compute_key_thumbprint(digester: &dyn Digester, key: &Value) -> Option<String> {
    let mut key = key.as_object()?.clone();
    key.remove("kid");
    let members = Value::Object(reduce_published_key(&key)?);
    Some(URL_SAFE_NO_PAD.encode(digester.sha256(&canonicalize(&members).ok()?)))
}

/// A published key reduced to what a verification reads of its type: `kid`
/// as a string, the others base64url within [`MAX_KEY_MEMBER_CHARS`]. None
/// for a type no verification reads, or a member of another shape.
fn reduce_published_key(key: &Map<String, Value>) -> Option<Map<String, Value>> {
    let read: &[&str] = match key.get("kty")?.as_str()? {
        "RSA" => &["kty", "n", "e"],
        "EC" => &["kty", "crv", "x", "y"],
        "OKP" => &["kty", "crv", "x"],
        _ => return None,
    };
    let is_base64url = |text: &&str| {
        text.len() <= MAX_KEY_MEMBER_CHARS
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    let mut reduced = Map::new();
    if let Some(kid) = key.get("kid") {
        reduced.insert("kid".to_owned(), Value::from(kid.as_str()?));
    }
    for name in read {
        if let Some(member) = key.get(*name) {
            let text = member.as_str().filter(is_base64url)?;
            reduced.insert((*name).to_owned(), Value::from(text));
        }
    }
    Some(reduced)
}

/// Reads the key set a client publishes, for the algorithms it registered,
/// those of its assertions first: a JSON object whose `keys` hold no private
/// nor symmetric key, any of them. A key for encryption, one whose
/// operations leave out `verify`, and one of an algorithm the client did not
/// register are passed over. An RSA key that names no algorithm takes the
/// first RSA one registered, or RS256. What is kept is one to ten keys, each
/// named once when there are several, reduced to what a verification reads
/// and measured as a set given inline is: a key kept that cannot be reduced
/// refuses the set.
#[must_use]
pub fn read_published_key_set(
    body: &[u8],
    registered: &[AssertionAlgorithm],
) -> Option<Vec<(SignatureAlgorithm, Value)>> {
    let set: Value = serde_json::from_slice(body).ok()?;
    let keys: Vec<&Map<String, Value>> = set
        .as_object()?
        .get("keys")?
        .as_array()?
        .iter()
        .map(Value::as_object)
        .collect::<Option<_>>()?;
    let holds_a_secret = |key: &&Map<String, Value>| {
        PRIVATE_MEMBERS.iter().any(|name| key.contains_key(*name))
            || key.get("kty").and_then(Value::as_str) == Some("oct")
    };
    if keys.iter().any(holds_a_secret) {
        return None;
    }
    let rsa = registered.iter().copied().find(|algorithm| {
        matches!(
            algorithm,
            AssertionAlgorithm::Signed(SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256)
        )
    });
    let mut kept = Vec::new();
    for key in keys {
        let signs = key
            .get("use")
            .is_none_or(|named| named.as_str() == Some("sig"));
        let verifies = key.get("key_ops").is_none_or(|operations| {
            operations
                .as_array()
                .is_some_and(|operations| operations.iter().any(|one| one == "verify"))
        });
        let algorithm = name_key_algorithm(key, rsa)
            .filter(|algorithm| registered.contains(&AssertionAlgorithm::Signed(*algorithm)));
        let (Some(algorithm), true, true) = (algorithm, signs, verifies) else {
            continue;
        };
        if kept.len() == MAX_CLIENT_KEYS {
            return None;
        }
        let mut members = reduce_published_key(key)?;
        members.insert("alg".to_owned(), Value::from(algorithm.name()));
        kept.push((algorithm, Value::Object(members)));
    }
    let mut named: Vec<&str> = kept
        .iter()
        .filter_map(|(_, key)| key.get("kid").and_then(Value::as_str))
        .collect();
    named.sort_unstable();
    named.dedup();
    let written = Value::from(kept.iter().map(|(_, key)| key.clone()).collect::<Vec<_>>());
    let fits = !kept.is_empty()
        && (kept.len() == 1 || named.len() == kept.len())
        && written.to_string().len() + r#"{"keys":}"#.len() <= MAX_KEY_SET_BYTES;
    fits.then_some(kept)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    use super::{
        MAX_ASSERTION_BYTES, ReadAssertion, check_assertion_claims, choose_client_key,
        fits_registered_algorithm, is_issuer_audience, read_assertion, read_key_set,
        read_published_key_set,
    };
    use crate::clients::AssertionAlgorithm;
    use crate::ports::crypto::SignatureAlgorithm;

    const ISSUER: &str = "https://id.example.test/realms/acme";

    fn write(header: &Value, claims: &Value) -> String {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
            URL_SAFE_NO_PAD.encode(b"signature")
        )
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("an instant")
    }

    fn claims(changes: &Value) -> Value {
        let mut claims = json!({
            "iss": "billing",
            "sub": "billing",
            "aud": ISSUER,
            "jti": "a-1",
            "exp": 1_800_000_060,
            "iat": 1_800_000_000,
        });
        for (name, value) in changes.as_object().expect("an object") {
            if value.is_null() {
                claims.as_object_mut().expect("an object").remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        claims
    }

    fn read(header: &Value, changes: &Value) -> Option<ReadAssertion> {
        read_assertion(&write(header, &claims(changes)))
    }

    /// An assertion of exactly `length` bytes, padded in its claims and its
    /// signature.
    fn write_of_length(length: usize) -> String {
        let header = URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256" }).to_string());
        (length * 3 / 4 - 200..length)
            .find_map(|pad| {
                let padded = claims(&json!({ "pad": "x".repeat(pad) }));
                let claims = URL_SAFE_NO_PAD.encode(padded.to_string());
                let left = length.checked_sub(header.len() + claims.len() + 2)?;
                (2..=4)
                    .contains(&left)
                    .then(|| format!("{header}.{claims}.{}", "A".repeat(left)))
            })
            .expect("a length the padding reaches")
    }

    fn stands(header: &Value, changes: &Value) -> bool {
        read(header, changes).is_some_and(|read| check_assertion_claims(&read, ISSUER, now()))
    }

    #[test]
    fn an_assertion_is_addressed_to_the_issuer_alone_as_one_string() {
        assert!(is_issuer_audience(&json!(ISSUER), ISSUER));
        for (wrong, why) in [
            (json!([ISSUER]), "a list, even of the issuer alone"),
            (
                json!(format!("{ISSUER}/oauth2/token")),
                "the address of the token endpoint",
            ),
            (
                json!("https://id.example.test/realms/globex"),
                "another issuer",
            ),
            (json!(format!("{ISSUER}/")), "the issuer with one more byte"),
            (json!(null), "nothing"),
        ] {
            assert!(!is_issuer_audience(&wrong, ISSUER), "{why}");
        }
    }

    #[test]
    fn an_assertion_stands_for_the_issuer_within_its_hour_from_one_client_named_twice() {
        let header = json!({ "alg": "RS256", "kid": "k1" });
        assert!(stands(&header, &json!({})));
        for (wrong, why) in [
            (json!({ "aud": [ISSUER] }), "a list of audiences"),
            (
                json!({ "aud": format!("{ISSUER}/oauth2/token") }),
                "the token endpoint",
            ),
            (json!({ "sub": "payroll" }), "the subject is not the issuer"),
            (json!({ "exp": 1_800_000_000 }), "expired"),
            (json!({ "exp": 1_800_003_601 }), "living past the hour"),
            (json!({ "exp": null }), "no expiry"),
            (json!({ "aud": null }), "no audience"),
            (json!({ "jti": null }), "no identifier"),
            (json!({ "jti": "" }), "an empty identifier"),
            (json!({ "iat": 1_800_000_031 }), "made in the future"),
            (json!({ "nbf": 1_800_000_031 }), "not yet good"),
            (json!({ "exp": "soon" }), "an expiry that is no number"),
        ] {
            assert!(!stands(&header, &wrong), "{why}");
        }
        assert!(stands(&header, &json!({ "exp": 1_800_003_600 })), "an hour");
        assert!(
            stands(&header, &json!({ "iat": 1_800_000_030 })),
            "a clock half a minute ahead"
        );
        assert!(
            stands(&header, &json!({ "nbf": 1_800_000_030 })),
            "good half a minute from now"
        );
        assert!(read_assertion(&write_of_length(MAX_ASSERTION_BYTES)).is_some());
        assert!(
            read_assertion(&write_of_length(MAX_ASSERTION_BYTES + 1)).is_none(),
            "one byte longer than an assertion is read"
        );
        for wrong in [
            json!({ "alg": "none" }),
            json!({ "alg": "HS512" }),
            json!({ "alg": "RS256", "crit": ["exp"] }),
            json!({ "alg": "RS256", "kid": 7 }),
        ] {
            assert!(!stands(&wrong, &json!({})), "{wrong}");
        }
    }

    #[test]
    fn a_request_object_is_no_assertion_typed_as_one_or_not() {
        let header = json!({ "alg": "RS256" });
        assert!(
            stands(&json!({ "alg": "RS256", "typ": "JWT" }), &json!({})),
            "a token of no particular type"
        );
        for typ in [
            "oauth-authz-req+jwt",
            "application/oauth-authz-req+jwt",
            "OAuth-Authz-Req+JWT",
        ] {
            assert!(
                !stands(&json!({ "alg": "RS256", "typ": typ }), &json!({})),
                "{typ}"
            );
        }
        for (claims, why) in [
            (json!({ "response_type": "code" }), "a response type"),
            (
                json!({ "redirect_uri": "https://app.example.org/callback" }),
                "a redirect URI",
            ),
            (
                json!({ "response_type": ["code"] }),
                "a response type of another shape",
            ),
        ] {
            assert!(!stands(&header, &claims), "{why}");
        }
    }

    #[test]
    fn an_assertion_in_another_algorithm_than_the_one_registered_does_not_stand() {
        let assertion = read(&json!({ "alg": "ES384" }), &json!({})).expect("an assertion");
        let registered = |name| AssertionAlgorithm::parse(name);

        assert!(!fits_registered_algorithm(registered("ES256"), &assertion));
        assert!(fits_registered_algorithm(registered("ES384"), &assertion));
        assert!(fits_registered_algorithm(None, &assertion));
    }

    #[test]
    fn the_key_is_the_one_named_or_the_only_one_and_never_one_kept_for_another_algorithm() {
        let jwks = json!({ "keys": [
            { "kty": "RSA", "kid": "k1", "alg": "RS256", "n": "x", "e": "AQAB" },
            { "kty": "EC", "kid": "k2", "alg": "ES256", "crv": "P-256", "x": "x", "y": "y" },
        ] });
        let chosen = |jwks: &Value, header: Value| {
            let assertion = read(&header, &json!({})).expect("an assertion");
            choose_client_key(jwks, assertion.algorithm, assertion.key_id.as_deref())
                .map(|key| key["kid"].clone())
        };

        assert_eq!(
            chosen(&jwks, json!({ "alg": "RS256", "kid": "k1" })),
            Some(json!("k1"))
        );
        assert_eq!(chosen(&jwks, json!({ "alg": "ES256", "kid": "k1" })), None);
        assert_eq!(chosen(&jwks, json!({ "alg": "PS256", "kid": "k1" })), None);
        assert_eq!(
            chosen(&jwks, json!({ "alg": "RS256" })),
            None,
            "two keys and no name"
        );
        let only = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "alg": "ES256" }] });
        assert_eq!(chosen(&only, json!({ "alg": "ES256" })), Some(Value::Null));
        assert_eq!(chosen(&only, json!({ "alg": "ES384" })), None);
    }

    #[test]
    fn a_key_set_is_registered_with_public_keys_each_written_with_its_one_algorithm() {
        let kept = |jwks: Value, registered| {
            read_key_set(&jwks, registered).map(|keys| {
                keys.into_iter()
                    .map(|(algorithm, key)| (algorithm, key["alg"].clone()))
                    .collect::<Vec<_>>()
            })
        };
        let rsa = json!({ "kty": "RSA", "n": "x", "e": "AQAB" });

        assert_eq!(
            kept(json!({ "keys": [rsa] }), None),
            Some(vec![(SignatureAlgorithm::Rs256, json!("RS256"))]),
            "an RSA key is read for one algorithm, never for both"
        );
        assert_eq!(
            kept(json!({ "keys": [rsa] }), AssertionAlgorithm::parse("PS256")),
            Some(vec![(SignatureAlgorithm::Ps256, json!("PS256"))])
        );
        assert_eq!(
            kept(
                json!({ "keys": [
                    { "kty": "EC", "crv": "P-384", "x": "x", "y": "y" },
                    { "kty": "OKP", "crv": "Ed25519", "x": "x" },
                    { "kty": "RSA", "n": "x", "e": "AQAB", "alg": "PS256" },
                ] }),
                None
            ),
            Some(vec![
                (SignatureAlgorithm::Es384, json!("ES384")),
                (SignatureAlgorithm::EdDsa, json!("EdDSA")),
                (SignatureAlgorithm::Ps256, json!("PS256")),
            ])
        );
        let eleven: Vec<Value> = (0..11)
            .map(|_| json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y" }))
            .collect();
        for (wrong, why) in [
            (json!({ "keys": [] }), "no key"),
            (json!({ "keys": eleven }), "eleven keys"),
            (
                json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "d": "d" }] }),
                "a private member",
            ),
            (
                json!({ "keys": [{ "kty": "oct", "k": "secret" }] }),
                "a secret",
            ),
            (
                json!({ "keys": [{ "kty": "RSA", "n": "x", "e": "AQAB", "alg": "HS256" }] }),
                "an algorithm of a secret",
            ),
            (
                json!({ "keys": [{ "kty": "AKP", "pub": "x", "alg": "ML-DSA-87" }] }),
                "a key of a head",
            ),
            (
                json!({ "keys": [{ "kty": "OKP", "crv": "Ed448", "x": "x" }] }),
                "a curve no algorithm reads",
            ),
            (
                json!({ "keys": [{ "kty": "RSA", "n": "x".repeat(16 * 1024), "e": "AQAB" }] }),
                "more than 16 KiB",
            ),
            (json!({ "key": [] }), "no set"),
        ] {
            assert!(read_key_set(&wrong, None).is_none(), "{why}");
        }
    }

    #[test]
    fn a_published_set_keeps_the_keys_a_verification_reads_for_the_algorithms_registered() {
        let es256 =
            json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "a", "x5c": ["c"] });
        let rsa = json!({ "kty": "RSA", "n": "n", "e": "AQAB", "kid": "b" });
        let read = |keys: &[Value], registered: &[&str]| {
            let set = json!({ "keys": keys }).to_string();
            let registered: Vec<AssertionAlgorithm> = registered
                .iter()
                .map(|name| AssertionAlgorithm::parse(name).expect("an algorithm"))
                .collect();
            read_published_key_set(set.as_bytes(), &registered)
        };
        let es256_kept =
            json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "a", "alg": "ES256" });
        for (key, why) in [
            (json!({ "use": "enc", "kid": "e" }), "a key for encryption"),
            (
                json!({ "key_ops": ["encrypt"], "kid": "e" }),
                "a key that does not verify",
            ),
            (
                json!({ "alg": "RSA-OAEP", "kid": "e" }),
                "an algorithm of encryption",
            ),
            (
                json!({ "alg": "ES384", "kid": "e" }),
                "an algorithm not registered",
            ),
        ] {
            let mut passed = rsa.clone();
            for (name, value) in key.as_object().expect("members") {
                passed[name] = value.clone();
            }
            assert_eq!(
                read(&[es256.clone(), passed], &["ES256", "RS256"]),
                Some(vec![(SignatureAlgorithm::Es256, es256_kept.clone())]),
                "{why} is passed over, and nothing but what a verification reads is kept"
            );
        }
        assert_eq!(
            read(&[es256.clone(), rsa.clone()], &["ES256", "RS256"]).map(|kept| kept.len()),
            Some(2),
            "the same key, unchanged, is kept"
        );
        // An RSA key that names none takes the RSA algorithm of the assertions first.
        let named = |registered: &[&str]| {
            read(std::slice::from_ref(&rsa), registered).map(|kept| kept[0].0)
        };
        assert_eq!(named(&["PS256", "RS256"]), Some(SignatureAlgorithm::Ps256));
        assert_eq!(named(&["ES256", "RS256"]), Some(SignatureAlgorithm::Rs256));
        assert_eq!(named(&["ES256"]), None);

        let private = json!({ "kty": "EC", "use": "enc", "d": "secret", "kid": "p" });
        let symmetric = json!({ "kty": "oct", "kid": "s", "alg": "ES256" });
        let twin = json!({ "kty": "EC", "crv": "P-256", "x": "z", "y": "z", "kid": "a" });
        let eleven: Vec<Value> = (0..11)
            .map(|at| json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": at.to_string() }))
            .collect();
        for (keys, why) in [
            (
                vec![es256.clone(), private],
                "a private key, even one passed over",
            ),
            (vec![es256.clone(), symmetric], "a symmetric key"),
            (vec![es256.clone(), twin], "two keys of one name"),
            (eleven, "eleven keys"),
            (Vec::new(), "no key"),
        ] {
            assert_eq!(read(&keys, &["ES256"]), None, "{why}");
        }
        for body in [&b"not json"[..], b"[]", br#"{"keys":{}}"#] {
            assert_eq!(read_published_key_set(body, &[]), None);
        }
        let padded = json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "a", "x5c": ["c".repeat(20_000)] });
        assert!(
            read(&[padded], &["ES256"]).is_some(),
            "measured once reduced"
        );
        let inflated = json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": "a", "n": vec![0; 8_000] });
        assert_eq!(
            read(&[inflated], &["ES256"]),
            Some(vec![(SignatureAlgorithm::Es256, es256_kept)]),
            "what its type does not read is left, whatever it holds"
        );
        for (x, why) in [
            (json!([0]), "of another shape"),
            (json!("x+/"), "not base64url"),
            (json!("x".repeat(1_025)), "longer than a key holds"),
        ] {
            let key = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": "y", "kid": "b" });
            let set = [es256.clone(), key];
            assert_eq!(read(&set, &["ES256"]), None, "a member {why}, set refused");
        }
        let unnamed = json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "kid": [0] });
        assert_eq!(
            read(&[unnamed], &["ES256"]),
            None,
            "a name that is no string"
        );
        let wide: Vec<Value> = (0..9)
            .map(|at| json!({ "kty": "EC", "crv": "P-256", "x": "x".repeat(1_000), "y": "y".repeat(1_000), "kid": at.to_string() }))
            .collect();
        assert_eq!(read(&wide, &["ES256"]), None, "past 16 KiB");
    }
}

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openssl::bn::{BigNum, BigNumContext, BigNumContextRef, BigNumRef};
use openssl::error::ErrorStack;
use saffui_core::ports::crypto::{
    CryptoFailure, GeneratedSigningKey, HeadAlgorithm, HeadSigner, KeyAlgorithm, KeyCheckLane,
    KeyMakingFailure, KeyMakingGuard, SignatureAlgorithm, SignedSet, Signer, SigningPlaces,
    SigningSet, SigningTurn, cut_signing_places,
};
use saffui_core::secret::Secret;
use saffui_core::tenancy::TenantId;
use serde_json::{Map, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::spawn_blocking;

use super::SharedProvider;
use super::heads::JoseHeadSigner;
use crate::jose::jwk::Jwk;
use crate::provider::{
    CryptoProvider, EcCurve, OpenedPrivate, OpenedPublic, PrivateKey, PublicNumbers, SignAlg,
};
use crate::thumbprint::jwk_sha256_thumbprint;

/// How many keys are made, or keys of clients checked, at once: an RSA key
/// keeps a core busy while it is found or its modulus checked.
const KEY_MAKERS: usize = 2;

/// How many sets of keys of clients that register themselves are checked
/// at once, apart from the key makers: anyone may ask for one where a realm
/// is open, and none takes a maker the realms need.
const REGISTRATION_CHECKERS: usize = 1;

/// How many sets of keys clients publish are checked at once, apart from
/// both: they are read again as they change, and hold up no key the realms
/// make nor any client that registers.
const PUBLISHED_CHECKERS: usize = 2;

/// How many sets clients that registered themselves publish are checked at
/// once, apart from all three: whoever registers may serve a new set at each
/// read, and holds up none of those an administrator made. A set of ten RSA
/// keys of 4096 bits keeps one core some 110 ms: nine sets a second at most.
const SELF_REGISTERED_CHECKERS: usize = 1;

/// The lengths of an RSA modulus read, in bits, the zeros in front aside.
const RSA_MODULUS_BITS: RangeInclusive<usize> = 2048..=4096;

/// The keys and signatures of the provider, behind the signing port of the
/// core: a private key as the DER the provider writes, a public one as a JWK.
pub struct JoseSigner {
    heads: Option<JoseHeadSigner>,
    provider: SharedProvider,
    makers: Arc<Semaphore>,
    registration_checkers: Arc<Semaphore>,
    published_checkers: Arc<Semaphore>,
    self_registered_checkers: Arc<Semaphore>,
    /// The places of the sets of tokens signed at once, away from the threads
    /// that serve requests: an RSA signature keeps a core a millisecond or
    /// more. And those of each tenant it signed for, as many as its share.
    signers: Arc<Semaphore>,
    tenants: Mutex<HashMap<TenantId, Arc<Semaphore>>>,
    share: usize,
}

/// Takes a place of `places` now or not at all: a request never waits
/// behind the keys of other tenants.
fn take_place(places: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, KeyMakingFailure> {
    match Arc::clone(places).try_acquire_owned() {
        Ok(place) => Ok(place),
        Err(TryAcquireError::NoPermits) => Err(KeyMakingFailure::Busy),
        Err(TryAcquireError::Closed) => Err(KeyMakingFailure::Failed),
    }
}

impl JoseSigner {
    /// A signer of the fewest places to sign sets of tokens a node is cut:
    /// for what signs little.
    #[must_use]
    pub fn new(provider: SharedProvider) -> Self {
        Self::signing_on(provider, cut_signing_places(0, 0))
    }

    /// A signer of the places to sign sets of tokens a node was cut.
    #[must_use]
    pub fn signing_on(provider: SharedProvider, places: SigningPlaces) -> Self {
        let makers = Arc::new(Semaphore::new(KEY_MAKERS));
        Self {
            heads: JoseHeadSigner::probe(&provider, &makers),
            provider,
            makers,
            registration_checkers: Arc::new(Semaphore::new(REGISTRATION_CHECKERS)),
            published_checkers: Arc::new(Semaphore::new(PUBLISHED_CHECKERS)),
            self_registered_checkers: Arc::new(Semaphore::new(SELF_REGISTERED_CHECKERS)),
            signers: Arc::new(Semaphore::new(places.node)),
            tenants: Mutex::default(),
            share: places.tenant,
        }
    }

    /// The places of `tenant`, made the first time it signs.
    fn find_share(&self, tenant: TenantId) -> Arc<Semaphore> {
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let share = tenants
            .entry(tenant)
            .or_insert_with(|| Arc::new(Semaphore::new(self.share)));
        Arc::clone(share)
    }

    /// A place of the share of the tenant of `turn`, then one of the node:
    /// taken at once when its deadline has come, or waited for until it, a
    /// place given back going to the first that waits for it.
    async fn take_places(
        &self,
        turn: SigningTurn,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), KeyMakingFailure> {
        let share = self.find_share(turn.tenant);
        if turn.deadline <= std::time::Instant::now() {
            let share = take_place(&share).map_err(|failure| match failure {
                KeyMakingFailure::Busy => KeyMakingFailure::TenantBusy,
                other => other,
            })?;
            return Ok((share, take_place(&self.signers)?));
        }
        let deadline = tokio::time::Instant::from_std(turn.deadline);
        let share = tokio::time::timeout_at(deadline, share.acquire_owned()).await;
        let share = share.map_err(|_| KeyMakingFailure::TenantBusy)?;
        let share = share.map_err(|_| KeyMakingFailure::Failed)?;
        let place = Arc::clone(&self.signers).acquire_owned();
        let place = tokio::time::timeout_at(deadline, place).await;
        let place = place.map_err(|_| KeyMakingFailure::Busy)?;
        let place = place.map_err(|_| KeyMakingFailure::Failed)?;
        Ok((share, place))
    }

    fn take_maker(&self) -> Result<OwnedSemaphorePermit, KeyMakingFailure> {
        take_place(&self.makers)
    }
}

/// Whether this build signs tokens in `algorithm`: a `fips-strict` one has
/// no Ed25519.
pub(super) fn admits(algorithm: SignatureAlgorithm) -> bool {
    match algorithm {
        SignatureAlgorithm::EdDsa => !cfg!(feature = "fips-strict"),
        SignatureAlgorithm::Es256
        | SignatureAlgorithm::Es384
        | SignatureAlgorithm::Rs256
        | SignatureAlgorithm::Ps256 => true,
    }
}

/// The algorithm of the provider that `algorithm` names.
pub(super) fn find_provider_algorithm(algorithm: impl Into<KeyAlgorithm>) -> SignAlg {
    match algorithm.into() {
        KeyAlgorithm::Token(SignatureAlgorithm::Es256) => SignAlg::Es256,
        KeyAlgorithm::Token(SignatureAlgorithm::Es384) => SignAlg::Es384,
        KeyAlgorithm::Token(SignatureAlgorithm::Rs256) => SignAlg::Rs256,
        KeyAlgorithm::Token(SignatureAlgorithm::Ps256) => SignAlg::Ps256,
        KeyAlgorithm::Token(SignatureAlgorithm::EdDsa) => SignAlg::EdDsa,
        KeyAlgorithm::Head(HeadAlgorithm::MlDsa87) => SignAlg::MlDsa87,
    }
}

/// Writes the numbers of a public key as a JWK (RFC 7518, 6; RFC 8037, 2; RFC
/// 9964, 3). That of a PS256 key is one of an RSA key: its `alg` says which.
fn write_public_jwk(numbers: &PublicNumbers<'_>) -> Result<Jwk, CryptoFailure> {
    let encode = |number: &[u8]| URL_SAFE_NO_PAD.encode(number);
    let (kty, members) = match numbers {
        PublicNumbers::Rsa { n, e } => ("RSA", vec![("n", encode(n)), ("e", encode(e))]),
        PublicNumbers::Ec { curve, x, y } => {
            let crv = ("crv", curve.name().to_owned());
            ("EC", vec![crv, ("x", encode(x)), ("y", encode(y))])
        }
        PublicNumbers::Ed25519 { x } => {
            let crv = ("crv", "Ed25519".to_owned());
            ("OKP", vec![crv, ("x", encode(x))])
        }
        PublicNumbers::MlDsa { public } => ("AKP", vec![("pub", encode(public))]),
    };
    let mut jwk = Jwk::new(kty);
    for (name, value) in members {
        jwk.set_parameter(name, Some(Value::String(value)))
            .map_err(|_| CryptoFailure)?;
    }
    Ok(jwk)
}

fn make_key<A: Copy + Into<KeyAlgorithm>>(
    provider: &dyn CryptoProvider,
    algorithm: A,
) -> Result<GeneratedSigningKey<A>, CryptoFailure> {
    let (private_key, numbers) = provider
        .signer()
        .generate(find_provider_algorithm(algorithm))
        .map_err(|_| CryptoFailure)?;
    let mut public = write_public_jwk(&numbers)?;
    // The identifier is the thumbprint of the key alone (RFC 7638), which
    // covers the algorithm of one of ML-DSA (RFC 9964, 6), and no other.
    public.set_algorithm(algorithm.into().name());
    let key_id = jwk_sha256_thumbprint(provider, &public).map_err(|_| CryptoFailure)?;
    public.set_key_id(&key_id);
    public.set_key_use("sig");
    Ok(GeneratedSigningKey {
        algorithm,
        key_id,
        private_key: Secret::new(private_key.der().to_vec()),
        public_jwk: Value::Object(public.into()),
    })
}

/// Makes a key on a blocking thread, under a place of `makers`.
pub(super) async fn make_key_apart<A: Copy + Into<KeyAlgorithm> + Send + 'static>(
    provider: &SharedProvider,
    makers: &Arc<Semaphore>,
    algorithm: A,
    guard: KeyMakingGuard,
) -> Result<GeneratedSigningKey<A>, KeyMakingFailure> {
    let (provider, maker) = (Arc::clone(provider), take_place(makers)?);
    // The permit and the guard go with the work: a caller that gives up
    // frees neither a maker nor its share while it works.
    spawn_blocking(move || {
        // The share first, then its maker: one asked meanwhile is at worst refused as busy.
        let _held = (guard, maker);
        make_key(provider.as_ref(), algorithm)
    })
    .await
    .map_err(|_| KeyMakingFailure::Failed)?
    .map_err(|_| KeyMakingFailure::Failed)
}

/// Reads a private key of a realm, to sign in `algorithm` as many times as asked.
fn read_private_key(
    provider: &dyn CryptoProvider,
    algorithm: SignatureAlgorithm,
    private_key: &Secret,
) -> Result<Box<dyn OpenedPrivate>, CryptoFailure> {
    if !admits(algorithm) {
        return Err(CryptoFailure);
    }
    let private_key = PrivateKey::from_der(private_key.expose());
    provider
        .signer()
        .open_private(find_provider_algorithm(algorithm), &private_key)
        .map_err(|_| CryptoFailure)
}

/// The length in bits of a big-endian number, the zeros in front aside.
fn count_bits(number: &[u8]) -> usize {
    let mut digits = number.iter().skip_while(|byte| **byte == 0);
    digits.next().map_or(0, |top| {
        (u8::BITS - top.leading_zeros()) as usize + 8 * digits.count()
    })
}

/// Whether an RSA key is one a signer makes: the exponent 65537 and a
/// modulus of [`RSA_MODULUS_BITS`]. A key built to make the verifier work,
/// with a huge exponent or modulus, is refused before any arithmetic.
fn is_ordinary_rsa_key(members: &Map<String, Value>) -> bool {
    let modulus_fits = members
        .get("n")
        .and_then(Value::as_str)
        .is_some_and(|written| {
            // Measured before it is decoded, which bounds the work of the
            // decoding: four characters carry three bytes.
            written.len() <= (RSA_MODULUS_BITS.end() / 8).div_ceil(3) * 4
                && URL_SAFE_NO_PAD
                    .decode(written)
                    .is_ok_and(|modulus| RSA_MODULUS_BITS.contains(&count_bits(&modulus)))
        });
    members.get("e").and_then(Value::as_str) == Some("AQAB") && modulus_fits
}

/// Whether a key says nothing against verifying a signature in `named`: its
/// `use`, its `key_ops` and its `alg` (RFC 7517, 4.2 to 4.4), each if it is there.
pub(super) fn is_meant_to_verify(named: &str, key: &Jwk) -> bool {
    key.key_use().is_none_or(|usage| usage == "sig")
        && key.is_for_key_operation("verify")
        && key.algorithm().is_none_or(|algorithm| algorithm == named)
}

/// The numbers of a public key for `algorithm`. A key of another type, or
/// another curve, has none: the algorithm is never taken from the key.
fn read_public_numbers(
    algorithm: SignatureAlgorithm,
    key: &Jwk,
) -> Result<PublicNumbers<'static>, CryptoFailure> {
    let read = |name: &str| -> Result<Cow<'static, [u8]>, CryptoFailure> {
        let written = key.parameter(name).and_then(Value::as_str);
        let decoded = written.and_then(|written| URL_SAFE_NO_PAD.decode(written).ok());
        decoded.map(Cow::Owned).ok_or(CryptoFailure)
    };
    let read_point = |curve: EcCurve| {
        if key.curve() != Some(curve.name()) {
            return Err(CryptoFailure);
        }
        let (x, y) = (read("x")?, read("y")?);
        // Each takes the length of the curve, zeros in front (RFC 7518, 6.2.1.2).
        if x.len() != curve.coordinate_len() || y.len() != curve.coordinate_len() {
            return Err(CryptoFailure);
        }
        Ok(PublicNumbers::Ec { curve, x, y })
    };
    if key.key_type() != find_provider_algorithm(algorithm).key_type() {
        return Err(CryptoFailure);
    }
    match algorithm {
        SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256 => {
            let (n, e) = (read("n")?, read("e")?);
            Ok(PublicNumbers::Rsa { n, e })
        }
        SignatureAlgorithm::Es256 => read_point(EcCurve::P256),
        SignatureAlgorithm::Es384 => read_point(EcCurve::P384),
        SignatureAlgorithm::EdDsa => Ok(PublicNumbers::Ed25519 { x: read("x")? }),
    }
}

/// The encodings of the points of Ed25519 of small order, the sign of `x`
/// aside: a key of one of them verifies a signature made without any
/// private half, whatever the message.
const SMALL_ORDER_ED25519: [[u8; 32]; 7] = [
    // 0, of order 4.
    [0; 32],
    // 1, the neutral point.
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // Two points of order 8.
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // p - 1, of order 2, then p and p + 1, which encode 0 and 1 again.
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Whether a key of `EdDSA` is one a signer makes: on Ed25519, which alone
/// this product signs and reads (`EdDSA` names Ed448 too), and not a point of
/// small order.
fn is_ordinary_ed25519_key(members: &Map<String, Value>) -> bool {
    let on_ed25519 = members.get("crv").and_then(Value::as_str) == Some("Ed25519");
    let point = members
        .get("x")
        .and_then(Value::as_str)
        .filter(|written| written.len() == 43)
        .and_then(|written| URL_SAFE_NO_PAD.decode(written).ok())
        .and_then(|decoded| <[u8; 32]>::try_from(decoded).ok());
    on_ed25519
        && point.is_some_and(|mut point| {
            point[31] &= 0x7f;
            !SMALL_ORDER_ED25519.contains(&point)
        })
}

/// The bound below which a prime factor of a modulus is looked for.
const SMALL_FACTOR_BOUND: u32 = 1 << 16;

/// The product of the primes below [`SMALL_FACTOR_BOUND`], some 94 000 bits.
static SMALL_PRIMES: OnceLock<BigNum> = OnceLock::new();

/// Multiplies the primes below [`SMALL_FACTOR_BOUND`], once for the process.
fn multiply_small_primes() -> Result<&'static BigNum, ErrorStack> {
    if let Some(product) = SMALL_PRIMES.get() {
        return Ok(product);
    }
    let mut product = BigNum::from_u32(1)?;
    for candidate in 2..SMALL_FACTOR_BOUND {
        if (2..candidate)
            .take_while(|divisor| divisor * divisor <= candidate)
            .all(|divisor| candidate % divisor != 0)
        {
            product.mul_word(candidate)?;
        }
    }
    Ok(SMALL_PRIMES.get_or_init(|| product))
}

/// The integer square root of `number`, by Newton's iteration from above,
/// which falls to the root in a dozen steps for 4096 bits.
fn find_square_root(
    number: &BigNumRef,
    context: &mut BigNumContextRef,
) -> Result<BigNum, ErrorStack> {
    let mut root = BigNum::new()?;
    if number.num_bits() == 0 {
        return Ok(root);
    }
    // Two to the half of its length, rounded up, is above the root.
    root.set_bit((number.num_bits() + 1) / 2)?;
    loop {
        let mut quotient = BigNum::new()?;
        quotient.checked_div(number, &root, context)?;
        let mut sum = BigNum::new()?;
        sum.checked_add(&root, &quotient)?;
        let mut next = BigNum::new()?;
        next.rshift1(&sum)?;
        if next >= root {
            return Ok(root);
        }
        root = next;
    }
}

fn is_square(number: &BigNumRef, context: &mut BigNumContextRef) -> Result<bool, ErrorStack> {
    let root = find_square_root(number, context)?;
    let mut square = BigNum::new()?;
    square.sqr(&root, context)?;
    Ok(square == *number)
}

/// Whether an RSA modulus withstands four cheap ways to factor it, each of
/// which would give anyone its private exponent: it has no prime factor
/// below 2^16, it is not a square, it is not split by one step of Fermat's
/// method (two primes too close), and it fails Fermat's test in base 2
/// (a prime passes it, a product of two primes almost never does). A few
/// exponentiations at most, whatever the key.
fn check_modulus_against_cheap_factoring(written: &str) -> bool {
    let checked = || -> Result<bool, ErrorStack> {
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(written) else {
            return Ok(false);
        };
        let modulus = BigNum::from_slice(&bytes)?;
        let mut context = BigNumContext::new()?;
        let one = BigNum::from_u32(1)?;
        // Reduced first: a gcd takes the time of its longer operand.
        let mut reduced = BigNum::new()?;
        reduced.nnmod(multiply_small_primes()?, &modulus, &mut context)?;
        let mut common = BigNum::new()?;
        common.gcd(&modulus, &reduced, &mut context)?;
        if common != one {
            return Ok(false);
        }
        let mut above = find_square_root(&modulus, &mut context)?;
        let mut square = BigNum::new()?;
        square.sqr(&above, &mut context)?;
        if square == modulus {
            return Ok(false);
        }
        // One step of Fermat's method: with a the root rounded up, a² - n a
        // square b² splits n into (a - b)(a + b).
        above.add_word(1)?;
        square.sqr(&above, &mut context)?;
        let mut gap = BigNum::new()?;
        gap.checked_sub(&square, &modulus)?;
        if is_square(&gap, &mut context)? {
            return Ok(false);
        }
        let (two, mut exponent) = (BigNum::from_u32(2)?, modulus.to_owned()?);
        exponent.sub_word(1)?;
        let mut witness = BigNum::new()?;
        witness.mod_exp(&two, &exponent, &modulus, &mut context)?;
        Ok(witness != one)
    };
    checked().unwrap_or(false)
}

/// Reads a public key for `algorithm`, as every verification reads it. An
/// RSA key that is not ordinary, a key of `EdDSA` that is not, and a key meant
/// for anything else than verifying are refused before the library reads them.
fn read_public_key(
    provider: &dyn CryptoProvider,
    algorithm: SignatureAlgorithm,
    public_jwk: &Value,
) -> Result<Box<dyn OpenedPublic>, CryptoFailure> {
    if !admits(algorithm) {
        return Err(CryptoFailure);
    }
    let members = public_jwk.as_object().ok_or(CryptoFailure)?;
    let fits = match algorithm {
        SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256 => is_ordinary_rsa_key(members),
        SignatureAlgorithm::EdDsa => is_ordinary_ed25519_key(members),
        SignatureAlgorithm::Es256 | SignatureAlgorithm::Es384 => true,
    };
    if !fits {
        return Err(CryptoFailure);
    }
    let key = Jwk::from_map(members.clone()).map_err(|_| CryptoFailure)?;
    if !is_meant_to_verify(algorithm.name(), &key) {
        return Err(CryptoFailure);
    }
    let numbers = read_public_numbers(algorithm, &key)?;
    provider
        .signer()
        .open_public(find_provider_algorithm(algorithm), &numbers)
        .map_err(|_| CryptoFailure)
}

/// Whether a key of a client is read as a verification reads it and, for
/// RSA, withstands cheap factoring: tried only once it is known ordinary.
fn reads_client_key(
    provider: &dyn CryptoProvider,
    algorithm: SignatureAlgorithm,
    public_jwk: &Value,
) -> bool {
    if read_public_key(provider, algorithm, public_jwk).is_err() {
        return false;
    }
    match algorithm {
        SignatureAlgorithm::Rs256 | SignatureAlgorithm::Ps256 => public_jwk
            .get("n")
            .and_then(Value::as_str)
            .is_some_and(check_modulus_against_cheap_factoring),
        SignatureAlgorithm::Es256 | SignatureAlgorithm::Es384 | SignatureAlgorithm::EdDsa => true,
    }
}

#[async_trait]
impl Signer for JoseSigner {
    fn signs_in(&self, algorithm: SignatureAlgorithm) -> bool {
        admits(algorithm)
    }

    fn heads(&self) -> Option<&dyn HeadSigner> {
        self.heads.as_ref().map(|heads| heads as &dyn HeadSigner)
    }

    async fn generate_key(
        &self,
        algorithm: SignatureAlgorithm,
        guard: KeyMakingGuard,
    ) -> Result<GeneratedSigningKey, KeyMakingFailure> {
        if !admits(algorithm) {
            return Err(KeyMakingFailure::Failed);
        }
        make_key_apart(&self.provider, &self.makers, algorithm, guard).await
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        private_key: &Secret,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoFailure> {
        read_private_key(self.provider.as_ref(), algorithm, private_key)?
            .sign(message)
            .map_err(|_| CryptoFailure)
    }

    async fn sign_all(
        &self,
        sets: Vec<SigningSet<'_>>,
        turn: SigningTurn,
    ) -> Result<Vec<SignedSet>, KeyMakingFailure> {
        let places = self.take_places(turn).await?;
        let owned: Vec<(SignatureAlgorithm, Secret, Vec<Vec<u8>>)> = sets
            .into_iter()
            .map(|set| {
                let private_key = Secret::new(set.private_key.expose().to_vec());
                (set.algorithm, private_key, set.messages)
            })
            .collect();
        let provider = Arc::clone(&self.provider);
        spawn_blocking(move || {
            let _held = places;
            let signed = owned.iter().map(|(algorithm, private_key, messages)| {
                let read = read_private_key(provider.as_ref(), *algorithm, private_key)?;
                let signatures = messages.iter().map(|message| read.sign(message));
                signatures
                    .collect::<Result<_, _>>()
                    .map_err(|_| CryptoFailure)
            });
            signed.collect()
        })
        .await
        .map_err(|_| KeyMakingFailure::Failed)
    }

    async fn check_client_keys(
        &self,
        keys: Vec<(SignatureAlgorithm, Value)>,
        lane: KeyCheckLane,
        guard: KeyMakingGuard,
    ) -> Result<bool, KeyMakingFailure> {
        let place = match lane {
            KeyCheckLane::KeyMakers => self.take_maker()?,
            KeyCheckLane::Registration => take_place(&self.registration_checkers)?,
            KeyCheckLane::Published => take_place(&self.published_checkers)?,
            KeyCheckLane::SelfRegistered => take_place(&self.self_registered_checkers)?,
        };
        let provider = Arc::clone(&self.provider);
        spawn_blocking(move || {
            let _held = (guard, place);
            keys.iter()
                .all(|(algorithm, key)| reads_client_key(provider.as_ref(), *algorithm, key))
        })
        .await
        .map_err(|_| KeyMakingFailure::Failed)
    }

    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        public_jwk: &Value,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoFailure> {
        // A key that cannot be read is a failure, as is a library that cannot
        // tell. A signature that does not verify, whatever its shape, is an answer.
        read_public_key(self.provider.as_ref(), algorithm, public_jwk)?
            .verify(message, signature)
            .map_err(|_| CryptoFailure)
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::task::{Context, Waker};
    use std::time::{Duration, Instant};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use openssl::bn::{BigNum, BigNumContext, BigNumRef};

    use saffui_core::ports::crypto::{
        CryptoFailure, HeadAlgorithm, KeyCheckLane, KeyMakingFailure, SignatureAlgorithm, Signer,
        SigningPlaces, SigningSet, SigningTurn,
    };
    use saffui_core::secret::Secret;
    use saffui_core::tenancy::TenantId;
    use serde_json::{Value, json};

    use tokio::sync::Semaphore;

    use super::{
        JoseSigner, KEY_MAKERS, PUBLISHED_CHECKERS, REGISTRATION_CHECKERS, SELF_REGISTERED_CHECKERS,
    };
    use crate::adapters::{SharedProvider, open_provider};
    use crate::provider::{
        AeadProvider, CbcProvider, CryptoError, CryptoProvider, DigestProvider, HashAlg,
        HmacProvider, KdfProvider, KeyStoreProvider, KeyTransportProvider, LegacyDigestProvider,
        OpenedPrivate, OpenedPublic, OwnedPublicNumbers, PasswordProvider, PrivateKey,
        PublicNumbers, RandProvider, Result as Answer, SignAlg, SignerProvider, XofAlg,
    };

    const ES256: SignatureAlgorithm = SignatureAlgorithm::Es256;
    const MESSAGE: &[u8] = b"header.payload";

    fn open_signer() -> JoseSigner {
        JoseSigner::new(open_provider().expect("a provider"))
    }

    /// The algorithms of the catalog this build signs in.
    fn list_served() -> Vec<SignatureAlgorithm> {
        SignatureAlgorithm::ALL
            .into_iter()
            .filter(|algorithm| {
                cfg!(not(feature = "fips-strict")) || *algorithm != SignatureAlgorithm::EdDsa
            })
            .collect()
    }

    /// An RSA public key of `modulus` and `exponent`, written as bytes.
    fn write_rsa_key(modulus: &[u8], exponent: &[u8]) -> Value {
        json!({
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(modulus),
            "e": URL_SAFE_NO_PAD.encode(exponent),
        })
    }

    /// The members a published key holds, sorted, by its type: none of them
    /// is one a private key carries.
    fn list_members(public_jwk: &Value) -> (String, Vec<String>) {
        let mut names: Vec<String> = public_jwk
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        names.sort_unstable();
        (public_jwk["kty"].as_str().expect("a kty").to_owned(), names)
    }

    fn expect_members(kty: &str) -> Vec<String> {
        let names: &[&str] = match kty {
            "RSA" => &["alg", "e", "kid", "kty", "n", "use"],
            "EC" => &["alg", "crv", "kid", "kty", "use", "x", "y"],
            "OKP" => &["alg", "crv", "kid", "kty", "use", "x"],
            other => panic!("no key of type {other} is made"),
        };
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A modulus of `bytes` bytes, its highest bit set.
    fn make_modulus(bytes: usize) -> Vec<u8> {
        let mut modulus = vec![0_u8; bytes];
        modulus[0] = 0x80;
        modulus[bytes - 1] = 1;
        modulus
    }

    /// Whether `key` is kept as a key of a client, for `algorithm`.
    async fn check_key(signer: &JoseSigner, algorithm: SignatureAlgorithm, key: &Value) -> bool {
        signer
            .check_client_keys(
                vec![(algorithm, key.clone())],
                KeyCheckLane::KeyMakers,
                Box::new(()),
            )
            .await
            .expect("a check")
    }

    /// A prime of `bits` bits, drawn as a signer draws one.
    fn draw_prime(bits: i32) -> BigNum {
        let mut prime = BigNum::new().expect("a number");
        prime
            .generate_prime(bits, false, None, None)
            .expect("a prime");
        prime
    }

    fn multiply(left: &BigNumRef, right: &BigNumRef) -> BigNum {
        let mut product = BigNum::new().expect("a number");
        let mut context = BigNumContext::new().expect("a context");
        product
            .checked_mul(left, right, &mut context)
            .expect("a product");
        product
    }

    /// The first number after `prime` that Fermat's test in base 2 takes
    /// for a prime: past 2048 bits, the next prime.
    fn find_next_prime(prime: &BigNumRef) -> BigNum {
        let mut context = BigNumContext::new().expect("a context");
        let (one, two) = (
            BigNum::from_u32(1).expect("one"),
            BigNum::from_u32(2).expect("two"),
        );
        let mut candidate = prime.to_owned().expect("a copy");
        loop {
            candidate.add_word(2).expect("the next odd number");
            let mut exponent = candidate.to_owned().expect("a copy");
            exponent.sub_word(1).expect("one less");
            let mut witness = BigNum::new().expect("a number");
            witness
                .mod_exp(&two, &exponent, &candidate, &mut context)
                .expect("a power");
            if witness == one {
                return candidate;
            }
        }
    }

    #[tokio::test]
    async fn a_generated_key_publishes_no_private_member_and_is_named_by_its_thumbprint() {
        let signer = open_signer();

        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let other = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("another key");

        let members = key.public_jwk.as_object().expect("an object");
        let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
        assert_eq!(key.public_jwk["kty"], "EC");
        assert_eq!(key.public_jwk["crv"], "P-256");
        assert_eq!(key.public_jwk["alg"], "ES256");
        assert_eq!(key.public_jwk["use"], "sig");
        assert_eq!(key.public_jwk["kid"], key.key_id.as_str());
        assert_eq!(key.key_id.len(), 43, "32 bytes in base64url");
        assert_ne!(key.key_id, other.key_id);
    }

    #[tokio::test]
    async fn a_signature_is_64_raw_bytes_and_verifies_under_its_key_only() {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let other = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("another key");

        let signature = signer
            .sign(ES256, &key.private_key, MESSAGE)
            .expect("a signature");

        assert_eq!(signature.len(), 64, "r and s, as a JWS carries them");
        assert_eq!(
            signer.verify(ES256, &key.public_jwk, MESSAGE, &signature),
            Ok(true)
        );
        assert_eq!(
            signer.verify(ES256, &other.public_jwk, MESSAGE, &signature),
            Ok(false)
        );
        assert_eq!(
            signer.verify(ES256, &key.public_jwk, b"header.payloae", &signature),
            Ok(false)
        );
    }

    #[tokio::test]
    async fn an_altered_a_truncated_or_an_empty_signature_does_not_verify() {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let signature = signer
            .sign(ES256, &key.private_key, MESSAGE)
            .expect("a signature");
        let mut altered = signature.clone();
        altered[10] ^= 1;

        for forged in [&altered[..], &signature[..63], &[][..], &[0_u8; 64][..]] {
            assert_eq!(
                signer.verify(ES256, &key.public_jwk, MESSAGE, forged),
                Ok(false),
                "{} bytes",
                forged.len()
            );
        }
    }

    #[tokio::test]
    async fn a_key_that_is_not_one_fails_instead_of_answering() {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let signature = signer
            .sign(ES256, &key.private_key, MESSAGE)
            .expect("a signature");

        for not_a_key in [
            json!("text"),
            json!({ "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA" }),
            json!({ "kty": "RSA", "n": "AQAB", "e": "AQAB" }),
        ] {
            assert!(
                signer
                    .verify(ES256, &not_a_key, MESSAGE, &signature)
                    .is_err(),
                "{not_a_key}"
            );
        }
        assert!(
            signer
                .sign(ES256, &Secret::new(vec![1, 2, 3]), MESSAGE)
                .is_err()
        );
    }

    /// Whether a key of each algorithm served is read once its member `name`
    /// says what a case says: to verify, and as a key of a client.
    async fn assert_read_as_told(name: &str, cases: &[(Value, bool)]) {
        let signer = open_signer();
        for algorithm in list_served() {
            let key = signer
                .generate_key(algorithm, Box::new(()))
                .await
                .expect("a key");
            let signature = signer
                .sign(algorithm, &key.private_key, MESSAGE)
                .expect("a signature");
            for (told, reads) in cases {
                let mut written = key.public_jwk.clone();
                written[name] = told.clone();
                let answered = signer.verify(algorithm, &written, MESSAGE, &signature);
                let expected = if *reads { Ok(true) } else { Err(CryptoFailure) };
                assert_eq!(answered, expected, "{algorithm:?}, {name}: {told}");
                let kept = check_key(&signer, algorithm, &written).await;
                assert_eq!(kept, *reads, "{algorithm:?} of a client, {name}: {told}");
            }
        }
    }

    #[tokio::test]
    async fn a_key_published_for_another_use_than_signatures_is_refused() {
        let cases = [
            (json!("sig"), true),
            (json!("enc"), false),
            (json!("SIG"), false),
            (json!(""), false),
            (Value::Null, false),
        ];
        assert_read_as_told("use", &cases).await;
    }

    #[tokio::test]
    async fn a_key_whose_operations_leave_verifying_out_is_refused() {
        let cases = [
            (json!(["verify"]), true),
            (json!(["sign", "verify"]), true),
            (json!(["sign"]), false),
            (json!(["decrypt", "unwrapKey"]), false),
            (json!([]), false),
            (json!("verify"), false),
        ];
        assert_read_as_told("key_ops", &cases).await;
    }

    #[tokio::test]
    async fn a_key_that_names_another_algorithm_or_another_type_is_refused() {
        let others = [json!("HS256"), json!("none"), json!(""), Value::Null];
        assert_read_as_told("alg", &others.clone().map(|told| (told, false))).await;
        assert_read_as_told("kty", &others.map(|told| (told, false))).await;
    }

    #[tokio::test]
    async fn a_point_off_its_curve_not_whole_or_misnamed_is_refused() {
        let signer = open_signer();
        for algorithm in [ES256, SignatureAlgorithm::Es384] {
            let key = signer
                .generate_key(algorithm, Box::new(()))
                .await
                .expect("a key");
            let read = |name: &str| {
                let written = key.public_jwk[name].as_str().expect("a coordinate");
                URL_SAFE_NO_PAD.decode(written).expect("base64url")
            };
            let mut moved = read("y");
            moved[7] ^= 1;
            let zeros = vec![0; moved.len()];
            for (name, coordinate, why) in [
                ("y", moved, "a point off the curve"),
                ("x", zeros, "another x"),
                ("x", read("x")[1..].to_vec(), "a byte short"),
                ("y", [read("y"), vec![0]].concat(), "a byte long"),
                ("y", Vec::new(), "no y"),
            ] {
                let mut written = key.public_jwk.clone();
                written[name] = json!(URL_SAFE_NO_PAD.encode(coordinate));
                let answered = signer.verify(algorithm, &written, MESSAGE, &[1; 96]);
                assert_eq!(answered, Err(CryptoFailure), "{algorithm:?}: {why}");
            }
            // The point is on the curve of the algorithm: only its name is not.
            for crv in [json!("P-521"), json!("p-256"), Value::Null] {
                let mut written = key.public_jwk.clone();
                written["crv"] = crv.clone();
                let answered = signer.verify(algorithm, &written, MESSAGE, &[1; 96]);
                assert_eq!(answered, Err(CryptoFailure), "{algorithm:?}, crv: {crv}");
            }
        }
    }

    /// Judged before a provider, which reads any number here.
    #[tokio::test]
    async fn a_point_cut_elsewhere_than_between_its_coordinates_is_refused() {
        let provider = CountingProvider::new(&Arc::default(), &Arc::default());
        let signer = JoseSigner::new(Arc::new(provider));
        for algorithm in [ES256, SignatureAlgorithm::Es384] {
            let key = signer.generate_key(algorithm, Box::new(())).await;
            let mut written = key.expect("a key").public_jwk;
            let point = [&written["x"], &written["y"]].map(|coordinate| {
                let coordinate = coordinate.as_str().expect("a coordinate");
                URL_SAFE_NO_PAD.decode(coordinate).expect("base64url")
            });
            let half = point[0].len();
            let point = point.concat();
            for (cut, reads) in [(half, true), (half - 1, false), (half + 1, false)] {
                let (x, y) = point.split_at(cut);
                written["x"] = json!(URL_SAFE_NO_PAD.encode(x));
                written["y"] = json!(URL_SAFE_NO_PAD.encode(y));
                let kept = check_key(&signer, algorithm, &written).await;
                assert_eq!(kept, reads, "{algorithm:?}, x of {cut} bytes");
            }
        }
    }

    #[tokio::test]
    async fn every_algorithm_served_generates_signs_and_verifies_under_its_own_key_only() {
        let signer = open_signer();
        for algorithm in list_served() {
            let key = signer
                .generate_key(algorithm, Box::new(()))
                .await
                .expect("a key");
            let other = signer
                .generate_key(algorithm, Box::new(()))
                .await
                .expect("another key");

            let signature = signer
                .sign(algorithm, &key.private_key, MESSAGE)
                .expect("a signature");

            assert_eq!(key.public_jwk["alg"], algorithm.name());
            assert_eq!(key.public_jwk["kid"], key.key_id.as_str());
            let (kty, members) = list_members(&key.public_jwk);
            assert_eq!(members, expect_members(&kty), "{algorithm:?}");
            assert_eq!(
                signer.verify(algorithm, &key.public_jwk, MESSAGE, &signature),
                Ok(true),
                "{algorithm:?}"
            );
            assert_eq!(
                signer.verify(algorithm, &other.public_jwk, MESSAGE, &signature),
                Ok(false),
                "{algorithm:?}"
            );
        }
    }

    /// Many messages under one key, away from the threads that serve: each
    /// signature in the order of its message, each verifying its own.
    #[tokio::test]
    async fn every_algorithm_served_signs_many_messages_at_once_each_in_its_place() {
        let signer = open_signer();
        let messages: Vec<Vec<u8>> = (0..3)
            .map(|at| format!("header.{at}").into_bytes())
            .collect();
        for algorithm in list_served() {
            let key = signer
                .generate_key(algorithm, Box::new(()))
                .await
                .expect("a key");

            let answered = signer
                .sign_all(
                    set_of(algorithm, &key.private_key, messages.clone()),
                    turn_of(1, 200),
                )
                .await;
            let signatures = answered.expect("the places").remove(0);
            let signatures = signatures.expect("the signatures");

            assert_eq!(signatures.len(), messages.len(), "{algorithm:?}");
            for (at, signature) in signatures.iter().enumerate() {
                for (other, message) in messages.iter().enumerate() {
                    let verified = signer.verify(algorithm, &key.public_jwk, message, signature);
                    assert_eq!(
                        verified,
                        Ok(at == other),
                        "{algorithm:?}: {at} over {other}"
                    );
                }
            }
        }
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let mut sets = set_of(
            SignatureAlgorithm::Rs256,
            &key.private_key,
            messages.clone(),
        );
        sets.extend(set_of(ES256, &key.private_key, messages));
        let answered = signer.sign_all(sets, turn_of(1, 200)).await;
        let answered = answered.expect("the places");
        assert_eq!(
            answered[0],
            Err(CryptoFailure),
            "a key of another algorithm"
        );
        assert!(answered[1].is_ok(), "costs its set alone");
    }

    /// One set of `messages` signed under `private_key` in `algorithm`.
    fn set_of(
        algorithm: SignatureAlgorithm,
        private_key: &Secret,
        messages: Vec<Vec<u8>>,
    ) -> Vec<SigningSet<'_>> {
        vec![SigningSet {
            algorithm,
            private_key,
            messages,
        }]
    }

    /// A turn of `tenant` that waits `millis` from now for its places.
    fn turn_of(tenant: u128, millis: u64) -> SigningTurn {
        SigningTurn {
            tenant: TenantId::from_uuid(uuid::Uuid::from_u128(tenant)),
            deadline: Instant::now() + Duration::from_millis(millis),
        }
    }

    /// A set waits for a place of the node as long as its patience, and no
    /// longer: refused past it, signed once one is given back within it.
    #[tokio::test]
    async fn a_set_of_tokens_waits_for_a_place_within_its_patience_and_no_longer() {
        let provider = open_provider().expect("a provider");
        let places = SigningPlaces { node: 1, tenant: 1 };
        let signer = Arc::new(JoseSigner::signing_on(provider, places));
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let held = Arc::clone(&signer.signers).try_acquire_owned();
        let held = held.expect("the one place");
        let sign = |millis| {
            let message = vec![MESSAGE.to_vec()];
            signer.sign_all(set_of(ES256, &key.private_key, message), turn_of(1, millis))
        };
        let started = Instant::now();

        let refused = sign(50).await;

        let took = started.elapsed();
        assert_eq!(refused, Err(KeyMakingFailure::Busy));
        assert!(took < Duration::from_millis(150), "{took:?}");
        let giving_back = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(held);
        });
        assert!(
            sign(400).await.is_ok(),
            "a place given back within the patience"
        );
        giving_back.await.expect("given back");
    }

    /// The share of the tenant comes back late, the place of the node later
    /// still: both are waited for until the one deadline of the turn.
    #[tokio::test]
    async fn the_share_and_the_place_are_waited_for_until_one_deadline() {
        let provider = open_provider().expect("a provider");
        let places = SigningPlaces { node: 1, tenant: 1 };
        let signer = JoseSigner::signing_on(provider, places);
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let tenant = TenantId::from_uuid(uuid::Uuid::from_u128(1));
        let share = signer.find_share(tenant).try_acquire_owned();
        let share = share.expect("its share");
        let place = Arc::clone(&signer.signers).try_acquire_owned();
        let place = place.expect("the place");
        let giving_back = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            drop(share);
            tokio::time::sleep(Duration::from_millis(120)).await;
            drop(place);
        });
        let started = Instant::now();

        let message = vec![MESSAGE.to_vec()];
        let refused = signer
            .sign_all(set_of(ES256, &key.private_key, message), turn_of(1, 200))
            .await;

        let took = started.elapsed();
        assert_eq!(refused, Err(KeyMakingFailure::Busy));
        assert!(took < Duration::from_millis(230), "{took:?}");
        giving_back.await.expect("given back");
    }

    /// A tenant whose share is held waits; another tenant is not held up.
    #[tokio::test]
    async fn a_tenant_that_holds_its_share_holds_up_no_other_tenant() {
        let provider = open_provider().expect("a provider");
        let places = SigningPlaces { node: 2, tenant: 1 };
        let signer = JoseSigner::signing_on(provider, places);
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let first = TenantId::from_uuid(uuid::Uuid::from_u128(1));
        let held = signer
            .find_share(first)
            .try_acquire_owned()
            .expect("its share");
        let sign = |tenant| {
            let message = vec![MESSAGE.to_vec()];
            let sets = set_of(ES256, &key.private_key, message);
            signer.sign_all(sets, turn_of(tenant, 50))
        };

        assert_eq!(
            sign(1).await,
            Err(KeyMakingFailure::TenantBusy),
            "its share is held"
        );
        assert!(sign(2).await.is_ok(), "another tenant");
        drop(held);
        assert!(sign(1).await.is_ok(), "its share given back");
    }

    /// A turn whose deadline has come waits for nothing: refused at once
    /// while the share of its tenant, or every place of the node, is held;
    /// given its places, it signs every set under them.
    #[tokio::test]
    async fn a_turn_whose_deadline_has_come_takes_its_places_at_once_or_none() {
        let provider = open_provider().expect("a provider");
        let places = SigningPlaces { node: 1, tenant: 1 };
        let signer = JoseSigner::signing_on(provider, places);
        let es256 = signer.generate_key(ES256, Box::new(())).await;
        let es256 = es256.expect("a key");
        let rs256 = signer.generate_key(SignatureAlgorithm::Rs256, Box::new(()));
        let rs256 = rs256.await.expect("a key");
        let sign = |tenant| {
            let message = vec![MESSAGE.to_vec()];
            let mut sets = set_of(ES256, &es256.private_key, message.clone());
            sets.extend(set_of(
                SignatureAlgorithm::Rs256,
                &rs256.private_key,
                message,
            ));
            signer.sign_all(sets, turn_of(tenant, 0))
        };
        let tenant = TenantId::from_uuid(uuid::Uuid::from_u128(1));
        let started = Instant::now();

        let share = signer.find_share(tenant).try_acquire_owned();
        let share = share.expect("its share");
        let refused = sign(1).await.map(|_| ());
        assert_eq!(refused, Err(KeyMakingFailure::TenantBusy));
        drop(share);
        let place = Arc::clone(&signer.signers).try_acquire_owned();
        let place = place.expect("the place");
        assert_eq!(sign(2).await.map(|_| ()), Err(KeyMakingFailure::Busy));
        let took = started.elapsed();
        assert!(took < Duration::from_millis(50), "{took:?}");
        drop(place);
        let answered = sign(1).await.expect("its places");
        assert!(
            answered.iter().all(Result::is_ok),
            "both sets under one place"
        );
    }

    /// A place given back goes to the turn that waits for it, before one
    /// that asks at once after: no request takes the turn of a set.
    #[tokio::test]
    async fn a_place_given_back_goes_to_the_turn_that_waits_before_one_that_asks_at_once() {
        let provider = open_provider().expect("a provider");
        let places = SigningPlaces { node: 2, tenant: 1 };
        let signer = Arc::new(JoseSigner::signing_on(provider, places));
        let key = signer.generate_key(ES256, Box::new(())).await;
        let key = key.expect("a key");
        let tenant = TenantId::from_uuid(uuid::Uuid::from_u128(1));
        let held = signer.find_share(tenant).try_acquire_owned();
        let held = held.expect("its share");
        let waiting = {
            let signer = Arc::clone(&signer);
            let private_key = Secret::new(key.private_key.expose().to_vec());
            tokio::spawn(async move {
                let sets = set_of(ES256, &private_key, vec![MESSAGE.to_vec()]);
                signer.sign_all(sets, turn_of(1, 1_000)).await.map(|_| ())
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;

        drop(held);
        let sets = set_of(ES256, &key.private_key, vec![MESSAGE.to_vec()]);
        let at_once = signer.sign_all(sets, turn_of(1, 0)).await.map(|_| ());

        assert_eq!(at_once, Err(KeyMakingFailure::TenantBusy));
        assert_eq!(waiting.await.expect("the turn that waits"), Ok(()));
    }

    #[tokio::test]
    async fn a_key_is_never_read_for_an_algorithm_it_is_not_of() {
        let signer = open_signer();
        let rsa = signer
            .generate_key(SignatureAlgorithm::Rs256, Box::new(()))
            .await
            .expect("a key");
        let p384 = signer
            .generate_key(SignatureAlgorithm::Es384, Box::new(()))
            .await
            .expect("a key");
        let signature = signer
            .sign(SignatureAlgorithm::Rs256, &rsa.private_key, MESSAGE)
            .expect("a signature");

        for (algorithm, key) in [
            (ES256, &rsa.public_jwk),
            (SignatureAlgorithm::Rs256, &p384.public_jwk),
            (ES256, &p384.public_jwk),
            (SignatureAlgorithm::Ps256, &rsa.public_jwk),
        ] {
            assert!(
                signer.verify(algorithm, key, MESSAGE, &signature).is_err(),
                "{algorithm:?} does not read {key}"
            );
        }
    }

    #[test]
    fn an_rsa_key_built_to_cost_the_verifier_is_refused_before_any_arithmetic() {
        let signer = open_signer();
        let mut huge_exponent = make_modulus(384);
        huge_exponent[0] = 0x40;
        let mut just_over = make_modulus(513);
        just_over[0] = 1;

        // Refused, not answered: the key was never read.
        for (key, why) in [
            (
                write_rsa_key(&make_modulus(384), &huge_exponent),
                "an exponent of 3070 bits",
            ),
            (write_rsa_key(&make_modulus(384), &[3]), "the exponent 3"),
            (
                write_rsa_key(&just_over, &[1, 0, 1]),
                "a modulus of 4097 bits",
            ),
            (
                // Zero bytes decode from whole groups of four: read whole,
                // this is an ordinary modulus, and only its length refuses it.
                json!({
                    "kty": "RSA",
                    "n": format!("{}{}", "A".repeat(9316), URL_SAFE_NO_PAD.encode(make_modulus(512))),
                    "e": "AQAB",
                }),
                "an ordinary modulus behind 9316 characters of zeros",
            ),
            (
                write_rsa_key(&make_modulus(1024), &[1, 0, 1]),
                "a modulus of 8192 bits",
            ),
        ] {
            for algorithm in [SignatureAlgorithm::Rs256, SignatureAlgorithm::Ps256] {
                assert!(
                    signer.verify(algorithm, &key, MESSAGE, &[1; 512]).is_err(),
                    "{why}, read for {algorithm:?}"
                );
            }
        }
        let mut leading_zero = vec![0_u8];
        leading_zero.extend(make_modulus(512));
        for (key, why) in [
            (write_rsa_key(&make_modulus(512), &[1, 0, 1]), "4096 bits"),
            (
                write_rsa_key(&leading_zero, &[1, 0, 1]),
                "4096 bits behind a zero byte",
            ),
        ] {
            assert_eq!(
                signer.verify(SignatureAlgorithm::Rs256, &key, MESSAGE, &[1; 512]),
                Ok(false),
                "an ordinary key of {why} is read, and a wrong signature is an answer"
            );
        }
    }

    #[tokio::test]
    async fn a_key_is_read_for_its_algorithm_as_a_verification_reads_it() {
        let signer = open_signer();
        for algorithm in list_served() {
            let key = signer
                .generate_key(algorithm, Box::new(()))
                .await
                .expect("a key");
            assert!(
                check_key(&signer, algorithm, &key.public_jwk).await,
                "{algorithm:?}"
            );
        }
        let p384 = signer
            .generate_key(SignatureAlgorithm::Es384, Box::new(()))
            .await
            .expect("a key");
        assert!(
            !check_key(&signer, ES256, &p384.public_jwk).await,
            "another curve"
        );
        for (key, why) in [
            (write_rsa_key(&make_modulus(384), &[3]), "the exponent 3"),
            (
                write_rsa_key(&make_modulus(1024), &[1, 0, 1]),
                "a modulus of 8192 bits",
            ),
            (json!("text"), "no key"),
        ] {
            for algorithm in [SignatureAlgorithm::Rs256, SignatureAlgorithm::Ps256] {
                assert!(
                    !check_key(&signer, algorithm, &key).await,
                    "{why}, read for {algorithm:?}"
                );
            }
        }
        let modulus = multiply(&draw_prime(2048), &draw_prime(2048));
        assert!(
            check_key(
                &signer,
                SignatureAlgorithm::Rs256,
                &write_rsa_key(&modulus.to_vec(), &[1, 0, 1])
            )
            .await,
            "an ordinary key of 4096 bits"
        );
        let set = vec![
            (SignatureAlgorithm::Es384, p384.public_jwk.clone()),
            (ES256, p384.public_jwk),
        ];
        assert_eq!(
            signer
                .check_client_keys(set, KeyCheckLane::KeyMakers, Box::new(()))
                .await,
            Ok(false),
            "one key refused refuses the set"
        );
    }

    /// Each modulus is read by a verification, which refuses none of them:
    /// only the check at registration does.
    #[tokio::test]
    async fn a_modulus_cheap_to_factor_is_refused_at_registration_and_read_to_verify() {
        let signer = open_signer();
        let (prime, other) = (draw_prime(2048), draw_prime(2048));
        let two = BigNum::from_u32(2).expect("the first prime");
        let below_old_bound = BigNum::from_u32(8209).expect("a prime above 2^13");
        let below_bound = BigNum::from_u32(65_521).expect("the last prime below 2^16");

        for (modulus, why) in [
            (prime.to_owned().expect("a copy"), "a prime of 2048 bits"),
            (multiply(&prime, &prime), "the square of a prime"),
            (multiply(&two, &other), "twice a prime"),
            (multiply(&below_old_bound, &other), "8209 times a prime"),
            (multiply(&below_bound, &other), "65521 times a prime"),
            (
                multiply(&prime, &find_next_prime(&prime)),
                "a prime times the next one",
            ),
        ] {
            let key = write_rsa_key(&modulus.to_vec(), &[1, 0, 1]);
            for algorithm in [SignatureAlgorithm::Rs256, SignatureAlgorithm::Ps256] {
                assert!(
                    !check_key(&signer, algorithm, &key).await,
                    "{why}, kept for {algorithm:?}"
                );
                assert_eq!(
                    signer.verify(algorithm, &key, MESSAGE, &[1; 512]),
                    Ok(false),
                    "{why}: a verification of {algorithm:?} reads it, and does not factor"
                );
            }
        }
        let ordinary = write_rsa_key(
            &multiply(&draw_prime(1024), &draw_prime(1024)).to_vec(),
            &[1, 0, 1],
        );
        for algorithm in [SignatureAlgorithm::Rs256, SignatureAlgorithm::Ps256] {
            assert!(
                check_key(&signer, algorithm, &ordinary).await,
                "an ordinary modulus of 2048 bits, for {algorithm:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_rsa_modulus_of_2047_bits_is_refused_though_it_fills_256_bytes() {
        let signer = open_signer();
        let mut short = make_modulus(256);
        short[0] = 0x7f;
        let mut behind_a_zero = vec![0_u8];
        behind_a_zero.extend(&short);
        let made = multiply(&draw_prime(1023), &draw_prime(1024));
        assert_eq!(made.num_bits(), 2047, "two primes as a signer draws them");

        for (key, why) in [
            (write_rsa_key(&short, &[1, 0, 1]), "2047 bits"),
            (
                write_rsa_key(&behind_a_zero, &[1, 0, 1]),
                "2047 bits behind a zero byte",
            ),
            (
                write_rsa_key(&made.to_vec(), &[1, 0, 1]),
                "2047 bits of two primes",
            ),
        ] {
            for algorithm in [SignatureAlgorithm::Rs256, SignatureAlgorithm::Ps256] {
                assert!(
                    signer.verify(algorithm, &key, MESSAGE, &[1; 256]).is_err(),
                    "{why}, read for {algorithm:?}"
                );
                assert!(
                    !check_key(&signer, algorithm, &key).await,
                    "{why}, kept for {algorithm:?}"
                );
            }
        }
        let mut leading_zero = vec![0_u8];
        leading_zero.extend(make_modulus(256));
        for key in [make_modulus(256), leading_zero] {
            assert_eq!(
                signer.verify(
                    SignatureAlgorithm::Rs256,
                    &write_rsa_key(&key, &[1, 0, 1]),
                    MESSAGE,
                    &[1; 256]
                ),
                Ok(false),
                "a modulus of 2048 bits is read, {} bytes written",
                key.len()
            );
        }
    }

    #[cfg(not(feature = "fips-strict"))]
    #[tokio::test]
    async fn a_key_of_small_order_is_refused_and_the_signature_anyone_makes_verifies_nothing() {
        use super::SMALL_ORDER_ED25519;

        let signer = open_signer();
        let eddsa = SignatureAlgorithm::EdDsa;
        let point_key = |point: &[u8]| {
            json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(point),
                "alg": "EdDSA",
            })
        };
        // R the neutral point, S zero: a signature of every message under
        // the neutral point, made without any private half.
        let mut trivial = vec![0_u8; 64];
        trivial[0] = 1;
        let neutral = point_key(&SMALL_ORDER_ED25519[1]);
        assert_eq!(neutral["x"], "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

        assert_ne!(
            signer.verify(eddsa, &neutral, MESSAGE, &trivial),
            Ok(true),
            "the neutral point takes no signature for a proof"
        );
        for point in SMALL_ORDER_ED25519 {
            let mut negated = point;
            negated[31] |= 0x80;
            for encoded in [point, negated] {
                assert!(
                    !check_key(&signer, eddsa, &point_key(&encoded)).await,
                    "{encoded:02x?}"
                );
            }
        }
    }

    #[cfg(not(feature = "fips-strict"))]
    #[tokio::test]
    async fn a_key_on_ed448_is_neither_read_nor_verified_under_the_name_eddsa() {
        use crate::jose::jwk::KeyPair;
        use crate::jose::jwk::alg::ed::{EdCurve, EdKeyPair};
        use crate::jose::jws::alg::eddsa::EddsaJwsAlgorithm;
        use crate::jose::jws::{JwsSigner, JwsVerifier};

        let signer = open_signer();
        let pair = EdKeyPair::generate(EdCurve::Ed448).expect("a pair");
        let public_jwk = Value::Object(pair.to_jwk_public_key().into());
        let signature = EddsaJwsAlgorithm::Eddsa
            .signer_from_der(pair.to_der_private_key())
            .and_then(|made| made.sign(MESSAGE))
            .expect("a signature");
        // The layer reads it under the name EdDSA: only the product refuses it.
        let read_by_the_layer = EddsaJwsAlgorithm::Eddsa
            .verifier_from_jwk(&pair.to_jwk_public_key())
            .expect("a verifier");
        assert!(read_by_the_layer.verify(MESSAGE, &signature).is_ok());

        assert_eq!(public_jwk["crv"], "Ed448");
        assert!(!check_key(&signer, SignatureAlgorithm::EdDsa, &public_jwk).await);
        assert!(
            signer
                .verify(SignatureAlgorithm::EdDsa, &public_jwk, MESSAGE, &signature)
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_key_asked_while_every_maker_is_at_work_is_refused_at_once() {
        let signer = open_signer();
        let at_work = Arc::clone(&signer.makers)
            .try_acquire_many_owned(u32::try_from(KEY_MAKERS).expect("a count"))
            .expect("every maker");

        assert_eq!(
            signer.generate_key(ES256, Box::new(())).await.map(|_| ()),
            Err(KeyMakingFailure::Busy)
        );
        drop(at_work);
        assert!(
            signer.generate_key(ES256, Box::new(())).await.is_ok(),
            "a maker is free again"
        );
    }

    #[tokio::test]
    async fn a_check_asked_while_every_maker_is_at_work_is_refused_at_once() {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let at_work = Arc::clone(&signer.makers)
            .try_acquire_many_owned(u32::try_from(KEY_MAKERS).expect("a count"))
            .expect("every maker");

        assert_eq!(
            signer
                .check_client_keys(
                    vec![(ES256, key.public_jwk.clone())],
                    KeyCheckLane::KeyMakers,
                    Box::new(())
                )
                .await,
            Err(KeyMakingFailure::Busy)
        );
        drop(at_work);
        assert!(check_key(&signer, ES256, &key.public_jwk).await);
        assert_eq!(
            signer.makers.available_permits(),
            KEY_MAKERS,
            "its maker is given back once the check is done"
        );
    }

    #[tokio::test]
    async fn a_registration_checks_keys_on_its_own_lane_one_set_at_a_time() {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let check = |lane| {
            signer.check_client_keys(vec![(ES256, key.public_jwk.clone())], lane, Box::new(()))
        };
        let makers_at_work = Arc::clone(&signer.makers)
            .try_acquire_many_owned(u32::try_from(KEY_MAKERS).expect("a count"))
            .expect("every maker");

        assert_eq!(
            check(KeyCheckLane::Registration).await,
            Ok(true),
            "no maker is taken"
        );
        let checking = Arc::clone(&signer.registration_checkers)
            .try_acquire_owned()
            .expect("the place of a registration");
        drop(makers_at_work);
        assert_eq!(
            check(KeyCheckLane::Registration).await,
            Err(KeyMakingFailure::Busy),
            "one registration at a time"
        );
        assert_eq!(
            check(KeyCheckLane::KeyMakers).await,
            Ok(true),
            "an administrator is not held up by it"
        );
        drop(checking);
        assert_eq!(check(KeyCheckLane::Registration).await, Ok(true));
        assert_eq!(
            signer.registration_checkers.available_permits(),
            REGISTRATION_CHECKERS,
            "its place is given back once the check is done"
        );
    }

    #[tokio::test]
    async fn published_keys_are_checked_two_sets_at_a_time_on_a_lane_that_holds_up_no_other() {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let check = |lane| {
            signer.check_client_keys(vec![(ES256, key.public_jwk.clone())], lane, Box::new(()))
        };
        let count = |checkers: usize| u32::try_from(checkers).expect("a count");
        let others = (
            Arc::clone(&signer.makers)
                .try_acquire_many_owned(count(KEY_MAKERS))
                .expect("every maker"),
            Arc::clone(&signer.registration_checkers)
                .try_acquire_many_owned(count(REGISTRATION_CHECKERS))
                .expect("every registration"),
        );
        assert_eq!(check(KeyCheckLane::Published).await, Ok(true));
        let at_work = Arc::clone(&signer.published_checkers)
            .try_acquire_many_owned(count(PUBLISHED_CHECKERS))
            .expect("every place of the lane");
        drop(others);
        assert_eq!(
            check(KeyCheckLane::Published).await,
            Err(KeyMakingFailure::Busy)
        );
        for lane in [KeyCheckLane::KeyMakers, KeyCheckLane::Registration] {
            assert_eq!(check(lane).await, Ok(true), "{lane:?}");
        }
        drop(at_work);
        assert_eq!(check(KeyCheckLane::Published).await, Ok(true));
    }

    #[tokio::test]
    async fn keys_of_clients_that_registered_themselves_are_checked_on_a_lane_that_holds_up_no_other()
     {
        let signer = open_signer();
        let key = signer
            .generate_key(ES256, Box::new(()))
            .await
            .expect("a key");
        let check = |lane| {
            signer.check_client_keys(vec![(ES256, key.public_jwk.clone())], lane, Box::new(()))
        };
        let count = |checkers: usize| u32::try_from(checkers).expect("a count");
        let others = (
            Arc::clone(&signer.makers)
                .try_acquire_many_owned(count(KEY_MAKERS))
                .expect("every maker"),
            Arc::clone(&signer.registration_checkers)
                .try_acquire_many_owned(count(REGISTRATION_CHECKERS))
                .expect("every registration"),
            Arc::clone(&signer.published_checkers)
                .try_acquire_many_owned(count(PUBLISHED_CHECKERS))
                .expect("every published set"),
        );
        assert_eq!(check(KeyCheckLane::SelfRegistered).await, Ok(true));
        let at_work = Arc::clone(&signer.self_registered_checkers)
            .try_acquire_many_owned(count(SELF_REGISTERED_CHECKERS))
            .expect("every place of the lane");
        drop(others);
        assert_eq!(
            check(KeyCheckLane::SelfRegistered).await,
            Err(KeyMakingFailure::Busy)
        );
        for lane in [
            KeyCheckLane::KeyMakers,
            KeyCheckLane::Registration,
            KeyCheckLane::Published,
        ] {
            assert_eq!(check(lane).await, Ok(true), "{lane:?}");
        }
        drop(at_work);
        assert_eq!(check(KeyCheckLane::SelfRegistered).await, Ok(true));
    }

    /// What a set of ten RSA keys of 4096 bits costs to check, ten times:
    /// `cargo test -p crypto --release -- --ignored --nocapture <its name>`.
    #[tokio::test]
    #[ignore = "a measure, run by hand in release"]
    async fn a_set_of_ten_rsa_keys_of_4096_bits_is_checked_in_a_time_this_prints() {
        let signer = open_signer();
        let set: Vec<_> = (0..10)
            .map(|_| {
                let modulus = multiply(&draw_prime(2048), &draw_prime(2048));
                let key = write_rsa_key(&modulus.to_vec(), &[1, 0, 1]);
                (SignatureAlgorithm::Rs256, key)
            })
            .collect();
        for run in 1..=10 {
            let started = Instant::now();
            let checked = signer
                .check_client_keys(set.clone(), KeyCheckLane::SelfRegistered, Box::new(()))
                .await;
            assert_eq!(checked, Ok(true));
            println!("run {run}: {:?}", started.elapsed());
        }
    }

    #[tokio::test]
    async fn a_ps256_key_signs_in_ps256_and_in_nothing_else() {
        let signer = open_signer();
        let pss = signer
            .generate_key(SignatureAlgorithm::Ps256, Box::new(()))
            .await
            .expect("a key");

        let signature = signer
            .sign(SignatureAlgorithm::Ps256, &pss.private_key, MESSAGE)
            .expect("a signature");

        assert_eq!(
            signer.verify(
                SignatureAlgorithm::Ps256,
                &pss.public_jwk,
                MESSAGE,
                &signature
            ),
            Ok(true)
        );
        assert!(
            signer
                .sign(SignatureAlgorithm::Rs256, &pss.private_key, MESSAGE)
                .is_err(),
            "an RSA-PSS key does not sign in RS256"
        );
    }

    /// The provider of this machine, which counts its digests, the thumbprint of a
    /// key alone, and the private keys it reads, fails on every verification, and
    /// carries no ML-DSA, as a library before OpenSSL 3.5.
    struct CountingProvider {
        inner: SharedProvider,
        digest: CountingDigest,
        opened: Arc<AtomicUsize>,
    }

    impl CountingProvider {
        fn new(digests: &Arc<AtomicUsize>, opened: &Arc<AtomicUsize>) -> Self {
            let inner = open_provider().expect("a provider");
            Self {
                digest: CountingDigest {
                    inner: Arc::clone(&inner),
                    made: Arc::clone(digests),
                },
                opened: Arc::clone(opened),
                inner,
            }
        }
    }

    impl SignerProvider for CountingProvider {
        fn open_private(&self, alg: SignAlg, key: &PrivateKey) -> Answer<Box<dyn OpenedPrivate>> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            self.inner.signer().open_private(alg, key)
        }

        fn open_public(
            &self,
            alg: SignAlg,
            _: &PublicNumbers<'_>,
        ) -> Answer<Box<dyn OpenedPublic>> {
            Ok(Box::new(FailingKey(alg)))
        }

        fn generate(&self, alg: SignAlg) -> Answer<(PrivateKey, OwnedPublicNumbers)> {
            if alg.key_type() == "AKP" {
                return Err(CryptoError::UnsupportedAlgorithm);
            }
            self.inner.signer().generate(alg)
        }
    }

    /// A key read by a library that fails on every signature.
    struct FailingKey(SignAlg);

    impl OpenedPublic for FailingKey {
        fn algorithm(&self) -> SignAlg {
            self.0
        }

        fn verify(&self, _: &[u8], _: &[u8]) -> Answer<bool> {
            Err(CryptoError::OperationFailed)
        }
    }

    struct CountingDigest {
        inner: SharedProvider,
        made: Arc<AtomicUsize>,
    }

    impl DigestProvider for CountingDigest {
        fn hash(&self, alg: HashAlg, data: &[u8]) -> crate::provider::Result<Vec<u8>> {
            self.made.fetch_add(1, Ordering::SeqCst);
            self.inner.digest().hash(alg, data)
        }

        fn xof(&self, alg: XofAlg, data: &[u8], len: usize) -> crate::provider::Result<Vec<u8>> {
            self.made.fetch_add(1, Ordering::SeqCst);
            self.inner.digest().xof(alg, data, len)
        }
    }

    impl CryptoProvider for CountingProvider {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn version(&self) -> &str {
            self.inner.version()
        }
        fn is_fips_enabled(&self) -> bool {
            self.inner.is_fips_enabled()
        }
        fn left_to_openssl(&self) -> &'static [&'static str] {
            self.inner.left_to_openssl()
        }
        fn hmac(&self) -> &dyn HmacProvider {
            self.inner.hmac()
        }
        fn aead(&self) -> &dyn AeadProvider {
            self.inner.aead()
        }
        fn cbc(&self) -> &dyn CbcProvider {
            self.inner.cbc()
        }
        fn key_transport(&self) -> &dyn KeyTransportProvider {
            self.inner.key_transport()
        }
        fn signer(&self) -> &dyn SignerProvider {
            self
        }
        fn kdf(&self) -> &dyn KdfProvider {
            self.inner.kdf()
        }
        fn rand(&self) -> &dyn RandProvider {
            self.inner.rand()
        }
        fn password(&self) -> &dyn PasswordProvider {
            self.inner.password()
        }
        fn key_store(&self) -> &dyn KeyStoreProvider {
            self.inner.key_store()
        }
        fn legacy_digest(&self) -> &dyn LegacyDigestProvider {
            self.inner.legacy_digest()
        }
        fn digest(&self) -> &dyn DigestProvider {
            &self.digest
        }
        fn pq_kem(&self) -> &dyn crate::provider::PqKemProvider {
            self.inner.pq_kem()
        }
    }

    #[tokio::test]
    async fn the_key_of_a_set_is_read_once_however_many_messages_it_signs() {
        let opened = Arc::new(AtomicUsize::new(0));
        let provider = CountingProvider::new(&Arc::default(), &opened);
        let signer = JoseSigner::new(Arc::new(provider));
        let key = signer.generate_key(ES256, Box::new(())).await;
        let key = key.expect("a key").private_key;

        let mut sets = set_of(ES256, &key, vec![MESSAGE.to_vec(); 40]);
        sets.extend(set_of(ES256, &key, vec![MESSAGE.to_vec(); 2]));
        let answered = signer.sign_all(sets, turn_of(1, 200)).await;

        assert_eq!(answered.expect("the places").len(), 2);
        assert_eq!(opened.load(Ordering::SeqCst), 2, "once for each set");
    }

    #[tokio::test]
    async fn heads_are_signed_twice_by_a_library_that_carries_the_algorithm_alone() {
        let without = CountingProvider::new(&Arc::default(), &Arc::default());
        let without = JoseSigner::new(Arc::new(without));
        assert!(without.heads().is_none());

        let signer = open_signer();
        let carried = openssl::version::number() >= 0x3050_0000;
        assert_eq!(signer.heads().is_some(), carried);
        let Some(heads) = signer.heads() else { return };
        let algorithm = HeadAlgorithm::MlDsa87;
        let made = heads.generate_key(algorithm, Box::new(())).await;
        let key = made.expect("a key");
        let other = heads.generate_key(algorithm, Box::new(())).await;
        let (_, members) = list_members(&key.public_jwk);
        assert_eq!(members, ["alg", "kid", "kty", "pub", "use"]);
        assert_eq!(key.public_jwk["kid"], key.key_id.as_str());
        assert_eq!(key.private_key.expose().len(), 54);
        let signature = heads.sign(algorithm, &key.private_key, MESSAGE);
        let signature = signature.expect("a signature");
        let verify = |key: &Value, signed: &[u8]| heads.verify(algorithm, key, MESSAGE, signed);
        assert_eq!(verify(&key.public_jwk, &signature), Ok(true));
        let other = other.expect("another key").public_jwk;
        assert_eq!(verify(&other, &signature), Ok(false));

        for (member, value) in [
            ("alg", None),
            ("alg", Some("ML-DSA-65")),
            ("kty", Some("EC")),
            ("use", Some("enc")),
            ("pub", Some("AAAA")),
        ] {
            let mut read = key.public_jwk.clone();
            let members = read.as_object_mut().expect("an object");
            members.remove(member);
            members.extend(value.map(|value| (member.to_owned(), json!(value))));
            let refused = verify(&read, &signature);
            assert_eq!(refused, Err(CryptoFailure), "{member} {value:?}");
        }
    }

    /// Whoever asks takes `Ok(true)` alone for a yes: a failure lets nobody in.
    #[tokio::test]
    async fn a_library_that_cannot_tell_is_a_failure_and_no_answer() {
        let provider = CountingProvider::new(&Arc::default(), &Arc::default());
        let signer = JoseSigner::new(Arc::new(provider));
        let key = signer.generate_key(ES256, Box::new(())).await;
        let key = key.expect("a key");
        let signature = signer.sign(ES256, &key.private_key, MESSAGE);
        let signature = signature.expect("a signature");

        let answered = signer.verify(ES256, &key.public_jwk, MESSAGE, &signature);

        assert_eq!(answered, Err(CryptoFailure));
    }

    /// The guard of a caller. As it is dropped, it tells how many digests
    /// were made by then and how many makers were free; it is alive as long
    /// as its token is.
    struct Watch {
        digests: Arc<AtomicUsize>,
        makers: Arc<Semaphore>,
        told: mpsc::Sender<(usize, usize)>,
        _alive: Arc<()>,
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            let seen = (
                self.digests.load(Ordering::SeqCst),
                self.makers.available_permits(),
            );
            let _ = self.told.send(seen);
        }
    }

    /// The only blocking thread is held, so that the key waits to be made;
    /// the caller hangs up meanwhile. The guard of the caller is dropped once
    /// the key is made and named, while its maker is still taken; the maker
    /// is free again after.
    #[test]
    fn a_key_maker_and_the_guard_of_its_caller_are_held_until_the_key_is_made() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .expect("a runtime");
        let _inside = runtime.enter();
        let digests = Arc::new(AtomicUsize::new(0));
        let provider = CountingProvider::new(&digests, &Arc::default());
        let signer = JoseSigner::new(Arc::new(provider));
        let alive = Arc::new(());
        let (told, seen) = mpsc::channel();
        let guard = Watch {
            digests: Arc::clone(&digests),
            makers: Arc::clone(&signer.makers),
            told,
            _alive: Arc::clone(&alive),
        };
        let (release, held) = mpsc::channel::<()>();
        let blocker = runtime.spawn_blocking(move || held.recv());
        {
            let mut making = pin!(signer.generate_key(SignatureAlgorithm::Rs256, Box::new(guard)));
            let polled = making
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "the key waits for a blocking thread");
        }

        assert_eq!(
            Arc::strong_count(&alive),
            2,
            "the guard waits with the work"
        );
        assert_eq!(
            signer.makers.available_permits(),
            KEY_MAKERS - 1,
            "and so does the maker"
        );
        release.send(()).expect("the blocking thread let go");
        let deadline = Instant::now() + Duration::from_mins(1);
        while Arc::strong_count(&alive) == 2 {
            assert!(Instant::now() < deadline, "the key is made in time");
            assert_eq!(
                signer.makers.available_permits(),
                KEY_MAKERS - 1,
                "the maker is never free while the guard is held"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            seen.recv_timeout(Duration::from_secs(1)),
            Ok((1, KEY_MAKERS - 1)),
            "the guard went once the key was named, its maker still taken"
        );
        while signer.makers.available_permits() < KEY_MAKERS {
            assert!(Instant::now() < deadline, "the maker is given back");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(blocker);
    }

    /// As for a key made: the check waits for the only blocking thread, and
    /// the caller hangs up meanwhile. The guard of the caller goes with the
    /// check, and is dropped while its maker is still taken.
    #[test]
    fn a_checking_maker_and_the_guard_of_its_caller_are_held_until_the_check_is_done() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .expect("a runtime");
        let _inside = runtime.enter();
        let signer = open_signer();
        let key = write_rsa_key(
            &multiply(&draw_prime(1024), &draw_prime(1024)).to_vec(),
            &[1, 0, 1],
        );
        let alive = Arc::new(());
        let (told, seen) = mpsc::channel();
        let guard = Watch {
            digests: Arc::new(AtomicUsize::new(0)),
            makers: Arc::clone(&signer.makers),
            told,
            _alive: Arc::clone(&alive),
        };
        let (release, held) = mpsc::channel::<()>();
        let blocker = runtime.spawn_blocking(move || held.recv());
        {
            let mut checking = pin!(signer.check_client_keys(
                vec![(SignatureAlgorithm::Rs256, key)],
                KeyCheckLane::KeyMakers,
                Box::new(guard)
            ));
            let polled = checking
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "the check waits for a blocking thread");
        }

        assert_eq!(
            Arc::strong_count(&alive),
            2,
            "the guard waits with the work"
        );
        assert_eq!(
            signer.makers.available_permits(),
            KEY_MAKERS - 1,
            "and so does the maker"
        );
        release.send(()).expect("the blocking thread let go");
        let deadline = Instant::now() + Duration::from_mins(1);
        while Arc::strong_count(&alive) == 2 {
            assert!(Instant::now() < deadline, "the check is done in time");
            assert_eq!(
                signer.makers.available_permits(),
                KEY_MAKERS - 1,
                "the maker is never free while the guard is held"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            seen.recv_timeout(Duration::from_secs(1))
                .map(|(_, free)| free),
            Ok(KEY_MAKERS - 1),
            "the guard went with the check, its maker still taken"
        );
        while signer.makers.available_permits() < KEY_MAKERS {
            assert!(Instant::now() < deadline, "the maker is given back");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(blocker);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_rsa_key_is_made_away_from_the_thread_that_waits_for_it() {
        let signer = open_signer();
        let order = Mutex::new(Vec::new());
        let note = |what: &'static str| order.lock().expect("the order").push(what);

        // One thread serves both: a key made on it would let nothing else run.
        let making = async {
            signer
                .generate_key(SignatureAlgorithm::Rs256, Box::new(()))
                .await
                .expect("a key");
            note("key");
        };
        let ticking = async {
            tokio::task::yield_now().await;
            note("tick");
        };
        tokio::join!(making, ticking);

        assert_eq!(*order.lock().expect("the order"), ["tick", "key"]);
    }

    /// The one blocking thread waits until a tick has passed: a modulus
    /// checked on the thread that serves would be checked before the tick.
    #[test]
    fn a_modulus_is_checked_away_from_the_thread_that_waits_for_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .expect("a runtime");
        let signer = open_signer();
        let key = write_rsa_key(&draw_prime(4096).to_vec(), &[1, 0, 1]);
        let (release, held) = mpsc::channel::<()>();
        let blocker = runtime.spawn_blocking(move || held.recv());
        let order = Mutex::new(Vec::new());
        let note = |what: &'static str| order.lock().expect("the order").push(what);

        let checked = runtime.block_on(async {
            let checking = async {
                let checked = signer
                    .check_client_keys(
                        vec![(SignatureAlgorithm::Rs256, key)],
                        KeyCheckLane::KeyMakers,
                        Box::new(()),
                    )
                    .await;
                note("checked");
                checked
            };
            let ticking = async {
                tokio::task::yield_now().await;
                note("tick");
                release.send(()).expect("the blocking thread let go");
            };
            tokio::join!(checking, ticking).0
        });

        assert_eq!(checked, Ok(false), "a prime of 4096 bits is refused");
        assert_eq!(*order.lock().expect("the order"), ["tick", "checked"]);
        drop(blocker);
    }

    #[cfg(not(feature = "fips-strict"))]
    #[test]
    fn every_algorithm_of_the_catalog_is_served_by_a_build_that_is_not_fips_strict() {
        let signer = open_signer();

        for algorithm in SignatureAlgorithm::ALL {
            assert!(signer.signs_in(algorithm), "{algorithm:?}");
        }
    }

    #[cfg(feature = "fips-strict")]
    #[tokio::test]
    async fn a_fips_strict_build_neither_makes_signs_nor_reads_in_eddsa() {
        use crate::jose::jwk::KeyPair;
        use crate::jose::jwk::alg::ed::{EdCurve, EdKeyPair};
        use crate::jose::jws::JwsSigner;
        use crate::jose::jws::alg::eddsa::EddsaJwsAlgorithm;

        let signer = open_signer();
        let eddsa = SignatureAlgorithm::EdDsa;
        // A key and a signature of EdDSA, made under the layer itself.
        let pair = EdKeyPair::generate(EdCurve::Ed25519).expect("a pair");
        let private_key = Secret::new(pair.to_der_private_key());
        let public_jwk = Value::Object(pair.to_jwk_public_key().into());
        let signature = EddsaJwsAlgorithm::Eddsa
            .signer_from_der(private_key.expose())
            .and_then(|made| made.sign(MESSAGE))
            .expect("a signature");

        assert!(!signer.signs_in(eddsa));
        assert!(!check_key(&signer, eddsa, &public_jwk).await);
        assert!(signer.generate_key(eddsa, Box::new(())).await.is_err());
        assert!(signer.sign(eddsa, &private_key, MESSAGE).is_err());
        let sets = set_of(eddsa, &private_key, vec![MESSAGE.to_vec()]);
        let answered = signer.sign_all(sets, turn_of(1, 200)).await;
        assert_eq!(answered, Ok(vec![Err(CryptoFailure)]));
        assert!(
            signer
                .verify(eddsa, &public_jwk, MESSAGE, &signature)
                .is_err()
        );
        for algorithm in [
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::Es384,
            SignatureAlgorithm::Rs256,
            SignatureAlgorithm::Ps256,
        ] {
            assert!(signer.signs_in(algorithm), "{algorithm:?}");
        }
    }
}

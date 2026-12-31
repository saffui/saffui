//! The brake on guesses, checked before any password is hashed.
//!
//! Counters kept per realm, by a keyed digest, whether or not the name is
//! someone's: a locked name tells nothing about who exists. In buckets of
//! five minutes, over ten: what one address may attempt, whatever names it
//! types, which bounds the hashes, ours to pay; what one address failed for
//! one name, a few guesses before that address is locked out of that name
//! and nobody else is; what one name failed from everywhere, a much higher
//! bound. In buckets of an hour, over a day: what one name failed, which no
//! window resets. A browser where the person signed in before is counted
//! apart, by its mark, and the counts of the name do not lock it out. A code
//! hashes nothing and is not counted against its address: the lock of the
//! name bounds it, and so does its person, whose codes ten wrong in a row
//! suspend.

use std::net::IpAddr;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::app::App;
use crate::error::{ErrorCode, Failure};
use crate::login::device::{DeviceMark, MOST_MARKS};
use crate::oidc::code::LinkCounters;
use crate::ports::storage::UnitOfWork;
use crate::tenancy::RealmScope;

/// Failures are counted in buckets of this many seconds.
const BUCKET_SECONDS: i64 = 300;

/// How many failures the current bucket and the one before may hold
/// together before every attempt is refused.
pub const MAX_RECENT_FAILURES: u32 = 5;

/// How many times one address may try to sign in to a realm in the window,
/// unless the node sets another bound.
pub const MAX_RECENT_ATTEMPTS_PER_ADDRESS: u32 = 30;

/// How many times a browser the realm knows may try in the window. Counted
/// under its mark, it is not held to the bound of an address it shares.
pub const MAX_RECENT_ATTEMPTS_PER_BROWSER: u32 = 30;

/// How many failures a name may gather from every address together.
pub const MAX_RECENT_FAILURES_PER_NAME: u32 = 50;

/// The long horizon is counted in buckets of an hour, over a day.
const LONG_BUCKET_SECONDS: i64 = 3_600;
const LONG_WINDOW_BUCKETS: i64 = 24;

/// The links to sign in are counted for their caller over an hour, in
/// buckets of [`BUCKET_SECONDS`].
const HOUR_WINDOW_BUCKETS: i64 = 12;

/// How many failures a name may gather in a day, whatever the windows: the
/// short window alone would let guesses resume every ten minutes. Nothing
/// resets it but time: a sign-in that did would give the guesses back.
pub const MAX_DAILY_FAILURES: u32 = 100;

/// How many failures a browser that signed in before may make in a day,
/// apart from the name. Its mark can be left on a shared machine.
pub const MAX_DAILY_FAILURES_PER_BROWSER: u32 = 20;

/// How many sign-ins one address, or one known browser, may leave waiting
/// in a realm in the window, before any session, unless the node sets another
/// bound: each keeps a row for ten minutes, and asking for one takes nothing
/// but a request.
pub const MAX_PENDING_SIGN_INS_PER_ADDRESS: u32 = 60;

/// How many clients one address may register in a realm in the window,
/// changes and ends of a registration included, unless the node sets another
/// bound: each may check keys, and writes a client nobody vetted.
pub const MAX_RECENT_REGISTRATIONS_PER_ADDRESS: u32 = 10;

/// As many from the /48 of an IPv6 caller, whatever its /64: a site holds
/// 65536 of them.
pub const MAX_RECENT_REGISTRATIONS_PER_NETWORK: u32 = 30;

/// How many times one client may change its registration in a day, from
/// wherever it asks.
pub const MAX_DAILY_CHANGES_PER_CLIENT: u32 = 20;

/// How many codes one person may be sent in a day to prove their address,
/// whatever sessions ask. A code is judged five times: ten of them leave a
/// person who is signed in fifty guesses a day at a hundred million codes,
/// and whoever holds the address ten messages.
pub const MAX_DAILY_EMAIL_CODES: u32 = 10;

/// How many of those one session may ask for: two other sessions of the
/// person leave it its three, and three others leave it one.
pub const MAX_DAILY_EMAIL_CODES_PER_SESSION: u32 = 3;

/// How many codes the people of one realm may be sent in a day together,
/// unless the node sets another bound: a realm makes as many people as it
/// likes, at whatever addresses. Its 25 000 guesses a day, at a hundred
/// million codes, prove one that is not its own every 4 000 days or so, and
/// its 5 000 messages leave under the one sender of the deployment.
pub const MAX_DAILY_EMAIL_CODES_PER_REALM: u32 = 5_000;

/// How many requests one client may push in the window, from every node and
/// whatever the judgment says of them, unless the node sets another bound:
/// about two a second.
pub const MAX_RECENT_PUSHES_PER_CLIENT: u32 = 1_200;

/// How many links to sign in may be asked for one typed address in a day,
/// from wherever they are asked and whether or not it is anybody's.
pub const MAX_DAILY_SIGN_IN_LINKS_PER_ADDRESS: u32 = 10;

/// How many links to sign in one caller may ask for in an hour, whatever
/// addresses it types, and how many from the /48 of an IPv6 caller.
pub const MAX_HOURLY_SIGN_IN_LINKS_PER_CALLER: u32 = 20;
pub const MAX_HOURLY_SIGN_IN_LINKS_PER_NETWORK: u32 = 60;

/// How many links to sign in the people of one realm may be mailed in a day
/// together, unless the node sets another bound.
pub const MAX_DAILY_SIGN_IN_LINKS_PER_REALM: u32 = 1_000;

/// How many links to set a password one caller may ask for in the window,
/// whatever addresses it types, and how many from the /48 of an IPv6 caller.
pub const MAX_RECENT_PASSWORD_RESETS_PER_CALLER: u32 = 10;
pub const MAX_RECENT_PASSWORD_RESETS_PER_NETWORK: u32 = 30;

/// How many links to set a password may be asked for one typed address in a
/// day, from wherever they are asked and whether or not it is anybody's.
pub const MAX_DAILY_PASSWORD_RESETS_PER_ADDRESS: u32 = 10;

/// How many links to set a password the people of one realm may be mailed in
/// a day together, unless the node sets another bound.
pub const MAX_DAILY_PASSWORD_RESETS_PER_REALM: u32 = 5_000;

/// How many links to sign in one caller may try to spend in an hour.
pub const MAX_HOURLY_LINK_SPENDS_PER_CALLER: u32 = 30;

/// The start of the bucket an instant falls in.
#[must_use]
pub fn start_bucket(now: OffsetDateTime) -> OffsetDateTime {
    let seconds = now.unix_timestamp();
    OffsetDateTime::from_unix_timestamp(seconds - seconds.rem_euclid(BUCKET_SECONDS)).unwrap_or(now)
}

/// The start of the hour an instant falls in, for the long horizon.
#[must_use]
pub fn start_long_bucket(now: OffsetDateTime) -> OffsetDateTime {
    let seconds = now.unix_timestamp();
    OffsetDateTime::from_unix_timestamp(seconds - seconds.rem_euclid(LONG_BUCKET_SECONDS))
        .unwrap_or(now)
}

/// The start of the oldest hour that still counts at `now`: a day of them.
#[must_use]
pub fn start_long_window(now: OffsetDateTime) -> OffsetDateTime {
    start_long_bucket(now) - Duration::seconds(LONG_BUCKET_SECONDS * (LONG_WINDOW_BUCKETS - 1))
}

/// The start of the oldest bucket that still counts at `now`.
#[must_use]
pub fn start_window(now: OffsetDateTime) -> OffsetDateTime {
    start_bucket(now) - Duration::seconds(BUCKET_SECONDS)
}

#[must_use]
pub fn is_locked(recent_failures: u32) -> bool {
    recent_failures >= MAX_RECENT_FAILURES
}

/// What an address is counted as, by every counter of the realm: itself for
/// IPv4, its /64 for IPv6, the network one subscriber is given whole. An
/// IPv4 address written as IPv6 (`::ffff:a.b.c.d`) is counted as itself.
#[must_use]
pub fn write_address_bucket(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let [a, b, c, d, ..] = address.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
        address @ IpAddr::V4(_) => address.to_string(),
    }
}

/// The network an IPv6 address shares the hashers with, beyond its /64: its
/// /48, the network a site is given whole, 65536 subscribers of a /64 each.
/// An IPv4 address has none: each costs its holder alone.
#[must_use]
pub fn write_network_bucket(address: IpAddr) -> Option<String> {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let [a, b, c, ..] = address.segments();
            Some(format!("{a:x}:{b:x}:{c:x}::/48"))
        }
        IpAddr::V4(_) => None,
    }
}

/// What a digest under the key of typed names is of: the byte it starts
/// with. A byte given twice does not compile, and one is never taken again.
#[repr(u8)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum DigestKind {
    NameRecent = 1,
    AddressAttempts = 2,
    AddressAndName = 3,
    PendingSignInAddress = 4,
    NameDaily = 5,
    BrowserRecent = 6,
    BrowserDaily = 7,
    BrowserMark = 8,
    // 9 was never written.
    BrowserAttempts = 10,
    PendingSignInBrowser = 11,
    RegistrationAddress = 12,
    RegistrationNetwork = 13,
    RealmRegistrationChanges = 14,
    ClientChanges = 15,
    PersonEmailCodes = 16,
    RealmEmailCodes = 17,
    SessionEmailCodes = 18,
    SectorReads = 19,
    ClientPushes = 20,
    RecoveryCode = 21,
    SignInLinkAddress = 22,
    SignInLinkCaller = 23,
    SignInLinkNetwork = 24,
    RealmSignInLinks = 25,
    PasswordResetCaller = 26,
    PasswordResetNetwork = 27,
    PasswordResetAddress = 28,
    RealmPasswordResets = 29,
    // 30 is kept for a browser the realm knows, which asks for a password.
    SignInLinkSpend = 31,
    KeyCopyNotices = 32,
    /// Of codes drawn and codes used, together.
    RecoveryCodeNotices = 33,
}

/// Digests what the brake counts under. Each kind starts with a byte of its
/// own, and each part ends with a byte no text holds: no name anybody types
/// is counted as an address, and no address as a name.
fn digest_counter(
    app: &App,
    scope: RealmScope,
    kind: DigestKind,
    parts: &[&[u8]],
) -> Result<Vec<u8>, Failure> {
    let mut written = vec![kind as u8];
    for part in parts {
        written.extend_from_slice(part);
        written.push(0);
    }
    app.sealer
        .digest_typed_name(scope.tenant().as_uuid(), scope.realm().as_uuid(), &written)
        .map_err(|_| Failure::new(ErrorCode::CryptoUnavailable))
}

/// Adds one to `counter` in the bucket of `now`, unless the window holds
/// `most` already: then it adds nothing, and answers so.
async fn count_one_more(
    work: &mut dyn UnitOfWork,
    counter: &[u8],
    now: OffsetDateTime,
    most: u32,
) -> Result<bool, Failure> {
    Ok(work
        .record_attempt_within(counter, start_bucket(now), start_window(now), most)
        .await?)
}

/// As [`count_one_more`], in buckets of an hour over a day.
pub(crate) async fn count_one_more_in_day(
    work: &mut dyn UnitOfWork,
    counter: &[u8],
    now: OffsetDateTime,
    most: u32,
) -> Result<bool, Failure> {
    Ok(work
        .record_attempt_within(
            counter,
            start_long_bucket(now),
            start_long_window(now),
            most,
        )
        .await?)
}

/// As [`count_one_more`], over an hour.
async fn count_one_more_in_hour(
    work: &mut dyn UnitOfWork,
    counter: &[u8],
    now: OffsetDateTime,
    most: u32,
) -> Result<bool, Failure> {
    let bucket = start_bucket(now);
    let window = bucket - Duration::seconds(BUCKET_SECONDS * (HOUR_WINDOW_BUCKETS - 1));
    Ok(work
        .record_attempt_within(counter, bucket, window, most)
        .await?)
}

/// The two counters that lock a name for everyone: the day, then the window.
/// Whoever takes both takes them in this order: an unlock and a failure of
/// one name would otherwise each wait for the other.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest.
pub(crate) fn digest_name_locks(
    app: &App,
    scope: RealmScope,
    typed: &str,
) -> Result<[Vec<u8>; 2], Failure> {
    let typed = typed.as_bytes();
    Ok([
        digest_counter(app, scope, DigestKind::NameDaily, &[typed])?,
        digest_counter(app, scope, DigestKind::NameRecent, &[typed])?,
    ])
}

/// The keys of a browser that signed in with this name before: its own
/// count, apart from the guesses made on the name from elsewhere.
struct BrowserCounters {
    device: Uuid,
    attempts: Vec<u8>,
    recent: Vec<u8>,
    today: Vec<u8>,
}

/// The counters one attempt on a name is counted under: the name, its
/// address, and the browser of the person when the realm knows it.
pub(crate) struct Brake {
    name: Vec<u8>,
    name_today: Vec<u8>,
    address: Option<Vec<u8>>,
    /// How many attempts the address may make in the window, as the node set it.
    most_per_address: u32,
    address_and_name: Option<Vec<u8>>,
    browser: Option<BrowserCounters>,
}

impl Brake {
    /// The counters of an attempt on what was typed, from `caller`. Kept
    /// under a key the database does not hold: people type passwords into
    /// the wrong field.
    pub(crate) fn of(
        app: &App,
        scope: RealmScope,
        typed: &str,
        caller: Option<IpAddr>,
    ) -> Result<Self, Failure> {
        let address = caller.map(write_address_bucket);
        let address = address.as_deref().map(str::as_bytes);
        let [name_today, name] = digest_name_locks(app, scope, typed)?;
        let typed = typed.as_bytes();
        Ok(Self {
            name,
            name_today,
            address: address
                .map(|address| digest_counter(app, scope, DigestKind::AddressAttempts, &[address]))
                .transpose()?,
            most_per_address: app.settings.address_bounds.sign_in_attempts,
            address_and_name: address
                .map(|address| {
                    digest_counter(app, scope, DigestKind::AddressAndName, &[address, typed])
                })
                .transpose()?,
            browser: None,
        })
    }

    /// Counts the attempt under a browser the realm keeps for this person,
    /// apart from the name and from the address.
    pub(crate) fn count_browser_apart(
        &mut self,
        app: &App,
        scope: RealmScope,
        typed: &str,
        device: Uuid,
    ) -> Result<(), Failure> {
        let (browser, typed) = (device.as_bytes(), typed.as_bytes());
        self.browser = Some(BrowserCounters {
            device,
            attempts: digest_counter(app, scope, DigestKind::BrowserAttempts, &[browser])?,
            recent: digest_counter(app, scope, DigestKind::BrowserRecent, &[browser, typed])?,
            today: digest_counter(app, scope, DigestKind::BrowserDaily, &[browser, typed])?,
        });
        Ok(())
    }

    /// The device of the browser counted apart, if any.
    pub(crate) fn browser(&self) -> Option<Uuid> {
        self.browser.as_ref().map(|browser| browser.device)
    }

    /// Counts an attempt against its address, or refuses it once the address
    /// tried too often in the window: a hash is ours to pay, whatever name is
    /// typed. A browser the realm knows is counted under its mark instead: an
    /// address it shares does not hold it.
    pub(crate) async fn admit(
        &self,
        work: &mut dyn UnitOfWork,
        now: OffsetDateTime,
    ) -> Result<(), Failure> {
        let (counter, most) = match &self.browser {
            Some(browser) => (Some(&browser.attempts), MAX_RECENT_ATTEMPTS_PER_BROWSER),
            None => (self.address.as_ref(), self.most_per_address),
        };
        let Some(counter) = counter else {
            return Ok(());
        };
        if count_one_more(work, counter, now, most).await? {
            Ok(())
        } else {
            Err(Failure::new(ErrorCode::HashingBusy))
        }
    }

    /// Tells whether the name is locked for this attempt. A known browser
    /// answers for its own failures, and only for them.
    pub(crate) async fn is_name_locked(
        &self,
        work: &mut dyn UnitOfWork,
        now: OffsetDateTime,
    ) -> Result<bool, Failure> {
        let (window, day) = (start_window(now), start_long_window(now));
        if let Some(browser) = &self.browser {
            return Ok(
                is_locked(work.count_login_failures(&browser.recent, window).await?)
                    || work.count_login_failures(&browser.today, day).await?
                        >= MAX_DAILY_FAILURES_PER_BROWSER,
            );
        }
        let failed_for_the_name = work.count_login_failures(&self.name, window).await?;
        let failed_today = work.count_login_failures(&self.name_today, day).await?;
        let recently = match &self.address_and_name {
            // Known addresses are held to a few guesses each. The name alone is
            // held to a bound that guesses spread over many addresses reach.
            Some(by_both) => {
                is_locked(work.count_login_failures(by_both, window).await?)
                    || failed_for_the_name >= MAX_RECENT_FAILURES_PER_NAME
            }
            None => is_locked(failed_for_the_name),
        };
        Ok(recently || failed_today >= MAX_DAILY_FAILURES)
    }

    /// Counts a failed guess. Every failure counts in the day of the name: a
    /// known browser is spared the lock, not the count.
    pub(crate) async fn record_failure(
        &self,
        work: &mut dyn UnitOfWork,
        now: OffsetDateTime,
    ) -> Result<(), Failure> {
        let (bucket, hour) = (start_bucket(now), start_long_bucket(now));
        work.record_login_failure(&self.name_today, hour).await?;
        if let Some(browser) = &self.browser {
            work.record_login_failure(&browser.recent, bucket).await?;
            work.record_login_failure(&browser.today, hour).await?;
        } else {
            work.record_login_failure(&self.name, bucket).await?;
            if let Some(by_both) = &self.address_and_name {
                work.record_login_failure(by_both, bucket).await?;
            }
        }
        Ok(())
    }

    /// Clears the browser that proved the person. The count of the day of
    /// the name ages alone, so that a sign-in gives no guess back.
    pub(crate) async fn forget_browser_failures(
        &self,
        work: &mut dyn UnitOfWork,
    ) -> Result<(), Failure> {
        if let Some(browser) = &self.browser {
            work.forget_login_failures(&browser.recent).await?;
            work.forget_login_failures(&browser.today).await?;
        }
        Ok(())
    }
}

/// The counter of the sign-ins left waiting by `kept`, a browser the realm
/// keeps, or else by the address of `caller`, each of a kind of its own: none
/// is counted as an attempt to sign in.
fn digest_pending_sign_in_counter(
    app: &App,
    scope: RealmScope,
    kept: Option<Uuid>,
    caller: Option<IpAddr>,
) -> Result<Option<Vec<u8>>, Failure> {
    let Some(device) = kept else {
        return caller
            .map(|caller| {
                let kind = DigestKind::PendingSignInAddress;
                digest_counter(app, scope, kind, &[write_address_bucket(caller).as_bytes()])
            })
            .transpose();
    };
    // Without the zero that ends each part in `digest_counter`: with one,
    // these counts would start again.
    let mut written = vec![DigestKind::PendingSignInBrowser as u8];
    written.extend_from_slice(device.as_bytes());
    app.sealer
        .digest_typed_name(scope.tenant().as_uuid(), scope.realm().as_uuid(), &written)
        .map(Some)
        .map_err(|_| Failure::new(ErrorCode::CryptoUnavailable))
}

/// Counts one more sign-in left waiting by the caller, in the unit of work
/// that keeps it, or refuses it once the caller left too many in the window.
/// A browser the realm keeps for someone is counted under its device: an
/// address it shares does not hold it. Its mark is not proven here, since no
/// name is typed yet, but its device is a random number only that browser
/// was given, and a device the realm does not keep counts for nothing. An
/// address unknown is not counted, as the brake does not count it.
///
/// # Errors
///
/// Returns [`ErrorCode::SignInRequestsTooFrequent`], or the storage failure.
pub(crate) async fn admit_pending_sign_in(
    app: &App,
    work: &mut dyn UnitOfWork,
    caller: Option<IpAddr>,
    known_browsers: &[DeviceMark],
) -> Result<(), Failure> {
    let now = app.now();
    let devices: Vec<Uuid> = known_browsers
        .iter()
        .take(MOST_MARKS)
        .map(|mark| mark.device)
        .collect();
    let live = if devices.is_empty() {
        Vec::new()
    } else {
        work.read_live_browsers(&devices, now).await?
    };
    // Of the marks the realm keeps, the first of the cookie: the latest.
    let kept = devices
        .into_iter()
        .find(|device| live.iter().any(|browser| browser.device == *device));
    let Some(counter) = digest_pending_sign_in_counter(app, work.scope(), kept, caller)? else {
        return Ok(());
    };
    let most = app.settings.address_bounds.pending_sign_ins;
    if count_one_more(work, &counter, now, most).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::SignInRequestsTooFrequent))
    }
}

/// The counters of the registrations of `caller`: its address, and the /48
/// of an IPv6 caller, each of a kind of its own. No registration is counted
/// as an attempt to sign in.
fn digest_registration_counters(
    app: &App,
    scope: RealmScope,
    caller: IpAddr,
) -> Result<Vec<(Vec<u8>, u32)>, Failure> {
    let address = write_address_bucket(caller);
    let kind = DigestKind::RegistrationAddress;
    let mut counters = vec![(
        digest_counter(app, scope, kind, &[address.as_bytes()])?,
        app.settings.address_bounds.registrations,
    )];
    if let Some(network) = write_network_bucket(caller) {
        let kind = DigestKind::RegistrationNetwork;
        counters.push((
            digest_counter(app, scope, kind, &[network.as_bytes()])?,
            MAX_RECENT_REGISTRATIONS_PER_NETWORK,
        ));
    }
    Ok(counters)
}

/// Counts one more registration from `caller`, or refuses it once its
/// address, or the /48 of an IPv6 caller, registered too often in the
/// window: it is counted before the metadata is read and before any key is
/// checked. Refused, the unit of work is to be dropped with what it
/// counted. An address unknown is not counted, as the brake does not count it.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationsTooFrequent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_registration(
    app: &App,
    work: &mut dyn UnitOfWork,
    caller: Option<IpAddr>,
) -> Result<(), Failure> {
    let Some(caller) = caller else {
        return Ok(());
    };
    let now = app.now();
    for (counter, most) in digest_registration_counters(app, work.scope(), caller)? {
        if !count_one_more(work, &counter, now, most).await? {
            return Err(Failure::new(ErrorCode::RegistrationsTooFrequent));
        }
    }
    Ok(())
}

/// The counter of the changes of registrations in the realm, of a kind no
/// other counter has.
fn digest_registration_changes_counter(app: &App, scope: RealmScope) -> Result<Vec<u8>, Failure> {
    digest_counter(app, scope, DigestKind::RealmRegistrationChanges, &[])
}

/// Counts one more change of a registration of the realm, from wherever it
/// comes, or refuses it once the realm took `most` in its day: a client
/// may rewrite itself in a loop from many addresses, and each change is
/// written to the chain of the realm. The counter is the realm's alone, of
/// a kind no other counter has.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationBudgetSpent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_registration_change(
    app: &App,
    work: &mut dyn UnitOfWork,
    most: u32,
) -> Result<(), Failure> {
    let counter = digest_registration_changes_counter(app, work.scope())?;
    if count_one_more_in_day(work, &counter, app.now(), most).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RegistrationBudgetSpent))
    }
}

/// Counts one more read of the document of a sector in the realm, or
/// refuses it once the realm read `most` in its day, `most` being the
/// registrations it takes in a day. A read is counted before it goes out,
/// whether it answers or not.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationBudgetSpent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_sector_read(
    app: &App,
    work: &mut dyn UnitOfWork,
    most: u32,
) -> Result<(), Failure> {
    let counter = digest_sector_read_counter(app, work.scope())?;
    if count_one_more_in_day(work, &counter, app.now(), most).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RegistrationBudgetSpent))
    }
}

/// The counter of the reads of the documents of sectors in the realm, of a
/// kind no other counter has.
fn digest_sector_read_counter(app: &App, scope: RealmScope) -> Result<Vec<u8>, Failure> {
    digest_counter(app, scope, DigestKind::SectorReads, &[])
}

/// The counter of the changes of the registration of `client_id`, of a kind
/// of its own: no change of one client is counted as anything else.
fn digest_client_change_counter(
    app: &App,
    scope: RealmScope,
    client_id: &str,
) -> Result<Vec<u8>, Failure> {
    let kind = DigestKind::ClientChanges;
    digest_counter(app, scope, kind, &[client_id.as_bytes()])
}

/// Counts one more change of the registration of `client_id`, from wherever
/// it comes, or refuses it once the client asked for
/// [`MAX_DAILY_CHANGES_PER_CLIENT`] in its day. It is counted before the
/// body is read: a body that cannot be read spends the count of its client,
/// and nothing of the changes the realm takes.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationChangesSpent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_client_change(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<(), Failure> {
    let counter = digest_client_change_counter(app, work.scope(), client_id)?;
    if count_one_more_in_day(work, &counter, app.now(), MAX_DAILY_CHANGES_PER_CLIENT).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RegistrationChangesSpent))
    }
}

/// The counter of the codes sent to `person` to prove their address, of a
/// kind of its own.
fn digest_email_code_counter(
    app: &App,
    scope: RealmScope,
    person: Uuid,
) -> Result<Vec<u8>, Failure> {
    let kind = DigestKind::PersonEmailCodes;
    digest_counter(app, scope, kind, &[person.as_bytes()])
}

/// The counter of the codes `session` asked for, of a kind of its own.
fn digest_session_email_code_counter(
    app: &App,
    scope: RealmScope,
    session: Uuid,
) -> Result<Vec<u8>, Failure> {
    let kind = DigestKind::SessionEmailCodes;
    digest_counter(app, scope, kind, &[session.as_bytes()])
}

/// Counts one more code sent to prove the address of `person` at the ask of
/// `session`: against the session, then the person. It is refused once the
/// session asked for [`MAX_DAILY_EMAIL_CODES_PER_SESSION`] in its day, or
/// the person was sent [`MAX_DAILY_EMAIL_CODES`], and then the person is
/// told first. What it answers tells nothing of who else has the address.
/// Refused, it adds nothing; and a code that is not sent in the end counts
/// for nothing, its unit of work being dropped.
///
/// The session is counted first: one at its bound writes and locks nothing,
/// and the count of the person, read then without a lock, holds up no other
/// session of hers. A session under its bound is counted before the person:
/// refused for the person, that count goes with its unit of work, a write
/// for nothing on a row no other session waits for.
///
/// # Errors
///
/// Returns [`ErrorCode::EmailCodesSpent`],
/// [`ErrorCode::EmailSessionCodesSpent`], [`ErrorCode::CryptoUnavailable`]
/// when the sealer cannot digest, or the storage failure.
pub(crate) async fn admit_email_code(
    app: &App,
    work: &mut dyn UnitOfWork,
    session: Uuid,
    person: Uuid,
) -> Result<(), Failure> {
    let scope = work.scope();
    let of_session = digest_session_email_code_counter(app, scope, session)?;
    let of_person = digest_email_code_counter(app, scope, person)?;
    let now = app.now();
    if !count_one_more_in_day(work, &of_session, now, MAX_DAILY_EMAIL_CODES_PER_SESSION).await? {
        let sent = work
            .count_login_failures(&of_person, start_long_window(now))
            .await?;
        return Err(Failure::new(if sent >= MAX_DAILY_EMAIL_CODES {
            ErrorCode::EmailCodesSpent
        } else {
            ErrorCode::EmailSessionCodesSpent
        }));
    }
    if count_one_more_in_day(work, &of_person, now, MAX_DAILY_EMAIL_CODES).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::EmailCodesSpent))
    }
}

/// The counter of the notices of one `kind` a person is mailed.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest.
pub(crate) fn digest_notice_counter(
    app: &App,
    scope: RealmScope,
    kind: DigestKind,
    person: Uuid,
) -> Result<Vec<u8>, Failure> {
    digest_counter(app, scope, kind, &[person.as_bytes()])
}

/// The counter of the pushes of `client_id`, of a kind of its own.
fn digest_client_push_counter(
    app: &App,
    scope: RealmScope,
    client_id: &str,
) -> Result<Vec<u8>, Failure> {
    let kind = DigestKind::ClientPushes;
    digest_counter(app, scope, kind, &[client_id.as_bytes()])
}

/// Counts one more request `client_id` pushes, or refuses it once the
/// client pushed as many in the window as the node lets it. Refused, it
/// adds nothing.
///
/// # Errors
///
/// Returns [`ErrorCode::PushesTooFrequent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_client_push(
    app: &App,
    work: &mut dyn UnitOfWork,
    client_id: &str,
) -> Result<(), Failure> {
    let counter = digest_client_push_counter(app, work.scope(), client_id)?;
    let most = app.settings.pushes_per_client;
    if count_one_more(work, &counter, app.now(), most).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::PushesTooFrequent))
    }
}

/// What the codes of a realm come to once one more is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RealmEmailCodes {
    Left,
    /// It took the last place: those whose day ends make room again, and
    /// another may take the last then.
    LastSpent,
}

/// The counter of the codes sent to the people of the realm, of a kind no
/// other counter has.
fn digest_realm_email_code_counter(app: &App, scope: RealmScope) -> Result<Vec<u8>, Failure> {
    digest_counter(app, scope, DigestKind::RealmEmailCodes, &[])
}

/// Counts one more code sent to anybody of the realm, or refuses it once the
/// realm was sent as many in its day as the node lets it. It is counted
/// after those of the session and the person and before the challenge, by
/// every unit of work that takes them: none waits for another that waits for
/// it. Refused, it adds nothing.
///
/// # Errors
///
/// Returns [`ErrorCode::EmailRealmCodesSpent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_realm_email_code(
    app: &App,
    work: &mut dyn UnitOfWork,
) -> Result<RealmEmailCodes, Failure> {
    let counter = digest_realm_email_code_counter(app, work.scope())?;
    let (now, most) = (app.now(), app.settings.email_codes_per_realm);
    if !count_one_more_in_day(work, &counter, now, most).await? {
        return Err(Failure::new(ErrorCode::EmailRealmCodesSpent));
    }
    let spent = work
        .count_login_failures(&counter, start_long_window(now))
        .await?;
    Ok(if spent < most {
        RealmEmailCodes::Left
    } else {
        RealmEmailCodes::LastSpent
    })
}

/// The counters of the links to sign in that cover a day: those asked for
/// `typed`, and those mailed to anybody of the realm.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest.
pub(crate) fn list_link_counters(
    app: &App,
    scope: RealmScope,
    typed: &str,
    now: OffsetDateTime,
) -> Result<LinkCounters, Failure> {
    let kind = DigestKind::SignInLinkAddress;
    Ok(LinkCounters {
        address: digest_counter(app, scope, kind, &[typed.as_bytes()])?,
        realm: digest_counter(app, scope, DigestKind::RealmSignInLinks, &[])?,
        window_start: start_long_window(now),
    })
}

/// The counters of the links `caller` asks for: the /48 of an IPv6 caller,
/// then its address, each of a kind of its own.
fn digest_link_caller_counters(
    app: &App,
    scope: RealmScope,
    caller: IpAddr,
) -> Result<Vec<(Vec<u8>, u32)>, Failure> {
    let mut counters = Vec::with_capacity(2);
    if let Some(network) = write_network_bucket(caller) {
        let kind = DigestKind::SignInLinkNetwork;
        counters.push((
            digest_counter(app, scope, kind, &[network.as_bytes()])?,
            MAX_HOURLY_SIGN_IN_LINKS_PER_NETWORK,
        ));
    }
    let address = write_address_bucket(caller);
    let kind = DigestKind::SignInLinkCaller;
    counters.push((
        digest_counter(app, scope, kind, &[address.as_bytes()])?,
        MAX_HOURLY_SIGN_IN_LINKS_PER_CALLER,
    ));
    Ok(counters)
}

/// Counts one more link to sign in asked for by `caller`, for the address
/// `counters` were made from, whether or not it is anybody's. Refused, the
/// unit of work is to be dropped with what it counted. A caller unknown is
/// not counted, as the brake does not count it.
///
/// # Errors
///
/// Returns [`ErrorCode::SignInRequestsTooFrequent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_sign_in_link(
    app: &App,
    work: &mut dyn UnitOfWork,
    caller: Option<IpAddr>,
    counters: &LinkCounters,
) -> Result<(), Failure> {
    let refused = || Failure::new(ErrorCode::SignInRequestsTooFrequent);
    let now = app.now();
    if let Some(caller) = caller {
        for (counter, most) in digest_link_caller_counters(app, work.scope(), caller)? {
            if !count_one_more_in_hour(work, &counter, now, most).await? {
                return Err(refused());
            }
        }
    }
    let most = MAX_DAILY_SIGN_IN_LINKS_PER_ADDRESS;
    if count_one_more_in_day(work, &counters.address, now, most).await? {
        Ok(())
    } else {
        Err(refused())
    }
}

/// A counter, and the most its window holds.
type Counted = (Vec<u8>, u32);

/// The counters a link to set a password is asked under, each of a kind of its
/// own: the address of `caller` and the /48 of an IPv6 one, then the address
/// `typed`, whose window is the day.
fn list_reset_counters(
    app: &App,
    scope: RealmScope,
    caller: Option<IpAddr>,
    typed: &str,
) -> Result<(Vec<Counted>, Counted), Failure> {
    let count = |kind, counted: &str, most| -> Result<_, Failure> {
        let counter = digest_counter(app, scope, kind, &[counted.as_bytes()])?;
        Ok((counter, most))
    };
    let mut callers = Vec::with_capacity(2);
    if let Some(caller) = caller.map(write_address_bucket) {
        let most = MAX_RECENT_PASSWORD_RESETS_PER_CALLER;
        callers.push(count(DigestKind::PasswordResetCaller, &caller, most)?);
    }
    if let Some(network) = caller.and_then(write_network_bucket) {
        let most = MAX_RECENT_PASSWORD_RESETS_PER_NETWORK;
        callers.push(count(DigestKind::PasswordResetNetwork, &network, most)?);
    }
    let most = MAX_DAILY_PASSWORD_RESETS_PER_ADDRESS;
    let address = count(DigestKind::PasswordResetAddress, typed, most)?;
    Ok((callers, address))
}

/// Counts one more link to set a password asked for by `caller` for `typed`,
/// whether or not it is anybody's, and answers whether each count had room.
/// The first that had none stops it, and those before stay counted: the unit
/// of work is to be committed either way. A caller unknown is not counted.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or
/// the storage failure.
pub(crate) async fn count_password_reset(
    app: &App,
    work: &mut dyn UnitOfWork,
    caller: Option<IpAddr>,
    typed: &str,
) -> Result<bool, Failure> {
    let (callers, (address, most)) = list_reset_counters(app, work.scope(), caller, typed)?;
    let now = app.now();
    for (counter, most) in callers {
        if !count_one_more(work, &counter, now, most).await? {
            return Ok(false);
        }
    }
    count_one_more_in_day(work, &address, now, most).await
}

/// The counter of the links to set a password mailed to the people of the
/// realm, of a kind of its own.
///
/// # Errors
///
/// Returns [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest.
pub(crate) fn digest_realm_reset_counter(app: &App, scope: RealmScope) -> Result<Vec<u8>, Failure> {
    digest_counter(app, scope, DigestKind::RealmPasswordResets, &[])
}

/// The counter of the links `caller` tries to spend, of a kind of its own.
fn digest_link_spend_counter(
    app: &App,
    scope: RealmScope,
    caller: IpAddr,
) -> Result<Vec<u8>, Failure> {
    let address = write_address_bucket(caller);
    let kind = DigestKind::SignInLinkSpend;
    digest_counter(app, scope, kind, &[address.as_bytes()])
}

/// Counts one more try of `caller` at spending a link, right or wrong, or
/// refuses it once it tried too often in the hour. A caller unknown is not
/// counted.
///
/// # Errors
///
/// Returns [`ErrorCode::SignInRequestsTooFrequent`],
/// [`ErrorCode::CryptoUnavailable`] when the sealer cannot digest, or the
/// storage failure.
pub(crate) async fn admit_link_spend(
    app: &App,
    work: &mut dyn UnitOfWork,
    caller: Option<IpAddr>,
) -> Result<(), Failure> {
    let Some(caller) = caller else {
        return Ok(());
    };
    let counter = digest_link_spend_counter(app, work.scope(), caller)?;
    let most = MAX_HOURLY_LINK_SPENDS_PER_CALLER;
    if count_one_more_in_hour(work, &counter, app.now(), most).await? {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::SignInRequestsTooFrequent))
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use std::net::IpAddr;

    use super::{
        Brake, DigestKind, digest_client_change_counter, digest_client_push_counter,
        digest_email_code_counter, digest_link_caller_counters, digest_link_spend_counter,
        digest_notice_counter, digest_pending_sign_in_counter, digest_realm_email_code_counter,
        digest_realm_reset_counter, digest_registration_changes_counter,
        digest_registration_counters, digest_sector_read_counter,
        digest_session_email_code_counter, is_locked, list_link_counters, list_reset_counters,
        start_bucket, start_window, write_address_bucket,
    };
    use crate::login::steps::recovery::digest_recovery_code;
    use crate::oidc::scenario::Scenario;

    /// A kind, its byte and all that follows it, both spelled out, and the
    /// digest the brake makes.
    type Form<'a> = (DigestKind, u8, &'a [u8], Option<&'a [u8]>);

    /// The form of every kind: one left out does not compile.
    macro_rules! list_forms {
        ($($kind:ident: $byte:literal, $rest:literal, $counter:expr;)*) => {{
            const fn _name_every_kind(kind: DigestKind) {
                match kind {
                    // The mark is written in `device.rs`, where its own test is.
                    DigestKind::BrowserMark $(| DigestKind::$kind)* => {}
                }
            }
            [$((DigestKind::$kind, $byte, $rest, $counter)),*]
        }};
    }

    #[test]
    fn each_kind_of_digest_is_written_as_it_always_was() {
        let scenario = Scenario::start();
        let (app, scope) = (&scenario.app, scenario.scope);
        let caller: IpAddr = "2001:db8:1:2::7".parse().expect("an address");
        let device = Uuid::from_bytes(*b"browser-16-bytes");
        let person = Uuid::from_bytes(*b"person--16-bytes");
        let session = Uuid::from_bytes(*b"session-16-bytes");
        let mut brake = Brake::of(app, scope, "ada", Some(caller)).expect("the counters");
        brake
            .count_browser_apart(app, scope, "ada", device)
            .expect("the counters");
        let browser = brake.browser.expect("a known browser");
        let registered = digest_registration_counters(app, scope, caller).expect("the counters");
        let [(address, _), (network, _)] = &registered[..] else {
            panic!("the address, and its /48");
        };
        let pending = |kept| digest_pending_sign_in_counter(app, scope, kept, Some(caller));
        let from_address = pending(None).expect("a counter");
        let from_browser = pending(Some(device)).expect("a counter");
        let realm_changes = digest_registration_changes_counter(app, scope).expect("a counter");
        let client_changes = digest_client_change_counter(app, scope, "webapp").expect("a counter");
        let person_codes = digest_email_code_counter(app, scope, person).expect("a counter");
        let realm_codes = digest_realm_email_code_counter(app, scope).expect("a counter");
        let session_codes =
            digest_session_email_code_counter(app, scope, session).expect("a counter");
        let reads = digest_sector_read_counter(app, scope).expect("a counter");
        let pushes = digest_client_push_counter(app, scope, "webapp").expect("a counter");
        let recovery =
            digest_recovery_code(app, scope, person, &Zeroizing::new(*b"code---15-bytes"));
        let recovery = recovery.expect("a digest");
        let links = list_link_counters(app, scope, "ada@example.org", app.now());
        let links = links.expect("the counters");
        let asked = digest_link_caller_counters(app, scope, caller).expect("the counters");
        let [(asked_from, 60), (asked_by, 20)] = &asked[..] else {
            panic!("the /48, then the address");
        };
        let spends = digest_link_spend_counter(app, scope, caller).expect("a counter");
        let resets = list_reset_counters(app, scope, Some(caller), "ada@example.org");
        let (resets, (reset_of, _)) = resets.expect("the counters");
        let [(reset_by, 10), (reset_from, 30)] = &resets[..] else {
            panic!("the address, then its /48");
        };
        let realm_resets = digest_realm_reset_counter(app, scope).expect("a counter");
        let notices = [DigestKind::KeyCopyNotices, DigestKind::RecoveryCodeNotices]
            .map(|kind| digest_notice_counter(app, scope, kind, person).expect("a counter"));
        let [key_copies, of_codes] = notices;

        let digest = |byte: u8, rest: &[u8]| {
            let (tenant, realm) = (scope.tenant().as_uuid(), scope.realm().as_uuid());
            let written = [&[byte][..], rest].concat();
            let digest = app.sealer.digest_typed_name(tenant, realm, &written);
            digest.expect("a digest")
        };
        let forms: [Form; _] = list_forms! {
            NameRecent: 1, b"ada\0", Some(&brake.name);
            AddressAttempts: 2, b"2001:db8:1:2::/64\0", brake.address.as_deref();
            AddressAndName: 3, b"2001:db8:1:2::/64\0ada\0", brake.address_and_name.as_deref();
            PendingSignInAddress: 4, b"2001:db8:1:2::/64\0", from_address.as_deref();
            NameDaily: 5, b"ada\0", Some(&brake.name_today);
            BrowserRecent: 6, b"browser-16-bytes\0ada\0", Some(&browser.recent);
            BrowserDaily: 7, b"browser-16-bytes\0ada\0", Some(&browser.today);
            BrowserAttempts: 10, b"browser-16-bytes\0", Some(&browser.attempts);
            PendingSignInBrowser: 11, b"browser-16-bytes", from_browser.as_deref();
            RegistrationAddress: 12, b"2001:db8:1:2::/64\0", Some(address);
            RegistrationNetwork: 13, b"2001:db8:1::/48\0", Some(network);
            RealmRegistrationChanges: 14, b"", Some(&realm_changes);
            ClientChanges: 15, b"webapp\0", Some(&client_changes);
            PersonEmailCodes: 16, b"person--16-bytes\0", Some(&person_codes);
            RealmEmailCodes: 17, b"", Some(&realm_codes);
            SessionEmailCodes: 18, b"session-16-bytes\0", Some(&session_codes);
            SectorReads: 19, b"", Some(&reads);
            ClientPushes: 20, b"webapp\0", Some(&pushes);
            RecoveryCode: 21, b"person--16-bytescode---15-bytes", Some(&recovery);
            SignInLinkAddress: 22, b"ada@example.org\0", Some(&links.address);
            SignInLinkCaller: 23, b"2001:db8:1:2::/64\0", Some(asked_by);
            SignInLinkNetwork: 24, b"2001:db8:1::/48\0", Some(asked_from);
            RealmSignInLinks: 25, b"", Some(&links.realm);
            PasswordResetCaller: 26, b"2001:db8:1:2::/64\0", Some(reset_by);
            PasswordResetNetwork: 27, b"2001:db8:1::/48\0", Some(reset_from);
            PasswordResetAddress: 28, b"ada@example.org\0", Some(&reset_of);
            RealmPasswordResets: 29, b"", Some(&realm_resets);
            SignInLinkSpend: 31, b"2001:db8:1:2::/64\0", Some(&spends);
            KeyCopyNotices: 32, b"person--16-bytes\0", Some(&key_copies);
            RecoveryCodeNotices: 33, b"person--16-bytes\0", Some(&of_codes);
        };
        for (kind, byte, rest, counter) in forms {
            assert_eq!(counter, Some(&digest(byte, rest)[..]), "{kind:?}");
        }

        let ipv4: IpAddr = "203.0.113.7".parse().expect("an address");
        let most = app.settings.address_bounds.registrations;
        assert_eq!(
            digest_registration_counters(app, scope, ipv4),
            Ok(vec![(digest(12, b"203.0.113.7\0"), most)]),
            "an IPv4 address has no network beyond itself"
        );
        let resets = list_reset_counters(app, scope, Some(ipv4), "").expect("the counters");
        assert_eq!(resets.0, [(digest(26, b"203.0.113.7\0"), 10)]);
    }

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).expect("an instant in range")
    }

    #[test]
    fn an_instant_falls_in_the_five_minute_bucket_that_holds_it() {
        assert_eq!(start_bucket(at(1_200)), at(1_200));
        assert_eq!(start_bucket(at(1_499)), at(1_200));
        assert_eq!(start_bucket(at(1_500)), at(1_500));
    }

    #[test]
    fn the_window_is_the_current_bucket_and_the_one_before() {
        assert_eq!(start_window(at(1_499)), at(900));
        assert_eq!(start_window(at(1_500)), at(1_200));
    }

    #[test]
    fn the_fifth_failure_locks() {
        assert!(!is_locked(4));
        assert!(is_locked(5));
    }

    #[test]
    fn an_ipv6_network_of_one_subscriber_is_counted_as_one_address() {
        let read = |text: &str| text.parse::<IpAddr>().expect("an address");
        assert_eq!(
            write_address_bucket(read("2001:db8:1:2:aaaa::1")),
            write_address_bucket(read("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        assert_ne!(
            write_address_bucket(read("2001:db8:1:2::1")),
            write_address_bucket(read("2001:db8:1:3::1"))
        );
        assert_eq!(
            write_address_bucket(read("::ffff:203.0.113.7")),
            write_address_bucket(read("203.0.113.7")),
            "an IPv4 address a dual listener writes as IPv6 is itself"
        );
        assert_ne!(
            write_address_bucket(read("203.0.113.7")),
            write_address_bucket(read("203.0.113.8"))
        );
    }
}

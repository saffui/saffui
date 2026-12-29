//! The `serve` command: read the settings, bind both planes, serve until a
//! signal asks to stop.

use std::ffi::OsString;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use actix_rt::System;
use actix_rt::signal::unix::{SignalKind, signal};
use clap::Args;
use crypto::adapters::{SharedProvider, name_link_library};
use pgcore::connect::{Authorities, ConnectionPlan};
use saffui_core::events::webhooks::deliver::Courier;
use saffui_core::settings::{MailService, PasswordResets, RegistrationParity, Settings};
use server::serve::{
    BindError, BoundPlanes, DEFAULT_DRAIN_TIMEOUT_SECONDS, PlaneAddresses, ShutdownOptions,
    bind_planes,
};

use crate::cli::output::neutralize;
use crate::config::crypto::{RootKeyError, resolve_root_key};
use crate::config::database::{
    DATABASE_POOL_SIZE, DATABASE_TLS, DATABASE_URL, DatabaseSettingsError, RELAY, RETENTION,
    RelayPlan, RelaySettingError, RetentionPlan, RetentionSettingError, resolve_connection,
    resolve_database_authorities, resolve_pool_settings, resolve_relay, resolve_retention,
};
use crate::config::egress::{EgressError, describe_egress, resolve_egress};
use crate::config::files::describe_library_roots;
use crate::config::hashing::{PASSWORD_HASHERS, PasswordHashersError, resolve_password_hashers};
use crate::config::mail::{MailSettingsError, SMTP_URL, describe_service, resolve_mail};
use crate::config::origin::{PUBLIC_ORIGIN, PublicOriginSettingError, resolve_public_origin};
use crate::config::parity::{ParitySettingError, REGISTRATION_PARITY, resolve_registration_parity};
use crate::config::provider::{CRYPTO_PROVIDER, CryptoProviderError, resolve_crypto_provider};
use crate::config::proxy::resolve_trusted_proxies;
use crate::config::ranges::RangesError;
use crate::config::resets::{PASSWORD_RESETS, ResetsSettingError, resolve_password_resets};
use crate::config::sign_in::{SignInPolicySettingError, resolve_sign_in_policy};
use crate::config::subjects::{PairwiseSettingError, resolve_pairwise_subjects};
use crate::config::throttle::{
    ADMIN_UNAUTHENTICATED, AdminBoundsError, BoundError, list_changed_bounds,
    resolve_address_bounds, resolve_admin_bounds, resolve_email_codes_per_realm,
    resolve_password_resets_per_realm, resolve_push_bounds, resolve_sign_in_links_per_realm,
};
use crate::config::trust::{TrustRootsError, resolve_trust_roots};
use crate::jobs::{self, Relaying};
use store::retention::PgRetention;
use tracing::{info, warn};

use crate::config::serving::{
    DATA_PLANE, DRAIN_DELAY, OPS_PLANE, ServingSettingsError, Setting, resolve_serving_settings,
};
use crate::telemetry;
use crate::wiring::{
    Cryptography, Reading, Sealing, StartupRefusal, Wired, WiredRelay, WiringError, wire_product,
    wire_relay,
};

#[derive(Args)]
pub(crate) struct ServeOptions {
    #[arg(
        long,
        value_name = "ADDRESS",
        help = describe_setting("Address of the data plane", &DATA_PLANE)
    )]
    listen: Option<String>,
    #[arg(
        long,
        value_name = "ADDRESS",
        help = describe_setting("Address of the operations plane", &OPS_PLANE)
    )]
    ops_listen: Option<String>,
    #[arg(
        long,
        value_name = "SECONDS",
        help = describe_setting("Delay between failing readiness and stopping", &DRAIN_DELAY)
    )]
    drain_delay: Option<String>,
    #[arg(
        long,
        value_name = "ORIGIN",
        help = format!("Where the public reaches this deployment, as https://host[:port]. Required [env: {PUBLIC_ORIGIN}]")
    )]
    public_origin: Option<String>,
    #[arg(
        long,
        value_name = "MODE",
        help = format!("How the database link is protected: disable, require or verify-full [env: {DATABASE_TLS}]")
    )]
    database_tls: Option<String>,
    #[arg(
        long,
        value_name = "CONNECTIONS",
        help = describe_setting("Connections this node keeps to the database", &DATABASE_POOL_SIZE)
    )]
    database_pool_size: Option<String>,
    #[arg(
        long,
        value_name = "HASHERS",
        help = describe_setting("Passwords this node hashes at once, half of them for one realm at most", &PASSWORD_HASHERS)
    )]
    password_hashers: Option<String>,
    #[arg(
        long,
        value_name = "LIBRARY",
        help = describe_setting("Cryptographic library that seals, signs and draws", &CRYPTO_PROVIDER)
    )]
    crypto_provider: Option<String>,
}

pub(crate) fn describe_setting<T: fmt::Display>(purpose: &str, setting: &Setting<T>) -> String {
    format!(
        "{purpose} [env: {}] [default: {}]",
        setting.variable, setting.default
    )
}

/// Runs `serve` to its end and returns the exit code of the process.
pub(crate) fn run_command(options: &ServeOptions) -> ExitCode {
    match serve_until_signal(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // A write that fails here has nowhere left to be told: the code still tells.
            let _ = writeln!(io::stderr(), "error: {error}");
            error.exit_code()
        }
    }
}

enum ServeError {
    Settings(ServingSettingsError),
    Features(saffui_core::features::InvalidFeatures),
    Origin(PublicOriginSettingError),
    Ranges(RangesError),
    Egress(EgressError),
    Bounds(BoundError),
    AdminBounds(AdminBoundsError),
    Hashers(PasswordHashersError),
    Library(CryptoProviderError),
    Database(DatabaseSettingsError),
    Retention(RetentionSettingError),
    Relay(RelaySettingError),
    Pairwise(PairwiseSettingError),
    Parity(ParitySettingError),
    Resets(ResetsSettingError),
    SignInPolicy(SignInPolicySettingError),
    Mail(MailSettingsError),
    TrustRoots(TrustRootsError),
    RootKey(RootKeyError),
    Wiring(WiringError),
    Refused(StartupRefusal),
    Bind(BindError),
    Serving(io::Error),
}

impl ServeError {
    fn exit_code(&self) -> ExitCode {
        match self {
            // A setting that cannot be used is a usage error, option or variable alike.
            Self::Features(_)
            | Self::Settings(_)
            | Self::Origin(_)
            | Self::Ranges(_)
            | Self::Egress(_)
            | Self::Bounds(_)
            | Self::AdminBounds(_)
            | Self::Hashers(_)
            | Self::Library(_)
            | Self::Database(_)
            | Self::Retention(_)
            | Self::Relay(_)
            | Self::Pairwise(_)
            | Self::Parity(_)
            | Self::Resets(_)
            | Self::SignInPolicy(_)
            | Self::Mail(_)
            | Self::TrustRoots(_)
            | Self::RootKey(_) => ExitCode::from(2),
            Self::Wiring(_) | Self::Refused(_) | Self::Bind(_) | Self::Serving(_) => {
                ExitCode::FAILURE
            }
        }
    }
}

impl fmt::Display for ServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Features(error) => write!(formatter, "{error}"),
            Self::Settings(error) => error.fmt(formatter),
            Self::Origin(error) => error.fmt(formatter),
            Self::Ranges(error) => error.fmt(formatter),
            Self::Egress(error) => error.fmt(formatter),
            Self::Bounds(error) => error.fmt(formatter),
            Self::AdminBounds(error) => error.fmt(formatter),
            Self::Hashers(error) => error.fmt(formatter),
            Self::Library(error) => error.fmt(formatter),
            Self::Database(error) => error.fmt(formatter),
            Self::Retention(error) => error.fmt(formatter),
            Self::Relay(error) => error.fmt(formatter),
            Self::Pairwise(error) => error.fmt(formatter),
            Self::Parity(error) => error.fmt(formatter),
            Self::Resets(error) => error.fmt(formatter),
            Self::SignInPolicy(error) => error.fmt(formatter),
            Self::Mail(error) => error.fmt(formatter),
            Self::TrustRoots(error) => error.fmt(formatter),
            Self::RootKey(error) => error.fmt(formatter),
            Self::Wiring(error) => error.fmt(formatter),
            Self::Refused(error) => {
                let told = neutralize(&error.to_string());
                write!(formatter, "refusing to serve: {told}")
            }
            Self::Bind(BindError { address, source }) => {
                write!(formatter, "cannot listen on {address}: {source}")
            }
            Self::Serving(source) => write!(formatter, "cannot serve: {source}"),
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "each setting of the node read in turn, before the journal starts"
)]
fn serve_until_signal(options: &ServeOptions) -> Result<(), ServeError> {
    let settings = resolve_serving_settings(
        options.listen.as_deref(),
        options.ops_listen.as_deref(),
        options.drain_delay.as_deref(),
        read_variable,
    )
    .map_err(ServeError::Settings)?;
    let public_origin = resolve_public_origin(options.public_origin.as_deref(), read_variable)
        .map_err(ServeError::Origin)?;
    let features = saffui_core::features::Features::read(
        read_variable("SAFFUI_FEATURES")
            .as_deref()
            .unwrap_or_default(),
        &public_origin,
    )
    .map_err(ServeError::Features)?;
    let pool = resolve_pool_settings(options.database_pool_size.as_deref(), read_variable)
        .map_err(ServeError::Database)?;
    let root_key = resolve_root_key(read_variable).map_err(ServeError::RootKey)?;
    let trusted_proxies = resolve_trusted_proxies(read_variable).map_err(ServeError::Ranges)?;
    let egress = resolve_egress(read_variable).map_err(ServeError::Egress)?;
    let address_bounds = resolve_address_bounds(read_variable).map_err(ServeError::Bounds)?;
    let email_codes_per_realm =
        resolve_email_codes_per_realm(read_variable).map_err(ServeError::Bounds)?;
    let sign_in_links_per_realm =
        resolve_sign_in_links_per_realm(read_variable).map_err(ServeError::Bounds)?;
    let password_resets_per_realm =
        resolve_password_resets_per_realm(read_variable).map_err(ServeError::Bounds)?;
    let admin_bounds =
        resolve_admin_bounds(read_variable, pool.max_size).map_err(ServeError::AdminBounds)?;
    let (pushes_per_client, push_pace) =
        resolve_push_bounds(read_variable).map_err(ServeError::Bounds)?;
    let password_hashers =
        resolve_password_hashers(options.password_hashers.as_deref(), read_variable)
            .map_err(ServeError::Hashers)?;
    let provider = resolve_crypto_provider(options.crypto_provider.as_deref(), read_variable)
        .map_err(ServeError::Library)?;
    // Mail is served as soon as a relay is named, by whichever node relays.
    let mail = resolve_mail(read_variable).map_err(ServeError::Mail)?;
    let mail_service = describe_service(mail.as_ref());
    let mail_described = mail.as_ref().map(|mail| mail.described.clone());
    let trust_roots = resolve_trust_roots(read_variable).map_err(ServeError::TrustRoots)?;
    let tls = options.database_tls.as_deref();
    let DatabaseLinks {
        database,
        retention,
        relay,
        library_roots,
    } = resolve_database_links(tls, read_variable, |name| std::env::var_os(name))?;
    let retention = match retention {
        RetentionPlan::Purge(plan) => Some(PgRetention::new(*plan)),
        RetentionPlan::Off => None,
    };
    let pairwise = resolve_pairwise_subjects(read_variable).map_err(ServeError::Pairwise)?;
    let parity = resolve_registration_parity(read_variable).map_err(ServeError::Parity)?;
    let password_resets = resolve_password_resets(read_variable).map_err(ServeError::Resets)?;
    let sign_in_policy = resolve_sign_in_policy(read_variable).map_err(ServeError::SignInPolicy)?;
    telemetry::start_journal();
    let settings_of_the_product = Settings {
        public_origin,
        trusted_proxies,
        address_bounds,
        mail: mail_service,
        email_codes_per_realm,
        sign_in_links_per_realm,
        password_resets,
        password_resets_per_realm,
        egress,
        pairwise_subjects: pairwise,
        registration_parity: parity,
        sign_in_policy,
        admin_bounds,
        pushes_per_client,
        push_pace,
    };
    let wired = wire_product(
        settings_of_the_product,
        features,
        &database,
        pool,
        Sealing::UnderRootKey(&root_key),
        Reading::Egress(&trust_roots),
        Cryptography {
            provider,
            password_hashers,
        },
    )
    .map_err(ServeError::Wiring)?;
    let relay = wire_relay(relay, mail, &trust_roots, &wired.app).map_err(ServeError::Wiring)?;

    // Both are bound before anything is announced: an address already taken
    // fails here, not after the journal says the process listens.
    let planes = bind_planes(
        PlaneAddresses {
            data: settings.data,
            ops: settings.ops,
        },
        ShutdownOptions {
            drain_delay_seconds: settings.drain_delay_seconds,
            drain_timeout_seconds: DEFAULT_DRAIN_TIMEOUT_SECONDS,
        },
        wired.app.clone(),
    )
    .map_err(ServeError::Bind)?;

    System::new()
        .block_on(async {
            // Before anything is announced.
            if let Err(refusal) =
                refuse_unfit_node(&wired, retention.as_ref(), relay.as_ref()).await
            {
                return Ok(Err(refusal));
            }
            let shutdown_requested = listen_for_shutdown_signals()?;
            info!(
                data = %planes.addresses.data,
                ops = %planes.addresses.ops,
                "listening"
            );
            // After the node said it listens: its first line is where it
            // serves, the next which capabilities it serves.
            say_served_features(wired.app.features);
            say_cryptographic_library(&wired.library);
            say_outbound_links(wired.app.features, wired.offers_hybrid);
            say_second_signature(wired.app.features, wired.app.signer.heads().is_some());
            say_changed_settings(&wired.app.settings, &library_roots);
            let stopping = Arc::new(AtomicBool::new(false));
            let mail = mail_described.as_deref();
            let relaying = start_works(&wired, retention, relay, mail, &stopping);
            if let Some(refused) = wired.security_keys_refused {
                warn!("{refused}");
            }
            let drain = settings
                .drain_delay_seconds
                .saturating_add(DEFAULT_DRAIN_TIMEOUT_SECONDS);
            let drain = Duration::from_secs(drain);
            serve_then_drain(planes, shutdown_requested, &stopping, relaying, drain)
                .await
                .map(Ok)
        })
        .map_err(ServeError::Serving)?
        .map_err(ServeError::Refused)?;

    info!("shutdown complete");
    Ok(())
}

/// The link a node serves under, those of retention and of the relay, and
/// the lines `resolve_database_trust` gives the journal.
struct DatabaseLinks {
    database: ConnectionPlan,
    retention: RetentionPlan,
    relay: RelayPlan,
    library_roots: Vec<String>,
}

/// Resolves every link of a node to its database, under one TLS mode and one
/// CA file.
fn resolve_database_links(
    tls: Option<&str>,
    read_variable: impl Fn(&str) -> Option<String>,
    read_library: impl Fn(&str) -> Option<OsString>,
) -> Result<DatabaseLinks, ServeError> {
    let (authorities, library_roots) =
        resolve_database_trust(&read_variable, read_library).map_err(ServeError::Database)?;
    let authorities = authorities.as_ref();
    let database = resolve_connection(DATABASE_URL, tls, authorities, &read_variable)
        .map_err(ServeError::Database)?;
    // Retention needs a role of its own, never the one that serves. A node
    // purges unless told off in so many words.
    let retention =
        resolve_retention(tls, authorities, &read_variable).map_err(ServeError::Retention)?;
    // The relay too needs a role of its own, and a node relays unless told off.
    let relay = resolve_relay(tls, authorities, &read_variable).map_err(ServeError::Relay)?;
    Ok(DatabaseLinks {
        database,
        retention,
        relay,
        library_roots,
    })
}

/// The authorities of the CA file, and the lines that tell the journal which
/// links trust the authorities a variable of the library names.
fn resolve_database_trust(
    read_variable: impl Fn(&str) -> Option<String>,
    read_library: impl Fn(&str) -> Option<OsString>,
) -> Result<(Option<Authorities>, Vec<String>), DatabaseSettingsError> {
    let authorities = resolve_database_authorities(read_variable)?;
    let library_roots = describe_library_roots(read_library, authorities.as_ref());
    Ok((authorities, library_roots))
}

/// Says which capabilities this node serves and which it does not, the
/// whole registry in one line, then what each choice worth saying costs.
/// Two nodes are compared by comparing their lines.
fn say_served_features(features: saffui_core::features::Features) {
    let (on, off) = features.name_both_lists();
    // Quoted, so that a node that serves none is read as such.
    info!(on = ?on, off = ?off, "features");
    for said in features.warn_of_what_was_chosen() {
        warn!("{said}");
    }
}

/// Says which library serves the keys, the tokens and the sealing, which one the
/// links, and what the first leaves to it.
fn say_cryptographic_library(library: &SharedProvider) {
    info!(
        library = library.name(),
        version = library.version(),
        links = name_link_library(),
        left_to_openssl = ?library.left_to_openssl(),
        "cryptography"
    );
}

/// Says what the links this node opens offer first, unless it was told to
/// offer no hybrid key exchange: the line of the capability says that one.
fn say_outbound_links(features: saffui_core::features::Features, offers_hybrid: bool) {
    if offers_hybrid {
        info!(
            "the TLS links this node opens to webhooks, signal streams, clients and its mail relay offer a hybrid key exchange first, X25519MLKEM768"
        );
    } else if features.enabled(saffui_core::features::Feature::HybridLinks) {
        warn!(
            "the TLS links this node opens agree their keys on an elliptic curve alone: the TLS library knows no hybrid group, which OpenSSL has from 3.5 on, or its configuration admits none"
        );
    }
}

/// Says that no head of an audit chain is signed a second time, where the
/// capability is on and the library does not serve it.
fn say_second_signature(features: saffui_core::features::Features, served: bool) {
    if features.enabled(saffui_core::features::Feature::DoubleSignedHeads) && !served {
        warn!(
            "double-signed-heads is on and this node signs no head a second time: its cryptographic library does not serve ML-DSA-87. This takes OpenSSL 3.5 or later, whose configuration reads a key from its seed and, where OpenSSL serves, keeps that seed, and what a new key signs has to verify. This node asks again only when it starts"
        );
    }
}

/// Says what every realm of this node is held to that is not the default,
/// that its plane has one place before the check, and the authorities a
/// variable of the cryptographic library names.
fn say_changed_settings(settings: &Settings, library_roots: &[String]) {
    let (bounds, codes) = (settings.address_bounds, settings.email_codes_per_realm);
    let links = settings.sign_in_links_per_realm;
    let resets = settings.password_resets_per_realm;
    let (pushes, pace) = (settings.pushes_per_client, settings.push_pace);
    let changed = list_changed_bounds(bounds, codes, links, resets, pushes, pace);
    for (variable, bound, default) in changed {
        warn!("{variable} is {bound} in every realm of this node, where the default is {default}");
    }
    for said in describe_egress(&settings.egress) {
        warn!("{said}");
    }
    if settings.admin_bounds.unauthenticated < 2 {
        warn!(
            "the administration plane has one place before the check of a token ({ADMIN_UNAUTHENTICATED} is 1): the callers of one network can hold the one place"
        );
    }
    if settings.registration_parity == RegistrationParity::Open {
        warn!(
            "{REGISTRATION_PARITY} is open: a client that registers itself is judged by its realm"
        );
    }
    if settings.password_resets == PasswordResets::Open {
        warn!(
            "{PASSWORD_RESETS} is open: a link mailed to their address lets a person set a new password, in each realm that allows it"
        );
    }
    for said in library_roots {
        warn!("{said}");
    }
}

/// Serves until a stop is asked for, then drains: the requests in flight and
/// what the relay has at hand have until the end of it, counted from when the
/// stop was asked for. The relay claims nothing more from then on.
async fn serve_then_drain(
    planes: BoundPlanes,
    shutdown_requested: impl Future<Output = ()>,
    stopping: &AtomicBool,
    relaying: Option<Relaying>,
    drain: Duration,
) -> io::Result<()> {
    let mut asked_at = Instant::now();
    let shutdown_requested = async {
        shutdown_requested.await;
        stopping.store(true, Ordering::Relaxed);
        asked_at = Instant::now();
    };
    planes.run_until(shutdown_requested).await?;
    if let Some(relaying) = relaying {
        let left = drain.saturating_sub(asked_at.elapsed());
        jobs::wait_for_relay(relaying, left).await;
    }
    Ok(())
}

/// Starts what a node does beside answering, and says what it does not, and
/// where mail goes, as `mail` describes it. The relay claims nothing more
/// once `stopping` is raised: what is returned ends with the message and the
/// calls it has at hand.
fn start_works(
    wired: &Wired,
    retention: Option<PgRetention>,
    relay: Option<WiredRelay>,
    mail: Option<&str>,
    stopping: &Arc<AtomicBool>,
) -> Option<Relaying> {
    if let Some(retention) = retention {
        jobs::start_retention(Arc::new(retention), Arc::clone(&wired.app.clock));
    } else {
        warn!("{RETENTION} is off: expired rows are not purged");
    }
    let relaying = relay.map(|relay| {
        let (app, random) = (wired.app.clone(), Arc::clone(&wired.app.random));
        let courier = Courier::new(app.clone(), relay.webhooks, relay.caller);
        let (notices, caller) = (relay.notices, relay.logout_caller);
        let notices =
            jobs::notices::start_notices(app.clone(), notices, caller, Arc::clone(stopping));
        Relaying {
            mail: jobs::start_relay(app, relay.outbox, relay.mailer, Arc::clone(stopping)),
            webhooks: jobs::webhooks::start_webhooks(courier, random, Arc::clone(stopping)),
            notices,
        }
    });
    if relaying.is_none() {
        warn!(
            "{RELAY} is off: this node sends nothing of the outbox, no logout token, and nothing to webhooks"
        );
    }
    if let Some(mail) = mail {
        info!("{mail}");
    }
    match wired.app.settings.mail {
        MailService::Off => {
            info!("{SMTP_URL} is not set: no mail is sent, and what needs one is refused");
        }
        MailService::Served if relaying.is_none() => warn!(
            "{SMTP_URL} is set and {RELAY} is off: mail is accepted here, and sent by another node or by none"
        ),
        MailService::Served => {}
    }
    relaying
}

/// Refuses to serve from a database a node cannot read or that row security
/// does not bind, and under a link that cannot do the work it was given for.
async fn refuse_unfit_node(
    wired: &Wired,
    retention: Option<&PgRetention>,
    relay: Option<&WiredRelay>,
) -> Result<(), StartupRefusal> {
    wired.refuse_unfit_database().await?;
    wired.prepare_decoy_hash().await?;
    if let Some(retention) = retention {
        let verified = retention.verify_role().await;
        verified.map_err(|_| StartupRefusal::RetentionRole)?;
    }
    if let Some(relay) = relay {
        let verified = relay.outbox.verify_role().await;
        verified.map_err(|_| StartupRefusal::RelayRole)?;
        let verified = relay.webhooks.verify_role().await;
        verified.map_err(|_| StartupRefusal::RelayRole)?;
        let verified = relay.notices.verify_role().await;
        verified.map_err(|_| StartupRefusal::RelayRole)?;
    }
    Ok(())
}

/// Read here and not by the argument parser, whose help and errors print the
/// value of every variable it reads. A value that is not Unicode is kept,
/// lossily, so that it fails as unreadable instead of passing for absent.
pub(crate) fn read_variable(name: &str) -> Option<String> {
    std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
}

/// Installs both handlers at once, before anything serves, and resolves at
/// the first signal. An orchestrator sends SIGTERM and a terminal SIGINT:
/// they ask for the same shutdown. A second signal is ignored: the wait ends
/// by itself, after the drain delay the operator set plus the drain timeout.
fn listen_for_shutdown_signals() -> io::Result<impl Future<Output = ()>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        let received = poll_fn(|context| {
            if interrupt.poll_recv(context).is_ready() {
                Poll::Ready("SIGINT")
            } else {
                terminate.poll_recv(context).map(|_| "SIGTERM")
            }
        })
        .await;
        info!(signal = received, "shutdown requested");
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use crypto::adapters::soft_server::SoftAuthority;

    use super::{DatabaseLinks, resolve_database_links, resolve_database_trust};
    use crate::config::database::tests::{CaFile, PATIENCE, answer_as_a_database};
    use crate::config::database::{
        DATABASE_CA_FILE, DATABASE_URL, RELAY_DATABASE_URL, RETENTION_DATABASE_URL, RelayPlan,
        RetentionPlan,
    };

    #[tokio::test]
    async fn the_links_of_a_node_trust_the_authorities_of_the_ca_file() {
        let named = SoftAuthority::make("named");
        let ca_file = CaFile::write(&named.write_pem(), 0o644);
        let (port, told) = answer_as_a_database(&named, 3);
        let link = format!("host=localhost hostaddr=127.0.0.1 port={port} user=saffui");
        let read = |name: &str| match name {
            DATABASE_CA_FILE => Some(ca_file.0.display().to_string()),
            DATABASE_URL | RETENTION_DATABASE_URL | RELAY_DATABASE_URL => Some(link.clone()),
            _ => None,
        };

        let DatabaseLinks {
            database,
            retention,
            relay,
            ..
        } = resolve_database_links(Some("verify-full"), read, |_| None)
            .unwrap_or_else(|error| panic!("{error}"));

        let (RetentionPlan::Purge(retention), RelayPlan::Relay(relay)) = (retention, relay) else {
            panic!("a link to purge under and one to relay under");
        };
        for (plan, what) in [
            (database, "served"),
            (*retention, "retention"),
            (*relay, "relay"),
        ] {
            let _ = plan.connect_directly().await;
            assert_eq!(told.recv_timeout(PATIENCE), Ok(true), "{what}");
        }
    }

    #[test]
    fn the_line_of_a_variable_of_the_library_tells_whether_the_database_link_trusts_it() {
        let name = format!("saffui-serve-ca-{}.pem", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::write(&path, SoftAuthority::make("named").write_pem()).expect("a file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("a mode");
        let named = path.display().to_string();
        let ca_file = |asked: &str| (asked == DATABASE_CA_FILE).then(|| named.clone());
        let library =
            |asked: &str| (asked == "SSL_CERT_FILE").then(|| OsString::from("/etc/roots.pem"));

        let with_a_ca_file = resolve_database_trust(ca_file, library);
        let without = resolve_database_trust(|_| None, library);
        let _ = fs::remove_file(&path);

        let calls =
            "SSL_CERT_FILE is /etc/roots.pem: outgoing calls trust the authorities it names";
        let (authorities, said) = with_a_ca_file.expect("a CA file");
        assert!(authorities.is_some());
        assert_eq!(said, [calls]);
        let database = ", and so does a verified link to the database, which names no CA file";
        assert_eq!(
            without.expect("no CA file").1,
            [format!("{calls}{database}")]
        );
    }
}

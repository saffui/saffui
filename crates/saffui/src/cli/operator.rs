//! The `operator` command: what the operator of a deployment does to a realm
//! through its database, as `bootstrap` does, outside the administration
//! plane. A client of the plane hands out only what it holds, so what came
//! after every client of a realm reaches it here: a capability, and a key.
//! Nor does it stop one that holds more than it: the operator stops any, and
//! alone turns a client on again.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use actix_rt::System;
use clap::{Args, Subcommand};
use pgcore::pool::PoolSettings;
use saffui_core::authz::capability::Capability;
use saffui_core::clients::disable::{
    LeftOpen, disable_client_as_operator, revoke_capabilities_as_operator,
};
use saffui_core::clients::enable::{EnableRefusal, NewProof, enable_client};
use saffui_core::clients::manage::grant_capabilities_as_operator;
use saffui_core::error::{ErrorKind, Failure};
use saffui_core::keys::rotate::rotate_signing_key_as_operator;
use saffui_core::ports::crypto::SignatureAlgorithm;
use saffui_core::settings::Settings;
use serde_json::Value;

use crate::cli::output::neutralize;
use crate::cli::serve::{describe_setting, read_variable};
use crate::config::crypto::{ROOT_KEY, RootKeyError, resolve_root_key};
use crate::config::database::{
    DATABASE_TLS, DATABASE_URL, DatabaseSettingsError, resolve_connection,
    resolve_database_authorities,
};
use crate::config::files::{FileRefusal, PUBLIC_KEYS, open_checked};
use crate::config::hashing::PASSWORD_HASHERS;
use crate::config::origin::{PUBLIC_ORIGIN, PublicOriginSettingError, resolve_public_origin};
use crate::config::provider::{CRYPTO_PROVIDER, CryptoProviderError, resolve_crypto_provider};
use crate::telemetry;
use crate::wiring::{
    Cryptography, Reading, Sealing, StartupRefusal, Wired, WiringError, wire_product,
};

#[derive(Args)]
pub(crate) struct OperatorCommand {
    #[command(subcommand)]
    action: OperatorAction,
}

#[derive(Subcommand)]
enum OperatorAction {
    /// Give a client of a realm capabilities beside those it holds.
    Grant(GrantOptions),
    /// Take capabilities back from a client of a realm, the last one too, and
    /// name what it leaves open.
    Revoke(RevokeOptions),
    /// Turn a client of a realm off, whatever it holds, and name what it
    /// leaves open and the other clients that are on and hold a capability.
    DisableClient(DisableClientOptions),
    /// Turn a client of a realm on again, a quarter of an hour after it was
    /// turned off, with a new secret, shown once, or the new keys it is given.
    EnableClient(EnableClientOptions),
    /// Give a realm a new key of an algorithm: it signs at once, and the key
    /// of that algorithm it replaces is retired.
    RotateKey(RotateKeyOptions),
}

/// How the command reaches the deployment: as `bootstrap` does.
#[derive(Args)]
struct DeploymentOptions {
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
        value_name = "LIBRARY",
        help = describe_setting("Cryptographic library that seals, signs and draws", &CRYPTO_PROVIDER)
    )]
    crypto_provider: Option<String>,
}

#[derive(Args)]
#[command(after_help = format!(
    "It seals nothing: {ROOT_KEY} is not read.\n\
     Exit codes: 2 a setting or a capability written wrong, or a client that holds none, 4 refused, 5 no such realm or client, 1 anything else."
))]
struct GrantOptions {
    /// The name of the realm.
    #[arg(long, value_name = "NAME")]
    realm: String,
    /// The identifier of the client.
    #[arg(long, value_name = "IDENTIFIER")]
    client: String,
    /// A capability to give, as key:write. Repeat it for each one.
    #[arg(long = "capability", value_name = "CAPABILITY", required = true)]
    capabilities: Vec<String>,
    #[command(flatten)]
    deployment: DeploymentOptions,
}

#[derive(Args)]
#[command(after_help = format!(
    "It seals nothing: {ROOT_KEY} is not read.\n\
     Exit codes: 2 a setting or a capability written wrong, 5 no such realm or client, 1 anything else, even once it is done: run it again."
))]
struct RevokeOptions {
    /// The name of the realm.
    #[arg(long, value_name = "NAME")]
    realm: String,
    /// The identifier of the client.
    #[arg(long, value_name = "IDENTIFIER")]
    client: String,
    /// A capability to take back, as key:write. Repeat it for each one.
    #[arg(long = "capability", value_name = "CAPABILITY", required = true)]
    capabilities: Vec<String>,
    #[command(flatten)]
    deployment: DeploymentOptions,
}

#[derive(Args)]
#[command(after_help = format!(
    "It seals nothing: {ROOT_KEY} is not read.\n\
     Exit codes: 2 a setting written wrong, 4 refused, as for a client that registered itself, 5 no such realm or client, 1 anything else, even once it is done: run it again."
))]
struct DisableClientOptions {
    /// The name of the realm.
    #[arg(long, value_name = "NAME")]
    realm: String,
    /// The identifier of the client.
    #[arg(long, value_name = "IDENTIFIER")]
    client: String,
    #[command(flatten)]
    deployment: DeploymentOptions,
}

#[derive(Args)]
#[command(after_help = format!(
    "A new secret may be sealed under the root key, named by {ROOT_KEY}: file:///path or env://NAME.\n\
     Exit codes: 2 a setting or keys that do not do, 4 refused, as for a client turned off too lately, 5 no such realm or client, 1 anything else."
))]
struct EnableClientOptions {
    /// The name of the realm.
    #[arg(long, value_name = "NAME")]
    realm: String,
    /// The identifier of the client.
    #[arg(long, value_name = "IDENTIFIER")]
    client: String,
    /// The new public keys of a client that signs with a key: a JSON Web Key
    /// Set, in a file no other user may write.
    #[arg(long, value_name = "FILE")]
    jwks: Option<PathBuf>,
    #[command(flatten)]
    deployment: DeploymentOptions,
}

#[derive(Args)]
#[command(after_help = format!(
    "The key is sealed under the root key, named by {ROOT_KEY}: file:///path or env://NAME.\n\
     Exit codes: 2 a setting or an algorithm written wrong, 4 refused, as for a realm that holds as many keys as it may, 5 no such realm, 1 anything else."
))]
struct RotateKeyOptions {
    /// The name of the realm.
    #[arg(long, value_name = "NAME")]
    realm: String,
    #[arg(
        long,
        value_name = "ALGORITHM",
        help = "The algorithm of the key: ES256, ES384, RS256, PS256 or EdDSA"
    )]
    alg: String,
    #[command(flatten)]
    deployment: DeploymentOptions,
}

#[derive(Debug, thiserror::Error)]
enum OperatorError {
    #[error(transparent)]
    Origin(#[from] PublicOriginSettingError),
    #[error(transparent)]
    Database(#[from] DatabaseSettingsError),
    #[error(transparent)]
    Library(#[from] CryptoProviderError),
    #[error(transparent)]
    RootKey(#[from] RootKeyError),
    #[error("{0}")]
    Argument(&'static str),
    #[error("--jwks: {0}")]
    Keys(#[from] FileRefusal),
    #[error("{0}")]
    StaysOff(&'static str),
    #[error(transparent)]
    Wiring(#[from] WiringError),
    #[error("refusing to write: {}", neutralize(&.0.to_string()))]
    Refused(#[from] StartupRefusal),
    #[error("{}", .0.code.message())]
    Failed(Failure),
}

impl OperatorError {
    /// The exit code: 2 for what the caller wrote wrong, 5 for a realm or a
    /// client the deployment does not have, 4 for what it refuses, 1 else.
    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Origin(_)
            | Self::Database(_)
            | Self::Library(_)
            | Self::RootKey(_)
            | Self::Argument(_)
            | Self::Keys(_) => ExitCode::from(2),
            Self::StaysOff(_) => ExitCode::from(4),
            Self::Failed(failure) => match failure.code.kind() {
                ErrorKind::Invalid | ErrorKind::TooLarge | ErrorKind::MediaTypeUnsupported => {
                    ExitCode::from(2)
                }
                ErrorKind::NotFound => ExitCode::from(5),
                ErrorKind::Forbidden | ErrorKind::Conflict => ExitCode::from(4),
                ErrorKind::Unauthenticated
                | ErrorKind::Unavailable
                | ErrorKind::TooFrequent
                | ErrorKind::Internal => ExitCode::FAILURE,
            },
            Self::Wiring(_) | Self::Refused(_) => ExitCode::FAILURE,
        }
    }
}

impl From<EnableRefusal> for OperatorError {
    fn from(refusal: EnableRefusal) -> Self {
        match refusal {
            EnableRefusal::StillOn => Self::StaysOff("this client is not turned off"),
            EnableRefusal::RegisteredItself => {
                Self::StaysOff("this client registered itself: its registration ended for good")
            }
            EnableRefusal::PublishesKeys => Self::StaysOff(
                "the keys of this client are read at an address: create another client",
            ),
            EnableRefusal::TooManyKeys => Self::StaysOff(
                "this client would have replaced more than a hundred keys: create another client",
            ),
            EnableRefusal::TooSoon => {
                Self::StaysOff("this client was turned off less than a quarter of an hour ago")
            }
            EnableRefusal::KeysMissing => {
                Self::Argument("this client signs with a key: give its new keys with --jwks")
            }
            EnableRefusal::KeysUnused => {
                Self::Argument("this client does not sign with a key: leave --jwks out")
            }
            EnableRefusal::KeyReused => {
                Self::Argument("a key of this set proved the client before")
            }
            EnableRefusal::Failed(failure) => Self::Failed(failure),
        }
    }
}

/// Runs `operator` to its end and returns the exit code of the process.
pub(crate) fn run_command(command: &OperatorCommand) -> ExitCode {
    let done = match &command.action {
        OperatorAction::Grant(options) => grant_from_options(options),
        OperatorAction::Revoke(options) => revoke_from_options(options),
        OperatorAction::DisableClient(options) => disable_from_options(options),
        OperatorAction::EnableClient(options) => enable_from_options(options),
        OperatorAction::RotateKey(options) => rotate_from_options(options),
    };
    match done {
        Ok(told) => {
            // What was written is written: a write that fails here still must not pass for success.
            if io::stdout().write_all(told.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writeln!(io::stderr(), "error: {error}");
            error.exit_code()
        }
    }
}

/// Wires the product on its database, on one connection, as `bootstrap` does.
fn wire_deployment(
    options: &DeploymentOptions,
    sealing: Sealing<'_>,
) -> Result<Wired, OperatorError> {
    let public_origin = resolve_public_origin(options.public_origin.as_deref(), read_variable)?;
    let authorities = resolve_database_authorities(read_variable)?;
    let tls = options.database_tls.as_deref();
    let database = resolve_connection(DATABASE_URL, tls, authorities.as_ref(), read_variable)?;
    let provider = resolve_crypto_provider(options.crypto_provider.as_deref(), read_variable)?;
    telemetry::start_journal();
    let one_connection = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    Ok(wire_product(
        Settings::reached_directly(public_origin),
        saffui_core::features::Features::default(),
        &database,
        one_connection,
        sealing,
        Reading::Refused,
        Cryptography {
            provider,
            password_hashers: PASSWORD_HASHERS.default,
        },
    )?)
}

fn read_capabilities(named: &[String]) -> Result<Vec<Capability>, OperatorError> {
    named
        .iter()
        .map(|name| Capability::parse(name))
        .collect::<Option<Vec<Capability>>>()
        .ok_or(OperatorError::Argument("--capability: no such capability"))
}

fn grant_from_options(options: &GrantOptions) -> Result<String, OperatorError> {
    let capabilities = read_capabilities(&options.capabilities)?;
    // A grant seals and opens nothing: it runs without the root key.
    let wired = wire_deployment(&options.deployment, Sealing::Refused)?;
    let client = System::new().block_on(async {
        wired.refuse_unfit_database().await?;
        grant_capabilities_as_operator(&wired.app, &options.realm, &options.client, &capabilities)
            .await
            .map_err(OperatorError::Failed)
    })?;
    let held: Vec<&str> = client
        .capabilities
        .iter()
        .map(|capability| capability.name())
        .collect();
    Ok(format!(
        "client {}\ncapabilities {}\n",
        client.client_id,
        held.join(",")
    ))
}

fn revoke_from_options(options: &RevokeOptions) -> Result<String, OperatorError> {
    let (realm, client_id) = (&options.realm, &options.client);
    let capabilities = read_capabilities(&options.capabilities)?;
    let wired = wire_deployment(&options.deployment, Sealing::Refused)?;
    let (held, left) = System::new().block_on(async {
        wired.refuse_unfit_database().await?;
        revoke_capabilities_as_operator(&wired.app, realm, client_id, &capabilities)
            .await
            .map_err(OperatorError::Failed)
    })?;
    let held: Vec<&str> = held.iter().map(|capability| capability.name()).collect();
    let held = format!("capabilities {}", held.join(","));
    Ok(tell_stopped(client_id, held.trim_end(), &left))
}

fn disable_from_options(options: &DisableClientOptions) -> Result<String, OperatorError> {
    let (realm, client_id) = (&options.realm, &options.client);
    let wired = wire_deployment(&options.deployment, Sealing::Refused)?;
    let (left, holders) = System::new().block_on(async {
        wired.refuse_unfit_database().await?;
        disable_client_as_operator(&wired.app, realm, client_id)
            .await
            .map_err(OperatorError::Failed)
    })?;
    let mut told = tell_stopped(client_id, "enabled false", &left);
    for other in holders {
        let held: Vec<&str> = other.capabilities.iter().map(|held| held.name()).collect();
        let line = format!("other_client {} {}\n", other.client_id, held.join(","));
        told.push_str(&line);
    }
    Ok(told)
}

fn enable_from_options(options: &EnableClientOptions) -> Result<String, OperatorError> {
    let (realm, client_id) = (&options.realm, &options.client);
    let jwks = options.jwks.as_deref().map(read_public_keys).transpose()?;
    let root_key = resolve_root_key(read_variable)?;
    let wired = wire_deployment(&options.deployment, Sealing::UnderRootKey(&root_key))?;
    let proof = System::new().block_on(async {
        wired.refuse_unfit_database().await?;
        let enabled = enable_client(&wired.app, realm, client_id, jwks.as_ref()).await;
        enabled.map_err(OperatorError::from)
    })?;
    let mut lines = vec![format!("client {client_id}"), "enabled true".to_owned()];
    match proof {
        NewProof::Secret(secret) => {
            let shown = String::from_utf8_lossy(secret.expose());
            lines.push(format!("client_secret {shown}"));
        }
        NewProof::Keys(keys) => lines.extend(keys.iter().map(|key| format!("key {key}"))),
        NewProof::Nothing => {}
    }
    Ok(lines.join("\n") + "\n")
}

/// The keys of a file, told of by its path alone when it holds none.
fn read_public_keys(path: &Path) -> Result<Value, OperatorError> {
    let read = open_checked(path, &PUBLIC_KEYS)?.read_bounded()?;
    serde_json::from_slice(&read)
        .map_err(|_| OperatorError::Argument("--jwks: the file is no JSON"))
}

/// A client, how it now stands, and what it leaves open, one value a line.
fn tell_stopped(client_id: &str, standing: &str, left: &LeftOpen) -> String {
    let mut lines = vec![format!("client {client_id}"), standing.to_owned()];
    lines.extend(left.webhooks.iter().map(|id| format!("webhook {id}")));
    let tokens = left.initial_access_tokens.iter();
    lines.extend(tokens.map(|id| format!("initial_access_token {id}")));
    lines.join("\n") + "\n"
}

fn rotate_from_options(options: &RotateKeyOptions) -> Result<String, OperatorError> {
    let algorithm = SignatureAlgorithm::parse(&options.alg)
        .ok_or(OperatorError::Argument("--alg: no such algorithm"))?;
    let root_key = resolve_root_key(read_variable)?;
    let wired = wire_deployment(&options.deployment, Sealing::UnderRootKey(&root_key))?;
    let key = System::new().block_on(async {
        wired.refuse_unfit_database().await?;
        rotate_signing_key_as_operator(&wired.app, &options.realm, algorithm)
            .await
            .map_err(OperatorError::Failed)
    })?;
    Ok(format!(
        "kid {}\nalg {}\n",
        key.key_id,
        key.algorithm.name()
    ))
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use saffui_core::clients::enable::EnableRefusal;
    use saffui_core::error::{ErrorCode, Failure};

    use super::OperatorError;

    #[test]
    fn each_reason_a_client_stays_off_is_told_with_the_code_the_command_ends_with() {
        let failed = |code| EnableRefusal::Failed(Failure::new(code));
        for (refusal, code, told) in [
            (EnableRefusal::StillOn, 4, "is not turned off"),
            (EnableRefusal::TooSoon, 4, "a quarter of an hour ago"),
            (EnableRefusal::RegisteredItself, 4, "registered itself"),
            (EnableRefusal::PublishesKeys, 4, "are read at an address"),
            (EnableRefusal::TooManyKeys, 4, "more than a hundred keys"),
            (EnableRefusal::KeysMissing, 2, "new keys with --jwks"),
            (EnableRefusal::KeysUnused, 2, "leave --jwks out"),
            (EnableRefusal::KeyReused, 2, "proved the client before"),
            (failed(ErrorCode::ClientJwksInvalid), 2, ""),
            (failed(ErrorCode::ClientNotFound), 5, ""),
            (failed(ErrorCode::StorageUnavailable), 1, ""),
        ] {
            let error = OperatorError::from(refusal);
            assert_eq!(error.exit_code(), ExitCode::from(code), "{error}");
            assert!(error.to_string().contains(told), "{error}: {told}");
        }
    }
}

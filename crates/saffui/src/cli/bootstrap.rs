//! The `bootstrap` command: create a tenant, its first realm, and the first
//! client of the realm. What an operator runs once per customer, against a
//! migrated database.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::process::ExitCode;

use actix_rt::System;
use clap::Args;
use pgcore::pool::PoolSettings;
use saffui_core::authz::admin::ADMIN_SCOPE;
use saffui_core::authz::capability::Capability;
use saffui_core::error::{ErrorKind, Failure};
use saffui_core::oidc::discovery::name_issuer;
use saffui_core::secret::Secret;
use saffui_core::settings::Settings;
use saffui_core::tenancy::realm::{
    FirstClient, NewRealm, Provisioned, provision_realm_with_client,
};

use crate::cli::output::neutralize;
use crate::cli::serve::{describe_setting, read_variable};
use crate::config::crypto::{RootKeyError, resolve_root_key};
use crate::config::database::{
    DATABASE_TLS, DATABASE_URL, DatabaseSettingsError, resolve_connection,
    resolve_database_authorities,
};
use crate::config::hashing::PASSWORD_HASHERS;
use crate::config::origin::{PUBLIC_ORIGIN, PublicOriginSettingError, resolve_public_origin};
use crate::config::provider::{CRYPTO_PROVIDER, CryptoProviderError, resolve_crypto_provider};
use crate::telemetry;
use crate::wiring::{Cryptography, Reading, Sealing, StartupRefusal, WiringError, wire_product};

#[derive(Args)]
pub(crate) struct BootstrapOptions {
    /// The name of the tenant: the customer that hosts the realm.
    #[arg(long, value_name = "NAME")]
    tenant: String,
    /// The name of the realm, as it will appear in its URLs and its issuer.
    #[arg(long, value_name = "NAME")]
    realm: String,
    /// The identifier of a first client. Its secret is printed once, here.
    #[arg(long, value_name = "IDENTIFIER")]
    client: Option<String>,
    /// A scope the first client may be given. Repeat it for each scope.
    #[arg(long = "scope", value_name = "SCOPE", requires = "client")]
    scopes: Vec<String>,
    /// Let the first client administer the realm: every capability but
    /// `password:write`, and the scope that opens the administration plane.
    #[arg(long, requires = "client")]
    admin: bool,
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

#[derive(Debug, thiserror::Error)]
enum BootstrapError {
    #[error(transparent)]
    Origin(#[from] PublicOriginSettingError),
    #[error(transparent)]
    Database(#[from] DatabaseSettingsError),
    #[error(transparent)]
    Library(#[from] CryptoProviderError),
    #[error(transparent)]
    RootKey(#[from] RootKeyError),
    #[error(transparent)]
    Wiring(#[from] WiringError),
    #[error("refusing to write: {}", neutralize(&.0.to_string()))]
    Refused(#[from] StartupRefusal),
    #[error("{}", .0.code.message())]
    Failed(Failure),
}

impl BootstrapError {
    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Origin(_) | Self::Database(_) | Self::Library(_) | Self::RootKey(_) => {
                ExitCode::from(2)
            }
            // A name that cannot be used is the caller's to fix, like any argument.
            Self::Failed(failure) if failure.code.kind() == ErrorKind::Invalid => ExitCode::from(2),
            Self::Wiring(_) | Self::Refused(_) | Self::Failed(_) => ExitCode::FAILURE,
        }
    }
}

/// Runs `bootstrap` to its end and returns the exit code of the process.
pub(crate) fn run_command(options: &BootstrapOptions) -> ExitCode {
    match provision_from_options(options) {
        Ok(told) => {
            // What was created is created: a write that fails here still must not pass for success.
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

fn provision_from_options(options: &BootstrapOptions) -> Result<String, BootstrapError> {
    let public_origin = resolve_public_origin(options.public_origin.as_deref(), read_variable)?;
    let authorities = resolve_database_authorities(read_variable)?;
    let tls = options.database_tls.as_deref();
    let database = resolve_connection(DATABASE_URL, tls, authorities.as_ref(), read_variable)?;
    let provider = resolve_crypto_provider(options.crypto_provider.as_deref(), read_variable)?;
    let root_key = resolve_root_key(read_variable)?;
    // Started after the settings, as for serve: what a failed write tells the
    // journal is the only account of it.
    telemetry::start_journal();
    let one_connection = PoolSettings {
        max_size: 1,
        ..PoolSettings::default()
    };
    let wired = wire_product(
        Settings::reached_directly(public_origin),
        saffui_core::features::Features::default(),
        &database,
        one_connection,
        Sealing::UnderRootKey(&root_key),
        Reading::Refused,
        Cryptography {
            provider,
            password_hashers: PASSWORD_HASHERS.default,
        },
    )?;

    let mut scopes = options.scopes.clone();
    if options.admin && !scopes.iter().any(|scope| scope == ADMIN_SCOPE) {
        scopes.push(ADMIN_SCOPE.to_owned());
    }
    let capabilities: Vec<Capability> = Capability::ALL
        .into_iter()
        .filter(|given| options.admin && !given.is_given_by_operator_alone())
        .collect();
    let first_client = options.client.as_deref().map(|client_id| FirstClient {
        client_id,
        scopes: &scopes,
        capabilities: &capabilities,
    });
    let (provisioned, secret): (Provisioned, Option<Secret>) = System::new().block_on(async {
        wired.refuse_unfit_database().await?;
        provision_realm_with_client(
            &wired.app,
            NewRealm {
                tenant_name: &options.tenant,
                realm_name: &options.realm,
            },
            first_client,
        )
        .await
        .map_err(BootstrapError::Failed)
    })?;

    let mut told = format!(
        "tenant {}\nrealm {}\nissuer {}\nkid {}\n",
        provisioned.tenant.id.as_uuid(),
        provisioned.realm.id.as_uuid(),
        name_issuer(&wired.app.settings, &provisioned.realm.name),
        provisioned.kid
    );
    if let (Some(client_id), Some(secret)) = (&options.client, secret) {
        // Shown here and never again: only its digest is kept.
        let _ = write!(
            told,
            "client {client_id}\nclient_secret {}\n",
            String::from_utf8_lossy(secret.expose())
        );
    }
    Ok(told)
}

pub mod history;
pub mod plan;
pub mod window;

use tokio_postgres::Client;

use crate::connect::{ConnectionPlan, DirectConnectionError};
use crate::creators::{Standpoint, UntrustedCreator, find_in_transaction, find_untrusted_creator};
use crate::lock::{LockError, MIGRATION_LOCK, SessionLock};
use crate::probe::describe_driver_error;
use crate::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};
use plan::{PlanError, plan_pending};

macro_rules! embed {
    ($version:literal, $name:literal) => {
        Migration {
            version: $version,
            name: $name,
            sql: include_str!(concat!("../../migrations/", $name, ".sql")),
        }
    };
}

/// The schema of the product, in order.
pub const EMBEDDED: &[Migration] = &[
    embed!(1, "0001_tenancy"),
    embed!(2, "0002_audit"),
    embed!(3, "0003_keys"),
    embed!(4, "0004_clients"),
    embed!(5, "0005_capabilities"),
    embed!(6, "0006_persons"),
    embed!(7, "0007_user_capabilities"),
    embed!(8, "0008_sign_in"),
    embed!(9, "0009_applications"),
    embed!(10, "0010_authorization_code"),
    embed!(11, "0011_known_browsers"),
    embed!(12, "0012_retention"),
    embed!(13, "0013_refresh_tokens"),
    embed!(14, "0014_code_replay"),
    embed!(15, "0015_post_logout"),
    embed!(16, "0016_hinted_requests"),
    embed!(17, "0017_bounded_retention"),
    embed!(18, "0018_retention_role"),
    embed!(19, "0019_known_browsers"),
    embed!(20, "0020_session_methods"),
    embed!(21, "0021_authenticators"),
    embed!(22, "0022_second_step"),
    embed!(23, "0023_code_attempts"),
    embed!(24, "0024_sessions_of_person"),
    embed!(25, "0025_security_keys"),
    embed!(26, "0026_key_proof"),
    embed!(27, "0027_roles"),
    embed!(28, "0028_role_grants"),
    embed!(29, "0029_relations"),
    embed!(30, "0030_policies"),
    embed!(31, "0031_consent"),
    embed!(32, "0032_consent_clients"),
    embed!(33, "0033_consent_requests"),
    embed!(34, "0034_offline_sessions"),
    embed!(35, "0035_offline_sessions_checked"),
    embed!(36, "0036_person_attributes"),
    embed!(37, "0037_person_attributes_checked"),
    embed!(38, "0038_client_mappers"),
    embed!(39, "0039_signing_key_status"),
    embed!(40, "0040_id_token_algorithm"),
    embed!(41, "0041_id_token_algorithm_checked"),
    embed!(42, "0042_client_auth"),
    embed!(43, "0043_client_auth_checked"),
    embed!(44, "0044_registration"),
    embed!(45, "0045_client_registrations"),
    embed!(46, "0046_registration_checked"),
    embed!(47, "0047_consents_of_client"),
    embed!(48, "0048_response_types"),
    embed!(49, "0049_requested_answers"),
    embed!(50, "0050_requested_answers_checked"),
    embed!(51, "0051_request_objects"),
    embed!(52, "0052_request_objects_checked"),
    embed!(53, "0053_requested_claims"),
    embed!(54, "0054_requested_claims_of_codes"),
    embed!(55, "0055_requested_claims_of_tokens"),
    embed!(56, "0056_allowed_claims"),
    embed!(57, "0057_session_clients"),
    embed!(58, "0058_frontchannel_logout"),
    embed!(59, "0059_frontchannel_logout_checked"),
    embed!(60, "0060_require_pkce"),
    embed!(61, "0061_require_pkce_checked"),
    embed!(62, "0062_challenge_of_codes"),
    embed!(63, "0063_initial_tokens_by_creation"),
    embed!(64, "0064_outbox"),
    embed!(65, "0065_email_challenges"),
    embed!(66, "0066_data_key_bound"),
    embed!(67, "0067_signing_key_bounds"),
    embed!(68, "0068_signing_key_bounds_checked"),
    embed!(69, "0069_webhooks"),
    embed!(70, "0070_egress_capability"),
    embed!(71, "0071_egress_capability_checked"),
    embed!(72, "0072_webhook_deliveries"),
    embed!(73, "0073_backchannel_logout"),
    embed!(74, "0074_backchannel_logout_checked"),
    embed!(75, "0075_backchannel_logout_channel"),
    embed!(76, "0076_backchannel_logout_channel_checked"),
    embed!(77, "0077_backchannel_deferred"),
    embed!(78, "0078_sessions_open_of_person"),
    embed!(79, "0079_totp_enrollments"),
    embed!(80, "0080_confirmed_authenticators"),
    embed!(81, "0081_confirmed_authenticators_checked"),
    embed!(82, "0082_key_enrollments_of_session"),
    embed!(83, "0083_webhook_replay"),
    embed!(84, "0084_webhook_replay_checked"),
    embed!(85, "0085_webhook_delivery_state"),
    embed!(86, "0086_webhook_resume"),
    embed!(87, "0087_deferred_notices"),
    embed!(88, "0088_deferred_notices_checked"),
    embed!(89, "0089_session_email_challenges"),
    embed!(90, "0090_email_challenges_retired"),
    embed!(91, "0091_published_documents"),
    embed!(92, "0092_published_documents_checked"),
    embed!(93, "0093_pairwise_subjects"),
    embed!(94, "0094_session_client_sids"),
    embed!(95, "0095_pairwise_subjects_checked"),
    embed!(96, "0096_registration_parity"),
    embed!(97, "0097_registration_parity_validated"),
    embed!(98, "0098_function_paths"),
    embed!(99, "0099_trigger_paths"),
    embed!(100, "0100_webhook_progress"),
    embed!(101, "0101_webhook_progress_valid"),
    embed!(102, "0102_webhook_requests_kept"),
    embed!(103, "0103_webhook_requests"),
    embed!(104, "0104_webhook_deliveries_read_only"),
    embed!(105, "0105_webhook_requests_written"),
    embed!(106, "0106_policies_by_type"),
    embed!(107, "0107_retention_locks"),
    embed!(108, "0108_session_management_opt_in"),
    embed!(109, "0109_session_management_index"),
    embed!(110, "0110_session_management_checked"),
    embed!(111, "0111_sign_in_policies"),
    embed!(112, "0112_pushed_requests"),
    embed!(113, "0113_clients_pushed_requests"),
    embed!(114, "0114_clients_pushed_requests_checked"),
    embed!(115, "0115_session_endings"),
    embed!(116, "0116_webhook_failing_rank"),
    embed!(117, "0117_webhook_passes"),
    embed!(118, "0118_webhook_passes_valid"),
    embed!(119, "0119_webhook_audiences"),
    embed!(120, "0120_webhook_audiences_valid"),
    embed!(121, "0121_webhook_signals_taken"),
    embed!(122, "0122_webhook_signals_taken_valid"),
    embed!(123, "0123_recovery_codes"),
    embed!(124, "0124_session_method_recovery"),
    embed!(125, "0125_session_method_recovery_valid"),
    embed!(126, "0126_sign_in_links"),
    embed!(127, "0127_session_method_email"),
    embed!(128, "0128_session_method_email_valid"),
    embed!(129, "0129_sign_in_links_since"),
    embed!(130, "0130_password_resets"),
    embed!(131, "0131_password_replaced"),
    embed!(132, "0132_first_factor_password"),
    embed!(133, "0133_first_factor_password_checked"),
    embed!(134, "0134_head_signing_keys"),
    embed!(135, "0135_head_signing_keys_checked"),
    embed!(136, "0136_realm_statistics"),
    embed!(137, "0137_clients_turned_on_again"),
    embed!(138, "0138_person_closing"),
    embed!(139, "0139_password_capability"),
    embed!(140, "0140_password_capability_checked"),
    embed!(141, "0141_purposes_of_mail"),
    embed!(142, "0142_purposes_of_mail_checked"),
];

/// One numbered step of the schema, as SQL text.
#[derive(Clone, Copy, Debug)]
pub struct Migration {
    pub version: i32,
    pub name: &'static str,
    pub sql: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MigrationReport {
    pub applied: Vec<i32>,
    pub schema_version: i32,
}

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error(transparent)]
    Connection(#[from] DirectConnectionError),
    #[error("another migration run holds the lock")]
    AlreadyRunning,
    #[error("the role {0} does not exist: provision the roles of the cluster first")]
    MissingRole(&'static str),
    #[error(
        "the role {0} bypasses row security, and every SECURITY DEFINER function of the migrations would run with its rights: migrate as the role you have always migrated under"
    )]
    RunnerBypassesRowSecurity(String),
    #[error(transparent)]
    Creator(#[from] UntrustedCreator),
    #[error(transparent)]
    Plan(#[from] PlanError),
    // The message of the server, and never its detail, which holds the row. A
    // migration that converts a column would have it quote a value.
    #[error("migration {version} failed and was rolled back: {}", describe_driver_error(.source))]
    Failed {
        version: i32,
        #[source]
        source: tokio_postgres::Error,
    },
    #[error("the database refused a statement of the runner")]
    Database(#[from] tokio_postgres::Error),
}

impl From<LockError> for MigrateError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::Held => Self::AlreadyRunning,
            LockError::Database(source) => Self::Database(source),
        }
    }
}

/// Applies what is pending, each migration in its own transaction, under a
/// session lock held on a direct connection.
///
/// # Errors
///
/// Returns why nothing more was applied. What was applied before stays applied.
pub async fn apply_pending(
    connection: &ConnectionPlan,
    migrations: &[Migration],
) -> Result<MigrationReport, MigrateError> {
    // A statement timeout set on the database or on the role does not apply:
    // a setting sent as the session starts overrides both.
    let client = connection
        .clone()
        .with_session_setting("statement_timeout", "0")
        .connect_directly()
        .await?;
    let lock = SessionLock::try_acquire(client, MIGRATION_LOCK).await?;
    let outcome = apply_under_lock(lock.client(), migrations).await;
    // The connection closes either way, which releases the lock: an unlock
    // that fails after a failed run must not hide the first error.
    let _ = lock.release().await;
    outcome
}

async fn apply_under_lock(
    client: &Client,
    migrations: &[Migration],
) -> Result<MigrationReport, MigrateError> {
    // A migration waits behind a long transaction instead of queueing every
    // other statement behind its own lock request. Its objects go to public,
    // where the pool looks for them, whatever schema bears the name of the role.
    // Without pg_temp, a database that has no public refuses the first table
    // instead of keeping it until the end of the session. The catalog cannot be
    // named first: the objects would go there. Who may create in public is
    // judged instead.
    client
        .batch_execute("SET lock_timeout = '5s'; SET search_path = public")
        .await?;
    for role in [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE] {
        let known = client
            .query_opt(
                "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1",
                &[&role],
            )
            .await?;
        if known.is_none() {
            return Err(MigrateError::MissingRole(role));
        }
    }
    // Each function a migration creates is owned by the current role, and
    // runs with its attributes alone: the node refuses to serve through one
    // owned by a role that bypasses row security.
    let runner = client
        .query_one(
            "SELECT rolname::text, rolsuper OR rolbypassrls FROM pg_catalog.pg_roles \
             WHERE rolname = current_user",
            &[],
        )
        .await?;
    if runner.get::<_, bool>(1) {
        return Err(MigrateError::RunnerBypassesRowSecurity(runner.get(0)));
    }
    // Before anything is written, then once the name of the history is taken.
    refuse_untrusted_creator(client, Standpoint::BeforeRun).await?;
    history::create_history_table(client).await?;
    refuse_untrusted_creator(client, Standpoint::DuringRun).await?;

    let embedded = history::fingerprint_embedded(client, migrations).await?;
    let applied = history::read_applied(client).await?;
    let pending = plan_pending(&embedded, &applied)?;

    for version in &pending {
        let migration = migrations
            .iter()
            .find(|m| m.version == *version)
            .ok_or(PlanError::EmbeddedOutOfOrder)?;
        if let Err(error) = apply_one(client, migration).await {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(error);
        }
    }
    Ok(MigrationReport {
        schema_version: history::read_schema_version(client).await?,
        applied: pending,
    })
}

async fn refuse_untrusted_creator(
    client: &Client,
    standpoint: Standpoint,
) -> Result<(), MigrateError> {
    match find_untrusted_creator(client, standpoint).await? {
        Some(creator) => Err(creator.into()),
        None => Ok(()),
    }
}

async fn apply_one(client: &Client, migration: &Migration) -> Result<(), MigrateError> {
    let failed = |source| MigrateError::Failed {
        version: migration.version,
        source,
    };
    // A fill reaches the rows written while its migration waited for a lock:
    // each statement sees what committed before it, whatever the default.
    client
        .batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(failed)?;
    client.batch_execute(migration.sql).await.map_err(failed)?;
    history::record_applied(client, migration)
        .await
        .map_err(failed)?;
    // Judged again last, so that a change committed meanwhile undoes it.
    if let Some(creator) = find_in_transaction(client, Standpoint::DuringRun)
        .await
        .map_err(failed)?
    {
        return Err(creator.into());
    }
    client.batch_execute("COMMIT").await.map_err(failed)
}

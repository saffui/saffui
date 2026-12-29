//! The settings of a realm: what it lets happen beyond the defaults, kept as
//! one document. Discovery reads invalid settings closed. Admissions and
//! writers refuse invalid known settings. Writers keep unknown sections.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::App;
use crate::audit::EventKind;
use crate::audit::append::record_event;
use crate::authz::admin::{ADMIN_SCOPE, AdminCaller, commit_admin_change};
use crate::authz::roles::describe_actor;
use crate::claims::rules::check_scope_capabilities;
use crate::clients::check_scope_token;
use crate::error::{ErrorCode, Failure};
use crate::oidc::response::ResponseType;
use crate::ports::delivery::MailLanguage;
use crate::ports::storage::UnitOfWork;
use crate::tenancy::RealmScope;

/// Who may register a client through the protocol (RFC 7591).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationPolicy {
    /// Nobody: the endpoint is not published.
    #[default]
    Closed,
    /// Whoever holds an initial access token an administrator made.
    InitialToken,
    /// Anyone who reaches the endpoint.
    Open,
}

impl RegistrationPolicy {
    pub const ALL: [Self; 3] = [Self::Closed, Self::InitialToken, Self::Open];

    /// The name the document and the administration plane give it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::InitialToken => "initial_token",
            Self::Open => "open",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|policy| policy.name() == name)
    }
}

/// How a client that registers itself binds its codes to a verifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredClientsPkce {
    /// Each of them, whatever proves it.
    #[default]
    Always,
    /// Those without a secret, and those sent back to this device. One that
    /// keeps a secret leans on the `nonce` of its identity token (RFC 9700).
    PublicClients,
}

impl RegisteredClientsPkce {
    pub const ALL: [Self; 2] = [Self::Always, Self::PublicClients];

    /// The name the document and the administration plane give it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::PublicClients => "public_clients",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|pkce| pkce.name() == name)
    }
}

/// The scopes a registered client may be allowed when the realm names
/// none: what a person is told of on the consent page, nothing kept while
/// they are away, and nothing that opens the administration.
pub const DEFAULT_REGISTRABLE_SCOPES: [&str; 3] = ["openid", "profile", "email"];
pub const MOST_REGISTRABLE_SCOPES: usize = 32;
pub const DEFAULT_MAX_REGISTERED_CLIENTS: u32 = 100;
pub const MOST_REGISTERED_CLIENTS: u32 = 10_000;
pub const DEFAULT_MAX_REDIRECT_URIS: u32 = 5;
pub const MOST_REDIRECT_URIS: u32 = 10;
pub const DEFAULT_MAX_DAILY_REGISTRATIONS: u32 = 100;
pub const MOST_DAILY_REGISTRATIONS: u32 = 10_000;

const MAX_REALM_QUOTA: u32 = 10_000;
const REGISTRATION_FIELDS: [&str; 7] = [
    "registration",
    "registrable_scopes",
    "max_registered_clients",
    "max_redirect_uris",
    "max_daily_registrations",
    "registrable_response_types",
    "registered_clients_pkce",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RealmSettings {
    pub registration: RegistrationPolicy,
    /// The scopes a registered client may be allowed, all of them when it
    /// names none.
    pub registrable_scopes: Vec<String>,
    /// How many clients registrations may have made in the realm, those
    /// whose registration ended counted until retention removes them.
    pub max_registered_clients: u32,
    /// How many addresses a registered client gives of each kind: where a
    /// person is sent back, and where after signing out.
    pub max_redirect_uris: u32,
    /// How many clients may register in the realm in a day, from wherever.
    pub max_daily_registrations: u32,
    /// What a registered client may ask the authorization endpoint to hand
    /// back. Unwritten at its default, so that a node before it reads the rest.
    #[serde(skip_serializing_if = "is_default_response_types")]
    pub registrable_response_types: Vec<ResponseType>,
    /// Unwritten at its default, for the same reason.
    #[serde(skip_serializing_if = "is_default_pkce")]
    pub registered_clients_pkce: RegisteredClientsPkce,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_persons: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_clients: Option<u32>,
    /// The language of the mail of a person the catalog has none of hers
    /// for. One it does not know reads as none: a later version wrote it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_mail_locale"
    )]
    pub mail_locale: Option<MailLanguage>,
    /// Unwritten closed. One that cannot be read reads closed, alone: the
    /// rest of the settings stands.
    #[serde(
        skip_serializing_if = "is_closed",
        deserialize_with = "read_password_reset"
    )]
    pub password_reset: PasswordReset,
}

/// Whether the people of the realm may set a new password from a mailed link,
/// where the node lets them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordReset {
    pub open: bool,
}

fn read_password_reset<'de, D>(reader: D) -> Result<PasswordReset, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let written = Value::deserialize(reader)?;
    Ok(PasswordReset::deserialize(&written).unwrap_or_default())
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde hands over the field by reference"
)]
fn is_closed(offered: &PasswordReset) -> bool {
    !offered.open
}

fn read_mail_locale<'de, D>(reader: D) -> Result<Option<MailLanguage>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let written = Option::<Value>::deserialize(reader)?;
    Ok(written
        .as_ref()
        .and_then(Value::as_str)
        .and_then(MailLanguage::read))
}

impl Default for RealmSettings {
    fn default() -> Self {
        Self {
            registration: RegistrationPolicy::Closed,
            registrable_scopes: DEFAULT_REGISTRABLE_SCOPES.map(str::to_owned).to_vec(),
            max_registered_clients: DEFAULT_MAX_REGISTERED_CLIENTS,
            max_redirect_uris: DEFAULT_MAX_REDIRECT_URIS,
            max_daily_registrations: DEFAULT_MAX_DAILY_REGISTRATIONS,
            registrable_response_types: vec![ResponseType::Code],
            registered_clients_pkce: RegisteredClientsPkce::Always,
            max_persons: None,
            max_clients: None,
            mail_locale: None,
            password_reset: PasswordReset::default(),
        }
    }
}

fn is_default_response_types(types: &Vec<ResponseType>) -> bool {
    *types == [ResponseType::Code]
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde hands over the field by reference"
)]
fn is_default_pkce(pkce: &RegisteredClientsPkce) -> bool {
    *pkce == RegisteredClientsPkce::Always
}

/// The settings an administrator writes: what is left out takes its default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WantedSettings {
    pub registration: RegistrationPolicy,
    pub registrable_scopes: Option<Vec<String>>,
    pub max_registered_clients: Option<u32>,
    pub max_redirect_uris: Option<u32>,
    pub max_daily_registrations: Option<u32>,
    pub registrable_response_types: Option<Vec<ResponseType>>,
    pub registered_clients_pkce: Option<RegisteredClientsPkce>,
}

impl WantedSettings {
    /// The settings as they are written: each bound left out at its default.
    #[must_use]
    pub fn fill_defaults(self) -> RealmSettings {
        let defaults = RealmSettings::default();
        RealmSettings {
            registration: self.registration,
            registrable_scopes: self
                .registrable_scopes
                .unwrap_or(defaults.registrable_scopes),
            max_registered_clients: self
                .max_registered_clients
                .unwrap_or(defaults.max_registered_clients),
            max_redirect_uris: self.max_redirect_uris.unwrap_or(defaults.max_redirect_uris),
            max_daily_registrations: self
                .max_daily_registrations
                .unwrap_or(defaults.max_daily_registrations),
            registrable_response_types: self
                .registrable_response_types
                .unwrap_or(defaults.registrable_response_types),
            registered_clients_pkce: self
                .registered_clients_pkce
                .unwrap_or(defaults.registered_clients_pkce),
            max_persons: None,
            max_clients: None,
            mail_locale: None,
            password_reset: PasswordReset::default(),
        }
    }
}

/// Checks settings against their bounds. A client nobody vetted is never
/// allowed the scope of the administration plane, and may always ask for a
/// code: each type is named once.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsInvalid`].
pub fn check_realm_settings(settings: &RealmSettings) -> Result<(), Failure> {
    let scopes = &settings.registrable_scopes;
    let bounded = scopes.len() <= MOST_REGISTRABLE_SCOPES
        && (1..=MOST_REGISTERED_CLIENTS).contains(&settings.max_registered_clients)
        && (1..=MOST_REDIRECT_URIS).contains(&settings.max_redirect_uris)
        && (1..=MOST_DAILY_REGISTRATIONS).contains(&settings.max_daily_registrations);
    let allowed = scopes
        .iter()
        .all(|scope| check_scope_token(scope).is_ok() && scope != ADMIN_SCOPE);
    let types = &settings.registrable_response_types;
    let listed = types.contains(&ResponseType::Code)
        && types
            .iter()
            .enumerate()
            .all(|(at, kind)| !types[..at].contains(kind));
    if bounded && allowed && listed && quotas_are_valid(settings.max_persons, settings.max_clients)
    {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RealmSettingsInvalid))
    }
}

/// Checks that a realm under `settings` takes one more registered client
/// while it holds `registered` of them.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationQuotaReached`].
pub fn check_registration_quota(registered: u64, settings: &RealmSettings) -> Result<(), Failure> {
    if registered < u64::from(settings.max_registered_clients) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RegistrationQuotaReached))
    }
}

/// Checks that a realm under `settings` takes one more registration while
/// `registered` were made in it in the last day.
///
/// # Errors
///
/// Returns [`ErrorCode::RegistrationBudgetSpent`].
pub fn check_registration_budget(registered: u64, settings: &RealmSettings) -> Result<(), Failure> {
    if registered < u64::from(settings.max_daily_registrations) {
        Ok(())
    } else {
        Err(Failure::new(ErrorCode::RegistrationBudgetSpent))
    }
}

/// The scopes a change of the settings hands out that were not handed out
/// before: those of a realm that opens, all of them; those of a closed
/// realm, none. A closed realm hands out nothing.
#[must_use]
pub fn list_scopes_handed_out(before: &RealmSettings, after: &RealmSettings) -> Vec<String> {
    if after.registration == RegistrationPolicy::Closed {
        return Vec::new();
    }
    let held_before: &[String] = match before.registration {
        RegistrationPolicy::Closed => &[],
        RegistrationPolicy::InitialToken | RegistrationPolicy::Open => &before.registrable_scopes,
    };
    after
        .registrable_scopes
        .iter()
        .filter(|scope| !held_before.contains(scope))
        .cloned()
        .collect()
}

fn quotas_are_valid(max_persons: Option<u32>, max_clients: Option<u32>) -> bool {
    [max_persons, max_clients]
        .into_iter()
        .flatten()
        .all(|bound| (1..=MAX_REALM_QUOTA).contains(&bound))
}

/// Discovery and the changes of a registration keep registration closed if
/// its stored settings cannot be used.
#[must_use]
pub fn read_settings_closed(document: Option<Value>) -> RealmSettings {
    document
        .filter(Value::is_object)
        .and_then(|document| serde_json::from_value::<RealmSettings>(document).ok())
        .filter(|settings| check_realm_settings(settings).is_ok())
        .unwrap_or_default()
}

/// Reads the stored settings that admissions and writers act on, or names
/// the part of the document this node cannot use. It tells the journal
/// nothing: a request anyone can send reads them so, and a line anyone can
/// cause would fill the journal.
pub(crate) fn parse_stored_settings(
    document: Option<&Value>,
) -> Result<RealmSettings, &'static str> {
    let Some(document) = document else {
        return Ok(RealmSettings::default());
    };
    Some(document)
        .filter(|document| document.is_object())
        .and_then(|document| RealmSettings::deserialize(document).ok())
        .filter(|settings| check_realm_settings(settings).is_ok())
        .ok_or_else(|| name_unusable_settings(document))
}

/// As [`parse_stored_settings`], where only an administrator or the operator
/// asks: a document this node cannot use refuses the request, and the journal
/// names the realm and the part, never what the document holds.
pub(crate) fn read_stored_settings(
    scope: RealmScope,
    document: Option<&Value>,
) -> Result<RealmSettings, Failure> {
    parse_stored_settings(document).map_err(|part| {
        let code = ErrorCode::RealmSettingsUnreadable;
        tracing::warn!(
            tenant = %scope.tenant().as_uuid(),
            realm = %scope.realm().as_uuid(),
            category = %part,
            code = %code.slug(),
            "the stored settings of a realm cannot be used"
        );
        Failure::new(code)
    })
}

fn name_unusable_settings(document: &Value) -> &'static str {
    let quotas_read = ["max_persons", "max_clients"].into_iter().all(|member| {
        document.get(member).is_none_or(|bound| {
            bound.is_null()
                || bound
                    .as_u64()
                    .is_some_and(|bound| (1..=u64::from(MAX_REALM_QUOTA)).contains(&bound))
        })
    });
    if !document.is_object() {
        "document"
    } else if quotas_read {
        "registration"
    } else {
        "quotas"
    }
}

pub(crate) async fn admit_person(
    work: &mut dyn UnitOfWork,
    settings: &RealmSettings,
) -> Result<(), Failure> {
    if let Some(limit) = settings.max_persons
        && work.count_persons_at_most(limit).await? >= u64::from(limit)
    {
        return Err(ErrorCode::RealmQuotaReached.into());
    }
    Ok(())
}

pub(crate) async fn admit_client(
    work: &mut dyn UnitOfWork,
    settings: &RealmSettings,
) -> Result<(), Failure> {
    if let Some(limit) = settings.max_clients
        && work.count_clients_at_most(limit).await? >= u64::from(limit)
    {
        return Err(ErrorCode::RealmQuotaReached.into());
    }
    Ok(())
}

/// Reads the settings of the realm of the caller, as registration reads them.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsUnreadable`] or the storage failure.
pub async fn read_realm_settings(
    app: &App,
    caller: &AdminCaller,
) -> Result<RealmSettings, Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    read_stored_settings(caller.scope, work.read_realm_settings().await?.as_ref())
}

/// Replaces registration settings for the realm of the caller, a bound left
/// out at its default. Nobody hands out more than they have: a registrable
/// scope the realm did not hand out yet, that makes tokens say what the
/// caller may not read, is refused, as at the creation of a client. Closing
/// hands out nothing.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsInvalid`], [`ErrorCode::CapabilityMissing`],
/// [`ErrorCode::RealmSettingsUnreadable`], or the storage failure.
pub async fn change_realm_settings(
    app: &App,
    caller: &AdminCaller,
    wanted: WantedSettings,
) -> Result<RealmSettings, Failure> {
    let wanted = wanted.fill_defaults();
    check_realm_settings(&wanted)?;
    let mut registration = serde_json::to_value(&wanted)
        .map_err(|_| Failure::with_detail(ErrorCode::Internal, "settings that do not write"))?;
    let mut work = app.storage.begin(caller.scope).await?;
    // Taken: of two changes at once, the second judges what the first wrote.
    let mut document = work.lock_realm_settings().await?;
    let before = read_stored_settings(caller.scope, Some(&document))?;
    check_scope_capabilities(
        &list_scopes_handed_out(&before, &wanted),
        &caller.client.capabilities,
    )?;
    let members = document
        .as_object_mut()
        .ok_or(ErrorCode::RealmSettingsUnreadable)?;
    for field in REGISTRATION_FIELDS {
        if let Some(value) = registration
            .as_object_mut()
            .and_then(|fields| fields.remove(field))
        {
            members.insert(field.to_owned(), value);
        } else {
            members.remove(field);
        }
    }
    let settings = read_stored_settings(caller.scope, Some(&document))?;
    work.write_realm_settings(&document).await?;
    let told = json!({
        "part": "registration",
        "actor": describe_actor(caller),
        "max_daily_registrations": wanted.max_daily_registrations,
        "max_redirect_uris": wanted.max_redirect_uris,
        "max_registered_clients": wanted.max_registered_clients,
        "registrable_response_types": wanted
            .registrable_response_types
            .iter()
            .map(|kind| kind.name())
            .collect::<Vec<_>>(),
        "registrable_scopes": wanted.registrable_scopes,
        "registered_clients_pkce": wanted.registered_clients_pkce.name(),
        "registration": wanted.registration.name(),
    });
    record_event(app, work.as_mut(), EventKind::RealmSettingsChanged, told).await?;
    commit_admin_change(work, caller).await?;
    Ok(settings)
}

/// Replaces the two creation quotas of the caller's realm.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsInvalid`],
/// [`ErrorCode::RealmSettingsUnreadable`], or the storage failure.
pub async fn change_realm_quotas(
    app: &App,
    caller: &AdminCaller,
    max_persons: Option<u32>,
    max_clients: Option<u32>,
) -> Result<RealmSettings, Failure> {
    if !quotas_are_valid(max_persons, max_clients) {
        return Err(ErrorCode::RealmSettingsInvalid.into());
    }
    let mut work = app.storage.begin(caller.scope).await?;
    let mut document = work.lock_realm_settings().await?;
    read_stored_settings(caller.scope, Some(&document))?;
    let members = document
        .as_object_mut()
        .ok_or(ErrorCode::RealmSettingsUnreadable)?;
    for (field, value) in [("max_persons", max_persons), ("max_clients", max_clients)] {
        if let Some(bound) = value {
            members.insert(field.to_owned(), json!(bound));
        } else {
            members.remove(field);
        }
    }
    let settings = read_stored_settings(caller.scope, Some(&document))?;
    work.write_realm_settings(&document).await?;
    let told = json!({
        "part": "quotas",
        "actor": describe_actor(caller),
        "max_persons": max_persons,
        "max_clients": max_clients,
    });
    record_event(app, work.as_mut(), EventKind::RealmSettingsChanged, told).await?;
    commit_admin_change(work, caller).await?;
    Ok(settings)
}

/// Replaces only the realm's preferred language of mail.
///
/// # Errors
///
/// Returns a refusal for an invalid or unreadable setting, or a storage failure.
pub async fn change_mail_locale(
    app: &App,
    caller: &AdminCaller,
    wanted: Option<&str>,
) -> Result<RealmSettings, Failure> {
    let language = wanted
        .map(|tag| MailLanguage::read(tag).ok_or(ErrorCode::RealmSettingsInvalid))
        .transpose()?;
    let mut work = app.storage.begin(caller.scope).await?;
    let mut document = work.lock_realm_settings().await?;
    read_stored_settings(caller.scope, Some(&document))?;
    let fields = document
        .as_object_mut()
        .ok_or(ErrorCode::RealmSettingsUnreadable)?;
    if let Some(language) = language {
        fields.insert("mail_locale".into(), json!(language.tag()));
    } else {
        fields.remove("mail_locale");
    }
    let settings = read_stored_settings(caller.scope, Some(&document))?;
    work.write_realm_settings(&document).await?;
    let told = json!({
        "part": "mail",
        "actor": describe_actor(caller),
        "mail_locale": language.map(MailLanguage::tag),
    });
    record_event(app, work.as_mut(), EventKind::RealmSettingsChanged, told).await?;
    commit_admin_change(work, caller).await?;
    Ok(settings)
}

/// Replaces only whether the people of the realm may set a new password from
/// a mailed link.
///
/// # Errors
///
/// Returns [`ErrorCode::RealmSettingsUnreadable`], or the storage failure.
pub async fn change_password_reset(
    app: &App,
    caller: &AdminCaller,
    wanted: PasswordReset,
) -> Result<RealmSettings, Failure> {
    let mut work = app.storage.begin(caller.scope).await?;
    let mut document = work.lock_realm_settings().await?;
    read_stored_settings(caller.scope, Some(&document))?;
    let fields = document
        .as_object_mut()
        .ok_or(ErrorCode::RealmSettingsUnreadable)?;
    if wanted.open {
        fields.insert("password_reset".into(), json!(wanted));
    } else {
        fields.remove("password_reset");
    }
    let settings = read_stored_settings(caller.scope, Some(&document))?;
    work.write_realm_settings(&document).await?;
    let told = json!({
        "part": "password_reset",
        "actor": describe_actor(caller),
        "open": wanted.open,
    });
    record_event(app, work.as_mut(), EventKind::RealmSettingsChanged, told).await?;
    commit_admin_change(work, caller).await?;
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use serde::Deserialize;

    use super::{
        PasswordReset, RealmSettings, RegisteredClientsPkce, RegistrationPolicy, WantedSettings,
        change_mail_locale, change_password_reset, change_realm_quotas, change_realm_settings,
        check_realm_settings, check_registration_budget, check_registration_quota,
        list_scopes_handed_out, name_unusable_settings, read_realm_settings, read_settings_closed,
    };
    use crate::app::App;
    use crate::authz::admin::authorize_admin_call;
    use crate::authz::capability::Capability;
    use crate::clients::register::{NewServiceClient, register_service_client};
    use crate::directory::create::{NewPerson, create_person};
    use crate::error::{ErrorCode, Failure};
    use crate::oidc::response::ResponseType;
    use crate::oidc::scenario::Scenario;
    use crate::ports::delivery::MailLanguage;
    use crate::tenancy::RealmScope;
    use crate::testkit::drive::complete;
    use crate::testkit::fixtures::{create_administrator, create_realm};
    use crate::testkit::memory::MemoryStorage;

    fn open() -> RealmSettings {
        RealmSettings {
            registration: RegistrationPolicy::Open,
            ..RealmSettings::default()
        }
    }

    /// What an administrator writes to have `settings`, every bound named.
    fn want(settings: RealmSettings) -> WantedSettings {
        WantedSettings {
            registration: settings.registration,
            registrable_scopes: Some(settings.registrable_scopes),
            max_registered_clients: Some(settings.max_registered_clients),
            max_redirect_uris: Some(settings.max_redirect_uris),
            max_daily_registrations: Some(settings.max_daily_registrations),
            registrable_response_types: Some(settings.registrable_response_types),
            registered_clients_pkce: Some(settings.registered_clients_pkce),
        }
    }

    /// The settings as a node of the version before reads them: whatever it
    /// does not know, it reads closed.
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SettingsReadBefore {
        registration: RegistrationPolicy,
        registrable_scopes: Vec<String>,
        max_registered_clients: u32,
        max_redirect_uris: u32,
        max_daily_registrations: u32,
    }

    /// The settings as a node of the version before quotas reads them.
    #[derive(Debug, Default, PartialEq, Eq, Deserialize)]
    #[serde(default, deny_unknown_fields)]
    struct SettingsReadBeforeQuotas {
        registration: RegistrationPolicy,
        registrable_scopes: Vec<String>,
        max_registered_clients: u32,
        max_redirect_uris: u32,
        max_daily_registrations: u32,
        registrable_response_types: Vec<ResponseType>,
        registered_clients_pkce: RegisteredClientsPkce,
    }

    fn register_named_client(
        app: &App,
        scope: RealmScope,
        client_id: &str,
    ) -> Result<(), ErrorCode> {
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        let wanted = NewServiceClient {
            client_id,
            name: client_id,
            scopes: &[],
            capabilities: &[],
        };
        complete(register_service_client(app, work.as_mut(), wanted))
            .map_err(|failure| failure.code)?;
        complete(work.commit()).map_err(|error| Failure::from(error).code)
    }

    #[test]
    fn a_node_before_quotas_reads_them_closed_and_this_one_holds_them_beside_a_later_member() {
        let read_before = |document| serde_json::from_value::<SettingsReadBeforeQuotas>(document);
        assert_eq!(
            read_before(json!({})).ok(),
            Some(SettingsReadBeforeQuotas::default()),
            "the document the first lock writes reads as none"
        );
        assert!(
            read_before(json!({ "registration": "open", "max_persons": 2 })).is_err(),
            "a node before reads a realm with a quota closed, and holds no quota"
        );

        let (app, _storage) = MemoryStorage::wire();
        let scope = complete(create_realm(&app, "acme"));
        let later = json!({ "max_persons": 2, "max_clients": 2, "member_of_no_version": 1 });
        let mut work = complete(app.storage.begin(scope)).expect("a unit of work");
        complete(work.write_realm_settings(&later)).expect("settings");
        complete(work.commit()).expect("a commit");
        let person = |username| NewPerson {
            username,
            email: None,
            display_name: None,
            password: None,
            created_by: None,
        };
        let people = ["ada", "bob", "carol"].map(|username| {
            complete(create_person(&app, scope, person(username)))
                .map(|_| ())
                .map_err(|failure| failure.code)
        });
        let refused = Err(ErrorCode::RealmQuotaReached);
        assert_eq!(people, [Ok(()), Ok(()), refused]);
        let clients =
            ["one", "two", "three"].map(|client_id| register_named_client(&app, scope, client_id));
        assert_eq!(clients, [Ok(()), Ok(()), refused]);
    }

    #[test]
    fn settings_a_node_cannot_use_are_named_by_the_part_that_fails() {
        for (document, part) in [
            (json!(["open"]), "document"),
            (
                json!({ "registration": "wide", "max_persons": 3 }),
                "registration",
            ),
            (
                json!({ "registration": "open", "max_clients": 0 }),
                "quotas",
            ),
            (json!({ "max_persons": "many" }), "quotas"),
        ] {
            assert_eq!(name_unusable_settings(&document), part, "{document}");
        }
    }

    #[test]
    fn the_defaults_keep_registration_closed_and_allow_nothing_kept_offline() {
        let defaults = RealmSettings::default();

        assert_eq!(defaults.registration, RegistrationPolicy::Closed);
        assert_eq!(defaults.registrable_scopes, ["openid", "profile", "email"]);
        assert_eq!(check_realm_settings(&defaults), Ok(()));
    }

    #[test]
    fn an_unreadable_document_reads_closed_and_unknown_fields_are_ignored() {
        let written = serde_json::to_value(open()).expect("a document");
        assert_eq!(read_settings_closed(Some(written.clone())), open());

        let mut unknown = written.clone();
        unknown["future"] = json!({ "enabled": true });
        assert_eq!(read_settings_closed(Some(unknown)), open());
        let mut admin = written.clone();
        admin["registrable_scopes"] = json!(["openid", "admin"]);
        let mut unbounded = written.clone();
        unbounded["max_registered_clients"] = json!(0);
        for document in [
            None,
            Some(json!("open")),
            Some(json!({ "registration": "wide" })),
            Some(admin),
            Some(unbounded),
        ] {
            assert_eq!(
                read_settings_closed(document.clone()),
                RealmSettings::default(),
                "{document:?}"
            );
        }
    }

    #[test]
    fn a_policy_is_written_in_the_document_by_the_name_the_plane_reads() {
        for policy in RegistrationPolicy::ALL {
            assert_eq!(
                serde_json::to_value(policy).expect("a name"),
                json!(policy.name())
            );
            assert_eq!(RegistrationPolicy::parse(policy.name()), Some(policy));
        }
        assert_eq!(RegistrationPolicy::parse("wide"), None);
    }

    #[test]
    fn a_realm_takes_registered_clients_up_to_its_bound_and_not_one_more() {
        let settings = RealmSettings {
            max_registered_clients: 2,
            ..open()
        };

        assert_eq!(check_registration_quota(1, &settings), Ok(()));
        assert_eq!(
            check_registration_quota(2, &settings).map_err(|failure| failure.code),
            Err(ErrorCode::RegistrationQuotaReached)
        );
    }

    #[test]
    fn a_realm_takes_as_many_registrations_a_day_as_its_budget_and_not_one_more() {
        let settings = RealmSettings {
            max_daily_registrations: 3,
            ..open()
        };

        assert_eq!(check_registration_budget(2, &settings), Ok(()));
        assert_eq!(
            check_registration_budget(3, &settings).map_err(|failure| failure.code),
            Err(ErrorCode::RegistrationBudgetSpent)
        );
    }

    #[test]
    fn a_bound_left_out_takes_its_default() {
        let wanted = WantedSettings {
            registration: RegistrationPolicy::Open,
            registrable_scopes: None,
            max_registered_clients: Some(7),
            max_redirect_uris: None,
            max_daily_registrations: None,
            registrable_response_types: None,
            registered_clients_pkce: None,
        };

        assert_eq!(
            wanted.fill_defaults(),
            RealmSettings {
                max_registered_clients: 7,
                ..open()
            }
        );
    }

    #[test]
    fn a_change_hands_out_the_scopes_a_closed_realm_did_not_and_closing_hands_out_none() {
        let scoped = |registration, scopes: &[&str]| RealmSettings {
            registration,
            registrable_scopes: scopes.iter().map(|&scope| scope.to_owned()).collect(),
            ..RealmSettings::default()
        };
        let open_with = |scopes| scoped(RegistrationPolicy::Open, scopes);

        assert_eq!(
            list_scopes_handed_out(&RealmSettings::default(), &open_with(&["openid", "email"])),
            ["openid", "email"],
            "a closed realm handed out none of its scopes"
        );
        assert_eq!(
            list_scopes_handed_out(&open_with(&["openid"]), &open_with(&["openid", "email"])),
            ["email"]
        );
        assert_eq!(
            list_scopes_handed_out(
                &open_with(&["openid", "email"]),
                &scoped(RegistrationPolicy::InitialToken, &["openid"])
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            list_scopes_handed_out(
                &RealmSettings::default(),
                &scoped(RegistrationPolicy::Closed, &["openid", "email"])
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_bound_past_its_ceiling_or_the_scope_of_the_administration_is_refused() {
        let many: Vec<String> = (0..33).map(|index| format!("scope-{index}")).collect();
        for refused in [
            RealmSettings {
                registrable_scopes: vec!["openid".to_owned(), "admin".to_owned()],
                ..open()
            },
            RealmSettings {
                registrable_scopes: vec!["a b".to_owned()],
                ..open()
            },
            RealmSettings {
                registrable_scopes: many,
                ..open()
            },
            RealmSettings {
                max_registered_clients: 0,
                ..open()
            },
            RealmSettings {
                max_registered_clients: 10_001,
                ..open()
            },
            RealmSettings {
                max_redirect_uris: 0,
                ..open()
            },
            RealmSettings {
                max_redirect_uris: 11,
                ..open()
            },
            RealmSettings {
                max_daily_registrations: 0,
                ..open()
            },
            RealmSettings {
                max_daily_registrations: 10_001,
                ..open()
            },
            RealmSettings {
                registrable_response_types: vec![ResponseType::IdToken],
                ..open()
            },
            RealmSettings {
                registrable_response_types: vec![ResponseType::Code, ResponseType::Code],
                ..open()
            },
        ] {
            assert_eq!(
                check_realm_settings(&refused).map_err(|failure| failure.code),
                Err(ErrorCode::RealmSettingsInvalid),
                "{refused:?}"
            );
        }
        let widest = RealmSettings {
            registrable_scopes: (0..32).map(|index| format!("scope-{index}")).collect(),
            max_registered_clients: 10_000,
            max_redirect_uris: 10,
            max_daily_registrations: 10_000,
            registrable_response_types: ResponseType::ALL.to_vec(),
            registered_clients_pkce: RegisteredClientsPkce::PublicClients,
            ..open()
        };
        assert_eq!(check_realm_settings(&widest), Ok(()));
    }

    #[test]
    fn settings_at_their_defaults_are_written_as_a_node_before_reads_them_and_opened_are_not() {
        let open = open();
        let written = serde_json::to_value(&open).expect("a document");
        assert_eq!(
            serde_json::from_value::<SettingsReadBefore>(written.clone()).ok(),
            Some(SettingsReadBefore {
                registration: open.registration,
                registrable_scopes: open.registrable_scopes.clone(),
                max_registered_clients: open.max_registered_clients,
                max_redirect_uris: open.max_redirect_uris,
                max_daily_registrations: open.max_daily_registrations,
            })
        );
        assert_eq!(read_settings_closed(Some(written)), open);

        let opened = RealmSettings {
            registrable_response_types: vec![ResponseType::Code, ResponseType::CodeIdToken],
            registered_clients_pkce: RegisteredClientsPkce::PublicClients,
            ..open
        };
        let written = serde_json::to_value(&opened).expect("a document");
        assert_eq!(
            (
                &written["registrable_response_types"],
                &written["registered_clients_pkce"]
            ),
            (&json!(["code", "code id_token"]), &json!("public_clients"))
        );
        assert!(
            serde_json::from_value::<SettingsReadBefore>(written.clone()).is_err(),
            "a node before reads the realm closed"
        );
        assert_eq!(read_settings_closed(Some(written)), opened);
        for pkce in RegisteredClientsPkce::ALL {
            assert_eq!(serde_json::to_value(pkce).ok(), Some(json!(pkce.name())));
            assert_eq!(RegisteredClientsPkce::parse(pkce.name()), Some(pkce));
        }
    }

    #[test]
    fn an_administrator_opens_only_what_they_may_read_and_the_chain_says_so() {
        let scenario = Scenario::start();
        let narrow = scenario.name_operator(&[Capability::RealmWrite]);
        let wide = RealmSettings {
            registrable_scopes: vec!["openid".to_owned(), "email".to_owned()],
            ..open()
        };

        let refused = complete(change_realm_settings(
            &scenario.app,
            &narrow,
            want(wide.clone()),
        ))
        .map_err(|failure| failure.code);
        assert_eq!(
            refused,
            Err(ErrorCode::CapabilityMissing),
            "the email of a person is for whoever reads people"
        );
        let written = complete(change_realm_settings(&scenario.app, &narrow, want(open())))
            .map_err(|failure| failure.code);
        assert_eq!(
            written,
            Err(ErrorCode::CapabilityMissing),
            "the defaults allow profile and email"
        );
        let opened = RealmSettings {
            registrable_scopes: vec!["openid".to_owned()],
            ..open()
        };
        assert_eq!(
            complete(change_realm_settings(
                &scenario.app,
                &narrow,
                want(opened.clone())
            )),
            Ok(opened.clone())
        );
        assert_eq!(
            complete(super::read_realm_settings(&scenario.app, &narrow)),
            Ok(opened)
        );
        let changed = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "realm.settings_changed")
            .expect("the change is in the chain");
        assert_eq!(
            changed["payload"],
            json!({
                "part": "registration",
                "actor": { "client_id": "operator" },
                "max_daily_registrations": 100,
                "max_redirect_uris": 5,
                "max_registered_clients": 100,
                "registrable_response_types": ["code"],
                "registrable_scopes": ["openid"],
                "registered_clients_pkce": "always",
                "registration": "open",
            })
        );
    }

    #[test]
    fn an_operator_who_holds_only_the_right_to_write_the_realm_closes_registration() {
        let scenario = Scenario::start();
        let wide = scenario.name_operator(&[Capability::RealmWrite, Capability::UserRead]);
        complete(change_realm_settings(&scenario.app, &wide, want(open()))).expect("opened");
        let token = complete(create_administrator(
            &scenario.app,
            "acme",
            scenario.scope,
            "narrow",
            &[Capability::RealmWrite],
        ));
        let narrow = complete(authorize_admin_call(
            &scenario.app,
            "acme",
            Some(&token),
            Capability::RealmWrite,
        ))
        .expect("an administrator");

        assert_eq!(
            complete(change_realm_settings(
                &scenario.app,
                &narrow,
                want(RealmSettings::default())
            ))
            .map(|settings| settings.registration),
            Ok(RegistrationPolicy::Closed),
            "the scopes it keeps hand out nothing while it is closed"
        );
        assert_eq!(
            complete(change_realm_settings(&scenario.app, &narrow, want(open())))
                .map_err(|failure| failure.code),
            Err(ErrorCode::CapabilityMissing),
            "opened again, it hands out the email of a person"
        );
        complete(change_realm_settings(&scenario.app, &wide, want(open()))).expect("opened");
        assert_eq!(
            complete(change_realm_settings(
                &scenario.app,
                &narrow,
                want(RealmSettings {
                    max_redirect_uris: 2,
                    ..open()
                })
            ))
            .map(|settings| settings.max_redirect_uris),
            Ok(2),
            "what the realm hands out already is no scope added"
        );
    }

    #[test]
    fn a_change_of_quotas_tells_the_chain_each_bound_under_its_name() {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        complete(change_realm_quotas(
            &scenario.app,
            &operator,
            Some(3),
            Some(4),
        ))
        .expect("the quotas");
        let changed = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .rfind(|event| event["kind"] == "realm.settings_changed")
            .expect("the change is in the chain");
        assert_eq!(
            changed["payload"],
            json!({
                "part": "quotas",
                "actor": { "client_id": "operator" },
                "max_persons": 3,
                "max_clients": 4,
            })
        );
    }

    #[test]
    fn a_change_of_the_mail_language_tells_the_chain_who_made_it_and_a_refused_one_nothing() {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        let change = |wanted| {
            complete(change_mail_locale(&scenario.app, &operator, wanted))
                .map(|settings| settings.mail_locale)
                .map_err(|failure| failure.code)
        };

        assert_eq!(change(Some("fr")), Ok(Some(MailLanguage::Fr)));
        assert_eq!(change(None), Ok(None));
        assert_eq!(change(Some("fr-CA")), Err(ErrorCode::RealmSettingsInvalid));

        let told: Vec<_> = scenario
            .storage
            .read_audit_envelopes(scenario.scope.realm())
            .into_iter()
            .filter(|event| event["kind"] == "realm.settings_changed")
            .map(|event| event["payload"].clone())
            .collect();
        let actor = json!({ "client_id": "operator" });
        assert_eq!(
            told,
            [
                json!({ "part": "mail", "actor": actor, "mail_locale": "fr" }),
                json!({ "part": "mail", "actor": actor, "mail_locale": null }),
            ],
            "each change, and nothing of the refused one"
        );
    }

    #[test]
    fn a_mail_language_of_no_catalog_reads_as_none_and_refuses_nothing_else() {
        let scenario = Scenario::start();
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        let later = json!({ "max_persons": 3, "mail_locale": "es" });
        let mut work = complete(scenario.app.storage.begin(scenario.scope)).expect("a unit");
        complete(work.write_realm_settings(&later)).expect("settings");
        complete(work.commit()).expect("a commit");

        let read = complete(read_realm_settings(&scenario.app, &operator)).expect("readable");
        assert_eq!((read.max_persons, read.mail_locale), (Some(3), None));
        let wanted = NewPerson {
            username: "bob",
            email: None,
            display_name: None,
            password: None,
            created_by: None,
        };
        let created = complete(create_person(&scenario.app, scenario.scope, wanted));
        assert!(created.is_ok(), "a person is created as the quota lets her");
        let changed = complete(change_mail_locale(&scenario.app, &operator, Some("fr")));
        assert_eq!(
            changed.map(|settings| settings.mail_locale).ok(),
            Some(Some(MailLanguage::Fr))
        );
    }

    /// Closed, it leaves the document as one that never had it, and what is
    /// beside it is kept both ways.
    #[test]
    fn new_passwords_are_closed_until_a_realm_opens_them_and_that_changes_nothing_else() {
        let scenario = Scenario::start();
        let app = &scenario.app;
        let operator = scenario.name_operator(&[Capability::RealmWrite]);
        let begin = || complete(app.storage.begin(scenario.scope)).expect("a unit");
        let write = |document| {
            let mut work = begin();
            complete(work.write_realm_settings(&document)).expect("settings");
            complete(work.commit()).expect("a commit");
        };
        let change = |open| {
            let changed = change_password_reset(app, &operator, PasswordReset { open });
            let changed = complete(changed).map_err(|failure| failure.code);
            let read = |read: RealmSettings| (read.password_reset.open, read.max_persons);
            let stored = complete(begin().read_realm_settings());
            (changed.map(read), stored)
        };
        let read = || complete(read_realm_settings(app, &operator)).expect("readable");
        assert_eq!(complete(begin().read_realm_settings()), Ok(Some(json!({}))));
        assert!(!read().password_reset.open, "unwritten");
        complete(change_realm_quotas(app, &operator, Some(3), None)).expect("the quotas");
        let (_, before) = change(false);

        let (opened, stored) = change(true);
        assert_eq!(opened, Ok((true, Some(3))));
        let stored = stored.expect("a read").expect("settings");
        assert_eq!(stored["password_reset"], json!({ "open": true }));
        let french = complete(change_mail_locale(app, &operator, Some("fr"))).expect("a change");
        assert!(french.password_reset.open, "kept by another part");
        complete(change_mail_locale(app, &operator, None)).expect("a change");
        assert_eq!(change(false), (Ok((false, Some(3))), before));

        let unread = json!(["open", {}, { "open": "yes" }, null]);
        for unread in unread.as_array().expect("four") {
            write(json!({ "max_persons": 3, "password_reset": unread }));
            let read = read();
            let read = (read.password_reset.open, read.max_persons);
            assert_eq!(read, (false, Some(3)), "{unread}");
        }
        write(json!({ "max_persons": "many" }));
        assert_eq!(change(true).0, Err(ErrorCode::RealmSettingsUnreadable));

        let (storage, realm) = (&scenario.storage, scenario.scope.realm());
        let events = storage.read_audit_envelopes(realm);
        let mut told: Vec<_> = events.iter().map(|event| &event["payload"]).collect();
        told.retain(|told| told["part"] == "password_reset");
        let actor = json!({ "client_id": "operator" });
        let said = |open| json!({ "part": "password_reset", "actor": actor, "open": open });
        assert_eq!(told, [&said(false), &said(true), &said(false)]);
    }
}

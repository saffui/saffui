//! The catalog of refusals. A number is a public contract: it is never
//! reused, and the code is the only source of the message. The detail goes
//! to the journal and never into a response.

use std::fmt;

use crate::ports::storage::StorageError;

/// What kind of refusal a code is. The HTTP surface maps a kind to a status:
/// the heart knows no status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Invalid,
    /// The request is larger than what is read of it.
    TooLarge,
    /// The request is in a media type that is not read.
    MediaTypeUnsupported,
    /// The caller did not prove who it is.
    Unauthenticated,
    /// The caller proved who it is, and is not allowed this.
    Forbidden,
    NotFound,
    Conflict,
    Unavailable,
    /// The caller asked more often than it is let: it may try again later.
    TooFrequent,
    Internal,
}

/// Ranges by domain: platform under 100, realm 100, user 200, client 300,
/// authentication 400, token 500, tenant 600, organization 700, credential 800,
/// authorization 900.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ErrorCode {
    Internal = 1,
    StorageUnavailable = 2,
    Conflict = 3,
    RandomUnavailable = 4,
    CryptoUnavailable = 5,
    RequestInvalid = 6,
    ListOffsetTooLarge = 7,
    RequestTooLarge = 8,
    MediaTypeUnsupported = 9,
    RouteUnknown = 10,
    ListSortUnknown = 11,
    FeatureOff = 12,
    RealmNotFound = 100,
    RealmNameInvalid = 101,
    RealmNameTaken = 102,
    KeyNotFound = 103,
    KeyStillActive = 104,
    KeyAlgorithmUnavailable = 105,
    AlgorithmUnknown = 106,
    SigningKeyLimitReached = 131,
    KeyMakingBusy = 132,
    RealmSettingsInvalid = 133,
    WebhookInvalid = 134,
    WebhookAddressRefused = 135,
    WebhookLimitReached = 136,
    WebhookNotFound = 137,
    WebhookReplayInvalid = 138,
    RealmQuotaReached = 139,
    RealmSettingsUnreadable = 140,
    WebhookReplaysWaiting = 141,
    WebhookPassInvalid = 142,
    AuditChainBroken = 144,
    KeyNeedsSuccessor = 145,
    UsernameInvalid = 200,
    UsernameTaken = 201,
    EmailInvalid = 202,
    EmailTaken = 203,
    DisplayNameInvalid = 204,
    PasswordUnacceptable = 205,
    PersonNotFound = 206,
    AuthenticatorNotFound = 207,
    SecurityKeyNotFound = 208,
    AttributesInvalid = 209,
    EmailMissing = 210,
    EmailCodeTooSoon = 211,
    EmailCodeRejected = 212,
    EmailAlreadyVerified = 213,
    MailUnavailable = 214,
    EmailUnsupported = 215,
    EmailCodesSpent = 216,
    EmailRealmCodesSpent = 217,
    EmailSessionCodesSpent = 218,
    RecoveryCodesNotFound = 219,
    PasswordResetsTooFrequent = 220,
    PasswordResetLinkDead = 221,
    PasswordResetNotOffered = 222,
    PasswordMismatch = 223,
    PersonAlreadyEnabled = 224,
    ClientAuthenticationFailed = 300,
    ClientIdentifierInvalid = 301,
    ClientIdentifierTaken = 302,
    ClientNameInvalid = 303,
    ScopeInvalid = 304,
    ScopeNotAllowed = 305,
    GrantNotAllowed = 306,
    GrantTypeUnsupported = 307,
    ClientNotFound = 308,
    CapabilityUnknown = 309,
    RedirectUriInvalid = 310,
    RedirectUriMismatch = 311,
    MapperInvalid = 312,
    MapperNameTaken = 313,
    MapperNotFound = 314,
    MapperLimitReached = 315,
    MapperOverlaps = 316,
    ClientJwksInvalid = 317,
    AuthMethodInvalid = 318,
    ClientHasNoSecret = 319,
    RegistrationClosed = 320,
    RegistrationTokenInvalid = 321,
    ClientMetadataInvalid = 322,
    SoftwareStatementRefused = 323,
    RegistrationQuotaReached = 324,
    RegistrationsTooFrequent = 325,
    InitialTokenNotFound = 326,
    RegistrationBudgetSpent = 327,
    InitialTokenLimitReached = 328,
    RegistrationNotFound = 329,
    RegistrationChangesSpent = 330,
    ResponseTypesInvalid = 331,
    AnswerPostedToDeployment = 332,
    RequestObjectInvalid = 333,
    ClientDocumentsBusy = 334,
    SessionFrameLimitReached = 335,
    PushesTooFrequent = 336,
    ClientIsCaller = 337,
    ClientRegisteredItself = 338,
    CapabilityFromOperator = 339,
    AdminAuthenticationFailed = 400,
    CapabilityMissing = 401,
    SignInFailed = 402,
    HashingBusy = 403,
    AuthorizationRequestExpired = 404,
    SignInRequestsTooFrequent = 405,
    SessionRequired = 406,
    AuthenticatorAlreadyEnrolled = 407,
    CodeRejected = 408,
    SecondFactorProofRequired = 409,
    KeyRejected = 410,
    SecurityKeysNotServed = 411,
    ConsentNotFound = 412,
    ConsentPageOutdated = 413,
    SecondFactorNowRequired = 414,
    AdminRequestsTooFrequent = 415,
    AdminBusy = 416,
    SessionNotFound = 417,
    SessionIsCurrent = 418,
    RecoveryCodesNeedFactor = 419,
    SignInLinkInvalid = 420,
    SignInLinkTooSoon = 421,
    SignInLinkNotEnough = 422,
    SignInLinkClosed = 423,
    SignInLinksSpent = 424,
    PasswordReplaced = 425,
    TokenInvalid = 500,
    GrantInvalid = 501,
    TokenScopeInsufficient = 502,
    TokenTypeUnsupported = 503,
    ClaimsTooLarge = 504,
    TenantNameInvalid = 600,
    RoleNameInvalid = 900,
    RoleNameTaken = 901,
    RoleNotFound = 902,
    GroupNameInvalid = 903,
    GroupNameTaken = 904,
    GroupNotFound = 905,
    RoleTextInvalid = 906,
    GrantPeriodInvalid = 907,
    RoleGrantNotFound = 908,
    MembershipNotFound = 909,
    HeldTooMany = 918,
    RelationSchemaInvalid = 910,
    RelationInvalid = 911,
    RelationNotFound = 912,
    PolicyInvalid = 913,
    PolicyNameTaken = 914,
    PolicyNotFound = 915,
    ResourceTypeTaken = 916,
    NamedByPolicy = 917,
}

impl ErrorCode {
    /// Every code of the catalog, once, for a test that holds a rule of each.
    #[cfg(feature = "testkit")]
    pub const ALL: [Self; 149] = [
        Self::Internal,
        Self::StorageUnavailable,
        Self::Conflict,
        Self::RandomUnavailable,
        Self::CryptoUnavailable,
        Self::RequestInvalid,
        Self::ListOffsetTooLarge,
        Self::RequestTooLarge,
        Self::MediaTypeUnsupported,
        Self::RouteUnknown,
        Self::RealmNotFound,
        Self::RealmNameInvalid,
        Self::RealmNameTaken,
        Self::UsernameInvalid,
        Self::UsernameTaken,
        Self::EmailInvalid,
        Self::EmailTaken,
        Self::DisplayNameInvalid,
        Self::PasswordUnacceptable,
        Self::ClientAuthenticationFailed,
        Self::ClientIdentifierInvalid,
        Self::ClientIdentifierTaken,
        Self::ClientNameInvalid,
        Self::ScopeInvalid,
        Self::ScopeNotAllowed,
        Self::GrantNotAllowed,
        Self::GrantTypeUnsupported,
        Self::ClientNotFound,
        Self::PersonNotFound,
        Self::CapabilityUnknown,
        Self::RedirectUriInvalid,
        Self::RedirectUriMismatch,
        Self::TokenInvalid,
        Self::GrantInvalid,
        Self::TokenScopeInsufficient,
        Self::TokenTypeUnsupported,
        Self::AdminAuthenticationFailed,
        Self::CapabilityMissing,
        Self::SignInFailed,
        Self::HashingBusy,
        Self::AuthorizationRequestExpired,
        Self::SignInRequestsTooFrequent,
        Self::SessionRequired,
        Self::AuthenticatorAlreadyEnrolled,
        Self::CodeRejected,
        Self::SecondFactorProofRequired,
        Self::AuthenticatorNotFound,
        Self::KeyRejected,
        Self::SecurityKeysNotServed,
        Self::ConsentNotFound,
        Self::ConsentPageOutdated,
        Self::SecurityKeyNotFound,
        Self::TenantNameInvalid,
        Self::RoleNameInvalid,
        Self::RoleNameTaken,
        Self::RoleNotFound,
        Self::GroupNameInvalid,
        Self::GroupNameTaken,
        Self::GroupNotFound,
        Self::RoleTextInvalid,
        Self::GrantPeriodInvalid,
        Self::RoleGrantNotFound,
        Self::MembershipNotFound,
        Self::HeldTooMany,
        Self::RelationSchemaInvalid,
        Self::RelationInvalid,
        Self::RelationNotFound,
        Self::PolicyInvalid,
        Self::PolicyNameTaken,
        Self::PolicyNotFound,
        Self::ResourceTypeTaken,
        Self::NamedByPolicy,
        Self::AttributesInvalid,
        Self::MapperInvalid,
        Self::MapperNameTaken,
        Self::MapperNotFound,
        Self::MapperLimitReached,
        Self::MapperOverlaps,
        Self::ClientJwksInvalid,
        Self::AuthMethodInvalid,
        Self::ClientHasNoSecret,
        Self::ClaimsTooLarge,
        Self::KeyNotFound,
        Self::KeyStillActive,
        Self::KeyAlgorithmUnavailable,
        Self::AlgorithmUnknown,
        Self::SigningKeyLimitReached,
        Self::KeyMakingBusy,
        Self::RealmSettingsInvalid,
        Self::RegistrationClosed,
        Self::RegistrationTokenInvalid,
        Self::ClientMetadataInvalid,
        Self::SoftwareStatementRefused,
        Self::RegistrationQuotaReached,
        Self::RegistrationsTooFrequent,
        Self::InitialTokenNotFound,
        Self::RegistrationBudgetSpent,
        Self::InitialTokenLimitReached,
        Self::RegistrationNotFound,
        Self::RegistrationChangesSpent,
        Self::ResponseTypesInvalid,
        Self::AnswerPostedToDeployment,
        Self::RequestObjectInvalid,
        Self::ListSortUnknown,
        Self::EmailMissing,
        Self::EmailCodeTooSoon,
        Self::EmailCodeRejected,
        Self::EmailAlreadyVerified,
        Self::MailUnavailable,
        Self::EmailUnsupported,
        Self::EmailCodesSpent,
        Self::EmailRealmCodesSpent,
        Self::WebhookInvalid,
        Self::WebhookAddressRefused,
        Self::WebhookLimitReached,
        Self::WebhookNotFound,
        Self::SecondFactorNowRequired,
        Self::WebhookReplayInvalid,
        Self::EmailSessionCodesSpent,
        Self::ClientDocumentsBusy,
        Self::AdminRequestsTooFrequent,
        Self::AdminBusy,
        Self::RealmQuotaReached,
        Self::RealmSettingsUnreadable,
        Self::WebhookReplaysWaiting,
        Self::SessionFrameLimitReached,
        Self::PushesTooFrequent,
        Self::SessionNotFound,
        Self::SessionIsCurrent,
        Self::WebhookPassInvalid,
        Self::AuditChainBroken,
        Self::RecoveryCodesNotFound,
        Self::RecoveryCodesNeedFactor,
        Self::SignInLinkInvalid,
        Self::SignInLinkTooSoon,
        Self::SignInLinkNotEnough,
        Self::SignInLinkClosed,
        Self::SignInLinksSpent,
        Self::PasswordResetsTooFrequent,
        Self::PasswordResetLinkDead,
        Self::PasswordResetNotOffered,
        Self::PasswordMismatch,
        Self::PasswordReplaced,
        Self::FeatureOff,
        Self::KeyNeedsSuccessor,
        Self::ClientIsCaller,
        Self::ClientRegisteredItself,
        Self::PersonAlreadyEnabled,
        Self::CapabilityFromOperator,
    ];

    #[must_use]
    pub fn number(self) -> u32 {
        self as u32
    }

    #[must_use]
    #[expect(clippy::too_many_lines, reason = "one arm per code of the catalog")]
    pub fn kind(self) -> ErrorKind {
        match self {
            Self::Internal | Self::RandomUnavailable | Self::CryptoUnavailable => {
                ErrorKind::Internal
            }
            Self::StorageUnavailable
            | Self::HashingBusy
            | Self::SignInRequestsTooFrequent
            | Self::RegistrationsTooFrequent
            | Self::MailUnavailable
            | Self::KeyMakingBusy
            | Self::ClientDocumentsBusy
            | Self::PushesTooFrequent
            | Self::AdminBusy => ErrorKind::Unavailable,
            Self::AdminRequestsTooFrequent
            | Self::SignInLinkTooSoon
            | Self::PasswordResetsTooFrequent => ErrorKind::TooFrequent,
            Self::Conflict
            | Self::RealmNameTaken
            | Self::RealmSettingsUnreadable
            | Self::ClientIdentifierTaken
            | Self::UsernameTaken
            | Self::EmailTaken
            | Self::EmailCodeTooSoon
            | Self::EmailAlreadyVerified
            | Self::EmailUnsupported
            | Self::EmailCodesSpent
            | Self::EmailRealmCodesSpent
            | Self::EmailSessionCodesSpent
            | Self::AuthenticatorAlreadyEnrolled
            | Self::RoleNameTaken
            | Self::GroupNameTaken
            | Self::HeldTooMany
            | Self::PolicyNameTaken
            | Self::ResourceTypeTaken
            | Self::NamedByPolicy
            | Self::MapperNameTaken
            | Self::MapperLimitReached
            | Self::MapperOverlaps
            | Self::ClaimsTooLarge
            | Self::KeyStillActive
            | Self::KeyNeedsSuccessor
            | Self::SigningKeyLimitReached
            | Self::InitialTokenLimitReached
            | Self::WebhookLimitReached
            | Self::WebhookReplaysWaiting
            | Self::SessionFrameLimitReached
            | Self::WebhookPassInvalid
            | Self::AuditChainBroken
            | Self::ConsentPageOutdated
            | Self::SessionIsCurrent
            | Self::RecoveryCodesNeedFactor
            | Self::SignInLinksSpent
            | Self::ClientHasNoSecret
            | Self::ClientIsCaller
            | Self::ClientRegisteredItself
            | Self::PersonAlreadyEnabled => ErrorKind::Conflict,
            Self::RealmNotFound
            | Self::RouteUnknown
            | Self::ClientNotFound
            | Self::PersonNotFound
            | Self::EmailMissing
            | Self::AuthenticatorNotFound
            | Self::SecurityKeyNotFound
            | Self::RecoveryCodesNotFound
            | Self::RoleNotFound
            | Self::GroupNotFound
            | Self::RoleGrantNotFound
            | Self::MembershipNotFound
            | Self::RelationNotFound
            | Self::PolicyNotFound
            | Self::ConsentNotFound
            | Self::SessionNotFound
            | Self::MapperNotFound
            | Self::InitialTokenNotFound
            | Self::WebhookNotFound
            | Self::RegistrationNotFound
            | Self::KeyNotFound => ErrorKind::NotFound,
            Self::ClientAuthenticationFailed
            | Self::TokenInvalid
            | Self::AdminAuthenticationFailed
            | Self::SignInFailed
            | Self::SessionRequired
            | Self::SecondFactorNowRequired
            | Self::CodeRejected
            | Self::EmailCodeRejected
            | Self::RegistrationTokenInvalid
            | Self::PasswordReplaced
            | Self::KeyRejected => ErrorKind::Unauthenticated,
            Self::GrantNotAllowed
            | Self::CapabilityMissing
            | Self::CapabilityFromOperator
            | Self::TokenScopeInsufficient
            | Self::SecondFactorProofRequired
            | Self::RegistrationClosed
            | Self::RegistrationQuotaReached
            | Self::RealmQuotaReached
            | Self::RegistrationBudgetSpent
            | Self::RegistrationChangesSpent
            | Self::SignInLinkNotEnough
            | Self::SignInLinkClosed
            | Self::PasswordResetNotOffered
            | Self::SecurityKeysNotServed
            | Self::FeatureOff => ErrorKind::Forbidden,
            Self::RealmNameInvalid
            | Self::TenantNameInvalid
            | Self::RoleNameInvalid
            | Self::GroupNameInvalid
            | Self::RoleTextInvalid
            | Self::GrantPeriodInvalid
            | Self::RelationSchemaInvalid
            | Self::RelationInvalid
            | Self::PolicyInvalid
            | Self::ClientIdentifierInvalid
            | Self::ClientNameInvalid
            | Self::ScopeInvalid
            | Self::RequestInvalid
            | Self::ScopeNotAllowed
            | Self::GrantTypeUnsupported
            | Self::ListOffsetTooLarge
            | Self::ListSortUnknown
            | Self::CapabilityUnknown
            | Self::UsernameInvalid
            | Self::EmailInvalid
            | Self::DisplayNameInvalid
            | Self::PasswordUnacceptable
            | Self::RedirectUriInvalid
            | Self::RedirectUriMismatch
            | Self::AuthorizationRequestExpired
            | Self::GrantInvalid
            | Self::TokenTypeUnsupported
            | Self::AttributesInvalid
            | Self::MapperInvalid
            | Self::KeyAlgorithmUnavailable
            | Self::AlgorithmUnknown
            | Self::ClientJwksInvalid
            | Self::RealmSettingsInvalid
            | Self::WebhookInvalid
            | Self::WebhookAddressRefused
            | Self::WebhookReplayInvalid
            | Self::ClientMetadataInvalid
            | Self::SoftwareStatementRefused
            | Self::ResponseTypesInvalid
            | Self::AnswerPostedToDeployment
            | Self::RequestObjectInvalid
            | Self::SignInLinkInvalid
            | Self::PasswordResetLinkDead
            | Self::PasswordMismatch
            | Self::AuthMethodInvalid => ErrorKind::Invalid,
            Self::RequestTooLarge => ErrorKind::TooLarge,
            Self::MediaTypeUnsupported => ErrorKind::MediaTypeUnsupported,
        }
    }

    /// The stable name clients match on.
    #[must_use]
    #[expect(clippy::too_many_lines, reason = "one arm per code of the catalog")]
    pub fn slug(self) -> &'static str {
        match self {
            Self::Internal => "platform.internal",
            Self::StorageUnavailable => "platform.storage_unavailable",
            Self::Conflict => "platform.conflict",
            Self::RandomUnavailable => "platform.random_unavailable",
            Self::CryptoUnavailable => "platform.crypto_unavailable",
            Self::RequestInvalid => "platform.request_invalid",
            Self::ListOffsetTooLarge => "platform.list_offset_too_large",
            Self::RequestTooLarge => "platform.request_too_large",
            Self::MediaTypeUnsupported => "platform.media_type_unsupported",
            Self::RouteUnknown => "platform.route_unknown",
            Self::ListSortUnknown => "platform.list_sort_unknown",
            Self::FeatureOff => "platform.feature_off",
            Self::RealmNotFound => "realm.not_found",
            Self::RealmNameInvalid => "realm.name_invalid",
            Self::RealmNameTaken => "realm.name_taken",
            Self::KeyNotFound => "realm.key_not_found",
            Self::KeyStillActive => "realm.key_still_active",
            Self::KeyNeedsSuccessor => "realm.key_needs_successor",
            Self::KeyAlgorithmUnavailable => "realm.key_algorithm_unavailable",
            Self::AlgorithmUnknown => "realm.algorithm_unknown",
            Self::SigningKeyLimitReached => "realm.signing_key_limit_reached",
            Self::KeyMakingBusy => "realm.key_making_busy",
            Self::RealmSettingsInvalid => "realm.settings_invalid",
            Self::RealmQuotaReached => "realm.quota_reached",
            Self::RealmSettingsUnreadable => "realm.settings_unreadable",
            Self::WebhookInvalid => "realm.webhook_invalid",
            Self::WebhookAddressRefused => "realm.webhook_address_refused",
            Self::WebhookLimitReached => "realm.webhook_limit_reached",
            Self::WebhookNotFound => "realm.webhook_not_found",
            Self::WebhookReplayInvalid => "realm.webhook_replay_invalid",
            Self::WebhookReplaysWaiting => "realm.webhook_replays_waiting",
            Self::WebhookPassInvalid => "realm.webhook_pass_invalid",
            Self::AuditChainBroken => "realm.audit_chain_broken",
            Self::UsernameInvalid => "user.username_invalid",
            Self::UsernameTaken => "user.username_taken",
            Self::EmailInvalid => "user.email_invalid",
            Self::EmailTaken => "user.email_taken",
            Self::DisplayNameInvalid => "user.display_name_invalid",
            Self::PasswordUnacceptable => "user.password_unacceptable",
            Self::ClientAuthenticationFailed => "client.authentication_failed",
            Self::ClientIdentifierInvalid => "client.identifier_invalid",
            Self::ClientIdentifierTaken => "client.identifier_taken",
            Self::ClientNameInvalid => "client.name_invalid",
            Self::ScopeInvalid => "client.scope_invalid",
            Self::ScopeNotAllowed => "client.scope_not_allowed",
            Self::GrantNotAllowed => "client.grant_not_allowed",
            Self::GrantTypeUnsupported => "client.grant_type_unsupported",
            Self::ClientNotFound => "client.not_found",
            Self::PersonNotFound => "user.not_found",
            Self::CapabilityUnknown => "client.capability_unknown",
            Self::RedirectUriInvalid => "client.redirect_uri_invalid",
            Self::RedirectUriMismatch => "client.redirect_uri_mismatch",
            Self::MapperInvalid => "client.mapper_invalid",
            Self::MapperNameTaken => "client.mapper_name_taken",
            Self::MapperNotFound => "client.mapper_not_found",
            Self::MapperLimitReached => "client.mapper_limit_reached",
            Self::MapperOverlaps => "client.mapper_overlaps",
            Self::ClientJwksInvalid => "client.jwks_invalid",
            Self::AuthMethodInvalid => "client.auth_method_invalid",
            Self::ClientHasNoSecret => "client.has_no_secret",
            Self::RegistrationClosed => "client.registration_closed",
            Self::RegistrationTokenInvalid => "client.registration_token_invalid",
            Self::ClientMetadataInvalid => "client.metadata_invalid",
            Self::SoftwareStatementRefused => "client.software_statement_refused",
            Self::RegistrationQuotaReached => "client.registration_quota_reached",
            Self::RegistrationsTooFrequent => "client.registrations_too_frequent",
            Self::InitialTokenNotFound => "client.initial_token_not_found",
            Self::RegistrationBudgetSpent => "client.registration_budget_spent",
            Self::InitialTokenLimitReached => "client.initial_token_limit_reached",
            Self::RegistrationNotFound => "client.registration_not_found",
            Self::RegistrationChangesSpent => "client.registration_changes_spent",
            Self::ResponseTypesInvalid => "client.response_types_invalid",
            Self::AnswerPostedToDeployment => "client.answer_posted_to_deployment",
            Self::RequestObjectInvalid => "client.request_object_invalid",
            Self::ClientDocumentsBusy => "client.documents_busy",
            Self::SessionFrameLimitReached => "client.session_frame_limit_reached",
            Self::PushesTooFrequent => "client.pushes_too_frequent",
            Self::ClientIsCaller => "client.is_caller",
            Self::ClientRegisteredItself => "client.registered_itself",
            Self::CapabilityFromOperator => "client.capability_from_operator",
            Self::TokenInvalid => "token.invalid",
            Self::GrantInvalid => "token.grant_invalid",
            Self::TokenScopeInsufficient => "token.scope_insufficient",
            Self::TokenTypeUnsupported => "token.type_unsupported",
            Self::ClaimsTooLarge => "token.claims_too_large",
            Self::AdminAuthenticationFailed => "auth.admin_authentication_failed",
            Self::CapabilityMissing => "auth.capability_missing",
            Self::SignInFailed => "auth.sign_in_failed",
            Self::HashingBusy => "auth.hashing_busy",
            Self::AuthorizationRequestExpired => "auth.request_expired",
            Self::SignInRequestsTooFrequent => "auth.sign_in_requests_too_frequent",
            Self::SessionRequired => "auth.session_required",
            Self::AuthenticatorAlreadyEnrolled => "auth.authenticator_already_enrolled",
            Self::CodeRejected => "auth.code_rejected",
            Self::SecondFactorProofRequired => "auth.second_factor_proof_required",
            Self::AuthenticatorNotFound => "user.authenticator_not_found",
            Self::KeyRejected => "auth.key_rejected",
            Self::SecurityKeysNotServed => "auth.security_keys_not_served",
            Self::ConsentNotFound => "auth.consent_not_found",
            Self::ConsentPageOutdated => "auth.consent_page_outdated",
            Self::SecondFactorNowRequired => "auth.second_factor_now_required",
            Self::AdminRequestsTooFrequent => "auth.admin_requests_too_frequent",
            Self::AdminBusy => "auth.admin_busy",
            Self::SessionNotFound => "auth.session_not_found",
            Self::SessionIsCurrent => "auth.session_is_current",
            Self::RecoveryCodesNeedFactor => "auth.recovery_codes_need_factor",
            Self::SignInLinkInvalid => "auth.sign_in_link_invalid",
            Self::SignInLinkTooSoon => "auth.sign_in_link_too_soon",
            Self::SignInLinkNotEnough => "auth.sign_in_link_not_enough",
            Self::SignInLinkClosed => "auth.sign_in_link_closed",
            Self::SignInLinksSpent => "auth.sign_in_links_spent",
            Self::PasswordReplaced => "auth.password_replaced",
            Self::PasswordResetsTooFrequent => "user.password_resets_too_frequent",
            Self::PasswordResetLinkDead => "user.password_reset_link_dead",
            Self::PasswordResetNotOffered => "user.password_reset_not_offered",
            Self::PasswordMismatch => "user.password_mismatch",
            Self::PersonAlreadyEnabled => "user.already_enabled",
            Self::SecurityKeyNotFound => "user.security_key_not_found",
            Self::AttributesInvalid => "user.attributes_invalid",
            Self::EmailMissing => "user.email_missing",
            Self::EmailCodeTooSoon => "user.email_code_too_soon",
            Self::EmailCodeRejected => "user.email_code_rejected",
            Self::EmailAlreadyVerified => "user.email_already_verified",
            Self::MailUnavailable => "user.mail_unavailable",
            Self::EmailUnsupported => "user.email_unsupported",
            Self::EmailCodesSpent => "user.email_codes_spent",
            Self::EmailRealmCodesSpent => "user.email_realm_codes_spent",
            Self::EmailSessionCodesSpent => "user.email_session_codes_spent",
            Self::RecoveryCodesNotFound => "user.recovery_codes_not_found",
            Self::TenantNameInvalid => "tenant.name_invalid",
            Self::RoleNameInvalid => "authz.role_name_invalid",
            Self::RoleNameTaken => "authz.role_name_taken",
            Self::RoleNotFound => "authz.role_not_found",
            Self::GroupNameInvalid => "authz.group_name_invalid",
            Self::GroupNameTaken => "authz.group_name_taken",
            Self::GroupNotFound => "authz.group_not_found",
            Self::RoleTextInvalid => "authz.text_invalid",
            Self::GrantPeriodInvalid => "authz.grant_period_invalid",
            Self::RoleGrantNotFound => "authz.grant_not_found",
            Self::MembershipNotFound => "authz.membership_not_found",
            Self::HeldTooMany => "authz.held_too_many",
            Self::RelationSchemaInvalid => "authz.relation_schema_invalid",
            Self::RelationInvalid => "authz.relation_invalid",
            Self::RelationNotFound => "authz.relation_not_found",
            Self::PolicyInvalid => "authz.policy_invalid",
            Self::PolicyNameTaken => "authz.policy_name_taken",
            Self::PolicyNotFound => "authz.policy_not_found",
            Self::ResourceTypeTaken => "authz.resource_type_taken",
            Self::NamedByPolicy => "authz.named_by_policy",
        }
    }

    #[must_use]
    #[expect(clippy::too_many_lines, reason = "one arm per code of the catalog")]
    pub fn message(self) -> &'static str {
        match self {
            Self::Internal | Self::RandomUnavailable | Self::CryptoUnavailable => {
                "The request could not be completed."
            }
            Self::StorageUnavailable => "The service is temporarily unavailable.",
            Self::Conflict => "The request conflicts with what exists.",
            Self::RealmNotFound => "No such realm.",
            Self::RealmNameInvalid => {
                "A realm name is 1 to 63 lowercase letters, digits or hyphens, and neither starts nor ends with a hyphen."
            }
            Self::RealmNameTaken => "This realm name is already taken.",
            Self::KeyNotFound => "No such key.",
            Self::KeyStillActive => {
                "An active key is not removed: rotate it first, or retire it if its algorithm allows."
            }
            Self::KeyNeedsSuccessor => {
                "The active key of this algorithm is only replaced: rotate it instead."
            }
            Self::KeyAlgorithmUnavailable => "The realm has no active key of this algorithm.",
            Self::AlgorithmUnknown => "This signature algorithm is not served.",
            Self::SigningKeyLimitReached => {
                "The realm holds as many keys as it may: remove a retired key first."
            }
            Self::UsernameInvalid => {
                "A username is 1 to 64 letters, digits, dots, hyphens or underscores, and starts and ends with a letter or a digit."
            }
            Self::UsernameTaken => "This username is already taken.",
            Self::EmailInvalid => "This is not an email address.",
            Self::EmailTaken => "This email address is already taken.",
            Self::DisplayNameInvalid => {
                "A display name is at most 120 characters, none of them a control or a format character."
            }
            Self::PasswordUnacceptable => "A password is 8 to 1024 bytes long.",
            Self::SignInFailed => "The name or the password is wrong.",
            Self::HashingBusy
            | Self::KeyMakingBusy
            | Self::ClientDocumentsBusy
            | Self::AdminBusy => "The service is busy. Try again in a moment.",
            Self::AdminRequestsTooFrequent => {
                "Too many requests came from here or for this realm. Try again later."
            }
            Self::PushesTooFrequent => {
                "This client or its realm pushed too many requests. Wait before pushing again."
            }
            Self::AuthorizationRequestExpired => {
                "This sign-in has expired. Start again from the application."
            }
            Self::SignInRequestsTooFrequent => {
                "Too many sign-ins were started from here. Try again in a few minutes."
            }
            Self::SessionRequired => "Sign in from an application first.",
            Self::AuthenticatorAlreadyEnrolled => {
                "An authenticator application is already set up for this account."
            }
            Self::CodeRejected => "The code is wrong, or was already used.",
            Self::SecondFactorProofRequired => {
                "Sign in again with your second factor before you change it."
            }
            Self::SecondFactorNowRequired => {
                "A second factor was just set up for this account. Give your password again, then the second factor."
            }
            Self::AuthenticatorNotFound => "This person has no authenticator application.",
            Self::KeyRejected => "The security key was not accepted.",
            Self::SecurityKeysNotServed => {
                "This account needs a security key, and this service cannot use one. Ask an administrator."
            }
            Self::SecurityKeyNotFound => "This person has no security key.",
            Self::RecoveryCodesNotFound => "This person has no recovery codes.",
            Self::ConsentNotFound => "This person gave that client no consent.",
            Self::SessionNotFound => "No such session is open.",
            Self::SessionIsCurrent => "This is the session in use: sign out to end it.",
            Self::RecoveryCodesNeedFactor => {
                "Set up an authenticator application or a security key first: \
                 recovery codes stand beside one."
            }
            Self::SignInLinkInvalid => {
                "This link is not valid: it was used, it expired, or a newer one was sent. Ask for another."
            }
            Self::SignInLinkTooSoon => {
                "A link was sent less than a minute ago, or as many as may be for this sign-in. Wait, or sign in with your password."
            }
            Self::SignInLinkNotEnough => {
                "This account signs in with its password and its second factor."
            }
            Self::SignInLinkClosed => "Sign-in by link is not offered here.",
            Self::SignInLinksSpent => {
                "As many sign-in links as may be in a day were sent here. Sign in with your password, or try again later."
            }
            Self::PasswordReplaced => "Your password was changed. Sign in with the new one.",
            Self::PasswordResetsTooFrequent => {
                "Too many links were asked for from here or for this address. Try again later."
            }
            Self::PasswordResetLinkDead => "This link works no more. Ask for another.",
            Self::PasswordResetNotOffered => {
                "A new password cannot be set from here. Ask an administrator."
            }
            Self::PasswordMismatch => "The two passwords differ. Type the same one twice.",
            Self::PersonAlreadyEnabled => {
                "The account is open: a new password is taken only as it reopens."
            }
            Self::ConsentPageOutdated => {
                "The application changed since this page was shown. Read it again before you answer."
            }
            Self::RedirectUriMismatch => "The redirect URI is not one the client registered.",
            Self::RequestInvalid => "The request is missing a parameter or carries one it cannot.",
            Self::ClientAuthenticationFailed => "Client authentication failed.",
            Self::ScopeNotAllowed => "The client is not allowed a scope it asked for.",
            Self::GrantNotAllowed => "The client is not allowed this grant.",
            Self::GrantTypeUnsupported => "This grant type is not supported.",
            Self::ListOffsetTooLarge => "A list starts at 100000 at the latest: narrow it instead.",
            Self::RequestTooLarge => "The body is larger than this endpoint reads.",
            Self::MediaTypeUnsupported => "The body is not in a media type this endpoint reads.",
            Self::RouteUnknown => "Nothing answers this method at this path.",
            Self::ListSortUnknown => {
                "A list is sorted by one of its keys, alone or followed by :asc or :desc."
            }
            Self::FeatureOff => "This node does not serve this.",
            Self::ClientNotFound => "No such client.",
            Self::PersonNotFound => "No such person.",
            Self::CapabilityUnknown => "A capability that was asked for does not exist.",
            Self::RedirectUriInvalid => {
                "A redirect URI is an https URL, or an http URL of this machine, without a fragment, that leads to no page of this deployment."
            }
            Self::TokenInvalid => "The token is not valid.",
            Self::GrantInvalid => "The grant is invalid, expired, or was already used.",
            Self::TokenScopeInsufficient => "The token was not granted what this asks.",
            Self::TokenTypeUnsupported => "A token of this type cannot be revoked.",
            Self::AdminAuthenticationFailed => "Authentication is required.",
            Self::CapabilityMissing => "The caller is not allowed to do this.",
            Self::ClientIdentifierInvalid => {
                "A client identifier is 1 to 64 letters, digits, hyphens, dots or underscores."
            }
            Self::ClientIdentifierTaken => "This client identifier is already taken.",
            Self::ClientNameInvalid => {
                "A client name is 1 to 120 characters, none of them a control or a format character."
            }
            Self::ScopeInvalid => {
                "A scope is 1 to 64 printable characters, without a space or a quote."
            }
            Self::TenantNameInvalid => {
                "A tenant name is 1 to 120 characters, none of them a control character."
            }
            Self::RoleNameInvalid => {
                "A role name is 1 to 64 letters, digits, dots, colons, hyphens or underscores."
            }
            Self::RoleNameTaken => "This role name is already taken.",
            Self::RoleNotFound => "No such role.",
            Self::GroupNameInvalid => {
                "A group name is 1 to 64 letters, digits, dots, colons, hyphens or underscores."
            }
            Self::GroupNameTaken => "This group name is already taken.",
            Self::GroupNotFound => "No such group.",
            Self::RoleTextInvalid => {
                "A description or a reason is at most 255 characters, none of them a control or a format character."
            }
            Self::GrantPeriodInvalid => {
                "A grant ends after it starts and after now, at instants written in RFC 3339."
            }
            Self::RoleGrantNotFound => "This role is not granted there.",
            Self::MembershipNotFound => "This person is not a member of this group.",
            Self::HeldTooMany => {
                "This person holds more roles or groups than a token or a decision can say."
            }
            Self::RelationSchemaInvalid => "The schema of relations has faults.",
            Self::RelationInvalid => "The schema of the realm does not admit this relation.",
            Self::RelationNotFound => "No such relation.",
            Self::PolicyInvalid => {
                "The policy cannot be read, or names what the realm does not have."
            }
            Self::PolicyNameTaken => "This policy name is already taken.",
            Self::PolicyNotFound => "No such policy.",
            Self::ResourceTypeTaken => {
                "A type of resource is decided by the schema of relations or by policies, never by both."
            }
            Self::NamedByPolicy => "A policy names this role or group: remove the policy first.",
            Self::AttributesInvalid => {
                "Attributes are at most 64 in 16 KiB, each a text, a truth value or a list of texts, under a name of letters, digits, dots, hyphens or underscores."
            }
            Self::MapperInvalid => {
                "The mapper cannot be read, or names a claim the protocol or a scope writes."
            }
            Self::MapperNameTaken => "This client already has a mapper of this name.",
            Self::MapperNotFound => "No such mapper.",
            Self::MapperLimitReached => "A client has at most 50 mappers.",
            Self::MapperOverlaps => {
                "Another mapper of this client writes this claim or reads this source for one of these targets."
            }
            Self::ClientJwksInvalid => {
                "A client that proves itself with a key gives one to ten public keys inline, of a type and size this realm reads, or the address it publishes them at with the algorithm it signs in, and then holds no capability: no other client gives keys."
            }
            Self::AuthMethodInvalid => {
                "This way of proving the client, or the algorithm it signs in, does not fit it."
            }
            Self::ClientHasNoSecret => "This client keeps no secret to replace.",
            Self::RealmQuotaReached => "This realm has reached its quota for this kind of record.",
            Self::RealmSettingsUnreadable => "The stored settings of this realm cannot be read.",
            Self::RealmSettingsInvalid => {
                "Registration is closed, open, or by initial access token. A registered client may be allowed at most 32 scopes, never admin; a realm holds 1 to 10000 of them, each with 1 to 10 addresses of each kind, and takes 1 to 10000 a day."
            }
            Self::RegistrationClosed => "This realm does not let clients register themselves.",
            Self::RegistrationTokenInvalid => {
                "The token is not one this realm handed out, was used, or expired."
            }
            Self::ClientMetadataInvalid => {
                "The metadata of the client asks for what this realm does not serve, or cannot be read."
            }
            Self::SoftwareStatementRefused => "This realm reads no software statement.",
            Self::RegistrationQuotaReached => {
                "The realm holds as many registered clients as it may: one must be deleted first."
            }
            Self::RegistrationsTooFrequent => {
                "Too many clients were registered from here. Try again in a few minutes."
            }
            Self::InitialTokenNotFound => "No such initial access token.",
            Self::RegistrationBudgetSpent => {
                "The realm took as many registrations as it may in a day. Try again later."
            }
            Self::InitialTokenLimitReached => {
                "The realm holds as many live initial access tokens as it may: one must be spent, expire or be removed first."
            }
            Self::RegistrationNotFound => {
                "This client holds no registration: it did not register itself, or its registration ended."
            }
            Self::RegistrationChangesSpent => {
                "This client changed its registration as often as it may in a day. Try again later."
            }
            Self::ResponseTypesInvalid => {
                "A response type is code, id_token, id_token token, code id_token, code token or code id_token token, each named once, for a client with a redirect URI."
            }
            Self::AnswerPostedToDeployment => {
                "An answer is never posted to this deployment itself."
            }
            Self::RequestObjectInvalid => {
                "The application signed a request that cannot be read, or that was not made for this realm now."
            }
            Self::SessionFrameLimitReached => {
                "The session frame of a realm answers at most 32 clients, 64 pairs of a client and an origin, and 3 KiB of origins, disabled clients counted."
            }
            Self::ClientIsCaller => "A client does not turn itself off.",
            Self::ClientRegisteredItself => "This client registered itself: end its registration.",
            Self::CapabilityFromOperator => {
                "Only the operator gives this capability, with `saffui operator grant`."
            }
            Self::ClaimsTooLarge => "The mappers of this client write more than a token can carry.",
            Self::EmailMissing => "This account has no email address.",
            Self::EmailCodeTooSoon => {
                "A code was sent less than a minute ago. Wait before you ask for another."
            }
            Self::EmailCodeRejected => {
                "The code is wrong, expired, tried too often, or was asked for in another sign-in. Ask for another."
            }
            Self::EmailAlreadyVerified => "This email address is already verified.",
            Self::MailUnavailable => "No message can be sent from here. Ask an administrator.",
            Self::EmailUnsupported => {
                "This service cannot send a message to an address written that way yet."
            }
            Self::EmailCodesSpent => {
                "This account asked for as many codes as it may in a day. Try again later."
            }
            Self::EmailRealmCodesSpent => {
                "As many codes as may be in a day were asked for here. Try again later, or ask an administrator."
            }
            Self::EmailSessionCodesSpent => {
                "This sign-in asked for as many codes as it may in a day. Sign in again to ask for another."
            }
            Self::WebhookInvalid => {
                "A webhook is at least one kind of event, each known and named once, and an https URL of at most 2000 characters: a name of letters, digits and hyphens or an address, IPv4 as four decimal numbers and IPv6 between brackets, a port if need be, a path that starts with a slash and holds no segment of one or two dots, a query, both in the characters of RFC 3986, no user and no fragment."
            }
            Self::WebhookAddressRefused => {
                "The URL leads to an address or a name this deployment does not call."
            }
            Self::WebhookLimitReached => {
                "The realm holds as many webhooks as it may: one must be deleted first."
            }
            Self::WebhookNotFound => "No such webhook.",
            Self::WebhookReplayInvalid => {
                "A replay starts no earlier than where the sending to the webhook started, and no later than the last event of the chain."
            }
            Self::WebhookReplaysWaiting => {
                "This webhook has 64 replays waiting; ask again once a node has taken them."
            }
            Self::WebhookPassInvalid => "This rank cannot be passed now.",
            Self::AuditChainBroken => {
                "The audit chain of this realm does not hold where it was read."
            }
        }
    }
}

/// A refusal of a use case: the code, and what only the journal may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: ErrorCode,
    pub detail: Option<String>,
}

impl Failure {
    #[must_use]
    pub fn new(code: ErrorCode) -> Self {
        Self { code, detail: None }
    }

    #[must_use]
    pub fn with_detail(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: Some(detail.into()),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.slug())?;
        if let Some(detail) = &self.detail {
            write!(formatter, ": {detail}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Failure {}

impl From<ErrorCode> for Failure {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl From<StorageError> for Failure {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::Unavailable(reason) => {
                Self::with_detail(ErrorCode::StorageUnavailable, reason.to_string())
            }
            StorageError::Taken(what) => Self::with_detail(ErrorCode::Conflict, what),
            StorageError::Failed => Self::new(ErrorCode::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::ErrorCode;

    #[test]
    fn no_two_codes_share_a_number_or_a_slug() {
        let numbers: HashSet<u32> = ErrorCode::ALL.iter().map(|code| code.number()).collect();
        let slugs: HashSet<&str> = ErrorCode::ALL.iter().map(|code| code.slug()).collect();

        assert_eq!(numbers.len(), ErrorCode::ALL.len());
        assert_eq!(slugs.len(), ErrorCode::ALL.len());
    }

    #[test]
    fn a_slug_starts_with_the_domain_its_number_range_belongs_to() {
        for code in ErrorCode::ALL {
            let domain = match code.number() {
                0..100 => "platform.",
                100..200 => "realm.",
                200..300 => "user.",
                300..400 => "client.",
                400..500 => "auth.",
                500..600 => "token.",
                600..700 => "tenant.",
                900..1000 => "authz.",
                other => panic!("no domain is written for {other}"),
            };
            assert!(code.slug().starts_with(domain), "{}", code.slug());
        }
    }

    /// Writes `position`, where each code stands in [`ErrorCode::ALL`]: one
    /// arm per code, named once, and no catch-all. Each arm checks its place
    /// as `cargo test` builds the tests, never under `cargo check` or clippy:
    /// a code `ALL` lacks, or holds elsewhere, stops the build.
    macro_rules! write_position {
        ($($code:ident => $at:literal,)*) => {
            fn position(code: ErrorCode) -> usize {
                const fn place(code: ErrorCode, at: usize) -> usize {
                    assert!(
                        ErrorCode::ALL[at] as u32 == code as u32,
                        "ALL holds another code there"
                    );
                    at
                }
                match code {
                    $(ErrorCode::$code => const { place(ErrorCode::$code, $at) },)*
                }
            }
        };
    }

    write_position! {
        Internal => 0,
        StorageUnavailable => 1,
        Conflict => 2,
        RandomUnavailable => 3,
        CryptoUnavailable => 4,
        RequestInvalid => 5,
        ListOffsetTooLarge => 6,
        RequestTooLarge => 7,
        MediaTypeUnsupported => 8,
        RouteUnknown => 9,
        RealmNotFound => 10,
        RealmNameInvalid => 11,
        RealmNameTaken => 12,
        UsernameInvalid => 13,
        UsernameTaken => 14,
        EmailInvalid => 15,
        EmailTaken => 16,
        DisplayNameInvalid => 17,
        PasswordUnacceptable => 18,
        ClientAuthenticationFailed => 19,
        ClientIdentifierInvalid => 20,
        ClientIdentifierTaken => 21,
        ClientNameInvalid => 22,
        ScopeInvalid => 23,
        ScopeNotAllowed => 24,
        GrantNotAllowed => 25,
        GrantTypeUnsupported => 26,
        ClientNotFound => 27,
        PersonNotFound => 28,
        CapabilityUnknown => 29,
        RedirectUriInvalid => 30,
        RedirectUriMismatch => 31,
        TokenInvalid => 32,
        GrantInvalid => 33,
        TokenScopeInsufficient => 34,
        TokenTypeUnsupported => 35,
        AdminAuthenticationFailed => 36,
        CapabilityMissing => 37,
        SignInFailed => 38,
        HashingBusy => 39,
        AuthorizationRequestExpired => 40,
        SignInRequestsTooFrequent => 41,
        SessionRequired => 42,
        AuthenticatorAlreadyEnrolled => 43,
        CodeRejected => 44,
        SecondFactorProofRequired => 45,
        AuthenticatorNotFound => 46,
        KeyRejected => 47,
        SecurityKeysNotServed => 48,
        ConsentNotFound => 49,
        ConsentPageOutdated => 50,
        SecurityKeyNotFound => 51,
        TenantNameInvalid => 52,
        RoleNameInvalid => 53,
        RoleNameTaken => 54,
        RoleNotFound => 55,
        GroupNameInvalid => 56,
        GroupNameTaken => 57,
        GroupNotFound => 58,
        RoleTextInvalid => 59,
        GrantPeriodInvalid => 60,
        RoleGrantNotFound => 61,
        MembershipNotFound => 62,
        HeldTooMany => 63,
        RelationSchemaInvalid => 64,
        RelationInvalid => 65,
        RelationNotFound => 66,
        PolicyInvalid => 67,
        PolicyNameTaken => 68,
        PolicyNotFound => 69,
        ResourceTypeTaken => 70,
        NamedByPolicy => 71,
        AttributesInvalid => 72,
        MapperInvalid => 73,
        MapperNameTaken => 74,
        MapperNotFound => 75,
        MapperLimitReached => 76,
        MapperOverlaps => 77,
        ClientJwksInvalid => 78,
        AuthMethodInvalid => 79,
        ClientHasNoSecret => 80,
        ClaimsTooLarge => 81,
        KeyNotFound => 82,
        KeyStillActive => 83,
        KeyAlgorithmUnavailable => 84,
        AlgorithmUnknown => 85,
        SigningKeyLimitReached => 86,
        KeyMakingBusy => 87,
        RealmSettingsInvalid => 88,
        RegistrationClosed => 89,
        RegistrationTokenInvalid => 90,
        ClientMetadataInvalid => 91,
        SoftwareStatementRefused => 92,
        RegistrationQuotaReached => 93,
        RegistrationsTooFrequent => 94,
        InitialTokenNotFound => 95,
        RegistrationBudgetSpent => 96,
        InitialTokenLimitReached => 97,
        RegistrationNotFound => 98,
        RegistrationChangesSpent => 99,
        ResponseTypesInvalid => 100,
        AnswerPostedToDeployment => 101,
        RequestObjectInvalid => 102,
        ListSortUnknown => 103,
        EmailMissing => 104,
        EmailCodeTooSoon => 105,
        EmailCodeRejected => 106,
        EmailAlreadyVerified => 107,
        MailUnavailable => 108,
        EmailUnsupported => 109,
        EmailCodesSpent => 110,
        EmailRealmCodesSpent => 111,
        WebhookInvalid => 112,
        WebhookAddressRefused => 113,
        WebhookLimitReached => 114,
        WebhookNotFound => 115,
        SecondFactorNowRequired => 116,
        WebhookReplayInvalid => 117,
        EmailSessionCodesSpent => 118,
        ClientDocumentsBusy => 119,
        AdminRequestsTooFrequent => 120,
        AdminBusy => 121,
        RealmQuotaReached => 122,
        RealmSettingsUnreadable => 123,
        WebhookReplaysWaiting => 124,
        SessionFrameLimitReached => 125,
        PushesTooFrequent => 126,
        SessionNotFound => 127,
        SessionIsCurrent => 128,
        WebhookPassInvalid => 129,
        AuditChainBroken => 130,
        RecoveryCodesNotFound => 131,
        RecoveryCodesNeedFactor => 132,
        SignInLinkInvalid => 133,
        SignInLinkTooSoon => 134,
        SignInLinkNotEnough => 135,
        SignInLinkClosed => 136,
        SignInLinksSpent => 137,
        PasswordResetsTooFrequent => 138,
        PasswordResetLinkDead => 139,
        PasswordResetNotOffered => 140,
        PasswordMismatch => 141,
        PasswordReplaced => 142,
        FeatureOff => 143,
        KeyNeedsSuccessor => 144,
        ClientIsCaller => 145,
        ClientRegisteredItself => 146,
        PersonAlreadyEnabled => 147,
        CapabilityFromOperator => 148,
    }

    /// Calls `position` for each code of `ALL`, which finds a code written
    /// twice and keeps `position` in use: unused, its checks would rest on
    /// the compiler building dead code.
    #[test]
    fn all_holds_every_code_of_the_catalog_once() {
        for (at, code) in ErrorCode::ALL.into_iter().enumerate() {
            assert_eq!(position(code), at, "{code:?} is in ALL twice");
        }
    }
}

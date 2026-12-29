//! From the types of the core to what the administration API says.

use api::{
    ClientView, ConsentView, DisabledClient, FeatureView, GrantView, GroupView, HeldRoleView,
    InitialTokenView, KeyView, MapperView, PasswordResetView, PolicyView, RealmSettingsView,
    RealmView, RoleView, SessionView, SignInPolicyView, UserView, WebhookProgress, WebhookView,
};
use saffui_core::authz::grants::{Grant, HeldRole};
use saffui_core::authz::policy::Policy;
use saffui_core::authz::roles::{Group, Role};
use saffui_core::claims::Mapper;
use saffui_core::clients::Client;
use saffui_core::clients::disable::LeftOpen;
use saffui_core::clients::registration::InitialAccessToken;
use saffui_core::consent::ListedConsent;
use saffui_core::directory::Person;
use saffui_core::events::webhooks::{DeliveryProgress, Webhook};
use saffui_core::instant::write_instant;
use saffui_core::keys::SigningKey;
use saffui_core::login::policy::SignInPolicy;
use saffui_core::login::store::LiveBrowserSession;
use saffui_core::ports::crypto::KeyAlgorithm;
use saffui_core::settings::SignInPolicySwitch;
use saffui_core::tenancy::Realm;
use saffui_core::tenancy::settings::RealmSettings;
use uuid::Uuid;

pub(super) fn show_realm(realm: &Realm, issuer: String) -> RealmView {
    RealmView {
        id: realm.id.as_uuid().to_string(),
        tenant_id: realm.tenant.as_uuid().to_string(),
        name: realm.name.to_string(),
        issuer,
        enabled: realm.enabled,
        created_at: write_instant(realm.created_at),
    }
}

pub(super) fn show_realm_settings(
    settings: &RealmSettings,
    features: saffui_core::features::Features,
) -> RealmSettingsView {
    RealmSettingsView {
        features: features.list_active().map(str::to_owned).collect(),
        max_persons: settings.max_persons,
        max_clients: settings.max_clients,
        mail_locale: settings
            .mail_locale
            .map(|language| language.tag().to_owned()),
        password_reset: PasswordResetView {
            open: settings.password_reset.open,
        },
        registration: settings.registration.name().to_owned(),
        registrable_scopes: settings.registrable_scopes.clone(),
        max_registered_clients: settings.max_registered_clients,
        max_redirect_uris: settings.max_redirect_uris,
        max_daily_registrations: settings.max_daily_registrations,
        registrable_response_types: settings
            .registrable_response_types
            .iter()
            .map(|kind| kind.name().to_owned())
            .collect(),
        registered_clients_pkce: settings.registered_clients_pkce.name().to_owned(),
    }
}

/// A capability as the registry declares it, and whether the node
/// answering serves it. Nothing of the realm is read for this.
pub(super) fn show_feature(
    feature: saffui_core::features::Feature,
    features: saffui_core::features::Features,
) -> FeatureView {
    let described = feature.describe();
    FeatureView {
        name: described.name.to_owned(),
        stage: described.stage.name().to_owned(),
        enabled_by_default: described.on_by_default,
        enabled: features.enabled(feature),
        lost_when_off: described.lost_when_off.to_owned(),
    }
}

pub(super) fn show_sign_in_policy(
    policy: &SignInPolicy,
    node: SignInPolicySwitch,
) -> SignInPolicyView {
    SignInPolicyView {
        second_factor: policy.second_factor.name().to_owned(),
        // Within its bounds, the age is a count of seconds a `u32` holds.
        max_authentication_age: policy
            .max_authentication_age
            .and_then(|age| u32::try_from(age.whole_seconds()).ok()),
        accepts_requirements: node == SignInPolicySwitch::Open,
    }
}

/// An initial access token as an administrator sees it: never the token.
pub(super) fn show_initial_token(token: &InitialAccessToken) -> InitialTokenView {
    InitialTokenView {
        id: token.id.to_string(),
        uses_left: token.uses_left,
        expires_at: write_instant(token.expires_at),
        created_at: write_instant(token.created_at),
        created_by: token.created_by.clone(),
    }
}

/// A client as an administrator sees it. Neither the digest nor the sealed
/// form of its secret is part of it: nothing about the secret ever leaves.
pub(super) fn show_client(client: &Client) -> ClientView {
    ClientView {
        client_id: client.client_id.clone(),
        name: client.name.clone(),
        public: client.is_public(),
        redirect_uris: client.redirect_uris.clone(),
        post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
        frontchannel_logout_uri: client.frontchannel_logout_uri.clone(),
        backchannel_logout_uri: client.backchannel_logout_uri.clone(),
        jwks_uri: client.jwks_uri.clone(),
        request_uris: client.request_uris.clone(),
        initiate_login_uri: client.initiate_login_uri.clone(),
        response_types: client
            .response_types
            .iter()
            .map(|kind| kind.name().to_owned())
            .collect(),
        consent: client.requires_consent,
        scopes: client.scopes.clone(),
        capabilities: client
            .capabilities
            .iter()
            .map(|granted| granted.name().to_owned())
            .collect(),
        id_token_signed_response_alg: client
            .id_token_signed_response_alg
            .map(|algorithm| algorithm.name().to_owned()),
        token_endpoint_auth_method: client.auth_method.name().to_owned(),
        token_endpoint_auth_signing_alg: client
            .auth_signing_alg
            .map(|algorithm| algorithm.name().to_owned()),
        request_object_signing_alg: client
            .request_object_signing_alg
            .map(|algorithm| algorithm.name().to_owned()),
        require_signed_request_object: client.require_signed_request_object,
        require_pkce: client.require_pkce,
        require_pushed_authorization_requests: client.require_pushed_authorization_requests,
        subject_type: client.subject_type.name().to_owned(),
        sector_identifier_uri: client.sector_identifier_uri.clone(),
        session_management_enabled: client.session_origins.is_some(),
        enabled: client.enabled,
        created_at: write_instant(client.created_at),
    }
}

/// A key as an administrator sees it: never its private half, sealed or not.
pub(super) fn show_key(key: &SigningKey<KeyAlgorithm>) -> KeyView {
    KeyView {
        kid: key.key_id.clone(),
        alg: key.algorithm.name().to_owned(),
        status: key.status.name().to_owned(),
        public_jwk: key.public_jwk.clone(),
        created_at: write_instant(key.created_at),
    }
}

/// A person as an administrator sees them: nothing about their password.
pub(super) fn show_user(person: &Person) -> UserView {
    UserView {
        id: person.id.to_string(),
        username: person.username.clone(),
        email: person.email.clone(),
        email_verified: person.email_verified,
        display_name: person.display_name.clone(),
        enabled: person.enabled,
        created_at: write_instant(person.created_at),
    }
}

pub(super) fn show_role(role: &Role) -> RoleView {
    RoleView {
        id: role.id.to_string(),
        name: role.name.clone(),
        client_id: role.client_id.clone(),
        description: role.description.clone(),
        created_at: write_instant(role.created_at),
    }
}

pub(super) fn show_group(group: &Group) -> GroupView {
    GroupView {
        id: group.id.to_string(),
        name: group.name.clone(),
        description: group.description.clone(),
        created_at: write_instant(group.created_at),
    }
}

pub(super) fn show_grant(grant: &Grant) -> GrantView {
    GrantView {
        valid_from: write_instant(grant.valid_from),
        valid_until: grant.valid_until.map(write_instant),
        granted_by: grant.granted_by.clone(),
        reason: grant.reason.clone(),
        granted_at: write_instant(grant.granted_at),
    }
}

pub(super) fn show_held_role(held: &HeldRole) -> HeldRoleView {
    HeldRoleView {
        role_id: held.role.to_string(),
        name: held.name.clone(),
        client_id: held.client_id.clone(),
        through_group: held.through.map(|group| group.to_string()),
        until: held.until.map(write_instant),
    }
}

pub(super) fn show_consent(listed: &ListedConsent) -> ConsentView {
    ConsentView {
        client_id: listed.consent.client_id.clone(),
        scopes: listed.consent.scopes.clone(),
        granted_at: write_instant(listed.consent.granted_at),
    }
}

pub(super) fn show_session(session: &LiveBrowserSession) -> SessionView {
    SessionView {
        id: session.id.to_string(),
        methods: session
            .methods
            .iter()
            .map(|method| method.name().to_owned())
            .collect(),
        authenticated_at: write_instant(session.authenticated_at),
        expires_at: write_instant(session.expires_at),
    }
}

pub(super) fn show_policy(policy: &Policy) -> PolicyView {
    PolicyView {
        id: policy.id.to_string(),
        client_id: policy.client_id.clone(),
        name: policy.name.clone(),
        resource_type: policy.resource_type.clone(),
        action: policy.action.clone(),
        effect: policy.effect.name().to_owned(),
        combine: policy.combine.name().to_owned(),
        conditions: policy.conditions.clone(),
        created_at: write_instant(policy.created_at),
    }
}

pub(super) fn show_mapper(mapper: &Mapper) -> MapperView {
    MapperView {
        id: mapper.id.to_string(),
        client_id: mapper.client_id.clone(),
        name: mapper.name.clone(),
        // A closed enum of texts: it is always written.
        definition: serde_json::to_value(&mapper.kind).unwrap_or_default(),
        claim: mapper.claim.clone(),
        targets: mapper
            .targets
            .iter()
            .map(|target| target.name().to_owned())
            .collect(),
        scope: mapper.scope.clone(),
        created_at: write_instant(mapper.created_at),
    }
}

/// Identifiers alone: the host of a webhook is shown under `egress:write`.
pub(super) fn show_disabled_client(client_id: String, left: &LeftOpen) -> DisabledClient {
    let name = |ids: &[Uuid]| ids.iter().map(Uuid::to_string).collect();
    DisabledClient {
        client_id,
        enabled: false,
        webhooks: name(&left.webhooks),
        initial_access_tokens: name(&left.initial_access_tokens),
    }
}

/// A webhook as an administrator sees it: neither its URL nor its secret, and
/// of an attempt that failed nothing but what its receiver answered.
pub(super) fn show_webhook(webhook: &Webhook) -> WebhookView {
    let delivery = &webhook.delivery;
    WebhookView {
        id: webhook.id.to_string(),
        host: webhook.host.clone(),
        kinds: webhook.kinds.clone(),
        audience: webhook.audience.clone(),
        created_at: write_instant(webhook.created_at),
        created_by: webhook.created_by.clone(),
        enabled: delivery.stopped.is_none(),
        disabled_because: delivery.stopped.map(|reason| reason.name().to_owned()),
        failures: delivery.failures,
        last_status: delivery.last_status,
        next_attempt_at: delivery.next_attempt_at.map(write_instant),
        progress: webhook.progress.as_ref().map(show_progress),
    }
}

fn show_progress(progress: &DeliveryProgress) -> WebhookProgress {
    WebhookProgress {
        start_rank: progress.start_rank,
        reached_rank: progress.reached_rank,
        head_rank: progress.head_rank,
        stepped_at: progress.stepped_at.map(write_instant),
        replay_after: progress.replay_after,
        replaying_until: progress.replaying_until,
        resume_asked: progress.resume_asked,
        failing_rank: progress.failing_rank,
        pass_asked: progress.pass_asked,
    }
}

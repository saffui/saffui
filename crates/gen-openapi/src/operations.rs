//! One function per route of the administration plane, named as its
//! handler, which a test of the server compares: its macro says the verb,
//! the path, the capability the token must hold, the body read, the
//! parameters of a list, the answer that succeeds and the refusals its use
//! case alone can give. `main.rs` adds the rest.
#![expect(dead_code, reason = "each function is read by its macro, never called")]

use std::collections::BTreeMap;
use std::marker::PhantomData;

use api::{
    AttributesView, AuditEvents, AuditHead, ChainReport, ClientSortKey, ClientView, ConsentView,
    CreatedClient, CreatedInitialToken, CreatedWebhook, DisabledClient, EventParameters,
    FeatureView, GrantTerms, GrantView, GroupSortKey, GroupView, HeadParameters, HeldRoleView,
    InitialTokenSortKey, InitialTokenView, Items, KeyView, ListParameters, MapperView,
    NewAttributes, NewAuthMethod, NewClient, NewGroup, NewInitialToken, NewKey, NewMapper,
    NewPasswordReset, NewPolicy, NewRealmMail, NewRealmQuotas, NewRealmSettings, NewRelationSchema,
    NewRole, NewSignInLink, NewSignInPolicy, NewSignalStream, NewUser, NewWebhook, Page,
    PolicyView, RealmSettingsView, RealmView, RelationSchemaView, Reopening, RoleSortKey, RoleView,
    RotatedSecret, SessionView, SignInLinkView, SignInPolicyView, SortKey, UserSortKey, UserView,
    WebhookPass, WebhookReplay, WebhookView, WrittenRelationSchema,
};
use utoipa::openapi::path::{Parameter, ParameterIn};
use utoipa::openapi::schema::{AnyOfBuilder, ObjectBuilder, Schema, Type};
use utoipa::openapi::{Ref, RefOr, Response};
use utoipa::{IntoParams, IntoResponses, PartialSchema, ToSchema};

/// The query string of a list ordered by the keys `K`: `sort` names one of
/// them, alone or with its direction.
pub(crate) struct SortedListParameters<K>(PhantomData<K>);

impl<K: SortKey> IntoParams for SortedListParameters<K> {
    fn into_params(parameter_in_provider: impl Fn() -> Option<ParameterIn>) -> Vec<Parameter> {
        let mut parameters = ListParameters::into_params(parameter_in_provider);
        for parameter in &mut parameters {
            if parameter.name == "sort" {
                let written = K::NAMED.iter().flat_map(|(key, _)| {
                    [
                        (*key).to_owned(),
                        format!("{key}:asc"),
                        format!("{key}:desc"),
                    ]
                });
                parameter.schema = Some(
                    ObjectBuilder::new()
                        .schema_type(Type::String)
                        .enum_values(Some(written))
                        .into(),
                );
            }
        }
        parameters
    }
}

/// The query string of a list that runs in one order: any `sort` is refused.
pub(crate) struct UnsortedListParameters;

impl IntoParams for UnsortedListParameters {
    fn into_params(parameter_in_provider: impl Fn() -> Option<ParameterIn>) -> Vec<Parameter> {
        let mut parameters = ListParameters::into_params(parameter_in_provider);
        parameters.retain(|parameter| parameter.name != "sort");
        parameters
    }
}

/// A refusal an operation declares, under the response of its status.
fn refuse(status: &str, response: &str) -> BTreeMap<String, RefOr<Response>> {
    BTreeMap::from([(
        status.to_owned(),
        RefOr::Ref(Ref::from_response_name(response)),
    )])
}

/// A list or a path that refuses a value it names, past the bodies.
pub(crate) struct BadRequest;

impl IntoResponses for BadRequest {
    fn responses() -> BTreeMap<String, RefOr<Response>> {
        refuse("400", "BadRequest")
    }
}

/// What the request names does not exist in the realm.
pub(crate) struct NotFound;

impl IntoResponses for NotFound {
    fn responses() -> BTreeMap<String, RefOr<Response>> {
        refuse("404", "NotFound")
    }
}

/// The request contradicts what is kept.
pub(crate) struct Conflict;

impl IntoResponses for Conflict {
    fn responses() -> BTreeMap<String, RefOr<Response>> {
        refuse("409", "Conflict")
    }
}

/// How a schema of relations is refused: a problem, which lists the faults
/// of the schema when they are the reason.
pub(crate) struct SchemaRefusal;

impl PartialSchema for SchemaRefusal {
    fn schema() -> RefOr<Schema> {
        AnyOfBuilder::new()
            .item(Ref::from_schema_name("ProblemWithFaults"))
            .item(Ref::from_schema_name("Problem"))
            .into()
    }
}

impl ToSchema for SchemaRefusal {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}",
    security(("admin_token" = ["realm:read"])),
    responses((status = 200, description = "The realm.", body = RealmView))
)]
fn read_realm() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/clients",
    params(SortedListParameters<ClientSortKey>),
    security(("admin_token" = ["client:read"])),
    responses((status = 200, description = "A page of the clients of the realm.", body = Page<ClientView>))
)]
fn list_clients() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/clients",
    request_body = NewClient,
    security(("admin_token" = ["client:write"])),
    responses((status = 201, description = "The client, and its secret shown this once: none for a public application.", body = CreatedClient), Conflict)
)]
fn create_client() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/clients/{client_id}",
    security(("admin_token" = ["client:read"])),
    responses((status = 200, description = "The client.", body = ClientView), NotFound)
)]
fn read_client() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/clients/{client_id}/secret",
    security(("admin_token" = ["client:write"])),
    responses((status = 200, description = "The new secret of the client, shown this once.", body = RotatedSecret), NotFound, Conflict)
)]
fn rotate_client_secret() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/clients/{client_id}/auth-method",
    request_body = NewAuthMethod,
    security(("admin_token" = ["client:write"])),
    responses((status = 200, description = "The client, as it now proves itself.", body = ClientView), NotFound)
)]
fn change_client_auth_method() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/clients/{client_id}/disable",
    description = "Turns a client off, or finds it off already: it proves itself nowhere, a node refuses the tokens it holds, and no change is made in its name. The caller must hold every capability the client holds. The client that asks is refused with 409 and `client.is_caller`, and one that registered itself with 409 and `client.registered_itself`: its registration is ended instead.",
    security(("admin_token" = ["client:write"])),
    responses((status = 200, description = "The client is off, and what it opened that stays until it is deleted.", body = DisabledClient), NotFound, Conflict)
)]
fn disable_client() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/clients/{client_id}/registration",
    security(("admin_token" = ["client:write"])),
    responses((status = 204, description = "The registration of a client that registered itself is ended: the client is disabled, and what it holds is taken back."), NotFound)
)]
fn end_registration() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/users",
    params(SortedListParameters<UserSortKey>),
    security(("admin_token" = ["user:read"])),
    responses((status = 200, description = "A page of the people of the realm.", body = Page<UserView>))
)]
fn list_users() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/users",
    request_body = NewUser,
    security(("admin_token" = ["user:write"])),
    responses((status = 201, description = "The person.", body = UserView), Conflict)
)]
fn create_user() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/users/{username}/unlock",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The name the brake locked is given back."), NotFound)
)]
fn unlock_user() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/users/{person}/disable",
    description = "Closes the account of a person, or closes it again: they sign in by nothing, and every session of theirs ends, offline ones included.",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The account is closed, and every session of the person with it."), NotFound)
)]
fn disable_user() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/users/{person}/enable",
    description = "Reopens the account of a person, or finds it open. What remained of their sessions ends first, one a request holds waited for: past five seconds the answer is 503, and the account stays closed. A `password` replaces the one the person had, and takes `password:write` beside `user:write`; for an account that is open, it is refused with 409.",
    request_body = Reopening,
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The account is open."), NotFound, Conflict)
)]
fn enable_user() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/authenticator",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The authenticator application of the person is taken away. Their security keys are not. The sessions it proved end."), NotFound)
)]
fn remove_authenticator() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/code-attempts",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The person may type their codes again."), NotFound)
)]
fn resume_person_codes() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/security-keys",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "Every security key of the person is taken away. Their authenticator application is not. The sessions the keys proved end."), NotFound)
)]
fn remove_user_security_keys() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/recovery-codes",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The recovery codes of the person are voided, all spent or not. The sessions they proved end."), NotFound)
)]
fn void_user_recovery_codes() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/users/{person}/roles",
    security(("admin_token" = ["role:read"])),
    responses((status = 200, description = "Every role the person holds now, by each way: a thousand at most, past which the list is refused.", body = Items<HeldRoleView>), BadRequest, NotFound, Conflict)
)]
fn list_user_roles() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/users/{person}/roles/{role}",
    request_body = GrantTerms,
    security(("admin_token" = ["role:write"])),
    responses((status = 200, description = "The grant, as it was kept.", body = GrantView), NotFound)
)]
fn grant_user_role() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/roles/{role}",
    security(("admin_token" = ["role:write"])),
    responses((status = 204, description = "The grant is taken away."), NotFound)
)]
fn revoke_user_role() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/users/{person}/consents",
    params(UnsortedListParameters),
    security(("admin_token" = ["user:read"])),
    responses((status = 200, description = "A page of what the person allowed the clients of the realm.", body = Page<ConsentView>), NotFound)
)]
fn list_user_consents() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/consents/{client_id}",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The consent is withdrawn: the client loses what it holds for the person."), NotFound)
)]
fn withdraw_user_consent() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/users/{person}/sessions",
    security(("admin_token" = ["user:read"])),
    responses((status = 200, description = "Every browser session of the person still open, opened last first, those that answer no client among them: a hundred at most, never the clients they served.", body = Items<SessionView>), NotFound)
)]
fn list_user_sessions() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/users/{person}/sessions/{session}",
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "No answer is decided for the session from now on, and its refresh tokens are refused. Its clients with a back-channel address are told once it ends."), NotFound)
)]
fn end_user_session() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/users/{person}/attributes",
    security(("admin_token" = ["user:read"])),
    responses((status = 200, description = "The attributes of the person the caller reaches.", body = AttributesView), NotFound)
)]
fn read_user_attributes() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/users/{person}/attributes",
    request_body = NewAttributes,
    security(("admin_token" = ["user:write"])),
    responses((status = 204, description = "The attributes are written in place of those the caller reaches."), NotFound)
)]
fn replace_user_attributes() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/roles",
    params(SortedListParameters<RoleSortKey>),
    security(("admin_token" = ["role:read"])),
    responses((status = 200, description = "A page of the roles of the realm and of its clients.", body = Page<RoleView>))
)]
fn list_roles() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/roles",
    request_body = NewRole,
    security(("admin_token" = ["role:write"])),
    responses((status = 201, description = "The role.", body = RoleView), NotFound, Conflict)
)]
fn create_role() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/roles/{role}",
    security(("admin_token" = ["role:write"])),
    responses((status = 204, description = "The role is deleted."), NotFound, Conflict)
)]
fn delete_role() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/groups",
    params(SortedListParameters<GroupSortKey>),
    security(("admin_token" = ["role:read"])),
    responses((status = 200, description = "A page of the groups of the realm.", body = Page<GroupView>))
)]
fn list_groups() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/groups",
    request_body = NewGroup,
    security(("admin_token" = ["role:write"])),
    responses((status = 201, description = "The group.", body = GroupView), Conflict)
)]
fn create_group() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/groups/{group}",
    security(("admin_token" = ["role:write"])),
    responses((status = 204, description = "The group is deleted."), NotFound, Conflict)
)]
fn delete_group() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/groups/{group}/roles/{role}",
    request_body = GrantTerms,
    security(("admin_token" = ["role:write"])),
    responses((status = 200, description = "The grant, as it was kept.", body = GrantView), NotFound)
)]
fn grant_group_role() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/groups/{group}/roles/{role}",
    security(("admin_token" = ["role:write"])),
    responses((status = 204, description = "The grant is taken away."), NotFound)
)]
fn revoke_group_role() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/groups/{group}/members/{person}",
    request_body = GrantTerms,
    security(("admin_token" = ["role:write"])),
    responses((status = 200, description = "The membership, as it was kept.", body = GrantView), NotFound)
)]
fn add_group_member() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/groups/{group}/members/{person}",
    security(("admin_token" = ["role:write"])),
    responses((status = 204, description = "The membership is taken away."), NotFound)
)]
fn remove_group_member() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/relations/schema",
    security(("admin_token" = ["policy:read"])),
    responses(
        (status = 200, description = "The schema of relations, as it was written.", body = RelationSchemaView),
        (status = 204, description = "No schema was written."),
    )
)]
fn read_schema() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/relations/schema",
    request_body = NewRelationSchema,
    security(("admin_token" = ["policy:write"])),
    responses(
        (status = 200, description = "The schema is written, and the relations it no longer allows are removed.", body = WrittenRelationSchema),
        (status = 400, description = "The request is refused. A schema refused for its faults lists them in `faults`.", body = inline(SchemaRefusal), content_type = "application/problem+json"),
        Conflict,
    )
)]
fn write_schema() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/relations/{object}/{relation}",
    params(UnsortedListParameters),
    security(("admin_token" = ["policy:read"])),
    responses((status = 200, description = "A page of the subjects the relation of the object names, each written `type:id` or `type:id#member`.", body = Page<String>))
)]
fn list_relations() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/relations/{object}/{relation}/{subject}",
    security(("admin_token" = ["policy:write"])),
    responses((status = 204, description = "The relation is written."), BadRequest)
)]
fn write_relation() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/relations/{object}/{relation}/{subject}",
    security(("admin_token" = ["policy:write"])),
    responses((status = 204, description = "The relation is deleted."), NotFound)
)]
fn delete_relation() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/relations/types/{type}/guards",
    params(UnsortedListParameters),
    security(("admin_token" = ["policy:read"])),
    responses((status = 200, description = "A page of the clients that guard the type, by their `client_id`.", body = Page<String>))
)]
fn list_guards() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/relations/types/{type}/guards/{client}",
    security(("admin_token" = ["policy:write"])),
    responses((status = 204, description = "The client guards the type."), BadRequest, NotFound)
)]
fn write_guard() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/relations/types/{type}/guards/{client}",
    security(("admin_token" = ["policy:write"])),
    responses((status = 204, description = "The client no longer guards the type."), NotFound)
)]
fn delete_guard() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/clients/{client}/policies",
    security(("admin_token" = ["policy:read"])),
    responses((status = 200, description = "Every policy of the client, two hundred at most.", body = Items<PolicyView>), BadRequest, NotFound)
)]
fn list_policies() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/clients/{client}/policies",
    request_body = NewPolicy,
    security(("admin_token" = ["policy:write"])),
    responses((status = 201, description = "The policy.", body = PolicyView), NotFound, Conflict)
)]
fn create_policy() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/clients/{client}/policies/{policy}",
    security(("admin_token" = ["policy:write"])),
    responses((status = 204, description = "The policy is deleted."), NotFound)
)]
fn delete_policy() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/features",
    security(("admin_token" = ["realm:read"])),
    responses((status = 200, description = "Every capability of this release, in the order of the registry, with what the node answering does with it.", body = Items<FeatureView>))
)]
fn list_features() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/settings",
    security(("admin_token" = ["realm:read"])),
    responses((status = 200, description = "The settings of the realm.", body = RealmSettingsView), Conflict)
)]
fn read_settings() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/settings/registration",
    request_body = NewRealmSettings,
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "The settings as they now are: a bound left out took its default.", body = RealmSettingsView), Conflict)
)]
fn write_registration_settings() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/settings/quotas",
    request_body = NewRealmQuotas,
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "The settings of the realm with its new quotas.", body = RealmSettingsView), Conflict)
)]
fn write_quotas() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/settings/mail",
    request_body = NewRealmMail,
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "The settings of the realm with its new mail preference.", body = RealmSettingsView), Conflict)
)]
fn write_mail_settings() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/settings/password-reset",
    request_body = NewPasswordReset,
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "The settings of the realm, open or closed to a new password by a mailed link.", body = RealmSettingsView), Conflict)
)]
fn write_password_reset_settings() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/settings/sign-in",
    security(("admin_token" = ["realm:read"])),
    responses((status = 200, description = "What the realm asks of every sign-in, and whether this node writes a requirement.", body = SignInPolicyView))
)]
fn read_sign_in_settings() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/settings/sign-in",
    request_body = NewSignInPolicy,
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "The policy as it is now written.", body = SignInPolicyView))
)]
fn write_sign_in_settings() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/settings/sign-in-link",
    security(("admin_token" = ["realm:read"])),
    responses((status = 200, description = "Whether a mailed link signs in to the realm, and whether this node serves it.", body = SignInLinkView))
)]
fn read_sign_in_link_settings() {}

#[utoipa::path(
    put,
    path = "/admin/v1/realms/{realm}/settings/sign-in-link",
    request_body = NewSignInLink,
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "Sign-in by link as it now is: closed, no link and no session a link alone opened answers.", body = SignInLinkView))
)]
fn write_sign_in_link_settings() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/initial-access-tokens",
    params(SortedListParameters<InitialTokenSortKey>),
    security(("admin_token" = ["realm:write"])),
    responses((status = 200, description = "A page of the initial access tokens of the realm, never the tokens themselves.", body = Page<InitialTokenView>))
)]
fn list_initial_tokens() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/initial-access-tokens",
    request_body = NewInitialToken,
    security(("admin_token" = ["realm:write"])),
    responses((status = 201, description = "The initial access token, shown this once.", body = CreatedInitialToken), Conflict)
)]
fn create_initial_token() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/initial-access-tokens/{token}",
    security(("admin_token" = ["realm:write"])),
    responses((status = 204, description = "The initial access token is deleted: it registers no more clients."), NotFound)
)]
fn delete_initial_token() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/keys",
    security(("admin_token" = ["key:read"])),
    responses((status = 200, description = "Every signing key of the realm, twenty at most.", body = Items<KeyView>), BadRequest)
)]
fn list_keys() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/keys",
    request_body = NewKey,
    security(("admin_token" = ["key:write"])),
    responses((status = 201, description = "The new key: it replaces the active key of its algorithm.", body = KeyView), Conflict)
)]
fn rotate_key() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/keys/{kid}/retire",
    description = "Retires a key and makes none in its place: it signs nothing more, and what it signed still verifies. The active `ES256` and `RS256` keys are refused with 409 and `realm.key_needs_successor`: only a rotation replaces them. A client whose identity tokens are signed in the retired algorithm is granted nothing with `openid`, its access token included, until a key of it is rotated in or the client is registered anew with another.",
    security(("admin_token" = ["key:write"])),
    responses((status = 204, description = "The key is retired, or was already: nothing more is written then."), NotFound, Conflict)
)]
fn retire_key() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/keys/{kid}",
    security(("admin_token" = ["key:write"])),
    responses((status = 204, description = "The retired key is removed: what it signed no longer verifies."), NotFound, Conflict)
)]
fn remove_key() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/clients/{client}/mappers",
    security(("admin_token" = ["client:read"])),
    responses((status = 200, description = "Every mapper of the client, fifty at most.", body = Items<MapperView>), BadRequest, NotFound)
)]
fn list_mappers() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/clients/{client}/mappers",
    request_body = NewMapper,
    security(("admin_token" = ["client:write"])),
    responses((status = 201, description = "The mapper.", body = MapperView), NotFound, Conflict)
)]
fn add_mapper() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/clients/{client}/mappers/{mapper}",
    security(("admin_token" = ["client:write"])),
    responses((status = 204, description = "The mapper is removed."), NotFound)
)]
fn remove_mapper() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/audit/verification",
    security(("admin_token" = ["audit:read"])),
    responses((status = 200, description = "The verdict on the audit chain of the realm.", body = ChainReport))
)]
fn verify_audit_chain() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/audit/head",
    security(("admin_token" = ["audit:read"])),
    params(HeadParameters),
    responses((status = 200, description = "The rank and the hash of the last event of the chain, signed now. It says what the database shows, and nothing of what was rewritten before.", body = AuditHead), Conflict)
)]
fn read_audit_head() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/audit/events",
    security(("admin_token" = ["audit:read"])),
    params(EventParameters),
    responses((status = 200, description = "The events that follow the rank, each as the text that was hashed.", body = AuditEvents), Conflict)
)]
fn list_audit_events() {}

#[utoipa::path(
    get,
    path = "/admin/v1/realms/{realm}/webhooks",
    security(("admin_token" = ["egress:write"])),
    responses((status = 200, description = "Every webhook of the realm, twenty at most, the oldest first: never their URLs nor their secrets. With `audit:read` too, the progress of each.", body = Items<WebhookView>), BadRequest)
)]
fn list_webhooks() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/webhooks",
    request_body = NewWebhook,
    description = "Creates a webhook. It requires `audit:read` beside `egress:write`: a webhook asks for what the audit chain of the realm holds.",
    security(("admin_token" = ["egress:write", "audit:read"])),
    responses((status = 201, description = "The webhook, and its secret shown this once. What happens from then on, of the kinds it asks for, is sent to it.", body = CreatedWebhook), Conflict)
)]
fn create_webhook() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/signal-streams",
    request_body = NewSignalStream,
    description = "Creates a signal stream: a webhook that is pushed security event tokens, signed in RS256 by the realm, in place of the events themselves. The first is a verification event. It is listed, deleted, enabled, replayed and passed as a webhook. It requires `audit:read` beside `egress:write`, as the creation of a webhook does. 400 answers a kind that says nothing to a stream, an audience that is the issuer of the realm, and a realm without an active RS256 key.",
    security(("admin_token" = ["egress:write", "audit:read"])),
    responses((status = 201, description = "The stream: it has no secret, and the keys the realm publishes check its tokens.", body = WebhookView), Conflict)
)]
fn create_signal_stream() {}

#[utoipa::path(
    delete,
    path = "/admin/v1/realms/{realm}/webhooks/{webhook}",
    security(("admin_token" = ["egress:write"])),
    responses((status = 204, description = "The webhook is deleted."), NotFound)
)]
fn delete_webhook() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/webhooks/{webhook}/enable",
    description = "Asks that a webhook that was stopped, whose last attempts failed or that waits be sent to again at once, from the event it was at: nothing is lost, and a replay no node took yet still waits. The next claim of a node applies it; an attempt under way is counted as it ends. Until then the list shows the webhook as its last attempt left it. It requires `audit:read` beside `egress:write`, as its creation does.",
    security(("admin_token" = ["egress:write", "audit:read"])),
    responses((status = 204, description = "The enable is asked for, unless nothing holds it or an enable or a replay of it waits: what applies it forgets the failures, the stop and the wait."), NotFound)
)]
fn enable_webhook() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/webhooks/{webhook}/replay",
    request_body = WebhookReplay,
    description = "Has a webhook sent again the events it asks for after a rank of the chain, in order, from its next claim on, or once a replay under way reached the head it read: never one from before its sending started, and none it was not sent yet is passed over. An enable is asked with it and applied by the next claim. A replay after a rank no lower than one in wait is covered by it. A webhook holds at most 64 replays in wait: one more is refused with 409 until a node has taken them. It requires `audit:read` beside `egress:write`, as its creation does.",
    security(("admin_token" = ["egress:write", "audit:read"])),
    responses((status = 204, description = "The replay is asked for: the claim that takes it starts after the rank, or from where it was if that is before. Of two that no claim took yet, the one that goes back further stays."), NotFound, Conflict)
)]
fn replay_webhook() {}

#[utoipa::path(
    post,
    path = "/admin/v1/realms/{realm}/webhooks/{webhook}/pass",
    request_body = WebhookPass,
    description = "Asks that the event a receiver keeps refusing be let go, so that what follows it is sent. It names the `failing_rank` the list shows: any other is refused with 409, as is one more while another waits, or a webhook a 410 stopped. The next claim of a node judges it again, and passes that rank alone, or, of a signal stream, the one signal of its event refused as the pass was asked; a replay that covers the rank is applied instead. A webhook its failures stopped starts again, and is sent all that came since; one a 410 stopped does not. An attempt under way may still reach the receiver. It requires `audit:read` beside `egress:write`, as its creation does.",
    security(("admin_token" = ["egress:write", "audit:read"])),
    responses((status = 204, description = "The pass is asked for, or one of the same rank waits already: the event itself is passed by the claim that takes it."), NotFound, Conflict)
)]
fn pass_webhook() {}

//! `gen-openapi` writes `crates/api/openapi.json`, the description of the
//! administration API. Run it as `cargo run -p gen-openapi` when a type of
//! `api` or a route of the plane changes: a test fails while the committed
//! file differs from what it writes, and a test of the server fails while a
//! route it serves is not the one described.
//!
//! A route is described once, in `operations`. What every route shares, the
//! scheme of its token, the parameters of its path and the refusals every
//! route can give, is added by one rule here.

mod operations;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use utoipa::openapi::header::HeaderBuilder;
use utoipa::openapi::path::{Operation, ParameterBuilder, ParameterIn, PathItem};
use utoipa::openapi::response::ResponseBuilder;
use utoipa::openapi::schema::{ArrayItems, ObjectBuilder, Schema, Type};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::{ContentBuilder, Ref, RefOr, Required};
use utoipa::{Modify, OpenApi};

const DESCRIPTION: &str = "../api/openapi.json";

/// The name each operation gives the scheme in its security requirement.
const TOKEN_SCHEME: &str = "admin_token";

/// The media type of a refusal (RFC 9457, section 3).
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";

/// What the description says of itself, in short: `docs/admin-api.md` says it whole.
const SUMMARY: &str = "\
The administration plane of a saffui node. Every route is under \
`/admin/v1/realms/{realm}` and asks for an access token of a client of that \
realm that holds the capability the route names.

A request refuses a member it does not know at the top level of its body, \
and a list a query parameter it does not declare. An answer may gain \
members, and a refusal may carry a code this version does not have: a client \
ignores a member it does not know and judges an unknown code by its status. \
Any route may answer 429 or 503, and may say with `Retry-After` when to try \
again. A refusal is a problem (RFC 9457): match it on `type` or `code`, \
since `title` is a sentence for people and may be translated.

Until `/admin/v1` is declared stable, a breaking change is made in place and \
marked as one in the history. Once it is, a breaking change creates \
`/admin/v2`, served beside it; `/admin/v1` then announces its end with \
`Deprecation` (RFC 9745) and `Sunset` (RFC 8594) at least 12 months apart, \
and goes only in a major release of saffui. A change that closes a \
vulnerability, or that a law requires, is not held to this: it is made in \
place, on every version served. The rule in full is `docs/admin-api.md` in \
the repository.";

#[derive(OpenApi)]
#[openapi(
    info(
        title = "saffui administration API",
        description = SUMMARY,
        license(name = "Apache-2.0", identifier = "Apache-2.0"),
    ),
    paths(
        operations::read_realm,
        operations::list_features,
        operations::list_clients,
        operations::create_client,
        operations::read_client,
        operations::rotate_client_secret,
        operations::change_client_auth_method,
        operations::disable_client,
        operations::end_registration,
        operations::list_users,
        operations::create_user,
        operations::unlock_user,
        operations::disable_user,
        operations::enable_user,
        operations::remove_authenticator,
        operations::resume_person_codes,
        operations::remove_user_security_keys,
        operations::void_user_recovery_codes,
        operations::list_user_roles,
        operations::grant_user_role,
        operations::revoke_user_role,
        operations::list_user_consents,
        operations::withdraw_user_consent,
        operations::list_user_sessions,
        operations::end_user_session,
        operations::read_user_attributes,
        operations::replace_user_attributes,
        operations::list_roles,
        operations::create_role,
        operations::delete_role,
        operations::list_groups,
        operations::create_group,
        operations::delete_group,
        operations::grant_group_role,
        operations::revoke_group_role,
        operations::add_group_member,
        operations::remove_group_member,
        operations::read_schema,
        operations::write_schema,
        operations::list_relations,
        operations::write_relation,
        operations::delete_relation,
        operations::list_guards,
        operations::write_guard,
        operations::delete_guard,
        operations::list_policies,
        operations::create_policy,
        operations::delete_policy,
        operations::read_settings,
        operations::write_registration_settings,
        operations::write_quotas,
        operations::write_mail_settings,
        operations::write_password_reset_settings,
        operations::read_sign_in_settings,
        operations::write_sign_in_settings,
        operations::read_sign_in_link_settings,
        operations::write_sign_in_link_settings,
        operations::list_initial_tokens,
        operations::create_initial_token,
        operations::delete_initial_token,
        operations::list_keys,
        operations::rotate_key,
        operations::retire_key,
        operations::remove_key,
        operations::list_mappers,
        operations::add_mapper,
        operations::remove_mapper,
        operations::verify_audit_chain,
        operations::read_audit_head,
        operations::list_audit_events,
        operations::list_webhooks,
        operations::create_webhook,
        operations::delete_webhook,
        operations::enable_webhook,
        operations::replay_webhook,
        operations::pass_webhook,
        operations::create_signal_stream,
    ),
    components(schemas(api::Problem, api::ProblemWithFaults)),
    modifiers(&PlaneRules),
)]
struct AdminApi;

/// Every refusal the description names, under the phrase RFC 9110 gives its
/// status without its spaces, and what it says. All are problems.
const REFUSALS: [(&str, &str); 10] = [
    (
        "BadRequest",
        "The request is refused: a parameter, a body or a value it names is not one this route takes. `code` says which.",
    ),
    (
        "Unauthorized",
        "No token, a token the realm does not accept, or no such realm: all three are told alike.",
    ),
    (
        "Forbidden",
        "The client lacks a required capability or the realm refuses what was asked. `code` says which.",
    ),
    (
        "NotFound",
        "What the request names does not exist in the realm.",
    ),
    (
        "Conflict",
        "The request contradicts what is kept: a name taken, a bound of the realm reached, a thing in use, settings stored by a version this one cannot read, an audit chain that does not hold. `code` says which.",
    ),
    (
        "ContentTooLarge",
        "The body is larger than this route reads.",
    ),
    (
        "UnsupportedMediaType",
        "The body is not sent in a JSON media type: one whose subtype is `json` or ends in `+json`, such as `application/json`.",
    ),
    (
        "TooManyRequests",
        "Too many calls came from the address of the caller, or for its realm, on this node. `Retry-After` says in how many seconds to try again.",
    ),
    (
        "ServiceUnavailable",
        "The node cannot answer now: the calls it serves at once are all taken, or what it needs is out of reach. `Retry-After`, when present, says in how many seconds to try again.",
    ),
    (
        "AnyOtherRefusal",
        "Any other refusal, a failure of the node included.",
    ),
];

/// The refusals that say when to try again.
const PACED: [&str; 2] = ["TooManyRequests", "ServiceUnavailable"];

/// Whether a refusal says when to try again.
#[derive(Clone, Copy)]
enum RetryAfter {
    Sent,
    Absent,
}

/// The refusals of every operation: the guard and its brake answer all but
/// the last, which says what any other status is.
const ALWAYS_REFUSED: [(&str, &str); 5] = [
    ("401", "Unauthorized"),
    ("403", "Forbidden"),
    ("429", "TooManyRequests"),
    ("503", "ServiceUnavailable"),
    ("default", "AnyOtherRefusal"),
];

/// The refusals of an operation that reads a body, past those it declares.
const BODY_REFUSED: [(&str, &str); 3] = [
    ("400", "BadRequest"),
    ("413", "ContentTooLarge"),
    ("415", "UnsupportedMediaType"),
];

/// What every route of the plane shares, added once to each.
struct PlaneRules;

impl Modify for PlaneRules {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(TOKEN_SCHEME, describe_token_scheme());
        for (name, description) in REFUSALS {
            let retry_after = if PACED.contains(&name) {
                RetryAfter::Sent
            } else {
                RetryAfter::Absent
            };
            components
                .responses
                .insert(name.to_owned(), describe_refusal(description, retry_after));
        }
        refer_items_to_components(components);
        for (path, item) in &mut openapi.paths.paths {
            item.parameters = Some(describe_path_parameters(path));
            for operation in list_operations(item) {
                // A tag would only repeat the module the operation is written in.
                operation.tags = None;
                add_refusals(operation);
            }
        }
    }
}

/// Names the component a list is of, in place of its copy: the items of a
/// generic type are written out whole.
fn refer_items_to_components(components: &mut utoipa::openapi::Components) {
    let named: Vec<(String, Schema)> = components
        .schemas
        .iter()
        .filter_map(|(name, schema)| match schema {
            RefOr::T(schema) => Some((name.clone(), schema.clone())),
            RefOr::Ref(_) => None,
        })
        .collect();
    for schema in components.schemas.values_mut() {
        let RefOr::T(Schema::Object(object)) = schema else {
            continue;
        };
        for property in object.properties.values_mut() {
            let RefOr::T(Schema::Array(array)) = property else {
                continue;
            };
            let ArrayItems::RefOrSchema(items) = &mut array.items else {
                continue;
            };
            let found = match items.as_ref() {
                RefOr::T(copy) => named.iter().find(|(_, component)| component == copy),
                RefOr::Ref(_) => None,
            };
            if let Some((name, _)) = found {
                **items = RefOr::Ref(Ref::from_schema_name(name));
            }
        }
    }
}

fn describe_token_scheme() -> SecurityScheme {
    SecurityScheme::Http(
        HttpBuilder::new()
            .scheme(HttpAuthScheme::Bearer)
            .description(Some(
                "An access token the realm issued to one of its clients for the client itself, \
                 never in a person's name, with the scope `admin` and the realm as its only \
                 audience. Each role an operation names is a capability the client must hold.",
            ))
            .build(),
    )
}

fn describe_refusal(
    description: &str,
    retry_after: RetryAfter,
) -> RefOr<utoipa::openapi::Response> {
    let problem = ContentBuilder::new()
        .schema(Some(Ref::from_schema_name("Problem")))
        .build();
    let refusal = ResponseBuilder::new()
        .description(description)
        .content(PROBLEM_MEDIA_TYPE, problem);
    let refusal = match retry_after {
        RetryAfter::Sent => {
            // RFC 9110, section 10.2.3: a date is allowed, a node sends seconds.
            let seconds = ObjectBuilder::new()
                .schema_type(Type::Integer)
                .minimum(Some(1));
            let header = HeaderBuilder::new()
                .schema(Some(seconds))
                .description(Some("Whole seconds to wait before another call."))
                .build();
            refusal.header("Retry-After", header)
        }
        RetryAfter::Absent => refusal,
    };
    refusal.build().into()
}

/// The names a path is templated with, in their order.
fn name_path_parameters(path: &str) -> impl Iterator<Item = &str> {
    path.split('/')
        .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
}

fn describe_path_parameter(name: &str) -> Option<&'static str> {
    match name {
        "realm" => Some("The name of the realm."),
        "client_id" | "client" => Some("The `client_id` of a client of the realm."),
        "username" => Some("The name a person signs in with."),
        "person" => Some("The identifier of a person."),
        "session" => Some("The identifier of a browser session of the person."),
        "role" => Some("The identifier of a role."),
        "group" => Some("The identifier of a group."),
        "policy" => Some("The identifier of a policy."),
        "mapper" => Some("The identifier of a mapper."),
        "token" => Some("The identifier of an initial access token."),
        "kid" => Some("The `kid` of a signing key of the realm."),
        "webhook" => Some("The identifier of a webhook."),
        "object" => Some("An object, written `type:id`."),
        "relation" => Some("A relation of the type of the object."),
        "subject" => {
            Some("A subject, written `type:id` or `type:id#member`, whose `#` is `%23` in a path.")
        }
        "type" => Some("A type of the schema of relations."),
        _ => None,
    }
}

fn describe_path_parameters(path: &str) -> Vec<RefOr<utoipa::openapi::path::Parameter>> {
    name_path_parameters(path)
        .map(|name| {
            ParameterBuilder::new()
                .name(name)
                .parameter_in(ParameterIn::Path)
                .required(Required::True)
                .description(describe_path_parameter(name))
                .schema(Some(ObjectBuilder::new().schema_type(Type::String)))
                .build()
                .into()
        })
        .collect()
}

fn list_operations(item: &mut PathItem) -> impl Iterator<Item = &mut Operation> {
    [
        &mut item.get,
        &mut item.put,
        &mut item.post,
        &mut item.delete,
        &mut item.patch,
    ]
    .into_iter()
    .flatten()
}

/// Adds the refusals an operation can answer, by reference, past those it
/// declares: a list reads its query string, and refuses it.
fn add_refusals(operation: &mut Operation) {
    let reads_list = operation
        .parameters
        .as_ref()
        .is_some_and(|parameters| !parameters.is_empty());
    let refusals = ALWAYS_REFUSED
        .into_iter()
        .chain(reads_list.then_some(BODY_REFUSED[0]))
        .chain(
            operation
                .request_body
                .is_some()
                .then_some(BODY_REFUSED)
                .into_iter()
                .flatten(),
        );
    for (status, name) in refusals {
        operation
            .responses
            .responses
            .entry(status.to_owned())
            .or_insert_with(|| RefOr::Ref(Ref::from_response_name(name)));
    }
}

/// The description, as it is committed: pretty JSON with a final newline.
fn describe_admin_api() -> Result<String, serde_json::Error> {
    let mut description = AdminApi::openapi().to_pretty_json()?;
    description.push('\n');
    Ok(description)
}

fn locate_description() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(DESCRIPTION)
}

fn main() -> ExitCode {
    if std::env::args().len() > 1 {
        let _ = writeln!(std::io::stderr(), "usage: gen-openapi");
        return ExitCode::from(2);
    }
    let path = locate_description();
    let written = describe_admin_api()
        .map_err(|error| error.to_string())
        .and_then(|description| {
            std::fs::write(&path, description).map_err(|error| error.to_string())
        });
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "error: {} cannot be written: {error}",
                path.display()
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;

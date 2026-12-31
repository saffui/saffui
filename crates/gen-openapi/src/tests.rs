//! What holds the description: the committed file is the one the tool
//! writes, and the document says of each type what serde does with it.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value, json};

use super::{describe_admin_api, locate_description};

type Reread = fn(Value) -> Result<Value, serde_json::Error>;

/// The operations that ask for a second capability beside the one of their
/// route: no other does.
const SECOND_CAPABILITY: [&str; 5] = [
    "create_signal_stream",
    "create_webhook",
    "enable_webhook",
    "pass_webhook",
    "replay_webhook",
];

/// Each type of the contract, read from JSON and written back.
macro_rules! list_types {
    ($($name:ident),* $(,)?) => {
        [$((
            stringify!($name),
            (|value| serde_json::to_value(serde_json::from_value::<api::$name>(value)?)) as Reread,
        )),*]
    };
}

const TYPES: &[(&str, Reread)] = &list_types![
    AttributesView,
    AuditEvent,
    AuditEvents,
    AuditHead,
    ChainReport,
    ClientView,
    ConsentView,
    CreatedClient,
    CreatedInitialToken,
    CreatedWebhook,
    DisabledClient,
    FeatureView,
    GrantTerms,
    GrantView,
    GroupView,
    HeldRoleView,
    InitialTokenView,
    KeyView,
    MapperView,
    NewAttributes,
    NewAuthMethod,
    NewClient,
    NewGroup,
    NewInitialToken,
    NewKey,
    NewMapper,
    NewPasswordReset,
    NewPolicy,
    NewRealmMail,
    NewRealmQuotas,
    NewRealmSettings,
    NewRelationSchema,
    NewRole,
    NewSignInLink,
    NewSignInPolicy,
    NewSignalStream,
    NewUser,
    NewWebhook,
    PasswordResetView,
    PolicyView,
    Problem,
    ProblemWithFaults,
    RealmSettingsView,
    RealmView,
    RelationSchemaView,
    Reopening,
    RoleView,
    RotatedSecret,
    SchemaFaultView,
    SessionView,
    SignInLinkView,
    SignInPolicyView,
    UserView,
    WebhookPass,
    WebhookProgress,
    WebhookReplay,
    WebhookView,
    WrittenRelationSchema,
];

fn read_description() -> Value {
    serde_json::from_str(&describe_admin_api().expect("the description is written"))
        .expect("the description is JSON")
}

/// Each operation of the description: its method, its path, and itself.
fn list_operations(description: &Value) -> Vec<(&str, &str, &Value)> {
    let paths = description["paths"].as_object().expect("paths");
    paths
        .iter()
        .flat_map(|(path, item)| {
            ["get", "put", "post", "delete", "patch"]
                .into_iter()
                .filter_map(move |method| Some((method, path.as_str(), item.get(method)?)))
        })
        .collect()
}

/// What a reference leads to, or the schema itself.
fn follow<'d>(description: &'d Value, schema: &'d Value) -> &'d Value {
    match schema["$ref"].as_str() {
        Some(reference) => description
            .pointer(reference.trim_start_matches('#'))
            .unwrap_or_else(|| panic!("{reference} leads nowhere")),
        None => schema,
    }
}

/// The members of a schema and those it requires, `allOf` merged.
fn read_members(description: &Value, schema: &Value) -> (Map<String, Value>, BTreeSet<String>) {
    let schema = follow(description, schema);
    let mut members = Map::new();
    let mut required = BTreeSet::new();
    for part in schema["allOf"].as_array().into_iter().flatten() {
        let (more, needed) = read_members(description, part);
        members.extend(more);
        required.extend(needed);
    }
    members.extend(
        schema["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, member)| (name.clone(), member.clone())),
    );
    required.extend(
        schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned),
    );
    (members, required)
}

fn is_closed(description: &Value, schema: &Value) -> bool {
    follow(description, schema)["additionalProperties"] == json!(false)
}

/// Whether a schema takes null: one with no type takes anything.
fn takes_null(schema: &Value) -> bool {
    match &schema["type"] {
        Value::Array(types) => types.iter().any(|kind| kind == "null"),
        Value::Null => schema["$ref"].is_null() && schema["anyOf"].is_null(),
        _ => false,
    }
}

/// A value of a schema, with each member it requires and no other.
fn write_sample(description: &Value, schema: &Value) -> Value {
    if schema["$ref"].is_string() || schema["allOf"].is_array() {
        let (members, required) = read_members(description, schema);
        return required
            .iter()
            .map(|name| (name.clone(), write_sample(description, &members[name])))
            .collect();
    }
    let kind = match &schema["type"] {
        Value::Array(types) if types.iter().any(|kind| kind == "null") => return Value::Null,
        Value::String(kind) => kind.as_str(),
        _ => "",
    };
    match kind {
        "array" => json!([]),
        "boolean" => json!(false),
        "integer" => json!(1),
        "object" => {
            let (members, required) = read_members(description, schema);
            required
                .iter()
                .map(|name| (name.clone(), write_sample(description, &members[name])))
                .collect()
        }
        "string" => json!("x"),
        _ => json!({ "any": true }),
    }
}

/// `value` without each member that serde reads without it.
fn strip_what_may_be_left_out(value: &Value, reread: Reread) -> Map<String, Value> {
    let mut left = value.as_object().expect("an object").clone();
    for name in value.as_object().expect("an object").keys() {
        let mut without = left.clone();
        without.remove(name);
        if reread(Value::Object(without.clone())).is_ok() {
            left = without;
        }
    }
    left
}

/// The schemas a type of `api` gives, the lists of them left out.
fn list_schema_names(description: &Value) -> Vec<String> {
    description["components"]["schemas"]
        .as_object()
        .expect("schemas")
        .keys()
        .filter(|name| !name.starts_with("Page_") && !name.starts_with("Items_"))
        .cloned()
        .collect()
}

fn collect_references<'v>(value: &'v Value, references: &mut Vec<&'v str>) {
    match value {
        Value::Object(members) => {
            if let Some(Value::String(reference)) = members.get("$ref") {
                references.push(reference);
            }
            for member in members.values() {
                collect_references(member, references);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_references(item, references);
            }
        }
        _ => {}
    }
}

/// Whether `value`, or a schema it reaches through its references, refuses
/// a member it does not know.
fn reaches_closed_schema(description: &Value, value: &Value, seen: &mut BTreeSet<String>) -> bool {
    match value {
        Value::Object(members) => {
            if members.get("additionalProperties") == Some(&Value::Bool(false)) {
                return true;
            }
            if let Some(Value::String(reference)) = members.get("$ref")
                && seen.insert(reference.clone())
                && let Some(target) = description.pointer(reference.trim_start_matches('#'))
                && reaches_closed_schema(description, target, seen)
            {
                return true;
            }
            members
                .values()
                .any(|member| reaches_closed_schema(description, member, seen))
        }
        Value::Array(items) => items
            .iter()
            .any(|item| reaches_closed_schema(description, item, seen)),
        _ => false,
    }
}

/// The operations whose answer has `status`, by their identifier.
fn list_answering(description: &Value, status: &str) -> BTreeSet<String> {
    list_operations(description)
        .into_iter()
        .filter(|(_, _, operation)| operation["responses"].get(status).is_some())
        .map(|(_, _, operation)| operation["operationId"].as_str().unwrap_or("").to_owned())
        .collect()
}

fn name_all(operations: &str) -> BTreeSet<String> {
    operations.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_committed_description_is_the_one_this_tool_writes() {
    let committed = std::fs::read_to_string(locate_description()).unwrap_or_default();

    assert!(
        committed == describe_admin_api().expect("the description is written"),
        "crates/api/openapi.json is stale: run `cargo run -p gen-openapi` and commit the result"
    );
}

#[test]
fn the_description_is_openapi_3_1_and_each_operation_has_its_own_identifier_and_its_capabilities() {
    let description = read_description();
    let operations = list_operations(&description);

    assert_eq!(description["openapi"], "3.1.0");
    assert_eq!(description["info"]["title"], "saffui administration API");
    assert_eq!(description["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        description["info"]["license"],
        json!({ "name": "Apache-2.0", "identifier": "Apache-2.0" })
    );
    assert!(description.get("servers").is_none(), "its paths are whole");
    assert!(!operations.is_empty(), "the description has no operation");
    let mut identifiers = BTreeSet::new();
    for (method, path, operation) in operations {
        let identifier = operation["operationId"].as_str();
        assert!(
            identifier.is_some_and(|identifier| identifiers.insert(identifier)),
            "{method} {path}: {identifier:?} is no identifier of its own"
        );
        let security = &operation["security"];
        let capability = match security.as_array().map(Vec::as_slice) {
            Some([requirement]) if requirement.as_object().is_some_and(|it| it.len() == 1) => {
                requirement["admin_token"].as_array().map(Vec::as_slice)
            }
            _ => None,
        };
        let expected = if identifier.is_some_and(|it| SECOND_CAPABILITY.contains(&it)) {
            2
        } else {
            1
        };
        assert!(
            capability.is_some_and(|it| it.len() == expected && it.iter().all(Value::is_string)),
            "{method} {path} does not ask the token for what it requires: {security}"
        );
    }
}

#[test]
fn the_token_is_asked_for_as_a_bearer_of_http() {
    let schemes = &read_description()["components"]["securitySchemes"];

    assert_eq!(
        schemes.as_object().map(Map::len),
        Some(1),
        "one scheme, and no other: {schemes}"
    );
    assert_eq!(schemes["admin_token"]["type"], "http");
    assert_eq!(schemes["admin_token"]["scheme"], "bearer");
}

#[test]
fn every_reference_of_the_description_leads_to_a_definition() {
    let description = read_description();
    let mut references = Vec::new();
    collect_references(&description, &mut references);

    assert!(!references.is_empty(), "the description has no reference");
    for reference in references {
        assert!(
            reference
                .strip_prefix('#')
                .and_then(|pointer| description.pointer(pointer))
                .is_some(),
            "{reference} leads to nothing the description defines"
        );
    }
}

/// A component nobody points at is a type of the contract that no route
/// gives, or a copy of one that a route writes out.
#[test]
fn every_component_of_the_description_is_pointed_at() {
    let description = read_description();
    let mut references = Vec::new();
    collect_references(&description, &mut references);

    for kind in ["schemas", "responses"] {
        let components = description["components"][kind].as_object().expect(kind);
        assert!(!components.is_empty(), "no {kind}");
        for name in components.keys() {
            assert!(
                references.contains(&format!("#/components/{kind}/{name}").as_str()),
                "{kind} {name} is pointed at by nothing"
            );
        }
    }
}

#[test]
fn a_list_points_at_the_component_of_its_items() {
    let description = read_description();
    let schemas = description["components"]["schemas"]
        .as_object()
        .expect("schemas");
    let lists: Vec<_> = schemas
        .iter()
        .filter(|(name, _)| name.starts_with("Page_") || name.starts_with("Items_"))
        .collect();

    assert!(lists.len() >= 10, "the scan found {} lists", lists.len());
    for (name, list) in lists {
        let items = &list["properties"]["items"]["items"];
        let (_, of) = name.split_once('_').expect("a list of a type");
        let expected = if of == "String" {
            json!({ "type": "string" })
        } else {
            json!({ "$ref": format!("#/components/schemas/{of}") })
        };
        assert_eq!(*items, expected, "{name}");
    }
}

#[test]
fn no_answer_of_the_description_refuses_a_member_it_does_not_know() {
    let description = read_description();
    let mut scan_reaches_closed_schemas = false;

    for (method, path, operation) in list_operations(&description) {
        for (status, response) in operation["responses"].as_object().expect("responses") {
            assert!(
                !reaches_closed_schema(&description, response, &mut BTreeSet::new()),
                "{method} {path}: the answer {status} refuses a member it does not know"
            );
        }
        scan_reaches_closed_schemas |= reaches_closed_schema(
            &description,
            &operation["requestBody"],
            &mut BTreeSet::new(),
        );
    }
    assert!(
        scan_reaches_closed_schemas,
        "no request refuses a member it does not know: the check above reads nothing"
    );
}

/// Every type of the contract has its row: none is left out of the checks
/// that read it.
#[test]
fn every_schema_of_the_description_has_its_type_in_the_rows_below() {
    let description = read_description();
    let rows: BTreeSet<_> = TYPES.iter().map(|(name, _)| (*name).to_owned()).collect();

    assert_eq!(
        list_schema_names(&description)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        rows
    );
}

/// What a type requires is what serde requires of a request, and what it
/// writes of an answer. A default is what serde reads for a member left out.
#[test]
fn a_type_is_described_as_serde_reads_and_writes_it() {
    let description = read_description();
    let mut compared = 0;

    for (name, reread) in TYPES {
        let schema = &description["components"]["schemas"][name];
        let (members, required) = read_members(&description, schema);
        let whole = write_sample(&description, schema);
        let read = reread(whole.clone());
        assert!(read.is_ok(), "{name} does not read {whole}: {read:?}");

        let bare = strip_what_may_be_left_out(&whole, *reread);
        let written = reread(Value::Object(bare.clone())).expect("what is left is read");
        let written = written.as_object().expect("an object");
        if is_closed(&description, schema) {
            // A request: what serde cannot do without, and what it reads of the rest.
            let needed: BTreeSet<_> = bare.keys().cloned().collect();
            assert_eq!(required, needed, "{name} requires what serde needs");
            for (member, schema) in &members {
                let null = {
                    let mut asked = whole.as_object().expect("an object").clone();
                    asked.insert(member.clone(), Value::Null);
                    reread(Value::Object(asked)).is_ok()
                };
                assert_eq!(takes_null(schema), null, "{name}.{member} takes null");
                match (schema.get("default"), written.get(member)) {
                    (Some(default), Some(read)) => {
                        assert_eq!(
                            default, read,
                            "{name}.{member} is described with another default"
                        );
                    }
                    (Some(default), None) => {
                        panic!(
                            "{name}.{member} has the default {default}, and serde writes nothing"
                        )
                    }
                    (None, Some(read)) => assert!(
                        required.contains(member),
                        "{name}.{member} is left out as {read}, and no default says so"
                    ),
                    (None, None) => {}
                }
                compared += 1;
            }
        } else {
            // An answer: what it always writes.
            assert_eq!(
                required,
                written.keys().cloned().collect(),
                "{name} requires what it always writes"
            );
            for (member, schema) in &members {
                if schema["type"].is_null() && schema["$ref"].is_null() {
                    continue;
                }
                assert!(
                    schema.get("default").is_none(),
                    "{name}.{member} is an answer"
                );
                assert_eq!(
                    takes_null(schema),
                    written.get(member) == Some(&Value::Null),
                    "{name}.{member} is null as it is described"
                );
                compared += 1;
            }
        }
    }
    assert!(
        compared >= 100,
        "{compared} members compared: the scan reads nothing"
    );
}

#[test]
fn a_page_says_its_total_only_when_asked_and_never_null() {
    let description = read_description();
    let page = &description["components"]["schemas"]["Page_ClientView"];
    let required: BTreeSet<_> = page["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();

    assert_eq!(required, BTreeSet::from(["first", "items", "max"]));
    assert_eq!(page["properties"]["total"]["type"], "integer", "{page}");
}

/// An instant is told as one, and a secret as one; no other text has a format.
#[test]
fn an_instant_and_a_secret_are_told_by_their_format() {
    let description = read_description();
    let schemas = description["components"]["schemas"]
        .as_object()
        .expect("schemas");
    let instants = name_all(
        "authenticated_at created_at expires_at granted_at next_attempt_at stepped_at until \
         valid_from valid_until written_at",
    );
    let secrets = name_all("client_secret initial_access_token password secret");
    let (mut told, mut hidden) = (0, 0);

    for (name, schema) in schemas {
        for (member, schema) in read_members(&description, schema).0 {
            let format = schema["format"].as_str().unwrap_or("");
            if instants.contains(&member) {
                assert_eq!(format, "date-time", "{name}.{member}");
                told += 1;
            } else if secrets.contains(&member) {
                assert_eq!(format, "password", "{name}.{member}");
                hidden += 1;
            } else {
                assert!(matches!(format, "" | "int32" | "int64"), "{name}.{member}");
            }
        }
    }
    assert!(
        told >= 18 && hidden >= 4,
        "{told} instants, {hidden} secrets"
    );
    for name in ["NewUser", "Reopening"] {
        assert_eq!(
            schemas[name]["properties"]["password"]["writeOnly"],
            json!(true),
            "a password is never read back: {name}"
        );
    }
}

/// A refusal is a problem, whatever its status: the media type and the
/// schema of each are those of the description.
#[test]
fn every_refusal_is_a_problem() {
    let description = read_description();
    let problem = json!("#/components/schemas/Problem");
    let mut seen = 0;

    for (method, path, operation) in list_operations(&description) {
        for (status, response) in operation["responses"].as_object().expect("responses") {
            if !(status.starts_with('4') || status.starts_with('5') || status == "default") {
                continue;
            }
            let response = follow(&description, response);
            let content = response["content"]
                .as_object()
                .expect("a refusal has a body");
            assert_eq!(
                content.keys().collect::<Vec<_>>(),
                ["application/problem+json"],
                "{method} {path} {status}"
            );
            let schema = &content["application/problem+json"]["schema"];
            let reached = match &schema["anyOf"] {
                Value::Array(ways) => ways.iter().any(|way| way["$ref"] == problem),
                _ => schema["$ref"] == problem,
            };
            assert!(reached, "{method} {path} {status}: {schema} is no problem");
            seen += 1;
        }
    }
    assert!(seen >= 200, "{seen} refusals seen: the scan reads nothing");
}

/// The guard answers 401 and 403 for every route, its brake 429 and 503,
/// and `default` says what any other status is.
#[test]
fn every_operation_declares_the_refusals_every_route_gives() {
    let description = read_description();
    let all: BTreeSet<_> = list_operations(&description)
        .into_iter()
        .map(|(_, _, operation)| operation["operationId"].as_str().unwrap_or("").to_owned())
        .collect();

    assert!(
        all.len() >= 50,
        "{} operations: the scan reads nothing",
        all.len()
    );
    for status in ["401", "403", "429", "503", "default"] {
        assert_eq!(list_answering(&description, status), all, "{status}");
    }
}

/// The response each status leads to is the one named for it: an operation
/// answers 413 with the words of a body too large, and 415 with those of
/// another media type.
#[test]
fn a_status_leads_to_the_response_of_its_name() {
    let description = read_description();
    let named = [
        ("400", "BadRequest"),
        ("401", "Unauthorized"),
        ("403", "Forbidden"),
        ("404", "NotFound"),
        ("409", "Conflict"),
        ("413", "ContentTooLarge"),
        ("415", "UnsupportedMediaType"),
        ("429", "TooManyRequests"),
        ("503", "ServiceUnavailable"),
        ("default", "AnyOtherRefusal"),
    ];
    let mut seen = 0;

    for (method, path, operation) in list_operations(&description) {
        for (status, response) in operation["responses"].as_object().expect("responses") {
            let Some((_, name)) = named.iter().find(|(named, _)| named == status) else {
                assert!(status.starts_with('2'), "{method} {path}: {status}");
                continue;
            };
            if let Some(reference) = response["$ref"].as_str() {
                assert_eq!(
                    reference,
                    format!("#/components/responses/{name}"),
                    "{method} {path}"
                );
                seen += 1;
            } else {
                assert_eq!(*status, "400", "{method} {path}: a refusal of its own");
                assert_eq!(operation["operationId"], "write_schema");
            }
        }
    }
    assert!(seen >= 200, "{seen} refusals seen: the scan reads nothing");
}

/// What the use cases can answer, read at their source: no rule of the
/// path says it.
#[test]
fn the_operations_that_refuse_a_value_a_resource_or_a_contradiction_are_these() {
    let description = read_description();
    let all: BTreeSet<_> = list_operations(&description)
        .into_iter()
        .map(|(_, _, operation)| operation["operationId"].as_str().unwrap_or("").to_owned())
        .collect();

    assert_eq!(
        list_answering(&description, "404"),
        name_all(
            "add_group_member add_mapper change_client_auth_method create_policy create_role \
             delete_group delete_guard delete_initial_token delete_policy delete_relation \
             delete_role delete_webhook disable_client disable_user enable_user \
             enable_webhook end_registration end_user_session \
             grant_group_role grant_user_role list_mappers list_policies list_user_consents \
             list_user_roles list_user_sessions pass_webhook read_client read_user_attributes \
             remove_authenticator remove_group_member \
             remove_key remove_mapper remove_user_security_keys replace_user_attributes \
             replay_webhook resume_person_codes retire_key revoke_group_role revoke_user_role \
             rotate_client_secret unlock_user void_user_recovery_codes withdraw_user_consent \
             write_guard"
        )
    );
    assert_eq!(
        list_answering(&description, "409"),
        name_all(
            "add_mapper create_client create_group create_initial_token create_policy \
             create_role create_signal_stream create_user create_webhook delete_group \
             delete_role disable_client enable_user list_audit_events list_user_roles \
             pass_webhook read_audit_head \
             read_settings remove_key replay_webhook retire_key rotate_client_secret rotate_key \
             write_mail_settings write_password_reset_settings write_quotas \
             write_registration_settings write_schema"
        )
    );
    // These read neither a body, nor a query string, nor a value that the
    // path gives them and that they refuse as such.
    assert_eq!(
        all.difference(&list_answering(&description, "400"))
            .cloned()
            .collect::<BTreeSet<_>>(),
        name_all(
            "delete_group delete_guard delete_initial_token delete_policy delete_relation \
             delete_role delete_webhook disable_client disable_user \
             enable_webhook end_registration end_user_session \
             list_features list_user_sessions read_client read_realm read_schema \
             read_settings read_sign_in_link_settings read_sign_in_settings read_user_attributes \
             remove_authenticator remove_group_member remove_key remove_mapper \
             remove_user_security_keys resume_person_codes retire_key revoke_group_role revoke_user_role \
             rotate_client_secret unlock_user verify_audit_chain void_user_recovery_codes withdraw_user_consent"
        )
    );
    assert_eq!(
        list_operations(&description)
            .into_iter()
            .filter(|(_, _, operation)| operation.get("requestBody").is_some())
            .map(|(_, _, operation)| operation["operationId"].as_str().unwrap_or("").to_owned())
            .collect::<BTreeSet<_>>(),
        list_answering(&description, "413"),
        "a body is refused when it is too large, and only then"
    );
    assert_eq!(
        list_answering(&description, "413"),
        list_answering(&description, "415")
    );
}

#[test]
fn a_schema_of_relations_is_refused_with_its_faults_or_without() {
    let description = read_description();
    let refused = &description["paths"]["/admin/v1/realms/{realm}/relations/schema"]["put"]["responses"]
        ["400"];

    assert_eq!(
        refused["content"]["application/problem+json"]["schema"]["anyOf"],
        json!([
            { "$ref": "#/components/schemas/ProblemWithFaults" },
            { "$ref": "#/components/schemas/Problem" },
        ]),
        "the refusal a route describes itself is kept"
    );
}

#[test]
fn every_parameter_of_a_path_is_described_on_its_path() {
    let description = read_description();

    for (path, item) in description["paths"].as_object().expect("paths") {
        let described: Vec<_> = item["parameters"]
            .as_array()
            .map(|parameters| {
                parameters
                    .iter()
                    .map(|parameter| {
                        assert!(
                            parameter["in"] == "path"
                                && parameter["required"] == true
                                && parameter["description"].is_string(),
                            "{path}: {parameter}"
                        );
                        parameter["name"].as_str().unwrap_or_default()
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Read here again, apart from the rule that gave them.
        let templated: Vec<_> = path
            .split('{')
            .skip(1)
            .filter_map(|rest| rest.split_once('}'))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(described, templated, "{path}");
    }
}

/// What a text of the description may not hold: whoever opens the document
/// may read it as Markdown.
fn find_markup(text: &str) -> Option<&'static str> {
    let printable = |character| character == '\n' || (' '..='~').contains(&character);
    let parts: Vec<_> = text.split('`').collect();
    // Between two grave accents, and only there: a code is every other part.
    let codes = || parts.iter().skip(1).step_by(2);
    let breaks_off = |code: &&str| {
        let lines: Vec<_> = code.split('\n').collect();
        lines.len() > 2
            && lines[1..lines.len() - 1]
                .iter()
                .any(|line| line.trim().is_empty())
    };
    if !text.chars().all(printable) {
        Some("a character that is not printable ASCII")
    } else if text.contains(['[', ']', '\\']) {
        Some("a link, or an escape")
    } else if text.contains("``") {
        Some("two grave accents together")
    } else if parts.len() % 2 == 0 {
        Some("a grave accent alone")
    } else if codes().any(breaks_off) {
        Some("an empty line in a code")
    } else if parts
        .iter()
        .step_by(2)
        .any(|part| part.contains(['<', '>']))
    {
        Some("a markup")
    } else {
        None
    }
}

#[test]
fn a_text_that_is_not_plain_is_told() {
    for (text, told) in [
        ("A list, as `max=0&count=true` asks:\n`<key>:asc`.", None),
        ("A code `on\ntwo lines`, and `another`.\n\nThen text.", None),
        ("caf\u{e9}", Some("a character that is not printable ASCII")),
        (
            "\u{1b}[31m",
            Some("a character that is not printable ASCII"),
        ),
        ("a\tb", Some("a character that is not printable ASCII")),
        ("[read this][1]", Some("a link, or an escape")),
        ("[1]: /elsewhere", Some("a link, or an escape")),
        ("a \\` b `<b>` c", Some("a link, or an escape")),
        ("``<b>``", Some("two grave accents together")),
        ("a ` b <b> c", Some("a grave accent alone")),
        ("a `b\n\n<b>` c", Some("an empty line in a code")),
        ("a `b\n  \n<b>` c", Some("an empty line in a code")),
        ("a <b>b</b>", Some("a markup")),
    ] {
        assert_eq!(find_markup(text), told, "{text:?}");
    }
}

/// The texts are judged one by one; the names and the values between them
/// are only here.
#[test]
fn the_published_file_is_printable_ascii() {
    let written = describe_admin_api().expect("the description is written");

    for (number, line) in written.split('\n').enumerate() {
        let strange = line.bytes().find(|byte| !(b' '..=b'~').contains(byte));
        assert_eq!(
            strange,
            None,
            "line {}: a byte that is not printable ASCII in {line:?}",
            number + 1
        );
    }
}

/// What is published is read by whoever opens the document: text, never a
/// markup or a link, and nothing of who wrote it.
#[test]
fn the_published_text_is_plain() {
    fn collect_texts(value: &Value, texts: &mut Vec<String>) {
        match value {
            Value::Object(members) => {
                for (key, member) in members {
                    match (key.as_str(), member) {
                        ("description" | "summary" | "title", Value::String(text)) => {
                            texts.push(text.clone());
                        }
                        _ => collect_texts(member, texts),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| collect_texts(item, texts)),
            _ => {}
        }
    }
    let name_members = |value: &Value| -> Vec<String> {
        let members = value.as_object().expect("an object");
        members.keys().cloned().collect()
    };
    let written = describe_admin_api().expect("the description is written");
    let description = read_description();
    let mut texts = Vec::new();
    collect_texts(&description, &mut texts);

    assert!(
        texts.len() >= 100,
        "{} texts: the scan reads nothing",
        texts.len()
    );
    for text in texts {
        assert_eq!(find_markup(&text), None, "{text:?}");
    }
    assert!(!written.contains("://"), "the description holds an address");
    assert_eq!(
        name_members(&description),
        ["components", "info", "openapi", "paths"]
    );
    assert_eq!(
        name_members(&description["info"]),
        ["description", "license", "title", "version"],
        "nobody is named: an author would be published with their address"
    );
}

/// `api` derives its schemas for the tool alone: the binary built by itself
/// (`-p saffui`) compiles neither utoipa nor its derive. Each line is
/// expected as it is written: a feature that turns on another says nothing.
#[test]
fn the_openapi_feature_of_api_is_turned_on_by_this_tool_alone() {
    const FEATURE: &str = r#"openapi = ["dep:utoipa"]"#;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let crates = std::fs::read_dir(root.join("crates"))
        .expect("the crates are readable")
        .map(|entry| entry.expect("a readable entry").path());
    let mut seen = 0;
    for folder in crates.chain([root.clone()]) {
        let Ok(manifest) = std::fs::read_to_string(folder.join("Cargo.toml")) else {
            continue;
        };
        seen += 1;
        let lines_with = |word: &str| -> Vec<_> {
            manifest
                .lines()
                .filter(|line| !line.trim_start().starts_with('#') && line.contains(word))
                .collect()
        };
        let expected: &[&str] = if folder.ends_with("crates/gen-openapi") {
            &[
                r#"name = "gen-openapi""#,
                r#"api = { workspace = true, features = ["openapi"] }"#,
            ]
        } else if folder.ends_with("crates/api") {
            assert_eq!(
                lines_with("utoipa"),
                [FEATURE, "utoipa = { workspace = true, optional = true }"],
                "api binds utoipa under its feature alone"
            );
            &[FEATURE]
        } else {
            &[]
        };
        assert_eq!(lines_with("openapi"), expected, "{}", folder.display());
        // TOML can spell a word with escapes, which the lines above do not read.
        assert!(!manifest.contains('\\'), "{}", folder.display());
    }
    assert!(seen >= 10, "{seen} manifests read: the scan reads nothing");
}

/// A refusal of the brake says when to try again, in whole seconds, and no
/// other refusal does.
#[test]
fn only_a_refusal_of_the_brake_says_when_to_try_again() {
    let description = read_description();
    let responses = description["components"]["responses"]
        .as_object()
        .expect("responses");

    for (name, response) in responses {
        let retry_after = &response["headers"]["Retry-After"];
        if ["TooManyRequests", "ServiceUnavailable"].contains(&name.as_str()) {
            assert_eq!(
                retry_after["schema"],
                json!({ "type": "integer", "minimum": 1 }),
                "{name}"
            );
        } else {
            assert_eq!(retry_after, &Value::Null, "{name}");
        }
    }
}

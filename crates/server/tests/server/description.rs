//! The description of the administration plane, `crates/api/openapi.json`,
//! is written apart from the handlers, by `gen-openapi`. This reads both:
//! each verb macro it finds under `endpoints/admin` is described at its verb
//! and its path with the capability it requires, nothing else is, and each
//! handler reads the body and the query string, and answers what, described
//! for it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use api::{ClientSortKey, GroupSortKey, InitialTokenSortKey, RoleSortKey, SortKey, UserSortKey};
use saffui_core::audit::EventKind;
use saffui_core::authz::capability::Capability;
use saffui_core::clients::store::ListWindow;
use saffui_core::events::webhooks::kinds::KINDS;
use saffui_core::features::Feature;
use serde_json::{Value, json};

use super::capabilities::{collect_handlers, read_mounted_path};
use super::mounted::{list_source_files, read_verb_macros};

/// What a route reads, requires and answers, as its handler is written or
/// as the description says.
#[derive(Debug, PartialEq, Eq)]
struct Route {
    /// The name of the handler, the one the description identifies it by.
    identifier: String,
    capabilities: Vec<String>,
    /// The JSON body it reads, by the name of its type.
    body: Option<String>,
    /// Each parameter of its query string, with the values it takes when
    /// they are a closed list.
    query: BTreeMap<String, Option<Vec<String>>>,
    /// Each status it succeeds with, and the name of what it sends then.
    answers: BTreeMap<String, Option<String>>,
}

type Routes = BTreeMap<(String, String), Route>;

/// What a use case requires beside the capability of its route: no macro
/// says it, so each is named here.
const SECOND_CAPABILITIES: [(&str, Capability); 5] = [
    ("create_signal_stream", Capability::AuditRead),
    ("create_webhook", Capability::AuditRead),
    ("enable_webhook", Capability::AuditRead),
    ("pass_webhook", Capability::AuditRead),
    ("replay_webhook", Capability::AuditRead),
];

/// The values `sort` takes for each key: the key alone, or with its direction.
fn write_sorts(keys: &[&str]) -> Vec<String> {
    keys.iter()
        .flat_map(|key| {
            [
                (*key).to_owned(),
                format!("{key}:asc"),
                format!("{key}:desc"),
            ]
        })
        .collect()
}

fn name_sort_keys(key_type: &str) -> Vec<&'static str> {
    fn name<K: SortKey>() -> Vec<&'static str> {
        K::NAMED.iter().map(|(name, _)| *name).collect()
    }
    match key_type {
        "ClientSortKey" => name::<ClientSortKey>(),
        "UserSortKey" => name::<UserSortKey>(),
        "RoleSortKey" => name::<RoleSortKey>(),
        "GroupSortKey" => name::<GroupSortKey>(),
        "InitialTokenSortKey" => name::<InitialTokenSortKey>(),
        other => panic!("{other} is no type of sort keys this test knows: name it here"),
    }
}

/// The type of the keys each `translate_<list>_order` of `listing.rs` reads.
fn read_key_types(listing: &str) -> BTreeMap<String, String> {
    let mut key_types = BTreeMap::new();
    for (start, _) in listing.match_indices("fn translate_") {
        let Some((name, after)) = listing[start + "fn translate_".len()..].split_once('(') else {
            continue;
        };
        if let Some(name) = name.strip_suffix("_order")
            && let Some((_, key)) = after.split_once("Sort<")
        {
            key_types.insert(name.to_owned(), read_word(key));
        }
    }
    key_types
}

/// The type each `show_<thing>` of `views.rs` answers with.
fn read_shown_types(views: &str) -> BTreeMap<String, String> {
    let mut shown = BTreeMap::new();
    for (start, _) in views.match_indices("fn show_") {
        let after = &views[start + "fn show_".len()..];
        if let Some((name, after)) = after.split_once('(')
            && let Some((_, answer)) = after.split_once("-> ")
        {
            shown.insert(name.to_owned(), read_word(answer));
        }
    }
    shown
}

fn read_word(text: &str) -> String {
    text.chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect()
}

/// The type a handler names after `opening`, as `web::Json<api::NewRole>`.
fn read_type_after<'s>(function: &'s str, opening: &str) -> Option<&'s str> {
    let (_, after) = function.split_once(opening)?;
    let written = after.split_once('>')?.0;
    Some(written.trim_start_matches("api::"))
}

fn read_capability(written: &str) -> String {
    let (_, after) = written
        .split_once("Capability::")
        .unwrap_or_else(|| panic!("no capability in {written:?}"));
    let variant = read_word(after);
    Capability::ALL
        .into_iter()
        .find(|capability| format!("{capability:?}") == variant)
        .unwrap_or_else(|| panic!("{variant} is no capability"))
        .name()
        .to_owned()
}

/// What each `HttpResponse::` of a handler, and each `answer_page` and
/// `answer_items`, succeeds with. An answer begun another way is not read.
fn read_answers(
    function: &str,
    shown: &BTreeMap<String, String>,
) -> BTreeMap<String, Option<String>> {
    let mut answers = BTreeMap::new();
    let mut tell = |status: &str, sent: Option<String>| {
        let told = answers.insert(status.to_owned(), sent.clone());
        assert!(
            told.is_none() || told == Some(sent.clone()),
            "{status} is answered with {told:?} and with {sent:?}"
        );
    };
    for written in function.split("HttpResponse::").skip(1) {
        let begun = [
            ("Ok()", "200"),
            ("Created()", "201"),
            ("NoContent()", "204"),
        ]
        .into_iter()
        .find(|(opening, _)| written.starts_with(opening));
        let Some((_, status)) = begun else {
            panic!(
                "HttpResponse::{} is no answer this reads",
                read_word(written)
            );
        };
        let sent = written
            .split_once(".json(")
            .map(|(_, written)| read_word(written))
            .map(|word| match word.strip_prefix("show_") {
                Some(view) => shown
                    .get(view)
                    .unwrap_or_else(|| panic!("{word} is no view"))
                    .clone(),
                None => word,
            });
        tell(status, sent);
    }
    for (opening, list) in [("answer_page(", "Page"), ("answer_items(", "Items")] {
        if let Some((_, after)) = function.split_once(opening) {
            let item = after
                .split_once("show_")
                .and_then(|(_, view)| shown.get(&read_word(view)).cloned())
                .unwrap_or_else(|| "String".to_owned());
            tell("200", Some(format!("{list}_{item}")));
        }
    }
    answers
}

/// What a handler takes and nothing here reads: its type is not compared.
fn find_unread_extractor(function: &str) -> Option<&'static str> {
    let takes_json_body = function.contains("JsonBody::<");
    let named = [
        "Option<web::Json<",
        "Option<web::Query<",
        "web::Bytes",
        "web::Form<",
        "web::Payload",
        "Either<",
    ]
    .into_iter()
    .find(|extractor| {
        function.contains(extractor) && !(*extractor == "web::Payload" && takes_json_body)
    });
    let signature = function
        .split_once(") ->")
        .map_or(function, |(signature, _)| signature);
    let takes_text = signature
        .split(['(', ','])
        .filter_map(|parameter| parameter.split_once(": "))
        .any(|(_, kind)| read_word(kind.trim_start()) == "String");
    named
        .or_else(|| takes_text.then_some("String"))
        .or_else(|| {
            signature
                .replace("web::Json<", "")
                .contains("Json<")
                .then_some("Json<")
        })
}

/// The verb, the path and what the handler under `written` reads and answers.
fn read_served_route(
    (name, written): (&str, &str),
    function: &str,
    key_types: &BTreeMap<String, String>,
    shown: &BTreeMap<String, String>,
) -> ((String, String), Route) {
    let verb = written
        .trim_start_matches("#[")
        .split_once('(')
        .map(|(verb, _)| verb.to_owned())
        .unwrap_or_default();
    let path = read_mounted_path(written).unwrap_or_default().to_owned();
    if let Some(extractor) = find_unread_extractor(function) {
        panic!(
            "{name}: {extractor} is no reading this test compares: describe it and read it here"
        );
    }
    // The schema of relations is read past the limit of the plane, by hand.
    let body = read_type_after(function, "web::Json<")
        .or_else(|| read_type_after(function, "JsonBody::<"))
        .map(str::to_owned);
    let mut query = BTreeMap::new();
    match read_type_after(function, "web::Query<") {
        None | Some("NoParameters") => {}
        Some("HeadParameters") => {
            query.insert("pq".to_owned(), None);
        }
        Some("EventParameters") => {
            for name in ["after", "max"] {
                query.insert(name.to_owned(), None);
            }
        }
        Some("ListParameters") => {
            for name in ["first", "max", "count"] {
                query.insert(name.to_owned(), None);
            }
            if function.contains("read_order(") {
                let Some((order, _)) = function
                    .split_once("translate_")
                    .and_then(|(_, after)| after.split_once("_order("))
                else {
                    panic!("{path}: an order read and never translated");
                };
                let key_type = key_types
                    .get(order)
                    .unwrap_or_else(|| panic!("{path}: no translate_{order}_order in listing.rs"));
                query.insert(
                    "sort".to_owned(),
                    Some(write_sorts(&name_sort_keys(key_type))),
                );
            }
        }
        Some(other) => panic!("{path}: a query string of {other}, which this test does not read"),
    }
    let second = SECOND_CAPABILITIES
        .iter()
        .filter(|(named, _)| *named == name)
        .map(|(_, second)| second.name().to_owned());
    let route = Route {
        identifier: name.to_owned(),
        capabilities: [read_capability(written)]
            .into_iter()
            .chain(second)
            .collect(),
        body,
        query,
        answers: read_answers(function, shown),
    };
    ((verb, path), route)
}

/// The function `name` of a source, from its signature to its closing brace.
fn read_function<'s>(source: &'s str, name: &str) -> &'s str {
    let start = source
        .find(&format!("async fn {name}("))
        .unwrap_or_else(|| panic!("no handler {name}"));
    let length = source[start..]
        .find("\n}\n")
        .unwrap_or(source.len() - start);
    &source[start..start + length]
}

fn locate_sources() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn read_served_routes() -> Routes {
    let folder = locate_sources().join("api/rest/endpoints/admin");
    let read = |file: &str| fs::read_to_string(folder.join(file)).expect("a readable source");
    let key_types = read_key_types(&read("listing.rs"));
    let shown = read_shown_types(&read("views.rs"));
    let mut routes = Routes::new();
    for entry in fs::read_dir(&folder).expect("the admin endpoints exist") {
        let source =
            fs::read_to_string(entry.expect("a readable entry").path()).expect("a readable source");
        for (name, written) in collect_handlers(&source) {
            let (served, route) = read_served_route(
                (&name, &written),
                read_function(&source, &name),
                &key_types,
                &shown,
            );
            assert!(
                routes.insert(served.clone(), route).is_none(),
                "{served:?} is served twice"
            );
        }
    }
    routes
}

fn read_description() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../api/openapi.json");
    let text = fs::read_to_string(&path).expect("crates/api/openapi.json is readable");
    serde_json::from_str(&text).expect("the description is JSON")
}

/// The name of the component a schema is, when it is one.
fn read_schema_name(schema: &Value) -> Option<String> {
    let reference = schema["$ref"].as_str()?;
    Some(
        reference
            .trim_start_matches("#/components/schemas/")
            .to_owned(),
    )
}

fn read_described_routes() -> Routes {
    let description = read_description();
    let mut routes = Routes::new();
    for (path, item) in description["paths"].as_object().expect("paths") {
        for verb in ["get", "put", "post", "delete", "patch", "head"] {
            let Some(operation) = item.get(verb) else {
                continue;
            };
            let query = operation["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|parameter| parameter["in"] == "query")
                .map(|parameter| {
                    let values = parameter["schema"]["enum"].as_array().map(|values| {
                        values
                            .iter()
                            .map(|value| value.as_str().unwrap_or_default().to_owned())
                            .collect()
                    });
                    (
                        parameter["name"].as_str().unwrap_or_default().to_owned(),
                        values,
                    )
                })
                .collect();
            let answers = operation["responses"]
                .as_object()
                .expect("responses")
                .iter()
                .filter(|(status, _)| status.starts_with('2'))
                .map(|(status, response)| {
                    let schema = &response["content"]["application/json"]["schema"];
                    (status.clone(), read_schema_name(schema))
                })
                .collect();
            let route = Route {
                identifier: operation["operationId"].as_str().unwrap_or("").to_owned(),
                capabilities: operation["security"][0]["admin_token"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|named| named.as_str().unwrap_or_default().to_owned())
                    .collect(),
                body: read_schema_name(
                    &operation["requestBody"]["content"]["application/json"]["schema"],
                ),
                query,
                answers,
            };
            routes.insert((verb.to_owned(), path.clone()), route);
        }
    }
    routes
}

#[test]
fn every_route_of_the_administration_plane_is_described_at_its_verb_and_path_with_its_capability() {
    let listed = |routes: &Routes| -> BTreeSet<(String, String, Vec<String>)> {
        routes
            .iter()
            .map(|((verb, path), route)| (verb.clone(), path.clone(), route.capabilities.clone()))
            .collect()
    };
    let served = listed(&read_served_routes());
    let described = listed(&read_described_routes());

    assert!(
        served.len() >= 2,
        "the scan found {} routes: it reads nothing",
        served.len()
    );
    assert!(
        served == described,
        "served and not so described: {:?}\ndescribed and not so served: {:?}\n\
         describe what is served in crates/gen-openapi/src/operations.rs, then run `cargo run -p gen-openapi`",
        served.difference(&described).collect::<Vec<_>>(),
        described.difference(&served).collect::<Vec<_>>()
    );
}

/// The page of the plane names every kind of event a webhook may ask for,
/// with what it tells, and names no other: it is the one place they are in.
#[test]
fn every_kind_of_event_is_in_the_page_of_the_plane_once_and_no_other_is() {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/admin-api.md");
    let page = fs::read_to_string(page).expect("the page of the plane is readable");
    let (_, section) = page
        .split_once("\n## Webhooks\n")
        .expect("a section of the webhooks");
    let section = section
        .split_once("\n## ")
        .map_or(section, |(section, _)| section);
    let mut named: Vec<&str> = section
        .lines()
        .filter_map(|line| line.strip_prefix("- `"))
        .map(|line| {
            let (name, told) = line.split_once("`: ").expect("a kind, then what it tells");
            assert!(told.len() > 10, "{name}: {told:?}");
            name
        })
        .collect();
    let mut kinds = KINDS.map(EventKind::name);
    named.sort_unstable();
    kinds.sort_unstable();

    assert_eq!(named, kinds);
}

/// The page of the capabilities holds the table the registry writes: every
/// capability once, in its order, with its stage, its default and what this
/// node loses without it, and no other row.
#[test]
fn the_page_of_the_features_is_the_table_the_code_writes() {
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/features.md");
    let page = fs::read_to_string(page).expect("the page of the capabilities is readable");
    let written: Vec<String> = page
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(str::to_owned)
        .collect();
    let declared: Vec<String> = Feature::ALL
        .into_iter()
        .map(|feature| {
            let told = feature.describe();
            let default = if told.on_by_default { "on" } else { "off" };
            format!(
                "| `{}` | {} | {default} | {} |",
                told.name,
                told.stage.name(),
                told.lost_when_off
            )
        })
        .collect();

    assert_eq!(written, declared);
}

#[test]
fn every_handler_of_the_administration_plane_reads_and_answers_what_is_described_for_it() {
    let described = read_described_routes();
    let mut compared = 0;

    for (served, route) in read_served_routes() {
        // A route left undescribed is told by the test above.
        let Some(said) = described.get(&served) else {
            continue;
        };
        compared += 1;
        assert_eq!(
            &route, said,
            "{served:?}: the handler (left) is not what the description says (right)"
        );
    }
    assert!(
        compared >= 2,
        "{compared} routes compared: the scan reads nothing"
    );
}

/// The detector of the mounting counts the verb macros of the crate, wherever
/// they are, in more forms than the scan of the plane reads: one it misses
/// would be a route no description says.
#[test]
fn the_scan_of_the_plane_misses_no_route_that_starts_with_its_path() {
    let sources = locate_sources();
    let mut mounted = 0;
    let mut unreadable = Vec::new();
    for file in list_source_files(&sources) {
        let source = fs::read_to_string(&file).expect("a readable source");
        for written in read_verb_macros(&source) {
            match read_mounted_path(&written) {
                Some(path) if path.starts_with("/admin") => mounted += 1,
                Some(_) => {}
                None => unreadable.push(format!("{}: {written}", file.display())),
            }
        }
    }

    assert!(
        unreadable.is_empty(),
        "a macro whose path is no string: {unreadable:?}"
    );
    assert_eq!(
        mounted,
        read_served_routes().len(),
        "as many macros as the scan reads routes: another form of macro, or another folder, is missed"
    );
}

#[test]
fn every_body_described_is_required_and_refuses_what_it_does_not_know() {
    let description = read_description();
    let mut seen = 0;

    for (path, item) in description["paths"].as_object().expect("paths") {
        for (verb, operation) in item.as_object().expect("a path item") {
            let body = &operation["requestBody"];
            if body.is_null() {
                continue;
            }
            let schema = &body["content"]["application/json"]["schema"];
            let name = read_schema_name(schema).expect("a body is a component");
            assert_eq!(body["required"], json!(true), "{verb} {path}");
            assert_eq!(
                description["components"]["schemas"][&name]["additionalProperties"],
                json!(false),
                "{verb} {path}: {name} takes a member it does not know"
            );
            seen += 1;
        }
    }
    assert!(seen >= 15, "{seen} bodies seen: the scan reads nothing");
}

#[test]
fn a_list_is_read_as_the_server_bounds_it_when_nothing_is_said() {
    let window = ListWindow::bound(None, None).expect("a window");
    let description = read_description();
    let mut seen = 0;

    for (path, item) in description["paths"].as_object().expect("paths") {
        let parameters = item["get"]["parameters"].as_array();
        for parameter in parameters.into_iter().flatten() {
            let default = match parameter["name"].as_str().unwrap_or("") {
                "first" => json!(window.first),
                "max" => json!(window.max),
                "count" => json!(false),
                _ => continue,
            };
            assert_eq!(
                parameter["schema"]["default"], default,
                "{path}: {parameter}"
            );
            seen += 1;
        }
    }
    assert!(seen >= 24, "{seen} parameters seen: the scan reads nothing");
}

#[test]
fn the_scan_reads_the_body_the_query_string_and_the_order_of_a_handler() {
    const LISTING: &str = r"
fn translate_direction(direction: SortDirection) -> ListDirection {
}

pub(super) fn translate_client_order(sort: Option<Sort<ClientSortKey>>) -> ClientOrder {
}

pub(super) fn translate_initial_token_order(
    sort: Option<Sort<InitialTokenSortKey>>,
) -> InitialTokenOrder {
}
";
    let key_types = read_key_types(LISTING);
    let shown = BTreeMap::new();
    let read = |written: &str, function: &str| {
        read_served_route(("a_handler", written), function, &key_types, &shown)
    };

    assert_eq!(
        key_types,
        BTreeMap::from([
            ("client".to_owned(), "ClientSortKey".to_owned()),
            ("initial_token".to_owned(), "InitialTokenSortKey".to_owned()),
        ])
    );
    let (listed, list) = read(
        r#"#[get("/admin/v1/realms/{realm}/clients", wrap = "RequireCapability(Capability::ClientRead)")]"#,
        "async fn list_clients(parameters: web::Query<ListParameters>) {
            let order = translate_client_order(read_order(&parameters)?);",
    );
    assert_eq!(
        listed,
        (
            "get".to_owned(),
            "/admin/v1/realms/{realm}/clients".to_owned()
        )
    );
    assert_eq!(
        (
            list.identifier.as_str(),
            list.capabilities.join(" ").as_str()
        ),
        ("a_handler", "client:read")
    );
    assert_eq!(list.body, None);
    assert_eq!(
        list.query.get("sort"),
        Some(&Some(write_sorts(&["client_id"]))),
        "{list:?}"
    );
    assert_eq!(list.query.len(), 4, "{list:?}");
    let (_, unordered) = read(
        r#"#[get("/x/{realm}", wrap = "RequireCapability(Capability::UserRead)")]"#,
        "async fn list_user_consents(parameters: web::Query<ListParameters>) {
            refuse_order(&parameters)?;",
    );
    assert_eq!(
        unordered.query.len(),
        3,
        "a list that refuses an order: {unordered:?}"
    );
    let (_, granted) = read(
        r#"#[put("/x/{realm}", wrap = "RequireCapability(Capability::RoleWrite)")]"#,
        "async fn grant_user_role(terms: web::Json<api::GrantTerms>) {",
    );
    assert_eq!(granted.body.as_deref(), Some("GrantTerms"));
    assert!(granted.query.is_empty());
    let (_, written) = read(
        r#"#[put("/x/{realm}", wrap = "RequireCapability(Capability::PolicyWrite)")]"#,
        "async fn write_schema(payload: web::Payload) {
            let read = JsonBody::<NewRelationSchema>::new(&request, &mut payload, None, true)",
    );
    assert_eq!(written.body.as_deref(), Some("NewRelationSchema"));
    let (_, keys) = read(
        r#"#[get("/x/{realm}", wrap = "RequireCapability(Capability::KeyRead)")]"#,
        "async fn list_keys(_parameters: web::Query<NoParameters>) {",
    );
    assert!(keys.query.is_empty() && keys.body.is_none(), "{keys:?}");
}

#[test]
fn the_scan_reads_what_a_handler_succeeds_with() {
    const VIEWS: &str = r"
pub(super) fn show_client(client: &Client) -> ClientView {
}

pub(super) fn show_realm(realm: &Realm, issuer: String) -> RealmView {
}
";
    let shown = read_shown_types(VIEWS);
    let answers = |function: &str| read_answers(function, &shown);
    let expected = |pairs: &[(&str, Option<&str>)]| -> BTreeMap<String, Option<String>> {
        pairs
            .iter()
            .map(|(status, sent)| ((*status).to_owned(), sent.map(str::to_owned)))
            .collect()
    };

    assert_eq!(
        shown,
        BTreeMap::from([
            ("client".to_owned(), "ClientView".to_owned()),
            ("realm".to_owned(), "RealmView".to_owned()),
        ])
    );
    assert_eq!(
        answers("Ok(client) => HttpResponse::Ok().json(show_client(&client)),"),
        expected(&[("200", Some("ClientView"))])
    );
    assert_eq!(
        answers(
            "HttpResponse::Created()
                .insert_header((CACHE_CONTROL, \"no-store\"))
                .json(CreatedClient { client: show_client(&client) }),"
        ),
        expected(&[("201", Some("CreatedClient"))])
    );
    assert_eq!(
        answers(
            "Ok(None) => HttpResponse::NoContent().finish(), _ => HttpResponse::Ok().json(show_realm(&realm, issuer))"
        ),
        expected(&[("200", Some("RealmView")), ("204", None)])
    );
    assert_eq!(
        answers("answer_page(window, clients.iter().map(show_client).collect(), total)"),
        expected(&[("200", Some("Page_ClientView"))])
    );
    assert_eq!(
        answers("answer_page(window, items, total)"),
        expected(&[("200", Some("Page_String"))]),
        "a list of texts"
    );
    assert_eq!(
        answers("answer_items(keys.iter().map(show_client).collect())"),
        expected(&[("200", Some("Items_ClientView"))])
    );
}

#[test]
fn a_handler_that_reads_a_body_the_scan_does_not_compare_is_told() {
    for (function, told) in [
        (
            "async fn x(terms: Option<web::Json<GrantTerms>>) {",
            Some("Option<web::Json<"),
        ),
        (
            "async fn x(parameters: Option<web::Query<ListParameters>>) {",
            Some("Option<web::Query<"),
        ),
        ("async fn x(payload: web::Bytes) {", Some("web::Bytes")),
        ("async fn x(payload: web::Payload) {", Some("web::Payload")),
        ("async fn x(form: web::Form<Wanted>) {", Some("web::Form<")),
        (
            "async fn x(payload: web::Payload) { JsonBody::<New>::new(",
            None,
        ),
        ("async fn x(wanted: web::Json<NewRole>) {", None),
        ("async fn x(body: String) -> HttpResponse {", Some("String")),
        (
            "async fn x(\n    caller: Caller,\n    body: String,\n) -> HttpResponse {",
            Some("String"),
        ),
        ("async fn x(wanted: Json<NewRole>) {", Some("Json<")),
        (
            "async fn x(path: web::Path<(String, String)>) -> HttpResponse {\n let text: String = y();",
            None,
        ),
    ] {
        assert_eq!(find_unread_extractor(function), told, "{function}");
    }
}

#[test]
fn a_verb_macro_is_seen_in_each_form_it_is_written_in() {
    const SOURCE: &str = r#"
        #[actix_web::get("/admin/v1/realms/{realm}/ghosts", wrap = "X")]
        async fn one() {}

        #[route("/admin/v1/realms/{realm}/others", method = "GET")] // says more
        async fn two() {}

        #[head(
            "/admin/v1/realms/{realm}/heads",
            wrap = "X"
        )]
        async fn three() {}

        // #[get("/admin/v1/realms/{realm}/gone")]
        async fn four() {}

        #[query("/admin/v1/realms/{realm}/queries")]
        async fn five() {}

        #[routes]
        #[get("/admin/v1/realms/{realm}/here")]
        #[post(
            "/admin/v1/realms/{realm}/and-there",
            wrap = "X"
        )]
        async fn six() {}
    "#;
    let paths: Vec<_> = read_verb_macros(SOURCE)
        .iter()
        .map(|written| read_mounted_path(written).unwrap_or_default().to_owned())
        .collect();

    assert_eq!(
        paths,
        [
            "/admin/v1/realms/{realm}/ghosts",
            "/admin/v1/realms/{realm}/others",
            "/admin/v1/realms/{realm}/heads",
            "/admin/v1/realms/{realm}/queries",
            "/admin/v1/realms/{realm}/here",
            "/admin/v1/realms/{realm}/and-there",
        ]
    );
}

#[test]
#[should_panic(expected = "HttpResponse::Accepted is no answer this reads")]
fn an_answer_begun_another_way_is_not_passed_over() {
    read_answers("HttpResponse::Accepted().finish()", &BTreeMap::new());
}

#[test]
#[should_panic(expected = "200 is answered with")]
fn a_status_answered_with_two_types_is_not_read_as_one() {
    read_answers(
        "HttpResponse::Ok().json(RoleView {}) HttpResponse::Ok().json(GroupView {})",
        &BTreeMap::new(),
    );
}

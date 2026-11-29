//! A handler that carries a verb macro and is not mounted compiles, and
//! answers nowhere. This reads the sources and compares the two lists.

use std::fs;
use std::path::{Path, PathBuf};

const VERB_MACROS: [&str; 11] = [
    "get", "post", "put", "delete", "patch", "head", "options", "trace", "connect", "query",
    "route",
];

/// The attributes that mount a handler otherwise than by one verb macro.
const OTHER_MACROS: [&str; 2] = ["routes", "scope"];

/// The calls that mount a path by hand, under each name they go by, and the
/// attribute that can hide a verb macro. A scope is one of them when it adds
/// a prefix to the paths under it.
const OTHER_CALLS: [&str; 7] = [
    "cfg_attr(",
    "web::resource(",
    "web::service(",
    "web::redirect(",
    "Resource::new(",
    "Scope::new(",
    ".route(",
];

/// Where handlers live, under the sources of the crate. `api/config.rs` names
/// each one by its path from here.
const ENDPOINTS: &str = "api/rest/endpoints";

#[test]
fn every_handler_under_a_verb_macro_is_mounted_in_api_config() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mounting =
        fs::read_to_string(sources.join("api/config.rs")).expect("api/config.rs is readable");

    let handlers = collect_handlers(&sources, &sources.join(ENDPOINTS));
    assert!(
        !handlers.is_empty(),
        "no verb macro was found under src: the scan reads nothing"
    );
    assert_eq!(
        find_shared_name(&handlers),
        None,
        "two handlers give the same name: one mounting line cannot prove both"
    );

    for handler in &handlers {
        assert!(
            is_mounted(&mounting, handler),
            "{handler} carries a verb macro and is not mounted in api/config.rs"
        );
    }
}

/// The scans of the routes read verb macros: a route written another way
/// would be served and seen by none. The other ways known here are refused.
#[test]
fn no_route_is_mounted_in_the_other_ways_known_here() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = list_source_files(&sources);
    assert!(
        files.len() >= 40,
        "{} files: the scan reads nothing",
        files.len()
    );

    for file in files {
        let source = fs::read_to_string(&file).expect("a source file is readable");
        assert_eq!(
            find_other_mountings(&source),
            Vec::<String>::new(),
            "{}",
            file.display()
        );
    }
}

#[test]
fn a_mounting_written_otherwise_is_found_outside_the_tests_and_the_comments() {
    for (written, found) in [
        ("#[routes]", "#[routes]"),
        (
            r#"#[actix_web::scope("/admin/v1")]"#,
            r#"#[actix_web::scope("/admin/v1")]"#,
        ),
        (
            r#"config.service(web::resource("/x").to(y));"#,
            r#"config.service(web::resource("/x").to(y));"#,
        ),
        (
            r#"web::service("/x").finish(y)"#,
            r#"web::service("/x").finish(y)"#,
        ),
        (
            r#"web::redirect("/x", "/y")"#,
            r#"web::redirect("/x", "/y")"#,
        ),
        (r#"Resource::new("/x")"#, r#"Resource::new("/x")"#),
        (r#"Scope::new("/admin/v1")"#, r#"Scope::new("/admin/v1")"#),
        (
            r#"app.route("/x", web::get())"#,
            r#"app.route("/x", web::get())"#,
        ),
        (
            r#"#[cfg_attr(all(), get("/admin/v1/x"))]"#,
            r#"#[cfg_attr(all(), get("/admin/v1/x"))]"#,
        ),
        // A scope that adds a prefix: the path of a macro under it is not whole.
        (r#"web::scope("/admin/v1")"#, r#"web::scope("/admin/v1")"#),
        (r#"scope("/admin/v1")"#, r#"scope("/admin/v1")"#),
        ("web::scope(PLANE)", "web::scope(PLANE)"),
        ("web::scope(\n\"/admin/v1\"\n)", "web::scope("),
        // A comment of several lines hides code, or a guard that is not there.
        ("/* one */", "/* one */"),
        ("one(); /*\ntwo();\n*/", "one(); /*"),
        // A verb macro under another name is read by none of the scans.
        (
            "use actix_web::get as fetch;",
            "use actix_web::get as fetch",
        ),
        (
            "use actix_web::{\nHttpResponse,\nget as fetch,\n};",
            "use actix_web::{ HttpResponse, get as fetch, }",
        ),
        (
            "pub(crate) use actix_web as web_framework;",
            "use actix_web as web_framework",
        ),
        ("use get as fetch;", "use get as fetch"),
        (
            "use self::{post, routes as many};",
            "use self::{post, routes as many}",
        ),
        // An attribute of the tests on one item is not the tests.
        ("#[cfg(test)]\nuse std::fmt;\n#[routes]", "#[routes]"),
    ] {
        assert_eq!(find_other_mountings(written), [found], "{written:?}");
    }
    for written in [
        r#"config.service(web::scope("").service(oidc::certs::serve_key_set));"#,
        r#"// #[routes] web::resource("/x")"#,
        r#"one(); // web::scope("/admin/v1") /* and more"#,
        r#"let accepted = "image/*, */*";"#,
        "use saffui_core::app::App as Product;\nuse base64::Engine as _;",
        "use actix_web::{HttpResponse, get, web};\nlet size = length as usize;",
        "let scope = caller.scope; work.scope(); fn read_scope(text: &str) {}",
        "#[cfg(test)]\nmod tests {\nApp::new().route(\"/x\", web::get());\n}",
    ] {
        assert_eq!(
            find_other_mountings(written),
            Vec::<String>::new(),
            "{written:?}"
        );
    }
}

#[test]
fn a_comment_at_the_end_of_a_line_is_no_code_and_what_a_text_holds_is() {
    let lines: Vec<_> = read_code_lines(
        r#"
        // gone
        "/admin", // wrap = "gone"
        "https://kept",
        one(); /// gone
        "#,
    )
    .collect();

    assert_eq!(lines, [r#""/admin","#, r#""https://kept","#, "one();"]);
}

#[test]
fn the_detector_names_the_function_under_each_verb_macro_of_a_fixed_text() {
    const SOURCE: &str = r#"
        #[derive(Default)]
        pub struct DrainFlag;

        /// Liveness.
        #[get("/livez")]
        pub async fn report_liveness() -> HttpResponse {
            HttpResponse::Ok().finish()
        }

        #[actix_web::post("/token")]
        /// The fn below is the handler, whatever this line seems to name.
        #[allow(clippy::unused_async)]
        pub(crate) async fn handle<'a>(form: web::Form<Grant<'a>>) -> HttpResponse {
            HttpResponse::Ok().finish()
        }

        // #[get("/gone")]
        // pub async fn report_gone() -> HttpResponse {}

        pub async fn help_without_a_macro() {}
    "#;

    assert_eq!(
        find_handler_functions(SOURCE),
        ["report_liveness", "handle"]
    );
}

#[test]
fn a_handler_is_mounted_by_its_whole_path_on_a_line_that_is_not_a_comment() {
    const MOUNTING: &str = "
        config
            .service(health::report_liveness)
            // .service(health::report_readiness)
            .service(oidc::token::handle);
    ";

    assert!(is_mounted(MOUNTING, "health::report_liveness"));
    assert!(is_mounted(MOUNTING, "oidc::token::handle"));
    assert!(
        !is_mounted(MOUNTING, "health::report_readiness"),
        "a commented line mounts nothing"
    );
    assert!(
        !is_mounted(MOUNTING, "token::handle"),
        "a handler is mounted by its whole path, not by the end of it"
    );
}

#[test]
fn a_handler_is_named_by_the_path_of_its_file_under_endpoints() {
    let endpoints = Path::new("src/api/rest/endpoints");
    let name = |file: &str| name_module(endpoints, Path::new(file));

    assert_eq!(
        name("src/api/rest/endpoints/health.rs").as_deref(),
        Some("health::")
    );
    assert_eq!(
        name("src/api/rest/endpoints/oidc/token.rs").as_deref(),
        Some("oidc::token::")
    );
    assert_eq!(
        name("src/api/rest/endpoints/oidc/mod.rs").as_deref(),
        Some("oidc::")
    );
    assert_eq!(name("src/serve.rs"), None, "a file outside has no name");
}

#[test]
fn a_name_that_two_handlers_give_is_found() {
    let handlers = ["health::report", "oidc::token::handle", "health::report"].map(String::from);

    assert_eq!(find_shared_name(&handlers), Some("health::report"));
    assert_eq!(find_shared_name(&handlers[..2]), None);
}

/// Every handler under `directory`, named as `api/config.rs` must write it.
fn collect_handlers(directory: &Path, endpoints: &Path) -> Vec<String> {
    let mut handlers = Vec::new();
    for entry in fs::read_dir(directory).expect("a source directory is readable") {
        let path = entry.expect("a directory entry is readable").path();
        if path.is_dir() {
            handlers.extend(collect_handlers(&path, endpoints));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let source = fs::read_to_string(&path).expect("a source file is readable");
            for function in find_handler_functions(&source) {
                let module = name_module(endpoints, &path).unwrap_or_else(|| {
                    panic!(
                        "{} carries a verb macro outside {ENDPOINTS}",
                        path.display()
                    )
                });
                handlers.push(format!("{module}{function}"));
            }
        }
    }
    handlers
}

/// What `api/config.rs` writes before the function: `oidc::token::` for
/// `oidc/token.rs`, `oidc::` for `oidc/mod.rs`. `None` outside `endpoints`.
fn name_module(endpoints: &Path, file: &Path) -> Option<String> {
    let relative = file.strip_prefix(endpoints).ok()?.with_extension("");
    let mut module = String::new();
    for segment in &relative {
        let segment = segment.to_string_lossy();
        if segment != "mod" {
            module.push_str(&segment);
            module.push_str("::");
        }
    }
    Some(module)
}

/// The function that follows each verb macro of a source text.
fn find_handler_functions(source: &str) -> Vec<&str> {
    let mut lines = read_code_lines(source);
    let mut functions = Vec::new();
    while let Some(line) = lines.next() {
        if is_verb_macro(line) {
            let function = lines
                .by_ref()
                .find_map(name_function)
                .expect("a function follows a verb macro");
            functions.push(function);
        }
    }
    functions
}

/// The text of each verb macro of a source, from its opening to the next one
/// or to the function it is on, which the formatter may have put lines below.
pub(super) fn read_verb_macros(source: &str) -> Vec<String> {
    let mut macros: Vec<String> = Vec::new();
    let mut open = false;
    for line in read_code_lines(source) {
        if is_verb_macro(line) {
            macros.push(line.to_owned());
            open = true;
        } else if line.contains("fn ") {
            open = false;
        } else if let Some(text) = macros.last_mut().filter(|_| open) {
            text.push(' ');
            text.push_str(line);
        }
    }
    macros
}

/// What a source, its tests left out, holds that the scans of the verb
/// macros would not see: a route mounted otherwise, a macro under another
/// name, a comment of several lines.
fn find_other_mountings(source: &str) -> Vec<String> {
    let lines: Vec<_> = read_code_lines(source).collect();
    let tests = lines
        .windows(2)
        .position(|pair| pair[0] == "#[cfg(test)]" && pair[1].starts_with("mod tests"));
    let lines = &lines[..tests.unwrap_or(lines.len())];
    let is_other = |line: &&&str| {
        let attribute = line
            .strip_prefix("#[")
            .and_then(|attribute| attribute.split(['(', ']']).next())
            .and_then(|named| named.rsplit("::").next());
        attribute.is_some_and(|named| OTHER_MACROS.contains(&named))
            || OTHER_CALLS.iter().any(|call| line.contains(call))
            || adds_prefix(line)
            || find_outside_texts(line, "/*").is_some()
    };
    let mut found: Vec<_> = lines
        .iter()
        .filter(is_other)
        .map(|line| (*line).to_owned())
        .collect();
    let code = lines.join(" ");
    found.extend(
        code.split(';')
            .filter_map(read_import)
            .filter(|import| renames_macro(import))
            .map(str::to_owned),
    );
    found
}

/// Whether a line calls `scope` with anything but the empty prefix.
fn adds_prefix(line: &str) -> bool {
    line.match_indices("scope(").any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let named_so = before.is_none_or(|character| {
            !(character.is_ascii_alphanumeric() || character == '_' || character == '.')
        });
        named_so && !line[at..].starts_with(r#"scope("")"#)
    })
}

/// The import a statement is, from its `use`.
fn read_import(statement: &str) -> Option<&str> {
    let (at, _) = statement.match_indices("use ").find(|(at, _)| {
        statement[..*at]
            .chars()
            .next_back()
            .is_none_or(|character| !(character.is_ascii_alphanumeric() || character == '_'))
    })?;
    Some(&statement[at..])
}

/// Whether an import gives another name to a verb macro, or to anything of
/// the framework that holds them.
fn renames_macro(import: &str) -> bool {
    let renamed: Vec<_> = import
        .match_indices(" as ")
        .filter_map(|(at, _)| {
            import[..at]
                .rsplit(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .next()
        })
        .collect();
    let macros = [&VERB_MACROS[..], &OTHER_MACROS[..]].concat();
    renamed.iter().any(|name| macros.contains(name))
        || (!renamed.is_empty() && import.contains("actix_web"))
}

/// Every source file under a directory.
pub(super) fn list_source_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).expect("a source directory is readable") {
        let path = entry.expect("a directory entry is readable").path();
        if path.is_dir() {
            files.extend(list_source_files(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The lines of a source text, trimmed, without their comments.
pub(super) fn read_code_lines(source: &str) -> impl Iterator<Item = &str> {
    source
        .lines()
        .map(|line| cut_comment(line).trim())
        .filter(|line| !line.is_empty())
}

/// A line up to the comment it ends with: two slashes in a text are no comment.
fn cut_comment(line: &str) -> &str {
    find_outside_texts(line, "//").map_or(line, |at| &line[..at])
}

/// Where a line holds `mark` out of its texts.
fn find_outside_texts(line: &str, mark: &str) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (at, character) in line.char_indices() {
        if character == '"' && !escaped {
            quoted = !quoted;
        } else if !quoted && line[at..].starts_with(mark) {
            return Some(at);
        }
        escaped = character == '\\' && !escaped;
    }
    None
}

fn is_verb_macro(line: &str) -> bool {
    line.strip_prefix("#[")
        .and_then(|attribute| attribute.split_once('('))
        .is_some_and(|(path, _)| VERB_MACROS.contains(&path.rsplit("::").next().unwrap_or(path)))
}

fn name_function(line: &str) -> Option<&str> {
    let (_, after_keyword) = line.split_once("fn ")?;
    after_keyword.split(['(', '<']).next()
}

fn is_mounted(mounting: &str, handler: &str) -> bool {
    let service = format!(".service({handler})");
    read_code_lines(mounting).any(|line| line.contains(&service))
}

/// A name that two handlers give: one mounting line could not prove both.
fn find_shared_name(handlers: &[String]) -> Option<&str> {
    let mut names: Vec<&str> = handlers.iter().map(String::as_str).collect();
    names.sort_unstable();
    names
        .windows(2)
        .find(|pair| pair[0] == pair[1])
        .map(|pair| pair[0])
}

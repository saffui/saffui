//! What every list of the administration plane reads and answers alike: the
//! parameters it knows and nothing else, the window it was read in, the
//! order asked for among its keys, and a page or every item.

use actix_web::http::{Method, StatusCode};
use saffui_core::authz::capability::Capability;
use saffui_core::authz::relations::{ObjectRef, RelationTuple, SubjectRef};
use saffui_core::consent::Consent;
use saffui_core::tenancy::RealmScope;
use saffui_core::testkit::fixtures::{
    Application, create_administrator, create_person, create_realm, grant_many_roles,
    register_application,
};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::{Value, json};

use super::admin::{Answer, call};

/// Every capability a list of these tests reads or a write before it needs.
const LISTS: &[Capability] = &[
    Capability::ClientRead,
    Capability::ClientWrite,
    Capability::UserRead,
    Capability::UserWrite,
    Capability::RoleRead,
    Capability::RoleWrite,
    Capability::RealmWrite,
    Capability::KeyRead,
    Capability::PolicyRead,
    Capability::PolicyWrite,
];

const SCHEMA: &str = "definition user {}\ndefinition document {\n  relation reader: user\n}";

struct Started {
    product: saffui_core::app::App,
    scope: RealmScope,
    clock: std::sync::Arc<saffui_core::testkit::clock::FixedClock>,
    token: String,
}

async fn start() -> Started {
    let (product, _storage, clock) = MemoryStorage::wire_with_clock();
    let scope = create_realm(&product, "acme").await;
    let token = create_administrator(&product, "acme", scope, "operator", LISTS).await;
    Started {
        product,
        scope,
        clock,
        token,
    }
}

impl Started {
    async fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Answer {
        let body = body.map(Value::to_string);
        call(
            &self.product,
            method,
            path,
            Some(&self.token),
            body.as_deref(),
        )
        .await
    }

    async fn read(&self, path: &str) -> Answer {
        self.send(Method::GET, path, None).await
    }

    async fn create(&self, path: &str, body: Value) {
        let made = self.send(Method::POST, path, Some(&body)).await;
        assert_eq!(made.status, StatusCode::CREATED, "{path}: {}", made.body);
    }

    /// Keeps `count` readers of `document:q3`, `user:reader-000` onward,
    /// behind the API: a schema admits them, and one unit of work keeps them.
    async fn keep_readers(&self, count: usize) {
        let written = self
            .send(
                Method::PUT,
                "/admin/v1/realms/acme/relations/schema",
                Some(&json!({ "source": SCHEMA })),
            )
            .await;
        assert_eq!(written.status, StatusCode::OK, "{}", written.body);
        let mut work = self
            .product
            .storage
            .begin(self.scope)
            .await
            .expect("a unit of work");
        for index in 0..count {
            let tuple = RelationTuple {
                object: object("document", "q3"),
                relation: "reader".to_owned(),
                subject: SubjectRef {
                    object: object("user", &format!("reader-{index:03}")),
                    member: None,
                },
            };
            work.insert_relation(&tuple, self.product.now())
                .await
                .expect("a relation");
        }
        work.commit().await.expect("a commit");
    }
}

fn object(object_type: &str, object_id: &str) -> ObjectRef {
    ObjectRef {
        object_type: object_type.to_owned(),
        object_id: object_id.to_owned(),
    }
}

/// What a member of each item of a page or a list says, in order.
fn read_members(answer: &Answer, member: &str) -> Vec<String> {
    answer.body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("items: {}", answer.body))
        .iter()
        .map(|item| match item {
            Value::String(text) => text.clone(),
            item => item[member].as_str().expect("a member in text").to_owned(),
        })
        .collect()
}

fn assert_problem(answer: &Answer, code: &str) {
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
    assert_eq!(answer.body["code"], code, "{}", answer.body);
    assert_eq!(
        answer.body["type"],
        format!("{}{code}", api::PROBLEM_TYPE_BASE),
        "{}",
        answer.body
    );
}

#[actix_web::test]
async fn a_list_refuses_a_parameter_it_does_not_know_as_a_problem() {
    let started = start().await;
    let ada = create_person(
        &started.product,
        started.scope,
        "ada",
        "correct horse battery",
    )
    .await;
    started.keep_readers(1).await;

    for path in [
        "/admin/v1/realms/acme/clients?total=true".to_owned(),
        "/admin/v1/realms/acme/users?max=10&page=2".to_owned(),
        "/admin/v1/realms/acme/roles?order_by=name".to_owned(),
        format!("/admin/v1/realms/acme/users/{}/consents?limit=5", ada.id),
        "/admin/v1/realms/acme/relations/document:q3/reader?cut=true".to_owned(),
    ] {
        assert_problem(&started.read(&path).await, "platform.request_invalid");
    }
    let known = started
        .read("/admin/v1/realms/acme/relations/document:q3/reader?first=0&max=1&count=false")
        .await;
    assert_eq!(known.status, StatusCode::OK, "{}", known.body);
}

#[actix_web::test]
async fn each_list_that_sorts_runs_by_its_key_either_way_and_as_before_when_unasked() {
    let started = start().await;
    for client_id in ["ledger", "billing"] {
        started
            .create(
                "/admin/v1/realms/acme/clients",
                json!({ "client_id": client_id }),
            )
            .await;
    }
    for username in ["carol", "ada", "bob"] {
        started
            .create(
                "/admin/v1/realms/acme/users",
                json!({ "username": username }),
            )
            .await;
    }
    for group in ["night", "day"] {
        started
            .create("/admin/v1/realms/acme/groups", json!({ "name": group }))
            .await;
    }
    for _ in 0..2 {
        started
            .create(
                "/admin/v1/realms/acme/initial-access-tokens",
                json!({ "uses": 1, "expires_in": 3600 }),
            )
            .await;
        started.clock.advance(std::time::Duration::from_secs(1));
    }
    let lists = [
        (
            "clients",
            "client_id",
            vec!["billing", "ledger", "operator"],
        ),
        ("users", "username", vec!["ada", "bob", "carol"]),
        ("groups", "name", vec!["day", "night"]),
    ];

    for (list, key, ascending) in lists {
        let path = format!("/admin/v1/realms/acme/{list}");
        let descending: Vec<&str> = ascending.iter().rev().copied().collect();
        for (sort, expected) in [
            ("", &ascending),
            (&format!("?sort={key}") as &str, &ascending),
            (&format!("?sort={key}:asc"), &ascending),
            (&format!("?sort={key}:desc"), &descending),
        ] {
            let listed = started.read(&format!("{path}{sort}")).await;
            assert_eq!(
                listed.status,
                StatusCode::OK,
                "{list}{sort}: {}",
                listed.body
            );
            assert_eq!(&read_members(&listed, key), expected, "{list}{sort}");
        }
        for unknown in [
            "nope".to_owned(),
            format!("{key}:sideways"),
            format!("{key}:DESC"),
            format!("{key}:"),
            String::new(),
        ] {
            let refused = started.read(&format!("{path}?sort={unknown}")).await;
            assert_problem(&refused, "platform.list_sort_unknown");
        }
    }

    // The newest first unless asked otherwise.
    let path = "/admin/v1/realms/acme/initial-access-tokens";
    let unasked = read_members(&started.read(path).await, "created_at");
    let mut oldest_first = unasked.clone();
    oldest_first.sort();
    assert_eq!(oldest_first.len(), 2);
    assert_ne!(unasked, oldest_first, "the newest first: {unasked:?}");
    let asked = |sort: &'static str| {
        let started = &started;
        async move {
            read_members(
                &started.read(&format!("{path}?sort={sort}")).await,
                "created_at",
            )
        }
    };
    assert_eq!(asked("created_at").await, oldest_first);
    assert_eq!(asked("created_at:desc").await, unasked);
    assert_problem(
        &started.read(&format!("{path}?sort=expires_at")).await,
        "platform.list_sort_unknown",
    );
}

#[actix_web::test]
async fn roles_of_one_name_run_by_identifier_ascending_whichever_way_the_name_runs() {
    let started = start().await;
    for (name, client_id) in [
        ("writer", None),
        ("reader", None),
        ("reader", Some("operator")),
    ] {
        let mut wanted = json!({ "name": name });
        if let Some(client_id) = client_id {
            wanted["client_id"] = json!(client_id);
        }
        started.create("/admin/v1/realms/acme/roles", wanted).await;
    }
    let read = |sort: &'static str| {
        let started = &started;
        async move {
            let listed = started
                .read(&format!("/admin/v1/realms/acme/roles{sort}"))
                .await;
            assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
            (read_members(&listed, "name"), read_members(&listed, "id"))
        }
    };

    let (names, ids) = read("").await;
    assert_eq!(names, ["reader", "reader", "writer"]);
    assert!(ids[0] < ids[1], "a tie runs by identifier: {ids:?}");
    assert_eq!(read("?sort=name").await, (names.clone(), ids.clone()));
    let (backwards, backwards_ids) = read("?sort=name:desc").await;
    assert_eq!(backwards, ["writer", "reader", "reader"]);
    assert_eq!(
        backwards_ids,
        [ids[2].clone(), ids[0].clone(), ids[1].clone()],
        "the readers keep their order"
    );
    assert_problem(
        &started
            .read("/admin/v1/realms/acme/roles?sort=client_id")
            .await,
        "platform.list_sort_unknown",
    );
}

#[actix_web::test]
async fn a_list_that_grows_is_read_whole_page_after_page_and_counted() {
    let started = start().await;
    let ada = create_person(
        &started.product,
        started.scope,
        "ada",
        "correct horse battery",
    )
    .await;
    let mut work = started
        .product
        .storage
        .begin(started.scope)
        .await
        .expect("a unit of work");
    for client_id in ["alpha", "bravo", "charlie", "delta", "echo"] {
        work.add_consent(&Consent {
            person: ada.id,
            client_id: client_id.to_owned(),
            scopes: vec!["openid".to_owned()],
            claims: Vec::new(),
            granted_at: started.product.now(),
        })
        .await
        .expect("a consent");
    }
    work.commit().await.expect("a commit");
    for client_id in ["alpha", "bravo", "charlie", "delta", "echo"] {
        let application = Application {
            client_id,
            redirect_uri: "https://app.example.test/cb",
            post_logout_redirect_uri: None,
            public: true,
            requires_consent: true,
        };
        register_application(&started.product, started.scope, application).await;
        let guarded = started
            .send(
                Method::PUT,
                &format!("/admin/v1/realms/acme/relations/types/document/guards/{client_id}"),
                None,
            )
            .await;
        assert_eq!(guarded.status, StatusCode::NO_CONTENT, "{}", guarded.body);
    }
    started.keep_readers(5).await;
    let lists = [
        (
            format!("/admin/v1/realms/acme/users/{}/consents", ada.id),
            "client_id",
        ),
        (
            "/admin/v1/realms/acme/relations/types/document/guards".to_owned(),
            "",
        ),
        (
            "/admin/v1/realms/acme/relations/document:q3/reader".to_owned(),
            "",
        ),
    ];

    for (path, member) in lists {
        let whole = read_members(&started.read(&path).await, member);
        assert_eq!(whole.len(), 5, "{path}: {whole:?}");
        let mut read = Vec::new();
        for first in [0, 2, 4, 6] {
            let page = started
                .read(&format!("{path}?first={first}&max=2&count=true"))
                .await;
            assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
            assert_eq!(
                (
                    page.body["first"].clone(),
                    page.body["max"].clone(),
                    page.body["total"].clone()
                ),
                (json!(first), json!(2), json!(5)),
                "{path}"
            );
            assert!(page.body.get("cut").is_none(), "{path}: {}", page.body);
            read.extend(read_members(&page, member));
        }
        assert_eq!(read, whole, "{path}: each item once, in order");
        let uncounted = started.read(&path).await;
        assert_eq!(
            (
                uncounted.body["first"].clone(),
                uncounted.body["max"].clone()
            ),
            (json!(0), json!(100)),
            "{path}"
        );
        assert!(uncounted.body.get("total").is_none(), "{path}");
        assert_problem(
            &started.read(&format!("{path}?sort=client_id")).await,
            "platform.list_sort_unknown",
        );
    }
}

#[actix_web::test]
async fn a_page_past_500_rows_is_lowered_to_them_and_says_so_in_its_max_alone() {
    let started = start().await;
    started.keep_readers(501).await;
    let path = "/admin/v1/realms/acme/relations/document:q3/reader";

    let lowered = started.read(&format!("{path}?max=9000")).await;
    assert_eq!(lowered.status, StatusCode::OK, "{}", lowered.body);
    assert_eq!(read_members(&lowered, "").len(), 500);
    assert_eq!(lowered.body["max"], 500, "the window applied");
    assert_eq!(lowered.warning, None, "no header says it");
    let rest = started.read(&format!("{path}?first=500&max=500")).await;
    assert_eq!(read_members(&rest, ""), ["user:reader-500"]);

    let total_alone = started.read(&format!("{path}?max=0&count=true")).await;
    assert_eq!(
        total_alone.body,
        json!({ "items": [], "first": 0, "max": 0, "total": 501 })
    );
    assert_problem(
        &started.read(&format!("{path}?first=100001")).await,
        "platform.list_offset_too_large",
    );
    let at_the_ceiling = started.read(&format!("{path}?first=100000")).await;
    assert_eq!(at_the_ceiling.status, StatusCode::OK);
    assert_eq!(read_members(&at_the_ceiling, ""), Vec::<String>::new());
}

#[actix_web::test]
async fn initial_tokens_are_counted_when_asked() {
    let started = start().await;
    let path = "/admin/v1/realms/acme/initial-access-tokens";
    for _ in 0..3 {
        started
            .create(path, json!({ "uses": 1, "expires_in": 3600 }))
            .await;
    }

    let counted = started.read(&format!("{path}?max=1&count=true")).await;
    assert_eq!(counted.status, StatusCode::OK, "{}", counted.body);
    assert_eq!(read_members(&counted, "id").len(), 1);
    assert_eq!(counted.body["total"], 3);
    assert!(started.read(path).await.body.get("total").is_none());
}

#[actix_web::test]
async fn a_list_a_bound_on_writes_keeps_short_is_every_item_alone_and_refuses_any_parameter() {
    let started = start().await;
    let ada = create_person(
        &started.product,
        started.scope,
        "ada",
        "correct horse battery",
    )
    .await;
    grant_many_roles(&started.product, started.scope, ada.id, 3).await;

    for path in [
        "/admin/v1/realms/acme/keys".to_owned(),
        "/admin/v1/realms/acme/clients/operator/mappers".to_owned(),
        "/admin/v1/realms/acme/clients/operator/policies".to_owned(),
        format!("/admin/v1/realms/acme/users/{}/roles", ada.id),
    ] {
        let listed = started.read(&path).await;
        assert_eq!(listed.status, StatusCode::OK, "{path}: {}", listed.body);
        let members: Vec<&String> = listed
            .body
            .as_object()
            .unwrap_or_else(|| panic!("{path}: {}", listed.body))
            .keys()
            .collect();
        assert_eq!(members, ["items"], "{path}: neither a window nor a total");
        for asked in ["max=5", "first=0", "sort=name", "total=true"] {
            assert_problem(
                &started.read(&format!("{path}?{asked}")).await,
                "platform.request_invalid",
            );
        }
    }
    let held = started
        .read(&format!("/admin/v1/realms/acme/users/{}/roles", ada.id))
        .await;
    assert_eq!(read_members(&held, "name").len(), 3);
}

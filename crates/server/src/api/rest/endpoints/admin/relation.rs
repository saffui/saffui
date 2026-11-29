//! The schema of relations of a realm, the relations it keeps, and the
//! clients that guard its types. An object is written `type:id`, a subject
//! `type:id` or `type:id#member`.

use actix_web::dev::JsonBody;
use actix_web::{HttpRequest, HttpResponse, delete, get, put, web};
use api::{
    ListParameters, NewRelationSchema, RelationSchemaView, SchemaFaultView, WrittenRelationSchema,
};
use saffui_core::app::App as Product;
use saffui_core::authz::capability::Capability;
use saffui_core::authz::relations::schema::SCHEMA_MAX_BYTES;
use saffui_core::authz::relations::{
    self, RelationTuple, SchemaRefusal, read_object, read_subject,
};
use saffui_core::error::{ErrorCode, Failure};
use saffui_core::instant::write_instant;

use super::listing::{answer_page, bound_window, is_counted, refuse_order};
use crate::error::{render_failure, render_schema_faults, render_unreadable_json};
use crate::extract::admin::Caller;
use crate::middleware::admin_guard::RequireCapability;

#[get(
    "/admin/v1/realms/{realm}/relations/schema",
    wrap = "RequireCapability(Capability::PolicyRead)"
)]
pub async fn read_schema(caller: Caller, product: web::Data<Product>) -> HttpResponse {
    match relations::read_relation_schema(&product, caller.scope).await {
        Ok(Some(stored)) => {
            let types = stored
                .open()
                .map(|compiled| compiled.types.into_keys().collect())
                .unwrap_or_default();
            HttpResponse::Ok().json(RelationSchemaView {
                source: stored.source,
                types,
                written_at: write_instant(stored.written_at),
            })
        }
        Ok(None) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// The largest body a schema is written in: a source at its bound, each byte
/// of it escaped to six, as `\u0026` is for `&` by an encoder that escapes
/// for HTML, the most an escape of JSON takes for one byte, and room for the
/// object around it.
const SCHEMA_BODY_LIMIT: usize = 6 * SCHEMA_MAX_BYTES + 1024;

/// Read past the limit of the plane, which a source at its bound outgrows
/// once escaped: the guard has let the caller through before the body is read.
#[put(
    "/admin/v1/realms/{realm}/relations/schema",
    wrap = "RequireCapability(Capability::PolicyWrite)"
)]
pub async fn write_schema(
    caller: Caller,
    product: web::Data<Product>,
    request: HttpRequest,
    payload: web::Payload,
) -> HttpResponse {
    let mut payload = payload.into_inner();
    let read = JsonBody::<NewRelationSchema>::new(&request, &mut payload, None, true)
        .limit(SCHEMA_BODY_LIMIT)
        .await;
    let wanted = match read {
        Ok(wanted) => wanted,
        Err(unreadable) => return render_unreadable_json(&unreadable, &request),
    };
    match relations::write_relation_schema(&product, &caller, &wanted.source).await {
        Ok((compiled, removed)) => HttpResponse::Ok().json(WrittenRelationSchema {
            relations_removed: removed,
            types: compiled.types.into_keys().collect(),
        }),
        Err(SchemaRefusal::Faults(faults)) => {
            let shown = faults
                .shown
                .into_iter()
                .map(|fault| SchemaFaultView {
                    line: fault.line,
                    message: fault.message,
                })
                .collect();
            render_schema_faults(shown, faults.not_shown)
        }
        Err(SchemaRefusal::Failed(failure)) => render_failure(&failure),
    }
}

fn read_tuple(object: &str, relation: &str, subject: &str) -> Option<RelationTuple> {
    Some(RelationTuple {
        object: read_object(object)?,
        relation: relation.to_owned(),
        subject: read_subject(subject)?,
    })
}

/// The subjects a relation of an object names, a page at a time: the first
/// 100 500 are reached, past the thousand a decision walks.
#[get(
    "/admin/v1/realms/{realm}/relations/{object}/{relation}",
    wrap = "RequireCapability(Capability::PolicyRead)"
)]
pub async fn list_relations(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
    parameters: web::Query<ListParameters>,
) -> HttpResponse {
    let (_realm, object, relation) = path.into_inner();
    let Some(object) = read_object(&object) else {
        return render_failure(&Failure::new(ErrorCode::RelationInvalid));
    };
    let listed = async {
        let window = bound_window(&parameters)?;
        refuse_order(&parameters)?;
        let counted = is_counted(&parameters);
        let (subjects, total) = relations::list_relation_subjects(
            &product,
            caller.scope,
            &object,
            &relation,
            window,
            counted,
        )
        .await?;
        Ok::<_, Failure>((window, subjects, total))
    }
    .await;
    match listed {
        Ok((window, subjects, total)) => {
            let items: Vec<String> = subjects
                .iter()
                .map(|subject| {
                    let member = subject
                        .member
                        .as_deref()
                        .map_or_else(String::new, |member| format!("#{member}"));
                    format!(
                        "{}:{}{member}",
                        subject.object.object_type, subject.object.object_id
                    )
                })
                .collect();
            answer_page(window, items, total)
        }
        Err(failure) => render_failure(&failure),
    }
}

#[put(
    "/admin/v1/realms/{realm}/relations/{object}/{relation}/{subject}",
    wrap = "RequireCapability(Capability::PolicyWrite)"
)]
pub async fn write_relation(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String, String)>,
) -> HttpResponse {
    let (_realm, object, relation, subject) = path.into_inner();
    let Some(tuple) = read_tuple(&object, &relation, &subject) else {
        return render_failure(&Failure::new(ErrorCode::RelationInvalid));
    };
    match relations::write_relation(&product, &caller, &tuple).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

#[delete(
    "/admin/v1/realms/{realm}/relations/{object}/{relation}/{subject}",
    wrap = "RequireCapability(Capability::PolicyWrite)"
)]
pub async fn delete_relation(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String, String)>,
) -> HttpResponse {
    let (_realm, object, relation, subject) = path.into_inner();
    let Some(tuple) = read_tuple(&object, &relation, &subject) else {
        return render_failure(&Failure::new(ErrorCode::RelationNotFound));
    };
    match relations::delete_relation(&product, &caller, &tuple).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

/// The clients that guard a type, a page at a time.
#[get(
    "/admin/v1/realms/{realm}/relations/types/{type}/guards",
    wrap = "RequireCapability(Capability::PolicyRead)"
)]
pub async fn list_guards(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String)>,
    parameters: web::Query<ListParameters>,
) -> HttpResponse {
    let (_realm, object_type) = path.into_inner();
    let listed = async {
        let window = bound_window(&parameters)?;
        refuse_order(&parameters)?;
        let counted = is_counted(&parameters);
        let (clients, total) =
            relations::list_relation_guards(&product, caller.scope, &object_type, window, counted)
                .await?;
        Ok::<_, Failure>((window, clients, total))
    }
    .await;
    match listed {
        Ok((window, clients, total)) => answer_page(window, clients, total),
        Err(failure) => render_failure(&failure),
    }
}

#[put(
    "/admin/v1/realms/{realm}/relations/types/{type}/guards/{client}",
    wrap = "RequireCapability(Capability::PolicyWrite)"
)]
pub async fn write_guard(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
) -> HttpResponse {
    let (_realm, object_type, client_id) = path.into_inner();
    match relations::write_relation_guard(&product, &caller, &object_type, &client_id).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

#[delete(
    "/admin/v1/realms/{realm}/relations/types/{type}/guards/{client}",
    wrap = "RequireCapability(Capability::PolicyWrite)"
)]
pub async fn delete_guard(
    caller: Caller,
    product: web::Data<Product>,
    path: web::Path<(String, String, String)>,
) -> HttpResponse {
    let (_realm, object_type, client_id) = path.into_inner();
    match relations::delete_relation_guard(&product, &caller, &object_type, &client_id).await {
        Ok(()) => HttpResponse::NoContent().finish(),
        Err(failure) => render_failure(&failure),
    }
}

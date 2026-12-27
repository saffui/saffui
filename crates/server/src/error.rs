//! Where a refusal of the core becomes the body of a response, the hosted
//! pages aside: a page refuses with a page of its own, or with no body when
//! it cannot be drawn, when an answer cannot be sent to the client, or when a
//! logout is posted from another site. The code of the catalog is the only
//! source of the status and of the title: the detail goes to the journal and
//! never leaves. A refusal that OAuth or the registration of clients writes
//! is told in their words; any other refusal of the data plane, a query
//! string a page cannot read included, is a problem (RFC 9457).

use std::io;

use actix_web::error::{InternalError, JsonPayloadError, PayloadError, QueryPayloadError};
use actix_web::http::StatusCode;
use actix_web::http::header::{CACHE_CONTROL, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE};
use actix_web::{HttpMessage, HttpRequest, HttpResponse, HttpResponseBuilder};
use api::{Problem, ProblemWithFaults, SchemaFaultView};
use saffui_core::authz::admin::AdminCaller;
use saffui_core::authz::admin_brake::BrakeRefusal;
use saffui_core::error::{ErrorCode, ErrorKind, Failure};
use saffui_core::oidc::errors::{OAuthError, OAuthFailure};
use saffui_core::oidc::registration::{RegistrationError, RegistrationFailure};
use serde::Serialize;

/// The media type of a problem (RFC 9457, section 3).
const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";

fn choose_status(kind: ErrorKind) -> StatusCode {
    match kind {
        ErrorKind::Invalid => StatusCode::BAD_REQUEST,
        ErrorKind::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorKind::MediaTypeUnsupported => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ErrorKind::Unauthenticated => StatusCode::UNAUTHORIZED,
        ErrorKind::Forbidden => StatusCode::FORBIDDEN,
        ErrorKind::NotFound => StatusCode::NOT_FOUND,
        ErrorKind::Conflict => StatusCode::CONFLICT,
        // A database that is down is never the caller's fault.
        ErrorKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorKind::TooFrequent => StatusCode::TOO_MANY_REQUESTS,
        ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// How the journal tells a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Journaled {
    /// The service failed, or the chain of a realm was changed behind it.
    AsError,
    /// A client met a bound its own setting reaches, or the node one of its
    /// reads, or asked for what this node does not serve: the detail names
    /// it.
    AsWarning,
    Not,
}

fn choose_journaling(code: ErrorCode) -> Journaled {
    match (code, code.kind()) {
        (
            ErrorCode::ClaimsTooLarge
            | ErrorCode::HeldTooMany
            | ErrorCode::ClientDocumentsBusy
            | ErrorCode::FeatureOff,
            _,
        ) => Journaled::AsWarning,
        (ErrorCode::AuditChainBroken, _) | (_, ErrorKind::Unavailable | ErrorKind::Internal) => {
            Journaled::AsError
        }
        _ => Journaled::Not,
    }
}

/// Writes a refusal to the journal, the detail included, when it is one to tell.
fn journal_failure(failure: &Failure) {
    let (code, detail) = (failure.code.slug(), failure.detail.as_deref());
    match choose_journaling(failure.code) {
        Journaled::AsError => tracing::error!(code, detail, "a request failed"),
        Journaled::AsWarning => tracing::warn!(code, detail, "a request met a bound"),
        Journaled::Not => {}
    }
}

/// The problem a code is told in, and the status it is sent with, the one
/// its `status` says.
fn describe_problem(code: ErrorCode) -> (StatusCode, Problem) {
    let status = choose_status(code.kind());
    let problem = Problem::new(code.slug(), code.number(), code.message(), status.as_u16());
    (status, problem)
}

/// Begins the answer of a problem: its status, its media type, and the
/// scheme a caller that was not authenticated is told to come back with.
fn begin_problem(code: ErrorCode, status: StatusCode) -> HttpResponseBuilder {
    let mut response = HttpResponse::build(status);
    // Before the body is written: `json` keeps a media type already set.
    response.content_type(PROBLEM_MEDIA_TYPE);
    if code.kind() == ErrorKind::Unauthenticated {
        response.insert_header((WWW_AUTHENTICATE, "Bearer"));
    }
    response
}

/// Renders a refusal as a problem.
pub(crate) fn render_failure(failure: &Failure) -> HttpResponse {
    journal_failure(failure);
    let (status, problem) = describe_problem(failure.code);
    begin_problem(failure.code, status).json(problem)
}

/// Renders a call the brake of the administration plane refused, with how
/// many seconds to wait before another (RFC 9110, section 10.2.3). Nothing
/// is told per refusal: the brake tells the journal once a minute.
pub(crate) fn render_brake_refusal(refusal: &BrakeRefusal) -> HttpResponse {
    let (status, problem) = describe_problem(refusal.code);
    begin_problem(refusal.code, status)
        .insert_header((RETRY_AFTER, refusal.retry_after))
        .json(problem)
}

/// Renders a schema of relations refused for its faults: the faults are the
/// answer, an administrator reads them to mend the schema.
pub(crate) fn render_schema_faults(faults: Vec<SchemaFaultView>, not_shown: usize) -> HttpResponse {
    let code = ErrorCode::RelationSchemaInvalid;
    let (status, problem) = describe_problem(code);
    begin_problem(code, status).json(ProblemWithFaults {
        problem,
        faults,
        faults_not_shown: (not_shown > 0).then_some(not_shown),
    })
}

/// The code a JSON body that cannot be read is refused with: HTTP has a
/// status of its own for a body too large and for one in another media type.
fn choose_json_refusal(error: &JsonPayloadError) -> ErrorCode {
    match error {
        JsonPayloadError::OverflowKnownLength { .. } | JsonPayloadError::Overflow { .. } => {
            ErrorCode::RequestTooLarge
        }
        JsonPayloadError::ContentType => ErrorCode::MediaTypeUnsupported,
        // A variant the framework adds later is a request that is wrong, as any other.
        _ => ErrorCode::RequestInvalid,
    }
}

/// Tells the journal where the body of an administrator the guard let
/// through stopped reading as JSON, under its realm and its route, never
/// what it said: the text of the error can repeat a value sent. Nothing is
/// told of another caller: a line anyone can cause would fill the journal.
/// A body that did not come in time is told the same way.
fn journal_unreadable_json(error: &JsonPayloadError, request: &HttpRequest) {
    let extensions = request.extensions();
    let Some(caller) = extensions.get::<AdminCaller>() else {
        return;
    };
    let (realm, route) = (caller.realm.as_str(), request.match_pattern());
    match error {
        JsonPayloadError::Deserialize(cause) => tracing::info!(
            realm,
            route,
            category = ?cause.classify(),
            line = cause.line(),
            column = cause.column(),
            "a JSON body could not be read"
        ),
        JsonPayloadError::Payload(PayloadError::Io(cause))
            if cause.kind() == io::ErrorKind::TimedOut =>
        {
            tracing::info!(realm, route, "a body did not come in time");
        }
        _ => {}
    }
}

/// Renders a JSON body that cannot be read.
pub(crate) fn render_unreadable_json(
    error: &JsonPayloadError,
    request: &HttpRequest,
) -> HttpResponse {
    journal_unreadable_json(error, request);
    render_failure(&choose_json_refusal(error).into())
}

/// A JSON body that cannot be read, on the data plane. The error is not
/// kept behind the answer: its text can repeat what was sent.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the framework hands an error handler its error by value"
)]
pub(crate) fn refuse_unreadable_json(
    error: JsonPayloadError,
    request: &HttpRequest,
) -> actix_web::Error {
    let refusal = render_unreadable_json(&error, request);
    InternalError::from_response("a JSON body that cannot be read", refusal).into()
}

/// A query string that cannot be read, on the data plane. The error is not
/// kept behind the answer: its text can repeat what was sent.
pub(crate) fn refuse_unreadable_query(
    _error: QueryPayloadError,
    _request: &HttpRequest,
) -> actix_web::Error {
    let refusal = render_failure(&ErrorCode::RequestInvalid.into());
    InternalError::from_response("a query string that cannot be read", refusal).into()
}

/// What the data plane answers for a path it serves nothing at, or a
/// method it does not serve there.
pub(crate) async fn refuse_unknown_route() -> HttpResponse {
    render_failure(&ErrorCode::RouteUnknown.into())
}

#[derive(Serialize)]
struct OAuthErrorBody {
    error: &'static str,
    error_description: &'static str,
}

/// Renders a refusal in the dialect of the protocol plane (RFC 6749). Nothing
/// a token endpoint answers may be kept by a cache, a refusal included.
pub(crate) fn render_protocol_failure(
    failure: &OAuthFailure,
    asked_with_basic: bool,
) -> HttpResponse {
    let status = match failure.error {
        OAuthError::InvalidClient => StatusCode::UNAUTHORIZED,
        OAuthError::ServerError => StatusCode::INTERNAL_SERVER_ERROR,
        OAuthError::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    journal_failure(&failure.cause);
    let mut response = HttpResponse::build(status);
    response
        .insert_header((CACHE_CONTROL, "no-store"))
        .insert_header((PRAGMA, "no-cache"));
    // A client that tried the Basic scheme is told which scheme failed.
    if failure.error == OAuthError::InvalidClient && asked_with_basic {
        response.insert_header((WWW_AUTHENTICATE, "Basic"));
    }
    response.json(OAuthErrorBody {
        error: failure.error.name(),
        error_description: failure.describe(),
    })
}

/// Renders a refusal of the registration endpoints (RFC 7591, section
/// 3.2.2, and RFC 7592, section 2), never kept by a cache. The message of
/// the catalog names what was refused, never a value the client sent.
pub(crate) fn render_registration_failure(failure: &RegistrationFailure) -> HttpResponse {
    let status = match failure.error {
        RegistrationError::InvalidToken => StatusCode::UNAUTHORIZED,
        RegistrationError::AccessDenied => StatusCode::FORBIDDEN,
        RegistrationError::ServerError => StatusCode::INTERNAL_SERVER_ERROR,
        RegistrationError::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        RegistrationError::InvalidRedirectUri
        | RegistrationError::InvalidClientMetadata
        | RegistrationError::InvalidSoftwareStatement => StatusCode::BAD_REQUEST,
    };
    journal_failure(&failure.cause);
    let mut response = HttpResponse::build(status);
    response
        .insert_header((CACHE_CONTROL, "no-store"))
        .insert_header((PRAGMA, "no-cache"));
    if failure.error == RegistrationError::InvalidToken {
        response.insert_header((WWW_AUTHENTICATE, "Bearer error=\"invalid_token\""));
    }
    response.json(OAuthErrorBody {
        error: failure.error.name(),
        error_description: failure.cause.code.message(),
    })
}

#[cfg(test)]
mod tests {
    use api::PROBLEM_TYPE_BASE;
    use saffui_core::error::ErrorCode;

    use super::{Journaled, choose_journaling, describe_problem};

    #[test]
    fn every_code_of_the_catalog_is_a_problem_typed_by_its_code_under_the_base() {
        for code in ErrorCode::ALL {
            let (status, problem) = describe_problem(code);

            assert_eq!(
                problem.problem_type,
                format!("{PROBLEM_TYPE_BASE}{}", code.slug()),
                "{code:?}"
            );
            assert_eq!(problem.status, status.as_u16(), "{code:?}");
            assert_eq!(
                (
                    problem.code.as_str(),
                    problem.error_code,
                    problem.title.as_str()
                ),
                (code.slug(), code.number(), code.message()),
                "{code:?}"
            );
            // Written into the type as it is: nothing in it needs escaping in a URI.
            assert!(
                code.slug()
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || b"._".contains(&byte)),
                "{}",
                code.slug()
            );
        }
    }

    #[test]
    fn a_failure_of_the_service_is_an_error_a_bound_a_client_meets_a_warning() {
        assert_eq!(
            choose_journaling(ErrorCode::StorageUnavailable),
            Journaled::AsError
        );
        assert_eq!(choose_journaling(ErrorCode::Internal), Journaled::AsError);
        assert_eq!(
            choose_journaling(ErrorCode::AuditChainBroken),
            Journaled::AsError,
            "a chain that does not hold is told to whoever runs the node"
        );
        for bound in [
            ErrorCode::ClaimsTooLarge,
            ErrorCode::HeldTooMany,
            ErrorCode::ClientDocumentsBusy,
            ErrorCode::FeatureOff,
        ] {
            assert_eq!(choose_journaling(bound), Journaled::AsWarning, "{bound:?}");
        }
        for refusal in [ErrorCode::RequestInvalid, ErrorCode::TokenInvalid] {
            assert_eq!(choose_journaling(refusal), Journaled::Not, "{refusal:?}");
        }
    }
}

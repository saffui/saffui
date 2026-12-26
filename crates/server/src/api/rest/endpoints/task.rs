use saffui_core::error::{ErrorCode, Failure};

/// Waits for `work` in a task of its own, which holds what it was given, the
/// places of the call included: one cut meanwhile does not stop it.
pub(super) async fn run_in_a_task(
    work: impl Future<Output = Result<(), Failure>> + 'static,
) -> Result<(), Failure> {
    let done = actix_web::rt::spawn(work).await;
    done.map_err(|_| Failure::with_detail(ErrorCode::Internal, "a task ended unanswered"))?
}

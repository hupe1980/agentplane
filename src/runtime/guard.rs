//! Keep synchronous policy evaluation off the executor. A timed-out worker
//! retains its slot until it exits and never owns a dispatch capability.
use crate::core::{PolicyDecision, PolicyEngine};
use crate::policy::requests::GatedRequest;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;

static WORKERS: Semaphore = Semaphore::const_new(64);

pub(super) async fn evaluate(
    engine: &Arc<dyn PolicyEngine>,
    request: GatedRequest,
) -> PolicyDecision {
    let Ok(slot) = WORKERS.try_acquire() else {
        return PolicyDecision::malformed("policy evaluation capacity exhausted");
    };
    let engine = Arc::clone(engine);
    let mut task = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        engine.authorize(&request.as_request())
    });
    match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
        Ok(Ok(decision)) => decision,
        Ok(Err(_)) => PolicyDecision::malformed("policy evaluation failed"),
        Err(_) => {
            task.abort();
            PolicyDecision::malformed("policy evaluation timed out")
        }
    }
}

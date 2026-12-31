//! Policy evaluation off the executor, under a deadline.
use crate::core::{PolicyDecision, PolicyEngine};
use crate::policy::requests::GatedRequest;
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;

/// Evaluations one runtime runs at once.
const WORKERS: usize = 64;

/// How long a request may wait for a worker and be evaluated.
const DEADLINE: Duration = Duration::from_secs(2);

/// A runtime's policy engine and the workers it is asked on.
///
/// An evaluation that passes the deadline is refused and keeps its worker
/// until it returns, so a hung engine cannot take more than its own runtime's
/// workers.
#[derive(Debug, Clone)]
pub(crate) struct PolicyGuard {
    engine: Arc<dyn PolicyEngine>,
    workers: Arc<Semaphore>,
}

impl PolicyGuard {
    pub(super) fn new(engine: Arc<dyn PolicyEngine>) -> Self {
        Self {
            engine,
            workers: Arc::new(Semaphore::new(WORKERS)),
        }
    }

    pub(super) const fn engine(&self) -> &Arc<dyn PolicyEngine> {
        &self.engine
    }

    /// The engine's decision, or a refusal when it cannot give one in time.
    pub(super) async fn evaluate(&self, request: GatedRequest) -> PolicyDecision {
        let deadline = tokio::time::Instant::now() + DEADLINE;
        // A burst waits its turn: refusing at once would end runs over load
        // the engine clears in milliseconds.
        let Ok(Ok(slot)) =
            tokio::time::timeout_at(deadline, Arc::clone(&self.workers).acquire_owned()).await
        else {
            return PolicyDecision::malformed("policy evaluation capacity exhausted");
        };
        let engine = Arc::clone(&self.engine);
        let task = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            engine.authorize(&request.as_request())
        });
        match tokio::time::timeout_at(deadline, task).await {
            Ok(Ok(decision)) => decision,
            Ok(Err(_)) => PolicyDecision::malformed("policy evaluation failed"),
            Err(_) => PolicyDecision::malformed("policy evaluation timed out"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{PolicyBundleIdentity, PolicyRequest};

    #[derive(Debug)]
    struct Slow(Duration);
    impl PolicyEngine for Slow {
        fn authorize(&self, _: &PolicyRequest<'_>) -> PolicyDecision {
            std::thread::sleep(self.0);
            PolicyDecision::Permit
        }
        fn bundle(&self) -> PolicyBundleIdentity {
            PolicyBundleIdentity::new(crate::core::Digest::of(b"slow"), "test/slow")
        }
    }

    fn request() -> GatedRequest {
        crate::policy::requests::effect(
            &crate::policy::requests::Acting {
                tenant: "t",
                capability: "c",
                agent: None,
                chain: None,
            },
            crate::core::RunId::generate(),
            crate::core::StepId(1),
            "k",
            &serde_json::Value::Null,
            false,
            None,
        )
    }

    /// More requests than workers are answered, not refused.
    #[tokio::test]
    async fn a_burst_waits_for_a_worker() {
        let guard = PolicyGuard {
            engine: Arc::new(Slow(Duration::from_millis(20))),
            workers: Arc::new(Semaphore::new(1)),
        };
        let asked: Vec<_> = (0..4)
            .map(|_| {
                let guard = guard.clone();
                tokio::spawn(async move { guard.evaluate(request()).await })
            })
            .collect();
        for one in asked {
            let decision = one.await.expect("joins");
            assert!(decision.reason().is_none(), "refused: {decision:?}");
        }
    }

    /// A hung evaluation is refused in time and holds only its own runtime's
    /// workers.
    #[tokio::test]
    async fn a_hung_engine_is_refused_and_stays_with_its_own_runtime() {
        let hung = PolicyGuard {
            engine: Arc::new(Slow(Duration::from_millis(4500))),
            workers: Arc::new(Semaphore::new(1)),
        };
        let first = hung.evaluate(request()).await;
        assert!(first.reason().is_some_and(|r| r.contains("timed out")));
        let second = hung.evaluate(request()).await;
        assert!(second.reason().is_some_and(|r| r.contains("capacity")));
        let healthy = PolicyGuard::new(Arc::new(Slow(Duration::ZERO)));
        assert!(healthy.evaluate(request()).await.reason().is_none());
    }
}

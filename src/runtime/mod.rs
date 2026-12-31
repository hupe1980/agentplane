//! Execution: the step context, the effect protocol, and the executor.

mod attention;
pub mod batch;
mod build_error;
mod ctx;
#[cfg(feature = "manifest")]
mod declarative;
mod drain;
#[cfg(feature = "manifest")]
pub use declarative::PREVIEW_EVIDENCE_BYTES;
pub mod effects;
mod executor;
pub mod group;
mod guard;
pub mod metrics;
mod pass_journal;
#[cfg(feature = "manifest")]
mod reach;
pub mod replay_only;
mod sweeper;
pub mod telemetry;
mod verdict;

pub use attention::{Attention, Condition, Remedy, SUBJECTS_LISTED};
pub use batch::BatchSpec;
pub use build_error::BuildError;
pub use ctx::{BuildsEffect, Mode, Started, StepCtx};
pub use drain::DrainReport;
#[cfg(feature = "manifest")]
pub use executor::Agent;
pub(crate) use executor::LEASE_FREE_EPOCH;
#[cfg(feature = "manifest")]
pub use executor::RunStreamObserver;
/// Shared variants for resume, sealing and A2A mapping tests.
#[cfg(test)]
pub(crate) use executor::every_status;
/// The operator API and restore must interpret a recorded ending identically.
/// Embedders use [`Runtime::recorded_outcome`].
pub(crate) use executor::observed_status;
#[cfg(all(test, feature = "a2a-server"))]
pub(crate) use executor::outcome_ends_task;
pub use executor::{
    ASSESSED_OUTCOME, Admission, ControlLifted, FullBackend, HALT_LIFTED_OUTCOME,
    HOLD_RELEASED_OUTCOME, Keyed, LEASE_TTL, LiveRun, MAX_ADMISSION_KEY_BYTES, MIN_LEASE_TTL,
    OBSERVED_OUTCOME, OUTCOMES_OF_RECORD, RunFailure, RunOutcome, RunRequest, RunStatus, RunTerms,
    Runtime, RuntimeBuilder, SEALED_OUTCOMES, Spawned, StopReceipt, Stores, Target, Unkeyed,
};
#[cfg(any(feature = "a2a-server", feature = "mcp-server"))]
pub(crate) use executor::{ends_for_its_caller, until_first_ending};
pub use group::{EffectGroup, Invariant};
pub use verdict::{CannotReplay, Finding, Verdict};

/// An embedder paired with an index in the same vector space.
/// [`RuntimeBuilder::semantic_memory`] configures the pair for validation at build time.
#[derive(Debug)]
pub struct SemanticMemory {
    pub(crate) embedder: std::sync::Arc<dyn crate::memory::Embedder>,
    pub(crate) retriever: std::sync::Arc<dyn crate::memory::SemanticRetriever>,
}
pub use sweeper::{Redelivered, Saturation, SweepReport, WokenRuns};

//! Shared types and traits for skills, plans, effects and run state.
//!
//! Keep I/O in adapters so the simulator and live runtime can use the same
//! contracts. The dependency checks in `tests/guards/layering.rs` enforce this
//! boundary.

mod assessment;
pub(crate) mod b64;
mod budget;
mod calendar;
pub mod canon;
mod case;
mod cloudevent;
mod content;
pub(crate) mod conversation;
pub use content::{ContentRefusal, ContentVerdict, joined as content_joined};
mod doubt;
mod effect;
pub(crate) mod error;
pub(crate) mod event;
mod id;
mod identity;
mod label;
pub mod merkle;
mod observe;
mod operator;
mod plan;
pub(crate) mod poison;
mod policy;
mod retry;
pub(crate) mod secret;
mod signature;
mod skill;
mod stop;
mod task;
mod tenant;
mod track_record;
pub mod visible;

pub use budget::{Budget, BudgetExceeded, Ceiling, Consumed, Ledger, Spend};
pub use calendar::{Calendar, CalendarError, WallClock};
pub use cloudevent::{
    CONTENT_TYPE as CLOUDEVENT_CONTENT_TYPE, CloudEvent, CloudEventError,
    HEADER_PREFIX as CLOUDEVENT_HEADER_PREFIX, SPEC_VERSION as CLOUDEVENT_SPEC_VERSION,
    is_structured_media_type as is_cloudevent_media_type,
};
pub use signature::{
    CheckpointSigner, DOMAIN_GRADER_VERDICT, DOMAIN_MANIFEST, DOMAIN_PROVENANCE, DOMAIN_RECORD,
    KeyId, KeySignature, SignError, SignatureError, Signer, Verifier, signing_hash,
};
mod quorum;
pub use quorum::{PanelOutcome, Quorum, QuorumError, Tally, Verdict};

mod egress;
pub use egress::{Egress, EgressError};

mod provenance;
pub use provenance::{NS as PROVENANCE_NS, Provenance, ReleasedBy};

pub use assessment::{Assessment, AssessmentError, Assessments, Score};
pub use case::{
    BreachNote, Case, CaseStatus, CaseVersion, CorrelationKey, Deadline, DeadlineSpec,
    DeadlineState, LegalHold, SweptAction,
};
pub use conversation::{CONVERSATION_MESSAGE, Message};
pub use doubt::{Assertion, Doubt, QuarantineDecision, Standing, Undecided};
pub use effect::{
    AnyEffect, CredentialBinding, DeclaredOutput, Effect, EffectDescriptor, GenAiRequest,
    GenAiResponse, GroupOutcome, Reconciliation, Recovery,
};
#[cfg(any(feature = "a2a-server", feature = "ag-ui", feature = "mcp-server"))]
pub(crate) use error::withheld_fault;
pub use error::{
    Disposition, EffectError, PolicyError, REFUSED, RuntimeError, SkillError, StepError, StoreError,
};
pub(crate) use event::is_reserved_kind;
pub use event::{
    AwaitSpec, DeadLetter, Delivery, InboundEvent, Subscription, SuspendReason, Timer, origin_key,
    origin_source,
};
pub use id::{
    BatchId, CaseId, Digest, EffectKey, Epoch, MAX_WINDOW_SECONDS, Phase, RunId, Seq, StepId,
    Timestamp, first_instant, format_timestamp, last_instant, seconds_after,
};
pub use identity::{Delegation, DelegationError, MAX_DELEGATION_DEPTH, Principal, Scope};
pub use label::{
    Label, ProtectedField, Release, ReleaseMark, ReleaseScope, Sensitivity, SourceId, SubjectRef,
    Tainted, Trust,
};
pub use observe::{ObservedDecision, ObservedStatus, ObservedStep};
pub use operator::{Basis, Operator, OperatorError};
pub use plan::{ArgSource, Collaboration, PlanError, PlanIR, PlanNode, Topology};
pub use policy::{
    ACTION_ADMIT, ACTION_CONTENT, ACTION_DECLARED, ACTION_EGRESS, ACTION_PERFORM, ACTION_RELEASE,
    ACTIONS, DenyAll, PolicyBundleIdentity, PolicyDecision, PolicyEngine, PolicyRequest,
    PrincipalKind,
};
pub use retry::{RetryPolicy, retry_after_seconds};
pub use secret::Secret;
pub use skill::{Capability, Compensation, Outcome, Skill, SkillDescriptor};
pub use stop::StopMode;
pub(crate) use task::TASK_DECIDED;
pub use task::{
    Ask, ClaimError, Decided, Decision, DeclaredReach, Expiry, Justification, MixedScript,
    OnExpiry, Priority, Reach, ReachGrant, Rendering, Task, TaskId, TaskSpec, TaskState,
    TaskVerdict, Withheld, verdict_fits,
};
pub use tenant::{TenantError, TenantId, erasure_scope};
pub(crate) use track_record::run_window as track_record_window;
pub use track_record::{
    MetricSummary, NumberSummary, Revision, RevisionRecord, Track, TrackRecord,
};

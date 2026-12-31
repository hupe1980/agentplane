//! Append-only, hash-chained history for each run.
//!
//! Recovery, replay, accounting and audit read the same records. The chain
//! links consecutive records. Detecting a missing suffix requires a trusted
//! checkpoint or a separately retained chain head.

mod atomic;
mod calls;
mod conversation;
mod failure;
mod note;
// Unconditional: a build with no key ring still reads an export a sealed
// plane wrote, and must tell a sealed payload from a readable one.
pub mod payload;

mod record;
mod replay;
mod signal;
mod standing;
mod store;
mod upcast;
pub mod view;
mod witness;
#[cfg(feature = "witness-http")]
mod witness_http;

pub use atomic::{AtomicJournal, AtomicResource, AtomicTx, AtomicWork, SqlValue};
pub use calls::{Call, calls};
pub use conversation::{Conversation, Ending, Floor, Line, Speaker, conversation};
pub use failure::{FailedEffect, failed_effect};
pub use note::{NoteSignature, SignedNote, key_id};
pub use record::{
    AgentIdentity, Append, BoundSubject, Record, RecordBody, RecordKind, RecordedOutput,
    SubjectBinding,
};
pub use replay::{
    Divergence, EffectReplay, ReplayCursor, StepCursor, Unconsumed, undecided_effects,
};
pub use signal::{AppendSignals, AppendWatch};
pub use standing::standing_effects;
pub(crate) use standing::{COMPENSATED, Touch, touches, undone_steps};
pub use store::{
    Cancellation, Checkpoint, FeedCursor, FeedPage, Head, Inclusion, JournalStore, Lease,
    WaitingRun,
};
pub use upcast::{Identity, Upcaster, current_upcaster};
pub use witness::{
    Anchor, Cosignature, CosignedCheckpoint, MemoryWitness, QuorumOutcome, SplitView, Witness,
    WitnessError, WitnessQuorum, WitnessTime, cosign_quorum, split_views,
};
#[cfg(feature = "witness-http")]
pub use witness_http::{HttpWitness, LogKey, TrustedWitness, WitnessReader, cosignatures_in};

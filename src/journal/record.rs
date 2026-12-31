//! Journal records and the hash chain.
//!
//! # The wire-bytes rule
//!
//! A record is hashed over the exact bytes that were written, and those bytes
//! are what the store keeps. Verification never re-serializes, and *upcasting an
//! old record to a new shape never changes its hash*.
//!
//! This is subtle and load-bearing. If the chain were computed over the upcast
//! form, then the first time a record schema changed, every historical hash
//! would change with it — silently destroying tamper evidence for all past
//! records, which is precisely the property the chain exists to provide.
//! Upcasting is a read-time view; the chain is over history as written.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::{
    CaseId, Compensation, DeadlineState, Digest, Disposition, EffectDescriptor, EffectKey, Epoch,
    KeySignature, Label, Phase, PolicyBundleIdentity, Principal, Recovery, RunId, Seq,
    SignatureError, Signer, Spend, StepId, StoreError, Timestamp, Verifier, canon,
};

/// Which declaration governed a run.
///
/// Name and version say *what to look for*; the digest says *what it said*. Only
/// the last of those survives the file being edited, which is why all three are
/// recorded rather than a reference that has to be resolved against a registry
/// that may no longer hold that version — or may be the compromised party.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIdentity {
    /// `metadata.name` from the manifest.
    pub name: String,
    /// `metadata.version` from the manifest.
    pub version: String,
    /// The digest over the manifest's canonical bytes.
    pub digest: Digest,
    /// Who vouched for this declaration, when it came from a verified registry
    /// resolution rather than a parsed file.
    ///
    /// The stable, unforgeable grouping. A workload identity is per-instance and
    /// a digest names one revision, so neither is what a rule about *a set of
    /// agents* wants; a name or role is a string the manifest author typed.
    /// `None` means nobody vouched — which is a fact worth recording, not a
    /// blank to be read as "trusted".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<crate::core::KeyId>,
}

/// What a completed execution returned, including an explicit JSON null.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedOutput {
    Absent,
    Returned(Value),
}

impl RecordedOutput {
    pub(crate) fn value(&self) -> Option<&Value> {
        match self {
            Self::Absent => None,
            Self::Returned(value) => Some(value),
        }
    }
}

/// The typed view of a record's `(kind, version, payload)`.
///
/// Serialized as an internally-tagged enum so the payload stays inspectable in
/// the database and in an audit export without this crate present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "PascalCase", deny_unknown_fields)]
#[non_exhaustive]
pub enum RecordKind {
    /// A run was admitted: identity bound, budget reserved, input labeled.
    RunAdmitted {
        /// The capability this run was asked for.
        ///
        /// A capability, and named as one. *Who* ran is
        /// [`governed_by`](#variant.RunAdmitted.field.governed_by) and the
        /// `IdentityBound` record beside it — this is *what was asked*, and in
        /// the one record where "who did this" is the question, the two must
        /// not answer to the same field name.
        capability: String,
        /// Which declared agent governed this run, if a declared one did.
        ///
        /// `None` means the run was served by a skill registered directly on the
        /// plane, with no manifest — a legitimate shape, and worth telling apart
        /// from a governed run rather than leaving both blank.
        ///
        /// This is what makes *"which declaration governed this run"* answerable
        /// from the journal years later. The digest is the load-bearing part:
        /// a name and version identify a file that may since have been edited,
        /// and only the digest pins what it actually said — including the system
        /// prompt, which is inside it.
        ///
        /// Boxed for the enum's sake, invisibly to the wire: this variant is
        /// one of the largest in the journal's vocabulary, and every record
        /// in every run pays its size in memory whether admitted or not.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        governed_by: Option<Box<AgentIdentity>>,
        input: Value,
        /// What the input's label was at admission.
        ///
        /// Journaled because a replay must reproduce it. Recomputing would give
        /// whatever today's caller would have said, so a run started from a
        /// specialist's untrusted answer would replay as trusted and every taint
        /// gate downstream would reach a different verdict than the live run.
        ///
        /// Required rather than defaulted: a missing label read as *trusted* is
        /// the failure this field exists to remove.
        input_label: crate::core::Label,
        /// The input's field labels at admission, by JSON Pointer: what
        /// [`Tainted::object`](crate::core::Tainted::object) assembled.
        ///
        /// Journaled for the reason the root label is: a trusted `/system`
        /// admitted beside an untrusted `/messages` must read back trusted,
        /// live and in replay. Clear, as `Released.field_labels` is.
        ///
        /// Absent when the input carried none. Absence fails closed: every
        /// field inherits the root label, which is the join of them all.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        input_field_labels: BTreeMap<String, Label>,
        /// Which complete policy bundle governed this run, if any.
        ///
        /// `None` means no engine was configured — a fact worth recording,
        /// because "was policy switched on for this run" should be answerable
        /// from the journal years later rather than from someone's memory of how
        /// the deployment was wired. Journaled once here rather than per
        /// decision: this is an audit question, not a replay one.
        ///
        /// Boxed as `governed_by` is, for the same reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_bundle: Option<Box<PolicyBundleIdentity>>,
        /// Which canonicalization rule produced this run's derived digests.
        ///
        /// Journaled once, here, because it is a property of the whole run and
        /// replay needs it before it recomputes anything. Deliberately
        /// **required**: a record without it is malformed, because reading
        /// absence as "today's rule" is the one wrong answer available.
        ///
        /// Names the whole derivation: the canonicalization rule *and* the
        /// digest algorithm applied to it. See
        /// [`canon::VERSION`](crate::core::canon::VERSION) for what the
        /// distinction buys — a run under another rule is *unverifiable*, not
        /// *divergent*, and reporting the second for the first quarantines
        /// healthy history.
        canon: u16,
        /// The admission key this run claimed, if it was admitted idempotently.
        ///
        /// The **claim itself**, not a copy of one: the store derives its
        /// `(tenant, key)` uniqueness index from this field inside `append`, so
        /// the key is taken exactly when the run becomes real. A ledger written
        /// before the append could instead strand the key over a run that never
        /// existed.
        ///
        /// `None` for an ordinary admission. The key must carry its producer —
        /// see [`InboundEvent::dedup_key`](crate::core::InboundEvent::dedup_key).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idempotency_key: Option<String>,
        /// Who asked for this run, when a served surface or an embedder named
        /// them — the authenticated caller, never a value the request body
        /// supplied.
        ///
        /// `None` means nobody was named: a run the plane started itself, or
        /// one an embedder admitted without saying for whom. Every task the
        /// run opens bars this actor from deciding it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admitted_by: Option<String>,
        /// Admitted for a served caller that presented no delegation chain.
        ///
        /// Such a run acts under no chain and is not the plane: it holds no
        /// standing authority, the tenant's included. Recorded rather than
        /// inferred because a run the plane started for itself with no chain
        /// looks the same in every other record, and a resume must draw as the
        /// same holder the live run did.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        served_unchained: bool,
        /// Admitted as the plane itself, under the plane's own chain.
        ///
        /// Nobody on that chain asked for the run, so four-eyes does not bar
        /// them. Recorded rather than compared against the plane's chain: a
        /// served caller may present an equal one, and the resuming plane may
        /// hold another.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        plane_chain: bool,
        /// The sender's id of the message that opened a conversation: the run
        /// waits for its caller's next message after each answer.
        ///
        /// Present when its declaration asks for one and the door that
        /// admitted it can carry a second message. Kept so that the opening
        /// message, sent again, is as recognizable as every later one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation: Option<String>,
    },

    /// A live execution pass began under this record body's fencing epoch.
    ///
    /// Rides the pass's first append to the run — alone just before it when
    /// that append is the conclusion — so it precedes any effect the pass
    /// dispatches, and a pass that writes nothing leaves none. `period` is captured
    /// once so recovery never moves spend across a billing boundary; `release_slot`
    /// distinguishes fresh admission from a resume, which is deliberately not
    /// gated by the concurrency ceiling.
    QuotaPassStarted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        period: Option<String>,
        release_slot: bool,
    },

    /// The plan was compiled from trusted input and frozen.
    ///
    /// From here the plan is an authorization graph: the journal that follows
    /// can be checked against it, down to per-argument provenance.
    PlanFrozen {
        /// Capability per step, for readability in a log listing.
        steps: Vec<String>,
        /// The plan itself, so replay reads it back rather than recompiling.
        ///
        /// Recompiling could produce a different graph — a changed manifest, a
        /// different router — and replay would then verify the run against a
        /// plan that never governed it. The plan is content-addressed, so its
        /// digest is `plan.digest()` recomputed on demand rather than a second
        /// copy stored beside it that a future writer could let disagree.
        plan: Value,
    },

    StepStarted {
        skill: String,
    },
    StepFinished {
        outcome: String,
    },

    /// A run was correlated to a case — either joining an existing one or
    /// opening a new one.
    ///
    /// The case id itself lives in [`RecordBody::case`], which every record in a
    /// case-bound run carries — so the case's whole history is one indexed
    /// range scan, and this variant carries only what is specific to the
    /// binding event.
    ///
    /// Field names here must avoid `kind` (the enum's own serde tag) and `case`
    /// (the body's field), because this variant is flattened into the body and
    /// either collision would silently corrupt the wire format.
    CaseBound {
        case_kind: String,
        opened: bool,
        /// The case's business keys **as they stood when this run bound to it**.
        ///
        /// Recorded rather than looked up, for the reason the case binding
        /// itself is: a resume re-reads history instead of re-correlating,
        /// because a case accumulates keys over months and a later message can
        /// add one. A run that resolved its memory subject from
        /// `$correlation/meter` would otherwise resolve it against a *different*
        /// set on resume, write a second memory under a second subject, and
        /// diverge from its own journal with nothing on the record saying why.
        ///
        /// `#[serde(default)]` because a journal written before bindings existed
        /// has no such field. An empty list is honest there and fails loudly at
        /// the one thing that reads it — resolving a binding — rather than
        /// resolving to something plausible.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        correlation: Vec<crate::core::CorrelationKey>,
    },

    /// An obligation was registered with a **resolved instant**.
    ///
    /// The instant is recorded, not the rule that produced it. Calendars change
    /// — a corrected holiday table, a new regulatory notice — and recomputing on
    /// replay would silently move a legally binding deadline under an audit. The
    /// `calendar_digest` says which ruleset produced this instant, so a changed
    /// rule is visible rather than retroactive.
    DeadlineRegistered {
        name: String,
        #[serde(with = "time::serde::rfc3339")]
        resolved_at: Timestamp,
        calendar_digest: Digest,
    },

    /// An obligation changed state: met, breached, warned, or cancelled.
    DeadlineTransition {
        name: String,
        from: DeadlineState,
        to: DeadlineState,
    },

    /// A run registered interest in a future event and stopped.
    ///
    /// Written **before** the frame is released, so an event arriving in the
    /// same instant finds a durable subscription rather than a gap.
    RunSuspended {
        reason: crate::core::SuspendReason,
    },

    /// Structured reasoning, recorded adjacent to the effects it explains.
    ///
    /// Adjacency is the point. A note sitting next to the action it claims to
    /// justify makes reasoning-versus-action mismatch detectable after the fact
    /// and testable under replay — which a summary written at the end of a run
    /// cannot do.
    Note {
        text: String,
    },

    /// Written **before** the effect is performed. An `EffectStarted` with no
    /// matching terminal record means a crash left the outcome unknown, and the
    /// declared [`Recovery`] decides what happens next — the runtime never
    /// guesses.
    EffectStarted {
        descriptor: EffectDescriptor,
        recovery: Recovery,
        /// Whether the gate treated this call as mutating: the effect's own
        /// claim, widened by a reviewed grant that declares the tool mutating.
        ///
        /// The value the policy request carried, so a verdict re-derived from
        /// the record is asked the question the gate was — an effect a grant
        /// widened reads `true` here even where its catalogue entry says it
        /// only reads.
        mutates: bool,
        /// Which attempt this is, 1-based.
        ///
        /// Also part of the effect key, so attempts do not collide. Recorded
        /// here as well because reading "attempt 3, after 400ms" off a record
        /// beats recomputing hashes to work out how a run reached its fourth
        /// call to the same endpoint.
        attempt: u32,
        /// How long the runtime waited before this attempt, in milliseconds.
        /// Zero on the first.
        backoff_ms: u64,
        /// The label of the value this effect will send, when it binds one.
        ///
        /// Recorded because **authorization consults it**, and a decision whose
        /// inputs are not on the record cannot be re-derived by anyone who was
        /// not there. `agentplane policy check` rebuilds the effect gate's
        /// request from this, the descriptor, `mutates`, the admission and
        /// identity records and a tenant it is told, and evaluates it against
        /// the bundle `RunAdmitted.policy_bundle` names. It cannot rebuild a
        /// call whose arguments are sealed without a key or erased, a step
        /// running a skill other than the admitted one (its declaration is not
        /// recorded), a member of a group that did not commit (a reversal
        /// skipped the gate and is not marked), a durable wait, or a refusal
        /// (`PolicyDenied` records no arguments) — it reports those as not
        /// evaluable rather than as agreeing.
        ///
        /// Absent for `cx.effect`, which binds no value and presents none, so
        /// the ordinary case costs no bytes and hashes identically.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outbound_label: Option<Label>,
        /// How many canonical bytes this effect sent, when it bound a value.
        ///
        /// **Volume is not sensitivity, and nothing else records it**: ten
        /// thousand records labelled `Internal` pass every gate one record
        /// passes. Not a control — a threshold is the deployment's to set — but
        /// the figure that makes such a rule a query over the journal.
        ///
        /// Recorded rather than derived, because `descriptor.args` is sealed
        /// under a key ring and destroyed by erasure while a count is neither:
        /// *how much left* has to stay answerable after *what left* is gone.
        ///
        /// Canonical, so the figure does not move with a serializer's spacing.
        /// Absent for an effect that binds no value, so the ordinary record
        /// hashes identically.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outbound_bytes: Option<u64>,
        /// The declared content rules this value was judged by at the sink,
        /// matched or not, so a reader can tell "passed the rules" from "no
        /// rule applied". Ids only: nothing matched is recorded anywhere.
        ///
        /// Absent where no rule applied.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_rules: Option<Vec<String>>,
        /// Whom the credential this call presented to another party named:
        /// the person the run acts for, nobody, or the plane itself.
        ///
        /// Recorded because whether the far side *could* check who asked is
        /// the audit question, and wiring is not evidence of it. Never the
        /// credential, its digest or its expiry.
        ///
        /// Absent for a call that presents no credential of this plane's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential: Option<crate::core::CredentialBinding>,
    },

    EffectDone {
        output: Value,
        /// Who sent it, when this effect was an awaited inbound event.
        ///
        /// Journaled because the label must be reproducible: a replayed run
        /// rebuilds the awaited value's provenance from this record, and a
        /// source known only to the live delivery would give the two runs
        /// different labels — divergence at every taint gate downstream.
        ///
        /// Absent for every other effect, and absent on records written before
        /// this existed. Absence fails *closed*: the label simply lacks that
        /// provenance, so a field requiring it is refused rather than admitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
        /// The operator who produced it, when the awaited event was a person
        /// on this plane acting rather than a counterparty sending.
        ///
        /// **Clear, while the payload beside it is sealed, and that asymmetry
        /// is the point.** A worklist decision travels as this effect's
        /// output, so without this field the only record of *who approved* is
        /// inside a sealed value — and a lawful erasure of the run's payloads
        /// takes the approver's name with it while leaving the chain readable,
        /// verifiable and auditable. Every operator act that *stops* a run
        /// already names its actor in the clear
        /// ([`RunCancelled`](Self::RunCancelled),
        /// [`QuarantineDecided`](Self::QuarantineDecided),
        /// [`AuthorityWithheld`](Self::AuthorityWithheld),
        /// [`BreakGlass`](Self::BreakGlass),
        /// [`EffectReconciled`](Self::EffectReconciled)); this is the same rule
        /// for the one act that lets a run carry on.
        ///
        /// What stays sealed is the rest of the decision — the reason and any
        /// amendment — because those are free text over the caller's values,
        /// which who decided is not.
        ///
        /// `None` for a counterparty's message, for a timer, and for every
        /// effect that is not an awaited event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<crate::core::Operator>,
        /// What this effect consumed.
        ///
        /// Recorded so replay adds up the same figures the original run did,
        /// and reaches the same budget verdict at the same point.
        #[serde(default, skip_serializing_if = "Spend::is_free_ref")]
        spend: Spend,
        /// The trust and sensitivity this effect declared for its own output.
        ///
        /// Required rather than defaulted, for the same reason
        /// [`RunAdmitted`](Self::RunAdmitted)'s input label is: both halves of a
        /// missing answer here read as *more permissive than the truth*, and a
        /// value silently relabelled trusted or public is the one failure this
        /// field exists to prevent. See
        /// [`DeclaredOutput`](crate::core::DeclaredOutput) for why re-reading
        /// the effect is not equivalent.
        declared: crate::core::DeclaredOutput,
        /// What the declared content rules decided about the output, when one
        /// matched. The value's sensitivity is `declared` joined with it, and
        /// a recorded refusal is the step's answer; a replay reads both from
        /// here and evaluates no rule.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<crate::core::ContentVerdict>,
        /// How long the call took, in milliseconds, as this process measured
        /// it — the wall time a reader asks about, never a run input: replay
        /// reads it back and measures nothing. Absent where nothing was
        /// performed live.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        elapsed_ms: Option<u64>,
    },
    EffectFailed {
        error: String,
        /// What the attempt consumed before it failed.
        ///
        /// Usually nothing. Not nothing for a metered call that died partway —
        /// a model stream bills for what it generated — and recording it is what
        /// makes a replayed run reach the same budget verdict at the same point.
        #[serde(default, skip_serializing_if = "Spend::is_free_ref")]
        spend: Spend,
        /// What the failure says about whether the call reached the outside
        /// world.
        ///
        /// On the record because it is the input to every later decision — the
        /// retry taken at the time, and any operator judgement afterwards. A
        /// message can be reworded; a disposition is a fact about the run.
        disposition: Disposition,
        /// Whether the refusal is an **answer** rather than a fault — the peer
        /// understood the request and said no, so no retry can change it.
        ///
        /// On the record for the same reason the disposition is: the retry
        /// decision is recomputed on replay, and a replay that could not see
        /// this bit would expect a retry the live run never made and report
        /// divergence over a faithful history. Skipped when false, so the
        /// ordinary failure costs no bytes and no hash input.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        permanent: bool,
        /// What could not be reproduced, when the attempt failed on a pinned
        /// read that answered with other content (`blob <digest>`).
        ///
        /// On the record because replay never performs the effect again: the
        /// quarantine the live run reached is reached on replay from this, not
        /// from rewording the error. Absent for every other failure.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unreproducible: Option<String>,
        /// How long the attempt took before it failed, as `EffectDone`'s
        /// figure is measured.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        elapsed_ms: Option<u64>,
        /// The peer's own name for a refusal, where it gave one — a model
        /// provider's error type or code. Kept in the clear: it is an
        /// identifier, bounded at the driver, and it is what tells a refusal
        /// of the account from a refusal of the request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        /// Whether the peer refused the **account** rather than the request —
        /// the driver's verdict, made where the wire was read, since a code
        /// alone cannot always say (Anthropic names an empty credit balance
        /// as it names a malformed request). Kept in the clear like
        /// `permanent`: a reader decides on it without opening the payload,
        /// and a replay answers what the live run answered. Skipped when
        /// false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        account: bool,
    },

    /// A limit refused an operation before it started.
    ///
    /// Written **at the moment of refusal**, because the verdict is history: a
    /// run that stopped here stopped here, whatever budget is in force when it
    /// is replayed. Without this record a replayed run reaches the same point,
    /// finds no history, and reports that the *build* performs more effects
    /// than the record — sending an operator to look for a code change that
    /// does not exist.
    ///
    /// Carries an effect key when a specific operation was refused, and only a
    /// step when the step itself was never admitted.
    BudgetRefused {
        /// Which limit, in the words the operator will act on.
        limit: String,
        /// Where consumption actually reached. "Budget exhausted" alone does
        /// not tell anyone what to raise it to.
        used: String,
        /// Which ceiling, as [`Ceiling::as_str`](crate::core::Ceiling::as_str)
        /// spells it: the setting a person raises. Absent on a record an older
        /// build wrote.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ceiling: Option<String>,
    },

    /// A step the recorded run was refused on was admitted again, under the
    /// ceilings in force at resume.
    ///
    /// Exhaustion is a pause, not a fault: an operator raises the ceiling and
    /// resumes. The resume re-evaluates the recorded step refusal against the
    /// ledger now in force, and when it admits, *that decision* is a fact
    /// about the run and goes on the record — beside the refusal it
    /// supersedes, never instead of it. Without this record a strict replay of
    /// the resumed history stops at the old refusal and reports `Exhausted`
    /// about a run whose own later records show it finishing: the refusal
    /// followed by the continuation would read as divergence.
    ///
    /// Carries the step in the record body, like the refusal it answers.
    BudgetReadmitted {
        /// The ceiling the step was admitted under, in the operator's words —
        /// so "who raised what to let this continue" is answerable from the
        /// chain.
        limit: String,
    },

    /// The authority this run acts under was withdrawn while it was running.
    ///
    /// Written at a step boundary, run-level with no effect key; or at a hop
    /// about to present a credential naming the withdrawn subject, keyed to
    /// that hop, which was not announced. Never between an announcement and
    /// its outcome: stopping there manufactures the in-doubt case the protocol
    /// exists to avoid. A hop's withholding is superseded by that hop's own
    /// later announcement.
    ///
    /// **A pause, so it has a counterpart.** A lift is journaled as
    /// [`AuthorityRestored`](Self::AuthorityRestored) *beside* this record
    /// rather than instead of it, or a strict replay would stop here and report
    /// `withheld` about a run whose own later records show it finishing. Same
    /// construction as [`BudgetRefused`](Self::BudgetRefused) and
    /// [`BudgetReadmitted`](Self::BudgetReadmitted).
    AuthorityWithheld {
        /// The principal that was withdrawn — what an operator matches
        /// against the halt they threw.
        subject: String,
        /// Why, in the operator's own words, carried from the halt.
        reason: String,
        /// Who withdrew it, carried from the halt that did.
        ///
        /// A withdrawal is the one halt scope that reaches a run already
        /// executing, so this record is the only durable trace of that act on
        /// the run it stopped — and a pause nobody is named on cannot be asked
        /// about afterwards. The basis travels with the name because the same
        /// halt is thrown through an authenticated API and from a terminal
        /// holding the store.
        by: crate::core::Operator,
    },

    /// A run that was withheld was admitted to continue, the withdrawal having
    /// been lifted.
    ///
    /// The counterpart of [`AuthorityWithheld`](Self::AuthorityWithheld), and
    /// the record that makes a resumed run's history readable: from here the
    /// withholding is history that was *superseded*, not a verdict to re-serve.
    AuthorityRestored {
        /// The subject whose withdrawal was lifted. Recorded rather than
        /// inferred from the record above, so a reader holding a page of the
        /// chain can pair them without holding the whole of it.
        subject: String,
    },

    /// The delegation chain this run acts under, owner first.
    ///
    /// Recorded once, at admission, because "on whose behalf" is the question a
    /// log line cannot answer and an auditor always asks. Recorded rather than
    /// re-derived because credentials expire: re-verifying during replay would
    /// fail an audit of a decision that was perfectly sound when it was made.
    ///
    /// Absent entirely when no chain was supplied — an absent delegation must
    /// not be spelled the same way as an unrestricted one.
    IdentityBound {
        chain: Vec<Principal>,
    },

    /// Whose data this run took in: the run's data-subject bindings, resolved
    /// once after its other header records.
    ///
    /// Recorded rather than re-resolved, so a resume and a strict replay
    /// attribute exactly as the live run did, and so the subject trace reads
    /// the journal rather than a declaration that may since have changed.
    /// Every label read from the run's input, its inbound events and its
    /// case state carries a [`SubjectRef`](crate::core::SubjectRef) to an
    /// entry here; the subject itself is sealed.
    DataSubjectBound {
        bindings: Vec<BoundSubject>,
    },

    /// Policy refused an effect before it was attempted.
    ///
    /// The twin of [`RecordKind::BudgetRefused`], and it exists for the same
    /// reason: a refusal is a place the run *stopped*, and a stop with no record
    /// replays as "this build performs more effects than the recorded one",
    /// sending an operator to look for a code change that does not exist.
    ///
    /// A *permit* gets no record. The effect's own `EffectStarted` is already
    /// the evidence that it was allowed, and journaling "yes" beside every call
    /// doubles the log to say nothing.
    PolicyDenied {
        /// Why, in the words an operator will act on. Never just "denied".
        reason: String,
        /// The action and resource that were refused, so the record is readable
        /// without reconstructing the request from the effect beside it.
        action: String,
        resource: String,
    },

    /// A set of effects that must take together was opened.
    ///
    /// Brackets the members the way `StepStarted` brackets a step, and it earns
    /// its place on the crash path: a run that died mid-group otherwise shows a
    /// handful of effects with nothing saying they were one unit. An opened
    /// group with no [`GroupSettled`](Self::GroupSettled) beside it is the query
    /// an operator runs to find work that was neither taken nor taken back.
    GroupOpened {
        group: String,
        /// What the group declared it may touch. Every member is checked
        /// against this, so the record is the footprint that was enforced
        /// rather than one that was described.
        resources: Vec<String>,
    },

    /// How a group ended.
    ///
    /// `detail` carries the failing invariant, the reversal that would not
    /// come back, or the reason an abort was asked for — the sentence whoever
    /// picks up the escalation needs, rather than a status they have to
    /// reconstruct the meaning of.
    GroupSettled {
        group: String,
        outcome: crate::core::GroupOutcome,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },

    /// A person answered a quarantine.
    ///
    /// The runtime's most serious conclusion is the one it cannot reach by
    /// itself, and this is the only record that answers it. It sits **in** the
    /// chain rather than beside it, unlike a cancellation request: a stop is
    /// asked for by somebody who is not the run's owner and may be racing a
    /// live executor, whereas a quarantine is answered over a run that has
    /// already stopped, so the answer is history and belongs where history is
    /// kept.
    ///
    /// Written before the decision is acted on, so a crash in between leaves
    /// the instruction standing rather than lost: the next resume finds it and
    /// finishes the job.
    QuarantineDecided {
        /// Who decided. Required, and never derived from a session or a
        /// default — the whole weight of this record is that a named person
        /// took responsibility for a fact the runtime could not establish.
        decider: crate::core::Operator,
        /// Why, in the words the next reader needs. What was checked, in which
        /// system, and what it said.
        reason: String,
        decision: crate::core::QuarantineDecision,
    },

    /// A completed step was undone because a later one failed.
    ///
    /// The declaration is on the record as well as the outcome, because "this
    /// step was skipped" and "this step said there was nothing to undo" look
    /// identical in a log and mean very different things to whoever is reading
    /// it six months later.
    StepCompensated {
        compensation: Compensation,
        outcome: String,
    },

    /// An unknown outcome was resolved by asking the provider.
    ///
    /// Written whenever a probe runs, including when it comes back
    /// inconclusive — "we did not know, we asked, and we still do not know" is
    /// exactly what an operator picking up the escalation needs to see, and
    /// leaving it out would make the escalation look like nobody tried.
    EffectReconciled {
        /// What the probe established, in the same vocabulary a failure uses.
        disposition: Disposition,
        /// The recovered result, present only when the probe found it landed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<Value>,
        /// What the recovered call consumed. Zero unless the probe recovered a
        /// result to measure.
        #[serde(default, skip_serializing_if = "Spend::is_free_ref")]
        spend: Spend,
        /// What the **probe** reported, when it failed or could not tell.
        ///
        /// A provider's words, echoing the request it was asked about, which
        /// is why it seals with the rest of the caller's data. An operator's
        /// account of the same effect goes in [`note`](Self::EffectReconciled)
        /// instead — one field with two authors and one sealing rule would
        /// have destroyed the person's justification and kept the machine's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// What the **operator** established, and how.
        ///
        /// Present exactly when [`asserted_by`](Self::EffectReconciled) is,
        /// and clear for the same reason the name is: a person overruling the
        /// runtime's *I do not know* is the whole content of this record, and
        /// their justification behind a key an erasure destroys leaves a name
        /// against a decision nobody can read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        /// The trust and sensitivity declared for a recovered output.
        ///
        /// Present exactly when `output` is: a probe that recovered nothing
        /// labelled nothing. Recorded for the reason
        /// [`EffectDone`](Self::EffectDone)'s copy is — a recovered result is
        /// still a result, and the path that reaches one must not be the path
        /// where a catalogue edit can rewrite the label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        declared: Option<crate::core::DeclaredOutput>,
        /// Who established this, when it was not the effect's own probe.
        ///
        /// Absent for a [`reconcile`](crate::core::Effect::reconcile) call: the
        /// effect asked the provider that would know, which is the ordinary
        /// path and is attributed by the run itself. Present when a person
        /// answered out of band, because "the provider told us" and "somebody
        /// asserted it" are different evidence and only one of them can be
        /// confidently wrong about a thing it could not see.
        ///
        /// It is the field that makes an operator's answer auditable rather
        /// than merely effective — without it, a resolution and a probe are
        /// the same record and the question *who decided this run could carry
        /// on* has no answer in the chain.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asserted_by: Option<crate::core::Operator>,
    },

    /// Policy approved a typed label improvement. The record binds the decision
    /// to the exact value digest and prior whole/field labels; the value remains
    /// inside the information-flow lattice. The marks the release attaches are
    /// not restated here — they are determined by `release`, and a second
    /// spelling of one decision is free to drift from the rule that derives it.
    Released {
        releaser: String,
        release: crate::core::Release,
        label: Label,
        field_labels: BTreeMap<String, Label>,
        value: Digest,
    },

    /// An operator's stop request, observed by the run's owner.
    ///
    /// The *request* lives beside the chain, unfenced, so that somebody who does
    /// not hold the lease can make it (see `JournalStore::request_cancel`). This
    /// record is written when the owner acts on it, which is what puts the
    /// asker's name and reason inside the hash chain — an intervention nobody
    /// signed is an outage, not oversight.
    ///
    /// Written at a **step boundary**, run-level with no effect key; or at a
    /// hop about to dispatch inside a step, keyed to that hop, which was not
    /// announced. Never between an announcement and its outcome: interrupting
    /// there manufactures the in-doubt case the effect protocol exists to
    /// avoid. A keyed stop is the last forward record of its step, and replay
    /// re-raises it there.
    RunCancelled {
        actor: crate::core::Operator,
        reason: String,
        /// Whether the run then took its finished work back or kept it.
        mode: crate::core::StopMode,
    },

    /// A person's verdict on what another run answered — the sole record of a
    /// sealed run of its own, never appended to the run it judges.
    ///
    /// `of` names the run judged. The metric, the value and who judged are
    /// clear, because they are what a quality reading counts after an
    /// erasure, and their grammar keeps prose out of them; `rationale` is the
    /// person's words and is a sealed payload. A later verdict by the same
    /// actor on the same metric replaces this one in
    /// [`Assessments::current`](crate::core::Assessments::current), and this
    /// record stays.
    Assessed {
        of: String,
        name: String,
        value: crate::core::Score,
        by: crate::core::Operator,
        at: crate::core::Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rationale: Option<String>,
    },

    /// The run concluded. The digest is the chain head the conclusion was
    /// drawn over, and the stores derive the outcome index from this record —
    /// last conclusion wins.
    ///
    /// A conclusion is not always a closure. `succeeded`, `quarantined` and
    /// `cancelled` are followed by the seal that freezes the journal and
    /// enters the Merkle log (`RunStatus::seals`); `failed` and `exhausted`
    /// leave the run open, because both may legitimately be resumed — a
    /// resumed run reads its completed effects back from history, appends past
    /// this record, and concludes again. That is why one chain may carry more
    /// than one of these, and why the *last* one is the run's answer.
    RunConcluded {
        outcome: String,
        /// The execution's output baseline. Administrative conclusions carry none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<RecordedOutput>,
        /// The run's **own** account of why it ended — and only that.
        ///
        /// Present for the endings the runtime reached by itself: a failure, a
        /// replan request, a quarantine. In every one of those the text comes
        /// from a skill, a tool or a provider and quotes the values it was
        /// handed, which is why it is a sealed payload.
        ///
        /// **Absent for every ending a person caused**, and that is the rule
        /// rather than an omission. A cancellation, an abandonment, a
        /// break-glass crossing and a withdrawal each write their own record
        /// carrying the actor *and* the reason in the clear, and repeating the
        /// reason here would put a second copy of one sentence behind a key an
        /// erasure destroys — so the two copies would disagree about whether
        /// the fact is knowable at all. The conclusion names the outcome; the
        /// record beside it says who and why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// The typed ceiling verdict when `outcome == "exhausted"`.
        ///
        /// A rendered reason is for people, not reconstruction. Without this
        /// value a duplicate admission can only turn an exhausted pause into a
        /// generic failure or parse prose back into control flow. Both are
        /// wrong: exhaustion is resumable and its variant carries the numbers
        /// an operator needs to raise the right ceiling.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exhaustion: Option<crate::core::BudgetExceeded>,
        /// What this execution pass dispatched, excluding its replayed prefix.
        ///
        /// The quota receipt is derived from durable records on recovery. A
        /// conclusion carries the authoritative total because it can include a
        /// provider result this process observed but could not record at the
        /// effect's terminal record before a later append recovered.
        #[serde(default, skip_serializing_if = "Spend::is_free_ref")]
        live_spend: Spend,
        chain_head: Digest,
    },

    /// An operator deliberately crossed the tenant boundary.
    ///
    /// Every other row in the isolation table keeps a cross-tenant read from
    /// being reached by accident. This is the designed exception, and an exception with no
    /// record is indistinguishable from the breach it is meant to be — so the
    /// access is written into the journal of the tenant whose data was
    /// reached, in a sealed run of its own, **before** any of it is served.
    /// That tenant's own audit therefore shows who crossed, under what
    /// authority, and why, without anyone having to be told that break-glass
    /// exists.
    BreakGlass {
        /// The authenticated operator, from the credential — never a body.
        actor: crate::core::Operator,
        /// The roles that credential carried, so an auditor can see which
        /// grant was used rather than only which person.
        roles: Vec<String>,
        /// Why. Refused when blank: an unexplained exception is the thing
        /// this record exists to prevent.
        reason: String,
    },

    /// An operator lifted an emergency stop.
    ///
    /// The runtime cannot check the instruction, so its weight is the name
    /// beside it, as the throw's is. The quota register keeps only what is
    /// stopped now; this record, the sole one of a sealed run of its own, keeps
    /// who let the work start again and the whole stop it ended. It attests the
    /// instruction and the row as read, not that the removal succeeded — the
    /// register is the answer to what is in force.
    HaltLifted {
        /// The lifted scope, as [`HaltScope::key`](crate::quota::HaltScope::key)
        /// spells it.
        scope: String,
        /// Who lifted it, and what established the name.
        by: crate::core::Operator,
        /// When it was lifted.
        #[serde(with = "time::serde::rfc3339")]
        at: Timestamp,
        /// The ended halt's reason.
        reason: String,
        /// Who threw the ended halt.
        thrown_by: crate::core::Operator,
        /// When the ended halt was thrown.
        #[serde(with = "time::serde::rfc3339")]
        thrown_at: Timestamp,
    },

    /// An operator released a legal hold.
    ///
    /// The sole record of a sealed run of its own, stamped with the released
    /// case. It carries names and instants and **not the hold's reason**: that
    /// is free text about a matter the release lets an erasure destroy, and
    /// this record is the erasure's authorization, which outlives the matter.
    HoldReleased {
        /// Who released it, and what established the name.
        by: crate::core::Operator,
        /// When it was released.
        #[serde(with = "time::serde::rfc3339")]
        at: Timestamp,
        /// Who placed the ended hold.
        placed_by: crate::core::Operator,
        /// When the ended hold was placed.
        #[serde(with = "time::serde::rfc3339")]
        placed_at: Timestamp,
    },

    /// Something the sweeper did to work nobody was watching.
    ///
    /// The sweeper acts on a clock rather than on a request, so there is no run
    /// whose history explains why a case became `Escalated`. State alone cannot
    /// distinguish *the sweep breached this at 02:00* from *somebody set it*,
    /// and for the plane's most consequential automated decisions that is the
    /// difference between an audit trail and a database.
    ///
    /// Written into a sweep's own sealed run, so it inherits the chain, the
    /// signature and the Merkle inclusion every other record has — and the
    /// external audit tool checks it without being taught anything new.
    Swept {
        /// The case, task or event acted on.
        subject: String,
        action: crate::core::SweptAction,
        /// The obligation's name, the expiry policy applied, the reason an
        /// event aged out — whatever makes the entry readable six months later
        /// without reconstructing it from the state it produced.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },

    /// Something an agent this plane does **not** execute reported doing.
    ///
    /// **The rung is the record kind, and that is the whole design.** A seat
    /// beside somebody else's agent produces that agent's own account of what
    /// it did — *asserted* on the trust-basis spectrum — where every other
    /// record here is *deterministically attached*: this runtime announced the
    /// effect, dispatched it under authority, and recorded the outcome.
    /// [`EffectStarted`](Self::EffectStarted) and its terminals are what make
    /// that stronger claim, and an observation satisfies neither half of it —
    /// there is no runtime-derived effect key and no durable intent preceding
    /// it, because nothing here decided to take the step.
    ///
    /// So an observation may never wear an effect's record kind. Sharing one
    /// would launder a report into an execution record and falsify every
    /// answer the journal gives about what authorized an action. Sharing the
    /// *chain*, the canonical form, the Merkle log and the witness costs
    /// nothing and is the point: an observed session is a run of its own in
    /// the one journal, with no [`RunAdmitted`](Self::RunAdmitted) at all —
    /// the shape a sweep's run already takes — so an external verifier checks
    /// it without being taught what an observation is.
    Observed {
        /// The session, as the observed party names it.
        ///
        /// On every record rather than on the conclusion alone: a plane that
        /// stops mid-session leaves observations and no conclusion, and
        /// evidence that cannot say which session it describes is not
        /// evidence. Clear, like every other routing field — sealing it would
        /// make the observation unfindable by the only identifier the party
        /// who asked for it holds.
        session: String,
        /// What the observed party reported, in this plane's vocabulary.
        ///
        /// Named `reported` rather than `step`: this variant is flattened into
        /// the body, and [`RecordBody::step`] is a `StepId` — the collision
        /// read back as *invalid type: map, expected u32*, having sealed,
        /// hashed and re-derived cleanly on the way in.
        reported: crate::core::ObservedStep,
        /// The observed party's own words for it — a tool's title, the text a
        /// person was shown. Sealed: it is their data, not this plane's
        /// routing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

/// One resolved data-subject binding of a [`RecordKind::DataSubjectBound`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundSubject {
    /// This entry's position, which every [`SubjectRef`](crate::core::SubjectRef)
    /// to it names.
    pub index: u16,
    /// Where the subject was read from.
    pub binding: SubjectBinding,
    /// Whether the value it was read from was trusted. An untrusted binding
    /// still attributes — it decides nothing — and a report says it was
    /// asserted by untrusted input.
    pub trusted: bool,
    /// The subject, as the deployment names it. Sealed: it identifies a
    /// person, and an erasure of the run's data must take it with it.
    pub subject: String,
}

/// Where a data subject was read from: the manifest's binding forms, and the
/// embedder naming one directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum SubjectBinding {
    /// A field of the run's input, by RFC 6901 pointer.
    Input { pointer: String },
    /// The case the run belongs to.
    Case,
    /// Named by the embedder that admitted the run.
    Named,
}

impl std::fmt::Display for SubjectBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Input { pointer } => write!(f, "$input{pointer}"),
            Self::Case => f.write_str("$case"),
            Self::Named => f.write_str("named by the embedder"),
        }
    }
}

impl RecordKind {
    /// Stable discriminator, stored in an indexed column.
    #[must_use]
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::RunAdmitted { .. } => "RunAdmitted",
            Self::QuotaPassStarted { .. } => "QuotaPassStarted",
            Self::PlanFrozen { .. } => "PlanFrozen",
            Self::StepStarted { .. } => "StepStarted",
            Self::StepFinished { .. } => "StepFinished",
            Self::Note { .. } => "Note",
            Self::RunSuspended { .. } => "RunSuspended",
            Self::CaseBound { .. } => "CaseBound",
            Self::DeadlineRegistered { .. } => "DeadlineRegistered",
            Self::DeadlineTransition { .. } => "DeadlineTransition",
            Self::EffectStarted { .. } => "EffectStarted",
            Self::EffectDone { .. } => "EffectDone",
            Self::EffectFailed { .. } => "EffectFailed",
            Self::EffectReconciled { .. } => "EffectReconciled",
            Self::StepCompensated { .. } => "StepCompensated",
            Self::QuarantineDecided { .. } => "QuarantineDecided",
            Self::GroupOpened { .. } => "GroupOpened",
            Self::GroupSettled { .. } => "GroupSettled",
            Self::BudgetRefused { .. } => "BudgetRefused",
            Self::BudgetReadmitted { .. } => "BudgetReadmitted",
            Self::AuthorityWithheld { .. } => "AuthorityWithheld",
            Self::AuthorityRestored { .. } => "AuthorityRestored",
            Self::IdentityBound { .. } => "IdentityBound",
            Self::DataSubjectBound { .. } => "DataSubjectBound",
            Self::PolicyDenied { .. } => "PolicyDenied",
            Self::Released { .. } => "Released",
            Self::RunCancelled { .. } => "RunCancelled",
            Self::RunConcluded { .. } => "RunConcluded",
            Self::Assessed { .. } => "Assessed",
            Self::BreakGlass { .. } => "BreakGlass",
            Self::HaltLifted { .. } => "HaltLifted",
            Self::HoldReleased { .. } => "HoldReleased",
            Self::Swept { .. } => "Swept",
            Self::Observed { .. } => "Observed",
        }
    }

    /// Current schema version for this kind.
    ///
    /// **1 until the format freeze**, which is the same answer
    /// [`canon::VERSION`](crate::core::canon::VERSION) and
    /// [`export::FORMAT_VERSION`](crate::export::FORMAT_VERSION) give, and for
    /// the same reason: the project is pre-release, every shape change is a
    /// hard cut, and a journal written by an older build is refused rather than
    /// migrated. A number that counted the cuts would suggest those journals are
    /// readable, which is the opposite of the intent.
    ///
    /// After the freeze it becomes an RFC-level change to bump: the journal is
    /// forever, so from then on every version ever written must remain readable
    /// through an [`Upcaster`](super::Upcaster) — which is what that seam
    /// exists for and why it is wired now rather than later.
    #[must_use]
    pub fn version(&self) -> u16 {
        1
    }
}

/// Lift a record written at another shape into the one this build reads.
///
/// Separated from the read path because it is the cold half: it parses the
/// bytes a second time, into an untyped value, so the upcaster sees the record
/// as written rather than as this build's struct happened to receive it.
fn lift(
    upcaster: &dyn super::Upcaster,
    raw: &[u8],
    kind: &str,
    version: u16,
) -> Result<RecordBody, StoreError> {
    let written: Value = serde_json::from_slice(raw)?;
    let lifted = upcaster.upcast(kind, version, written)?;
    serde_json::from_value(lifted).map_err(StoreError::Encoding)
}

/// What the bytes claim to be, without trusting them to be a record.
///
/// Both halves or nothing: a version with no kind names no shape, and a kind
/// with no version is a record from before versions existed, which is not a
/// shape any upcaster is asked to reach. Returning `None` sends the caller back
/// to the parse error, which is the honest answer for bytes that are not a
/// record at all.
fn version_claimed(raw: &[u8]) -> Option<(String, u16)> {
    let value: Value = serde_json::from_slice(raw).ok()?;
    let kind = value.get("kind")?.as_str()?.to_owned();
    let version = u16::try_from(value.get("v")?.as_u64()?).ok()?;
    Some((kind, version))
}

/// What a failure to parse a record's wire bytes means, once the version has
/// been ruled out as the explanation.
///
/// **Pre-freeze this is the whole of build skew.** A shape change is a hard cut
/// and a hard cut leaves `v` alone, so the two sides of every change this
/// project has shipped agree about the version and disagree about the shape —
/// and the arm that names a skew and says which binary to run is reached by
/// nothing. What arrives here instead is a field the reader has never heard of,
/// or one whose type moved.
///
/// Naming it a skew is sound only where the caller has already verified the
/// hash, which is why this is not public: the bytes must be known to be the
/// bytes that were written before a parse failure can be a statement about the
/// reader. Where they are not, it is a statement about the bytes.
///
/// Bytes that do not name a kind at a version are left as an encoding fault.
/// There is nobody to blame: a payload that hashes correctly and is not a
/// record is not evidence that somebody is running a different build.
fn unreadable(raw: &[u8], parse: serde_json::Error) -> StoreError {
    match version_claimed(raw) {
        Some((kind, version)) => StoreError::UnreadableRecordShape {
            kind,
            version,
            detail: parse.to_string(),
        },
        None => StoreError::Encoding(parse),
    }
}

/// The hashed portion of a record.
///
/// Field order here is **not** the wire order: [`canon::to_bytes`](crate::core::canon::to_bytes) sorts every
/// object's keys by their UTF-16 code units, at every depth, so the bytes are
/// canonical whatever order the struct declares or `serde_json` would emit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordBody {
    pub seq: Seq,
    pub run: RunId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case: Option<CaseId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<StepId>,
    /// Whether this record belongs to the step's forward pass or its
    /// compensating one.
    ///
    /// Skipped when `Forward`, so the overwhelmingly common case costs no
    /// bytes and no hash input — and an existing forward record hashes
    /// identically whether or not compensation exists in the build.
    #[serde(default, skip_serializing_if = "Phase::is_forward_ref")]
    pub phase: Phase,
    pub epoch: Epoch,
    pub v: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_key: Option<EffectKey>,
    #[serde(flatten)]
    pub kind: RecordKind,
}

impl RecordBody {
    /// The body a record's wire bytes hold, in the shape this build reads.
    ///
    /// The version is compared before the shape is believed: bytes at this
    /// build's version for their kind are parsed, and bytes at any other are
    /// handed to `upcaster` as written. The errors are
    /// [`Record::from_stored_with`]'s, and naming a parse failure a skew is
    /// sound only for bytes whose hash the caller has verified.
    pub(crate) fn read_through(
        upcaster: &dyn super::Upcaster,
        raw: &[u8],
    ) -> Result<Self, StoreError> {
        match serde_json::from_slice::<Self>(raw) {
            // The overwhelming case: one parse, one integer comparison, no
            // allocation. Everything below is the cold path.
            Ok(body) if body.v == upcaster.current_version(body.kind.kind_str()) => Ok(body),
            // Parsed, and from another shape. The *raw* value is what the
            // upcaster is handed — the parsed body has already lost whatever
            // this build does not know, and lifting from it would lift a
            // record with the interesting part missing.
            Ok(body) => lift(upcaster, raw, body.kind.kind_str(), body.v),
            // Did not parse. Either it is not a record, or it is one whose
            // shape moved — and those are different answers, so the version is
            // read from the bytes before the parse failure is believed.
            Err(parse) => match version_claimed(raw) {
                Some((kind, v)) if v != upcaster.current_version(&kind) => {
                    lift(upcaster, raw, &kind, v)
                }
                _ => Err(unreadable(raw, parse)),
            },
        }
    }
}

/// A sealed journal entry: body, chain links, and the bytes that were hashed.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub body: RecordBody,
    pub prev_hash: Digest,
    pub hash: Digest,
    /// Who wrote it, if the plane was configured to say.
    ///
    /// Beside the hash rather than inside the body, and that placement is
    /// forced: the signature covers the chain hash, so putting it in the body
    /// would make the hash cover the signature that covers the hash.
    ///
    /// `None` is an ordinary state, not a defect — a plane that has not been
    /// given a [`Signer`](crate::core::Signer) writes unsigned records, and
    /// history written before signing was configured stays unsigned forever.
    /// What must never happen is a *verifier* silently accepting that; see
    /// [`Record::verify_signed`].
    pub signature: Option<KeySignature>,
    raw: Vec<u8>,
}

/// What a record signature is taken over: the chain hash under the record
/// domain.
///
/// A free function rather than two call sites, because signing and verifying
/// must agree byte for byte and the two live far apart. Signing a labelled
/// digest and verifying a bare one rejects every genuine signature, which is
/// loud; doing it the other way round accepts a signature made for something
/// else, which is not.
///
/// The label matters because the plane's workload key also seals
/// [`Provenance`](crate::core::Provenance) blocks that travel to tool servers
/// and peers. Without it those two signatures are the same shape over the same
/// key, and nothing in either says which question it answered.
fn record_signing_input(hash: Digest) -> Digest {
    crate::core::signing_hash(crate::core::DOMAIN_RECORD, &hash)
}

/// The deepest nesting of arrays and objects in JSON `bytes`, counting only
/// brackets outside strings.
///
/// A byte scan rather than a parse, because a parser is exactly what stops at
/// the limit this measures against.
pub(crate) fn nesting_depth(bytes: &[u8]) -> usize {
    let (mut depth, mut deepest) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for &b in bytes {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

impl Record {
    /// Serialize canonically and link into the chain.
    pub fn seal(body: RecordBody, prev_hash: Digest) -> Result<Self, StoreError> {
        Self::seal_signed(body, prev_hash, None)
    }

    /// The largest a single journal record may be.
    ///
    /// A megabyte is generous for a record describing an effect and far too
    /// small for an inlined image, which is the intent: media belongs outside a
    /// chain that can never forget it. The number is in the same range the
    /// field settled on — Temporal caps payloads at 2 MB and claim-checks above
    /// 256 KiB — and is deliberately a hard refusal rather than a truncation,
    /// because a silently shortened record is a journal that lies.
    ///
    /// Enforced in the step [`Record::seal_signed`] and [`Record::seal_at`]
    /// both end in, so no store can be added that quietly skips it.
    pub const MAX_RECORD_BYTES: usize = 1 << 20;

    /// The deepest a record's bytes may nest arrays and objects.
    ///
    /// Every reader of a record has a nesting limit, and a record past it is
    /// one the chain committed to and no reader can parse: this crate's
    /// (`serde_json`, 127 levels) on every read and every restore, and the
    /// second reader's (Python's recursion limit, around 1000). The bound sits
    /// under the lowest of them with room for the levels an export line wraps
    /// a record in, so a record that seals is a record every reader opens.
    ///
    /// Enforced where [`Record::MAX_RECORD_BYTES`] is, and for the same
    /// reason: refusing at seal is the only moment it is still cheap.
    pub const MAX_RECORD_DEPTH: usize = 100;

    /// Seal, and attest it as the given signer.
    ///
    /// The signature is taken over the chain hash, which already covers
    /// `prev_hash ‖ canonical(body)`. Because the hash chains, this signature
    /// transitively commits to every record before this one — so rewriting any
    /// part of the prefix invalidates every later signature, not just its own.
    pub fn seal_signed(
        body: RecordBody,
        prev_hash: Digest,
        signer: Option<&dyn Signer>,
    ) -> Result<Self, StoreError> {
        let raw = canon::to_bytes(&body)?;
        Self::linked(body, raw, prev_hash, signer)
    }

    /// Link bytes into the chain under `prev_hash`, refusing them above the
    /// size or nesting limit — the one step every seal ends in.
    fn linked(
        body: RecordBody,
        raw: Vec<u8>,
        prev_hash: Digest,
        signer: Option<&dyn Signer>,
    ) -> Result<Self, StoreError> {
        if raw.len() > Self::MAX_RECORD_BYTES {
            return Err(StoreError::RecordTooLarge {
                bytes: raw.len(),
                limit: Self::MAX_RECORD_BYTES,
            });
        }
        let depth = nesting_depth(&raw);
        if depth > Self::MAX_RECORD_DEPTH {
            return Err(StoreError::RecordTooDeep {
                depth,
                limit: Self::MAX_RECORD_DEPTH,
            });
        }
        let hash = Digest::chain(prev_hash, &raw);
        Ok(Self {
            body,
            prev_hash,
            hash,
            signature: signer.map(|s| s.signature_over(&record_signing_input(hash))),
            raw,
        })
    }

    /// Seal at the position a store assigned, keeping the written bytes when
    /// the append carries them.
    ///
    /// With no written bytes this is [`Record::seal_signed`]. With them — a
    /// restore — the bytes are hashed against `prev_hash` as they stand and the
    /// body is the store's index view of them, so they must name the position
    /// the store assigned: bytes claiming another `seq`, `epoch` or `run` would
    /// land a record under a chain position its own body contradicts.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] for written bytes that name another position,
    /// [`StoreError::RecordTooLarge`] above the limit, and whatever
    /// [`Record::seal_signed`] refuses.
    pub fn seal_at(
        body: RecordBody,
        written: Option<Vec<u8>>,
        prev_hash: Digest,
        signer: Option<&dyn Signer>,
    ) -> Result<Self, StoreError> {
        #[derive(Deserialize)]
        struct Position {
            seq: Seq,
            epoch: Epoch,
            run: RunId,
        }
        let Some(raw) = written else {
            return Self::seal_signed(body, prev_hash, signer);
        };
        let named = serde_json::from_slice::<Position>(&raw).ok();
        if named.is_none_or(|p| p.seq != body.seq || p.epoch != body.epoch || p.run != body.run) {
            return Err(StoreError::Corrupt {
                seq: body.seq,
                detail: format!(
                    "the written bytes handed to the store do not name the position it \
                     assigned (run {}, seq {}, epoch {}), so storing them would file a record \
                     under a chain position its own body contradicts",
                    body.run, body.seq, body.epoch
                ),
            });
        }
        Self::linked(body, raw, prev_hash, signer)
    }

    /// Reconstruct from storage, verifying the link before trusting the
    /// content, and carrying whatever signature the store kept.
    ///
    /// The body is decoded from `raw`; the hash is recomputed from `raw`. A
    /// record whose stored hash disagrees is rejected rather than returned with
    /// a warning — a journal you cannot trust is worse than no journal, because
    /// it produces an audit trail that is quietly a lie.
    ///
    /// Reads under the [`Identity`](super::Identity) upcaster — this build's
    /// shapes and no others. A store that carries a real upcaster calls
    /// [`from_stored_with`](Self::from_stored_with) instead.
    pub fn from_stored_signed(
        raw: Vec<u8>,
        prev_hash: Digest,
        hash: Digest,
        signature: Option<KeySignature>,
    ) -> Result<Self, StoreError> {
        Self::from_stored_with(&super::Identity, raw, prev_hash, hash, signature)
    }

    /// Reconstruct, lifting the record forward if it was written at an older
    /// shape.
    ///
    /// **The version is checked on every read, not only when something looks
    /// wrong.** A record carries `v`, and a reader that writes it and never
    /// reads it back has a version field for decoration: a journal written by a
    /// build one shape ahead parses cleanly here, with the fields this build
    /// has never heard of dropped on the floor, and every decision downstream
    /// is then made over a record nobody fully read. So the version is the
    /// first thing asked about the parsed body, and the answer comes from the
    /// [`Upcaster`](super::Upcaster) rather than from a constant — which is
    /// what makes the seam a live path rather than a declaration waiting for
    /// its first migration to also be its first exercise.
    ///
    /// **The hash stays over the bytes that were written.** An upcast produces
    /// a body this build understands and leaves `raw` and `hash` alone, so
    /// tamper evidence is unaffected by the reader's age — the rule
    /// [`Upcaster`](super::Upcaster) states, enforced here by construction
    /// because the lift happens after the link is verified and never touches
    /// the bytes.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] if the stored hash does not cover the bytes,
    /// [`StoreError::UnknownRecordVersion`] if no upcaster can reach this
    /// build's shape from the one on the record,
    /// [`StoreError::UnreadableRecordShape`] if the record is at the version
    /// this build writes and still does not parse — the skew a hard cut
    /// produces — and [`StoreError::Encoding`] if the bytes are not a record
    /// at all.
    pub fn from_stored_with(
        upcaster: &dyn super::Upcaster,
        raw: Vec<u8>,
        prev_hash: Digest,
        hash: Digest,
        signature: Option<KeySignature>,
    ) -> Result<Self, StoreError> {
        let recomputed = Digest::chain(prev_hash, &raw);
        if recomputed != hash {
            let seq = serde_json::from_slice::<serde_json::Map<String, Value>>(&raw)
                .ok()
                .and_then(|m| m.get("seq").and_then(Value::as_u64))
                .unwrap_or(0);
            return Err(StoreError::Corrupt {
                seq,
                detail: format!(
                    "hash mismatch: stored {hash:?}, recomputed {recomputed:?} — \
                     record was altered after it was written"
                ),
            });
        }
        let body = RecordBody::read_through(upcaster, &raw)?;
        Ok(Self {
            body,
            prev_hash,
            hash,
            signature,
            raw,
        })
    }

    /// The exact bytes covered by [`Self::hash`].
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    #[must_use]
    pub fn seq(&self) -> Seq {
        self.body.seq
    }

    #[must_use]
    pub fn kind(&self) -> &RecordKind {
        &self.body.kind
    }

    #[must_use]
    pub fn effect_key(&self) -> Option<EffectKey> {
        self.body.effect_key
    }

    /// The producer whose [`origin_key`](crate::core::origin_key) admitted
    /// this run — the key's `source` half — when this is the admission record
    /// and its key was built that way.
    ///
    /// What a served surface asks before it reads or acts on a run it is
    /// addressed by id: the source is the authenticated sender the surface
    /// keyed the admission with, so it answers "whose run is this" from a
    /// field the run already carries.
    #[must_use]
    pub fn admission_source(&self) -> Option<&str> {
        match self.kind() {
            RecordKind::RunAdmitted {
                idempotency_key: Some(key),
                ..
            } => crate::core::origin_source(key),
            _ => None,
        }
    }

    /// Who asked for the run, when admission named them. `None` for every
    /// other record.
    #[must_use]
    pub fn admitted_by(&self) -> Option<&str> {
        match self.kind() {
            RecordKind::RunAdmitted { admitted_by, .. } => admitted_by.as_deref(),
            _ => None,
        }
    }

    /// The input a run was admitted with, label and field labels and all —
    /// what the run's steps read, live and in replay. `None` for every other
    /// record.
    #[must_use]
    pub fn admitted_input(&self) -> Option<crate::core::Tainted<serde_json::Value>> {
        match self.kind() {
            RecordKind::RunAdmitted {
                input,
                input_label,
                input_field_labels,
                ..
            } => Some(crate::core::Tainted::with_field_labels(
                input.clone(),
                input_label.clone(),
                input_field_labels.clone(),
            )),
            _ => None,
        }
    }

    /// The same record with its payload opened — a **read-time view**.
    ///
    /// `raw`, `hash` and `prev_hash` are untouched, so the chain still
    /// verifies over the bytes that were written. This is the move upcasting
    /// already makes: stored bytes are history, the typed body is a view of
    /// them. Swapping a sealed payload for its plaintext therefore cannot
    /// change what any proof commits to.
    #[cfg(feature = "keyring")]
    #[must_use]
    pub(crate) fn with_opened_kind(mut self, kind: RecordKind) -> Self {
        self.body.kind = kind;
        self
    }

    /// Verify a contiguous run of records links correctly.
    ///
    /// Checks both the chain and the sequence: a gap means records were deleted,
    /// which the per-record hash alone would not catch.
    pub fn verify_chain(records: &[Self], from: Digest) -> Result<Digest, StoreError> {
        let mut prev = from;
        let start = records.first().map_or(1, Self::seq);
        for (expect_seq, r) in (start..).zip(records.iter()) {
            if r.seq() != expect_seq {
                return Err(StoreError::Corrupt {
                    seq: r.seq(),
                    detail: format!("sequence gap: expected {expect_seq}, found {}", r.seq()),
                });
            }
            if r.prev_hash != prev {
                return Err(StoreError::Corrupt {
                    seq: r.seq(),
                    detail: "broken link: prev_hash does not match predecessor".into(),
                });
            }
            let recomputed = Digest::chain(prev, &r.raw);
            if recomputed != r.hash {
                return Err(StoreError::Corrupt {
                    seq: r.seq(),
                    detail: "hash does not cover the stored bytes".into(),
                });
            }
            prev = r.hash;
        }
        Ok(prev)
    }

    /// Verify a run from admission against a trusted registry digest and key ID.
    ///
    /// Judges the stored bytes, which are what was signed. A record whose
    /// payload a key ring opened differs from them and verifies the same.
    ///
    /// # Errors
    /// Rejects missing admissions, changed identities, mixed runs, unsigned
    /// entries, wrong keys and broken chains.
    pub fn verify_agent(
        records: &[Self],
        expected: Digest,
        key_id: &str,
        verifier: &dyn Verifier,
    ) -> Result<Digest, StoreError> {
        let invalid = |seq| StoreError::Corrupt {
            seq,
            detail: "journal does not match the expected agent and signing key".into(),
        };
        let first = records.first().ok_or_else(|| invalid(1))?;
        let head = Self::verify_signed(records, Digest::ZERO, verifier, true)?;
        let reader = super::current_upcaster();
        for r in records {
            let body = RecordBody::read_through(reader.as_ref(), r.raw())?;
            if body.run != first.body.run
                || r.signature.as_ref().is_none_or(|sig| sig.key_id != key_id)
            {
                return Err(invalid(r.seq()));
            }
            match &body.kind {
                RecordKind::RunAdmitted {
                    governed_by: Some(agent),
                    ..
                } if body.seq == 1 && agent.digest == expected => (),
                RecordKind::RunAdmitted { .. } => return Err(invalid(r.seq())),
                _ if body.seq == 1 => return Err(invalid(1)),
                _ => (),
            }
        }
        if first.seq() != 1 {
            return Err(invalid(1));
        }
        Ok(head)
    }

    /// Verify the chain **and** that a known key signed every record.
    ///
    /// Two separate questions, deliberately answered by two separate calls. The
    /// chain says the records are consistent with each other; the signatures say
    /// who wrote them. A caller that only runs [`Self::verify_chain`] is asking
    /// the weaker question, and the runtime does exactly that when it replays a
    /// run (a store's read checks less still: each record's hash against its
    /// own bytes, not the links between records) — because a plane without a
    /// configured verifier has no basis to reject anything, and failing closed
    /// there would make signing impossible to adopt incrementally.
    ///
    /// `require_signature` is what stops that leniency becoming a hole. With it
    /// set, an unsigned record is a failure rather than a shrug — which is the
    /// posture an *auditor* wants, and the opposite of the one a plane resuming
    /// its own history wants.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] if the chain is broken, or [`SignatureError`] as a
    /// corrupt-record detail if a signature is missing or wrong.
    pub fn verify_signed(
        records: &[Self],
        from: Digest,
        verifier: &dyn Verifier,
        require_signature: bool,
    ) -> Result<Digest, StoreError> {
        let head = Self::verify_chain(records, from)?;
        for r in records {
            match &r.signature {
                // Under the same domain `seal_signed` signed it. Verifying the
                // bare chain hash here while signing a labelled one there would
                // reject every genuine signature — and getting it backwards, so
                // that a *labelled* signature verified against a bare digest,
                // would silently restore the confusion the label exists to
                // prevent. One helper, called from both, is why neither happens.
                Some(a)
                    if verifier.verify(&a.key_id, &record_signing_input(r.hash), &a.signature) => {}
                Some(a) => {
                    return Err(StoreError::Corrupt {
                        seq: r.seq(),
                        detail: SignatureError::BadSignature {
                            seq: r.seq(),
                            key_id: a.key_id.clone(),
                        }
                        .to_string(),
                    });
                }
                None if require_signature => {
                    return Err(StoreError::Corrupt {
                        seq: r.seq(),
                        detail: SignatureError::Unsigned { seq: r.seq() }.to_string(),
                    });
                }
                None => {}
            }
        }
        Ok(head)
    }
}

/// What the runtime hands the store. Seq, chain links, and hashing are the
/// store's job, because only it knows the run's current head.
#[derive(Debug, Clone)]
pub struct Append {
    pub run: RunId,
    pub case: Option<CaseId>,
    pub step: Option<StepId>,
    pub phase: Phase,
    pub effect_key: Option<EffectKey>,
    pub kind: RecordKind,
    /// The bytes a restore carries from the export, which the store keeps in
    /// place of a re-seal. Set only by [`Append::restored`].
    written: Option<Vec<u8>>,
}

impl Append {
    pub fn new(run: RunId, kind: RecordKind) -> Self {
        Self {
            run,
            case: None,
            step: None,
            phase: Phase::Forward,
            effect_key: None,
            kind,
            written: None,
        }
    }

    #[must_use]
    pub fn step(mut self, s: StepId) -> Self {
        self.step = Some(s);
        self
    }

    #[must_use]
    pub fn phase(mut self, p: Phase) -> Self {
        self.phase = p;
        self
    }

    #[must_use]
    pub fn case(mut self, c: CaseId) -> Self {
        self.case = Some(c);
        self
    }

    #[must_use]
    pub fn effect(mut self, k: EffectKey) -> Self {
        self.effect_key = Some(k);
        self
    }

    /// Rebuild the append that produced a body.
    ///
    /// The inverse of the crate-private `into_body`, and the whole of what a
    /// restore needs: `seq` and `epoch` are supplied by the write path, and
    /// everything else travels here. Written as a function rather than left to
    /// each caller because the field list is the thing that would drift — a
    /// restore that forgot `phase` would replay a compensation as a forward
    /// record, and the chain would hash differently for a reason no diff shows.
    ///
    /// Ungated, unlike `into_body` below: a restore reads an export rather than
    /// a store, so it is reachable in a build with no backend compiled in.
    #[must_use]
    pub fn from_body(body: RecordBody) -> Self {
        Self {
            run: body.run,
            case: body.case,
            step: body.step,
            phase: body.phase,
            effect_key: body.effect_key,
            kind: body.kind,
            written: None,
        }
    }

    /// The append that puts a verified record back exactly as it was written.
    ///
    /// The store stores and hashes the bytes the record carries and indexes
    /// the body it reads from those bytes through its own upcaster — never the
    /// append's fields, which a caller can change after this — so a record
    /// restored across a shape change hashes as it did in the export. A body re-sealed instead would be this build's
    /// serialization of the lifted shape: new bytes, a new hash, and a chain
    /// that is no longer the one exported.
    #[must_use]
    pub fn restored(record: Record) -> Self {
        Self {
            written: Some(record.raw),
            ..Self::from_body(record.body)
        }
    }

    /// The written bytes a restore carries, which a store keeps rather than
    /// re-sealing; `None` on every runtime write.
    #[must_use]
    pub fn written(&self) -> Option<&[u8]> {
        self.written.as_deref()
    }

    /// The body at a given position, for a test that seals one directly.
    #[cfg(test)]
    pub(crate) fn into_body(self, seq: Seq, epoch: Epoch) -> RecordBody {
        self.into_parts(seq, epoch, &super::Identity)
            .expect("a test append materializes")
            .0
    }

    /// Materialize into a body at a given position, with the written bytes a
    /// restore carries; [`Record::seal_at`] takes both.
    ///
    /// With written bytes the body is read from them through `upcaster`, and
    /// the caller's fields are ignored: every index a store builds — the
    /// exactly-once key, the by-case stamp, the admission claim, the outcome,
    /// a backend's kind column — is derived from this body, and reads parse the
    /// bytes, so a body taken from the append's public fields could index a
    /// record its own bytes contradict. The bytes must name the position the
    /// store assigned.
    ///
    /// Sealing a record is a store's job, so this has no callers in a build with
    /// no store compiled in. Both backends are stores: the gate read `redb`
    /// alone while `PostgresStore` calls this on every append, which nothing
    /// noticed because no configuration ever compiled Postgres without redb.
    ///
    /// # Errors
    ///
    /// [`StoreError::Corrupt`] for written bytes that are not a record or that
    /// name another position, and [`StoreError::UnknownRecordVersion`] for a
    /// version `upcaster` does not reach.
    #[cfg(any(feature = "redb", feature = "postgres", test))]
    pub(crate) fn into_parts(
        self,
        seq: Seq,
        epoch: Epoch,
        upcaster: &dyn super::Upcaster,
    ) -> Result<(RecordBody, Option<Vec<u8>>), StoreError> {
        let fields = RecordBody {
            seq,
            run: self.run,
            case: self.case,
            step: self.step,
            phase: self.phase,
            epoch,
            v: self.kind.version(),
            effect_key: self.effect_key,
            kind: self.kind,
        };
        let Some(raw) = self.written else {
            return Ok((fields, None));
        };
        // The bytes are not hash-verified here, so a parse failure is a
        // statement about them, never a skew.
        let body = RecordBody::read_through(upcaster, &raw).map_err(|e| match e {
            StoreError::UnknownRecordVersion { .. } => e,
            other => StoreError::Corrupt {
                seq,
                detail: format!("the written bytes handed to the store are not a record: {other}"),
            },
        })?;
        if body.seq != seq || body.epoch != epoch || body.run != fields.run {
            return Err(StoreError::Corrupt {
                seq,
                detail: format!(
                    "the written bytes handed to the store name run {}, seq {}, epoch {}, not \
                     the position it assigned (run {}, seq {seq}, epoch {epoch}), so storing \
                     them would file a record under a chain position its own body contradicts",
                    body.run, body.seq, body.epoch, fields.run
                ),
            });
        }
        Ok((body, Some(raw)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body(seq: Seq, kind: RecordKind) -> RecordBody {
        RecordBody {
            seq,
            run: RunId::generate(),
            case: None,
            step: None,
            phase: Phase::Forward,
            epoch: 1,
            v: kind.version(),
            effect_key: None,
            kind,
        }
    }

    /// An oversized record is refused, not written.
    ///
    /// The journal is append-only and hash-chained, so a record that lands
    /// cannot be pruned, rewritten, or skipped on read. Refusing at seal time is
    /// the only moment the problem is still cheap — which is why every engine in
    /// this field caps it rather than discovering it later as a store nobody can
    /// read.
    #[test]
    fn a_record_larger_than_the_limit_is_refused() {
        let huge = "x".repeat(Record::MAX_RECORD_BYTES + 1);
        let sealed = Record::seal(
            body(
                1,
                RecordKind::RunAdmitted {
                    capability: huge,
                    governed_by: None,
                    input: json!(null),
                    input_label: crate::core::Label::trusted(),
                    input_field_labels: BTreeMap::new(),
                    policy_bundle: None,
                    canon: crate::core::canon::VERSION,
                    idempotency_key: None,
                    admitted_by: None,
                    served_unchained: false,
                    plane_chain: false,
                    conversation: None,
                },
            ),
            Digest::ZERO,
        );
        match sealed {
            Err(StoreError::RecordTooLarge { bytes, limit }) => {
                assert!(bytes > limit, "the error must report the real overage");
                assert_eq!(limit, Record::MAX_RECORD_BYTES);
            }
            Err(other) => panic!("refused for the wrong reason: {other}"),
            Ok(r) => panic!(
                "a {}-byte record was accepted into an append-only chain",
                r.raw().len()
            ),
        }
    }

    /// The limit does not bite ordinary records.
    ///
    /// Stated separately because a ceiling set too low is the same defect
    /// wearing the opposite sign: it would refuse the work the plane exists to
    /// do, and the test above would still pass.
    #[test]
    fn an_ordinary_record_is_nowhere_near_the_limit() {
        let r = Record::seal(
            body(
                1,
                RecordKind::RunAdmitted {
                    capability: "auditor@2.0.0".into(),
                    governed_by: None,
                    input: json!({ "ticket": "printer on fire" }),
                    input_label: crate::core::Label::trusted(),
                    input_field_labels: BTreeMap::new(),
                    policy_bundle: None,
                    canon: crate::core::canon::VERSION,
                    idempotency_key: None,
                    admitted_by: None,
                    served_unchained: false,
                    plane_chain: false,
                    conversation: None,
                },
            ),
            Digest::ZERO,
        )
        .expect("an ordinary record seals");
        assert!(
            r.raw().len() * 100 < Record::MAX_RECORD_BYTES,
            "an ordinary record is {} bytes against a {}-byte ceiling; the \
             ceiling is too close to normal traffic to be a safety net",
            r.raw().len(),
            Record::MAX_RECORD_BYTES
        );
    }

    /// A record whose input nests `levels` arrays deep.
    fn nested(levels: usize) -> RecordBody {
        let mut input = json!(null);
        for _ in 0..levels {
            input = json!([input]);
        }
        body(
            1,
            RecordKind::RunAdmitted {
                capability: "deep@1".into(),
                governed_by: None,
                input,
                input_label: crate::core::Label::trusted(),
                input_field_labels: BTreeMap::new(),
                policy_bundle: None,
                canon: crate::core::canon::VERSION,
                idempotency_key: None,
                admitted_by: None,
                served_unchained: false,
                plane_chain: false,
                conversation: None,
            },
        )
    }

    /// **A record nested past what every reader parses is refused at seal.**
    ///
    /// Without the bound the chain commits to bytes `serde_json` stops reading
    /// at 127 levels: the seal succeeds, and every later read of the run —
    /// resume, export, restore — fails on a record nobody can remove. The
    /// round-trip half is the other sign: the deepest record the bound admits
    /// reads back through the store's own path, and through an export line,
    /// which wraps it once more.
    #[test]
    fn a_record_nested_past_the_reader_limit_is_refused_at_seal() {
        // The deepest input whose record sits exactly at the bound.
        let at = (0..Record::MAX_RECORD_DEPTH)
            .rev()
            .find(|&levels| {
                let raw = canon::to_bytes(&nested(levels)).expect("canonical");
                nesting_depth(&raw) == Record::MAX_RECORD_DEPTH
            })
            .expect("a nesting that lands on the bound");

        let deepest = Record::seal(nested(at), Digest::ZERO).expect("the bound itself seals");
        let back =
            Record::from_stored_signed(deepest.raw().to_vec(), Digest::ZERO, deepest.hash, None)
                .expect("the deepest sealable record reads back");
        assert_eq!(back.body, deepest.body);
        let line = format!(
            "{{\"body\":{},\"raw\":{}}}",
            String::from_utf8(deepest.raw().to_vec()).expect("utf-8"),
            serde_json::to_string(&String::from_utf8(deepest.raw().to_vec()).expect("utf-8"))
                .expect("a string")
        );
        serde_json::from_str::<Value>(&line).expect("an export line wrapping it parses");

        match Record::seal(nested(at + 1), Digest::ZERO) {
            Err(StoreError::RecordTooDeep { depth, limit }) => {
                assert_eq!(
                    (depth, limit),
                    (Record::MAX_RECORD_DEPTH + 1, Record::MAX_RECORD_DEPTH)
                );
            }
            Err(other) => panic!("refused for the wrong reason: {other}"),
            Ok(r) => panic!(
                "a record {} levels deep was sealed, and no reader can parse it",
                nesting_depth(r.raw())
            ),
        }
        // Far past the bound, the case the limit exists for.
        assert!(Record::seal(nested(200), Digest::ZERO).is_err());
    }

    /// Brackets inside strings are text, not nesting.
    #[test]
    fn nesting_depth_skips_strings_and_escapes() {
        assert_eq!(nesting_depth(br#"{"a":"[[[{{\"]]]","b":[1,{"c":2}]}"#), 3);
        assert_eq!(nesting_depth(b"7"), 0);
    }

    fn chain_of(n: u64) -> Vec<Record> {
        let mut prev = Digest::ZERO;
        let mut out = Vec::new();
        for i in 1..=n {
            let r = Record::seal(
                body(
                    i,
                    RecordKind::StepStarted {
                        skill: format!("s{i}"),
                    },
                ),
                prev,
            )
            .unwrap();
            prev = r.hash;
            out.push(r);
        }
        out
    }

    #[test]
    fn sealing_is_deterministic() {
        let b = body(1, RecordKind::StepStarted { skill: "x".into() });
        let a = Record::seal(b.clone(), Digest::ZERO).unwrap();
        let c = Record::seal(b, Digest::ZERO).unwrap();
        assert_eq!(
            a.hash, c.hash,
            "same body + same prev must hash identically"
        );
    }

    #[test]
    fn valid_chain_verifies() {
        let records = chain_of(5);
        let head = Record::verify_chain(&records, Digest::ZERO).unwrap();
        assert_eq!(head, records.last().unwrap().hash);
    }

    #[test]
    fn tampered_payload_is_detected() {
        let records = chain_of(3);
        let mut tampered = records;
        // Rewrite the bytes without updating the hash — the classic edit.
        tampered[1].raw = b"{\"seq\":2,\"tampered\":true}".to_vec();
        let err = Record::verify_chain(&tampered, Digest::ZERO).unwrap_err();
        assert!(
            matches!(err, StoreError::Corrupt { seq: 2, .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn deleted_record_is_detected_as_a_gap() {
        let records = chain_of(4);
        let mut with_hole = records;
        with_hole.remove(2);
        let err = Record::verify_chain(&with_hole, Digest::ZERO).unwrap_err();
        assert!(matches!(err, StoreError::Corrupt { .. }));
    }

    #[test]
    fn reordered_records_break_the_chain() {
        let mut records = chain_of(4);
        records.swap(1, 2);
        assert!(Record::verify_chain(&records, Digest::ZERO).is_err());
    }

    #[test]
    fn from_stored_rejects_a_hash_that_does_not_cover_the_bytes() {
        let r = chain_of(1).pop().unwrap();
        let err = Record::from_stored_signed(b"{\"seq\":1}".to_vec(), Digest::ZERO, r.hash, None)
            .unwrap_err();
        assert!(matches!(err, StoreError::Corrupt { .. }));
    }

    #[test]
    fn from_stored_roundtrips_a_genuine_record() {
        let r = chain_of(1).pop().unwrap();
        let back = Record::from_stored_signed(r.raw().to_vec(), r.prev_hash, r.hash, None).unwrap();
        assert_eq!(back.body, r.body);
    }

    #[test]
    fn effect_records_carry_their_key() {
        let key = EffectKey::from_hex(&Digest::of(b"k").to_hex()).unwrap();
        let a = Append::new(
            RunId::generate(),
            RecordKind::EffectDone {
                declared: crate::core::DeclaredOutput::untrusted(),
                output: json!(1),
                source: None,
                by: None,
                spend: Spend::default(),
                content: None,
                elapsed_ms: None,
            },
        )
        .effect(key);
        let rec = Record::seal(a.into_body(1, 1), Digest::ZERO).unwrap();
        assert_eq!(rec.effect_key(), Some(key));
    }
}

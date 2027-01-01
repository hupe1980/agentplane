//! The declaration an agent is built from.
//!
//! Everything security-relevant about an agent — which tools it may call, what
//! it may spend, how sensitive a value it may send outward, and how far it may
//! delegate — lives here rather than in the calling code, for one
//! reason: **a builder call is invisible in review, and a file is not.** A
//! grant added by editing three lines of Rust is a grant nobody notices; the
//! same grant added to a manifest is a diff with a reviewer on it.
//!
//! Five properties make that worth anything, and each is a refusal:
//!
//! * **Unknown fields are rejected, never ignored.** `max_tokns: 100` is a typo
//!   that, in a permissive parser, silently means *no token ceiling at all*.
//!   That is the single most dangerous failure a config format can have, so
//!   every struct here is `deny_unknown_fields`.
//! * **The document says what it is.** A manifest for a different `apiVersion`
//!   or `kind` is refused rather than best-effort parsed, because a format that
//!   guesses is a format whose meaning changes under you.
//! * **The prompt is part of the declaration.** [`Identity`] puts the agent's
//!   own instructions inside the digested document, so a reworded prompt is a
//!   version bump rather than an untracked deploy. A prompt composed in Rust has
//!   no version at all: it changes, the journal records the run, and nothing
//!   connects the two.
//! * **A model id is a behaviour change, so it is versioned like one.**
//!   [`Models`] puts the provider and model in the digest. A swap made in a
//!   deploy has no version, no diff, and nothing connecting it to the runs whose
//!   outputs changed.
//! * **A manifest has a digest.** Content-addressed over canonical bytes, so
//!   "which declaration was this run governed by" has an answer that survives
//!   the file being edited. That digest is what a [`Registry`] pins, and what a
//!   journal can record.
//!
//! What this module does *not* do is execute anything: it parses, refuses, and
//! hands back a value. Enforcement lives where dispatch does —
//! `RuntimeBuilder::agent` binds the document to an identity and applies its
//! budget, and `StepCtx::gate` refuses an effect naming a model or tool this
//! document never listed.
//!
//! Every field is either enforced by the runtime or is descriptive identity.
//! Architectural injection-pattern labels are intentionally absent: arbitrary
//! skill code cannot be proven to follow one, and a security document must not
//! appear to enforce a control it cannot bind.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::{Budget, Digest, Sensitivity, canon};

mod binding;
pub use binding::{DataSubject, MemorySubject};

mod error;
pub use error::ManifestError;

/// The registry seam, and the rules every backend must apply identically.
///
/// Public because a durable or remote registry is somebody else's to write, and
/// the immutability and publisher rules are the whole security argument for
/// having a registry at all — an implementation that re-derived them would be
/// an implementation that could get them subtly wrong.
pub mod registry;
pub use registry::{MemoryRegistry, Registry, RegistryError};

mod triage;
pub use triage::{Condition, Predicate, TriagePriority, TriageRule};

/// The only API group this crate understands.
pub const API_VERSION: &str = "agentplane.hupe1980.github.io/v1alpha1";

/// The only kind.
pub const KIND: &str = "Agent";

/// A parsed, validated agent declaration.
///
/// Read from YAML with [`Manifest::parse`], or declared in Rust with
/// [`Manifest::builder`]. Both end in the same normalization and validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Which schema this document claims to be.
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    /// What kind of object. `Agent`.
    pub kind: String,
    pub metadata: Metadata,
    pub spec: Spec,
}

/// Who this agent is, for the record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub name: String,
    /// Free-form, and compared only for equality. The crate does not parse
    /// semver: it has no version-ordering decision to make, and pretending to
    /// understand a scheme it never checks would invite one.
    pub version: String,
    /// Facts about this agent that the runtime never reads.
    ///
    /// # Why an opaque map is not a hole in `deny_unknown_fields`
    ///
    /// Everywhere else a field is enforced or refused, which is what makes the
    /// manifest a review artifact. *Business owner*, *risk class* and *ticket*
    /// are facts no `spec` field should enforce, and a document that cannot
    /// hold them gets a second registry kept beside it that drifts. One map
    /// holds them without weakening the rule, because the map is **intent by
    /// construction**:
    ///
    /// * **The runtime never reads it.** No key here reaches a gate, a grant,
    ///   a prompt or a decision. There is no accessor that resolves a key to
    ///   behaviour, and adding one would be the change this doc-comment exists
    ///   to argue against. So no value here can become a security decision,
    ///   which is what an advisory *control* would be.
    /// * **The digest covers it.** Changing an owner changes
    ///   [`Manifest::digest`], so it is a version bump with a reviewer on it —
    ///   which is exactly what a governance process wants from an ownership
    ///   record, and what a wiki page cannot give it.
    /// * **Keys are namespaced, in Kubernetes' grammar.** Every key is
    ///   `prefix/name` — a DNS-subdomain prefix and a name of at most 63
    ///   characters, with 256 KiB of keys and values in all — so an entry
    ///   carries into a Kubernetes object unchanged. The prefix is required
    ///   here where Kubernetes makes it optional: an unqualified key is
    ///   exactly the name a future first-class field would want. The prefix
    ///   under [`API_VERSION`]'s own group is reserved, as `kubernetes.io/` is
    ///   there, so a first-class field is never shadowed by an annotation
    ///   somebody wrote first.
    ///
    /// Who may read them is the line Kubernetes draws between its API server
    /// and its controllers. Controllers read annotations as configuration all
    /// the time — an ingress controller's rewrite rules, cert-manager's
    /// issuer — while the API server never acts on one. The runtime is the
    /// API server here; the embedder's wiring is the controller, and this map
    /// is public so that a deploy pipeline or a cluster controller can read
    /// it and act. What the runtime refuses is only to be that controller:
    /// `kubernetes.io/ingress.class` was read as configuration with no schema
    /// and no version until it had to be promoted to a real field, and
    /// anything an agent's behaviour depends on goes in `spec` for the same
    /// reason.
    ///
    /// ```yaml
    /// metadata:
    ///   name: pattern-compliance-auditor
    ///   version: "2.0.0"
    ///   annotations:
    ///     example.com/business-owner: "Compliance, F. Meier"
    ///     example.com/risk-class: "C"
    /// ```
    ///
    /// A `BTreeMap`, so the serialization a digest is taken over does not
    /// depend on the order somebody typed the keys in.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// The annotation prefix this format keeps for itself.
///
/// Everything under the API group is reserved, so a deployment cannot write
/// `agentplane.hupe1980.github.io/budgets` today and have it mean something
/// else tomorrow. Reserving it is the price of promising that annotations
/// never collide with a field.
pub const RESERVED_ANNOTATION_PREFIX: &str = "agentplane.hupe1980.github.io/";

/// The most one manifest may carry in annotation keys and values, combined.
///
/// Kubernetes' limit, taken as is. Annotations enter the digest, the registry
/// row and every copy of the reviewed file; they are facts about the agent,
/// not a place to keep its documents.
pub const MAX_ANNOTATIONS_BYTES: usize = 256 * 1024;

/// A DNS subdomain as Kubernetes validates one: lowercase labels of letters,
/// digits and `-`, each beginning and ending alphanumeric, joined by dots, at
/// most 253 characters in all.
fn is_dns_subdomain(prefix: &str) -> bool {
    prefix.len() <= 253
        && prefix.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// An annotation name segment as Kubernetes validates one.
fn is_annotation_name(name: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_alphanumeric();
    name.len() <= 63
        && name.as_bytes().first().is_some_and(|&b| alnum(b))
        && name.as_bytes().last().is_some_and(|&b| alnum(b))
        && name
            .bytes()
            .all(|b| alnum(b) || b == b'-' || b == b'_' || b == b'.')
}

/// The declaration proper.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// Who the agent is told it is.
    ///
    /// Optional, because an embedder may compose its prompt in code. Supplying
    /// it here is what makes the prompt part of the manifest's digest — see
    /// [`Identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    #[serde(default)]
    pub security: Security,
    #[serde(default)]
    pub capabilities: Capabilities,
    /// Absent means *unbounded*, and that is a decision the manifest has to
    /// state out loud — see [`Manifest::validate`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budgets: Option<Budgets>,
    /// Tools this agent may call. An empty list grants nothing.
    #[serde(default)]
    pub tools: Vec<ToolGrant>,
    /// External context this agent may retrieve.
    ///
    /// Separate from tools because reads of prompts/resources do not grant an
    /// action, but they still cross a trust and data-egress boundary and must
    /// not be invisible in a manifested agent's review artifact.
    #[serde(default, skip_serializing_if = "ContextGrants::is_empty")]
    pub context: ContextGrants,
    /// Whether a human decides before this agent's answer is returned.
    ///
    /// Only meaningful with [`execution`](Self::execution): a hand-written skill
    /// chooses its own moment to ask, and a declaration this crate could not
    /// enforce would be exactly the decoration [`Manifest::validate`] refuses.
    /// So `oversight` without `execution` is rejected rather than ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversight: Option<Oversight>,
    /// How this agent runs — and whether it needs any code at all.
    ///
    /// Declaring it makes the agent **fully declarative**: the runtime supplies
    /// the behaviour and the embedder writes no skill. Omitting it means the
    /// behaviour is a registered [`Skill`](crate::core::Skill), and this manifest
    /// governs its boundary rather than its conduct.
    ///
    /// The difference is what the digest covers. A declarative agent is
    /// content-addressed *in its entirety*; a coded one is content-addressed
    /// only as far as its declaration reaches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<Execution>,
    /// What this agent is in a multi-agent arrangement.
    ///
    /// Absent means [`Topology::default`] — a lone specialist, which is the
    /// only shape with **no** inter-agent failure surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<Topology>,
    /// Whether a run goes on after its first answer.
    ///
    /// Absent means the agent answers once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<Conversation>,
    /// Events that start this agent when no run is waiting for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triggers: Vec<Trigger>,
    /// Which models this agent runs on.
    ///
    /// Absent means *wired in code*. `models: {}` means **no inference at all**,
    /// declared on purpose — a rules-only agent is a legitimate design, and
    /// saying so out loud is what distinguishes it from one whose model wiring
    /// somebody forgot.
    ///
    /// Unlike [`budgets`](Self::budgets), absence is not refused: an unstated
    /// budget is unbounded spend, whereas an unstated model is simply a wiring
    /// decision the embedder makes. The asymmetry is deliberate — refuse the
    /// silence that costs money, not the silence that costs nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<Models>,
    /// Shorthand for `models: { privileged: … }`, the single-model case.
    ///
    /// Resolved into [`models`](Self::models) before anything reads the
    /// document, so the digest is over the longhand: the two spellings of one
    /// declaration have one identity. Refused beside `models`, which would be
    /// two answers to one question.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelRef>,
    /// The shape of what this agent takes.
    ///
    /// Optional, because a caller writing Rust against a skill it also wrote
    /// needs no declaration. See [`Input`] for the caller that does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Input>,
    /// The shape of what this agent returns.
    ///
    /// Optional, because not every agent has a machine-readable result. See
    /// [`Output`] for why declaring it here rather than in code is the point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Output>,
    /// What this agent reads from and writes to durable memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<Memory>,
    /// Whose data a run of this agent takes in, read from the run.
    ///
    /// Each binding is resolved once per run into its `DataSubjectBound`
    /// record, and every value derived from the run's input, events and case
    /// state is attributed to it, so a subject's trace follows that data to
    /// the effects it reached. A binding that resolves to nothing refuses the
    /// run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_subjects: Vec<DataSubject>,
}

/// A conversation: after each answer the run waits for its caller's next
/// message, and the model reads the earlier turns with it.
///
/// Both limits are required, because a run that waits for a person has no end
/// of its own. Budgets count over the whole conversation. A door that cannot
/// carry a second message, such as an MCP tool call or another agent, gets one
/// answer from the same declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Conversation {
    /// How long to wait for the next message. Then the run succeeds with its
    /// last answer.
    pub idle_seconds: u64,
    /// The most messages a person may send, the first one included.
    pub max_messages: u32,
}

impl Conversation {
    /// [`idle_seconds`](Self::idle_seconds) as a duration.
    #[must_use]
    pub const fn idle(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.idle_seconds)
    }
}

/// An event that starts this agent, once, when no run is waiting for it.
///
/// Matching is equality and nothing else. An event brings data and no
/// authority: the run acts under no caller's delegation, and its input is
/// labelled as the sender's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    /// The event's kind, a `CloudEvent`'s `type`.
    pub event: String,
    /// The one authenticated sender this answers. Absent, any sender the
    /// policy lets start the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Where in the event's data the run's input is, as a JSON Pointer.
    /// Absent, the whole data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
    /// The most runs one sender may start here in a window. A repeat of an
    /// event counts once.
    pub rate_limit: RateLimit,
}

impl Trigger {
    /// Whether some event would match both.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.event == other.event
            && match (&self.from, &other.from) {
                (Some(mine), Some(theirs)) => mine == theirs,
                _ => true,
            }
    }
}

/// A declarative agent's two halves of durable memory: what it reads, and what
/// it writes.
///
/// # Why there is no semantic search here
///
/// [`StepCtx::semantic_recall`] exists and is deliberately not declarable.
/// Similarity is computed over item content, so anything able to write a memory
/// is a ranking signal: an attacker who cannot taint a value can still decide
/// *which* clean values a model is shown, and no label anywhere in the run shows
/// it. A deterministic recall's order is a fixed rule no stored item can move,
/// which is what makes it safe to spell as one reviewed line — accepting the
/// other channel belongs where somebody visibly decides to.
///
/// [`StepCtx::semantic_recall`]: crate::runtime::StepCtx::semantic_recall
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Memory {
    /// Read memories into the prompt, before the model is called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recall: Option<MemoryRecall>,
    /// Form bounded durable facts from each answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formation: Option<MemoryFormation>,
}

impl Memory {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.recall.is_none() && self.formation.is_none()
    }
}

/// What a declarative agent is given to remember, before it answers.
///
/// The recalled items are folded into the prompt under `/memory`, beside the
/// trusted `/system` instruction and the caller's `/input`, and they arrive
/// carrying **their own labels** — a memory formed from a model's answer is
/// untrusted here exactly as it was when it was written. So a recall does not
/// widen what the agent may then do: the same egress ceiling governs the model
/// call, and the same protected-field rules govern every tool the answer
/// reaches for.
///
/// One consequence: a memory above
/// [`security.max_sensitivity_egress`](Security::max_sensitivity_egress)
/// **fails the run** at the model call rather than being filtered out — a
/// silent drop would make the answer depend on a ceiling nothing in the
/// transcript mentions. Partition with `purpose`, or raise the ceiling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryRecall {
    /// Which pile to read, with the same three bindings formation writes
    /// under. See [`MemorySubject`].
    pub subject: MemorySubject,
    /// Restrict to memories kept for one purpose.
    ///
    /// Absent reads every purpose under the subject, which is the wider
    /// answer and rarely the wanted one: `purpose` is what keeps a memory
    /// written for support triage out of a payments decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// How many, at most.
    ///
    /// A ceiling on prompt size and on blast radius both. Selection is most
    /// trusted first, then newest — so a subject with more memories than this
    /// drops the *least* trusted and oldest, never a trusted memory in favour
    /// of an attacker's fresh one.
    #[serde(default = "default_recall_limit")]
    pub limit: usize,
    /// Slide each selected memory's access-retention window forward.
    ///
    /// Off by default. On, a recall is no longer a pure read — it writes a
    /// second journaled effect — which is the trade for memories that should
    /// live as long as they keep being useful.
    #[serde(default)]
    pub refresh_access: bool,
}

const fn default_recall_limit() -> usize {
    5
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextGrants {
    #[serde(default)]
    pub prompts: Vec<ContextPrompt>,
    #[serde(default)]
    pub resources: Vec<ContextResource>,
    /// Servers this agent may answer `tasks/update` input requests on.
    ///
    /// An elicitation is a server asking this plane for data — the direction
    /// an operator most needs to have said yes to — so the authority to answer
    /// belongs in the reviewed artifact beside prompts and resources, not in
    /// unreviewable wiring code.
    #[serde(default)]
    pub task_input: Vec<ContextTaskInput>,
}

impl ContextGrants {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.prompts.is_empty() && self.resources.is_empty() && self.task_input.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextPrompt {
    pub server: String,
    pub name: String,
    #[serde(default = "public_sensitivity")]
    pub max_input_sensitivity: Sensitivity,
    #[serde(default = "public_sensitivity")]
    pub output_sensitivity: Sensitivity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextResource {
    pub server: String,
    pub uri: String,
    #[serde(default = "public_sensitivity")]
    pub output_sensitivity: Sensitivity,
}

/// One server this agent may send task input responses to.
///
/// Per server rather than per task: a task id is minted by the server at
/// runtime, and an operator cannot review a name that does not exist yet.
/// Only an input ceiling — `tasks/update` returns nothing to label.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextTaskInput {
    pub server: String,
    #[serde(default = "public_sensitivity")]
    pub max_input_sensitivity: Sensitivity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryFormation {
    /// Where the formed memories are filed.
    ///
    /// A literal names one fixed pile. A **binding** —
    /// `$correlation/<namespace>`, `$case`, `$input/<pointer>` — resolves per
    /// run, which is what lets one declaration serve every customer without
    /// pooling their facts under one key. See [`MemorySubject`] for why the
    /// sources are those three and why an unrecognised `$` value is refused
    /// rather than taken as a constant.
    pub subject: MemorySubject,
    pub purpose: String,
    pub instruction: String,
    #[serde(default = "default_formation_items")]
    pub max_items: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_retention_seconds: Option<u64>,
    #[serde(default = "public_sensitivity")]
    pub max_sensitivity: crate::core::Sensitivity,
}

const fn default_formation_items() -> usize {
    3
}

const fn public_sensitivity() -> crate::core::Sensitivity {
    crate::core::Sensitivity::Public
}

/// The words an agent is given about itself.
///
/// This is the field that makes "which exact prompt produced this decision?"
/// answerable six months later. A prompt composed in Rust is a prompt with no
/// version: it changes in a deploy, the journal records the run, and nothing
/// connects the two. Declared here it is covered by [`Manifest::digest`], so a
/// reworded instruction **is** a new manifest version, visible as a diff and
/// pinnable by a consumer.
///
/// agentplane does not own the words. It owns their hash, and the one rule that
/// makes the hash mean anything: [`Identity::system_prompt`] is pure and its
/// layout is pinned by a test, because a template that changed under you would
/// alter every agent's prompt without altering a single manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// What the agent is for, in one line.
    pub role: String,
    /// How it must behave. Kept separate from [`role`](Self::role) because the
    /// two are reviewed by different people and change on different schedules.
    ///
    /// There is deliberately no third field. A `workload_id` ("the SPIFFE ID
    /// this agent runs as") would be an identity claim in a reviewed file that
    /// the runtime never checks — a reviewer would take it as binding while
    /// the plane ran the agent as whatever identity it actually held.
    /// Workload identity is configured on the plane and recorded in the
    /// journal (`IdentityBound`), where it is evidence rather than
    /// aspiration. The same rule keeps out `capabilities.requires` and
    /// `security.pattern`: a control the runtime does not check is what a
    /// reviewable file exists to eliminate.
    #[serde(default)]
    pub constraints: String,
}

impl Identity {
    /// The system prompt these words render to.
    ///
    /// Deliberately the dullest possible template: the role, a blank line, the
    /// constraints. Anything cleverer would be agentplane putting words in an
    /// agent's mouth that no reviewer of the manifest ever saw.
    ///
    /// **The layout is a compatibility surface.** Changing it changes the
    /// prompt of every agent that uses this, without changing any manifest or
    /// any digest — the one edit in this crate that could silently alter model
    /// behaviour everywhere. `a_rendered_prompt_has_a_pinned_layout` exists to
    /// make that edit a test failure.
    #[must_use]
    pub fn system_prompt(&self) -> String {
        if self.constraints.trim().is_empty() {
            self.role.trim().to_owned()
        } else {
            format!("{}\n\n{}", self.role.trim(), self.constraints.trim())
        }
    }
}

/// Human oversight, declared rather than remembered.
///
/// The Article 14 half of the manifest, and the reason it can be declared at all
/// is that the machinery already exists: durable worklists, four-eyes, and
/// declared expiry behaviour. A field naming an oversight this runtime could not
/// perform would fail the binding rule.
///
/// **[`approval`](Self::approval) carries no condition, and that is
/// deliberate.** "Require approval when severity is high" changes what the
/// agent *does*, and a predicate that changes behaviour is one step from an
/// `if` — the point where a config format stops being config. An agent whose
/// conduct depends on what it found is a skill, written in a language built for
/// decisions.
///
/// [`triage`](Self::triage) does carry one, and the distinction is the whole
/// justification: a triage rule changes nothing about the run. The answer is
/// produced, validated, returned and remembered identically whether a rule
/// matched or not; the only effect is a row in a worklist. That is *reporting*,
/// and reporting is the one place a declaration can hold a predicate without
/// becoming control flow. See [`TriageRule`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Oversight {
    /// What a human decides **before** the run continues.
    pub approval: Approval,
    /// Who may decide. Empty means anyone — a choice worth making on purpose
    /// rather than by omission.
    ///
    /// Refused when nothing gates (`approval: none` and no grant with
    /// `requires_approval`): a triage row's audience is its rule's own, so an
    /// approver list there names reviewers of a decision nobody is asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<String>,
    /// The obligation that bounds the wait.
    ///
    /// Required when something gates and refused when nothing does: triage
    /// rows are bounded by each rule's own deadline, so this one would bound
    /// a wait that never happens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<OversightDeadline>,
    /// What happens when the window closes.
    ///
    /// `proceed` is refused when nothing gates: a triage row has no run
    /// waiting behind it, so there is nothing to proceed past.
    #[serde(default)]
    pub on_expiry: Expiry,
    /// Who is added to the audience when an unanswered task escalates.
    ///
    /// Required by `on_expiry: escalate` and refused beside anything else.
    /// Escalation's one enforceable meaning is *these people can now see it*:
    /// the runtime widens the task's audience to this list, clears the stale
    /// reservation, and keeps waiting. A declaration that escalates to nobody
    /// promises a wider audience the runtime cannot produce, and a list here
    /// under a policy that never escalates is a declaration nothing reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub escalate_to: Vec<String>,
    /// Explicit consent to act with no human when the window closes.
    ///
    /// Required for [`Expiry::Proceed`] and refused otherwise, so that acting
    /// unattended is a greppable decision somebody made rather than an enum
    /// variant they picked off a list.
    #[serde(default)]
    pub allow_unattended: bool,
    /// Tasks opened **beside** a completed answer, not in front of it.
    ///
    /// Each rule is a predicate over [`Output::schema`] and an audience. The run
    /// finishes and returns; a matching rule adds a worklist row. Requires
    /// `spec.output` — a predicate over a shape nothing declares is a rule
    /// nobody can check — and every condition is typed against that schema at
    /// parse time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub triage: Vec<TriageRule>,
}

impl Oversight {
    /// Oversight naming only what is approved, as YAML gives a block that names
    /// only `approval`.
    ///
    /// Gating needs a [`deadline`](Self::deadline) as well, and
    /// [`Manifest::build`] refuses one that has none.
    #[must_use]
    pub fn new(approval: Approval) -> Self {
        Self {
            approval,
            approvers: Vec::new(),
            deadline: None,
            on_expiry: Expiry::default(),
            escalate_to: Vec::new(),
            allow_unattended: false,
            triage: Vec::new(),
        }
    }
}

/// The obligation that bounds an oversight wait.
///
/// # Why this is not just a name
///
/// It was, and the feature did not work. A declarative agent writes no code, so
/// naming an obligation it cannot register left the run failing with *"wait
/// references deadline 'review', which is not registered on this case"* — the
/// one configuration the whole declarative tier exists for. The row claiming
/// oversight was built had only ever been checked by parse tests.
///
/// So the declaration carries what registering needs, and the agent registers
/// it. `kind` and `params` are handed to the deployment's `Calendar` unchanged,
/// so *five working days* means whatever that domain says it means and this
/// crate never guesses — which is the same reason the name alone was never
/// enough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OversightDeadline {
    /// What the obligation is called on the case.
    pub name: String,
    /// The resolution rule, e.g. `hours`, `days`, `working-days`.
    ///
    /// Interpreted by the deployment's `Calendar`. A kind it does not know is a
    /// refusal at resolution time, not a silent default.
    pub kind: String,
    /// Parameters for that rule, e.g. `{ n: 2 }`.
    #[serde(default)]
    pub params: serde_json::Value,
}

/// Zero input admits no call at all — every prompt carries at least one token —
/// and zero output admits no answer, so the role could never answer. Refused for
/// the reason a zero budget ceiling is: it is a wiring mistake, not a limit.
fn refuse_zero_ceilings(models: &Models) -> Result<(), ManifestError> {
    for (field, m, ceiling) in [
        (
            "spec.models.privileged.max_input_tokens",
            &models.privileged,
            (|m: &ModelRef| m.max_input_tokens) as fn(&ModelRef) -> Option<u32>,
        ),
        (
            "spec.models.quarantined.max_input_tokens",
            &models.quarantined,
            |m| m.max_input_tokens,
        ),
        (
            "spec.models.privileged.max_tokens",
            &models.privileged,
            |m| m.max_tokens,
        ),
        (
            "spec.models.quarantined.max_tokens",
            &models.quarantined,
            |m| m.max_tokens,
        ),
    ] {
        if m.as_ref().and_then(ceiling) == Some(0) {
            return Err(ManifestError::Unenforceable {
                field,
                detail: "a per-call token ceiling of zero fails every call the role \
                         makes, since no prompt is empty and no answer is either — \
                         raise it, or remove it",
            });
        }
    }
    Ok(())
}

/// A role that compacts at or above its own `max_input_tokens` never
/// compacts: the call is refused at the bound before the provider would have
/// summarised, so the declaration promises a long conversation it cannot hold.
fn refuse_compaction_past_the_bound(models: &Models) -> Result<(), ManifestError> {
    for (field, m) in [
        ("spec.models.privileged.compaction", &models.privileged),
        ("spec.models.quarantined.compaction", &models.quarantined),
    ] {
        let Some(m) = m else { continue };
        if let (Some(compaction), Some(max)) = (&m.compaction, m.max_input_tokens)
            && compaction.trigger_tokens >= max
        {
            return Err(ManifestError::Unenforceable {
                field,
                detail: "compaction must trigger below the role's max_input_tokens — a \
                         call reaching the trigger is refused at the bound first, so \
                         the provider never compacts",
            });
        }
    }
    Ok(())
}

impl OversightDeadline {
    /// A deadline with no parameters, as YAML gives one that names only these.
    ///
    /// Set `params` afterwards for a kind that takes them, such as `hours`'s
    /// `n`.
    #[must_use]
    pub fn new(name: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            params: serde_json::Value::Null,
        }
    }

    /// Refuse a count `n` that is not a positive integer: a deadline of zero or
    /// fewer units is due, or overdue, the moment it is registered.
    fn validate_count(&self, field: &str) -> Result<(), ManifestError> {
        match self.params.get("n") {
            Some(n) if n.as_i64().is_none_or(|n| n <= 0) => Err(ManifestError::Syntax(format!(
                "{field}: '{}' counts {n} units; a deadline counts at least one",
                self.name
            ))),
            _ => Ok(()),
        }
    }

    /// The runtime shape, for registering the obligation.
    #[must_use]
    pub fn spec(&self) -> crate::core::DeadlineSpec {
        crate::core::DeadlineSpec::new(
            self.kind.clone(),
            if self.params.is_null() {
                serde_json::json!({})
            } else {
                self.params.clone()
            },
        )
    }
}

/// What a human decides on **before the run continues**.
///
/// Three values, all enforced, and none is a predicate — "require approval when
/// severity is high" is one step from an `if`, which is where a config format
/// stops being config. A condition that only *reports* is
/// [`Oversight::triage`], which is a different thing and says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Approval {
    /// Every answer waits for a person.
    Required,
    /// Only the tool calls that ask for it wait; the answer returns unattended.
    ///
    /// The shape most deployments actually want.
    /// Gating the *answer* of a tool-calling agent is a review that arrives
    /// after the agent has already moved the money — the tool ran several turns
    /// ago, and a reviewer refusing now is refusing a summary of something that
    /// already happened. Gating the **call** is the control the answer gate
    /// reads like.
    ///
    /// Declaring it obliges the grants: every **mutating** grant must set
    /// `requires_approval: true`, or the manifest is refused at parse. The
    /// mode's claim is that a person sees the calls that change the world;
    /// enforced only where somebody remembered to also write
    /// `requires_approval`, it would be runtime-identical to
    /// [`None`](Self::None) — a mode in the reviewed file that the runtime
    /// cannot tell from its absence. Read-only grants stay ungated, because
    /// the mode never claimed a person reviews reads.
    ToolsOnly,
    /// Nothing waits. The run completes and
    /// [`Oversight::triage`] decides what a person is shown afterwards.
    ///
    /// # The mode an advisory agent needs
    ///
    /// A `tool-calling` agent that grants no mutating tool **cannot act**: its
    /// arguments come from a model completion, so a mutating call with no
    /// protected fields is refused by the taint gate on every run — which is
    /// why [`Manifest::validate`] refuses that grant outright rather than
    /// letting it read as a capability. A whole class of agents is therefore
    /// advisory by construction, and for those the other two modes are both
    /// wrong: `tools-only` gates nothing because there is no mutating call to
    /// gate, and `required` suspends every run until somebody approves a
    /// *report* — a worklist that blocks, at whatever rate the world produces
    /// findings.
    ///
    /// `none` is not "no oversight". It is refused unless something else in the
    /// block does work: a `triage` rule, or a grant asking for per-call
    /// approval. An oversight block that performs nothing is the decoration
    /// this format exists to reject.
    None,
}

/// What happens when the approval window closes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Expiry {
    /// Refuse the answer. The safe default, and the default here.
    #[default]
    Deny,
    /// Widen the audience and keep waiting.
    Escalate,
    /// Return the answer with nobody having looked.
    Proceed,
}

/// How a declarative agent runs.
///
/// Present means *no Rust*: the runtime registers the behaviour itself, driven
/// entirely by this document. That is the tier where the manifest digest covers
/// the whole agent rather than only its boundary — and where the claim this
/// project can make goes past the declarative-agent standards, because the run
/// is also journaled and deterministically replayable.
///
/// **A manifest declares; it never branches.** There is no sequencing, no
/// condition, no loop keyword here and there will not be: config that encodes
/// control flow stops being config and becomes a poor programming language.
/// Where genuine structure is needed it belongs in a plan, which is
/// contract-validated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Execution {
    /// Which built-in behaviour runs this agent.
    pub kind: ExecutionKind,
    /// How many model turns a `tool-calling` agent may take, or how many
    /// steps a `planned` agent's plan may hold.
    ///
    /// A ceiling rather than a suggestion: a model that keeps asking for tools
    /// would otherwise run until the budget stopped it, and a budget stops it
    /// *after* paying for every turn. Bounded here so the failure is "this agent
    /// did not converge" rather than an invoice. Omitted means
    /// [`DEFAULT_MAX_TURNS`](Self::DEFAULT_MAX_TURNS). Zero is refused — it
    /// admits no turn, so the agent could never answer — and so is any value on
    /// `completion` or `call`, which take no turns for it to bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
}

impl Execution {
    /// Enough turns for a real chain of tool calls, few enough to notice a loop.
    pub const DEFAULT_MAX_TURNS: u32 = 8;

    /// The turn ceiling that applies: the declared one, or the default.
    #[must_use]
    pub fn turn_ceiling(&self) -> u32 {
        self.max_turns.unwrap_or(Self::DEFAULT_MAX_TURNS)
    }
}

/// The built-in behaviours a manifest may ask for.
///
/// Deliberately an enum and deliberately short. Every variant is a behaviour
/// this crate implements and tests; a config format whose behaviours are
/// open-ended is one nobody can review, because the reviewer would have to know
/// what the string does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionKind {
    /// One model call, answered in the declared [`Output`] shape.
    ///
    /// The prompt is [`Identity::system_prompt`], the model is
    /// [`Models::privileged`], the schema is [`Output::schema`], and the input
    /// is whatever the run was started with. No tools, no second turn — which
    /// covers a large and useful class of agents exactly, and covers nothing
    /// else *at all*, which is the more important half.
    ///
    Completion,

    /// Call tools until the model stops asking, then answer.
    ///
    /// Each turn is a model call; every tool the model asks for is dispatched
    /// through the ordinary governed path, so grants, field provenance, the
    /// egress ceiling and the budget all apply exactly as they would to a skill
    /// that called the tool itself. Both the model calls and the tool calls are
    /// journaled effects, so a replay reads every one back instead of asking
    /// again.
    ///
    /// **Declaring is not authorizing.** The model is offered exactly the tools
    /// the manifest grants, and the name it picks is matched against that list
    /// byte for byte. A name that matches nothing is reported back to the model
    /// as a failed call rather than ending the run: the model gets a chance to
    /// correct itself, and it never gets the tool it nearly named.
    ToolCalling,

    /// Plan first over trusted input, then execute without the model.
    ///
    /// One privileged call reads the run's input — which MUST be trusted, and
    /// an untrusted input is refused outright — and emits a plan in a bounded
    /// schema: which granted tools to call, in what order, with which
    /// arguments. The runtime validates every step against the manifest's
    /// grants and executes the plan itself. Step outputs travel between steps
    /// as **labelled data bound by reference** (`$step0/txn/id`), never back
    /// through a model's context, so a hostile tool output cannot steer the
    /// steps that follow it: control flow was fixed before anything untrusted
    /// was read, and the data it touches keeps its provenance into every
    /// protected-field and taint gate.
    ///
    /// This is the dual-model pattern completed (`CaMeL`'s shape): a `parse`
    /// step hands a prior output to the **quarantined** model under a
    /// declared schema and a fixed extraction-only instruction, and the only
    /// thing a parse can say out of band is *not enough information*, which
    /// fails the step. Nothing a parse returns becomes trusted — schema-shaped
    /// is not trusted, and the only promotion anywhere is a typed, journaled
    /// release.
    ///
    /// Bought at a price [`ToolCalling`](Self::ToolCalling) does not pay: a
    /// plan cannot react to what it discovers mid-flight. Choose `planned`
    /// when the task's shape is known up front and the inputs the tools
    /// return are hostile; choose `tool-calling` when the shape is the
    /// discovery.
    Planned,

    /// Dispatch the one granted tool, with the run's input as its arguments.
    ///
    /// No model is declared or called: the caller — typically an agent
    /// framework with a model of its own — chose the call, and this agent
    /// governs it. The dispatch is a `planned` tool step's: the arguments are
    /// held to the tool's declaration, and the grant, its protected fields,
    /// the egress ceiling, the budget and the approval gate all apply; the
    /// tool's result is the answer.
    ///
    /// `spec.input` binds, and is refused at parse unless every object in it
    /// is closed (`additionalProperties: false`): the input is validated
    /// against it, and then against the tool's declaration when there is
    /// one, before any effect. Input a served caller supplies is untrusted, so a mutating
    /// grant's authority-bearing fields need `allowed_sources` naming the
    /// caller or a `one_of` menu — `require_trusted` refuses every served call.
    /// Choose `planned` when the shape is a sequence.
    Call,
}

impl ExecutionKind {
    /// The kind, spelled the way a manifest spells it.
    ///
    /// So a diagnostic quotes the word an author would search their own file
    /// for, rather than a Rust variant name that appears nowhere in the YAML.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completion => "completion",
            Self::ToolCalling => "tool-calling",
            Self::Planned => "planned",
            Self::Call => "call",
        }
    }
}

/// Where this agent sits in a multi-agent arrangement.
///
/// The field's justification is a measurement: MAST finds **inter-agent
/// misalignment is 36.9 % of observed multi-agent failures** — a failure class
/// that exists only if you chose it. So the arrangement is declared rather than
/// emergent, and the combinations that describe nothing are refused.
///
/// [`mode`](Self::mode) is *how many agents and why*. [`role`](Self::role) is
/// *what this one is*. They are separate because the same shape supports
/// different roles: a collaborative arrangement has one orchestrator and several
/// specialists, and each has its own manifest.
///
/// The rule that carries real weight is **a specialist may not delegate**. The
/// consistently reported top failure mode of handoff architectures is the
/// infinite loop — A hands to B, B to C, C back to A — and the structural answer
/// is that most agents in an arrangement have no authority to hand off at all.
/// A specialist declaring [`Security::max_delegation_depth`] above zero is
/// refused, because it is an orchestrator that nobody reviewed as one.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Topology {
    /// How many agents, and therefore how much coordination risk.
    #[serde(default)]
    pub mode: TopologyMode,
    /// What this agent is within that shape.
    #[serde(default)]
    pub role: Role,
    /// Why collaboration is warranted.
    ///
    /// Required for [`TopologyMode::Collaborative`] and refused otherwise:
    /// collaboration costs roughly an order of magnitude more tokens and opens
    /// the whole inter-agent failure surface, so *why* belongs in the file where
    /// a reviewer can disagree with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Justification>,
}

/// How many agents contribute to one task.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum TopologyMode {
    /// One agent, one context, many tools. Inter-agent failure is structurally
    /// absent, which is why it is the default.
    #[default]
    Single,
    /// Several agents contribute to one task. The full failure surface.
    Collaborative,
}

/// What an agent is within an arrangement.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Does one thing and hands off to nobody.
    ///
    /// The default, and the only role safe to assume: an agent that turns out to
    /// delegate when nobody expected it to is how a bounded task becomes an
    /// unbounded one.
    #[default]
    Specialist,
    /// Decomposes a task, delegates to specialists, assembles the result.
    ///
    /// The only role permitted to delegate, which is what makes the depth
    /// ceiling in [`Security::max_delegation_depth`] a bound on the arrangement
    /// rather than on one agent's manners.
    Orchestrator,
}

/// Why collaboration is worth its cost.
///
/// Each is checkable in principle rather than rhetorical, which is the point of
/// enumerating them instead of taking free text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Justification {
    /// Sub-tasks operate on provably disjoint inputs.
    ///
    /// Overlapping inputs are **false parallelism**: paying the coordination
    /// cost and gaining nothing.
    ParallelDisjoint,
    /// Sub-tasks require strictly different capabilities.
    ///
    /// The reason worth emphasising, because neither side of the public
    /// multi-agent debate raises it: **the best reason to split agents is often
    /// security, not capability.** If a sub-task needs credentials the parent
    /// should not hold, delegating to a narrower agent is least privilege, and
    /// the coordination cost buys a real security property rather than
    /// hypothetical speed.
    DistinctAuthority,
}

/// The models an agent runs on, by role.
///
/// Declared here rather than in code because **a model id is a behaviour
/// change**: swapping a model alters what the agent does far more than most
/// code edits, and a swap made in a deploy has no version, no diff, and nothing
/// connecting it to the runs whose outputs changed. In the manifest it is
/// covered by [`Manifest::digest`], so it is a version bump.
///
/// The roles are not decoration: a hand-written skill can choose a quarantined
/// model for untrusted material while the manifest keeps that model choice in
/// the reviewed, digested allowlist — and in the declarative tier, **memory
/// formation runs on the quarantined model when one is declared**. Formation
/// is the dual-model pattern's quarantined job to the letter: it reads content
/// derived from untrusted input, is offered no tools, and must answer in a
/// bounded schema, so the model designated for untrusted contact is the one
/// that writes durable memory from it. The answer itself stays on the
/// privileged model.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Models {
    /// The model trusted with tool calls and decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged: Option<ModelRef>,
    /// The model that reads untrusted material and holds no authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<ModelRef>,
}

/// One model, named the way a provider names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModelRef {
    /// The driver: `anthropic`, `openai`, or whatever an embedder registered.
    ///
    /// Not an enum. This crate does not own the set of providers, and a closed
    /// enum here would make adding a driver a breaking change to the manifest
    /// format for everyone who never used it.
    pub provider: String,
    /// The provider's own model identifier, pinned exactly.
    pub model: String,
    /// A per-call output ceiling, if this role needs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// A per-call input ceiling: the most tokens one call may send, cached
    /// ones included.
    ///
    /// Output is bounded before the call, because `max_tokens` is sent to the
    /// provider; input is not — it grows with the conversation — so this is
    /// checked against what the provider reports, and a call that sent more
    /// fails. With `max_tokens` and `pricing` it states what one call can
    /// cost, which is what a tenant's spend quota reserves beside the run's
    /// ceiling: under a quota a role without it leaves that figure unbounded
    /// and the run is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_tokens: Option<u32>,
    /// Explicit reasoning depth. Omitted uses the selected model's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<crate::model::ReasoningEffort>,
    /// Ask for a readable summary of the model's reasoning beside each answer.
    ///
    /// Shown on the completion and in the live stream; never the provider's
    /// signed or encrypted reasoning. A driver whose wire cannot ask —
    /// `chat-completions`, `bedrock` — sends nothing and returns none.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reasoning_summary: bool,
    /// Ask the provider to compact the conversation once a call's input
    /// reaches `trigger_tokens`, optionally under summary `instructions`.
    /// `anthropic` (at least 50 000) and `openai` (no instructions) compact;
    /// every other driver refuses the call. Must be below `max_input_tokens`
    /// when both are declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<crate::model::Compaction>,
    /// What this model's tokens cost, in minor units per million tokens.
    ///
    /// Required on every declared role when `budgets.max_minor_units` is set:
    /// an unpriced call reports no money, and a money ceiling beside one is a
    /// control that never binds. There is no built-in price table — rates
    /// change, and the deployment is the party that knows its contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<crate::model::Pricing>,
}

impl ModelRef {
    /// A role naming only its driver and model, as YAML gives one that names
    /// only those.
    #[must_use]
    pub fn new(provider: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            model: model.into(),
            max_tokens: None,
            max_input_tokens: None,
            reasoning_effort: None,
            reasoning_summary: false,
            compaction: None,
            pricing: None,
        }
    }

    /// The most one call through this role can report, when the declaration
    /// bounds it: `max_input_tokens` plus the output ceiling in tokens, and
    /// those tokens at the declared price in money.
    ///
    /// The output ceiling is `max_tokens`, or the default every call is sent
    /// with when the role names none — either way the figure the provider is
    /// told. Input is priced at the dearest of the input, cache-read and
    /// cache-write rates, because which of them a call's input lands in is the
    /// provider's decision, not the declaration's. An unpriced role reports no
    /// money, so its money figure is zero.
    ///
    /// `None` when `max_input_tokens` is absent: input grows with the
    /// conversation, and nothing else bounds it.
    #[must_use]
    pub fn call_bound(&self) -> Option<crate::core::Spend> {
        let input = u64::from(self.max_input_tokens?);
        let output = u64::from(
            self.max_tokens
                .unwrap_or(crate::model::ModelCall::DEFAULT_MAX_OUTPUT_TOKENS),
        );
        let minor_units = self.pricing.map_or(0, |p| {
            let rate = p
                .input
                .max(p.cache_read)
                .max(p.cache_write)
                .max(p.cache_write_1h);
            let micro = u128::from(input)
                .saturating_mul(u128::from(rate))
                .saturating_add(u128::from(output).saturating_mul(u128::from(p.output)));
            u64::try_from(micro.div_ceil(1_000_000)).unwrap_or(u64::MAX)
        });
        Some(crate::core::Spend {
            tokens: input.saturating_add(output),
            minor_units,
        })
    }
}

/// A declared [`ModelRef`] in the model layer's vocabulary.
fn role(r: &ModelRef) -> crate::model::ModelRole {
    crate::model::ModelRole {
        reasoning_summary: r.reasoning_summary,
        compaction: r.compaction.clone(),
        model: crate::model::ModelId::new(&r.provider, &r.model),
        max_output_tokens: r.max_tokens,
        max_input_tokens: r.max_input_tokens,
        reasoning_effort: r.reasoning_effort,
        pricing: r.pricing,
    }
}

/// The shape a caller must send.
///
/// The mirror of [`Output`], for the caller a result contract never had to
/// consider: **a model composing the arguments.** An embedder starting a run
/// holds the shape in its own code on both sides and an A2A peer's
/// message is the sender's problem — neither is true once an agent is offered
/// as a tool to somebody else's model.
///
/// Covered by [`Manifest::digest`], so the schema a model was offered on a
/// given run is the schema somebody approved. Held to the rule
/// [`Output::schema`] is held to: `{}` permits anything while reading as a
/// declaration, so an agent that genuinely takes anything omits `input`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// A JSON Schema, carried opaquely — never parsed as a schema by this
    /// crate, only checked to be a non-empty object.
    pub schema: serde_json::Value,
}

/// The shape an agent promises its callers.
///
/// `capabilities.provides` names a capability; this says what comes back. A
/// schema that lives in the embedder's Rust is a contract with no version: it
/// changes in a deploy, every consumer parsing the old shape breaks, and
/// nothing connects the break to the change. Declared here it is covered by
/// [`Manifest::digest`], so narrowing a field is a version bump a consumer can
/// pin against.
///
/// The provider enforces this during generation and the driver validates the
/// parsed result locally as defense in depth. The first prevents invalid output
/// from consuming tokens; the second stops provider or emulation drift from
/// becoming malformed application data.
///
/// What the schema is *not* is inert. Handed to
/// [`ModelCall::expecting`](crate::model::ModelCall::expecting) it goes into the
/// **effect key**, so editing it makes a replay report divergence rather than
/// quietly reinterpreting last year's stored answer under today's rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Output {
    /// A JSON Schema, carried opaquely.
    ///
    /// Never parsed as a schema by this crate — only checked to be a non-empty
    /// object, because `{}` is a *valid* JSON Schema meaning "anything", and an
    /// output contract that constrains nothing is the trap this field exists to
    /// close. An agent with no machine-readable result omits `output` entirely.
    pub schema: serde_json::Value,
}

/// The constraints a runtime enforces.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Security {
    /// The highest sensitivity any value may reach an outward sink at. Combined
    /// with the sink's own ceiling at dispatch; the stricter limit wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity_egress: Option<Sensitivity>,
    /// The highest sensitivity a value may reach an effect **whose arguments
    /// the journal records**.
    ///
    /// A different question from [`max_sensitivity_egress`](Self::max_sensitivity_egress),
    /// and the one that decides whether personal data in a run can ever be
    /// erased. The journal is append-only, so an argument recorded there — a
    /// model prompt, a tool call's arguments — is never removed. Egress asks
    /// *may this leave*; this asks *may this be written down forever*.
    ///
    /// This is the **refuse it** answer. The **seal it** answer is
    /// `RuntimeBuilder::keyring`, which puts the same payloads under a per-case
    /// data key that `erase_case` destroys, reaching every copy including
    /// backups. They compose rather than compete: a sealed deployment may still
    /// declare a ceiling for the classes it would rather never hold at all,
    /// since a sealed record is still a record and a key ring is still an
    /// operational dependency.
    ///
    /// Absent means unbounded. Setting it makes the mistake a refusal at
    /// dispatch rather than a discovery at an erasure request: bytes above the
    /// ceiling belong in a blob, with the chain committing to the digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity_journaled: Option<Sensitivity>,
    /// How far authority may be re-delegated. Checked both against the runtime's
    /// configured identity and against every delegating sink before dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delegation_depth: Option<u8>,
    /// Rules over a value's content, applied at admission, where an effect's
    /// output arrives, and at sinks. They may refuse a value, raise its
    /// sensitivity or redact it at a sink — never admit, trust or lower it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<crate::content::Content>,
}

/// What this agent offers, as capability strings.
///
/// `provides` is enforced: the plane refuses to build if a declared capability
/// has no skill behind it, and an Agent Card advertises exactly these. There
/// is no `requires` twin: parsed and digest-covered but never checked, it
/// would be the advisory-control shape I12 forbids, and its enforced meaning
/// (does a requirement bind a plane-mate's capability, a `tool://agent`
/// grant, or a peer?) is not pinned. A build check that every required
/// capability is available on the plane is a well-formed future control;
/// until it exists, the field does not.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    #[serde(default)]
    pub provides: Vec<String>,
}

/// Ceilings, in the manifest's own vocabulary.
///
/// Every ceiling here except `max_replans` is checked **before** the work and
/// against *every* effect the run performs, not only its model calls. An
/// omitted field means no limit; a field set to `0` therefore means the run may
/// not take its first step or perform its first effect of any kind, and
/// [`validate`](Manifest::validate) refuses it — see
/// [`max_tokens`](Self::max_tokens).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    /// Plan nodes this run may execute, checked before each one starts.
    ///
    /// Refused at `0`, which would stop the run before its first step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps: Option<usize>,
    /// Externally visible operations of **every** kind — a tool call, a clock
    /// read and a model completion each cost one, so this is not a model
    /// ceiling.
    ///
    /// Refused at `0`, which would refuse the run's first effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effects: Option<usize>,
    /// Metered units consumed, compared against the run's total before **every**
    /// effect — including effects that consume no tokens at all.
    ///
    /// That is the misreading this field attracts, so it is worth stating
    /// plainly: this is not "how much the model may spend", it is a gate every
    /// effect passes through, and a run that has reached the ceiling performs no
    /// further operation of any kind. `0` is refused for exactly that reason —
    /// it reads as "no permission to spend" and behaves as "this agent can never
    /// do anything", including on an agent that declares no models.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    /// Money in minor units — cents, not euros. A float here would make a
    /// budget that fails to bind by a rounding error, and money is the one
    /// number nobody accepts "approximately" for.
    ///
    /// Gates **every** effect, exactly like [`max_tokens`](Self::max_tokens),
    /// and `0` is refused for the same reason: a free tool call still has to
    /// pass the ceiling. Refused beside a declared model role with no
    /// [`pricing`](ModelRef::pricing): that role's calls report no money.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_minor_units: Option<u64>,
    /// How many times the run may change its plan.
    ///
    /// `0` is meaningful and accepted: it means the plan the run started with is
    /// the plan it finishes with. Unlike the ceilings above, this one is
    /// consumed by an event that may simply never happen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_replans: Option<u32>,
    /// Seconds. Named for its unit so a manifest cannot mean minutes.
    ///
    /// Checked before each step and effect against elapsed time, which starts at
    /// zero — so `0` refuses the first step and is refused at parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wallclock_secs: Option<u64>,
    /// How many times the policy may refuse this run before it is stopped.
    ///
    /// The declarative half of the control the security model names: refusals
    /// carry a uniform message so a model cannot tell one from another, but the
    /// refused/allowed bit still leaks once per attempt, and what bounds that
    /// channel is bounding the attempts. A run that keeps hitting the policy is
    /// probing it — and, read operationally, has stopped making progress.
    ///
    /// `0` is meaningful and accepted, like [`max_replans`](Self::max_replans)
    /// and unlike every ceiling above: it is counted *after* the refusal, so it
    /// says the first refusal ends the run. A run nothing refuses never notices
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_denials: Option<u32>,
    /// Bytes this agent may send into sinks in one run.
    ///
    /// The declarative half of the one axis a label does not have. Sensitivity
    /// says *what may this value touch*; it does not say *how much of it left*,
    /// and every other ceiling here bounds work rather than disclosure — an
    /// extraction sized just under an effect count passes all of them.
    ///
    /// Counted as the canonical size of what each effect sends: a tool call's
    /// arguments, a peer call's payload, a model call's whole request — tool
    /// results, declarations and granted media included. Reads cost nothing.
    ///
    /// `0` is meaningful and accepted, like the two ceilings above: it says
    /// this agent may read and may not send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_egress_bytes: Option<u64>,
    /// How many of a plan's ready steps may run at once.
    ///
    /// A plan with any width dispatches its ready set concurrently, and each
    /// step in flight holds a connection, a share of the provider's rate limit
    /// and one operation's worth of spend the metered ceilings above have
    /// admitted and not yet billed. Omitted means the plan's own width is the
    /// bound. Refused at `0`, which would dispatch nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_parallel_steps: Option<usize>,
}

/// One tool this agent may call, and on what terms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolGrant {
    /// Which tool, as `tool://server/name`.
    ///
    /// Transport-neutral on purpose: the deployment's wiring decides whether
    /// `server` is an MCP connection, tools compiled into the binary, `agent`
    /// for another agent on this plane, or the id of a registered A2A peer —
    /// so this document states only what a reviewer can actually check.
    #[serde(rename = "ref")]
    pub reference: String,
    /// The exact MCP authority level the tool must declare before anything is
    /// wired. A match grants no permissions.
    ///
    /// Refused at parse on a `tool://agent/…` grant and at build on a peer's:
    /// neither publishes a listing to compare with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_authority: Option<String>,
    /// Whether calling it changes the world.
    ///
    /// Defaults to **true**, which is the whole posture: a tool nobody thought
    /// about gets the treatment that makes the runtime cautious, not the one
    /// that makes it fast.
    #[serde(default = "yes")]
    pub mutates: bool,
    /// The highest sensitivity this tool may be shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity: Option<Sensitivity>,
    /// Authority-bearing JSON arguments and the lineage each is allowed to
    /// derive from. These rules are part of the canonical manifest digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_fields: Vec<crate::core::ProtectedField>,
    /// What this tool does, in the words the **model** is given.
    ///
    /// It lives in the manifest rather than in code for the same reason the
    /// system prompt does: it is text that steers what an agent reaches for, so
    /// it belongs where a reviewer sees it as a diff and where the digest covers
    /// it. A tool description edited in a deploy changes which tool a model
    /// picks, with no version and nothing connecting it to the runs whose
    /// behaviour changed.
    ///
    /// A `tool-calling` or `planned` agent requires it; a skill knows what it is
    /// calling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether a person approves each call, before it happens.
    ///
    /// The gate for a high-impact action. The task shows the **exact tool and
    /// the exact arguments** that will be dispatched — not a description of
    /// them, and not the answer they will eventually produce — because a
    /// reviewer who cannot see what will happen is not reviewing.
    ///
    /// Needs `spec.oversight`, which supplies the approvers, the obligation
    /// bounding the wait and what happens when it closes. Refused without it:
    /// a grant claiming a human is in the loop when nothing would ask one is
    /// exactly the decoration this format rejects.
    ///
    /// There is deliberately no diff. A diff needs the resource's current state,
    /// which is domain knowledge this runtime does not have — and a field named
    /// `diff` that showed arguments would be a control claiming more than it
    /// does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_approval: bool,
    /// A read-only tool that computes what this call *will do*, shown to the
    /// reviewer beside the call itself.
    ///
    /// [`requires_approval`](Self::requires_approval) shows the exact call, and
    /// for `transfer(to: "GB-4471", amount: 12000)` that **is** the change.
    /// `archive(older_than: "2024-01-01")` shows an instruction and not the
    /// four thousand records it touches; a reviewer of an instruction approves
    /// a sentence. The runtime cannot compute the consequences — that needs
    /// the tool's own dry run — but a manifest can name one, and then *the
    /// reviewer sees consequences* is a claim the declaration asserts and the
    /// runtime enforces.
    ///
    /// ```yaml
    /// - ref: "tool://archive/purge"
    ///   mutates: true
    ///   requires_approval: true
    ///   preview: "tool://archive/purge_preview"   # read-only, same arguments
    /// ```
    ///
    /// Before the task opens the preview is called **with the same
    /// arguments** and its answer lands in
    /// [`Justification::evidence`](crate::core::Justification::evidence) — an
    /// ordinary effect, journaled and replayed rather than repeated. If it
    /// fails the task opens anyway and says so: refusing a payment over an
    /// unavailable convenience would be the wrong trade.
    ///
    /// Refused at parse: a `preview` without `requires_approval` (nothing would
    /// call it), one naming a grant declared `mutates: true` (a dry run that
    /// changes the world), one naming an ungranted tool (a call with no
    /// declared safety), and one naming the grant itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    /// Tell the tool whose approval released the call.
    ///
    /// The signed `_meta` block of an approved call then carries the
    /// approver's name and what established it, so the service that stores the
    /// change can record who released it. A call released because its window
    /// closed names nobody.
    ///
    /// Off by default because the name leaves the plane: an erasure here does
    /// not reach the copy the tool keeps.
    ///
    /// Refused at parse without `requires_approval`, and on an agent grant.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disclose_approver: bool,
    /// A JSON Schema for the arguments, carried opaquely.
    ///
    /// Sent to providers that enforce it during generation, so a well-shaped
    /// schema means fewer malformed calls — and fewer arguments that reach the
    /// protected-field check only to be refused after the tokens are paid for.
    ///
    /// Not a security control. A schema constrains *shape*, and every value it
    /// admits is still untrusted; what refuses an authority-bearing argument is
    /// [`protected_fields`](Self::protected_fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
    /// At most `count` calls to this tool in any `window_seconds`, across every
    /// run of the tenant.
    ///
    /// ```yaml
    /// - ref: "tool://payments/refund"
    ///   rate_limit: { count: 20, window_seconds: 3600 }   # twenty an hour
    /// ```
    ///
    /// Counted per tenant per tool reference in the quota store, so instances
    /// sharing a store share the count, and every ceiling the plane's
    /// declarations state for one tool binds every agent calling it. The
    /// window slides. A call past the ceiling is refused before it is announced
    /// and the run stops `exhausted`, like a budget: resume it once the window
    /// has room. A retry of one call spends once; an undo is counted and never
    /// refused.
    ///
    /// Refused at parse: a zero count, a zero window or one longer than 31
    /// days (how long a store keeps the count), and a ceiling on an agent grant, which dispatches through
    /// `commission` where no rate is counted. Refused at build: a plane with no
    /// quota store to count in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimit>,
}

impl ToolGrant {
    /// A grant naming only its tool, as YAML gives one that names only `ref`.
    ///
    /// So it **mutates**: the parser's default, and the safe one. A grant that
    /// does not mutate skips the whole-value taint gate and is retried after a
    /// timeout, so saying so is the author's job, never a constructor's.
    #[must_use]
    pub fn new(reference: impl Into<String>) -> Self {
        Self {
            reference: reference.into(),
            reviewed_authority: None,
            mutates: yes(),
            max_sensitivity: None,
            protected_fields: Vec::new(),
            description: None,
            requires_approval: false,
            preview: None,
            disclose_approver: false,
            arguments: None,
            rate_limit: None,
        }
    }

    /// Draft a mutating grant with the server's description, closed argument
    /// schema and any declared authority level pinned for review.
    ///
    /// Review the text and set field rules before deployment. Neither the
    /// level nor the hints determine permissions, approval or recovery.
    #[must_use]
    pub fn drafted_from(discovered: &crate::tools::Discovered) -> Self {
        Self {
            reviewed_authority: discovered.authority_level.clone(),
            description: Some(discovered.description.clone()),
            arguments: Some(crate::tools::closed_schema(&discovered.input_schema)),
            ..Self::new(discovered.id.reference())
        }
    }
}

impl crate::tools::Discovered {
    /// Compare the description, argument schema and authority level pinned
    /// in the grant. Omitted fields are ignored. The schema is closed as in
    /// [`ToolGrant::drafted_from`].
    #[must_use]
    pub fn drift(&self, grant: &ToolGrant) -> Vec<crate::tools::Drift> {
        let mut drift = Vec::new();
        if grant
            .description
            .as_ref()
            .is_some_and(|reviewed| *reviewed != self.description)
        {
            drift.push(crate::tools::Drift::Description);
        }
        if grant
            .arguments
            .as_ref()
            .is_some_and(|reviewed| *reviewed != crate::tools::closed_schema(&self.input_schema))
        {
            drift.push(crate::tools::Drift::Arguments);
        }
        if grant.reviewed_authority.is_some() && grant.reviewed_authority != self.authority_level {
            drift.push(crate::tools::Drift::Authority);
        }
        drift
    }
}

/// A cross-run ceiling on one tool: see [`ToolGrant::rate_limit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// Calls admitted per window. At least one.
    pub count: u32,
    /// The window, in seconds. At least one, at most 31 days.
    pub window_seconds: u64,
}

impl From<RateLimit> for crate::quota::RateCeiling {
    fn from(r: RateLimit) -> Self {
        Self {
            count: r.count,
            window_seconds: r.window_seconds,
        }
    }
}

const fn yes() -> bool {
    true
}

/// Cut every schema description down to its first paragraph.
///
/// The prose is single-sourced from the types' own documentation, which is
/// written for a Rust reader at essay length; a hover box wants the opening
/// sentence. Rustdoc's `` [`X`] `` link spelling renders literally in an
/// editor, so it is reduced to plain code formatting on the way.
fn trim_descriptions(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(object) => {
            if let Some(serde_json::Value::String(text)) = object.get_mut("description") {
                *text = text
                    .split("\n\n")
                    .next()
                    .unwrap_or_default()
                    .replace("[`", "`")
                    .replace("`]", "`")
                    .replace('\n', " ");
            }
            for value in object.values_mut() {
                trim_descriptions(value);
            }
        }
        serde_json::Value::Array(items) => {
            for value in items {
                trim_descriptions(value);
            }
        }
        _ => {}
    }
}

/// Every `tool://server/name` written in a piece of prose.
///
/// Scans for the scheme and takes the run of characters a reference may
/// contain, so surrounding punctuation — a backtick, a comma, a closing
/// parenthesis, the end of a sentence — is not swallowed into the name. Anything
/// the reference parser then refuses is skipped rather than reported: prose
/// containing the literal text `tool://` in a sentence about the scheme itself
/// is not a grant somebody forgot.
///
/// The reviewer's spelling; [`wire_names_in`] finds the model's.
fn tool_references_in(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(crate::tools::TOOL_SCHEME) {
        let candidate: String = rest[at..]
            .chars()
            .take_while(|c| {
                c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '-' | '_' | '.' | '+')
            })
            .collect();
        if crate::tools::ToolId::parse(&candidate).is_some() {
            found.push(candidate);
        }
        // Advance past the scheme, never past the candidate: two references
        // written back to back must both be seen.
        rest = &rest[at + crate::tools::TOOL_SCHEME.len()..];
    }
    found.sort();
    found.dedup();
    found
}

/// Every `server__name` a piece of reviewed prose spells out.
///
/// The model's spelling, and the one an author writing a procedure reaches for,
/// because it is what a `tool-calling` or `planned` agent is offered.
///
/// Separate from [`tool_references_in`] because the two are matched against
/// different things: a reference against the grant's `ref`, a wire name against
/// what the model is shown. Both are mechanical, which is what separates them
/// from prose — a paragraph saying *"search the ledger"* names a tool in a way
/// no checker can tell from an ordinary verb.
fn wire_names_in(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))) {
        // `__` is the separator and cannot occur inside a component, so a word
        // carrying exactly one is a wire name and a word carrying none is
        // ordinary prose.
        if word.matches("__").count() == 1
            && !word.starts_with("__")
            && !word.ends_with("__")
            && word.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.')
            })
        {
            found.push(word.to_owned());
        }
    }
    found.sort();
    found.dedup();
    found
}

impl Manifest {
    /// The privileged role, resolved to the model layer's vocabulary.
    ///
    /// The **whole** role — id plus the `max_tokens` and `reasoning_effort`
    /// declared beside it — because a role's ceilings are half the
    /// declaration, and every seam that carried the id alone has ended up
    /// silently dropping the other half.
    #[must_use]
    pub fn privileged_role(&self) -> Option<crate::model::ModelRole> {
        self.spec.models.as_ref()?.privileged.as_ref().map(role)
    }

    /// The quarantined role for untrusted contact, when one is declared.
    ///
    /// `None` means the manifest designates no separate model for hostile
    /// content; callers fall back to the privileged role's own declaration,
    /// never to a driver default.
    #[must_use]
    pub fn quarantined_role(&self) -> Option<crate::model::ModelRole> {
        self.spec.models.as_ref()?.quarantined.as_ref().map(role)
    }

    /// Begin a programmatic declaration with the required identity fields.
    ///
    /// YAML and Rust construction converge on [`Manifest::build`]; neither gets
    /// a weaker validation path. The builder is intentionally small rather than
    /// mirroring every nested field with dozens of forwarding methods: callers
    /// configure the public typed [`Spec`] directly and the final build
    /// normalizes and validates it.
    #[must_use]
    pub fn builder(name: impl Into<String>, version: impl Into<String>) -> ManifestBuilder {
        ManifestBuilder {
            metadata: Metadata {
                name: name.into(),
                version: version.into(),
                annotations: BTreeMap::new(),
            },
            spec: Spec::default(),
        }
    }

    /// Normalize and validate a typed manifest value.
    ///
    /// Use this after direct struct construction. It is the programmatic twin
    /// of [`Manifest::parse`] and prevents the common DX failure where a caller
    /// can build a value that YAML would have refused.
    pub fn build(mut self) -> Result<Self, ManifestError> {
        self.normalize();
        self.validate()?;
        Ok(self)
    }

    /// Parse and validate a YAML manifest.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Syntax`] if it is not well-formed — which includes an
    /// unknown field, because a field this crate does not recognise in a
    /// security document is a mistake and not an extension. See
    /// [`Manifest::validate`] for the rest.
    pub fn parse(yaml: &str) -> Result<Self, ManifestError> {
        let mut m: Self = crate::yaml::from_str(yaml).map_err(ManifestError::Syntax)?;
        m.normalize();
        m.validate()?;
        Ok(m)
    }

    /// Parse a file holding **several** manifests, separated by `---`.
    ///
    /// The Kubernetes packaging convention, adopted for the same reason it won
    /// there: a multi-agent room is one deployable thing, and three files that
    /// only make sense together are three chances to deploy two of them.
    ///
    /// **The file is packaging; identity stays per-agent.** Each document
    /// keeps its own digest, so pinning, signing and "a model swap is a
    /// version bump" are unchanged — a bundle digest would make one agent's
    /// prompt edit move its neighbours' identities. Empty documents (a stray
    /// leading or trailing `---`) are skipped, as Kubernetes skips them; a
    /// file with *no* manifest in it is refused rather than answered with an
    /// empty room.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Syntax`] naming the failing document's position, the
    /// same validation errors [`Manifest::parse`] raises per document, and a
    /// refusal for two documents sharing one `metadata.name` — one file
    /// declaring the same agent twice is a merge conflict, not a room.
    pub fn parse_all(yaml: &str) -> Result<Vec<Self>, ManifestError> {
        let mut manifests: Vec<Self> = Vec::new();
        let documents = crate::yaml::documents(yaml).map_err(ManifestError::Syntax)?;
        for (index, value) in documents.into_iter().enumerate() {
            let ordinal = index + 1;
            let mut m: Self = crate::yaml::from_value(value)
                .map_err(|e| ManifestError::Syntax(format!("document {ordinal}: {e}")))?;
            m.normalize();
            m.validate()?;
            if let Some(twin) = manifests
                .iter()
                .find(|prior| prior.metadata.name == m.metadata.name)
            {
                return Err(ManifestError::Syntax(format!(
                    "document {ordinal} declares agent '{}' a second time (first at \
                     version {}) — one file declaring the same agent twice is a merge \
                     conflict, not a room",
                    m.metadata.name, twin.metadata.version
                )));
            }
            manifests.push(m);
        }
        if manifests.is_empty() {
            return Err(ManifestError::Syntax(
                "the file contains no manifest documents".to_owned(),
            ));
        }
        Ok(manifests)
    }

    /// Parse a **set of separately embedded documents**, keyed by declared name.
    ///
    /// # The shape [`parse_all`](Self::parse_all) does not cover
    ///
    /// `parse_all` is for a *room*: several agents in one file, because they are
    /// one deployable thing. The other common layout is one file per agent, a
    /// directory of them, and `include_str!` in the binary — and it had no
    /// support at all, so every embedder wrote the same table by hand:
    ///
    /// ```text
    /// const AGENTS: &[(&str, &str)] = &[
    ///     ("obligation-watch", include_str!(agents/obligation-watch.yaml)),
    ///     ("clearing-triage",  include_str!(agents/clearing-triage.yaml)),
    /// ];
    /// ```
    ///
    /// That table has two defects and both are silent. The name beside each path
    /// is **already in the document** as `metadata.name`, so it is one fact
    /// written twice and nothing checks that the two agree. And a file included
    /// under two constants — a copy-paste while adding the next agent — builds,
    /// runs, and registers one agent twice while the other is simply absent.
    ///
    /// This takes `(origin, yaml)` pairs, where `origin` is used **only in
    /// diagnostics**, and keys the result by the name each document declares.
    /// A name declared twice is refused and the message names both origins.
    /// [`manifests!`](crate::manifests) writes the pairs for you from path
    /// literals.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Syntax`] naming the failing document's origin, the same
    /// validation errors [`parse`](Self::parse) raises, and a refusal for two
    /// documents declaring one `metadata.name`.
    pub fn parse_each<'a>(
        documents: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<std::collections::BTreeMap<String, Self>, ManifestError> {
        let mut out: std::collections::BTreeMap<String, Self> = std::collections::BTreeMap::new();
        let mut origins: std::collections::BTreeMap<String, &str> =
            std::collections::BTreeMap::new();
        for (origin, yaml) in documents {
            let m =
                Self::parse(yaml).map_err(|e| ManifestError::Syntax(format!("{origin}: {e}")))?;
            if let Some(first) = origins.get(&m.metadata.name) {
                return Err(ManifestError::Syntax(format!(
                    "'{origin}' and '{first}' both declare agent '{}' — a name resolves to \
                     one declaration, so one of the two would silently not be the one that \
                     runs. Two agents need two names; one agent needs one file",
                    m.metadata.name
                )));
            }
            origins.insert(m.metadata.name.clone(), origin);
            out.insert(m.metadata.name.clone(), m);
        }
        if out.is_empty() {
            return Err(ManifestError::Syntax(
                "no manifest documents were supplied".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Bring the document to its canonical form: the one the digest covers.
    ///
    /// Two defaults are resolved here rather than left implicit, so that a file
    /// using them and one spelling them out are one declaration with one
    /// digest: `model:` becomes `models.privileged`, and a declarative agent
    /// that names no capability provides its own `metadata.name` — the rule a
    /// skill that declares nothing already follows. Idempotent, because
    /// [`digest`](Self::digest) runs it again on a copy.
    fn normalize(&mut self) {
        if self.spec.models.is_none()
            && let Some(model) = self.spec.model.take()
        {
            self.spec.models = Some(Models {
                privileged: Some(model),
                quarantined: None,
            });
        }
        if self.spec.execution.is_some() && self.spec.capabilities.provides.is_empty() {
            self.spec.capabilities.provides = vec![self.metadata.name.clone()];
        }
        for grant in &mut self.spec.tools {
            grant
                .protected_fields
                .sort_by(|left, right| left.path().cmp(right.path()));
        }
    }

    /// Everything that is wrong beyond the shape.
    ///
    /// # Errors
    ///
    /// [`ManifestError::WrongDocument`] for a foreign `apiVersion` or `kind`,
    /// [`ManifestError::Empty`] for a field that is present but says nothing,
    /// and [`ManifestError::Unbounded`] when no budget is declared — because an
    /// absent ceiling is a decision, and a decision has to be visible. Declare
    /// `budgets: {}` to mean it.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.api_version != API_VERSION || self.kind != KIND {
            return Err(ManifestError::WrongDocument {
                api_version: self.api_version.clone(),
                kind: self.kind.clone(),
            });
        }
        if self.metadata.name.trim().is_empty() {
            return Err(ManifestError::Empty("metadata.name"));
        }
        if self.metadata.version.trim().is_empty() {
            return Err(ManifestError::Empty("metadata.version"));
        }
        self.validate_annotations()?;
        if let Some(identity) = &self.spec.identity {
            // A declared-but-blank role is the worst of both worlds: the digest
            // covers a prompt that says nothing, and a reviewer sees a field
            // that looks answered.
            if identity.role.trim().is_empty() {
                return Err(ManifestError::Empty("spec.identity.role"));
            }
        }
        // A declarative agent provides exactly one capability. The behaviour
        // cannot tell two apart — the capability never reaches the prompt, so
        // both names would run the identical model call — and accepting YAML
        // that declares a distinction nothing executes is the `routed`/`router`
        // mistake again. Two capabilities are two agents: two documents, one
        // room file, each with its own digest. A *coded* agent may provide
        // several, because each capability has its own skill behind it.
        if self.spec.execution.is_some() && self.spec.capabilities.provides.len() > 1 {
            return Err(ManifestError::Unenforceable {
                field: "spec.capabilities.provides",
                detail: "a declarative agent provides exactly one capability — the \
                         behaviour cannot tell two apart, so a second name would be a \
                         distinction nothing executes. Split into two documents in one \
                         room file, each with its own digest",
            });
        }
        self.validate_prompt_tool_references()?;
        self.validate_oversight()?;
        self.validate_tool_approval()?;
        self.validate_tool_previews()?;
        self.validate_tool_grants()?;
        self.validate_reviewed_authority()?;
        self.validate_rate_limits()?;
        self.validate_mutating_grants_can_fire()?;
        self.validate_call()?;
        self.validate_turn_ceiling()?;
        self.validate_conversation()?;
        self.validate_triggers()?;
        self.validate_agent_grants()?;
        self.validate_context_grants()?;
        self.validate_topology()?;
        self.validate_models()?;
        self.validate_input()?;
        self.validate_output()?;
        self.validate_declared_schemas()?;
        self.validate_memory()?;
        if let Some(content) = &self.spec.security.content {
            content.validate().map_err(ManifestError::Syntax)?;
        }
        let mut tool_ids = std::collections::BTreeSet::new();
        for grant in &self.spec.tools {
            if grant.reference.trim().is_empty() {
                return Err(ManifestError::Empty("spec.tools[].ref"));
            }
            let Some(id) = crate::tools::ToolId::parse(&grant.reference) else {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' is not an exact tool://server/name reference. Each component accepts ASCII letters, digits, dots and single internal underscores",
                    grant.reference
                )));
            };
            if !tool_ids.insert(id) {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' is granted more than once — two safety declarations \
                     for one tool make list order decide which one governs",
                    grant.reference
                )));
            }
            let mut paths = std::collections::BTreeSet::new();
            for field in &grant.protected_fields {
                field.validate().map_err(|detail| {
                    ManifestError::Syntax(format!(
                        "spec.tools[].protected_fields entry '{}': {detail}",
                        field.path()
                    ))
                })?;
                if !paths.insert(field.path()) {
                    return Err(ManifestError::Syntax(
                        "spec.tools[].protected_fields must have unique paths".to_owned(),
                    ));
                }
            }
        }
        if self.spec.budgets.is_none() {
            return Err(ManifestError::Unbounded);
        }
        self.validate_budgets()?;
        self.validate_money_ceiling()
    }

    /// A money ceiling needs every declared model priced.
    ///
    /// A model call reports money only from the price its role states, so an
    /// unpriced role spends tokens and zero minor units — and a
    /// `max_minor_units` beside it is a ceiling the agent's largest cost never
    /// reaches. Refused rather than accepted with a warning: the reviewer who
    /// approved the ceiling believes it binds.
    fn validate_money_ceiling(&self) -> Result<(), ManifestError> {
        if self
            .spec
            .budgets
            .as_ref()
            .and_then(|b| b.max_minor_units)
            .is_none()
        {
            return Ok(());
        }
        let Some(models) = self.spec.models.as_ref() else {
            return Ok(());
        };
        for (field, declared) in [
            ("spec.models.privileged.pricing", &models.privileged),
            ("spec.models.quarantined.pricing", &models.quarantined),
        ] {
            if declared.as_ref().is_some_and(|r| r.pricing.is_none()) {
                return Err(ManifestError::Unenforceable {
                    field,
                    detail: "spec.budgets.max_minor_units is declared and this model \
                             role states no price, so its calls report no money and the \
                             ceiling never binds on them — declare the role's pricing \
                             (minor units per million input, output, cache-read and \
                             cache-write tokens), or remove the money ceiling",
                });
            }
        }
        Ok(())
    }

    /// A ceiling of zero is refused, because it does not do what the person who
    /// wrote it meant.
    ///
    /// Every ceiling below is accumulate-and-compare, checked *before* the work
    /// and refusing once consumption has **reached** the limit. At zero the
    /// limit is reached before anything has happened, so the run is refused its
    /// first step or its first effect — of any kind, on any agent. Reported
    /// from a deployment that wrote `max_tokens: 0` on an agent with no models
    /// at all, meaning "this one does not get to spend money"; every run it
    /// ever made died on a read-only tool call with `token budget exhausted:
    /// nothing further starts at or past 0 token(s); 0 consumed`.
    ///
    /// It is refused rather than reinterpreted because both readings are
    /// defensible — "no budget" and "no limit" are the two things a zero could
    /// mean — and a ceiling whose meaning the runtime guesses at is the failure
    /// this whole document exists to remove. The two ways to say it are already
    /// there, and the message names them.
    ///
    /// `max_replans`, `max_denials` and `max_egress_bytes` are deliberately
    /// absent: zero is a coherent instruction for each — do not replan, stop on
    /// the first refusal, send nothing — so forbidding it forbids nothing the
    /// run needs.
    fn validate_budgets(&self) -> Result<(), ManifestError> {
        // Which ceilings are bricked is `Budget`'s rule, not this layer's: the
        // same budget reaches the runtime through `RuntimeBuilder::budget`
        // without passing here, and two copies of the list would agree until
        // somebody added a sixth ceiling to one of them.
        let Some(field) = self.budget().bricked_ceiling() else {
            return Ok(());
        };
        Err(ManifestError::Syntax(format!(
            "spec.budgets.{field} is 0, which permits nothing at all — not merely no \
             model spend. This ceiling is checked before every step and every effect, \
             so at 0 it is already reached and the run is refused its first operation \
             of any kind: a read-only tool call, a local lookup, an agent that declares \
             no models at all. Such an agent does not run once and stop, it fails \
             identically on every run it will ever make. Omit the field to mean 'no \
             limit'. To stop an agent doing work, throw the operator's emergency stop \
             — `agentplane halt --scope agent:{name}` from a terminal, \
             `QuotaStore::set_halt` in Rust — which refuses new runs with a reason attached — \
             a halt says somebody is dealing with an incident, where a ceiling only \
             says not right now",
            name = self.metadata.name
        )))
    }

    /// Annotation keys are `prefix/name`, and the prefix is somebody else's.
    ///
    /// The grammar is Kubernetes' own — a DNS-subdomain prefix of at most 253
    /// characters, a name of at most 63 beginning and ending alphanumeric with
    /// `-`, `_` and `.` inside, and at most 256 KiB of keys and values on one
    /// object — so an entry carries into a Kubernetes object unchanged, which
    /// is the shape a deployment tooling a manifest into a cluster needs. One
    /// rule is stricter: the prefix is **required** where Kubernetes makes it
    /// optional. An unqualified `owner` is exactly the name a future
    /// first-class field would want, and a format that accepted it could
    /// never add one. The prefix must also contain a dot, because a
    /// single-label "domain" names nothing anybody owns.
    ///
    /// The value is otherwise unconstrained. It is never parsed, so there is
    /// nothing to constrain it *for*; a blank one is refused because a key
    /// that answers nothing reads, to a reviewer, like a question that was
    /// answered.
    fn validate_annotations(&self) -> Result<(), ManifestError> {
        let mut total = 0usize;
        for (key, value) in &self.metadata.annotations {
            let Some((prefix, name)) = key.split_once('/') else {
                return Err(ManifestError::Syntax(format!(
                    "metadata.annotations: '{key}' is not namespaced — a key must be \
                     'prefix/name' with a dotted prefix you control (e.g. \
                     'example.com/business-owner'), so it cannot collide with a field \
                     this format may grow"
                )));
            };
            if name.contains('/') {
                return Err(ManifestError::Syntax(format!(
                    "metadata.annotations: '{key}' must be exactly one 'prefix/name' pair"
                )));
            }
            if !prefix.contains('.') || !is_dns_subdomain(prefix) {
                return Err(ManifestError::Syntax(format!(
                    "metadata.annotations: '{key}' has no valid prefix — it must be a DNS \
                     subdomain you control, like 'example.com/{name}': lowercase labels of \
                     letters, digits and '-', joined by dots, at most 253 characters"
                )));
            }
            if !is_annotation_name(name) {
                return Err(ManifestError::Syntax(format!(
                    "metadata.annotations: '{key}' has an invalid name — at most 63 characters, \
                     beginning and ending with a letter or digit, with '-', '_' and '.' between"
                )));
            }
            if key.starts_with(RESERVED_ANNOTATION_PREFIX) {
                return Err(ManifestError::Syntax(format!(
                    "metadata.annotations: '{key}' is under '{RESERVED_ANNOTATION_PREFIX}', which \
                     this format reserves so an annotation can never shadow a field it grows. \
                     Use a prefix you control"
                )));
            }
            if value.trim().is_empty() {
                return Err(ManifestError::Syntax(format!(
                    "metadata.annotations: '{key}' has no value — a key that answers nothing \
                     reads to a reviewer like a question that was answered"
                )));
            }
            total += key.len() + value.len();
        }
        if total > MAX_ANNOTATIONS_BYTES {
            return Err(ManifestError::Syntax(format!(
                "metadata.annotations: {total} bytes of keys and values, and the limit is \
                 {MAX_ANNOTATIONS_BYTES} — annotations are facts about the agent, not a \
                 place to keep its documents; store the document and annotate its address"
            )));
        }
        Ok(())
    }

    fn validate_context_grants(&self) -> Result<(), ManifestError> {
        let mut prompts = std::collections::BTreeSet::new();
        for grant in &self.spec.context.prompts {
            if grant.server.trim().is_empty() || grant.name.trim().is_empty() {
                return Err(ManifestError::Empty("spec.context.prompts[].server/name"));
            }
            if !prompts.insert((&grant.server, &grant.name)) {
                return Err(ManifestError::Syntax(format!(
                    "spec.context.prompts contains duplicate '{}/{}'",
                    grant.server, grant.name
                )));
            }
        }
        let mut resources = std::collections::BTreeSet::new();
        for grant in &self.spec.context.resources {
            if grant.server.trim().is_empty() || grant.uri.trim().is_empty() {
                return Err(ManifestError::Empty("spec.context.resources[].server/uri"));
            }
            if !resources.insert((&grant.server, &grant.uri)) {
                return Err(ManifestError::Syntax(format!(
                    "spec.context.resources contains duplicate '{}/{}'",
                    grant.server, grant.uri
                )));
            }
        }
        Ok(())
    }

    /// A tool-calling agent's grants must be describable to a model.
    ///
    /// The model picks from what it is told. A grant with no description gives
    /// it a bare name to guess from, and a guessed call is refused at the
    /// protected-field check *after* the tokens are paid for — so an
    /// undescribed tool is not a smaller feature, it is a slower refusal.
    ///
    /// Only for `tool-calling`. A skill knows what it is calling, so requiring
    /// prose there would be the decoration this format refuses.
    /// A rate ceiling that admits nothing, or whose window has no end, is
    /// refused where somebody is still holding the file.
    fn validate_rate_limits(&self) -> Result<(), ManifestError> {
        for grant in &self.spec.tools {
            let Some(rate) = grant.rate_limit else {
                continue;
            };
            if rate.count == 0 {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' declares a rate_limit of zero calls, which admits \
                     nothing — remove the grant to forbid the tool",
                    grant.reference
                )));
            }
            if rate.window_seconds == 0
                || rate.window_seconds > crate::quota::MAX_RATE_WINDOW_SECONDS
            {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' declares a rate_limit window of {} seconds; a window \
                     is at least one second and at most {} (31 days), how long a store \
                     keeps the count",
                    grant.reference,
                    rate.window_seconds,
                    crate::quota::MAX_RATE_WINDOW_SECONDS
                )));
            }
        }
        Ok(())
    }

    fn validate_tool_grants(&self) -> Result<(), ManifestError> {
        let Some(execution) = &self.spec.execution else {
            return Ok(());
        };
        if !matches!(
            execution.kind,
            ExecutionKind::ToolCalling | ExecutionKind::Planned
        ) {
            return Ok(());
        }
        for grant in &self.spec.tools {
            if grant
                .description
                .as_ref()
                .is_none_or(|d| d.trim().is_empty())
            {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' has no description, and a `tool-calling` or `planned` \
                     agent offers its tools to a model by name and description. Without one \
                     the model guesses, and a guessed call is refused at the field check \
                     after it has been paid for",
                    grant.reference
                )));
            }
        }
        Ok(())
    }

    /// A mutating grant a tool loop can never dispatch is refused at parse.
    ///
    /// The three facts compose, and each is right on its own. A model
    /// completion is labelled **untrusted** unconditionally — its source is the
    /// model. The tool loop builds a call's arguments from that completion, so
    /// they carry its label. And a mutating sink whose grant names **no**
    /// protected fields refuses an untrusted argument bundle outright, because
    /// a tool that has not been told which of its fields are authority-bearing
    /// has had no such decision made about it, and fail-closed is the answer to
    /// a question nobody asked.
    ///
    /// Together: `mutates: true` with no `protected_fields`, on a
    /// `tool-calling` agent, is a grant that cannot fire. A `call` agent's
    /// arguments are its caller's input, which a served caller supplies
    /// untrusted, so the same composition is refused there. It reads to a
    /// reviewer as *this specialist may dispatch, with a human in front of it*
    /// and is decoration — the same shape as a `quarantined` model nothing
    /// selects, found the same way, by running it rather than reading it. The
    /// run does not even fail cleanly: it succeeds, having quietly done
    /// nothing the model asked for.
    ///
    /// **Not refused for `planned`.** A planned step's arguments are resolved
    /// by the runtime from `$input/…` and `$stepN/…` references, so they carry
    /// the *input's* labels rather than a completion's — which is exactly the
    /// provenance distinction the loop structurally cannot make.
    ///
    /// The remedy the message leads with is `protected_fields`, and that
    /// ordering is deliberate: declaring which arguments are authority-bearing
    /// is what makes a mutating call reachable *and* governed, and it is the
    /// feature that exists for this. Moving to `planned` or dropping `mutates`
    /// are the other two honest answers, and both are smaller agents.
    fn validate_mutating_grants_can_fire(&self) -> Result<(), ManifestError> {
        let Some(execution) = &self.spec.execution else {
            return Ok(());
        };
        if !matches!(
            execution.kind,
            ExecutionKind::ToolCalling | ExecutionKind::Call
        ) {
            return Ok(());
        }
        for grant in &self.spec.tools {
            // An `agent` grant dispatches through commission rather than a
            // sink, so the taint gate this check is about never runs for it —
            // and the parser already refuses `mutates` on one.
            if grant.reference.starts_with("tool://agent/") {
                continue;
            }
            if grant.mutates
                && grant.protected_fields.is_empty()
                && execution.kind == ExecutionKind::Call
            {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' declares `mutates: true` with no `protected_fields`, \
                     and this agent is `execution.kind: call`. A call's arguments are its \
                     caller's input, and a served caller's input is untrusted, so a \
                     mutating call with no field rules is refused by the taint gate on \
                     every served run. Declare the authority-bearing arguments in \
                     `protected_fields` — `allowed_sources` naming the caller \
                     (`peer:<actor>`) or a `one_of` menu, at `path: \"\"` for the whole \
                     value when the call takes no arguments — or set `mutates: false` if \
                     the call really does not change anything",
                    grant.reference
                )));
            }
            if grant.mutates && grant.protected_fields.is_empty() {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' declares `mutates: true` with no `protected_fields`, \
                     and this agent is `execution.kind: tool-calling`. A tool \
                     loop's arguments come from a model completion, which is \
                     always untrusted, so a mutating call with no field rules is \
                     refused by the taint gate on every run — the grant reads as \
                     a capability and is decoration. Three honest fixes: declare \
                     the authority-bearing arguments in `protected_fields` \
                     (ordinary untrusted content may sit beside them, which is \
                     what the feature is for; a tool that takes no arguments \
                     names the whole value, `path: \"\"` with `one_of: [{{}}]`); \
                     or use `execution.kind: planned`, \
                     whose step arguments are resolved by the runtime and keep \
                     the input's labels; or set `mutates: false` if the call \
                     really does not change anything",
                    grant.reference
                )));
            }
            // The inverse trap: fields declared, none of them about authority.
            // Declaring `protected_fields` is what lifts the whole-object
            // taint gate on a mutating sink — the runtime then trusts the
            // per-field rules to be the decision about who may author what.
            // A sensitivity ceiling is not that decision: it bounds how
            // *secret* an argument may be, and the model's own untrusted
            // completion is happily below any ceiling — so a grant whose only
            // rules are ceilings lifts the gate while constraining nobody,
            // and the recipient, amount and command fields dispatch exactly
            // as the model wrote them. Authority needs a provenance rule or a
            // value menu: `one_of` counts, because a field that can carry
            // only reviewer-enumerated values is constrained in *content*,
            // which no author — the model included — can widen.
            if grant.mutates
                && !grant.protected_fields.is_empty()
                && grant.protected_fields.iter().all(|f| {
                    !f.requires_trusted()
                        && f.allowed_sources().is_empty()
                        && f.allowed_values().is_empty()
                })
            {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{}' declares `mutates: true` and every \
                     `protected_fields` entry carries only a sensitivity \
                     ceiling. Declaring protected fields is what lifts the \
                     whole-object taint gate on a mutating sink, and a ceiling \
                     bounds how secret an argument may be — not who authored \
                     it — so the model's own untrusted completion would fill \
                     every authority-bearing field unconstrained. At least one \
                     protected field must carry a trust, source, or value \
                     rule: `require_trusted: true`, `allowed_sources` naming \
                     where the value must come from, or `one_of` enumerating \
                     what may stand in it (a ceiling may sit beside any)",
                    grant.reference
                )));
            }
        }
        Ok(())
    }

    /// A turn ceiling bounds something, or it is not declared.
    fn validate_turn_ceiling(&self) -> Result<(), ManifestError> {
        let Some(execution) = &self.spec.execution else {
            return Ok(());
        };
        match (execution.kind, execution.max_turns) {
            (ExecutionKind::Completion | ExecutionKind::Call, Some(_)) => {
                Err(ManifestError::Unenforceable {
                    field: "spec.execution.max_turns",
                    detail: "this kind makes exactly one call and takes no turns, so a turn \
                             ceiling is read by nothing — remove it, or use `tool-calling` \
                             or `planned`",
                })
            }
            (_, Some(0)) => Err(ManifestError::Unenforceable {
                field: "spec.execution.max_turns",
                detail: "zero admits no turn, so the agent could never answer — omit it for \
                         the default, or declare at least 1",
            }),
            _ => Ok(()),
        }
    }

    /// A conversation has an end, and a model that can hold one.
    fn validate_conversation(&self) -> Result<(), ManifestError> {
        const FIELD: &str = "spec.conversation";
        let Some(talk) = &self.spec.conversation else {
            return Ok(());
        };
        let refuse = |detail| {
            Err(ManifestError::Unenforceable {
                field: FIELD,
                detail,
            })
        };
        match self.spec.execution.as_ref().map(|e| e.kind) {
            Some(ExecutionKind::Completion | ExecutionKind::ToolCalling) => {}
            Some(_) => {
                return refuse(
                    "`planned` and `call` fix what they do before they start, so a second \
                     message changes nothing — use `completion` or `tool-calling`",
                );
            }
            None => {
                return refuse(
                    "a skill written in code decides itself what it waits for — declare \
                     `spec.execution`, or await the message in the skill",
                );
            }
        }
        if self.spec.output.is_some() {
            return refuse(
                "a model held to `spec.output.schema` leaves no history a person's next \
                 message can follow — drop one of the two",
            );
        }
        // Checked here because the first message may be public: the run would
        // answer once and fail on the second.
        if self
            .spec
            .security
            .max_sensitivity_egress
            .unwrap_or(Sensitivity::Public)
            < Sensitivity::Internal
        {
            return refuse(
                "what a person sends later is at least `internal`, and this file lets the \
                 model see only `public` data — add \
                 `security: { max_sensitivity_egress: internal }`",
            );
        }
        if talk.max_messages < 2 {
            return refuse(
                "`max_messages` counts the first message, so fewer than 2 is an agent \
                 that answers once — leave the block out",
            );
        }
        if !(1..=crate::core::MAX_WINDOW_SECONDS).contains(&talk.idle_seconds) {
            return refuse(
                "`idle_seconds` must be at least 1 and end before the last instant this \
                 runtime can name",
            );
        }
        Ok(())
    }

    /// Every trigger can match, start one capability and be counted.
    fn validate_triggers(&self) -> Result<(), ManifestError> {
        const FIELD: &str = "spec.triggers";
        let refuse = |detail| {
            Err(ManifestError::Unenforceable {
                field: FIELD,
                detail,
            })
        };
        let triggers = &self.spec.triggers;
        if !triggers.is_empty() && self.spec.capabilities.provides.len() != 1 {
            return refuse(
                "an event names no capability, so the agent it starts must provide exactly one",
            );
        }
        for (at, trigger) in triggers.iter().enumerate() {
            if trigger.event.trim().is_empty() {
                return Err(ManifestError::Empty("spec.triggers[].event"));
            }
            if crate::core::is_reserved_kind(&trigger.event) {
                return refuse(
                    "kinds that begin with `agentplane.` are this plane's own and are accepted \
                     from no sender",
                );
            }
            if trigger.from.as_ref().is_some_and(|f| f.trim().is_empty()) {
                return Err(ManifestError::Empty("spec.triggers[].from"));
            }
            if trigger.input.as_ref().is_some_and(|p| !p.starts_with('/')) {
                return refuse(
                    "`input` is a JSON Pointer such as `/order` — leave it out to take the \
                     whole data",
                );
            }
            let rate = trigger.rate_limit;
            if rate.count == 0
                || !(1..=crate::quota::MAX_RATE_WINDOW_SECONDS).contains(&rate.window_seconds)
            {
                return refuse(
                    "`rate_limit` admits at least one run, in a window of one second to 31 days",
                );
            }
            if triggers[..at].iter().any(|other| other.overlaps(trigger)) {
                return refuse("two entries match the same event, and it starts one run");
            }
        }
        Ok(())
    }

    /// The one grant a `call` agent dispatches: its only one, or the one whose
    /// `preview` names the other. `None` when neither holds.
    pub(crate) fn called_grant(&self) -> Option<&ToolGrant> {
        let previews = |call: &ToolGrant, other: &ToolGrant| {
            call.preview.as_deref() == Some(other.reference.as_str())
                && other.preview.is_none()
                && !other.requires_approval
        };
        match self.spec.tools.as_slice() {
            [only] => Some(only),
            [a, b] if previews(a, b) => Some(a),
            [a, b] if previews(b, a) => Some(b),
            _ => None,
        }
    }

    /// A `call` agent is one grant and the input that fills it; a field a
    /// `call` run would never read is refused rather than carried.
    fn validate_call(&self) -> Result<(), ManifestError> {
        if self.spec.execution.as_ref().map(|e| e.kind) != Some(ExecutionKind::Call) {
            return Ok(());
        }
        if self.called_grant().is_none() {
            return Err(ManifestError::Unenforceable {
                field: "spec.tools",
                detail: "a `call` agent dispatches exactly one grant with its input as the \
                         arguments — none is nothing to call, and two is a choice nobody \
                         makes. Grant one tool, plus the one its `preview` names if it has \
                         one, or use `planned` for a sequence",
            });
        }
        let Some(input) = &self.spec.input else {
            return Err(ManifestError::Unenforceable {
                field: "spec.input",
                detail: "a `call` agent's input is its tool's arguments, validated against \
                         `spec.input` before anything is dispatched — declare the shape",
            });
        };
        // The input *is* the arguments, so an open object is a caller adding
        // arguments nobody reviewed — the rule a tool's declared `arguments`
        // are held to, for the same reason.
        if let Err(ManifestError::Syntax(detail)) =
            Self::refuse_open_objects(&input.schema, "spec.input.schema")
        {
            return Err(ManifestError::Syntax(format!(
                "{detail}. A `call` agent's input is its tool's arguments, so a schema \
                 that admits an undeclared field lets a caller send arguments nobody \
                 reviewed — declare every argument the call may carry"
            )));
        }
        if self.spec.models.is_some() {
            return Err(ManifestError::Unenforceable {
                field: "spec.models",
                detail: "a `call` agent calls no model, so a declared one is read by \
                         nothing — remove `spec.models`, or use `tool-calling` to let a \
                         model choose the call",
            });
        }
        if self.spec.memory.is_some() {
            return Err(ManifestError::Unenforceable {
                field: "spec.memory",
                detail: "a `call` agent has no prompt to recall into and no model to form \
                         memories with — remove `spec.memory`",
            });
        }
        if self.spec.output.is_some() {
            return Err(ManifestError::Unenforceable {
                field: "spec.output",
                detail: "a `call` agent answers with its tool's result, which no declared \
                         output shape is applied to — remove `spec.output`",
            });
        }
        if self
            .spec
            .oversight
            .as_ref()
            .is_some_and(|o| o.approval == Approval::Required)
        {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.approval",
                detail: "a `call` agent's answer exists only once its call has happened, so \
                         approving the answer approves nothing — set `requires_approval: \
                         true` on the grant and `approval: tools-only`",
            });
        }
        Ok(())
    }

    /// The rules an `agent`-server grant must satisfy, checked at parse.
    ///
    /// A grant spelled `tool://agent/<capability>` consults another agent via
    /// the commission effect, which is a dispatch path the ordinary tool
    /// safety machinery never sees. Every field that would be enforced on the
    /// transport path and silently unenforced here is refused rather than
    /// accepted as decoration — no declared control may be advisory:
    ///
    /// * `mutates: false` is a claim this manifest cannot make. The
    ///   consultation runs another agent, and what *it* does to the world is
    ///   governed by its own declaration, not by this one's optimism.
    /// * `protected_fields` and `max_sensitivity` act at the sink-binding
    ///   gate, which the commission path does not take. Accepting them would
    ///   put a field-provenance rule in a reviewed file that nothing checks.
    /// * The granting agent must declare `topology.role: orchestrator`.
    ///   Consulting an agent **is** delegation; a specialist may not delegate,
    ///   and the default topology is a lone specialist — so reaching for
    ///   another agent requires declaring the arrangement, exactly as it does
    ///   for a hand-written skill calling `commission`.
    fn validate_agent_grants(&self) -> Result<(), ManifestError> {
        for grant in &self.spec.tools {
            let Some(rest) = grant.reference.strip_prefix("tool://agent/") else {
                continue;
            };
            let reference = &grant.reference;
            if rest.is_empty() {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{reference}' names no capability"
                )));
            }
            // An agent granted the capability it itself provides is granted a
            // call to itself. Whether that regress terminates depends on a
            // model's judgement, which is the one thing a ceiling cannot bound
            // — and both halves of the contradiction are on this page.
            if self.spec.capabilities.provides.iter().any(|c| c == rest) {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].ref",
                    detail: "this grant names a capability the agent itself provides, so it \
                             is a grant to call itself. The recursion terminates only if a \
                             model decides it should, which is not something the declaration \
                             can bound — grant the capability of a *different* agent, or \
                             drop the grant",
                });
            }
            if !grant.mutates {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].mutates",
                    detail: "an agent consulted as a tool runs under its own declaration, \
                             and what it does to the world is its manifest's statement to \
                             make — `mutates: false` here is a claim this document cannot \
                             back",
                });
            }
            if !grant.protected_fields.is_empty() {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].protected_fields",
                    detail: "an agent consultation dispatches through `commission`, not \
                             through the sink-binding gate — a protected-field rule here \
                             would be reviewed and never checked",
                });
            }
            if grant.rate_limit.is_some() {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].rate_limit",
                    detail: "an agent consultation dispatches through `commission`, not \
                             through the dispatch gate that counts a rate ceiling — a \
                             ceiling here would be reviewed and never counted",
                });
            }
            if grant.max_sensitivity.is_some() {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].max_sensitivity",
                    detail: "an agent consultation dispatches through `commission`, not \
                             through the sink gate that enforces a sensitivity ceiling — \
                             declare ceilings on the consulted agent instead",
                });
            }
            if self
                .spec
                .topology
                .as_ref()
                .is_none_or(|t| t.role != Role::Orchestrator)
            {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{reference}' consults another agent, which is delegation \
                     — declare `topology.role: orchestrator`, because a specialist may not \
                     delegate and the default topology is a lone specialist"
                )));
            }
        }
        Ok(())
    }

    /// A prompt naming a tool this agent was never granted is refused.
    ///
    /// # The failure it closes, and the half it cannot
    ///
    /// An unknown tool name is reported back to the model as a **failed call**
    /// rather than ending the run — deliberately, so the model can correct
    /// itself and never gets the tool it nearly named. The cost is that a
    /// *procedure* naming an ungranted tool does not fail loudly: the model
    /// asks, is refused, improvises, and the step silently does not happen.
    /// Nothing in the journal says the instruction was unfollowable, because
    /// from the runtime's side nothing went wrong.
    ///
    /// So the check runs where the two facts are in one document. Any
    /// `tool://server/name` written in [`Identity::role`] or
    /// [`Identity::constraints`] must be a tool `spec.tools` grants.
    ///
    /// **It only sees references spelled as references.** A prompt that says
    /// *"call `list_overdue_processes`"* names a tool in prose, and prose is not
    /// something this crate can tell from an ordinary noun — a check that
    /// guessed would refuse manifests over the word "search". Writing the
    /// grant's own `ref` in the prompt is therefore the spelling that gets
    /// checked, and it is also the spelling a reviewer can follow.
    ///
    /// It is deliberately not softened for *illustrative* references either: a
    /// prompt containing the literal text `tool://server/name` as a placeholder
    /// is refused. The trade is one-sided — a false positive is a parse error
    /// naming the exact string, and a false negative is an instruction the agent
    /// silently cannot follow.
    fn validate_prompt_tool_references(&self) -> Result<(), ManifestError> {
        let Some(identity) = &self.spec.identity else {
            return Ok(());
        };
        let granted: std::collections::BTreeSet<&str> = self
            .spec
            .tools
            .iter()
            .map(|g| g.reference.as_str())
            .collect();
        // The extraction model reads its own instruction and is offered the
        // same grants, so a tool named there goes the same way a tool named in
        // the role does: asked for, refused, improvised around.
        let mut prose = vec![
            ("spec.identity.role", identity.role.as_str()),
            ("spec.identity.constraints", identity.constraints.as_str()),
        ];
        if let Some(formation) = self.spec.memory.as_ref().and_then(|m| m.formation.as_ref()) {
            prose.push((
                "spec.memory.formation.instruction",
                formation.instruction.as_str(),
            ));
        }
        // The model is offered wire names, so that is the spelling an author
        // writing a procedure reaches for — and it was the one spelling nothing
        // checked.
        let offered: std::collections::BTreeSet<String> = self
            .spec
            .tools
            .iter()
            .filter_map(|g| crate::tools::ToolId::parse(&g.reference))
            .map(|id| id.wire_name())
            .collect();
        for (field, text) in prose {
            for reference in tool_references_in(text) {
                if !granted.contains(reference.as_str()) {
                    return Err(ManifestError::Syntax(format!(
                        "{field} instructs the agent to use '{reference}', which \
                         `spec.tools` does not grant. An ungranted name is reported to the \
                         model as a failed call, so the model improvises and the \
                         instruction silently does not happen — grant the tool, or stop \
                         naming it"
                    )));
                }
            }
            for wire in wire_names_in(text) {
                if !offered.contains(&wire) {
                    return Err(ManifestError::Syntax(format!(
                        "{field} instructs the agent to call '{wire}', which is the \
                         spelling a model is offered and `spec.tools` grants no tool \
                         under. The model is told of no such tool, so it improvises and \
                         the instruction silently does not happen — grant the tool, or \
                         stop naming it"
                    )));
                }
            }
        }
        Ok(())
    }

    /// A control nothing performs is worse than no control at all.
    fn validate_oversight(&self) -> Result<(), ManifestError> {
        let Some(o) = &self.spec.oversight else {
            return Ok(());
        };
        // A hand-written skill picks its own moment to ask, so there is nothing
        // here for the runtime to apply — and a declaration it cannot apply is
        // the decoration the binding rule exists to refuse.
        if self.spec.execution.is_none() {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight",
                detail: "oversight is applied by a declarative agent; a hand-written skill \
                         chooses its own moment to ask, so declaring it here would name a \
                         control nothing performs",
            });
        }
        let gates_a_call = self.spec.tools.iter().any(|grant| grant.requires_approval);
        Self::validate_wait_fields(o, gates_a_call)?;
        // `tools-only` with nothing asking for it gates nothing at all, and
        // reads in review as oversight that is present.
        if o.approval == Approval::ToolsOnly && !gates_a_call {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.approval",
                detail: "'tools-only' with no tool grant requesting approval gates nothing — \
                         set `requires_approval: true` on the calls a person must see, or \
                         use 'required' to gate the answer",
            });
        }
        // And the mode's claim is about the calls that change the world, so a
        // mutating grant it does not gate is the claim broken where it counts.
        // Without it the file reads as "a person sees this agent's actions"
        // while the transfer beside the gated call runs unattended — a mode
        // enforced only where somebody also wrote `requires_approval`. Read-only
        // grants stay ungated: the mode never claimed a person reviews reads.
        if o.approval == Approval::ToolsOnly
            && let Some(silent) = self
                .spec
                .tools
                .iter()
                .find(|grant| grant.mutates && !grant.requires_approval)
        {
            return Err(ManifestError::Syntax(format!(
                "spec.oversight.approval: 'tools-only' names per-call approval as this \
                 agent's human control, and '{}' is a mutating grant with no \
                 `requires_approval` — a mode that gates tool calls while a call that \
                 changes the world needs nobody is a declared control nothing enforces. \
                 Set `requires_approval: true` on every mutating grant, or use \
                 'required' to gate the answer instead",
                silent.reference
            )));
        }
        // `none` is the advisory mode, not an off switch: something in the
        // block still has to perform. Without this, `approval: none` with an
        // empty `triage` is a whole oversight declaration that does nothing
        // while reading in review as a human control.
        if o.approval == Approval::None && !gates_a_call && o.triage.is_empty() {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.approval",
                detail: "'none' with no `triage` rule and no grant requesting approval is an \
                         oversight block that performs nothing — declare the rules that open \
                         a task beside the answer, set `requires_approval: true` on the calls \
                         a person must see, or remove `spec.oversight` entirely",
            });
        }
        self.validate_triage(&o.triage)?;
        // The same explicitness the runtime demands, demanded in the file.
        if o.on_expiry == Expiry::Proceed && !o.allow_unattended {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.on_expiry",
                detail: "'proceed' needs `allow_unattended: true` — acting with no human when \
                         the window closes must be a decision somebody wrote down, not a \
                         value picked off a list",
            });
        }
        // Escalation must describe something the runtime can do. Its one
        // enforceable meaning is widening the audience, so the declaration
        // has to say who is added — and every audience it would widen has to
        // be bounded, because an empty list already means *anyone* and there
        // is no wider audience than that. These mirror the coded tier's
        // refusals in `StepCtx`: which tier an agent was written in must not
        // decide whether its oversight declaration is checked.
        if o.on_expiry == Expiry::Escalate {
            if o.escalate_to.is_empty() {
                return Err(ManifestError::Unenforceable {
                    field: "spec.oversight.on_expiry",
                    detail: "'escalate' promises a wider audience and `escalate_to` names \
                             nobody — declare the roles the task widens to, or use 'deny'",
                });
            }
            if (o.approval != Approval::None || gates_a_call) && o.approvers.is_empty() {
                return Err(ManifestError::Unenforceable {
                    field: "spec.oversight.approvers",
                    detail: "'escalate' needs a bounded audience to widen, and an empty \
                             `approvers` already means anyone — name the initial reviewers, \
                             or use 'deny'",
                });
            }
            if let Some(rule) = o.triage.iter().find(|r| r.audience.is_empty()) {
                return Err(ManifestError::Syntax(format!(
                    "spec.oversight.triage: 'escalate' needs a bounded audience to widen, \
                     and triage rule '{}' declares none — name its audience, or use 'deny'",
                    rule.name
                )));
            }
        } else if !o.escalate_to.is_empty() {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.escalate_to",
                detail: "`escalate_to` names an escalation audience, but `on_expiry` never \
                         escalates — set `on_expiry: escalate` or drop the list, so the \
                         declaration and the policy say the same thing",
            });
        }
        Ok(())
    }

    /// The fields that describe a wait, held to whether anything waits.
    ///
    /// When no run of this agent waits on a person — `approval: none` and no
    /// grant requesting approval — the block is triage only, and each field
    /// that describes a wait describes nothing: it is refused rather than
    /// carried as a control that reads as present. When something does wait,
    /// the deadline that bounds it is required.
    fn validate_wait_fields(o: &Oversight, gates_a_call: bool) -> Result<(), ManifestError> {
        let gates = o.approval != Approval::None || gates_a_call;
        match (&o.deadline, gates) {
            (Some(deadline), true) => {
                if deadline.name.trim().is_empty() {
                    return Err(ManifestError::Empty("spec.oversight.deadline.name"));
                }
                if deadline.kind.trim().is_empty() {
                    return Err(ManifestError::Empty("spec.oversight.deadline.kind"));
                }
                deadline.validate_count("spec.oversight.deadline.params.n")?;
            }
            (None, true) => {
                return Err(ManifestError::Unenforceable {
                    field: "spec.oversight.deadline",
                    detail: "a run of this agent waits on a person, and nothing bounds the \
                             wait — declare the obligation that does, e.g. \
                             `deadline: { name: review, kind: hours, params: { n: 8 } }`",
                });
            }
            (Some(_), false) => {
                return Err(ManifestError::Unenforceable {
                    field: "spec.oversight.deadline",
                    detail: "nothing here waits on a person — 'none' gates no answer and no \
                             grant requests approval — so this deadline bounds no wait; each \
                             triage rule carries its own. Remove it",
                });
            }
            (None, false) => {}
        }
        if !gates && !o.approvers.is_empty() {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.approvers",
                detail: "nothing here waits on a person, so these approvers would review a \
                         decision nobody is asked — a triage row's audience is its rule's own \
                         `audience`. Remove the list, or gate the answer or a call",
            });
        }
        if !gates && o.on_expiry == Expiry::Proceed {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.on_expiry",
                detail: "'proceed' acts when a wait expires, and nothing here waits — a \
                         triage row has no run behind it to proceed. Use 'deny' or \
                         'escalate'",
            });
        }
        Ok(())
    }

    /// A grant that asks for a human needs somewhere for that request to go.
    fn validate_tool_approval(&self) -> Result<(), ManifestError> {
        for grant in self.spec.tools.iter().filter(|g| g.disclose_approver) {
            if !grant.requires_approval {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].disclose_approver",
                    detail: "only an approved call has an approver to name. Set \
                             `requires_approval: true` on the grant, or drop the field",
                });
            }
            if crate::tools::ToolId::parse(&grant.reference)
                .is_some_and(|id| id.server == crate::tools::AGENT_SERVER)
            {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].disclose_approver",
                    detail: "an agent on this plane is commissioned and receives no \
                             provenance block; the caller's journal names the approver",
                });
            }
        }
        // Only whether *any* grant asks, so no list is built to be thrown away.
        if !self.spec.tools.iter().any(|grant| grant.requires_approval) {
            return Ok(());
        }
        if self.spec.oversight.is_none() {
            return Err(ManifestError::Unenforceable {
                field: "spec.tools[].requires_approval",
                detail: "a grant asks for approval but `spec.oversight` is absent, so there \
                         is nobody to ask, no window to wait in and no rule for what happens \
                         when it closes — a grant claiming a human is in the loop when none is",
            });
        }
        // The loop that would open the task is the declarative one. Beside a
        // coded skill nothing would apply this, which is the decoration the
        // whole format refuses.
        if !matches!(
            self.spec.execution.as_ref().map(|e| e.kind),
            Some(ExecutionKind::ToolCalling | ExecutionKind::Planned | ExecutionKind::Call)
        ) {
            return Err(ManifestError::Unenforceable {
                field: "spec.tools[].requires_approval",
                detail: "per-call approval is applied by the `tool-calling` loop, the \
                         `planned` executor and a `call`; a hand-written skill chooses its \
                         own moment to ask, and a `completion` agent calls no tools at all",
            });
        }
        Ok(())
    }

    /// A pin has to be comparable with something the server publishes.
    fn validate_reviewed_authority(&self) -> Result<(), ManifestError> {
        let on_an_agent = self.spec.tools.iter().any(|grant| {
            grant.reviewed_authority.is_some()
                && crate::tools::ToolId::parse(&grant.reference)
                    .is_some_and(|id| id.server == crate::tools::AGENT_SERVER)
        });
        if on_an_agent {
            return Err(ManifestError::Unenforceable {
                field: "spec.tools[].reviewed_authority",
                detail: "an agent on this plane publishes no MCP listing, so nothing could \
                         compare the level. Drop the pin: the agent's own manifest is what \
                         was reviewed",
            });
        }
        Ok(())
    }

    /// A declared preview has to be a dry run, and a reachable one.
    ///
    /// Each refusal here is the same shape as `oversight` without `execution`:
    /// a control that reads as present in the reviewed file and would do
    /// nothing, or the opposite of what it says, at run time.
    fn validate_tool_previews(&self) -> Result<(), ManifestError> {
        for grant in &self.spec.tools {
            let Some(preview) = grant.preview.as_deref() else {
                continue;
            };
            let named = grant.reference.as_str();
            if !grant.requires_approval {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].preview",
                    detail: "a preview is computed to show a reviewer what a call will do, \
                             and nothing would ever call it without `requires_approval: \
                             true` — a field in the reviewed file that the runtime never \
                             reaches",
                });
            }
            if preview == named {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{named}' names itself as its own preview, so the dry run \
                     would be the mutation"
                )));
            }
            let Some(target) = self.spec.tools.iter().find(|g| g.reference == preview) else {
                return Err(ManifestError::Syntax(format!(
                    "spec.tools: '{named}' names the preview '{preview}', which this \
                     manifest does not grant — a call with no declared safety, no \
                     sensitivity ceiling and no protected fields"
                )));
            };
            if target.mutates {
                return Err(ManifestError::Unenforceable {
                    field: "spec.tools[].preview",
                    detail: "a preview that this manifest declares `mutates: true` is a dry \
                             run that changes the world, which is the opposite of what the \
                             field claims. Declare the preview grant `mutates: false`, or \
                             name a different tool",
                });
            }
        }
        Ok(())
    }

    /// The arrangement has to describe something.
    ///
    /// Each field here is individually fine; it is the *combination* that can
    /// describe nothing, which is why these are separate from the empty-value
    /// checks above.
    fn validate_topology(&self) -> Result<(), ManifestError> {
        let Some(t) = &self.spec.topology else {
            return Ok(());
        };
        // A specialist that may delegate is an orchestrator nobody reviewed
        // as one. This is the structural answer to the handoff loop: most
        // agents in an arrangement have no authority to hand off at all.
        if t.role == Role::Specialist
            && self
                .spec
                .security
                .max_delegation_depth
                .is_some_and(|d| d > 0)
        {
            return Err(ManifestError::IncoherentTopology {
                detail: "role 'specialist' with security.max_delegation_depth above zero \
                                 — a specialist that may hand off is an orchestrator that was \
                                 never reviewed as one",
            });
        }

        if t.mode == TopologyMode::Single && t.role != Role::Specialist {
            return Err(ManifestError::IncoherentTopology {
                detail: "mode 'single' with a role other than 'specialist' — there is \
                                 nobody to orchestrate or route to",
            });
        }

        // Collaboration costs roughly an order of magnitude more tokens and
        // opens the whole inter-agent failure surface, so the reason belongs
        // in the file where a reviewer can disagree with it.
        match (t.mode, t.reason) {
            (TopologyMode::Collaborative, None) => {
                return Err(ManifestError::IncoherentTopology {
                    detail: "mode 'collaborative' with no reason — collaboration opens a \
                                     failure surface the other modes structurally do not have, so \
                                     why it is warranted has to be in the file",
                });
            }
            (mode, Some(_)) if mode != TopologyMode::Collaborative => {
                return Err(ManifestError::IncoherentTopology {
                    detail: "a collaboration reason on a mode that is not collaborative \
                                     — a justification for something this agent does not do reads \
                                     in review as one that was required",
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Model roles, and the one combination that removes a control.
    fn validate_models(&self) -> Result<(), ManifestError> {
        // `normalize` folds `model` into `models` unless both were written.
        if self.spec.model.is_some() {
            return Err(ManifestError::Syntax(
                "spec.model and spec.models are two answers to one question: `model` is \
                 shorthand for `models: { privileged: … }`, so write one or the other"
                    .to_owned(),
            ));
        }
        // A declarative agent's whole behaviour is a model call, and the model
        // is named rather than defaulted — the runtime will not fall back to
        // some other registered driver, because that would run the agent on a
        // model its own declaration does not name. So `execution` without
        // `models.privileged` is a document that cannot ever assemble, and
        // both halves of that are on this page.
        //
        // The builder refuses it too (`BuildError::DeclarativeWithoutModel`),
        // which is not the same check twice: `Manifest`'s fields are public, so
        // a caller may construct one without going through `parse` or `build`,
        // and the builder is the backstop for that. What this adds is the
        // refusal arriving from `agentplane validate`, before a deploy, rather
        // than from whichever process first tried to assemble a plane.
        if self
            .spec
            .execution
            .as_ref()
            .is_some_and(|e| e.kind != ExecutionKind::Call)
            && self
                .spec
                .models
                .as_ref()
                .and_then(|m| m.privileged.as_ref())
                .is_none()
        {
            return Err(ManifestError::Unenforceable {
                field: "spec.execution",
                detail: "this agent's behaviour is declared, so the runtime drives it by \
                         calling a model — and no `spec.models.privileged` names one. The \
                         model is named rather than defaulted, because falling back to \
                         another registered driver would run the agent on a model its own \
                         declaration does not name, so there is nothing to call and the \
                         plane will refuse to assemble. Name a privileged model, or drop \
                         `spec.execution` and attach a coded skill instead",
            });
        }

        let Some(models) = &self.spec.models else {
            return Ok(());
        };
        for (field, m) in [
            ("spec.models.privileged", &models.privileged),
            ("spec.models.quarantined", &models.quarantined),
        ] {
            if let Some(m) = m
                && (m.provider.trim().is_empty() || m.model.trim().is_empty())
            {
                return Err(ManifestError::Empty(field));
            }
        }

        refuse_zero_ceilings(models)?;
        refuse_compaction_past_the_bound(models)?;

        if let (Some(privileged), Some(quarantined)) = (&models.privileged, &models.quarantined)
            && privileged.provider == quarantined.provider
            && privileged.model == quarantined.model
        {
            return Err(ManifestError::Unenforceable {
                field: "spec.models.quarantined",
                detail: "the quarantined role names the same provider and model as the \
                         privileged role, so the declared dual-model isolation has only one \
                         model behind both sides",
            });
        }

        // A quarantined model nothing can select is a declared control that
        // governs nothing. Exactly two things point a model at
        // untrusted-derived content on their own: a plan's `parse` steps, and
        // memory formation. A `completion` or `tool-calling` agent with neither
        // sends every call to the privileged model, so the second role reads as
        // dual-model isolation while one model does all the work.
        if models.quarantined.is_some() {
            let kind = self.spec.execution.as_ref().map(|e| e.kind);
            let selectable = matches!(kind, Some(ExecutionKind::Planned))
                || self
                    .spec
                    .memory
                    .as_ref()
                    .is_some_and(|m| m.formation.is_some())
                // A coded skill chooses its own models, so the declaration is a
                // reviewed allowlist rather than something the tier selects
                // from — that is a different claim and a legitimate one.
                || kind.is_none();
            if !selectable {
                return Err(ManifestError::Unenforceable {
                    field: "spec.models.quarantined",
                    detail: "nothing in this declaration would ever select it: `parse` steps \
                             (execution.kind: planned) and memory formation are the only two \
                             places the declarative tier points a model at untrusted-derived \
                             content, and this agent has neither — so every call would go to \
                             the privileged model while the file reads as dual-model \
                             isolation. Use `execution.kind: planned`, declare \
                             `memory.formation`, or drop the role",
                });
            }
        }

        Ok(())
    }

    /// Triage rules, checked against the shape they claim to read.
    ///
    /// Two refusals carry the weight, and both are the same rule: a worklist
    /// nobody is filling reads exactly like one that is.
    ///
    /// * **`triage` needs `spec.output`.** The predicate is over the answer, and
    ///   an answer with no declared shape is one no reviewer can check a pointer
    ///   against — so the rule would be prose about a document nobody wrote.
    /// * **Every condition is typed against that schema.** Only where the schema
    ///   *provably* closes the door, which is deliberately narrower than a
    ///   validator would be. See [`Condition::check_against`].
    fn validate_triage(&self, rules: &[TriageRule]) -> Result<(), ManifestError> {
        if rules.is_empty() {
            return Ok(());
        }
        // No check here that `spec.execution` is present. `validate_oversight`
        // already refuses the whole block beside a coded skill, and it is the
        // only caller — a second copy would read as a control and never run,
        // which is the shape this format refuses in the documents it parses and
        // should not carry in the parser.
        let Some(schema) = self.output_schema() else {
            return Err(ManifestError::Unenforceable {
                field: "spec.oversight.triage",
                detail: "a triage rule is a predicate over the agent's answer, and this \
                         agent declares no `spec.output.schema` — so there is no shape a \
                         reviewer could check the rule's pointers against. Declare the \
                         answer's schema, or drop the rules",
            });
        };
        let mut names = std::collections::BTreeSet::new();
        for rule in rules {
            if rule.name.trim().is_empty() {
                return Err(ManifestError::Empty("spec.oversight.triage[].name"));
            }
            if rule.summary.trim().is_empty() {
                return Err(ManifestError::Empty("spec.oversight.triage[].summary"));
            }
            if rule.deadline.name.trim().is_empty() {
                return Err(ManifestError::Empty(
                    "spec.oversight.triage[].deadline.name",
                ));
            }
            if rule.deadline.kind.trim().is_empty() {
                return Err(ManifestError::Empty(
                    "spec.oversight.triage[].deadline.kind",
                ));
            }
            rule.deadline
                .validate_count("spec.oversight.triage[].deadline.params.n")?;
            if !names.insert(rule.name.as_str()) {
                return Err(ManifestError::Syntax(format!(
                    "spec.oversight.triage: two rules are both named '{}' — a worklist \
                     filtered on the kind could not tell them apart",
                    rule.name
                )));
            }
            // An empty `when` matches every answer, which is a task per run
            // wearing the shape of a filter.
            if rule.when.is_empty() {
                return Err(ManifestError::Syntax(format!(
                    "spec.oversight.triage: rule '{}' has no conditions, so it matches \
                     every answer — that is a task on every run, and writing it as a rule \
                     hides the decision. State the condition, or use \
                     `approval: required` if a person really must see every answer",
                    rule.name
                )));
            }
            for condition in &rule.when {
                condition.validate().map_err(|detail| {
                    ManifestError::Syntax(format!(
                        "spec.oversight.triage: rule '{}': {detail}",
                        rule.name
                    ))
                })?;
                condition.check_against(schema).map_err(|detail| {
                    ManifestError::Syntax(format!(
                        "spec.oversight.triage: rule '{}': {detail}",
                        rule.name
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Both halves of `spec.memory`, and the tier they need.
    ///
    /// The shared refusal is the declarative one: reading and writing durable
    /// memory are behaviours the *runtime* supplies, so a block beside a coded
    /// skill is a control nothing performs.
    fn validate_memory(&self) -> Result<(), ManifestError> {
        let Some(memory) = &self.spec.memory else {
            return Ok(());
        };
        // `memory: {}` parses, digests, reviews as a memory declaration and
        // does nothing. Refused for the same reason an oversight block that
        // performs nothing is.
        if memory.is_empty() {
            return Err(ManifestError::Unenforceable {
                field: "spec.memory",
                detail: "this block declares neither `recall` nor `formation`, so it \
                         reads in review as a memory declaration and performs nothing. \
                         State one, or drop the block",
            });
        }
        if self.spec.execution.is_none() {
            return Err(ManifestError::Unenforceable {
                field: "spec.memory",
                detail: "reading and writing durable memory are behaviours the \
                         declarative tier supplies; a coded skill calls \
                         `StepCtx::recall` and `StepCtx::form_memories` at the moments \
                         it chooses, and this block would govern nothing",
            });
        }
        if let Some(recall) = &memory.recall {
            self.validate_memory_recall(recall)?;
        }
        if let Some(formation) = &memory.formation {
            self.validate_memory_formation(formation)?;
        }
        Ok(())
    }

    /// A recall reads memories **into the prompt**, which is why the execution
    /// kind matters.
    ///
    /// A `planned` agent refuses untrusted input because its plan is compiled
    /// from what the planner reads, and a recalled memory is untrusted whenever
    /// whatever wrote it was. Refused here, where both facts are on one page.
    fn validate_memory_recall(&self, recall: &MemoryRecall) -> Result<(), ManifestError> {
        if self.spec.execution.as_ref().map(|e| e.kind) == Some(ExecutionKind::Planned) {
            return Err(ManifestError::Unenforceable {
                field: "spec.memory.recall",
                detail: "a `planned` agent compiles its plan from what the planner reads \
                         and refuses untrusted input for that reason — and a recalled \
                         memory is untrusted whenever whatever wrote it was. Use \
                         `execution.kind: tool-calling`, or recall inside a `parse` \
                         step's own agent",
            });
        }
        if let MemorySubject::Literal(literal) = &recall.subject
            && literal.trim().is_empty()
        {
            return Err(ManifestError::Empty("spec.memory.recall.subject"));
        }
        if recall.purpose.as_ref().is_some_and(|p| p.trim().is_empty()) {
            return Err(ManifestError::Empty("spec.memory.recall.purpose"));
        }
        // A recall that returns nothing is not a narrower recall, it is the
        // absence of one — spelled as a number a reviewer reads as a ceiling.
        if !(1..=50).contains(&recall.limit) {
            return Err(ManifestError::Syntax(
                "spec.memory.recall.limit must be between 1 and 50 — 0 is a recall that \
                 reads nothing while reading as a ceiling, and a prompt is not the place \
                 for an unbounded corpus"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_memory_formation(&self, formation: &MemoryFormation) -> Result<(), ManifestError> {
        if self
            .spec
            .models
            .as_ref()
            .and_then(|models| models.privileged.as_ref())
            .is_none()
        {
            return Err(ManifestError::Unenforceable {
                field: "spec.memory.formation",
                detail: "formation extracts facts with a model, and this agent declares \
                         no privileged model to extract them with",
            });
        }
        for (field, value) in [
            ("spec.memory.formation.purpose", formation.purpose.as_str()),
            (
                "spec.memory.formation.instruction",
                formation.instruction.as_str(),
            ),
        ] {
            if value.trim().is_empty() {
                return Err(ManifestError::Empty(field));
            }
        }
        match &formation.subject {
            MemorySubject::Literal(literal) if literal.trim().is_empty() => {
                return Err(ManifestError::Empty("spec.memory.formation.subject"));
            }
            // Whether the run has a case is a deployment fact this document
            // cannot see — `RuntimeBuilder::try_build` refuses a plane with no
            // case store, and the run itself refuses if it was admitted without
            // correlation keys. Both are loud, and neither can be decided here.
            _ => {}
        }
        if !(1..=10).contains(&formation.max_items) {
            return Err(ManifestError::Syntax(
                "spec.memory.formation.max_items must be between 1 and 10".to_owned(),
            ));
        }
        if formation.retention_seconds == Some(0) || formation.access_retention_seconds == Some(0) {
            return Err(ManifestError::Syntax(
                "memory formation retention windows must be greater than zero".to_owned(),
            ));
        }
        // And an upper bound, for a reason the lower one does not share: a
        // window past the span of the calendar is one there is no instant to
        // add it to, and the arithmetic that would find that out **panics**
        // rather than returning. A plane hosting many agents must not abort to
        // report one document's typo, so the number is refused where somebody
        // is still holding the file.
        for (field, seconds) in [
            ("retention_seconds", formation.retention_seconds),
            (
                "access_retention_seconds",
                formation.access_retention_seconds,
            ),
        ] {
            if seconds.is_some_and(|s| s > crate::core::MAX_WINDOW_SECONDS) {
                return Err(ManifestError::Syntax(format!(
                    "spec.memory.formation.{field} is longer than the {} seconds \
                     between the first and last instant this runtime can name",
                    crate::core::MAX_WINDOW_SECONDS
                )));
            }
        }
        Ok(())
    }

    /// Refuse an object schema that lets the model add fields nobody declared.
    ///
    /// The rule `schema: {}` is refused under, one level down. JSON Schema
    /// defaults `additionalProperties` to *anything else is also allowed*,
    /// which is never what a result contract or a tool's arguments mean, and it
    /// is the one rule with teeth at dispatch: a driver handed an open object
    /// either refuses the call or generates without constraint, so the schema a
    /// reviewer approved stops binding anything.
    ///
    /// Refused rather than closed on the author's behalf. A manifest is
    /// digest-covered, and rewriting it would mean the file a reviewer signed
    /// and the shape that runs are two different documents.
    ///
    /// Every subschema is judged, through the walker that visits every
    /// keyword holding a schema: an object under `anyOf`, in `$defs`, or as the schema of
    /// `additionalProperties` is as much an object somebody fills in as one
    /// under `properties`. A node is an object when its `type` says so or when
    /// it declares `properties`, `patternProperties` or `additionalProperties`
    /// without a `type`, since a validator applies those keywords either way.
    /// `patternProperties` is refused outright — it admits every name matching
    /// a pattern, which is fields nobody declared by another spelling — and so
    /// is a `$ref` outside the document, whose target nothing here can judge.
    ///
    /// Deliberately narrow otherwise: this is *not* the whole strict-decoding
    /// subset. Optionality and unions are spelled differently by different
    /// providers, and refusing a manifest that runs perfectly well on Gemini
    /// would be this crate inventing a restriction one vendor has.
    fn refuse_open_objects(schema: &serde_json::Value, at: &str) -> Result<(), ManifestError> {
        let mut problem: Option<String> = None;
        crate::model::for_each_subschema(schema, at, &mut |node, path| {
            if problem.is_some() {
                return;
            }
            let Some(obj) = node.as_object() else {
                return;
            };
            if obj.contains_key("patternProperties") {
                problem = Some(format!(
                    "{path} declares `patternProperties`, which admits every field whose \
                     name matches a pattern — fields nobody declared, by another spelling. \
                     Name each property instead"
                ));
                return;
            }
            if let Some(target) = obj.get("$ref").and_then(|r| r.as_str())
                && !target.starts_with('#')
            {
                problem = Some(format!(
                    "{path} points `$ref` at `{target}`, a schema this document does not \
                     carry, so nothing here can say it is closed. Inline it, or move it \
                     under `$defs`"
                ));
                return;
            }
            let is_object = match obj.get("type") {
                Some(serde_json::Value::String(name)) => name == "object",
                Some(serde_json::Value::Array(names)) => names.iter().any(|n| n == "object"),
                Some(_) => false,
                None => ["properties", "additionalProperties"]
                    .iter()
                    .any(|key| obj.contains_key(*key)),
            };
            if is_object && obj.get("additionalProperties") != Some(&serde_json::Value::Bool(false))
            {
                problem = Some(format!(
                    "{path} declares an object without `additionalProperties: false`, so the \
                     model may answer with fields nobody declared — and constrained decoding \
                     cannot bind a schema that permits them, which leaves the declaration \
                     advisory at exactly the moment it is supposed to hold. Close it"
                ));
            }
        });
        match problem {
            Some(detail) => Err(ManifestError::Syntax(detail)),
            None => Ok(()),
        }
    }

    /// Every schema a **model** is held to is one that can still hold.
    ///
    /// Scoped to declarative agents, which is where the rule has meaning: a
    /// coded agent's schemas are validation contracts the runtime applies
    /// itself, and nothing generates against them. The moment an `execution`
    /// block exists, both of these are sent to a provider — the result shape on
    /// every turn, a tool's arguments as the declaration the model chooses
    /// from — and an open object stops binding either.
    fn validate_declared_schemas(&self) -> Result<(), ManifestError> {
        if self.spec.execution.is_none() {
            return Ok(());
        }
        if let Some(output) = &self.spec.output {
            Self::refuse_open_objects(&output.schema, "spec.output.schema")?;
        }
        for grant in &self.spec.tools {
            if let Some(arguments) = &grant.arguments {
                Self::refuse_open_objects(
                    arguments,
                    &format!("spec.tools['{}'].arguments", grant.reference),
                )?;
            }
        }
        Ok(())
    }

    /// A result contract that constrains nothing is not a contract.
    fn validate_input(&self) -> Result<(), ManifestError> {
        let Some(input) = &self.spec.input else {
            return Ok(());
        };
        Self::schema_is_a_constraint(&input.schema, "spec.input.schema")
    }

    /// One rule for both schema declarations, because they are one rule.
    ///
    /// Written once rather than twice: two copies of *a declared schema must
    /// constrain something* agree until somebody fixes one of them.
    fn schema_is_a_constraint(
        schema: &serde_json::Value,
        field: &'static str,
    ) -> Result<(), ManifestError> {
        match schema {
            serde_json::Value::Object(m) if !m.is_empty() => Ok(()),
            // `{}` parses as JSON Schema and permits everything, so it
            // reads as a declared contract while promising nothing.
            serde_json::Value::Object(_) => Err(ManifestError::Empty(field)),
            other => Err(ManifestError::NotASchema {
                found: crate::core::canon::json_kind(other),
            }),
        }
    }

    fn validate_output(&self) -> Result<(), ManifestError> {
        let Some(output) = &self.spec.output else {
            return Ok(());
        };
        Self::schema_is_a_constraint(&output.schema, "spec.output.schema")
    }

    /// The manifest format, as one JSON Schema document (draft-07).
    ///
    /// This is the *shape* of the format, generated from the same types the
    /// parser deserializes into, so it cannot drift from what `parse` accepts
    /// structurally — unknown fields, missing required fields, wrong types and
    /// wrong enum spellings all fail the schema exactly as they fail the
    /// parser. What it deliberately does **not** carry is the semantic layer:
    /// every refusal [`validate`](Self::validate) adds on top — an unbounded
    /// budget, a control nothing performs, an incoherent topology — fires only
    /// in the parser, which stays authoritative. A document the schema accepts
    /// is well-shaped, not yet well-formed.
    ///
    /// Published at the URL in its own `$id`, which is what an editor's YAML
    /// language server wants in a modeline:
    ///
    /// ```yaml
    /// # yaml-language-server: $schema=https://hupe1980.github.io/agentplane/agent.schema.json
    /// ```
    ///
    /// Descriptions are the first paragraph of each item's own documentation —
    /// one source of prose, trimmed for a hover box. `agentplane schema`
    /// prints this document; a guard test pins the published copy to it.
    #[must_use]
    pub fn json_schema() -> serde_json::Value {
        /// Where the generated schema is served from. In the document itself
        /// (`$id`), so a copy that escapes the site still names its origin.
        const SCHEMA_ID: &str = "https://hupe1980.github.io/agentplane/agent.schema.json";

        let generator = schemars::generate::SchemaSettings::draft07().into_generator();
        let mut value = serde_json::to_value(generator.into_root_schema_for::<Self>())
            .expect("a schemars-generated schema must serialize to JSON");
        trim_descriptions(&mut value);
        let root = value.as_object_mut().expect("a root schema is an object");
        root.insert(
            "$id".to_owned(),
            serde_json::Value::String(SCHEMA_ID.to_owned()),
        );
        root.insert(
            "title".to_owned(),
            serde_json::Value::String("agentplane Agent manifest".to_owned()),
        );
        root.insert(
            "description".to_owned(),
            serde_json::Value::String(
                "The shape of an agentplane Agent manifest. The crate's parser stays \
                 authoritative: this schema refuses unknown fields, missing fields, and \
                 wrong types exactly as the parser does, but the parser's semantic \
                 refusals (an unstated budget, a declared control nothing performs) run \
                 only there — `agentplane validate` is the full check."
                    .to_owned(),
            ),
        );
        value
    }

    /// What this declaration is, as a digest.
    ///
    /// Over canonical bytes, so key order and formatting cannot change it: two
    /// files that declare the same thing have the same digest, and a file that
    /// declares something different cannot share one. That is what makes
    /// "which manifest governed this run" answerable after the file has moved
    /// on.
    ///
    /// # Errors
    ///
    /// If the manifest cannot be canonicalised.
    pub fn digest(&self) -> Result<Digest, ManifestError> {
        let mut normalized = self.clone();
        normalized.normalize();
        let value =
            serde_json::to_value(normalized).map_err(|e| ManifestError::Syntax(e.to_string()))?;
        Ok(Digest::of(&canon::value_bytes(&value)))
    }

    /// Whether this manifest permits calling that model.
    ///
    /// `None` declared models means *not declared here* — the embedder wires the
    /// model in code, and this returns `true` because refusing everything would
    /// make an unset field a deny-all. A declared set is exhaustive: the whole
    /// point of naming the models is that the ones not named are refused.
    #[must_use]
    pub fn permits_model(&self, provider: &str, model: &str) -> bool {
        let Some(models) = &self.spec.models else {
            return true;
        };
        let declared = [models.privileged.as_ref(), models.quarantined.as_ref()];
        // `models: {}` declares a rules-only agent: nothing is permitted, and
        // that is the field meaning what it says rather than an oversight.
        declared
            .into_iter()
            .flatten()
            .any(|m| m.provider == provider && m.model == model)
    }

    /// The digest-covered grant for one exact tool reference.
    ///
    /// `None` is a refusal, not an absence: an empty `tools` list grants
    /// nothing, which is the same rule as an empty Cedar policy set. A security
    /// document that means "everything" when it says nothing is a document
    /// nobody can review.
    #[must_use]
    pub fn tool_grant(&self, reference: &str) -> Option<&ToolGrant> {
        self.spec.tools.iter().find(|g| g.reference == reference)
    }

    #[must_use]
    pub fn prompt_grant(&self, server: &str, name: &str) -> Option<&ContextPrompt> {
        self.spec
            .context
            .prompts
            .iter()
            .find(|grant| grant.server == server && grant.name == name)
    }

    #[must_use]
    pub fn resource_grant(&self, server: &str, uri: &str) -> Option<&ContextResource> {
        self.spec
            .context
            .resources
            .iter()
            .find(|grant| grant.server == server && grant.uri == uri)
    }

    #[must_use]
    pub fn task_input_grant(&self, server: &str) -> Option<&ContextTaskInput> {
        self.spec
            .context
            .task_input
            .iter()
            .find(|grant| grant.server == server)
    }

    /// The declared output schema, if there is one.
    ///
    /// Hand it to [`ModelCall::expecting`](crate::model::ModelCall::expecting)
    /// to put it in the effect key, which is what makes editing it a replay
    /// divergence rather than a silent reinterpretation.
    #[must_use]
    pub fn output_schema(&self) -> Option<&serde_json::Value> {
        self.spec.output.as_ref().map(|o| &o.schema)
    }

    /// The reviewed shape this agent takes, when it declares one.
    ///
    /// This is what a catalogue offers a model — an MCP tool's `inputSchema`,
    /// an Agent Card's skill declaration — so that the shape a model composed
    /// arguments against is one somebody approved, under a digest.
    #[must_use]
    pub fn input_schema(&self) -> Option<&serde_json::Value> {
        self.spec.input.as_ref().map(|i| &i.schema)
    }

    /// Whether a run of this agent may suspend, judged from the declaration.
    ///
    /// `is_peer` answers whether a grant's server is wired as an A2A peer,
    /// which only the plane knows. True for an answer gated by
    /// `oversight.approval: required`, a grant asking for approval, an agent
    /// grant, a peer grant, and a coded skill (no
    /// `spec.execution`), whose body this cannot see into. Conservative: a
    /// false *true* withholds a tool from a host that cannot hold a task; a
    /// false *false* is caught when the run suspends.
    #[must_use]
    pub fn may_suspend(&self, is_peer: impl Fn(&str) -> bool) -> bool {
        self.spec.execution.is_none()
            || self
                .spec
                .oversight
                .as_ref()
                .is_some_and(|o| o.approval == Approval::Required)
            || self.spec.tools.iter().any(|grant| {
                grant.requires_approval
                    || crate::tools::ToolId::parse(&grant.reference).is_none_or(|id| {
                        id.server == crate::tools::AGENT_SERVER || is_peer(&id.server)
                    })
            })
    }

    /// The budget this manifest declares.
    #[must_use]
    pub fn budget(&self) -> Budget {
        let b = self.spec.budgets.clone().unwrap_or_default();
        Budget {
            max_steps: b.max_steps,
            max_effects: b.max_effects,
            max_tokens: b.max_tokens,
            max_minor_units: b.max_minor_units,
            max_replans: b.max_replans,
            max_wallclock_secs: b.max_wallclock_secs,
            max_denials: b.max_denials,
            max_parallel_steps: b.max_parallel_steps,
            max_egress_bytes: b.max_egress_bytes,
            max_call_tokens: self.call_bound().map(|c| c.tokens),
            max_call_minor_units: self.call_bound().map(|c| c.minor_units),
        }
    }

    /// The most one operation of this agent's runs can report: the dearest
    /// declared model role's [`ModelRef::call_bound`].
    ///
    /// `None` when any declared role leaves its call unbounded, or when no
    /// role is declared — then nothing in the declaration says what one
    /// operation can cost. A commission is not an operation of this run for
    /// this purpose: the commissioned run holds and settles its own.
    #[must_use]
    pub fn call_bound(&self) -> Option<crate::core::Spend> {
        let models = self.spec.models.as_ref()?;
        let roles: Vec<&ModelRef> = [&models.privileged, &models.quarantined]
            .into_iter()
            .flatten()
            .collect();
        if roles.is_empty() {
            return None;
        }
        roles.iter().try_fold(crate::core::Spend::ZERO, |most, r| {
            let one = r.call_bound()?;
            Some(crate::core::Spend {
                tokens: most.tokens.max(one.tokens),
                minor_units: most.minor_units.max(one.minor_units),
            })
        })
    }
}

/// Minimal programmatic builder for a manifest.
#[derive(Debug, Clone)]
pub struct ManifestBuilder {
    metadata: Metadata,
    spec: Spec,
}

impl ManifestBuilder {
    /// Record a fact about this agent that the runtime will never read.
    ///
    /// Namespaced — `example.com/business-owner` — and covered by the digest,
    /// so changing it is a version bump. See
    /// [`Metadata::annotations`] for why an opaque map is not a hole in
    /// `deny_unknown_fields`.
    #[must_use]
    pub fn annotate(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.annotations.insert(key.into(), value.into());
        self
    }

    /// Configure the declaration body as one typed unit.
    #[must_use]
    pub fn spec(mut self, spec: Spec) -> Self {
        self.spec = spec;
        self
    }

    /// Mutate the typed declaration body without moving it out of the builder.
    #[must_use]
    pub fn configure(mut self, configure: impl FnOnce(&mut Spec)) -> Self {
        configure(&mut self.spec);
        self
    }

    /// Declare a capability this agent answers — `spec.capabilities.provides`.
    #[must_use]
    pub fn provides(mut self, capability: impl Into<String>) -> Self {
        self.spec.capabilities.provides.push(capability.into());
        self
    }

    /// Grant a tool — one entry of `spec.tools`.
    #[must_use]
    pub fn tool(mut self, grant: ToolGrant) -> Self {
        self.spec.tools.push(grant);
        self
    }

    /// The model `cx.complete` calls — `spec.models.privileged`.
    #[must_use]
    pub fn privileged_model(mut self, model: ModelRef) -> Self {
        self.spec
            .models
            .get_or_insert_with(Models::default)
            .privileged = Some(model);
        self
    }

    /// The model that reads untrusted content — `spec.models.quarantined`.
    #[must_use]
    pub fn quarantined_model(mut self, model: ModelRef) -> Self {
        self.spec
            .models
            .get_or_insert_with(Models::default)
            .quarantined = Some(model);
        self
    }

    /// What one run may consume — `spec.budgets`.
    #[must_use]
    pub fn budgets(mut self, budgets: Budgets) -> Self {
        self.spec.budgets = Some(budgets);
        self
    }

    /// The most sensitive data this agent may send anywhere —
    /// `spec.security.max_sensitivity_egress`.
    #[must_use]
    pub fn egress_ceiling(mut self, ceiling: Sensitivity) -> Self {
        self.spec.security.max_sensitivity_egress = Some(ceiling);
        self
    }

    /// Produce the same normalized, validated value as YAML parsing.
    pub fn build(self) -> Result<Manifest, ManifestError> {
        Manifest {
            api_version: API_VERSION.to_owned(),
            kind: KIND.to_owned(),
            metadata: self.metadata,
            spec: self.spec,
        }
        .build()
    }
}

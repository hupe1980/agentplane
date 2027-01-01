//! Effects — the boundary between the deterministic and the real.
//!
//! An [`Effect`] is anything non-deterministic or externally visible: model
//! inference, a tool call, the clock, an RNG draw, a deadline resolution. The
//! runtime performs each **at most once**, journals the result, and reads it
//! back on replay.
//!
//! # Why effects declare a descriptor, not a key
//!
//! An effect key must include the step and ordinal to be unique within a run,
//! and an effect has no business knowing either. Worse, letting an effect choose
//! its own key would let a buggy or hostile one collide with another's and read
//! back someone else's journaled output.
//!
//! So an effect declares *what it does* — [`EffectDescriptor`] — and the runtime
//! derives the key from `(step, ordinal, kind, canonical(args))`. Skills cannot
//! forge or collide keys.
//!
//! # Effect identity
//!
//! An effect's identity is **what it does *and* where it stands**: the key
//! hashes the step, the phase, the ordinal (which dispatch within the step),
//! the attempt (which try of that dispatch), the kind, and the canonical
//! arguments. Two consequences fall out, and both are worth stating because
//! each is the opposite of a reasonable guess:
//!
//! * **Two byte-identical calls in one step are two effects.** The ordinal
//!   separates them, so a verifier pass that asks the model the same question
//!   twice dispatches twice, and replay hands each call back its own recorded
//!   answer in order. No disambiguating salt in the arguments is needed — a
//!   position is already a name.
//! * **The same call from changed code is a different effect.** Replay
//!   recomputes keys as it walks; code that reorders, inserts, or reshapes a
//!   dispatch changes some position-or-content pair, the recomputed key stops
//!   matching history, and the run is quarantined rather than continued under
//!   a journal another program wrote.
//!
//! What identity deliberately excludes: anything provider-invisible. A stream
//! observer, a label, a retry policy — none of these change what was asked, so
//! none may change which recorded answer a replay reads back.

use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::core::{
    EffectError, EffectKey, Phase, ProtectedField, Provenance, RetryPolicy, Sensitivity, SourceId,
    Spend, StepId, Trust, canon,
};

impl EffectKey {
    /// Reconstruct the key the runtime would assign to an effect at a position.
    ///
    /// Exposed for tests and for offline journal tooling that needs to locate an
    /// effect without reimplementing the hash. Not a forgery risk: the runtime
    /// always derives its own key from the effect it is about to perform, and
    /// never accepts one from a caller.
    #[doc(hidden)]
    #[must_use]
    pub fn for_effect(
        step: StepId,
        phase: Phase,
        ordinal: u32,
        attempt: u32,
        d: &EffectDescriptor,
    ) -> Self {
        Self::derive(
            step,
            phase,
            ordinal,
            attempt,
            &d.kind,
            &canon::value_bytes(&d.args),
        )
    }
}

/// What an effect does, in terms the runtime can hash and the journal can show.
///
/// `args` must capture everything that makes this call *different* from another
/// call of the same kind: replay identifies effects by their key, so two calls
/// with identical descriptors at the same position are, by definition, the same
/// call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectDescriptor {
    /// Stable, low-cardinality family — `"clock.now"`, `"tool.call"`,
    /// `"model.complete"`. Appears in journal listings and traces.
    pub kind: String,
    /// Canonical arguments. Hashed into the key and recorded verbatim.
    pub args: Value,
}

impl EffectDescriptor {
    pub fn new(kind: impl Into<String>, args: Value) -> Self {
        Self {
            kind: kind.into(),
            args,
        }
    }

    /// An effect whose identity is fully determined by its position — the
    /// clock, an RNG draw.
    pub fn nullary(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            args: Value::Null,
        }
    }
}

/// What an effect declared about its own output, as a recorded fact.
///
/// # Why this is journaled rather than re-read from the effect
///
/// An effect's output label has three parts. Its provenance comes from
/// [`Effect::source`], which every effect derives from something already inside
/// its key — a tool reference, a provider and model — so a change to it is
/// divergence and cannot pass unnoticed. The other two, [`Effect::trust`] and
/// [`Effect::output_sensitivity`], are read from **operator configuration**: a
/// tool catalogue's `ToolSafety`, an MCP grant, a peer's `PeerGrant`. Those are
/// edited without touching a line of code, and none of them reaches the key.
///
/// So they are recorded when the effect lands and read back on replay. Deriving
/// them again would let a catalogue edit rewrite the label of a value that was
/// read months ago: a tool whose declared output sensitivity is lowered from
/// `Secret` to `Public` hands every suspended run's already-read result back
/// declassified, and the live tail of that resume may then send it somewhere
/// the original label forbade. Nothing diverges, because nothing about the call
/// changed — only what somebody later said about it.
///
/// This is the same rule [`RecordKind::RunAdmitted`] follows for the input
/// label, reached from the other end of the run.
///
/// [`RecordKind::RunAdmitted`]: crate::journal::RecordKind::RunAdmitted
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredOutput {
    pub trust: Trust,
    pub sensitivity: Sensitivity,
}

impl DeclaredOutput {
    /// What this effect says about the value it is about to return.
    #[must_use]
    pub fn of<E: Effect + ?Sized>(effect: &E) -> Self {
        Self {
            trust: effect.trust(),
            sensitivity: effect.output_sensitivity(),
        }
    }

    /// The conservative answer, for a record that carries a value no effect
    /// produced — a release's own `()`, an inbound event's payload.
    ///
    /// Untrusted and `Internal` is not a placeholder: it is what
    /// [`Label::untrusted`](crate::core::Label::untrusted) builds, so a record
    /// written on either path describes the same lattice point.
    #[must_use]
    pub const fn untrusted() -> Self {
        Self {
            trust: Trust::Untrusted,
            sensitivity: Sensitivity::Internal,
        }
    }

    /// The lattice bottom, for the runtime's own data.
    ///
    /// Reserved for values that cross no trust boundary — a fired timer's
    /// instant, which the runtime chose, journaled, and is now reading back.
    /// The same short list [`Effect::trust`] names, and a fourth member has to
    /// argue for itself there first.
    #[must_use]
    pub const fn trusted() -> Self {
        Self {
            trust: Trust::Trusted,
            sensitivity: Sensitivity::Public,
        }
    }
}

/// What a reconciliation probe established about a call whose outcome was
/// unknown.
///
/// This is how an undecidable case becomes decidable: instead of assuming the
/// call is safe to repeat, ask the provider what happened. Every serious
/// provider supports it — retrieving a payment intent by id, querying a
/// transfer by reference — and it is strictly better than the alternatives,
/// because it produces an *answer* rather than a bet.
#[derive(Debug)]
pub enum Reconciliation<T> {
    /// It landed, and here is the result, recovered from the provider.
    ///
    /// The effect is complete. Nothing is re-performed, and the recovered
    /// output is journaled as this effect's outcome.
    Landed(T),
    /// It never landed. Performing it now is safe.
    DidNotHappen,
    /// The probe could not tell.
    ///
    /// Not a failure of the probe so much as an honest answer, and it leaves
    /// the run exactly where it was: undecidable, and escalated rather than
    /// guessed at.
    Inconclusive,
}

impl<T> Reconciliation<T> {
    /// The probe's answer in the same vocabulary a failure uses, because it is
    /// the same question.
    #[must_use]
    pub fn disposition(&self) -> crate::core::Disposition {
        use crate::core::Disposition;
        match self {
            Self::Landed(_) => Disposition::Landed,
            Self::DidNotHappen => Disposition::DidNotHappen,
            Self::Inconclusive => Disposition::InDoubt,
        }
    }
}

/// How to recover when a crash leaves an effect's outcome unknown.
///
/// A crash between "request sent" and "response recorded" is undecidable from
/// the journal alone. The runtime refuses to guess, so every effect states its
/// semantics — and the default is the conservative one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode", deny_unknown_fields)]
pub enum Recovery {
    /// Pure read or idempotent write — safe to re-run.
    Retry,
    /// Retry with the same idempotency key on a provider that honors it.
    Idempotent { key: String },
    /// The effect can be queried to learn whether it landed.
    Reconcile,
    /// Pause for an operator to resolve the unknown outcome. This is the
    /// default when the effect declares no automatic recovery strategy.
    #[default]
    RequiresOperator,
}

/// What a hop's credential named, as its announcement records it.
///
/// Never the credential: not its bytes, its digest or its expiry. What this
/// plane asked the credential to be for and checked on the credential's own
/// statement — not what the issuer signed or the far side verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialBinding {
    /// Issued for the person the run acts for — its chain's owner — with this
    /// plane as the actor, valid only at `audience`.
    Subject { audience: String, subject: String },
    /// The credential held for the peer, which names no subject: the far side
    /// sees this plane as its caller, whichever run called.
    Unbound { audience: String },
    /// The plane's own credential, presented for a run admitted under the
    /// plane's own chain: the plane is the party that asked.
    Plane { audience: String },
}

/// Anything non-deterministic or externally visible.
///
/// Implemented by *drivers* (clock, RNG, MCP, A2A, model, timer) — never by
/// skill authors, who reach effects through
/// [`StepCtx`](crate::runtime::StepCtx).
#[async_trait]
pub trait Effect: Send + Sync {
    /// What comes back. Must round-trip through JSON: a step is always handed
    /// the value read back from its record, on the live pass as on a replay.
    /// So a field `serde` skips is gone at once, and a `Value` arrives with
    /// sorted keys and `1.0` as `1`.
    type Output: Serialize + DeserializeOwned + Send;

    /// What this effect does. Hashed (with position) into the effect key.
    fn descriptor(&self) -> EffectDescriptor;

    /// Receive the run-scoped provenance for this call.
    ///
    /// Defaulted to a no-op, because most effects send nothing outward that a
    /// callee could check. The ones that do — a tool call, a peer call — store
    /// it and put it on the wire.
    ///
    /// It arrives here rather than at construction because the
    /// [`EffectKey`](crate::core::EffectKey) is part of it, and an effect has no
    /// business knowing its own key: the key includes the effect's *position* in
    /// the run, which only the runtime knows. That is the same reasoning that
    /// turned `Effect::key()` into `Effect::descriptor()`, and it is why this is
    /// a hook rather than a constructor argument.
    fn attach(&mut self, _provenance: &Provenance) {}

    /// The approval that released this call, when its callee is to be told.
    ///
    /// Read before [`attach`](Self::attach), so the signature covers it.
    fn releaser(&self) -> Option<&crate::core::ReleasedBy> {
        None
    }

    /// Which `OpenTelemetry` `GenAI` operation this effect is, if it is one.
    ///
    /// Returned as the value of `gen_ai.operation.name` — `execute_tool` for a
    /// tool call, `chat` for a completion. Observability tooling keys on that
    /// attribute, so an effect that does not answer here is invisible *as an
    /// agent operation* even though its span is emitted: a trace shows the
    /// agent invocation and nothing about the calls inside it.
    ///
    /// Defaulted to `None`, which is the honest answer for the effects that are
    /// not `GenAI` operations at all — reading the clock, sleeping, writing case
    /// state. Labelling those would make the convention meaningless.
    ///
    /// The conventions are still pre-1.0, which is why the version this targets
    /// is pinned in [`telemetry::SEMCONV_VERSION`] rather than tracked.
    ///
    /// [`telemetry::SEMCONV_VERSION`]: crate::runtime::telemetry::SEMCONV_VERSION
    fn gen_ai_operation(&self) -> Option<&'static str> {
        None
    }

    /// Who this operation asks, and for what — the request half of the `GenAI`
    /// span attributes.
    ///
    /// `(provider, model)` for a completion; `(None, tool)` for a tool call,
    /// which has a name but no provider. Defaulted to `None` for the same
    /// reason [`gen_ai_operation`](Self::gen_ai_operation) is: an effect that
    /// is not a `GenAI` operation must not carry the convention's attributes.
    ///
    /// Separate from the operation name because the span declares its fields
    /// when it opens, so every attribute the runtime might record has to be
    /// nameable before the effect runs.
    fn gen_ai_request(&self) -> Option<GenAiRequest> {
        None
    }

    /// What came back, split the way the convention reports it.
    ///
    /// The response half, and split from [`gen_ai_request`](Self::gen_ai_request)
    /// along the convention's own line rather than by what is convenient: the
    /// request attributes exist before dispatch and the response attributes only
    /// after it, and a single hook would have to be called twice and answer
    /// differently each time.
    ///
    /// Taken by output, like [`spend`](Self::spend), because that is when the
    /// figures exist. Only the effect knows which of its own fields the
    /// convention's counters correspond to.
    fn gen_ai_response(&self, output: &Self::Output) -> Option<GenAiResponse> {
        let _ = output;
        None
    }

    /// Whether this mutates external state.
    ///
    /// Drives the recovery default and the policy engine's `resource.mutates`
    /// attribute. Defaults to `true`: an effect that forgets to declare itself
    /// is treated as dangerous.
    fn mutates(&self) -> bool {
        true
    }

    /// What to do when the outcome is unknown — after a crash, or after an
    /// [`InDoubt`](crate::core::Disposition::InDoubt) failure. The two are the
    /// same situation reached from different directions.
    fn recovery(&self) -> Recovery {
        if self.mutates() {
            Recovery::RequiresOperator
        } else {
            Recovery::Retry
        }
    }

    /// How many times to repeat this effect when it fails, and how far apart.
    ///
    /// The policy is not the safety control — [`Recovery`] and the failure's
    /// [`Disposition`](crate::core::Disposition) are, and they are consulted
    /// first. Raising `max_attempts` cannot make a mutating in-doubt call
    /// retryable; it only governs failures that are already safe to repeat.
    ///
    /// Defaults to [`RetryPolicy::default`] — three attempts with exponential
    /// backoff. That default is safe for a mutating effect precisely because
    /// the disposition gate stands in front of it.
    fn retry(&self) -> RetryPolicy {
        RetryPolicy::default()
    }

    /// Whether a failure that [landed](crate::core::Disposition::Landed) may
    /// be tried again, within [`retry`](Self::retry).
    ///
    /// Only ever consulted for an effect that does not mutate: a mutating one
    /// that landed is never repeated. Defaults to `true`, because re-asking a
    /// read or a completion changes nothing but the bill — a model stream that
    /// died after generating is the common case. An effect whose landed
    /// failure is the far side's considered answer returns `false`, and the
    /// failure is then final on its first attempt.
    fn retries_landed(&self) -> bool {
        true
    }

    /// The highest data sensitivity this sink may receive.
    ///
    /// The runtime refuses to pass arguments above this ceiling, which is the
    /// control for the exfiltration path that actually matters: a
    /// legitimate-looking call carrying a secret read three steps earlier.
    fn max_sensitivity(&self) -> Sensitivity {
        Sensitivity::Public
    }

    /// The exact value this effect will send to its sink.
    ///
    /// [`StepCtx::sink`](crate::runtime::StepCtx::sink) compares this value to
    /// the labeled value it checks. Returning `None` means the effect has not
    /// bound its outbound arguments and is therefore refused by `sink`.
    /// Without this binding a caller could present a harmless trusted value to
    /// the gate while the effect sent unrelated attacker-controlled arguments.
    fn sink_arguments(&self) -> Option<&Value> {
        None
    }

    /// Bind `arguments` in place of the ones this effect was built over,
    /// where it can — what a declared redaction at a sink needs.
    ///
    /// `false`, the default, means the arguments are fixed at construction: a
    /// redaction that would have to change them refuses the call rather than
    /// sending it whole. An implementation that answers `true` binds exactly
    /// `arguments`, so [`sink_arguments`](Self::sink_arguments) answers them.
    fn rebind(&mut self, _arguments: Value) -> bool {
        false
    }

    /// What this effect sends beside its bound arguments, with the label of
    /// everything in it.
    ///
    /// The sink gates judge [`sink_arguments`](Self::sink_arguments) and the
    /// label handed beside them, so anything else the far side receives crosses
    /// them only if it is declared here. A model call continuing a tool loop
    /// sends every relayed tool result beside a prompt that never held them:
    /// declared, their label joins the outbound label before every gate, the
    /// sink's content rules read them, and the answer is labelled with them,
    /// since they shaped it. `None`, the default, means the bound arguments are
    /// the whole request.
    fn carried(&self) -> Option<crate::core::Tainted<Value>> {
        None
    }

    /// Bind a redacted copy of [`carried`](Self::carried), where the effect can.
    ///
    /// `false`, the default, refuses a redaction the carried data needs rather
    /// than sending it whole — the rule [`rebind`](Self::rebind) keeps for the
    /// bound arguments.
    fn rebind_carried(&mut self, _carried: Value) -> bool {
        false
    }

    /// How many bytes dispatching this effect sends out of the plane.
    ///
    /// What an egress ceiling counts. Defaults to the canonical size of
    /// [`sink_arguments`](Self::sink_arguments) — zero for an effect binding
    /// none — which is right wherever the bound value is the whole request. An
    /// effect whose request carries more than its bound value overrides it: a
    /// model call sends its tool declarations, every earlier tool result and
    /// the materialized media beside a prompt that may be two bytes long, and
    /// counting the prompt alone is a ceiling a 10 MB image walks through.
    ///
    /// Must be computed from the effect as constructed, never from I/O: a
    /// replayed pass bills the same figure without dispatching.
    fn outbound_bytes(&self) -> u64 {
        self.sink_arguments().map_or(0, |args| {
            crate::core::canon::to_bytes(args).map_or(0, |b| b.len() as u64)
        })
    }

    /// Whom the credential this effect presents names, for an effect that
    /// presents one to another party.
    ///
    /// Recorded on the effect's announcement, so a reader can tell a hop the
    /// far side could check *who asked* from one it could not. Stated from
    /// the effect as constructed, never from I/O: the credential itself is
    /// obtained when the call is performed, and is never recorded.
    fn credential_binding(&self) -> Option<CredentialBinding> {
        None
    }

    /// Field-specific source and sensitivity rules for a structured sink.
    ///
    /// Declared selectors are enforced for every effect: a read-only URL,
    /// tenant, model, path, or query can still carry authority. A mutating
    /// effect with no protected fields additionally receives the conservative
    /// whole-object taint gate. Once fields are declared, those selectors carry
    /// the stricter trust/source checks while ordinary content may remain
    /// untrusted. This avoids broad whole-value releases merely to preserve a
    /// trusted recipient or amount beside untrusted descriptive text.
    fn protected_fields(&self) -> &[ProtectedField] {
        &[]
    }

    /// The resulting delegation depth when this effect hands authority onward.
    ///
    /// `None` means the effect does not delegate. A peer call returns the depth
    /// of the attenuated chain it will put on the wire, allowing a manifest to
    /// enforce a ceiling at the last boundary before dispatch without teaching
    /// core about any particular peer protocol.
    fn delegation_depth(&self) -> Option<usize> {
        None
    }

    /// The provenance identity an untrusted result of this effect carries.
    ///
    /// This is the name a [`ProtectedField::from_sources`] rule matches, so its
    /// precision decides what a source rule can *say*. The default —
    /// `effect:{kind}` — names only the effect family, and a family is too
    /// coarse for the rule that matters: "the recipient must come from the CRM
    /// lookup" is unsatisfiable when every granted tool answers as
    /// `effect:tool.call`, because the rule then admits whichever tool an
    /// injected prompt reached first.
    ///
    /// So the effects whose outputs feed authority-bearing fields override
    /// this with the identity an operator actually grants:
    ///
    /// * a tool call → its reference, `tool://server/name`;
    /// * a commission → `agent/{capability}`;
    /// * a model completion → `model:{provider}/{model}`.
    ///
    /// The default stays for effects nobody writes source rules about — the
    /// clock, a case read — where a finer name would be precision without a
    /// consumer.
    fn source(&self) -> SourceId {
        SourceId::new(format!("effect:{}", self.descriptor().kind))
    }

    /// How much this effect's *output* may be trusted.
    ///
    /// **Defaults to [`Trust::Untrusted`]**, and the direction of that default is
    /// the point. An effect is how the deterministic zone reaches the outside
    /// world, so its result is the outside world's data — a tool response, a
    /// peer's answer, a model completion. Those are the three most important
    /// untrusted inputs an agent runtime handles, and the whole architecture
    /// rests on them being labelled *at the source* rather than remembered about
    /// later.
    ///
    /// Getting this wrong in the safe direction produces spurious taint, which
    /// is an annoyance that shows up immediately as a refused sink. Getting it
    /// wrong the other way is a prompt injection reaching a mutating tool, which
    /// shows up as a wire transfer. So the effect that forgets to declare
    /// anything gets the conservative answer — the same rule
    /// [`Effect::recovery`] follows.
    ///
    /// Declare [`Trust::Trusted`] only for effects that do not cross a trust
    /// boundary: the runtime's own journaled clock, a seeded RNG, a durable
    /// timer. `tests/guards/layering.rs` requires each one to be named, so a fourth has
    /// to argue for itself.
    fn trust(&self) -> Trust {
        Trust::Untrusted
    }

    /// How sensitive this effect's output is, at minimum.
    ///
    /// The runtime takes the **maximum** of this and whatever the trust level
    /// implies — an untrusted result is already `Internal`. So this can raise
    /// sensitivity and never lower it, which is the only safe direction: an
    /// effect that could declare its output *less* sensitive than its
    /// provenance implies would be a laundering primitive with a polite name.
    ///
    /// Declare it for effects that return things worth protecting: a vault read,
    /// a model completion over customer records, a peer's answer about a named
    /// person. The egress ceiling on the next sink is what then does the work.
    fn output_sensitivity(&self) -> Sensitivity {
        Sensitivity::Public
    }

    /// What this effect consumed.
    ///
    /// Reported *after* the fact because only then is it known, and journaled in
    /// the `EffectDone` record so replay adds up the same figures. Asking a
    /// provider what something cost at replay time would give a moving answer,
    /// and the budget verdict would move with it.
    fn spend(&self, _output: &Self::Output) -> Spend {
        Spend::default()
    }

    /// Do the thing. Called at most once per key per run; never called during
    /// replay.
    ///
    /// **Must not block its thread.** It runs on the executor that also renews
    /// the run's lease: on a current-thread runtime, a `perform` that blocks —
    /// a terminal prompt, a synchronous HTTP client, a long computation —
    /// stops every other task, and past the lease TTL the lease lapses and its
    /// heartbeat ends. Move blocking work to `tokio::task::spawn_blocking` and
    /// await it. A person's decision is not an effect to wait inside at all:
    /// `StepCtx::task` suspends the run durably until it is made.
    async fn perform(&self) -> Result<Self::Output, EffectError>;

    /// Ask the provider whether a call landed.
    ///
    /// Called only when [`recovery`](Self::recovery) is
    /// [`Recovery::Reconcile`] and the outcome is genuinely unknown — after a
    /// crash between "sent" and "recorded", or after an
    /// [`InDoubt`](crate::core::Disposition::InDoubt) failure. The two are the
    /// same situation, and this is the only thing that resolves either without
    /// guessing.
    ///
    /// The probe must identify the call by something stable across attempts —
    /// an idempotency key, a client reference, an order id carried in the
    /// request. A probe that searches by timestamp or by "most recent" is not a
    /// probe; it is a guess with extra steps.
    ///
    /// The result is journaled, so replay reads the verdict back rather than
    /// probing again. The default is [`Inconclusive`](Reconciliation::Inconclusive):
    /// declaring `Reconcile` without implementing this escalates to an operator
    /// rather than silently deciding either way.
    async fn reconcile(&self) -> Result<Reconciliation<Self::Output>, EffectError> {
        Ok(Reconciliation::Inconclusive)
    }
}

/// How a group ended.
///
/// Four outcomes rather than two, because "nothing happened" and "we could not
/// establish what happened" are different situations and an operator acts on
/// them differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupOutcome {
    /// Every member took. Deferred members ran; reversals were discarded.
    Committed,
    /// No member is standing. Reversible members were reversed, and deferred
    /// members never ran.
    Aborted,
    /// Neither could be established. Some member is in doubt, or a reversal
    /// failed, and unwinding further would compound the damage.
    ///
    /// The run is quarantined. This is the honest answer, and the one a
    /// half-applied group is usually reported as by systems that do not have
    /// this variant.
    Quarantined,
}

impl GroupOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Who a `GenAI` operation asked, for the span attributes of that name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenAiRequest {
    /// `openai`, `anthropic` — absent for a tool call, which has no provider.
    pub provider: Option<String>,
    /// The model asked for, or the tool named.
    pub name: String,
    /// The model's id for the call a tool execution answers, when one does.
    /// Telemetry only: never part of the effect's key or descriptor.
    pub call_id: Option<String>,
}

/// What a `GenAI` operation answered, for the span attributes of that name.
///
/// Every field is optional or zero-valued because a provider may report any
/// subset: a wire that names no model leaves `model` absent rather than
/// repeating the request's, which would hide the one substitution the
/// convention defines `gen_ai.response.model` to expose.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenAiResponse {
    /// The model that actually answered, where the wire says.
    pub model: Option<String>,
    /// Why generation stopped, in the provider's own words.
    pub finish_reason: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Of `input_tokens`, how many were served from a provider-managed cache.
    pub cache_read_tokens: u64,
    /// Of `input_tokens`, how many were written into one.
    pub cache_write_tokens: u64,
}

/// An [`Effect`] whose output type has been erased to [`Value`].
///
/// # Why erasure, when generics are right everywhere else
///
/// An [`EffectGroup`](crate::runtime::EffectGroup) has to hold the *concrete
/// call that undoes* each member it performed — built from that member's actual
/// output, at the moment it landed — and hold several of them, of different
/// types, in one list. A generic cannot do that.
///
/// The alternative would be to journal the undo call and reconstruct it later
/// from a name-to-constructor registry. That was rejected: a registry is a
/// second place where an effect must be declared, it fails at *recovery* time
/// rather than at compile time when someone forgets, and it makes an undo
/// dispatchable by anyone who can write a name into a record.
///
/// Erasure keeps the undo a value the compiler checked, and — because
/// `Box<dyn AnyEffect>` implements [`Effect`] — it travels the **same**
/// dispatch path as any other effect: journaled, keyed, retried, gated by
/// policy, metered against the budget. Nothing about being an undo makes it
/// privileged.
#[async_trait]
pub trait AnyEffect: Send + Sync {
    fn descriptor(&self) -> EffectDescriptor;
    fn attach_erased(&mut self, provenance: &Provenance);
    fn releaser(&self) -> Option<&crate::core::ReleasedBy>;
    fn gen_ai_operation(&self) -> Option<&'static str>;
    fn gen_ai_request(&self) -> Option<GenAiRequest>;
    fn gen_ai_response_erased(&self, output: &Value) -> Option<GenAiResponse>;
    fn mutates(&self) -> bool;
    fn recovery(&self) -> Recovery;
    fn retry(&self) -> RetryPolicy;
    fn retries_landed(&self) -> bool;
    fn max_sensitivity(&self) -> Sensitivity;
    fn sink_arguments(&self) -> Option<&Value>;
    fn rebind_erased(&mut self, arguments: Value) -> bool;
    fn carried(&self) -> Option<crate::core::Tainted<Value>>;
    fn rebind_carried_erased(&mut self, carried: Value) -> bool;
    fn outbound_bytes(&self) -> u64;
    fn credential_binding(&self) -> Option<CredentialBinding>;
    fn protected_fields(&self) -> &[ProtectedField];
    fn delegation_depth(&self) -> Option<usize>;
    fn source(&self) -> SourceId;
    fn trust(&self) -> Trust;
    fn output_sensitivity(&self) -> Sensitivity;
    fn spend_erased(&self, output: &Value) -> Spend;
    async fn perform_erased(&self) -> Result<Value, EffectError>;
    async fn reconcile_erased(&self) -> Result<Reconciliation<Value>, EffectError>;
}

#[async_trait]
impl<E> AnyEffect for E
where
    E: Effect,
{
    fn descriptor(&self) -> EffectDescriptor {
        Effect::descriptor(self)
    }
    fn attach_erased(&mut self, provenance: &Provenance) {
        Effect::attach(self, provenance);
    }
    fn releaser(&self) -> Option<&crate::core::ReleasedBy> {
        Effect::releaser(self)
    }
    fn gen_ai_operation(&self) -> Option<&'static str> {
        Effect::gen_ai_operation(self)
    }
    fn mutates(&self) -> bool {
        Effect::mutates(self)
    }
    fn recovery(&self) -> Recovery {
        Effect::recovery(self)
    }
    fn retry(&self) -> RetryPolicy {
        Effect::retry(self)
    }
    fn retries_landed(&self) -> bool {
        Effect::retries_landed(self)
    }
    fn max_sensitivity(&self) -> Sensitivity {
        Effect::max_sensitivity(self)
    }
    fn sink_arguments(&self) -> Option<&Value> {
        Effect::sink_arguments(self)
    }
    fn rebind_erased(&mut self, arguments: Value) -> bool {
        Effect::rebind(self, arguments)
    }
    fn carried(&self) -> Option<crate::core::Tainted<Value>> {
        Effect::carried(self)
    }
    fn rebind_carried_erased(&mut self, carried: Value) -> bool {
        Effect::rebind_carried(self, carried)
    }
    fn outbound_bytes(&self) -> u64 {
        Effect::outbound_bytes(self)
    }
    fn credential_binding(&self) -> Option<CredentialBinding> {
        Effect::credential_binding(self)
    }
    fn protected_fields(&self) -> &[ProtectedField] {
        Effect::protected_fields(self)
    }
    fn delegation_depth(&self) -> Option<usize> {
        Effect::delegation_depth(self)
    }
    fn source(&self) -> SourceId {
        Effect::source(self)
    }
    fn trust(&self) -> Trust {
        Effect::trust(self)
    }
    fn output_sensitivity(&self) -> Sensitivity {
        Effect::output_sensitivity(self)
    }
    /// Round-trips the output to ask the typed effect what it cost.
    ///
    /// A type that cannot be deserialized from its own serialization is already
    /// broken for replay — `Effect::Output` requires the round-trip, and the
    /// journal reconstructs every output that way. Charging zero here is the
    /// same answer replay would reach, and the defect surfaces where it belongs.
    fn spend_erased(&self, output: &Value) -> Spend {
        serde_json::from_value::<E::Output>(output.clone())
            .map(|o| Effect::spend(self, &o))
            .unwrap_or_default()
    }
    fn gen_ai_request(&self) -> Option<GenAiRequest> {
        Effect::gen_ai_request(self)
    }
    /// Round-trips the output, for the reason
    /// [`spend_erased`](AnyEffect::spend_erased) does.
    fn gen_ai_response_erased(&self, output: &Value) -> Option<GenAiResponse> {
        serde_json::from_value::<E::Output>(output.clone())
            .ok()
            .and_then(|o| Effect::gen_ai_response(self, &o))
    }
    async fn perform_erased(&self) -> Result<Value, EffectError> {
        let out = Effect::perform(self).await?;
        serde_json::to_value(out).map_err(EffectError::OutputShape)
    }
    async fn reconcile_erased(&self) -> Result<Reconciliation<Value>, EffectError> {
        Ok(match Effect::reconcile(self).await? {
            Reconciliation::Landed(o) => {
                Reconciliation::Landed(serde_json::to_value(o).map_err(EffectError::OutputShape)?)
            }
            Reconciliation::DidNotHappen => Reconciliation::DidNotHappen,
            Reconciliation::Inconclusive => Reconciliation::Inconclusive,
        })
    }
}

/// So an erased effect dispatches exactly like a typed one, with no second
/// code path in the runtime that could drift from the first.
///
/// Written over `dyn AnyEffect + 'e` rather than the `'static` default: the
/// executor re-enters itself through a commission, so this impl has to hold for
/// whatever lifetime the surrounding future is inferred at, and pinning it to
/// `'static` makes that proof fail for every specific one.
#[async_trait]
impl Effect for Box<dyn AnyEffect + '_> {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        (**self).descriptor()
    }
    fn attach(&mut self, provenance: &Provenance) {
        (**self).attach_erased(provenance);
    }
    fn releaser(&self) -> Option<&crate::core::ReleasedBy> {
        (**self).releaser()
    }
    fn gen_ai_operation(&self) -> Option<&'static str> {
        (**self).gen_ai_operation()
    }
    fn gen_ai_request(&self) -> Option<GenAiRequest> {
        (**self).gen_ai_request()
    }
    fn gen_ai_response(&self, output: &Value) -> Option<GenAiResponse> {
        (**self).gen_ai_response_erased(output)
    }
    fn mutates(&self) -> bool {
        (**self).mutates()
    }
    fn recovery(&self) -> Recovery {
        (**self).recovery()
    }
    fn retry(&self) -> RetryPolicy {
        (**self).retry()
    }
    fn retries_landed(&self) -> bool {
        (**self).retries_landed()
    }
    fn max_sensitivity(&self) -> Sensitivity {
        (**self).max_sensitivity()
    }
    fn sink_arguments(&self) -> Option<&Value> {
        (**self).sink_arguments()
    }
    fn rebind(&mut self, arguments: Value) -> bool {
        (**self).rebind_erased(arguments)
    }
    fn carried(&self) -> Option<crate::core::Tainted<Value>> {
        (**self).carried()
    }
    fn rebind_carried(&mut self, carried: Value) -> bool {
        (**self).rebind_carried_erased(carried)
    }
    fn outbound_bytes(&self) -> u64 {
        (**self).outbound_bytes()
    }
    fn credential_binding(&self) -> Option<CredentialBinding> {
        (**self).credential_binding()
    }
    fn protected_fields(&self) -> &[ProtectedField] {
        (**self).protected_fields()
    }
    fn delegation_depth(&self) -> Option<usize> {
        (**self).delegation_depth()
    }
    fn source(&self) -> SourceId {
        (**self).source()
    }
    fn trust(&self) -> Trust {
        (**self).trust()
    }
    fn output_sensitivity(&self) -> Sensitivity {
        (**self).output_sensitivity()
    }
    fn spend(&self, output: &Value) -> Spend {
        (**self).spend_erased(output)
    }
    async fn perform(&self) -> Result<Value, EffectError> {
        (**self).perform_erased().await
    }
    async fn reconcile(&self) -> Result<Reconciliation<Value>, EffectError> {
        (**self).reconcile_erased().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn descriptors_with_reordered_args_are_equal_after_canonicalization() {
        let a = EffectDescriptor::new("tool.call", json!({"b": 2, "a": 1}));
        let b = EffectDescriptor::new("tool.call", json!({"a": 1, "b": 2}));
        assert_eq!(
            crate::core::canon::value_bytes(&a.args),
            crate::core::canon::value_bytes(&b.args),
            "argument order must not change an effect's identity"
        );
    }

    #[test]
    fn mutating_effects_default_to_operator_recovery() {
        struct Mutating;
        #[async_trait]
        impl Effect for Mutating {
            type Output = ();
            fn descriptor(&self) -> EffectDescriptor {
                EffectDescriptor::nullary("test.mutate")
            }
            async fn perform(&self) -> Result<(), EffectError> {
                Ok(())
            }
        }
        assert!(matches!(
            Effect::recovery(&Mutating),
            Recovery::RequiresOperator
        ));
    }

    #[test]
    fn read_only_effects_default_to_retry() {
        struct ReadOnly;
        #[async_trait]
        impl Effect for ReadOnly {
            type Output = ();
            fn descriptor(&self) -> EffectDescriptor {
                EffectDescriptor::nullary("test.read")
            }
            fn mutates(&self) -> bool {
                false
            }
            async fn perform(&self) -> Result<(), EffectError> {
                Ok(())
            }
        }
        assert!(matches!(Effect::recovery(&ReadOnly), Recovery::Retry));
    }
}

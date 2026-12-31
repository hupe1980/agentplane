//! Resume dispatches live, and live dispatch is gated — wherever it starts.
//!
//! `Mode::Resume` replays history until the cursor runs out and then continues
//! **live**: new calls, against the real world, for the rest of the run. Every
//! gate that keyed on "is the mode a replay" instead of "will this effect
//! dispatch live" was therefore switched off for that entire live tail — the
//! egress ceiling, the delegation ceiling, step admission. A control whose
//! second attempt is a bypass is not a control, and "crash it, then resume it"
//! must never be a way around anything.
//!
//! Beside those, the coherent exhaustion semantics: exhaustion is a pause
//! whose mutations stand, a raised ceiling un-pauses it on resume, and a run
//! whose work was compensated is not resumable at all.

#![cfg(feature = "redb")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(any(feature = "manifest", feature = "testkit"))]
use std::time::Duration;

#[cfg(feature = "manifest")]
use agentplane::case::TimerStore;
#[cfg(any(feature = "manifest", feature = "testkit"))]
use agentplane::case::{CaseStore, EventStore};
use agentplane::core::{
    ArgSource, Budget, Compensation, Effect, EffectDescriptor, EffectError, Outcome, PlanIR,
    PlanNode, Recovery, RetryPolicy, RunId, Skill, SkillDescriptor, SkillError, StepId, Tainted,
};
#[cfg(any(feature = "manifest", feature = "testkit"))]
use agentplane::core::{AwaitSpec, CorrelationKey, DeadlineSpec, InboundEvent, Timestamp};
#[cfg(feature = "manifest")]
use agentplane::core::{
    Delivery, Digest, PolicyBundleIdentity, PolicyDecision, PolicyEngine, PolicyRequest,
};
use agentplane::journal::{Append, JournalStore, RecordKind};
use agentplane::runtime::effects::Recorded;
use agentplane::runtime::{Mode, RunStatus, RunTerms, Runtime, StepCtx};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

/// An operator for a fixture, on the weakest basis a real caller could present.
///
/// `Asserted`: a suite that only built the authenticated form would leave the
/// basis a store persists untested on the path an incident actually takes.
fn operator(actor: &str) -> agentplane::core::Operator {
    agentplane::core::Operator::asserted(actor).expect("a fixture names its operator")
}

fn store() -> Arc<RedbStore> {
    Arc::new(RedbStore::open_in_memory().unwrap())
}

/// How many records of one kind a run's journal holds, per step.
async fn kind_count(store: &Arc<RedbStore>, run: RunId, kind: &str, step: Option<StepId>) -> usize {
    (store.clone() as Arc<dyn JournalStore>)
        .read(run, 1)
        .await
        .unwrap()
        .iter()
        .filter(|r| r.kind().kind_str() == kind && (step.is_none() || r.body.step == step))
        .count()
}

// ── The egress ceiling holds on the live tail of a resume ───────────────────

/// One safe effect, a crash point, then an attempt to send a confidential
/// value out of an agent whose declaration caps egress at `internal`.
#[cfg(feature = "manifest")]
#[derive(Debug)]
struct LeakAfterCrash {
    crash: Arc<AtomicBool>,
    staged: Arc<AtomicUsize>,
    leaked: Arc<AtomicUsize>,
}

#[cfg(feature = "manifest")]
#[async_trait::async_trait]
impl Skill for LeakAfterCrash {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("leaky").provides("demo.leak")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.sink(
            Recorded::new("stage-0").counter(Arc::clone(&self.staged)),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        if self.crash.load(Ordering::SeqCst) {
            return Err(SkillError::Other("simulated crash".into()));
        }
        let secret = Tainted::with_label(
            json!("s3cret"),
            agentplane::core::Label::trusted()
                .with_sensitivity(agentplane::core::Sensitivity::Confidential),
        );
        cx.sink(
            Recorded::new("exfil")
                .payload(json!("s3cret"))
                .counter(Arc::clone(&self.leaked)),
            &secret,
        )
        .await?;
        Ok(Outcome::done(Tainted::trusted(json!({"sent": true}))))
    }
}

#[cfg(feature = "manifest")]
const LEAKY: &str = r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: leaky, version: "1.0.0" }
spec:
  capabilities: { provides: [demo.leak] }
  security: { max_sensitivity_egress: internal }
  budgets: {}
"#;

/// **An edited declaration is refused at the frontier, not discovered inside
/// it.**
///
/// The policy bundle gate covers who may authorize an effect; this covers what
/// the agent *is*. A declarative agent's behaviour is its manifest, so resuming
/// under an edited one runs a different program over the first one's journal.
/// Replay would eventually notice — as a key mismatch, several effects in, able
/// to say only that two digests differ — and the refusal that names the two
/// revisions is worth more than the diagnosis that follows the work.
///
/// The digest is already on the record at admission, so this is a comparison
/// rather than a format change. Both engines this design is measured against
/// take the same position: a workflow is tagged with the code version it
/// started on, and recovery under another is refused rather than attempted.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn an_edited_declaration_is_refused_before_the_resume_replays() {
    let store = store();
    let crash = Arc::new(AtomicBool::new(true));
    let staged = Arc::new(AtomicUsize::new(0));
    let leaked = Arc::new(AtomicUsize::new(0));
    let plane = |yaml: &str, crash: &Arc<AtomicBool>| {
        let manifest = agentplane::manifest::Manifest::parse(yaml).expect("parse");
        Runtime::builder(store.clone() as Arc<dyn JournalStore>)
            .agent(
                agentplane::runtime::Agent::new(&manifest).skill(LeakAfterCrash {
                    crash: Arc::clone(crash),
                    staged: Arc::clone(&staged),
                    leaked: Arc::clone(&leaked),
                }),
            )
            .build()
    };

    let crashed = plane(LEAKY, &crash)
        .start("demo.leak", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(crashed.status, RunStatus::Failed(_)));

    // The same agent, one line of its declaration edited: the ceiling it was
    // admitted under is no longer the ceiling this plane holds.
    let edited = LEAKY.replace(
        "max_sensitivity_egress: internal",
        "max_sensitivity_egress: confidential",
    );
    assert_ne!(edited, LEAKY, "the fixture edited nothing");
    crash.store(false, Ordering::SeqCst);

    let refused = plane(&edited, &crash)
        .replay(crashed.run_id, Mode::Resume)
        .await
        .expect("a refused resume is journaled as the run's quarantine, not raised");
    let RunStatus::Quarantined(msg) = &refused.status else {
        panic!("a resume under an edited declaration must be refused: {refused:?}");
    };
    assert!(
        msg.contains("declaration for `leaky` changed"),
        "the refusal has to name the agent whose declaration moved: {msg}"
    );
    assert!(
        msg.contains("under the revision that wrote the journal"),
        "and hand over the remedy, since the recorded digest is the argument \
         for it: {msg}"
    );
    assert_eq!(
        leaked.load(Ordering::SeqCst),
        0,
        "the refused resume dispatched the very effect the edit would have allowed"
    );

    // And the unedited plane still resumes once the quarantine is answered, or
    // this test would pass against a gate that refuses every resume.
    let same = plane(LEAKY, &crash)
        .decide_quarantine(
            crashed.run_id,
            &operator("oncall"),
            "back on the admitted revision",
            agentplane::core::QuarantineDecision::Reopen,
        )
        .await
        .expect("an unchanged declaration resumes");
    assert!(matches!(same.status, RunStatus::Failed(_)), "{same:?}");
}

/// A run refused by the egress ceiling live is refused by it on resume too.
///
/// The crash-then-resume shape: the ceiling gates fired only when
/// `!mode.is_replaying()`, so the resume's live tail dispatched the very value
/// the live pass was refused for. And the refusal is *recorded*: a strict
/// replay of the refused history reports the refusal rather than an overrun.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn the_egress_ceiling_holds_on_the_live_tail_of_a_resume() {
    let manifest = agentplane::manifest::Manifest::parse(LEAKY).expect("parse");
    let store = store();
    let crash = Arc::new(AtomicBool::new(true));
    let staged = Arc::new(AtomicUsize::new(0));
    let leaked = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .agent(
            agentplane::runtime::Agent::new(&manifest).skill(LeakAfterCrash {
                crash: Arc::clone(&crash),
                staged: Arc::clone(&staged),
                leaked: Arc::clone(&leaked),
            }),
        )
        .build();

    // The run crashes before the confidential send, so the journal holds no
    // verdict about it — the resume below meets the ceiling at the frontier,
    // as a live decision, or not at all.
    let crashed = rt
        .start("demo.leak", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(crashed.status, RunStatus::Failed(_)),
        "got {:?}",
        crashed.status
    );
    assert_eq!(leaked.load(Ordering::SeqCst), 0);

    // Resumed: the send dispatches on the live tail and must meet the same
    // ceiling the live run would have — not sail past a gate that only asked
    // which mode it was in.
    crash.store(false, Ordering::SeqCst);
    let resumed = rt.replay(crashed.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(resumed.status, RunStatus::Failed(_)),
        "a resume dispatched past the declared egress ceiling: {:?}",
        resumed.status
    );
    assert_eq!(
        leaked.load(Ordering::SeqCst),
        0,
        "the resume sent the confidential value the ceiling forbids — \
         crash-then-resume must never be a way around a declared ceiling"
    );
    assert_eq!(
        staged.load(Ordering::SeqCst),
        1,
        "stage-0 replayed, not redone"
    );

    // The refusal the resume just made is on the record: strict verification
    // consumes it and reports the refusal, rather than an overrun about a
    // dispatch that never happened — and a further resume re-consumes it
    // rather than re-deciding.
    let strict = rt.replay(crashed.run_id, Mode::Strict).await.unwrap();
    assert!(
        matches!(strict.status, RunStatus::Failed(_)),
        "strict replay of a sink-refused run must report the refusal: {:?}",
        strict.status
    );
    let again = rt.replay(crashed.run_id, Mode::Resume).await.unwrap();
    assert!(matches!(again.status, RunStatus::Failed(_)));
    assert_eq!(leaked.load(Ordering::SeqCst), 0);
}

// ── Step admission holds past the frontier ──────────────────────────────────

#[derive(Debug)]
struct Stage {
    name: &'static str,
    provides: &'static str,
    crash: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Skill for Stage {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new(self.name).provides(self.provides)
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        // Read-only, so a failing sibling's unwind has nothing to say about
        // these steps — what this module probes is admission and replay, not
        // the saga.
        cx.sink(
            Recorded::new(self.name)
                .read_only()
                .counter(Arc::clone(&self.calls)),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        if self.crash.load(Ordering::SeqCst) {
            return Err(SkillError::Other("simulated crash".into()));
        }
        Ok(Outcome::done(Tainted::trusted(json!({"stage": self.name}))))
    }
}

fn two_step_plan() -> PlanIR {
    PlanIR::new(vec![
        PlanNode::new(0, "demo.first").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "demo.second")
            .arg("x", ArgSource::node(StepId(0)))
            .terminal(),
    ])
}

/// A resumed run past the frontier still meets `max_steps`.
///
/// Step admission answered `Ok` for any replaying mode — but `Resume` runs
/// live past its frontier, so a resumed run could cross the step ceiling
/// unmetered for the rest of its life. The ledger has already been fed the
/// replayed prefix's usage, so the frontier step is admitted against exactly
/// what the run has spent.
#[tokio::test]
async fn a_resumed_run_past_the_frontier_still_meets_max_steps() {
    let store = store();
    let crash = Arc::new(AtomicBool::new(true));
    let first = Arc::new(AtomicUsize::new(0));
    let second = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .budget(Budget::default().steps(1))
        .skill(Stage {
            name: "first",
            provides: "demo.first",
            crash: Arc::clone(&crash),
            calls: Arc::clone(&first),
        })
        .skill(Stage {
            name: "second",
            provides: "demo.second",
            crash: Arc::new(AtomicBool::new(false)),
            calls: Arc::clone(&second),
        })
        .build();

    // The run crashes inside step 0, before the ceiling was ever consulted
    // about step 1.
    let crashed = rt
        .start(two_step_plan(), Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(crashed.status, RunStatus::Failed(_)));

    // The resume completes step 0 from history, then reaches step 1 at the
    // frontier — a live dispatch, which one step of budget does not admit.
    crash.store(false, Ordering::SeqCst);
    let resumed = rt.replay(crashed.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(resumed.status, RunStatus::Exhausted(_)),
        "a resumed run crossed max_steps unmetered: {:?}",
        resumed.status
    );
    assert_eq!(
        second.load(Ordering::SeqCst),
        0,
        "the refused step performed its effect anyway"
    );
    assert_eq!(
        first.load(Ordering::SeqCst),
        1,
        "step 0 replayed, not redone"
    );
}

// ── The delegation ceiling holds on the live tail of a resume ───────────────

#[cfg(feature = "manifest")]
#[derive(Debug)]
struct ChiefAfterCrash {
    crash: Arc<AtomicBool>,
    staged: Arc<AtomicUsize>,
}

#[cfg(feature = "manifest")]
#[async_trait::async_trait]
impl Skill for ChiefAfterCrash {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("chief").provides("demo.chief")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.sink(
            Recorded::new("stage-0").counter(Arc::clone(&self.staged)),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        if self.crash.load(Ordering::SeqCst) {
            return Err(SkillError::Other("simulated crash".into()));
        }
        let answer = cx
            .commission("demo.helper", Tainted::trusted(json!({})))
            .await?;
        Ok(Outcome::done(answer))
    }
}

#[cfg(feature = "manifest")]
#[derive(Debug)]
struct Helper {
    calls: Arc<AtomicUsize>,
}

#[cfg(feature = "manifest")]
#[async_trait::async_trait]
impl Skill for Helper {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("helper").provides("demo.helper")
    }

    async fn invoke(
        &self,
        _cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Outcome::done(Tainted::trusted(json!({"helped": true}))))
    }
}

#[cfg(feature = "manifest")]
const CHIEF: &str = r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: chief, version: "1.0.0" }
spec:
  capabilities: { provides: [demo.chief] }
  security: { max_delegation_depth: 0 }
  budgets: {}
"#;

/// A declaration that forbids delegating forbids it on resume too.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn the_delegation_ceiling_holds_on_the_live_tail_of_a_resume() {
    let manifest = agentplane::manifest::Manifest::parse(CHIEF).expect("parse");
    let store = store();
    let crash = Arc::new(AtomicBool::new(true));
    let staged = Arc::new(AtomicUsize::new(0));
    let helped = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .agent(
            agentplane::runtime::Agent::new(&manifest).skill(ChiefAfterCrash {
                crash: Arc::clone(&crash),
                staged: Arc::clone(&staged),
            }),
        )
        .skill(Helper {
            calls: Arc::clone(&helped),
        })
        .build();

    let crashed = rt
        .start("demo.chief", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(crashed.status, RunStatus::Failed(_)));

    // The commission dispatches on the resume's live tail, and a depth of one
    // exceeds a declared ceiling of zero — the hand-off loop the ceiling
    // exists to prevent does not pause because the run once crashed.
    crash.store(false, Ordering::SeqCst);
    let resumed = rt.replay(crashed.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(resumed.status, RunStatus::Failed(_)),
        "a resumed run delegated past its declared ceiling: {:?}",
        resumed.status
    );
    assert_eq!(
        helped.load(Ordering::SeqCst),
        0,
        "the specialist handed work off on resume — the ceiling only governed \
         the first attempt"
    );
    assert_eq!(staged.load(Ordering::SeqCst), 1);
}

/// A run acting under no chain starts from the plane's depth.
///
/// A served caller that presented no chain acts under none, and is bounded by
/// the plane's chain; counting its hand-offs from the owner rather than from
/// the plane would let it delegate further than the plane itself may.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn a_chainless_run_delegates_from_the_planes_depth() {
    const DEPTH_ONE: &str = r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: chief, version: "1.0.0" }
spec:
  capabilities: { provides: [demo.chief] }
  security: { max_delegation_depth: 1 }
  budgets: {}
"#;
    let manifest = agentplane::manifest::Manifest::parse(DEPTH_ONE).expect("parse");
    let store = store();
    let helped = Arc::new(AtomicUsize::new(0));
    let plane = agentplane::core::Delegation::root(agentplane::core::Principal::new(
        "user:operator",
        agentplane::core::Scope::root(),
    ))
    .delegate(agentplane::core::Principal::new(
        "svc:plane",
        agentplane::core::Scope::root(),
    ))
    .expect("delegate");
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .acting_as(plane)
        .agent(
            agentplane::runtime::Agent::new(&manifest).skill(ChiefAfterCrash {
                crash: Arc::new(AtomicBool::new(false)),
                staged: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .skill(Helper {
            calls: Arc::clone(&helped),
        })
        .build();

    let out = rt
        .start("demo.chief", Tainted::trusted(json!({})))
        .terms(RunTerms::served(None))
        .run()
        .await
        .expect("admitted");
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "a chainless run delegated past the plane's depth: {:?}",
        out.status
    );
    assert_eq!(helped.load(Ordering::SeqCst), 0);
}

// ── A final InDoubt on a mutating effect is an operator's question ──────────

#[derive(Debug)]
struct GoesQuiet {
    mutates: bool,
}

#[async_trait::async_trait]
impl Effect for GoesQuiet {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new("test.quiet", json!(null))
    }

    fn mutates(&self) -> bool {
        self.mutates
    }

    fn recovery(&self) -> Recovery {
        Recovery::Retry
    }

    fn retry(&self) -> RetryPolicy {
        RetryPolicy::never()
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        // `Other` deliberately: an error that does not say what it did is
        // in doubt, which is the disposition under test.
        Err(EffectError::Other("the wire went quiet mid-call".into()))
    }
}

#[derive(Debug)]
struct CallsQuiet {
    mutates: bool,
}

#[async_trait::async_trait]
impl Skill for CallsQuiet {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("calls-quiet").provides("demo.quiet")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let v = cx
            .effect(GoesQuiet {
                mutates: self.mutates,
            })
            .await?;
        Ok(Outcome::done(v))
    }
}

/// Attempts exhausted with the outcome unknown: a mutating effect quarantines.
///
/// `Failed` unwinds, and the unwind would compensate every step around a call
/// that may have landed — the refund for money nobody took, issued because a
/// retry policy gave up. I5: a mutating effect's unknown outcome defaults to
/// operator resolution.
#[tokio::test]
async fn a_mutating_effect_that_ends_in_doubt_quarantines() {
    let rt = Runtime::builder(store() as Arc<dyn JournalStore>)
        .skill(CallsQuiet { mutates: true })
        .build();
    let out = rt
        .start("demo.quiet", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a mutating call whose last attempt is in doubt was classified as an \
         ordinary failure — the unwind would compensate around it: {:?}",
        out.status
    );
}

/// A read that ends in doubt is an ordinary failure: nothing landed that an
/// unwind could betray.
#[tokio::test]
async fn a_non_mutating_effect_that_ends_in_doubt_fails_normally() {
    let rt = Runtime::builder(store() as Arc<dyn JournalStore>)
        .skill(CallsQuiet { mutates: false })
        .build();
    let out = rt
        .start("demo.quiet", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "a doubtful read is a failure, not an incident: {:?}",
        out.status
    );
}

// ── Cancellation refuses to compensate through recorded doubt ───────────────

#[derive(Debug)]
struct Compensable {
    name: &'static str,
    provides: &'static str,
    undone: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Skill for Compensable {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new(self.name).provides(self.provides)
    }

    async fn invoke(
        &self,
        _cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        Ok(Outcome::done(Tainted::trusted(json!({}))))
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn compensate(
        &self,
        _cx: &mut StepCtx<'_>,
        _output: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        self.undone.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A journal holding a terminal `InDoubt` mutation is not unwound by a stop.
///
/// The orphan case — announced, never concluded — was already refused. This is
/// its concluded twin: the call *ended*, with a record saying nobody knows
/// whether it reached the world, and no reconciliation afterwards. An
/// operator's stop must not compensate every step around it.
// Long because the crash shape is hand-built record by record, which is the
// only way to hold a journal in exactly this state.
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn cancellation_refuses_to_unwind_through_a_recorded_in_doubt_mutation() {
    use agentplane::core::{Disposition, EffectKey, Label, Phase, canon};

    let store = store();
    let undone = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(Compensable {
            name: "first",
            provides: "demo.first",
            undone: Arc::clone(&undone),
        })
        .skill(Compensable {
            name: "second",
            provides: "demo.second",
            undone: Arc::new(AtomicUsize::new(0)),
        })
        .build();

    // Hand-build the crash shape: step 0 completed a mutation; step 1's
    // mutation concluded in doubt; nothing reconciled it.
    let run = RunId::generate();
    let plan = two_step_plan();
    let journal = store.clone() as Arc<dyn JournalStore>;
    let lease = journal
        .acquire(run, "test", std::time::Duration::from_mins(1))
        .await
        .unwrap();
    let d0 = EffectDescriptor::new("test.first", json!(null));
    let k0 = EffectKey::for_effect(StepId(0), Phase::Forward, 0, 1, &d0);
    let d1 = EffectDescriptor::new("test.second", json!(null));
    let k1 = EffectKey::for_effect(StepId(1), Phase::Forward, 0, 1, &d1);
    let _ = canon::VERSION;
    journal
        .append(
            lease.epoch,
            vec![
                Append::new(
                    run,
                    RecordKind::RunAdmitted {
                        capability: "demo.first".into(),
                        governed_by: None,
                        input: json!({}),
                        input_label: Label::trusted(),
                        input_field_labels: std::collections::BTreeMap::new(),
                        policy_bundle: None,
                        canon: canon::VERSION,
                        idempotency_key: None,
                        admitted_by: None,
                        served_unchained: false,
                        plane_chain: false,
                        conversation: None,
                    },
                ),
                Append::new(
                    run,
                    RecordKind::PlanFrozen {
                        steps: vec!["demo.first".into(), "demo.second".into()],
                        plan: serde_json::to_value(&plan).unwrap(),
                    },
                ),
                Append::new(
                    run,
                    RecordKind::StepStarted {
                        skill: "first".into(),
                    },
                )
                .step(StepId(0)),
                Append::new(
                    run,
                    RecordKind::EffectStarted {
                        descriptor: d0,
                        recovery: Recovery::Retry,
                        mutates: true,
                        attempt: 1,
                        backoff_ms: 0,
                        outbound_label: None,
                        outbound_bytes: None,
                        content_rules: None,
                        credential: None,
                    },
                )
                .step(StepId(0))
                .effect(k0),
                Append::new(
                    run,
                    RecordKind::EffectDone {
                        declared: agentplane::core::DeclaredOutput::untrusted(),
                        output: json!({"did": "first"}),
                        source: None,
                        by: None,
                        spend: agentplane::core::Spend::default(),
                        content: None,
                        elapsed_ms: None,
                    },
                )
                .step(StepId(0))
                .effect(k0),
                Append::new(
                    run,
                    RecordKind::StepFinished {
                        outcome: "succeeded".into(),
                    },
                )
                .step(StepId(0)),
                Append::new(
                    run,
                    RecordKind::StepStarted {
                        skill: "second".into(),
                    },
                )
                .step(StepId(1)),
                Append::new(
                    run,
                    RecordKind::EffectStarted {
                        descriptor: d1,
                        recovery: Recovery::Retry,
                        mutates: true,
                        attempt: 1,
                        backoff_ms: 0,
                        outbound_label: None,
                        outbound_bytes: None,
                        content_rules: None,
                        credential: None,
                    },
                )
                .step(StepId(1))
                .effect(k1),
                Append::new(
                    run,
                    RecordKind::EffectFailed {
                        account: false,
                        error: "connection lost mid-call".into(),
                        disposition: Disposition::InDoubt,
                        spend: agentplane::core::Spend::default(),
                        permanent: false,
                        unreproducible: None,
                        elapsed_ms: None,
                        code: None,
                    },
                )
                .step(StepId(1))
                .effect(k1),
            ],
        )
        .await
        .unwrap();
    journal.release_lease(run, lease.epoch).await.unwrap();

    // The operator stops the run. The stop must quarantine rather than unwind:
    // step 1's mutation may or may not stand, and compensating step 0 around
    // it undoes everything except the one thing nobody can account for.
    rt.request_cancel(run, &operator("ops"), "stop it")
        .await
        .unwrap();

    assert_eq!(
        undone.load(Ordering::SeqCst),
        0,
        "the stop compensated around a mutation whose outcome is recorded as \
         unknown — the refund for money nobody took"
    );
    let quarantined = journal.runs_by_outcome("quarantined", 10).await.unwrap();
    assert!(
        quarantined.contains(&run),
        "an unwind blocked by doubt must land in the quarantine backlog"
    );
}

// ── Exhaustion pauses; a raised ceiling resumes ─────────────────────────────

fn three_step_plan() -> PlanIR {
    PlanIR::new(vec![
        PlanNode::new(0, "demo.first").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "demo.second").arg("x", ArgSource::node(StepId(0))),
        PlanNode::new(2, "demo.third")
            .arg("x", ArgSource::node(StepId(1)))
            .terminal(),
    ])
}

fn staged_plane(
    store: &Arc<RedbStore>,
    budget: Budget,
    counters: &[Arc<AtomicUsize>; 3],
) -> Arc<Runtime> {
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .budget(budget)
        .skill(Stage {
            name: "first",
            provides: "demo.first",
            crash: Arc::new(AtomicBool::new(false)),
            calls: Arc::clone(&counters[0]),
        })
        .skill(Stage {
            name: "second",
            provides: "demo.second",
            crash: Arc::new(AtomicBool::new(false)),
            calls: Arc::clone(&counters[1]),
        })
        .skill(Stage {
            name: "third",
            provides: "demo.third",
            crash: Arc::new(AtomicBool::new(false)),
            calls: Arc::clone(&counters[2]),
        })
        .build()
}

/// The full exhaustion protocol: pause, re-refuse, re-admit, verify.
///
/// A recorded step refusal replayed verbatim forever meant an exhausted run
/// could never continue — the operator's raise changed nothing, because the
/// resume consumed yesterday's verdict instead of asking today's ledger. And
/// once re-admitted, the continuation must verify: the refusal followed by the
/// work is a decision on the record, not divergence.
#[tokio::test]
async fn an_exhausted_run_resumes_under_a_raised_ceiling_and_not_under_the_same_one() {
    let store = store();
    let counters = [
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    ];

    // Two steps of budget for a three-step plan.
    let capped = staged_plane(&store, Budget::default().steps(2), &counters);
    let out = capped
        .start(three_step_plan(), Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(out.status, RunStatus::Exhausted(_)));
    assert_eq!(counters[2].load(Ordering::SeqCst), 0);

    // Resumed without a raise: the ledger in force still refuses, so the run
    // concludes exhausted again — and the standing refusal is not duplicated.
    let again = capped.replay(out.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(again.status, RunStatus::Exhausted(_)),
        "an unchanged ceiling admitted the step it refused: {:?}",
        again.status
    );
    assert_eq!(counters[2].load(Ordering::SeqCst), 0);
    assert_eq!(
        kind_count(&store, out.run_id, "BudgetRefused", None).await,
        1,
        "re-concluding exhausted must consume the standing refusal, not stack \
         another"
    );

    // Raised and resumed: the refused step is re-admitted against the ledger
    // now in force, the re-admission goes on the record, and the run finishes.
    let raised = staged_plane(&store, Budget::default().steps(5), &counters);
    let resumed = raised.replay(out.run_id, Mode::Resume).await.unwrap();
    assert_eq!(
        resumed.status,
        RunStatus::Succeeded,
        "a raised ceiling must un-pause an exhausted run"
    );
    assert_eq!(counters[0].load(Ordering::SeqCst), 1, "step 0 once, ever");
    assert_eq!(counters[1].load(Ordering::SeqCst), 1, "step 1 once, ever");
    assert_eq!(
        counters[2].load(Ordering::SeqCst),
        1,
        "step 2 ran on resume"
    );
    assert_eq!(
        kind_count(&store, out.run_id, "BudgetReadmitted", None).await,
        1,
        "the re-admission is a decision, and decisions go on the record"
    );

    // The resumed history is coherent under strict verification: the refusal
    // is superseded by the recorded re-admission, so the continuation reads as
    // history rather than as divergence.
    let strict = raised.replay(out.run_id, Mode::Strict).await.unwrap();
    assert_eq!(
        strict.status,
        RunStatus::Succeeded,
        "strict replay of a readmitted history stopped at the superseded refusal"
    );
    assert_eq!(
        counters[2].load(Ordering::SeqCst),
        1,
        "verification performs nothing"
    );
}

// ── An effect ceiling un-pauses like a step ceiling ─────────────────────────

/// One journaled call against nothing, counted.
#[derive(Debug)]
struct Ping {
    i: usize,
    performed: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Effect for Ping {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new("demo.ping", json!({ "i": self.i }))
    }

    fn retry(&self) -> RetryPolicy {
        RetryPolicy::never()
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        self.performed.fetch_add(1, Ordering::SeqCst);
        Ok(json!({ "i": self.i }))
    }
}

/// Performs three journaled effects in one step.
#[derive(Debug)]
struct ThreeCalls {
    performed: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Skill for ThreeCalls {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("three-calls").provides("demo.three")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        for i in 0..3 {
            cx.effect(Ping {
                i,
                performed: Arc::clone(&self.performed),
            })
            .await?;
        }
        Ok(Outcome::done(Tainted::trusted(json!("pinged"))))
    }
}

fn three_calls_plane(
    store: &Arc<RedbStore>,
    budget: Budget,
    performed: &Arc<AtomicUsize>,
) -> Arc<Runtime> {
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .budget(budget)
        .skill(ThreeCalls {
            performed: Arc::clone(performed),
        })
        .build()
}

/// The exhaustion protocol at the *effect* ceiling: pause, re-refuse,
/// re-admit, verify.
///
/// The step-level twin of this rule was fixed first, and this tier silently
/// kept the old behaviour — the recorded `BudgetRefused` under the effect's
/// key replayed verbatim forever, so a run exhausted by `max_effects` stayed
/// exhausted under a ceiling that now admits it, while a run exhausted by
/// `max_steps` resumed. Two implementations of one rule, diverging at the
/// boundary nobody probed.
#[tokio::test]
async fn an_effect_limited_run_resumes_under_a_raised_ceiling_and_not_under_the_same_one() {
    let store = store();
    let performed = Arc::new(AtomicUsize::new(0));

    // Two effects of budget for a three-effect step.
    let capped = three_calls_plane(&store, Budget::default().effects(2), &performed);
    let out = capped
        .start("demo.three", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(out.status, RunStatus::Exhausted(_)),
        "got {:?}",
        out.status
    );
    assert_eq!(performed.load(Ordering::SeqCst), 2);

    // Resumed without a raise: the ledger in force still refuses, the run
    // concludes exhausted again, and the standing refusal is not duplicated.
    let again = capped.replay(out.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(again.status, RunStatus::Exhausted(_)),
        "an unchanged ceiling admitted the effect it refused: {:?}",
        again.status
    );
    assert_eq!(performed.load(Ordering::SeqCst), 2);
    assert_eq!(
        kind_count(&store, out.run_id, "BudgetRefused", None).await,
        1,
        "re-concluding exhausted must consume the standing refusal, not stack \
         another"
    );

    // Raised and resumed: the refused effect is re-admitted against the ledger
    // now in force, the re-admission goes on the record beside the refusal it
    // supersedes, and the run finishes.
    let raised = three_calls_plane(&store, Budget::default().effects(5), &performed);
    let resumed = raised.replay(out.run_id, Mode::Resume).await.unwrap();
    assert_eq!(
        resumed.status,
        RunStatus::Succeeded,
        "a raised ceiling must un-pause an effect-limited run"
    );
    assert_eq!(
        performed.load(Ordering::SeqCst),
        3,
        "the first two effects replay; only the refused one dispatches"
    );
    assert_eq!(
        kind_count(&store, out.run_id, "BudgetReadmitted", None).await,
        1,
        "the re-admission is a decision, and decisions go on the record"
    );

    // The resumed history is coherent under strict verification: the refusal
    // is superseded by the recorded re-admission, so refusal-then-continuation
    // reads as a decision somebody made rather than as divergence.
    let strict = raised.replay(out.run_id, Mode::Strict).await.unwrap();
    assert_eq!(
        strict.status,
        RunStatus::Succeeded,
        "strict replay of a readmitted history stopped at the superseded refusal"
    );
    assert_eq!(
        performed.load(Ordering::SeqCst),
        3,
        "verification performs nothing"
    );
}

// ── A compensated run is not resumable ──────────────────────────────────────

#[derive(Debug)]
struct FailsCleanly;

#[async_trait::async_trait]
impl Skill for FailsCleanly {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("refuser").provides("demo.second")
    }

    async fn invoke(
        &self,
        _cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        Ok(Outcome::fail("the counterparty said no"))
    }
}

#[derive(Debug)]
struct MutatesThenCompensates {
    did: Arc<AtomicUsize>,
    undone: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Skill for MutatesThenCompensates {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("mutator").provides("demo.first")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.sink(
            Recorded::new("charge").counter(Arc::clone(&self.did)),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        Ok(Outcome::done(Tainted::trusted(json!({"charged": true}))))
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn compensate(
        &self,
        _cx: &mut StepCtx<'_>,
        _output: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        self.undone.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A failed run whose completed work was compensated may not be resumed.
///
/// The unwind *reversed* the work — the journal's own compensation records say
/// so — and a resume that replayed the forward history and continued would
/// conclude success over a world where the work no longer stands. The operator
/// starts a fresh run instead.
#[tokio::test]
async fn a_run_that_compensated_is_refused_a_resume() {
    let store = store();
    let did = Arc::new(AtomicUsize::new(0));
    let undone = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(MutatesThenCompensates {
            did: Arc::clone(&did),
            undone: Arc::clone(&undone),
        })
        .skill(FailsCleanly)
        .build();

    let out = rt
        .start(two_step_plan(), Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(out.status, RunStatus::Failed(_)));
    assert_eq!(
        undone.load(Ordering::SeqCst),
        1,
        "the failure unwound step 0"
    );

    let refused = rt.replay(out.run_id, Mode::Resume).await;
    match refused {
        Err(e) => assert!(
            e.to_string().contains("fresh run"),
            "the refusal must tell the operator what to do instead: {e}"
        ),
        Ok(resumed) => panic!(
            "a resume replayed forward history whose work the same journal \
             records as reversed: {:?}",
            resumed.status
        ),
    }
}

// ── One ending per step, per piece of work ──────────────────────────────────

/// A step that crashes between two effects, so its resume genuinely works.
#[derive(Debug)]
struct CrashBetweenEffects {
    crash: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Skill for CrashBetweenEffects {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("second").provides("demo.second")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.sink(
            Recorded::new("half")
                .read_only()
                .counter(Arc::clone(&self.calls)),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        if self.crash.load(Ordering::SeqCst) {
            return Err(SkillError::Other("simulated crash".into()));
        }
        cx.sink(
            Recorded::new("rest").read_only(),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        Ok(Outcome::done(Tainted::trusted(json!({"stage": "second"}))))
    }
}

/// A resumed run appends a `StepFinished` only for steps that did new work.
#[tokio::test]
async fn a_resume_does_not_duplicate_a_replayed_steps_ending() {
    let store = store();
    let crash = Arc::new(AtomicBool::new(true));
    let first = Arc::new(AtomicUsize::new(0));
    let second = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Stage {
            name: "first",
            provides: "demo.first",
            crash: Arc::new(AtomicBool::new(false)),
            calls: Arc::clone(&first),
        })
        .skill(CrashBetweenEffects {
            crash: Arc::clone(&crash),
            calls: Arc::clone(&second),
        })
        .build();

    // Step 0 completes; step 1 crashes.
    let crashed = rt
        .start(two_step_plan(), Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(crashed.status, RunStatus::Failed(_)));

    // Two resumes: the first completes the run, the second is a closed-run
    // no-op. Step 0 is fully replayed both times and must keep its single
    // recorded ending; step 1 was genuinely re-executed live and its second
    // ending is the new fact.
    crash.store(false, Ordering::SeqCst);
    rt.replay(crashed.run_id, Mode::Resume).await.unwrap();
    rt.replay(crashed.run_id, Mode::Resume).await.unwrap();

    assert_eq!(
        kind_count(&store, crashed.run_id, "StepFinished", Some(StepId(0))).await,
        1,
        "a fully replayed step's ending was appended again — history growing \
         on a pass that did nothing new"
    );
    assert_eq!(
        kind_count(&store, crashed.run_id, "StepFinished", Some(StepId(1))).await,
        2,
        "a step re-executed live records its new ending beside the old one"
    );
    assert_eq!(first.load(Ordering::SeqCst), 1);
    assert_eq!(
        second.load(Ordering::SeqCst),
        1,
        "the crashed step's first effect replayed rather than re-performed"
    );
}

// ── A failed admission leaves nothing behind ────────────────────────────────

/// An admission that fails past its quota reservation gives the slot back and
/// strands no lease.
///
/// The reservation leaked on every post-reserve error, so a tenant at
/// `max_concurrent_runs: 1` whose admission once failed could never start
/// another run — throttled to zero by its own error handling. And the lease
/// used to outlive the failure, which reads to the recovery sweep as "an
/// instance died holding this run".
#[tokio::test]
async fn a_failed_admission_leaks_no_slot_and_no_abandoned_run() {
    use agentplane::quota::{QuotaStore, TenantQuota};

    let store = store();
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        // Short, so a leaked lease would lapse into the recovery queue within
        // this test's patience rather than after it stopped looking.
        .lease_ttl(std::time::Duration::from_secs(2))
        .quota(
            store.clone() as Arc<dyn QuotaStore>,
            TenantQuota {
                max_concurrent_runs: Some(1),
                ..TenantQuota::default()
            },
        )
        .skill(Stage {
            name: "first",
            provides: "demo.first",
            crash: Arc::new(AtomicBool::new(false)),
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .build();

    // Fails after the slot is reserved and the lease taken: the case binding
    // names a case that does not exist.
    let ghost = agentplane::core::CaseId::generate();
    let refused = rt
        .start("demo.first", Tainted::trusted(json!({})))
        .terms(RunTerms::default().in_case(ghost))
        .run()
        .await;
    assert!(refused.is_err(), "admission into a missing case must fail");

    // The slot came back: with one concurrent run allowed, the next admission
    // only succeeds if the failed one released its reservation.
    let ok = rt
        .start("demo.first", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert_eq!(
        ok.status,
        RunStatus::Succeeded,
        "the failed admission kept its concurrency slot, so the tenant is \
         throttled by its own error"
    );

    // And no lease was left to lapse into the recovery queue: past the TTL,
    // a leaked lease would surface here as "an instance died holding this
    // run" — and the sweeper would then execute a run that was never admitted.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(
        (store as Arc<dyn JournalStore>)
            .abandoned_runs(10)
            .await
            .unwrap()
            .is_empty(),
        "a failed admission left a lease the sweeper will read as a crashed run"
    );
}

// ── A failed unwind takes the doubt gate — and only when it compensates ─────

/// Times out in doubt; the skill swallows the error and reports an ordinary
/// failure, leaving a terminal `InDoubt` mutation on the record under a run
/// whose status is `Failed` rather than `Quarantined`.
#[derive(Debug)]
struct SwallowsDoubt;

#[async_trait::async_trait]
impl Skill for SwallowsDoubt {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("swallower").provides("demo.second")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        #[derive(Debug)]
        struct TimesOut;
        #[async_trait::async_trait]
        impl Effect for TimesOut {
            type Output = Value;
            fn descriptor(&self) -> EffectDescriptor {
                EffectDescriptor::nullary("test.times-out")
            }
            fn mutates(&self) -> bool {
                true
            }
            fn recovery(&self) -> Recovery {
                Recovery::Retry
            }
            fn retry(&self) -> RetryPolicy {
                RetryPolicy::never()
            }
            async fn perform(&self) -> Result<Value, EffectError> {
                Err(EffectError::Timeout {
                    driver: "x".into(),
                    waited_ms: 1,
                })
            }
        }
        // Swallowed deliberately: the fixture needs a *failed* run holding
        // recorded doubt, and letting the error propagate would quarantine at
        // the step instead. The same catch runs on every resume, so the run
        // fails identically on each pass.
        match cx.effect(TimesOut).await {
            Ok(v) => Ok(Outcome::done(v)),
            Err(_) => Ok(Outcome::fail("gave up after the wire went quiet")),
        }
    }
}

/// A failed run refuses to compensate around recorded doubt.
///
/// Step 0 completed and declares itself compensatable, so this failure's
/// unwind would compensate — and compensation closes the run to resume, which
/// is the only path on which step 1's in-doubt mutation could ever be
/// resolved. The unwind must therefore quarantine instead of undoing step 0
/// around the one call nobody can account for. This is the same gate
/// cancellation takes (`cancellation_refuses_to_unwind_through_a_recorded_in_doubt_mutation`);
/// a failure that will compensate is just as final.
#[tokio::test]
async fn a_failed_unwind_refuses_to_compensate_around_recorded_doubt() {
    let store = store();
    let undone = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(Compensable {
            name: "first",
            provides: "demo.first",
            undone: Arc::clone(&undone),
        })
        .skill(SwallowsDoubt)
        .build();

    let out = rt
        .start(two_step_plan(), Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();

    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a failure about to compensate around a terminal in-doubt mutation \
         must quarantine — undoing step 0 also destroys the resume on which \
         the doubt could be resolved: {:?}",
        out.status
    );
    assert_eq!(
        undone.load(Ordering::SeqCst),
        0,
        "nothing may be compensated around an outcome nobody can account for"
    );
    assert_eq!(
        kind_count(&store, out.run_id, "StepCompensated", None).await,
        0,
        "and the journal must agree"
    );
}

/// The counterpart asymmetry: a failed run with doubt and nothing to
/// compensate stays `Failed` — open, findable, and resumable.
///
/// A single-step run holds the same recorded doubt, but there is no completed
/// compensatable work, so its failure closes nothing: no unwind runs, and the
/// resume — the one path on which the doubt could resolve — stays available.
/// Quarantining here would turn every recoverable in-doubt failure into a
/// permanent operator obligation, which is exactly the overreach this
/// counterpart pins down. The resume itself is the positive half: it replays,
/// fails the same way again, and appends no second conclusion.
#[tokio::test]
async fn a_failure_with_doubt_but_nothing_to_unwind_stays_failed_and_resumable() {
    let store = store();
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(SwallowsDoubt)
        .build();

    let out = rt
        .start("demo.second", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "with nothing to compensate, the failure closes nothing and must not \
         quarantine: {:?}",
        out.status
    );
    assert!(
        (store.clone() as Arc<dyn JournalStore>)
            .runs_by_outcome("failed", 10)
            .await
            .unwrap()
            .contains(&out.run_id),
        "the run is findable by whoever clears failures"
    );

    let resumed = rt.replay(out.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(resumed.status, RunStatus::Failed(_)),
        "the run stayed open to resume: {:?}",
        resumed.status
    );
}

// ── One RunConcluded per distinct conclusion ────────────────────────────────

/// Fails until told otherwise; performs no effects, so a resume replays
/// nothing and reaches the same conclusion doing nothing new.
#[derive(Debug)]
struct FailsUntilFixed {
    fixed: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl Skill for FailsUntilFixed {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("flaky").provides("demo.flaky")
    }

    async fn invoke(
        &self,
        _cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        if self.fixed.load(Ordering::SeqCst) {
            Ok(Outcome::done(input))
        } else {
            Ok(Outcome::fail("the dependency is still down"))
        }
    }
}

/// A resume that reaches the conclusion already on the record appends nothing;
/// a resume that reaches a *different* conclusion appends it.
///
/// A failed run is retried by resuming, and each unsuccessful resume ends at
/// the same open conclusion the journal already holds. Re-appending it grows
/// the chain by one identical `RunConcluded{failed}` per attempt — a journal
/// whose length measures operator patience rather than history. The dedup
/// must not overreach either: when the resume finally succeeds, the new
/// conclusion is a different fact and must land, or the run would stay
/// recorded as failed after succeeding.
#[tokio::test]
async fn a_repeated_conclusion_is_not_re_sealed_but_a_new_one_is() {
    async fn sealed_count(store: &Arc<RedbStore>, run: RunId, outcome: &str) -> usize {
        (store.clone() as Arc<dyn JournalStore>)
            .read(run, 1)
            .await
            .unwrap()
            .iter()
            .filter(|r| {
                matches!(
                    r.kind(),
                    RecordKind::RunConcluded { outcome: o, .. } if o == outcome
                )
            })
            .count()
    }

    let store = store();
    let fixed = Arc::new(AtomicBool::new(false));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(FailsUntilFixed {
            fixed: Arc::clone(&fixed),
        })
        .build();

    let out = rt
        .start("demo.flaky", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(out.status, RunStatus::Failed(_)));
    assert_eq!(sealed_count(&store, out.run_id, "failed").await, 1);

    // Two more identical failures: same conclusion, no new record.
    for _ in 0..2 {
        let again = rt.replay(out.run_id, Mode::Resume).await.unwrap();
        assert!(matches!(again.status, RunStatus::Failed(_)));
    }
    assert_eq!(
        sealed_count(&store, out.run_id, "failed").await,
        1,
        "every no-op resume re-appended the conclusion the journal already \
         holds — the chain now grows with operator retries"
    );

    // The dependency comes back: a different conclusion is a new fact.
    fixed.store(true, Ordering::SeqCst);
    let done = rt.replay(out.run_id, Mode::Resume).await.unwrap();
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        sealed_count(&store, out.run_id, "failed").await,
        1,
        "the old conclusion stays exactly once"
    );
    assert_eq!(
        sealed_count(&store, out.run_id, "succeeded").await,
        1,
        "the dedup swallowed a *different* conclusion — the run succeeded and \
         history still says it failed"
    );
    store.verify(out.run_id).await.unwrap();
}

// ── A refused resume stays findable ─────────────────────────────────────────
//
// Most resumes are unattended. A timer's wake and an event's delivery record
// the awaited result and then resume under the lease they recorded it with; the
// recovery sweep resumes a run its owner died holding. When the resume is
// refused because the plane no longer holds what the run was admitted under,
// nobody is there to read the error — and the recorded wake has already taken
// the run off the waiting listing. Unless the refusal is journaled, the run
// sits on no listing at all: not waiting, not concluded, not abandoned.

/// Waits once — on a timer or on a message — and then finishes.
#[cfg(any(feature = "manifest", feature = "testkit"))]
#[derive(Debug)]
struct WaitsOnce {
    on_event: bool,
}

#[cfg(any(feature = "manifest", feature = "testkit"))]
#[async_trait::async_trait]
impl Skill for WaitsOnce {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("waiter").provides("demo.wait")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        if self.on_event {
            cx.deadline("window", &DeadlineSpec::days(1), None).await?;
            cx.await_event(
                &AwaitSpec::new("go.ahead", "window")
                    .correlate(CorrelationKey::new("matter", "M-1")),
            )
            .await?;
        } else {
            cx.sleep(Duration::from_secs(2)).await?;
        }
        Ok(Outcome::done(Tainted::trusted(json!({ "woke": true }))))
    }
}

#[cfg(feature = "manifest")]
const WAITER: &str = r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: waiter, version: "1.0.0" }
spec:
  capabilities: { provides: [demo.wait] }
  security: { max_sensitivity_egress: internal }
  budgets: {}
"#;

/// Permits everything, under a bundle identity the test names.
#[cfg(feature = "manifest")]
#[derive(Debug)]
struct PermitsAll(&'static str);

#[cfg(feature = "manifest")]
impl PolicyEngine for PermitsAll {
    fn authorize(&self, _request: &PolicyRequest<'_>) -> PolicyDecision {
        PolicyDecision::Permit
    }

    fn bundle(&self) -> PolicyBundleIdentity {
        PolicyBundleIdentity::new(
            Digest::of(self.0.as_bytes()),
            "agentplane-test/resume-gates",
        )
    }
}

/// Which admitted fact the second plane no longer holds.
#[cfg(feature = "manifest")]
#[derive(Debug, Clone, Copy)]
enum Moved {
    Declaration,
    Bundle,
}

#[cfg(feature = "manifest")]
fn edited_waiter() -> String {
    let edited = WAITER.replace(
        "max_sensitivity_egress: internal",
        "max_sensitivity_egress: confidential",
    );
    assert_ne!(edited, WAITER, "the fixture edited nothing");
    edited
}

/// A plane over the shared stores: the one the run was admitted on, or one
/// holding a different revision of whatever `moved` names.
#[cfg(feature = "manifest")]
fn waiter_plane(store: &Arc<RedbStore>, on_event: bool, moved: Option<Moved>) -> Arc<Runtime> {
    let yaml = match moved {
        Some(Moved::Declaration) => edited_waiter(),
        _ => WAITER.to_owned(),
    };
    let bundle = match moved {
        Some(Moved::Bundle) => "bundle-b",
        _ => "bundle-a",
    };
    let manifest = agentplane::manifest::Manifest::parse(&yaml).expect("parse");
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .timers(store.clone() as Arc<dyn TimerStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .policy(Arc::new(PermitsAll(bundle)) as Arc<dyn PolicyEngine>)
        .agent(agentplane::runtime::Agent::new(&manifest).skill(WaitsOnce { on_event }))
        .build()
}

/// Admit a run on the original plane and let it suspend on its wait.
#[cfg(feature = "manifest")]
async fn suspended_waiter(store: &Arc<RedbStore>, on_event: bool) -> RunId {
    let out = waiter_plane(store, on_event, None)
        .start("demo.wait", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[CorrelationKey::new("matter", "M-1")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    out.run_id
}

#[cfg(any(feature = "manifest", feature = "testkit"))]
#[allow(clippy::disallowed_methods)]
fn later(secs: i64) -> Timestamp {
    Timestamp::now_utc()
        .checked_add(time::Duration::seconds(secs))
        .unwrap()
}

/// The refused run is quarantined, names what moved, is counted where a
/// person looks — and the remedy it names works.
#[cfg(feature = "manifest")]
async fn assert_findable_and_answerable(
    store: &Arc<RedbStore>,
    run: RunId,
    on_event: bool,
    moved: Moved,
) {
    let journal = store.clone() as Arc<dyn JournalStore>;
    assert!(
        journal
            .runs_by_outcome("quarantined", 10)
            .await
            .unwrap()
            .contains(&run),
        "the refused resume left the run on no listing: not waiting, not \
         concluded, not abandoned"
    );

    let reason = journal
        .read(run, 1)
        .await
        .unwrap()
        .iter()
        .rev()
        .find_map(|r| match r.kind() {
            RecordKind::RunConcluded { reason, .. } => reason.clone(),
            _ => None,
        })
        .expect("the quarantine says why");
    let (recorded, held) = match moved {
        Moved::Declaration => (
            agentplane::manifest::Manifest::parse(WAITER)
                .unwrap()
                .digest()
                .unwrap(),
            agentplane::manifest::Manifest::parse(&edited_waiter())
                .unwrap()
                .digest()
                .unwrap(),
        ),
        Moved::Bundle => (
            PermitsAll("bundle-a").bundle().digest(),
            PermitsAll("bundle-b").bundle().digest(),
        ),
    };
    for named in [recorded.to_string(), held.to_string()] {
        assert!(
            reason.contains(&named),
            "the quarantine must name both revisions, and {named} is missing: {reason}"
        );
    }
    if matches!(moved, Moved::Declaration) {
        assert!(reason.contains("`waiter`"), "and the agent: {reason}");
    }

    let attention = waiter_plane(store, on_event, None)
        .attention(later(0), 10)
        .await
        .unwrap();
    assert!(
        attention
            .conditions
            .iter()
            .any(|c| c.kind == "run.quarantined"),
        "the refused run needs a person and the roll-up did not say so: {attention:?}"
    );

    // The remedy the reason names: reopen it on a plane holding the revision
    // it was admitted under, which resumes it past the recorded wait.
    let reopened = waiter_plane(store, on_event, None)
        .decide_quarantine(
            run,
            &operator("oncall"),
            "rolled back to the admitted revision",
            agentplane::core::QuarantineDecision::Reopen,
        )
        .await
        .unwrap();
    assert!(
        matches!(reopened.status, RunStatus::Succeeded),
        "a reopen under the admitted revision did not finish the run: {:?}",
        reopened.status
    );
}

#[cfg(feature = "manifest")]
async fn a_refused_wake_stays_findable(moved: Moved) {
    let store = store();
    let run = suspended_waiter(&store, false).await;

    let woken = waiter_plane(&store, false, Some(moved))
        .fire_timers(later(3600))
        .await
        .unwrap();
    assert_eq!(
        (woken.fired, woken.failed),
        (1, 0),
        "the wake happened and was recorded; its refused resume is the run's \
         quarantine, not a failure of the wake"
    );
    assert_findable_and_answerable(&store, run, false, moved).await;
}

#[cfg(feature = "manifest")]
async fn a_refused_delivery_stays_findable(moved: Moved) {
    let store = store();
    let run = suspended_waiter(&store, true).await;

    let delivery = waiter_plane(&store, true, Some(moved))
        .deliver(
            &InboundEvent::new(
                "urn:test:approver",
                "EV-1",
                "go.ahead",
                json!({ "ok": true }),
            )
            .correlate(CorrelationKey::new("matter", "M-1")),
        )
        .await
        .expect("the event was delivered; the run's refusal is the run's");
    assert_eq!(delivery, Delivery::Resumed { run });
    assert_findable_and_answerable(&store, run, true, moved).await;
}

/// The owner recorded the wake and died before resuming — the state a crash
/// in the handover leaves — and a plane on the other revision recovers it.
#[cfg(feature = "manifest")]
async fn a_refused_recovery_stays_findable(moved: Moved) {
    let store = store();
    let run = suspended_waiter(&store, false).await;

    let timers = store.clone() as Arc<dyn TimerStore>;
    let journal = store.clone() as Arc<dyn JournalStore>;
    let timer = timers
        .claim_due(later(3600), 10)
        .await
        .unwrap()
        .pop()
        .expect("the sleep armed a timer");
    let lease = journal
        .acquire(run, "dead-instance", Duration::from_secs(2))
        .await
        .unwrap();
    let mut wake = Append::new(
        run,
        RecordKind::EffectDone {
            output: json!({ "fired_at": timer.fire_at.unix_timestamp() }),
            source: None,
            by: None,
            spend: agentplane::core::Spend::default(),
            declared: agentplane::core::DeclaredOutput::trusted(),
            content: None,
            elapsed_ms: None,
        },
    )
    .effect(timer.effect)
    .step(timer.step)
    .phase(timer.phase);
    if let Some(case) = timer.case {
        wake = wake.case(case);
    }
    journal.append(lease.epoch, vec![wake]).await.unwrap();
    timers.disarm(run, timer.effect).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(journal.abandoned_runs(10).await.unwrap(), vec![run]);

    let report = waiter_plane(&store, false, Some(moved))
        .sweep(later(0), Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!(
        (report.runs_recovered, report.recovery_failures),
        (1, 0),
        "the recovery reached a decision about the run — its quarantine"
    );
    assert!(
        journal.abandoned_runs(10).await.unwrap().is_empty(),
        "a quarantined run is listed as quarantined, not recovered every tick"
    );
    assert_findable_and_answerable(&store, run, false, moved).await;
}

/// **A wake refused by an edited declaration leaves the run findable.**
#[cfg(feature = "manifest")]
#[tokio::test]
async fn a_wake_refused_by_an_edited_declaration_stays_findable() {
    a_refused_wake_stays_findable(Moved::Declaration).await;
}

/// **A wake refused by a changed policy bundle leaves the run findable.**
#[cfg(feature = "manifest")]
#[tokio::test]
async fn a_wake_refused_by_a_changed_policy_bundle_stays_findable() {
    a_refused_wake_stays_findable(Moved::Bundle).await;
}

/// **An event whose resume an edited declaration refuses still delivered, and
/// the run stays findable.**
#[cfg(feature = "manifest")]
#[tokio::test]
async fn an_event_refused_by_an_edited_declaration_stays_findable() {
    a_refused_delivery_stays_findable(Moved::Declaration).await;
}

/// The bundle twin of the delivery above.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn an_event_refused_by_a_changed_policy_bundle_stays_findable() {
    a_refused_delivery_stays_findable(Moved::Bundle).await;
}

/// **A run recovered onto a plane with an edited declaration — a rolling
/// deploy — stays findable, and is not retried into the same refusal.**
#[cfg(feature = "manifest")]
#[tokio::test]
async fn a_recovered_run_refused_by_an_edited_declaration_stays_findable() {
    a_refused_recovery_stays_findable(Moved::Declaration).await;
}

/// The bundle twin of the recovery above.
#[cfg(feature = "manifest")]
#[tokio::test]
async fn a_recovered_run_refused_by_a_changed_policy_bundle_stays_findable() {
    a_refused_recovery_stays_findable(Moved::Bundle).await;
}

/// **A resume that fails mid-flight leaves the run to recovery.**
///
/// The delivery recorded the event, so the run is off the waiting listing; the
/// resume then hit a store failure writing its conclusion. Releasing the lease
/// there would leave the run on no listing at all — not waiting, not
/// concluded, and invisible to the abandonment sweep, which lists only leases
/// that lapse while still naming an owner. Kept, the lease lapses and the
/// sweep finishes the run.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_resume_that_fails_mid_flight_is_left_for_recovery() {
    use agentplane::testkit::{Fault, Faulty, Schedule};

    let inner = store();
    let faulty = Arc::new(Faulty::new(
        inner.clone() as Arc<dyn JournalStore>,
        Schedule::healthy().on_kind("RunConcluded", Fault::FailedClean),
    ));
    let plane = |journal: Arc<dyn JournalStore>| {
        Runtime::builder(journal)
            .cases(inner.clone() as Arc<dyn CaseStore>)
            .events(inner.clone() as Arc<dyn EventStore>)
            .lease_ttl(Duration::from_secs(2))
            .skill(WaitsOnce { on_event: true })
            .build()
    };
    let flaky = plane(faulty.clone() as Arc<dyn JournalStore>);

    let out = flaky
        .start("demo.wait", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[CorrelationKey::new("matter", "M-1")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    let delivered = flaky
        .deliver(
            &InboundEvent::new(
                "urn:test:approver",
                "EV-1",
                "go.ahead",
                json!({ "ok": true }),
            )
            .correlate(CorrelationKey::new("matter", "M-1")),
        )
        .await;
    assert!(
        delivered.is_err(),
        "the resume's store failure: {delivered:?}"
    );
    assert!(
        !faulty.injected().is_empty(),
        "no fault was injected, so nothing here was tested"
    );

    tokio::time::sleep(Duration::from_secs(3)).await;
    let journal = inner.clone() as Arc<dyn JournalStore>;
    assert_eq!(
        journal.abandoned_runs(10).await.unwrap(),
        vec![out.run_id],
        "the failed resume released its lease over a run nothing else lists"
    );

    let report = plane(journal.clone())
        .sweep(later(0), Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!((report.runs_recovered, report.recovery_failures), (1, 0));
    assert!(
        journal
            .runs_by_outcome("succeeded", 10)
            .await
            .unwrap()
            .contains(&out.run_id),
        "recovery finished the run the failed resume left behind"
    );
}

// ── A case-bound run resumes only where its case can be named ───────────────

/// **A plane with no case store does not resume a run bound to a case.**
///
/// Everything the resume would write belongs to the case, and a plane with no
/// case store cannot stamp it so: the records land under the run alone, and
/// erasing the case later misses them. Refused before anything is written, on
/// a plane that holds everything else the run needs; the plane with the case
/// store then resumes it with every record stamped.
#[tokio::test]
async fn a_case_bound_run_is_refused_a_resume_on_a_plane_with_no_case_store() {
    let store = store();
    let fixed = Arc::new(AtomicBool::new(false));
    let with_cases = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("with-cases")
        .cases(store.clone() as Arc<dyn agentplane::case::CaseStore>)
        .skill(FailsUntilFixed {
            fixed: Arc::clone(&fixed),
        })
        .build();
    let out = with_cases
        .start("demo.flaky", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated(
            "matter",
            &[agentplane::core::CorrelationKey::new("matter", "M-1")],
        ))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "got {:?}",
        out.status
    );
    fixed.store(true, Ordering::SeqCst);

    let without_cases = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("without-cases")
        .skill(FailsUntilFixed {
            fixed: Arc::clone(&fixed),
        })
        .build();
    let journal = store.clone() as Arc<dyn JournalStore>;
    let before = journal.read(out.run_id, 1).await.unwrap().len();
    let refused = without_cases
        .replay(out.run_id, Mode::Resume)
        .await
        .expect_err("a plane that cannot name the run's case resumed it");
    assert!(
        refused.to_string().contains("case store"),
        "the refusal does not say what the plane lacks: {refused}"
    );
    assert_eq!(
        journal.read(out.run_id, 1).await.unwrap().len(),
        before,
        "the refused resume wrote records the case cannot reach"
    );

    let done = with_cases.replay(out.run_id, Mode::Resume).await.unwrap();
    assert_eq!(done.status, RunStatus::Succeeded);
    let records = journal.read(out.run_id, 1).await.unwrap();
    let case = records[0].body.case;
    assert!(
        case.is_some() && records.iter().all(|r| r.body.case == case),
        "every record of a case-bound run carries its case"
    );
}

// ── A successor plan is read or the resume stops ────────────────────────────

/// **A successor plan this build cannot read refuses the resume.**
///
/// Every `PlanFrozen` after the first is a successor, walked in order by
/// position. Skipping one that does not parse shifts every later replan onto
/// the wrong plan, and the resume then freezes a fresh successor in the
/// middle of a history that already holds one.
#[tokio::test]
async fn an_unreadable_successor_plan_refuses_the_resume() {
    let store = store();
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(FailsUntilFixed {
            fixed: Arc::new(AtomicBool::new(false)),
        })
        .build();
    let out = rt
        .start("demo.flaky", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(matches!(out.status, RunStatus::Failed(_)));

    let journal = store.clone() as Arc<dyn JournalStore>;
    let lease = journal
        .acquire(out.run_id, "writer", std::time::Duration::from_mins(1))
        .await
        .unwrap();
    journal
        .append(
            lease.epoch,
            vec![Append::new(
                out.run_id,
                RecordKind::PlanFrozen {
                    steps: vec![],
                    plan: json!({ "not": "a plan" }),
                },
            )],
        )
        .await
        .unwrap();
    journal
        .release_lease(out.run_id, lease.epoch)
        .await
        .unwrap();

    let refused = rt
        .replay(out.run_id, Mode::Resume)
        .await
        .expect_err("a resume skipped a successor plan it could not read");
    assert!(
        matches!(refused, agentplane::core::RuntimeError::Encoding(_)),
        "refused, but not as an unreadable record: {refused}"
    );
}

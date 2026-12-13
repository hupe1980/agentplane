//! Answering a quarantine: the verb that closes the runtime's own loop.
//!
//! A quarantine is this runtime's most serious conclusion and its most honest
//! one. An effect was announced, the process died or the provider went quiet,
//! and the journal cannot say whether the call reached the world — so nothing
//! unwinds, because compensating around an unknown outcome is a refund for
//! money nobody took.
//!
//! The rule has a cost, and this file is where the cost is paid. What it pins
//! is the shape of the answer, which is deliberately not "an operator declares
//! the run finished":
//!
//! * A person supplies **facts** about individual effects. The runtime still
//!   supplies the **verdict** about the run, and reaches the same quarantine
//!   again when the facts do not settle it.
//! * Giving up is a recorded ending — `abandoned` — and it unwinds nothing,
//!   because impatience is not evidence.
//! * The doubt outlives the run. A status is something a later action
//!   overwrites; the `agentplane audit` finding is derived from the journal and
//!   nothing can take it off.

#![cfg(feature = "redb")]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agentplane::core::{
    ArgSource, Assertion, Compensation, Disposition, Doubt, Effect, EffectDescriptor, EffectError,
    Outcome, PlanIR, PlanNode, QuarantineDecision, Reconciliation, Recovery, RetryPolicy, RunId,
    RuntimeError, Skill, SkillDescriptor, SkillError, StepId, Tainted,
};
use agentplane::journal::{Append, JournalStore, Record, RecordKind};
use agentplane::runtime::{Mode, RunStatus, Runtime};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

/// An operator for a fixture, on the weakest basis a real caller could present.
///
/// `Asserted`: a suite that only built the authenticated form would leave the
/// basis a store persists untested on the path an incident actually takes.
fn operator(actor: &str) -> agentplane::core::Operator {
    agentplane::core::Operator::asserted(actor).expect("a fixture names its operator")
}

/// A mutating call that times out and whose provider cannot say what happened.
///
/// The canonical in-doubt effect: `Recovery::Reconcile` means the runtime asks
/// rather than guessing, and a probe that answers `Inconclusive` leaves the
/// doubt exactly where it was — which is the only state this whole file is
/// about.
#[derive(Debug, Clone)]
struct Charge {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Effect for Charge {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new("test.charge", json!({ "ref": "order-4711" }))
    }

    fn mutates(&self) -> bool {
        true
    }

    fn recovery(&self) -> Recovery {
        Recovery::Reconcile
    }

    fn retry(&self) -> RetryPolicy {
        RetryPolicy::attempts(1)
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(EffectError::Timeout {
            driver: "payments".into(),
            waited_ms: 30_000,
        })
    }

    async fn reconcile(&self) -> Result<Reconciliation<Value>, EffectError> {
        Ok(Reconciliation::Inconclusive)
    }
}

/// A mutating call that always works, so the step before the doubt has
/// something standing in the world for an unwind to reach for.
#[derive(Debug, Clone)]
struct Book {
    log: Arc<std::sync::Mutex<Vec<String>>>,
    what: String,
}

#[async_trait::async_trait]
impl Effect for Book {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new("test.book", json!({ "what": self.what }))
    }

    fn mutates(&self) -> bool {
        true
    }

    fn recovery(&self) -> Recovery {
        Recovery::Retry
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        self.log.lock().unwrap().push(self.what.clone());
        Ok(json!({ "did": self.what }))
    }
}

#[derive(Debug)]
struct Booking(Arc<std::sync::Mutex<Vec<String>>>);

#[async_trait::async_trait]
impl Skill for Booking {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("book").provides("demo.book")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut agentplane::runtime::StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let out = cx
            .effect(Book {
                log: Arc::clone(&self.0),
                what: "do:book".into(),
            })
            .await?;
        Ok(Outcome::done(out))
    }

    async fn compensate(
        &self,
        cx: &mut agentplane::runtime::StepCtx<'_>,
        _output: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        cx.effect(Book {
            log: Arc::clone(&self.0),
            what: "undo:book".into(),
        })
        .await?;
        Ok(())
    }
}

#[derive(Debug)]
struct Paying(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl Skill for Paying {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("pay").provides("demo.pay")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut agentplane::runtime::StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let out = cx
            .effect(Charge {
                calls: Arc::clone(&self.0),
            })
            .await?;
        Ok(Outcome::done(out))
    }
}

struct Fixture {
    store: Arc<RedbStore>,
    rt: Arc<Runtime>,
    calls: Arc<AtomicUsize>,
    log: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Fixture {
    async fn records(&self, run: RunId) -> Vec<Record> {
        (self.store.clone() as Arc<dyn JournalStore>)
            .read(run, 1)
            .await
            .expect("read")
    }
}

fn fixture() -> Fixture {
    let calls = Arc::new(AtomicUsize::new(0));
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(Booking(Arc::clone(&log)))
        .skill(Paying(Arc::clone(&calls)))
        .build();
    Fixture {
        store,
        rt,
        calls,
        log,
    }
}

/// The same plane under a tenant spend quota, so each run holds a reservation.
fn fixture_under_a_spend_quota() -> Fixture {
    use agentplane::quota::{QuotaStore, TenantQuota};
    let calls = Arc::new(AtomicUsize::new(0));
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .budget(
            agentplane::core::Budget::unlimited()
                .tokens(1_000)
                .call_tokens(100),
        )
        .quota(
            store.clone() as Arc<dyn QuotaStore>,
            TenantQuota {
                max_tokens_per_period: Some(100_000),
                ..TenantQuota::default()
            },
        )
        .skill(Booking(Arc::clone(&log)))
        .skill(Paying(Arc::clone(&calls)))
        .build();
    Fixture {
        store,
        rt,
        calls,
        log,
    }
}

/// book -> pay. The first step leaves something standing; the second cannot say
/// whether it did.
fn plan() -> PlanIR {
    PlanIR::new(vec![
        PlanNode::new(0, "demo.book").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "demo.pay")
            .arg("x", ArgSource::node(StepId(0)))
            .terminal(),
    ])
}

/// **One question, and it names which thing — not how many.**
///
/// Four reports each answer *did I find something*: the sweep, the witness
/// pass, the push run, a batch. None answers the question an operator actually
/// asks, which is about the plane rather than about an operation they just ran
/// — and asked that way it reaches the conditions no report has, like a
/// quarantine standing since last week.
///
/// Two properties are asserted and the second is the one that makes this more
/// than a convenience. The answer **names** each condition, because an operator
/// acts on which one and a total across conditions is a number nobody can act
/// on. And a backlog this plane has no store for is reported as *not checked*
/// rather than omitted: a plane that looked and a plane that could not would
/// otherwise produce the same empty answer.
#[tokio::test]
async fn attention_names_each_condition_and_what_it_could_not_check() {
    let f = fixture();

    // Nothing wrong yet — and the plane is built with a journal only, so most
    // backlogs are unreadable rather than empty.
    let quiet =
        f.rt.attention(agentplane::core::Timestamp::now_utc(), 50)
            .await
            .expect("attention reads");
    assert!(
        !quiet.any(),
        "a plane with nothing wrong reported a condition: {:?}",
        quiet.conditions
    );
    for backlog in [
        "obligations",
        "worklist",
        "dead letters",
        "push registrations",
    ] {
        assert!(
            quiet.not_checked.iter().any(|n| n.contains(backlog)),
            "no store is wired for {backlog}, and an empty answer that does not say \
             so reads as `nothing is wrong`: {:?}",
            quiet.not_checked
        );
    }

    let run = quarantined(&f).await;

    let found =
        f.rt.attention(agentplane::core::Timestamp::now_utc(), 50)
            .await
            .expect("attention reads");
    assert!(found.any(), "a standing quarantine needs a person");
    let quarantines = found
        .conditions
        .iter()
        .find(|c| c.kind == "run.quarantined")
        .expect("the condition is named, not summed");
    assert_eq!(quarantines.found, 1, "{found:?}");
    assert!(
        !quarantines.at_least,
        "a page that did not fill must not read as a floor"
    );
    assert!(
        !quarantines.remedy.cli.is_empty() && !quarantines.remedy.http.is_empty(),
        "a finding that reaches somebody without saying what they do about it is \
         delivery in name only"
    );
    // Every verb the remedy names takes a run id, so the condition names the
    // run: a count alone sends the operator to a second listing first.
    assert_eq!(
        quarantines.subjects,
        vec![run.to_string()],
        "the condition does not name the run its remedy acts on"
    );
    assert_eq!(quarantines.unlisted, 0);

    // And it stops being a condition when somebody answers it. A roll-up whose
    // level only rises is the oversight queue that floods, which retires the
    // control without anyone deciding to.
    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "written off",
        agentplane::core::QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");
    let cleared =
        f.rt.attention(agentplane::core::Timestamp::now_utc(), 50)
            .await
            .expect("attention reads");
    assert!(
        !cleared
            .conditions
            .iter()
            .any(|c| c.kind == "run.quarantined"),
        "an answered quarantine is still listed: {:?}",
        cleared.conditions
    );
}

/// A run stopped on an unanswerable payment, with the booking standing.
async fn quarantined(f: &Fixture) -> RunId {
    let out =
        f.rt.start(plan(), Tainted::trusted(json!({})))
            .run()
            .await
            .expect("run");
    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "expected a quarantine, got {:?}",
        out.status
    );
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        ["do:book"],
        "the booking stands and nothing was undone — unwinding around doubt is \
         the one thing quarantine forbids"
    );
    out.run_id
}

// ── The quarantine is a pause, not an ending ────────────────────────────────

/// **The premise everything else rests on.** A quarantine does not seal.
///
/// A Merkle leaf is a claim that a history is complete, and a quarantine is the
/// runtime saying it does not know — so sealing one published a proof of
/// completeness over an admittedly incomplete record. The practical half is
/// sharper: a sealed chain refuses further appends, so the code's own promise
/// that "a human must resolve it before it can run again" named a resolution
/// the durable format made impossible.
#[tokio::test]
async fn a_quarantined_run_is_open_and_seals_only_when_it_truly_ends() {
    let f = fixture();
    let run = quarantined(&f).await;
    let store = f.store.clone() as Arc<dyn JournalStore>;

    assert!(
        store.inclusion_proof(run).await.unwrap().is_none(),
        "a run whose outcome is undecided is not in the log of finished runs"
    );

    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "the provider has no record either way",
        QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");

    assert!(
        store.inclusion_proof(run).await.unwrap().is_some(),
        "abandoning it is an ending, and endings enter the log"
    );
}

/// The backlog gauge drains, because a person can now act on it.
#[tokio::test]
async fn answering_a_quarantine_takes_it_off_the_quarantine_backlog() {
    let f = fixture();
    let run = quarantined(&f).await;
    let store = f.store.clone() as Arc<dyn JournalStore>;

    assert_eq!(store.count_by_outcome("quarantined").await.unwrap(), 1);

    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "written off after two weeks",
        QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");

    assert_eq!(
        store.count_by_outcome("quarantined").await.unwrap(),
        0,
        "the gauge behind the alert has to fall when somebody acts, or it is a \
         counter wearing a gauge's description"
    );
    assert_eq!(store.count_by_outcome("abandoned").await.unwrap(), 1);
    assert_eq!(
        store.runs_by_outcome("abandoned", 10).await.unwrap(),
        vec![run]
    );
}

// ── What an operator is told to look up ─────────────────────────────────────

/// A quarantine names the call, not just the situation.
///
/// "An effect was announced and never terminated" is a description; an operator
/// needs the key, the step and what the call was, or the next move is to read
/// the journal by hand.
#[tokio::test]
async fn the_run_says_which_effect_is_in_doubt() {
    let f = fixture();
    let run = quarantined(&f).await;

    let undecided = f.rt.undecided(run).await.expect("undecided");
    assert_eq!(undecided.len(), 1, "got {undecided:?}");
    assert_eq!(undecided[0].kind, "test.charge");
    assert_eq!(undecided[0].step, StepId(1));
    assert_eq!(
        undecided[0].doubt,
        Doubt::Inconclusive,
        "the provider was asked and could not tell — a different starting point \
         for an investigator than never having heard back"
    );
}

/// The booking is not in the list. It landed, and a landed effect is not a
/// question anybody has to answer.
#[tokio::test]
async fn an_effect_that_completed_is_not_in_doubt() {
    let f = fixture();
    let run = quarantined(&f).await;

    let undecided = f.rt.undecided(run).await.expect("undecided");
    assert!(
        undecided.iter().all(|u| u.kind != "test.book"),
        "got {undecided:?}"
    );
}

// ── Facts from a person, verdicts from the runtime ──────────────────────────

/// **The case this verb exists for.** An operator looks the charge up, finds
/// it, says so, and the run finishes reading their answer back — without the
/// call being made a second time.
#[tokio::test]
async fn an_operators_landed_verdict_finishes_the_run_without_repeating_the_call() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;

    f.rt.reconcile_effect(
        run,
        key,
        Assertion::Landed(json!({ "captured": true, "via": "operator" })),
        &operator("ada"),
        "charge ch_9RtQ exists in the provider console, created 12:41Z",
    )
    .await
    .expect("assert");

    let out =
        f.rt.decide_quarantine(
            run,
            &operator("ada"),
            "the charge is in the provider's ledger",
            QuarantineDecision::Reopen,
        )
        .await
        .expect("reopen");

    assert_eq!(out.status, RunStatus::Succeeded);
    assert_eq!(
        out.output.as_ref().and_then(|v| v.peek().get("via")),
        Some(&json!("operator")),
        "the run reads back what the person established"
    );
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        1,
        "the whole point: the charge was never sent twice"
    );
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        ["do:book"],
        "and the booking was neither repeated nor undone"
    );
}

/// A person's assertion is attributed, and its value takes the conservative
/// label.
///
/// Every other output in this runtime is labelled by the effect that produced
/// it. There is no effect here — an offline verb holds no instance, and the
/// person typing the value is not the provider that returned it — so it takes
/// the lattice point an inbound event's payload gets. Letting the resolution
/// declare its own trust would make this the one place in the design where a
/// person declassifies by typing.
#[tokio::test]
async fn an_asserted_result_names_its_author_and_is_not_trusted() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;

    f.rt.reconcile_effect(
        run,
        key,
        Assertion::Landed(json!({ "captured": true })),
        &operator("ada"),
        "checked the console",
    )
    .await
    .expect("assert");

    let recs = f.records(run).await;
    let asserted = recs
        .iter()
        .find_map(|r| match r.kind() {
            RecordKind::EffectReconciled {
                asserted_by: Some(who),
                declared,
                disposition,
                ..
            } => Some((who.clone(), *declared, *disposition)),
            _ => None,
        })
        .expect("an operator's reconciliation is on the record");

    assert_eq!(asserted.0, operator("ada"));
    assert_eq!(asserted.2, Disposition::Landed);
    assert_eq!(
        asserted.1,
        Some(agentplane::core::DeclaredOutput::untrusted()),
        "stated on the record rather than left to a reader's default — a durable \
         format that does not say what it means is one a later build guesses about"
    );
}

/// Evidence is not a decision.
///
/// Answering one doubt does not hand the run back — several can be answered
/// before it is judged again, and answering one of three is not a judgement.
/// Collapsing the two would mean the first person to look at an effect decides
/// the run, which is not how any of the escalations this runtime raises are
/// meant to be closed.
#[tokio::test]
async fn an_assertion_alone_does_not_reopen_the_run() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;

    f.rt.reconcile_effect(
        run,
        key,
        Assertion::Landed(json!({ "captured": true })),
        &operator("ada"),
        "charge ch_9RtQ exists",
    )
    .await
    .expect("assert");

    let out = f.rt.replay(run, Mode::Resume).await.expect("resume");
    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "the doubt is answered, but nobody has said the run may carry on: {:?}",
        out.status
    );
}

/// **A person supplies facts; the runtime still decides.**
///
/// Reopening a run whose doubt nobody answered reaches the same quarantine, on
/// the record, and needs a fresh decision before it can be tried again. The
/// alternative — treating one judgement as a standing licence to retry — is how
/// an undecidable situation becomes an unnoticed retry loop.
#[tokio::test]
async fn reopening_without_answering_the_doubt_quarantines_again() {
    let f = fixture();
    let run = quarantined(&f).await;

    let out =
        f.rt.decide_quarantine(
            run,
            &operator("ada"),
            "looks fine to me",
            QuarantineDecision::Reopen,
        )
        .await
        .expect("reopen");
    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "got {:?}",
        out.status
    );
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        1,
        "and it did not send the charge again on the way to finding that out"
    );

    // The earlier decision was made about a history that has since moved, so it
    // is spent: an ordinary resume is closed again.
    //
    // Asserted on the *sentence*, because both a closed resume and a resume
    // that ran and re-quarantined answer `Quarantined` — and only one of them
    // executed. The closed answer is the one that names what has to happen
    // next; the executor's own reason describes the doubt.
    let again = f.rt.replay(run, Mode::Resume).await.expect("resume");
    match &again.status {
        RunStatus::Quarantined(why) => assert!(
            why.contains("a named person has to answer it"),
            "the resume ran again on a spent decision — one judgement became a \
             standing licence to retry, which is a feedback path with no bound: {why}"
        ),
        other => panic!("expected the run to stay closed, got {other:?}"),
    }
}

/// An assertion may supply a missing fact and never replace a recorded one.
///
/// Without this an operator could talk a run out of compensating work that is
/// standing in the world, and the journal would show an orderly reconciliation
/// while it happened.
#[tokio::test]
async fn an_assertion_cannot_overwrite_an_outcome_the_journal_holds() {
    let f = fixture();
    let run = quarantined(&f).await;

    // The booking's key, read off its announcement. It completed, so it is not
    // a question anybody may answer.
    let booked = f
        .records(run)
        .await
        .iter()
        .find(|r| {
            matches!(r.kind(), RecordKind::EffectStarted { descriptor, .. }
                if descriptor.kind == "test.book")
        })
        .and_then(agentplane::journal::Record::effect_key)
        .expect("the booking was announced");

    let refused =
        f.rt.reconcile_effect(
            run,
            booked,
            Assertion::DidNotHappen,
            &operator("mallory"),
            "i would rather this had not happened",
        )
        .await;
    assert!(
        matches!(refused, Err(RuntimeError::NotUndecided { .. })),
        "got {refused:?}"
    );
}

/// Only a run the runtime could not decide is asking a question.
#[tokio::test]
async fn a_run_that_is_not_quarantined_refuses_both_decisions() {
    let f = fixture();
    // A booking on its own succeeds.
    let out =
        f.rt.start("demo.book", Tainted::trusted(json!({})))
            .run()
            .await
            .expect("run");
    assert_eq!(out.status, RunStatus::Succeeded);

    let refused =
        f.rt.decide_quarantine(
            out.run_id,
            &operator("ada"),
            "tidying up",
            QuarantineDecision::Abandon,
        )
        .await;
    match refused {
        Err(RuntimeError::NotQuarantined { status, .. }) => assert_eq!(status, "succeeded"),
        other => panic!("expected a refusal naming the state, got {other:?}"),
    }
}

/// A decision with no name or no stated finding is not a decision.
///
/// The whole weight of the record is that a named person took responsibility
/// for a fact the runtime could not establish, and "unknown decided this for no
/// stated reason" documents nothing while looking like process.
#[tokio::test]
async fn a_decision_needs_a_decider_and_a_reason() {
    let f = fixture();
    let run = quarantined(&f).await;

    // **The decider is refused by the type now, and the reason at the verb.**
    // `Operator` has no empty value, so a nameless decision cannot be built —
    // the check that used to live in `decide_quarantine` moved from rung 3 of
    // the evidence ladder to rung 1, and holds on every path that constructs
    // one rather than only on the path through this call.
    assert!(
        agentplane::core::Operator::asserted("").is_err(),
        "a nameless decider is constructible, so the runtime check this replaced \
         is the only thing standing between a blank name and the chain"
    );

    let refused =
        f.rt.decide_quarantine(run, &operator("ada"), "   ", QuarantineDecision::Reopen)
            .await;
    assert!(refused.is_err(), "accepted a blank reason");
}

// ── Giving up ───────────────────────────────────────────────────────────────

/// **Abandoning unwinds nothing**, and that is the content of the decision.
///
/// The booking is compensatable and standing. A cancellation would reverse it;
/// this must not, because reversing the steps *around* a call that may have
/// landed is the refund for money nobody took — and an operator's patience
/// running out is not new evidence.
#[tokio::test]
async fn abandoning_leaves_the_world_exactly_as_the_run_left_it() {
    let f = fixture();
    let run = quarantined(&f).await;

    let out =
        f.rt.decide_quarantine(
            run,
            &operator("ada"),
            "two weeks of provider tickets; nobody can say",
            QuarantineDecision::Abandon,
        )
        .await
        .expect("abandon");

    match &out.status {
        RunStatus::Abandoned { actor, reason } => {
            assert_eq!(actor.actor(), "ada");
            assert!(reason.contains("nobody can say"), "{reason}");
        }
        other => panic!("expected abandoned, got {other:?}"),
    }
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        ["do:book"],
        "the booking still stands: abandoning is not cancelling"
    );
    assert!(
        !f.records(run)
            .await
            .iter()
            .any(|r| matches!(r.kind(), RecordKind::StepCompensated { .. })),
        "nothing was compensated"
    );
}

/// The decision is journaled **before** it is acted on, so a crash in between
/// leaves the instruction standing rather than lost — and the next resume
/// finishes the job rather than finding a run stuck between two states.
#[tokio::test]
async fn an_abandonment_recorded_before_a_crash_is_finished_by_the_next_resume() {
    let f = fixture();
    let run = quarantined(&f).await;
    let store = f.store.clone() as Arc<dyn JournalStore>;

    // The instruction, written by a pass that then died.
    let lease = store
        .acquire(run, "a-process-that-died", Duration::from_secs(30))
        .await
        .expect("lease");
    store
        .append(
            lease.epoch,
            vec![Append::new(
                run,
                RecordKind::QuarantineDecided {
                    decider: operator("ada"),
                    reason: "written off".into(),
                    decision: QuarantineDecision::Abandon,
                },
            )],
        )
        .await
        .expect("append");
    store
        .release_lease(run, lease.epoch)
        .await
        .expect("release");

    let out = f.rt.replay(run, Mode::Resume).await.expect("resume");
    assert!(
        matches!(out.status, RunStatus::Abandoned { .. }),
        "got {:?}",
        out.status
    );
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        ["do:book"],
        "and it finished the ending rather than re-running the run"
    );
}

/// The order on the chain, asserted directly: an instruction that landed after
/// its own conclusion could not be read by a recovery.
#[tokio::test]
async fn the_decision_is_on_the_chain_before_the_ending_it_asks_for() {
    let f = fixture();
    let run = quarantined(&f).await;
    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "written off",
        QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");

    let recs = f.records(run).await;
    let decided = recs
        .iter()
        .position(|r| matches!(r.kind(), RecordKind::QuarantineDecided { .. }))
        .expect("the decision is on the chain");
    let ended = recs
        .iter()
        .rposition(|r| {
            matches!(r.kind(), RecordKind::RunConcluded { outcome, .. }
            if outcome == "abandoned")
        })
        .expect("the ending is on the chain");
    assert!(decided < ended, "the instruction must precede the ending");
}

// ── Cancelling is not abandoning ────────────────────────────────────────────

/// A stop request against a quarantined run is refused rather than recorded and
/// ignored.
///
/// Cancelling promises to unwind and put the world back, which is the one thing
/// a run holding an unknown outcome may not do. The shape this replaces landed
/// the request durably, answered `recorded: true`, and then walked straight
/// past it — an operator who believes they stopped a run holding an unresolved
/// payment is worse off than one who was told no.
#[tokio::test]
async fn cancelling_a_quarantined_run_is_refused_and_names_the_two_verbs() {
    let f = fixture();
    let run = quarantined(&f).await;

    let refused = f.rt.request_cancel(run, &operator("ada"), "stop it").await;
    let message = match refused {
        Err(e) => e.to_string(),
        Ok(_) => panic!("a cancellation that unwinds must not be accepted here"),
    };
    assert!(message.contains("reopen"), "{message}");
    assert!(message.contains("abandon"), "{message}");
    assert!(
        f.rt.cancellation(run).await.unwrap().is_none(),
        "and nothing was recorded, so no later path can act on it"
    );
}

/// A closed run stays closed to a stop even when a record follows its
/// conclusion. An abandonment whose seal a crash lost still accepts an answer
/// to its doubt, and the run is no less concluded for it.
#[tokio::test]
async fn a_stop_after_an_abandoned_run_was_answered_is_refused() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;
    let store = f.store.clone() as Arc<dyn JournalStore>;

    // The abandonment, written by a pass that died before sealing.
    let lease = store
        .acquire(run, "a-process-that-died", Duration::from_secs(30))
        .await
        .expect("lease");
    let head = store.head(run).await.expect("head").hash;
    store
        .append(
            lease.epoch,
            vec![
                Append::new(
                    run,
                    RecordKind::QuarantineDecided {
                        decider: operator("ada"),
                        reason: "written off".into(),
                        decision: QuarantineDecision::Abandon,
                    },
                ),
                Append::new(
                    run,
                    RecordKind::RunConcluded {
                        output: None,
                        outcome: "abandoned".into(),
                        reason: None,
                        exhaustion: None,
                        live_spend: agentplane::core::Spend::ZERO,
                        chain_head: head,
                    },
                ),
            ],
        )
        .await
        .expect("append");
    store
        .release_lease(run, lease.epoch)
        .await
        .expect("release");
    f.rt.reconcile_effect(
        run,
        key,
        Assertion::DidNotHappen,
        &operator("ada"),
        "the provider confirmed no charge was made",
    )
    .await
    .expect("an answer after the ending is still recorded");

    let refused = f.rt.request_cancel(run, &operator("bo"), "stop it").await;
    assert!(
        matches!(&refused, Err(RuntimeError::AlreadyConcluded { outcome, .. }) if outcome == "abandoned"),
        "got {refused:?}"
    );
    assert!(f.rt.cancellation(run).await.unwrap().is_none());
}

// ── The doubt outlives the run ──────────────────────────────────────────────

/// **The finding that no status can clear.**
///
/// Abandoning takes the run off the quarantine backlog, which was the only
/// listing that carried it. What the run left in the world does not go away
/// with the listing — so the record of it is derived from the journal, where
/// nothing an operator does can take it off.
#[tokio::test]
async fn an_abandoned_doubt_is_reportable_from_the_journal_forever() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;

    // While it is open the doubt is the ordinary crash shape a person may still
    // answer, and flagging it would teach the reader this finding is weather.
    let store = f.store.clone() as Arc<dyn JournalStore>;
    let before = agentplane::audit::audit(&store, &[run], &agentplane::audit::Evidence::default())
        .await
        .expect("audit");
    assert!(before.is_sound(), "{:?}", before.findings);

    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "written off",
        QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");

    let after = agentplane::audit::audit(&store, &[run], &agentplane::audit::Evidence::default())
        .await
        .expect("audit");
    assert!(
        after.findings.iter().any(|finding| matches!(
            finding,
            agentplane::audit::Finding::EffectUndecided { effect, .. } if *effect == key
        )),
        "the effect nobody could account for has to survive the run's closure, \
         got {:?}",
        after.findings
    );
}

/// **A finding does not withhold the evidence beside it.**
///
/// The run carrying `EffectUndecided` is the one an investigator opens the
/// report for, and the two things they need next are what it was authorized to
/// do and what it declassified. Collecting those only for runs with no finding
/// answers *this run left the world in an unknown state* and then declines to
/// say under what warrant — which is the report checking the letter and not the
/// warrant, one level in from the argument `warrants` exists to make.
///
/// What this does NOT cover: a run whose **chain** did not verify, which is
/// deliberately the opposite case. Nothing drawn from records whose integrity
/// failed may be shown at all.
#[tokio::test]
async fn a_run_with_a_finding_still_reports_what_authorized_it() {
    let f = fixture();
    let run = quarantined(&f).await;

    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "written off",
        QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");

    let store = f.store.clone() as Arc<dyn JournalStore>;
    let report = agentplane::audit::audit(&store, &[run], &agentplane::audit::Evidence::default())
        .await
        .expect("audit");

    assert!(
        !report.findings.is_empty(),
        "the fixture stopped producing a finding, so this proves nothing"
    );
    assert!(
        !report.sound.contains(&run),
        "a run with a finding was also reported sound"
    );
    let warrant = report
        .warrants
        .iter()
        .find(|w| w.run == run)
        .unwrap_or_else(|| {
            panic!(
                "the run that left the world undecided has no warrant on the \
                 report, so an auditor cannot tell a governed plane from an \
                 ungoverned one for exactly the run they came to read about: \
                 {report:#?}"
            )
        });
    assert!(
        warrant.policy.is_none(),
        "this fixture wires no engine, so `None` is the honest answer and a \
         warrant claiming otherwise would be worse than none"
    );
}

/// A run that was *answered* and finished leaves no finding: the doubt is gone,
/// not merely closed over.
#[tokio::test]
async fn an_answered_doubt_leaves_no_finding() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;

    f.rt.reconcile_effect(
        run,
        key,
        Assertion::Landed(json!({ "captured": true })),
        &operator("ada"),
        "charge ch_9RtQ exists",
    )
    .await
    .expect("assert");
    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "confirmed",
        QuarantineDecision::Reopen,
    )
    .await
    .expect("reopen");

    let store = f.store.clone() as Arc<dyn JournalStore>;
    let report = agentplane::audit::audit(&store, &[run], &agentplane::audit::Evidence::default())
        .await
        .expect("audit");
    assert!(report.is_sound(), "{:?}", report.findings);
}

/// The whole history still verifies, and a strict pass over it re-reaches the
/// same ending without performing anything.
#[tokio::test]
async fn an_answered_run_replays_strictly() {
    let f = fixture();
    let run = quarantined(&f).await;
    let key = f.rt.undecided(run).await.unwrap()[0].effect;

    f.rt.reconcile_effect(
        run,
        key,
        Assertion::Landed(json!({ "captured": true })),
        &operator("ada"),
        "charge ch_9RtQ exists",
    )
    .await
    .expect("assert");
    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "confirmed",
        QuarantineDecision::Reopen,
    )
    .await
    .expect("reopen");

    let before = f.calls.load(Ordering::SeqCst);
    let strict = f.rt.replay(run, Mode::Strict).await.expect("strict replay");
    assert_eq!(strict.status, RunStatus::Succeeded);
    assert_eq!(
        f.calls.load(Ordering::SeqCst),
        before,
        "a strict pass performs nothing, including the call a person answered for"
    );
}

/// **An abandoned quarantine gives back what it held against the period.**
///
/// A quarantine holds its reservation: it is open, and a reopen may yet spend
/// it. Abandoning it ends the run by a conclusion no execution pass opened —
/// nothing settles a pass — so the release has to come from the conclusion
/// itself, or every abandoned run keeps a slice of its tenant's period forever.
#[tokio::test]
async fn an_abandoned_quarantine_gives_back_its_reservation() {
    use agentplane::quota::QuotaStore;
    let f = fixture_under_a_spend_quota();
    let run = quarantined(&f).await;
    let held = QuotaStore::reservations(f.store.as_ref(), 10)
        .await
        .expect("listing");
    assert!(
        held.iter().any(|h| h.run == run),
        "a quarantined run is open and keeps its reservation: {held:?}"
    );

    f.rt.decide_quarantine(
        run,
        &operator("ada"),
        "the provider has no record either way",
        QuarantineDecision::Abandon,
    )
    .await
    .expect("abandon");
    let held = QuotaStore::reservations(f.store.as_ref(), 10)
        .await
        .expect("listing");
    assert!(
        held.is_empty(),
        "the abandoned run still holds part of the period: {held:?}"
    );
}

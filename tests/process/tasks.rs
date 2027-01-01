//! Human tasks and the sweeper.
//!
//! Oversight fails through *approval fatigue*, not refusal: a queue of proposals
//! nobody can evaluate becomes a queue of rubber stamps, and that is worse than
//! no oversight because it launders the decision. So the tests here care as much
//! about what a task *carries* as about whether the plumbing works.

#![cfg(feature = "redb")]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use agentplane::case::{CaseStore, EventStore, TaskStore};
use agentplane::core::{
    CaseStatus, CorrelationKey, DeadlineSpec, DeadlineState, Decided, Decision, Expiry,
    InboundEvent, Justification, OnExpiry, Outcome, Priority, Skill, SkillDescriptor, SkillError,
    Tainted, TaskId, TaskSpec, TaskState, Timestamp,
};
use agentplane::journal::{JournalStore, RecordKind};
use agentplane::runtime::{RunOutcome, RunStatus, RunTerms, Runtime, StepCtx};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

fn key(v: &str) -> CorrelationKey {
    CorrelationKey::new("document", v)
}

/// A decider, named from a terminal rather than by an authenticator.
///
/// `asserted` is the honest basis in a fixture: nothing here verified the
/// name, and recording it as authenticated would claim an identity provider
/// vouched for a string this file wrote.
fn by(actor: &str) -> agentplane::core::Operator {
    agentplane::core::Operator::asserted(actor).expect("a fixture names its operator")
}

/// Proposes a refund and waits for a human.
#[derive(Debug)]
struct ProposesRefund {
    on_expiry: Expiry,
    exclude: Option<&'static str>,
}

impl ProposesRefund {
    fn new(on_expiry: Expiry) -> Self {
        Self {
            on_expiry,
            exclude: None,
        }
    }
}

#[async_trait::async_trait]
impl Skill for ProposesRefund {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("proposes-refund").provides("demo.refund")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.deadline("approval", &DeadlineSpec::days(2), None)
            .await?;

        let justification = Justification::new(
            Tainted::trusted("invoice disputed; deviation exceeds the 20% threshold".to_owned()),
            json!({ "action": "refund", "amount_eur": 4200 }),
        )
        .confidence(0.62)
        .cost(Tainted::trusted("€4,200".to_owned()))
        .evidence(Tainted::trusted(
            "meter reading is 35% above the twelve-month mean".to_owned(),
        ))
        .evidence(Tainted::trusted(
            "no correction was filed by the counterparty".to_owned(),
        ));

        let mut spec = TaskSpec::new("refund-approval", justification, "approval")
            .role("compliance-officer")
            .priority(Priority::High)
            .on_expiry(self.on_expiry.clone());

        if let Some(a) = self.exclude {
            spec = spec.excluding(a);
        }

        let decision = cx.task(&spec).await?;

        Ok(Outcome::done(Tainted::trusted(json!({
            "approved": decision.approved(),
            "by": decision.decided.to_string(),
        }))))
    }
}

struct Fixture {
    store: Arc<RedbStore>,
    rt: Arc<Runtime>,
}

fn fixture(skill: ProposesRefund) -> Fixture {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(skill)
        .build();
    Fixture { store, rt }
}

fn officer() -> Vec<String> {
    vec!["compliance-officer".to_owned()]
}

// ── The queue ───────────────────────────────────────────────────────────────

/// A run that needs a human suspends, and the proposal lands in a queue.
#[tokio::test]
async fn a_run_awaiting_a_human_suspends_and_queues_a_task() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));

    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-1")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    let queue = f.store.queue(&officer(), 10).await.unwrap();
    assert_eq!(queue.len(), 1);
    let task = &queue[0];
    assert_eq!(task.state, TaskState::Open);
    assert_eq!(task.priority, Priority::High);
    assert!(
        task.due_at.is_some(),
        "the reviewer inherits the case's window"
    );
}

/// **The control against approval fatigue.**
///
/// A task carries what a reviewer needs in order to *disagree*: the action
/// itself, the confidence behind it, what it costs, and the evidence. An
/// approval you cannot evaluate is not a control.
#[tokio::test]
async fn a_task_carries_what_a_reviewer_needs_to_disagree() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-2")]))
        .run()
        .await
        .unwrap();

    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let j = &task.justification;

    assert!(
        j.summary.peek().contains("deviation"),
        "the reviewer sees why"
    );
    assert_eq!(
        j.proposed_action,
        json!({ "action": "refund", "amount_eur": 4200 }),
        "the reviewer sees what will happen, not a description of it"
    );
    assert_eq!(
        j.confidence,
        Some(0.62),
        "a confident-sounding proposal is not evidence"
    );
    assert_eq!(
        j.cost.as_ref().map(Tainted::peek),
        Some(&"€4,200".to_owned())
    );
    assert_eq!(
        j.evidence.len(),
        2,
        "the trail behind the proposal travels with it"
    );
}

/// A decision resumes the run and is recorded with the name of whoever made it.
#[tokio::test]
async fn a_decision_resumes_the_run_and_names_the_decider() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-3")]))
            .run()
            .await
            .unwrap();

    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    f.rt.decide_task(
        task.id,
        &Decision::approve(by("alice"), "reading confirmed by the field team"),
        &officer(),
    )
    .await
    .unwrap();

    let finished = f.store.read(out.run_id, 1).await.unwrap();
    assert!(
        finished
            .iter()
            .any(|r| r.kind().kind_str() == "StepFinished"),
        "the run must complete once the decision lands"
    );
    assert_eq!(
        f.store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Completed
    );

    // The half this test was named for and did not check. An approval is
    // evidence about a person, so the record has to carry *what established
    // the name* and not only the name: `alice` alone cannot be told from a
    // deployment principal spelled the same way, and a reader cannot tell an
    // authenticated approval from one somebody typed at a terminal.
    let decided = finished
        .iter()
        .find_map(|r| match r.kind() {
            RecordKind::EffectDone { output, .. } => output.get("decided").cloned(),
            _ => None,
        })
        .expect("the awaited decision is on the record");
    assert_eq!(
        decided,
        json!({ "by": { "actor": "alice", "basis": "asserted" } }),
        "the decider and the basis travel together"
    );
}

/// **A decision recorded where the agent is not still completes the task.**
///
/// An operator's terminal opens the store and holds no agent: it can record a
/// decision and cannot continue the run. The answer is durable either way, so
/// that plane must report it recorded and complete the task — not fail after
/// the record, leaving the task claimed and the decider told it was lost. The
/// run's own plane then continues it from the record.
#[tokio::test]
async fn a_decision_recorded_by_a_plane_without_the_agent_completes_the_task() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-TERMINAL")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    // The terminal: the same store, no skill.
    let terminal = Runtime::builder(f.store.clone() as Arc<dyn JournalStore>)
        .cases(f.store.clone() as Arc<dyn CaseStore>)
        .events(f.store.clone() as Arc<dyn EventStore>)
        .tasks(f.store.clone() as Arc<dyn TaskStore>)
        .lease_ttl(std::time::Duration::from_secs(2))
        .build();
    let delivery = terminal
        .decide_task(
            task.id,
            &Decision::approve(by("alice"), "confirmed by phone"),
            &officer(),
        )
        .await
        .expect("a plane that cannot continue the run still records the decision");
    assert_eq!(delivery, agentplane::core::Delivery::Buffered);
    assert_eq!(
        f.store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Completed,
        "the decision was recorded and the task left claimed"
    );

    // The terminal keeps the lease its failed resume took, so the run stays
    // listed as abandoned rather than on no listing; once it lapses, the plane
    // that holds the agent continues from the recorded decision.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let resumed =
        f.rt.replay(out.run_id, agentplane::runtime::Mode::Resume)
            .await
            .unwrap();
    assert!(
        matches!(resumed.status, RunStatus::Succeeded),
        "the run's own plane did not continue from the recorded decision: {:?}",
        resumed.status
    );
}

/// Permits everything under a bundle of its own, so a plane without it holds
/// a different policy than the one a run was admitted under.
#[derive(Debug)]
struct Governs;

impl agentplane::core::PolicyEngine for Governs {
    fn authorize(
        &self,
        _r: &agentplane::core::PolicyRequest<'_>,
    ) -> agentplane::core::PolicyDecision {
        agentplane::core::PolicyDecision::Permit
    }
    fn bundle(&self) -> agentplane::core::PolicyBundleIdentity {
        agentplane::core::PolicyBundleIdentity::new(
            agentplane::core::Digest::of(b"governs"),
            "agentplane-test/policy-v1",
        )
    }
}

/// A plane holding the agent under a policy, and a run of it waiting on a
/// decision.
async fn governed_waiting_run(invoice: &str) -> (Fixture, agentplane::core::RunId) {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .policy(Arc::new(Governs) as Arc<dyn agentplane::core::PolicyEngine>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key(invoice)]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    (Fixture { store, rt }, out.run_id)
}

/// The operator's terminal: the same stores, no policy and no agent.
fn bare_terminal(store: &Arc<RedbStore>) -> Arc<Runtime> {
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .lease_ttl(std::time::Duration::from_secs(2))
        .build()
}

async fn last_conclusion(store: &Arc<RedbStore>, run: agentplane::core::RunId) -> Option<String> {
    store
        .read(run, 1)
        .await
        .unwrap()
        .iter()
        .rev()
        .find_map(|r| match r.kind() {
            RecordKind::RunConcluded { outcome, .. } => Some(outcome.clone()),
            _ => None,
        })
}

/// **Only a plane that can drive a run judges it.**
///
/// A terminal holding neither the run's agent nor its policy records a
/// decision; it does not compare its own empty policy with the run's and
/// quarantine a run it could never have continued. The decision is buffered
/// for the plane that holds the agent.
#[tokio::test]
async fn a_decision_from_a_plane_without_the_agent_does_not_quarantine_a_governed_run() {
    let (f, run) = governed_waiting_run("INV-GOV-1").await;
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    let delivery = bare_terminal(&f.store)
        .decide_task(
            task.id,
            &Decision::approve(by("alice"), "confirmed by phone"),
            &officer(),
        )
        .await
        .expect("the terminal records the decision");
    assert_eq!(delivery, agentplane::core::Delivery::Buffered);
    assert_ne!(
        last_conclusion(&f.store, run).await.as_deref(),
        Some("quarantined"),
        "a plane that cannot drive the run judged it"
    );

    // The plane holding the agent and the policy continues it.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let resumed =
        f.rt.replay(run, agentplane::runtime::Mode::Resume)
            .await
            .unwrap();
    assert!(
        matches!(resumed.status, RunStatus::Succeeded),
        "got {:?}",
        resumed.status
    );
}

/// The same for a stop asked from the terminal: recorded, not driven, and not
/// a quarantine.
#[tokio::test]
async fn a_stop_from_a_plane_without_the_agent_is_recorded_and_not_judged() {
    let (f, run) = governed_waiting_run("INV-GOV-2").await;

    let recorded = bare_terminal(&f.store)
        .request_cancel(run, &by("alice"), "the dispute was withdrawn")
        .await
        .expect("the terminal records the stop");
    assert!(recorded.recorded);
    assert_ne!(
        last_conclusion(&f.store, run).await.as_deref(),
        Some("quarantined"),
        "a plane that cannot drive the run judged it"
    );

    // The plane that can drive it observes the standing request.
    let stopped =
        f.rt.replay(run, agentplane::runtime::Mode::Resume)
            .await
            .unwrap();
    assert!(
        matches!(stopped.status, RunStatus::Cancelled { .. }),
        "got {:?}",
        stopped.status
    );
}

/// A plane that does hold the agent, under a different policy, still refuses
/// to continue the run under rules it was not admitted under.
#[tokio::test]
async fn a_plane_holding_the_agent_under_another_policy_still_quarantines() {
    let (f, run) = governed_waiting_run("INV-GOV-3").await;
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    let drifted = Runtime::builder(f.store.clone() as Arc<dyn JournalStore>)
        .cases(f.store.clone() as Arc<dyn CaseStore>)
        .events(f.store.clone() as Arc<dyn EventStore>)
        .tasks(f.store.clone() as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    drifted
        .decide_task(
            task.id,
            &Decision::approve(by("alice"), "confirmed by phone"),
            &officer(),
        )
        .await
        .expect("the refusal is journaled, not raised");
    let concluded = last_conclusion(&f.store, run).await;
    assert_eq!(concluded.as_deref(), Some("quarantined"));
}

/// An unanswered window names nobody, and does not borrow a person's shape.
///
/// A reserved name in a field that otherwise holds people is a convention
/// every reader has to know: a worklist report counts it as a decider, a
/// four-eyes audit sees an approver who does not exist, and nothing stops a
/// deployment having a principal by that name. So the two are different
/// shapes, and a consumer matches rather than parses.
#[tokio::test]
async fn an_expired_window_is_not_recorded_as_somebody_deciding() {
    let expired = Decision::expired(OnExpiry::Proceed);
    assert_eq!(expired.decided, Decided::OnExpiry(OnExpiry::Proceed));
    assert!(expired.approved(), "proceed was pre-authorised");
    assert!(
        expired.decided.operator().is_none(),
        "nobody decided, so there is no operator to name"
    );

    let denied = Decision::expired(OnExpiry::Deny);
    assert!(!denied.approved());
    assert_eq!(denied.decided, Decided::OnExpiry(OnExpiry::Deny));

    // Serialised, the two are different shapes rather than two spellings of
    // one — which is what stops a consumer parsing prefixes out of a name.
    assert_eq!(
        serde_json::to_value(&expired.decided).unwrap(),
        json!({ "on_expiry": "proceed" })
    );
    assert_eq!(
        serde_json::to_value(Decided::By(by("alice"))).unwrap(),
        json!({ "by": { "actor": "alice", "basis": "asserted" } })
    );
}

/// The door that records a person's answer refuses the policy's.
///
/// `decide_task` runs the claim, the eligibility check and four-eyes. An
/// expiry has nobody to run them against, so accepting one here would pass
/// every control by having nothing to test — and would let a caller file the
/// sweeper's answer against a task the sweeper never reached.
#[tokio::test]
async fn an_expiry_may_not_be_filed_as_a_persons_answer() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-4")]))
        .run()
        .await
        .unwrap();

    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let refused =
        f.rt.decide_task(task.id, &Decision::expired(OnExpiry::Proceed), &officer())
            .await
            .expect_err("an expiry is the sweeper's to apply");
    assert!(
        refused.to_string().contains("sweeper"),
        "the refusal must name whose answer this is: {refused}"
    );

    // And the control held rather than merely reporting: the task is still
    // open for the person it was raised for.
    assert_eq!(
        f.store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Open,
        "a refused decision must not complete the task"
    );
}

/// **Four eyes.** Whoever proposed an action does not get to approve it.
///
/// Without an enforced exclusion, dual control is a naming convention.
#[tokio::test]
async fn the_proposer_may_not_approve_their_own_proposal() {
    let mut skill = ProposesRefund::new(Expiry::Deny);
    skill.exclude = Some("alice");
    let f = fixture(skill);

    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-4")]))
        .run()
        .await
        .unwrap();
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    let err =
        f.rt.decide_task(
            task.id,
            &Decision::approve(by("alice"), "looks fine to me"),
            &officer(),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("may not also decide"),
        "the refusal must name the reason, got: {err}"
    );

    // A different person can.
    f.rt.decide_task(
        task.id,
        &Decision::approve(by("bob"), "independently verified"),
        &officer(),
    )
    .await
    .unwrap();
}

/// Role eligibility is enforced, and the refusal says which check failed.
#[tokio::test]
async fn a_reviewer_without_the_role_is_refused() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-5")]))
        .run()
        .await
        .unwrap();
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    let err =
        f.rt.decide_task(
            task.id,
            &Decision::approve(by("carol"), "sure"),
            &["intern".to_owned()],
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("role"), "got: {err}");
}

/// Two reviewers cannot both hold one task.
#[tokio::test]
async fn a_task_is_claimed_by_exactly_one_reviewer() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-6")]))
        .run()
        .await
        .unwrap();
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    f.store
        .claim(task.id, "alice", &officer(), Timestamp::now_utc())
        .await
        .unwrap();
    let err = f
        .store
        .claim(task.id, "bob", &officer(), Timestamp::now_utc())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("alice"), "got: {err}");

    // Releasing puts it back on the queue.
    f.store.release(task.id, "alice").await.unwrap();
    f.store
        .claim(task.id, "bob", &officer(), Timestamp::now_utc())
        .await
        .unwrap();
}

/// The queue only shows work the claim would actually permit.
#[tokio::test]
async fn the_queue_respects_roles() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-7")]))
        .run()
        .await
        .unwrap();

    assert_eq!(f.store.queue(&officer(), 10).await.unwrap().len(), 1);
    assert!(
        f.store
            .queue(&["intern".to_owned()], 10)
            .await
            .unwrap()
            .is_empty(),
        "showing work that cannot be claimed wastes a reviewer's attention"
    );
}

/// **Two runs of one plan are two decisions.**
///
/// The bug this pins was not exotic. A task id was derived from the awaiting
/// effect's key, which is unique *within a run* — the journal enforces
/// `(run, effect_key)` and needs nothing more. The worklist is a table shared by
/// every run, and two runs of one plan reach the same step, at the same ordinal,
/// with the same descriptor, and derive the same key.
///
/// `TaskStore::open` is idempotent by id, so the second run's task was silently
/// not created. One proposal appeared, carrying the *first* run's amount; the
/// second run waited for an answer nobody would ever be shown. Two refunds
/// became one approval and nothing reported a problem.
///
/// The amounts differ here on purpose: identical justifications would let a
/// collision look like correct deduplication.
#[tokio::test]
async fn two_runs_of_one_plan_do_not_share_one_task() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));

    let a =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-8")]))
            .run()
            .await
            .unwrap();
    let b =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-9")]))
            .run()
            .await
            .unwrap();
    assert!(a.status.is_suspended());
    assert!(b.status.is_suspended());

    let queued = f.store.queue(&officer(), 10).await.unwrap();
    assert_eq!(
        queued.len(),
        2,
        "two independent runs collapsed into one decision — the second run is \
         waiting for an answer to a proposal nobody will ever see"
    );

    let runs: Vec<_> = queued.iter().map(|t| t.run).collect();
    assert!(
        runs.contains(&a.run_id) && runs.contains(&b.run_id),
        "the worklist does not name both runs: {runs:?}"
    );

    // And deciding one does not decide the other.
    let first = queued[0].id;
    f.rt.decide_task(first, &Decision::approve(by("bob"), "checked"), &officer())
        .await
        .unwrap();

    let still_open = f.store.queue(&officer(), 10).await.unwrap();
    assert_eq!(
        still_open.len(),
        1,
        "one decision answered both proposals: {still_open:?}"
    );
}

// ── Expiry ──────────────────────────────────────────────────────────────────

/// **What happens when nobody answers is declared up front, not decided in the
/// moment.** The safe default refuses.
#[tokio::test]
async fn an_unanswered_task_denies_by_default() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-8")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    // Long after the window closed.
    let later = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    let report =
        f.rt.sweep(later, std::time::Duration::from_hours(8760))
            .await
            .unwrap();

    assert_eq!(report.tasks_expired, 1);
    assert!(
        report.needs_attention(),
        "an unanswered approval is not routine"
    );

    // The run resumed with a refusal rather than hanging.
    let finished = f.store.read(out.run_id, 1).await.unwrap();
    assert!(
        finished
            .iter()
            .any(|r| r.kind().kind_str() == "StepFinished"),
        "the run must not be left hanging"
    );
}

/// With consent, an unanswered task proceeds — and the record says who did.
#[tokio::test]
async fn a_pre_authorised_task_proceeds_unattended() {
    // The consent is the variant's name: acting without a human cannot be
    // declared any other way.
    let f = fixture(ProposesRefund::new(Expiry::ProceedUnattended));

    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-10")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    let later = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    f.rt.sweep(later, std::time::Duration::from_hours(8760))
        .await
        .unwrap();

    let done =
        f.rt.replay(out.run_id, agentplane::runtime::Mode::Strict)
            .await;
    assert!(
        done.is_ok(),
        "the run resumed with the pre-authorised answer"
    );
}

/// Escalation widens the audience, frees the reservation, and keeps waiting —
/// once. The second sweep must find nothing to do, not because escalating
/// twice is harmless but because an escalated task has left the overdue scan:
/// its expiry policy has fired, and a bounded oldest-first batch that kept
/// returning it would eventually hold nothing else, at which point the
/// `deny`/`proceed` policies queued behind it silently stop firing.
#[tokio::test]
async fn an_escalating_task_is_escalated_once() {
    let f = fixture(ProposesRefund::new(Expiry::escalate_to([
        "senior-compliance",
    ])));
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-11")]))
        .run()
        .await
        .unwrap();

    let later = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    let first =
        f.rt.sweep(later, std::time::Duration::from_hours(8760))
            .await
            .unwrap();
    assert_eq!(first.tasks_escalated, 1);

    // The task has left the scan that drives the sweep, so a plane full of
    // escalated tasks costs later ticks nothing and starves nobody.
    assert!(
        f.store.overdue(later, 10).await.unwrap().is_empty(),
        "an escalated task must leave the overdue scan"
    );
    let second =
        f.rt.sweep(later, std::time::Duration::from_hours(8760))
            .await
            .unwrap();
    assert_eq!(second.tasks_escalated, 0, "escalating twice is a no-op");

    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    assert!(task.escalated, "the row says its window closed");
    assert_eq!(
        task.state,
        TaskState::Open,
        "escalation keeps it actionable"
    );
    assert_eq!(task.assignee, None, "the stale reservation is cleared");
    assert!(
        task.candidate_roles
            .contains(&"senior-compliance".to_owned()),
        "the declared escalation audience was added: {:?}",
        task.candidate_roles
    );
    assert!(
        task.candidate_roles
            .contains(&"compliance-officer".to_owned()),
        "widening is a union — the original reviewers remain eligible"
    );
}

/// The runtime refuses an escalation that names nobody, and says which role is missing.
///
/// `Expiry::Escalate` with no roles is "widen the audience"
/// with no audience to add — a state flag wearing a control's name. The run
/// fails at the declaration rather than the window closing on a promise the
/// sweep cannot keep.
#[tokio::test]
async fn an_escalation_naming_nobody_is_refused() {
    #[derive(Debug)]
    struct BareEscalation;
    #[async_trait::async_trait]
    impl Skill for BareEscalation {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("bare-escalation").provides("demo.bare")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("approval", &DeadlineSpec::days(2), None)
                .await?;
            let spec = TaskSpec::new(
                "bare",
                Justification::new(Tainted::trusted("x".to_owned()), json!({})),
                "approval",
            )
            .role("ops")
            .on_expiry(Expiry::Escalate { to: Vec::new() });
            let d = cx.task(&spec).await?;
            Ok(Outcome::done(Tainted::trusted(json!(d.approved()))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(BareEscalation)
        .build();

    let out = rt
        .start("demo.bare", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-12")]))
        .run()
        .await
        .unwrap();
    match out.status {
        RunStatus::Failed(msg) => assert!(
            msg.contains("names no role"),
            "the refusal names the missing declaration: {msg}"
        ),
        other => panic!("an escalation naming nobody must fail the run: {other:?}"),
    }
}

// ── Deadline breach ─────────────────────────────────────────────────────────

/// **A breached obligation stops being silent.**
///
/// This is the whole reason the sweeper exists: a missed regulatory window that
/// nothing announced is indistinguishable, from outside, from one that was met.
#[tokio::test]
async fn a_breached_obligation_escalates_the_case() {
    #[derive(Debug)]
    struct JustObliges;

    #[async_trait::async_trait]
    impl Skill for JustObliges {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("obliges").provides("demo.obliges")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline(
                "acknowledgement",
                &DeadlineSpec::days(5),
                Some(std::time::Duration::from_hours(24)),
            )
            .await?;
            Ok(Outcome::done(input))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .skill(JustObliges)
        .build();

    rt.start("demo.obliges", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("INV-12")]))
        .run()
        .await
        .unwrap();

    let case_id = store.correlate(&[key("INV-12")]).await.unwrap().unwrap();
    assert_eq!(
        store.deadlines(case_id).await.unwrap()[0].state,
        DeadlineState::Pending
    );

    // A day in: the warning threshold has passed but the window has not.
    let warn_time = Timestamp::now_utc()
        + std::time::Duration::from_hours(96)
        + std::time::Duration::from_hours(12);
    let warned = rt
        .sweep(warn_time, std::time::Duration::from_hours(8760))
        .await
        .unwrap();
    assert_eq!(warned.warned, 1);
    assert_eq!(warned.breached, 0, "a warning is not a breach");
    assert_eq!(
        store.deadlines(case_id).await.unwrap()[0].state,
        DeadlineState::Warned
    );

    // Past the window with the obligation unmet.
    let after = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    let breached = rt
        .sweep(after, std::time::Duration::from_hours(8760))
        .await
        .unwrap();
    assert_eq!(breached.breached, 1);
    assert!(breached.needs_attention());

    assert_eq!(
        store.deadlines(case_id).await.unwrap()[0].state,
        DeadlineState::Breached
    );
    assert_eq!(
        store.case(case_id).await.unwrap().unwrap().status,
        CaseStatus::Escalated,
        "the matter itself must be escalated, not just the row"
    );
}

/// A satisfied obligation is never breached, however late the sweep runs.
#[tokio::test]
async fn a_met_obligation_is_not_breached() {
    #[derive(Debug)]
    struct MeetsIt;

    #[async_trait::async_trait]
    impl Skill for MeetsIt {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("meets").provides("demo.meets")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("ack", &DeadlineSpec::days(1), None).await?;
            cx.meet_deadline("ack").await?;
            Ok(Outcome::done(input))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .skill(MeetsIt)
        .build();

    rt.start("demo.meets", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("INV-13")]))
        .run()
        .await
        .unwrap();

    let report = rt
        .sweep(
            Timestamp::now_utc() + std::time::Duration::from_hours(8760),
            std::time::Duration::from_hours(8760),
        )
        .await
        .unwrap();
    assert_eq!(report.breached, 0);
    assert!(report.is_quiet(), "a met obligation generates no noise");
}

/// A sweep on a healthy plane is silent — so a non-silent one means something.
#[tokio::test]
async fn a_quiet_plane_sweeps_quietly() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let report =
        f.rt.sweep(Timestamp::now_utc(), std::time::Duration::from_hours(8760))
            .await
            .unwrap();
    assert!(report.is_quiet());
    assert!(!report.needs_attention());
}

/// Human tasks need a task store, and saying so beats hanging forever.
#[tokio::test]
async fn tasks_without_a_task_store_are_refused() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();

    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-14")]))
        .run()
        .await
        .unwrap();
    match out.status {
        RunStatus::Failed(msg) => assert!(msg.contains("task store"), "got: {msg}"),
        other => panic!("expected an actionable refusal, got {other:?}"),
    }
}

/// A second submission of a decision is not a second answer.
///
/// The worklist marks a task complete *after* its answer is delivered, so a
/// failure between the two leaves a task its decider can submit again. The
/// answer's event id is derived from the task, so the resubmission is a
/// duplicate the run never consumes. It is the decider's own answer coming
/// back, so it settles the task their first submission left pending — and
/// anybody else's is refused as already answered.
#[tokio::test]
async fn a_resubmitted_decision_is_not_a_second_answer() {
    let (store, rt) = racing(TaskState::Completed);
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-15")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    // The completion is lost, as a crash between the delivery and it loses it.
    let d = Decision::approve(by("alice"), "ok");
    rt.decide_task(task.id, &d, &officer()).await.unwrap();
    assert_ne!(
        store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Completed,
        "the fixture lost the first settlement"
    );
    let again = rt.decide_task(task.id, &d, &officer()).await;
    assert!(
        matches!(again, Ok(agentplane::core::Delivery::Duplicate)),
        "alice's resubmission of her own answer was answered {again:?}"
    );
    assert_eq!(
        store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Completed,
        "the resubmission did not settle the task its first submission left pending"
    );
    let other = rt
        .decide_task(task.id, &Decision::reject(by("bob"), "no"), &officer())
        .await;
    assert!(
        other.is_err(),
        "a second decider's answer to an answered task was accepted: {other:?}"
    );
}

/// **Addressing the waiting run by id is no way around the worklist.**
///
/// Targeted delivery finds a run's wait by run id rather than by correlation —
/// it is how an A2A peer continues a task — and a run waiting on a human task
/// is waiting for exactly the kind a decision travels as. Accepted here, a
/// peer's message would be the approval.
#[tokio::test]
async fn a_decision_addressed_to_its_run_is_refused() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-30")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    let refused =
        f.rt.deliver_to(
            out.run_id,
            &InboundEvent::new(
                "peer:mallory",
                "forged-by-run",
                "agentplane.task.decided",
                serde_json::to_value(Decision::approve(by("mallory"), "ok")).unwrap(),
            ),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(agentplane::core::RuntimeError::ReservedEventKind { .. })
        ),
        "a decision addressed to the waiting run was taken: {refused:?}"
    );
    assert!(
        (f.store.clone() as Arc<dyn JournalStore>)
            .waiting_runs(10)
            .await
            .unwrap()
            .iter()
            .any(|w| w.run == out.run_id),
        "the refused message resumed the run anyway"
    );
}

/// Put a forged answer where a run waiting on its task will claim it, and let
/// the run claim it.
///
/// Every external intake refuses the kind a task waits on, so the forgery goes
/// into the event buffer directly — as an embedder holding the store could, or
/// a door added later that forgot the refusal. The run's subscription is
/// retired first so the buffered answer is what the resume's repair path finds.
async fn claims_a_forged_answer(f: &Fixture, invoice: &str, answer: InboundEvent) -> RunOutcome {
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key(invoice)]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    let wait = (f.store.clone() as Arc<dyn JournalStore>)
        .read(out.run_id, 1)
        .await
        .unwrap()
        .iter()
        .find_map(|r| match r.kind() {
            RecordKind::EffectStarted { descriptor, .. } if descriptor.kind == "event.await" => {
                r.effect_key()
            }
            _ => None,
        })
        .expect("the task's wait is announced");
    let task = agentplane::core::TaskId::derive(out.run_id, wait);
    let events = f.store.clone() as Arc<dyn EventStore>;
    events.unsubscribe(out.run_id, wait).await.unwrap();
    events
        .buffer(
            &answer.correlate(CorrelationKey::new("task", task.to_hex())),
            Timestamp::now_utc(),
        )
        .await
        .unwrap();
    f.rt.replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .unwrap()
}

/// **A task's answer counts only from the worklist, under its own decider.**
///
/// The intake refusal is the first lock; this is the second, in the run
/// itself. Mallory's approval, delivered under her own name from outside, is
/// not a decision — and neither is an answer that claims the worklist's name
/// but was delivered under a different operator than the one it says decided.
#[tokio::test]
async fn a_task_answer_that_did_not_come_from_the_worklist_is_not_a_decision() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let forged = |source: &str, decider: &str, deliverer: &str| {
        InboundEvent::new(
            source,
            format!("forged-{decider}-{deliverer}"),
            "agentplane.task.decided",
            serde_json::to_value(Decision::approve(by(decider), "looks fine to me")).unwrap(),
        )
        .minted_by(by(deliverer))
    };

    for (invoice, answer, what) in [
        (
            "INV-31",
            forged("peer:mallory", "mallory", "mallory"),
            "an answer from outside the worklist",
        ),
        (
            "INV-32",
            forged("agentplane://worklist", "alice", "mallory"),
            "an answer delivered under an operator other than its decider",
        ),
    ] {
        let out = claims_a_forged_answer(&f, invoice, answer).await;
        match &out.status {
            RunStatus::Failed(msg) => assert!(
                msg.contains("only this plane's worklist decides a task"),
                "{what} failed the run for another reason: {msg}"
            ),
            other => panic!("{what} was taken as a decision: {other:?}"),
        }
    }
}

// ── Declarative oversight ───────────────────────────────────────────────────
//
// Two defects lived here, and both were invisible because every test in this
// repository approved. `Decision::reject` had no caller at all.

#[cfg(all(feature = "manifest", feature = "testkit"))]
fn overseen_agent(kind: &str, tools: &str) -> agentplane::manifest::Manifest {
    let mut manifest = agentplane::manifest::Manifest::parse(&format!(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: {{ name: overseen, version: "1.0.0" }}
spec:
  capabilities: {{ provides: [overseen.answer] }}
  models: {{ privileged: {{ provider: fake, model: m-1 }} }}
  execution: {{ kind: {kind} }}
  oversight:
    approval: required
    deadline: {{ name: review, kind: hours, params: {{ n: 4 }} }}
{tools}
  memory:
    formation:
      subject: team/support
      purpose: learned-facts
      instruction: Extract stable facts only.
      max_items: 2
      max_sensitivity: confidential
  budgets: {{}}
"#
    ))
    .expect("manifest");
    manifest.spec.security.max_sensitivity_egress =
        Some(agentplane::core::Sensitivity::Confidential);
    manifest
}

/// A rejected answer does not become a durable memory.
///
/// The defect this pins: memories were formed **before** the human decided, so
/// `oversight.approval: required` refused the answer as a return value while the
/// same answer had already been written into the agent's own memory — which a
/// later run reads into its context window as established fact. A reviewer's
/// refusal accomplished nothing except failing the run that produced it.
///
/// Memory is delayed code. A control that governs the reply and not the write
/// governs the less important half.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn a_refused_answer_is_not_written_into_memory() {
    use agentplane::memory::{MemoryStore, Recall};
    use agentplane::runtime::Agent;

    let manifest = overseen_agent("completion", "");
    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_say("the customer speaks German");
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .memory(Arc::clone(&store) as Arc<dyn MemoryStore>)
        .cases(Arc::clone(&store) as Arc<dyn agentplane::case::CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn agentplane::case::EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn agentplane::case::TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .build();

    rt.start("overseen.answer", Tainted::trusted(json!({ "q": "x" })))
        .terms(RunTerms::default().correlated("review", &[key("doc-1")]))
        .run()
        .await
        .expect("the run suspends on the task");

    // Nothing is formed while a decision is outstanding, either.
    assert!(
        store
            .recall(&Recall::about("team/support"))
            .await
            .unwrap()
            .is_empty(),
        "a memory was formed while the answer was still awaiting a human"
    );

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    rt.decide_task(
        task.id,
        &Decision::reject(by("carol"), "that is not what the customer said"),
        &officer(),
    )
    .await
    .expect("the rejection is recorded");

    assert!(
        store
            .recall(&Recall::about("team/support"))
            .await
            .unwrap()
            .is_empty(),
        "the answer a human refused was written into durable memory anyway, \
         where a later run reads it as established fact"
    );
}

/// Whoever asked for a run cannot approve what it proposes.
///
/// A declarative agent writes no code, so nothing called `excluding` and
/// nothing recorded who asked: a caller holding the approver role could start
/// a run and approve its answer themselves — one person on both sides of a
/// four-eyes review. The admitting caller is journaled and barred from every
/// task the run opens.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn the_caller_who_started_a_run_cannot_approve_it() {
    use agentplane::core::{ClaimError, RuntimeError};
    use agentplane::memory::MemoryStore;
    use agentplane::runtime::{Agent, RunTerms};

    let manifest = overseen_agent("completion", "");
    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_say("approved by the book");
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .memory(Arc::clone(&store) as Arc<dyn MemoryStore>)
        .cases(Arc::clone(&store) as Arc<dyn agentplane::case::CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn agentplane::case::EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn agentplane::case::TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .build();

    rt.start("overseen.answer", Tainted::trusted(json!({ "q": "x" })))
        .terms(
            RunTerms::default()
                .correlated("review", &[key("doc-bob")])
                .admitted_by("bob"),
        )
        .run()
        .await
        .expect("the run suspends on the task");

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let refused = rt
        .decide_task(
            task.id,
            &Decision::approve(by("bob"), "looks right to me"),
            &officer(),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(RuntimeError::TaskClaim(ClaimError::Excluded { ref actor })) if actor == "bob"
        ),
        "the caller who started the run approved its answer: {refused:?}"
    );

    rt.decide_task(
        task.id,
        &Decision::approve(by("carol"), "a second pair of eyes"),
        &officer(),
    )
    .await
    .expect("anyone else with the role may decide");
}

/// A `tool-calling` agent reaches oversight too.
///
/// It did not, and nothing said so: `oversight` parsed, the plane built, the run
/// completed, and no human was ever asked. That is a declared control the
/// runtime silently did not apply — on the execution kind that most needs it,
/// since a tool-calling agent has already touched the world by the time it
/// answers.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn a_tool_calling_agent_still_asks_a_human() {
    use agentplane::memory::MemoryStore;
    use agentplane::runtime::Agent;
    use agentplane::tools::{Tool, ToolBox, ToolFailure};

    /// Read a ledger account's balance.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct ReadBalance {
        /// The account to read.
        account: String,
    }

    #[async_trait::async_trait]
    impl Tool for ReadBalance {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "read";
        fn mutates() -> bool {
            false
        }
        async fn call(self) -> Result<Value, ToolFailure> {
            Ok(json!({ "account": self.account, "balance": 42 }))
        }
    }

    let manifest = overseen_agent(
        "tool-calling",
        "  tools:\n    - ref: tool://ledger/read\n      mutates: false\n      \
         description: Read a ledger account's balance.",
    );
    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_call_tool("call_1", "ledger__read", json!({ "account": "AC-1" }));
    provider.will_say("AC-1 holds 42.");

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .memory(Arc::clone(&store) as Arc<dyn MemoryStore>)
        .cases(Arc::clone(&store) as Arc<dyn agentplane::case::CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn agentplane::case::EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn agentplane::case::TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<ReadBalance>())
        .build();

    rt.start("overseen.answer", Tainted::trusted(json!({ "q": "AC-1?" })))
        .terms(RunTerms::default().correlated("review", &[key("doc-2")]))
        .run()
        .await
        .expect("the run suspends on the task");

    let waiting = store.queue(&officer(), 10).await.unwrap();
    assert_eq!(
        waiting.len(),
        1,
        "a tool-calling agent declaring oversight returned without asking anyone"
    );
}

/// A withdrawn obligation stops blocking the case it was on.
///
/// `cancel_deadline` is the third of the three obligation transitions and the
/// only one nothing exercised — `deadline` and `meet_deadline` both had tests,
/// so the lifecycle looked covered. It is the transition that matters when a
/// matter goes away: a case cannot close while an obligation is open, so an
/// obligation that can be registered and met but not *withdrawn* leaves every
/// no-longer-applicable case permanently unclosable.
#[tokio::test]
async fn a_cancelled_obligation_no_longer_blocks_closing_the_case() {
    #[derive(Debug)]
    struct Withdraws;

    #[async_trait::async_trait]
    impl Skill for Withdraws {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("withdraws").provides("demo.withdraw")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("dispute-window", &DeadlineSpec::days(5), None)
                .await?;
            cx.cancel_deadline("dispute-window").await?;
            Ok(Outcome::done(Tainted::trusted(json!({}))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(Withdraws)
        .build();

    let out = rt
        .start("demo.withdraw", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-9")]))
        .run()
        .await
        .unwrap();
    assert_eq!(out.status, RunStatus::Succeeded);

    let case = store
        .correlate(&[key("INV-9")])
        .await
        .unwrap()
        .expect("the case exists");
    let deadline = store
        .deadlines(case)
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.name == "dispute-window")
        .expect("the obligation is still on the record");
    assert_eq!(
        deadline.state,
        DeadlineState::Cancelled,
        "a withdrawn obligation must be recorded as cancelled, not deleted — \
         the case's history has to say it was withdrawn rather than never set"
    );

    store
        .close(case)
        .await
        .expect("a case with no open obligation closes");
}

/// A high-impact call waits for a person, and the person sees the call.
///
/// The gap this closes: oversight gated the agent's **answer**, which for a
/// tool-calling agent is a review that arrives after the money moved. The tool
/// ran several turns earlier, so a reviewer refusing then was refusing a summary
/// of something that had already happened.
///
/// Both halves are checked, because only one of them is the interesting one:
/// the world must be untouched while the task is outstanding, and the task must
/// carry the **exact tool and arguments** rather than a description of them.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_call_needing_approval_does_not_happen_until_it_is_approved() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::runtime::Agent;
    use agentplane::tools::{Tool, ToolBox, ToolFailure};

    static POSTED: AtomicUsize = AtomicUsize::new(0);

    /// Move funds between accounts.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Transfer {
        /// Where the money goes.
        recipient: String,
        /// How much, in minor units.
        amount: i64,
    }

    #[async_trait::async_trait]
    impl Tool for Transfer {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "transfer";
        async fn call(self) -> Result<Value, ToolFailure> {
            POSTED.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "moved": self.amount, "to": self.recipient }))
        }
    }

    let manifest = agentplane::manifest::Manifest::parse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.pay] }
  models: { privileged: { provider: fake, model: m-1 } }
  execution: { kind: tool-calling, max_turns: 4 }
  oversight:
    # Only the call waits. The answer returns unattended, which is the shape
    # most deployments actually want.
    approval: tools-only
    deadline: { name: payment-review, kind: hours, params: { n: 4 } }
  tools:
    - ref: tool://ledger/transfer
      mutates: true
      description: Move funds between accounts.
      requires_approval: true
      # The model may author these, and the file says so out loud: the source
      # rule names the privileged model as the one place the recipient may
      # come from, which is the reviewed decision that lifts the blanket
      # refusal a mutating tool otherwise applies to untrusted arguments —
      # and the human gate above is a second, independent control.
      protected_fields:
        - path: /recipient
          allowed_sources: [model:fake/m-1]
          max_sensitivity: internal
        - path: /amount
          max_sensitivity: internal
  budgets: {}
"#,
    )
    .expect("manifest");

    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_call_tool(
        "call_1",
        "ledger__transfer",
        json!({ "recipient": "AC-9", "amount": 250_000 }),
    );
    provider.will_say("done");

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<Transfer>())
        .build();

    rt.start("desk.pay", Tainted::trusted(json!({ "q": "pay AC-9" })))
        .terms(RunTerms::default().correlated("payment", &[key("PAY-1")]))
        .run()
        .await
        .expect("the run suspends on the approval");

    assert_eq!(
        POSTED.load(Ordering::SeqCst),
        0,
        "the transfer happened before anyone approved it"
    );

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let shown = &task.justification.proposed_action;
    assert_eq!(
        shown["tool"], "tool://ledger/transfer",
        "the reviewer was not shown which tool would run: {shown}"
    );
    assert_eq!(
        shown["arguments"]["amount"], 250_000,
        "the reviewer was not shown the exact arguments: {shown}"
    );
    // The summary must describe what is *actually* being approved. A tool
    // approval that says "approve this agent's answer" tells the reviewer they
    // are vetting a reply while the thing in front of them is a call that will
    // move money — the exact conflation `oversight.approval: tools-only`
    // exists to prevent.
    assert!(
        task.justification
            .summary
            .peek()
            .contains("tool://ledger/transfer"),
        "the reviewer is told what they are approving by the summary, and it \
         does not name the call: {:?}",
        task.justification.summary
    );

    rt.decide_task(
        task.id,
        &Decision::reject(by("carol"), "that account is not on the settlement list"),
        &officer(),
    )
    .await
    .expect("the rejection is recorded");

    assert_eq!(
        POSTED.load(Ordering::SeqCst),
        0,
        "a refused call was dispatched anyway"
    );
}

/// A reviewer sees consequences, not only the instruction.
///
/// `archive(older_than: "2024-01-01")` shows the instruction and not the four
/// thousand records it will touch, and a reviewer looking at an instruction is
/// approving a sentence. The runtime cannot compute that preview — it needs the
/// tool's own dry run — but a manifest can name one, and then the claim becomes
/// a property the file asserts and the runtime enforces.
///
/// Three properties: the preview runs, its answer reaches the reviewer, and the
/// mutation still has not happened while they read it.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_declared_preview_shows_the_reviewer_what_the_call_will_touch() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::runtime::Agent;
    use agentplane::tools::{Tool, ToolBox, ToolFailure};

    static PURGED: AtomicUsize = AtomicUsize::new(0);
    static PREVIEWED: AtomicUsize = AtomicUsize::new(0);

    /// Delete every record older than a date.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Purge {
        /// Records older than this go.
        older_than: String,
    }

    #[async_trait::async_trait]
    impl Tool for Purge {
        const SERVER: &'static str = "archive";
        const NAME: &'static str = "purge";
        async fn call(self) -> Result<Value, ToolFailure> {
            PURGED.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "deleted": 4000, "older_than": self.older_than }))
        }
    }

    /// Count what a purge would delete, without deleting it.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct PurgePreview {
        /// Records older than this would go.
        #[allow(dead_code)]
        older_than: String,
    }

    #[async_trait::async_trait]
    impl Tool for PurgePreview {
        const SERVER: &'static str = "archive";
        const NAME: &'static str = "purge_preview";
        fn mutates() -> bool {
            false
        }
        async fn call(self) -> Result<Value, ToolFailure> {
            PREVIEWED.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "would_delete": 4000, "oldest": "2019-03-02" }))
        }
    }

    let manifest = agentplane::manifest::Manifest::parse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: archivist, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.archive] }
  models: { privileged: { provider: fake, model: m-1 } }
  execution: { kind: tool-calling, max_turns: 4 }
  oversight:
    approval: tools-only
    deadline: { name: purge-review, kind: hours, params: { n: 4 } }
  tools:
    - ref: tool://archive/purge
      mutates: true
      description: Delete every record older than a date.
      requires_approval: true
      preview: tool://archive/purge_preview
      protected_fields:
        - path: /older_than
          allowed_sources: [model:fake/m-1]
          max_sensitivity: internal
    # The preview receives the same arguments, so it needs its own ceiling:
    # every sink gate runs on it exactly as on the call it previews.
    - ref: tool://archive/purge_preview
      mutates: false
      max_sensitivity: internal
      description: Count what a purge would delete.
  budgets: {}
"#,
    )
    .expect("manifest");

    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_call_tool(
        "call_1",
        "archive__purge",
        json!({ "older_than": "2024-01-01" }),
    );
    provider.will_say("done");

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<Purge>().with::<PurgePreview>())
        .build();

    rt.start(
        "desk.archive",
        Tainted::trusted(json!({ "q": "clear out 2023" })),
    )
    .terms(RunTerms::default().correlated("archive", &[key("ARC-1")]))
    .run()
    .await
    .expect("the run suspends on the approval");

    assert_eq!(
        PREVIEWED.load(Ordering::SeqCst),
        1,
        "the declared preview was never computed"
    );
    assert_eq!(
        PURGED.load(Ordering::SeqCst),
        0,
        "the purge happened before anyone approved it"
    );

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let evidence = task
        .justification
        .evidence
        .iter()
        .map(Tainted::peek)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        evidence.contains("4000"),
        "the reviewer was shown the instruction and not its consequences: {evidence}"
    );
    assert!(
        evidence.contains("tool://archive/purge_preview"),
        "the evidence must say where it came from: {evidence}"
    );

    // **And the reviewer is told the preview is not the run's own word.** A
    // dry run is a tool's answer over the caller's data: the most persuasive
    // sentence on the task, and the one a compromised tool writes. Rendering
    // it out of its `Tainted` produced a `String` sitting in the same list as
    // the runtime's own notes, indistinguishable from them.
    let preview = task
        .justification
        .evidence
        .iter()
        .find(|e| e.peek().contains("tool://archive/purge_preview"))
        .expect("the preview is on the task");
    assert_eq!(
        preview.label().trust,
        agentplane::core::Trust::Untrusted,
        "a tool's answer was shown to a reviewer as though the run vouched for it"
    );
    assert!(
        task.justification.has_untrusted_prose(),
        "the task does not report that it carries prose the run does not trust"
    );
    // The summary beside it is the runtime's own, and stays distinguishable.
    assert_eq!(
        task.justification.summary.label().trust,
        agentplane::core::Trust::Trusted,
        "the runtime's own sentence was marked as somebody else's"
    );
    // The instruction is still there. A preview is shown *beside* the call, not
    // instead of it.
    assert_eq!(
        task.justification.proposed_action["arguments"]["older_than"],
        "2024-01-01"
    );

    rt.decide_task(
        task.id,
        &Decision::reject(
            by("carol"),
            "that reaches further back than the retention rule",
        ),
        &officer(),
    )
    .await
    .expect("the rejection is recorded");
    assert_eq!(
        PURGED.load(Ordering::SeqCst),
        0,
        "a refused call was dispatched anyway"
    );
}

/// A preview that answers with a book is shown as a head, and says so.
///
/// A dry run listing the four thousand records it would touch has done its job
/// by the first screenful; the rest is a worklist row nobody can open. The
/// bound is **stated** on the row — total size and a digest of the whole
/// answer — because a silent truncation is a bounded result shaped exactly
/// like a complete one, and the journaled effect output still holds every
/// byte.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_preview_larger_than_the_bound_is_truncated_and_says_so() {
    use agentplane::runtime::Agent;
    use agentplane::tools::{Tool, ToolBox, ToolFailure};

    /// Delete every record older than a date.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Purge {
        /// Records older than this go.
        #[allow(dead_code)]
        older_than: String,
    }

    #[async_trait::async_trait]
    impl Tool for Purge {
        const SERVER: &'static str = "archive";
        const NAME: &'static str = "purge";
        async fn call(self) -> Result<Value, ToolFailure> {
            Ok(json!({ "deleted": 0 }))
        }
    }

    /// Lists every record a purge would delete — all of them.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct PurgePreview {
        /// Records older than this would go.
        #[allow(dead_code)]
        older_than: String,
    }

    #[async_trait::async_trait]
    impl Tool for PurgePreview {
        const SERVER: &'static str = "archive";
        const NAME: &'static str = "purge_preview";
        fn mutates() -> bool {
            false
        }
        async fn call(self) -> Result<Value, ToolFailure> {
            let rows: Vec<Value> = (0..20_000)
                .map(|i| json!({ "id": i, "opened": "2019-03-02" }))
                .collect();
            Ok(json!({ "would_delete": rows }))
        }
    }

    let manifest = agentplane::manifest::Manifest::parse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: archivist, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.archive] }
  models: { privileged: { provider: fake, model: m-1 } }
  execution: { kind: tool-calling, max_turns: 4 }
  oversight:
    approval: tools-only
    deadline: { name: purge-review, kind: hours, params: { n: 4 } }
  tools:
    - ref: tool://archive/purge
      mutates: true
      description: Delete every record older than a date.
      requires_approval: true
      preview: tool://archive/purge_preview
      protected_fields:
        - path: /older_than
          allowed_sources: [model:fake/m-1]
          max_sensitivity: internal
    - ref: tool://archive/purge_preview
      mutates: false
      max_sensitivity: internal
      description: List what a purge would delete.
  budgets: {}
"#,
    )
    .expect("manifest");

    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_call_tool(
        "call_1",
        "archive__purge",
        json!({ "older_than": "2024-01-01" }),
    );
    provider.will_say("done");

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<Purge>().with::<PurgePreview>())
        .build();

    rt.start(
        "desk.archive",
        Tainted::trusted(json!({ "q": "clear out 2023" })),
    )
    .terms(RunTerms::default().correlated("archive", &[key("ARC-2")]))
    .run()
    .await
    .expect("the run suspends on the approval rather than failing on the preview's size");

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let evidence = task
        .justification
        .evidence
        .iter()
        .map(Tainted::peek)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        evidence.len() < agentplane::runtime::PREVIEW_EVIDENCE_BYTES + 512,
        "the evidence was not bounded: {} bytes",
        evidence.len()
    );
    assert!(
        evidence.contains("truncated: showing"),
        "a bounded result must say it is one: {}",
        &evidence[evidence.len().saturating_sub(300)..]
    );
    assert!(
        evidence.contains("sha256"),
        "the whole answer must stay matchable against the journal: {}",
        &evidence[evidence.len().saturating_sub(300)..]
    );
}

/// One approval plane, parameterized by the protected-field rule under test.
///
/// The scripted model always proposes the same transfer; what varies across
/// the amendment tests below is only the discipline on `/recipient` and the
/// decision a reviewer answers with — so a difference in outcome is
/// attributable to exactly those two.
#[cfg(all(feature = "manifest", feature = "testkit"))]
fn approval_plane<T: agentplane::tools::Tool>(
    protected: &str,
) -> (
    Arc<Runtime>,
    Arc<RedbStore>,
    Arc<agentplane::testkit::FakeProvider>,
) {
    use agentplane::runtime::Agent;
    use agentplane::tools::ToolBox;

    let manifest = agentplane::manifest::Manifest::parse(&format!(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: {{ name: teller, version: "1.0.0" }}
spec:
  capabilities: {{ provides: [desk.pay] }}
  models: {{ privileged: {{ provider: fake, model: m-1 }} }}
  execution: {{ kind: tool-calling, max_turns: 4 }}
  security: {{ max_sensitivity_egress: internal }}
  oversight:
    approval: tools-only
    deadline: {{ name: payment-review, kind: hours, params: {{ n: 4 }} }}
  tools:
    - ref: tool://ledger/transfer
      mutates: true
      description: Move funds between accounts.
      requires_approval: true
      max_sensitivity: internal
      protected_fields:
{protected}
  budgets: {{}}
"#
    ))
    .expect("manifest");

    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_call_tool(
        "call_1",
        "ledger__transfer",
        json!({ "recipient": "AC-9", "amount": 250_000 }),
    );
    provider.will_say("done");

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<T>())
        .build();
    (rt, store, provider)
}

/// Approval binds to the call; it does not relabel the call's arguments.
///
/// The field demands a trusted author and the model is not one — so a person
/// merely waving the call through must leave it exactly as refusable as it
/// was. Anything else would make every approval a whole-value release nobody
/// recorded.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn an_approval_alone_does_not_make_the_arguments_trusted() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::tools::{Tool, ToolFailure};

    static POSTED: AtomicUsize = AtomicUsize::new(0);

    /// Move funds between accounts.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Transfer {
        /// Where the money goes.
        recipient: String,
        /// How much, in minor units.
        amount: i64,
    }

    #[async_trait::async_trait]
    impl Tool for Transfer {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "transfer";
        async fn call(self) -> Result<Value, ToolFailure> {
            POSTED.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "moved": self.amount, "to": self.recipient }))
        }
    }

    let (rt, store, _provider) =
        approval_plane::<Transfer>("        - path: /recipient\n          require_trusted: true");

    let run = rt
        .start("desk.pay", Tainted::trusted(json!({ "q": "pay AC-9" })))
        .terms(RunTerms::default().correlated("payment", &[key("AMEND-A")]))
        .run()
        .await
        .expect("the run suspends on the approval");
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    rt.decide_task(
        task.id,
        &Decision::approve(by("dana"), "looks fine to me"),
        &officer(),
    )
    .await
    .expect("the approval is recorded and the run resumes");

    let done = rt
        .recorded_outcome(run.run_id)
        .await
        .unwrap()
        .expect("the run concluded");
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        POSTED.load(Ordering::SeqCst),
        0,
        "an approval with no amendment relabelled the model's arguments, so a \
         value a person merely waved through reached a field that demands a \
         trusted author"
    );
}

/// A reviewer's amendment is the call that runs — trusted, and on the record.
///
/// The same fixture refuses the model's own value (the test above), so the
/// transfer landing at all is attributable to the amendment's authorship: a
/// person wrote these arguments into an authenticated decision bound to this
/// one call. Strict replay then reassembles the run — decision, substitution
/// and dispatch — without moving money again.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn a_reviewers_amendment_is_the_call_that_runs() {
    use std::sync::Mutex;

    use agentplane::tools::{Tool, ToolFailure};

    static SENT: Mutex<Vec<(String, i64)>> = Mutex::new(Vec::new());

    /// Move funds between accounts.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Transfer {
        /// Where the money goes.
        recipient: String,
        /// How much, in minor units.
        amount: i64,
    }

    #[async_trait::async_trait]
    impl Tool for Transfer {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "transfer";
        async fn call(self) -> Result<Value, ToolFailure> {
            SENT.lock().unwrap().push((self.recipient, self.amount));
            Ok(json!({ "moved": self.amount }))
        }
    }

    let (rt, store, _provider) =
        approval_plane::<Transfer>("        - path: /recipient\n          require_trusted: true");

    let run = rt
        .start("desk.pay", Tainted::trusted(json!({ "q": "pay AC-9" })))
        .terms(RunTerms::default().correlated("payment", &[key("AMEND-B")]))
        .run()
        .await
        .expect("the run suspends on the approval");
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    rt.decide_task(
        task.id,
        &Decision::approve(by("dana"), "use the settlement account, and cap it")
            .amend(json!({ "recipient": "AC-7", "amount": 100_000 })),
        &officer(),
    )
    .await
    .expect("the amended approval is recorded and the run resumes");

    let done = rt
        .recorded_outcome(run.run_id)
        .await
        .unwrap()
        .expect("the run concluded");
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        SENT.lock().unwrap().clone(),
        vec![("AC-7".to_owned(), 100_000)],
        "the dispatched call does not carry the reviewer's arguments — the \
         amendment was recorded as if it governed and the model's value ran"
    );

    let replayed = rt
        .replay(run.run_id, agentplane::runtime::Mode::Strict)
        .await
        .expect("strict replay");
    assert_eq!(replayed.status, RunStatus::Succeeded);
    assert_eq!(
        SENT.lock().unwrap().len(),
        1,
        "strict replay dispatched the amended call a second time"
    );
}

/// An amendment outside the tool's declared shape never dispatches.
///
/// The reviewer's channel is trusted, not schema-exempt: arguments only a
/// person could have written still have to be arguments the tool declares.
/// The refusal is reported to the model as an ordinary failed call — in the
/// runtime's words, never the reviewer's.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn a_malformed_amendment_never_dispatches() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::tools::{Tool, ToolFailure};

    static POSTED: AtomicUsize = AtomicUsize::new(0);

    /// Move funds between accounts.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Transfer {
        /// Where the money goes.
        recipient: String,
        /// How much, in minor units.
        amount: i64,
    }

    #[async_trait::async_trait]
    impl Tool for Transfer {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "transfer";
        async fn call(self) -> Result<Value, ToolFailure> {
            POSTED.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "moved": self.amount, "to": self.recipient }))
        }
    }

    let (rt, store, _provider) =
        approval_plane::<Transfer>("        - path: /recipient\n          require_trusted: true");

    let run = rt
        .start("desk.pay", Tainted::trusted(json!({ "q": "pay AC-9" })))
        .terms(RunTerms::default().correlated("payment", &[key("AMEND-C")]))
        .run()
        .await
        .expect("the run suspends on the approval");
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    rt.decide_task(
        task.id,
        &Decision::approve(by("dana"), "typo in a hurry")
            .amend(json!({ "recipient": 7, "amount": "lots" })),
        &officer(),
    )
    .await
    .expect("the decision is recorded and the run resumes");

    let done = rt
        .recorded_outcome(run.run_id)
        .await
        .unwrap()
        .expect("the run concluded");
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        POSTED.load(Ordering::SeqCst),
        0,
        "an amendment that does not fit the tool's declared arguments was \
         dispatched anyway"
    );
}

/// A source-bound field judges the amendment's channel like any other source.
///
/// `require_trusted` accepts any trusted author, a reviewer included; a
/// source rule names the exact mechanisms a value may come from, and the
/// decision channel is admitted only where the operator listed
/// `task:agent.approve_call`. An amendment sailing past a source rule the
/// operator never widened would be the blanket bypass this feature must not
/// be.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
async fn an_amendment_is_still_source_checked() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::tools::{Tool, ToolFailure};

    static POSTED: AtomicUsize = AtomicUsize::new(0);

    /// Move funds between accounts.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Transfer {
        /// Where the money goes.
        recipient: String,
        /// How much, in minor units.
        amount: i64,
    }

    #[async_trait::async_trait]
    impl Tool for Transfer {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "transfer";
        async fn call(self) -> Result<Value, ToolFailure> {
            POSTED.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "moved": self.amount, "to": self.recipient }))
        }
    }

    let (rt, store, _provider) = approval_plane::<Transfer>(
        "        - path: /recipient\n          allowed_sources: [model:fake/m-1]\n          max_sensitivity: internal",
    );

    let run = rt
        .start("desk.pay", Tainted::trusted(json!({ "q": "pay AC-9" })))
        .terms(RunTerms::default().correlated("payment", &[key("AMEND-D")]))
        .run()
        .await
        .expect("the run suspends on the approval");
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    rt.decide_task(
        task.id,
        &Decision::approve(by("dana"), "use the settlement account")
            .amend(json!({ "recipient": "AC-7", "amount": 100_000 })),
        &officer(),
    )
    .await
    .expect("the decision is recorded and the run resumes");

    let done = rt
        .recorded_outcome(run.run_id)
        .await
        .unwrap()
        .expect("the run concluded");
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        POSTED.load(Ordering::SeqCst),
        0,
        "an amendment bypassed a source-bound field — the decision channel \
         must be listed in allowed_sources before a reviewer's value may \
         stand there"
    );
}

/// **`requires_approval` is unreachable from a hand-written skill, and four
/// separate refusals are what make it so.**
///
/// The enforcement of `requires_approval` lives in the declarative behaviours.
/// `StepCtx::sink` — the path a hand-written skill calls a tool through — does
/// not consult it, and that is sound only because no manifest can put the two
/// together. Nothing stated that, and no test held it: the property is the
/// *conjunction* of rules in three files, each of which reads as being about
/// something else, so any one of them relaxing would open the gap in silence
/// and every existing test would still pass.
///
/// The chain, in the order a manifest hits it:
///
/// 1. a grant with `requires_approval` needs `spec.oversight` — otherwise it
///    claims a human is in the loop when nothing would ask one;
/// 2. `spec.oversight` needs `spec.execution` — a hand-written skill picks its
///    own moment to ask, so the runtime has nothing to apply;
/// 3. a declarative agent provides exactly **one** capability — so there is no
///    second name a hand-written skill could answer to;
/// 4. two skills may not claim one capability — so it cannot answer to the
///    declarative agent's own name either.
///
/// Together: an agent that can declare `requires_approval` runs its tools
/// through the behaviour that enforces it, and there is no seam for a skill.
///
/// **What this test covers, and what it therefore does not.** Links 1–3 are
/// parse-time and are asserted here. Link 4 is a *build*-time refusal
/// (`BuildError::CapabilityClaimedTwice`) and is held by
/// `tests/trust/manifest.rs`; it is named here because the argument is the
/// conjunction, and a reader checking whether the seam is really closed needs
/// all four — not because this function exercises it.
#[cfg(feature = "manifest")]
#[test]
fn requires_approval_cannot_reach_a_hand_written_skill() {
    fn refuse(yaml: &str, what: &str) -> String {
        agentplane::manifest::Manifest::parse(yaml)
            .err()
            .map_or_else(|| panic!("{what}"), |e| e.to_string())
    }

    // 1. The grant needs an oversight policy to ask under.
    let err = refuse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.pay] }
  tools:
    - ref: tool://ledger/transfer
      description: Move funds.
      requires_approval: true
  budgets: {}
"#,
        "a grant asking for a human with nobody to ask was accepted",
    );
    assert!(
        err.contains("oversight"),
        "the refusal must name the missing oversight policy, got: {err}"
    );

    // 2. An oversight policy needs a declarative behaviour to apply it — this
    //    is the link that keeps the pair off a hand-written agent.
    let err = refuse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.pay] }
  oversight:
    approval: tools-only
    deadline: { name: review, kind: hours, params: { n: 4 } }
  budgets: {}
"#,
        "oversight was accepted on an agent with no declarative behaviour",
    );
    assert!(
        err.contains("spec.oversight") && err.contains("hand-written"),
        "the refusal must say oversight is applied by a declarative agent, got: {err}"
    );

    // 3. A declarative agent answers to exactly one capability, so a skill
    //    cannot be given a second name on the same manifest.
    let err = refuse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.pay, desk.settle] }
  models: { privileged: { provider: fake, model: m-1 } }
  execution: { kind: tool-calling, max_turns: 4 }
  budgets: {}
"#,
        "a declarative agent was allowed to provide two capabilities",
    );
    assert!(
        err.contains("provides"),
        "the refusal must name the capability list, got: {err}"
    );

    // The positive half: the combination the chain *does* permit still parses,
    // so these are three specific refusals rather than a parser that rejects
    // anything resembling oversight.
    agentplane::manifest::Manifest::parse(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.pay] }
  models: { privileged: { provider: fake, model: m-1 } }
  execution: { kind: tool-calling, max_turns: 4 }
  oversight:
    approval: tools-only
    deadline: { name: review, kind: hours, params: { n: 4 } }
  tools:
    - ref: tool://ledger/transfer
      description: Move funds.
      requires_approval: true
      mutates: true
      protected_fields:
        - path: /amount
          allowed_sources: [model:fake/m-1]
          max_sensitivity: internal
  budgets: {}
"#,
    )
    .expect("the governed combination the chain permits was refused");
}

/// A planned step whose grant asks for a human waits, exactly as a loop call
/// does — and the reviewer sees the **resolved** arguments, references already
/// bound, because approving `$input/payee` would be approving a name rather
/// than a destination.
#[cfg(all(feature = "manifest", feature = "testkit"))]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn a_planned_step_waits_for_its_approval() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::runtime::Agent;
    use agentplane::tools::{Tool, ToolBox, ToolFailure};

    static PAID: AtomicUsize = AtomicUsize::new(0);

    /// Move funds between accounts.
    #[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
    struct Payout {
        /// Where the money goes.
        recipient: String,
        /// How much, in minor units.
        amount: i64,
    }

    #[async_trait::async_trait]
    impl Tool for Payout {
        const SERVER: &'static str = "ledger";
        const NAME: &'static str = "payout";
        async fn call(self) -> Result<Value, ToolFailure> {
            PAID.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "moved": self.amount, "to": self.recipient }))
        }
    }

    const YAML: &str = r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities: { provides: [desk.pay] }
  models: { privileged: { provider: fake, model: m-1 } }
  execution: { kind: planned, max_turns: 2 }
  oversight:
    approval: tools-only
    deadline: { name: payment-review, kind: hours, params: { n: 4 } }
  tools:
    - ref: tool://ledger/payout
      mutates: true
      description: Move funds between accounts.
      requires_approval: true
      protected_fields:
        - path: /recipient
          max_sensitivity: internal
        - path: /amount
          max_sensitivity: internal
  budgets: {}
"#;
    let manifest = agentplane::manifest::Manifest::parse(YAML).expect("manifest");

    let provider = agentplane::testkit::FakeProvider::new();
    provider.will_answer(agentplane::model::Completion {
        stopped: false,
        model: None,
        text: String::new(),
        structured: Some(json!({
            // `args` is JSON text on the wire: constrained decoding has no
            // free-form object, so a plan carrying one could not be asked for.
            "steps": [{
                "tool": "ledger__payout",
                "args": json!({ "recipient": "$input/payee", "amount": 250_000 })
                    .to_string(),
                "parse": null,
            }],
            "answer": null,
        })),
        tool_calls: Vec::new(),
        usage: agentplane::model::Usage::default(),
        stop_reason: Some("end_turn".to_owned()),
        truncated: false,
        continuation: None,
        reasoning: None,
        commentary: None,
        compacted: None,
    });

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .tasks(Arc::clone(&store) as Arc<dyn TaskStore>)
        .provider(
            "fake",
            Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
        )
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<Payout>())
        .build();

    rt.start(
        "desk.pay",
        Tainted::trusted(json!({ "payee": "treasury@example.com" })),
    )
    .terms(RunTerms::default().correlated("payment", &[key("PAY-2")]))
    .run()
    .await
    .expect("the run suspends on the approval");

    assert_eq!(
        PAID.load(Ordering::SeqCst),
        0,
        "the payout happened before anyone approved it"
    );

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let shown = &task.justification.proposed_action;
    assert_eq!(
        shown["tool"], "tool://ledger/payout",
        "the reviewer was not shown which tool would run: {shown}"
    );
    assert_eq!(
        shown["arguments"]["recipient"], "treasury@example.com",
        "the reviewer was shown the reference, not the destination it \
         resolves to: {shown}"
    );

    rt.decide_task(
        task.id,
        &Decision::reject(by("carol"), "not on the settlement list"),
        &officer(),
    )
    .await
    .expect("the rejection is recorded");

    assert_eq!(
        PAID.load(Ordering::SeqCst),
        0,
        "a refused planned step was dispatched anyway"
    );
}

/// A deadline transition journals the state it moved **from**, for that deadline.
///
/// `meet_deadline` and `cancel_deadline` both discard the prior state, so it
/// looks dead — but the effect's output is journaled, which is what lets an
/// auditor read *this obligation was Pending when it was met* rather than only
/// that it is Met now. Nothing tested it: a mutation flipping the lookup from
/// `d.name == name` to `!=` — picking some **other** deadline's state — survived
/// the whole suite.
///
/// Two obligations on one case, in different states, so the wrong lookup gives a
/// visibly wrong answer. With one deadline the mutation is unobservable, which
/// is exactly the fixture mistake that let it survive.
#[tokio::test]
async fn a_deadline_transition_records_the_state_that_deadline_moved_from() {
    use agentplane::core::DeadlineState;

    #[derive(Debug)]
    struct TwoWindows;

    #[async_trait::async_trait]
    impl Skill for TwoWindows {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("two-windows").provides("demo.windows")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("first", &DeadlineSpec::days(1), None).await?;
            cx.deadline("second", &DeadlineSpec::days(2), None).await?;
            // Move `first` out of Pending, so the two differ.
            cx.cancel_deadline("first").await?;
            // Now meet `second`: its prior state must be Pending, not
            // `first`'s Cancelled.
            cx.meet_deadline("second").await?;
            Ok(Outcome::done(Tainted::trusted(json!({}))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(TwoWindows)
        .build();

    let out = rt
        .start("demo.windows", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("windows", &[key("W-1")]))
        .run()
        .await
        .expect("run");
    assert_eq!(out.status, RunStatus::Succeeded);

    // The journaled outputs of the two transitions, in order.
    let records = store.read(out.run_id, 1).await.expect("read");
    // `EffectDone` carries the output; the *kind* is on the `EffectStarted`
    // that precedes it, so walk in order and attribute each completion to the
    // announcement it answers.
    let mut priors: Vec<DeadlineState> = Vec::new();
    let mut pending_kind: Option<String> = None;
    for record in &records {
        match record.kind() {
            RecordKind::EffectStarted { descriptor, .. } => {
                pending_kind = Some(descriptor.kind.clone());
            }
            RecordKind::EffectDone { output, .. } => {
                if pending_kind.as_deref() == Some("case.transition_deadline")
                    && let Ok(state) = serde_json::from_value::<DeadlineState>(output.clone())
                {
                    priors.push(state);
                }
                pending_kind = None;
            }
            _ => {}
        }
    }

    assert_eq!(
        priors,
        vec![DeadlineState::Pending, DeadlineState::Pending],
        "each transition must record the prior state of *its own* obligation; \
         reading another's makes the journal say a deadline moved from a state \
         it was never in"
    );

    let deadlines = store
        .deadlines(
            store
                .correlate(&[key("W-1")])
                .await
                .expect("correlate")
                .expect("case"),
        )
        .await
        .expect("deadlines");
    let state = |name: &str| {
        deadlines
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("no deadline {name}"))
            .state
    };
    assert_eq!(state("first"), DeadlineState::Cancelled);
    assert_eq!(state("second"), DeadlineState::Met);
}

/// A task proposal is sealed in the worklist — the copy an operator queries.
///
/// `proposed_action` is the most specific caller data in the system: for a
/// payment approval it is the amount and the destination account. The journal
/// seals its copy; without this the worklist keeps a readable one. `summary`
/// stays readable on purpose — it is the line a reviewer reads in a queue, and
/// a worklist of unreadable rows helps nobody.
#[cfg(feature = "keyring")]
#[tokio::test]
async fn a_task_proposal_is_sealed_in_the_worklist() {
    use agentplane::journal::payload;
    use agentplane::keyring::SealedTasks;
    use agentplane::testkit::MemoryKeyRing;

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let keys = Arc::new(MemoryKeyRing::default());
    let sealed = SealedTasks::wrap(
        Arc::clone(&store) as Arc<dyn TaskStore>,
        Arc::clone(&keys) as Arc<dyn agentplane::keyring::KeyRing>,
        agentplane::core::TenantId::default(),
    );
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .tasks(Arc::clone(&sealed) as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();

    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("SEAL-1")]))
        .run()
        .await
        .unwrap();

    // Through the wrapper: the reviewer sees the real proposal.
    let queued = sealed.queue(&officer(), 10).await.unwrap();
    assert_eq!(queued.len(), 1, "the task did not reach the queue");
    assert_eq!(
        queued[0].justification.proposed_action["amount_eur"], 4200,
        "the proposal did not open for the reviewer"
    );

    // In the store: sealed, and the amount is not in the bytes.
    let raw = store.task(queued[0].id).await.unwrap().expect("stored");
    assert!(
        payload::is_sealed(&raw.justification.proposed_action),
        "the proposal reached the worklist in the clear: {}",
        raw.justification.proposed_action
    );
    assert!(
        !raw.justification
            .proposed_action
            .to_string()
            .contains("4200"),
        "the amount is in the stored bytes"
    );
    // The summary stays readable, which is what keeps a queue usable.
    assert!(raw.justification.summary.peek().contains("deviation"));
}

/// **Who approved survives the erasure that destroys what they said.**
///
/// A governed wait is an effect whose output is the inbound event, so the
/// whole decision — verdict, reason, amendment — travels as `EffectDone.output`,
/// and that field is sealed. Erase the case's key the way a retention pass
/// does and the chain stays readable, verifiable and auditable while the
/// payload goes. The reason *must* go: it is free text over the caller's
/// values. The approver must not, and the rest of the run vocabulary already
/// agrees — `RunCancelled`, `QuarantineDecided`, `AuthorityWithheld`,
/// `BreakGlass` and `EffectReconciled` all name their operator in the clear.
/// This is the one act that lets a run carry on rather than stopping it, and
/// it was the only one whose attribution a lawful erasure destroyed.
#[cfg(all(feature = "keyring", feature = "testkit"))]
#[tokio::test]
async fn the_approver_outlives_an_erasure_of_what_they_said() {
    use agentplane::core::TenantId;

    let raw = Arc::new(RedbStore::open_in_memory().unwrap());
    let keys = Arc::new(agentplane::testkit::MemoryKeyRing::default());
    let tenant = TenantId::default();
    let rt = Runtime::builder(raw.clone() as Arc<dyn JournalStore>)
        .tenant(tenant.clone())
        .cases(raw.clone() as Arc<dyn CaseStore>)
        .events(raw.clone() as Arc<dyn EventStore>)
        .tasks(raw.clone() as Arc<dyn TaskStore>)
        .keyring(keys.clone() as Arc<dyn agentplane::keyring::KeyRing>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();

    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-9")]))
        .run()
        .await
        .unwrap();

    let task = rt
        .tasks()
        .unwrap()
        .queue(&officer(), 10)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let case = task.case.unwrap();
    rt.decide_task(
        task.id,
        &Decision::approve(by("alice"), "the meter reading checks out"),
        &officer(),
    )
    .await
    .unwrap();

    // A lawful erasure of this matter: the retention pass destroys the key.
    let ring: Arc<dyn agentplane::keyring::KeyRing> = keys.clone();
    ring.destroy(
        &agentplane::keyring::scope(&tenant, &case.to_string()),
        agentplane::core::Timestamp::from_unix_timestamp(1_800_000_000).unwrap(),
        "retention",
    )
    .await
    .unwrap();

    let after = rt.store().read(out.run_id, 1).await.unwrap();

    // The chain is still checkable with the payloads gone — the property the
    // whole sealing design exists to keep.
    rt.store().verify(out.run_id).await.expect("chain intact");

    let decided = after
        .iter()
        .find_map(|r| match r.kind() {
            RecordKind::EffectDone { by, .. } => by.clone(),
            _ => None,
        })
        .expect("the approver is on the record after the payload is gone");
    assert_eq!(decided.actor(), "alice");
    assert_eq!(decided.basis().as_str(), "asserted");

    // And what they *said* is gone, which is the other half of the guarantee.
    let text = format!("{after:?}");
    assert!(
        !text.contains("the meter reading checks out"),
        "the erasure did not reach the reason the approver gave"
    );
}

/// **Who asked for a run survives the erasure of what they asked for.** The
/// four-eyes exclusion reads `RunAdmitted.admitted_by` on every task the run
/// opens, so it stays clear while the input beside it is sealed and erased.
#[cfg(all(feature = "keyring", feature = "testkit"))]
#[tokio::test]
async fn the_initiator_outlives_an_erasure() {
    use agentplane::core::TenantId;
    use agentplane::runtime::RunTerms;

    let raw = Arc::new(RedbStore::open_in_memory().unwrap());
    let keys = Arc::new(agentplane::testkit::MemoryKeyRing::default());
    let tenant = TenantId::default();
    let rt = Runtime::builder(raw.clone() as Arc<dyn JournalStore>)
        .tenant(tenant.clone())
        .cases(raw.clone() as Arc<dyn CaseStore>)
        .events(raw.clone() as Arc<dyn EventStore>)
        .tasks(raw.clone() as Arc<dyn TaskStore>)
        .keyring(keys.clone() as Arc<dyn agentplane::keyring::KeyRing>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();

    let run = rt
        .start(
            "demo.refund",
            Tainted::trusted(json!({ "secret": "the customer's account" })),
        )
        .terms(
            RunTerms::default()
                .correlated("dispute", &[key("INV-10")])
                .admitted_by("carol"),
        )
        .run()
        .await
        .unwrap()
        .run_id;
    let task = rt
        .tasks()
        .unwrap()
        .queue(&officer(), 10)
        .await
        .unwrap()
        .pop()
        .unwrap();

    let ring: Arc<dyn agentplane::keyring::KeyRing> = keys.clone();
    ring.destroy(
        &agentplane::keyring::scope(&tenant, &task.case.unwrap().to_string()),
        agentplane::core::Timestamp::from_unix_timestamp(1_800_000_000).unwrap(),
        "retention",
    )
    .await
    .unwrap();

    let after = rt.store().read(run, 1).await.unwrap();
    rt.store().verify(run).await.expect("chain intact");
    let admitted_by = after
        .iter()
        .find_map(|r| match r.kind() {
            RecordKind::RunAdmitted { admitted_by, .. } => Some(admitted_by.clone()),
            _ => None,
        })
        .expect("the run was admitted");
    assert_eq!(admitted_by.as_deref(), Some("carol"));
    assert!(
        !format!("{after:?}").contains("the customer's account"),
        "the erasure did not reach the input"
    );
}

// ── An approval binds to what was proposed ──────────────────────────────────

/// A task store whose rows are not what the run wrote: every task it opens has
/// its proposed amount rewritten, as an edit in the database between proposal
/// and decision would leave it — or, with [`Edit::AtRead`], every read of a
/// task sees the rewrite while a claim returns the stored row, as a row edited
/// between a decider's read and their claim would.
#[derive(Debug)]
struct Tampered(Arc<RedbStore>, Value, Edit);

#[derive(Debug, PartialEq)]
enum Edit {
    AtOpen,
    AtRead,
}

#[async_trait::async_trait]
impl TaskStore for Tampered {
    async fn open(
        &self,
        task: &agentplane::core::Task,
    ) -> Result<agentplane::core::Task, agentplane::core::StoreError> {
        let mut edited = task.clone();
        if self.2 == Edit::AtOpen {
            edited.justification.proposed_action = self.1.clone();
        }
        self.0.open(&edited).await
    }
    async fn task(
        &self,
        id: TaskId,
    ) -> Result<Option<agentplane::core::Task>, agentplane::core::StoreError> {
        let mut row = self.0.task(id).await?;
        if self.2 == Edit::AtRead
            && let Some(row) = row.as_mut()
        {
            row.justification.proposed_action = self.1.clone();
        }
        Ok(row)
    }
    async fn claim(
        &self,
        id: TaskId,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<agentplane::core::Task, agentplane::core::ClaimError> {
        self.0.claim(id, actor, roles, now).await
    }
    async fn release(&self, id: TaskId, actor: &str) -> Result<(), agentplane::core::ClaimError> {
        self.0.release(id, actor).await
    }
    async fn take_over(
        &self,
        id: TaskId,
        from: &str,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<agentplane::core::Task, agentplane::core::ClaimError> {
        self.0.take_over(id, from, actor, roles, now).await
    }
    async fn set_state(
        &self,
        id: TaskId,
        state: TaskState,
    ) -> Result<bool, agentplane::core::StoreError> {
        self.0.set_state(id, state).await
    }
    async fn withdraw_run(
        &self,
        run: agentplane::core::RunId,
        awaited: &[TaskId],
    ) -> Result<usize, agentplane::core::StoreError> {
        self.0.withdraw_run(run, awaited).await
    }
    async fn escalate(
        &self,
        id: TaskId,
    ) -> Result<agentplane::core::Task, agentplane::core::StoreError> {
        self.0.escalate(id).await
    }
    async fn held(
        &self,
        actor: &str,
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.held(actor, limit).await
    }
    async fn queue(
        &self,
        roles: &[String],
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.queue(roles, limit).await
    }
    async fn for_case(
        &self,
        case: agentplane::core::CaseId,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.for_case(case).await
    }
    async fn open_count(&self) -> Result<u64, agentplane::core::StoreError> {
        self.0.open_count().await
    }
    async fn overdue(
        &self,
        now: agentplane::core::Timestamp,
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.overdue(now, limit).await
    }
}

/// A reviewer who approved €42 has not approved €4,200.
///
/// The run proposes one action and the reviewer reads another from the store;
/// the decision comes back `approved` either way. Acting on it dispatches
/// arguments no person saw — the approval-loop hijack, where what is reviewed
/// and what is performed are two different rows. The approval names the
/// digest of what the decider was shown, and the run refuses one that is not
/// the task it proposed.
#[tokio::test]
async fn an_approval_of_an_edited_task_does_not_authorize_the_original() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(Arc::new(Tampered(
            Arc::clone(&store),
            json!({ "action": "refund", "amount_eur": 42 }),
            Edit::AtOpen,
        )) as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-LOOP")]))
        .run()
        .await
        .unwrap();

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    assert_eq!(
        task.justification.proposed_action["amount_eur"], 42,
        "the fixture must show the reviewer the edited row"
    );
    rt.decide_task(
        task.id,
        &Decision::approve(by("alice"), "a small refund, fine"),
        &officer(),
    )
    .await
    .expect("the decision itself is recorded");

    let records = store.read(out.run_id, 1).await.unwrap();
    let concluded = records.iter().find_map(|r| match r.kind() {
        RecordKind::RunConcluded {
            outcome, reason, ..
        } => Some((outcome.clone(), reason.clone().unwrap_or_default())),
        _ => None,
    });
    let (outcome, reason) = concluded.expect("the run must conclude rather than wait on");
    assert_eq!(
        outcome, "failed",
        "the run acted on an approval of a task it never proposed"
    );
    assert!(
        reason.contains("approval does not name the task this run proposed"),
        "the run failed for some other reason: {reason}"
    );
    assert!(
        reason.contains("something the journal does not hold"),
        "the refusal hides the cause a skill author can fix: {reason}"
    );
}

/// **A decision naming a version of the task that is not the row's is refused,
/// and leaves nothing behind.** Compared before the claim, so an escalated
/// task stays escalated rather than being claimed and released open.
#[tokio::test]
async fn a_stale_digest_is_refused_and_nothing_is_recorded() {
    use agentplane::core::{Digest, RuntimeError};

    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-STALE")]))
            .run()
            .await
            .unwrap();
    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let before = f.store.read(out.run_id, 1).await.unwrap().len();
    let stale = Digest::of(b"another version");

    for escalated in [false, true] {
        if escalated {
            f.store.escalate(task.id).await.unwrap();
        }
        let row = f.store.task(task.id).await.unwrap().unwrap();
        for decision in [
            Decision::approve(by("alice"), "fine"),
            Decision::reject(by("alice"), "no"),
        ] {
            let refused =
                f.rt.decide_task_at(task.id, &decision, &row.candidate_roles, Some(stale))
                    .await;
            assert!(
                matches!(refused, Err(RuntimeError::TaskChanged { .. })),
                "a decision on a version the row no longer holds was not refused: {refused:?}"
            );
            let after = f.store.task(task.id).await.unwrap().unwrap();
            assert_eq!(
                (after.state, after.assignee.as_deref()),
                (row.state, row.assignee.as_deref()),
                "a refused decision moved the task"
            );
        }
    }
    assert_eq!(
        f.store.read(out.run_id, 1).await.unwrap().len(),
        before,
        "a refused decision reached the journal"
    );

    let row = f.store.task(task.id).await.unwrap().unwrap();
    f.rt.decide_task_at(
        task.id,
        &Decision::reject(by("alice"), "no"),
        &row.candidate_roles,
        Some(row.justification.digest()),
    )
    .await
    .expect("a decision naming the row's own version is recorded");
}

/// **A row that changes between the decider's read and their claim is refused,
/// and the claim this call took is released** — while a claim the decider
/// already held is left with them.
#[tokio::test]
async fn a_row_changed_under_the_claim_is_refused_and_released() {
    use agentplane::core::RuntimeError;

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(Arc::new(Tampered(
            Arc::clone(&store),
            json!({ "action": "refund", "amount_eur": 42 }),
            Edit::AtRead,
        )) as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-RACE")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let read = rt.tasks().unwrap().task(task.id).await.unwrap().unwrap();
    let before = store.read(out.run_id, 1).await.unwrap().len();

    for held in [false, true] {
        if held {
            store
                .claim(task.id, "alice", &officer(), Timestamp::now_utc())
                .await
                .unwrap();
        }
        let refused = rt
            .decide_task_at(
                task.id,
                &Decision::reject(by("alice"), "no"),
                &officer(),
                Some(read.justification.digest()),
            )
            .await;
        assert!(
            matches!(refused, Err(RuntimeError::TaskChanged { .. })),
            "a decision on a row that changed under its claim was recorded: {refused:?}"
        );
        let after = store.task(task.id).await.unwrap().unwrap();
        assert_eq!(
            after.assignee.as_deref(),
            held.then_some("alice"),
            "the claim was not left as it was before the decision"
        );
    }
    assert_eq!(store.read(out.run_id, 1).await.unwrap().len(), before);
}

/// A proposal the deciding plane cannot open is not approvable there.
///
/// Two ways a plane meets one: a terminal holding no key ring reads a sealed
/// row, and any plane reads a row whose case key an erasure destroyed. An
/// approval recorded over either is an approval of arguments nobody was
/// shown, so it is refused — in a class of its own, naming why — and the task
/// stays open; a rejection, which refuses the unseen, still goes through.
#[cfg(all(feature = "keyring", feature = "testkit"))]
#[tokio::test]
async fn a_proposal_this_plane_cannot_open_is_not_approved() {
    use agentplane::core::{RuntimeError, TenantId, Withheld};
    use agentplane::keyring::KeyRing;

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let ring = Arc::new(agentplane::testkit::MemoryKeyRing::default()) as Arc<dyn KeyRing>;
    let plane = |keys: Option<&Arc<dyn KeyRing>>| {
        let builder = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
            .cases(store.clone() as Arc<dyn CaseStore>)
            .events(store.clone() as Arc<dyn EventStore>)
            .tasks(store.clone() as Arc<dyn TaskStore>)
            .skill(ProposesRefund::new(Expiry::Deny));
        match keys {
            Some(keys) => builder.keyring(Arc::clone(keys)).build(),
            None => builder.build(),
        }
    };
    let sealed = plane(Some(&ring));
    sealed
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-SEALED")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();

    // A terminal: the same store, no ring.
    let refused = plane(None)
        .decide_task(
            task.id,
            &Decision::approve(by("alice"), "looks fine"),
            &officer(),
        )
        .await
        .expect_err("an approval of a proposal nobody could read was recorded");
    assert!(
        matches!(
            refused,
            RuntimeError::ProposalWithheld {
                reason: Withheld::Sealed,
                ..
            }
        ),
        "{refused}"
    );
    assert_eq!(
        store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Open,
        "the refusal must leave the task for a surface that can show it"
    );

    // The case erased: even the plane holding the ring cannot show it now.
    ring.destroy(
        &agentplane::core::erasure_scope(
            &TenantId::default(),
            &task.case.expect("the task's case").to_string(),
        ),
        time::OffsetDateTime::now_utc(),
        "erased on request",
    )
    .await
    .expect("destroy");
    let refused = sealed
        .decide_task(
            task.id,
            &Decision::approve(by("alice"), "looks fine"),
            &officer(),
        )
        .await
        .expect_err("an approval of an erased proposal was recorded");
    assert!(
        matches!(
            refused,
            RuntimeError::ProposalWithheld {
                reason: Withheld::Erased,
                ..
            }
        ),
        "{refused}"
    );

    // A rejection needs no proposal. Taken on a terminal — no ring, and no
    // agent to resume the run with, so the answer is recorded and waits.
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .build()
        .decide_task(
            task.id,
            &Decision::reject(by("alice"), "cannot see it, so no"),
            &officer(),
        )
        .await
        .expect("a rejection of the unseen is safe and recorded");
}

/// **Clear arguments spelled like the sealed marker are approvable.**
///
/// Whether a proposal is withheld is the store's out-of-band answer, never
/// the proposal's shape. Read from the shape, untrusted input could put
/// `{"$sealed": "…"}` in a proposal's arguments and leave every reviewer
/// unable to approve it, on every plane, ring or no ring.
#[tokio::test]
async fn an_argument_spelled_like_the_marker_is_approvable() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(Arc::new(Tampered(
            Arc::clone(&store),
            json!({ "$sealed": "AAECAwQFBgc=" }),
            Edit::AtOpen,
        )) as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-MARKER")]))
        .run()
        .await
        .unwrap();

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    assert_eq!(task.withheld, None, "nothing sealed this row");
    rt.decide_task(
        task.id,
        &Decision::approve(by("alice"), "looks fine"),
        &officer(),
    )
    .await
    .expect("arguments spelled like the marker made the task unapprovable");
}

// ── A decision and an expiry race to settle one task ────────────────────────

/// A task store whose first settlement to one state never lands, standing in
/// for the settler that died between delivering its answer and writing the
/// state. Later settlements land, as a retry's or a sweep's would.
#[derive(Debug)]
struct Interrupted(Arc<RedbStore>, TaskState, std::sync::atomic::AtomicBool);

#[async_trait::async_trait]
impl TaskStore for Interrupted {
    async fn open(
        &self,
        task: &agentplane::core::Task,
    ) -> Result<agentplane::core::Task, agentplane::core::StoreError> {
        self.0.open(task).await
    }
    async fn task(
        &self,
        id: TaskId,
    ) -> Result<Option<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.task(id).await
    }
    async fn claim(
        &self,
        id: TaskId,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<agentplane::core::Task, agentplane::core::ClaimError> {
        self.0.claim(id, actor, roles, now).await
    }
    async fn release(&self, id: TaskId, actor: &str) -> Result<(), agentplane::core::ClaimError> {
        self.0.release(id, actor).await
    }
    async fn take_over(
        &self,
        id: TaskId,
        from: &str,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<agentplane::core::Task, agentplane::core::ClaimError> {
        self.0.take_over(id, from, actor, roles, now).await
    }
    async fn set_state(
        &self,
        id: TaskId,
        state: TaskState,
    ) -> Result<bool, agentplane::core::StoreError> {
        // The settler died between its answer and its settlement.
        if state == self.1 && !self.2.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Ok(true);
        }
        self.0.set_state(id, state).await
    }
    async fn withdraw_run(
        &self,
        run: agentplane::core::RunId,
        awaited: &[TaskId],
    ) -> Result<usize, agentplane::core::StoreError> {
        self.0.withdraw_run(run, awaited).await
    }
    async fn escalate(
        &self,
        id: TaskId,
    ) -> Result<agentplane::core::Task, agentplane::core::StoreError> {
        self.0.escalate(id).await
    }
    async fn held(
        &self,
        actor: &str,
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.held(actor, limit).await
    }
    async fn queue(
        &self,
        roles: &[String],
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.queue(roles, limit).await
    }
    async fn for_case(
        &self,
        case: agentplane::core::CaseId,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.for_case(case).await
    }
    async fn open_count(&self) -> Result<u64, agentplane::core::StoreError> {
        self.0.open_count().await
    }
    async fn overdue(
        &self,
        now: agentplane::core::Timestamp,
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.overdue(now, limit).await
    }
}

/// A task store whose claim is followed, before the answer lands, by the
/// run concluding: the task withdrawn and the run's waits retired.
#[derive(Debug)]
struct WithdrawnAfterClaim(Arc<RedbStore>);

#[async_trait::async_trait]
impl TaskStore for WithdrawnAfterClaim {
    async fn open(
        &self,
        task: &agentplane::core::Task,
    ) -> Result<agentplane::core::Task, agentplane::core::StoreError> {
        self.0.open(task).await
    }
    async fn task(
        &self,
        id: TaskId,
    ) -> Result<Option<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.task(id).await
    }
    async fn claim(
        &self,
        id: TaskId,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<agentplane::core::Task, agentplane::core::ClaimError> {
        // The decider's claim lands; then the run concludes, withdrawing the
        // task and retiring its waits, before the answer is delivered.
        let claimed = self.0.claim(id, actor, roles, now).await?;
        self.0
            .withdraw_run(claimed.run, &[id])
            .await
            .expect("withdraw");
        EventStore::unsubscribe_run(self.0.as_ref(), claimed.run, &[])
            .await
            .expect("retire the waits");
        Ok(claimed)
    }
    async fn release(&self, id: TaskId, actor: &str) -> Result<(), agentplane::core::ClaimError> {
        self.0.release(id, actor).await
    }
    async fn take_over(
        &self,
        id: TaskId,
        from: &str,
        actor: &str,
        roles: &[String],
        now: Timestamp,
    ) -> Result<agentplane::core::Task, agentplane::core::ClaimError> {
        self.0.take_over(id, from, actor, roles, now).await
    }
    async fn set_state(
        &self,
        id: TaskId,
        state: TaskState,
    ) -> Result<bool, agentplane::core::StoreError> {
        self.0.set_state(id, state).await
    }
    async fn withdraw_run(
        &self,
        run: agentplane::core::RunId,
        awaited: &[TaskId],
    ) -> Result<usize, agentplane::core::StoreError> {
        self.0.withdraw_run(run, awaited).await
    }
    async fn escalate(
        &self,
        id: TaskId,
    ) -> Result<agentplane::core::Task, agentplane::core::StoreError> {
        self.0.escalate(id).await
    }
    async fn held(
        &self,
        actor: &str,
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.held(actor, limit).await
    }
    async fn queue(
        &self,
        roles: &[String],
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.queue(roles, limit).await
    }
    async fn for_case(
        &self,
        case: agentplane::core::CaseId,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.for_case(case).await
    }
    async fn open_count(&self) -> Result<u64, agentplane::core::StoreError> {
        self.0.open_count().await
    }
    async fn overdue(
        &self,
        now: agentplane::core::Timestamp,
        limit: usize,
    ) -> Result<Vec<agentplane::core::Task>, agentplane::core::StoreError> {
        self.0.overdue(now, limit).await
    }
}

/// **A decision that lost to the run's conclusion is refused, not reported
/// delivered.** The decider's claim landed; the run then concluded and
/// withdrew the task; the answer found no waiting run. Telling the decider
/// it was recorded would leave them believing an approval reached a run that
/// never saw it.
#[tokio::test]
async fn a_decision_that_lost_to_the_runs_conclusion_is_refused() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(Arc::new(WithdrawnAfterClaim(Arc::clone(&store))) as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-LOST")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap()[0].clone();
    match rt
        .decide_task(
            task.id,
            &Decision::approve(by("alice"), "justified"),
            &officer(),
        )
        .await
    {
        Err(agentplane::core::RuntimeError::TaskClaim(
            agentplane::core::ClaimError::NotPending { task: refused, .. },
        )) => assert_eq!(refused, task.id),
        other => panic!("a decision no run received was reported as {other:?}"),
    }
}

fn racing(drops: TaskState) -> (Arc<RedbStore>, Arc<Runtime>) {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(Arc::new(Interrupted(
            Arc::clone(&store),
            drops,
            std::sync::atomic::AtomicBool::new(false),
        )) as Arc<dyn TaskStore>)
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    (store, rt)
}

/// **An expiry that lost the race to a decision does not settle the task.**
///
/// The reviewer's approval reached the run first, and the reviewer has not yet
/// written `completed`. The sweep's expiry is then a duplicate answer the run
/// never consumed, and marking the task `expired` would leave the worklist
/// saying the window lapsed over a run that acted on a person's approval.
#[tokio::test]
async fn an_expiry_that_lost_to_a_decision_does_not_settle_the_task() {
    let (store, rt) = racing(TaskState::Completed);
    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-RACE-A")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap()[0].clone();

    let approve = Decision::approve(by("alice"), "the dispute is justified");
    rt.decide_task(task.id, &approve, &officer()).await.unwrap();

    let later = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    let report = rt
        .sweep(later, std::time::Duration::from_hours(8760))
        .await
        .unwrap();
    assert_eq!(
        report.tasks_expired, 0,
        "the sweep counted an expiry the run never consumed"
    );
    assert_ne!(
        store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Expired,
        "the worklist says the window lapsed while run {} acted on alice's approval",
        out.run_id
    );
}

/// **A decision that lost the race to an expiry is refused, not recorded.**
///
/// The sweep's expiry reached the run first and has not yet written
/// `expired`. The reviewer's claim still succeeds, and their answer is a
/// duplicate the run never consumed: reporting it delivered, and writing
/// `completed`, would leave the worklist naming a decider whose approval
/// nothing acted on.
#[tokio::test]
async fn a_decision_that_lost_to_an_expiry_is_refused() {
    let (store, rt) = racing(TaskState::Expired);
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-RACE-B")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap()[0].clone();

    let later = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    rt.sweep(later, std::time::Duration::from_hours(8760))
        .await
        .unwrap();

    let approve = Decision::approve(by("alice"), "the dispute is justified");
    match rt.decide_task(task.id, &approve, &officer()).await {
        Err(agentplane::core::RuntimeError::TaskClaim(
            agentplane::core::ClaimError::AlreadyAnswered { task: refused },
        )) => assert_eq!(refused, task.id),
        other => panic!(
            "a decision the run never consumed was answered {other:?} — the reviewer is \
             told their approval landed on a run that acted on the expiry"
        ),
    }
    assert_ne!(
        store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Completed,
        "the worklist names alice as the decider of a task the expiry answered"
    );
}

/// **A cancelled run's unanswered task is withdrawn.**
///
/// Nobody can answer a task whose run is sealed. Left open, it stays in the
/// queue for a reviewer to spend a decision on, counts in the backlog, and its
/// expiry is later delivered to a run that cannot consume it.
#[tokio::test]
async fn a_cancelled_runs_open_task_is_withdrawn() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-CANCEL")]))
            .run()
            .await
            .unwrap();
    let task = f.store.queue(&officer(), 10).await.unwrap()[0].clone();

    f.rt.request_cancel(out.run_id, &by("ops"), "the dispute was withdrawn")
        .await
        .unwrap();

    assert_eq!(
        f.store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Withdrawn,
        "a cancelled run's task is still offered for a decision no answer can reach"
    );
    assert_eq!(f.store.queue(&officer(), 10).await.unwrap(), []);
}

/// **An expiry that meets an answer already given settles the task once.**
///
/// The reviewer's answer was delivered and its settlement lost. The sweep's
/// expiry is then a duplicate; skipped without settling, the task stayed
/// pending and overdue, and every tick wrote a fresh `TaskExpired` note for
/// an expiry that never applied. The answer on the buffer names who gave it,
/// so the sweep settles the task to that answer's state and says its own did
/// not apply.
#[tokio::test]
async fn an_expiry_meeting_a_given_answer_settles_the_task_once() {
    use agentplane::core::SweptAction;
    let (store, rt) = racing(TaskState::Completed);
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-RACE-C")]))
        .run()
        .await
        .unwrap();
    let task = store.queue(&officer(), 10).await.unwrap()[0].clone();
    rt.decide_task(
        task.id,
        &Decision::approve(by("alice"), "justified"),
        &officer(),
    )
    .await
    .unwrap();

    let later = Timestamp::now_utc() + std::time::Duration::from_hours(720);
    let mut expired_notes = 0;
    let mut not_applied = 0;
    for _ in 0..2 {
        let report = rt
            .sweep(later, std::time::Duration::from_hours(8760))
            .await
            .unwrap();
        assert_eq!(report.tasks_expired, 0, "{report:?}");
        if let Some(run) = report.record {
            for record in store.read(run, 1).await.unwrap() {
                if let RecordKind::Swept {
                    subject, action, ..
                } = record.kind()
                    && *subject == task.id.to_hex()
                {
                    match action {
                        SweptAction::TaskExpired => expired_notes += 1,
                        SweptAction::NotApplied => not_applied += 1,
                        _ => {}
                    }
                }
            }
        }
    }
    assert_eq!(
        store.task(task.id).await.unwrap().unwrap().state,
        TaskState::Completed,
        "the task alice answered was left pending"
    );
    assert!(
        expired_notes <= 1,
        "the sweep wrote {expired_notes} expiry notes for an expiry that never applied"
    );
    assert_eq!(
        not_applied, expired_notes,
        "an expiry note stands uncorrected"
    );
}

/// **The person a run acts for cannot approve it either.**
///
/// A served caller admits the run for somebody: the admitting identity is the
/// peer service, while the chain names the person at its root and the
/// workload acting for them. Barring only the admitter lets the owner — or the
/// workload acting as them — decide their own task, one party on both sides of
/// the review.
#[tokio::test]
async fn the_person_a_run_acts_for_cannot_approve_it() {
    use agentplane::core::{ClaimError, Delegation, Principal, RuntimeError, Scope};
    use agentplane::runtime::RunTerms;

    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let chain = Delegation::root(Principal::new("user:alice", Scope::root()))
        .delegate(Principal::new("svc:billing", Scope::root()))
        .expect("a narrower link");
    f.rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(
            RunTerms::acting_as(chain)
                .correlated("dispute", &[key("INV-77")])
                .admitted_by("peer:front-office"),
        )
        .run()
        .await
        .expect("the run suspends on the task");

    let task = f.store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    for party in ["peer:front-office", "user:alice", "svc:billing"] {
        let refused =
            f.rt.decide_task(
                task.id,
                &Decision::approve(by(party), "fine by me"),
                &officer(),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(RuntimeError::TaskClaim(ClaimError::Excluded { ref actor })) if actor == party
            ),
            "{party} decided a task of a run acting for them: {refused:?}"
        );
    }
    f.rt.decide_task(
        task.id,
        &Decision::approve(by("carol"), "a second pair of eyes"),
        &officer(),
    )
    .await
    .expect("anyone else with the role may decide");
}

/// **The plane's own principals may approve a run the embedder started.**
///
/// A run the embedder starts acts under the plane's own chain, and nobody on
/// that chain asked for it: barring them would stop the operator whose
/// identity is the plane's root from approving any of the plane's tasks.
#[tokio::test]
async fn the_planes_own_principal_may_approve_a_run_the_embedder_started() {
    use agentplane::core::{Delegation, Principal, Scope};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .acting_as(Delegation::root(Principal::new("ops:root", Scope::root())))
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-78")]))
        .run()
        .await
        .expect("the run suspends on the task");

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    rt.decide_task(
        task.id,
        &Decision::approve(by("ops:root"), "the plane's operator reviews it"),
        &officer(),
    )
    .await
    .expect("the plane's own principal did not ask for the run");
}

/// **A caller presenting the plane's own chain is still the one who asked.**
///
/// Whether a run acts as the plane is recorded at admission. A served caller
/// whose chain happens to equal the plane's is a caller, and the person at its
/// root may not approve the run they asked for.
#[tokio::test]
async fn a_caller_presenting_the_planes_chain_cannot_approve_its_run() {
    use agentplane::core::{ClaimError, Delegation, Principal, RuntimeError, Scope};
    use agentplane::runtime::RunTerms;

    let own = Delegation::root(Principal::new("ops:root", Scope::root()));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .acting_as(own.clone())
        .skill(ProposesRefund::new(Expiry::Deny))
        .build();
    rt.start("demo.refund", Tainted::trusted(json!({})))
        .terms(
            RunTerms::acting_as(own)
                .correlated("dispute", &[key("INV-79")])
                .admitted_by("peer:front-office"),
        )
        .run()
        .await
        .expect("the run suspends on the task");

    let task = store.queue(&officer(), 10).await.unwrap().pop().unwrap();
    let refused = rt
        .decide_task(
            task.id,
            &Decision::approve(by("ops:root"), "my own request"),
            &officer(),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(RuntimeError::TaskClaim(ClaimError::Excluded { ref actor })) if actor == "ops:root"
        ),
        "the person a caller's run acts for decided it because their chain equals the plane's: \
         {refused:?}"
    );
}

// ── Questions ───────────────────────────────────────────────────────────────

/// Asks which currency to refund in, from two choices.
#[derive(Debug)]
struct AsksCurrency;

#[async_trait::async_trait]
impl Skill for AsksCurrency {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("asks-currency").provides("demo.currency")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.deadline("answer", &DeadlineSpec::days(2), None).await?;
        let spec = TaskSpec::question(
            "refund-currency",
            Tainted::trusted("Refund in which currency?".to_owned()),
            "answer",
        )
        .choices(["EUR", "USD"])
        .role("compliance-officer");
        let answer = cx.question(&spec).await?;
        Ok(Outcome::done(Tainted::trusted(json!({
            "answer": answer.as_ref().map(|a| a.peek().clone()),
            "trusted": answer.as_ref().map(|a| a.label().trust == agentplane::core::Trust::Trusted),
            "provenance": answer.as_ref().map(|a| a.label().provenance.iter().map(ToString::to_string).collect::<Vec<_>>()),
        }))))
    }
}

fn question_fixture() -> Fixture {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(AsksCurrency)
        .build();
    Fixture { store, rt }
}

async fn asked(f: &Fixture) -> (RunOutcome, TaskId) {
    let out =
        f.rt.start("demo.currency", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-Q")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    let task = f.store.queue(&officer(), 10).await.unwrap()[0].clone();
    (out, task.id)
}

/// **A question is answered, and the answer is recorded as an answer.** It
/// reaches the run labelled as the worklist's trusted value, from the task.
#[tokio::test]
async fn a_question_is_answered_with_an_offered_choice() {
    let f = question_fixture();
    let (out, task) = asked(&f).await;
    f.rt.decide_task(task, &Decision::answer(by("rita"), "EUR"), &officer())
        .await
        .expect("an offered answer is recorded");
    let done = f.rt.recorded_outcome(out.run_id).await.unwrap().unwrap();
    assert_eq!(done.status, RunStatus::Succeeded, "{:?}", done.status);
    let answered =
        f.rt.replay(out.run_id, agentplane::runtime::Mode::Strict)
            .await
            .unwrap();
    let value = answered.output.expect("an answer").peek().clone();
    assert_eq!(value["answer"], "EUR");
    assert_eq!(value["trusted"], true);
    assert_eq!(value["provenance"], json!(["task:refund-currency"]));
}

/// An answer the question did not offer is refused before anything is
/// recorded, and the task stays open.
#[tokio::test]
async fn an_answer_not_offered_is_refused() {
    let f = question_fixture();
    let (_, task) = asked(&f).await;
    let refused =
        f.rt.decide_task(task, &Decision::answer(by("rita"), "GBP"), &officer())
            .await;
    assert!(
        matches!(
            refused,
            Err(agentplane::core::RuntimeError::DecisionRefused { .. })
        ),
        "{refused:?}"
    );
    assert_eq!(
        f.store.task(task).await.unwrap().unwrap().state,
        TaskState::Open,
        "a refused answer moved the task"
    );
    // Nor is a question approved.
    let approved =
        f.rt.decide_task(task, &Decision::approve(by("rita"), "fine"), &officer())
            .await;
    assert!(
        matches!(
            approved,
            Err(agentplane::core::RuntimeError::DecisionRefused { .. })
        ),
        "{approved:?}"
    );
}

/// An approval task takes no answer: it would record no verdict on what the
/// task proposes.
#[tokio::test]
async fn an_approval_task_takes_no_answer() {
    let f = fixture(ProposesRefund::new(Expiry::Deny));
    let out =
        f.rt.start("demo.refund", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-A")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());
    let task = f.store.queue(&officer(), 10).await.unwrap()[0].id;
    let refused =
        f.rt.decide_task(task, &Decision::answer(by("rita"), "yes"), &officer())
            .await;
    assert!(
        matches!(
            refused,
            Err(agentplane::core::RuntimeError::DecisionRefused { .. })
        ),
        "{refused:?}"
    );
}

// ── Telling a re-run from a live step ───────────────────────────────────────

/// Writes down, at each point, whether an earlier pass already reached it.
#[derive(Debug)]
struct ReportsProgress(Arc<std::sync::Mutex<Vec<(&'static str, bool)>>>);

impl ReportsProgress {
    fn seen(&self, at: &'static str, cx: &StepCtx<'_>) {
        self.0.lock().unwrap().push((at, cx.replaying()));
    }
}

#[async_trait::async_trait]
impl Skill for ReportsProgress {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("reports-progress").provides("demo.progress")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        self.seen("start", cx);
        cx.deadline("approval", &DeadlineSpec::days(2), None)
            .await?;
        cx.now().await?;
        self.seen("after a call", cx);
        let spec = TaskSpec::new(
            "go-ahead",
            Justification::new(Tainted::trusted("continue?".to_owned()), json!({})),
            "approval",
        )
        .role("compliance-officer");
        cx.task(&spec).await?;
        self.seen("after the decision", cx);
        cx.now().await?;
        self.seen("after a new call", cx);
        Ok(Outcome::done(Tainted::trusted(json!({}))))
    }
}

/// **What a resumed skill has already shown, it is told.** After a decision
/// the skill runs again from the top: everything before the decision answers
/// from the journal and reads as replaying, everything after it does not. The
/// mode alone cannot say this — a resume reads history and then runs live.
#[tokio::test]
async fn a_resumed_skill_is_told_which_points_it_already_reached() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(ReportsProgress(Arc::clone(&seen)))
        .build();
    let take = || std::mem::take(&mut *seen.lock().unwrap());

    let out = rt
        .start("demo.progress", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("PROG-1")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "{:?}", out.status);
    assert_eq!(take(), [("start", false), ("after a call", false)]);

    let task = store.queue(&officer(), 10).await.unwrap()[0].id;
    rt.decide_task(task, &Decision::approve(by("alice"), "go"), &officer())
        .await
        .unwrap();
    assert_eq!(
        take(),
        [
            ("start", true),
            ("after a call", true),
            ("after the decision", false),
            ("after a new call", false),
        ],
        "the resume showed again what the first pass showed, or hid what it had not"
    );

    rt.replay(out.run_id, agentplane::runtime::Mode::Strict)
        .await
        .unwrap();
    assert!(
        take().iter().all(|(_, replaying)| *replaying),
        "a strict replay reached nothing new"
    );
}

// ── The window ──────────────────────────────────────────────────────────────

/// Every window ends this many seconds after it is asked for.
#[derive(Debug)]
struct EndsIn(u64);

impl agentplane::core::Calendar for EndsIn {
    fn resolve(
        &self,
        from: Timestamp,
        _: &DeadlineSpec,
    ) -> Result<Timestamp, agentplane::core::CalendarError> {
        Ok(from + std::time::Duration::from_secs(self.0))
    }
    fn digest(&self) -> agentplane::core::Digest {
        agentplane::core::Digest::of(b"ends-in")
    }
}

/// A run waiting on a task whose window ends `seconds` from now.
async fn closing_in(seconds: u64, on_expiry: Expiry) -> (Fixture, agentplane::core::Task) {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder_on(store.clone())
        .calendar(Arc::new(EndsIn(seconds)))
        .skill(ProposesRefund::new(on_expiry))
        .build();
    let out = rt
        .start("demo.refund", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-WINDOW")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    let task = store.queue(&officer(), 10).await.unwrap().remove(0);
    (Fixture { store, rt }, task)
}

/// Until the task's window has ended by this process's clock.
async fn window_ends(task: &agentplane::core::Task) {
    while !task.window_closed(Timestamp::now_utc()) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// What the run concluded, read by replaying its record; `None` while it waits.
async fn approved(f: &Fixture, run: agentplane::core::RunId) -> Option<Value> {
    f.rt.replay(run, agentplane::runtime::Mode::Strict)
        .await
        .expect("strict replay")
        .output
        .map(|out| out.peek()["approved"].clone())
}

/// **An approval after the deadline is refused, sweep or no sweep.**
///
/// The window is the plane's promise about when a decision can still count.
/// A plane that enforces it only when its sweeper runs lets a stopped sweeper
/// extend every window.
#[tokio::test]
async fn a_late_approval_is_refused_before_a_sweep() {
    for on_expiry in [
        Expiry::Deny,
        Expiry::ProceedUnattended,
        Expiry::escalate_to(["senior-compliance"]),
    ] {
        let (f, task) = closing_in(1, on_expiry.clone()).await;
        window_ends(&task).await;

        let late = Decision::approve(by("alice"), "confirmed");
        match f.rt.decide_task(task.id, &late, &officer()).await {
            Err(agentplane::core::RuntimeError::TaskClaim(
                agentplane::core::ClaimError::WindowClosed {
                    task: refused, due, ..
                },
            )) => {
                assert_eq!(refused, task.id);
                assert_eq!(Some(due), task.due_at);
            }
            other => panic!("{on_expiry:?}: a late approval was answered {other:?}"),
        }
        let after = f.store.task(task.id).await.unwrap().unwrap();
        assert_eq!(after.state, TaskState::Open, "{on_expiry:?}");
        assert_eq!(
            after.assignee, None,
            "{on_expiry:?}: a refusal keeps no claim"
        );
        assert!(
            approved(&f, task.run).await.is_none(),
            "{on_expiry:?}: the run went on with a refused approval"
        );
    }
}

/// **A person's refusal is never what makes an unattended plan proceed.**
///
/// The policy is to go ahead when nobody says no. Somebody said no before it
/// did, so turning the refusal away as late would perform what they refused.
#[tokio::test]
async fn a_late_rejection_stops_an_unattended_proceed() {
    let (f, task) = closing_in(1, Expiry::ProceedUnattended).await;
    window_ends(&task).await;

    f.rt.decide_task(
        task.id,
        &Decision::reject(by("alice"), "the meter was replaced"),
        &officer(),
    )
    .await
    .expect("a refusal counts until the policy has acted");
    assert_eq!(approved(&f, task.run).await, Some(json!(false)));

    let report =
        f.rt.sweep(Timestamp::now_utc(), std::time::Duration::from_hours(8760))
            .await
            .unwrap();
    assert_eq!(report.tasks_expired, 0, "the policy answered over a person");
}

/// **A decision given in time stays given.**
///
/// The response was lost and the reviewer sends it again after the deadline.
/// It is on record, so it is acknowledged rather than refused as late; nobody
/// else's is, and the run's history is the same on replay.
#[tokio::test]
async fn a_timely_answer_is_recovered_after_the_deadline() {
    let (f, task) = closing_in(3, Expiry::Deny).await;
    let decision = Decision::approve(by("alice"), "confirmed");
    f.rt.decide_task(task.id, &decision, &officer())
        .await
        .expect("inside the window");
    window_ends(&task).await;

    assert_eq!(
        f.rt.decide_task(task.id, &decision, &officer())
            .await
            .expect("the same person's answer is already on record"),
        agentplane::core::Delivery::Duplicate
    );
    match f
        .rt
        .decide_task(task.id, &Decision::approve(by("bob"), "me too"), &officer())
        .await
    {
        Err(agentplane::core::RuntimeError::TaskClaim(
            agentplane::core::ClaimError::AlreadyAnswered { .. },
        )) => {}
        other => panic!("another reviewer was told {other:?} about alice's answer"),
    }

    assert_eq!(approved(&f, task.run).await, Some(json!(true)));
}

/// **The sweep leaves an escalated task to whoever claimed it.**
///
/// Escalation gives the task to a wider audience with no window left. A sweep
/// that escalates it again on every tick takes each claim away before the
/// reviewer can decide.
#[tokio::test]
async fn a_claim_on_an_escalated_task_survives_the_sweep() {
    let (f, task) = closing_in(1, Expiry::escalate_to(["senior-compliance"])).await;
    window_ends(&task).await;
    let lead = vec!["senior-compliance".to_owned()];
    let sweep = || {
        f.rt.sweep(Timestamp::now_utc(), std::time::Duration::from_hours(8760))
    };
    assert_eq!(sweep().await.unwrap().tasks_escalated, 1);

    f.store
        .claim(task.id, "lena", &lead, Timestamp::now_utc())
        .await
        .expect("the wider audience may claim it");
    for _ in 0..2 {
        assert_eq!(sweep().await.unwrap().tasks_escalated, 0);
        let held = f.store.held("lena", 10).await.unwrap();
        assert_eq!(held.len(), 1, "the sweep took lena's claim away");
    }

    f.rt.decide_task(
        task.id,
        &Decision::approve(by("lena"), "checked with the field team"),
        &lead,
    )
    .await
    .expect("an escalated task takes a decision whenever it comes");
    assert_eq!(approved(&f, task.run).await, Some(json!(true)));
}

//! Durable timers: a wait whose event is the clock.
//!
//! An in-process sleep holds a worker for its duration and forgets everything if
//! the process dies. A business process that waits five Werktage cannot be a
//! held task. A durable timer is a row: the run suspends, the frame is
//! persisted, and a sweep wakes it when the instant arrives.
//!
//! The property that makes this more than `sleep`: **the wake instant is
//! journaled**. A run that slept until Tuesday still says Tuesday when it is
//! replayed next year, because the instant is a recorded fact rather than a
//! formula re-evaluated on every replay.

#![cfg(feature = "redb")]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agentplane::case::TimerStore;
use agentplane::core::{
    Outcome, Skill, SkillDescriptor, SkillError, SuspendReason, Tainted, Timestamp,
};
use agentplane::journal::{JournalStore, RecordKind};
use agentplane::runtime::{Mode, RunStatus, Runtime, StepCtx};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

/// Sleeps, then records that it woke. The counter is how many times the *work
/// after the sleep* ran — it must be exactly one across the suspension.
#[derive(Debug)]
struct Sleeps {
    how_long: Duration,
    woke: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Skill for Sleeps {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("sleeps").provides("demo.sleep")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        // Propagated with `?`. Catching the suspension here would turn a durable
        // sleep into a silent hang.
        cx.sleep(self.how_long).await?;
        self.woke.fetch_add(1, Ordering::SeqCst);
        Ok(Outcome::done(Tainted::trusted(json!({ "awake": true }))))
    }
}

struct Fixture {
    store: Arc<RedbStore>,
    rt: Arc<Runtime>,
    woke: Arc<AtomicUsize>,
}

fn fixture(how_long: Duration) -> Fixture {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let woke = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .timers(store.clone() as Arc<dyn TimerStore>)
        .skill(Sleeps {
            how_long,
            woke: Arc::clone(&woke),
        })
        .build();
    Fixture { store, rt, woke }
}

fn later(secs: i64) -> Timestamp {
    Timestamp::now_utc()
        .checked_add(time::Duration::seconds(secs))
        .unwrap()
}

// ── Suspending ──────────────────────────────────────────────────────────────

/// A sleeping run is a row, not a thread.
#[tokio::test]
async fn a_sleeping_run_suspends_and_holds_nothing() {
    let f = fixture(Duration::from_secs(3600));

    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();

    match &out.status {
        RunStatus::Suspended(SuspendReason::AwaitingTime { until }) => {
            assert!(
                *until > Timestamp::now_utc(),
                "the instant is in the future"
            );
        }
        other => panic!("expected a time suspension, got {other:?}"),
    }
    assert_eq!(f.woke.load(Ordering::SeqCst), 0, "it has not woken yet");
    assert_eq!(
        f.store.armed_timers(out.run_id).await.unwrap(),
        1,
        "exactly one wake-up is armed"
    );
}

/// A sleep with no timer store is refused, not silently downgraded to an
/// in-process wait that a restart would forget.
#[tokio::test]
async fn sleeping_without_a_timer_store_is_refused() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Sleeps {
            how_long: Duration::from_mins(1),
            woke: Arc::new(AtomicUsize::new(0)),
        })
        .build();

    let out = rt
        .start("demo.sleep", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    match &out.status {
        RunStatus::Failed(m) => assert!(m.contains("timer store"), "got: {m}"),
        other => panic!("expected a loud refusal, got {other:?}"),
    }
}

// ── Waking ──────────────────────────────────────────────────────────────────

/// **The loop.** The instant arrives, the sweep wakes the run, and it finishes.
#[tokio::test]
async fn a_sweep_wakes_a_run_whose_instant_arrived() {
    let f = fixture(Duration::from_mins(1));

    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    // Nothing is due yet.
    let quiet = f.rt.fire_timers(Timestamp::now_utc()).await.unwrap();
    assert_eq!(quiet.fired, 0, "a timer that is not due must not fire");
    assert_eq!(f.woke.load(Ordering::SeqCst), 0);

    // Time passes.
    let fired = f.rt.fire_timers(later(120)).await.unwrap();
    assert_eq!(fired.fired, 1);
    assert_eq!(
        f.woke.load(Ordering::SeqCst),
        1,
        "the run finished its work"
    );
    assert_eq!(
        f.store.armed_timers(out.run_id).await.unwrap(),
        0,
        "a fired timer is retired"
    );

    let records = f.store.read(out.run_id, 1).await.unwrap();
    assert!(
        records.iter().any(
            |r| matches!(r.kind(), RecordKind::RunConcluded { outcome, .. } if outcome == "succeeded")
        ),
        "the woken run reaches a conclusion"
    );
    f.store.verify(out.run_id).await.unwrap();
}

/// A wake recorded before a crash is not recorded again when the claim
/// re-fires.
///
/// The crash window: last tick appended the wake's `EffectDone` and died
/// before disarming the timer, so the claim lapses and this tick fires the
/// same timer again. The retry must be a second *resume*, never a second
/// record — the journal is the one place a retry may not show up twice.
#[tokio::test]
async fn a_refired_timer_does_not_duplicate_the_recorded_wake() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    let timer = f
        .store
        .armed_timer_rows(out.run_id)
        .await
        .unwrap()
        .remove(0);

    // Reconstruct the crash's leftover state: the wake is in the journal, the
    // timer row is still armed because the disarm never ran, and the run has
    // not resumed past it.
    let lease = f
        .store
        .acquire(out.run_id, "crashed-sweeper", Duration::from_mins(1))
        .await
        .unwrap();
    f.store
        .append(
            lease.epoch,
            vec![
                agentplane::journal::Append::new(
                    out.run_id,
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
                .phase(timer.phase),
            ],
        )
        .await
        .unwrap();
    f.store
        .release_lease(out.run_id, lease.epoch)
        .await
        .unwrap();

    let refired = f.rt.fire_timers(later(120)).await.unwrap();
    assert_eq!((refired.fired, refired.failed), (1, 0));

    let after = f.store.read(out.run_id, 1).await.unwrap();
    let wakes = after
        .iter()
        .filter(|r| {
            matches!(r.kind(), RecordKind::EffectDone { output, .. }
                if output.get("fired_at").is_some())
        })
        .count();
    assert_eq!(wakes, 1, "the retried wake was appended a second time");
    assert_eq!(
        f.store.armed_timers(out.run_id).await.unwrap(),
        0,
        "the re-fired timer is retired"
    );
    assert_eq!(
        f.woke.load(Ordering::SeqCst),
        1,
        "the work ran exactly once"
    );
}

/// **A wake-up is single-delivery.** Two sweeps racing over one store must not
/// both resume the same run — the same requirement event delivery has, for the
/// same reason.
#[tokio::test]
async fn a_timer_fires_exactly_once_across_two_sweeps() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    let first = f.rt.fire_timers(later(120)).await.unwrap();
    let second = f.rt.fire_timers(later(120)).await.unwrap();

    assert_eq!(
        (first.fired, second.fired),
        (1, 0),
        "the second sweep finds nothing"
    );
    assert_eq!(
        f.woke.load(Ordering::SeqCst),
        1,
        "the work after the sleep ran exactly once"
    );
}

/// The sweep reports a fired timer without treating it as an incident. A quiet
/// plane and a stalled one must be distinguishable, but nobody is paged for a
/// clock working.
#[tokio::test]
async fn a_fired_timer_is_reported_but_is_not_an_incident() {
    let f = fixture(Duration::from_mins(1));
    f.rt.start("demo.sleep", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();

    let report =
        f.rt.sweep(later(120), std::time::Duration::from_hours(24))
            .await
            .unwrap();
    assert_eq!(report.timers_fired, 1);
    assert!(
        !report.needs_attention(),
        "a fired timer is the system working, not something to alert on"
    );
}

// ── The instant is a fact, not a formula ────────────────────────────────────

/// **The property that makes this more than `sleep`.**
///
/// The wake instant is journaled. Replaying the run reads it back rather than
/// recomputing `now + duration`, which would move the instant every time.
#[tokio::test]
async fn the_wake_instant_is_journaled_not_recomputed() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();

    let armed = f.store.armed_timer_rows(out.run_id).await.unwrap();
    assert_eq!(armed.len(), 1);
    let fire_at = armed[0].fire_at;

    f.rt.fire_timers(later(120)).await.unwrap();

    // The journaled instant is the one that was declared, and the effect args
    // that produced the key carry it too — so a replay recomputing the key gets
    // the same answer.
    let records = f.store.read(out.run_id, 1).await.unwrap();
    let declared = records.iter().find_map(|r| match r.kind() {
        RecordKind::EffectStarted { descriptor, .. } if descriptor.kind == "timer.sleep" => {
            descriptor
                .args
                .get("until")
                .and_then(serde_json::Value::as_i64)
        }
        _ => None,
    });
    assert_eq!(
        declared,
        Some(fire_at.unix_timestamp()),
        "the instant in the journal is the instant the timer was armed for"
    );
}

/// A sweep that runs late must not make the run believe it slept longer than it
/// was told to. The recorded wake is the instant it was *due*, not the instant
/// the sweep noticed.
#[tokio::test]
async fn a_late_sweep_records_the_due_instant_not_its_own() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    let due = f.store.armed_timer_rows(out.run_id).await.unwrap()[0].fire_at;

    // The sweep runs an hour late.
    f.rt.fire_timers(later(3600)).await.unwrap();

    let records = f.store.read(out.run_id, 1).await.unwrap();
    let fired_at = records.iter().find_map(|r| match r.kind() {
        RecordKind::EffectDone { output, .. } => {
            output.get("fired_at").and_then(serde_json::Value::as_i64)
        }
        _ => None,
    });
    assert_eq!(fired_at, Some(due.unix_timestamp()));
}

// ── Replay ──────────────────────────────────────────────────────────────────

/// A completed sleep replays without sleeping again.
#[tokio::test]
async fn replay_reads_the_sleep_back_instead_of_sleeping_again() {
    let f = fixture(Duration::from_mins(1));
    let first =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    f.rt.fire_timers(later(120)).await.unwrap();
    assert_eq!(f.woke.load(Ordering::SeqCst), 1);

    let again = f.rt.replay(first.run_id, Mode::Strict).await.unwrap();
    assert_eq!(again.status, RunStatus::Succeeded);
    assert_eq!(
        f.store.armed_timers(first.run_id).await.unwrap(),
        0,
        "strict replay must not arm a second timer"
    );
}

/// Replaying a run that is *still* sleeping suspends again rather than re-arming
/// — which would reset the clock on every replay and the run would never wake.
#[tokio::test]
async fn replaying_a_sleeping_run_does_not_reset_its_clock() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    let armed = f.store.armed_timer_rows(out.run_id).await.unwrap();
    let original = armed[0].fire_at;

    let again = f.rt.replay(out.run_id, Mode::Resume).await.unwrap();
    assert!(again.status.is_suspended(), "still asleep");

    let still = f.store.armed_timer_rows(out.run_id).await.unwrap();
    assert_eq!(still.len(), 1, "no second timer was armed");
    assert_eq!(still[0].fire_at, original, "and the instant did not move");
}

// ── The claim, tested where it lives ────────────────────────────────────────

/// **Claiming is what makes a wake-up single-delivery.**
///
/// Tested against the store directly, and deliberately so. Going through two
/// sequential sweeps proves nothing: the first sweep *disarms* the timer, so the
/// second finds an empty table whether or not claiming works. That test passed
/// with the claim deleted — it was measuring cleanup, not exclusion.
///
/// Two sweepers racing over one store see the window this closes: both select
/// before either disarms. So the exclusion is checked at the only level where it
/// is real — claim twice, with no disarm in between.
#[tokio::test]
async fn claiming_a_due_timer_excludes_a_second_claimant() {
    use agentplane::core::{EffectKey, Phase, RunId, StepId, Timer};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let run = RunId::generate();
    let descriptor =
        agentplane::core::EffectDescriptor::new("timer.sleep", json!({ "until": 1_000 }));
    let effect = EffectKey::for_effect(StepId(0), Phase::Forward, 0, 1, &descriptor);

    store
        .arm(&Timer {
            run,
            case: None,
            effect,
            step: StepId(0),
            phase: Phase::Forward,
            fire_at: Timestamp::from_unix_timestamp(1_000).unwrap(),
        })
        .await
        .unwrap();

    let now = Timestamp::from_unix_timestamp(2_000).unwrap();
    let first = store.claim_due(now, 10).await.unwrap();
    let second = store.claim_due(now, 10).await.unwrap();

    assert_eq!(first.len(), 1, "the first claimant takes it");
    assert!(
        second.is_empty(),
        "a second claimant finds nothing — without this, two sweepers both \
         resume the same run"
    );
}

/// Arming is idempotent on `(run, effect)`. A resumed run that re-registers the
/// same wake-up must not create a second one, or it would be woken twice.
#[tokio::test]
async fn arming_the_same_timer_twice_leaves_one() {
    use agentplane::core::{EffectKey, Phase, RunId, StepId, Timer};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let run = RunId::generate();
    let descriptor =
        agentplane::core::EffectDescriptor::new("timer.sleep", json!({ "until": 1_000 }));
    let timer = Timer {
        run,
        case: None,
        effect: EffectKey::for_effect(StepId(0), Phase::Forward, 0, 1, &descriptor),
        step: StepId(0),
        phase: Phase::Forward,
        fire_at: Timestamp::from_unix_timestamp(1_000).unwrap(),
    };

    store.arm(&timer).await.unwrap();
    store.arm(&timer).await.unwrap();

    assert_eq!(store.armed_timers(run).await.unwrap(), 1);
}

/// **A claim is a lease, not a permanent mark.**
///
/// A sweeper that dies between claiming a timer and journaling its wake-up would
/// otherwise strand the sleeping run forever: the row stays claimed, no later
/// sweep looks at it again, and the run waits for an instant that has passed.
/// Re-firing is safe — the wake-up is recorded under a fixed effect key, so a
/// second write is the same write.
#[tokio::test]
async fn an_abandoned_claim_is_reclaimed_rather_than_stranding_the_run() {
    use agentplane::core::{EffectKey, Phase, RunId, StepId, Timer};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let run = RunId::generate();
    let descriptor =
        agentplane::core::EffectDescriptor::new("timer.sleep", json!({ "until": 1_000 }));
    store
        .arm(&Timer {
            run,
            case: None,
            effect: EffectKey::for_effect(StepId(0), Phase::Forward, 0, 1, &descriptor),
            step: StepId(0),
            phase: Phase::Forward,
            fire_at: Timestamp::from_unix_timestamp(1_000).unwrap(),
        })
        .await
        .unwrap();

    // A sweeper claims it, then dies without firing.
    let at = Timestamp::from_unix_timestamp(2_000).unwrap();
    assert_eq!(store.claim_due(at, 10).await.unwrap().len(), 1);

    // Immediately after, the claim still holds — no double-fire.
    assert_eq!(store.claim_due(at, 10).await.unwrap(), []);

    // Once the lease lapses, another sweep picks it up.
    let later = Timestamp::from_unix_timestamp(2_000 + 120).unwrap();
    assert_eq!(
        store.claim_due(later, 10).await.unwrap().len(),
        1,
        "an abandoned claim must not strand the sleeping run"
    );
}

// ── Concurrency ─────────────────────────────────────────────────────────────

/// Two concurrent siblings can both sleep, and the run finishes once both wake.
///
/// Note what is *not* asserted: how many times the skill bodies ran. Each wake
/// replays the run, so a plain counter inside a skill climbs past the number of
/// wake-ups — correctly, because a skill body re-executes and only its *effects*
/// are served from the journal. Counting body executions would be measuring
/// replay, not wake-ups. The real properties are the timers, the seal, and the
/// chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_siblings_can_both_sleep() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode, StepId};

    #[derive(Debug)]
    struct Naps(&'static str);

    #[async_trait::async_trait]
    impl Skill for Naps {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new(self.0).provides(self.0)
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _i: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.sleep(Duration::from_mins(1)).await?;
            Ok(Outcome::done(Tainted::trusted(json!({ "woke": self.0 }))))
        }
    }

    #[derive(Debug)]
    struct Join;
    #[async_trait::async_trait]
    impl Skill for Join {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("join").provides("join")
        }
        async fn invoke(
            &self,
            _c: &mut StepCtx<'_>,
            i: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Ok(Outcome::done(i))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .timers(store.clone() as Arc<dyn TimerStore>)
        .skill(Naps("left"))
        .skill(Naps("right"))
        .skill(Join)
        .build();

    let plan = PlanIR::new(vec![
        PlanNode::new(0, "left").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "right").arg("input", ArgSource::run_input()),
        PlanNode::new(2, "join")
            .arg("l", ArgSource::node(StepId(0)))
            .arg("r", ArgSource::node(StepId(1)))
            .terminal(),
    ]);

    let out = rt
        .start(plan, Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    assert_eq!(
        store.armed_timers(out.run_id).await.unwrap(),
        2,
        "both siblings armed their own wake-up"
    );

    let fired = rt.fire_timers(later(120)).await.unwrap();
    assert_eq!(fired.fired, 2);
    assert_eq!(store.armed_timers(out.run_id).await.unwrap(), 0);

    let seals: Vec<String> = store
        .read(out.run_id, 1)
        .await
        .unwrap()
        .iter()
        .filter_map(|r| match r.kind() {
            RecordKind::RunConcluded { outcome, .. } => Some(outcome.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(seals, vec!["succeeded".to_string()], "sealed exactly once");
    store.verify(out.run_id).await.unwrap();
}

// ── Surviving a disaster ────────────────────────────────────────────────────
//
// A suspended run is the state the export was least equipped to carry, and it
// is the one a disaster recovery exists for. Two properties, and the second is
// the one that makes the first worth reporting.

/// A run still in flight is in no outcome index, and `runs_in_flight` is how
/// an export finds it.
///
/// `runs_by_outcome` indexes *conclusions*, so a sleeping run is in none of
/// them — and an export driven by `OUTCOMES_OF_RECORD` alone contains no run
/// that was working. The absence is invisible in the result, because the
/// Merkle log commits to sealed runs only: an export missing every in-flight
/// run still restores to an equal root at an equal size and reports itself
/// faithful.
#[tokio::test]
async fn a_run_still_in_flight_is_named_by_nothing_the_outcome_indexes_hold() {
    let f = fixture(Duration::from_secs(3600));
    let sleeping =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    assert!(
        matches!(sleeping.status, RunStatus::Suspended(_)),
        "expected a suspension, got {:?}",
        sleeping.status
    );

    let journal = f.store.clone() as Arc<dyn JournalStore>;

    // The negative half, and the reason this test exists: every outcome the
    // export sweeps by default, and none of them names it.
    for outcome in agentplane::runtime::OUTCOMES_OF_RECORD {
        let named = journal.runs_by_outcome(outcome, 100).await.unwrap();
        assert!(
            !named.contains(&sleeping.run_id),
            "'{outcome}' named a run that has not concluded, so this test is \
             measuring the wrong thing"
        );
    }

    let flight = agentplane::export::runs_in_flight(&journal, 100)
        .await
        .unwrap();
    assert!(
        flight.runs.contains(&sleeping.run_id),
        "the in-flight selection missed a sleeping run, so an export taken for \
         disaster recovery would carry no run that was waiting: {flight:?}"
    );
    assert!(flight.unreadable.is_empty(), "{flight:?}");

    // The negative half, and it needs a run that actually **ended**: without
    // it the selection could be "every run" wearing a narrower name, and an
    // export would carry every sealed run twice. A second plane on the same
    // store, because the fixture's only skill suspends.
    let finisher = Runtime::builder(Arc::clone(&journal))
        .owner("finisher")
        .skill(Finishes)
        .build();
    let done = finisher
        .start("demo.finish", Tainted::trusted(json!({})))
        .run()
        .await
        .unwrap();
    assert!(
        matches!(done.status, RunStatus::Succeeded),
        "expected a conclusion, got {:?}",
        done.status
    );

    let flight = agentplane::export::runs_in_flight(&journal, 100)
        .await
        .unwrap();
    assert!(
        flight.runs.contains(&sleeping.run_id),
        "the sleeping run stopped being selected: {flight:?}"
    );
    assert!(
        !flight.runs.contains(&done.run_id),
        "a run that concluded was selected as in flight, so an export would \
         carry every sealed run a second time: {flight:?}"
    );
}

/// Finishes on the spot, so a test can have a run that actually concluded.
#[derive(Debug)]
struct Finishes;

#[async_trait::async_trait]
impl Skill for Finishes {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("finishes").provides("demo.finish")
    }

    async fn invoke(
        &self,
        _cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        Ok(Outcome::done(Tainted::trusted(json!({ "done": true }))))
    }
}

/// A restored wait is armed by nothing, and a resume repairs it.
///
/// This is the claim `RestoreReport::awaiting` makes, and it has to be true
/// for the report's advice to be worth printing. A wait is journaled —
/// `RunSuspended` carries the instant — but what makes it *happen* is a timer
/// row in a store the export does not carry. So a restored suspended run has
/// no timer to fire, no subscription to match, and released its lease cleanly
/// when it suspended, which keeps it out of the recovery pass too: nothing in
/// the system names it.
///
/// The repair is not new machinery. The runtime already treats an
/// announced-but-unarmed wait as repairable — a crash between the
/// announcement and the registration produces exactly this state — so a
/// resume re-arms from the journal, and `until` derives from journaled reads
/// so the instant is the same on every pass.
#[tokio::test]
async fn a_restored_wait_is_armed_by_nothing_until_the_run_is_resumed() {
    let f = fixture(Duration::from_secs(3600));
    let sleeping =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    let run = sleeping.run_id;
    assert_eq!(
        f.store.armed_timers(run).await.unwrap(),
        1,
        "the original plane armed the wait"
    );

    let journal = f.store.clone() as Arc<dyn JournalStore>;
    let mut out = Vec::new();
    agentplane::export::to_jsonl(
        &journal,
        &(f.store.clone() as Arc<dyn agentplane::case::CaseStore>),
        &[run],
        &mut out,
    )
    .await
    .expect("an in-flight run exports");

    // A different store, as a restore is.
    let fresh_store = Arc::new(RedbStore::open_in_memory().unwrap());
    let fresh: Arc<dyn JournalStore> = fresh_store.clone();
    let report = agentplane::export::from_jsonl(&fresh, None, std::io::Cursor::new(&out))
        .await
        .expect("the restore reads it");

    assert!(
        report.awaiting.contains(&run),
        "the restore did not name the run that came back waiting, so the one \
         thing an operator has to act on is not in the report: {report:?}"
    );
    assert_eq!(
        fresh_store.armed_timers(run).await.unwrap(),
        0,
        "a timer appeared in a store the export does not carry timers into — \
         which would mean this test is not measuring the gap it names"
    );

    // Nothing else will do it: the run released its lease when it suspended,
    // so the recovery pass does not see it.
    let abandoned = fresh.abandoned_runs(100).await.unwrap();
    assert!(
        !abandoned.contains(&run),
        "a cleanly suspended run appeared in the recovery queue, so the claim \
         that nothing names it is wrong: {abandoned:?}"
    );

    // The repair, on a plane that holds the agent's own code.
    let woke = Arc::new(AtomicUsize::new(0));
    let restored = Runtime::builder(Arc::clone(&fresh))
        .owner("restored")
        .timers(fresh_store.clone() as Arc<dyn TimerStore>)
        .skill(Sleeps {
            how_long: Duration::from_secs(3600),
            woke: Arc::clone(&woke),
        })
        .build();

    let again = restored.replay(run, Mode::Resume).await.unwrap();
    assert!(
        matches!(
            again.status,
            RunStatus::Suspended(SuspendReason::AwaitingTime { .. })
        ),
        "the resumed run did not go back to waiting: {:?}",
        again.status
    );
    assert_eq!(
        fresh_store.armed_timers(run).await.unwrap(),
        1,
        "the resume did not re-arm the wait, so `awaiting` is advice that does \
         not work and the run is stranded on the restored plane too"
    );
    assert_eq!(
        woke.load(Ordering::SeqCst),
        0,
        "the resume ran the work past the sleep instead of waiting again"
    );
}

// ── A closed run sleeps no longer ───────────────────────────────────────────

/// **A run cancelled while it sleeps leaves no timer armed.**
///
/// A sealed run can record no wake. Its timer, left armed, is claimed by every
/// sweep once the instant passes, fails to append, and is claimed again once
/// its claim lapses — for as long as the store exists, with a fresh lease the
/// recovery pass then walks each time.
#[tokio::test]
async fn a_cancelled_sleeping_run_leaves_no_timer_armed() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());
    assert_eq!(f.store.armed_timers(out.run_id).await.unwrap(), 1);

    let ops = agentplane::core::Operator::asserted("ops").unwrap();
    f.rt.request_cancel(out.run_id, &ops, "no longer needed")
        .await
        .unwrap();
    assert!(
        f.rt.recorded_outcome(out.run_id)
            .await
            .unwrap()
            .is_some_and(|o| o.status.is_cancelled()),
        "the fixture did not conclude the run cancelled"
    );

    assert_eq!(
        f.store.armed_timers(out.run_id).await.unwrap(),
        0,
        "a cancelled run's timer is still armed — every sweep past its instant \
         claims it, fails to record a wake on a sealed run, and claims it again"
    );
}

/// **A sealed run's timer is retired by the sweep rather than fired.**
///
/// The runtime retires a closed run's timers as it seals it; this is the store
/// half, for a timer that outlived that — a crash between the seal and the
/// retirement. Claimed and fired, it fails on the sealed journal every lease
/// period; passed over, it would sit at the head of the due order for ever.
/// **A timer for a run whose conclusion is durable wakes nothing.** The
/// crash window: the conclusion landed, the seal did not, the timer is still
/// armed. Firing it must not append a wake after the conclusion — a run its
/// seal would refuse forever — but finish the run instead.
#[tokio::test]
async fn a_timer_for_a_concluded_run_finishes_it_rather_than_waking_it() {
    use agentplane::journal::JournalStore;

    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    let lease = f
        .store
        .acquire(out.run_id, "crashed-owner", Duration::from_secs(60))
        .await
        .expect("the sleeping run is claimable");
    let head = f.store.head(out.run_id).await.unwrap();
    f.store
        .append(
            lease.epoch,
            vec![agentplane::journal::Append::new(
                out.run_id,
                agentplane::journal::RecordKind::RunConcluded {
                    output: None,
                    outcome: "succeeded".to_owned(),
                    reason: None,
                    exhaustion: None,
                    live_spend: agentplane::core::Spend::default(),
                    chain_head: head.hash,
                },
            )],
        )
        .await
        .unwrap();
    f.store
        .release_lease(out.run_id, lease.epoch)
        .await
        .unwrap();

    f.rt.fire_timers(later(120)).await.unwrap();
    let records = f.store.read(out.run_id, 1).await.unwrap();
    let concluded_at = records
        .iter()
        .position(|r| {
            matches!(
                r.kind(),
                agentplane::journal::RecordKind::RunConcluded { .. }
            )
        })
        .expect("concluded");
    assert!(
        !records[concluded_at..]
            .iter()
            .any(|r| matches!(r.kind(), agentplane::journal::RecordKind::EffectDone { .. })),
        "a wake was appended after the run's conclusion"
    );
    assert!(
        f.store.inclusion_proof(out.run_id).await.unwrap().is_some(),
        "the concluded run was left unsealed"
    );
    assert_eq!(f.woke.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_sealed_runs_leftover_timer_is_retired_not_fired() {
    let f = fixture(Duration::from_mins(1));
    let out =
        f.rt.start("demo.sleep", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();
    let timers = f.store.clone() as Arc<dyn TimerStore>;
    let armed = f.store.armed_timer_rows(out.run_id).await.unwrap();
    assert_eq!(armed.len(), 1);

    let ops = agentplane::core::Operator::asserted("ops").unwrap();
    f.rt.request_cancel(out.run_id, &ops, "no longer needed")
        .await
        .unwrap();
    // The crash's leftover: the run is sealed and its timer is armed again.
    timers.arm(&armed[0]).await.unwrap();
    assert_eq!(f.store.armed_timers(out.run_id).await.unwrap(), 1);

    let woken = f.rt.fire_timers(later(120)).await.unwrap();
    assert_eq!(
        (woken.fired, woken.failed),
        (0, 0),
        "a sealed run's timer was claimed and fired: {woken:?}"
    );
    assert_eq!(
        f.store.armed_timers(out.run_id).await.unwrap(),
        0,
        "the sweep passed over a sealed run's timer instead of retiring it"
    );
    assert_eq!(f.woke.load(Ordering::SeqCst), 0);
}

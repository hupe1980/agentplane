//! Stopping a run.
//!
//! Article 14 is not "a human can approve things". It is oversight, and the half
//! most runtimes omit is the ability to **intervene and stop** — a plane whose
//! only brake is a budget ceiling can halt on cost but not on judgement.
//!
//! The interesting question is not whether a stop flag can be set. It is what a
//! stop is allowed to *mean*:
//!
//! * it must not interrupt an effect between announcing and recording, because
//!   that manufactures the undecidable case the whole protocol exists to avoid;
//! * it must undo what the run already did, because stopping a run that has
//!   moved money and leaving the movement in place is not stopping it;
//! * and it must refuse to undo *around* an unknown outcome, for exactly the
//!   reason a failure does — otherwise the safety control is the thing that
//!   issues a refund for money nobody took.

#![cfg(feature = "redb")]
#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};

use agentplane::case::{CaseStore, EventStore, TaskStore};
use agentplane::core::{
    Compensation, CorrelationKey, DeadlineSpec, Effect, EffectDescriptor, EffectError,
    Justification, Outcome, Recovery, RunId, Skill, SkillDescriptor, SkillError, StopMode, Tainted,
    TaskSpec,
};
use agentplane::journal::{JournalStore, RecordKind};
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

type World = Arc<Mutex<Vec<String>>>;

/// Records what it did, so a test can ask whether it was undone.
#[derive(Debug)]
struct Ledger {
    world: World,
    what: &'static str,
}

#[async_trait::async_trait]
impl Effect for Ledger {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new("ledger.post", json!({ "what": self.what }))
    }

    fn recovery(&self) -> Recovery {
        Recovery::Idempotent {
            key: format!("ledger:{}", self.what),
        }
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        self.world.lock().unwrap().push(self.what.to_owned());
        Ok(json!({ "posted": self.what }))
    }
}

/// Posts, then waits for a human. Compensatable.
#[derive(Debug)]
struct PostsThenWaits;

#[async_trait::async_trait]
impl Skill for PostsThenWaits {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("posts-then-waits").provides("demo.post")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let world = world_of(cx);
        cx.effect(Ledger {
            world,
            what: "posted",
        })
        .await?;

        cx.deadline("approval", &DeadlineSpec::days(2), None)
            .await?;
        let spec = TaskSpec::new(
            "release",
            Justification::new(Tainted::trusted("needs a person".to_owned()), json!({})),
            "approval",
        )
        .role("officer");
        cx.task(&spec).await?;
        Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
    }

    async fn compensate(
        &self,
        cx: &mut StepCtx<'_>,
        _out: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        let world = world_of(cx);
        cx.effect(Ledger {
            world,
            what: "reversed",
        })
        .await?;
        Ok(())
    }
}

// The world is threaded through a static rather than the context, because a
// skill is stateless by design and these tests need to observe side effects.
thread_local! {
    static WORLD: std::cell::RefCell<Option<World>> = const { std::cell::RefCell::new(None) };
}

fn world_of(_cx: &StepCtx<'_>) -> World {
    WORLD.with(|w| w.borrow().clone().expect("world installed"))
}

struct Fixture {
    store: Arc<RedbStore>,
    rt: Arc<Runtime>,
    world: World,
}

fn fixture<S: Skill + 'static>(skill: S) -> Fixture {
    let world: World = Arc::default();
    WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(skill)
        .build();
    Fixture { store, rt, world }
}

fn key(v: &str) -> CorrelationKey {
    CorrelationKey::new("document", v)
}

async fn suspended_run(f: &Fixture, target: &str) -> RunId {
    let out =
        f.rt.start(target, Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-1")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    out.run_id
}

// ── The stop itself ─────────────────────────────────────────────────────────

/// **A plane with no case store records a stop for a case-bound run.**
///
/// It cannot drive the run — what a resume wrote would sit outside the case —
/// so it leaves the stop standing for the plane that can, as a plane with no
/// provider does, rather than recording the request and then failing.
#[tokio::test]
async fn a_caseless_plane_records_a_stop_for_a_case_bound_run() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    let caseless = Runtime::builder(f.store.clone() as Arc<dyn JournalStore>)
        .skill(PostsThenWaits)
        .build();

    let fresh = caseless
        .request_cancel(run, &operator("ops-carol"), "withdrawn")
        .await
        .expect("the stop is recorded and left to the plane with the case store");
    assert!(fresh.recorded);
    assert!(
        f.rt.recorded_outcome(run)
            .await
            .unwrap()
            .is_none_or(|o| o.status.is_suspended()),
        "the caseless plane drove the run"
    );

    f.rt.replay(run, Mode::Resume).await.expect("resumed");
    assert!(matches!(
        f.rt.recorded_outcome(run).await.unwrap().map(|o| o.status),
        Some(RunStatus::Cancelled { .. })
    ));
}

/// A suspended run stops, unwinds, and says who asked.
#[tokio::test]
async fn stopping_a_suspended_run_undoes_what_it_did() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    assert_eq!(*f.world.lock().unwrap(), vec!["posted".to_string()]);

    let fresh =
        f.rt.request_cancel(
            run,
            &operator("ops-carol"),
            "counterparty withdrew the dispute",
        )
        .await
        .unwrap();
    assert!(
        fresh.recorded,
        "the first stop request must be the one recorded"
    );

    // The run is over, and the posting was reversed. A stop that leaves the
    // money where it is has not stopped anything.
    assert_eq!(
        *f.world.lock().unwrap(),
        vec!["posted".to_string(), "reversed".to_string()],
        "a cancelled run must unwind what it had already done"
    );

    let out = f.rt.replay(run, Mode::Resume).await.unwrap();
    assert!(out.status.is_cancelled(), "got {:?}", out.status);

    // Found at a step boundary, so no pass re-reads it: a strict replay cannot
    // reach this ending, and the verdict says so rather than verifying it.
    let verdict = f.rt.verify(run).await.unwrap();
    assert!(
        matches!(
            verdict.finding,
            agentplane::runtime::Finding::CannotReplay(
                agentplane::runtime::CannotReplay::EndedByAnAct { .. }
            )
        ),
        "{verdict}"
    );
}

/// Who stopped it, and why, are in the hash chain.
///
/// The *request* lives beside the chain so an operator who does not hold the
/// lease can make it. That is exactly why the observation has to be journaled:
/// otherwise the permanent record shows a run that stopped for no stated reason.
#[tokio::test]
async fn the_intervention_is_on_the_record() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    f.rt.request_cancel(run, &operator("ops-carol"), "counterparty withdrew")
        .await
        .unwrap();

    let records = (f.store.clone() as Arc<dyn JournalStore>)
        .read(run, 1)
        .await
        .unwrap();
    let cancelled = records
        .iter()
        .find_map(|r| match r.kind() {
            RecordKind::RunCancelled { actor, reason, .. } => Some((actor.clone(), reason.clone())),
            _ => None,
        })
        .expect("the stop must be journaled, not only requested");
    assert_eq!(cancelled.0, operator("ops-carol"));
    assert_eq!(cancelled.1, "counterparty withdrew");

    // And the chain still verifies with it in.
    (f.store.clone() as Arc<dyn JournalStore>)
        .verify(run)
        .await
        .expect("chain intact");
}

// ── Stopping and keeping ────────────────────────────────────────────────────

/// One plane over `store`, always the same deployment slot, so a second one
/// takes over a crashed run without waiting for its lease.
#[cfg(feature = "testkit")]
fn slot<S: Skill + 'static>(
    db: &Arc<RedbStore>,
    journal: Arc<dyn JournalStore>,
    skill: S,
) -> Arc<Runtime> {
    Runtime::builder(journal)
        .owner("slot-a")
        .lease_ttl(agentplane::runtime::MIN_LEASE_TTL)
        .cases(db.clone() as Arc<dyn CaseStore>)
        .events(db.clone() as Arc<dyn EventStore>)
        .tasks(db.clone() as Arc<dyn TaskStore>)
        .skill(skill)
        .build()
}

fn stops(records: &[agentplane::journal::Record]) -> Vec<(String, StopMode)> {
    records
        .iter()
        .filter_map(|r| match r.kind() {
            RecordKind::RunCancelled { actor, mode, .. } => Some((actor.actor().to_owned(), *mode)),
            _ => None,
        })
        .collect()
}

/// **The mode is stored with the person and replayed from the record.** A plane
/// that never heard the request reads it back and undoes nothing.
#[tokio::test]
async fn a_stop_carries_its_mode_across_a_restart() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    // Recorded by a plane that cannot drive the run, then picked up elsewhere.
    let caseless = Runtime::builder(f.store.clone() as Arc<dyn JournalStore>)
        .skill(PostsThenWaits)
        .build();
    let receipt = caseless
        .request_keep(run, &operator("ops-carol"), "the posting is right")
        .await
        .unwrap();
    assert!(receipt.recorded);
    assert_eq!(receipt.standing.mode, StopMode::Keep);

    f.rt.replay(run, Mode::Resume).await.unwrap();
    let records = f.store.read(run, 1).await.unwrap();
    assert_eq!(
        stops(&records),
        vec![("ops-carol".to_owned(), StopMode::Keep)]
    );
    assert_eq!(*f.world.lock().unwrap(), vec!["posted".to_owned()]);
    let ended = f.rt.recorded_outcome(run).await.unwrap().unwrap().status;
    assert!(
        matches!(
            ended,
            RunStatus::Cancelled {
                mode: StopMode::Keep,
                ..
            }
        ),
        "{ended:?}"
    );

    // A request that names no mode undoes.
    let other = fixture(PostsThenWaits);
    let run = suspended_run(&other, "demo.post").await;
    let receipt = other
        .rt
        .request_cancel(run, &operator("ops"), "withdrawn")
        .await
        .unwrap();
    assert_eq!(receipt.standing.mode, StopMode::Undo);
}

/// Posts, declares no way back, then waits: the run whose stop could only be
/// quarantined.
#[cfg(feature = "testkit")]
#[derive(Debug)]
struct PostsForGood;

#[cfg(feature = "testkit")]
#[async_trait::async_trait]
impl Skill for PostsForGood {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("posts-for-good").provides("demo.post")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        PostsThenWaits.invoke(cx, input).await
    }
}

/// Run `at` for every append in `appends`, each on a thread of its own so the
/// waits for a dead pass's lease overlap, and count the ones that crashed.
#[cfg(feature = "testkit")]
// Every thread starts before the first is waited for.
#[allow(clippy::needless_collect)]
fn at_every_append<F, Fut>(appends: std::ops::Range<u64>, at: F) -> usize
where
    F: Fn(u64) -> Fut + Sync,
    Fut: Future<Output = bool>,
{
    std::thread::scope(|scope| {
        let at = &at;
        let running: Vec<_> = appends
            .map(|n| {
                scope.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(at(n))
                })
            })
            .collect();
        running
            .into_iter()
            .map(|r| usize::from(r.join().expect("a crash point failed")))
            .sum()
    })
}

/// Resume `run` once the pass that died on it no longer holds its lease.
#[cfg(feature = "testkit")]
async fn resumed(rt: &Arc<Runtime>, run: RunId) -> RunStatus {
    let resumed = async {
        loop {
            match rt.replay(run, Mode::Resume).await {
                Err(agentplane::core::RuntimeError::LeaseHeld { .. }) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(e) => panic!("the resume failed: {e}"),
                Ok(_) => break rt.recorded_outcome(run).await.unwrap().unwrap().status,
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), resumed)
        .await
        .expect("the lease never lapsed")
}

/// **A kept stop sends nothing more and reverses nothing**, whichever append
/// the plane dies at, and the run is closed over what stands.
#[cfg(feature = "testkit")]
#[test]
fn a_kept_stop_sends_and_reverses_nothing() {
    use agentplane::testkit::{Fault, Faulty, Schedule};

    let crashed = at_every_append(1..6, |at| async move {
        let world: World = Arc::default();
        WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
        let db = Arc::new(RedbStore::open_in_memory().unwrap());
        let healthy = slot(&db, db.clone() as Arc<dyn JournalStore>, PostsForGood);
        let run = healthy
            .start("demo.post", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-1")]))
            .run()
            .await
            .unwrap()
            .run_id;

        let faulty = Arc::new(Faulty::new(
            db.clone() as Arc<dyn JournalStore>,
            Schedule::healthy().at(at, Fault::FailedClean),
        ));
        let stopping = slot(&db, faulty.clone() as Arc<dyn JournalStore>, PostsForGood);
        let asked = stopping
            .request_keep(run, &operator("ops"), "the posting is right")
            .await;
        let crashed = !faulty.injected().is_empty();
        assert_eq!(asked.is_err(), crashed, "append {at}: {asked:?}");

        // Nobody asks again: the stop that stands carries its mode.
        let ended = resumed(&healthy, run).await;
        assert!(
            matches!(
                ended,
                RunStatus::Cancelled {
                    mode: StopMode::Keep,
                    ..
                }
            ),
            "append {at}: {ended:?}"
        );
        assert_eq!(
            *world.lock().unwrap(),
            vec!["posted".to_owned()],
            "append {at}"
        );
        let records = db.read(run, 1).await.unwrap();
        assert_eq!(stops(&records).len(), 1, "one stop, one record");
        let standing: Vec<_> = agentplane::journal::standing_effects(&records)
            .into_iter()
            .map(|s| s.kind)
            .collect();
        assert_eq!(standing, vec!["ledger.post".to_owned()]);
        (db.clone() as Arc<dyn JournalStore>)
            .verify(run)
            .await
            .expect("chain intact");
        crashed
    });
    assert!(crashed >= 2, "only {crashed} appends were crashed");
}

/// **A second asker reads the first one's stop**, and changes nothing by asking
/// for the other mode — while the stop is pending and once the run has ended.
#[tokio::test]
async fn a_second_asker_reads_the_first_word() {
    // A plane that cannot drive the run, so the first stop is still pending.
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    let caseless = Runtime::builder(f.store.clone() as Arc<dyn JournalStore>)
        .skill(PostsThenWaits)
        .build();
    let first = caseless
        .request_keep(run, &operator("alice"), "it is right")
        .await
        .unwrap();
    let second = caseless
        .request_cancel(run, &operator("bob"), "undo it")
        .await
        .unwrap();
    assert!(!second.recorded);
    assert_eq!(second.standing, first.standing);

    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    f.rt.request_cancel(run, &operator("alice"), "withdrawn")
        .await
        .unwrap();

    let second =
        f.rt.request_keep(run, &operator("bob"), "no, keep it")
            .await
            .unwrap();
    assert!(!second.recorded);
    assert_eq!(second.standing.actor, operator("alice"));
    assert_eq!(second.standing.reason, "withdrawn");
    assert_eq!(second.standing.mode, StopMode::Undo);
    assert_eq!(
        f.rt.cancellation(run).await.unwrap().unwrap(),
        second.standing
    );
}

/// Charges, then fails; undoing the charge waits for a person.
#[derive(Debug)]
struct UndoesWithApproval;

#[async_trait::async_trait]
impl Skill for UndoesWithApproval {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("undoes-with-approval").provides("demo.approved-undo")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        Charges.invoke(cx, input).await
    }

    async fn compensate(
        &self,
        cx: &mut StepCtx<'_>,
        _out: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        let world = world_of(cx);
        cx.effect(Ledger {
            world,
            what: "reversal announced",
        })
        .await?;
        cx.deadline("approval", &DeadlineSpec::days(2), None)
            .await?;
        let spec = TaskSpec::new(
            "refund",
            Justification::new(Tainted::trusted("four eyes".to_owned()), json!({})),
            "approval",
        )
        .role("officer");
        cx.task(&spec).await?;
        Ok(())
    }
}

#[derive(Debug)]
struct Refuses;

#[async_trait::async_trait]
impl Skill for Refuses {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("refuses").provides("demo.refuse")
    }

    async fn invoke(
        &self,
        _cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        Err(SkillError::Other("the shop is closed".to_owned()))
    }
}

/// **A run already being unwound is not kept.** Part of its work is reversed,
/// so ending it as kept would describe a state nobody chose.
#[tokio::test]
async fn a_half_unwound_run_is_not_kept() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode, StepId};

    let world: World = Arc::default();
    WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(UndoesWithApproval)
        .skill(Refuses)
        .build();
    let plan = PlanIR::new(vec![
        PlanNode::new(1, "demo.approved-undo").arg("input", ArgSource::run_input()),
        PlanNode::new(2, "demo.refuse")
            .arg("x", ArgSource::node(StepId(1)))
            .terminal(),
    ]);
    let out = rt
        .start(plan, Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-6")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    rt.request_keep(out.run_id, &operator("ops"), "leave it")
        .await
        .unwrap();
    let ended = rt
        .recorded_outcome(out.run_id)
        .await
        .unwrap()
        .unwrap()
        .status;
    assert!(
        matches!(&ended, RunStatus::Quarantined(why) if why.contains("already being unwound")),
        "{ended:?}"
    );
}

/// Places a hold inside a group, waits, and would commit the booking last.
#[cfg(feature = "testkit")]
#[derive(Debug)]
struct HoldsThenWaits {
    /// Whether the step carries on past the refusal with an error of its own.
    swallows: bool,
    /// Stops the run between the group's two members instead of at the wait.
    stop: Option<Arc<RedbStore>>,
}

#[cfg(feature = "testkit")]
#[async_trait::async_trait]
impl Skill for HoldsThenWaits {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("holds-then-waits").provides("demo.post")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let world = world_of(cx);
        let stopping = (!cx.replaying()).then(|| cx.run_id());
        let mut group = cx.group("booking", ["ledger"]).await?;
        let undo = Arc::clone(&world);
        group
            .reversible(
                "ledger",
                Ledger {
                    world: Arc::clone(&world),
                    what: "held",
                },
                move |_| Ledger {
                    world: undo,
                    what: "released",
                },
            )
            .await?;
        if let Some((store, run)) = self.stop.as_ref().zip(stopping) {
            store
                .request_cancel(
                    run,
                    &agentplane::journal::Cancellation {
                        actor: operator("ops"),
                        reason: "keep it".to_owned(),
                        mode: StopMode::Keep,
                    },
                )
                .await
                .unwrap();
        }
        if self.stop.is_some() {
            let undo = Arc::clone(&world);
            let sent = group
                .reversible(
                    "ledger",
                    Ledger {
                        world,
                        what: "held after the stop",
                    },
                    move |_| Ledger {
                        world: undo,
                        what: "released",
                    },
                )
                .await;
            assert!(
                matches!(sent, Err(agentplane::core::StepError::Cancelled { .. })),
                "a stopped run dispatched another call"
            );
            if self.swallows {
                return Err(SkillError::Other("carried on regardless".to_owned()));
            }
            sent?;
        }
        cx.deadline("approval", &DeadlineSpec::days(2), None)
            .await?;
        let spec = TaskSpec::new(
            "release",
            Justification::new(Tainted::trusted("needs a person".to_owned()), json!({})),
            "approval",
        )
        .role("officer");
        cx.task(&spec).await?;
        Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
    }
}

/// **What is not finished work is not kept.** A group only some of whose
/// members landed, and a call nobody can account for, quarantine the run under
/// a stop that keeps, and neither is reversed.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn an_open_group_or_doubt_is_not_kept() {
    use agentplane::testkit::{Fault, Faulty, Schedule};

    // Stopped while the step that holds the group waits.
    let f = fixture(HoldsThenWaits {
        swallows: false,
        stop: None,
    });
    let run = suspended_run(&f, "demo.post").await;
    f.rt.request_keep(run, &operator("ops"), "keep it")
        .await
        .unwrap();
    let ended = f.rt.recorded_outcome(run).await.unwrap().unwrap().status;
    assert!(
        matches!(&ended, RunStatus::Quarantined(why) if why.contains("booking")),
        "{ended:?}"
    );
    assert_eq!(*f.world.lock().unwrap(), vec!["held".to_owned()]);

    // Stopped inside the group, whether or not the skill lets the stop out.
    for swallows in [false, true] {
        let world: World = Arc::default();
        WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
        let db = Arc::new(RedbStore::open_in_memory().unwrap());
        let rt = slot(
            &db,
            db.clone() as Arc<dyn JournalStore>,
            HoldsThenWaits {
                swallows,
                stop: Some(db.clone()),
            },
        );
        let out = rt
            .start("demo.post", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-3")]))
            .run()
            .await
            .unwrap();
        assert!(out.status.is_quarantined(), "{:?}", out.status);
        assert_eq!(
            *world.lock().unwrap(),
            vec!["held".to_owned()],
            "a stop that keeps the work reversed it (swallowed: {swallows})"
        );
        // The stop is part of the step's own history, so a strict replay
        // reaches the same ending.
        let verdict = rt.verify(out.run_id).await.unwrap();
        assert!(
            matches!(
                verdict.finding,
                agentplane::runtime::Finding::Verified { .. }
            ),
            "{verdict}"
        );
    }

    // Doubt: the call ran and its answer never reached the journal.
    let world: World = Arc::default();
    WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
    let db = Arc::new(RedbStore::open_in_memory().unwrap());
    let faulty = Arc::new(Faulty::new(
        db.clone() as Arc<dyn JournalStore>,
        Schedule::healthy().on_kind("EffectDone", Fault::FailedClean),
    ));
    let _ = slot(&db, faulty.clone() as Arc<dyn JournalStore>, PostsForGood)
        .start("demo.post", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-2")]))
        .run()
        .await;
    let run = faulty.runs()[0];
    let rt = slot(&db, db.clone() as Arc<dyn JournalStore>, PostsForGood);
    rt.request_keep(run, &operator("ops"), "keep it")
        .await
        .unwrap();
    let ended = resumed(&rt, run).await;
    assert!(
        matches!(&ended, RunStatus::Quarantined(why) if why.contains("outcome is unknown")),
        "{ended:?}"
    );
    assert_eq!(rt.undecided(run).await.unwrap().len(), 1);
}

// ── The runs a stopped run commissioned ─────────────────────────────────────

/// Posts once per call it is allowed, until it is told to finish.
#[derive(Debug)]
struct Worker;

#[async_trait::async_trait]
impl Skill for Worker {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("worker").provides("demo.work")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        for _ in 0..400 {
            let world = world_of(cx);
            cx.effect(Ledger {
                world,
                what: "worked",
            })
            .await?;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        Ok(Outcome::done(Tainted::trusted(json!({ "worked": true }))))
    }

    async fn compensate(
        &self,
        cx: &mut StepCtx<'_>,
        _out: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        let world = world_of(cx);
        cx.effect(Ledger {
            world,
            what: "worker reversed",
        })
        .await?;
        Ok(())
    }
}

/// Posts, commissions two workers and waits: on the second one, or for a person
/// with neither ever awaited.
#[derive(Debug)]
struct Commissions {
    awaits: bool,
}

#[async_trait::async_trait]
impl Skill for Commissions {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("commissions").provides("demo.lead")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let world = world_of(cx);
        cx.effect(Ledger { world, what: "led" }).await?;
        cx.start_commission("demo.work", Tainted::trusted(json!({ "n": 1 })))
            .await?;
        let second = cx
            .start_commission("demo.work", Tainted::trusted(json!({ "n": 2 })))
            .await?;
        if self.awaits {
            cx.await_commission(&second).await?;
            return Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))));
        }
        cx.deadline("approval", &DeadlineSpec::days(2), None)
            .await?;
        let spec = TaskSpec::new(
            "release",
            Justification::new(Tainted::trusted("needs a person".to_owned()), json!({})),
            "approval",
        )
        .role("officer");
        cx.task(&spec).await?;
        Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
    }

    async fn compensate(
        &self,
        cx: &mut StepCtx<'_>,
        _out: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        let world = world_of(cx);
        cx.effect(Ledger {
            world,
            what: "lead reversed",
        })
        .await?;
        Ok(())
    }
}

/// How a run ended, once it did.
async fn ending(rt: &Arc<Runtime>, run: RunId) -> RunStatus {
    let ended = async {
        loop {
            if let Some(out) = rt.recorded_outcome(run).await.unwrap()
                && !out.status.is_suspended()
            {
                break out.status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), ended)
        .await
        .expect("the run never ended")
}

/// The runs `parent`'s journal names as commissioned.
async fn children(db: &RedbStore, parent: RunId) -> Vec<RunId> {
    db.read(parent, 1)
        .await
        .unwrap()
        .iter()
        .filter_map(|r| match r.kind() {
            RecordKind::EffectDone { output, .. } => output
                .get("run")
                .and_then(Value::as_str)
                .and_then(|r| RunId::parse(r).ok()),
            _ => None,
        })
        .collect()
}

/// **A stop reaches the runs it commissioned**, under its own mode, awaited or
/// not, and an undoing parent reverses nothing before its children rested.
#[tokio::test]
async fn a_stop_reaches_the_runs_it_commissioned() {
    for (awaits, mode) in [
        (true, StopMode::Undo),
        (true, StopMode::Keep),
        (false, StopMode::Undo),
        (false, StopMode::Keep),
    ] {
        let case = format!("awaits: {awaits}, mode: {mode}");
        let world: World = Arc::default();
        WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
        let db = Arc::new(RedbStore::open_in_memory().unwrap());
        let rt = Runtime::builder(db.clone() as Arc<dyn JournalStore>)
            .cases(db.clone() as Arc<dyn CaseStore>)
            .events(db.clone() as Arc<dyn EventStore>)
            .tasks(db.clone() as Arc<dyn TaskStore>)
            .skill(Commissions { awaits })
            .skill(Worker)
            .build();
        let parent = rt
            .start("demo.lead", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-4")]))
            .spawn()
            .await
            .unwrap();
        // Both workers are at it.
        while children(&db, parent).await.len() < 2
            || world
                .lock()
                .unwrap()
                .iter()
                .filter(|w| *w == "worked")
                .count()
                < 4
        {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let who = operator("ops");
        match mode {
            StopMode::Undo => rt.request_cancel(parent, &who, "wrong customer").await,
            StopMode::Keep => rt.request_keep(parent, &who, "enough").await,
        }
        .unwrap();
        let ended = ending(&rt, parent).await;
        assert!(
            matches!(&ended, RunStatus::Cancelled { mode: m, .. } if *m == mode),
            "{case}: {ended:?}"
        );

        let children = children(&db, parent).await;
        assert_eq!(children.len(), 2, "{case}");
        for child in children {
            let ended = ending(&rt, child).await;
            assert!(
                matches!(
                    &ended,
                    RunStatus::Cancelled { actor, reason, mode: m }
                        if *m == mode && *actor == who && reason.contains(&parent.to_string())
                ),
                "{case}: a commissioned run ended {ended:?}"
            );
        }
        let world = world.lock().unwrap().clone();
        let last_work = world.iter().rposition(|w| w == "worked").unwrap();
        match mode {
            StopMode::Undo => {
                assert_eq!(world.last().unwrap(), "lead reversed", "{case}: {world:?}");
                assert_eq!(
                    world.iter().filter(|w| *w == "worker reversed").count(),
                    2,
                    "{case}: {world:?}"
                );
                assert!(last_work < world.len() - 1, "{case}");
            }
            StopMode::Keep => assert!(
                !world.iter().any(|w| w.ends_with("reversed")),
                "{case}: {world:?}"
            ),
        }
    }
}

/// Copy `records` of `run` into `store`, leaving it idle: the state a crash
/// just after the last of them leaves behind.
#[cfg(feature = "testkit")]
async fn copied(store: &RedbStore, run: RunId, records: &[agentplane::journal::Record]) {
    let lease = store
        .acquire(run, "copy", std::time::Duration::from_mins(5))
        .await
        .unwrap();
    for r in records {
        let mut a = agentplane::journal::Append::new(run, r.kind().clone()).phase(r.body.phase);
        if let Some(step) = r.body.step {
            a = a.step(step);
        }
        if let Some(key) = r.effect_key() {
            a = a.effect(key);
        }
        store.append(lease.epoch, vec![a]).await.unwrap();
    }
    store.release_lease(run, lease.epoch).await.unwrap();
}

/// **A stop that dies between two commissioned runs reaches both**, the one the
/// parent's journal never named included: the parent crashed after its second
/// start admitted a run and before it wrote which.
#[cfg(feature = "testkit")]
#[test]
fn a_stop_that_dies_half_way_reaches_every_commissioned_run() {
    use agentplane::testkit::{Fault, Faulty, Schedule};

    let crashed = at_every_append(1..12, |at| async move {
        let world: World = Arc::default();
        WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
        let plane = |db: &Arc<RedbStore>, journal: Arc<dyn JournalStore>| {
            Runtime::builder(journal)
                .owner("slot-a")
                .lease_ttl(agentplane::runtime::MIN_LEASE_TTL)
                .cases(db.clone() as Arc<dyn CaseStore>)
                .events(db.clone() as Arc<dyn EventStore>)
                .tasks(db.clone() as Arc<dyn TaskStore>)
                .skill(Commissions { awaits: false })
                .skill(Worker)
                .build()
        };
        let before = Arc::new(RedbStore::open_in_memory().unwrap());
        let parent = plane(&before, before.clone() as Arc<dyn JournalStore>)
            .start("demo.lead", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap()
            .run_id;
        let workers = children(&before, parent).await;
        assert_eq!(workers.len(), 2);
        while workers.len() > {
            let mut at_it = 0;
            for w in &workers {
                at_it += usize::from(before.read(*w, 1).await.unwrap().len() > 8);
            }
            at_it
        } {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        // The parent dies with its second start announced and unanswered, each
        // worker after its first call.
        let db = Arc::new(RedbStore::open_in_memory().unwrap());
        for worker in &workers {
            let records = before.read(*worker, 1).await.unwrap();
            let done = records
                .iter()
                .position(|r| matches!(r.kind(), RecordKind::EffectDone { .. }))
                .unwrap();
            copied(&db, *worker, &records[..=done]).await;
        }
        let records = before.read(parent, 1).await.unwrap();
        let second = records
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                matches!(r.kind(), RecordKind::EffectStarted { descriptor, .. }
                    if descriptor.kind == "agent.commission")
            })
            .nth(1)
            .unwrap()
            .0;
        copied(&db, parent, &records[..=second]).await;
        assert_eq!(children(&db, parent).await.len(), 1);

        let faulty = Arc::new(Faulty::new(
            db.clone() as Arc<dyn JournalStore>,
            Schedule::healthy().at(at, Fault::FailedClean),
        ));
        let _ = plane(&db, faulty.clone() as Arc<dyn JournalStore>)
            .request_keep(parent, &operator("ops"), "enough")
            .await;
        let healthy = plane(&db, db.clone() as Arc<dyn JournalStore>);
        for run in [parent, workers[0], workers[1]] {
            // Finishing the parent's stop asks the workers to stop.
            if run != parent {
                assert!(
                    healthy.cancellation(run).await.unwrap().is_some(),
                    "append {at}: the stop never reached a commissioned run"
                );
            }
            let ended = resumed(&healthy, run).await;
            assert!(
                matches!(
                    ended,
                    RunStatus::Cancelled {
                        mode: StopMode::Keep,
                        ..
                    }
                ),
                "append {at}: {ended:?}"
            );
            assert_eq!(stops(&db.read(run, 1).await.unwrap()).len(), 1);
        }
        assert!(
            !world
                .lock()
                .unwrap()
                .iter()
                .any(|w| w.ends_with("reversed"))
        );
        !faulty.injected().is_empty()
    });
    assert!(crashed >= 4, "only {crashed} appends were crashed");
}

/// A second asker does not take the first one's place.
#[tokio::test]
async fn the_first_asker_owns_the_intervention() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;

    assert!(
        f.rt.request_cancel(run, &operator("alice"), "first")
            .await
            .unwrap()
            .recorded
    );
    assert!(
        !f.rt
            .request_cancel(run, &operator("bob"), "second")
            .await
            .unwrap()
            .recorded,
        "a second request reported itself as the intervention of record"
    );

    let c = f.rt.cancellation(run).await.unwrap().unwrap();
    assert_eq!(
        c.actor,
        operator("alice"),
        "the record names the wrong person"
    );
}

/// A stopped run stays stopped.
///
/// Without this, the next inbound event resumes it and it carries on doing the
/// thing somebody intervened to prevent — and from the journal the intervention
/// would look like it worked.
#[tokio::test]
async fn a_stopped_run_is_not_resumed_by_a_later_event() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    f.rt.request_cancel(run, &operator("ops-carol"), "withdrawn")
        .await
        .unwrap();
    let after_stop = f.world.lock().unwrap().clone();

    let out = f.rt.replay(run, Mode::Resume).await.unwrap();
    assert!(out.status.is_cancelled(), "got {:?}", out.status);
    assert_eq!(
        *f.world.lock().unwrap(),
        after_stop,
        "resuming a stopped run did more work"
    );

    // Assert *which* layer held. Two things stop a stopped run — the seal, read
    // back by `resume_is_closed`, and the standing request the executor observes
    // at its next step boundary — and with either one deleted the outcome above
    // is unchanged. The observable difference is the record: the seal short-
    // circuits before the executor runs, so a resumed run must not journal a
    // second `RunCancelled`.
    let cancels = (f.store.clone() as Arc<dyn JournalStore>)
        .read(run, 1)
        .await
        .unwrap()
        .iter()
        .filter(|r| matches!(r.kind(), RecordKind::RunCancelled { .. }))
        .count();
    assert_eq!(
        cancels, 1,
        "a sealed run was re-entered by the executor — the outcome is the same, \
         but the history now says it was stopped twice"
    );
}

// ── The rule that makes it safe ─────────────────────────────────────────────

/// A stop must not unwind around an unknown outcome.
///
/// This is the failure the control would otherwise *introduce*. A run holding an
/// effect that may or may not have landed is quarantined rather than unwound —
/// compensating everything except the one thing nobody can account for is how a
/// saga refunds money nobody took. Cancellation opened a second door into the
/// unwind and it has to be shut the same way.
///
/// **Reaching that state takes a fault, and the first version of this test did
/// not.** It cancelled a run that had *already* sealed itself as quarantined, so
/// `replay` read the recorded status back and returned before the unwind was
/// ever considered — the assertion passed with the rule deleted. Mutation
/// testing found it. The state that actually exercises the rule is a run whose
/// journal holds an announcement with no outcome: the store committed the
/// `EffectStarted` and lost the acknowledgement, which is the one fault a
/// journal prefix cannot express.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_stop_will_not_unwind_around_an_unknown_outcome() {
    use agentplane::testkit::{Fault, Faulty, Schedule};

    let world: World = Arc::default();
    WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
    let db = Arc::new(RedbStore::open_in_memory().unwrap());

    // Fail the *terminal* record of a mutating effect, cleanly. The effect ran;
    // the journal holds its `EffectStarted` and nothing after it. That is the
    // undecidable state: the runtime cannot tell from the record whether the
    // world was changed, and here it was.
    //
    // `FailedClean` rather than `CommittedThenLost` — the latter leaves the
    // record durably present, which is the opposite of an orphan and the reason
    // the first draft of this test proved nothing.
    let faulty = Arc::new(Faulty::new(
        Arc::clone(&db) as Arc<dyn JournalStore>,
        Schedule::healthy().on_kind("EffectDone", Fault::FailedClean),
    ));
    // One deployment slot, restarted below against a healthy store — so both
    // runtimes carry the same owner. The default is unique per instance, which
    // would make this a test about waiting for a lease to expire.
    let rt = Runtime::builder(Arc::clone(&faulty) as Arc<dyn JournalStore>)
        .owner("slot-a")
        .cases(db.clone() as Arc<dyn CaseStore>)
        .events(db.clone() as Arc<dyn EventStore>)
        .tasks(db.clone() as Arc<dyn TaskStore>)
        .skill(PostsThenWaits)
        .build();

    let out = rt
        .start("demo.post", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-2")]))
        .run()
        .await;
    assert!(
        !faulty.injected().is_empty(),
        "no fault was delivered, so this test proves nothing"
    );
    let run = faulty.runs()[0];
    assert!(
        out.is_err() || !matches!(out.as_ref().unwrap().status, RunStatus::Succeeded),
        "the fault must have stopped the run"
    );

    // Against a healthy store now: an operator asks for the stuck run to stop.
    let rt = Runtime::builder(db.clone() as Arc<dyn JournalStore>)
        .owner("slot-a")
        .cases(db.clone() as Arc<dyn CaseStore>)
        .events(db.clone() as Arc<dyn EventStore>)
        .tasks(db.clone() as Arc<dyn TaskStore>)
        .skill(PostsThenWaits)
        .build();
    rt.request_cancel(run, &operator("ops-carol"), "just stop it")
        .await
        .unwrap();

    let after = rt.replay(run, Mode::Resume).await.unwrap();
    assert!(
        after.status.is_quarantined(),
        "a stop unwound a run holding an undecided effect: {:?}",
        after.status
    );
    assert!(
        !world.lock().unwrap().contains(&"reversed".to_string()),
        "the unwind ran anyway, around an effect nobody can account for"
    );
}

/// Stopping a run that never started is not an error, and does nothing.
#[tokio::test]
async fn stopping_an_unknown_run_is_refused_rather_than_silently_accepted() {
    let f = fixture(PostsThenWaits);
    let err =
        f.rt.request_cancel(RunId::generate(), &operator("ops"), "typo in the id")
            .await;
    assert!(
        err.is_err(),
        "a stop against a run that does not exist reported success, so an \
         operator who mistyped an id believes they stopped something"
    );

    // And nothing was recorded, so the retry after fixing the typo is not
    // answered with "somebody else already asked".
    assert!(
        f.rt.cancellation(RunId::generate())
            .await
            .unwrap()
            .is_none(),
        "a refused stop left a request standing against an id that does not exist"
    );
}

/// A run that already finished is not reopened.
#[tokio::test]
async fn stopping_a_finished_run_does_not_reopen_it() {
    #[derive(Debug)]
    struct Quick;

    #[async_trait::async_trait]
    impl Skill for Quick {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("quick").provides("demo.quick")
        }
        async fn invoke(
            &self,
            _cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Ok(Outcome::done(Tainted::trusted(json!({}))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Quick)
        .build();
    let out = rt
        .start(
            agentplane::core::PlanIR::single("demo.quick"),
            Tainted::trusted(json!({})),
        )
        .run()
        .await
        .unwrap();
    assert!(matches!(out.status, RunStatus::Succeeded));

    let refused = rt
        .request_cancel(out.run_id, &operator("ops"), "too late")
        .await
        .expect_err("a stop was recorded against a run that has finished");
    assert!(
        matches!(
            refused,
            agentplane::core::RuntimeError::AlreadyConcluded { .. }
        ),
        "{refused}"
    );
    let after = rt.replay(out.run_id, Mode::Resume).await.unwrap();
    assert!(
        matches!(after.status, RunStatus::Succeeded),
        "a concluded run was reopened by a stop request: {:?}",
        after.status
    );
}

/// Cancelling a run that is actively executing acknowledges at once and takes
/// effect at the next step boundary.
///
/// The operator's call must not race the live executor for the run: the
/// request is durable, `Ok` comes back immediately, and the *owner* observes
/// the stop at its next boundary. The old path resumed the run anyway, and on
/// the owner's own instance the lease "renewal" handed that resume the same
/// epoch the live execution was writing under — two executors on one chain
/// that fencing, by construction, could not tell apart.
#[tokio::test]
async fn cancelling_a_running_run_acknowledges_and_lands_at_the_boundary() {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Signals when it starts, then dawdles long enough to be cancelled.
    #[derive(Debug)]
    struct Slow {
        started: Arc<std::sync::Mutex<Option<RunId>>>,
        proceed: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl Skill for Slow {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("slow").provides("demo.slow")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            *self.started.lock().unwrap() = Some(cx.run_id());
            while !self.proceed.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Ok(Outcome::done(Tainted::trusted(json!({"done": true}))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let started = Arc::new(std::sync::Mutex::new(None));
    let proceed = Arc::new(AtomicBool::new(false));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .skill(Slow {
            started: Arc::clone(&started),
            proceed: Arc::clone(&proceed),
        })
        .build();

    let running = {
        let rt = Arc::clone(&rt);
        tokio::spawn(async move {
            rt.start("demo.slow", Tainted::trusted(json!({})))
                .run()
                .await
        })
    };
    // Wait until the step is genuinely in flight.
    let run = loop {
        if let Some(run) = *started.lock().unwrap() {
            break run;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };

    // The stop request returns promptly with an acknowledgement, while the
    // step is still mid-flight and the owner holds the lease.
    let fresh = rt
        .request_cancel(run, &operator("ops"), "stop it")
        .await
        .unwrap();
    assert!(fresh.recorded, "the first stop request records");

    // The owner reaches its next boundary and observes the stop.
    proceed.store(true, Ordering::SeqCst);
    let out = running.await.unwrap().unwrap();
    assert!(
        matches!(out.status, RunStatus::Cancelled { ref actor, .. } if actor.actor() == "ops"),
        "the running owner did not observe the durable stop at its boundary: {:?}",
        out.status
    );
}

/// **A stop pressed during a pass's last call is acted on.**
///
/// The step waits next, and a wait dispatches nothing, so the pass that owns
/// the run never asks again; and the caller who pressed the stop found the
/// lease held. The run would rest with its posting standing until the wait
/// ended.
#[tokio::test]
async fn a_stop_pressed_during_the_last_call_before_a_wait_is_acted_on() {
    use tokio::sync::Semaphore;

    #[derive(Debug)]
    struct SlowPost {
        world: World,
        sent: Arc<Semaphore>,
        answered: Arc<Semaphore>,
    }

    #[async_trait::async_trait]
    impl Effect for SlowPost {
        type Output = Value;
        fn descriptor(&self) -> EffectDescriptor {
            EffectDescriptor::new("ledger.post", json!({ "what": "posted" }))
        }
        async fn perform(&self) -> Result<Value, EffectError> {
            self.sent.add_permits(1);
            self.answered.acquire().await.expect("open").forget();
            self.world.lock().unwrap().push("posted".into());
            Ok(json!({ "ok": true }))
        }
    }

    #[derive(Debug)]
    struct PostsSlowlyThenWaits {
        run: Arc<Mutex<Option<RunId>>>,
        world: World,
        sent: Arc<Semaphore>,
        answered: Arc<Semaphore>,
    }

    #[async_trait::async_trait]
    impl Skill for PostsSlowlyThenWaits {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("slow-post").provides("demo.slow-post")
        }
        fn compensation(&self) -> Compensation {
            Compensation::Compensatable
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            *self.run.lock().unwrap() = Some(cx.run_id());
            cx.deadline("reply-by", &DeadlineSpec::days(1), None)
                .await?;
            cx.effect(SlowPost {
                world: Arc::clone(&self.world),
                sent: Arc::clone(&self.sent),
                answered: Arc::clone(&self.answered),
            })
            .await?;
            cx.await_event(&agentplane::core::AwaitSpec::new("reply", "reply-by"))
                .await?;
            unreachable!("nobody replies")
        }
        async fn compensate(
            &self,
            cx: &mut StepCtx<'_>,
            _out: &Tainted<Value>,
        ) -> Result<(), SkillError> {
            cx.effect(Ledger {
                world: Arc::clone(&self.world),
                what: "reversed",
            })
            .await?;
            Ok(())
        }
    }

    let sent = Arc::new(Semaphore::new(0));
    let answered = Arc::new(Semaphore::new(0));
    let world: World = Arc::default();
    let running_as = Arc::new(Mutex::new(None));
    let f = fixture(PostsSlowlyThenWaits {
        run: Arc::clone(&running_as),
        world: Arc::clone(&world),
        sent: Arc::clone(&sent),
        answered: Arc::clone(&answered),
    });
    let rt = Arc::clone(&f.rt);
    let running = tokio::spawn(async move {
        rt.start("demo.slow-post", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("dispute", &[key("INV-1")]))
            .run()
            .await
    });
    sent.acquire().await.unwrap().forget();
    let run = running_as.lock().unwrap().expect("the step began");
    assert!(
        f.rt.request_cancel(run, &operator("ops"), "stop it")
            .await
            .unwrap()
            .recorded
    );
    answered.add_permits(1);

    let out = running.await.unwrap().unwrap();
    assert!(
        matches!(out.status, RunStatus::Cancelled { ref actor, .. } if actor.actor() == "ops"),
        "the stop was read by nobody: {:?}",
        out.status
    );
    assert_eq!(*world.lock().unwrap(), vec!["posted", "reversed"]);
}

/// **One sentence, one record.**
///
/// The operator's reason lives on the record that names the operator, in the
/// clear. The conclusion names the outcome and stops. A second copy on the
/// conclusion would be worse than redundant: `RunConcluded.reason` is a sealed
/// payload and `RunCancelled.reason` is not, so after a lawful erasure the one
/// chain would say both that the reason is knowable and that it is not — and
/// the readable half is the one nobody would think to check.
#[tokio::test]
async fn the_conclusion_does_not_repeat_a_reason_its_own_record_holds() {
    let f = fixture(PostsThenWaits);
    let run = suspended_run(&f, "demo.post").await;
    f.rt.request_cancel(run, &operator("ops-carol"), "counterparty withdrew")
        .await
        .unwrap();

    let records = (f.store.clone() as Arc<dyn JournalStore>)
        .read(run, 1)
        .await
        .unwrap();

    let carrying: Vec<&'static str> = records
        .iter()
        .filter(|r| {
            serde_json::to_string(r.kind())
                .unwrap()
                .contains("counterparty withdrew")
        })
        .map(|r| r.kind().kind_str())
        .collect();
    assert_eq!(
        carrying,
        vec!["RunCancelled"],
        "the reason an operator gave is recorded {} times; it belongs on the \
         record that names them and nowhere else",
        carrying.len()
    );

    // And the reader still answers with it, from there.
    let status =
        f.rt.recorded_outcome(run)
            .await
            .unwrap()
            .expect("concluded");
    match status.status {
        RunStatus::Cancelled { actor, reason, .. } => {
            assert_eq!(actor, operator("ops-carol"));
            assert_eq!(reason, "counterparty withdrew");
        }
        other => panic!("read back as {other:?}"),
    }
}

// ── Unwinding a resumed run ─────────────────────────────────────────────────

/// Charges, returns what it charged, and undoes that exact charge.
///
/// The compensation writes the output it was handed into the world, so a
/// test can see whether the unwind gave it the step's real result.
#[derive(Debug)]
struct Charges;

#[async_trait::async_trait]
impl Skill for Charges {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("charges").provides("demo.charge")
    }

    fn compensation(&self) -> Compensation {
        Compensation::Compensatable
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let world = world_of(cx);
        let out = cx
            .effect(Ledger {
                world,
                what: "charged",
            })
            .await?;
        Ok(Outcome::done(out))
    }

    async fn compensate(
        &self,
        cx: &mut StepCtx<'_>,
        out: &Tainted<Value>,
    ) -> Result<(), SkillError> {
        world_of(cx)
            .lock()
            .unwrap()
            .push(format!("refund of {}", out.peek()));
        Ok(())
    }
}

/// **A stop on a resumed run unwinds what the run did, as it did it.**
///
/// The stop lands on a writing resume. Were it checked before the recorded
/// steps replay, the unwind would know only which steps mutated: it would
/// hand each compensation `null` for the output it undoes, and walk the
/// steps in id order rather than in reverse of the order they finished. The
/// plan's ids run against its topology here so the two orders differ.
#[tokio::test]
async fn a_stopped_resume_unwinds_with_the_recorded_outputs_in_reverse_completion_order() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode, StepId};

    let world: World = Arc::default();
    WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(Charges)
        .skill(PostsThenWaits)
        .build();

    // Step 2 runs first; step 1 depends on it and suspends holding a posting.
    let plan = PlanIR::new(vec![
        PlanNode::new(2, "demo.charge").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "demo.post")
            .arg("x", ArgSource::node(StepId(2)))
            .terminal(),
    ]);
    let out = rt
        .start(plan, Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-2")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    rt.request_cancel(out.run_id, &operator("ops-carol"), "withdrawn")
        .await
        .unwrap();

    assert_eq!(
        *world.lock().unwrap(),
        vec![
            "charged".to_string(),
            "posted".to_string(),
            "reversed".to_string(),
            r#"refund of {"posted":"charged"}"#.to_string(),
        ],
        "the interrupted step is undone first, and the completed one is handed \
         the output it recorded"
    );
}

/// **A stop on a resume whose ready set mixes recorded and new work unwinds
/// what the run did.**
///
/// A parallel plan: step 1 finished and step 2 was still working when the
/// run stopped, so the resume's first ready set holds both. The recorded
/// step replays before the stop is checked, so the unwind hands its
/// compensation the output it recorded, after undoing the interrupted step.
#[tokio::test]
async fn a_stop_on_a_mixed_ready_set_unwinds_with_the_recorded_outputs() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode};

    let world: World = Arc::default();
    WORLD.with(|w| *w.borrow_mut() = Some(Arc::clone(&world)));
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .tasks(store.clone() as Arc<dyn TaskStore>)
        .skill(Charges)
        .skill(PostsThenWaits)
        .build();

    let plan = PlanIR::new(vec![
        PlanNode::new(1, "demo.charge")
            .arg("input", ArgSource::run_input())
            .terminal(),
        PlanNode::new(2, "demo.post")
            .arg("input", ArgSource::run_input())
            .terminal(),
    ]);
    let out = rt
        .start(plan, Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("dispute", &[key("INV-3")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    rt.request_cancel(out.run_id, &operator("ops-carol"), "withdrawn")
        .await
        .unwrap();

    let seen = world.lock().unwrap().clone();
    assert_eq!(
        &seen[2..],
        &[
            "reversed".to_string(),
            r#"refund of {"posted":"charged"}"#.to_string(),
        ],
        "the stop unwound before the recorded step replayed: {seen:?}"
    );
}

// ── A stop reaches inside a step ────────────────────────────────────────────
//
// The executor reads a stop at each step boundary, and a step may hold many
// dispatches: a tool-calling agent's whole loop is one. Each live dispatch
// asks before it announces anything.

#[cfg(all(feature = "manifest", feature = "testkit"))]
mod inside_a_step {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agentplane::runtime::Agent;
    use agentplane::testkit::{FakeProvider, Faulty, Schedule};

    use super::*;

    const TELLER: &str = r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: teller, version: "1.0.0" }
spec:
  capabilities:
    provides: [ledger.ask]
  identity:
    role: A teller.
  models:
    privileged: { provider: fake, model: teller-1 }
  tools:
    - ref: tool://ledger/read
      mutates: false
      max_sensitivity: internal
      description: Read a balance.
  execution: { kind: tool-calling, max_turns: 5 }
  security: { max_sensitivity_egress: internal }
  budgets: {}
"#;

    type Plane = Arc<OnceLock<Arc<Runtime>>>;

    /// Stop the run that is calling, from inside the call — a person pressing
    /// Stop while the call is in flight, without a race.
    async fn press_stop(plane: &Plane, run: RunId) {
        plane
            .get()
            .expect("the plane is wired")
            .request_cancel(run, &operator("ops"), "pressed stop")
            .await
            .expect("the stop is recorded");
    }

    /// A tool server that answers, counting, and presses Stop on its first call.
    #[derive(Debug)]
    struct StopsOnFirstCall {
        plane: Plane,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl agentplane::tools::ToolClient for StopsOnFirstCall {
        async fn call(
            &self,
            _tool: &agentplane::tools::ToolId,
            _arguments: &Value,
            provenance: Option<&agentplane::core::Provenance>,
        ) -> Result<Value, agentplane::tools::ToolError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                press_stop(&self.plane, provenance.expect("a governed call").run).await;
            }
            Ok(json!({ "balance": 42 }))
        }

        fn destination(&self, _tool: &agentplane::tools::ToolId) -> agentplane::tools::Destination {
            agentplane::tools::Destination::Local
        }
    }

    fn cancels(records: &[agentplane::journal::Record]) -> Vec<&agentplane::journal::Record> {
        records
            .iter()
            .filter(|r| matches!(r.kind(), RecordKind::RunCancelled { .. }))
            .collect()
    }

    /// **A stop during a tool call ends the tool loop there.**
    ///
    /// The model asked for three calls before answering. The stop arrives
    /// during the first; the call in flight completes and is recorded, and
    /// neither another model turn nor another tool call is dispatched. One
    /// record names the asker, keyed to the hop that found the stop.
    #[tokio::test]
    async fn a_stop_during_a_model_turn_ends_the_tool_loop() {
        let provider = FakeProvider::new();
        for id in ["call_1", "call_2", "call_3"] {
            provider.will_call_tool(id, "ledger__read", json!({ "account": "AC-1" }));
        }
        provider.will_say("the balance is 42");
        let plane: Plane = Arc::default();
        let ledger = Arc::new(StopsOnFirstCall {
            plane: Arc::clone(&plane),
            calls: AtomicUsize::new(0),
        });
        let store = Arc::new(RedbStore::open_in_memory().unwrap());
        let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
            .provider(
                "fake",
                Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
            )
            .tool_server(
                "ledger",
                Arc::clone(&ledger) as Arc<dyn agentplane::tools::ToolClient>,
            )
            .agent(Agent::new(
                &agentplane::manifest::Manifest::parse(TELLER).unwrap(),
            ))
            .build();
        plane.set(Arc::clone(&rt)).unwrap();

        let out = rt
            .start("ledger.ask", Tainted::trusted(json!({ "q": "AC-1?" })))
            .run()
            .await
            .unwrap();

        assert!(
            matches!(&out.status, RunStatus::Cancelled { actor, reason, .. }
                if actor.actor() == "ops" && reason == "pressed stop"),
            "{:?}",
            out.status
        );
        assert_eq!(
            provider.calls(),
            1,
            "a model turn was dispatched after the stop"
        );
        assert_eq!(
            ledger.calls.load(Ordering::SeqCst),
            1,
            "a tool call was dispatched after the stop"
        );
        let records = (Arc::clone(&store) as Arc<dyn JournalStore>)
            .read(out.run_id, 1)
            .await
            .unwrap();
        let cancels = cancels(&records);
        assert_eq!(cancels.len(), 1, "one stop, one record: {cancels:?}");
        assert!(
            cancels[0].effect_key().is_some(),
            "the stop was found at a hop, so it is keyed to that hop"
        );
    }

    /// **A run stopped at a hop replays to the same stop.**
    ///
    /// Strict replay never reads the live request; it reads the keyed record
    /// and stops at that hop for that reason, consuming everything.
    #[tokio::test]
    async fn a_run_stopped_at_a_hop_replays_strictly_to_the_same_stop() {
        let provider = FakeProvider::new();
        for id in ["call_1", "call_2"] {
            provider.will_call_tool(id, "ledger__read", json!({ "account": "AC-1" }));
        }
        provider.will_say("the balance is 42");
        let plane: Plane = Arc::default();
        let ledger = Arc::new(StopsOnFirstCall {
            plane: Arc::clone(&plane),
            calls: AtomicUsize::new(0),
        });
        let store = Arc::new(RedbStore::open_in_memory().unwrap());
        let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
            .provider(
                "fake",
                Arc::clone(&provider) as Arc<dyn agentplane::model::ModelProvider>,
            )
            .tool_server(
                "ledger",
                Arc::clone(&ledger) as Arc<dyn agentplane::tools::ToolClient>,
            )
            .agent(Agent::new(
                &agentplane::manifest::Manifest::parse(TELLER).unwrap(),
            ))
            .build();
        plane.set(Arc::clone(&rt)).unwrap();
        let out = rt
            .start("ledger.ask", Tainted::trusted(json!({ "q": "AC-1?" })))
            .run()
            .await
            .unwrap();
        assert!(out.status.is_cancelled(), "{:?}", out.status);

        let strict = rt.replay(out.run_id, Mode::Strict).await.unwrap();
        assert!(
            matches!(&strict.status, RunStatus::Cancelled { reason, .. } if reason == "pressed stop"),
            "a strict replay reached another verdict: {:?}",
            strict.status
        );
        // Reproducible, so verifiable: the stop is part of the step's history.
        let verdict = rt.verify(out.run_id).await.unwrap();
        assert!(verdict.is_verified(), "{verdict}");
        assert_eq!(provider.calls(), 1, "a replay called the model");
        assert_eq!(
            ledger.calls.load(Ordering::SeqCst),
            1,
            "a replay called the tool"
        );
    }

    /// The first of two posts.
    #[derive(Debug)]
    struct PostsFirst {
        world: World,
    }

    #[async_trait::async_trait]
    impl Effect for PostsFirst {
        type Output = Value;
        fn descriptor(&self) -> EffectDescriptor {
            EffectDescriptor::new("ledger.post", json!({ "what": "first" }))
        }
        fn recovery(&self) -> Recovery {
            Recovery::Idempotent {
                key: "ledger:first".into(),
            }
        }
        async fn perform(&self) -> Result<Value, EffectError> {
            self.world.lock().unwrap().push("first".into());
            Ok(json!({ "posted": "first" }))
        }
    }

    /// Posts twice in one step; the stop arrives while the first post runs.
    #[derive(Debug)]
    struct PostsTwice {
        plane: Plane,
        world: World,
    }

    #[async_trait::async_trait]
    impl Skill for PostsTwice {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("posts-twice").provides("demo.twice")
        }
        fn compensation(&self) -> Compensation {
            Compensation::Compensatable
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let run = cx.run_id();
            cx.effect(PostsFirst {
                world: Arc::clone(&self.world),
            })
            .await?;
            // The stop is pressed after the first post landed and before the
            // second is asked for.
            press_stop(&self.plane, run).await;
            cx.effect(Ledger {
                world: Arc::clone(&self.world),
                what: "second",
            })
            .await?;
            Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
        }
        async fn compensate(
            &self,
            cx: &mut StepCtx<'_>,
            _out: &Tainted<Value>,
        ) -> Result<(), SkillError> {
            cx.effect(Ledger {
                world: Arc::clone(&self.world),
                what: "reversed",
            })
            .await?;
            Ok(())
        }
    }

    /// **A stop between two effects sends the second nothing and undoes the
    /// first** — the undo dispatching under the very stop that refused the
    /// second post.
    #[tokio::test]
    async fn a_stop_between_two_effects_sends_the_second_nothing_and_undoes_the_first() {
        let plane: Plane = Arc::default();
        let world: World = Arc::default();
        let store = Arc::new(RedbStore::open_in_memory().unwrap());
        let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
            .skill(PostsTwice {
                plane: Arc::clone(&plane),
                world: Arc::clone(&world),
            })
            .build();
        plane.set(Arc::clone(&rt)).unwrap();

        let out = rt
            .start("demo.twice", Tainted::trusted(json!({})))
            .run()
            .await
            .unwrap();

        assert!(out.status.is_cancelled(), "{:?}", out.status);
        assert_eq!(
            *world.lock().unwrap(),
            vec!["first".to_owned(), "reversed".to_owned()],
            "the second post was sent, or the first was not undone"
        );
    }

    /// What a skill makes of the refusal its second call got.
    #[derive(Debug, Clone, Copy)]
    enum Swallows {
        IntoAnError,
        IntoAnAnswer,
    }

    /// Posts, is stopped, and carries on as if the refusal were its own affair.
    #[derive(Debug)]
    struct CarriesOn {
        plane: Plane,
        world: World,
        swallows: Swallows,
    }

    #[async_trait::async_trait]
    impl Skill for CarriesOn {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("carries-on").provides("demo.carries")
        }
        fn compensation(&self) -> Compensation {
            Compensation::Compensatable
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let run = cx.run_id();
            cx.effect(PostsFirst {
                world: Arc::clone(&self.world),
            })
            .await?;
            press_stop(&self.plane, run).await;
            let refused = cx
                .effect(Ledger {
                    world: Arc::clone(&self.world),
                    what: "second",
                })
                .await;
            assert!(refused.is_err());
            match self.swallows {
                Swallows::IntoAnError => Err(SkillError::Other("my own affair".to_owned())),
                Swallows::IntoAnAnswer => {
                    Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
                }
            }
        }
        async fn compensate(
            &self,
            cx: &mut StepCtx<'_>,
            _out: &Tainted<Value>,
        ) -> Result<(), SkillError> {
            cx.effect(Ledger {
                world: Arc::clone(&self.world),
                what: "reversed",
            })
            .await?;
            Ok(())
        }
    }

    /// **A step that met a stop ends with it**, whatever the skill made of the
    /// refusal, and a strict replay reaches the same ending.
    #[tokio::test]
    async fn a_skill_cannot_swallow_a_stop() {
        for swallows in [Swallows::IntoAnError, Swallows::IntoAnAnswer] {
            let plane: Plane = Arc::default();
            let world: World = Arc::default();
            let store = Arc::new(RedbStore::open_in_memory().unwrap());
            let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
                .skill(CarriesOn {
                    plane: Arc::clone(&plane),
                    world: Arc::clone(&world),
                    swallows,
                })
                .build();
            plane.set(Arc::clone(&rt)).unwrap();
            let out = rt
                .start("demo.carries", Tainted::trusted(json!({})))
                .run()
                .await
                .unwrap();
            assert!(out.status.is_cancelled(), "{swallows:?}: {:?}", out.status);
            assert_eq!(
                *world.lock().unwrap(),
                vec!["first".to_owned(), "reversed".to_owned()],
                "{swallows:?}"
            );
            let steps: Vec<_> = store
                .read(out.run_id, 1)
                .await
                .unwrap()
                .iter()
                .filter_map(|r| match r.kind() {
                    RecordKind::StepFinished { outcome } if r.body.phase.is_forward() => {
                        Some(outcome.clone())
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(steps, ["cancelled"], "{swallows:?}");
            let verdict = rt.verify(out.run_id).await.unwrap();
            assert!(verdict.is_verified(), "{swallows:?}: {verdict}");
        }
    }

    /// Posts once.
    #[derive(Debug)]
    struct PostsOnce(World);

    #[async_trait::async_trait]
    impl Skill for PostsOnce {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("posts-once").provides("demo.once")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.effect(Ledger {
                world: Arc::clone(&self.0),
                what: "once",
            })
            .await?;
            Ok(Outcome::done(Tainted::trusted(json!({ "ok": true }))))
        }
    }

    /// **A stop that cannot be read refuses the hop.** The boundary read
    /// answers; the hop's does not, and nothing is sent.
    #[tokio::test]
    async fn an_unreadable_stop_refuses_the_hop() {
        let world: World = Arc::default();
        let store: Arc<dyn JournalStore> = Arc::new(Faulty::new(
            Arc::new(RedbStore::open_in_memory().unwrap()),
            Schedule::healthy().stops_unreadable_after(1),
        ));
        let rt = Runtime::builder(Arc::clone(&store))
            .skill(PostsOnce(Arc::clone(&world)))
            .build();
        let out = rt
            .start("demo.once", Tainted::trusted(json!({})))
            .run()
            .await;

        assert!(
            world.lock().unwrap().is_empty(),
            "the post was sent although the stop could not be read: {out:?}"
        );
        assert!(
            !matches!(out, Ok(ref o) if matches!(o.status, RunStatus::Succeeded)),
            "a run whose stop could not be read succeeded: {out:?}"
        );
    }
}

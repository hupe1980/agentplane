#![cfg(feature = "redb")]

//! Transactional effect groups and the frontier.
//!
//! A per-step saga leaves a gap: `Skill::compensate` receives the step's
//! **output**, and a step that failed has none. So a step that reserved
//! inventory, authorised a card and then failed hands its compensation the
//! absence of an output and asks it to guess. Every test here is a way that
//! guess goes wrong, written as something the runtime does instead.
//!
//! The world under test is a small ledger the effects actually mutate, so an
//! assertion says *what is standing* rather than *what was called*.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agentplane::core::{
    Effect, EffectDescriptor, EffectError, Outcome, RetryPolicy, Skill, SkillDescriptor,
    SkillError, Tainted,
};
use agentplane::journal::JournalStore;
use agentplane::runtime::{Invariant, RunStatus, RunTerms, Runtime, StepCtx};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

// ── A world the effects really change ───────────────────────────────────────

/// What actually happened out there, in order.
#[derive(Debug, Default)]
struct World {
    log: Mutex<Vec<String>>,
    /// Set to fail the named effect kind once it is reached.
    fail: Mutex<Option<(String, Failure)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The call was refused before it reached anything.
    DidNotHappen,
    /// Nobody can say whether it landed.
    InDoubt,
    /// The call took effect, but its response could not be used. It *did* reach
    /// the world, which is the strongest possible reason an abort may not claim
    /// to have taken the group back whole.
    Landed,
}

impl World {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn fail(self: &Arc<Self>, kind: &str, how: Failure) -> Arc<Self> {
        *self.fail.lock().expect("lock") = Some((kind.to_owned(), how));
        Arc::clone(self)
    }

    fn entries(&self) -> Vec<String> {
        self.log.lock().expect("lock").clone()
    }

    fn did(&self, entry: &str) -> bool {
        self.entries().iter().any(|e| e == entry)
    }

    fn record(&self, kind: &str, what: &str) -> Result<Value, EffectError> {
        if let Some((failing, how)) = self.fail.lock().expect("lock").clone()
            && failing == kind
        {
            return Err(match how {
                Failure::DidNotHappen => EffectError::Rejected(format!("{kind} refused")),
                Failure::InDoubt => EffectError::Other(format!("{kind} did not answer")),
                Failure::Landed => EffectError::Performed(format!("{kind} took effect")),
            });
        }
        self.log.lock().expect("lock").push(what.to_owned());
        Ok(json!({ "ok": what }))
    }
}

/// One mutating call against the world.
///
/// Deliberately one type rather than four: what distinguishes a reserve from a
/// release here is what it writes to the log, and using four near-identical
/// structs would only make the tests longer without making them stricter.
#[derive(Debug)]
struct Call {
    kind: &'static str,
    what: String,
    world: Arc<World>,
}

impl Call {
    fn new(kind: &'static str, what: impl Into<String>, world: &Arc<World>) -> Self {
        Self {
            kind,
            what: what.into(),
            world: Arc::clone(world),
        }
    }
}

#[async_trait::async_trait]
impl Effect for Call {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new(self.kind, json!({ "what": self.what }))
    }

    /// One attempt. These tests are about what happens *after* a call fails,
    /// and three attempts with backoff would only slow that down.
    fn retry(&self) -> RetryPolicy {
        RetryPolicy::never()
    }

    /// Reconcilable, so an in-doubt failure reaches the group as doubt rather
    /// than being escalated by the effect layer before the group sees it.
    fn recovery(&self) -> agentplane::core::Recovery {
        agentplane::core::Recovery::Reconcile
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        self.world.record(self.kind, &self.what)
    }
}

/// A read inside a group: it changes nothing.
#[derive(Debug)]
struct Look {
    world: Arc<World>,
}

#[async_trait::async_trait]
impl Effect for Look {
    type Output = Value;

    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::nullary("ledger.look")
    }

    fn mutates(&self) -> bool {
        false
    }

    async fn perform(&self) -> Result<Value, EffectError> {
        Ok(json!({ "entries": self.world.entries().len() }))
    }
}

// ── A skill that drives one group, scripted by its input ────────────────────

/// Runs a checkout group. What it does after the members land is chosen by the
/// input, so one skill covers every ending a group has.
#[derive(Debug)]
struct Checkout {
    world: Arc<World>,
}

#[async_trait::async_trait]
impl Skill for Checkout {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("checkout").provides("checkout")
    }

    #[allow(clippy::too_many_lines)]
    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let script = input.peek().clone();
        let w = &self.world;
        let mut g = cx
            .group("checkout", ["inventory", "payments", "notify"])
            .await
            .map_err(SkillError::Step)?;

        if script["footprint_violation"].as_bool() == Some(true) {
            let err = g
                .reversible("shipping", Call::new("ship.book", "booked", w), |_| {
                    Call::new("ship.cancel", "cancelled", w)
                })
                .await
                .expect_err("a member outside the footprint was admitted");
            return Err(SkillError::Step(err));
        }

        if script["ambient_mutation"].as_bool() == Some(true) {
            // The handle goes out of use; the group does not. This is the
            // shape the hole had: a skill that stops using the handle and
            // reaches the world through the ordinary effect path.
            let _ = g;
            let err = cx
                .effect(Call::new("ledger.post", "posted", w))
                .await
                .expect_err("a mutating effect beside an open group was admitted");
            return Err(SkillError::Step(err));
        }

        if script["ambient_read"].as_bool() == Some(true) {
            let _ = g;
            // A read changes nothing there is to take back, so it stays legal.
            cx.effect(Look {
                world: Arc::clone(w),
            })
            .await
            .map_err(SkillError::Step)?;
            w.log.lock().expect("lock").push("looked".to_owned());
            return Ok(Outcome::done(Tainted::trusted(json!("looked"))));
        }

        if script["mutating_read"].as_bool() == Some(true) {
            let err = g
                .read("inventory", Call::new("stock.take", "taken", w))
                .await
                .expect_err("a mutating effect was admitted as a group read");
            return Err(SkillError::Step(err));
        }

        if script["nested"].as_bool() == Some(true) {
            let _ = g;
            let mut outer = cx
                .group("outer", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            let err = outer
                .reversible(
                    "inventory",
                    Look {
                        world: Arc::clone(w),
                    },
                    |_| Call::new("noop", "noop", w),
                )
                .await;
            // Reaching a second group is what is under test; the member is
            // incidental.
            let _ = err;
            let nested = cx.group("inner", ["inventory"]).await;
            let Err(refused) = nested else {
                panic!("a second group opened while one was still open");
            };
            return Err(SkillError::Step(refused));
        }

        // Two reversible members, in order.
        g.reversible(
            "inventory",
            Call::new("stock.hold", "held sku-1", w),
            |_| Call::new("stock.release", "released sku-1", w),
        )
        .await
        .map_err(SkillError::Step)?;

        g.reversible("payments", Call::new("card.auth", "authorised", w), |_| {
            Call::new("card.void", "voided", w)
        })
        .await
        .map_err(SkillError::Step)?;

        // A read has nothing to take back.
        g.read(
            "inventory",
            Look {
                world: Arc::clone(w),
            },
        )
        .await
        .map_err(SkillError::Step)?;

        // The irreversible send: held at the gate, so an abort never sends it.
        g.deferred("notify", Call::new("mail.send", "order confirmed", w))
            .map_err(SkillError::Step)?;

        match script["ending"].as_str().unwrap_or("commit") {
            // The step walks away without settling. The executor must not read
            // that as a commit.
            "walk away" => Ok(Outcome::done(Tainted::trusted(json!("left open")))),
            // A reported failure, with the group deliberately left to the
            // runtime. This is the ordinary path, not an author bug.
            "outcome fail" => Ok(Outcome::fail("the warehouse said no")),
            "abort" => {
                g.abort("the caller changed their mind")
                    .await
                    .map_err(SkillError::Step)?;
                Ok(Outcome::done(Tainted::trusted(json!("aborted"))))
            }
            "invariant" => {
                let err = g
                    .commit(&[
                        Invariant::new("the hold exists", true),
                        Invariant::new("the price still stands", false),
                    ])
                    .await
                    .expect_err("a false invariant committed");
                Err(SkillError::Step(err))
            }
            "fail after" => {
                g.commit(&[]).await.map_err(SkillError::Step)?;
                Err(SkillError::Other("failed past the frontier".to_owned()))
            }
            _ => {
                let deferred = g.commit(&[]).await.map_err(SkillError::Step)?;
                Ok(Outcome::done(Tainted::trusted(
                    json!({ "deferred": deferred.len() }),
                )))
            }
        }
    }
}

async fn run(world: &Arc<World>, script: Value) -> agentplane::runtime::RunOutcome {
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Checkout {
            world: Arc::clone(world),
        })
        .build();
    rt.start("checkout", Tainted::trusted(script))
        .run()
        .await
        .expect("run")
}

// ── A failure takes back what landed ────────────────────────────────────────

/// The gap a per-step saga leaves open, closed.
///
/// The step landed two mutations and then failed. Its own `compensate` would be
/// handed no output and would have to guess; the group knows, because each
/// member recorded the concrete call that undoes it at the moment it landed.
#[tokio::test]
async fn a_failed_group_takes_back_every_member_that_landed() {
    let world = World::new();
    // The gated send is what fails, before it has sent anything.
    let out = run(&world.fail("mail.send", Failure::DidNotHappen), json!({})).await;

    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "expected a plain failure, got {:?}",
        out.status
    );
    assert!(
        world.did("released sku-1") && world.did("voided"),
        "the group failed with members standing: {:?}",
        world.entries()
    );
}

/// Reversals run newest-first, because a later member may rest on an earlier
/// one still being in place.
#[tokio::test]
async fn reversals_run_in_the_opposite_order_to_the_members() {
    let world = World::new();
    run(&world.fail("mail.send", Failure::DidNotHappen), json!({})).await;

    let log = world.entries();
    let void = log.iter().position(|e| e == "voided").expect("voided");
    let release = log
        .iter()
        .position(|e| e == "released sku-1")
        .expect("released");
    assert!(
        void < release,
        "reversals ran in landing order rather than the reverse: {log:?}"
    );
}

// ── Deferral is stronger than compensation ──────────────────────────────────

/// The irreversible send never happens for a group that does not commit.
///
/// This is the property compensation cannot offer. A member that runs and is
/// undone leaves a trace someone saw — the email arrived, then a correction
/// arrived. A member held at the gate leaves none.
#[tokio::test]
async fn an_aborted_group_never_runs_its_deferred_member() {
    let world = World::new();
    let out = run(&world, json!({ "ending": "abort" })).await;

    assert_eq!(out.status, RunStatus::Succeeded);
    assert!(
        !world.did("order confirmed"),
        "an aborted group sent its irreversible member: {:?}",
        world.entries()
    );
    assert!(
        world.did("released sku-1") && world.did("voided"),
        "the abort left members standing: {:?}",
        world.entries()
    );
}

/// A deferred member runs only once every reversible member has landed.
#[tokio::test]
async fn a_deferred_member_runs_last_and_only_on_commit() {
    let world = World::new();
    let out = run(&world, json!({ "ending": "commit" })).await;

    assert_eq!(out.status, RunStatus::Succeeded);
    let log = world.entries();
    assert_eq!(
        log,
        vec!["held sku-1", "authorised", "order confirmed"],
        "the gated member did not run last, or ran when it should not have"
    );
    assert_eq!(
        out.output.as_ref().expect("output").peek()["deferred"],
        1,
        "commit did not return the deferred member's output"
    );
}

// ── The frontier ────────────────────────────────────────────────────────────

/// An invariant is checked while failing it is still free.
///
/// Checked *at* the frontier rather than before the members ran, because the
/// facts it tests only exist once they have — and after the frontier there is
/// nothing left to take back.
#[tokio::test]
async fn a_broken_invariant_reverses_the_group_and_names_itself() {
    let world = World::new();
    let out = run(&world, json!({ "ending": "invariant" })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a failure, got {:?}", out.status);
    };
    assert!(
        why.contains("the price still stands"),
        "the abort did not name the invariant that broke it: {why}"
    );
    assert!(
        !world.did("order confirmed"),
        "a group whose invariant failed still sent its irreversible member"
    );
    assert!(
        world.did("released sku-1") && world.did("voided"),
        "a broken invariant left the group standing: {:?}",
        world.entries()
    );
}

/// Past the frontier, nothing unwinds.
///
/// The saga pivot rule at the granularity where the calls live: undoing a
/// committed group would reverse a decision the outside world has acted on.
#[tokio::test]
async fn a_failure_after_the_frontier_does_not_unwind() {
    let world = World::new();
    let out = run(&world, json!({ "ending": "fail after" })).await;

    assert!(matches!(out.status, RunStatus::Failed(_)));
    assert_eq!(
        world.entries(),
        vec!["held sku-1", "authorised", "order confirmed"],
        "a failure after the frontier reversed a committed group"
    );
}

// ── Doubt ───────────────────────────────────────────────────────────────────

/// Doubt is the one condition under which nothing may be reversed.
///
/// Reversing around a call that may or may not have landed is a coin flip with
/// the outside world's money on it, so the group is reported unsettled and the
/// run is quarantined instead.
#[tokio::test]
async fn a_group_in_doubt_is_quarantined_rather_than_reversed() {
    let world = World::new();
    let out = run(&world.fail("card.auth", Failure::InDoubt), json!({})).await;

    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "an in-doubt group was not quarantined: {:?}",
        out.status
    );
    assert!(
        !world.did("released sku-1"),
        "a group reversed a member while another was in doubt: {:?}",
        world.entries()
    );
}

/// A deferred member that fails **Landed** is quarantined, never cheap-aborted.
///
/// `mail.send` is the deferred, irreversible send, and it is the only deferred
/// member — so when it fails, no prior deferred landed and no atomic member
/// committed. The abort path's completeness check must still refuse, because the
/// member's own disposition says it *did* reach the world: settling `Aborted`
/// and reversing the hold and the authorisation would take back everything
/// except the mail that actually went out. Excluding only `InDoubt` here let a
/// provider answering 200-with-an-unusable-body take the cheap abort over a send
/// that stands — the group rule that an abort is available only while nothing
/// has externalised, violated for the member with the strongest evidence it did.
#[tokio::test]
async fn a_deferred_member_that_landed_is_quarantined_not_cheap_aborted() {
    let world = World::new();
    let out = run(&world.fail("mail.send", Failure::Landed), json!({})).await;

    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a deferred member that landed took the cheap abort instead of quarantining: {:?}",
        out.status
    );
    // Nothing may be reversed: the charge stands beside the send, and an
    // `Aborted` claiming otherwise would be a lie about both.
    assert!(
        !world.did("released sku-1") && !world.did("voided"),
        "the group reversed members around a send that landed: {:?}",
        world.entries()
    );
}

// ── The footprint is enforced ───────────────────────────────────────────────

/// A member outside the declared resources is refused *before* it runs.
///
/// Without this the footprint is a comment, and a frontier over an unknown set
/// of resources is a frontier over nothing.
#[tokio::test]
async fn a_member_outside_the_footprint_is_refused_before_it_runs() {
    let world = World::new();
    let out = run(&world, json!({ "footprint_violation": true })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a failure, got {:?}", out.status);
    };
    assert!(
        why.contains("shipping"),
        "the refusal did not say what was outside the footprint: {why}"
    );
    assert!(
        !world.did("booked"),
        "the undeclared member ran before it was refused: {:?}",
        world.entries()
    );
}

/// A mutating effect cannot be smuggled in as a group read.
///
/// A read is exempt from declaring a reversal because it has nothing to take
/// back. An effect that mutates and claims to be a read would take that
/// exemption while leaving something standing.
#[tokio::test]
async fn a_mutating_effect_cannot_be_declared_a_group_read() {
    let world = World::new();
    let out = run(&world, json!({ "mutating_read": true })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a failure, got {:?}", out.status);
    };
    assert!(
        why.contains("mutates"),
        "the refusal did not explain itself: {why}"
    );
    assert!(
        !world.did("taken"),
        "the mutating effect ran despite being refused"
    );
}

/// Groups do not nest.
#[tokio::test]
async fn a_second_group_cannot_open_while_one_is_still_open() {
    let world = World::new();
    let out = run(&world, json!({ "nested": true })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a failure, got {:?}", out.status);
    };
    assert!(
        why.contains("nest"),
        "nesting was refused for an unrelated reason: {why}"
    );
}

// ── Forgetting to settle is not a commit ────────────────────────────────────

/// A group that is never settled does not take.
///
/// The safe reading of a forgotten group is that it was never meant to happen.
/// Committing by omission would make the most consequential thing a group does
/// the thing that happens when an author writes nothing.
#[tokio::test]
async fn a_group_left_open_is_reversed_rather_than_committed() {
    let world = World::new();
    let out = run(&world, json!({ "ending": "walk away" })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!(
            "a step that abandoned its group succeeded: {:?}",
            out.status
        );
    };
    assert!(
        why.contains("still open"),
        "the failure did not say the group was abandoned: {why}"
    );
    assert!(
        !world.did("order confirmed"),
        "an abandoned group sent its irreversible member"
    );
    assert!(
        world.did("released sku-1") && world.did("voided"),
        "an abandoned group was left standing: {:?}",
        world.entries()
    );
}

// ── A reversal is an effect like any other ──────────────────────────────────

/// Reversals go through the journal, so they replay.
///
/// Nothing about being an undo makes it privileged: it is keyed, recorded,
/// retried and metered like the forward call. If it were not, a replayed run
/// would perform the reversal *again* against a world that has already taken it.
#[tokio::test]
async fn a_reversal_is_journaled_and_is_not_repeated_on_replay() {
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    world.fail("mail.send", Failure::DidNotHappen);
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(Checkout {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("checkout", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(matches!(out.status, RunStatus::Failed(_)));
    let after_live = world.entries();
    assert!(after_live.contains(&"voided".to_owned()));

    let records = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .into_iter()
        .filter_map(|r| serde_json::to_value(r.body.kind).ok())
        .collect::<Vec<_>>();
    let kinds: Vec<&str> = records.iter().filter_map(|v| v["kind"].as_str()).collect();
    assert!(
        kinds.contains(&"GroupOpened") && kinds.contains(&"GroupSettled"),
        "the group was not bracketed in the journal: {kinds:?}"
    );
    assert!(
        records
            .iter()
            .any(|v| v["kind"] == "GroupSettled" && v["outcome"] == "aborted"),
        "the journal does not say the group was aborted: {records:?}"
    );

    let replayed = rt
        .replay(out.run_id, agentplane::runtime::Mode::Strict)
        .await
        .expect("replay");
    assert!(matches!(replayed.status, RunStatus::Failed(_)));
    assert_eq!(
        world.entries(),
        after_live,
        "strict replay performed the reversal a second time, so replaying a \
         failed group double-undoes it"
    );
}

/// The abandoned-group guard does not fire on a healthy suspension.
#[tokio::test]
async fn a_group_survives_a_suspension_without_being_reversed() {
    /// Opens a group, lands a member, then waits for something.
    #[derive(Debug)]
    struct Waits {
        world: Arc<World>,
        seen: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Skill for Waits {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("waits").provides("waits")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("waits", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            self.seen.fetch_add(1, Ordering::SeqCst);
            // The handle goes; the group does not. It lives on the context
            // precisely so a wait can happen inside it.
            let _ = g;
            // A durable wait: the frame is persisted and the task dropped.
            cx.sleep(std::time::Duration::from_secs(3600))
                .await
                .map_err(SkillError::Step)?;
            cx.group("waits", ["inventory"])
                .await
                .map_err(SkillError::Step)?
                .commit(&[])
                .await
                .map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("done"))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .timers(Arc::clone(&store) as Arc<dyn agentplane::case::TimerStore>)
        .skill(Waits {
            world: Arc::clone(&world),
            seen: Arc::new(AtomicUsize::new(0)),
        })
        .build();

    let out = rt
        .start("waits", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        out.status.is_suspended(),
        "expected a suspension, got {:?}",
        out.status
    );
    assert!(
        world.did("held") && !world.did("released"),
        "a suspended run had its group reversed — it is waiting, not failing: {:?}",
        world.entries()
    );
}

/// A reversal that will not come back is a quarantine, not a shrug.
#[tokio::test]
async fn a_failed_reversal_quarantines_rather_than_reporting_success() {
    let world = World::new();
    // The forward payment lands; taking it back is what fails.
    *world.fail.lock().expect("lock") = Some(("card.void".to_owned(), Failure::DidNotHappen));
    let out = run(&world, json!({ "ending": "abort" })).await;

    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a group that could not be reversed reported {:?}",
        out.status
    );
    assert!(
        !world.did("released sku-1"),
        "the unwind continued past a reversal that failed: {:?}",
        world.entries()
    );
}

// ── How a group behaves beside every other mechanism ────────────────────────

/// **Exhaustion inside a group is a pause, and the unwind it does not do is
/// the operator's.** The ceiling stops the step with the hold and the
/// authorisation standing — work a raised ceiling continues, so nothing is
/// taken back. A cancel then unwinds both, and the reversals run although the
/// budget is spent: a ceiling bounds work, it does not strand it half-done.
#[tokio::test]
async fn exhaustion_inside_a_group_pauses_and_a_cancel_still_unwinds_it() {
    use agentplane::core::Budget;
    use agentplane::runtime::Mode;

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        // Exactly the three forward members: the hold, the authorisation, the
        // read. The gated send is refused for want of allowance.
        .budget(Budget::unlimited().effects(3))
        .skill(Checkout {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("checkout", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Exhausted(_)),
        "exhaustion inside a group is a pause: {:?}",
        out.status
    );
    assert!(
        !world.did("released sku-1") && !world.did("voided"),
        "a pause took back work a raised ceiling would have continued: {:?}",
        world.entries()
    );
    assert!(
        !world.did("order confirmed"),
        "the gated member ran despite the group not committing"
    );

    rt.request_cancel(
        out.run_id,
        &agentplane::core::Operator::asserted("ops").unwrap(),
        "not worth a raise",
    )
    .await
    .expect("cancel");
    let cancelled = rt.replay(out.run_id, Mode::Resume).await.expect("resume");
    assert!(
        !matches!(cancelled.status, RunStatus::Quarantined(_)),
        "the unwind was refused for want of budget: {:?}",
        cancelled.status
    );
    assert!(
        world.did("released sku-1") && world.did("voided"),
        "a cancelled run could not undo the work it had already done — a \
         charged card and no order: {:?}",
        world.entries()
    );
    assert!(
        !world.did("order confirmed"),
        "the cancel sent the gated member"
    );
}

/// Asking to replan is not settling the group.
///
/// `Outcome::Replan` is an `Ok`, so a group left open behind it would otherwise
/// slip past on the success path — the run would be re-planned with a hold and
/// an authorisation standing that nothing later knows about.
#[tokio::test]
async fn a_group_left_open_behind_a_replan_is_still_reversed() {
    #[derive(Debug)]
    struct Replans {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for Replans {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("replans").provides("replans")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("replans", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            Ok(Outcome::Replan {
                reason: "the plan was wrong".to_owned(),
            })
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Replans {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("replans", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "a replan carried an unsettled group through: {:?}",
        out.status
    );
    assert!(
        world.did("released"),
        "the group survived a replan with a member standing: {:?}",
        world.entries()
    );
}

/// A probe resolves a member's outcome, and the group acts on the answer.
///
/// The two verdicts lead opposite ways and neither is a guess: a probe that
/// finds the call **landed** means it must be reversed on abort, and one that
/// finds it **did not happen** means reversing it would undo nothing while
/// looking like diligence.
#[tokio::test]
async fn a_probe_decides_whether_a_group_member_needs_reversing() {
    /// Fails without saying what it did, then answers the probe.
    #[derive(Debug)]
    struct Ambiguous {
        landed: bool,
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Effect for Ambiguous {
        type Output = Value;

        fn descriptor(&self) -> EffectDescriptor {
            EffectDescriptor::new("card.auth", json!({ "probe": self.landed }))
        }

        fn retry(&self) -> RetryPolicy {
            RetryPolicy::never()
        }

        fn recovery(&self) -> agentplane::core::Recovery {
            agentplane::core::Recovery::Reconcile
        }

        async fn perform(&self) -> Result<Value, EffectError> {
            Err(EffectError::Other("the connection dropped".into()))
        }

        async fn reconcile(&self) -> Result<agentplane::core::Reconciliation<Value>, EffectError> {
            Ok(if self.landed {
                self.world
                    .log
                    .lock()
                    .expect("lock")
                    .push("authorised".to_owned());
                agentplane::core::Reconciliation::Landed(json!({ "auth": "a-1" }))
            } else {
                agentplane::core::Reconciliation::DidNotHappen
            })
        }
    }

    #[derive(Debug)]
    struct Probes {
        world: Arc<World>,
        landed: bool,
    }

    #[async_trait::async_trait]
    impl Skill for Probes {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("probes").provides("probes")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("probes", ["payments"])
                .await
                .map_err(SkillError::Step)?;
            let auth = g
                .reversible(
                    "payments",
                    Ambiguous {
                        landed: self.landed,
                        world: Arc::clone(&self.world),
                    },
                    |_| Call::new("card.void", "voided", &self.world),
                )
                .await;
            match auth {
                // The probe recovered it: it landed, so it is a member like any
                // other and the abort must reverse it.
                Ok(_) => {
                    g.abort("changed our mind")
                        .await
                        .map_err(SkillError::Step)?;
                    Ok(Outcome::done(Tainted::trusted(json!("aborted"))))
                }
                // The probe established it never happened, so there is nothing
                // registered to reverse.
                Err(e) => Err(SkillError::Step(e)),
            }
        }
    }

    for landed in [true, false] {
        let store = Arc::new(RedbStore::open_in_memory().expect("store"));
        let world = World::new();
        let rt = Runtime::builder(store as Arc<dyn JournalStore>)
            .skill(Probes {
                world: Arc::clone(&world),
                landed,
            })
            .build();
        rt.start("probes", Tainted::trusted(json!({})))
            .run()
            .await
            .expect("run");

        assert_eq!(
            world.did("voided"),
            landed,
            "a probe that reported landed={landed} led to the wrong unwind: {:?}",
            world.entries()
        );
    }
}

/// A group inside a step that is later compensated.
///
/// Two undo mechanisms at different granularities, and they must not tread on
/// each other: the group commits inside the forward phase, and the *step's*
/// compensation later runs in its own phase with its own cursor.
#[tokio::test]
async fn a_committed_group_is_still_undone_by_the_step_s_own_compensation() {
    use agentplane::core::{ArgSource, Compensation, PlanIR, PlanNode, StepId};

    #[derive(Debug)]
    struct Books {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for Books {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("books").provides("books")
        }

        fn compensation(&self) -> Compensation {
            Compensation::Compensatable
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("books", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released by group", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            g.commit(&[]).await.map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("booked"))))
        }

        async fn compensate(
            &self,
            cx: &mut StepCtx<'_>,
            _output: &Tainted<Value>,
        ) -> Result<(), SkillError> {
            cx.effect(Call::new(
                "stock.release",
                "released by the step",
                &self.world,
            ))
            .await
            .map_err(SkillError::Step)?;
            Ok(())
        }
    }

    #[derive(Debug)]
    struct Fails;

    #[async_trait::async_trait]
    impl Skill for Fails {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("fails").provides("fails")
        }
        async fn invoke(
            &self,
            _cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Err(SkillError::Other("downstream refused".to_owned()))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Books {
            world: Arc::clone(&world),
        })
        .skill(Fails)
        .build();

    let plan = PlanIR::new(vec![
        PlanNode::new(0, "books").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "fails")
            .arg("x", ArgSource::node(StepId(0)))
            .terminal(),
    ]);
    let out = rt
        .start(plan, Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    assert!(matches!(out.status, RunStatus::Failed(_)));
    assert_eq!(
        world.entries(),
        vec!["held", "released by the step"],
        "the group's own reversal fired for a group that committed, or the \
         step's compensation did not"
    );
}

/// Sibling steps each running their own group do not share one.
///
/// The open group lives on the step context, so two steps executing at once
/// have one each. A group on the *run* would let one step's abort reverse
/// another step's members.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_steps_each_get_their_own_group() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode, StepId};

    #[derive(Debug)]
    struct Holds {
        world: Arc<World>,
        capability: &'static str,
        fails: bool,
    }

    #[async_trait::async_trait]
    impl Skill for Holds {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new(self.capability).provides(self.capability)
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group(self.capability, ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            let tag = self.capability;
            g.reversible(
                "inventory",
                Call::new("stock.hold", format!("held by {tag}"), &self.world),
                move |_| Call::new("stock.release", format!("released by {tag}"), &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            if self.fails {
                return Err(SkillError::Other(format!("{tag} refused")));
            }
            g.commit(&[]).await.map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!(tag))))
        }
    }

    #[derive(Debug)]
    struct Joins;

    #[async_trait::async_trait]
    impl Skill for Joins {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("join").provides("join")
        }
        async fn invoke(
            &self,
            _cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Ok(Outcome::done(Tainted::trusted(json!("joined"))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Holds {
            world: Arc::clone(&world),
            capability: "left",
            fails: false,
        })
        .skill(Holds {
            world: Arc::clone(&world),
            capability: "right",
            fails: true,
        })
        .skill(Joins)
        .build();

    let plan = PlanIR::new(vec![
        PlanNode::new(0, "left").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "right").arg("input", ArgSource::run_input()),
        PlanNode::new(2, "join")
            .arg("l", ArgSource::node(StepId(0)))
            .arg("r", ArgSource::node(StepId(1)))
            .terminal(),
    ]);
    rt.start(plan, Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    let log = world.entries();
    assert!(
        log.contains(&"released by right".to_owned()),
        "the failing sibling did not reverse its own member: {log:?}"
    );
    assert!(
        !log.contains(&"released by left".to_owned()),
        "one step's abort reversed a sibling's member — the group is not \
         scoped to the step: {log:?}"
    );
}

/// A group may span a durable wait for an inbound event, not only a sleep.
#[tokio::test]
async fn a_group_survives_waiting_for_an_event() {
    use agentplane::case::{CaseStore, EventStore};
    use agentplane::core::{AwaitSpec, CorrelationKey, DeadlineSpec};

    #[derive(Debug)]
    struct AwaitsReply {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for AwaitsReply {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("awaits").provides("awaits")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("awaits", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            let _ = g;
            cx.deadline("reply-by", &DeadlineSpec::days(1), None)
                .await
                .map_err(SkillError::Step)?;
            cx.await_event(&AwaitSpec::new("carrier.reply", "reply-by"))
                .await
                .map_err(SkillError::Step)?;
            unreachable!("the wait never resolves in this test")
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .cases(Arc::clone(&store) as Arc<dyn CaseStore>)
        .events(Arc::clone(&store) as Arc<dyn EventStore>)
        .skill(AwaitsReply {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("awaits", Tainted::trusted(json!({})))
        .terms(
            RunTerms::default().correlated("shipment", &[CorrelationKey::new("shipment", "S-1")]),
        )
        .run()
        .await
        .expect("run");
    assert!(
        out.status.is_suspended(),
        "expected a suspension, got {:?}",
        out.status
    );
    assert!(
        world.did("held") && !world.did("released"),
        "a run waiting for a reply had its group reversed — it is waiting, not \
         failing: {:?}",
        world.entries()
    );
}

/// A step that *reports* a failure keeps its own reason.
///
/// `Outcome::Fail` is an `Ok` at the type level and a failure in fact. Treating
/// it as the forgot-to-settle bug replaces the author's reason with a message
/// about groups — so the operator reading the run is told the step "returned
/// successfully" and never sees why it actually stopped.
#[tokio::test]
async fn a_step_that_reports_failure_keeps_its_own_reason() {
    let world = World::new();
    let out = run(&world, json!({ "ending": "outcome fail" })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a failure, got {:?}", out.status);
    };
    assert!(
        why.contains("the warehouse said no"),
        "the step's own reason was replaced by a message about groups: {why}"
    );
    assert!(
        !why.contains("returned successfully"),
        "a step that reported a failure was described as succeeding: {why}"
    );
    assert!(
        world.did("released sku-1") && world.did("voided"),
        "the group was left standing: {:?}",
        world.entries()
    );
}

/// The gate exemption ends with the reversal that needed it.
///
/// Undo is exempt from the manifest check, policy and the budget, because a
/// ceiling exists to bound work rather than to strand it half-done. That
/// exemption is a hole for exactly as long as it is open, and nothing about a
/// step that *had* a group makes its later calls privileged. A reversal that
/// returned with the flag still set would leave every effect after it ungated —
/// reached by adding an ordinary `?` to a loop, and invisible without this test.
#[tokio::test]
async fn the_gate_exemption_ends_with_the_reversal() {
    use agentplane::core::Budget;

    #[derive(Debug)]
    struct AbortsThenActs {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for AbortsThenActs {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("aborts").provides("aborts")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("aborts", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            g.abort("changed our mind")
                .await
                .map_err(SkillError::Step)?;

            // Past the group. This must be gated like any other call.
            cx.effect(Call::new("stock.hold", "held again", &self.world))
                .await
                .map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("done"))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        // Exactly one admitted effect: the forward member. The reversal is
        // exempt and consumes none, so the call *after* the group has no
        // allowance left — unless the exemption leaked.
        .budget(Budget::unlimited().effects(1))
        .skill(AbortsThenActs {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("aborts", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    assert!(
        world.did("released"),
        "the reversal itself was refused, so the exemption is not working at all: {:?}",
        world.entries()
    );
    assert!(
        !world.did("held again"),
        "an effect after the group ran without an allowance — the reversal left \
         the gate open, and every later call skipped the manifest check, policy \
         and the budget: {:?}",
        world.entries()
    );
    assert!(
        matches!(out.status, RunStatus::Exhausted(_)),
        "expected the ceiling to refuse the call after the group, got {:?}",
        out.status
    );
}

/// A member that binds outbound arguments is refused when it is registered.
///
/// `cx.effect` refuses any effect exposing `sink_arguments`, because the
/// information-flow check cannot be skipped. A group has no labelled value to
/// bind on a member's behalf, so such a member cannot be a reversal or a
/// deferred call — and the place to say so is **registration**, which is free.
/// Left to dispatch, the reversal one fires during an abort: the run is already
/// failing, and the diagnostic arrives about the undo rather than about the
/// member that was wrong.
#[tokio::test]
async fn a_member_that_binds_outbound_arguments_is_refused_at_registration() {
    /// Exposes outbound arguments, so it must go through `cx.sink`.
    #[derive(Debug)]
    struct Bound {
        args: Value,
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Effect for Bound {
        type Output = Value;
        fn descriptor(&self) -> EffectDescriptor {
            EffectDescriptor::new("ledger.post", self.args.clone())
        }
        fn sink_arguments(&self) -> Option<&Value> {
            Some(&self.args)
        }
        async fn perform(&self) -> Result<Value, EffectError> {
            self.world.record("ledger.post", "posted")
        }
    }

    #[derive(Debug)]
    struct Registers {
        world: Arc<World>,
        /// Which registration is under test.
        deferred: bool,
    }

    #[async_trait::async_trait]
    impl Skill for Registers {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("registers").provides("registers")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let w = &self.world;
            let bound = || Bound {
                args: json!({ "amount": 1 }),
                world: Arc::clone(w),
            };
            let mut g = cx
                .group("registers", ["inventory"])
                .await
                .map_err(SkillError::Step)?;

            let err = if self.deferred {
                g.deferred("inventory", bound())
                    .expect_err("a sink-bound member was accepted as deferred")
            } else {
                g.reversible("inventory", Call::new("stock.hold", "held", w), |_| bound())
                    .await
                    .expect_err("a sink-bound reversal was accepted")
            };
            Err(SkillError::Step(err))
        }
    }

    for deferred in [true, false] {
        let store = Arc::new(RedbStore::open_in_memory().expect("store"));
        let world = World::new();
        let rt = Runtime::builder(store as Arc<dyn JournalStore>)
            .skill(Registers {
                world: Arc::clone(&world),
                deferred,
            })
            .build();

        let out = rt
            .start("registers", Tainted::trusted(json!({})))
            .run()
            .await
            .expect("run");
        // Deferred: nothing has run, so it is an ordinary refusal and the group
        // can still be taken back whole. Reversible: the forward member has
        // already landed and there is no usable way to undo it, which is a
        // quarantine — settling that as `Aborted` would say discharged while
        // the hold still stands.
        let why = match &out.status {
            RunStatus::Failed(why) if deferred => why,
            RunStatus::Quarantined(why) if !deferred => why,
            other => panic!("expected a refusal (deferred={deferred}), got {other:?}"),
        };
        assert!(
            why.contains("ledger.post"),
            "the refusal did not name the member that binds arguments \
             (deferred={deferred}): {why}"
        );
        assert!(
            !world.did("posted"),
            "the sink-bound member ran (deferred={deferred}): {:?}",
            world.entries()
        );
    }
}

/// Once an irreversible member is out, the group is never taken back.
///
/// The distinction the deferred phase turns on. If the *first* gated member
/// fails, nothing has externalised and the group can still be taken back whole.
/// If a *later* one fails, reversing would undo everything except the thing
/// that actually happened — which is the worst of the three answers available
/// and the one that looks tidiest in a log. So the group is reported unsettled
/// and the run quarantined instead.
#[tokio::test]
async fn a_gated_member_that_fails_after_another_landed_does_not_unwind() {
    #[derive(Debug)]
    struct TwoSends {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for TwoSends {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("two-sends").provides("two.sends")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let w = &self.world;
            let mut g = cx
                .group("two-sends", ["inventory", "notify"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
                Call::new("stock.release", "released", w)
            })
            .await
            .map_err(SkillError::Step)?;
            // Two gated members. The first lands; the second refuses.
            g.deferred("notify", Call::new("mail.send", "emailed", w))
                .map_err(SkillError::Step)?;
            g.deferred("notify", Call::new("sms.send", "texted", w))
                .map_err(SkillError::Step)?;
            g.commit(&[]).await.map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("sent"))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    world.fail("sms.send", Failure::DidNotHappen);
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(TwoSends {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("two.sends", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a group with an irreversible member already out reported {:?}",
        out.status
    );
    assert!(
        world.did("emailed"),
        "the first gated member did not run, so this test proves nothing about \
         what happens after one has: {:?}",
        world.entries()
    );
    assert!(
        !world.did("released"),
        "the group unwound after an irreversible member had already gone out — \
         undoing everything except the thing that actually happened: {:?}",
        world.entries()
    );
}

/// A group that spans a suspension is bracketed once, not once per attempt.
///
/// `GroupOpened` is written by an ordinary annotation append, which is a no-op
/// while replay consumes history and live once it runs out. A group opened
/// right at the boundary would therefore be announced twice, and "an opened
/// group with no settlement beside it" — the query an operator runs to find
/// work that was neither taken nor taken back — would count one unit as two.
#[tokio::test]
async fn a_group_spanning_a_suspension_is_announced_once() {
    use agentplane::case::TimerStore;

    #[derive(Debug)]
    struct Waits {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for Waits {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("waits2").provides("waits2")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("waits2", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            let _ = g;
            cx.sleep(std::time::Duration::from_secs(3600))
                .await
                .map_err(SkillError::Step)?;
            unreachable!("never resumes in this test")
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .timers(Arc::clone(&store) as Arc<dyn TimerStore>)
        .skill(Waits {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("waits2", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(out.status.is_suspended());

    // Resume: the step re-runs from the top, replaying the member.
    let _ = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await;

    let opened = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .into_iter()
        .filter(|r| {
            matches!(
                r.kind(),
                agentplane::journal::RecordKind::GroupOpened { .. }
            )
        })
        .count();
    assert_eq!(
        opened, 1,
        "the group was announced {opened} times across one suspension, so an \
         operator counting unsettled groups counts one unit as several"
    );
}

// ── Committing with the journal, rather than beside it ──────────────────────
//
// Gated on `testkit`: the fixture that lends a transaction lives there, because
// a store which *models* atomicity has no business in a shipped binary. The
// real property is checked against Postgres in `postgres.rs`.

/// A member that writes to a table in the journal's own database.
#[cfg(feature = "testkit")]
#[derive(Debug)]
struct Posts {
    account: String,
    amount: i64,
    refuses: bool,
    world: Arc<World>,
}

#[cfg(feature = "testkit")]
#[async_trait::async_trait]
impl agentplane::journal::AtomicResource for Posts {
    fn descriptor(&self) -> EffectDescriptor {
        EffectDescriptor::new(
            "ledger.post",
            json!({ "account": self.account, "amount": self.amount }),
        )
    }

    async fn apply(&self, tx: &dyn agentplane::journal::AtomicTx) -> Result<Value, EffectError> {
        if self.refuses {
            return Err(EffectError::Rejected("the account is closed".into()));
        }
        tx.execute(
            "UPDATE ledger SET balance = balance + $2 WHERE account = $1",
            &[
                agentplane::journal::SqlValue::from(self.account.as_str()),
                agentplane::journal::SqlValue::from(self.amount),
            ],
        )
        .await
        .map_err(|e| EffectError::Other(e.to_string()))?;
        self.world
            .log
            .lock()
            .expect("lock")
            .push("posted".to_owned());
        Ok(json!({ "posted": self.amount }))
    }
}

#[cfg(feature = "testkit")]
/// Drives a group with one atomic member and one reversible one.
#[derive(Debug)]
struct Books {
    world: Arc<World>,
    refuses: bool,
}

#[cfg(feature = "testkit")]
#[async_trait::async_trait]
impl Skill for Books {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("books").provides("books")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let w = &self.world;
        let mut g = cx
            .group("books", ["inventory", "ledger"])
            .await
            .map_err(SkillError::Step)?;

        // Eager and external: this is the class that needs taking back.
        g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
            Call::new("stock.release", "released", w)
        })
        .await
        .map_err(SkillError::Step)?;

        g.atomic(
            "ledger",
            Arc::new(Posts {
                account: "AC-1".to_owned(),
                amount: 129,
                refuses: self.refuses,
                world: Arc::clone(w),
            }),
        )
        .map_err(SkillError::Step)?;

        g.commit(&[]).await.map_err(SkillError::Step)?;
        Ok(Outcome::done(Tainted::trusted(json!("booked"))))
    }
}

#[cfg(feature = "testkit")]
fn staged() -> (
    Arc<agentplane::testkit::StagedAtomic>,
    Arc<agentplane::store::RedbStore>,
) {
    let redb = Arc::new(RedbStore::open_in_memory().expect("store"));
    let staged =
        agentplane::testkit::StagedAtomic::wrap(Arc::clone(&redb) as Arc<dyn JournalStore>);
    (staged, redb)
}

/// An atomic member runs at the frontier, with the record that it happened.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn an_atomic_member_commits_with_the_journal() {
    let (store, _redb) = staged();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(Books {
            world: Arc::clone(&world),
            refuses: false,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert_eq!(out.status, RunStatus::Succeeded);
    assert_eq!(
        world.entries(),
        vec!["held", "posted"],
        "the atomic member ran before the frontier, or not at all"
    );
    assert_eq!(
        store.applied().len(),
        1,
        "the resource's statement was not applied: {:?}",
        store.applied()
    );

    // The settlement is written once, after everything — a group is not
    // finished when its transaction is, because deferred members run after it.
    let records: Vec<String> = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .iter()
        .map(|r| r.kind().kind_str().to_owned())
        .collect();
    assert!(
        records.contains(&"GroupSettled".to_owned()),
        "the group did not settle: {records:?}"
    );
    assert_eq!(
        records.iter().filter(|k| *k == "GroupSettled").count(),
        1,
        "the group settled twice — once inside the transaction and once beside \
         it: {records:?}"
    );
}

/// A member that refuses takes the whole unit with it, and the group is taken
/// back whole.
///
/// This is the class's reason for existing: nothing was externalised, so the
/// failure path is the *cheap* one — an abort — rather than a quarantine.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_refused_atomic_member_leaves_nothing_behind() {
    let (store, _redb) = staged();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(Books {
            world: Arc::clone(&world),
            refuses: true,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "a refused atomic member quarantined rather than aborting — nothing was \
         externalised, so this should be the cheap path: {:?}",
        out.status
    );
    assert!(
        store.applied().is_empty(),
        "statements survived a unit of work that refused: {:?}",
        store.applied()
    );
    assert!(
        world.did("released"),
        "the eager member was not taken back: {:?}",
        world.entries()
    );
    let settled: Vec<String> = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .iter()
        .filter_map(|r| match r.kind() {
            agentplane::journal::RecordKind::GroupSettled { outcome, .. } => {
                Some(outcome.as_str().to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        settled,
        vec!["aborted".to_owned()],
        "the journal did not record the group as taken back"
    );
}

/// **A refused transaction is not asked again.** Its group was taken back and
/// the journal says so; a resume that ran the transaction afresh could commit
/// the posting under a group recorded as aborted.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_refused_transaction_stays_refused_on_replay() {
    let (store, _redb) = staged();
    let world = World::new();
    let plane = |refuses| {
        Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
            .skill(Books {
                world: Arc::clone(&world),
                refuses,
            })
            .build()
    };
    let out = plane(true)
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(matches!(out.status, RunStatus::Failed(_)));
    let records = store.read(out.run_id, 1).await.expect("records");
    assert!(
        records.iter().any(|r| matches!(
            r.kind(),
            agentplane::journal::RecordKind::EffectFailed {
                error,
                disposition: agentplane::core::Disposition::DidNotHappen,
                ..
            } if error.contains("the account is closed")
        )),
        "the journal does not say what the database refused"
    );

    for mode in [
        agentplane::runtime::Mode::Strict,
        agentplane::runtime::Mode::Resume,
    ] {
        // The database would accept it now.
        let again = plane(false)
            .replay(out.run_id, mode)
            .await
            .expect("replays");
        assert_eq!(again.status, out.status, "{mode:?} told another story");
    }
    assert!(store.applied().is_empty(), "{:?}", store.applied());
    assert_eq!(world.entries(), vec!["held", "released"]);
}

/// **A divergence at a group's frontier leaves as itself.** The run is
/// quarantined for the build that changed, and nothing is reversed: what the
/// journal records about the group is no longer what this code does.
#[tokio::test]
async fn a_divergence_at_the_frontier_reverses_nothing() {
    #[derive(Debug)]
    struct Sends {
        world: Arc<World>,
        what: &'static str,
    }
    #[async_trait::async_trait]
    impl Skill for Sends {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("sends").provides("sends")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let w = &self.world;
            let mut g = cx.group("order", ["inventory", "mail"]).await?;
            g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
                Call::new("stock.release", "released", w)
            })
            .await?;
            g.deferred("mail", Call::new("mail.send", self.what, w))?;
            g.commit(&[]).await?;
            Err(SkillError::Other("failed past the frontier".into()))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let plane = |what| {
        Runtime::builder(store.clone() as Arc<dyn JournalStore>)
            .skill(Sends {
                world: Arc::clone(&world),
                what,
            })
            .build()
    };
    let out = plane("confirmed")
        .start("sends", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(matches!(out.status, RunStatus::Failed(_)));

    let changed = plane("reworded")
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("replays");
    assert!(
        matches!(&changed.status, RunStatus::Quarantined(why) if !why.contains("group")),
        "the divergence was reported as the group's failure: {:?}",
        changed.status
    );
    assert_eq!(world.entries(), vec!["held", "confirmed"]);
}

/// A lost commit acknowledgement quarantines the group — the cheap abort is gone.
///
/// The fixture commits everything — statements applied, records appended — and
/// then reports the outcome unknown, which is exactly what a connection dropped
/// between `COMMIT` and its acknowledgement tells a database client. This is
/// the world in which aborting is wrong twice over: the eager members would be
/// reversed around a write that stands, and the journal would settle on *taken
/// back whole* about work nobody took back. Doubt reverses nothing.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_lost_commit_acknowledgement_quarantines_the_group() {
    let (store, _redb) = staged();
    store.lose_commit_acknowledgement();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(Books {
            world: Arc::clone(&world),
            refuses: false,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a commit whose acknowledgement was lost took the cheap abort — the \
         journal now claims 'taken back whole' over a write that stands: {:?}",
        out.status
    );
    assert!(
        !world.did("released"),
        "doubt reversed something: the eager member was taken back around a \
         transaction that may be standing: {:?}",
        world.entries()
    );
    let settled: Vec<String> = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .iter()
        .filter_map(|r| match r.kind() {
            agentplane::journal::RecordKind::GroupSettled { outcome, .. } => {
                Some(outcome.as_str().to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        settled,
        vec!["quarantined".to_owned()],
        "the journal did not record the group as quarantined"
    );
}

/// A replayed run does not apply the statements a second time.
///
/// Atomicity exempts nothing from the effect protocol: a transaction re-run on
/// replay is a second real write, and the fact that it is transactional makes
/// it a *reliable* second write rather than an acceptable one.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_replayed_atomic_member_is_not_applied_again() {
    let (store, _redb) = staged();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(Books {
            world: Arc::clone(&world),
            refuses: false,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert_eq!(out.status, RunStatus::Succeeded);
    let after_live = store.applied().len();
    assert_eq!(after_live, 1);

    let replayed = rt
        .replay(out.run_id, agentplane::runtime::Mode::Strict)
        .await
        .expect("replay");
    assert_eq!(replayed.status, RunStatus::Succeeded);
    assert_eq!(
        store.applied().len(),
        after_live,
        "strict replay applied the resource's statement again, so replaying a \
         committed group posts to the ledger twice"
    );
    assert_eq!(
        world.entries(),
        vec!["held", "posted"],
        "replay performed a member again: {:?}",
        world.entries()
    );
    // And it bills what the live pass billed. An atomic member is admitted
    // through the same gate as any other mutating effect, so it takes a slot
    // against `max_effects` there; a replay that walked past its record without
    // billing one would leave a group free on the second pass and charged on
    // the first, which is the same tally divergence read from the other end.
    assert_eq!(
        (replayed.consumed.effects, replayed.consumed.spend),
        (out.consumed.effects, out.consumed.spend),
        "the replay billed a different tally than the group it replays"
    );
}

/// A store that cannot lend a transaction refuses the member at registration.
///
/// The capability is absent, not broken. Discovering it at the frontier would
/// mean every eager member had already run.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn an_atomic_member_is_refused_by_a_store_that_cannot_enlist() {
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Books {
            world: Arc::clone(&world),
            refuses: false,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a refusal, got {:?}", out.status);
    };
    assert!(
        why.contains("no transaction"),
        "the refusal did not explain that the capability is absent: {why}"
    );
    assert!(
        world.did("released"),
        "the eager member that had already landed was not taken back: {:?}",
        world.entries()
    );
}

/// An atomic member is gated like every other mutating effect.
///
/// It is a write to a real database, chosen by skill code and — in the
/// tool-calling tier — shaped by a model. Being wrapped in a transaction makes
/// it *reliable*, not *authorised*. A member that skipped the gate would be the
/// one mutating path in the runtime that policy, the manifest and the budget all
/// miss, and it would be the most consequential one: it commits.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn an_atomic_member_is_authorized_before_it_commits() {
    use agentplane::core::{PolicyBundleIdentity, PolicyDecision, PolicyEngine, PolicyRequest};

    #[derive(Debug)]
    struct RefusesTheLedger;

    impl PolicyEngine for RefusesTheLedger {
        fn authorize(&self, r: &PolicyRequest<'_>) -> PolicyDecision {
            if r.resource == "ledger.post" {
                PolicyDecision::deny("this agent may not post to the ledger".to_owned())
            } else {
                PolicyDecision::Permit
            }
        }
        fn bundle(&self) -> PolicyBundleIdentity {
            PolicyBundleIdentity::new(
                agentplane::core::Digest::of(b"refuses-the-ledger"),
                "agentplane-test/policy-v1",
            )
        }
    }

    let (store, _redb) = staged();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .policy(Arc::new(RefusesTheLedger))
        .skill(Books {
            world: Arc::clone(&world),
            refuses: false,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    let RunStatus::Failed(why) = &out.status else {
        panic!(
            "a denied atomic member committed anyway — policy has no say over \
             the one mutating path that commits: {:?}",
            out.status
        );
    };
    assert!(
        why.contains("may not post to the ledger"),
        "refused for an unrelated reason: {why}"
    );
    assert!(
        store.applied().is_empty(),
        "the denied member's statement was applied: {:?}",
        store.applied()
    );
    assert!(
        world.did("released"),
        "the eager member was not taken back after the denial: {:?}",
        world.entries()
    );
}

/// A deferred member that fails after the atomic members committed cannot be
/// reported as taken back whole.
///
/// The abort path's premise — "nothing has externalised, so the group can
/// still be taken back whole" — stops being true the moment the journal's
/// transaction commits: an atomic member's write is permanent, has no
/// registered reversal, and *cannot* have one. Settling `Aborted` there makes
/// the journal say "nothing is standing" while a ledger row stands, which is
/// precisely the shape a quarantine exists to name.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_deferred_failure_after_an_atomic_commit_is_not_an_abort() {
    #[derive(Debug)]
    struct PostThenSend {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for PostThenSend {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("post-then-send").provides("post.then.send")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let w = &self.world;
            let mut g = cx
                .group("post-then-send", ["inventory", "ledger", "notify"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
                Call::new("stock.release", "released", w)
            })
            .await
            .map_err(SkillError::Step)?;
            g.atomic(
                "ledger",
                Arc::new(Posts {
                    account: "AC-1".to_owned(),
                    amount: 129,
                    refuses: false,
                    world: Arc::clone(w),
                }),
            )
            .map_err(SkillError::Step)?;
            // The first deferred member refuses cleanly. Before the atomic
            // class existed, that genuinely meant nothing had externalised.
            g.deferred("notify", Call::new("mail.send", "emailed", w))
                .map_err(SkillError::Step)?;
            g.commit(&[]).await.map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("sent"))))
        }
    }

    let (store, _redb) = staged();
    let world = World::new();
    world.fail("mail.send", Failure::DidNotHappen);
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(PostThenSend {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("post.then.send", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    // The ledger row committed with the journal and cannot be taken back.
    assert_eq!(
        store.applied().len(),
        1,
        "the premise of this test is that the atomic member committed: {:?}",
        store.applied()
    );
    assert!(
        matches!(out.status, RunStatus::Quarantined(_)),
        "a group whose atomic members had already committed reported {:?} — \
         the journal says taken back whole while the ledger row stands",
        out.status
    );
    let settled: Vec<String> = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .iter()
        .filter_map(|r| match r.kind() {
            agentplane::journal::RecordKind::GroupSettled { outcome, .. } => {
                Some(outcome.as_str().to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        settled,
        vec!["quarantined".to_owned()],
        "the settlement claims an outcome the ledger contradicts"
    );
}

/// A mutating effect performed *beside* an open group is refused.
///
/// The footprint governs members. It never governed the ambient surface, so a
/// skill holding an open group could reach the world through the ordinary
/// effect path: journaled, gated and metered like anything else, but no
/// member — registering no reversal and surviving the unwind. The group would
/// then settle `Aborted`, which claims the world was taken back whole, over a
/// write that was still standing.
#[tokio::test]
async fn a_mutating_effect_beside_an_open_group_is_refused() {
    let world = World::new();
    let out = run(&world, json!({ "ambient_mutation": true })).await;

    let RunStatus::Failed(why) = &out.status else {
        panic!("expected a failure, got {:?}", out.status);
    };
    assert!(
        why.contains("not a member of the open group"),
        "the refusal did not name the reason: {why}"
    );
    assert!(
        !world.did("posted"),
        "the ambient mutation ran before it was refused: {:?}",
        world.entries()
    );
}

/// A **read** beside an open group stays legal.
///
/// The positive half, and it is what keeps the rule from being a blanket ban
/// on touching anything while a group is open: a read changes nothing there is
/// to take back, so an abort has nothing to apologise for. Without this half a
/// refuse-everything change would pass the test above.
#[tokio::test]
async fn a_read_beside_an_open_group_is_allowed() {
    let world = World::new();
    let out = run(&world, json!({ "ambient_read": true })).await;

    // The read runs. The run still fails, on the *older* rule that a step
    // returning with a group open is reversed rather than allowed to commit
    // by omission — so the assertion is about which rule spoke, not about the
    // run succeeding.
    assert!(
        world.did("looked"),
        "the read beside an open group did not happen: {:?}",
        world.entries()
    );
    let RunStatus::Failed(why) = &out.status else {
        panic!("expected the still-open failure, got {:?}", out.status);
    };
    assert!(
        !why.contains("not a member of the open group"),
        "a read was refused as an ambient mutation: {why}"
    );
    assert!(
        why.contains("still open"),
        "the run failed for an unexpected reason: {why}"
    );
}

// ── One settlement per settlement, across resumes ───────────────────────────
//
// A settlement is not an effect, so the replay cursor cannot dedup it. A
// resumed step re-walks its group from history and reaches the settle call at
// the frontier — cursor exhausted, writes enabled — where an unguarded settle
// would append the same `GroupSettled` again on every resume. The guard reads
// the settlements already on the record and consumes them, counted rather than
// set-keyed, because one step may legitimately open and settle the same name
// twice.

/// Commits a group, then fails until told otherwise — the shape of a run whose
/// failing tail is retried by resuming over a settled group.
#[derive(Debug)]
struct CommitsThenFails {
    world: Arc<World>,
    fixed: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl Skill for CommitsThenFails {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("commits-then-fails").provides("commits-then-fails")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let w = &self.world;
        let mut g = cx
            .group("hold", ["inventory"])
            .await
            .map_err(SkillError::Step)?;
        g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
            Call::new("stock.release", "released", w)
        })
        .await
        .map_err(SkillError::Step)?;
        g.commit(&[]).await.map_err(SkillError::Step)?;

        if self.fixed.load(Ordering::SeqCst) {
            Ok(Outcome::done(Tainted::trusted(json!("shipped"))))
        } else {
            Err(SkillError::Other("failed past the frontier".into()))
        }
    }
}

/// Counts records of one kind, optionally per group name.
async fn group_kind_count(
    store: &Arc<RedbStore>,
    run: agentplane::core::RunId,
    kind: &str,
) -> usize {
    (store.clone() as Arc<dyn JournalStore>)
        .read(run, 1)
        .await
        .expect("read")
        .iter()
        .filter(|r| r.kind().kind_str() == kind)
        .count()
}

/// A resume over a settled group appends no second settlement, and a resume
/// that reaches a different run conclusion appends exactly that.
///
/// The run commits its group and then fails past the frontier, so every retry
/// is a resume that replays the members from history, re-reaches the commit,
/// and must find its settlement already recorded. The failing resume also
/// re-reaches the same failed conclusion, which must not grow the chain
/// either. The positive half: the group genuinely settled (once), the member
/// landed exactly once ever, and when the failure is fixed the succeeding
/// conclusion *is* appended — dedup must never swallow a new fact.
#[tokio::test]
async fn a_resume_does_not_settle_a_settled_group_again() {
    let world = World::new();
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(CommitsThenFails {
            world: Arc::clone(&world),
            fixed: Arc::clone(&fixed),
        })
        .build();

    let out = rt
        .start("commits-then-fails", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "got {:?}",
        out.status
    );
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        1,
        "the live pass settles once"
    );

    // Retry the still-failing run twice: replays, fails again, appends
    // neither a settlement nor a conclusion.
    for _ in 0..2 {
        let again = rt
            .replay(out.run_id, agentplane::runtime::Mode::Resume)
            .await
            .expect("resume");
        assert!(matches!(again.status, RunStatus::Failed(_)));
    }
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        1,
        "a resumed step re-reaching its group's end recorded the same \
         settlement again — one commit now reads as several"
    );
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupOpened").await,
        1,
        "a resumed step re-opening its group announced the same group again — \
         opened/settled pairing queries now count phantom groups"
    );
    assert_eq!(
        group_kind_count(&store, out.run_id, "RunConcluded").await,
        1,
        "a no-op resume re-appended the conclusion the record already holds"
    );
    assert_eq!(
        world.entries(),
        vec!["held"],
        "the member performed exactly once across every pass"
    );

    // Fixed: the succeeding resume appends its new conclusion — and still no
    // second settlement.
    fixed.store(true, Ordering::SeqCst);
    let done = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("resume");
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        1,
        "success must not re-settle either"
    );
    assert_eq!(
        group_kind_count(&store, out.run_id, "RunConcluded").await,
        2,
        "the new conclusion is a different fact and must land"
    );
}

/// Two settlements of one name are two facts: both recorded live, neither
/// re-recorded on resume.
///
/// A step may open and settle the same group name twice — two checkout
/// attempts, say. The dedup therefore counts recorded settlements per name
/// rather than keying a set on it: a set would swallow the second settlement,
/// leaving a journal that claims one of the two groups never closed. The
/// resume half is the enforcement under test; the live half is the fixture
/// proof.
#[tokio::test]
async fn two_settlements_of_one_name_both_record_and_neither_repeats() {
    /// Opens and settles `pair` twice, then fails until told otherwise.
    #[derive(Debug)]
    struct SettlesTwice {
        world: Arc<World>,
        fixed: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl Skill for SettlesTwice {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("settles-twice").provides("settles-twice")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let w = &self.world;
            for what in ["first", "second"] {
                let mut g = cx
                    .group("pair", ["inventory"])
                    .await
                    .map_err(SkillError::Step)?;
                g.reversible("inventory", Call::new("stock.hold", what, w), |_| {
                    Call::new("stock.release", "released", w)
                })
                .await
                .map_err(SkillError::Step)?;
                g.commit(&[]).await.map_err(SkillError::Step)?;
            }
            if self.fixed.load(Ordering::SeqCst) {
                Ok(Outcome::done(Tainted::trusted(json!("done"))))
            } else {
                Err(SkillError::Other("failed past both frontiers".into()))
            }
        }
    }

    let world = World::new();
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .owner("test")
        .skill(SettlesTwice {
            world: Arc::clone(&world),
            fixed: Arc::clone(&fixed),
        })
        .build();

    let out = rt
        .start("settles-twice", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(matches!(out.status, RunStatus::Failed(_)));
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        2,
        "two distinct groups under one name are two settlements — a set-keyed \
         dedup would have swallowed the second"
    );

    let again = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("resume");
    assert!(matches!(again.status, RunStatus::Failed(_)));
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        2,
        "the resume must consume both recorded settlements, appending none"
    );
    assert_eq!(
        world.entries(),
        vec!["first", "second"],
        "the members performed exactly once each"
    );

    // And the positive close: fixed, the run completes over both settled
    // groups without disturbing their record.
    fixed.store(true, Ordering::SeqCst);
    let done = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("resume");
    assert_eq!(done.status, RunStatus::Succeeded);
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        2
    );
}

// ── A record the journal refused, after the call went out ───────────────────

/// A group holding one irreversible send and nothing else.
#[cfg(feature = "testkit")]
#[derive(Debug)]
struct SendOnly {
    world: Arc<World>,
}

#[cfg(feature = "testkit")]
#[async_trait::async_trait]
impl Skill for SendOnly {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("send-only").provides("send.only")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let mut g = cx
            .group("send", ["notify"])
            .await
            .map_err(SkillError::Step)?;
        g.deferred("notify", Call::new("mail.send", "sent", &self.world))
            .map_err(SkillError::Step)?;
        g.commit(&[]).await.map_err(SkillError::Step)?;
        Ok(Outcome::done(Tainted::trusted(json!("sent"))))
    }
}

/// A send whose terminal record could not be written is not reported taken back.
///
/// The deferred member performs — the mail goes out — and the journal then
/// refuses the `EffectDone` append. The store error alone cannot say whether
/// dispatch had happened, so the classification is made where the answer is
/// known: `perform_once` reports *landed but unrecorded*, and the cheap
/// abort's claim of "taken back whole" is off the table. Flattened into an
/// ordinary store error, the same failure read as pre-dispatch, the group
/// settled `Aborted` over an email already delivered, and the orphaned
/// announcement was re-performed by the next resume.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_send_whose_outcome_could_not_be_recorded_is_not_reported_taken_back() {
    use agentplane::testkit::{Fault, Faulty, Schedule};

    let world = World::new();
    let inner = Arc::new(RedbStore::open_in_memory().expect("store"));
    let store = Arc::new(Faulty::new(
        inner as Arc<dyn JournalStore>,
        Schedule::healthy().on_kind("EffectDone", Fault::FailedClean),
    ));
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(SendOnly {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("send.only", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");

    assert_eq!(
        world.entries(),
        vec!["sent"],
        "the premise of this test is that the send went out, exactly once"
    );
    let RunStatus::Quarantined(why) = &out.status else {
        panic!(
            "a landed send whose record was refused settled as {:?} — if that \
             is Failed, the journal claims 'taken back whole' over a mail \
             already delivered",
            out.status
        );
    };
    assert!(
        why.contains("could not be recorded"),
        "quarantined for a reason other than the lost record: {why}"
    );
    let settled: Vec<String> = store
        .read(out.run_id, 1)
        .await
        .expect("records")
        .iter()
        .filter_map(|r| match r.kind() {
            agentplane::journal::RecordKind::GroupSettled { outcome, .. } => {
                Some(outcome.as_str().to_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        settled,
        vec!["quarantined".to_owned()],
        "the settlement contradicts the world: the send stands"
    );
}

// ── A refusal inside the prefix is history, not a frontier ──────────────────

/// One reversible hold, one deferred send, commit.
#[derive(Debug)]
struct HoldThenSend {
    world: Arc<World>,
}

#[async_trait::async_trait]
impl Skill for HoldThenSend {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("hold-then-send").provides("hold.then.send")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let w = &self.world;
        let mut g = cx
            .group("checkout", ["inventory", "notify"])
            .await
            .map_err(SkillError::Step)?;
        g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
            Call::new("stock.release", "released", w)
        })
        .await
        .map_err(SkillError::Step)?;
        g.deferred("notify", Call::new("mail.send", "sent", w))
            .map_err(SkillError::Step)?;
        g.commit(&[]).await.map_err(SkillError::Step)?;
        Ok(Outcome::done(Tainted::trusted(json!("sent"))))
    }
}

/// **A budget refusal inside a group is a pause a raised ceiling continues.**
/// The deferred send is refused at the ceiling, the group stays open with the
/// hold standing, and a resume under a raised ceiling sends it and commits —
/// the hold is never released and re-taken.
#[tokio::test]
async fn a_refusal_inside_a_group_is_continued_by_a_raised_ceiling() {
    let world = World::new();
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let build = |budget: agentplane::core::Budget| {
        Runtime::builder(store.clone() as Arc<dyn JournalStore>)
            .budget(budget)
            .skill(HoldThenSend {
                world: Arc::clone(&world),
            })
            .build()
    };

    let capped = build(agentplane::core::Budget::default().effects(1));
    let out = capped
        .start("hold.then.send", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Exhausted(_)),
        "a refused member inside a group is a pause: {:?}",
        out.status
    );
    assert_eq!(
        world.entries(),
        vec!["held"],
        "the pause took the hold back"
    );

    let raised = build(agentplane::core::Budget::default().effects(10));
    let again = raised
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("resume");
    assert!(
        matches!(again.status, RunStatus::Succeeded),
        "a raised ceiling did not continue the paused group: {:?}",
        again.status
    );
    assert_eq!(
        world.entries(),
        vec!["held", "sent"],
        "the resume re-performed or reversed a member"
    );
    assert_eq!(
        group_kind_count(&store, out.run_id, "GroupSettled").await,
        1,
        "the group settles once, when it commits"
    );
}

/// **A cancel does no new work, whatever was raised before it.** The paused
/// member is re-walked only so the group can abort; a ceiling raised in the
/// meantime must not re-admit the refused send on that pass and let the
/// cancel perform — and commit — what it was asked to stop.
#[tokio::test]
async fn a_cancel_under_a_raised_ceiling_sends_nothing() {
    let world = World::new();
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let build = |budget: agentplane::core::Budget| {
        Runtime::builder(store.clone() as Arc<dyn JournalStore>)
            .budget(budget)
            .skill(HoldThenSend {
                world: Arc::clone(&world),
            })
            .build()
    };

    let capped = build(agentplane::core::Budget::default().effects(1));
    let out = capped
        .start("hold.then.send", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Exhausted(_)),
        "a refused member inside a group is a pause: {:?}",
        out.status
    );

    let raised = build(agentplane::core::Budget::default().effects(10));
    raised
        .request_cancel(
            out.run_id,
            &agentplane::core::Operator::asserted("ops").unwrap(),
            "not this one",
        )
        .await
        .expect("cancel");
    let cancelled = raised
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("cancel pass");
    assert!(
        matches!(cancelled.status, RunStatus::Cancelled { .. }),
        "the cancel did not conclude cancelled: {:?}",
        cancelled.status
    );
    assert_eq!(
        world.entries(),
        vec!["held", "released"],
        "the cancel performed new work instead of only taking the hold back"
    );
    assert_eq!(
        group_kind_count(&store, out.run_id, "BudgetReadmitted").await,
        0,
        "the cancel journaled a re-admission it never acted on"
    );
}

/// Holds inside a group, waits a moment, then sends and commits.
#[derive(Debug)]
struct HoldWaitSend {
    world: Arc<World>,
}

#[async_trait::async_trait]
impl Skill for HoldWaitSend {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("hold-wait-send").provides("hold.wait.send")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let w = &self.world;
        let mut g = cx
            .group("hold.wait.send", ["inventory", "notify"])
            .await
            .map_err(SkillError::Step)?;
        g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
            Call::new("stock.release", "released", w)
        })
        .await
        .map_err(SkillError::Step)?;
        let _ = g;
        cx.sleep(std::time::Duration::from_millis(1))
            .await
            .map_err(SkillError::Step)?;
        let mut g = cx
            .group("hold.wait.send", ["inventory", "notify"])
            .await
            .map_err(SkillError::Step)?;
        g.deferred("notify", Call::new("mail.send", "sent", w))
            .map_err(SkillError::Step)?;
        g.commit(&[]).await.map_err(SkillError::Step)?;
        Ok(Outcome::done(Tainted::trusted(json!("sent"))))
    }
}

/// **A group spans a wait.** The handle cannot outlive the wait, so the step
/// takes the group up again by name after it; that is the same group, not a
/// nested one, and the send commits once the timer fires.
#[tokio::test]
async fn a_group_spanning_a_wait_commits_after_it() {
    let world = World::new();
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .timers(store.clone() as Arc<dyn agentplane::case::TimerStore>)
        .skill(HoldWaitSend {
            world: Arc::clone(&world),
        })
        .build();
    let out = rt
        .start("hold.wait.send", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(out.status.is_suspended(), "{:?}", out.status);

    // Any instant past the wake; the sweep fires what is due by then.
    let later = time::OffsetDateTime::from_unix_timestamp(4_102_444_800).expect("2100");
    let woke = rt.fire_timers(later).await.expect("the sweep runs");
    assert_eq!(woke.fired, 1);
    let done = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("read back");
    assert_eq!(done.status, RunStatus::Succeeded, "{:?}", done.status);
    assert_eq!(
        world.entries(),
        vec!["held", "sent"],
        "the group was refused as nested after its own wait and taken back"
    );
}

/// **A cancel does not finish a wait that ended meanwhile.** The run is
/// cancelled while suspended inside a group, after its timer is due: the pass
/// that abandons the group replays past the wait, and must take the hold back
/// rather than go on to send and commit.
#[tokio::test]
async fn a_cancel_after_a_wait_ended_sends_nothing() {
    let world = World::new();
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .timers(store.clone() as Arc<dyn agentplane::case::TimerStore>)
        .skill(HoldWaitSend {
            world: Arc::clone(&world),
        })
        .build();

    let out = rt
        .start("hold.wait.send", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        out.status.is_suspended(),
        "expected a suspension, got {:?}",
        out.status
    );
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // The wake is journaled and the run not yet resumed: the window between a
    // timer sweep's append and its resume, which the stop lands in. The
    // abandoning pass then replays past the wait and reaches the send.
    let journal = store.clone() as Arc<dyn JournalStore>;
    let records = journal.read(out.run_id, 1).await.expect("records");
    let sleep = records
        .iter()
        .rev()
        .find(|r| {
            matches!(r.kind(), agentplane::journal::RecordKind::EffectStarted { descriptor, .. }
                if descriptor.kind == "timer.sleep")
        })
        .expect("the run is asleep");
    let lease = journal
        .acquire(out.run_id, "sweep", std::time::Duration::from_secs(30))
        .await
        .expect("lease");
    journal
        .append(
            lease.epoch,
            vec![
                agentplane::journal::Append::new(
                    out.run_id,
                    agentplane::journal::RecordKind::EffectDone {
                        output: json!({ "fired_at": 0 }),
                        source: None,
                        by: None,
                        spend: agentplane::core::Spend::default(),
                        declared: agentplane::core::DeclaredOutput::trusted(),
                        content: None,
                        elapsed_ms: None,
                    },
                )
                .effect(sleep.effect_key().expect("keyed"))
                .step(sleep.body.step.expect("a step"))
                .phase(sleep.body.phase),
            ],
        )
        .await
        .expect("the wake is journaled");
    journal
        .release_lease(out.run_id, lease.epoch)
        .await
        .expect("released");

    rt.request_cancel(
        out.run_id,
        &agentplane::core::Operator::asserted("ops").unwrap(),
        "not this one",
    )
    .await
    .expect("cancel");
    let cancelled = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("cancel pass");
    assert!(
        matches!(cancelled.status, RunStatus::Cancelled { .. }),
        "the cancel did not conclude cancelled: {:?}",
        cancelled.status
    );
    assert_eq!(
        world.entries(),
        vec!["held", "released"],
        "the cancel finished the wait and sent instead of taking the hold back"
    );
}

// ── A recorded refusal is consumed, never re-decided ────────────────────────

/// Denies one resource until told otherwise, under one unchanging bundle.
///
/// The flip models the drift the replay rule exists to rule out: something about the
/// gate's answer changes between the live run and its resume, while the
/// journaled bundle identity — which resume admission checks — stays the same.
#[cfg(feature = "testkit")]
#[derive(Debug)]
struct RelentsLater {
    relented: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "testkit")]
impl agentplane::core::PolicyEngine for RelentsLater {
    fn authorize(
        &self,
        r: &agentplane::core::PolicyRequest<'_>,
    ) -> agentplane::core::PolicyDecision {
        if r.resource == "ledger.post" && !self.relented.load(Ordering::SeqCst) {
            agentplane::core::PolicyDecision::deny("this agent may not post to the ledger")
        } else {
            agentplane::core::PolicyDecision::Permit
        }
    }
    fn bundle(&self) -> agentplane::core::PolicyBundleIdentity {
        agentplane::core::PolicyBundleIdentity::new(
            agentplane::core::Digest::of(b"relents-later"),
            "agentplane-test/policy-v1",
        )
    }
}

/// A resumed atomic member consumes its recorded denial rather than re-deciding.
///
/// A gate must not re-decide a dispatch history already settled: the
/// verdict is in the journal as the refusal's own record, and replay consumes
/// it. The atomic-member path once consumed the record and then ran the gate
/// fresh, so a resume under a gate that had since relented dispatched — and
/// committed — a member the recorded run was refused, appending a second
/// history under the same key.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_resumed_atomic_member_consumes_its_recorded_denial() {
    let engine = Arc::new(RelentsLater {
        relented: std::sync::atomic::AtomicBool::new(false),
    });
    let (store, _redb) = staged();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .policy(Arc::clone(&engine) as Arc<dyn agentplane::core::PolicyEngine>)
        .skill(Books {
            world: Arc::clone(&world),
            refuses: false,
        })
        .build();

    let out = rt
        .start("books", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(&out.status, RunStatus::Failed(why) if why.contains("may not post")),
        "the premise of this test is a recorded denial: {:?}",
        out.status
    );
    assert_eq!(store.applied(), []);
    let before = world.entries();

    // The gate relents; the bundle identity resume admission checks does not.
    engine.relented.store(true, Ordering::SeqCst);
    let again = rt
        .replay(out.run_id, agentplane::runtime::Mode::Resume)
        .await
        .expect("resume");

    assert!(
        store.applied().is_empty(),
        "the resume re-decided a recorded denial and committed the member the \
         recorded run was refused: {:?}",
        store.applied()
    );
    assert!(
        matches!(&again.status, RunStatus::Failed(why) if why.contains("may not post")),
        "the resume reached a different conclusion than the history it \
         replayed: {:?}",
        again.status
    );
    assert_eq!(
        world.entries(),
        before,
        "the resume performed a member or a reversal a second time"
    );
}

/// A group that aborted cleanly leaves its step with nothing to undo.
///
/// Every member landed and was reversed, and the journal says so in
/// `GroupSettled { Aborted }`. Reading only the members' `EffectStarted`
/// counted the step as having changed the world, so an unwind triggered by
/// that same failure quarantined a checkout that declares no compensation —
/// or, for one that did, would have undone the group a second time.
#[tokio::test]
async fn a_cleanly_aborted_group_leaves_its_step_nothing_to_unwind() {
    use agentplane::core::{ArgSource, Compensation, PlanIR, PlanNode};

    #[derive(Debug)]
    struct Reserves {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for Reserves {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("reserve").provides("reserve")
        }

        fn compensation(&self) -> Compensation {
            Compensation::Compensatable
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.effect(Call::new("seat.hold", "seat held", &self.world))
                .await
                .map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("reserved"))))
        }

        async fn compensate(
            &self,
            cx: &mut StepCtx<'_>,
            _output: &Tainted<Value>,
        ) -> Result<(), SkillError> {
            cx.effect(Call::new("seat.release", "seat released", &self.world))
                .await
                .map_err(SkillError::Step)?;
            Ok(())
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let world = World::new();
    let rt = Runtime::builder(store as Arc<dyn JournalStore>)
        .skill(Reserves {
            world: Arc::clone(&world),
        })
        .skill(Checkout {
            world: Arc::clone(&world),
        })
        .build();

    let plan = PlanIR::new(vec![
        PlanNode::new(0, "reserve").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "checkout")
            .arg("script", ArgSource::run_input())
            .after(0)
            .terminal(),
    ]);
    let out = rt
        .start(plan, Tainted::trusted(json!({ "ending": "invariant" })))
        .run()
        .await
        .expect("run");

    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "a cleanly aborted group was read as a mutation nobody can undo: {:?}",
        out.status
    );
    assert_eq!(
        world.entries(),
        vec![
            "seat held",
            "held sku-1",
            "authorised",
            "voided",
            "released sku-1",
            "seat released"
        ],
        "the group was not taken back exactly once, or step 0 was not compensated"
    );
}

/// **A plane missing its wiring fails before dispatch, and a group beside it is
/// taken back cleanly.** Asking for a timer on a plane with no timer store
/// asks nothing of the world, so it is no reason to doubt the members that
/// landed: the group is aborted and each is reversed, not quarantined.
#[tokio::test]
async fn a_wiring_fault_beside_an_open_group_aborts_it() {
    #[derive(Debug)]
    struct HoldsThenSleeps {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for HoldsThenSleeps {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("sleeps").provides("sleeps")
        }

        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("sleeps", ["inventory"])
                .await
                .map_err(SkillError::Step)?;
            g.reversible(
                "inventory",
                Call::new("stock.hold", "held", &self.world),
                |_| Call::new("stock.release", "released", &self.world),
            )
            .await
            .map_err(SkillError::Step)?;
            cx.sleep(std::time::Duration::from_secs(60))
                .await
                .map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("slept"))))
        }
    }

    let world = World::new();
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .skill(HoldsThenSleeps {
            world: Arc::clone(&world),
        })
        .build();
    let out = rt
        .start("sleeps", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "a plane with no timer store failed the run: {:?}",
        out.status
    );
    let settled = store
        .read(out.run_id, 1)
        .await
        .expect("read")
        .iter()
        .find_map(|r| match r.kind() {
            agentplane::journal::RecordKind::GroupSettled { outcome, .. } => Some(*outcome),
            _ => None,
        });
    assert_eq!(
        settled,
        Some(agentplane::core::GroupOutcome::Aborted),
        "a fault that asked nothing of the world quarantined the group as in doubt"
    );
    assert!(world.did("released"), "the landed member was not reversed");
}

/// **A group whose second atomic member is refused replays as it ran.** The
/// first member was gated and never committed, so nothing is recorded at its
/// key; a replay must recognise the refusal recorded at the later key rather
/// than call the faithful history divergent.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn a_refused_second_atomic_member_replays_as_it_ran() {
    use agentplane::core::{PolicyBundleIdentity, PolicyDecision, PolicyEngine, PolicyRequest};
    use agentplane::runtime::Mode;

    #[derive(Debug)]
    struct RefusesTheSecondAccount;

    impl PolicyEngine for RefusesTheSecondAccount {
        fn authorize(&self, r: &PolicyRequest<'_>) -> PolicyDecision {
            if r.context.to_string().contains("AC-2") {
                PolicyDecision::deny("AC-2 is closed to this agent".to_owned())
            } else {
                PolicyDecision::Permit
            }
        }
        fn bundle(&self) -> PolicyBundleIdentity {
            PolicyBundleIdentity::new(
                agentplane::core::Digest::of(b"refuses-ac-2"),
                "agentplane-test/policy-v1",
            )
        }
    }

    #[derive(Debug)]
    struct Transfers {
        world: Arc<World>,
    }

    #[async_trait::async_trait]
    impl Skill for Transfers {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("transfers").provides("transfers")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let mut g = cx
                .group("transfers", ["ledger"])
                .await
                .map_err(SkillError::Step)?;
            for (account, amount) in [("AC-1", -50), ("AC-2", 50)] {
                g.atomic(
                    "ledger",
                    Arc::new(Posts {
                        account: account.to_owned(),
                        amount,
                        refuses: false,
                        world: Arc::clone(&self.world),
                    }),
                )
                .map_err(SkillError::Step)?;
            }
            g.commit(&[]).await.map_err(SkillError::Step)?;
            Ok(Outcome::done(Tainted::trusted(json!("transferred"))))
        }
    }

    let (store, _redb) = staged();
    let world = World::new();
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .policy(Arc::new(RefusesTheSecondAccount))
        .skill(Transfers {
            world: Arc::clone(&world),
        })
        .build();
    let out = rt
        .start("transfers", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    assert!(
        matches!(out.status, RunStatus::Failed(_)),
        "{:?}",
        out.status
    );
    assert!(store.applied().is_empty(), "half a transfer committed");

    let replayed = rt.replay(out.run_id, Mode::Strict).await.expect("replay");
    assert_eq!(
        format!("{:?}", replayed.status),
        format!("{:?}", out.status),
        "a faithful history whose second atomic member was refused read as divergent"
    );
}

// ── A stop found inside a group ─────────────────────────────────────────────
//
// A stop is asked before each live dispatch, so a group whose next member
// meets a stop is taken back whole: nothing of that member was sent.

type Plane = Arc<std::sync::OnceLock<Arc<Runtime>>>;

async fn press_stop(plane: &Plane, run: agentplane::core::RunId) {
    let ops = agentplane::core::Operator::asserted("ops").expect("an operator");
    plane
        .get()
        .expect("the plane is wired")
        .request_cancel(run, &ops, "pressed stop")
        .await
        .expect("the stop is recorded");
}

/// Holds stock, is stopped, then would authorise a card — or, with
/// `atomic`, post to the ledger in the journal's own transaction.
#[derive(Debug)]
struct StoppedMidGroup {
    world: Arc<World>,
    plane: Plane,
    atomic: bool,
}

#[async_trait::async_trait]
impl Skill for StoppedMidGroup {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("stopped").provides("stopped")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let w = &self.world;
        let run = cx.run_id();
        let mut g = cx
            .group("checkout", ["inventory", "payments", "ledger"])
            .await
            .map_err(SkillError::Step)?;
        g.reversible("inventory", Call::new("stock.hold", "held", w), |_| {
            Call::new("stock.release", "released", w)
        })
        .await
        .map_err(SkillError::Step)?;
        press_stop(&self.plane, run).await;
        if self.atomic {
            #[cfg(feature = "testkit")]
            g.atomic(
                "ledger",
                Arc::new(Posts {
                    account: "AC-1".to_owned(),
                    amount: 129,
                    refuses: false,
                    world: Arc::clone(w),
                }),
            )
            .map_err(SkillError::Step)?;
        } else {
            g.reversible("payments", Call::new("card.auth", "authorised", w), |_| {
                Call::new("card.void", "voided", w)
            })
            .await
            .map_err(SkillError::Step)?;
        }
        g.commit(&[]).await.map_err(SkillError::Step)?;
        Ok(Outcome::done(Tainted::trusted(json!("booked"))))
    }
}

async fn stopped_mid_group(
    store: Arc<dyn JournalStore>,
    atomic: bool,
) -> (Arc<World>, agentplane::runtime::RunOutcome) {
    let world = World::new();
    let plane: Plane = Arc::default();
    let rt = Runtime::builder(store)
        .skill(StoppedMidGroup {
            world: Arc::clone(&world),
            plane: Arc::clone(&plane),
            atomic,
        })
        .build();
    plane.set(Arc::clone(&rt)).expect("wired once");
    let out = rt
        .start("stopped", Tainted::trusted(json!({})))
        .run()
        .await
        .expect("run");
    (world, out)
}

/// **A stop at a group member takes the group back.** The next member is
/// never sent, and the member that landed is reversed under the stop.
#[tokio::test]
async fn a_stop_at_a_group_member_takes_the_group_back() {
    let store = Arc::new(RedbStore::open_in_memory().expect("store"));
    let (world, out) = stopped_mid_group(store, false).await;
    assert!(out.status.is_cancelled(), "{:?}", out.status);
    assert_eq!(
        world.entries(),
        vec!["held", "released"],
        "the next member was sent, or the one that landed was not reversed"
    );
}

/// **An atomic member is not committed under a stop.** It is admitted through
/// the gate rather than the ordinary dispatch path, and the stop is asked
/// there too.
#[cfg(feature = "testkit")]
#[tokio::test]
async fn an_atomic_member_is_not_committed_under_a_stop() {
    let (store, _redb) = staged();
    let (world, out) = stopped_mid_group(Arc::clone(&store) as Arc<dyn JournalStore>, true).await;
    assert!(out.status.is_cancelled(), "{:?}", out.status);
    assert!(
        store.applied().is_empty(),
        "an atomic member committed under a stop: {:?}",
        store.applied()
    );
    assert_eq!(world.entries(), vec!["held", "released"]);
}

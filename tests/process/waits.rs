//! Durable waits: suspension, delivery, and the race between them.
//!
//! A run sends a request and waits for a reply that may take days. The hard part
//! is not the waiting — it is that the reply can arrive at *any* moment,
//! including before the run reaches the wait at all.

#![cfg(feature = "redb")]
// Tests drive the runtime rather than run inside it, so establishing "now" here
// is the harness doing its job, not a step smuggling non-determinism past the
// journal.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agentplane::case::{CaseStore, EventStore};
use agentplane::core::{
    AwaitSpec, CorrelationKey, DeadlineSpec, Delivery, InboundEvent, Outcome, Skill,
    SkillDescriptor, SkillError, Tainted, Timestamp,
};
use agentplane::journal::{JournalStore, RecordKind};
use agentplane::runtime::{Mode, RunStatus, RunTerms, Runtime, StepCtx};
use agentplane::store::RedbStore;
use serde_json::{Value, json};

// ── Fixtures ────────────────────────────────────────────────────────────────

fn key(v: &str) -> CorrelationKey {
    CorrelationKey::new("document", v)
}

/// Sends a request, registers an obligation, then waits for the reply.
///
/// The counter records how many times the *request* was actually sent, which
/// must stay at one across the suspension and every resume.
#[derive(Debug)]
struct RequestAndWait {
    sends: Arc<AtomicUsize>,
    doc: &'static str,
}

#[async_trait::async_trait]
impl Skill for RequestAndWait {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("request-and-wait").provides("demo.request")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let arguments = Tainted::trusted(Value::Null);
        cx.sink(
            agentplane::runtime::effects::Recorded::new("send-request")
                .counter(Arc::clone(&self.sends)),
            &arguments,
        )
        .await?;

        cx.deadline("reply", &DeadlineSpec::days(5), None).await?;

        // Propagated with `?`. Catching the suspension here would turn a
        // durable wait into a silent hang.
        let reply = cx
            .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key(self.doc)))
            .await?;

        cx.meet_deadline("reply").await?;
        Ok(Outcome::done(reply))
    }
}

struct Fixture {
    store: Arc<RedbStore>,
    rt: Arc<Runtime>,
    sends: Arc<AtomicUsize>,
}

fn fixture(doc: &'static str) -> Fixture {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let sends = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(RequestAndWait {
            sends: Arc::clone(&sends),
            doc,
        })
        .build();
    Fixture { store, rt, sends }
}

fn reply(id: &str, doc: &str, body: Value) -> InboundEvent {
    InboundEvent::new("urn:test:counterparty", id, "reply.received", body).correlate(key(doc))
}

// ── The happy path ──────────────────────────────────────────────────────────

/// A run that reaches a wait suspends, and delivery resumes it.
#[tokio::test]
async fn a_run_suspends_on_a_wait_and_resumes_on_delivery() {
    let f = fixture("D-1");

    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-1")]))
            .run()
            .await
            .unwrap();

    assert!(out.status.is_suspended(), "got {:?}", out.status);
    assert_eq!(
        f.sends.load(Ordering::SeqCst),
        1,
        "the request went out once"
    );

    // A suspended run holds no task and no connection — it is a row.
    let waiting = f.store.waiting(10).await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].run, out.run_id);

    let delivery =
        f.rt.deliver(&reply("EV-1", "D-1", json!({ "status": "accepted" })))
            .await
            .unwrap();

    assert_eq!(delivery, Delivery::Resumed { run: out.run_id });
    assert_eq!(
        f.sends.load(Ordering::SeqCst),
        1,
        "resuming must not re-send the request"
    );

    // The subscription is consumed.
    assert_eq!(f.store.waiting(10).await.unwrap(), []);

    // The run reached its conclusion, and the obligation is satisfied.
    let records = f.store.read(out.run_id, 1).await.unwrap();
    let finished = records.iter().any(
        |r| matches!(r.kind(), RecordKind::StepFinished { outcome } if outcome == "succeeded"),
    );
    assert!(finished, "the resumed run must complete");
    f.store.verify(out.run_id).await.unwrap();
}

/// **The race this design exists for.**
///
/// The reply arrives *before* the run reaches its wait. A system that matches
/// subscriptions on arrival and discards on a miss would drop it, and the run
/// would then wait forever for something that already happened.
#[tokio::test]
async fn an_event_arriving_before_the_wait_is_not_lost() {
    let f = fixture("D-2");

    // Nothing is running yet.
    let delivery =
        f.rt.deliver(&reply("EV-2", "D-2", json!({ "status": "early" })))
            .await
            .unwrap();
    assert_eq!(
        delivery,
        Delivery::Buffered,
        "an event with no waiter is held, not dropped"
    );

    // Now the run starts and reaches the wait. It should find the reply already
    // waiting for it and never suspend at all.
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-2")]))
            .run()
            .await
            .unwrap();

    assert_eq!(
        out.status,
        RunStatus::Succeeded,
        "the buffered event must satisfy the wait immediately"
    );
    assert_eq!(
        out.output.map(|o| o.peek().clone()),
        Some(json!({ "status": "early" })),
        "the run must receive the event that arrived early"
    );
    assert_eq!(f.store.waiting(10).await.unwrap(), []);
}

/// Retries are harmless: the same event id is delivered once.
#[tokio::test]
async fn duplicate_delivery_is_a_no_op() {
    let f = fixture("D-3");
    f.rt.start("demo.request", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-3")]))
        .run()
        .await
        .unwrap();

    let first = f.rt.deliver(&reply("EV-3", "D-3", json!(1))).await.unwrap();
    assert!(matches!(first, Delivery::Resumed { .. }));

    // The counterparty retries, as counterparties do.
    let second = f.rt.deliver(&reply("EV-3", "D-3", json!(1))).await.unwrap();
    assert_eq!(second, Delivery::Duplicate);
}

/// **A retry repairs a delivery that stored its message and died before
/// offering it.** The buffer and the match are two writes; a crash between
/// them leaves a stored message no waiter was offered, and the counterparty's
/// retry — a duplicate by its id — is what offers it.
#[tokio::test]
async fn a_retried_delivery_offers_a_message_a_crash_left_unmatched() {
    use agentplane::case::EventStore;

    let f = fixture("D-31");
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-31")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    // The first delivery's buffer write landed; its match never ran.
    let message = reply("EV-31", "D-31", json!(1));
    assert!(
        f.store
            .buffer(&message, agentplane::core::Timestamp::now_utc())
            .await
            .unwrap()
    );

    let retried = f.rt.deliver(&message).await.unwrap();
    assert!(
        matches!(retried, Delivery::Resumed { .. }),
        "the retry was answered from the dedup alone and the waiting run was \
         never offered the message: {retried:?}"
    );
}

/// An event for a different key does not satisfy someone else's wait.
#[tokio::test]
async fn events_are_matched_by_correlation_not_by_kind_alone() {
    let f = fixture("D-4");
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-4")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    // Right kind, wrong document.
    let delivery =
        f.rt.deliver(&reply("EV-4", "SOMEONE-ELSE", json!(1)))
            .await
            .unwrap();
    assert_eq!(delivery, Delivery::Buffered);
    assert_eq!(
        f.store.waiting(10).await.unwrap().len(),
        1,
        "the run is still waiting for its own reply"
    );
}

/// One event resumes one run. Two runs waiting on the same key do not both
/// consume a single message.
#[tokio::test]
async fn an_event_is_delivered_to_exactly_one_waiter() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let sends = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(RequestAndWait {
            sends: Arc::clone(&sends),
            doc: "D-5",
        })
        .build();

    // Two runs, same correlation key, both waiting.
    let a = rt
        .start("demo.request", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-5")]))
        .run()
        .await
        .unwrap();
    let b = rt
        .start("demo.request", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-5")]))
        .run()
        .await
        .unwrap();
    assert!(a.status.is_suspended() && b.status.is_suspended());
    assert_eq!(store.waiting(10).await.unwrap().len(), 2);

    rt.deliver(&reply("EV-5", "D-5", json!(1))).await.unwrap();

    assert_eq!(
        store.waiting(10).await.unwrap().len(),
        1,
        "exactly one waiter consumed the event"
    );
}

// ── Dead letters ────────────────────────────────────────────────────────────

/// An event nobody claims within the window is dead-lettered — by the *sweep*,
/// not on arrival.
///
/// The distinction matters: "nobody is waiting yet" and "nobody will ever want
/// this" are different claims, and only the second is safe to act on.
#[tokio::test]
async fn unclaimed_events_are_dead_lettered_by_the_sweep_not_on_arrival() {
    let f = fixture("D-6");

    let orphan = reply("EV-6", "NOBODY-WAITS-FOR-THIS", json!({}));
    assert_eq!(f.rt.deliver(&orphan).await.unwrap(), Delivery::Buffered);
    assert!(
        f.store.dead_letters(10).await.unwrap().is_empty(),
        "arrival must not dead-letter: the waiter may not have started yet"
    );

    // With no grace period, everything already buffered ages out.
    let retired = f.rt.sweep_events(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(retired, 1);

    let dead = f.store.dead_letters(10).await.unwrap();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].event.id, "EV-6");
    assert!(
        dead[0].reason.contains("grace"),
        "the reason must be diagnosable"
    );
}

/// **The redelivery pass says when it is behind.**
///
/// Every other capped sweep reports saturation, and this is the pass with the
/// least tolerance for going unreported: a delivery that died between the claim
/// and the resume blocks every deduplicated retry of itself, so this sweep is
/// the only driver left for a message that arrived in time. A backlog deeper
/// than the batch drains a batch per tick while the counters read normal.
///
/// The cap is judged on what the pass *examined*, not on what it finished —
/// a tick whose whole batch is still live-owned has seen as little of the
/// backlog as one that finished every delivery in it, which is why the fixture
/// parks waits nothing is buffering for.
#[tokio::test]
async fn a_capped_redelivery_pass_says_so() {
    use agentplane::core::{EffectDescriptor, EffectKey, Phase, RunId, StepId, Subscription};

    let f = fixture("D-6c");
    let at = Timestamp::from_unix_timestamp(1_800_000_000).unwrap();

    // One more than a tick will look at.
    for i in 0..=128u32 {
        let run = RunId::generate();
        f.store
            .park_wait(
                &Subscription {
                    run,
                    case: None,
                    effect: EffectKey::for_effect(
                        StepId(0),
                        Phase::Forward,
                        0,
                        1,
                        &EffectDescriptor::new("event.await", json!({ "n": i })),
                    ),
                    step: StepId(0),
                    phase: Phase::Forward,
                    kind: "never.arrives".to_owned(),
                    correlation: vec![key(&format!("W-{i}"))],
                    from: None,
                },
                at,
            )
            .await
            .unwrap();
    }

    let report =
        f.rt.sweep(at, std::time::Duration::from_mins(5))
            .await
            .unwrap();
    assert!(
        report.saturated.redeliveries,
        "the pass took its full batch and reported an ordinary tick — the one \
         backlog whose entries block their own retries grows while the numbers \
         look normal: {report:?}"
    );
    assert!(
        report.needs_attention(),
        "a saturated sweep is exactly when a human should look"
    );

    // And a plane with no parked waits is not flagged, so the signal means
    // something. A second sweep here would still be saturated — nothing
    // consumes a parked wait nobody is delivering to — so the negative half
    // needs its own plane.
    let quiet = fixture("D-6d");
    let ordinary = quiet
        .rt
        .sweep(at, std::time::Duration::from_mins(5))
        .await
        .unwrap();
    assert!(
        !ordinary.saturated.redeliveries,
        "an ordinary tick reported a capped redelivery pass: {ordinary:?}"
    );
}

/// **A grace window longer than the calendar retires nothing, rather than
/// ending the tick.**
///
/// The conversion to the calendar's own duration type already saturated, with a
/// comment saying a window that long means *retire nothing*. The subtraction
/// under it did not, and `time` panics on underflow — so the saturation was the
/// line that guaranteed the abort, in the pass that shares a tick with breaching
/// obligations and recovering abandoned runs.
///
/// The short-grace half is what makes this a test rather than a smoke check: the
/// same event the long window spares is retired the moment the window is one a
/// person would type.
#[tokio::test]
async fn a_grace_window_past_the_calendar_retires_nothing() {
    let f = fixture("D-6b");

    let orphan = reply("EV-6b", "NOBODY-WAITS-FOR-THIS", json!({}));
    assert_eq!(f.rt.deliver(&orphan).await.unwrap(), Delivery::Buffered);

    let retired =
        f.rt.sweep_events(std::time::Duration::MAX)
            .await
            .expect("a window nobody can subtract is an answer, not an abort");
    assert_eq!(
        retired, 0,
        "a grace window past the calendar retired something"
    );
    assert!(
        f.store.dead_letters(10).await.unwrap().is_empty(),
        "the event was held, which is what an unbounded hold means"
    );

    assert_eq!(
        f.rt.sweep_events(std::time::Duration::ZERO).await.unwrap(),
        1,
        "and the same event ages out under a window somebody would type, so \
         the check above is about the window and not about the event"
    );
}

/// The sweep does not retire an event a run is actively waiting for.
#[tokio::test]
async fn the_sweep_leaves_claimed_events_alone() {
    let f = fixture("D-7");
    f.rt.start("demo.request", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-7")]))
        .run()
        .await
        .unwrap();
    f.rt.deliver(&reply("EV-7", "D-7", json!(1))).await.unwrap();

    let retired = f.rt.sweep_events(std::time::Duration::ZERO).await.unwrap();
    assert_eq!(retired, 0, "a consumed event is not garbage");
    assert_eq!(f.store.dead_letters(10).await.unwrap(), []);
}

// ── Journal integrity across suspension ─────────────────────────────────────

/// A suspended run is not sealed: its chain is going to be extended.
#[tokio::test]
async fn a_suspended_run_is_not_sealed_and_records_why() {
    let f = fixture("D-8");
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-8")]))
            .run()
            .await
            .unwrap();

    let records = f.store.read(out.run_id, 1).await.unwrap();
    let suspended = records
        .iter()
        .any(|r| matches!(r.kind(), RecordKind::RunSuspended { .. }));
    assert!(suspended, "the reason for stopping must be in the history");
    assert!(
        !records
            .iter()
            .any(|r| matches!(r.kind(), RecordKind::StepFinished { .. })),
        "a suspended step has not finished"
    );
    f.store.verify(out.run_id).await.unwrap();
}

/// After delivery, the whole run replays deterministically — the awaited event
/// is read back from the journal like any other recorded effect.
#[tokio::test]
async fn a_resumed_run_replays_strictly() {
    let f = fixture("D-9");
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-9")]))
            .run()
            .await
            .unwrap();
    f.rt.deliver(&reply("EV-9", "D-9", json!({ "ok": true })))
        .await
        .unwrap();

    let before = f.sends.load(Ordering::SeqCst);
    let replayed = f.rt.replay(out.run_id, Mode::Strict).await.unwrap();

    assert_eq!(replayed.status, RunStatus::Succeeded);
    assert_eq!(
        f.sends.load(Ordering::SeqCst),
        before,
        "strict replay performs nothing, including the wait"
    );
    f.store.verify(out.run_id).await.unwrap();
}

/// An inbound event is external data and is labeled as such.
#[tokio::test]
async fn a_delivered_event_is_untrusted() {
    #[derive(Debug)]
    struct Inspects;

    #[async_trait::async_trait]
    impl Skill for Inspects {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("inspects").provides("demo.inspect")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("reply", &DeadlineSpec::days(1), None).await?;
            let ev = cx
                .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key("D-10")))
                .await?;
            assert!(
                ev.label().is_untrusted(),
                "an inbound message is external data, whoever sent it"
            );
            Ok(Outcome::done(Tainted::trusted(json!("checked"))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(Inspects)
        .build();

    rt.start("demo.inspect", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-10")]))
        .run()
        .await
        .unwrap();
    let out = rt
        .deliver(&reply("EV-10", "D-10", json!("payload")))
        .await
        .unwrap();
    assert!(matches!(out, Delivery::Resumed { .. }));
}

/// A wait must name a registered obligation. An unbounded wait is a run that can
/// hang forever with nothing to notice it.
#[tokio::test]
async fn a_wait_without_a_registered_deadline_is_refused() {
    #[derive(Debug)]
    struct Unbounded;

    #[async_trait::async_trait]
    impl Skill for Unbounded {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("unbounded").provides("demo.unbounded")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            // No `cx.deadline(...)` first.
            let ev = cx
                .await_event(&AwaitSpec::new("reply.received", "never-registered"))
                .await?;
            Ok(Outcome::done(ev))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(Unbounded)
        .build();

    let out = rt
        .start("demo.unbounded", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-11")]))
        .run()
        .await
        .unwrap();

    match out.status {
        RunStatus::Failed(msg) => assert!(msg.contains("horizon"), "got: {msg}"),
        other => panic!("an unbounded wait must be refused, got {other:?}"),
    }
}

/// Delivery against a runtime with no event store is refused, not ignored.
#[tokio::test]
async fn delivery_without_an_event_store_is_refused() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store as Arc<dyn JournalStore>).build();
    let err = rt
        .deliver(&reply("EV-X", "D-X", json!({})))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("event store"), "got: {err}");
}

/// The buffer survives a wait that never comes, and the sweep reports what it
/// retired so the count can be alerted on.
#[tokio::test]
async fn the_sweep_reports_what_it_retired() {
    let f = fixture("D-12");
    for i in 0..3 {
        f.rt.deliver(&reply(&format!("EV-{i}"), "ORPHAN", json!(i)))
            .await
            .unwrap();
    }
    assert_eq!(
        f.rt.sweep_events(std::time::Duration::ZERO).await.unwrap(),
        3
    );
    assert_eq!(f.store.dead_letters(10).await.unwrap().len(), 3);

    // Sweeping again finds nothing new.
    assert_eq!(
        f.rt.sweep_events(std::time::Duration::ZERO).await.unwrap(),
        0
    );
}

/// A far-future grace window protects everything recently received.
#[tokio::test]
async fn the_grace_window_is_respected() {
    let f = fixture("D-13");
    f.rt.deliver(&reply("EV-13", "ORPHAN", json!({})))
        .await
        .unwrap();

    let retired =
        f.rt.sweep_events(std::time::Duration::from_hours(720))
            .await
            .unwrap();
    assert_eq!(retired, 0, "recent events are still claimable");

    let _ = Timestamp::now_utc();
}

/// Waiting without an event store is refused with an actionable message, rather
/// than silently never resuming.
#[tokio::test]
async fn waiting_without_an_event_store_is_refused() {
    #[derive(Debug)]
    struct Waits;

    #[async_trait::async_trait]
    impl Skill for Waits {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("waits").provides("demo.waits")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("reply", &DeadlineSpec::days(1), None).await?;
            let ev = cx
                .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key("D-14")))
                .await?;
            Ok(Outcome::done(ev))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    // Cases but no events: correlation and obligations work, waits do not.
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .skill(Waits)
        .build();

    let out = rt
        .start("demo.waits", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-14")]))
        .run()
        .await
        .unwrap();

    match out.status {
        RunStatus::Failed(msg) => assert!(msg.contains("event store"), "got: {msg}"),
        other => panic!("expected an actionable refusal, got {other:?}"),
    }
}

/// Cases work fully without an event store — only waits need one.
#[tokio::test]
async fn cases_do_not_require_an_event_store() {
    #[derive(Debug)]
    struct NoWait;

    #[async_trait::async_trait]
    impl Skill for NoWait {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("no-wait").provides("demo.nowait")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            cx.deadline("obligation", &DeadlineSpec::days(1), None)
                .await?;
            cx.meet_deadline("obligation").await?;
            Ok(Outcome::done(input))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .skill(NoWait)
        .build();

    let out = rt
        .start("demo.nowait", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-15")]))
        .run()
        .await
        .unwrap();
    assert_eq!(out.status, RunStatus::Succeeded);
}

/// **A wait in a later step resumes.**
///
/// Two bugs made this impossible, and both hid behind the same thing: every
/// other wait test uses a one-step plan, where a step's identity and the run's
/// coincide.
///
/// * Delivery journaled the awaited result under a hardcoded step zero, so a
///   wait anywhere else was recorded against the wrong step. Replay verifies
///   effects per step, so the resumed run never found it and suspended again.
/// * `resume_is_closed` scanned backwards for a `StepFinished` it recognised and
///   *skipped* ones it did not. A run whose later step was still outstanding
///   matched an earlier `succeeded` and was reported closed — so the resume
///   returned success without executing anything.
#[tokio::test]
async fn a_wait_in_a_later_step_resumes_and_completes() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode, StepId};

    /// Step 0: does nothing but produce a value.
    #[derive(Debug)]
    struct First;

    #[async_trait::async_trait]
    impl Skill for First {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("first").provides("demo.first")
        }
        async fn invoke(
            &self,
            _cx: &mut StepCtx<'_>,
            _i: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            Ok(Outcome::done(Tainted::trusted(json!({ "step": 0 }))))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let sends = Arc::new(AtomicUsize::new(0));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(First)
        .skill(RequestAndWait {
            doc: "D-LATE",
            sends: Arc::clone(&sends),
        })
        .build();

    // The wait lives in step 1, not step 0.
    let plan = PlanIR::new(vec![
        PlanNode::new(0, "demo.first").arg("input", ArgSource::run_input()),
        PlanNode::new(1, "demo.request")
            .arg("x", ArgSource::node(StepId(0)))
            .terminal(),
    ]);

    let out = rt
        .start(plan, Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-LATE")]))
        .run()
        .await
        .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    let delivery = rt
        .deliver(&reply("EV-LATE", "D-LATE", json!({ "status": "accepted" })))
        .await
        .unwrap();
    assert_eq!(delivery, Delivery::Resumed { run: out.run_id });
    assert_eq!(sends.load(Ordering::SeqCst), 1, "resuming must not re-send");

    let records = store.read(out.run_id, 1).await.unwrap();
    let sealed = records.iter().any(
        |r| matches!(r.kind(), RecordKind::RunConcluded { outcome, .. } if outcome == "succeeded"),
    );
    assert!(
        sealed,
        "the resumed run must reach a conclusion, not suspend again"
    );
    store.verify(out.run_id).await.unwrap();
}

/// The sender is in the awaited value's provenance, live and on replay alike.
///
/// A sink may allow an authority-bearing field from `event:reply.received` in
/// general, or from one counterparty in particular — `sender:` is what makes the
/// second expressible. It is journaled rather than recomputed for the usual
/// reason: a replayed run that labelled the same value differently would reach a
/// different verdict at every taint gate downstream, which is divergence.
#[tokio::test]
async fn an_awaited_events_sender_is_in_its_provenance_and_survives_replay() {
    use agentplane::core::{Label, SourceId};
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct Seen(Mutex<Vec<Label>>);

    #[derive(Debug)]
    struct Waits(Arc<Seen>);

    #[async_trait::async_trait]
    impl Skill for Waits {
        fn descriptor(&self) -> SkillDescriptor {
            SkillDescriptor::new("waits").provides("demo.request")
        }
        async fn invoke(
            &self,
            cx: &mut StepCtx<'_>,
            _input: Tainted<Value>,
        ) -> Result<Outcome, SkillError> {
            let reply = cx
                .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key("DOC-77")))
                .await?;
            self.0.0.lock().expect("seen").push(reply.label().clone());
            Ok(Outcome::done(reply))
        }
    }

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let seen = Arc::new(Seen::default());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(Waits(Arc::clone(&seen)))
        .build();

    let out = rt
        .start("demo.request", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("clearing", &[key("DOC-77")]))
        .run()
        .await
        .expect("run");
    rt.deliver(&reply("EV-77", "DOC-77", json!({ "status": "ok" })))
        .await
        .expect("deliver");

    let live = seen
        .0
        .lock()
        .expect("seen")
        .last()
        .cloned()
        .expect("a label");
    assert!(
        live.provenance
            .contains(&SourceId::new("event:reply.received")),
        "the event kind must be in provenance: {live:?}"
    );
    assert!(
        live.provenance
            .contains(&SourceId::new("sender:urn:test:counterparty")),
        "the sender must be in provenance, or a sink cannot say which \
         counterparty an authority-bearing field may come from: {live:?}"
    );

    // The whole point of journaling it: replay must label it identically.
    rt.replay(out.run_id, agentplane::runtime::Mode::Strict)
        .await
        .expect("replay");
    let replayed = seen
        .0
        .lock()
        .expect("seen")
        .last()
        .cloned()
        .expect("a label");
    assert_eq!(
        replayed, live,
        "a replayed run labelled the same value differently from the live one, \
         so every taint gate downstream may reach a different verdict"
    );
}

// ── Delivery racing a live owner ────────────────────────────────────────────

/// An event delivered while another instance holds the run is never parked.
///
/// The race shape: the event arrives in the window between the run
/// registering its subscription and its owner finishing the suspension
/// bookkeeping — the store claims the event for the run, and the resume then
/// finds the lease still held. That used to be fatal in the quietest possible
/// way: the delivery failed, the counterparty's retry deduplicated against
/// the *claimed* event, and nothing ever resumed the run. A message that
/// arrived in time, parked forever behind its own claim.
///
/// Now the delivery retries under a bound, gives up honestly when the owner
/// outlives it, and the sweep's redelivery pass finishes the job once the
/// owner concludes — so the bound bounds latency, never delivery.
#[tokio::test]
async fn a_delivery_racing_a_live_owner_is_finished_by_the_sweep() {
    let f = fixture("D-9");

    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-9")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    // Another instance holds the run — the concluding-owner window, stretched
    // past the delivery's bounded retry.
    let journal = f.store.clone() as Arc<dyn JournalStore>;
    let lease = journal
        .acquire(
            out.run_id,
            "other-instance",
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();

    let delivery =
        f.rt.deliver(&reply("EV-9", "D-9", json!({ "status": "ok" })))
            .await
            .unwrap();
    assert_eq!(
        delivery,
        Delivery::Buffered,
        "a delivery that cannot resume yet is held, not failed"
    );

    // The counterparty retries; deduplication holds, so no retry can drive
    // the run. This is exactly why the sweep pass below has to exist.
    assert_eq!(
        f.rt.deliver(&reply("EV-9", "D-9", json!({ "status": "ok" })))
            .await
            .unwrap(),
        Delivery::Duplicate
    );

    // The owner concludes; the next sweep finishes the delivery.
    journal
        .release_lease(out.run_id, lease.epoch)
        .await
        .unwrap();
    let report =
        f.rt.sweep(Timestamp::now_utc(), std::time::Duration::from_secs(3600))
            .await
            .unwrap();
    assert_eq!(
        report.events_redelivered, 1,
        "the sweep must finish the delivery the race interrupted — the event \
         is otherwise parked forever behind its own claim"
    );
    assert!(
        journal
            .runs_by_outcome("succeeded", 10)
            .await
            .unwrap()
            .contains(&out.run_id),
        "the resumed run completed with the delivered reply"
    );
    assert_eq!(
        f.sends.load(Ordering::SeqCst),
        1,
        "the request went out once"
    );
}

// ── A closed run waits for nothing ──────────────────────────────────────────

fn ops() -> agentplane::core::Operator {
    agentplane::core::Operator::asserted("ops").expect("a fixture names its operator")
}

/// Waits for a reply and does nothing else, so a cancellation has nothing to
/// unwind and concludes the run `cancelled`.
#[derive(Debug)]
struct JustWaits(&'static str);

#[async_trait::async_trait]
impl Skill for JustWaits {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("just-waits").provides("demo.wait")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.deadline("reply", &DeadlineSpec::days(5), None).await?;
        let reply = cx
            .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key(self.0)))
            .await?;
        Ok(Outcome::done(reply))
    }
}

fn waiting_fixture(doc: &'static str) -> Fixture {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(JustWaits(doc))
        .build();
    Fixture {
        store,
        rt,
        sends: Arc::new(AtomicUsize::new(0)),
    }
}

/// **A cancelled run's wait does not take the event a live run is waiting
/// for.**
///
/// Two runs wait on one key and the older is cancelled. Left registered, the
/// cancelled run's wait is the oldest waiter: the event is claimed for a run
/// that can never consume it, every retry of it deduplicates against that
/// claim, and the live run behind it waits until its deadline breaches.
#[tokio::test]
async fn a_cancelled_runs_wait_is_retired_and_the_live_waiter_gets_the_event() {
    let f = waiting_fixture("D-K");
    let a =
        f.rt.start("demo.wait", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-K")]))
            .run()
            .await
            .unwrap();
    assert!(a.status.is_suspended(), "{:?}", a.status);
    f.rt.request_cancel(a.run_id, &ops(), "withdrawn by the requester")
        .await
        .unwrap();
    let concluded = f.rt.recorded_outcome(a.run_id).await.unwrap();
    assert!(
        concluded.as_ref().is_some_and(|o| o.status.is_cancelled()),
        "the fixture did not conclude the run cancelled: {concluded:?}"
    );
    assert!(
        f.store
            .waiting(64)
            .await
            .unwrap()
            .iter()
            .all(|w| w.run != a.run_id),
        "a cancelled run is still registered as waiting — the next event on its \
         key is claimed for a run that will never consume it"
    );

    let b =
        f.rt.start("demo.wait", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-K")]))
            .run()
            .await
            .unwrap();
    assert!(b.status.is_suspended(), "{:?}", b.status);
    let delivery =
        f.rt.deliver(&reply("EV-K", "D-K", json!({ "status": "accepted" })))
            .await
            .unwrap();
    assert_eq!(delivery, Delivery::Resumed { run: b.run_id });
}

/// **A sealed run's leftover wait is passed over by the match.**
///
/// The runtime retires a closed run's waits as it seals it; this is the store
/// half, for a wait that outlived that — a crash between the seal and the
/// retirement. The oldest waiter on the key is the sealed run, and the event
/// must go to the live one behind it.
#[tokio::test]
async fn a_sealed_runs_leftover_wait_does_not_take_the_event() {
    let f = waiting_fixture("D-L");
    let a =
        f.rt.start("demo.wait", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-L")]))
            .run()
            .await
            .unwrap();
    assert!(a.status.is_suspended(), "{:?}", a.status);
    let leftover = f.store.waiting(64).await.unwrap();
    assert_eq!(leftover.len(), 1);
    f.rt.request_cancel(a.run_id, &ops(), "withdrawn by the requester")
        .await
        .unwrap();

    let b =
        f.rt.start("demo.wait", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-L")]))
            .run()
            .await
            .unwrap();
    // The crash's leftover, registered before the live wait.
    let long_ago = Timestamp::from_unix_timestamp(1_000_000_000).unwrap();
    f.store.subscribe(&leftover[0], long_ago).await.unwrap();

    let delivery =
        f.rt.deliver(&reply("EV-L", "D-L", json!({ "status": "accepted" })))
            .await
            .unwrap();
    assert_eq!(
        delivery,
        Delivery::Resumed { run: b.run_id },
        "the event went to the sealed run's leftover wait, not the live waiter"
    );
}

/// **A parked delivery behind a page of long waits is still redelivered.**
///
/// A delivery that claims an event while the run's owner holds the lease past
/// the retry window parks the pair for the sweep. The redelivery pass used to
/// read every registered wait oldest first: a plane with a page of legitimate
/// long waits registered earlier never reached the parked pair, and the
/// message that arrived in time stayed claimed for a run nothing resumed.
#[tokio::test]
async fn a_parked_delivery_behind_a_page_of_long_waits_is_redelivered() {
    use agentplane::core::{EffectDescriptor, EffectKey, Phase, RunId, StepId, Subscription};

    let f = fixture("D-P");
    let long_ago = Timestamp::from_unix_timestamp(1_000_000_000).unwrap();
    // A full redelivery page of waits registered before the one that parks.
    for i in 0..128u32 {
        f.store
            .subscribe(
                &Subscription {
                    run: RunId::generate(),
                    case: None,
                    effect: EffectKey::for_effect(
                        StepId(0),
                        Phase::Forward,
                        0,
                        1,
                        &EffectDescriptor::new("event.await", json!({ "n": i })),
                    ),
                    step: StepId(0),
                    phase: Phase::Forward,
                    kind: "never.arrives".to_owned(),
                    correlation: vec![key(&format!("LONG-{i}"))],
                    from: None,
                },
                long_ago,
            )
            .await
            .unwrap();
    }

    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-P")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended());

    // Another owner holds the run through the delivery's whole retry window.
    let held = f
        .store
        .acquire(
            out.run_id,
            "a-stalled-owner",
            std::time::Duration::from_mins(5),
        )
        .await
        .unwrap();
    let delivery = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        f.rt.deliver(&reply("EV-P", "D-P", json!({ "status": "accepted" }))),
    )
    .await
    .expect("the delivery's retry is bounded")
    .unwrap();
    assert_eq!(
        delivery,
        Delivery::Buffered,
        "the delivery gave up and parked"
    );
    f.store.release_lease(out.run_id, held.epoch).await.unwrap();

    let report =
        f.rt.sweep(Timestamp::now_utc(), std::time::Duration::from_hours(8760))
            .await
            .unwrap();
    assert_eq!(
        report.events_redelivered, 1,
        "the parked pair sat behind a page of long waits and was never reached: \
         {report:?}"
    );
    assert!(!report.saturated.redeliveries, "{report:?}");
    let records = f.store.read(out.run_id, 1).await.unwrap();
    assert!(
        records.iter().any(
            |r| matches!(r.kind(), RecordKind::StepFinished { outcome } if outcome == "succeeded")
        ),
        "the redelivered run did not finish"
    );
}

/// **A conclusion repaired on resume retires the run's waits too.**
///
/// A crash between a run's conclusion and its seal is repaired by the next
/// resume, which seals the recorded conclusion. That seal is a conclusion like
/// any other: a wait left registered behind it is the oldest waiter on its key,
/// and takes the next matching event from a live run waiting behind it.
#[tokio::test]
async fn a_repaired_seal_retires_the_runs_waits() {
    let f = fixture("D-REPAIR");
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-REPAIR")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);
    assert_eq!(f.store.waiting(10).await.unwrap().len(), 1);

    // The crash window: the conclusion landed, the seal did not.
    let lease = f
        .store
        .acquire(
            out.run_id,
            "crashed-owner",
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("the suspended run is claimable");
    let head = f.store.head(out.run_id).await.unwrap();
    f.store
        .append(
            lease.epoch,
            vec![agentplane::journal::Append::new(
                out.run_id,
                RecordKind::RunConcluded {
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

    let repaired = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        f.rt.replay(out.run_id, Mode::Resume),
    )
    .await
    .expect("the repair finishes")
    .expect("resume");
    assert_eq!(repaired.status, RunStatus::Succeeded);
    assert!(
        f.store.waiting(10).await.unwrap().is_empty(),
        "a run whose seal was repaired on resume kept its wait registered"
    );
}

/// **A message for a run whose conclusion is durable goes to the run that
/// can still use it.** The crash window: the conclusion landed, the seal did
/// not, and the run's wait is still registered — the oldest on its key. A
/// delivery then must not append an answer after the conclusion (a run its
/// seal would refuse forever); it finishes the closed run and hands the
/// message, unconsumed, to the live run waiting behind it.
#[tokio::test]
async fn a_message_for_a_concluded_run_goes_to_the_live_waiter_behind_it() {
    let f = fixture("D-HAND");
    let closed =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-HAND")]))
            .run()
            .await
            .unwrap();
    assert!(closed.status.is_suspended());
    let lease = f
        .store
        .acquire(
            closed.run_id,
            "crashed-owner",
            std::time::Duration::from_secs(60),
        )
        .await
        .expect("the suspended run is claimable");
    let head = f.store.head(closed.run_id).await.unwrap();
    f.store
        .append(
            lease.epoch,
            vec![agentplane::journal::Append::new(
                closed.run_id,
                RecordKind::RunConcluded {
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
        .release_lease(closed.run_id, lease.epoch)
        .await
        .unwrap();

    let live =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-HAND")]))
            .run()
            .await
            .unwrap();
    assert!(live.status.is_suspended());

    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        f.rt.deliver(&reply("EV-HAND", "D-HAND", json!(1))),
    )
    .await
    .expect("the delivery finishes")
    .expect("delivered");

    let records = f.store.read(closed.run_id, 1).await.unwrap();
    let concluded_at = records
        .iter()
        .position(|r| matches!(r.kind(), RecordKind::RunConcluded { .. }))
        .expect("concluded");
    assert!(
        !records[concluded_at..]
            .iter()
            .any(|r| matches!(r.kind(), RecordKind::EffectDone { .. })),
        "an answer was appended after the run's conclusion"
    );
    assert!(
        f.store
            .inclusion_proof(closed.run_id)
            .await
            .unwrap()
            .is_some(),
        "the closed run was left unsealed"
    );
    assert!(
        f.store
            .read(live.run_id, 1)
            .await
            .unwrap()
            .iter()
            .any(|r| matches!(
                r.kind(),
                RecordKind::EffectDone {
                    source: Some(_),
                    ..
                }
            )),
        "the live run waiting behind the closed one never received the message"
    );
}

/// **A message erased after its claim is not delivered as `null`.**
///
/// A delivery claims the message durably and resumes the run in a separate
/// step. Erased between the two, the row the recovery re-reads holds no
/// payload — and handed over as a value it journals `EffectDone` with a
/// `null` the counterparty never sent. The erased message is dead-lettered
/// instead, and the wait stays open for its deadline to bound.
#[tokio::test]
async fn a_message_erased_after_its_claim_is_not_delivered_as_null() {
    let f = fixture("D-ERASED");
    let out =
        f.rt.start("demo.request", Tainted::trusted(json!({})))
            .terms(RunTerms::default().correlated("matter", &[key("D-ERASED")]))
            .run()
            .await
            .unwrap();
    assert!(out.status.is_suspended(), "got {:?}", out.status);

    // The crashed delivery: buffered, claimed and parked, never resumed.
    let event = reply("EV-ERASED", "D-ERASED", json!({ "status": "accepted" }));
    let now = Timestamp::now_utc();
    assert!(f.store.buffer(&event, now).await.unwrap());
    let sub = f
        .store
        .match_waiter(&event, now)
        .await
        .unwrap()
        .expect("the waiting run claims the message");
    f.store.park_wait(&sub, now).await.unwrap();
    assert!(
        f.store
            .erase_payload("urn:test:counterparty", "EV-ERASED")
            .await
            .unwrap()
    );

    // Every path that recovers a claimed message: the sweep's redelivery pass,
    // and a resume of the run itself.
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        f.rt.sweep(now, std::time::Duration::from_hours(8760)),
    )
    .await
    .expect("the sweep finishes")
    .unwrap();
    let resumed = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        f.rt.replay(out.run_id, Mode::Resume),
    )
    .await
    .expect("the resume finishes")
    .unwrap();

    let records = f.store.read(out.run_id, 1).await.unwrap();
    assert!(
        !records.iter().any(|r| matches!(
            r.kind(),
            RecordKind::EffectDone { output, .. } if output.is_null()
        )),
        "an erased message was delivered to the run as null"
    );
    assert!(
        resumed.status.is_suspended(),
        "the wait did not stay open: {:?}",
        resumed.status
    );
    assert!(
        f.store
            .dead_letters(10)
            .await
            .unwrap()
            .iter()
            .any(|d| d.event.id == "EV-ERASED" && d.reason == agentplane::case::ERASED_REASON),
        "the erased message is not on the dead-letter list"
    );
}

/// Asks for the matter's `reply` obligation over a longer span than
/// [`JustWaits`], then waits.
#[derive(Debug)]
struct WaitsLonger(&'static str);

#[async_trait::async_trait]
impl Skill for WaitsLonger {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("waits-longer").provides("demo.wait.longer")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        _input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        cx.deadline("reply", &DeadlineSpec::days(9), None).await?;
        let reply = cx
            .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key(self.0)))
            .await?;
        Ok(Outcome::done(reply))
    }
}

/// **A second run on a matter shares the obligation the matter already owes.**
///
/// The name is the matter's, so a run joining it waits under the terms the
/// first registration fixed rather than failing on its own arithmetic — and
/// journals those terms, so its history shows the obligation in force.
#[tokio::test]
async fn a_second_run_shares_the_obligation_its_matter_already_owes() {
    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(JustWaits("D-S"))
        .skill(WaitsLonger("D-S"))
        .build();

    let first = rt
        .start("demo.wait", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-S")]))
        .run()
        .await
        .unwrap();
    assert!(first.status.is_suspended(), "{:?}", first.status);
    let second = rt
        .start("demo.wait.longer", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("matter", &[key("D-S")]))
        .run()
        .await
        .unwrap();
    assert!(
        second.status.is_suspended(),
        "a second run on the matter failed on the obligation the first registered: {:?}",
        second.status
    );

    let registered = |run| {
        let store = store.clone();
        async move {
            (store as Arc<dyn JournalStore>)
                .read(run, 1)
                .await
                .unwrap()
                .into_iter()
                .find_map(|r| match r.kind() {
                    agentplane::journal::RecordKind::DeadlineRegistered { resolved_at, .. } => {
                        Some(*resolved_at)
                    }
                    _ => None,
                })
                .expect("a registration record")
        }
    };
    assert_eq!(
        registered(second.run_id).await,
        registered(first.run_id).await,
        "the second run journaled terms the matter's obligation does not carry"
    );
}

// ── One value on every pass ─────────────────────────────────────────────────

/// Keys out of order and a whole double: the two things a record respells.
fn unsorted(origin: &str) -> Value {
    serde_json::from_str(&format!(
        r#"{{"origin":"{origin}","amount":12.0,"lines":[{{"qty":3.0,"item":"a"}}]}}"#
    ))
    .expect("json")
}

/// Answers, or times out and has its probe find the answer.
#[derive(Debug)]
struct Answers {
    times_out: bool,
}

#[async_trait::async_trait]
impl agentplane::core::Effect for Answers {
    type Output = Value;

    fn descriptor(&self) -> agentplane::core::EffectDescriptor {
        agentplane::core::EffectDescriptor::new("demo.answer", json!({ "probe": self.times_out }))
    }

    fn recovery(&self) -> agentplane::core::Recovery {
        agentplane::core::Recovery::Reconcile
    }

    async fn perform(&self) -> Result<Value, agentplane::core::EffectError> {
        if self.times_out {
            return Err(agentplane::core::EffectError::Timeout {
                driver: "demo".into(),
                waited_ms: 1,
            });
        }
        Ok(unsorted("effect"))
    }

    async fn reconcile(
        &self,
    ) -> Result<agentplane::core::Reconciliation<Value>, agentplane::core::EffectError> {
        Ok(agentplane::core::Reconciliation::Landed(unsorted("probe")))
    }
}

/// Writes down, as text, every value it is handed.
#[derive(Debug)]
struct WritesDown(Arc<std::sync::Mutex<Vec<String>>>);

#[async_trait::async_trait]
impl Skill for WritesDown {
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("writes-down").provides("demo.write")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        let effect = cx.effect(Answers { times_out: false }).await?;
        let probe = cx.effect(Answers { times_out: true }).await?;
        cx.deadline("reply", &DeadlineSpec::days(5), None).await?;
        let event = cx
            .await_event(&AwaitSpec::new("reply.received", "reply").correlate(key("SAME")))
            .await?;
        let text = [&input, &effect, &probe, &event]
            .map(|value| value.peek().to_string())
            .join("\n");
        // The rendered text goes into the next effect's identity, as a prompt
        // would: one that moved between passes is a divergence.
        cx.sink(
            agentplane::runtime::effects::Recorded::new(format!("say {text}")),
            &Tainted::trusted(Value::Null),
        )
        .await?;
        self.0.lock().expect("seen").push(text);
        Ok(Outcome::done(Tainted::trusted(unsorted("answer"))))
    }
}

/// **A skill reads live what every replay hands it.**
///
/// Input, plan constant, effect, probe and an event already waiting each reach
/// the step through another door, and each used to arrive in the sender's key
/// order with `12.0` still a double. A prompt built from one then moved the
/// next effect's key, and a healthy run was stopped as non-deterministic.
#[tokio::test]
async fn a_skill_reads_live_what_a_replay_hands_it() {
    use agentplane::core::{ArgSource, PlanIR, PlanNode};

    let store = Arc::new(RedbStore::open_in_memory().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let rt = Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .skill(WritesDown(Arc::clone(&seen)))
        .build();
    rt.deliver(&reply("EV-SAME", "SAME", unsorted("event")))
        .await
        .unwrap();

    let out = rt
        .start(
            PlanIR::new(vec![
                PlanNode::new(0, "demo.write")
                    .arg("given", ArgSource::run_input())
                    .arg("fixed", ArgSource::constant(unsorted("constant")))
                    .terminal(),
            ]),
            Tainted::trusted(unsorted("input")),
        )
        .terms(RunTerms::default().correlated("matter", &[key("SAME")]))
        .run()
        .await
        .unwrap();
    assert_eq!(out.status, RunStatus::Succeeded);

    let replayed = rt.replay(out.run_id, Mode::Strict).await.unwrap();
    assert_eq!(replayed.status, RunStatus::Succeeded);

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "one live pass and one replay");
    assert_eq!(seen[0], seen[1], "the live pass read another value");
    for origin in ["input", "constant", "effect", "probe", "event"] {
        assert!(seen[0].contains(origin), "{origin} never reached the skill");
    }
    assert!(!seen[0].contains("12.0"), "{}", seen[0]);
    // The caller is handed the answer the conclusion records.
    let records = store.read(out.run_id, 1).await.unwrap();
    let recorded = records.iter().find_map(|r| match r.kind() {
        RecordKind::RunConcluded {
            output: Some(agentplane::journal::RecordedOutput::Returned(answer)),
            ..
        } => Some(answer),
        _ => None,
    });
    assert_eq!(
        out.output.expect("an answer").peek().to_string(),
        recorded.expect("a recorded answer").to_string()
    );
}

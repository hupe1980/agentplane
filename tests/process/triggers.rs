//! An event starts an agent: once, when nobody waits for it, on the sender's
//! data and within the sender's window.

#![cfg(all(feature = "testkit", feature = "redb", feature = "manifest"))]
#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentplane::case::{CaseStore, EventStore, TimerStore};
use agentplane::core::{
    AwaitSpec, CorrelationKey, DeadlineSpec, Delivery, InboundEvent, Operator, Outcome, RunId,
    RuntimeError, Skill, SkillDescriptor, SkillError, Tainted, Timestamp,
};
use agentplane::journal::JournalStore;
use agentplane::manifest::Manifest;
use agentplane::quota::{HaltScope, QuotaError, QuotaStore, TenantQuota};
use agentplane::runtime::{Agent, BuildError, RunOutcome, RunStatus, RunTerms, Runtime, StepCtx};
use agentplane::store::RedbStore;
use agentplane::tools::{Destination, ToolClient, ToolError, ToolId};
use serde_json::{Value, json};

const SENDER: &str = "peer:shop";

/// The tickets opened, by summary.
#[derive(Debug, Default)]
struct Tickets(Mutex<Vec<Value>>);

impl Tickets {
    fn opened(&self) -> Vec<Value> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl ToolClient for Tickets {
    async fn call(
        &self,
        _tool: &ToolId,
        arguments: &Value,
        _provenance: Option<&agentplane::core::Provenance>,
    ) -> Result<Value, ToolError> {
        self.0.lock().unwrap().push(arguments["summary"].clone());
        Ok(json!({ "ok": true }))
    }

    fn destination(&self, _tool: &ToolId) -> Destination {
        Destination::Local
    }
}

/// Waits for the order the triggers name, too.
#[derive(Debug)]
struct Waits;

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
        cx.deadline("window", &DeadlineSpec::days(1), None).await?;
        let order = cx
            .await_event(
                &AwaitSpec::new("order.placed", "window")
                    .correlate(CorrelationKey::new("order", "7")),
            )
            .await?;
        Ok(Outcome::done(order))
    }
}

fn agent(name: &str, rule: &str, triggers: &str) -> Manifest {
    Manifest::parse(&format!(
        r#"
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: {{ name: {name}, version: "1.0.0" }}
spec:
  identity: {{ role: Open a ticket for an order. }}
  capabilities: {{ provides: [{name}.open] }}
  execution: {{ kind: call }}
  input:
    schema:
      type: object
      additionalProperties: false
      properties: {{ queue: {{ type: string }}, summary: {{ type: string }} }}
  tools:
    - ref: tool://tickets/create
      mutates: true
      max_sensitivity: internal
      protected_fields:
        - {{ path: /queue, {rule} }}
  triggers:
{triggers}
  budgets: {{}}
"#
    ))
    .expect("the manifest parses")
}

/// A queue the sender names from a menu, and `count` runs a minute.
fn orders(count: u32) -> Manifest {
    agent(
        "orders",
        "one_of: [support]",
        &format!(
            "    - {{ event: order.placed, input: /order, rate_limit: {{ count: {count}, window_seconds: 60 }} }}"
        ),
    )
}

fn plane(
    store: &Arc<RedbStore>,
    tickets: &Arc<Tickets>,
    m: &Manifest,
    q: TenantQuota,
) -> Arc<Runtime> {
    Runtime::builder(store.clone() as Arc<dyn JournalStore>)
        .cases(store.clone() as Arc<dyn CaseStore>)
        .events(store.clone() as Arc<dyn EventStore>)
        .timers(store.clone() as Arc<dyn TimerStore>)
        .quota(store.clone() as Arc<dyn QuotaStore>, q)
        .tool_server("tickets", Arc::clone(tickets) as Arc<dyn ToolClient>)
        .agent(Agent::new(m))
        .skill(Waits)
        .build()
}

fn stores() -> (Arc<RedbStore>, Arc<Tickets>) {
    (
        Arc::new(RedbStore::open_in_memory().unwrap()),
        Arc::new(Tickets::default()),
    )
}

fn order(source: &str, id: &str) -> InboundEvent {
    InboundEvent::new(
        source,
        id,
        "order.placed",
        json!({ "order": { "queue": "support", "summary": id } }),
    )
    .correlate(CorrelationKey::new("order", "7"))
}

async fn finished(rt: &Runtime, run: RunId) -> RunOutcome {
    for _ in 0..500 {
        if let Some(outcome) = rt.recorded_outcome(run).await.unwrap()
            && !outcome.status.is_suspended()
        {
            return outcome;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the run never finished");
}

fn started(delivery: &Delivery) -> RunId {
    match delivery {
        Delivery::Started { run } => *run,
        other => panic!("nothing was started: {other:?}"),
    }
}

async fn runs(store: &RedbStore) -> usize {
    store.recent_runs(None, 100).await.unwrap().len()
}

/// **One event starts one run and makes one external write**, delivered four
/// times at once to two instances and again after it finished. Every answer
/// names the run.
#[tokio::test(flavor = "multi_thread")]
async fn an_event_delivered_four_times_starts_one_run() {
    let (store, tickets) = stores();
    let one = plane(&store, &tickets, &orders(9), TenantQuota::default());
    let two = plane(&store, &tickets, &orders(9), TenantQuota::default());
    let event = order(SENDER, "o-1");
    let (a, b, c, d) = tokio::join!(
        one.deliver(&event),
        two.deliver(&event),
        one.deliver(&event),
        two.deliver(&event)
    );
    let run = started(&a.unwrap());
    for delivery in [b, c, d] {
        assert_eq!(started(&delivery.unwrap()), run);
    }
    assert_eq!(finished(&one, run).await.status, RunStatus::Succeeded);
    assert_eq!(started(&two.deliver(&event).await.unwrap()), run);
    assert_eq!(runs(&store).await, 1);
    assert_eq!(tickets.opened(), [json!("o-1")]);

    // The same id from another sender is another event.
    let other = started(&one.deliver(&order("peer:else", "o-1")).await.unwrap());
    assert_ne!(other, run);
    finished(&one, other).await;
}

/// **A start that died after its claim is finished**, by the sender's next try
/// or by the sweep, and once.
#[tokio::test]
async fn a_start_that_died_is_finished_once() {
    let (store, tickets) = stores();
    let rt = plane(&store, &tickets, &orders(9), TenantQuota::default());
    let events: &dyn EventStore = store.as_ref();
    let now = Timestamp::now_utc();
    for id in ["retried", "swept"] {
        events.buffer(&order(SENDER, id), now).await.unwrap();
        assert!(events.claim_start(SENDER, id, now).await.unwrap());
    }
    let retried = started(&rt.deliver(&order(SENDER, "retried")).await.unwrap());
    let report = rt.sweep(now, Duration::from_secs(3600)).await.unwrap();
    assert_eq!(report.events_redelivered, 1, "{report:?}");
    let swept = started(&rt.deliver(&order(SENDER, "swept")).await.unwrap());
    finished(&rt, retried).await;
    finished(&rt, swept).await;
    assert_eq!(runs(&store).await, 2);
    assert_eq!(tickets.opened().len(), 2);
    assert_eq!(events.pending_starts(10).await.unwrap(), []);
}

/// **A run that waits for the event gets it**, and no second one starts.
#[tokio::test]
async fn a_waiting_run_comes_first() {
    let (store, tickets) = stores();
    let rt = plane(&store, &tickets, &orders(9), TenantQuota::default());
    let waiting = rt
        .start("waits", Tainted::trusted(json!({})))
        .terms(RunTerms::default().correlated("order", &[CorrelationKey::new("order", "7")]))
        .run()
        .await
        .unwrap();
    assert!(waiting.status.is_suspended(), "{:?}", waiting.status);
    let event = order(SENDER, "o-1");
    assert_eq!(
        rt.deliver(&event).await.unwrap(),
        Delivery::Resumed {
            run: waiting.run_id
        }
    );
    assert_eq!(rt.deliver(&event).await.unwrap(), Delivery::Duplicate);
    assert_eq!(runs(&store).await, 1, "a second run started");
    assert_eq!(tickets.opened(), [] as [Value; 0]);
}

/// **What an event says is the sender's word.** A field that must be trusted
/// refuses it before anything is dispatched, and accepts it only where the
/// grant names that sender.
#[tokio::test]
async fn an_events_data_is_the_senders() {
    let on = "    - { event: order.placed, input: /order, rate_limit: { count: 9, window_seconds: 60 } }";
    for (rule, source, expected) in [
        ("require_trusted: true", SENDER, 0),
        ("allowed_sources: [\"peer:shop\"]", "peer:else", 0),
        ("allowed_sources: [\"peer:shop\"]", SENDER, 1),
    ] {
        let (store, tickets) = stores();
        let rt = plane(
            &store,
            &tickets,
            &agent("orders", rule, on),
            TenantQuota::default(),
        );
        let run = started(&rt.deliver(&order(source, "o-1")).await.unwrap());
        let outcome = finished(&rt, run).await;
        assert_eq!(tickets.opened().len(), expected, "{rule} from {source}");
        assert_eq!(
            outcome.status == RunStatus::Succeeded,
            expected == 1,
            "{outcome:?}"
        );
    }
}

/// **A plane with no room starts nothing and loses nothing**: the refusal is
/// an error the sender retries, and the retry starts the run.
#[tokio::test]
async fn a_full_draining_or_halted_plane_starts_nothing() {
    let (store, tickets) = stores();
    let event = order(SENDER, "o-1");
    let quotas: &dyn QuotaStore = store.as_ref();
    let by = Operator::asserted("carol").unwrap();

    let full = TenantQuota {
        max_concurrent_runs: Some(0),
        ..TenantQuota::default()
    };
    let refused = plane(&store, &tickets, &orders(1), full)
        .deliver(&event)
        .await;
    assert!(
        matches!(refused, Err(RuntimeError::QuotaExceeded(_))),
        "{refused:?}"
    );

    let rt = plane(&store, &tickets, &orders(1), TenantQuota::default());
    let scope = HaltScope::Tenant;
    quotas
        .set_halt(&scope, &by, Timestamp::now_utc(), "incident")
        .await
        .unwrap();
    let refused = rt.deliver(&event).await;
    assert!(
        matches!(
            refused,
            Err(RuntimeError::QuotaExceeded(QuotaError::Halted { .. }))
        ),
        "{refused:?}"
    );
    quotas.lift_halt(&scope).await.unwrap();

    let leaving = plane(&store, &tickets, &orders(1), TenantQuota::default());
    leaving.drain(Duration::ZERO).await;
    let refused = leaving.deliver(&event).await;
    assert!(
        matches!(refused, Err(RuntimeError::Draining)),
        "{refused:?}"
    );
    assert_eq!(runs(&store).await, 0);

    // A repeat took no second place in the window of one.
    let run = started(&rt.deliver(&event).await.unwrap());
    finished(&rt, run).await;
    assert_eq!(tickets.opened(), [json!("o-1")]);
}

/// **One sender's window is its own.** Past it nothing starts, the event is
/// kept, and another sender still gets in.
#[tokio::test]
async fn one_loud_sender_leaves_the_others_room() {
    let (store, tickets) = stores();
    let rt = plane(&store, &tickets, &orders(1), TenantQuota::default());
    started(&rt.deliver(&order(SENDER, "o-1")).await.unwrap());
    let refused = rt.deliver(&order(SENDER, "o-2")).await;
    assert!(
        matches!(
            refused,
            Err(RuntimeError::QuotaExceeded(QuotaError::RateLimited { .. }))
        ),
        "{refused:?}"
    );
    started(&rt.deliver(&order("peer:else", "o-2")).await.unwrap());
    assert_eq!(runs(&store).await, 2);
    // Still there for a run that waits, or for the sender's next try.
    let events: &dyn EventStore = store.as_ref();
    assert!(
        !events
            .buffer(&order(SENDER, "o-2"), Timestamp::now_utc())
            .await
            .unwrap()
    );
    assert_eq!(events.pending_starts(10).await.unwrap(), []);
}

/// An event whose data lacks the declared input is refused by name, and an
/// event nobody declares waits as before.
#[tokio::test]
async fn an_event_without_its_input_starts_nothing() {
    let (store, tickets) = stores();
    let rt = plane(&store, &tickets, &orders(9), TenantQuota::default());
    let empty = InboundEvent::new(SENDER, "o-1", "order.placed", json!({}));
    let refused = rt.deliver(&empty).await;
    assert!(
        matches!(&refused, Err(RuntimeError::EventInputMissing { pointer, .. }) if pointer == "/order"),
        "{refused:?}"
    );
    let other = InboundEvent::new(SENDER, "o-2", "order.paid", json!({}));
    assert_eq!(rt.deliver(&other).await.unwrap(), Delivery::Buffered);
    assert_eq!(runs(&store).await, 0);
}

/// **Two agents that would answer one event do not load**, and both are named.
/// Distinct senders make them distinct.
#[test]
fn two_agents_for_one_event_are_refused_at_load() {
    let (store, _) = stores();
    let on = |from: &str| {
        format!(
            "    - {{ event: order.placed{from}, rate_limit: {{ count: 1, window_seconds: 60 }} }}"
        )
    };
    let build = |first: &str, second: &str| {
        let [one, two] = [("one", first), ("two", second)]
            .map(|(name, from)| agent(name, "one_of: [support]", &on(from)));
        Runtime::builder(store.clone() as Arc<dyn JournalStore>)
            .cases(store.clone() as Arc<dyn CaseStore>)
            .events(store.clone() as Arc<dyn EventStore>)
            .quota(store.clone() as Arc<dyn QuotaStore>, TenantQuota::default())
            .tool_server(
                "tickets",
                Arc::new(Tickets::default()) as Arc<dyn ToolClient>,
            )
            .agent(Agent::new(&one))
            .agent(Agent::new(&two))
            .try_build()
            .map(drop)
    };
    for (a, b) in [
        ("", ""),
        ("", ", from: shop"),
        (", from: shop", ", from: shop"),
    ] {
        match build(a, b) {
            Err(BuildError::TriggerOverlap {
                first,
                second,
                event,
            }) => {
                assert_eq!((&*first, &*second, &*event), ("one", "two", "order.placed"));
            }
            other => panic!("{a:?} and {b:?} loaded: {other:?}"),
        }
    }
    build(", from: shop", ", from: else").expect("two senders, two agents");
}

/// A plane that could not start the agent once says which store it lacks.
#[test]
fn a_trigger_needs_the_stores_that_keep_it_single() {
    let (store, tickets) = stores();
    let refused = Runtime::builder(store as Arc<dyn JournalStore>)
        .tool_server("tickets", tickets as Arc<dyn ToolClient>)
        .agent(Agent::new(&orders(1)))
        .try_build()
        .map(drop);
    assert!(
        matches!(&refused, Err(BuildError::TriggerUnreachable { agent, .. }) if agent == "orders"),
        "{refused:?}"
    );
}

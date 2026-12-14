# Formal specifications

TLC checks each model against the invariants and temporal properties in its paired `.cfg`. These are bounded models of the runtime protocols. Rust integration tests exercise the implementation.

| Spec | Question it answers |
|---|---|
| [`EffectProtocol.tla`](EffectProtocol.tla) | Can a crash — anywhere — cause an effect to be performed twice, or to happen with no durable trace? |
| [`RetrySafety.tla`](RetrySafety.tla) | When a call fails without saying whether it landed, is repeating it ever safe — and does asking the provider help? |
| [`Saga.tla`](Saga.tla) | When a step fails, what may be undone — and what must be left exactly where it is? |
| [`EffectGroup.tla`](EffectGroup.tla) | Below a step: when several calls must take together, what may be held until the group is certain, what commits *with* the journal, and what can no longer be taken back? |
| [`Fencing.tla`](Fencing.tla) | Can a paused instance wake up after its run was taken over and still land a write? |
| [`Authorization.tla`](Authorization.tla) | Can a replay re-open a decision policy already made, and is a refusal always on the record? |
| [`Delegation.tla`](Delegation.tla) | Can authority grow as it is passed on, and is a chain read from storage trusted or re-checked? |
| [`Quota.tla`](Quota.tla) | Can a period's admitted work settle past its ceiling — through suspended holds, crashes, recovery, a period boundary mid-pass or a resume in a later period — and does one tenant's ceiling ever refuse another's work? |
| [`RateWindow.tla`](RateWindow.tla) | Does a rate ceiling hold over every window ending now, with a retry spending once and two runs' identical calls each spending? |
| [`SinkGate.tla`](SinkGate.tla) | Is every value judged where it is sent live — a resume's live tail included — and is a recorded verdict read back on replay rather than judged again under an edited configuration? |
| [`KeyLifecycle.tla`](KeyLifecycle.tla) | Is an outage ever reported as an erasure, does a rotation drop a version still admitted, and can a destroyed scope be written into again? |
| [`Delivery.tla`](Delivery.tla) | Is each inbound message journaled once, by the one wait that took it — through crashes between store and match, a run concluding first, a second turn on one key, and a message sent to one run by name — and is a timer's wake recorded at most once? |
| [`TaskDelivery.tla`](TaskDelivery.tla) | Does a human task's answer reach its run at most once, never after its conclusion, and is a decider told the truth when the run concluded first? |
| [`Equivocation.tla`](Equivocation.tla) | An operator shows two histories of one log. Which reader still sees it — and which way of combining several witnesses' answers stops seeing it? |

## Run the checks

Run all models or select one by name. Add `--with-mutants` to exercise deliberately broken variants.

```sh
tla/verify.sh
tla/verify.sh --only RetrySafety --with-mutants
```

The default runner uses Docker. With Java and a local TLC distribution, use the following command. [TLA+ tools](https://github.com/tlaplus/tlaplus/releases)

```sh
TLA_JAR=/path/to/tla2tools.jar tla/verify.sh --local
```

## Read a result

The first pass enumerates the distinct states reachable for the constants in each configuration. The optional second pass applies each mutation and requires TLC to report the particular violated invariant or liveness property named in the mutation table. For example, retrying an orphaned effect must violate `ExactlyOnce`. A timeout, an unrelated counterexample or a mutation that no longer matches the model fails the check. [Mutation definitions](mutations.py)

For a safety result, read the invariant alongside the model actions and bounds. In `EffectProtocol`, an external action and its durable outcome are separate steps. A crash between them leaves an announcement whose real-world outcome is unknown. For a liveness result, also read the fairness assumptions in `Spec`. For example, `TaskDelivery` assumes an outstanding claim or withdrawal can eventually be processed. [Effect protocol](EffectProtocol.tla) · [Task delivery](TaskDelivery.tla)

# Formal specifications

Each TLA+ model describes a runtime protocol. TLC explores the states allowed by its `.cfg` file and checks the listed invariants and temporal properties. The results apply to those bounds and assumptions. [Rust integration tests](../tests/) exercise the implementation.

| Spec | Question it answers |
|---|---|
| [`EffectProtocol.tla`](EffectProtocol.tla) | Can a crash cause a second dispatch or leave an external action without a durable trace? |
| [`RetrySafety.tla`](RetrySafety.tla) | Which failures allow a retry, and when must the provider reconcile an unknown outcome? |
| [`Saga.tla`](Saga.tla) | Which completed steps may be reversed after a later failure? |
| [`EffectGroup.tla`](EffectGroup.tla) | Which group members can be deferred, committed atomically or reversed? |
| [`Fencing.tla`](Fencing.tla) | Can an earlier owner write after another worker takes over? |
| [`Authorization.tla`](Authorization.tla) | Does replay preserve prior policy decisions, including refusals? |
| [`Delegation.tla`](Delegation.tla) | Can delegated authority grow, and are stored chains checked again? |
| [`Quota.tla`](Quota.tla) | Do per-tenant ceilings hold across suspensions, crashes and period boundaries? |
| [`RateWindow.tla`](RateWindow.tla) | Does each sliding window charge distinct calls while counting retries once? |
| [`SinkGate.tla`](SinkGate.tla) | Are live outbound values checked and recorded decisions reused on replay? |
| [`KeyLifecycle.tla`](KeyLifecycle.tla) | Can an outage look like erasure, or can a destroyed scope accept new data? |
| [`Delivery.tla`](Delivery.tla) | Can competing waits consume a message twice or a timer wake the same run twice? |
| [`TaskDelivery.tla`](TaskDelivery.tla) | Can a human decision reach a run twice or arrive after the run ends? |
| [`Equivocation.tla`](Equivocation.tla) | Which combinations of independent witnesses detect conflicting histories? |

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

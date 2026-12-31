+++
title = "Testing agents"
description = "Test skills with a fake model, replay golden runs and locate the first changed field in a JSON answer."
weight = 12

[extra]
search_title = "Test AI agents offline in Rust"
group = "Build"
+++

Use `Runtime::verify(run)` to check a recorded run against your current agent code. Strict replay reads model and tool results from the journal, re-runs the agent logic, and reports the first field that changed in its answer.

The `fake-model` feature provides `model::fake::FakeProvider`. Enable `testkit` for the test helpers and fault injection as well. The runtime includes strict replay and output verification.

```sh
cargo add --dev agentplane --features redb,testkit,manifest
cargo add --dev tokio --features macros,rt-multi-thread
```

## The golden run

A golden run is a recorded execution you keep as a regression test. Script the provider to make the sequence of calls predictable, save the journal, then verify the run against the code under test. The fake reports usage so the test exercises the budget checks.

**`FakeProvider::new()` returns `Arc<Self>` already.** Wrapping it again gives
`Arc<Arc<FakeProvider>>`, whose error reads as though the type does not
implement `ModelProvider`. Pass `Arc::clone(&provider) as Arc<dyn ModelProvider>`.

**`will_say` sets the completion's *text*.** Against an agent declaring
`output.schema`, the fake parses that text and validates it, answering
`Unusable` for prose — the same as a real driver. Give `will_say` the JSON
document, or use `will_answer` with `structured` set.

**It makes the refusals a real driver makes before sending**, so an agent that
could not be asked for fails here rather than on its first real call — including
a schema outside [the subset constrained decoding accepts](@/docs/manifest.md#spec-output).
`provider.without_constrained_decoding()` opts out for a deployment on a provider
that genuinely accepts more.

**Unscripted, it calls the first offered tool on a tool loop's first turn**, with
a value of that tool's argument schema, and answers on every later turn — so a
fake-driven run proves its transport was reached. A test expecting a plain
answer on turn one offers no tools, or scripts the turn.

```rust,ignore
use agentplane::testkit::FakeProvider;
use agentplane::runtime::{RunStatus, Runtime};

#[tokio::test]
async fn the_agent_answers_and_replays_without_asking_again() {
    let provider = FakeProvider::new();
    provider.will_call_tool("call_1", "ledger__read", json!({ "account": "AC-1" }));
    provider.will_say("AC-1 holds 42.");

    let store = Arc::new(RedbStore::open_in_memory()?);
    let rt = Runtime::builder(Arc::clone(&store) as Arc<dyn JournalStore>)
        .provider("fake", Arc::clone(&provider) as Arc<dyn ModelProvider>)
        .agent(Agent::new(&manifest))
        .toolbox(ToolBox::new().with::<ReadBalance>())
        .build();

    let out = rt
        .start("ledger.ask", Tainted::trusted(json!({ "question": "what is in AC-1?" })))
        .run()
        .await?;
    assert_eq!(out.status, RunStatus::Succeeded);

    let before = provider.calls();
    let verdict = rt.verify(out.run_id).await?;
    assert!(verdict.is_verified(), "{verdict}");
    assert_eq!(provider.calls(), before, "strict replay asked the model again");
}
```

To keep the run as a regression fixture, export it with `export::to_jsonl`. In CI, rebuild it with `export::open_for_replay`, register the candidate skill on the restored store, and call `verify(run)`. The journal carries the expected answer.

For a manifest-backed agent, verify every run in the export with one command.

```sh
agentplane replay --strict --from review.jsonl --manifest agent.yaml
```

If only the third proposal's decision changes, the report names the run and the JSON Pointer `/proposals/2/decision`. The command exits 1. An empty pointer (`""`) identifies the entire answer. Object keys are visited in canonical order and arrays in index order. Returned JSON null and an absent output are distinct.

### Asserting what the model was actually shown

`provider.asked()` returns an `Ask` per call, which carries the assembled prompt,
the schema, and — the field that matters most — the exact tool surface offered
that turn, plus what this turn was told about the last turn's tool calls.

```rust,ignore
let asked = provider.asked();

// The prompt is assembled from the manifest, so this pins the declaration.
assert_eq!(asked[0].prompt["system"], expected_system_prompt);

// The model was offered exactly the manifest's grants, with the schema derived
// from the Rust argument type — not a permissive `{ type: object }`.
let read = asked[0].tools.iter().find(|t| t.name == "ledger__read").unwrap();
assert_eq!(read.parameters["properties"]["account"]["type"], "string");

// What the *next* turn was told about a refusal. This is the only place a
// refusal reaches a model, and asserting it here is different from asserting
// that the refusal formatter is uniform: one proves the function, the other
// proves the runtime uses it.
assert_eq!(asked[1].exchanges[0].output, "the request was not permitted");
```

Assert on `exchanges` rather than on the formatter: a precise policy denial
handed to the model is an oracle a prober maps the authorization vocabulary
with, and a test of the formatter alone cannot see which one the loop sent.

## Deterministic fault injection

`Faulty` wraps any `JournalStore` and fails on a **schedule**, which is a seed
rather than a probability. A failing schedule is therefore a number that
reproduces forever.

```rust,ignore
use agentplane::runtime::{Runtime, Stores};
use agentplane::testkit::{Fault, Faulty, Schedule};

let mut stores = Stores::on(backend.clone());
stores.journal = Arc::new(Faulty::new(
    backend,
    Schedule::default().at(7, Fault::CommittedThenLost),
));
let plane = Runtime::builder_with(stores).build();
```

It is a journal and nothing else, so it takes the journal's place in `Stores`
and the other seams stay on the real backend. A pass that meets a fault other
than `Fenced` ends with `RuntimeError::Store` and leaves the run open: resume it
once the schedule is healthy and assert on what the second pass did.

The faults, and `CommittedThenLost` is why the module exists:

| | |
|---|---|
| `FailedClean` | the call failed and nothing was written — the benign case, present so a test can tell *handled it* from *never saw one* |
| `CommittedThenLost` | the write **committed** and the caller got an error |
| `Fenced` | the call failed after another instance took the lease |

`CommittedThenLost` is unreachable by the usual technique of truncating a journal
at every prefix, because **a truncation is always clean**. It cannot produce the
state where a write committed and the writer never found out: connection lost
after commit, the process killed between `COMMIT` and the syscall returning, a
proxy timing out a request the database went on to apply. That is the store-level
twin of an in-doubt effect, and a runtime that responds by retrying the append
puts two records at one position in history.

## The assertion that proves replay replayed

Exactly-once is enforced **twice** here on purpose: replay reads a completed
effect back from the journal instead of performing it, and beneath that the store
holds a unique index rejecting a second `EffectStarted` for one key.

That redundancy is good engineering and poison for tests. Delete the entire
replay read-back and the world *still* contains no duplicate — the
re-announcement is rejected one layer down. Every outcome-shaped assertion still
passes: the world has one entry, the chain still verifies, the run "failed" in a
way a permissive test accepts.

```rust,ignore
use agentplane::testkit::assert_replay_was_not_backstopped;

let outcome = rt.replay(run_id, Mode::Resume).await;
assert_replay_was_not_backstopped("crash at record 7", &outcome);
```

The general rule, which is not specific to this crate: **a property enforced at
more than one layer cannot be tested by observing the outcome**, because the
outer layer masks every inner failure. The test has to assert *which layer held*.

## Holding your own store to the contract

If you implement `JournalStore` — for a database this crate does not ship —
`check_journal_store` is the same battery both built-in backends pass, including
a racing check no sequential test can replace.

```rust,ignore
use std::sync::Arc;
use agentplane::JournalStore;
use agentplane::testkit::check_journal_store;

// A factory: every check starts from a fresh, empty store.
let report = check_journal_store(&|| {
    Box::pin(async { Arc::new(my_store()) as Arc<dyn JournalStore> })
})
.await;
report.assert_conforms("MyStore");
```

The other batteries, each a module under `agentplane::testkit`:

| Seam | Module |
|---|---|
| Case layer | `conformance_case` |
| Quota store | `conformance_quota` |
| Registry | `conformance_registry` |
| Push store | `conformance_push` |
| Key ring | `conformance_keyring` |
| Blob storage | `conformance_blob` |
| Calendar | `conformance_calendar` |
| Policy engine | `conformance_policy` |
| Authenticator | `conformance_auth` — [below](#holding-your-own-authenticator-to-the-contract) |

They ship as code rather than as this crate's private tests so that every
implementation is held to the same checks rather than to a per-project copy.

**Run them against the handle you actually hold, not the one underneath it.** A
decorator is a store in its own right — wire a key ring and the runtime is given
`SealedCases`, not your case store — and it re-implements the whole trait by
forwarding. Forwarding is where a contract goes wrong, and none of it is visible
from above, because the wrapper answers the same signatures.

The blob battery has two entry points, and the split is worth knowing before
you write a store:

```rust
use agentplane::testkit::conformance::Report;
use agentplane::testkit::conformance_blob;

let mut report = Report::default();
conformance_blob::check(&store, "mine", &mut report).await;
// …and this one only if something may seal *onto* your store:
conformance_blob::check_backing(&store, "mine", &mut report).await;
report.assert_conforms("MyBlobs");
```

`put_at` and `get_raw` are the **envelope pair** — bytes deliberately stored at
an address they do not hash to, read back without the verification that would
reject them. They belong to a backing store; a sealing decorator refuses both
on purpose, because exposing them through it is an unsealed side door. So a
store that refuses the pair is not incomplete, and a battery demanding it of
everything would fail the one implementation whose refusal is the guarantee.

The calendar battery matters for the same reason in sharper form: a real
deadline forces you to replace that seam — working days in a named timezone
with a holiday table do not belong in a domain-agnostic engine — and the instant
your replacement returns is binding and unreviewable from above. It checks that
resolution is pure, that a rule the calendar does not implement is refused
rather than approximated, that the digest identifies the ruleset, and that a
count at the edge of its type is an error rather than an abort. The hostile
counts are **derived** from the specs you declare supported, so you cannot hand
the battery the inputs your code already handles.

The **policy battery** checks the three things `PolicyEngine` asks for that no
signature can express — total, pure, no I/O — plus the two that make a journaled
verdict re-derivable:

```rust
use agentplane::testkit::conformance::Report;
use agentplane::testkit::conformance_policy;

let mut report = Report::default();
conformance_policy::check(&my_engine, &mut report);
report.assert_conforms("MyEngine");
```

It answers every request shape the runtime issues plus hostile ones — empty
fields, a context that is not an object, rule-language metacharacters — and
requires the same answer twice, the same answer regardless of what was evaluated
before it, a refusal that names a rule rather than an empty string, a bundle
identity that does not move between calls, and a `digest` that is the bundle's.
What it cannot tell you is whether your rules are **right**: an engine that
permits everything passes every check in it.


The blob rule that is least obvious — an expired address stays expired — is
argued where its reader is, on [erasure](@/docs/erasure.md#an-expired-address-stays-expired).

## Holding your own authenticator to the contract

The **authenticator battery** is the one for a seam this crate ships no
implementation of, because it cannot: establishing who is calling is your
identity provider's job, and the surface believes whatever `authenticate`
returns.

```rust
use agentplane::testkit::conformance::Report;
use agentplane::testkit::{conformance_auth, conformance_auth::Requests};

let mut report = Report::default();
let requests = Requests {
    accepted: Some((bearer("a-token-you-issue"), "alice@example.com".into())),
    rejected: vec![("expired", bearer(&expired)), ("wrong audience", bearer(&other))],
};
conformance_auth::check(&my_auth, &requests, &mut report).await;
report.assert_conforms("MyAuth");
```

You supply the requests because only you know what a credential looks like —
the trait takes a whole `HeaderMap` so a bearer token, a mutual-TLS header and a
gateway assertion are all expressible. It checks that an empty request is
`Missing` rather than an anonymous caller, that your own examples of bad
credentials come back `Rejected`, and that the accepted one names the actor you
say it should.

The rule worth knowing before you write one: **`Rejected` and `Missing` are
different answers**. `Missing` means *there was nothing here I can use* — no
header, or a scheme this server does not speak. A credential you looked at and
refused is `Rejected`, whatever was wrong with it. Answering `Missing` for it
tells whoever is probing that the token was at least the right shape, which is
the one thing a refusal is not supposed to say. Neither variant carries a
reason, and that is deliberate: expired, unknown signer and wrong audience are
one sentence to a caller.

## Testing a policy against the *real* context

A Cedar policy is only as good as the attributes it reads, and a policy tested
against a context the test invented is a policy tested against itself. An
unguarded read of an attribute the runtime does not send is an evaluation
error: the call is refused, and `try_build` refuses a policy set in which a
rule errors against a request shape the plane issues. A **guarded** read
(`context has x && …`) of an attribute the runtime never sends is not an error —
the rule never matches, so a `forbid` keyed on it is disarmed while a test that
built its own context passes.

So drive policy tests through a run, or build the context from what
[the security model](@/docs/security.md#the-authorization-context) documents —
never from what the rule happens to need.

## What is deliberately not here

**No mock runtime.** There is one execution path, and a test that took a
different one would be testing something else. `FakeProvider` replaces the
*provider*, which is a real seam; nothing replaces the executor.

**No time mocking.** The clock is already an effect. `cx.now()` returns a
journaled instant, so a test asserts on the recorded value rather than freezing a
global.

**No snapshot assertions over the journal.** Records carry ULIDs and hashes, so a
golden file would need scrubbing, and a scrubbed snapshot stops detecting the
things worth detecting. Assert on the effect *sequence* and on what the world saw.

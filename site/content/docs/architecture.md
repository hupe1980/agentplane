+++
title = "Architecture"
description = "Trace a run from a skill to the journal. Find the Rust modules that handle execution, storage and replay."
weight = 13

[extra]
search_title = "Agent runtime architecture and deterministic replay"
group = "How it works"
+++

A skill describes the work. The runtime drives it through a `StepCtx`, checks permissions and records effects in a [journal](@/docs/journal.md). A [plan](@/docs/plans-cases.md) fixes the order of steps. A case links related runs.

## The determinism boundary

Replay executes the skill again. For each requested effect the runtime recomputes a key and compares it with history. Matching completed effects return their recorded results. A different key indicates a change in behavior.

| Work | Live execution | Strict replay |
|---|---|---|
| Plan traversal, guards and budget calculations | Execute the logic | Recompute from recorded inputs |
| Model, tool or clock call through `StepCtx` | Record intent, perform the call, record its outcome | Read the matching result |
| Call with no recorded outcome | Follow the [recovery policy](@/docs/effects.md#the-effect-protocol) on resume | Never dispatch a replacement call |

Two checks help detect work that crosses this boundary.

1. **Lint gating.** `clippy.toml` denies `SystemTime::now`, `Instant::now`,
   `OffsetDateTime::now_utc`, `rand::random`, `rand::rng` and `Ulid::generate`.
   Every legitimate call site in the crate carries an explicit `#[allow]` and a
   comment naming the record that captures the value.

   **This layer is the crate's own, and it does not reach your code.** A coded
   skill lives in *your* crate, compiled against *your* lint configuration, so
   the gate that would catch a bare `SystemTime::now` in it is one you have to
   put there. Copy the stanza into your `clippy.toml`:

   ```toml
   disallowed-methods = [
       { path = "std::time::SystemTime::now",    reason = "use StepCtx::now(), which journals the instant" },
       { path = "std::time::Instant::now",       reason = "use StepCtx::now(), which journals the instant" },
       { path = "time::OffsetDateTime::now_utc", reason = "use StepCtx::now(), which journals the instant" },
       { path = "rand::random",                  reason = "use StepCtx::rng(), seeded from the run id" },
       { path = "rand::rng",                     reason = "use StepCtx::rng(), seeded from the run id" },
       { path = "ulid::Ulid::generate",          reason = "mint ids via StepCtx, which journals them" },
   ]
   ```
2. **Effect-key verification.** On replay the key is recomputed from the
   deterministic zone. A mismatch quarantines the run.

Layer 2 is the one that holds whatever you do, which is why the guarantee rests
on it: a skill that reads the clock directly is not stopped, it is *caught* —
the next replay asks for a different effect and the run quarantines rather than
continuing on a history it no longer matches. Layer 1 exists so that failure
arrives at compile time instead of at 3 a.m.

Neither is a sandbox, and a native skill is not sandboxed by anything here: it
is compiled into the process and can open a socket directly. Untrusted code
belongs behind the effect boundary instead — an MCP tool, an A2A peer, another
`Tool` transport — and behind whatever OS process, container or service boundary
the deployment runs it in. Its nondeterminism is then journaled once, like any
other effect's, and never re-executed on replay.

Two things sit *inside* the deterministic zone that are easy to get wrong:
**record upcasting** and **correlation matching**. Both are pure by
construction, and both would break replay if they weren't. An upcaster that
reads a config file is the same bug class as a non-deterministic effect, but far
harder to find — it only manifests on old records.

## Module layout

One crate, feature-gated. Crate boundaries are a public API you cannot design
before the code exists, and a `core` crate would be a dependency hub that makes
compile times *worse*, not better.

```
src/
  core/      types, traits, labels, calendar, case model, errors
             — NO I/O (enforced by tests/guards/layering.rs)
  journal/   records, hash chain, replay cursor, upcasters, the Merkle log
             and the witness seam
  case/      CaseStore, EventStore, TaskStore contracts
  plan/      the plan contract: what a plan must satisfy to run at all
  policy/    authorization-engine adapters; the seam itself is core::policy
  memory/    what an agent remembers between runs: versioned items, journaled
             retrieval, and labels taken from provenance rather than content
  observe/   a record beside an agent this plane does not execute: the
             asserted rung, in a run of its own with no admission, sharing the
             chain and the Merkle log and sharing no record kind with a
             dispatched effect (feature `acp` for the wire mapping)
  netguard/  what an outbound call may do to this process: which IP addresses
             it may reach, and how many bytes an answer may cost — one rule each,
             by governed media, webhook delivery and both A2A URL legs, applied
             at connect time so a pooled client stays guarded
  push/      Durable outbound delivery: the journal-as-outbox cursor loop, A2A
             webhook cursors with SSRF-guarded delivery for caller-supplied URLs,
             and an operator-configured outbox for the deployment's own events
             (feature `push`)
  quota/     per-tenant ceilings on concurrent work and spend; journaled pass
             identity plus idempotent store receipts survive settlement crashes
  authority/ standing authority: a ceiling bound to an authorization rather
             than to a run or a billing period — revocable, drawn on as a
             journaled effect, idempotent across retries
  store/     redb and Postgres backends, journal and cases alike
  blob/      content-addressed bytes kept out of the chain, and the erasure
             that retention needs
  keyring/   envelope encryption for those bytes, and the cryptographic
             erasure that reaches copies deletion cannot (feature `keyring`)
  media/     governed URL dereferencing, DNS pinning, bounded validation and
             digest-only model materialization (feature `media`, off by default)
  runtime/   StepCtx, effect protocol, effect groups, executor, sweeper,
             built-in effects
  batch/     batch runs: item source, outcomes, the BatchStore contract
  tools/     calling tools on other people's servers, and the annotation
             trust decision that implies
  peers/     calling other agents: identity, audience, narrowing authority
  audit      the outsider's verification pass over a journal
  export     the same history as framed JSON Lines, so the outsider can take
             it away as well as check it in place
  grader_verdict an outside grader's verdict bound to a prefix of one
             run, as a sidecar beside an export, which the grader may
             sign — bound and checked, never graded
  disclosure one matter leaving the plane: the act recorded before the
             package's first byte, in a register erasures read
  drill      the live half of that check: blob bytes re-hashed and sealed
             state proven to open, with erasure told from loss
  retention  the time-windowed erasure pass: closed cases past a window, with
             an honest account of what it cannot make unreadable
  subject    where one memory subject's data went: outbound effects and
             recalls, read-only, beside the classes it cannot trace
  grants     the tool grants an export shows no run used, and a proposal
             removing them (feature `manifest`)
  manifest/  the declaration an agent is built from, and the registry it is
             pinned in (feature `manifest`, off by default)
  content/   declared content rules, their one evaluator, and the checker
             seam a classifier plugs into (feature `manifest`)
  api/       the HTTP surface for operators (feature `http`, off by default)
  model/     the ModelProvider seam and the metering rules, always present;
             the provider drivers, each with a streaming twin, sit behind
             features (`providers` for Anthropic, OpenAI, Gemini and
             Chat Completions; `bedrock` for Bedrock — both off by default)
  testkit/   fault injection, a stub signer that proves nothing, store
             conformance batteries and shared assertions (feature `testkit`,
             off by default, and no shipped feature enables it) — for this
             crate's assurance layers and for embedders testing their own
             stores and skills. The fake *model* is not here but with the real
             drivers, under `fake-model`: a stand-in model is a driver, not a
             control, and the CLI runs `provider: fake`
  prelude    the names a program that does nothing unusual needs, so the first
             one is a single `use` — re-exports only, no API of its own
```

The one discipline to keep: `core/` has zero I/O dependencies. Keep it and an
eventual crate split is mechanical; lose it and no crate layout recovers it.

## Replay modes

| Mode | Effects | Writes | Use |
|---|---|---|---|
| `Live` | performed | yes | Normal execution |
| `Resume` | replayed, then live past the end of history | yes | Crash recovery |
| `Strict` | replayed; running past the end is an error | no | Determinism verification |

**`Resume` is for crashes, not for code changes.** It requires the journal to be
a *prefix* of what the current code does. A journal written by a different
program is divergence, and the run is quarantined rather than continued.

**A divergence says which call moved.** The party who has to act is whoever
changed the code, so the run's conclusion names the effect on both sides rather
than the two digests that differ:

```text
non-determinism at seq 42: history performed `tool://payments/charge` here and
this build asks for `tool://payments/refund` — the code takes a different path
than the code that wrote this journal (history ek:9f2c…, this build ek:41ab…)
```

Three sentences are possible and they send you to different places: a different
**call** means the code path moved; the same call at a different **attempt**
means the retry decisions moved; the same call at the same attempt means its
**arguments** moved. The last one stops there rather than quoting them — an
effect's arguments are a [sealed field](@/docs/erasure.md) and a run's
conclusion is not, so printing one would leave a plaintext copy that an erasure
could not reach. Comparing them is a read of the record, by somebody holding the
key.

The same hard boundary applies to authorization. Admission records the identity
of the policy bundle: rules, schema, static entities, adapter configuration and
extensions, and evaluator semantics. An open run resumes only under that exact
bundle, because a resume can dispatch past the recorded prefix. `Strict`
performs nothing, so it neither loads nor compares policy.

Dynamic request facts are not part of the bundle. An effect's request carries
the run, step, tenant, whether it mutates, its arguments and, when the call came
through `sink`, the **label** of the value it will send. The label lets a rule
key on *where the data came from* and not only on what it is.

**And to the declaration, on the same terms.** A declarative agent's behaviour
*is* its manifest, so a resume under an edited one would run a different program
over the first one's journal. The digest is recorded at admission, and a resume
that finds another refuses by name — *the declaration for `x` changed under an
open run: admitted under …, and this plane holds …*.

Either refusal is journaled as the run's **quarantine**, because most resumes
are unattended — a timer, an event, the recovery sweep — and an error there
reaches nobody. Reopen the run on a plane holding the recorded revision, or
abandon it. A coded skill's behaviour is the embedder's binary, which this crate
cannot identify; there, divergence is the answer.

**A succeeded run is closed to resume**, and so is a cancelled or abandoned one.
Succeeded means nothing is outstanding, and re-executing would repeat work that
is not an effect — a case-state write, say — which is the same class of bug the
effect protocol prevents, arriving through a side door: the replay cursor is
exhausted from the first instruction, so every step looks live. A *failed* run
is deliberately still resumable — that is what crash recovery is.

**A quarantined run is closed until a person answers it.** Resuming an
unanswered one would re-hit whatever could not be decided, and burying that in a
retry loop is how an undecidable situation becomes an unnoticed one. What lifts
it is a journaled decision by a named person, and the verdict is still the
runtime's: a reopened run re-derives its outcome from a history that now holds
whatever they established, and quarantines again if it does not settle.

That is the desired outcome, not a limitation. Continuing would graft new
behaviour onto a history that never produced it, and the resulting audit trail
would be a plausible lie.

A subtlety worth internalising: "run a shorter version of the program" is *not*
a crash simulation. If the shorter version ends with an effect the longer one
has elsewhere (a trailing timestamp, say), that effect lands at a different
ordinal and the journal stops being a prefix. A real crash truncates; it does
not rewrite.

## Canonical bytes

Every hash — record hashes, effect keys, plan digests — is taken over canonical
bytes, and `core::canon` produces that form itself: object keys are sorted at
serialization time.

It does not rely on `serde_json::Map` being a `BTreeMap`. Cargo unifies
features across the entire dependency graph, so `serde_json/preserve_order` is
not this crate's to refuse — `cedar-policy` enables it, and so does any
dependency an embedder adds. With it on, an insertion-ordered form would give
`{"b":1,"a":2}` and `{"a":2,"b":1}` **different effect keys**: two runs
performing the same call would fail to recognise each other's work, and
exactly-once would stop holding in the direction that issues a second payment.

Sorting at serialization covers objects, not an **array built by iterating a
map**: an array's order is data, and canonical form keeps it. So every array
this crate derives from a map — a schema's `required` list, the reasons a
schema is not strict, content-rule hits — is sorted where it is built. Every
JSON request body goes out as canonical bytes too, so a tool schema reaches a
provider, and its prompt cache, in one order from every build.

### A step reads the recorded value {#recorded-values}

Canonical form respells two things: object keys are sorted, and a whole double
such as `12.0` is written `12`. A step is handed that form on the live pass too.
Its input, a plan constant, an effect's or probe's answer and an event all read
the same the first time as on a replay, and the caller gets the answer the
conclusion records. So a prompt or an approval built from `value.to_string()`
keeps its identity when a run resumes.

Key order and `12` against `12.0` therefore carry no meaning in a skill. Read a
number with `as_f64`, because `is_f64` and `== json!(12.0)` are false for `12`.
Send a string where the spelling matters, as for a decimal amount.

What follows from canonical form:

* **`tests/guards/layering.rs` does not look for `indexmap` in the lockfile.** That
  question is unanswerable once a legitimate dependency wants the feature. It
  checks what would actually break canonical order: no code outside
  `canon` may call `serde_json::to_vec`, and no request body is set with
  `RequestBuilder::json`, which is the same call on the wire.
* **CI runs the suite under default features *and* `--all-features`.** They are
  not redundant: `--all-features` enables `cedar` and therefore `preserve_order`,
  so the two builds exercise genuinely different orders. Every derived array
  above has a test pinning its exact order, so the build whose order differs
  fails it.
* **A schema's property order is not a channel to the model.** Both builds send
  properties sorted. A structured answer whose field order matters — a
  reasoning field meant to precede the verdict — cannot rely on declaration
  order; name the fields so that sorted order is the order wanted.

The one wire this crate does not serialize itself is Bedrock's: the AWS SDK
writes a tool schema from its `Document`, whose objects are hash maps, so the
key order of a Bedrock request varies from one process to the next. It reaches
no effect key — the key is taken from the call, not the wire — but it can cost
a Bedrock prompt-cache hit on the tool prefix.

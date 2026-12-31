+++
title = "Publishing and pinning"
description = "Sign and publish a manifest, then deploy the exact revision you reviewed by pinning its digest."
weight = 11

[extra]
search_title = "Sign, publish and pin agent manifests"
group = "Build"
+++

A version is a name for a release. A digest identifies its exact declaration. Use both so a deployment can check that the manifest it received matches the one a reviewer approved.

## The manifest and the registry {#the-manifest-and-the-registry-it-is-pinned-in}

This example declares the agent’s role, delegation limit and budget together. Replace the sample model ID with one available to your deployment and review the tool grants before publishing.

```yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata:
  name: pattern-compliance-auditor
  version: "2.0.0"
spec:
  topology:
    mode: single
    role: specialist
  identity:
    role: "Automated data invariant auditor"
    constraints: "Isolate structural failures. Enforce semantic rule-packs strictly."
  security:
    max_sensitivity_egress: internal
    # Specialists cannot delegate to other agents.
    max_delegation_depth: 0
  budgets:
    max_tokens: 120000
    max_minor_units: 250
  models:
    privileged:
      provider: anthropic
      model: claude-sonnet-5
      pricing: { input: 300, output: 1500, cache_read: 30, cache_write: 375, cache_write_1h: 600 }
    quarantined:
      provider: anthropic
      model: claude-haiku-4-5
      pricing: { input: 100, output: 500, cache_read: 10, cache_write: 125, cache_write_1h: 200 }
  output:
    schema:
      type: object
      additionalProperties: false
      required: [finding, severity]
      properties:
        finding: { type: string }
        severity: { type: string }
  tools:
    - ref: "tool://validator/apply_correction"
      mutates: true
      max_sensitivity: internal
```

### Declare behavior in YAML {#an-agent-that-is-only-a-file}

If an agent needs only a prompt, model and output schema, set `spec.execution.kind` to `completion`. The runtime supplies the implementation.

```yaml
spec:
  execution:
    kind: completion        # one model call, answered in the declared shape
```

```rust
// Register the driver named in the manifest. Here m uses the fake provider.
let rt = Runtime::builder(store)
    .provider("fake", provider)
    .agent(Agent::new(&m))
    .build();
```

The digest covers the parsed declaration. Keep the runtime version, driver configuration and any custom Rust code with the deployment record. The runtime rejects a missing driver instead of choosing a different model.

A declarative agent provides one capability. If you omit `spec.capabilities.provides`, it defaults to `metadata.name` before the digest is computed. See [execution kinds](@/docs/manifest.md#spec-execution) for tool loops, plans and direct calls.

### Require a reviewer {#oversight-declared-without-a-predicate}

The following fragment asks a compliance officer to review each answer. The deployment’s calendar defines a working day.

```yaml
spec:
  execution: { kind: completion }
  oversight:
    approval: required
    approvers: [role:compliance-officer]
    deadline: { name: klaerung, kind: working-days, params: { n: 1 } }   # resolved by your Calendar
    on_expiry: deny             # the default
```

The reviewer sees the actual answer. A refusal records the decision and reason. Expiry defaults to denial. To escalate, set `escalate_to` and limit the original audience. To proceed after a timeout, explicitly set `allow_unattended: true` alongside `on_expiry: proceed`.

Answer approval happens after any tool calls. Use a grant with `requires_approval` to review a proposed call before dispatch. For follow-up tasks that depend on the result, use [triage rules](@/docs/manifest.md#spec-oversight-triage).

### Where the runtime checks the manifest {#what-a-manifest-is-worth-it-binds}

The runtime checks declarations when it builds the agent and again when a skill asks to perform an effect. For example, a skill cannot substitute a model outside its declared set through `StepCtx`.

| Field | Refused when | Reported as |
|---|---|---|
| `spec.models` | a completion names an undeclared provider/model | `effect:declared`, journaled |
| `spec.tools` | a call names an ungranted `tool://server/tool` | `effect:declared`, journaled |
| `spec.budgets` | the ledger reaches a ceiling | `Exhausted` |
| `spec.capabilities.provides` | no registered skill provides it | `BuildError`, before the first run |
| `security.max_sensitivity_egress` | a labeled value exceeds the stricter of manifest and sink ceilings | `EgressCeiling` |
| `security.max_delegation_depth` | the configured identity or a handoff chain exceeds the reviewed ceiling | build refusal or `DelegationDepth` |

Use `try_build()` to handle a configuration error as a `BuildError`. The convenience method `build()` runs the same checks and panics on failure.

A manifest refusal means the request exceeded the reviewed declaration. A Cedar refusal means the deployment policy rejected it. Check the recorded action before changing either.

The runtime sends `spec.output.schema` to the provider, includes it in the effect key and validates the response. A response that fails validation can still incur usage charges.

### The prompt is part of the declaration

`spec.identity` is the field that makes the digest worth having. A system prompt
composed in the embedder's Rust has **no version**: it changes in a deploy, the
journal faithfully records every run it affected, and nothing connects the two.
Inside the manifest it is covered by the digest, so a reworded instruction is a
version bump — a diff with a reviewer on it, and something a consumer can pin.

`Identity::system_prompt` renders it with the dullest template that could work:
the role, a blank line, the constraints. Anything cleverer would be agentplane
putting words in an agent's mouth that no reviewer of the manifest ever saw. Its
exact layout is pinned by a test, because changing it would alter every
embedder's prompt without changing a single manifest or moving a single digest —
the one edit in this crate that could silently change model behaviour everywhere.

The field is optional. An embedder composing its prompt in code is a legitimate
choice, and requiring the field would mostly produce manifests with a
placeholder in it. A *declared* identity with a blank role is refused, though:
that is a digest covering a prompt that says nothing, under a field that looks
answered.

### What this agent is in a multi-agent arrangement

MAST measures **inter-agent misalignment at 36.9 % of observed multi-agent
failures** — the one large failure class that exists only because somebody chose
an arrangement. So the arrangement is declared rather than emergent.

`mode` is *how many agents and why*; `role` is *what this one is*. They are
separate because one shape supports several roles, and each agent has its own
manifest:

| `mode` | shape | inter-agent failure surface |
|---|---|---|
| `single` *(default)* | one agent, one context, many tools | structurally absent |
| `collaborative` | several agents contribute to one task | the full surface |

| `role` | may delegate | |
|---|---|---|
| `specialist` *(default)* | **no** | does one thing, hands off to nobody |
| `orchestrator` | yes | decomposes, delegates, assembles |

**Routing is not collaboration.** Picking one specialist out of twenty-nine by
event type is a deployment dispatch table. Because the runtime does not perform
that choice, `routed` and `router` are not accepted manifest values: declarations
must govern behavior, not describe behavior implemented somewhere else.

Three combinations are refused, because the fields are individually fine and it
is the combination that describes nothing:

* **`specialist` with `max_delegation_depth` above zero.** A specialist that
  may delegate is an orchestrator nobody reviewed as one, and handoff loops
  start there. The role itself imposes zero at dispatch when the numeric field
  is omitted.
* **`single` with a coordinating role.** There is nobody to orchestrate or route
  to.
* **`collaborative` with no `reason`, or a `reason` without `collaborative`.**
  Collaboration costs roughly an order of magnitude more tokens and opens the
  whole failure surface, so why it is warranted belongs in the file. The
  justifications are enumerated rather than free text so each is checkable in
  principle: `parallel-disjoint` (overlapping inputs are *false parallelism* —
  paying the coordination cost and gaining nothing) and `distinct-authority`.
  There is deliberately no `context-overflow`: whether work exceeds a context
  window is not a property of the graph, so the contract could not check it —
  and an unchecked justification is not a weak control but an escape hatch,
  since a plan refused as false parallelism was approved by editing one word.

`distinct-authority` deserves emphasis: **the best reason to split agents is
often security, not capability.** If a sub-task needs credentials the parent
should not hold, delegating to a narrower agent is least privilege.

### A model id is a behaviour change, so it is versioned like one

Swapping a model alters what an agent does more than most code edits, and a swap
made in a deploy has no version, no diff, and nothing connecting it to the runs
whose outputs changed. `spec.models` puts the provider and model in the digest.

The role names remain part of the allowlist and digest: a hand-written skill can
route untrusted material to a separately declared quarantined model. The
manifest does not claim that this architecture occurred — see
[below](#what-a-manifest-does-and-does-not-do).

`models: {}` declares **no inference at all** — a rules-only agent is a
legitimate design, and saying so out loud distinguishes it from one whose model
wiring somebody forgot. Absent `models` is not refused, unlike an absent budget:
an unstated budget is unbounded spend, an unstated model is a wiring decision.
Refuse the silence that costs money, not the silence that costs nothing.

### The result shape is a contract with a version

`capabilities.provides` names a capability; `spec.output.schema` says what comes
back. Narrowing a field is a breaking change to every consumer, so it belongs in
the digest rather than in a deploy.

Enforcement starts at the provider, during generation, where constrained
decoding prevents a malformed answer before tokens are emitted rather than
rejecting one already paid for. The crate then validates the parsed value
locally against the same schema as defense in depth — the decision
`Completion::structured` documents — so a provider bug or a forced-tool
best-effort answer surfaces as a loud, metered unusable result instead of
malformed data reaching downstream code, and the declarative runtime checks the
final answer once more before it settles, because what settles is that exact
value. External schema references are never resolved: validation performs no
hidden file or network I/O.

The schema also shapes replay. Handed to `ModelCall::expecting`, it goes
into the **effect key** — so editing it makes a replay report divergence instead
of quietly reinterpreting last year's stored answer under today's rules.

`schema: {}` is refused. It is a *valid* JSON Schema meaning "anything", so it
parses, looks answered in review, and promises nothing; an agent with no
machine-readable result omits `output` entirely.

### Unknown fields are refused, never ignored

The single most dangerous property a config format can have is tolerance. In a
permissive parser `max_tokns: 100` does not mean "a token ceiling of 100 with a
typo" — it means **no token ceiling at all**, silently, in the one document
whose purpose was to make the ceiling reviewable. Every struct in the manifest
is `deny_unknown_fields`, so that is a parse error instead.

The same reasoning drives two smaller refusals:

* **The document says what it is.** A foreign `apiVersion` or `kind` is refused
  rather than best-effort parsed, because a format that guesses is a format
  whose meaning changes under you.
* **Unbounded is a decision, so it has to be stated.** A manifest with no
  `budgets` section is refused. Writing `budgets: {}` means it on purpose, and
  that is a line a reviewer can object to.

`ToolGrant.mutates` defaults to **true** for the matching reason: a tool nobody
thought about should get the treatment that makes the runtime cautious, not the
one that makes it fast.

### What a manifest does and does not do

`RuntimeBuilder::agent` binds the document to one agent on the plane: it applies
that agent's budget, carries the declaration into every step it governs, and
registers the behaviour when `spec.execution` is declared. Several agents may be
registered on one plane, each governed by its own manifest. Models and tools are
enforced at dispatch, as the table above says.

The egress ceiling and delegation depth bind at the sink boundary. Each is
combined with the sink's own limit and the stricter value wins. A configured
identity already deeper than the manifest permits is refused at build; a peer
handoff that would cross the ceiling is refused before dispatch.

Because a plane holds several agents, two of them can collide — and a collision
is not merely shadowing. Dispatch resolves a capability to one skill *and to the
manifest governing it*, so a silent overwrite would move work an agent still
advertises out from under that agent's budget, model grants and egress ceiling,
with nothing in the journal to show it. `build` therefore refuses two agents
claiming one capability, and two skills sharing one name. Both are wiring
mistakes with no recovery, so both are refused at startup rather than discovered
at dispatch.

The manifest does **not** describe an injection architecture. There is no
pattern field, because arbitrary native skill code cannot be proven to follow
one, and a security label without an enforcement point is worse than no label.

It also does not set the lease **owner**. That identifies a process, and several
instances of one agent are normal — see [operations](@/docs/operations.md).

### A version is an artifact, not a moment

A manifest has a content digest over [canonical bytes](@/docs/architecture.md#canonical-bytes), so two
files that declare the same thing share a digest and a file that declares
something different cannot.

That digest is what makes "which declaration governed this run" answerable after
the file has moved on — but only because the run **records it**. `RunAdmitted`
carries `governed_by`: the agent's name, its version, and the digest of the
manifest that governed it. Name and version say what to look for; only the digest
says what it actually said, including the system prompt, which is inside it. A
run served by a skill registered directly on the plane records `None`, which is a
different answer from "governed by something nobody wrote down".

The record names the capability separately, in a field called `capability`.
Naming it `agent` would read as an identity and not be one — the stringly-typed
mistake, in the one record where *who did this* is the question being asked.

The registry is built around three no-rewrite guarantees, and they are not
redundant:

| | catches | at | trusting |
|---|---|---|---|
| **Immutability** | a version republished with different content | write time | the registry |
| **A pin** | a resolve that returns content the caller never reviewed | read time | nothing |
| **Publisher immutability** | identical bytes attributed to a different signer | write time | the registry |

Immutability is what makes "we reviewed 2.0.0" a statement about an artifact
rather than about a Tuesday. Re-publishing *identical* content still succeeds, because a retried deploy is
not an attack and treating it as one teaches people to force.

A pin is the caller declining to need that promise. It is the only one of the
two that survives the registry itself being the compromised party, which is why
`resolve_pinned` exists beside `resolve` rather than as a flag on it: the safe
call should be the one you can see at the call site.

`publish_signed` supplies the half a digest cannot: *who* approved the artifact.
The signature covers a domain-separated manifest hash, so it cannot be replayed
as a journal-record signature. An identical unsigned artifact may adopt its
first signature later without changing its digest; once publisher evidence
exists, another signer is refused rather than silently replacing it. An
artifact has one publisher.

`RedbStore` and `PostgresStore` implement the registry durably, and `names` and
`versions` enumerate what is published; `MemoryRegistry` is process-local, for
tests. Key creation, rotation, revocation, and the decision to trust the
identity returned by `resolve_verified` remain deployment responsibilities.

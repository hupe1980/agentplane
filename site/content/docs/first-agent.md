+++
title = "Your first YAML agent"
description = "Build a support agent, validate its YAML, save a run and connect a ticket tool over MCP."
weight = 2

[extra]
search_title = "Build your first AI agent in YAML"
group = "Start here"
+++

Create `triage.yaml` in an empty directory. You’ll start with a single model call and add an output schema, a persistent journal and an MCP tool. The fake model needs no API key. Step 6 uses Python 3 for the local tool server.

## 1. Install the CLI

```sh
brew install hupe1980/tap/agentplane
```

Alternatively, use `cargo install agentplane --features cli-full` or follow the [Docker instructions](@/docs/getting-started.md#an-agent-with-no-rust). The containers have no Python interpreter. For step 6 with Docker, use the full image and an MCP server reachable over HTTP.

## 2. Write a minimal manifest {#2-start-too-small-on-purpose}

Save the following as `triage.yaml`.

```yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: triage, version: "0.1.0" }
spec:
  execution: { kind: completion }
  model: { provider: fake, model: triage-1 }
  budgets: { max_tokens: 20000 }
```

`model` is shorthand for `models.privileged`. The capability defaults to the agent name, `triage`. To expose a different name, set `capabilities: { provides: [support.triage] }`.

The three entries in `spec` serve different purposes. To see the validation errors below, remove one entry at a time and restore it before continuing.

Without `execution`, the file still **validates** — it is then the declaration
of an agent whose behaviour is Rust code you register yourself — but
`agentplane run` refuses it, because there is nothing in the file for the
binary to run:

```text
agentplane: manifest 'triage' declares no `spec.execution`, so its behaviour is
a skill somebody wrote and there is nothing here for this binary to run …
```

Without `model` (`agentplane validate` refuses this and the next one):

```text
agentplane: spec.execution cannot be enforced here: this agent's behaviour is
declared, so the runtime drives it by calling a model — and no
`spec.models.privileged` names one. The model is named rather than defaulted,
because falling back to another registered driver would run the agent on a
model its own declaration does not name …
```

Without `budgets`:

```text
agentplane: no budgets declared. An agent with no ceiling is the one that runs
up a bill nobody authorised — write `budgets: {}` if you mean unbounded, so
that the decision is in the file rather than in its absence
```

Restore all three fields, then validate the file.

```sh
$ agentplane validate triage.yaml
ok: triage 0.1.0
  one call, privileged fake/triage-1: unbounded — spec.models.privileged.max_input_tokens is not declared
  worst case, tokens: no total — unbounded: spec.models.privileged.max_input_tokens
  worst case, minor units: no total — unbounded: spec.budgets.max_minor_units, spec.models.privileged.max_input_tokens
  model calls: at most 1 (one answer), no total — unbounded: spec.models.privileged.max_input_tokens
```

Each `unbounded` line identifies a missing limit. A maximum token budget alone cannot bound the final call if the input size is unbounded. Set [per-call limits](@/docs/manifest.md#per-call-bound) before deploying under a tenant spend quota.

## 3. Run it

```sh
$ agentplane run triage.yaml --input '{"ticket": "printer on fire"}'
note: journaling to memory; this run will not survive the process
run run_01M13H32MK2V3KTJZDZQB6MQYG — Succeeded
{"text":"fake answer to {\"input\":{\"ticket\":\"printer on fire\"},\"system\":\"\"}"}
```

The CLI writes the answer to stdout and diagnostics to stderr. The empty `system` field shows that the model received no instructions. The in-memory journal lasts only until the process exits.

## 4. Give it an identity and a result contract

Add a role and constraints to the manifest. An output schema makes the response shape explicit for downstream code.

```yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: triage, version: "0.1.0" }
spec:
  execution: { kind: completion }
  identity:
    role: "Support ticket triage"
    constraints: "Classify severity. Never promise a refund."
  model: { provider: fake, model: triage-1 }
  output:
    schema:
      type: object
      additionalProperties: false
      required: [severity, summary]
      properties:
        severity: { type: string }
        summary: { type: string }
  budgets: { max_tokens: 20000 }
```

```sh
$ agentplane run triage.yaml --input '{"ticket": "printer on fire"}'
{"severity":"fake","summary":"fake"}
```

The fake provider now returns an object matching the schema. For a live provider, check the [supported schema subset](@/docs/manifest.md#spec-output).

Unknown fields such as `max_tokns` fail validation. For autocomplete and inline diagnostics, put this [schema directive](@/docs/manifest.md#editor-validation) at the top of the file.

```yaml
# yaml-language-server: $schema=https://hupe1980.github.io/agentplane/agent.schema.json
```

## 5. Make it durable, and replay it

```sh
$ agentplane run triage.yaml --input '{"ticket": "printer on fire"}' --store runs.redb
run run_01M13H3XGTE0BHXA1S1YR575BY — Succeeded
{"severity":"fake","summary":"fake"}

$ agentplane replay run_01M13H3XGTE0BHXA1S1YR575BY \
    --store runs.redb --manifest triage.yaml --strict
run run_01M13H3XGTE0BHXA1S1YR575BY — verified — the recorded `succeeded` ending was reproduced
  recorded: triage 0.1.0 efc68865…
  candidate: triage 0.1.0 efc68865…
  (same digest)
```

Substitute the run ID from your own output. Strict replay reads the recorded model response without a provider key. [Replay an edited manifest](@/docs/operations.md#strict-replay) to locate the first effect your change affects. Omit `--strict` only when you intend to resume work.

## 6. Give it a tool

Replace `triage.yaml` with this tool loop. It allows up to three turns. The tool accepts internal data and its result can return to the model because both sensitivity ceilings allow `internal`. This example returns free text, so it omits the previous output schema.

```yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: triage, version: "0.2.0" }
spec:
  execution: { kind: tool-calling, max_turns: 3 }
  identity:
    role: "Support ticket triage"
    constraints: "Classify severity. Never promise a refund. Cite the ticket id."
  capabilities: { provides: [support.triage] }
  models:
    privileged: { provider: fake, model: triage-1 }
  tools:
    - ref: "tool://tickets/read"
      mutates: false
      max_sensitivity: internal
      description: "Read a ticket by id"
      arguments:
        type: object
        additionalProperties: false
        required: [id]
        properties: { id: { type: string } }
  security: { max_sensitivity_egress: internal }
  budgets: { max_tokens: 20000 }
```

The grant identifies the tool. A separate transport binding tells the runtime how to reach it. If you run the manifest without the binding, startup fails.

```text
agentplane: agent 'triage' declares `execution.kind: tool-calling` and grants
tools on tickets, but nothing reaches them. Name the transport that serves each
one: `--mcp tickets=<command-or-url>` for an MCP server, or `--peer <name>=<url>` for
an A2A peer
```

Download the example server and bind it to `tickets`. The discovery check lists tools without calling them.

```sh
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/mcp-server.py
agentplane mcp check triage.yaml --mcp "tickets=python3 mcp-server.py"
agentplane run triage.yaml --input '{"ticket":"T-1"}' --store runs.redb \
  --mcp "tickets=python3 mcp-server.py"
```

The fake provider requests the first offered tool with sample arguments. Its final answer echoes the prompt. Run `agentplane history RUN_ID --store runs.redb` with the printed ID to see the tool call between the two model calls. The sample ID is `fake` even though the prompt mentions `T-1`.

Declare a grant `mutates: true` with no field rules and the file is refused:

```text
agentplane: manifest is not well-formed: spec.tools: 'tool://tickets/close'
declares `mutates: true` with no `protected_fields`, and this agent is
`execution.kind: tool-calling`. A tool loop's arguments come from a model
completion, which is always untrusted, so a mutating call with no field rules
is refused by the taint gate on every run — the grant reads as a capability
and is decoration. Three honest fixes: declare the authority-bearing arguments
in `protected_fields` …
```

A model may choose what to *read*; which fields of a *write* it may author is
the operator's decision, written in the grant. The
[manifest reference](@/docs/manifest.md#protected-fields) covers
`protected_fields`, and `requires_approval: true` puts a person in front of
each call — `cargo run --example approved_call --features redb,fake-model,manifest`
runs that whole shape.

## 7. Pin what you built

```sh
agentplane digest triage.yaml
```

Record the digest alongside your deployment. Changing the model, prompt, schema, grants or budget changes the digest. The transport binding is separate. Preview the A2A Agent Card with the same declaration.

```sh
agentplane card triage.yaml --url https://triage.example/a2a
```

## 8. Where to go from here

- **Use a live model.** Set `models.privileged` to a model available to your account and [configure its credentials](@/docs/getting-started.md#model-credentials). Keep the tool binding when you run it. Live calls may incur charges.
- **Serve the agent.** [Set up the policy and tokens](@/docs/getting-started.md#hosting-it-still-without-rust) for authenticated A2A or MCP clients.
- **Continue a conversation.** Add [`spec.conversation`](@/docs/chat.md) to a text agent.
- **Consult another agent.** Separate manifests with `---` and [grant a peer capability](@/docs/cookbook.md#consult-another-agent-from-a-file).
- **Implement custom logic.** [Write a Rust skill](@/docs/getting-started.md#write-a-skill).

```sh
agentplane run triage.yaml --input '{"ticket":"T-1"}' --store runs.redb \
  --mcp "tickets=python3 mcp-server.py"
```

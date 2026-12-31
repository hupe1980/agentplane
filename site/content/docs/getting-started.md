+++
title = "Getting started"
description = "Run an agent without an API key, inspect the journal and recover interrupted work. Choose the CLI or embed the runtime in Rust."
weight = 1

[extra]
search_title = "Get started with Rust or the CLI"
group = "Start here"
+++

Start with the example that fits your project. You can run each one independently.

- **CLI** — [Run the YAML summariser](#an-agent-with-no-rust) or [build a support agent](@/docs/first-agent.md).
- **Rust** — [Simulate a crash](#see-it-work-first) or [write a skill](#add-the-crate).
- **Python** — [Save and replay a run](@/docs/python.md#run-and-replay).
- **Existing framework** — [Call a tool through a Cedar policy](#zero-to-governed).

## 1. Recover an interrupted run {#see-it-work-first}

This example uses a counter in place of an external service. You need Git and Rust 1.94.1 or later.

```sh
git clone https://github.com/hupe1980/agentplane
cd agentplane
cargo run --example durable_pipeline
```

Compare the call counts in the abbreviated output.

```
1. live run      → Succeeded
   external calls: 3

2. strict replay → Succeeded
   external calls: 3 (unchanged: true)

3. run crashed   → Failed("simulated crash after stage 0")
   external calls: 1
   resumed        → Succeeded
   external calls: 3 — stage 0 was replayed, not repeated

4. changed build → Quarantined("non-determinism at seq 8: history performed `clock.now` here and this build asks for `test.stage-2` …")

5. all journals verify — no record was altered after the fact
```

The call counter stays at three during replay. After the simulated crash, recovery resumes at stage 1. Changing the workflow produces a different effect key, so the runtime quarantines the run.

## 2. Run an agent from YAML {#an-agent-with-no-rust}

Save this as `summariser.yaml`. The output schema requires a single string field called `summary`. The fake provider fills that field with a predictable value so you can check the result.

```yaml
# summariser.yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: summariser, version: "1.0.0" }
spec:
  execution: { kind: completion }
  identity:
    role: "Summarise a support ticket"
    constraints: "One sentence. No speculation."
  capabilities: { provides: [support.summarise] }
  models:
    privileged: { provider: fake, model: sum-1 }
  output:
    schema:
      type: object
      additionalProperties: false
      required: [summary]
      properties: { summary: { type: string } }
  budgets: { max_tokens: 10000 }
```

```sh
brew install hupe1980/tap/agentplane
agentplane validate summariser.yaml
agentplane run summariser.yaml --store runs.redb --input '{"ticket":"printer offline"}'
```

You can also install the CLI with `cargo install agentplane --features cli-full`.
The command prints `{"summary":"fake"}` to stdout and a run ID to stderr. Copy that ID, including the `run_` prefix, into `RUN_ID` below.

```sh
RUN_ID=run_REPLACE_ME
agentplane history "$RUN_ID" --store runs.redb
agentplane replay "$RUN_ID" --store runs.redb --manifest summariser.yaml --strict
```

Look for `EffectStarted` and `EffectDone` in the history and `verified` in the replay result. **Keep `--strict` for offline verification.** Without it, replay can resume unfinished work and make new calls. Without `--store`, a run uses an in-memory journal that disappears when the process exits.

For editor completion and inline errors, add this [schema directive](@/docs/manifest.md#editor-validation) at the top of the YAML file.

```yaml
# yaml-language-server: $schema=https://hupe1980.github.io/agentplane/agent.schema.json
```

Use `--input -` to read JSON from stdin. `agentplane digest summariser.yaml` prints the revision to pin. To check a change before deployment, [replay with an edited manifest](@/docs/operations.md#strict-replay).

To try the same file with Docker, mount the directory read-only and disable the container’s network.

```sh
docker run --rm --read-only --network none -v "$PWD:/work:ro" \
  ghcr.io/hupe1980/agentplane \
  run /work/summariser.yaml --input '{"ticket": "printer on fire"}'
```

The default image includes the model providers. Use `:full` for MCP, the A2A server, the operator API, Cedar or PostgreSQL. Both images run as a non-root user and contain no shell.

### Connect an MCP tool {#tools-still-without-rust}

The manifest grants `tool://tickets/read`. The `--mcp` flag maps `tickets` to a command or URL, so deployments can change transport without editing the grant. This example needs Python 3.

```sh
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/tool-calling.yaml
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/mcp-server.py

agentplane mcp check tool-calling.yaml --mcp "tickets=python3 mcp-server.py"
agentplane run tool-calling.yaml \
  --input '{"ticket": "T-1"}' \
  --mcp "tickets=python3 mcp-server.py"
```

`mcp check` compares the server's listing with the grants and calls no tool.
[What it reports](@/docs/cookbook.md#discover-is-a-diff-not-a-source).

If the manifest grants a tool but no transport reaches it, startup fails.

```text
agentplane: agent 'ticket-desk' declares `execution.kind: tool-calling` and grants
tools on tickets, but nothing reaches them. Name the transport that serves each
one: `--mcp tickets=<command-or-url>` for an MCP server, or `--peer <name>=<url>` for
an A2A peer
```

For a remote MCP server, replace the command with its Streamable HTTP URL.

```sh
agentplane run tool-calling.yaml --input '{"ticket":"T-1"}' \
  --mcp tickets=https://tickets.internal/mcp
```

Set `AGENTPLANE_MCP_TOKEN_TICKETS` in the process environment when the server
requires a bearer. Use HTTPS for credentials outside loopback. URLs accept a
host and path. The client disables redirects and ambient proxies. The
`:full` image includes this transport and needs no tool runtime installed.

A command value starts a child process. Arguments split on whitespace and run
directly without a shell. The child gets `PATH`, `HOME`, locale and
temporary-directory settings and no other variable. Hand it a credential by
name with `--mcp-env tickets=TICKETS_API_KEY`. Keep the value out of the command line.

The images contain no Python, Node or shell. In a container, use `:full` and
reach the server by URL, or mount a static binary.

### Serve an agent {#hosting-it-still-without-rust}

Use `agentplane serve` to expose an agent to A2A peers and optionally to MCP clients and operators. The following walkthrough uses a local container build with the same features as the full image.

#### Create a ticket through a policy check {#zero-to-governed}

**Six commands** take an empty directory to a ticket created through the OpenAI Agents SDK. Install `git`, `docker` with Compose, `just` and `uv`. The client needs no model key.

```sh
git clone --depth 1 https://github.com/hupe1980/agentplane
docker build --build-arg "FEATURES=$(just --justfile agentplane/justfile --evaluate FULL_FEATURES)" -t agentplane:full agentplane
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" agentplane:full init --serve plane
docker compose -f plane/compose.yaml -f agentplane/examples/frameworks/compose.tools.yaml up --build --wait
export AGENTPLANE_TOKEN="$(cat plane/framework.token)"
uv run --no-project --python 3.12 --with-requirements agentplane/examples/frameworks/openai-agents/requirements.lock agentplane/examples/frameworks/openai-agents/governed_call.py
```

The client opens a support ticket, requests a priority the Cedar policy forbids, then requests a queue outside the manifest’s allowed values. Only the first call reaches the ticket server. The server keeps tickets in memory and listens on a private Compose network. Replace `openai-agents` with `langgraph` in the last command to repeat the walk with LangGraph.

Run `docker compose -f plane/compose.yaml -f agentplane/examples/frameworks/compose.tools.yaml down` when finished. To try the summariser, start the generated base Compose file with its matching released image and run one of the `quickstart.py` clients below. The base starter uses a deterministic provider. Its three listeners bind to loopback and its generated token and store credential files have mode 0600.

| Framework | Client | Quickstart |
|---|---|---|
| OpenAI Agents SDK | MCP — `MCPServerStreamableHttp` | `examples/frameworks/openai-agents/` |
| LangGraph | MCP — `langchain-mcp-adapters` | `examples/frameworks/langgraph/` |
| Pydantic AI | MCP — `MCPToolset` | `examples/frameworks/pydantic-ai/` |
| Google ADK | MCP — `McpToolset`; A2A — `RemoteA2aAgent` | `examples/frameworks/google-adk/` |
| Microsoft Agent Framework | MCP — `MCPStreamableHTTPTool`; A2A — `A2AAgent` | `examples/frameworks/microsoft-agent-framework/` |

Each directory contains a `quickstart.py` and a hashed `requirements.lock`. By default, the client calls MCP directly. Set `QUICKSTART_MODEL` and the provider key to let a model choose the call. For A2A, set `AGENTPLANE_PEER_TOKEN` to the `peer-1` token. [Framework integration](@/docs/interop.md#frameworks)

#### Start a local server with the CLI {#by-hand}

From the repository root, use a `cli-full` build and OpenSSL. Run this in a fresh shell. The temporary directory holds the credentials and the journal.

```sh
work=$(mktemp -d)
sed -e "s/replace-me:peer-a:openssl-rand-hex-32/$(openssl rand -hex 32)/" \
    -e "s/replace-me:ops-alice:openssl-rand-hex-32/$(openssl rand -hex 32)/" \
    -e "s/replace-me:app-1:openssl-rand-hex-32/$(openssl rand -hex 32)/" \
    examples/serve-tokens.yaml > "$work/tokens.yaml"

agentplane serve examples/served.yaml \
  --addr 127.0.0.1:8080 \
  --url http://127.0.0.1:8080/a2a \
  --policy examples/serve-policy.cedar \
  --tokens "$work/tokens.yaml" \
  --operator-addr 127.0.0.1:9090 \
  --mcp-addr 127.0.0.1:8081 \
  --store "$work/served.redb"
```

In a second terminal, check the public Agent Card.

```sh
curl -fsS http://127.0.0.1:8080/.well-known/agent-card.json
```

Look for the summariser and its A2A URL. Press Ctrl-C in the first terminal when finished. Keep the directory if you want to restart with the same tokens and history.

`serve` requires a policy, credentials and a persistent store. It rejects the sample placeholders and tokens shorter than 32 bytes. In this example, the token identifies the caller and Cedar decides which actions the caller may take.

| Listener | Caller | Access granted by the sample policy |
|---|---|---|
| A2A on port 8080 | `peer-a` | Send a message, read or continue a task, request push notifications |
| [MCP over HTTP](@/docs/interop.md#mcp-being-served) on port 8081 at `/mcp` | `app-1` | List and call tools, follow tasks, read prompts and resources |
| Operator API on port 9090 | `ops-alice` | Inspect runs, decide tasks, stop work, reconcile effects and manage holds |

The sample policy denies `data:release`. Review the [release rules](@/docs/security.md#information-flow-labels) before allowing a change to a value’s sensitivity or trust. Push delivery also needs an explicit `--push-host` for each destination.

`examples/served.yaml` adds two declarations to the local summariser. The `spec.input` schema tells MCP clients what to send. The `security.max_sensitivity_egress: internal` setting lets the model receive peer input, which carries the `Internal` label. The default ceiling only allows `Public` data, including local CLI input.

The server checks timers, deadlines and waiting tasks every 30 seconds by default. Set `--sweep-every 0` only if you drive the sweep yourself. On shutdown it gives active runs 25 seconds to finish by default. [Configure graceful shutdown](@/docs/operations.md#stopping-an-instance).

#### Resume a run after approval {#resume-after-approval}

A CLI run creates its own case by default. Use `--correlate customer=C-7` to join an open case by key. The following example opens a task, prints the run and task IDs, and exits with status `3` to indicate that it’s waiting.

```sh
agentplane run examples/approval.yaml --input '{"ticket":"T-1"}' --store runs.redb
agentplane tasks --store runs.redb
```

Replace the two IDs below with the ones from your run. After the decision, replay **without** `--strict` so the run can continue and perform new work.

```sh
TASK_ID=task_REPLACE_ME
RUN_ID=run_REPLACE_ME
agentplane decide "$TASK_ID" approve --reason "checked" --actor ada --store runs.redb
agentplane replay "$RUN_ID" --manifest examples/approval.yaml --store runs.redb
agentplane history "$RUN_ID" --store runs.redb
```

For scripts, read the answer from stdout and diagnostics from stderr. See [exit statuses](@/docs/operations.md#exit-statuses) and [CLI features](@/docs/operations.md#cli-features).

### Which credentials does my model need? {#model-credentials}

The CLI reads credentials from the environment for providers named in the
manifest. Rust applications can use the same settings with `model::env::from_env`.

| Provider | Configuration |
|---|---|
| Chat Completions | `CHAT_COMPLETIONS_BASE_URL` and optional `CHAT_COMPLETIONS_API_KEY` |
| Custom Responses | `OPENAI_BASE_URL` and optional `OPENAI_BASE_API_KEY` |
| Hosted OpenAI | `OPENAI_API_KEY` with `OPENAI_BASE_URL` unset |
| Anthropic | `ANTHROPIC_API_KEY` |
| Gemini | `GEMINI_API_KEY` or `GOOGLE_API_KEY` |
| Bedrock | `AWS_REGION` and the AWS credential chain or `AWS_BEARER_TOKEN_BEDROCK` |

Ollama accepts keyless requests at `http://localhost:11434`. A custom
Responses endpoint ignores `OPENAI_API_KEY`.
[Run a local model and send images](@/docs/cookbook.md#run-a-hugging-face-model-locally).

### Inspect a run in the browser {#trying-it-on-a-page}

Use the `dev` feature to inspect an agent on your machine. Run the following from the repository root with a binary built using `cargo install --path . --locked --features dev`.

```sh
agentplane dev examples/approval.yaml
# http://127.0.0.1:53817/#t=…
```

<figure class="screenshot">
<picture>
<source srcset="../../dev-page-timeline-dark.png" media="(prefers-color-scheme: dark)">
<img src="../../dev-page-timeline-light.png" alt="The dev page, showing the run list, one run with its status, spend and actions, and its journal as a timeline with call durations" width="1280" height="860" loading="lazy">
</picture>
<figcaption>A run of <code>examples/room.yaml</code> as a timeline, each call with its duration and the consultation linked to the sub-run that answered it.</figcaption>
</figure>

Open the printed URL. Choose a run to see its journal, model output and tool durations. The conversation view shows the inputs and responses that produced the result. Follow a consultation to its child run.

You can also start or cancel a run, deliver a waiting event, decide a task, replay against the current manifest or export and verify the store.

<figure class="screenshot">
<picture>
<source srcset="../../dev-page-conversation-dark.png" media="(prefers-color-scheme: dark)">
<img src="../../dev-page-conversation-light.png" alt="The dev page conversation view, showing the system prompt, the input, and the model calling the consulted agent" width="1280" height="860" loading="lazy">
</picture>
<figcaption>The conversation view for the same run.</figcaption>
</figure>

The page reloads a valid manifest on save. If validation fails, it displays the error and keeps the previous version running.

The server binds to loopback and generates a new token on startup. It uses memory by default or a dedicated `--scratch` directory under the `dev` tenant. Keep the URL private. Connecting a tool or peer requires `--allow-live` because an approval can trigger a real call. [Reviewing a proposed action](@/docs/security.md#what-a-reviewer-is-shown)

## 3. Add the crate {#add-the-crate}

A Rust skill runs as trusted code in your process. Put untrusted implementations behind a tool boundary. The default [redb](https://github.com/cberner/redb) store supports one process. Enabling HTTPS providers also requires a C compiler for the TLS stack.

In a Rust project, add the runtime, JSON types and an async executor.

```sh
cargo add agentplane
cargo add serde_json
cargo add tokio --features macros,rt-multi-thread
```

Enable only the optional features you need. For example, a server might use this combination.

```sh
cargo add agentplane --features postgres,http,mcp,providers,bedrock,media,cedar,signing
```

| Cargo feature | What it enables |
|---|---|
| `redb` (default) | Embedded journal and case store for one process |
| `embed` | `redb`, `providers`, `mcp-stdio` and `manifest` together |
| `postgres` | Store shared by multiple workers |
| `http` | Operator API for runs, tasks and decisions |
| `mcp` | MCP host for prompts, resources, tools and asynchronous tasks |
| `mcp-stdio` | Launch an MCP server as a child process |
| `mcp-http` | Connect to an MCP server over Streamable HTTP |
| `mcp-server` | Expose agents as MCP tools and reviewed instructions as prompts |
| `mcp-server-http` | Serve the MCP catalogue over authenticated Streamable HTTP |
| `a2a` | Call A2A peers |
| `a2a-server` | Publish an Agent Card and accept A2A 1.0 JSON-RPC requests |
| `acp` | Record Agent Client Protocol session updates from an external client |
| `ag-ui` | Serve a [browser conversation over AG-UI](@/docs/web-chat.md) |
| `push` | Register A2A callbacks and retry delivery. Included in `a2a-server` |
| `providers` | Anthropic, OpenAI, Gemini and compatible endpoints, including OpenAI-compatible and Gemini embeddings |
| `bedrock` | Amazon Bedrock Converse and Titan or Cohere embeddings through the AWS SDK |
| `media` | Fetch remote media under grants, network checks and size limits |
| `cedar` | Evaluate Cedar authorization policies |
| `signing` | Sign journal records with Ed25519 |
| `manifest` | Declare agents in YAML and pin a revision by digest |
| `cli` | Install the `agentplane` binary with model providers and the fake driver |
| `cli-full` | CLI with MCP, A2A, AG-UI, operator API, Cedar, PostgreSQL and other deployment features |
| `dev` | Local development page for inspecting runs |
| `witness-http` | Submit and read checkpoints using C2SP `tlog-witness` |
| `opendal` | Store large blobs on S3, GCS, Azure or a filesystem |
| `keyring` | Encrypt payloads and manage keys for erasure |
| `keyring-vault` | Wrap keys with HashiCorp Vault Transit |
| `fake-model` | Return deterministic responses and simulated usage without a network call |
| `testkit` | Fault injection, conformance tests and test-only signing and transport settings. Exclude from production builds |

If the API differs from this guide, check `cargo tree -p agentplane`. Set `rust-version = "1.94.1"` or later in your project. Declaring `1.94` can cause Cargo to select an older compatible release.

## 4. Write a skill {#write-a-skill}

A skill implements one unit of work. Put this definition in `src/main.rs`. The prelude imports `Skill`, `StepCtx` and `async_trait`.

```rust
use agentplane::prelude::*;
use serde_json::{Value, json};

#[derive(Debug)]
struct Greet;

#[async_trait]
impl Skill for Greet {
    // By default the skill name is also its capability.
    fn descriptor(&self) -> SkillDescriptor {
        SkillDescriptor::new("greet")
    }

    async fn invoke(
        &self,
        cx: &mut StepCtx<'_>,
        input: Tainted<Value>,
    ) -> Result<Outcome, SkillError> {
        // Replay reads the recorded timestamp.
        let at = cx.now().await?;

        Ok(Outcome::done(input.map(|v| json!({
            "greeted": v,
            "at": at.to_string(),
        }))))
    }
}
```

`Tainted<Value>` carries provenance, trust and sensitivity alongside the JSON. `map` transforms the value while preserving its [labels](@/docs/concepts.md). Read the clock through `cx.now()` so strict replay can return the original time. A direct clock read could produce a different answer on each replay.

## 5. Run and replay the skill {#run-it}

Append this entry point to `src/main.rs` and run `cargo run`. The assertion checks that the timestamp and greeting survive replay. The in-memory store lasts until the program exits.

```rust
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store: Arc<dyn JournalStore> = Arc::new(RedbStore::open_in_memory()?);
    let runtime = Runtime::builder(store)
        .owner("my-service")
        .skill(Greet)
        .try_build()?;

    let outcome = runtime
        .start("greet", Tainted::trusted(json!({ "name": "world" })))
        .run()
        .await?;
    let replayed = runtime.replay(outcome.run_id, Mode::Strict).await?;
    assert_eq!(outcome.output, replayed.output);
    println!("{}", outcome.success()?.peek());
    Ok(())
}
```

`try_build()` returns a `BuildError` if the configuration is invalid. The convenience method `build()` panics on the same error.

`start` takes a **capability**. The descriptor above defaults to `greet`. Declaring `.provides("demo.greet")` replaces that default, so the caller must request `demo.greet`. A typo lists the available capabilities.

```text
Error: no skill provides capability 'demo.greeet' — this plane provides:
demo.greet. `run` takes a capability, not a skill name; a skill declares its own
with `SkillDescriptor::new(..).provides(..)`
```

In a checkout, run `cargo run --example hello_skill` for a complete example.

## 6. Call a tool {#do-something-to-the-outside-world}

From a checkout, run `examples/first_tool.rs` to put one Rust tool behind a manifest grant. It needs no model, network connection or API key after compilation.

```sh
cargo run --example first_tool --features manifest
```

The example reads a ticket. For a tool that writes data, decide which arguments must come from a trusted source. The fragments below illustrate a ledger entry. The Rust struct defines the argument schema, and the `call` implementation returns a simulated receipt.

Add `serde` with the `derive` feature to your project if you use the `Deserialize` derive below.

```rust
use agentplane::prelude::*;
use agentplane::tools::ToolFailure;
use serde_json::{Value, json};

/// Post one entry to the ledger.
#[derive(Debug, serde::Deserialize, agentplane::schemars::JsonSchema)]
#[schemars(crate = "agentplane::schemars")]
struct PostEntry {
    account: String,
    memo: String,
}

#[async_trait]
impl Tool for PostEntry {
    const SERVER: &'static str = "ledger";
    const NAME: &'static str = "post_entry";

    async fn call(self) -> Result<Value, ToolFailure> {
        Ok(json!({ "posted": self.account, "memo": self.memo }))
    }
}
```

Place this grant under `spec` in the agent manifest. The model may write the memo. The account selects where the entry is posted, so the grant requires a trusted account.

```yaml
  tools:
    - ref: "tool://ledger/post_entry"
      mutates: true
      description: "Post one ledger entry."
      protected_fields:
        - path: /account
          require_trusted: true
```

Register `.toolbox(ToolBox::new().with::<PostEntry>())` alongside `.agent(..)` on the runtime builder. The builder checks that each grant has an implementation and that its mutation declaration agrees with the tool.

Inside the skill, combine the trusted account with `model_written_memo`, a labelled value returned by the model.

```rust
use agentplane::tools::ToolId;

let args = Tainted::object([
  ("account", Tainted::trusted(json!("receivables"))),
  ("memo", model_written_memo), // may remain untrusted
]);
let result = cx
  .call_tool(ToolId::new("ledger", "post_entry"), args)
  .await?; // exact bytes, protected account
```

`call_tool` checks the grant, protected fields and sensitivity ceiling. It records the call and returns an untrusted, labelled result. A completed call replays from the journal. If a mutating call has no recorded outcome, the default [recovery policy](@/docs/effects.md) calls for operator review.

If the account came from an untrusted source, verify it first. Before passing `args` to `call_tool`, request a trust change limited to the verified field and destination.

```rust
let args = cx.release(
  args,
  Release::fields(
    ReleaseScope::trust(),
    ["/account"],
    "operator matched the account to settlement SET-42",
    "tool://ledger/post_entry",
    ["approval:SET-42"],
  ),
).await?;
```

This requires a `data:release` policy grant. Without a policy engine the request fails. An authorized release preserves provenance and records the scope, destination, justification and evidence.

## 7. Wait for a human {#wait-for-a-human}

Use `cx.task` inside a skill when a person must decide how the run continues. Supply a `Justification` that explains the decision to the reviewer.

```rust
use agentplane::core::{Expiry, TaskSpec};

let decision = cx.task(
    &TaskSpec::new("rejection-handling", justification, "decision")
        .role("ops")
        .excluding("agent:proposer")   // Also exclude the proposer.
        .on_expiry(Expiry::escalate_to(["ops-lead"])),
).await?;
```

A waiting run stores its progress and releases the worker. After a decision, the runtime replays the earlier steps and returns the recorded decision to the skill. [Try an approval from the terminal](#resume-after-approval).

Expiry defaults to `Deny`. Here `escalate_to` widens eligibility to `ops-lead` when the task expires. Use `Expiry::ProceedUnattended` only for work that may proceed without review.

## 8. Test replay {#test-it}

The `fake-model` feature provides scripted answers with usage counts, so you can test budgets and replay without a live provider. Run the complete example from a checkout.

```sh
cargo run --example model_run --features fake-model
```

For a single model call, queue an answer with `provider.will_say("approved")`. After both the live run and strict replay, `provider.calls()` should still be one. Use `provider.streaming()` to test text deltas and usage reporting. [Testing agents](@/docs/testing.md)

## Runnable examples {#where-next}

Run `cargo run --example <name>` from the repository root. Add `--features` with the values shown where required. The first group needs no credentials or external services after compilation.

| Question | Example | `--features` |
|---|---|---|
| What is one skill, one run and one replay? | `hello_skill` | |
| How do I approve a file write in a Rust agent? | `local_coded_agent` | `embed,fake-model` |
| How can a skill drive its own tool loop? | `coded_tool_loop` | `embed,fake-model` |
| How do I put a Rust tool behind a grant? | `first_tool` | `manifest` |
| Does replay or crash recovery repeat calls? | `durable_pipeline` | |
| Who resumes a run whose *process* died holding it? | `recovered_run` | |
| What happens when a run hits its budget — and who un-pauses it? | `budget_pause` | |
| Can an operator stop a run and have it undone — or stop a whole tenant? | `operator_stop` | |
| What happens to a call nobody can account for? | `answered_doubt` | |
| What does an operator alert on, and what reaches the collector? | `observability` | |
| How do long-lived cases, early events and human work fit? | `clearing_case` | |
| How are plans validated and provenance propagated? | `plan_graph` | |
| Can untrusted content accompany a trusted tool selector safely? | `governed_transfer` | `manifest` |
| What happens after the third system in a transactionless workflow fails? | `saga_checkout` | |
| How do I group effects and defer an email until commit? | `effect_group` | |
| How do I resume a partially completed batch? | `batch_run` | |
| What stops a model that chooses its own tools? | `tool_loop` | `fake-model,manifest` |
| How does a person approve the exact call before it happens? | `approved_call` | `fake-model,manifest` |
| How can a plan isolate untrusted instructions? | `planned_run` | `fake-model,manifest` |
| Does a replay call the model or spend again? | `model_run` | `fake-model` |
| How do governed media capabilities materialize without entering the journal? | `media_run` | `fake-model,media` |
| Can prompt, model, schema and ceilings be one digest-covered file? | `manifest_run` | `fake-model,manifest` |
| How does an MCP server sit beside a typed Rust tool? | `mcp_tools` | `fake-model,manifest,mcp` |
| What does a host see when it calls *this* plane over MCP? | `serve_mcp` | `mcp-server` |
| How does an agent remember across runs without a storage backdoor? | `memory_run` | |
| Can one customer's approved budget span several runs, then be revoked? | `standing_authority` | `fake-model` |
| What does erasing a case actually erase — and what still verifies? | `sealed_run` | `testkit,keyring` |
| What stops a retention pass from erasing a matter under a preservation order? | `retention_hold` | |
| How are separate agents and handoffs bounded? | `blog_room` | `fake-model,manifest` |
| What does another organisation's agent see when it calls this one? | `a2a_peer` | `a2a-server,manifest` |
| How does an agent call another *plane's* agent, and whose chain does the peer see? | `peer_call` | `testkit,manifest,a2a,a2a-server` |
| How do live tokens coexist with a journal that must replay exactly? | `streaming_run` | `fake-model` |

These examples require a live service, an external test kit or a release build.

| What it shows | Example | `--features` | Needs |
|---|---|---|---|
| Inspect which model receives untrusted input with `just camel-live` | `camel_live` | `providers,manifest` | `OPENAI_API_KEY`. Live calls incur charges |
| Call OpenAI and replay the result offline | `openai_live` | `providers` | `OPENAI_API_KEY`. Live calls incur charges |
| One Amazon Bedrock Converse call | `bedrock_live` | `bedrock` | `AGENTPLANE_LIVE=1`, `AWS_REGION`, `AGENTPLANE_BEDROCK_MODEL` and AWS credentials |
| Run A2A conformance tests with `just test-a2a-tck` | `a2a_tck_live` | `a2a-server,manifest,testkit` | a checkout of `a2a-tck` |
| [Measured cost of each policy check](@/docs/operations.md#what-the-gate-costs) | `gate_bench` | `cedar` | a `--release` build |

## Troubleshooting {#troubleshooting}

| Symptom | What to check |
|---|---|
| Replay reports non-determinism | Compare the first differing effect with the recorded request. Resume interrupted work with the original build and manifest. |
| A run is quarantined with an unknown outcome | Look up the effect in the receiving system before retrying. [Resolve the uncertainty](@/docs/operations.md#answering-a-quarantine). |
| `StepError::Denied` | Inspect the [policy decision](@/docs/security.md) in the journal. The model receives a generic refusal. |
| `StepError::NotWired` | Configure the missing component, such as a task store, timer store or peer registry. |
| Protected field refused | Check the field path, trust, sources and sensitivity. If authorized, release only the verified field. |
| `Exhausted(…)` | Inspect the budget or tool rate limit. Completed work is preserved. Adjust the limit and resume, or cancel. Try `cargo run --example budget_pause`. |
| A run appears stuck | Check `GET /runs/{id}` for a pending event, timer or task. Ensure the sweep is running. |

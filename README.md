# agentplane

A durable AI agent runtime for Rust and Python. Control MCP tool access and resume interrupted runs from a hash-chained journal. Strict replay uses recorded results and reports the first changed field in the answer.

[![crates.io](https://img.shields.io/crates/v/agentplane.svg)](https://crates.io/crates/agentplane)
[![API docs](https://img.shields.io/docsrs/agentplane)](https://docs.rs/agentplane)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/rustc-1.94.1%2B-lightgrey)](#status)

## Run your first agent

From the repository root, run the summariser with its deterministic example provider. The default journal is in memory. Add `--store ./runs.redb` to keep the run for inspection or replay.

```sh
cargo run --features cli -- run examples/summariser.yaml --input '{"ticket": "printer on fire"}'
```

For Python 3.10+, run `python -m pip install pyagentplane`. [Run and replay a Python agent](https://hupe1980.github.io/agentplane/docs/python/).

To embed the runtime in Rust, run these examples. The first defines and replays one skill. The second demonstrates crash recovery and reports where an edited workflow diverges from its recorded history.

```sh
cargo run --example hello_skill
cargo run --example durable_pipeline
```

Start a skill by capability name. A typo produces this diagnostic.

```text
Error: no skill provides capability 'demo.greeet' — this plane provides:
demo.greet. `run` takes a capability, not a skill name; a skill declares its own
with `SkillDescriptor::new(..).provides(..)`
```

## Run a local model with Ollama

With Ollama running, try a keyless chat request from the repository root.

```sh
ollama pull qwen3:8b
CHAT_COMPLETIONS_BASE_URL=http://localhost:11434 \
  cargo run --features cli -- run examples/ollama.yaml --input '{"ticket":"printer offline"}'
```

The example uses `reasoning_effort: "none"` to keep the output budget available for the answer. [Configure Responses, images and gateway authentication](https://hupe1980.github.io/agentplane/docs/cookbook/#run-a-hugging-face-model-locally)

## Connect an MCP tool

A manifest grants access to a tool such as `tool://tickets/read`. Bind the server name to a local command or a Streamable HTTP endpoint when starting the agent. For an authenticated remote endpoint, supply its bearer in `AGENTPLANE_MCP_TOKEN_TICKETS`.

```sh
cargo run --features cli,mcp-stdio -- run examples/tool-calling.yaml \
  --input '{"ticket": "T-1"}' --mcp 'tickets=python3 examples/mcp-server.py'
```

The example pins `reviewed_authority: read`. At startup the CLI requires exactly one `tickets/read` tool declaring that level. The manifest controls permission and approval. [MCP discovery](https://hupe1980.github.io/agentplane/docs/cookbook/#discover-is-a-diff-not-a-source)

For HTTP, build with `cli,mcp-http` and use `--mcp tickets=https://tickets.internal/mcp`. To host an agent for other frameworks, `agentplane serve` exposes an authenticated A2A endpoint and optional MCP and operator listeners. [Framework quickstarts](https://hupe1980.github.io/agentplane/docs/interop/)

Try the support-ticket walkthrough to see one permitted creation, a Cedar policy refusal and a queue refused by the manifest. The same example runs through OpenAI Agents SDK and LangGraph. [Create a governed ticket](https://hupe1980.github.io/agentplane/docs/getting-started/#zero-to-governed)

## Guard a backend operation

Use `tools::parse_arguments` on raw JSON, then check every record the backend resolves with `tools::gateway::HandOff`. A changed revision stops the model loop. Route and grant `report_to_operator` to queue a message for an operator. [Tool checks and operator inbox](https://hupe1980.github.io/agentplane/docs/security/#governing-a-tool-call)

For manifest-governed runs, configure `signing_by_agent` and verify the journal against the expected manifest digest and key ID. [Journal verification](https://hupe1980.github.io/agentplane/docs/journal/#verify-one-agents-journal) · [Report a vulnerability](https://github.com/hupe1980/agentplane/blob/main/SECURITY.md)

## Documentation

| Task | Guides |
|---|---|
| Build an agent | [Getting started](https://hupe1980.github.io/agentplane/docs/getting-started/) · [First agent](https://hupe1980.github.io/agentplane/docs/first-agent/) · [Manifest reference](https://hupe1980.github.io/agentplane/docs/manifest/) · [Cookbook](https://hupe1980.github.io/agentplane/docs/cookbook/) |
| Design a workflow | [Concepts](https://hupe1980.github.io/agentplane/docs/concepts/) · [Architecture](https://hupe1980.github.io/agentplane/docs/architecture/) · [Effects and recovery](https://hupe1980.github.io/agentplane/docs/effects/) · [Plans, cases and time](https://hupe1980.github.io/agentplane/docs/plans-cases/) |
| Review authority and evidence | [Security and policy](https://hupe1980.github.io/agentplane/docs/security/) · [Journal](https://hupe1980.github.io/agentplane/docs/journal/) · [Record format](https://hupe1980.github.io/agentplane/docs/format/) · [Erasure and keys](https://hupe1980.github.io/agentplane/docs/erasure/) · [Regulation](https://hupe1980.github.io/agentplane/docs/regulation/) |
| Deploy and operate | [Publish and pin](https://hupe1980.github.io/agentplane/docs/registry/) · [Operations](https://hupe1980.github.io/agentplane/docs/operations/) · [Operator OpenAPI](https://hupe1980.github.io/agentplane/openapi.json) · [Upgrade procedure](https://hupe1980.github.io/agentplane/docs/upgrading/) |
| Verify behavior | [Test an agent](https://hupe1980.github.io/agentplane/docs/testing/) · [Project assurance](https://hupe1980.github.io/agentplane/docs/assurance/) · [Run the checks](CONTRIBUTING.md) |

Use `agentplane policy check` before rolling out a policy bundle to see which recorded calls it would refuse, including retries, compensations and group reversals.

An independent Python reader verifies the export format against 34 record vectors. The TLA+ models cover the effect protocol, effect groups, retry safety, sagas, fencing, authorization, delegation, equivocation, tenant quota, the rate window, the sink gate, key lifecycle, and message, timer and task delivery. [Formal specifications](https://github.com/hupe1980/agentplane/tree/main/tla)

## Status

Pre-alpha. Rust **1.94.1+**. The Rust API, journal format and store schema can change between builds. Pin your build and keep its verifier with exported records. [Compatibility](https://hupe1980.github.io/agentplane/docs/status/) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

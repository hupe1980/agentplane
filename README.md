# agentplane

agentplane is a durable AI agent runtime for Rust and Python. Define an agent in YAML or write a Rust skill. The runtime checks tool permissions and records model and tool calls in a journal. Use that history to resume interrupted work or check a code change offline.

[Documentation](https://hupe1980.github.io/agentplane/docs/) · [Quickstart](https://hupe1980.github.io/agentplane/docs/getting-started/) · [Rust API](https://docs.rs/agentplane) · [Examples](https://github.com/hupe1980/agentplane/tree/main/examples)

[![crates.io](https://img.shields.io/crates/v/agentplane.svg)](https://crates.io/crates/agentplane)
[![API docs](https://img.shields.io/docsrs/agentplane)](https://docs.rs/agentplane)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![MSRV](https://img.shields.io/badge/rustc-1.94.1%2B-lightgrey)](#status)

## Run and replay an agent

Install the CLI with Homebrew or `cargo install agentplane --features cli-full`. The sample manifest uses a deterministic provider and needs no API key.

```sh
brew install hupe1980/tap/agentplane
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/summariser.yaml
agentplane run summariser.yaml --input '{"ticket":"printer offline"}' --store runs.redb
```

Expect `{"summary":"fake"}` on stdout. Copy the run ID from stderr, including `run_`, into the next command.

```sh
RUN_ID=run_REPLACE_ME
agentplane replay "$RUN_ID" --store runs.redb --manifest summariser.yaml --strict
```

`verified` means replay reproduced the recorded calls, ending and output. A change to the answer reports the first differing JSON field. Without `--strict` the CLI can resume live work. Without `--store` the journal disappears when the process exits.

If a crash leaves a request without a recorded outcome, the runtime follows the [tool’s recovery policy](https://hupe1980.github.io/agentplane/docs/effects/). The default requires an operator to resolve the uncertainty.

## Embed the runtime

- **Python 3.10+** — `python -m pip install pyagentplane`. [Run and replay a Python agent](https://hupe1980.github.io/agentplane/docs/python/).
- **Rust** — `cargo add agentplane`. Try these examples from the repository root.

```sh
cargo run --example hello_skill                    # register and replay a skill
cargo run --example first_tool --features manifest # grant one Rust tool
cargo run --example durable_pipeline               # simulate a crash and a workflow change
```

<details>
<summary>Why does the runtime report a missing capability?</summary>

Start a skill by capability name. A typo produces this diagnostic.

```text
Error: no skill provides capability 'demo.greeet' — this plane provides:
demo.greet. `run` takes a capability, not a skill name; a skill declares its own
with `SkillDescriptor::new(..).provides(..)`
```

</details>

## Run a local model with Ollama

With Ollama running, try a keyless chat request.

```sh
ollama pull qwen3:8b
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/ollama.yaml
CHAT_COMPLETIONS_BASE_URL=http://localhost:11434 \
  agentplane run ollama.yaml --input '{"ticket":"printer offline"}'
```

The example uses `reasoning_effort: "none"` to keep the output budget available for the answer. [Configure Responses, images and gateway authentication](https://hupe1980.github.io/agentplane/docs/cookbook/#run-a-hugging-face-model-locally)

## Connect an MCP tool

An MCP (Model Context Protocol) grant names a tool such as `tool://tickets/read`. Bind the server name to a command or URL at startup. The example uses a local Python 3 server.

```sh
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/tool-calling.yaml
curl -fsSLO https://raw.githubusercontent.com/hupe1980/agentplane/main/examples/mcp-server.py
agentplane mcp check tool-calling.yaml --mcp 'tickets=python3 mcp-server.py'
agentplane run tool-calling.yaml \
  --input '{"ticket": "T-1"}' --mcp 'tickets=python3 mcp-server.py'
```

`mcp check` compares the server's listing with the grants and calls no tool. The example pins `reviewed_authority: read`, so `run` refuses to start unless exactly one `tickets/read` tool declares that level. The manifest controls permission and approval. To pass a credential to the child process, name it explicitly with `--mcp-env tickets=TICKETS_API_KEY`. [MCP discovery](https://hupe1980.github.io/agentplane/docs/cookbook/#discover-is-a-diff-not-a-source)

For HTTP, use `--mcp tickets=https://tickets.internal/mcp` and supply the bearer in `AGENTPLANE_MCP_TOKEN_TICKETS`. To host an agent for other frameworks, `agentplane serve` exposes an authenticated A2A endpoint and optional MCP and operator listeners. [Framework quickstarts](https://hupe1980.github.io/agentplane/docs/interop/)

The [ticket walkthrough](https://hupe1980.github.io/agentplane/docs/getting-started/#zero-to-governed) runs through the OpenAI Agents SDK or LangGraph. It shows a successful creation, a priority blocked by Cedar policy and a queue rejected by the manifest.

## Protect a backend operation

Use `tools::parse_arguments` on raw JSON, then check every record the backend resolves with `tools::gateway::HandOff`. A changed revision stops the model loop. Route and grant `report_to_operator` to queue a message for an operator. [Tool checks and operator inbox](https://hupe1980.github.io/agentplane/docs/security/#governing-a-tool-call)

For manifest-governed runs, configure `signing_by_agent` with a key per agent and one for the plane, and verify the journal against the expected manifest digest and key ID. [Journal verification](https://hupe1980.github.io/agentplane/docs/journal/#verify-one-agents-journal) · [Report a vulnerability](https://github.com/hupe1980/agentplane/blob/main/SECURITY.md)

## Documentation

| Task | Guides |
|---|---|
| Build an agent | [Getting started](https://hupe1980.github.io/agentplane/docs/getting-started/) · [First agent](https://hupe1980.github.io/agentplane/docs/first-agent/) · [Chat](https://hupe1980.github.io/agentplane/docs/chat/) · [Web chat with AG-UI](https://hupe1980.github.io/agentplane/docs/web-chat/) · [Event triggers](https://hupe1980.github.io/agentplane/docs/events/) · [Manifest reference](https://hupe1980.github.io/agentplane/docs/manifest/) · [Cookbook](https://hupe1980.github.io/agentplane/docs/cookbook/) |
| Design a workflow | [Concepts](https://hupe1980.github.io/agentplane/docs/concepts/) · [Architecture](https://hupe1980.github.io/agentplane/docs/architecture/) · [Effects and recovery](https://hupe1980.github.io/agentplane/docs/effects/) · [Plans, cases and time](https://hupe1980.github.io/agentplane/docs/plans-cases/) |
| Review authority and evidence | [Security and policy](https://hupe1980.github.io/agentplane/docs/security/) · [Journal](https://hupe1980.github.io/agentplane/docs/journal/) · [Record format](https://hupe1980.github.io/agentplane/docs/format/) · [Erasure and keys](https://hupe1980.github.io/agentplane/docs/erasure/) · [Regulation](https://hupe1980.github.io/agentplane/docs/regulation/) |
| Deploy and operate | [Publish and pin](https://hupe1980.github.io/agentplane/docs/registry/) · [Operations](https://hupe1980.github.io/agentplane/docs/operations/) · [Operator OpenAPI](https://hupe1980.github.io/agentplane/openapi.json) · [Upgrade procedure](https://hupe1980.github.io/agentplane/docs/upgrading/) |
| Verify behavior | [Test an agent](https://hupe1980.github.io/agentplane/docs/testing/) · [Project assurance](https://hupe1980.github.io/agentplane/docs/assurance/) · [Run the checks](CONTRIBUTING.md) |

Use `agentplane policy check` before rolling out a policy bundle to see which recorded calls it would refuse, including retries, compensations and group reversals.

An independent Python reader verifies the export format against 34 record vectors. The TLA+ models cover the effect protocol, effect groups, retry safety, sagas, fencing, authorization, delegation, equivocation, tenant quota, the rate window, the sink gate, key lifecycle, and message, timer and task delivery. [Formal specifications](https://github.com/hupe1980/agentplane/tree/main/tla)

## Status

Pre-alpha. Rust **1.94.1+**. The guides follow the current source tree. Check `agentplane --version` for the features in your binary. To use the CLI from a checkout, run `cargo install --path . --locked --features cli-full`. The Rust API, journal format and store schema can change between builds. Pin your build and keep its verifier with exported records. [Compatibility](https://hupe1980.github.io/agentplane/docs/status/) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

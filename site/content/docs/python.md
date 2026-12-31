+++
title = "Python bindings"
description = "Run a YAML agent in Python with pyagentplane. Save results, replay them offline and connect Ollama or a hosted model."
weight = 3

[extra]
search_title = "Run and replay AI agents in Python"
group = "Start here"
+++

`pyagentplane` embeds the Rust runtime in your Python process. Start with the deterministic summariser. It needs no service or model key.

## Run and replay

Use CPython 3.10+ and run the example from the repository root so it can load the sample manifest.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install pyagentplane
```

For a source build, install Rust and use `python -m pip install ./python` instead.

```python
from pathlib import Path
from pyagentplane import Agent

agent = Agent.from_file("examples/served-starter.yaml")
journal = Path("tickets.redb")
run = agent.run({"text": "printer on fire"}, store=journal)
assert run.status == "succeeded", run.reason
print(run.run_id, run.output)

replay = agent.replay(run.run_id, store=journal)
assert replay.verdict == "verified", replay.diagnostics
```

The example prints a run ID and `{'summary': 'fake'}`. Keep the run ID, manifest and journal. You can reopen them in a fresh process. Strict replay compares the recorded effects, ending and returned JSON with the supplied declaration without contacting the provider. A changed declaration can yield `diverged` or `cannot_replay`. Check `recorded_digest`, `candidate_digest` and `diagnostics` for the difference. A verified suspension reproduces the recorded wait. Future steps still require their own execution.

## Install a release wheel

Open the version’s **Download files** page on PyPI to check its platform wheels and SHA-256 digests. With `VERSION` set to the published version you want, pip can require a compatible wheel.

```sh
python -m pip install --only-binary=:all: "pyagentplane==${VERSION:?Set VERSION to a published binding version}"
```

Release wheels target standard CPython 3.10+ on Linux and macOS, for x86-64 and ARM64. [pyagentplane on PyPI](https://pypi.org/project/pyagentplane/)

## From an application

- Load text with `Agent.from_yaml(text)`. Both constructors validate one declaration and expose its `name`, canonical `digest` and `capabilities`. Pass `capability="…"` when a declaration offers several.
- Pass JSON values as Python strings, numbers, booleans, lists, dictionaries with string keys, or `None`. The UTF-8 manifest and encoded JSON each have a 1 MiB limit. Arrays and objects can nest 64 levels deep. The runtime checks the declared input schema before opening a journal. Python input carries untrusted provenance and internal sensitivity. The returned `output_label` carries provenance, trust and sensitivity alongside `output`.
- Check `run.status` before using its output. A recorded failure or suspension has a run ID and a `reason`. Invalid declarations raise `ManifestError`, invalid input raises `InputError`, and an unavailable journal raises `StoreError`.
- Omit `store` for a disposable in-memory run. Use separate files for simultaneous durable calls or serialize access to a shared redb file.
- In an async application, use `await agent.arun(...)` and `await agent.areplay(...)`. The event loop remains available. Cancelling an await can leave an already-started run executing. To retain its run ID after a timeout, keep the task and wait on `asyncio.shield(task)`.

## Does Ollama need an API key?

No. Set `CHAT_COMPLETIONS_BASE_URL=http://localhost:11434` for chat or
`OPENAI_BASE_URL=http://localhost:11434` for Responses. Pass
`allow_live_providers=True` to `agent.run()` or `agent.arun()` for any
provider except `fake`, including local servers.
[Choose a model and reasoning effort](@/docs/cookbook.md#run-a-hugging-face-model-locally).

## Remote tools

Use the hosted framework interface for remote tools and shared, concurrent operation. [Framework quickstarts](@/docs/interop.md)

# pyagentplane

`pyagentplane` runs a YAML agent in your Python process using the Rust runtime. A persistent journal lets you verify recorded calls, the final status and returned JSON offline.

## Run and replay offline

Install in a virtual environment with CPython 3.10 or later.

```sh
python -m pip install pyagentplane
```

To build from source, install Rust and run `python -m pip install ./python` from the repository root.

```python
from pyagentplane import Agent

agent = Agent.from_yaml("""
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: {name: summariser, version: "1.0.0"}
spec:
  execution: {kind: completion}
  identity: {role: Summarise a support ticket}
  model: {provider: fake, model: starter}
  output:
    schema: {type: object, additionalProperties: false, required: [summary], properties: {summary: {type: string}}}
  budgets: {max_tokens: 10000}
  security: {max_sensitivity_egress: internal}
""")
run = agent.run({"text": "printer on fire"}, store="tickets.redb")
assert run.status == "succeeded", run.reason
print(run.run_id, run.output)

check = agent.replay(run.run_id, store="tickets.redb")
assert check.verdict == "verified", check.diagnostics
```

The example prints a run ID and `{'summary': 'fake'}`. Keep the manifest, run ID and `tickets.redb` together. Omitting `store` creates a disposable in-memory run. Serialize access to a shared redb file. Async applications can use `await agent.arun(...)` and `await agent.areplay(...)`. [Python guide](https://hupe1980.github.io/agentplane/docs/python/)

## Local models

Start Ollama, run `ollama pull qwen3:8b` and execute the example from the repository root. Even local models require `allow_live_providers=True`.

```python
import os
from pyagentplane import Agent

os.environ["CHAT_COMPLETIONS_BASE_URL"] = "http://localhost:11434"
agent = Agent.from_file("examples/ollama.yaml")
run = agent.run({"ticket": "printer offline"}, allow_live_providers=True)
assert run.status == "succeeded", run.reason
print(run.output["text"])
```

[Images and gateway credentials](https://hupe1980.github.io/agentplane/docs/cookbook/#run-a-hugging-face-model-locally)

## Remote tools

For shared access to remote tools, [serve the agent](https://hupe1980.github.io/agentplane/docs/interop/) and connect a framework client. A failed operation may have reached the backend. Check the [recorded disposition](https://hupe1980.github.io/agentplane/docs/effects/) before retrying.

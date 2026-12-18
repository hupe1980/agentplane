# pyagentplane

Run durable AI agents in Python. Strict replay checks recorded calls, run status and returned JSON without contacting the model.

Install on CPython 3.10+ in a virtual environment.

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

The example runs offline. Omit `store` for an in-memory run, or use `await agent.arun(...)` in an async application. [Python guide](https://hupe1980.github.io/agentplane/docs/python/)

## Local models

With Ollama running and `qwen3:8b` installed, run the repository example from Python.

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

## Tool failures

The Rust runtime marks unsuccessful tool calls explicitly. A failed operation may have reached the backend. Check the recorded disposition before retrying. The [tool gateway guide](https://hupe1980.github.io/agentplane/docs/security/#governing-a-tool-call) describes backend checks and the Rust operator inbox.

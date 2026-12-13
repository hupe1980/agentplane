# pyagentplane

Run an agent manifest and verify its recorded effects, ending and returned JSON from Python. The package embeds the Rust runtime and ships type information for editors and type checkers.

From the repository root, install the bindings in a CPython 3.10+ virtual environment with Rust installed.

```sh
python -m pip install ./python
```

If you already have a compatible wheel, install it with `python -m pip install ./pyagentplane-*.whl`.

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

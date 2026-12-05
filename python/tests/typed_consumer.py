"""mypy --strict on an installed package, including negative typing controls."""

from pathlib import Path

from pyagentplane import Agent, ReplayResult, RunResult


async def review(manifest: Path, store: Path) -> tuple[RunResult, ReplayResult]:
    agent = Agent.from_file(manifest)
    ticket = {"text": "printer offline"}
    run: RunResult = await agent.arun(ticket, store=store)
    replay: ReplayResult = await agent.areplay(run.run_id, store=store)
    # --strict fails with unused-ignore if either call degenerates to Any.
    await agent.areplay(42, store=store)  # type: ignore[arg-type]
    agent.run({}, unsupported_option=True)  # type: ignore[call-arg]
    agent.run(object())  # type: ignore[arg-type]
    return run, replay

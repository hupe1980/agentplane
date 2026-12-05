"""Walk a governed ticket through the OpenAI Agents SDK, without a model key."""
import argparse
import asyncio
import os

from agents import Agent, Runner
from agents.mcp import MCPServerStreamableHttp

CASES = {"allowed": ("support", "p3"), "policy": ("support", "p0"), "sink": ("payroll", "p3")}


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", choices=CASES)
    selected = parser.parse_args().case
    url = os.environ.get("AGENTPLANE_MCP_URL", "http://localhost:8081/mcp")
    headers = {"Authorization": f"Bearer {os.environ['AGENTPLANE_TOKEN']}"}
    outcomes = []
    async with MCPServerStreamableHttp(params={"url": url, "headers": headers}, name="desk") as plane:
        for case in [selected] if selected else CASES:
            queue, priority = CASES[case]
            args = {"queue": queue, "priority": priority, "summary": "Printer on floor 3"}
            result = await plane.call_tool("tickets.open", args)
            assert bool(result.is_error) == (case != "allowed"), result.content
            if case == "allowed":
                ticket_id = result.structured_content["id"]
                assert ticket_id.startswith("T-") and ticket_id[2:].isdigit(), ticket_id
                outcomes.append(ticket_id)
            else:
                outcomes.append(f"{case}: refused")
    print("\n".join(outcomes))
    if not selected and (model := os.environ.get("QUICKSTART_MODEL")):
        reporter = Agent(name="reporter", instructions="Summarise the ticket outcomes.", model=model)
        print((await Runner.run(reporter, "\n".join(outcomes))).final_output)


asyncio.run(main())

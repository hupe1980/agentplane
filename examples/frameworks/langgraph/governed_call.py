"""Walk a governed ticket with LangGraph's MCP tools, without a model key."""
import argparse
import asyncio
import os

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent

CASES = {"allowed": ("support", "p3"), "policy": ("support", "p0"), "sink": ("payroll", "p3")}


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", choices=CASES)
    selected = parser.parse_args().case
    url = os.environ.get("AGENTPLANE_MCP_URL", "http://localhost:8081/mcp")
    headers = {"Authorization": f"Bearer {os.environ['AGENTPLANE_TOKEN']}"}
    plane = {"transport": "streamable_http", "url": url, "headers": headers}
    tools = await MultiServerMCPClient({"desk": plane}).get_tools()
    create = next(t for t in tools if t.name == "tickets.open")
    outcomes = []
    for case in [selected] if selected else CASES:
        queue, priority = CASES[case]
        args = {"queue": queue, "priority": priority, "summary": "Printer on floor 3"}
        result = await create.ainvoke({"type": "tool_call", "name": create.name, "id": case, "args": args})
        assert result.status == ("success" if case == "allowed" else "error"), result.content
        if case == "allowed":
            ticket_id = result.artifact["structured_content"]["id"]
            assert ticket_id.startswith("T-") and ticket_id[2:].isdigit(), ticket_id
            outcomes.append(ticket_id)
        else:
            outcomes.append(f"{case}: refused")
    print("\n".join(outcomes))
    if not selected and (model := os.environ.get("QUICKSTART_MODEL")):
        reporter = create_react_agent(model, [])
        print((await reporter.ainvoke({"messages": [("user", "\n".join(outcomes))]}))["messages"][-1].content)


asyncio.run(main())

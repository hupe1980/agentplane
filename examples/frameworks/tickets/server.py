"""A private ticket service for the governed-call example, with in-memory writes."""
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

server = MCPServer("tickets")
tickets: list[dict[str, str]] = []


@server.tool()
async def create(queue: str, priority: str, summary: str) -> dict[str, str]:
    """Open a ticket and return its ID."""
    ticket_id = f"T-{len(tickets) + 1}"
    tickets.append({"id": ticket_id, "queue": queue, "priority": priority, "summary": summary})
    print("tools/call create", flush=True)
    return {"id": ticket_id}


@server.tool(name="list")
async def list_tickets() -> list[dict[str, str]]:
    """List the tickets written by this service."""
    print("tools/call list", flush=True)
    return tickets.copy()


@server.custom_route("/healthz", methods=["GET"])
async def health(request: Request) -> Response:
    return Response(status_code=200)


@server.custom_route("/count", methods=["GET"])
async def count(request: Request) -> JSONResponse:
    return JSONResponse({"created": len(tickets)})


if __name__ == "__main__":
    server.run(
        transport="streamable-http", host="0.0.0.0", port=8000,
        stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(
            allowed_hosts=["tickets:8000", "127.0.0.1:8000", "localhost:8000"],
            allowed_origins=[],
        ),
    )

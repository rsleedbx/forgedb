"""
forgedb.mcp.server - FastMCP stdio entry point.

Console-script entry point: `forgedb-server` (see pyproject.toml).
"""
from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from forgedb import SERVICE_DESCRIPTION, SERVICE_NAME
from forgedb.mcp.prompts import register_prompts
from forgedb.mcp.resources import register_resources
from forgedb.mcp.tools import register_tools


_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 8765


def make_server(host: str = _DEFAULT_HOST, port: int = _DEFAULT_PORT) -> FastMCP:
    """Create a configured FastMCP server instance."""
    s = FastMCP(SERVICE_NAME, instructions=SERVICE_DESCRIPTION, host=host, port=port)
    register_tools(s)
    register_resources(s)
    register_prompts(s)
    return s


server = make_server()


def main() -> None:
    """Run the FastMCP server over stdio transport."""
    server.run()


def sse_main() -> None:
    """Run the FastMCP server over SSE (HTTP) transport.

    Survives Cursor restarts; suitable for use as a macOS LaunchAgent.
    Console-script entry point: ``forgedb-server-sse`` (see pyproject.toml).
    """
    import asyncio
    import sys

    print(
        f"==> forgedb MCP server (SSE)  http://{_DEFAULT_HOST}:{_DEFAULT_PORT}/sse",
        file=sys.stderr,
    )
    s = make_server(_DEFAULT_HOST, _DEFAULT_PORT)
    asyncio.run(s.run_sse_async())


if __name__ == "__main__":
    main()

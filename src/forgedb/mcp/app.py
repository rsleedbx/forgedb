"""
forgedb.mcp.app - HTTP/SSE FastMCP server for Databricks Apps deployment.

Local test:

    uvicorn forgedb.mcp.app:app --host 0.0.0.0 --port 8000

MCP endpoint: /mcp (SSE transport, mounted as Starlette sub-app)
Health check: GET /health
"""
from __future__ import annotations

from fastapi import FastAPI
from mcp.server.fastmcp import FastMCP

from forgedb import SERVICE_DESCRIPTION, SERVICE_NAME
from forgedb.mcp.prompts import register_prompts
from forgedb.mcp.resources import register_resources
from forgedb.mcp.tools import register_tools


_mcp = FastMCP(SERVICE_NAME, instructions=SERVICE_DESCRIPTION)
register_tools(_mcp)
register_resources(_mcp)
register_prompts(_mcp)

app = FastAPI(title=SERVICE_NAME, description=SERVICE_DESCRIPTION)


@app.get("/health")
async def health() -> dict:
    return {"service": SERVICE_NAME, "status": "ok"}


app.mount("/mcp", _mcp.sse_app())

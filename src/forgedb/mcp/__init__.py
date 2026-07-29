"""
forgedb.mcp - FastMCP server packaging.

Submodules:
    server.py    - stdio entry point (`forgedb-server` console script)
    app.py       - HTTP/SSE entry point for Databricks Apps (uvicorn)
    tools.py     - data-driven tool registry built from forgedb.matrix
    resources.py - read-only context resources (connections, history, platform)
    prompts.py   - guided multi-step prompts
"""
from __future__ import annotations

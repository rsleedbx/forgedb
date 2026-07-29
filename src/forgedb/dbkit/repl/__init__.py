"""
forgedb.dbkit.repl — multi-engine replication status reporting.

Dispatch model mirrors ``forgedb.dbkit.audit``:

    SUPPORTED_TYPES: frozenset[str]   — declared in each engine module
    run_repl(conn, *, secret, **opts) -> dict[str, list[dict]]

The dispatcher builds a DBAPIPool from ``dbkit._pools`` (shared with audit)
and calls the engine module's ``run_repl``.

Adding a new engine
-------------------
Create ``forgedb/dbkit/repl/<engine>.py`` with ``SUPPORTED_TYPES`` and
``run_repl``, then add entries to ``_ENGINE_MODULES`` and ``_POOL_BUILDERS``.

Public API
----------
    run_repl_from_secret(secret, **opts)  — main entry point from CLI / scripts
    SUPPORTED_ENGINES                     — frozenset of all known db_type values
"""
from __future__ import annotations

import importlib
from typing import Any

from forgedb.dbkit._pools import mssql_pool, pg_pool

# ── engine registry ───────────────────────────────────────────────────────────

_ENGINE_MODULES: dict[str, str] = {
    "postgresql": "forgedb.dbkit.repl.pg",
    "postgres":   "forgedb.dbkit.repl.pg",
    "sqlserver":  "forgedb.dbkit.repl.mssql",
    "mssql":      "forgedb.dbkit.repl.mssql",
    # future:
    # "mysql":   "forgedb.dbkit.repl.mysql",
    # "oracle":  "forgedb.dbkit.repl.oracle",
}

SUPPORTED_ENGINES: frozenset[str] = frozenset(_ENGINE_MODULES)

_POOL_BUILDERS: dict[str, Any] = {
    "postgresql": pg_pool,
    "postgres":   pg_pool,
    "sqlserver":  mssql_pool,
    "mssql":      mssql_pool,
}


# ── dispatcher ────────────────────────────────────────────────────────────────

def run_repl_from_secret(
    secret: dict,
    **opts: Any,
) -> dict[str, list[dict]]:
    """Connect as DBA and run replication status checks for the engine in *secret*.

    Args:
        secret: forgedb conn_blob with DBA credentials (passwords populated).
        **opts: Passed through to the engine module's ``run_repl``.

    Returns:
        ``dict[check_name, rows]`` — the full result set.

    Raises:
        ValueError: db_type not supported or credentials missing.
    """
    db_type = secret.get("db_type", "").casefold()
    if not db_type:
        db_type = secret.get("connection_type", "").casefold()

    module_path = _ENGINE_MODULES.get(db_type)
    if not module_path:
        supported = ", ".join(sorted(SUPPORTED_ENGINES))
        raise ValueError(
            f"No repl module for db_type={db_type!r}. "
            f"Supported: {supported}"
        )

    pool = _POOL_BUILDERS[db_type](secret)
    host = secret.get("host_fqdn") or secret.get("host", "")
    dba_user = (secret.get("dba") or {}).get("user") or secret.get("user", "")
    print(f"==> Connecting as DBA '{dba_user}' to {host} ({db_type}) ...")

    try:
        engine_mod = importlib.import_module(module_path)
        with pool.connection() as conn:
            if hasattr(conn, "autocommit"):
                conn.autocommit = True  # type: ignore[union-attr]
            return engine_mod.run_repl(conn, secret=secret, **opts)
    finally:
        pool.dispose()

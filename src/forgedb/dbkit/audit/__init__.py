"""
forgedb.dbkit.audit — multi-engine database security audit.

Dispatch model
--------------
Each engine module (pg.py, mssql.py, …) declares:

    SUPPORTED_TYPES: frozenset[str]   — lowercase db_type values it handles
    run_audit(conn, *, secret, **opts) -> dict[str, list[dict]]

The dispatcher here:
  1. Resolves db_type from the secret blob.
  2. Selects the engine module.
  3. Builds a ``DBAPIPool`` (pool_size=1) from ``dbkit._pools`` — shared with repl.
  4. Checks out one connection, calls ``engine.run_audit``, disposes the pool.

Adding a new engine
-------------------
Create ``forgedb/dbkit/audit/<engine>.py`` with ``SUPPORTED_TYPES`` and
``run_audit``, then add entries to ``_ENGINE_MODULES`` and ``_POOL_BUILDERS``.

Public API
----------
    run_audit_from_secret(secret, **opts)  — main entry point from CLI / scripts
    SUPPORTED_ENGINES                      — frozenset of all known db_type values
"""
from __future__ import annotations

import importlib
from typing import Any

from forgedb.dbkit._pools import mssql_pool, mysql_pool, oracle_pool, pg_pool

# ── engine registry ───────────────────────────────────────────────────────────

_ENGINE_MODULES: dict[str, str] = {
    "postgresql": "forgedb.dbkit.audit.pg",
    "postgres":   "forgedb.dbkit.audit.pg",
    "sqlserver":  "forgedb.dbkit.audit.mssql",
    "mssql":      "forgedb.dbkit.audit.mssql",
    "mysql":      "forgedb.dbkit.audit.mysql",
    "mariadb":    "forgedb.dbkit.audit.mysql",
    "oracle":     "forgedb.dbkit.audit.oracle",
}

SUPPORTED_ENGINES: frozenset[str] = frozenset(_ENGINE_MODULES)

_POOL_BUILDERS: dict[str, Any] = {
    "postgresql": pg_pool,
    "postgres":   pg_pool,
    "sqlserver":  mssql_pool,
    "mssql":      mssql_pool,
    "mysql":      mysql_pool,
    "mariadb":    mysql_pool,
    "oracle":     oracle_pool,
}


# ── dispatcher ────────────────────────────────────────────────────────────────

def run_audit_from_secret(
    secret: dict,
    *,
    idle_threshold_hours: int = 1,
    long_query_threshold_secs: int = 60,
    trusted_cidrs: list[str] | None = None,
) -> dict[str, list[dict]]:
    """Connect as DBA and run the full security audit for the engine in *secret*.

    Args:
        secret: forgedb conn_blob with DBA credentials (passwords populated).
        idle_threshold_hours: Flag idle connections older than N hours.
        long_query_threshold_secs: Flag active queries longer than N seconds.
        trusted_cidrs: IP prefixes to exclude from the external-IP check.

    Returns:
        ``dict[check_name, rows]`` — the full audit result set.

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
            f"No audit module for db_type={db_type!r}. "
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
            return engine_mod.run_audit(
                conn,
                secret=secret,
                idle_threshold_hours=idle_threshold_hours,
                long_query_threshold_secs=long_query_threshold_secs,
                trusted_cidrs=trusted_cidrs,
            )
    finally:
        pool.dispose()

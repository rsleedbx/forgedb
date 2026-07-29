"""
forgedb.clouds.reconfigure — re-run configure() against an existing cloud instance.

reconfigure_server() reads the stored conn blob, reconstructs the configure() call
from its fields, and re-invokes profile.configure().  Because configure() is fully
idempotent (IF NOT EXISTS guards + shared-helper post-create verification), this is
safe to re-run at any time and serves as the canonical "create missing objects" path.

No new cloud API calls are made — this only connects to the database engine itself.
"""
from __future__ import annotations

from typing import Any


# ── replication_mode (blob) → mode kwarg (SQL Server configure) ──────────────
_SQLSERVER_MODE: dict[str, str] = {
    "ct":    "CT",
    "cdc":   "CDC",
    "both":  "BOTH",
}


def _extra_kwargs(blob: dict) -> dict[str, Any]:
    """Build the engine-specific keyword arguments to pass to configure().

    Reads the fields already stored in the conn blob so that the reconfigure
    call is equivalent to the original create call.
    """
    db_type  = blob.get("db_type", "")
    provider = (blob.get("cloud") or {}).get("provider", "")
    kwargs: dict[str, Any] = {}

    if db_type == "sqlserver":
        raw_mode = blob.get("replication_mode", "ct")
        kwargs["mode"] = _SQLSERVER_MODE.get(raw_mode.lower(), "CT")
        # platform drives CDC stored-proc selection (sp_cdc vs rds_cdc vs gcloudsql_cdc)
        kwargs["platform"] = provider if provider in ("gcp", "aws") else "azure"
        if "trust" in blob:
            kwargs["trust"] = blob["trust"]

    elif db_type == "postgresql":
        if "sslmode" in blob:
            kwargs["sslmode"] = blob["sslmode"]

    elif db_type == "oracle":
        # platform: "rds" for AWS RDS, "local" for everything else
        kwargs["platform"] = "rds" if provider == "aws" else "local"
        cdb = (blob.get("dba") or {}).get("cdb", "")
        if cdb:
            kwargs["cdb_service"] = cdb

    # Pass engine-specific extras already present in the blob (gcp_instance, etc.)
    for key in ("gcp_instance", "informix_server", "auth_db"):
        if key in blob:
            kwargs[key] = blob[key]

    return kwargs


def reconfigure_server(
    server_name: str,
    cfg: Any,
    *,
    scope: str = "forgedb",
) -> dict:
    """Re-run configure() against an existing instance using stored credentials.

    Reads the conn blob for ``server_name``, extracts all configure() arguments,
    and calls profile.configure() — the same function invoked during initial create.

    Because configure() uses shared existence-check helpers (e.g. _login_exists,
    _user_exists) both before acting and to verify after acting, every reconfigure
    run exercises the recovery and rotation verification paths.

    Returns the updated conn blob.
    """
    from forgedb import engines as _engines
    from forgedb.core import local_secrets as lsec

    blob = lsec.read(scope, server_name)
    if not isinstance(blob, dict):
        raise SystemExit(
            f"[reconfigure] no conn blob found for '{server_name}' "
            f"in scope '{scope}'"
        )

    db_type     = blob.get("db_type", "")
    profile     = _engines.get_profile(db_type)
    cloud       = blob.get("cloud") or {}
    dba         = blob.get("dba") or {}
    host        = blob.get("host_fqdn", "")
    port        = int(blob.get("port", profile.default_port))
    admin_user  = dba.get("user", "") or profile.default_admin
    admin_pw    = dba.get("password", "")
    catalog     = blob.get("catalog", "")
    access_type = blob.get("access_type", "public")
    provider    = cloud.get("provider", "")
    location    = cloud.get("location", "")

    if not admin_pw:
        raise SystemExit(
            f"[reconfigure] no DBA password in blob for '{server_name}' — "
            f"run 'forgedb recover' first to reset the admin password"
        )

    extra_kwargs = _extra_kwargs(blob)

    print(
        f"==> [reconfigure] {db_type}  server={server_name!r}  "
        f"catalog={catalog!r}  host={host}"
    )

    updated_blob = profile.configure(
        scope, host, port, admin_user, admin_pw, catalog,
        server_name, access_type, provider, location,
        **extra_kwargs,
    )
    if isinstance(updated_blob, dict):
        lsec.write(scope, server_name, updated_blob)
    return lsec.read(scope, server_name) or blob

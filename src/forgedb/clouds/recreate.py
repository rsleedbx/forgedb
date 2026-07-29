"""
forgedb.clouds.recreate — re-provision a lost cloud resource with original credentials.

recreate_server() reads the stored conn blob (which must still exist), preserves the
original admin and LFC user passwords via materialize_dba_password /
materialize_lfc_passwords, then calls the matching provider.setup() with the original
epoch_pin so that the cloud resource is rebuilt under the same server name.

Because setup() calls profile.configure() internally, the configure / introspect /
post-create verification paths are all exercised.

The server_name encodes the epoch (last segment after the final "-"), so the cloud
resource is recreated with the exact same name as the original.
"""
from __future__ import annotations

import importlib
from typing import Any


# ── blob → MATRIX cloud key ───────────────────────────────────────────────────

def _blob_to_cloud_key(blob: dict) -> str:
    """Map blob (cloud.provider + service) to the MATRIX cloud column value."""
    provider = (blob.get("cloud") or {}).get("provider", "")
    service  = blob.get("service", "")

    if provider == "gcp":
        return "gcp"
    if provider == "aws":
        # Aurora uses a distinct service_short written into the blob
        if service in ("mysql-aurora", "pg-aurora"):
            return "aurora_aws"
        return "aws"
    if provider == "azure":
        if service == "mssql-mi":
            return "azure_sql_mi"
        if service == "mssql":
            return "azure_sql"
        if blob.get("access_type") == "vm":
            return "azure_vm"
        return "azure"   # Flexible Server (mysql / postgres)
    if provider == "local":
        return "podman"
    raise ValueError(
        f"[recreate] cannot determine cloud key from provider={provider!r} "
        f"service={service!r}"
    )


def _normalize_engine(db_type: str) -> str:
    """Map blob db_type values to MATRIX engine keys (e.g. 'postgresql' → 'postgres')."""
    from forgedb.engines import _ALIASES
    return _ALIASES.get(db_type, db_type)


def _provider_module(blob: dict) -> Any:
    """Import and return the provider module for this blob."""
    from forgedb.matrix import MATRIX

    db_type   = _normalize_engine(blob.get("db_type", ""))
    cloud_key = _blob_to_cloud_key(blob)

    for entry in MATRIX:
        if entry.engine == db_type and entry.cloud == cloud_key:
            return importlib.import_module(entry.provider_module)

    raise ValueError(
        f"[recreate] no MATRIX entry for engine={db_type!r} cloud={cloud_key!r}"
    )


# ── engine-specific setup() kwargs from blob ─────────────────────────────────

def _setup_engine_opts(blob: dict) -> dict[str, Any]:
    """Build the engine-specific **engine_opts to pass to provider.setup()."""
    db_type  = blob.get("db_type", "")
    opts: dict[str, Any] = {}

    if db_type == "sqlserver":
        # map replication_mode → CLI --mode value
        _MODE: dict[str, str] = {"ct": "CT", "cdc": "CDC", "both": "BOTH"}
        raw = blob.get("replication_mode", "ct")
        opts["mode"] = _MODE.get(raw.lower(), "CT")

    return opts


def recreate_server(
    server_name: str,
    cfg: Any,
    *,
    scope: str = "forgedb",
    epoch_pin: str = "",
) -> dict:
    """Re-provision a cloud database instance that no longer exists, preserving
    all original credentials.

    Steps
    -----
    1. Read the conn blob for ``server_name`` (must be present — the resource
       is gone but the local secrets must still exist).
    2. Call ``materialize_dba_password`` and ``materialize_lfc_passwords`` to
       ensure all passwords are saved to the store before setup() runs.  These
       are no-ops when the passwords are already saved (idempotent).
    3. Parse the epoch from ``server_name`` (last dash-separated segment) unless
       ``epoch_pin`` is supplied explicitly.
    4. Look up the provider module from the MATRIX via blob fields.
    5. Call ``provider.setup(profile, cfg, epoch_pin=epoch, **engine_opts)``.
       The provider uses ``materialize_dba_password`` at initial provision, so
       the stored password from step 2 is automatically reused.

    Returns the updated conn blob after setup() completes.
    """
    from forgedb import engines as _engines
    from forgedb.core import local_secrets as lsec

    blob = lsec.read(scope, server_name)
    if not isinstance(blob, dict):
        raise SystemExit(
            f"[recreate] no conn blob found for '{server_name}' in scope '{scope}' — "
            f"cannot recreate without stored credentials"
        )

    db_type    = blob.get("db_type", "")
    profile    = _engines.get_profile(db_type)
    dba        = blob.get("dba") or {}
    admin_user = dba.get("user", "") or profile.default_admin

    # ── step 2: persist all credentials before setup() runs ──────────────────
    lsec.materialize_dba_password(scope, server_name, admin_user)
    lsec.materialize_lfc_passwords(scope, server_name)

    # ── step 3: parse epoch ──────────────────────────────────────────────────
    if not epoch_pin:
        # server names follow the convention <prefix>-<service>-<epoch>
        epoch_pin = server_name.rsplit("-", 1)[-1]

    # ── step 4: resolve provider ──────────────────────────────────────────────
    provider = _provider_module(blob)

    # ── step 5: run setup ────────────────────────────────────────────────────
    engine_opts = _setup_engine_opts(blob)
    print(
        f"==> [recreate] {db_type}  server={server_name!r}  "
        f"epoch={epoch_pin}  provider={provider.__name__.rsplit('.', 1)[-1]}"
    )
    result = provider.setup(profile, cfg, epoch_pin=epoch_pin, **engine_opts)

    # Return the final blob from the store (setup writes it via lsec.write)
    updated = lsec.read(scope, server_name)
    return updated if isinstance(updated, dict) else (result or blob)

"""
forgedb recover — reconstruct a lost conn blob from an existing cloud resource.

The flow:
  1. Query the cloud API for the named instance (host, version, region, labels).
  2. Map the cloud engine version string to a forgedb engine name.
  3. Generate a fresh admin password and reset it via the cloud API.
  4. Build a skeleton blob with all discoverable fields; LFC user passwords
     are left as empty strings — run `forgedb credentials rotate SERVER` next
     to create/update those users and fill in their passwords.
  5. Save the blob to local secrets under the same scope used during provision.

Supported clouds: gcp (aws / azure planned).
"""
from __future__ import annotations

from typing import Any


# ── GCP version string → engine name ─────────────────────────────────────────

def _gcp_version_to_engine(database_version: str) -> str:
    """Map Cloud SQL databaseVersion to a forgedb engine name."""
    v = database_version.upper()
    if v.startswith("MYSQL"):
        return "mysql"
    if v.startswith("POSTGRES"):
        return "postgres"
    if v.startswith("SQLSERVER"):
        return "sqlserver"
    raise ValueError(
        f"Cannot map Cloud SQL databaseVersion '{database_version}' to a forgedb engine. "
        "Pass --engine explicitly."
    )


# ── Per-cloud recovery ────────────────────────────────────────────────────────

def recover_gcp(
    server_name: str,
    cfg: Any,
    *,
    scope: str = "forgedb",
    engine_override: str = "",
    catalog: str = "",
    dba_only: bool = False,
) -> dict:
    """Reconstruct a conn blob for an existing GCP Cloud SQL instance.

    Steps
    -----
    1. Fetch instance metadata (host, region, databaseVersion, labels).
    2. Reset the admin password via the GCP Users API.
    3. Build and save a skeleton blob; LFC user passwords are empty until
       `forgedb credentials rotate SERVER` is run.

    Returns the saved blob dict.
    """
    from forgedb import engines as _engines
    from forgedb.cloudkit import gcp_client
    from forgedb.cloudkit.tags import GCP_KEY_DATABASE
    from forgedb.clouds.gcp.sql import gcp_instance_get, gcp_public_ip
    from forgedb.core import local_secrets as lsec
    from forgedb.core.blob import make_lfc_conn_blob
    from forgedb.core.state import gen_password
    from forgedb.clouds.gcp.resolve import resolve_gcp_cfg
    from forgedb.providers.gcp import reset_admin_password

    project, _ = resolve_gcp_cfg(cfg)

    print(f"==> [recover/gcp] fetching instance '{server_name}' in project '{project}' ...")
    with gcp_client() as gcp:
        inst = gcp_instance_get(gcp, project, server_name)
        if inst is None:
            raise SystemExit(
                f"[recover/gcp] Cloud SQL instance '{server_name}' not found "
                f"in project '{project}'"
            )
        host = gcp_public_ip(gcp, project, server_name)

    labels  = (inst.get("settings") or {}).get("userLabels") or {}
    region  = inst.get("region", "")
    db_ver  = inst.get("databaseVersion", "")

    engine_name = engine_override or labels.get(GCP_KEY_DATABASE, "") or _gcp_version_to_engine(db_ver)
    profile     = _engines.get_profile(engine_name)
    port        = int((profile.gcp_cloud_sql or {}).get("port", profile.default_port))

    new_admin_pw = gen_password()
    print(f"==> [recover/gcp] resetting admin password for '{profile.default_admin}' ...")
    reset_admin_password(cfg, server_name, new_admin_pw,
                         admin_user=profile.default_admin, engine=engine_name)

    # GCP propagation delay: password set via Users API takes ~30 s to reach
    # the SQL Server engine. Poll can_connect until the new password is accepted
    # (up to 90 s) before attempting any T-SQL work.
    if engine_name == "sqlserver":
        import time
        from forgedb.engines.sqlserver.configure import can_connect as _ss_can_connect
        trust = bool((profile.gcp_cloud_sql or {}).get("can_connect_trust"))
        print(f"==> [recover/gcp] waiting for admin password to propagate "
              f"(GCP ~30 s delay) ...")
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                if _ss_can_connect(host, port, profile.default_admin, new_admin_pw,
                                   trust=trust):
                    print("==> [recover/gcp] admin connection verified")
                    break
            except Exception:
                pass
            remaining = int(deadline - time.monotonic())
            print(f"    still waiting ... ({remaining}s remaining)")
            time.sleep(10)
        else:
            raise RuntimeError(
                f"[recover/gcp] admin password did not propagate within 90 s. "
                "Try again or check GCP Cloud SQL instance health."
            )

    extras: dict[str, Any] = {"gcp_instance": server_name}
    recipe = profile.gcp_cloud_sql or {}
    if recipe.get("can_connect_trust"):
        extras["trust"] = True

    # LFC passwords start empty; rotate fills them in below (unless dba_only).
    lfc_pws = {k: "" for k in ("lfc_user", "lfc_user_public", "lfc_user_png")}

    blob = make_lfc_conn_blob(
        host_fqdn        = host,
        port             = profile.default_port,
        db_type          = engine_name,
        catalog          = catalog,
        schema           = catalog,
        replication_mode = profile.cdc_kind,
        access_type      = "public",
        cloud_provider   = "gcp",
        cloud_location   = region,
        admin_user       = profile.default_admin,
        admin_pw         = new_admin_pw,
        admin_catalog    = None,
        server_name      = server_name,
        lfc_pws          = lfc_pws,
        cloud_ctx        = {"project": project, "region": region},
        service          = profile.service_short,
        **extras,
    )

    lsec.write(scope, server_name, blob)
    print(
        f"==> [recover/gcp] skeleton blob saved  (scope={scope!r}  key={server_name!r})\n"
        f"    host={host}  engine={engine_name}  admin={profile.default_admin}"
    )

    # Open firewall for the current developer IP before attempting any TCP connection.
    from forgedb.clouds.gcp.network import refresh_laptop_firewall_gcp
    from forgedb.core.names import CONVENTION
    from forgedb.core.state import resolve_shared_prefix
    shared = CONVENTION.shared_names(resolve_shared_prefix(cfg))
    with gcp_client() as gcp:
        refresh_laptop_firewall_gcp(gcp, project, server_name, shared)

    # For SQL Server: derive the catalog name from the server name (deterministic,
    # no DB round-trip) and store it in the blob so the operator knows what catalog
    # to target when running `forgedb configure` afterwards.
    if engine_name == "sqlserver":
        from forgedb.engines.sqlserver.configure import _derive_catalog
        try:
            derived = _derive_catalog(server_name, profile.service_short)
            blob["catalog"] = derived
            print(f"==> [recover/gcp] catalog derived: {derived!r} (stored in blob)")
        except ValueError as e:
            print(f"    [warn] catalog derivation failed: {e}")

    if not dba_only:
        from forgedb.core.rotate import resolve_rotate_fns, rotate_server
        print("==> [recover/gcp] resetting LFC user passwords (existing logins only) ...")
        try:
            cloud_reset_fn, engine_rotate_fn, can_connect_fn = resolve_rotate_fns(
                blob, cfg, server_name, scope
            )
            blob = rotate_server(
                scope, server_name,
                cloud_reset_fn=cloud_reset_fn,
                engine_rotate_fn=engine_rotate_fn,
                can_connect_fn=can_connect_fn,
                lfc_only=True,
                force_known_admin=True,
                blob=blob,
            )
        except Exception as exc:
            print(
                f"    [warn] LFC password reset failed: {exc}\n"
                f"    Run manually: forgedb credentials rotate {server_name}"
            )

    return blob


# ── Dispatcher ────────────────────────────────────────────────────────────────

def recover_server(
    server_name: str,
    cloud: str,
    cfg: Any,
    *,
    scope: str = "forgedb",
    engine_override: str = "",
    catalog: str = "",
    dba_only: bool = False,
) -> dict:
    """Top-level entry point called by `forgedb recover`."""
    if cloud == "gcp":
        return recover_gcp(
            server_name, cfg,
            scope=scope,
            engine_override=engine_override,
            catalog=catalog,
            dba_only=dba_only,
        )
    raise SystemExit(f"[recover] cloud '{cloud}' is not yet supported (gcp only).")

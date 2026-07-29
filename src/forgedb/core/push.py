"""
Sync locally-saved conn blobs to cloud targets (Databricks today).

Change detection uses the local_secrets meta.json:
    saved_at  > pushed_to[target]   -> push needed
    no pushed_to entry              -> push needed

Public API:
    needs_push, push, push_all
    remove_from_databricks, remove_all_from_databricks

Today only `databricks` is implemented; aws/gcp Secret Manager stubs raise.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from forgedb.cloudkit import SECRETS_STORE as _STORE
from forgedb.core.state import resolve_databricks_scope


@dataclass(frozen=True)
class _ConnBlobMeta:
    db_type:  str
    host:     str
    port:     int
    access:   str
    provider: str
    location: str
    routing:  dict

    @classmethod
    def from_blob(cls, blob: dict) -> "_ConnBlobMeta":
        cloud = blob.get("cloud") or {}
        return cls(
            db_type  = blob.get("db_type", ""),
            host     = blob.get("host_fqdn", ""),
            port     = int(blob.get("port", 0)),
            access   = blob.get("access_type", "public"),
            provider = cloud.get("provider", "local"),
            location = cloud.get("location", "local"),
            routing  = blob.get("routing") or {},
        )


def _read_meta(scope: str, name: str) -> dict:
    meta_path = _STORE / scope / f"{name}.meta.json"
    if not meta_path.exists():
        return {}
    try:
        return json.loads(meta_path.read_text())
    except Exception:
        return {}


def needs_push(cfg: Any, scope: str, name: str, target: str = "databricks",
               databricks_scope: str = "") -> bool:
    """Return True when the local secret is newer than the last successful push.

    Raises FileNotFoundError when the secret does not exist in *scope* so the
    caller surfaces a clear error instead of silently skipping the push.
    """
    data_path = _STORE / scope / f"{name}.json"
    if not data_path.exists():
        raise FileNotFoundError(
            f"Local secret '{name}' not found in scope '{scope}'. "
            "Check the --scope option (default: forgedb)."
        )
    meta = _read_meta(scope, name)
    saved_at_str = meta.get("saved_at", "")
    # Use the same push_id key that lsec.push() records so the timestamps match.
    if target == "databricks":
        dbx_scope = databricks_scope or resolve_databricks_scope(cfg)
        push_id = f"databricks:{dbx_scope}"
    else:
        push_id = f"{target}:{scope}"
    pushed_at_str = meta.get("pushed_to", {}).get(push_id, "")
    if not pushed_at_str:
        return True
    try:
        return datetime.fromisoformat(saved_at_str) > datetime.fromisoformat(pushed_at_str)
    except (ValueError, TypeError):
        return True


def push(cfg: Any, scope: str, name: str, target: str = "databricks",
         connection_name: str = "", databricks_scope: str = "",
         force: bool = False) -> None:
    """Push one locally-saved conn blob to a cloud target if changed since last push.

    databricks_scope
        Override the Databricks secret scope destination.  When omitted the
        value from ``cfg.databricks.secret_scope`` is used.  Distinct from
        *scope* which is the local storage scope (``~/.forgedb2/secrets/<scope>/``).
    """
    if not force and not needs_push(cfg, scope, name, target, databricks_scope=databricks_scope):
        print(f"==> [push] '{name}' -> {target}: already in sync")
        return

    if target == "databricks":
        _push_databricks(cfg, scope, name, connection_name=connection_name,
                         databricks_scope=databricks_scope, force=force)
    elif target == "aws":
        _push_aws_secrets_manager(cfg, scope, name)
    elif target == "gcp":
        _push_gcp_secret_manager(cfg, scope, name)
    else:
        raise ValueError(f"Unknown push target '{target}'. Supported: databricks, aws, gcp")


def push_all(cfg: Any, scope: str, target: str = "databricks") -> list[str]:
    """Push every changed local secret in scope to target. Returns pushed names."""
    scope_dir = _STORE / scope
    if not scope_dir.exists():
        print(f"==> [push_all] no local secrets found in scope '{scope}'")
        return []

    pushed: list[str] = []
    for f in sorted(scope_dir.glob("*.json")):
        if f.name.endswith(".meta.json"):
            continue
        name = f.stem
        if needs_push(cfg, scope, name, target):
            push(cfg, scope, name, target)
            pushed.append(name)
        else:
            print(f"==> [push_all] '{name}' -> {target}: already in sync")
    return pushed


# ── Databricks push ────────────────────────────────────────────────────────────

_DB_TYPE_TO_UC = {
    "mysql": "MYSQL", "postgresql": "POSTGRESQL",
    "sqlserver": "SQLSERVER", "oracle": "ORACLE",
}


def _push_databricks(cfg: Any, scope: str, name: str,
                     connection_name: str = "",
                     databricks_scope: str = "",
                     force: bool = False) -> None:
    import json as _json
    from forgedb.cloudkit import dbx_client
    from forgedb.core import local_secrets as lsec

    raw = lsec.read(scope, name)
    conn_blob: dict = raw if isinstance(raw, dict) else {}
    if not conn_blob:
        raise FileNotFoundError(f"Local secret '{name}' not found in scope '{scope}'")

    dbx_scope = databricks_scope or resolve_databricks_scope(cfg)
    secret_comment = _json.dumps({"secrets": {"scope": dbx_scope, "key": f"{name}_json"}})

    with dbx_client(cfg.databricks.profile) as dbx:
        lsec.push(scope, name, dbx, dbx_scope)
        _ensure_uc_connections_from_blob(dbx, conn_blob, name,
                                         connection_name=connection_name,
                                         comment=secret_comment,
                                         force=force)

    print(f"==> [push] '{name}' -> databricks scope='{dbx_scope}': done")


def _ensure_uc_connections_from_blob(dbx: Any, conn_blob: dict, server_name: str,
                                     connection_name: str = "",
                                     comment: str = "",
                                     force: bool = False) -> None:
    """Create UC connection(s) from a conn blob.

    connection_name
        When supplied, always creates exactly ONE connection with that name,
        using the primary ``lfc_user`` credentials and the blob's host/port.
        Routing is ignored — the caller is explicitly naming the connection.

        When omitted, routing is honoured: routed blobs produce one connection
        per route (``{server_name}-public``, ``{server_name}-png``); non-routed
        blobs produce one auto-named connection
        ``{server_name}-{provider}-{db_type}-{access}``.

    comment
        Free-text stored on every UC connection created.  Conventionally a
        JSON pointer to the Databricks secret, e.g.
        ``{"secrets": {"scope": "lfcddemo", "key": "robert-lee-mysql-…"}}``.
    """
    from forgedb.core.blob import ensure_uc_connection

    meta = _ConnBlobMeta.from_blob(conn_blob)
    conn_type = _DB_TYPE_TO_UC.get(meta.db_type, meta.db_type.upper())
    trust_opt: dict | None = {"trustServerCertificate": "true"} if meta.db_type == "sqlserver" else None

    if connection_name:
        # Explicit name — one connection, primary user, ignore routing.
        users = conn_blob.get("users", {})
        lfc_user = conn_blob.get("user", "lfc_user")
        lfc_pw = conn_blob.get("password", "") or users.get(lfc_user, {}).get("password", "")
        ensure_uc_connection(
            dbx, None, connection_name,
            connection_type=conn_type, host=meta.host, port=meta.port,
            user=lfc_user, password=lfc_pw,
            extra_options=trust_opt, comment=comment, force=force,
        )
    elif meta.routing:
        # No name override — create one connection per route.
        user_map = conn_blob.get("users", {})
        for route_key, route in meta.routing.items():
            conn_name = f"{server_name}-{route_key}"
            route_host = route.get("host", meta.host)
            lfc_user = route.get("user", "lfc_user")
            lfc_pw = route.get("password", "") or user_map.get(lfc_user, {}).get("password", "")
            ensure_uc_connection(
                dbx, None, conn_name,
                connection_type=conn_type, host=route_host, port=meta.port,
                user=lfc_user, password=lfc_pw,
                extra_options=trust_opt, comment=comment, force=force,
            )
    else:
        users = conn_blob.get("users", {})
        lfc_user = conn_blob.get("user", "lfc_user")
        lfc_pw = conn_blob.get("password", "") or users.get(lfc_user, {}).get("password", "")
        conn_name = f"{server_name}-{meta.provider}-{meta.db_type}-{meta.access}"
        ensure_uc_connection(
            dbx, None, conn_name,
            connection_type=conn_type, host=meta.host, port=meta.port,
            user=lfc_user, password=lfc_pw,
            extra_options=trust_opt, comment=comment, force=force,
        )


def _uc_connection_names(conn_blob: dict, server_name: str) -> list[str]:
    meta = _ConnBlobMeta.from_blob(conn_blob)
    if meta.routing:
        return [f"{server_name}-{route_key}" for route_key in meta.routing]
    return [f"{server_name}-{meta.provider}-{meta.db_type}-{meta.access}"]


def remove_from_databricks(cfg: Any, scope: str, name: str) -> None:
    """Delete UC connections + Databricks secret created when this blob was pushed."""
    from forgedb.cloudkit import dbx_client
    from forgedb.core import local_secrets as lsec

    raw = lsec.read(scope, name)
    conn_blob: dict = raw if isinstance(raw, dict) else {}
    dbx_scope = resolve_databricks_scope(cfg)

    with dbx_client(cfg.databricks.profile) as dbx:
        for conn_name in _uc_connection_names(conn_blob, name):
            r = dbx.delete(f"/api/2.1/unity-catalog/connections/{conn_name}")
            if r.is_success or r.status_code == 404:
                print(f"==> [remove] UC connection '{conn_name}' deleted")
            else:
                print(f"    warning: could not delete UC connection '{conn_name}': {r.status_code} {r.text}")

        r = dbx.post("/api/2.0/secrets/delete",
                     json={"scope": dbx_scope, "key": name})
        if r.is_success or r.status_code == 404:
            print(f"==> [remove] Databricks secret '{name}' deleted from scope '{dbx_scope}'")
        else:
            print(f"    warning: could not delete Databricks secret '{name}': {r.status_code} {r.text}")

    _clear_pushed_to(scope, name, f"databricks:{dbx_scope}")


def remove_all_from_databricks(cfg: Any, scope: str) -> list[str]:
    dbx_scope = resolve_databricks_scope(cfg)
    push_id = f"databricks:{dbx_scope}"

    scope_dir = _STORE / scope
    if not scope_dir.exists():
        print(f"==> [remove_all] no local secrets found in scope '{scope}'")
        return []

    removed: list[str] = []
    for f in sorted(scope_dir.glob("*.json")):
        if f.name.endswith(".meta.json"):
            continue
        name = f.stem
        from forgedb.core.local_secrets import pushed_to_targets
        if push_id in pushed_to_targets(scope, name):
            remove_from_databricks(cfg, scope, name)
            removed.append(name)
        else:
            print(f"==> [remove_all] '{name}' was not pushed to {push_id} - skipping")
    return removed


def _clear_pushed_to(scope: str, name: str, push_id: str) -> None:
    m = _STORE / scope / f"{name}.meta.json"
    if not m.exists():
        return
    try:
        meta = json.loads(m.read_text())
        meta.get("pushed_to", {}).pop(push_id, None)
        m.write_text(json.dumps(meta, indent=2))
    except Exception:
        pass


# ── Future stubs ───────────────────────────────────────────────────────────────

def _push_aws_secrets_manager(cfg: Any, scope: str, name: str) -> None:
    raise NotImplementedError("AWS Secrets Manager push not yet implemented.")


def _push_gcp_secret_manager(cfg: Any, scope: str, name: str) -> None:
    raise NotImplementedError("GCP Secret Manager push not yet implemented.")

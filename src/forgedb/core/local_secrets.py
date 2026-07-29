"""
Local secrets store at $FORGEDB_HOME/secrets/<scope>/ (default ~/.forgedb2/secrets/<scope>/).

    <name>.json       conn_blob with passwords **stripped** (null / absent)
    <name>.meta.json  {saved_at, content_sha256, pushed_to, deleted_at?}

Passwords are stored separately via ``forgedb.core.credentials.CredentialsService``
(OS keyring by default, plaintext-file fallback, ephemeral last resort).
``read()`` always returns a full blob with passwords re-injected so callers
are unaffected by the on-disk separation.

For legacy blobs that still have inline passwords (written before this change),
the inline values are used and migrated into the credentials service on the next
``write()``.

Public API:
    read, write (idempotent), read_for_push (full blob with passwords for Databricks)
    push, pull, load (local then Databricks)
    resolve (lookup by filename, instance_id, or podman_container)
    mark_deleted, delete, list_all, pushed_to_targets
    print_push_hint, print_done, teardown_hints
    get_dba_password, set_dba_password, materialize_dba_password, materialize_lfc_passwords
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from forgedb.cloudkit import SECRETS_STORE as _STORE
from forgedb.cloudkit.http import raise_for_body
from forgedb.core.credentials import (
    extract_passwords,
    get_credentials_service,
    inject_passwords,
    strip_passwords,
)
from forgedb.core.fileio import atomic_write_text, locked_read_modify_write


def _scope_dir(scope: str) -> Path:
    d = _STORE / scope
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    return d


def _content_hash(data: dict | str) -> str:
    """SHA-256 of canonical content excluding .lineage."""
    if isinstance(data, dict):
        clean = {k: v for k, v in data.items() if k != "lineage"}
        text = json.dumps(clean, sort_keys=True)
    else:
        text = str(data)
    return hashlib.sha256(text.encode()).hexdigest()


def _unchanged(path: Path, stripped_data: dict | str) -> bool:
    """Compare against the already-stripped disk form (no passwords in either side)."""
    if not path.exists():
        return False
    try:
        existing = json.loads(path.read_text())
        return _content_hash(existing) == _content_hash(stripped_data)
    except Exception:
        return False


def read(scope: str, name: str) -> dict | str | None:
    """Read from local store. Returns a full blob with passwords re-injected.

    Backward-compatible: legacy blobs that still contain inline passwords are
    returned as-is (and migrated into the credentials service on the next write).
    """
    f = _scope_dir(scope) / f"{name}.json"
    if not f.exists():
        return None
    raw = f.read_text()
    try:
        blob = json.loads(raw)
    except json.JSONDecodeError:
        return raw.strip()
    if not isinstance(blob, dict):
        return blob

    # Re-inject passwords from the credentials service.  For legacy blobs that
    # already have inline passwords the inject call is a no-op (existing values
    # are preserved by inject_passwords which only overwrites on non-empty fields).
    creds = get_credentials_service().load_all(scope, name)
    if creds:
        blob = inject_passwords(blob, creds)
    return blob


def read_for_push(scope: str, name: str) -> dict | str | None:
    """Like read(), but always returns a full blob including passwords.

    Used by push() to upload complete credentials to Databricks Secrets.
    For stripped on-disk blobs this re-injects from the credentials service;
    for legacy blobs with inline passwords it works as-is.
    """
    return read(scope, name)  # read() already re-injects


def write(scope: str, name: str, data: dict | str) -> dict | str:
    """Write to local store.

    Passwords are extracted from *data*, persisted via CredentialsService,
    and stripped from the on-disk JSON.  The returned value is the original
    *data* (with passwords) so callers retain a full in-memory blob.
    Skips the file write if metadata-only content is unchanged.
    """
    d = _scope_dir(scope)
    f = d / f"{name}.json"
    m = d / f"{name}.meta.json"

    if isinstance(data, dict):
        # Extract and persist passwords separately.
        passwords = extract_passwords(data)
        if passwords:
            get_credentials_service().store_all(scope, name, passwords)
        disk_data: dict | str = strip_passwords(data)
    else:
        disk_data = data

    if _unchanged(f, disk_data):
        print(f"==> [secrets] '{name}' unchanged - skipping write")
        return data

    atomic_write_text(f, json.dumps(disk_data, indent=2))

    content_sha = _content_hash(disk_data)
    now = datetime.now(timezone.utc).isoformat()

    def _update_meta(meta: dict) -> None:
        meta["saved_at"] = now
        meta["content_sha256"] = content_sha
        meta.setdefault("pushed_to", {})

    locked_read_modify_write(m, _update_meta)
    print(f"==> [secrets] wrote '{name}' -> {f}")
    return data


def push(scope: str, name: str, dbx: Any, dbx_scope: str) -> None:
    """Push one local key to a Databricks secret scope (always sends full blob with passwords)."""
    f = _scope_dir(scope) / f"{name}.json"
    if not f.exists():
        raise FileNotFoundError(f"Local secret not found: {f}")

    # Re-inject passwords from the credentials service so Databricks gets the full blob.
    full_blob = read_for_push(scope, name)
    raw = json.dumps(full_blob, indent=2) if isinstance(full_blob, dict) else (full_blob or f.read_text())

    r = dbx.post("/api/2.0/secrets/scopes/create", json={"scope": dbx_scope})
    if not r.is_success and "RESOURCE_ALREADY_EXISTS" not in r.text:
        raise_for_body(r)

    dbx_key = f"{name}_json"
    raise_for_body(dbx.post("/api/2.0/secrets/put",
                            json={"scope": dbx_scope, "key": dbx_key, "string_value": raw}))

    m = _scope_dir(scope) / f"{name}.meta.json"
    push_id = f"databricks:{dbx_scope}"
    now = datetime.now(timezone.utc).isoformat()

    def _record_push(meta: dict) -> None:
        meta.setdefault("pushed_to", {})[push_id] = now

    locked_read_modify_write(m, _record_push)
    print(f"==> [secrets] pushed '{name}' -> Databricks scope='{dbx_scope}' key='{dbx_key}'")


def pull(scope: str, dbx: Any, dbx_scope: str) -> None:
    """Pull all keys from a Databricks scope into local store."""
    r = raise_for_body(dbx.get("/api/2.0/secrets/list", params={"scope": dbx_scope}))
    keys = [s["key"] for s in r.json().get("secrets", [])]
    print(f"==> [secrets] pulling {len(keys)} key(s) from scope '{dbx_scope}' ...")
    for key in keys:
        if "/" in key:
            continue
        gr = dbx.get("/api/2.0/secrets/get", params={"scope": dbx_scope, "key": key})
        if not gr.is_success:
            print(f"    warning: '{key}' - {gr.status_code} - skipping")
            continue
        raw = base64.b64decode(gr.json()["value"]).decode()
        try:
            data: dict | str = json.loads(raw)
        except json.JSONDecodeError:
            data = raw
        write(scope, key, data)


def mark_deleted(scope: str, name: str) -> None:
    """Record a deleted_at timestamp without removing the file (so teardown can find orphans)."""
    m = _scope_dir(scope) / f"{name}.meta.json"
    now = datetime.now(timezone.utc).isoformat()

    def _set_deleted(meta: dict) -> None:
        meta["deleted_at"] = now

    locked_read_modify_write(m, _set_deleted)
    print(f"==> [secrets] marked '{name}' as deleted at {now}")


def delete(scope: str, name: str) -> bool:
    """Hard-delete a local secret + meta file, and remove credentials service entries."""
    d = _scope_dir(scope)
    f = d / f"{name}.json"
    m = d / f"{name}.meta.json"
    existed = f.exists()
    for p in (f, m):
        if p.exists():
            p.unlink()
    # Remove stored passwords (keyring / plaintext file)
    try:
        get_credentials_service().delete_server(scope, name)
    except Exception:
        pass
    if existed:
        print(f"==> [secrets] deleted local secret '{name}' from scope '{scope}'")
    return existed


def resolve(scope: str, key: str) -> tuple[str, dict] | None:
    """Resolve *key* to (secret_name, blob).

    Matches, in order: exact lsec filename, ``instance_id``, ``podman_container``.
    """
    data = read(scope, key)
    if isinstance(data, dict):
        return key, data
    for name, blob in list_all(scope):
        if blob.get("instance_id") == key or blob.get("podman_container") == key:
            return name, blob
    return None


def list_all(scope: str) -> list[tuple[str, dict]]:
    """Return non-deleted (name, blob) pairs sorted by name."""
    d = _scope_dir(scope)
    results: list[tuple[str, dict]] = []
    for f in sorted(d.glob("*.json")):
        if f.name.endswith(".meta.json"):
            continue
        meta_f = d / f"{f.stem}.meta.json"
        if meta_f.exists():
            try:
                meta = json.loads(meta_f.read_text())
                if "deleted_at" in meta:
                    continue
            except Exception:
                pass
        try:
            data = read(scope, f.stem)  # re-injects passwords from credentials service
        except Exception:
            continue
        if isinstance(data, dict):
            results.append((f.stem, data))
    return results


def print_push_hint(scope: str, name: str) -> None:
    print(f"    Push to Databricks: forgedb push '{name}' --scope '{scope}'")


def print_done(**kwargs: object) -> None:
    parts = [f"{k}={v}" for k, v in kwargs.items() if v is not None and v != ""]
    suffix = ("  " + "  ".join(parts)) if parts else ""
    print(f"\n==> Done.{suffix}")


def teardown_hints(
    scope: str,
    name: str,
    done_msg: str = "",
    *,
    delete_secret: bool = False,
) -> None:
    """Finish teardown; optionally hard-delete the local conn blob."""
    if delete_secret:
        delete(scope, name)
        print("    To clean up Databricks secret + UC connections, run:")
        print(f"      forgedb push remove --scope '{scope}' --name '{name}'")
    if done_msg:
        print(done_msg)


# ── Bootstrap helpers ──────────────────────────────────────────────────────────

def get_dba_password(scope: str, server_name: str) -> str:
    data = read(scope, server_name)
    if isinstance(data, dict):
        return data.get("dba", {}).get("password", "")
    return ""


def materialize_dba_password(
    scope: str,
    server_name: str,
    admin_user: str = "",
    *,
    max_len: int = 128,
) -> str:
    """Stable DBA password — returns the stored password if it exists, otherwise
    generates a fresh one, persists it, and returns it.

    Mirrors materialize_lfc_passwords: the first call (create) generates and saves;
    subsequent calls (reconfigure, recreate) return the same original password.

    admin_user is written to the blob alongside the password so that
    set_dba_password-style bootstrap blobs are kept consistent.

    max_len should come from ``versions.get_container_init_password_max_len()``
    for container init; managed cloud uses the default 128.
    """
    from forgedb.core.state import ensure_password

    existing = read(scope, server_name) or {}
    blob = existing if isinstance(existing, dict) else {}
    stored = (blob.get("dba") or {}).get("password", "")
    pw = ensure_password(stored, max_len)
    if stored and pw == stored:
        return stored
    if "version" not in blob:
        blob["_bootstrap"] = True
    dba = blob.setdefault("dba", {})
    if admin_user:
        dba["user"] = admin_user
    dba["password"] = pw
    write(scope, server_name, blob)
    return pw


def set_dba_password(scope: str, server_name: str, user: str, pw: str) -> None:
    """Persist DBA credentials. Writes a _bootstrap=True blob if no full blob exists yet."""
    existing = read(scope, server_name) or {}
    blob = existing if isinstance(existing, dict) else {}
    if "version" not in blob:
        blob["_bootstrap"] = True
    blob.setdefault("dba", {}).update({"user": user, "password": pw})
    write(scope, server_name, blob)


def set_volume_topology(
    scope: str,
    server_name: str,
    *,
    container: str = "",
    pdb: str = "",
    cdb: str = "",
    catalog: str = "",
    schema: str = "",
    admin_user: str = "",
    non_cdb: bool = False,
) -> None:
    """Record the Oracle topology (PDB/CDB names) for a container volume.

    When *container* is given, topology is stored under
    ``containers[<container>]`` so multiple Oracle containers on the same VM
    (same *server_name* / instance_id) do not overwrite each other's PDB/CDB
    hints.  Legacy flat ``dba.pdb`` / ``dba.cdb`` fields are still updated for
    the last-configured container for backward compatibility.

    Fields written (per container block):
        pdb, cdb, non_cdb, catalog, schema, admin_user
    """
    existing = read(scope, server_name) or {}
    blob = existing if isinstance(existing, dict) else {}
    fields = {
        "pdb": pdb,
        "cdb": cdb,
        "non_cdb": non_cdb,
        "catalog": catalog,
        "schema": schema or catalog,
        "admin_user": admin_user,
    }
    if container:
        ct = blob.setdefault("containers", {}).setdefault(container, {})
        for k, v in fields.items():
            if v or k == "non_cdb":
                ct[k] = v
    dba = blob.setdefault("dba", {})
    if pdb:
        dba["pdb"] = pdb
    if cdb:
        dba["cdb"] = cdb
    if admin_user:
        dba["user"] = admin_user
    dba["non_cdb"] = non_cdb
    if catalog:
        blob["catalog"] = catalog
        blob["schema"] = schema or catalog
    write(scope, server_name, blob)


def get_volume_topology(scope: str, server_name: str, container: str = "") -> dict:
    """Return stored Oracle topology fields, or {} if not yet written.

    Prefer *container*-scoped entries when *container* is supplied so parallel
    Oracle variants on one VM (oci:lts, oci:latest, gvenzl) stay isolated.
    """
    data = read(scope, server_name)
    if not isinstance(data, dict):
        return {}
    if container:
        ct = (data.get("containers") or {}).get(container) or {}
        if ct.get("pdb") or ct.get("cdb") or ct.get("non_cdb"):
            return {
                "pdb":     ct.get("pdb", ""),
                "cdb":     ct.get("cdb", ""),
                "non_cdb": ct.get("non_cdb", False),
                "catalog": ct.get("catalog", ""),
                "schema":  ct.get("schema", ""),
            }
    dba = data.get("dba", {})
    return {
        "pdb":     dba.get("pdb", ""),
        "cdb":     dba.get("cdb", ""),
        "non_cdb": dba.get("non_cdb", False),
        "catalog": data.get("catalog", ""),
        "schema":  data.get("schema", ""),
    }


def materialize_lfc_passwords(
    scope: str,
    server_name: str,
    *,
    max_len: int = 128,
) -> dict[str, str]:
    """Stable LFC user passwords; either from a full blob, a bootstrap blob, or freshly generated."""
    from forgedb.core.names import LFC_USERS
    from forgedb.core.state import ensure_password

    existing = read(scope, server_name) or {}
    lfc_pws: dict[str, str] = {}

    if isinstance(existing, dict):
        users_section = existing.get("users", {})
        bootstrap_pws = existing.get("_lfc_passwords", {})
        for k in LFC_USERS:
            lfc_pws[k] = (
                (users_section.get(k) or {}).get("password")
                or bootstrap_pws.get(k)
                or ""
            )

    missing = [k for k in LFC_USERS if not lfc_pws.get(k)]
    too_long = [k for k in LFC_USERS if lfc_pws.get(k) and len(lfc_pws[k]) > max_len]
    regen = list(dict.fromkeys(missing + too_long))
    if regen:
        for k in regen:
            lfc_pws[k] = ensure_password(lfc_pws.get(k, ""), max_len)
        blob = existing if isinstance(existing, dict) else {}
        if "version" not in blob:
            blob["_bootstrap"] = True
        blob.setdefault("_lfc_passwords", {}).update({k: lfc_pws[k] for k in regen})
        write(scope, server_name, blob)

    return lfc_pws


def pushed_to_targets(scope: str, name: str) -> dict[str, str]:
    m = _scope_dir(scope) / f"{name}.meta.json"
    if not m.exists():
        return {}
    try:
        return json.loads(m.read_text()).get("pushed_to", {})
    except Exception:
        return {}


def load(scope: str, name: str, dbx: Any | None = None, dbx_scope: str = "") -> dict | str:
    """Local store first; fall back to Databricks if dbx is provided."""
    local = read(scope, name)
    if local is not None:
        return local

    if dbx is None:
        raise KeyError(
            f"Secret '{name}' not found in local store '{scope}'. "
            f"Run: pull(scope, dbx, dbx_scope)  or pass dbx= to load()."
        )

    print(f"    [secrets] '{name}' not in local store - fetching from Databricks ...")
    r = raise_for_body(dbx.get("/api/2.0/secrets/get",
                               params={"scope": dbx_scope or scope, "key": name}))
    raw = base64.b64decode(r.json()["value"]).decode()
    try:
        data: dict | str = json.loads(raw)
    except json.JSONDecodeError:
        data = raw

    write(scope, name, data)
    return data

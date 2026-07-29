"""Scope and credentials maintenance — SSOT for logic shared by the CLI and MCP.

These helpers return structured results (no printing) so that:
  * the Typer CLI can render them as human-readable lines, and
  * the MCP tools can return them as JSON.

Keeping the file/keyring operations here avoids duplicating the logic in both
``forgedb.cli`` and ``forgedb.mcp.tools``.
"""
from __future__ import annotations

import json
from typing import Any

from forgedb.core import local_secrets as lsec
from forgedb.core.credentials import (
    extract_passwords,
    get_credentials_service,
    strip_passwords,
)
from forgedb.core.paths import SECRETS_DIR


def _scope_names() -> list[str]:
    if not SECRETS_DIR.exists():
        return []
    return [d.name for d in sorted(SECRETS_DIR.iterdir()) if d.is_dir()]


def scope_status(active_scope: str, databricks_scope: str) -> dict[str, Any]:
    """Per-scope blob counts plus which scope is active vs orphaned."""
    scopes: list[dict[str, Any]] = []
    for name in _scope_names():
        scope_dir = SECRETS_DIR / name
        count = sum(
            1 for f in scope_dir.glob("*.json") if not f.name.endswith(".meta.json")
        )
        scopes.append({
            "scope": name,
            "blobs": count,
            "active": name == active_scope,
            "orphaned": name != active_scope,
        })
    return {
        "active_scope": active_scope,
        "databricks_scope": databricks_scope,
        "secrets_dir": str(SECRETS_DIR),
        "scopes": scopes,
    }


def scope_migrate(
    from_scope: str, to_scope: str, *, dry_run: bool = False, delete_src: bool = False,
) -> dict[str, Any]:
    """Move every blob from *from_scope* to *to_scope*, remapping credentials.

    Idempotent: blobs already present in *to_scope* are skipped. Returns a list
    of per-blob actions plus moved/skipped counts.
    """
    if from_scope == to_scope:
        raise ValueError(f"source and destination are the same scope: {from_scope!r}")

    scope_dir = SECRETS_DIR / from_scope
    if not scope_dir.exists():
        raise FileNotFoundError(f"scope directory not found: {scope_dir}")

    actions: list[dict[str, str]] = []
    moved = skipped = 0
    for f in sorted(scope_dir.glob("*.json")):
        if f.name.endswith(".meta.json"):
            continue
        name = f.stem
        if (SECRETS_DIR / to_scope / f"{name}.json").exists():
            actions.append({"name": name, "action": "skip", "reason": "already in dest"})
            skipped += 1
            continue
        blob = lsec.read(from_scope, name)
        if not isinstance(blob, dict):
            actions.append({"name": name, "action": "skip", "reason": "non-dict blob"})
            skipped += 1
            continue
        actions.append({"name": name, "action": "would-move" if dry_run else "move"})
        if not dry_run:
            lsec.write(to_scope, name, blob)
            if delete_src:
                lsec.delete(from_scope, name)
        moved += 1

    return {
        "from_scope": from_scope, "to_scope": to_scope,
        "dry_run": dry_run, "delete_src": delete_src,
        "moved": moved, "skipped": skipped, "actions": actions,
        "source_retained": bool(moved and not dry_run and not delete_src),
    }


def credentials_export(scope: str = "") -> dict[str, dict[str, dict[str, str]]]:
    """Return all stored passwords as {scope: {server: {field: value}}}.

    WARNING: values are plaintext secrets — handle with care.
    """
    creds = get_credentials_service()
    scopes = [scope] if scope else _scope_names()
    out: dict[str, dict[str, dict[str, str]]] = {}
    for sc in scopes:
        scope_dir = SECRETS_DIR / sc
        if not scope_dir.exists():
            continue
        for f in sorted(scope_dir.glob("*.json")):
            if f.name.endswith(".meta.json"):
                continue
            fields = creds.load_all(sc, f.stem)
            if fields:
                out.setdefault(sc, {})[f.stem] = fields
    return out


def credentials_import_keyring(
    scope: str = "", *, overwrite: bool = True, dry_run: bool = False
) -> dict[str, Any]:
    """Copy passwords from the OS Keychain into the plaintext-file backend.

    Useful after switching the default credentials backend from Keychain to
    plaintext-file: the active singleton is already plaintext, so this builds
    both backends directly to read from Keychain and write to plaintext.

    Per-field action values:
      "import"           — plaintext was empty; Keychain value written.
      "overwrite"        — plaintext differed; replaced with Keychain value.
      "unchanged"        — plaintext already matched Keychain; no write.
      "conflict-skipped" — plaintext differed but overwrite=False; skipped.

    Servers with no Keychain entry for a field are left untouched.
    """
    from forgedb.core.credentials import (
        KeyringCredentialsService,
        PlaintextFileCredentialsService,
        _FIELDS,
    )

    # Check that the keyring library and a real backend are present without
    # triggering the macOS Keychain auth prompt that is_keyring_usable() fires.
    try:
        import keyring as _kr_lib
        _backend = _kr_lib.get_keyring()
        if (
            "fail" in type(_backend).__module__.lower()
            or getattr(_backend, "priority", 1) <= 0
        ):
            return {"ok": False, "reason": "no usable keyring backend", "actions": []}
    except Exception as exc:
        return {"ok": False, "reason": f"keyring library unavailable: {exc}", "actions": []}

    kr = KeyringCredentialsService()
    pt = PlaintextFileCredentialsService()
    scopes = [scope] if scope else _scope_names()
    actions: list[dict[str, Any]] = []

    for sc in scopes:
        scope_dir = SECRETS_DIR / sc
        if not scope_dir.exists():
            continue
        for f in sorted(scope_dir.glob("*.json")):
            if f.name.endswith(".meta.json"):
                continue
            for field in _FIELDS:
                kv = kr.get(sc, f.stem, field)
                if not kv:
                    continue
                pv = pt.get(sc, f.stem, field)
                if pv == kv:
                    action = "unchanged"
                elif pv and not overwrite:
                    action = "conflict-skipped"
                else:
                    action = "overwrite" if pv else "import"
                    if not dry_run:
                        pt.set(sc, f.stem, field, kv)
                actions.append(
                    {"scope": sc, "name": f.stem, "field": field, "action": action}
                )

    return {"ok": True, "dry_run": dry_run, "overwrite": overwrite, "actions": actions}


def credentials_migrate(scope: str = "", *, dry_run: bool = False) -> dict[str, Any]:
    """Move inline blob passwords into the credentials backend and strip the blobs."""
    creds = get_credentials_service()
    scopes = [scope] if scope else _scope_names()
    actions: list[dict[str, Any]] = []
    migrated = 0
    for sc in scopes:
        scope_dir = SECRETS_DIR / sc
        if not scope_dir.exists():
            continue
        for f in sorted(scope_dir.glob("*.json")):
            if f.name.endswith(".meta.json"):
                continue
            try:
                blob = json.loads(f.read_text())
            except Exception:
                continue
            if not isinstance(blob, dict):
                continue
            passwords = extract_passwords(blob)
            if not passwords:
                continue
            actions.append({"scope": sc, "name": f.stem, "fields": list(passwords.keys())})
            if not dry_run:
                creds.store_all(sc, f.stem, passwords)
                f.write_text(json.dumps(strip_passwords(blob), indent=2))
                f.chmod(0o600)
            migrated += 1
    return {
        "dry_run": dry_run, "migrated": migrated,
        "backend": creds.backend_name, "actions": actions,
    }

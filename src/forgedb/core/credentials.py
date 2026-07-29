"""
forgedb.core.credentials — password storage separated from connection metadata.

Mirrors the sqlit CredentialsService pattern:
  - Passwords never live in the on-disk blob JSON after a write.
  - Backend priority: plaintext file (default) → keyring (opt-in via FORGEDB_USE_KEYRING=1).
  - Callers always receive full blobs with passwords re-injected; the separation
    is transparent above this module.

Password fields extracted from a conn_blob
------------------------------------------
Each server/container has up to four password fields stored under separate keys:

    field          blob path(s)
    ----------     -------------------------------------------
    dba            blob["dba"]["password"]
    lfc_user       blob["password"]
                   blob["users"]["lfc_user"]["password"]
    lfc_user_public blob["routing"]["public"]["password"]
                   blob["users"]["lfc_user_public"]["password"]
    lfc_user_png   blob["routing"]["png"]["password"]
                   blob["users"]["lfc_user_png"]["password"]

Bootstrap-only extras that are also stripped:
    _lfc_passwords  dict of {user_id: password} written before full configure

Keyring / file key format
-------------------------
    service  = "forgedb"
    account  = "{scope}/{server_name}/{field}"

so passwords from different scopes (and the same container name) never collide.

Public API
----------
    get_credentials_service()       module-level singleton
    build_credentials_service()     factory (called once at import)
    is_keyring_usable()

    extract_passwords(blob)         {field: password} from an in-memory blob
    strip_passwords(blob)           returns blob-copy with passwords nulled
    inject_passwords(blob, fields)  fills all password locations from {field: pw}

    CredentialsService.get(scope, name, field)  → str | None
    CredentialsService.set(scope, name, field, password)
    CredentialsService.delete_server(scope, name)
    CredentialsService.backend_name                → str
"""
from __future__ import annotations

import copy
import json
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


# ── Constants ─────────────────────────────────────────────────────────────────

KEYRING_SERVICE = "forgedb"

# Canonical password field names (used as keyring account suffixes).
_FIELDS = ("dba", "lfc_user", "lfc_user_public", "lfc_user_png")


# ── Blob password helpers ─────────────────────────────────────────────────────

def extract_passwords(blob: dict) -> dict[str, str]:
    """Pull every password out of a full in-memory conn_blob.

    Returns {field: password} for whichever fields are non-empty.
    Also handles bootstrap _lfc_passwords dicts.
    """
    out: dict[str, str] = {}

    def _get(d: Any, *keys: str) -> str:
        for k in keys:
            if not isinstance(d, dict):
                return ""
            d = d.get(k) or ""
        return d if isinstance(d, str) else ""

    # DBA
    pw = _get(blob, "dba", "password")
    if pw:
        out["dba"] = pw

    # lfc_user — top-level "password" is canonical
    pw = _get(blob, "password") or _get(blob, "users", "lfc_user", "password")
    if pw:
        out["lfc_user"] = pw

    # lfc_user_public
    pw = (
        _get(blob, "routing", "public", "password")
        or _get(blob, "users", "lfc_user_public", "password")
    )
    if pw:
        out["lfc_user_public"] = pw

    # lfc_user_png
    pw = (
        _get(blob, "routing", "png", "password")
        or _get(blob, "users", "lfc_user_png", "password")
    )
    if pw:
        out["lfc_user_png"] = pw

    # Bootstrap _lfc_passwords (pre-configure blobs)
    bootstrap_pws: dict = blob.get("_lfc_passwords") or {}
    for uid, bpw in bootstrap_pws.items():
        if bpw and uid not in out:
            out[uid] = bpw

    return out


def strip_passwords(blob: dict) -> dict:
    """Return a deep-copy of *blob* with all password values set to null.

    This is the form written to disk — metadata only, no secrets.
    """
    b = copy.deepcopy(blob)
    if isinstance(b.get("dba"), dict):
        b["dba"].pop("password", None)
    b.pop("password", None)
    if isinstance(b.get("routing"), dict):
        for sub in b["routing"].values():
            if isinstance(sub, dict):
                sub.pop("password", None)
    for uid in list((b.get("users") or {}).keys()):
        if isinstance(b["users"].get(uid), dict):
            b["users"][uid].pop("password", None)
    b.pop("_lfc_passwords", None)
    return b


def inject_passwords(blob: dict, fields: dict[str, str]) -> dict:
    """Return a deep-copy of *blob* with passwords from *fields* filled in.

    Fills every location that references the same credential so all consumers
    (tests, CLI, push) get a complete blob.
    """
    b = copy.deepcopy(blob)

    def _set(d: dict, *keys: str, value: str) -> None:
        for k in keys[:-1]:
            d = d.setdefault(k, {})
        d[keys[-1]] = value

    if "dba" in fields and isinstance(b.get("dba"), dict):
        b["dba"]["password"] = fields["dba"]

    if "lfc_user" in fields:
        b["password"] = fields["lfc_user"]
        if isinstance((b.get("users") or {}).get("lfc_user"), dict):
            b["users"]["lfc_user"]["password"] = fields["lfc_user"]

    if "lfc_user_public" in fields:
        _set(b, "routing", "public", "password", value=fields["lfc_user_public"])
        if isinstance((b.get("users") or {}).get("lfc_user_public"), dict):
            b["users"]["lfc_user_public"]["password"] = fields["lfc_user_public"]

    if "lfc_user_png" in fields:
        _set(b, "routing", "png", "password", value=fields["lfc_user_png"])
        if isinstance((b.get("users") or {}).get("lfc_user_png"), dict):
            b["users"]["lfc_user_png"]["password"] = fields["lfc_user_png"]

    # Rebuild _lfc_passwords for bootstrap compatibility
    boot_keys = {k for k in fields if k in ("lfc_user", "lfc_user_public", "lfc_user_png")}
    if boot_keys and b.get("_bootstrap"):
        lfc_pws = b.setdefault("_lfc_passwords", {})
        for k in boot_keys:
            lfc_pws[k] = fields[k]

    return b


# ── CredentialsService ABC ────────────────────────────────────────────────────

class CredentialsService(ABC):
    """Unified interface for storing/retrieving forgedb passwords."""

    @property
    @abstractmethod
    def backend_name(self) -> str: ...

    @abstractmethod
    def get(self, scope: str, server_name: str, field: str) -> str | None: ...

    @abstractmethod
    def set(self, scope: str, server_name: str, field: str, password: str) -> None: ...

    @abstractmethod
    def delete_server(self, scope: str, server_name: str) -> None:
        """Remove all credential fields for this server."""

    def _key(self, scope: str, server_name: str, field: str) -> str:
        return f"{scope}/{server_name}/{field}"

    def store_all(self, scope: str, server_name: str, fields: dict[str, str]) -> None:
        for field, pw in fields.items():
            if pw:
                self.set(scope, server_name, field, pw)

    def load_all(self, scope: str, server_name: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for field in _FIELDS:
            val = self.get(scope, server_name, field)
            if val:
                out[field] = val
        return out


# ── Keyring backend ───────────────────────────────────────────────────────────

class KeyringCredentialsService(CredentialsService):
    """Stores passwords in the OS keychain (macOS Keychain, Windows Credential
    Locker, Linux Secret Service) via the ``keyring`` library.

    Opt-in: set ``FORGEDB_USE_KEYRING=1``.  Not the default because macOS
    prompts for Keychain access on every item until the binary is signed and
    "Always Allow" is clicked per item."""

    @property
    def backend_name(self) -> str:
        return "keyring"

    def get(self, scope: str, server_name: str, field: str) -> str | None:
        import keyring  # lazy import — optional dep
        try:
            return keyring.get_password(KEYRING_SERVICE, self._key(scope, server_name, field))
        except Exception:
            return None

    def set(self, scope: str, server_name: str, field: str, password: str) -> None:
        import keyring
        keyring.set_password(KEYRING_SERVICE, self._key(scope, server_name, field), password)

    def delete_server(self, scope: str, server_name: str) -> None:
        import keyring
        for field in _FIELDS:
            try:
                keyring.delete_password(KEYRING_SERVICE, self._key(scope, server_name, field))
            except Exception:
                pass


# ── Plaintext file backend ────────────────────────────────────────────────────

class PlaintextFileCredentialsService(CredentialsService):
    """Stores passwords in a separate ``credentials/`` directory, separate from
    the conn_blob ``secrets/`` directory.  This is the default backend.

    Layout: $FORGEDB_HOME/credentials/<scope>/<server_name>.json
              → {field: password, ...}

    The directory is created with mode 0700 and each file with mode 0600.
    No OS prompts.  Opt into the keyring backend instead with ``FORGEDB_USE_KEYRING=1``.
    """

    @property
    def backend_name(self) -> str:
        return "plaintext-file"

    def _cred_file(self, scope: str, server_name: str) -> Path:
        from forgedb.core.paths import FORGEDB_HOME
        d = FORGEDB_HOME / "credentials" / scope
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
        return d / f"{server_name}.json"

    def _load(self, scope: str, server_name: str) -> dict[str, str]:
        f = self._cred_file(scope, server_name)
        if not f.exists():
            return {}
        try:
            return json.loads(f.read_text())
        except Exception:
            return {}

    def _save(self, scope: str, server_name: str, data: dict[str, str]) -> None:
        f = self._cred_file(scope, server_name)
        f.write_text(json.dumps(data, indent=2))
        f.chmod(0o600)

    def get(self, scope: str, server_name: str, field: str) -> str | None:
        return self._load(scope, server_name).get(field)

    def set(self, scope: str, server_name: str, field: str, password: str) -> None:
        data = self._load(scope, server_name)
        data[field] = password
        self._save(scope, server_name, data)

    def delete_server(self, scope: str, server_name: str) -> None:
        f = self._cred_file(scope, server_name)
        if f.exists():
            f.unlink()


# ── Ephemeral (in-memory) backend ─────────────────────────────────────────────

class EphemeralCredentialsService(CredentialsService):
    """In-memory only — passwords exist for this process lifetime, not persisted.

    Used when keyring is unavailable and plaintext consent has not been given.
    Passwords are re-read from the on-disk blob (which may still have them inline
    for legacy blobs) on every ``read()``, so nothing is lost between sessions for
    existing installations.
    """

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    @property
    def backend_name(self) -> str:
        return "ephemeral (session only — passwords not persisted separately)"

    def get(self, scope: str, server_name: str, field: str) -> str | None:
        return self._store.get(self._key(scope, server_name, field))

    def set(self, scope: str, server_name: str, field: str, password: str) -> None:
        self._store[self._key(scope, server_name, field)] = password

    def delete_server(self, scope: str, server_name: str) -> None:
        for field in _FIELDS:
            self._store.pop(self._key(scope, server_name, field), None)


# ── Keyring probe ─────────────────────────────────────────────────────────────

def is_keyring_usable() -> bool:
    """Return True if the keyring library is installed and has a working backend."""
    import os
    if os.environ.get("FORGEDB_SKIP_KEYRING_PROBE"):
        return False
    try:
        import keyring
        import keyring.backends
        backend = keyring.get_keyring()
        # Reject the no-op fail backend
        if "fail" in type(backend).__module__.lower():
            return False
        if getattr(backend, "priority", 1) <= 0:
            return False
        # Quick probe — should not raise on a working backend
        keyring.get_password(KEYRING_SERVICE, "__probe__")
        return True
    except Exception:
        return False


# ── Factory + module singleton ────────────────────────────────────────────────

def build_credentials_service() -> CredentialsService:
    """Select the best available backend.

    Priority:
      1. keyring  — opt-in via FORGEDB_USE_KEYRING=1; falls back to plaintext
                    if the keyring library is unavailable on this system.
      2. plaintext file (default) — passwords stored in ~/.forgedb2/credentials/;
                    no OS prompts; persisted across sessions.
                    Also selected by the legacy FORGEDB_PLAINTEXT_CREDENTIALS=1 env var.
      3. ephemeral — not auto-selected; reachable only via
                    `forgedb credentials backend ephemeral`.
    """
    import os

    if os.environ.get("FORGEDB_USE_KEYRING") == "1":
        if is_keyring_usable():
            return KeyringCredentialsService()
        if sys.stderr.isatty():
            print(
                "==> [credentials] FORGEDB_USE_KEYRING=1 but keyring is unavailable — "
                "falling back to plaintext-file backend.",
                file=sys.stderr,
            )

    return PlaintextFileCredentialsService()


_CREDENTIALS_SERVICE: CredentialsService | None = None


def get_credentials_service() -> CredentialsService:
    """Return the module-level singleton, building it on first call."""
    global _CREDENTIALS_SERVICE
    if _CREDENTIALS_SERVICE is None:
        _CREDENTIALS_SERVICE = build_credentials_service()
    return _CREDENTIALS_SERVICE


def _set_credentials_service(svc: CredentialsService) -> None:
    """Override the singleton (for testing and `forgedb credentials backend` command)."""
    global _CREDENTIALS_SERVICE
    _CREDENTIALS_SERVICE = svc

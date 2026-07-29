"""
Per-scope local state at $FORGEDB_HOME/<scope>.json (default ~/.forgedb2/<scope>.json).

State holds the epoch, user prefix, and non-secret provisioning spec.
Credentials live in forgedb.core.local_secrets at $FORGEDB_HOME/secrets/<scope>/.

Concurrency model
-----------------
Multiple processes (e.g. two terminal sessions provisioning different engines
simultaneously) share the same state file.  Safety is guaranteed by two layers:

1. **Atomic write** – every flush writes to a sibling temp file and renames it
   into place with ``os.replace()``, which is atomic on POSIX.  No reader ever
   sees a half-written file.

2. **Read-merge-write** – before writing, the current on-disk state is loaded
   and our in-memory changes are merged on top.  Keys written by a concurrent
   process are therefore preserved; the last writer for any individual key wins,
   which is correct because different services use disjoint key prefixes.

3. **Per-path threading lock** – a module-level dict of ``threading.Lock``
   objects serialises concurrent writes from threads in the same process,
   making the read-merge-write cycle atomic within a process.  The lock is held
   only for the file I/O (no cloud API calls inside), keeping it very short.

See ``forgedb.core.fileio`` for the shared primitives that implement (1) and (3).
"""
from __future__ import annotations

import json
import secrets
import time
from contextlib import contextmanager
from typing import Any, Generator

from forgedb.cloudkit.identity import discover_user_prefix
from forgedb.core.fileio import _path_lock, atomic_write_json
from forgedb.core.paths import FORGEDB_HOME as _FORGEDB_DIR, state_file


class State:
    """Local per-scope key-value store with epoch and naming helpers."""

    def __init__(self, cfg: Any, scope: str, cloud: str = "") -> None:
        self._cfg = cfg
        self._scope = scope
        self._cloud = cloud
        self._path = state_file(scope)
        self._data: dict[str, str] = {}
        if self._path.exists():
            try:
                self._data = json.loads(self._path.read_text())
            except Exception:
                pass
        self._user_prefix: str = ""

    @property
    def user_prefix(self) -> str:
        if not self._user_prefix:
            self._user_prefix = discover_user_prefix(self._cfg, cloud_hint=self._cloud)
        return self._user_prefix

    def epoch(self, override: str = "") -> int:
        """Return the epoch for this scope.

        Resolution order:
          1. override argument
          2. "infra/epoch" in local store
          3. int(time.time())  (first run; written to store)
        """
        epoch_str = override or self._data.get("infra/epoch", "")
        if not epoch_str:
            epoch_str = str(int(time.time()))
            self.put("infra/epoch", epoch_str)
            print(f"    [state] new epoch: {epoch_str}")
        else:
            print(f"    [state] reusing epoch: {epoch_str}")
        return int(epoch_str)

    def get(self, key: str) -> str:
        return self._data.get(key, "")

    def put(self, key: str, value: str) -> None:
        self._data[key] = value
        self._flush()

    def put_spec(
        self,
        epoch: int,  # noqa: ARG002 — kept for call-site compatibility
        *,
        service: str,
        server_name: str = "",
        db_name: str = "",
        dba_user: str = "",
        port: str = "",
        host_fqdn: str = "",
    ) -> None:
        """Persist non-secret provisioning spec fields (only non-empty values are written).

        Keys written:
          ``{service}/server_name``   → index: service type → full server name
          ``{server_name}/{field}``   → per-server fields (host_fqdn, dba_user, …)

        When ``server_name`` is omitted the index is used to find the server
        written by a previous call (e.g. the second call that updates host_fqdn).
        """
        if server_name:
            self._data[f"{service}/server_name"] = server_name
        else:
            server_name = self._data.get(f"{service}/server_name", "")
        if server_name:
            fields = {"db_name": db_name, "dba_user": dba_user,
                      "port": port, "host_fqdn": host_fqdn}
            for key, val in fields.items():
                if val:
                    self._data[f"{server_name}/{key}"] = val
        self._flush()

    def init_run(self, epoch_pin: str, cfg: Any) -> tuple[int, str]:
        """Resolve epoch and naming prefix together; returns (epoch, pfx)."""
        from forgedb.core.names import CONVENTION
        epoch = self.epoch(epoch_pin or cfg.app.instance_key)
        pfx = CONVENTION.pfx(self.user_prefix, cfg.app.scenario)
        return epoch, pfx

    def _flush(self) -> None:
        """Persist ``_data`` to disk with atomic write and read-merge-write safety.

        Steps (all inside the per-path threading lock):
          1. Read the current on-disk state.
          2. Merge our in-memory changes on top (our keys win on conflict).
          3. Write atomically via ``atomic_write_json`` (temp file + os.replace).
          4. Refresh ``_data`` to the merged result so subsequent ``get`` calls
             see keys written by concurrent processes.
        """
        _FORGEDB_DIR.mkdir(parents=True, exist_ok=True)
        with _path_lock(self._path):
            on_disk: dict = {}
            if self._path.exists():
                try:
                    on_disk = json.loads(self._path.read_text())
                except Exception:
                    pass
            on_disk.update(self._data)
            atomic_write_json(self._path, on_disk)
            self._data = on_disk


def resolve_local_scope(cfg: Any) -> str:
    """Scope used for local conn_blob storage (~/.forgedb2/secrets/<scope>/).

    Source: app.config_secret_scope → 'forgedb'.
    """
    return getattr(cfg.app, "config_secret_scope", "") or "forgedb"


def resolve_shared_prefix(cfg: Any) -> str:
    """Prefix for shared cloud infrastructure resources.

    Source: app.shared_group_prefix → 'forgedb'.

    'forgedb' (default): all users in the same account/subscription share one
    set of VNets, security groups, subnet groups, parameter groups, etc.
    Override with a personal prefix for isolated testing without affecting others.
    See docs/cloud-resource-limits.md for per-cloud resource limits.
    """
    return getattr(cfg.app, "shared_group_prefix", "") or "forgedb"


def resolve_databricks_scope(cfg: Any) -> str:
    """Scope used when pushing conn_blobs to a remote target (e.g. Databricks secrets).

    Source: databricks.secret_scope → app.secret_scope (legacy) → 'forgedb'.
    """
    return (getattr(cfg.databricks, "secret_scope", "") or
            getattr(cfg.app, "secret_scope", "") or "forgedb")


@contextmanager
def open_state(cfg: Any, cloud: str = "") -> Generator[State, None, None]:
    """Open a local State for the resolved local scope."""
    state = State(cfg, resolve_local_scope(cfg), cloud=cloud)
    yield state


def gen_password(length: int = 128) -> str:
    """Random password in [A-Za-z0-9_] starting with a letter; SQL Server / Oracle safe.

    Default length is PASSWORD_MAX_LEN_DEFAULT (128) — the SQL Server hard cap.
    Callers provisioning containers should pass
    ``versions.get_container_init_password_max_len(db_type, version, source)``.
    """
    import string
    alnum = string.ascii_letters + string.digits + "_"
    while True:
        first = secrets.choice(string.ascii_letters)
        rest = [secrets.choice(alnum) for _ in range(length - 1)]
        pwd = first + "".join(rest)
        if (any(c.isupper() for c in pwd)
                and any(c.islower() for c in pwd)
                and any(c.isdigit() for c in pwd)
                and "_" in pwd):
            return pwd


def ensure_password(stored: str, max_len: int) -> str:
    """Return *stored* when non-empty and within *max_len*; else generate a new password."""
    if stored and len(stored) <= max_len:
        return stored
    return gen_password(max_len)

"""
Shared atomic file I/O helpers used by forgedb.core.state and forgedb.core.local_secrets.

Concurrency model
-----------------
1. **Atomic write** – every write goes through a sibling temp file renamed into
   place with ``os.replace()``, which is atomic on POSIX.  No reader ever sees a
   half-written file.

2. **Per-path threading lock** – a module-level dict of ``threading.Lock`` objects
   serialises concurrent writers from threads in the same process, making the
   read-modify-write cycle atomic within a process.  The lock is held only during
   file I/O (no network or cloud API calls inside), so it is always short-lived.

3. **Read-modify-write helper** – ``locked_read_modify_write`` combines both
   primitives: acquires the per-path lock, reads the current on-disk JSON (or
   ``{}`` if absent/corrupt), calls the caller-supplied mutator, then atomically
   writes the result.  Callers never need to manage the lock or the temp file.
"""
from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Callable

_PATH_LOCKS: dict[str, threading.Lock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _path_lock(path: Path) -> threading.Lock:
    key = str(path)
    with _PATH_LOCKS_GUARD:
        if key not in _PATH_LOCKS:
            _PATH_LOCKS[key] = threading.Lock()
        return _PATH_LOCKS[key]


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    """Write *text* to *path* atomically via a sibling temp file.

    On success the temp file is renamed into *path* with ``os.replace()``,
    which is atomic on POSIX.  On failure the temp file is removed and the
    original exception propagates.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    path.chmod(mode)


def atomic_write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    """Write *data* as JSON to *path* atomically via a sibling temp file."""
    atomic_write_text(path, json.dumps(data, indent=2), mode)


def locked_read_modify_write(
    path: Path,
    fn: Callable[[dict], None],
    *,
    mode: int = 0o600,
) -> None:
    """Read JSON from *path* (or ``{}``), call *fn* to mutate it, write atomically.

    The entire read → mutate → write cycle runs inside the per-path threading
    lock, so concurrent in-process writers on the same path are serialised.
    Corrupt or missing files start from an empty dict; *fn* is responsible for
    providing sensible defaults.
    """
    with _path_lock(path):
        data: dict = {}
        if path.exists():
            with contextlib.suppress(Exception):
                data = json.loads(path.read_text())
        fn(data)
        atomic_write_json(path, data, mode)

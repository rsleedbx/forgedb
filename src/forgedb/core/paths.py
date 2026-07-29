"""
On-disk layout for forgedb's per-user state.

All persistent state — per-scope JSON, local secrets, event log, image cache,
volume snapshots, user YAML override — lives under a single root directory.

Default root::

    ~/.forgedb2

Override via the ``FORGEDB_HOME`` environment variable::

    export FORGEDB_HOME=$HOME/.my-forgedb

The env var is read once at import time. Set it before importing any forgedb
module; changing it mid-process has no effect.

Subdirectories
--------------
::

    <home>/
        <scope>.json           per-scope non-secret state          state.py
        engines.yaml           user override (deep-merged)         versions.py
        history.db             SQLite WAL event log                history.py
        secrets/<scope>/       local secret JSON + meta (DB + VM)  local_secrets.py
        image-cache/           podman image tarballs               tests/conftest.py
        vol-snapshots/         podman volume tarballs              tests/conftest.py
        container-logs/        gzipped per-start container logs    container/logs.py
"""
from __future__ import annotations

import os
from pathlib import Path


def _resolve_home() -> Path:
    """Return the forgedb home directory, honoring $FORGEDB_HOME."""
    env = os.environ.get("FORGEDB_HOME", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return Path.home() / ".forgedb2"


FORGEDB_HOME: Path = _resolve_home()

SECRETS_DIR: Path         = FORGEDB_HOME / "secrets"
HISTORY_DB: Path          = FORGEDB_HOME / "history.db"
IMAGE_CACHE_DIR: Path     = FORGEDB_HOME / "image-cache"
VOL_SNAPSHOT_DIR: Path    = FORGEDB_HOME / "vol-snapshots"
CONTAINER_LOGS_DIR: Path  = FORGEDB_HOME / "container-logs"
USER_ENGINES_YAML: Path   = FORGEDB_HOME / "engines.yaml"


def state_file(scope: str) -> Path:
    """Path to the per-scope JSON state file."""
    return FORGEDB_HOME / f"{scope}.json"

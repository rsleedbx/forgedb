"""
forgedb.container.introspect — host capability introspection helpers.

Pure-data functions with no stdout side effects.  Used by both the
``forgedb host`` CLI group and the MCP ``inspect`` tools so both surfaces
share one implementation.

Public API
----------
    deployment_slug(connection="")  -> str    native deployment slug (e.g. "linux_arm64")
    capability_slug(connection)     -> str    widest capability slug (e.g. "linux_amd64_rosetta_lima")
    host_ram_gb(connection)         -> int    total Podman host RAM in GiB
    host_min_ram_gb(db_type)        -> int    per-engine floor from engines.yaml
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.container.runtime_identity import (
    BACKEND_LIMA_QEMU_PODMAN,
    BACKEND_LIMA_ROSETTA2_PODMAN,
    BACKEND_NATIVE_PODMAN,
    CONNECTION_LIMA_QEMU_PODMAN,
    CONNECTION_LIMA_ROSETTA2_PODMAN,
    CONNECTION_NATIVE_PODMAN,
)

if TYPE_CHECKING:
    from forgedb.core.versions import Deployment

# Map connection names and backend target strings to canonical backend ids.
# Covers both the Podman connection name (e.g. "forgedb-lima-rosetta2-podman")
# and the backend target string (e.g. "lima-rosetta2-podman") so callers can
# pass either form without branching.
_LOCAL_BACKENDS: dict[str, str] = {
    CONNECTION_NATIVE_PODMAN: BACKEND_NATIVE_PODMAN,
    CONNECTION_LIMA_QEMU_PODMAN: BACKEND_LIMA_QEMU_PODMAN,
    CONNECTION_LIMA_ROSETTA2_PODMAN: BACKEND_LIMA_ROSETTA2_PODMAN,
    BACKEND_NATIVE_PODMAN: BACKEND_NATIVE_PODMAN,
    BACKEND_LIMA_QEMU_PODMAN: BACKEND_LIMA_QEMU_PODMAN,
    BACKEND_LIMA_ROSETTA2_PODMAN: BACKEND_LIMA_ROSETTA2_PODMAN,
    "lima-native-podman": BACKEND_NATIVE_PODMAN,
}


def _slug_for(connection: str, detect: "Callable[..., Deployment]") -> str:
    """Resolve connection to a deployment slug using the given detect function.

    Empty connection -> detect() with no args (uses default_target() internally).
    Local backend name/target -> detect(target).
    Anything else -> activate over SSH, read daemon arch, close.
    """
    if not connection:
        return detect().value
    tgt = _LOCAL_BACKENDS.get(connection)
    if tgt is not None:
        return detect(tgt).value
    from forgedb.container import hosts
    rc = hosts.activate(hosts.resolve_host(vm=connection))
    try:
        return detect(f"remote:{rc.connection_name}").value
    finally:
        rc.close()


def deployment_slug(connection: str = "") -> str:
    """Native deployment slug for a Podman connection or local backend target.

    connection  Podman connection name (e.g. "forgedb-lima-rosetta2-podman",
                "fancystreet") or backend target string (e.g. "lima-rosetta2-podman").
                Empty -> the active local backend (default_target()).

    For the rosetta2 Lima host this returns linux_arm64 (native multi-arch tier).
    Use capability_slug to get the widest runnable tier instead.
    """
    from forgedb.core import versions
    return _slug_for(connection, versions.detect_deployment)


def capability_slug(connection: str) -> str:
    """Widest deployment capability slug for a Podman connection or local backend target.

    Unlike ``deployment_slug`` (native tier for multi-arch engines), this returns
    the fullest tier the host can run:

      forgedb-lima-rosetta2-podman  -> linux_amd64_rosetta_lima
      forgedb-lima-qemu-podman      -> linux_amd64_qemu_lima
      forgedb-native-podman         -> linux_arm64 or linux_amd64 (host arch)
      <remote connection name>       -> linux_arm64 or linux_amd64 (daemon arch)
    """
    from forgedb.core import versions
    return _slug_for(connection, versions.detect_capability)


def host_ram_gb(connection: str) -> int:
    """Return total host RAM in GiB via the Podman socket.

    Raises ``subprocess.CalledProcessError`` on Podman failure (e.g. unknown
    connection) so callers can apply a fallback.
    """
    import json
    import subprocess

    out = subprocess.run(
        ["podman", "--connection", connection, "system", "info", "--format", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    return int(json.loads(out.stdout)["host"]["memTotal"]) // (1024 ** 3)


def host_min_ram_gb(db_type: str) -> int:
    """Return the per-engine local_min_ram_gb floor from engines.yaml."""
    from forgedb.core.versions import get_local_min_ram_gb
    return get_local_min_ram_gb(db_type)

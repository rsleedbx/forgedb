from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

# Canonical backend IDs (SSOT)
# Linux:  native-podman  — the host Podman daemon (no VM, no SSH tunnel)
# macOS:  lima-rosetta2-podman — Lima VZ VM + Podman (default, runs arm64 and amd64-via-Rosetta)
#         lima-qemu-podman     — Lima QEMU VM + Podman (explicit --target only; full x86 emulation)
# Remote: remote:<slug>        — SSH to a registered remote Podman host
BACKEND_NATIVE_PODMAN = "native-podman"
BACKEND_LIMA_QEMU_PODMAN = "lima-qemu-podman"
BACKEND_LIMA_ROSETTA2_PODMAN = "lima-rosetta2-podman"

# Back-compat alias: old code that imported BACKEND_LIMA_NATIVE_PODMAN still works.
# Existing conn blobs that store mac_target="lima-native-podman" are normalised via
# _BACKEND_ALIASES below so they resolve to "native-podman".
BACKEND_LIMA_NATIVE_PODMAN = BACKEND_NATIVE_PODMAN

# Canonical Podman connection names (registered via `podman system connection add`).
# The native-podman backend uses the host's default connection (None); the two Lima
# backends each register a named connection so Podman knows which socket to use.
CONNECTION_NATIVE_PODMAN = "forgedb-native-podman"
CONNECTION_LIMA_QEMU_PODMAN = "forgedb-lima-qemu-podman"
CONNECTION_LIMA_ROSETTA2_PODMAN = "forgedb-lima-rosetta2-podman"

# Back-compat alias for the old connection name constant.
CONNECTION_LIMA_NATIVE_PODMAN = CONNECTION_NATIVE_PODMAN

_BACKEND_ALIASES: dict[str, str] = {
    BACKEND_NATIVE_PODMAN: BACKEND_NATIVE_PODMAN,
    "lima-native-podman": BACKEND_NATIVE_PODMAN,   # back-compat: old blobs + scripts
    BACKEND_LIMA_QEMU_PODMAN: BACKEND_LIMA_QEMU_PODMAN,
    BACKEND_LIMA_ROSETTA2_PODMAN: BACKEND_LIMA_ROSETTA2_PODMAN,
}


@dataclass(frozen=True)
class RuntimeIdentity:
    backend_id: str
    connection_name: Optional[str]


_RUNTIMES: dict[str, RuntimeIdentity] = {
    BACKEND_NATIVE_PODMAN: RuntimeIdentity(
        backend_id=BACKEND_NATIVE_PODMAN,
        connection_name=None,
    ),
    BACKEND_LIMA_QEMU_PODMAN: RuntimeIdentity(
        backend_id=BACKEND_LIMA_QEMU_PODMAN,
        connection_name=CONNECTION_LIMA_QEMU_PODMAN,
    ),
    BACKEND_LIMA_ROSETTA2_PODMAN: RuntimeIdentity(
        backend_id=BACKEND_LIMA_ROSETTA2_PODMAN,
        connection_name=CONNECTION_LIMA_ROSETTA2_PODMAN,
    ),
}


def normalize_backend(name: str) -> str:
    key = (name or "").strip()
    backend = _BACKEND_ALIASES.get(key)
    if backend is None:
        raise ValueError(
            f"Unknown backend/target {name!r}. Valid: {sorted(_BACKEND_ALIASES)}"
        )
    return backend


def runtime_identity(name: str) -> RuntimeIdentity:
    return _RUNTIMES[normalize_backend(name)]


def normalize_target(target: str) -> str:
    """Return canonical backend id or remote:<slug> target."""
    if target.startswith("remote:"):
        return target
    return runtime_identity(target).backend_id

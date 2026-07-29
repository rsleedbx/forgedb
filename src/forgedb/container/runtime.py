"""
Runtime selection: set_runtime("docker"|"podman") and local backend routing.

Two local backends on macOS — no silent fallback between them:
    "native-podman"          — Linux native Podman daemon (VM+container in one).
                               Not valid on macOS; raises on activation.
    "lima-rosetta2-podman"   — Lima VZ VM + Podman (macOS default). Runs arm64
                               images natively and amd64 images via Rosetta 2.
                               Requires Lima VM forgedb-lima-rosetta2-podman.
    "lima-qemu-podman"       — Lima QEMU VM + Podman (explicit --target only).
                               Full x86_64 emulation; slower but lossless.
                               Requires Lima VM forgedb-lima-qemu-podman.

Remote hosts are reached the same way as local Lima VMs: SSH socket tunnel for
the Podman API + direct TCP for DB ports.

If the chosen backend is down we fail loudly at activation rather than routing elsewhere.
"""

from __future__ import annotations

import platform
import shutil
import warnings
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from forgedb.container.runtime_identity import (
    BACKEND_LIMA_QEMU_PODMAN,
    BACKEND_LIMA_ROSETTA2_PODMAN,
    BACKEND_NATIVE_PODMAN,
    CONNECTION_LIMA_QEMU_PODMAN,
    CONNECTION_LIMA_ROSETTA2_PODMAN,
    CONNECTION_NATIVE_PODMAN,
    normalize_target,
    runtime_identity,
)

if TYPE_CHECKING:
    from forgedb.core.versions import VersionSpec


# ── Constants ────────────────────────────────────────────────────────────────

QEMU_VM = CONNECTION_LIMA_QEMU_PODMAN
LIMA_VZ_VM = CONNECTION_LIMA_ROSETTA2_PODMAN
LIMA_VMS: frozenset[str] = frozenset({QEMU_VM, LIMA_VZ_VM})
# Back-compat alias for callers that referenced the old constant.
LOCAL_PODMAN_CONNECTION = CONNECTION_NATIVE_PODMAN
_BREW_PODMAN = "/opt/homebrew/bin/podman"

# ── Binary resolution ──────────────────────────────────────────────────────────

_PODMAN_BIN: Optional[str] = None


def podman_bin() -> str:
    """Absolute path to the ``podman`` executable (SSOT for every CLI call).

    MCP servers launched as macOS LaunchAgents inherit a minimal PATH that
    omits ``/opt/homebrew/bin``, so a bare ``subprocess.run(["podman", ...])``
    fails with FileNotFoundError. Resolve the path once — PATH first, then the
    Homebrew default — so every code path works regardless of the launcher's
    PATH. Falls back to ``"podman"`` so Linux / containerized callers (where it
    is already on PATH) are unchanged.
    """
    global _PODMAN_BIN
    if _PODMAN_BIN is None:
        _PODMAN_BIN = shutil.which("podman") or (
            _BREW_PODMAN if Path(_BREW_PODMAN).exists() else "podman"
        )
    return _PODMAN_BIN


# ── Module state ─────────────────────────────────────────────────────────────

_RUNTIME: str = "podman"
_NATIVE_MODE: bool = False
_CONNECTION: Optional[str] = None
# Host used for direct TCP connections to the database container.
# "127.0.0.1" for local (gvproxy maps Mac:port → container),
# VM FQDN for remote (NSG opens port range 30000-30063 for direct access).
# Set by hosts.activate() so every code path (setup, configure, reconnect)
# picks up the right host automatically.
_DB_HOST: str = "127.0.0.1"


def set_connection(conn: Optional[str]) -> None:
    """Set the active Podman/Docker connection for all subsequent container calls.

    Call once at the start of provision() / teardown() / stop() / start()
    after resolving the target.  All container-layer functions read this via
    get_connection() so callers don't have to thread connection= through every
    call site.
    """
    global _CONNECTION
    _CONNECTION = conn


def get_connection() -> Optional[str]:
    """Return the currently active connection name (or None for host default)."""
    return _CONNECTION


def set_db_host(host: str) -> None:
    """Set the direct-TCP host used for DB readiness checks and configure calls.

    Called by ``hosts.activate()`` with the SSH endpoint host so every code
    path (provision, configure, reconnect) uses the correct DB host without
    any per-call threading.

    Local (Podman Machine):  host = "127.0.0.1"  → gvproxy maps Mac:port
    Remote VM:               host = "VM_FQDN"     → NSG opens 30000-30063
    """
    global _DB_HOST
    _DB_HOST = host


def readiness_host() -> str:
    """Return the direct-TCP host for engine readiness / configure checks.

    Returns the value set by the most recent ``hosts.activate()`` call:
    ``"127.0.0.1"`` for local (Podman Machine / Lima) or the VM's public
    FQDN for remote VMs (firewall port range 30000-30063 is open).
    """
    return _DB_HOST


def set_runtime(runtime: str) -> None:
    """Set the container runtime for all subsequent container_* / podman_* calls.

    Valid: "docker", "podman".
    "podman-native" is accepted as a back-compat alias for "podman".
    """
    global _RUNTIME, _NATIVE_MODE
    if runtime == "podman-native":
        # Back-compat: old code that set "podman-native" to bypass Lima VMs.
        # The native-podman backend is now the default on Linux; Lima is macOS only.
        _RUNTIME = "podman"
        _NATIVE_MODE = True
    elif runtime in ("docker", "podman"):
        _RUNTIME = runtime
        _NATIVE_MODE = False
    else:
        raise ValueError(
            f"Unknown runtime {runtime!r}. Valid values: docker, podman"
        )


def get_runtime() -> str:
    return _RUNTIME


def is_native_mode() -> bool:
    return _NATIVE_MODE


def default_target(ver: "VersionSpec | None" = None) -> str:
    """Return the default local backend target.

    Platform model:
        Linux (any arch)  → "native-podman"  (host Podman daemon, no VM)
        macOS             → "lima-rosetta2-podman"  (Lima VZ VM; default for all engines)
        QEMU is available on macOS via explicit --target lima-qemu-podman only.

    The *ver* parameter is accepted for backward compatibility but is no longer
    consulted — the macos_backend spec field is ignored since all engines use the
    Lima VZ backend by default. Pass None or omit it.

    If the chosen backend is down activation fails loudly rather than routing elsewhere.
    """
    if _NATIVE_MODE or platform.system() != "Darwin":
        return BACKEND_NATIVE_PODMAN
    return BACKEND_LIMA_ROSETTA2_PODMAN


def resolve_target(target: str) -> Optional[str]:
    """Convert a target string to a Podman connection name (or None for host).

    Local targets:
        "native-podman"        → None  (host default, no --connection)
        "lima-native-podman"   → None  (back-compat alias for native-podman)
        "lima-qemu-podman"     → "forgedb-lima-qemu-podman"
        "lima-rosetta2-podman" → "forgedb-lima-rosetta2-podman"

    Remote targets (format: "remote:<slug>"):
        "remote:myvm"  → "myvm"  (Podman connection name = first DNS label)
        The caller must have already registered the connection via
        ``RemoteConnection.register_podman_connection()`` or
        ``forgedb setup setup-remote``.
    """
    target = normalize_target(target)
    if target == BACKEND_NATIVE_PODMAN:
        return None
    if target in (BACKEND_LIMA_QEMU_PODMAN, BACKEND_LIMA_ROSETTA2_PODMAN):
        return runtime_identity(target).connection_name
    if target.startswith("remote:"):
        slug = target[len("remote:") :]
        if not slug:
            raise ValueError("remote: target requires a slug, e.g. 'remote:myvm'")
        return slug
    raise ValueError(
        "Unknown target "
        f"{target!r}. Valid canonical targets: "
        "'native-podman', 'lima-qemu-podman', "
        "'lima-rosetta2-podman'; or 'remote:<slug>'"
    )


def default_connection(ver: "VersionSpec | None" = None) -> Optional[str]:
    if ver is not None and (
        getattr(ver, "requires_x86_64v2", False)
        and platform.system() == "Linux"
        and platform.machine() == "aarch64"
    ):
        warnings.warn(
            "This engine requires x86-64-v2 CPU features. "
            "QEMU 7.2+ (user-mode) satisfies them but performance may be degraded.",
            stacklevel=3,
        )

    tgt = default_target()
    return resolve_target(tgt)


def platform_flags(
    ver: "VersionSpec", *, deployment: object | None = None
) -> list[str]:
    """Return the --platform flag for the correct image manifest, or []."""
    if deployment is not None:
        from forgedb.core.versions import Deployment

        amd64_deps = {
            Deployment.LINUX_AMD64,
            Deployment.LINUX_AMD64_ROSETTA_LIMA,
            Deployment.LINUX_AMD64_QEMU_LIMA,
        }
        if deployment in amd64_deps:
            return ["--platform", "linux/amd64"]
        if deployment == Deployment.LINUX_ARM64:
            if getattr(ver, "arm64_native", False):
                return ["--platform", "linux/arm64"]
            return ["--platform", "linux/amd64"]
        return []

    if platform.machine() == "arm64":
        if getattr(ver, "arm64_native", False):
            return ["--platform", "linux/arm64"]
        return ["--platform", "linux/amd64"]
    return []

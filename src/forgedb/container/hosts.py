"""Unified Podman host registry — local and remote.

A *host* is any machine that runs a Podman daemon: the Linux host daemon,
a local Lima VM on macOS, or a remote Linux VM.

    HostSpec     value object describing one host (transport endpoint + podman conn)
    resolve_host derive a HostSpec from --vm (remote) or the local backend
    activate     select the correct Podman transport, register + select the connection

Transport model (AGENTS.md):
- native-podman (Linux): unix:// socket to the host daemon — no SSH, no VM.
- Lima VMs (macOS):      unix:// socket forwarded by limactl — no SSH tunnel.
- Remote VMs:            SSH socket tunnel to the remote Podman API socket.

``activate()`` also sets the DB host via ``set_db_host()`` so readiness checks and
configure calls use the correct direct-TCP endpoint without per-call threading.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import platform
import subprocess
from dataclasses import dataclass
from pathlib import Path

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
from forgedb.container.remote import RemoteConnection
from forgedb.container.runtime import (
    set_connection,
    set_db_host,
    set_runtime,
)

# Fixed host-port range for DB containers on every host (local + remote).
# One contiguous NSG/SG rule covers all engines; local uses the same range.
# DB access is always direct TCP — no SSH port tunnel for DB ports.
HOST_PORT_RANGE: range = range(30000, 30064)
# "30000-30063" — single contiguous cloud-firewall rule covering every engine.
PORT_RANGE_STR: str = f"{HOST_PORT_RANGE.start}-{HOST_PORT_RANGE.stop - 1}"


def host_id_for(vm_name: str) -> str:
    """Stable 8-hex host id from a remote VM name (``local`` for the laptop)."""
    if not vm_name:
        return "local"
    return hashlib.sha256(vm_name.encode()).hexdigest()[:8]


@dataclass(frozen=True)
class HostSpec:
    """One Podman host: its SSH endpoint and the connection name to select."""

    name: str  # registry key / human label
    ssh: dict  # {host, port, user, key_path}
    podman_connection: str  # podman system connection name to register/use
    remote_socket: str  # remote Podman API socket path to forward
    connection_uri: str = ""  # explicit podman connection URI override (e.g. unix://...)
    mac_target: str = BACKEND_NATIVE_PODMAN
    rootful: bool = True
    host_id: str = "local"  # "local" or sha256(vm_name)[:8]
    parent_vm: str = ""  # vm_secrets key (remote only)

    @property
    def is_local(self) -> bool:
        return self.host_id == "local"

    @property
    def deploy_target(self) -> str:
        """Target string fed to versions.detect_deployment().

        Local backends keep their canonical backend id so arch is
        derived from the laptop; remote uses ``remote:<conn>`` so arch is read
        from the remote Podman host.
        """
        if self.is_local:
            return self.mac_target
        return f"remote:{self.podman_connection}"


# ── local host discovery ──────────────────────────────────────────────────────


def _lima_ssh(vm: str) -> dict:
    """Return SSH endpoint for a Lima VM.

    Reads ~/.lima/<vm>/ssh.config directly — limactl show-ssh --format json
    was removed in Lima 2.x. Falls back to limactl show-ssh for older versions.
    """
    from pathlib import Path

    cfg_path = Path.home() / ".lima" / vm / "ssh.config"
    if cfg_path.exists():
        fields: dict[str, str] = {}
        for line in cfg_path.read_text().splitlines():
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                fields[parts[0].lower()] = parts[1].strip().strip('"')
        return {
            "host": fields.get("hostname", "127.0.0.1"),
            "port": int(fields.get("port", 22)),
            "user": fields.get("user", ""),
            "key_path": fields.get("identityfile", ""),
        }

    # Legacy: older Lima versions supported --format json
    out = subprocess.check_output(
        ["limactl", "show-ssh", "--format", "json", vm], text=True
    )
    info = json.loads(out)
    return {
        "host": info.get("hostname", "127.0.0.1"),
        "port": int(info.get("port") or 22),
        "user": info.get("user", ""),
        "key_path": (info.get("identityFiles") or [""])[0],
    }


def _native_podman_socket_uri() -> str:
    """Return the unix:// URI for the local host Podman daemon socket.

    Detection order (first existing path wins):
    1. CONTAINER_HOST / DOCKER_HOST env var, if already a unix:// URI.
    2. Rootful socket: /run/podman/podman.sock
    3. Rootless socket: /run/user/<uid>/podman/podman.sock

    If no socket file exists yet, returns the best-guess path (rootless for
    non-root, rootful for root) so the error surfaces as "Podman not running"
    rather than falling back to an SSH tunnel.
    """
    for env_var in ("CONTAINER_HOST", "DOCKER_HOST"):
        val = os.environ.get(env_var, "")
        if val.startswith("unix://"):
            return val

    rootful = Path("/run/podman/podman.sock")
    if rootful.exists():
        return f"unix://{rootful}"

    uid = os.getuid()
    rootless = Path(f"/run/user/{uid}/podman/podman.sock")
    if rootless.exists():
        return f"unix://{rootless}"

    # Neither socket exists yet — return the appropriate best-guess path.
    # activate() will proceed and Podman will fail with a clear daemon error.
    if uid == 0:
        return f"unix://{rootful}"
    return f"unix://{rootless}"


def _local_host(mac_target: str) -> HostSpec:
    """Build the HostSpec for the local Podman host for *mac_target*.

    Supported backends:
        Linux:  native-podman     — host Podman daemon via unix socket (no SSH, no VM).
        macOS:  lima-rosetta2-podman — Lima VZ VM + Podman (default).
                lima-qemu-podman     — Lima QEMU VM + Podman (explicit --target only).
                native-podman on macOS is not supported — use a Lima backend instead.
    """
    mac_target = normalize_target(mac_target)
    if platform.system() != "Darwin":
        # Linux: talk to the host Podman daemon directly over its unix socket.
        # No SSH tunnel is needed or wanted — see AGENTS.md transport policy.
        uri = _native_podman_socket_uri()
        sock_path = uri.removeprefix("unix://")
        return HostSpec(
            name="forgedb-native-podman",
            # ssh.host = "127.0.0.1" is used by set_db_host() for DB port access only;
            # it is never used to open a Podman API tunnel for native-podman.
            ssh={
                "host": "127.0.0.1",
                "port": 22,
                "user": os.environ.get("USER", ""),
                "key_path": "",
            },
            podman_connection=CONNECTION_NATIVE_PODMAN,
            remote_socket=sock_path,
            connection_uri=uri,
            mac_target=BACKEND_NATIVE_PODMAN,
            host_id="local",
        )

    use_local_ssh = os.getenv("FORGEDB_LOCAL_LIMA_TRANSPORT", "").strip().lower() == "ssh"
    if mac_target == BACKEND_LIMA_QEMU_PODMAN:
        from forgedb.container.runtime import QEMU_VM

        ssh = _lima_ssh(QEMU_VM)
        return HostSpec(
            name="forgedb-lima-qemu-podman",
            ssh=ssh,
            podman_connection=CONNECTION_LIMA_QEMU_PODMAN,
            remote_socket=f"/run/user/{_lima_uid(QEMU_VM)}/podman/podman.sock",
            connection_uri=""
            if use_local_ssh
            else f"unix://{Path.home()}/.lima/{CONNECTION_LIMA_QEMU_PODMAN}/sock/podman.sock",
            mac_target=BACKEND_LIMA_QEMU_PODMAN,
            rootful=False,
            host_id="local",
        )

    if mac_target == BACKEND_LIMA_ROSETTA2_PODMAN:
        from forgedb.container.runtime import LIMA_VZ_VM

        ssh = _lima_ssh(LIMA_VZ_VM)
        return HostSpec(
            name="forgedb-lima-rosetta2-podman",
            ssh=ssh,
            podman_connection=CONNECTION_LIMA_ROSETTA2_PODMAN,
            remote_socket="/run/podman/podman.sock",
            connection_uri=""
            if use_local_ssh
            else f"unix://{Path.home()}/.lima/{CONNECTION_LIMA_ROSETTA2_PODMAN}/sock/podman.sock",
            mac_target=BACKEND_LIMA_ROSETTA2_PODMAN,
            rootful=True,
            host_id="local",
        )

    # native-podman requested on macOS: not supported — Podman Machine was
    # removed. Use --target lima-rosetta2-podman (default) or lima-qemu-podman.
    raise ValueError(
        f"Backend {mac_target!r} is not supported on macOS. "
        "Use --target lima-rosetta2-podman (default) or --target lima-qemu-podman."
    )


def _lima_uid(vm: str) -> int:
    """Return the remote UID inside a Lima VM (for the rootless socket path)."""
    try:
        out = subprocess.check_output(["limactl", "shell", vm, "id", "-u"], text=True)
        return int(out.strip())
    except Exception:
        return 501


# ── remote host discovery ──────────────────────────────────────────────────────


def _remote_host(vm: str) -> HostSpec:
    """Build a HostSpec from a registered vmp secret name or Podman connection name.

    ``vm`` is tried first as an exact secret key.  If that misses (bring-your-own
    hosts register a slug-based key like ``robert-lee-vmp-fancystreet-1234567890``
    while the Podman connection is just ``fancystreet``), fall back to scanning all
    vmp blobs for one whose host slug or FQDN matches ``vm``.  Newest epoch wins
    when multiple blobs match.
    """
    from forgedb.container.remote import _host_slug
    from forgedb.core import local_secrets as lsec

    blob = lsec.read("forgedb", vm)

    # Fallback: match by Podman connection name / host FQDN for BYO hosts.
    if not isinstance(blob, dict):
        candidates = [
            (name, b)
            for name, b in lsec.list_all("forgedb")
            if isinstance(b, dict)
            and b.get("db_type") == "vmp"
            and b.get("host")
            and (_host_slug(b["host"]) == vm or b["host"] == vm)
        ]
        if candidates:
            # Pick the most recently registered blob.
            _name, blob = max(candidates, key=lambda nb: nb[1].get("epoch", 0))

    if not isinstance(blob, dict):
        raise FileNotFoundError(
            f"VM '{vm}' not found. Run 'forgedb setup setup-remote <host>' first."
        )
    resolved_name = blob.get("instance_id") or vm
    host = blob.get("host", "")
    rootful = bool(blob.get("rootful", True))
    uid = int(blob.get("uid", 1000))
    socket = (
        "/run/podman/podman.sock" if rootful else f"/run/user/{uid}/podman/podman.sock"
    )
    return HostSpec(
        name=resolved_name,
        ssh={
            "host": host,
            "port": int(blob.get("port", 22)),
            "user": blob.get("user", ""),
            "key_path": blob.get("key_path", ""),
        },
        podman_connection=host.split(".")[0],
        remote_socket=socket,
        mac_target=BACKEND_NATIVE_PODMAN,
        rootful=rootful,
        host_id=host_id_for(resolved_name),
        parent_vm=resolved_name,
    )


# ── public API ──────────────────────────────────────────────────────────────


def resolve_host(vm: str = "", mac_target: str = BACKEND_NATIVE_PODMAN) -> HostSpec:
    """Resolve a HostSpec from ``--vm`` (remote) or the local backend.

    vm          registered vmp secret name; empty → local host.
    mac_target  local canonical backend id; ignored when *vm* is set.
    """
    if vm:
        return _remote_host(vm)
    return _local_host(mac_target)


def host_from_blob(blob: dict) -> HostSpec:
    """Reconstruct a HostSpec from a conn blob's reachability block (lifecycle)."""
    reach = blob.get("reachability")
    if not isinstance(reach, dict):
        raise SystemExit(
            "Conn blob is incomplete (missing 'reachability') — setup likely failed before "
            "configure finished. For local Podman: run 'teardown --server <instance_id>' to "
            "clean up, then re-run setup."
        )
    host_id = reach.get("host_id", "local")
    mac_target = normalize_target(reach.get("mac_target", BACKEND_NATIVE_PODMAN))

    # For local hosts delegate to _local_host() so that connection_uri is set
    # to the unix socket path (or overridden to SSH by FORGEDB_LOCAL_LIMA_TRANSPORT).
    # Never reconstruct a bare HostSpec for local: that loses connection_uri.
    if host_id == "local":
        return _local_host(mac_target)

    ssh = reach.get("ssh") or {}
    conn = str(reach.get("podman_connection", ""))
    if not conn:
        conn = runtime_identity(mac_target).connection_name or CONNECTION_NATIVE_PODMAN
    return HostSpec(
        name=conn,
        ssh={
            "host": ssh.get("host", "127.0.0.1"),
            "port": int(ssh.get("port", 22)),
            "user": ssh.get("user", ""),
            "key_path": ssh.get("key_path", ""),
        },
        podman_connection=conn,
        remote_socket=ssh.get("remote_socket", "/run/podman/podman.sock"),
        mac_target=mac_target,
        rootful=bool(ssh.get("rootful", True)),
        host_id=host_id,
        parent_vm=reach.get("parent_vm", ""),
    )


def activate(host: HostSpec) -> RemoteConnection:
    """Open the Podman API socket tunnel (or select host daemon) and pick the connection (SSOT).

    Transport model:
    - native-podman (Linux): unix:// host daemon socket — no SSH tunnel, no named connection.
      set_connection(None) so CLI/SDK use the host default, matching resolve_target().
    - Lima VMs (macOS):      unix:// forwarded by limactl — no SSH tunnel.
    - Remote VMs:            SSH socket tunnel; named connection registered.

    Sets the direct-TCP DB host via ``set_db_host()``:
    - Local (native-podman / Lima): ``"127.0.0.1"`` — gvproxy / host maps the port.
    - Remote VM: the VM's public FQDN — NSG opens port range 30000-30063.
    """
    rc = RemoteConnection(
        host.ssh["host"],
        user=host.ssh.get("user") or None,
        key_path=host.ssh.get("key_path") or None,
        rootful=host.rootful,
        port=int(host.ssh.get("port", 22)),
        conn_name=host.podman_connection,
        remote_socket=host.remote_socket,
        connection_uri=host.connection_uri or None,
    )

    is_native = host.mac_target == BACKEND_NATIVE_PODMAN and host.is_local

    if host.connection_uri:
        print(
            f"==> Podman transport: local unix socket ({host.connection_uri})",
            file=sys.stderr,
        )
    elif host.is_local:
        if os.getenv("FORGEDB_LOCAL_LIMA_TRANSPORT", "").strip().lower() == "ssh":
            print("==> Podman transport: local SSH tunnel (FORGEDB_LOCAL_LIMA_TRANSPORT=ssh)", file=sys.stderr)
        else:
            print("==> Podman transport: local SSH tunnel", file=sys.stderr)
    else:
        print("==> Podman transport: remote SSH tunnel", file=sys.stderr)

    if not host.connection_uri:
        rc.ensure_socket_tunnel()

    if is_native:
        # native-podman uses the host default — no named connection to register.
        # set_connection(None) matches resolve_target("native-podman") → None.
        set_connection(None)
    else:
        rc.register_podman_connection()
        set_connection(rc.connection_name)

    set_db_host(host.ssh["host"])
    set_runtime("podman")
    return rc


def select_local_connection(target: str = "") -> None:
    """Select a local Podman connection with no SSH tunnel (degraded/local fallback).

    Used when no reachability.ssh block is available (test-path blobs written
    without SSH metadata, rebuild-after-secret-wipe). Happy-path callers use
    activate(HostSpec) instead.
    """
    from forgedb.container.runtime import default_target, resolve_target
    set_connection(resolve_target(normalize_target(target) or default_target()))
    set_runtime("podman")


def ssh_blob(host: HostSpec) -> dict:
    """Reachability.ssh sub-dict persisted in the conn blob for re-activation."""
    return {
        "host": host.ssh.get("host", ""),
        "port": int(host.ssh.get("port", 22)),
        "user": host.ssh.get("user", ""),
        "key_path": host.ssh.get("key_path", ""),
        "remote_socket": host.remote_socket,
        "rootful": host.rootful,
    }

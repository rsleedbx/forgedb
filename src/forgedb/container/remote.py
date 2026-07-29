"""
forgedb.container.remote — Remote Podman host management via SSH.

Architecture mirrors Lima VMs: a local Unix socket is forwarded from the
remote Podman API socket over SSH, so docker-py and subprocess CLI both
work transparently against the remote host with zero code changes.

  Local machine                        Remote host
  ──────────────────────────────────────────────────────────────
  docker-py → /tmp/forgedb-<slug>.sock  ──SSH─L──▶  /run/user/<uid>/podman/podman.sock
  CLI       → podman --connection <vm-name>  ──SSH──▶  podman daemon
  DB port   → 127.0.0.1:<local_port>   ──SSH─L──▶  127.0.0.1:<container_port>

Usage pattern
-------------
    rc = RemoteConnection("myvm.example.com", user="ubuntu", key_path="~/.ssh/id_rsa")
    rc.ensure_socket_tunnel()      # starts SSH -L in background
    set_connection(rc.connection_name)  # thread through forgedb
    set_runtime("podman")
    # … provision, configure, etc. …
    local_port = rc.forward_port(3306)   # SSH tunnel for DB access
    rc.close()                     # kill all tunnels
"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional


# ── slug helpers ──────────────────────────────────────────────────────────────


def _host_slug(host: str, max_len: int = 0) -> str:
    """Derive a DNS-safe slug from a hostname or IP (first label for FQDNs).

    max_len=0 means no truncation (used for Podman connection names so the
    full VM name is used and `podman --connection <vm-name>` works).
    max_len>0 truncates for use in container/volume names (63-char DNS label
    limit; typically max_len=12).

    Examples:
        "myvm.example.com"                              → "myvm"
        "forgedb-podman-vm-vm-centralus-1779207800..."  → "forgedb-podman-vm-vm-centralus-1779207800"
        "10.0.1.42"                                     → "10-0-1-42"
    """
    # Detect IPv4 addresses (all labels are numeric) — replace dots with hyphens
    parts = host.split(".")
    if all(p.isdigit() for p in parts):
        raw = "-".join(parts)
    else:
        # Use only the first label for FQDNs (matches Azure VM / cloudapp DNS label)
        raw = parts[0]
    slug = re.sub(r"[^a-z0-9-]", "-", raw.lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)
    slug = slug or "remote"
    return slug[:max_len] if max_len else slug


# ── connection naming ─────────────────────────────────────────────────────────

# Prefix for SSH-forwarded socket files only (not the podman connection name).
REMOTE_SOCKET_PREFIX = "forgedb-remote-"


def connection_name_for(host: str) -> str:
    """Return the Podman connection name for a remote host."""
    return _host_slug(host)


def socket_path_for_connection(conn: str) -> Path:
    """Return the local Unix socket path for a remote Podman connection."""
    return Path(f"/tmp/{REMOTE_SOCKET_PREFIX}{conn}.sock")


def socket_path_for(host: str) -> Path:
    """Return the local Unix socket path used for docker-py connectivity."""
    return socket_path_for_connection(connection_name_for(host))


def is_remote_connection(conn: Optional[str]) -> bool:
    """True if *conn* is a forgedb remote connection name."""
    from forgedb.container.runtime import LIMA_VMS
    from forgedb.container.runtime_identity import (
        CONNECTION_NATIVE_PODMAN,
        CONNECTION_LIMA_NATIVE_PODMAN,  # back-compat alias
        CONNECTION_LIMA_QEMU_PODMAN,
        CONNECTION_LIMA_ROSETTA2_PODMAN,
    )

    local = LIMA_VMS | frozenset(
        {
            CONNECTION_NATIVE_PODMAN,
            CONNECTION_LIMA_NATIVE_PODMAN,  # old name still accepted
            CONNECTION_LIMA_QEMU_PODMAN,
            CONNECTION_LIMA_ROSETTA2_PODMAN,
        }
    )
    return bool(conn and conn not in local)


# ── SSH process registry ──────────────────────────────────────────────────────

# pid → (host, description)
_TUNNELS: dict[int, tuple[str, str]] = {}


def _ssh_base(
    host: str, user: str, key_path: Optional[str], port: int = 22
) -> list[str]:
    cmd = [
        "ssh",
        # forgedb provisions VMs it owns; skip host-key verification so
        # recreated VMs (same FQDN, new key) connect without manual cleanup.
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=10",
    ]
    if port and port != 22:
        cmd += ["-p", str(port)]
    if key_path:
        cmd += ["-i", str(Path(key_path).expanduser())]
    cmd.append(f"{user}@{host}")
    return cmd


def _kill_tunnel(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    _TUNNELS.pop(pid, None)


def close_all_tunnels(host: Optional[str] = None) -> None:
    """Kill all background SSH tunnels, optionally filtered by host."""
    for pid, (h, _) in list(_TUNNELS.items()):
        if host is None or h == host:
            _kill_tunnel(pid)


# ── RemoteConnection ──────────────────────────────────────────────────────────


class RemoteConnection:
    """Manage SSH socket tunnels and Podman connection registration for one host.

    Parameters
    ----------
    host        Remote hostname or IP address.
    user        SSH username (default: current OS user).
    key_path    Path to SSH private key (optional; uses agent/default if omitted).
    rootful     If True, connect to the rootful socket ``/run/podman/podman.sock``
                (requires the remote Podman service to run as root).
                If False (default), connect to the rootless user socket at
                ``/run/user/<uid>/podman/podman.sock``.
    uid         Remote UID for the rootless socket path (default: 1000).
    """

    def __init__(
        self,
        host: str,
        user: Optional[str] = None,
        key_path: Optional[str] = None,
        rootful: bool = False,
        uid: int = 1000,
        port: int = 22,
        conn_name: Optional[str] = None,
        remote_socket: Optional[str] = None,
        connection_uri: Optional[str] = None,
    ) -> None:
        self.host = host
        self.user = user or os.environ.get("USER", "ubuntu")
        self.key_path = key_path
        self.rootful = rootful
        self.uid = uid
        self.port = port
        # Explicit overrides used by the local Podman Machine host (which SSHes
        # to 127.0.0.1:<machine-port> as root and forwards /run/podman/podman.sock).
        self._conn_name = conn_name
        self._remote_socket = remote_socket
        self._connection_uri = connection_uri

        self._socket_tunnel_pid: Optional[int] = None
        self._port_tunnels: dict[int, int] = {}  # remote_port → local_port

    # ── derived names ─────────────────────────────────────────────────────────

    @property
    def slug(self) -> str:
        """Short slug (≤12 chars) for embedding in container/volume names."""
        return _host_slug(self.host, max_len=12)

    @property
    def connection_name(self) -> str:
        return self._conn_name or connection_name_for(self.host)

    @property
    def local_socket_path(self) -> Path:
        # Key the local socket by connection name (not host) so multiple hosts
        # that share an SSH host:port (e.g. the local Podman Machine) do not
        # collide on the forwarded socket path.
        return socket_path_for_connection(self.connection_name)

    @property
    def remote_socket_path(self) -> str:
        if self._remote_socket:
            return self._remote_socket
        if self.rootful:
            return "/run/podman/podman.sock"
        return f"/run/user/{self.uid}/podman/podman.sock"

    # ── socket tunnel ─────────────────────────────────────────────────────────

    def _socket_alive(self) -> bool:
        """Return True if the local socket file exists and accepts connections."""
        import socket as _sock

        sock = self.local_socket_path
        if not sock.exists():
            return False
        try:
            s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect(str(sock))
            s.close()
            return True
        except OSError:
            return False

    def ensure_socket_tunnel(self, timeout: float = 15.0) -> Path:
        """Forward the remote Podman API socket to ``local_socket_path``.

        Starts ``ssh -fNL /tmp/forgedb-<slug>.sock:<remote_socket> user@host``
        as a background process.  Idempotent — if the socket file exists AND
        accepts connections, the tunnel is assumed healthy and no new process is
        started.  A stale socket file (file exists but connection refused) is
        removed and a new tunnel is started.

        Returns the local socket path suitable for docker-py ``base_url``.
        """
        sock = self.local_socket_path

        if self._socket_alive():
            return sock

        # Remove stale socket file before starting a new tunnel
        if sock.exists():
            sock.unlink(missing_ok=True)

        cmd = _ssh_base(self.host, self.user, self.key_path, self.port) + [
            "-fNL",
            f"{sock}:{self.remote_socket_path}",
        ]

        proc = subprocess.Popen(cmd, start_new_session=True)
        _TUNNELS[proc.pid] = (self.host, f"socket→{sock}")
        self._socket_tunnel_pid = proc.pid

        # Wait for the socket file to appear and accept connections
        deadline = time.monotonic() + timeout
        while not self._socket_alive():
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Podman socket tunnel to {self.host!r} did not appear "
                    f"within {timeout}s at {sock}.\n"
                    f"Ensure: (1) SSH access works, "
                    f"(2) podman.socket is enabled on the remote "
                    f"(run 'forgedb setup setup-remote {self.host}')."
                )
            time.sleep(0.3)

        # Evict any stale docker-py client cached against this socket path
        from forgedb.container.client import invalidate_client
        from forgedb.container.runtime import get_connection

        invalidate_client(get_connection())

        return sock

    def socket_url(self) -> str:
        """Return the docker-py ``base_url`` for this remote connection."""
        return f"unix://{self.local_socket_path}"

    # ── port forwarding ───────────────────────────────────────────────────────

    def forward_port(self, remote_port: int, local_port: int = 0) -> int:
        """Forward *remote_port* on the container to a local port.

        If *local_port* is 0, a free ephemeral port is chosen automatically.
        Returns the local port number.

        The SSH tunnel binds ``127.0.0.1:<local_port>`` locally and forwards
        to ``127.0.0.1:<remote_port>`` on the remote host.

        Used for the Podman API socket tunnel only — DB port access is direct
        TCP (gvproxy locally, NSG-opened port range on remote VMs).
        """
        if remote_port in self._port_tunnels:
            return self._port_tunnels[remote_port]

        if local_port == 0:
            from forgedb.container.ports import find_free_port

            local_port = find_free_port()

        import socket as _sock

        # If the local port is already listening (tunnel left over from a previous
        # run), reuse it — trying to bind again would produce "Address already in
        # use" from SSH and the new process would exit immediately.
        def _port_reachable(p: int) -> bool:
            try:
                with _sock.create_connection(("127.0.0.1", p), timeout=1):
                    return True
            except OSError:
                return False

        if _port_reachable(local_port):
            self._port_tunnels[remote_port] = local_port
            print(
                f"==> SSH port forward: 127.0.0.1:{local_port} → "
                f"{self.host} [127.0.0.1:{remote_port}]  [reusing existing tunnel]",
                file=sys.stderr,
            )
            return local_port

        cmd = _ssh_base(self.host, self.user, self.key_path, self.port) + [
            "-fNL",
            f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}",
        ]
        proc = subprocess.Popen(cmd, start_new_session=True)
        _TUNNELS[proc.pid] = (self.host, f"port 127.0.0.1:{local_port}→{remote_port}")
        self._port_tunnels[remote_port] = local_port

        # Brief wait for the local port to become available
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                with _sock.create_connection(("127.0.0.1", local_port), timeout=1):
                    break
            except OSError:
                time.sleep(0.3)

        print(
            f"==> SSH port forward: 127.0.0.1:{local_port} → "
            f"{self.host} [127.0.0.1:{remote_port}]",
            file=sys.stderr,
        )
        return local_port

    # ── Podman connection registration ────────────────────────────────────────

    def _current_default_connection(self) -> str:
        """Return the name of the current global default Podman connection, or ''."""
        from forgedb.container.runtime import podman_bin

        out = subprocess.run(
            [podman_bin(), "system", "connection", "list", "--format", "{{.Name}}\t{{.Default}}"],
            capture_output=True,
            text=True,
        )
        for line in out.stdout.splitlines():
            name, _, is_def = line.partition("\t")
            if is_def.strip().lower() == "true":
                return name.strip()
        return ""

    def _registered_uri(self) -> str:
        """Return the URI currently registered for this connection name, or ''."""
        from forgedb.container.runtime import podman_bin

        out = subprocess.run(
            [podman_bin(), "system", "connection", "list", "--format", "{{.Name}}\t{{.URI}}"],
            capture_output=True,
            text=True,
        )
        for line in out.stdout.splitlines():
            name, _, uri = line.partition("\t")
            if name.strip() == self.connection_name:
                return uri.strip()
        return ""

    def register_podman_connection(self) -> None:
        """Add this host to Podman's connection registry (idempotent).

        Registers the host slug (first DNS label) via ``podman system connection add``
        so ``podman --connection <slug>`` works for CLI commands.

        For local unix:// connections the registration is skipped entirely when
        the connection already exists with the same URI — there is no SSH host key
        to invalidate so the remove+add cycle is pure overhead.

        For SSH connections the remove+add is always performed so stale host-key
        entries from a previous VM with the same FQDN (e.g., after teardown+recreate)
        do not cause SSH handshake failures.

        Preserves the global default connection: captures it before remove and
        restores it after add so forgedb never silently clobbers the user's chosen
        default (e.g. forgedb-lima-rosetta2-podman) with Podman's fallback default.
        """
        from forgedb.container.runtime import podman_bin

        # Local unix:// fast path: skip remove+add entirely when already registered
        # with the same URI — no SSH keys to rotate, no churn on the default.
        if self._connection_uri and self._registered_uri() == self._connection_uri:
            print(
                f"==> Registered Podman connection {self.connection_name!r} → {self.host}",
                file=sys.stderr,
            )
            return

        # Snapshot the current default before we touch the registry.
        prev_default = self._current_default_connection()

        # Remove any stale registration unconditionally — the cost is tiny.
        subprocess.run(
            [podman_bin(), "system", "connection", "remove", self.connection_name],
            capture_output=True,
        )
        if self._connection_uri:
            subprocess.check_call(
                [podman_bin(), "system", "connection", "add", self.connection_name, self._connection_uri]
            )
        else:
            # Remove stale host key from ~/.ssh/known_hosts so Podman's SSH client
            # doesn't reject the new VM's key after a teardown+recreate cycle.
            subprocess.run(
                ["ssh-keygen", "-R", self.host],
                capture_output=True,
            )

            port_seg = f":{self.port}" if self.port and self.port != 22 else ""
            ssh_uri = f"ssh://{self.user}@{self.host}{port_seg}{self.remote_socket_path}"
            key_args = (
                [f"--identity={Path(self.key_path).expanduser()}"] if self.key_path else []
            )
            subprocess.check_call(
                [podman_bin(), "system", "connection", "add"]
                + key_args
                + [self.connection_name, ssh_uri]
            )

        # Restore the default that existed before our remove — best-effort.
        if prev_default:
            subprocess.run(
                [podman_bin(), "system", "connection", "default", prev_default],
                capture_output=True,
            )

        print(
            f"==> Registered Podman connection {self.connection_name!r} → {self.host}",
            file=sys.stderr,
        )

    def remove_podman_connection(self) -> None:
        """Remove this host from Podman's connection registry."""
        from forgedb.container.runtime import podman_bin

        subprocess.run(
            [podman_bin(), "system", "connection", "remove", self.connection_name],
            capture_output=True,
        )

    # ── target string (for container_names / blob) ───────────────────────────

    @property
    def target(self) -> str:
        """The target string to use in container_names() — ``"remote-<slug>"``."""
        return f"remote-{self.slug}"

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def close(self) -> None:
        """Kill all SSH tunnels for this host."""
        close_all_tunnels(self.host)
        self._socket_tunnel_pid = None
        self._port_tunnels.clear()
        # Clean up stale socket file
        try:
            self.local_socket_path.unlink(missing_ok=True)
        except OSError:
            pass

    def __enter__(self) -> "RemoteConnection":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"RemoteConnection(host={self.host!r}, user={self.user!r}, "
            f"target={self.target!r})"
        )

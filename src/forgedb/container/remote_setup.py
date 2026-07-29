"""
forgedb.container.remote_setup — Install and configure Podman on a remote Linux VM.

Supports Ubuntu/Debian and Fedora/RHEL/Rocky/AlmaLinux.  After installation,
enables the rootless podman.socket systemd unit so the Podman API is always
available on login, and registers the connection in the local Podman config.

Typical flow
------------
    from forgedb.container.remote_setup import setup_remote

    setup_remote(
        host="10.0.1.42",
        user="ubuntu",
        key_path="~/.ssh/forgedb_rsa",
    )
    # → installs Podman, enables socket, registers connection,
    #   prints a summary including the exact target string to use.

All host configuration (install Podman + enable the API socket) is performed by
the idempotent ``container/host_setup/podman.yml`` Ansible playbook, invoked
through the typed ``run_playbook`` contract.  Only the local connection
registration and verification remain Python.
"""
from __future__ import annotations

import subprocess
from typing import Optional

from forgedb.container.remote import RemoteConnection


# ── remote command helpers ────────────────────────────────────────────────────

def _ssh_run(
    rc: RemoteConnection,
    cmd: str,
    *,
    check: bool = True,
    capture: bool = False,
) -> subprocess.CompletedProcess:
    """Run a shell command on the remote host via SSH."""
    from forgedb.container.remote import _ssh_base
    ssh = _ssh_base(rc.host, rc.user, rc.key_path)
    full = ssh + [cmd]
    if capture:
        return subprocess.run(full, capture_output=True, text=True, check=check)
    return subprocess.run(full, check=check)


# ── main entry point ──────────────────────────────────────────────────────────

def setup_remote(
    host: str,
    *,
    user: Optional[str] = None,
    key_path: Optional[str] = None,
    rootful: bool = True,
    uid: int = 1000,
    port: int = 22,
    skip_install: bool = False,
) -> RemoteConnection:
    """Install Podman on *host* and register it as a forgedb remote connection.

    Parameters
    ----------
    host        Remote hostname or IP.
    user        SSH username (default: current $USER).
    key_path    SSH private key path (optional).
    rootful     Use the rootful Podman API socket (default: True, matching the
                native macOS Podman Machine which also runs rootful).  Rootful
                is required for DB2 and Informix (suid mounts, IPC).  A
                ``podman`` group is created so the SSH user can access the
                socket without running as root.
    uid         UID for the rootless socket path (only used when rootful=False).
    skip_install
                Skip the package installation step (useful if Podman is
                already installed and you only want to enable the socket
                and register the connection).

    Returns
    -------
    RemoteConnection
        Ready-to-use connection object.  Call ``rc.ensure_socket_tunnel()``
        to open the local Unix socket proxy and start using forgedb commands.
    """
    rc = RemoteConnection(host, user=user, key_path=key_path, rootful=rootful, uid=uid, port=port)
    print(f"==> [remote-setup] Connecting to {rc.user}@{rc.host} ...")

    # ── install Podman + enable the API socket via Ansible ───────────────────
    # podman.yml is idempotent and replaces the former bash heredocs:
    #   wait_for_connection   ← _wait_for_ssh polling loop
    #   ansible_facts.os_family ← _detect_os
    #   apt/dnf (state=present) ← _INSTALL_DEBIAN / _INSTALL_RHEL
    #   group+user+meta:reset_connection+systemd ← the two-session rootful workaround
    from forgedb.container.host_setup._run import PodmanHostVars, run_playbook
    from forgedb.container.hosts import HostSpec

    spec = HostSpec(
        name=rc.host,
        ssh={
            "host": rc.host,
            "port": rc.port,
            "user": rc.user,
            "key_path": rc.key_path or "",
        },
        podman_connection=rc.connection_name,
        remote_socket=(
            "/run/podman/podman.sock" if rootful
            else f"/run/user/{uid}/podman/podman.sock"
        ),
        rootful=rootful,
        host_id="local",
    )
    print(f"==> [remote-setup] Installing Podman via Ansible ({'rootful' if rootful else 'rootless'}) ...")
    run_playbook("podman.yml", spec,
                 PodmanHostVars(rootful=rootful, uid=uid, skip_install=skip_install))
    print("==> [remote-setup] podman.socket active")

    # ── verify ────────────────────────────────────────────────────────────────
    r = _ssh_run(rc, "podman --version", capture=True, check=False)
    version = (r.stdout or "").strip()
    print(f"==> [remote-setup] Podman on {host}: {version}")

    # ── register local Podman connection ──────────────────────────────────────
    rc.register_podman_connection()

    # ── print usage summary ───────────────────────────────────────────────────
    print()
    print("=" * 60)
    print(f"  Remote Podman host ready: {host}")
    print(f"  Podman connection name:   {rc.connection_name}")
    print(f"  Container target string:  {rc.target}")
    print(f"  Local socket (docker-py): {rc.local_socket_path}")
    print()
    print("  To run a container on this host:")
    print(f"    forgedb provision --target remote:{rc.slug} ...")
    print()
    print("  Or in Python:")
    print("    from forgedb.container.remote import RemoteConnection")
    print(f"    rc = RemoteConnection({host!r}, user={rc.user!r})")
    print("    rc.ensure_socket_tunnel()")
    print("    set_connection(rc.connection_name)")
    print("=" * 60)
    print()

    return rc


def register_remote_host(
    host: str,
    *,
    scope: str,
    user_prefix: str,
    user: str = "",
    key_path: str = "",
    rootful: bool = True,
    uid: int = 1000,
    skip_install: bool = False,
    maven_proxy: str = "",
) -> dict[str, object]:
    """Install Podman on *host*, register the connection, and write a vmp secret.

    SSOT for the ``forgedb setup setup-remote`` flow so the CLI and MCP share it.
    If *host* is a bare name (no dots) that matches an existing Podman system
    connection, it is resolved to the underlying SSH host/user/port and the
    connection name is reused as the secret key. Returns the vmp blob written.
    """
    import json
    import subprocess
    import time
    from urllib.parse import urlparse

    from forgedb.container.remote import _host_slug
    from forgedb.core import local_secrets as lsec
    from forgedb.core.names import CONVENTION

    connection_name_key = ""
    resolved_port = 22
    if "." not in host:
        try:
            result = subprocess.run(
                ["podman", "system", "connection", "list", "--format", "json"],
                capture_output=True, text=True, check=False,
            )
            for conn in json.loads(result.stdout or "[]"):
                if conn.get("Name") == host:
                    parsed = urlparse(conn.get("URI", ""))
                    if parsed.hostname:
                        connection_name_key = host
                        user = user or parsed.username or ""
                        resolved_port = parsed.port or 22
                        host = parsed.hostname
                    break
        except Exception:
            pass

    # Podman's Go SSH client cannot use the macOS SSH agent — fall back to a
    # discovered keypair when resolving from a connection name without a key.
    if connection_name_key and not key_path:
        from forgedb.clouds.azure_vm.ssh import find_ssh_keypair
        _, privkey = find_ssh_keypair()
        key_path = privkey or ""

    setup_remote(
        host,
        user=user or None,
        key_path=key_path or None,
        rootful=rootful,
        uid=uid,
        port=resolved_port,
        skip_install=skip_install,
    )

    epoch = int(time.time())
    if connection_name_key:
        vm_instance_id = connection_name_key
    else:
        vm_instance_id = CONVENTION.db_names(
            user_prefix, "vmp", _host_slug(host), epoch).server

    blob = {
        "instance_id":  vm_instance_id,
        "name":         vm_instance_id,
        "db_type":      "vmp",
        "cloud":        "byo",
        "host":         host,
        "port":         resolved_port,
        "user":         user or "",
        "key_path":     key_path or "",
        "podman":       True,
        "rootful":      rootful,
        "epoch":        epoch,
        "remove_after": "",
        "maven_proxy":  maven_proxy.strip().rstrip("/"),
    }
    lsec.write(scope, vm_instance_id, blob)
    return blob


def verify_remote(host: str, *, user: Optional[str] = None,
                  key_path: Optional[str] = None) -> dict[str, str]:
    """Check Podman version and socket status on a remote host.

    Returns a dict with keys: ``version``, ``socket_path``, ``socket_active``.
    """
    import os
    rc = RemoteConnection(host, user=user or os.environ.get("USER", "ubuntu"),
                          key_path=key_path)

    r_ver = _ssh_run(rc, "podman --version 2>/dev/null || echo NOT_INSTALLED",
                     capture=True, check=False)
    version = (r_ver.stdout or "").strip()

    r_sock = _ssh_run(
        rc,
        '[ -S "/run/user/$(id -u)/podman/podman.sock" ] && echo yes || echo no',
        capture=True, check=False,
    )
    socket_active = (r_sock.stdout or "").strip() == "yes"
    socket_path = f"/run/user/{rc.uid}/podman/podman.sock"

    return {
        "host": host,
        "version": version,
        "socket_path": socket_path,
        "socket_active": str(socket_active),
    }

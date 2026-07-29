"""
Docker SDK client cache, CLI command-prefix builder, container state helper.

Uses the Docker Engine HTTP API which both Docker and Podman implement.

Lima VMs use explicit socket URLs to bypass any default-connection mismatch.
On Linux, native-podman uses docker.from_env() (host daemon socket).
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from forgedb.container.runtime import (
    QEMU_VM,
    LIMA_VZ_VM,
    get_connection,
    get_runtime,
    podman_bin,
)

if TYPE_CHECKING:
    import docker as _docker_t


_CLIENT_CACHE: dict[Optional[str], "_docker_t.DockerClient"] = {}


def _socket_url(connection: Optional[str]) -> Optional[str]:
    """Map a Podman connection name to a docker-py socket URL, or None to use docker.from_env().

    Lima VMs (QEMU and VZ/Rosetta2) resolve to local Unix sockets forwarded by limactl.
    native-podman on Linux: returns None so docker.from_env() uses the host daemon socket.
    Remote connections resolve to the SSH-forwarded local Unix socket managed
    by RemoteConnection.ensure_socket_tunnel().
    """
    if connection in (QEMU_VM, LIMA_VZ_VM):
        return f"unix://{Path.home()}/.lima/{connection}/sock/podman.sock"
    # Remote connections: socket is forwarded by RemoteConnection.ensure_socket_tunnel()
    # to /tmp/forgedb-remote-<conn>.sock — use that path directly.
    if connection:
        from forgedb.container.remote import (
            is_remote_connection,
            socket_path_for_connection,
        )

        if is_remote_connection(connection):
            sock = socket_path_for_connection(connection)
            if sock.exists():
                return f"unix://{sock}"
    return None


def invalidate_client(connection: Optional[str]) -> None:
    """Evict the cached client for *connection* (e.g. after a new socket tunnel)."""
    url = _socket_url(connection)
    _CLIENT_CACHE.pop(url, None)


def client(connection: Optional[str]) -> "_docker_t.DockerClient":
    """Return a cached DockerClient for the given connection."""
    import docker

    url = _socket_url(connection)
    if url not in _CLIENT_CACHE:
        _CLIENT_CACHE[url] = (
            docker.DockerClient(base_url=url, timeout=600)
            if url
            else docker.from_env(timeout=600)
        )
    return _CLIENT_CACHE[url]


def streaming_client(connection: Optional[str]) -> "_docker_t.DockerClient":
    """Return an uncached DockerClient with no read timeout for log streaming.

    The standard client uses timeout=600 which kills log streams when a
    container is silent for >600 s (e.g. Spark downloading JARs).  Streaming
    clients are NOT cached so each call returns a fresh instance.
    """
    import docker
    from docker.utils import kwargs_from_env

    url = _socket_url(connection)
    if url:
        return docker.DockerClient(base_url=url, timeout=None)
    # Equivalent to docker.from_env(timeout=None): resolve DOCKER_HOST/TLS from
    # the environment, but with no read timeout so log streams aren't killed.
    return docker.DockerClient(timeout=None, **kwargs_from_env())


def cli_base(connection: Optional[str]) -> list[str]:
    """Build the container CLI command prefix for the active runtime.

    Docker: ["docker"]
    Podman: ["podman", "--connection", <name>] for Lima VMs and remote hosts;
            ["podman"] for Linux native-podman (host daemon, no connection flag needed).
    """
    if get_runtime() == "docker":
        return ["docker"]
    cmd = [podman_bin()]
    if connection:
        cmd += ["--connection", connection]
    return cmd


def container_state(name: str) -> str:
    """Return container status string, or '' if the container does not exist.

    Uses the CLI (``podman inspect``) as the primary path so the result is
    correct even when the docker-py REST-API socket is stale (e.g. after a
    Podman Machine restart without gvproxy).
    """
    cmd = cli_base(get_connection()) + [
        "inspect",
        "--type",
        "container",
        "--format",
        "{{.State.Status}}",
        name,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def container_exit_code(name: str) -> int | None:
    """Return the exit code of an exited container, or None if running/not found."""
    cmd = cli_base(get_connection()) + [
        "inspect",
        "--type",
        "container",
        "--format",
        "{{.State.ExitCode}}",
        name,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return None
    try:
        return int(r.stdout.strip())
    except (ValueError, TypeError):
        return None

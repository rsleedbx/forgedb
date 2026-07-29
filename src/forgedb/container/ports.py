"""
Host TCP port helpers: dynamic port allocation + availability checks.
"""

from __future__ import annotations

import socket


def find_free_port() -> int:
    """Return a free TCP port via bind-to-zero / OS assignment."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def _ports_from_active_bindings(ctr: object) -> set[int]:
    """Extract host ports from ctr.ports (populated for running containers only).

    The Docker-compat API returns ``None`` per port entry for stopped containers,
    so this function naturally yields an empty set for them.
    """
    result: set[int] = set()
    for binding_list in (getattr(ctr, "ports", None) or {}).values():
        for binding in binding_list or []:
            hp = binding.get("HostPort")
            if hp:
                try:
                    result.add(int(hp))
                except ValueError:
                    pass
    return result


def _ports_from_hostconfig(ctr: object) -> set[int]:
    """Extract host ports from HostConfig.PortBindings (always populated).

    Used for stopped/exited containers whose ``ctr.ports`` entries are ``None``.
    Returns an empty set on any read failure so callers are never interrupted.
    """
    try:
        pb = (getattr(ctr, "attrs", {}).get("HostConfig") or {}).get("PortBindings") or {}
        result: set[int] = set()
        for bindings in pb.values():
            for binding in bindings or []:
                hp = binding.get("HostPort")
                if hp:
                    try:
                        result.add(int(hp))
                    except ValueError:
                        pass
        return result
    except Exception:
        return set()


def _podman_host_ports() -> set[int]:
    """Return every host port in use by any container on the active Podman connection.

    Two sources are combined so the result is complete regardless of container state:

    - Running containers: ``ctr.ports`` via ``_ports_from_active_bindings()``.
    - Stopped containers: ``HostConfig.PortBindings`` via ``_ports_from_hostconfig()``.

    The guarantee: a port belonging to ANY container — running or stopped, and
    whether or not its conn blob still exists — is never returned as free by
    ``find_free_podman_port`` or ``prefer_port_or_find_free``.
    """
    from forgedb.container.client import client
    from forgedb.container.runtime import get_connection

    used_ports: set[int] = set()
    for ctr in client(get_connection()).containers.list(all=True):
        used_ports |= _ports_from_active_bindings(ctr)
        if getattr(ctr, "status", "") != "running":
            used_ports |= _ports_from_hostconfig(ctr)
    return used_ports


def container_configured_port(container_name: str, container_port: int) -> int:
    """Return the configured host port for a named container (running or stopped).

    Reads ``HostConfig.PortBindings`` which is populated even when the container
    is stopped.  Returns ``0`` if the container does not exist, has no mapping,
    or the mapping cannot be read.
    """
    from forgedb.container.client import client
    from forgedb.container.runtime import get_connection

    try:
        docker_client = client(get_connection())
        ctr = docker_client.containers.get(container_name)
        pb = (ctr.attrs.get("HostConfig") or {}).get("PortBindings") or {}
        key = f"{container_port}/tcp"
        for binding in pb.get(key) or []:
            hp = binding.get("HostPort")
            if hp:
                return int(hp)
    except Exception:
        pass
    return 0


def prefer_port_or_find_free(preferred: int, port_range: range) -> int:
    """Return ``preferred`` if it is free and inside ``port_range``; otherwise allocate.

    Used when a port was previously assigned to a container or recorded in the
    conn blob — we want to keep it stable so third-party consumers (LFC
    pipelines, UC connections, sqlcli configs) do not need updating.  The port
    only changes when ``preferred`` is taken by a *different* container or is
    outside the managed range.
    """
    if preferred and preferred in port_range:
        try:
            used = _podman_host_ports()
        except Exception:
            used = set()
        if preferred not in used:
            return preferred
    return find_free_podman_port(port_range)


def find_free_podman_port(port_range: range | None = None) -> int:
    """Return the first host port in ``port_range`` not used by any container.

    Calls ``_podman_host_ports()`` to build an exclusion set that covers both
    running containers (via ``ctr.ports``) and stopped containers (via
    ``HostConfig.PortBindings``).  A port belonging to any container — regardless
    of whether the conn blob for it still exists — is never returned.

    Falls back to socket-based allocation (``find_free_port``) when
    ``_podman_host_ports()`` raises (e.g. Podman daemon unreachable).
    """
    try:
        used_ports = _podman_host_ports()
    except Exception as exc:
        print(
            f"    [port] could not inspect Podman host ports ({exc}); "
            "falling back to socket allocation"
        )
        used_ports = set()

    if port_range is not None:
        for port in port_range:
            if port not in used_ports:
                return port
        raise RuntimeError(
            f"All {len(port_range)} Podman ports "
            f"({port_range.start}-{port_range.stop - 1}) are in use. "
            "Tear down unused containers to free slots."
        )

    for _ in range(100):
        port = find_free_port()
        if port not in used_ports:
            return port
    raise RuntimeError(
        "Could not find a free host port not already assigned to Podman."
    )


def check_port_free(port: int) -> None:
    """Raise RuntimeError if the host port is already in use.

    Skipped for remote Podman connections: the port is allocated on the remote
    host, and the local SSH tunnel is intentionally occupying the same port
    number locally so readiness checks work through the forward.

    RuntimeError (not SystemExit) so pytest session-scoped fixtures cache
    the failure correctly instead of re-running for every test.
    """
    from forgedb.container.runtime import get_connection
    from forgedb.container.remote import is_remote_connection

    conn = get_connection()
    if conn and is_remote_connection(conn):
        return  # port lives on the remote VM; local check does not apply
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            s.bind(("127.0.0.1", port))
    except OSError:
        raise RuntimeError(
            f"[ERROR] Host port {port} is already in use.\n"
            f"  Stop the conflicting process or omit --port to auto-assign a free port."
        )

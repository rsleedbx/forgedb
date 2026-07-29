"""
ForgeDbContainer — DockerContainer subclass with forgedb-specific routing.

Extends testcontainers' DockerContainer with:
  - Lima / Podman Machine socket routing via DOCKER_HOST
  - Ryuk disabled (forgedb manages its own container lifecycle)
  - stream_ready()  — live-streaming readiness wait with gzip archival
  - exec_as()       — exec with optional user, consistent error handling
  - snapshot hooks  — volume_export / volume_import exposed as methods

Usage:
    from forgedb.container.forge_container import ForgeDbContainer, apply_docker_host

    apply_docker_host(get_connection())   # route all TC calls to the right socket
    c = (
        ForgeDbContainer("mysql:8.0")
        .with_name("my-mysql")
        .with_env("MYSQL_ROOT_PASSWORD", "secret")
        .with_bind_ports(3306, 33060)
        .with_kwargs(security_opt=["label:disable"])
    )
    c.start()
    c.stream_ready(ready_fn, label="mysql ready", timeout=120)
    port = c.get_exposed_port(3306)
    c.exec_as("mysql", "-u", "root", "-psecret", "-e", "SELECT 1")
    c.stop()
"""
from __future__ import annotations

import os
import subprocess
from typing import Any, Callable, Optional

from testcontainers.core.container import DockerContainer


def apply_docker_host(connection: Optional[str]) -> None:
    """Point TC (and docker.from_env()) at the forgedb-routed socket.

    Call once before instantiating any ForgeDbContainer for a given
    provisioning/teardown session.  Idempotent: no-op when connection
    maps to the system default socket (connection is None and not on macOS
    Podman Machine).
    """
    from forgedb.container.client import _socket_url
    url = _socket_url(connection)
    if url:
        os.environ["DOCKER_HOST"] = url
    else:
        os.environ.pop("DOCKER_HOST", None)


class ForgeDbContainer(DockerContainer):
    """DockerContainer extended with forgedb's socket routing and extras.

    Socket routing:
        Lima QEMU -> unix://~/.lima/forgedb-qemu/sock/podman.sock
        Podman Machine -> macOS gvproxy API socket (rootful)
        Native / Linux -> system default (DOCKER_HOST unset)

    TC reads DOCKER_HOST in DockerClient.__init__ via get_docker_host(), so
    calling apply_docker_host(conn) before ForgeDbContainer.__init__ is
    sufficient.  apply_docker_host() is idempotent and called again here as
    a safety net in case the container is constructed in a different scope.
    """

    def __init__(
        self,
        image: str,
        connection: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        # Disable Ryuk — forgedb manages container teardown directly.
        # Ryuk is useful for test isolation but incompatible with long-lived
        # provisioning containers.
        os.environ.setdefault("TESTCONTAINERS_RYUK_DISABLED", "true")
        apply_docker_host(connection)
        super().__init__(image, **kwargs)
        self._forgedb_connection = connection

    # ── Readiness ──────────────────────────────────────────────────────────────

    def stream_ready(
        self,
        ready_fn: Callable[[], bool],
        label: str,
        timeout: int = 240,
        interval: int = 5,
        fn_timeout: Optional[int] = None,
        progress_interval: int = 0,
        fail_patterns: Optional[list[str]] = None,
    ) -> None:
        """Live-streaming readiness wait — logs print to stdout + gzip archive.

        Delegates to forgedb's podman_stream_ready so Oracle, DB2, Informix
        all see their startup progress in real time instead of waiting silently.
        """
        from forgedb.container.logs import podman_stream_ready
        podman_stream_ready(
            self.get_wrapped_container().name,
            ready_fn,
            label=label,
            timeout=timeout,
            interval=interval,
            fn_timeout=fn_timeout,
            progress_interval=progress_interval,
            fail_patterns=fail_patterns,
        )

    # ── Exec ──────────────────────────────────────────────────────────────────

    def exec_as(
        self,
        *cmd: str,
        user: str = "",
        stderr: bool = False,
        check: bool = True,
    ) -> str:
        """Run a command inside the container and return its stdout.

        Thin wrapper over forgedb's podman_exec for consistent error handling
        (raises subprocess.CalledProcessError on non-zero exit when check=True).
        """
        from forgedb.container.exec import podman_exec
        return podman_exec(
            self.get_wrapped_container().name,
            *cmd,
            user=user,
            stderr=stderr,
            check=check,
        )

    # ── Volume / snapshot ─────────────────────────────────────────────────────

    def volume_name(self) -> str:
        """Return the name of the first named volume mounted by this container."""
        for m in self.get_wrapped_container().attrs.get("Mounts", []):
            if m.get("Type") == "volume" and m.get("Name"):
                return m["Name"]
        return ""

    def volume_export(self, tar_path: str) -> None:
        """Export the container's data volume to a tar archive."""
        from forgedb.container.snapshots import podman_volume_export
        podman_volume_export(self.volume_name(), tar_path)

    def commit_to_image(self, image_tag: str) -> str:
        """Commit the container's filesystem to a new local image; return short ID."""
        from forgedb.container.exec import podman_container_commit
        return podman_container_commit(self.get_wrapped_container().name, image_tag)

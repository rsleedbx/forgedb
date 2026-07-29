"""forgedb.container - Docker / Podman / Lima runtime helpers.

Both Docker and Podman implement the same Docker Engine HTTP API, so the same
code works against either via the `docker` SDK (docker-py).

Module layout:
    forge_container.py - ForgeDbContainer (DockerContainer subclass) + apply_docker_host
    runtime.py - target/connection selection (canonical runtime ids); set_runtime()
    client.py  - cached DockerClient per socket URL + CLI command prefix
    host.py    - host timezone + Podman authfile flags
    ports.py   - find_free_port / check_port_free
    images.py  - image cache naming, inspect, pull-with-arch-fallback, save/load
    snapshots.py - all snapshot logic: naming, volume export/import, save/restore
    exec.py    - podman_run (via ForgeDbContainer) / stop / start / rm / exec / get_port
    logs.py       - logs_contain / wait_for_log / stream_ready
    diskspace.py  - VM disk space guard + automatic image cleanup (maybe_cleanup)

Public re-exports kept stable for engine modules and tests.
"""

from __future__ import annotations

from forgedb.container.forge_container import ForgeDbContainer, apply_docker_host
from forgedb.container.client import container_exit_code, container_state
from forgedb.container.names import container_names
from forgedb.container.exec import (
    podman_container_commit,
    podman_exec,
    podman_get_env,
    podman_get_port,
    podman_rm,
    podman_run,
    podman_start,
    podman_stop,
    podman_update_memory,
)
from forgedb.container.host import host_authfile_flags, host_timezone
from forgedb.container.images import (
    image_cache_glob,
    image_cache_name,
    inspect_image_arch,
    inspect_image_id,
    inspect_image_version,
    podman_cache_image,
    podman_ensure_image,
    podman_image_exists,
    podman_image_load,
    podman_image_rm,
    podman_image_save,
    pull_with_arch_fallback,
)
from forgedb.container.diskspace import maybe_cleanup
from forgedb.container.logs import (
    get_container_start_time,
    podman_logs_contain,
    podman_print_logs,
    podman_stream_ready,
    podman_wait_for_log,
    scan_archived_logs,
)
from forgedb.container.ports import (
    check_port_free,
    find_free_podman_port,
    find_free_port,
)
from forgedb.container.runtime import (
    default_connection,
    default_target,
    get_connection,
    platform_flags,
    resolve_target,
    set_connection,
    set_runtime,
)
from forgedb.container import snapshots
from forgedb.container.snapshots import (
    get_container_volume,
    list_image_volumes,
    podman_volume_export,
    podman_volume_import,
    podman_volume_rm,
    save_volume_snapshot,
    vol_snapshot_glob,
    vol_snapshot_name,
    write_snapshot_sidecar,
)

__all__ = [
    "ForgeDbContainer",
    "apply_docker_host",
    "snapshots",
    "container_names",
    "container_exit_code",
    "container_state",
    "podman_container_commit",
    "podman_exec",
    "podman_get_env",
    "podman_get_port",
    "podman_rm",
    "podman_run",
    "podman_start",
    "podman_stop",
    "podman_update_memory",
    "host_authfile_flags",
    "host_timezone",
    "image_cache_glob",
    "image_cache_name",
    "inspect_image_arch",
    "inspect_image_id",
    "inspect_image_version",
    "podman_ensure_image",
    "podman_image_exists",
    "podman_image_load",
    "podman_image_rm",
    "podman_image_save",
    "pull_with_arch_fallback",
    "get_container_start_time",
    "podman_logs_contain",
    "podman_print_logs",
    "podman_stream_ready",
    "podman_wait_for_log",
    "scan_archived_logs",
    "check_port_free",
    "find_free_podman_port",
    "find_free_port",
    "default_connection",
    "default_target",
    "get_connection",
    "platform_flags",
    "resolve_target",
    "set_connection",
    "set_runtime",
    "maybe_cleanup",
    "get_container_volume",
    "list_image_volumes",
    "podman_cache_image",
    "podman_volume_export",
    "podman_volume_import",
    "podman_volume_rm",
    "save_volume_snapshot",
    "write_snapshot_sidecar",
    "vol_snapshot_glob",
    "vol_snapshot_name",
]

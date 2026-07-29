"""
Container exec / run / lifecycle helpers.

podman_run() uses ForgeDbContainer (a testcontainers DockerContainer subclass)
so that Lima / Podman Machine socket routing is handled via DOCKER_HOST and the
builder pattern is available for callers that hold the container object.

All other functions (podman_exec, podman_stop, etc.) operate on container name
strings via the Docker SDK — unchanged from before.
"""
from __future__ import annotations

import subprocess

from forgedb.container.client import client
from forgedb.container.host import host_timezone
from forgedb.container.images import podman_ensure_image
from forgedb.container.runtime import get_connection, get_runtime


def _split_vol_spec(spec: str) -> tuple[str, str, str]:
    """Parse a volume spec of the form ``<source>:<dest>[:<mode>]``.

    Unlike a naive ``.split(":")`` this handles Podman volume names that
    contain colons (e.g. ``remote:myvm-1234``).

    Strategy: the container path is always an absolute path (``/``-prefixed).
    Scan the segments right-to-left to find it, treating the final short segment
    without a ``/`` as the optional mode.

    Examples::

        "myvolume:/var/lib/mysql"                              → ("myvolume",  "/var/lib/mysql", "rw")
        "remote:myvm-1234-data:/var/lib/mysql"                 → ("remote:myvm-1234-data", "/var/lib/mysql", "rw")
        "/host/path:/container/path:ro"                        → ("/host/path", "/container/path", "ro")
        "robert-lee-mysql-8.0--remote:x-data:/var/lib/mysql"   → ("robert-lee-mysql-8.0--remote:x-data", "/var/lib/mysql", "rw")
    """
    parts = spec.split(":")
    # Peel off a trailing mode suffix if the last segment has no '/' and is short.
    mode = "rw"
    if parts and "/" not in parts[-1] and len(parts[-1]) <= 4:
        mode  = parts[-1]
        parts = parts[:-1]
    # The container path is the last segment that starts with '/'.
    ctr_idx = next((i for i in range(len(parts) - 1, -1, -1) if parts[i].startswith("/")), None)
    if ctr_idx is None:
        return spec, spec, "rw"
    ctr_path  = parts[ctr_idx]
    host_path = ":".join(parts[:ctr_idx])
    return host_path, ctr_path, mode


def _normalize_volumes(volumes: list[str] | None) -> list[str]:
    """Strip Podman-only SELinux relabeling suffixes (:Z / :z) from volume specs.

    Podman's compat API accepts :Z/:z in Binds, but docker-py's volume dicts
    silently ignore extra mode tokens.  We handle SELinux access via
    security_opt=["label:disable"] in podman_run() instead, which is simpler
    and avoids the per-start relabeling cost on large volumes (Oracle oradata).
    """
    result = []
    for v in (volumes or []):
        parts = v.split(":")
        if len(parts) == 3 and len(parts[2]) in (1, 2) and "/" not in parts[2]:
            result.append(f"{parts[0]}:{parts[1]}")
        else:
            result.append(v)
    return result


def _parse_extra_flags(flags: list[str]) -> dict:
    """Parse CLI-style flag lists from engine operators into docker-py kwargs.

    Engine operators (engines/*/podman_op.py) return extra_flags as lists of
    strings (e.g. ["--cpus", "1", "--memory", "4g", "--ulimit", ...]).  This
    parser converts them to Docker SDK kwargs so podman_run() can pass them
    directly to ForgeDbContainer.with_kwargs().

    Supported: --cpus, --memory, --platform, --shm-size, --ulimit, --privileged,
    --hostname.
    --authfile is silently dropped (daemon credential store is used instead).
    """
    kwargs: dict = {}
    i = 0
    while i < len(flags):
        f = flags[i]

        def _val(flag: str) -> str:
            nonlocal i
            if "=" in flag:
                i += 1
                return flag.split("=", 1)[1]
            i += 2
            return flags[i - 1]

        if f.startswith("--cpus"):
            kwargs["nano_cpus"] = int(float(_val(f)) * 1_000_000_000)
        elif f.startswith("--memory"):
            kwargs["mem_limit"] = _val(f)
        elif f.startswith("--platform"):
            kwargs["platform"] = _val(f)
        elif f.startswith("--shm-size"):
            kwargs["shm_size"] = _val(f)
        elif f.startswith("--ulimit"):
            val = _val(f)
            name, limits = val.split("=", 1)
            parts = limits.split(":")
            soft = int(parts[0])
            hard = int(parts[1]) if len(parts) > 1 else soft
            import docker as _dk
            kwargs.setdefault("ulimits", []).append(
                _dk.types.Ulimit(name=name, soft=soft, hard=hard)
            )
        elif f == "--privileged":
            kwargs["privileged"] = True
            i += 1
        elif f.startswith("--hostname"):
            kwargs["hostname"] = _val(f)
        elif f.startswith("--user"):
            kwargs["user"] = _val(f)
        elif f.startswith("--network=") or f == "--network":
            kwargs["network"] = _val(f)
        elif f.startswith("--network-alias"):
            i += 1  # silently skip; set aliases via docker API after start
        elif f == "--authfile" and i + 1 < len(flags):
            i += 2
        else:
            i += 1
    return kwargs


def podman_run(
    image: str,
    name: str,
    host_port: int,
    container_port: int,
    env: dict[str, str],
    volumes: list[str] | None = None,
    extra_flags: list[str] | None = None,
    cmd_args: list[str] | None = None,
    entrypoint: list[str] | str | None = None,
) -> str:
    """Start a container via ForgeDbContainer; return the image's CPU architecture.

    Uses ForgeDbContainer (a testcontainers DockerContainer subclass) so that:
    - Lima / Podman Machine socket routing is set via DOCKER_HOST automatically.
    - The TC builder pattern is used for env, ports, volumes, and extra kwargs.
    - Ryuk is disabled (forgedb manages its own lifecycle).

    entrypoint - overrides the image's ENTRYPOINT.  Used by engines that need a
    wrapper to set up on-disk state before the original entrypoint runs (e.g.
    MongoDB keyFile shim).
    """
    from forgedb.container.forge_container import ForgeDbContainer

    conn = get_connection()
    merged_env = {"TZ": host_timezone(), **env}
    sdk_kwargs = _parse_extra_flags(extra_flags or [])

    actual_arch = podman_ensure_image(image)
    # Override any --platform from extra_flags with the arch we actually pulled.
    sdk_kwargs["platform"] = f"linux/{actual_arch}"
    # Disable SELinux MCS category enforcement for all forgedb containers.
    # Without this, restarting a container (new random MCS categories) makes
    # volume files written by the prior instance unreadable — manifests as
    # ORA-01078/LRM-00109 in Oracle.  Harmless on non-SELinux hosts.
    sdk_kwargs["security_opt"] = ["label:disable"]
    # Allow engines to override hostname via --hostname in extra_flags (e.g. Informix
    # needs a short valid DBSERVERNAME-safe hostname).  Only fall back to name if not set.
    if "hostname" not in sdk_kwargs:
        sdk_kwargs["hostname"] = name
    if entrypoint is not None:
        sdk_kwargs["entrypoint"] = entrypoint

    c = (
        ForgeDbContainer(image, connection=conn)
        .with_name(name)
        .with_bind_ports(container_port, host_port)
        .with_kwargs(**sdk_kwargs)
    )
    for k, v in merged_env.items():
        c.with_env(k, v)
    for vol_spec in _normalize_volumes(volumes):
        host_path, ctr_path, mode = _split_vol_spec(vol_spec)
        c.with_volume_mapping(host_path, ctr_path, mode)
    if cmd_args:
        c.with_command(cmd_args)

    try:
        c.start()
    except Exception as exc:
        raise SystemExit(
            f"[ERROR] Failed to start container {name!r}: {exc}"
        ) from exc
    return actual_arch


def podman_stop(name: str, timeout: int = 30) -> None:
    """Stop a container without removing it (data is preserved).

    timeout: seconds to wait for a graceful SIGTERM before sending SIGKILL.
    Default 30 s (vs Docker/Podman default of 10 s) so engines that run their
    own shutdown sequence on SIGTERM (e.g. Oracle Enterprise) have enough time
    to finish cleanly.  For Oracle specifically, call _oracle_pre_snapshot first
    to do CHECKPOINT + SWITCH LOGFILE + SHUTDOWN IMMEDIATE and wait for pmon to
    disappear — by the time podman_stop is called the database is already down.
    """
    import docker
    try:
        client(get_connection()).containers.get(name).stop(timeout=timeout)
        print(f"==> Stopped container '{name}'. Use --start to resume.")
    except docker.errors.NotFound:
        print(f"==> Container '{name}' not found - skipping stop")
    except docker.errors.DockerException as exc:
        msg = str(exc).lower()
        if "connection" in msg or "eof" in msg:
            print(f"==> {get_runtime()} daemon not running - '{name}' is already stopped")
        else:
            print(f"==> stop '{name}': {exc}")


def podman_update_memory(name: str, mem_limit: str) -> None:
    """Update a container's memory limit via the Podman API.

    Works on stopped containers (and on cgroup-v2 hosts, also on running ones).
    ``mem_limit`` is a string like ``"8g"`` or ``"2048m"``.
    """
    import docker
    try:
        # memswap_limit must be >= mem_limit (or -1 for unlimited).
        # Setting it equal to mem_limit disables extra swap without triggering
        # the crun "swap < memory" OCI error seen on Lima / cgroup-v2 hosts.
        client(get_connection()).containers.get(name).update(
            mem_limit=mem_limit, memswap_limit=mem_limit
        )
        print(f"==> [ram] updated '{name}' memory → {mem_limit}")
    except docker.errors.NotFound:
        print(f"==> [ram] container '{name}' not found — skipping memory update")
    except docker.errors.DockerException as exc:
        print(f"==> [ram] update '{name}': {exc}")


def podman_start(name: str) -> None:
    """Start a previously stopped container."""
    import docker
    try:
        client(get_connection()).containers.get(name).start()
        print(f"==> Started container '{name}'.")
    except docker.errors.NotFound:
        print(f"==> Container '{name}' not found - run setup() to create it")
    except docker.errors.DockerException as exc:
        msg = str(exc).lower()
        if "connection" in msg or "eof" in msg:
            print(f"==> {get_runtime()} daemon not running - start it first")
        else:
            print(f"==> start '{name}': {exc}")


def podman_rm(name: str) -> None:
    """Force-remove a container; silently ignores 'not found'."""
    import docker
    try:
        client(get_connection()).containers.get(name).remove(force=True)
    except (docker.errors.NotFound, docker.errors.DockerException):
        pass


def podman_get_port(name: str, container_port: int) -> int:
    """Return the host port mapped to container_port for a running container."""
    container = client(get_connection()).containers.get(name)
    key = f"{container_port}/tcp"
    bindings = container.ports.get(key)
    if not bindings:
        raise RuntimeError(
            f"No host binding for port {container_port} on container {name!r}. "
            f"Available ports: {list(container.ports)}"
        )
    return int(bindings[0]["HostPort"])


def podman_container_commit(name: str, image_tag: str) -> str:
    """Commit a stopped container's filesystem to a new local image.

    The container must already be stopped so the filesystem is in a
    consistent state.  Returns the short image ID (12 hex chars).

    Used by the DB2 overlay-snapshot flow: after `db2stop force` +
    `podman_stop` we commit the container (which has IBM's setup markers
    in the writable layer) so that future `podman run` calls using this
    image skip the 10-minute `db2icrt` initialisation and fast-path
    through IBM's "Previous setup has been detected" branch (~3 min).
    """
    import docker
    repo, _, tag = image_tag.partition(":")
    tag = tag or "latest"
    try:
        container = client(get_connection()).containers.get(name)
        image = container.commit(repository=repo, tag=tag)
        return image.short_id.replace("sha256:", "")
    except docker.errors.NotFound:
        raise SystemExit(f"Container '{name}' not found — cannot commit overlay")
    except docker.errors.DockerException as exc:
        raise SystemExit(
            f"[ERROR] Failed to commit container {name!r} to {image_tag!r}: {exc}"
        ) from exc


def podman_get_env(name: str, key: str, default: str = "") -> str:
    """Read a single env var from a running container's Config."""
    ctr = client(get_connection()).containers.get(name)
    env = {k: v for k, v in
           (e.split("=", 1) for e in ctr.attrs["Config"]["Env"] if "=" in e)}
    return env.get(key, default)


def podman_exec(
    name: str,
    *args: str,
    user: str = "",
    stderr: bool = False,
    check: bool = True,
) -> str:
    """Run a command inside a container and return its output.

    user   - run as this UNIX user inside the container (default = image default).
    stderr - True merges stderr into the returned string.
    check  - False suppresses CalledProcessError on non-zero exit; the (possibly
             partial) output is returned instead.
    """
    container = client(get_connection()).containers.get(name)
    kwargs: dict = {"stdout": True, "stderr": stderr}
    if user:
        kwargs["user"] = user
    exit_code, output = container.exec_run(list(args), **kwargs)
    rc: int = exit_code or 0
    raw: bytes = output if isinstance(output, bytes) else (output or b"")  # type: ignore[assignment]
    if check and rc != 0:
        raise subprocess.CalledProcessError(rc, args, raw)
    return raw.decode(errors="replace")

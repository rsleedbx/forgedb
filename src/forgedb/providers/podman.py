"""
Generic Podman provider driven by EngineProfile + EngineOperator.

Engine-specific behavior lives in engines/<engine>/podman_op.py.
Each file exports a single OPERATOR instance; this module imports them
and registers them in _OPERATORS. No engine names appear in the generic loops.

Each engine module re-exports:
    setup(cfg, ...)     -> conn_blob
    provision(cfg, ...) -> (container, host_port)
    configure(cfg, container, host_port, ...) -> conn_blob
    teardown(cfg, ...)
    stop(cfg, ...)
    start(cfg, ...)
"""

from __future__ import annotations

import contextlib
import contextvars
import shlex

from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional

from forgedb.container import (
    check_port_free,
    container_state,
    default_target,
    get_connection,
    platform_flags,
    podman_get_port,
    podman_rm,
    podman_run,
    podman_stop,
    podman_stream_ready,
    podman_volume_rm,
    resolve_target,
    set_connection,
    set_runtime,
)
from forgedb.container.runtime import readiness_host
from forgedb.container.identity import (
    PodmanIdentity,
    activate_from_blob,
    build_reachability,
    finalize_podman_blob,
    pod_location,
    resolve_podman_identity,
)
from forgedb.container.client import client
from forgedb.core import local_secrets as lsec, sizing, versions
from forgedb.core.blob import (
    podman_volume_from_blob,
    require_instance_id,
    require_podman_container,
)
from forgedb.core.names import LFC_TEST_DB
from forgedb.core.state import ensure_password, open_state, resolve_local_scope
from forgedb.engines.base import EngineProfile


# ── Provisioning context ──────────────────────────────────────────────────────
# Engine callbacks (Oracle readiness / post_provision / pre_stop) need the
# current (scope, instance_id) to read and write per-instance state in secrets.
# Their framework signatures don't carry these, so the values are bound on a
# ContextVar for the duration of each provision/lifecycle operation rather than
# passed through an environment variable: a ContextVar is process-local and
# present under the MCP server (which has no shell env), is reset after each
# operation (no leakage between MCP tool calls), and never collides with the
# host environment.
_PROVISION_CTX: contextvars.ContextVar[tuple[str, str]] = contextvars.ContextVar(
    "forgedb_provision_ctx", default=("forgedb", "")
)


def current_provision_ctx() -> tuple[str, str]:
    """Return the ``(scope, instance_id)`` bound for the current operation.

    Engine callbacks call this instead of reading ``FORGEDB_SCOPE`` /
    ``FORGEDB_INSTANCE_ID`` so they behave identically under the CLI and MCP.
    Falls back to ``("forgedb", "")`` when nothing is bound; callers treat an
    empty instance_id as "use the container name" (legacy behaviour).
    """
    return _PROVISION_CTX.get()


@contextlib.contextmanager
def bind_provision_ctx(scope: str, instance_id: str) -> Iterator[None]:
    """Bind ``(scope, instance_id)`` for the duration of the with-block.

    Wrap any site that invokes an engine callback needing instance state. The
    binding is reset on exit so it never leaks into a later operation.
    """
    token = _PROVISION_CTX.set((scope, instance_id))
    try:
        yield
    finally:
        _PROVISION_CTX.reset(token)


# ── Operator interface ───────────────────────────────────────────────────────


@dataclass
class EngineOperator:
    """Per-engine knobs that drive the generic provision loop.

    configure_fn(profile, scope, host, host_port, admin_pw, db_arg,
                 instance_id, container, **configure_kwargs) -> conn_blob

    db_arg_key: the CLI kwarg name the engine treats as its database /
                catalog / schema / pdb argument.  The configure() function
                resolves db_arg from extra_opts[db_arg_key] and falls back
                to default_db.  Replaces the old five-key or-chain.

    default_db: fallback value for db_arg when the caller did not supply one.
    """

    env_builder: Callable[[str], dict[str, str]]
    # volume_path may be a plain str (same path for all versions) or a
    # callable (ver) -> str for engines where the mount point varies by
    # version (e.g. Postgres 18+).
    volume_path: str | Callable[[Any], str]
    configure_fn: Callable[..., dict]
    db_arg_key: str = "db"
    default_db: str = LFC_TEST_DB
    # Optional podman -v mount options appended to the data volume, e.g. "U" to
    # chown a fresh volume to the container user (needed when the mount path is
    # not an image-owned dir, as for Spark's /data), or "z"/"Z" for SELinux.
    # Empty = no options. Only applied when volume_path is set.
    volume_opts: str = ""
    extra_flags: Callable[[Any, dict], list[str]] = lambda spec, sku: []
    # extra_env(spec, sku) -> dict merged into env at container start time.
    # Used by Oracle to pass INIT_SGA_SIZE / INIT_PGA_SIZE based on RAM allocation.
    extra_env: Callable[[Any, dict], dict[str, str]] = lambda spec, sku: {}
    # Receives use_gvenzl (bool); returns the image source string (e.g. "gvenzl") or "".
    # Oracle uses this to switch between the public gvenzl images and the official OCR images.
    image_source: Callable[[bool], str] = lambda use_gvenzl: ""
    # Receives use_gvenzl (bool); returns additional flags prepended to the run command.
    # Oracle uses this to inject --authfile when pulling from the official registry.
    auth_flags: Callable[[bool], list[str]] = lambda use_gvenzl: []
    # Host the engine binds to on the container host.  SQL Server requires 127.0.0.1
    # (named pipes disabled); all other engines use localhost.
    bind_host: str = "localhost"
    # readiness(container, host_port, admin_pw, profile[, catalog]) -> Callable[[], bool]
    # The returned callable may read the current (scope, instance_id) via
    # current_provision_ctx() — bound by the framework around the readiness loop.
    # When readiness_verifies_catalog is True the engine's _ready() accepts an
    # optional catalog keyword arg that selects which database to log in to.
    # Provision always passes catalog="" (master-only); `forgedb start` passes
    # the instance's own catalog so it waits for that DB to open.
    readiness: Optional[Callable[..., Callable[[], bool]]] = None
    readiness_verifies_catalog: bool = False
    # post_provision(container, host_port, admin_pw, profile) -> None
    # May read current_provision_ctx() for (scope, instance_id).
    post_provision: Optional[Callable[..., None]] = None
    # exit_handler(container, vol) -> bool
    # Returns True if the named volume should also be wiped (e.g. init never
    # completed → stale state). Default: remove container only, keep volume.
    exit_handler: Optional[Callable[..., bool]] = None
    # pre_stop(container) -> None
    # Engine-specific clean-shutdown sequence to run BEFORE podman_stop.
    # Called both by the CLI `stop` command and by the test snapshot flow so
    # that the volume is always in a quiesced state before it is saved or the
    # container is killed.  The callable receives only the container name; it
    # obtains the runtime connection internally via get_connection() and the
    # current (scope, instance_id) via current_provision_ctx() — bound by the
    # framework at every pre_stop call site.
    #
    # Oracle: CHECKPOINT → SWITCH LOGFILE → SHUTDOWN IMMEDIATE → wait for pmon
    # DB2:    db2stop force → fix fencedid ownership
    pre_stop: Optional[Callable[[str], None]] = None
    # fail_logs: substrings that, when found anywhere in the container log,
    # trigger an immediate SystemExit without waiting for the full timeout.
    # Used by engines whose init script prints a clear fatal-error line.
    # Examples:
    #   Oracle: "DATABASE SETUP WAS NOT SUCCESSFUL", "LRM-00109", "ORA-01078"
    #   DB2:    "DBI20187E"
    fail_logs: list[str] = field(default_factory=list)
    # retry_patterns: substrings that, when found in the container log at the
    # time a fail_logs pattern fires, mark the failure as transient and trigger
    # a single automatic retry (rm container, keep volume, restart).
    # Used for OCI Oracle 23ai Free: ORA-12752 is a clock-drift false-alarm —
    # PMON kills the instance but the data files are intact; a clean restart
    # always succeeds.  Without a retry the user must rerun setup manually.
    retry_patterns: list[str] = field(default_factory=list)
    # pre_start() -> None
    # Called once, just before podman_run, every time the container is (re)started.
    # Used by Oracle OCI to sync the Podman Machine VM clock via
    # `podman machine ssh -- sudo hwclock -s`.  On QEMU-backed VMs the system
    # clock can lag behind real time after the host suspends/resumes; ORA-12752
    # fires when PMON detects the resulting forward jump on first Oracle startup.
    # Syncing the VM clock before Oracle starts eliminates the jump at the source.
    # Silently skips on non-Podman-Machine runtimes (Lima, Docker Desktop).
    pre_start: Optional[Callable[[], None]] = None
    # pre_ready(scope, container, ver) -> None
    # Called once, just before the readiness loop starts, with the resolved
    # VersionSpec.  Engines use it to write per-version hints (e.g. Oracle
    # pdb_name / cdb_name from engines.yaml) into the secrets JSON so the
    # readiness callable can read them without receiving ver directly.
    pre_ready: Optional[Callable[..., None]] = None
    # post_volume_import(vol_name) -> None
    # Called immediately after podman_volume_import in the fast (--fast) path,
    # before the container starts.  Engines use it to clean up snapshot artefacts
    # that must not be present when the container boots, e.g. Oracle's stale
    # .ORCLCDB.create_lck heartbeat file which causes "DATABASE SETUP WAS NOT
    # SUCCESSFUL" if it survives a snapshot restore.
    post_volume_import: Optional[Callable[[str], None]] = None
    # post_start(container) -> None
    # Called after podman_start (container restart via `forgedb start`).
    # Engines whose init script cannot self-start the DB engine after a
    # container resume use this hook.  DB2's IBM entrypoint tries `db2start`
    # before sourcing db2profile so the binary is not on PATH — the engine
    # never comes up on restart without this hook.
    post_start: Optional[Callable[[str], None]] = None
    configure_kwargs: dict[str, Any] = field(default_factory=dict)
    # Full override for engines whose init sequence cannot be expressed through
    # the standard callbacks. Signature: (profile, cfg, **provision_kwargs)
    # -> (container, host_port, ready_confirmed). The return type MUST match
    # provision()'s 3-tuple contract — pyright enforces this at the `return
    # operator.provision_fn(...)` call site and at each provision_fn assignment,
    # so an implementation returning a 2-tuple is a compile-time error.
    # ready_confirmed: True when readiness was verified in this call, False when
    # an already-running container was reused without a fresh readiness check.
    # Use only when the existing slots are insufficient.
    provision_fn: Optional[Callable[..., "tuple[str, int, bool]"]] = None


# ── Generic lifecycle ────────────────────────────────────────────────────────


def _blob_port(scope: str, instance_id: str) -> int:
    """Return the host port recorded in an existing conn blob, or 0.

    Checks ``reachability.dial_port`` first (most authoritative for container
    paths), then falls back to the top-level ``port`` field.  Returns 0 when
    no blob exists or neither field is set.

    Used by ``provision()`` to keep ports stable across teardown+reprovision
    cycles when the container no longer exists but the blob does.
    """
    blob = lsec.read(scope, instance_id)
    if not isinstance(blob, dict):
        return 0
    reach = blob.get("reachability")
    if isinstance(reach, dict):
        dp = reach.get("dial_port")
        if dp:
            return int(dp)
    p = blob.get("port")
    return int(p) if p else 0


# ── Pure provisioning decisions ───────────────────────────────────────────────
# These functions take only primitives and return a decision token.  They have
# NO side effects (no podman calls, no secret reads, no log inspection) so the
# provisioning state machine can be unit-tested as a truth table — see
# tests/assumptions/test_provision_decisions.py.  provision()/setup() perform
# the observations (container_state, blob reads, port inspection) and then call
# these to decide what to do; all I/O stays at the call site.

# decide_running_container() return tokens
RUN_SKIP = "skip_start"  # readiness already confirmed → reuse container as-is
RUN_RECREATE = (
    "recreate"  # interrupted setup + --force-restart → pre_stop+rm+start fresh
)
RUN_INTERVENE = (
    "intervene"  # interrupted setup, no --force-restart → abort with commands
)

# decide_port_source() return tokens
PORT_EXPLICIT = "explicit"  # caller passed --port; honour verbatim
PORT_CONFIGURED = "configured"  # exited container's HostConfig binding
PORT_BLOB = "blob"  # recorded blob port (container gone, blob present)
PORT_ALLOCATE = "allocate"  # nothing to reuse → caller allocates a free port


def decide_running_container(*, has_ready_at: bool, force_restart: bool) -> str:
    """Decide what to do with a container already in the 'running' state.

    Pure: depends only on whether readiness was previously confirmed
    (``ready_at`` present in the blob) and whether ``--force-restart`` was given.

    Returns one of ``RUN_SKIP`` / ``RUN_RECREATE`` / ``RUN_INTERVENE``.
    """
    if has_ready_at:
        return RUN_SKIP
    return RUN_RECREATE if force_restart else RUN_INTERVENE


def decide_port_source(
    *, explicit_port: int, cstate: str, configured_port: int, blob_port: int
) -> tuple[str, int]:
    """Decide which port a (re)provision should use, and where it came from.

    Pure: takes the already-observed values (explicit --port, container state,
    the exited container's configured binding, and the recorded blob port) and
    returns ``(source_token, port)``.  The caller still verifies availability
    for the ``PORT_BLOB`` case via ``prefer_port_or_find_free`` and performs the
    actual free-port scan for ``PORT_ALLOCATE`` (which returns port 0).

    Priority: explicit --port > exited container binding > blob port > allocate.
    Port changes only when BOTH the container and the blob are gone.
    """
    if explicit_port:
        return (PORT_EXPLICIT, explicit_port)
    if cstate == "exited" and configured_port:
        return (PORT_CONFIGURED, configured_port)
    if blob_port:
        return (PORT_BLOB, blob_port)
    return (PORT_ALLOCATE, 0)


def should_write_intent_blob(
    *, force_restart: bool, existing_has_ready_at: bool
) -> bool:
    """Decide whether setup() should write the write-ahead intent blob.

    Pure: write when forcing a restart, or when no completed blob exists yet
    (no ``ready_at``).  Skip when a fully-configured blob is already present and
    we are not force-restarting — ``configure()`` will overwrite it anyway, so
    re-stamping a partial blob over a good one would only lose ``ready_at``.
    """
    return force_restart or not existing_has_ready_at


def _podman_admin(profile: EngineProfile) -> str:
    """DBA login recorded in the conn blob for the **Podman** container.

    Defaults to ``profile.default_admin`` (the managed-cloud master user), but an
    engine may override it via ``profile.podman["admin"]`` when the container's
    real sysadmin login differs — e.g. SQL Server, where the only login is the
    built-in ``sa`` and ``sqladmin`` is never created. Keeping this in one place
    ensures dba.user, set_dba_password, and materialize_dba_password all agree.
    """
    return profile.podman.get("admin") or profile.default_admin


def _merge_dba(conn_blob: dict, profile: EngineProfile, admin_pw: str) -> None:
    """Ensure conn blob has a dba sub-dict for connect --dba and reconfigure."""
    catalog = (
        conn_blob.get("catalog")
        or conn_blob.get("schema")
        or conn_blob.get("uc_catalog")
        or LFC_TEST_DB
    )
    conn_blob.setdefault("dba", {}).update(
        {
            "user": _podman_admin(profile),
            "password": admin_pw,
            "catalog": catalog,
        }
    )


def _format_entrypoint(entrypoint: list[str] | str | None) -> str | None:
    """Format entrypoint for bare podman run reproduction."""
    if entrypoint is None:
        return None
    if isinstance(entrypoint, str):
        return entrypoint
    return shlex.join(entrypoint)


def _print_run_cmd(
    image: str,
    container: str,
    host_port: int,
    container_port: int,
    env: dict[str, str],
    volumes: list[str],
    extra_flags: list[str],
    actual_arch: str,
    cmd_args: "list[str] | None",
    entrypoint: "list[str] | str | None",
) -> None:
    """Print the equivalent bare podman run command for manual reproduction."""
    parts = ["podman", "run", "-d", f"--name {container}"]
    parts += [f"-p {host_port}:{container_port}"]
    _MASK = ("password", "secret", "_pwd", "_pw", "token", "key")
    parts += [
        f"-e {k}=***" if any(m in k.lower() for m in _MASK) else f"-e {k}={v}"
        for k, v in env.items()
    ]
    parts += [f"-v {v}" for v in volumes]
    filtered_extra: list[str] = []
    skip_next = False
    for flag in extra_flags:
        if skip_next:
            skip_next = False
            continue
        if flag == "--platform":
            skip_next = True
            continue
        if flag.startswith("--platform="):
            continue
        filtered_extra.append(flag)
    parts += filtered_extra
    if actual_arch:
        parts += ["--platform", f"linux/{actual_arch}"]
    ep = _format_entrypoint(entrypoint)
    if ep:
        parts += [f"--entrypoint {ep}"]
    parts.append(image)
    if cmd_args:
        parts += cmd_args
    indent = " \\\n    "
    print("    " + indent.join(parts))


def _podman_identity(
    profile: EngineProfile,
    cfg: object,
    *,
    epoch_pin: str = "",
    target: str = "",
    source: str = "",
    version: str = "lts",
    vm_name: str = "",
    ref: str = "",
) -> tuple[PodmanIdentity, Any]:
    """Resolve instance_id and podman_container for the current cfg/epoch/target."""
    source_token = effective_source(profile, source)
    from forgedb.container.runtime_identity import BACKEND_NATIVE_PODMAN

    arm64_nat = versions.arm64_native(profile.versions_key, version or "lts", source_token)
    tgt = target or default_target()
    deployment = versions.detect_deployment(tgt, arm64_native=arm64_nat)

    if ref:
        ver, _ = versions.resolve_container_image(
            profile.versions_key, source=source_token, ref=ref
        )
    else:
        ver = versions.resolve_version(
            profile.versions_key,
            version or "lts",
            deployment=deployment,
            source=source_token,
        )
    if tgt.startswith("remote:"):
        mac_target = BACKEND_NATIVE_PODMAN
    else:
        mac_target = tgt.replace(":", "-")

    with open_state(cfg, cloud="local") as state:
        epoch = state.epoch(epoch_pin or cfg.app.instance_key)
        ident = resolve_podman_identity(
            state.user_prefix,
            profile.service_short,
            ver.major,
            source_token,
            epoch,
            location=pod_location(vm_name),
            mac_target=mac_target,
        )
    return ident, ver


def _current_podman_connection() -> str:
    conn = get_connection()
    return conn if isinstance(conn, str) and conn else "podman-machine-default"


def _resolve_lifecycle_server(
    profile: EngineProfile,
    cfg: object,
    server: str,
    *,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    source: str = "",
    vm_name: str = "",
) -> str:
    """Resolve ``--server``; same epoch/target identity as ``setup`` / ``provision``."""
    if server:
        return server
    ident, _ = _podman_identity(
        profile,
        cfg,
        epoch_pin=epoch_pin,
        target=target,
        source=source,
        version=version,
        vm_name=vm_name,
    )
    return ident.instance_id


def _vm_secret_error(name: str) -> None:
    raise SystemExit(
        f"'{name}' is a VM compute secret, not a database instance.\n"
        f"  VM teardown:  forgedb vm azure teardown --server {name}\n"
        f"  Or:           forgedb rm {name}"
    )


def _find_vm_blob_for_epoch(scope: str, epoch: int) -> tuple[str, dict] | None:
    """Return (secret_name, vm_blob) for a vmp secret matching *epoch*."""
    epoch_s = str(epoch)
    for secret_name, blob in lsec.list_all(scope):
        if blob.get("db_type") != "vmp":
            continue
        if blob.get("epoch") == epoch or secret_name.endswith(f"-{epoch_s}"):
            return secret_name, blob
    return None


def _activate_for_container(container: str, scope: str, cfg: object) -> None:
    """Restore the Podman connection for an instance name (blob optional)."""
    from forgedb.container import hosts
    from forgedb.container.names import parse_container_name

    ref = parse_container_name(container)
    if ref is None:
        raise SystemExit(f"Cannot parse container name '{container}'")

    # For remote containers the VM epoch is embedded in the location segment
    # ("vm{epoch}"); extract it so the reachability scan uses the correct key.
    if ref.is_remote:
        vm_epoch = int(ref.loc[len("vm") :])
    else:
        vm_epoch = ref.epoch

    # Prefer a conn blob on the same host (reachability block) — reuses its SSH
    # endpoint for both local and remote.
    loc = f"vm-{vm_epoch}"
    for _name, blob in lsec.list_all(scope):
        reach = blob.get("reachability")
        if not isinstance(reach, dict):
            continue
        if reach.get("location") == loc or loc in str(
            reach.get("podman_connection", "")
        ):
            activate_from_blob(blob)
            return

    if ref.is_remote:
        vm = _find_vm_blob_for_epoch(scope, vm_epoch)
        if vm is None:
            raise SystemExit(
                f"No VM secret found for epoch {vm_epoch} (container '{container}').\n"
                "Register the remote host with forgedb setup setup-remote, or pass a conn "
                "blob instance_id that has reachability metadata."
            )
        vm_name, _vm_blob = vm
        hosts.activate(hosts.resolve_host(vm=vm_name))
        return

    from forgedb.container.runtime_identity import BACKEND_LIMA_NATIVE_PODMAN

    hosts.activate(hosts.resolve_host(mac_target=BACKEND_LIMA_NATIVE_PODMAN))


def _resolve_lifecycle_target(
    profile: EngineProfile,
    cfg: object,
    server: str,
    *,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    source: str = "",
    vm_name: str = "",
) -> tuple[str, str, bool]:
    """Return (secret_key, podman_container, container_only).

    *secret_key* is the lsec filename stem (instance_id). Empty when no blob
    matches (orphan container teardown).
    """
    from forgedb.container.names import looks_like_container_name

    scope = resolve_local_scope(cfg)
    lookup = server
    resolved = lsec.resolve(scope, lookup) if lookup else None

    if resolved:
        secret_name, blob = resolved
        if blob.get("db_type") == "vmp":
            _vm_secret_error(secret_name)
        if not blob.get("instance_id"):
            print(
                f"    [warn] '{secret_name}' is a bootstrap-only secret (no container). "
                f"Deleting stale secret."
            )
            return secret_name, "", False
        require_instance_id(blob)
        pc = blob.get("podman_container", "")
        if pc:
            if isinstance(blob.get("reachability"), dict):
                activate_from_blob(blob)
            else:
                # Intent blob written by setup() before configure() finished —
                # no reachability block yet.  Fall back to the local connection
                # so teardown can still remove the container/volume/secret.
                from forgedb.container import hosts
                hosts.select_local_connection(target)
            return secret_name, str(pc), False
        require_podman_container(blob)

    if lookup and looks_like_container_name(lookup):
        _activate_for_container(lookup, scope, cfg)
        return "", lookup, True

    # No blob (e.g. --rebuild after secret wipe): same identity as setup/provision.
    ident, ver = _podman_identity(
        profile,
        cfg,
        epoch_pin=epoch_pin,
        target=target,
        source=source,
        version=version,
        vm_name=vm_name,
    )
    if lookup and ident.instance_id != lookup:
        raise SystemExit(
            f"No conn blob for '{lookup}' in scope '{scope}'.\n"
            f"Available: {[n for n, _ in lsec.list_all(scope)]}"
        )
    from forgedb.container import hosts
    hosts.select_local_connection(target)
    return ident.instance_id, ident.container, False


def _check_oom_exit(container: str, ram_gb: int) -> None:
    """After starting a container, check if it immediately OOM-exited (exit 137).

    Waits briefly so a fast OOM crash is captured before the readiness loop
    starts.  Raises RuntimeError with a JSON payload recognised by the MCP
    ``_run`` wrapper, which converts it to a machine-readable OOM response
    instead of a generic error.
    """
    import json as _json
    import time as _time

    _time.sleep(2)
    if container_state(container) not in ("exited", "dead"):
        return
    from forgedb.container.client import container_exit_code
    ec = container_exit_code(container)
    if ec != 137:
        return
    raise RuntimeError(_json.dumps({
        "error": "oom",
        "hint": "container exited 137 (OOM kill); retry with higher ram_gb",
        "current_cap_gb": ram_gb or 0,
    }))


def _lifecycle_by_server(
    profile: EngineProfile,
    cfg: object,
    server: str,
    *,
    action: str,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    source: str = "",
    delete_secret: bool = False,
    vm_name: str = "",
    ram_gb: int = 0,
    catalog_override: str = "",
) -> str:
    """Stop/start/teardown using conn blob instance_id (--server)."""
    # If no explicit --target, apply the platform default: Linux → native-podman,
    # macOS → lima-rosetta2-podman. default_target() encodes this without any
    # special-casing here; the old manual macOS guard is no longer needed.
    if not target:
        target = default_target()
    scope = resolve_local_scope(cfg)
    server = _resolve_lifecycle_server(
        profile,
        cfg,
        server,
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        vm_name=vm_name,
    )
    instance_id, container, container_only = _resolve_lifecycle_target(
        profile,
        cfg,
        server,
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        vm_name=vm_name,
    )
    secret_key = instance_id or server

    op = _OPERATORS.get(profile.name)
    if action == "stop":
        if op and op.pre_stop and container_state(container) == "running":
            with bind_provision_ctx(scope, instance_id):
                op.pre_stop(container)
        podman_stop(container)
    elif action == "start":
        from forgedb.container import podman_start, podman_update_memory

        if ram_gb > 0:
            podman_update_memory(container, f"{ram_gb}g")
        podman_start(container)
        _check_oom_exit(container, ram_gb)
        if op and op.post_start:
            op.post_start(container)
        # Wait for readiness — mirrors what provision() does so `forgedb start`
        # only returns once the engine is accepting connections.
        if op and op.readiness is not None:
            from forgedb.core.versions import detect_deployment, resolve_version, arm64_native as _arm64_native

            dep = detect_deployment(target, arm64_native=_arm64_native(profile.versions_key, version, source))
            ver = resolve_version(profile.versions_key, version, deployment=dep, source=source)
            host_port = podman_get_port(container, profile.podman["container_port"])
            admin_pw_start = lsec.get_dba_password(scope, instance_id) or ""
            # For engines that support catalog verification (SQL Server), wait
            # for the instance's own catalog to be online before returning.
            # Prefer the explicit --catalog override, then the blob catalog,
            # then operator.default_db.  Stays empty for other engines.
            ready_catalog_start = ""
            if op.readiness_verifies_catalog:
                if catalog_override:
                    ready_catalog_start = catalog_override
                else:
                    _blob = lsec.read(scope, instance_id)
                    ready_catalog_start = (
                        (isinstance(_blob, dict) and _blob.get("catalog")) or op.default_db
                    )
            _stream_engine_ready(
                op,
                profile,
                scope=scope,
                instance_id=instance_id,
                container=container,
                host_port=host_port,
                admin_pw=admin_pw_start,
                ver=ver,
                source=source,
                target=target,
                label=f"{profile.display_name} {readiness_host()}:{host_port}",
                ready_catalog=ready_catalog_start,
            )
    elif action == "teardown":
        from forgedb.container import list_image_volumes, podman_rm, podman_volume_rm
        from forgedb.core import history

        origin = {
            "scope": scope,
            "cloud": "local",
            "engine": profile.service_short,
            "instance": secret_key,
        }
        if container:
            # Read volume name from blob (contract written by finalize_podman_blob).
            # Falls back to container + "-data" for blobs predating this field.
            _blob = lsec.read(scope, secret_key)
            vol = podman_volume_from_blob(_blob if isinstance(_blob, dict) else {})
            image_vols = list_image_volumes(container)
            all_vols = list(dict.fromkeys(image_vols + [vol]))
            with history.begin_update(
                history.Op.TEARDOWN,
                origin,
                params={"container": container, "instance_id": secret_key},
            ) as upd:
                with upd.flow("remove_container", params={"container": container}):
                    podman_rm(container)
                for v in all_vols:
                    with upd.flow("remove_volume", params={"volume": v}):
                        podman_volume_rm(v)
        if container_only and delete_secret:
            print(
                f"    [warn] No conn blob for container '{container}' — skipping secret delete."
            )
            delete_secret = False
        lsec.teardown_hints(
            scope,
            secret_key,
            done_msg=f"==> Removed '{container or secret_key}'"
            + (f" (secret '{secret_key}')" if container and secret_key else ""),
            delete_secret=delete_secret and bool(secret_key),
        )
    else:
        raise ValueError(f"unknown lifecycle action {action!r}")

    return secret_key


def _volume_exists(vol: str) -> bool:
    """Return True if a named volume already exists in the local store."""
    import docker

    try:
        client(get_connection()).volumes.get(vol)
        return True
    except (docker.errors.NotFound, docker.errors.DockerException):
        return False


def _fatal_log_pattern(operator: EngineOperator, container: str) -> str | None:
    """Return the first fail_logs substring present in container logs, if any."""
    if not operator.fail_logs:
        return None
    from forgedb.container import podman_logs_contain

    for pat in operator.fail_logs:
        if podman_logs_contain(container, pat):
            return pat
    return None


def _recover_fatal_container(
    operator: EngineOperator,
    container: str,
    vol: str,
    *,
    reason: str,
) -> bool:
    """Remove a running/exited container whose logs show a fatal pattern.

    Runs exit_handler (Oracle: wipe partial volume or drop create_lck) before
    rm so the next start can re-init cleanly.  Returns True when recovery ran.
    """
    pat = _fatal_log_pattern(operator, container)
    if not pat:
        return False
    print(
        f"==> Container '{container}' {reason} but logs show fatal pattern "
        f"{pat!r} — removing for clean restart"
    )
    wipe_vol = bool(operator.exit_handler and operator.exit_handler(container, vol))
    podman_rm(container)
    if wipe_vol:
        print(f"    Removing stale volume '{vol}' for clean restart")
        podman_volume_rm(vol)
    return True


def _start_container(
    operator: EngineOperator,
    profile: EngineProfile,
    image: str,
    ver: Any,
    container: str,
    vol: str,
    scope: str,
    spec: Any,
    sku: dict,
    use_gvenzl: bool,
    admin_pw: str,
    port: int,
    cstate: str,
    tgt: str,
    instance_id: str,
    deployment: object,
    override_image: str = "",
    password_max_len: int = 128,
    maven_repo: str = "",
) -> tuple[str, int]:
    """Start (or restart) the container and print the run summary.

    Handles exited-container cleanup, password generation, volume mapping,
    and the podman run + podman_get_port sequence.
    Returns (admin_pw, host_port).
    """
    if cstate == "exited":
        wipe_vol = bool(operator.exit_handler and operator.exit_handler(container, vol))
        podman_rm(container)
        if wipe_vol:
            print(
                f"    Container '{container}' exited before init — "
                f"removing stale volume '{vol}' for clean restart"
            )
            podman_volume_rm(vol)

    # admin_pw comes from lsec.get_dba_password() in provision() — it is the
    # password that was set when the database on this volume was first initialised.
    # Using it here ensures we never pass a wrong password to an engine that
    # persists credentials inside the volume (Oracle password file, MySQL
    # mysql.user, etc.).  ensure_password() generates only for a brand-new volume
    # (no prior secrets entry) or when a stale bootstrap password exceeds max_len.
    admin_pw = ensure_password(admin_pw, password_max_len)
    lsec.set_dba_password(scope, instance_id, _podman_admin(profile), admin_pw)
    req_port = port  # resolved by provision() before calling here
    check_port_free(req_port)

    run_image = override_image or image
    # maven_repo (vmp-blob data) is injected as a container -e for Spark JAR
    # downloads; harmless/empty for other engines. No host env var is read.
    from forgedb.engines._maven import maven_container_env

    env = {
        **operator.env_builder(admin_pw),
        **operator.extra_env(spec, sku),
        **maven_container_env(maven_repo),
    }
    _vpath = operator.volume_path(ver) if callable(operator.volume_path) else operator.volume_path
    if _vpath:
        _mount = f"{vol}:{_vpath}"
        if operator.volume_opts:
            _mount += f":{operator.volume_opts}"
        volumes = [_mount]
    else:
        volumes = []
    extra = (
        operator.auth_flags(use_gvenzl)
        + operator.extra_flags(spec, sku)
        + platform_flags(ver, deployment=deployment)
    )
    cmd_args = profile.podman.get("cmd_args")
    entrypoint = profile.podman.get("entrypoint")

    if operator.pre_start:
        operator.pre_start()

    # Log what is being loaded for this start
    if override_image:
        print(f"    [image]   overlay: {override_image}")
    _vol_exists = _volume_exists(vol)
    print(f"    [volume]  {'reusing' if _vol_exists else 'fresh'}: {vol}")
    actual_arch = podman_run(
        run_image,
        container,
        req_port,
        profile.podman["container_port"],
        env=env,
        volumes=volumes,
        extra_flags=extra,
        cmd_args=cmd_args,
        entrypoint=entrypoint,
    )
    host_port = podman_get_port(container, profile.podman["container_port"])
    print(
        f"==> Started '{container}' on port {host_port}  "
        f"cpu={spec.cpu} mem={sku.get('memory')}  target={tgt}"
    )
    _print_run_cmd(
        run_image,
        container,
        host_port,
        profile.podman["container_port"],
        env,
        volumes,
        extra,
        actual_arch,
        cmd_args,
        entrypoint,
    )
    return admin_pw, host_port


def _handle_running_container(
    operator: EngineOperator,
    profile: EngineProfile,
    *,
    container: str,
    vol: str,
    scope: str,
    instance_id: str,
    source: str,
    ver: Any,
    admin_pw: str,
    force_restart: bool,
    vm_name: str,
) -> tuple[str, bool, int]:
    """Decide the fate of a container found in the ``running`` state.

    Returns ``(cstate, skip_start, host_port)``:
      • ``("", False, 0)``          fatal log pattern, or ``--force-restart``
                                    recreate → container removed; caller starts fresh.
      • ``("running", True, port)`` readiness already confirmed → reuse as-is.

    Raises ``SystemExit`` only when manual intervention is required (interrupted
    setup without ``--force-restart``).  A missing saved admin password is NOT
    fatal — it is recovered (regenerated), since every engine has a password
    reset path.  The decision itself is the pure ``decide_running_container``;
    this wrapper performs the podman/secret I/O around it.
    """
    if _recover_fatal_container(operator, container, vol, reason="is running"):
        return "", False, 0

    # A missing blob is treated the same as a blob without ready_at: both mean
    # readiness was never confirmed.  (A deleted blob on a running container would
    # otherwise look "confirmed" and cause setup to skip start, write a blob with
    # no ready_at, then fail on the next run.)
    existing_blob = lsec.read(scope, instance_id)
    has_ready_at = isinstance(existing_blob, dict) and bool(
        existing_blob.get("ready_at")
    )
    action = decide_running_container(
        has_ready_at=has_ready_at, force_restart=force_restart
    )

    if action == RUN_RECREATE:
        print(f"  [force-restart] Removing never-confirmed container '{container}'")
        # Graceful shutdown before rm (same as `forgedb stop`).  Volume is always
        # preserved — restart from existing data.  exit_handler is a crash
        # diagnostic, not a shutdown hook; it must not be called here.  The fresh
        # start in _start_container regenerates the admin password via
        # ensure_password, so a missing saved password here is fine.
        if operator.pre_stop:
            with bind_provision_ctx(scope, instance_id):
                operator.pre_stop(container)
        podman_rm(container)
        return "", False, 0

    if action == RUN_INTERVENE:
        _vm_flag = f" --server {vm_name}" if vm_name else ""
        raise SystemExit(
            f"\n[ERROR] Container '{container}' is running but readiness "
            f"was never confirmed — setup was interrupted before it completed.\n"
            f"  Reprovision:  forgedb {profile.name} podman setup --force-restart{_vm_flag}\n"
            f"  Or manually:  forgedb {profile.name} podman teardown --server {instance_id}{_vm_flag}\n"
            f"                forgedb {profile.name} podman setup{_vm_flag}"
        )

    # RUN_SKIP — reuse the already-confirmed running container as-is.
    host_port = podman_get_port(container, profile.podman["container_port"])
    print(
        f"==> Container '{container}' already running on port {host_port} - skipping start"
    )
    if source:
        print(
            f"    [reuse] matched source={source!r} version={ver.major!r}; "
            "teardown first to switch source or version."
        )
    if not admin_pw:
        # Recoverable: regenerate + persist the admin credential rather than
        # aborting.  We have password reset, so a missing saved password is not a
        # hard failure — configure() reads the regenerated value and the engine
        # reset path aligns the live credential on the next run.
        print(
            f"    [recover] no saved admin password for '{instance_id}' — regenerating"
        )
        lsec.materialize_dba_password(scope, instance_id, _podman_admin(profile))
    return "running", True, host_port


def _resolve_provision_port(
    profile: EngineProfile,
    *,
    container: str,
    cstate: str,
    scope: str,
    instance_id: str,
    explicit_port: int,
) -> int:
    """Resolve the host port for a (re)provision (decision: ``decide_port_source``).

    Honours an explicit ``--port``; otherwise reuses the exited container's
    HostConfig binding, then the recorded blob port, then a fresh allocation.
    Port changes only when BOTH the container and the blob are gone.
    """
    if explicit_port:
        return explicit_port
    from forgedb.container.ports import (
        container_configured_port,
        prefer_port_or_find_free,
    )
    from forgedb.container import hosts as _hosts

    # configured_port is only meaningful for an exited container; blob_port keeps
    # the address stable across teardown+reprovision for LFC/UC connections.
    configured_port = (
        container_configured_port(container, profile.podman["container_port"])
        if cstate == "exited"
        else 0
    )
    blob_port = _blob_port(scope, instance_id)
    psource, pport = decide_port_source(
        explicit_port=explicit_port,
        cstate=cstate,
        configured_port=configured_port,
        blob_port=blob_port,
    )
    if psource == PORT_CONFIGURED:
        print(f"    [port] reusing configured port {pport} for '{container}'")
        return pport
    # PORT_BLOB (verify still free) or PORT_ALLOCATE (pport==0 → fresh allocation).
    port = prefer_port_or_find_free(pport, _hosts.HOST_PORT_RANGE)
    if psource == PORT_BLOB and port == pport:
        print(f"    [port] reusing blob port {pport} for '{container}'")
    return port


def _run_readiness_with_retry(
    operator: EngineOperator,
    profile: EngineProfile,
    *,
    container: str,
    vol: str,
    host_port: int,
    admin_pw: str,
    scope: str,
    instance_id: str,
    ver: Any,
    source: str,
    target: str,
    vm_name: str,
    restart_fn: Callable[[str], tuple[str, int]],
) -> tuple[str, int]:
    """Run the readiness check, retrying once on a transient/fatal log pattern.

    ``restart_fn(admin_pw) -> (admin_pw, host_port)`` re-runs ``_start_container``
    on a fresh container (cstate="").  Returns the confirmed ``(admin_pw,
    host_port)``.  Raises ``SystemExit`` with recovery commands when readiness
    cannot be confirmed within the retry budget.
    """
    max_tries = 2 if (operator.retry_patterns or operator.fail_logs) else 1
    for _try in range(max_tries):
        try:
            _stream_engine_ready(
                operator,
                profile,
                scope=scope,
                instance_id=instance_id,
                container=container,
                host_port=host_port,
                admin_pw=admin_pw,
                ver=ver,
                source=source,
                target=target,
                label=f"{profile.display_name} {readiness_host()}:{host_port}",
            )
            return admin_pw, host_port  # readiness confirmed
        except SystemExit:
            if _try >= max_tries - 1:
                _vm_flag = f" --server {vm_name}" if vm_name else ""
                print(
                    f"\n[ERROR] Readiness check failed for '{container}'.\n"
                    f"  Check logs:   forgedb {profile.name} podman logs --server {instance_id}{_vm_flag}\n"
                    f"  Reprovision:  forgedb {profile.name} podman teardown --server {instance_id}{_vm_flag}\n"
                    f"                forgedb {profile.name} podman setup{_vm_flag}\n"
                    f"  Connect:      forgedb connect {instance_id}"
                )
                raise
            from forgedb.container import podman_logs_contain

            if any(podman_logs_contain(container, p) for p in operator.retry_patterns):
                matched = next(
                    p
                    for p in operator.retry_patterns
                    if podman_logs_contain(container, p)
                )
                print(
                    f"\n  [retry] Transient failure ({matched!r}) — "
                    f"restarting container (attempt {_try + 2}/{max_tries}) ..."
                )
                # Side-effect only (e.g. Oracle drops stale create_lck so the next
                # init does not fail).  Return value is intentionally ignored: a
                # transient retry always keeps the volume — the data is intact.
                if operator.exit_handler:
                    operator.exit_handler(container, vol)
                podman_rm(container)
            elif _recover_fatal_container(
                operator, container, vol, reason="failed readiness"
            ):
                print(
                    f"\n  [retry] Fatal log pattern — "
                    f"restarting container (attempt {_try + 2}/{max_tries}) ..."
                )
            else:
                raise
            admin_pw, host_port = restart_fn(admin_pw)
    return admin_pw, host_port  # loop always returns/raises; satisfies type-checker


def _resolve_maven_repo(cfg: object, vm_name: str) -> str:
    """Maven repo URL for Spark container JAR downloads, carried as data on the
    vmp blob (``maven_proxy``, set via ``setup-remote --maven-proxy``).

    Returns "" when no VM or no proxy is configured — the container then uses
    its public default. No environment variable is consulted, so the value is
    identical under the CLI and the MCP server.
    """
    if not vm_name:
        return ""
    blob = lsec.read(resolve_local_scope(cfg), vm_name)
    if not isinstance(blob, dict):
        return ""
    return (blob.get("maven_proxy") or "").strip().rstrip("/")


def provision(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    port: int = 0,
    target: str = "",
    volume: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    version: str = "lts",
    runtime: str = "podman",
    use_gvenzl: bool = True,
    override_image: str = "",
    source: str = "",
    connection: str = "",
    vm_name: str = "",
    parent_vm: str = "",
    force_restart: bool = False,
    ref: str = "",
) -> tuple[str, int, bool]:
    """Start an engine container, wait for readiness. Returns (container, host_port, ready_confirmed).

    ready_confirmed is True when readiness was verified in this call, False when
    the container was already running and the readiness check was skipped.

    use_gvenzl - Oracle only; switches between the public gvenzl images and the
                 official Oracle Container Registry images.

    Container provisioning state machine
    ─────────────────────────────────────
    Three state dimensions: container state × blob["ready_at"] × volume existence.

    AUTO-RECOVERED (no user action):
      running  + no blob           → treat as healthy; configure writes new blob
      exited   + ready_at present  → restart, reuse port (configured port from HostConfig)
      exited   + no ready_at       → restart from volume, run full readiness
      exited   + no volume         → start fresh (engine init from scratch)
      none     + volume exists     → recreate container from volume, run readiness
      none     + no volume         → fresh provision

    REQUIRES INTERVENTION (prints exact fix commands):
      running  + no ready_at       → setup was interrupted; container may be broken
                                     Fix: --force-restart (auto wipe+reprovision)
                                     OR:  teardown --server <instance_id> + setup
      readiness timeout/failure    → container cannot become healthy
                                     Fix: teardown + setup (commands printed on failure)
      configure() failure          → LFC objects not created; no ready_at written
                                     Fix: retry setup (commands printed on failure)
                                     If persistent: setup --force-restart

    Port stability:
      running container    → podman_get_port() reads live port; port block skipped entirely.
                             find_free_podman_port is NEVER called — blob state irrelevant.
      exited container     → container_configured_port() reads HostConfig.PortBindings.
                             Blob not consulted — container is authoritative.
      container gone, blob → _blob_port() returns recorded port; prefer_port_or_find_free()
                             reuses it if still available in HOST_PORT_RANGE.
      container gone, no blob → find_free_podman_port(HOST_PORT_RANGE) allocates fresh.
      explicit --port      → always honoured, overrides all of the above.

      Even if find_free_podman_port IS reached (container gone, no blob), it calls
      _podman_host_ports() which includes ALL containers (running + stopped) in its
      exclusion set — so a port held by any still-existing container (e.g. left
      running due to a network error during teardown) is never re-allocated.

      Port changes only when BOTH the container and the blob are gone.

    See also: docs/architecture-ssot.md § Container provisioning states
    """
    set_runtime(runtime)
    operator = _OPERATORS[profile.name]
    maven_repo = _resolve_maven_repo(cfg, vm_name)
    if operator.provision_fn:
        return operator.provision_fn(
            profile,
            cfg,
            epoch_pin=epoch_pin,
            port=port,
            target=target,
            volume=volume,
            size=size,
            cpu=cpu,
            ram_gb=ram_gb,
            version=version,
            runtime=runtime,
            use_gvenzl=use_gvenzl,
            source=source,
            connection=connection,
            vm_name=vm_name,
            maven_repo=maven_repo,
        )
    if source:
        # Explicit source overrides use_gvenzl so both agree.
        use_gvenzl = source != "oci"
    else:
        source = operator.image_source(use_gvenzl)
    ident, ver = _podman_identity(
        profile,
        cfg,
        epoch_pin=epoch_pin,
        target=target,
        source=source,
        version=version,
        vm_name=vm_name,
        ref=ref,
    )
    container, vol = ident.container, ident.volume
    vol = volume or vol
    spec = sizing.resolve(
        size, cloud="local", db_type=profile.versions_key, cpu=cpu, ram_gb=ram_gb
    )
    sku = sizing.resolve_sku("local", profile.versions_key, spec)
    # Resolve image and image_spec through the unified helper so --ref (ad-hoc)
    # and --version (catalogued) both work.  ver.major is already the
    # alias-resolved key (e.g. "19c-amd64") or the ref-derived tag ("16.4").
    _, image_spec = versions.resolve_container_image(
        profile.versions_key, version=version, source=source, ref=ref
    )
    image = image_spec.ref
    password_max_len = image_spec.credential_policy.init_password_max_len
    tgt = target or default_target()
    arm64_nat = versions.arm64_native(profile.versions_key, ver.major, source)
    deployment = versions.detect_deployment(tgt, arm64_native=arm64_nat)
    scope = resolve_local_scope(cfg)
    set_connection(connection if connection else resolve_target(tgt))
    safe_tgt = tgt.replace(":", "-")
    host_port = 0

    with open_state(cfg, cloud="local") as _state:
        admin_pw = lsec.get_dba_password(scope, ident.instance_id)

        _is_remote = (
            bool(vm_name) or safe_tgt.startswith("remote-") or tgt.startswith("remote:")
        )
        if not _volume_exists(vol) and not _is_remote:
            # Skip snapshot restore for remote targets: local snapshot archives
            # are Mac paths that don't exist on the remote VM, and arch may differ.
            from forgedb.container import snapshots

            admin_pw = snapshots.try_restore(
                vol=vol,
                service_short=profile.service_short,
                versions_key=profile.versions_key,
                default_admin=profile.default_admin,
                image=image,
                ver_major=ver.major,
                source=source,
                scope=scope,
                container=container,
                instance_id=ident.instance_id,
                admin_pw=admin_pw,
                post_volume_import=operator.post_volume_import,
            )

        cstate = container_state(container)
        skip_start = False
        if cstate == "running":
            # All running-container decisions (reuse / force-recreate / intervene)
            # happen here BEFORE _start_container — flipping skip_start after a
            # bypassed start would leave no container for readiness to poll.
            cstate, skip_start, host_port = _handle_running_container(
                operator,
                profile,
                container=container,
                vol=vol,
                scope=scope,
                instance_id=ident.instance_id,
                source=source,
                ver=ver,
                admin_pw=admin_pw,
                force_restart=force_restart,
                vm_name=vm_name,
            )

        if not skip_start:
            if not _is_remote:
                from forgedb.container.diskspace import maybe_cleanup

                maybe_cleanup(exclude_image=image)

            port = _resolve_provision_port(
                profile,
                container=container,
                cstate=cstate,
                scope=scope,
                instance_id=ident.instance_id,
                explicit_port=port,
            )
            admin_pw, host_port = _start_container(
                operator,
                profile,
                image,
                ver,
                container,
                vol,
                scope,
                spec,
                sku,
                use_gvenzl,
                admin_pw,
                port,
                cstate,
                tgt,
                ident.instance_id,
                deployment,
                override_image=override_image,
                password_max_len=password_max_len,
                maven_repo=maven_repo,
            )

        if operator.readiness is None:
            return container, host_port, True

        if skip_start:
            return container, host_port, False

        def _restart(_admin_pw: str) -> tuple[str, int]:
            # Re-run _start_container on a fresh container (cstate="") during a
            # readiness retry.  Captures the resolved port + image/spec from the
            # enclosing provision() call; admin_pw is threaded by the retry loop.
            return _start_container(
                operator,
                profile,
                image,
                ver,
                container,
                vol,
                scope,
                spec,
                sku,
                use_gvenzl,
                _admin_pw,
                port,
                "",
                tgt,
                ident.instance_id,
                deployment,
                password_max_len=password_max_len,
                maven_repo=maven_repo,
            )

        admin_pw, host_port = _run_readiness_with_retry(
            operator,
            profile,
            container=container,
            vol=vol,
            host_port=host_port,
            admin_pw=admin_pw,
            scope=scope,
            instance_id=ident.instance_id,
            ver=ver,
            source=source,
            target=target,
            vm_name=vm_name,
            restart_fn=_restart,
        )

        if operator.post_provision:
            with bind_provision_ctx(scope, ident.instance_id):
                operator.post_provision(container, host_port, admin_pw, profile)

    return container, host_port, True


def _stream_engine_ready(
    operator: EngineOperator,
    profile: EngineProfile,
    *,
    scope: str,
    instance_id: str,
    container: str,
    host_port: int,
    admin_pw: str,
    ver: Any,
    source: str,
    target: str,
    label: str,
    ready_catalog: str = "",
) -> None:
    """Run engine pre-ready hooks and stream readiness for one endpoint.

    ready_catalog — when non-empty and the engine supports it
    (``readiness_verifies_catalog=True``), the readiness callable logs in
    directly to this database instead of master.  Provision always passes ""
    (master-only); ``forgedb start`` passes the instance's own catalog.
    """
    readiness = operator.readiness
    if readiness is None:
        return
    with bind_provision_ctx(scope, instance_id):
        if operator.pre_ready:
            operator.pre_ready(scope, container, ver)
        if ready_catalog and operator.readiness_verifies_catalog:
            ready_fn = readiness(container, host_port, admin_pw, profile, catalog=ready_catalog)
        else:
            ready_fn = readiness(container, host_port, admin_pw, profile)
        tgt = target or default_target()
        arm64_nat = versions.arm64_native(profile.versions_key, ver.major, source)
        podman_stream_ready(
            container,
            ready_fn,
            label=label,
            timeout=versions.get_container_ready_timeout(
                profile.versions_key,
                ver.major,
                source,
                versions.detect_deployment(tgt, arm64_native=arm64_nat),
                profile_default=int(profile.podman.get("ready_timeout", 0) or 0),
            ),
            interval=10,
            fn_timeout=profile.podman.get("ready_fn_timeout", 15),
            fail_patterns=operator.fail_logs or None,
            progress_interval=60,
        )


def configure(
    profile: EngineProfile,
    cfg: object,
    container: str,
    host_port: int,
    epoch_pin: str = "",
    version: str = "lts",
    runtime: str = "podman",
    source: str = "",
    target: str = "",
    vm_name: str = "",
    parent_vm: str = "",
    ready_confirmed: bool = True,
    ref: str = "",
    **extra_opts: Any,
) -> dict:
    """Run LFC configuration on a running container. Returns the conn_blob.

    ready_confirmed — set to False when the container was already running and
    readiness was not verified in this call (provision skip_start path).  When
    False, an existing ready_at value in the blob is preserved rather than
    overwritten, and if the blob has no ready_at the field is left absent.
    """
    set_runtime(runtime)
    scope = resolve_local_scope(cfg)
    ident, ver = _podman_identity(
        profile,
        cfg,
        epoch_pin=epoch_pin,
        target=target,
        source=source,
        version=version,
        vm_name=vm_name,
        ref=ref,
    )
    if container != ident.container:
        raise SystemExit(
            f"Container name mismatch: expected {ident.container!r}, got {container!r}"
        )

    operator = _OPERATORS[profile.name]
    admin_pw = lsec.get_dba_password(scope, ident.instance_id)
    if not admin_pw:
        raise SystemExit(
            f"No saved admin password for instance_id '{ident.instance_id}'.\n"
            "Run provision() first."
        )
    # Internal host reachability kwargs (set by setup()); popped before they
    # reach the engine configure_fn.
    ssh_info = extra_opts.pop("_ssh", None)
    host_id = extra_opts.pop("_host_id", "local")
    kwargs = dict(operator.configure_kwargs)
    kwargs.update(extra_opts)
    if profile.name in {"db2", "oracle"}:
        _, _ispec = versions.resolve_container_image(
            profile.versions_key, version=version, source=source, ref=ref
        )
        policy = _ispec.credential_policy
        kwargs["_credential_policy"] = policy

    db_arg = extra_opts.get(operator.db_arg_key) or operator.default_db
    # Use the direct-TCP host set by hosts.activate() (127.0.0.1 for local,
    # VM FQDN for remote) so configure_fn connects without any port tunnel.
    db_host = readiness_host()

    conn_blob = operator.configure_fn(
        profile,
        scope,
        db_host,
        host_port,
        admin_pw,
        db_arg,
        ident.instance_id,
        container,
        **kwargs,
    )

    # "ssh_socket" = SSH used only for Podman API socket; DB port is direct TCP.
    # "local" = no SSH at all (local Podman Machine or Lima).
    transport = "ssh_socket" if isinstance(ssh_info, dict) else "local"
    reach = build_reachability(
        location=ident.location,
        dial_host=db_host,
        dial_port=host_port,
        podman_connection=_current_podman_connection(),
        transport=transport,
        mac_target=ident.mac_target,
        ssh=ssh_info if isinstance(ssh_info, dict) else None,
        parent_vm=parent_vm or vm_name,
        host_id=host_id,
    )
    finalize_podman_blob(
        conn_blob,
        instance_id=ident.instance_id,
        podman_container=container,
        podman_volume=ident.volume,
        location=ident.location,
        reachability=reach,
        parent_vm=parent_vm or vm_name,
    )
    conn_blob["host_fqdn"] = db_host  # VM FQDN for remote; 127.0.0.1 for local
    conn_blob["port"] = host_port
    _merge_dba(conn_blob, profile, admin_pw)

    # Stamp readiness confirmation time so future skip_start runs can tell
    # whether setup ever completed cleanly for this container.
    if ready_confirmed:
        from datetime import datetime, timezone

        conn_blob["ready_at"] = datetime.now(timezone.utc).isoformat()
    else:
        # Preserve any existing ready_at from the stored blob (don't overwrite
        # a valid timestamp just because this call skipped readiness check).
        existing = lsec.read(scope, ident.instance_id)
        if isinstance(existing, dict) and existing.get("ready_at"):
            conn_blob["ready_at"] = existing["ready_at"]

    lsec.write(scope, ident.instance_id, conn_blob)
    print(
        f"\n==> Configured instance_id '{ident.instance_id}' "
        f"(container '{container}')  {db_host}:{host_port}  version={ver.major}"
    )
    lsec.print_push_hint(scope, ident.instance_id)
    return conn_blob


def _open_db_firewall(vm: str, additional_cidrs: str = "") -> None:
    """Open the shared DB host-port range in the VM's cloud firewall (Azure NSG).

    Idempotent; no-op for non-Azure / BYO hosts.  Mirrors the laptop-IP +
    serverless-CIDR rule LakeFlow Connect needs to reach the remote container.
    """
    from forgedb.container.hosts import PORT_RANGE_STR
    from forgedb.core import local_secrets as lsec

    raw = lsec.read("forgedb", vm)
    vm_blob = raw if isinstance(raw, dict) else {}
    if vm_blob.get("cloud") != "azure":
        return
    subscription_id = vm_blob.get("subscription_id", "")
    resource_group = vm_blob.get("resource_group", "")
    nsg_name = vm_blob.get("nsg_name", "forgedb-nsg")
    if not (subscription_id and resource_group):
        print(
            "    [vm-firewall] missing subscription_id/resource_group in VM blob "
            "— skipping NSG update",
            flush=True,
        )
        return

    from forgedb.cloudkit.auth import arm_client
    from forgedb.cloudkit.http import parse_extra_cidrs
    from forgedb.clouds.azure_vm.nsg import check_vm_firewall

    nsg_rules_url = (
        f"/subscriptions/{subscription_id}"
        f"/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Network"
        f"/networkSecurityGroups/{nsg_name}/securityRules"
    )
    with arm_client() as arm:
        check_vm_firewall(
            arm,
            None,
            nsg_rules_url,
            PORT_RANGE_STR,
            epoch=0,
            extra_cidrs=parse_extra_cidrs(additional_cidrs),
        )


def setup(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    port: int = 0,
    target: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    version: str = "",
    runtime: str = "podman",
    use_gvenzl: bool = True,
    source: str = "",
    save_snapshot: bool = False,
    vm: str = "",
    user: str = "",
    key_path: str = "",
    additional_cidrs: str = "",
    force_restart: bool = False,
    ref: str = "",
    **configure_opts: Any,
) -> dict:
    """Provision + configure on one Podman host (local or remote).

    A *host* is the local Podman Machine / Lima VM (``vm`` empty) or a remote
    Linux VM registered as a vmp secret (``vm`` = its name).  Every host is
    reached identically: SSH socket tunnel for the Podman API plus an SSH port
    forward for the DB port, so local provisioning exercises the same plumbing
    as remote and the conn blob (``127.0.0.1`` + a port in HOST_PORT_RANGE) is
    identical for both.
    """
    from forgedb.container import hosts
    from forgedb.container.runtime_identity import (
        BACKEND_LIMA_QEMU_PODMAN,
        BACKEND_LIMA_ROSETTA2_PODMAN,
        BACKEND_NATIVE_PODMAN,
        normalize_target,
    )

    if ref and version:
        raise ValueError(
            "--ref and --version are mutually exclusive: "
            "pass --ref for an ad-hoc image or --version for a catalogued one, not both."
        )

    set_runtime(runtime)
    if source:
        use_gvenzl = source != "oci"
    operator = _OPERATORS[profile.name]

    # ── resolve + activate the host (SSH for local and remote alike) ──────────
    normalized_target = normalize_target(target) if target else ""
    if vm:
        host = hosts.resolve_host(vm=vm)
    elif normalized_target in (
        BACKEND_NATIVE_PODMAN,
        BACKEND_LIMA_QEMU_PODMAN,
        BACKEND_LIMA_ROSETTA2_PODMAN,
    ):
        host = hosts.resolve_host(mac_target=normalized_target)
    else:
        # No explicit --target: use platform default (Linux → native, macOS → Lima VZ).
        host = hosts.resolve_host(mac_target=default_target())
    rc = hosts.activate(host)
    tgt = host.deploy_target
    # Use the canonical vmp secret name (resolves slug → full key on BYO hosts).
    # host.parent_vm is "" for local targets; pod_location("") == "local".
    canonical_vm = host.parent_vm

    # ── write-ahead intent blob ───────────────────────────────────────────────
    # Resolve identity now — same computation provision() and configure() do —
    # so setup() has a valid instance_id before any container operation starts.
    # Write a minimal "provisioning in progress" blob immediately so that:
    #   • teardown and --force-restart always find the correct instance_id,
    #     podman_container, and podman_volume even if provision/configure fail
    #   • the except block below uses ident.instance_id directly (no search)
    # configure() overwrites this with the full conn blob on success.
    # ready_at is absent — never_confirmed logic treats this as incomplete setup.
    #
    # MERGE, never clobber: the intent fields are layered onto the existing blob
    # so a re-run (e.g. --force-restart) preserves the saved dba credentials and
    # topology.  A full overwrite would drop the `dba` block, and since
    # inject_passwords() only re-injects when a `dba` dict is present, the next
    # read() would surface an empty admin password ("no saved admin password").
    _scope = resolve_local_scope(cfg)
    ident, _ = _podman_identity(
        profile,
        cfg,
        epoch_pin=epoch_pin,
        target=tgt,
        source=source,
        version=version,
        vm_name=canonical_vm,
        ref=ref,
    )
    _existing = lsec.read(_scope, ident.instance_id)
    _existing_has_ready_at = isinstance(_existing, dict) and bool(
        _existing.get("ready_at")
    )
    if should_write_intent_blob(
        force_restart=force_restart, existing_has_ready_at=_existing_has_ready_at
    ):
        _intent = dict(_existing) if isinstance(_existing, dict) else {}
        _intent.update(
            {
                "instance_id": ident.instance_id,
                "server_name": ident.instance_id,
                "podman_container": ident.container,
                "podman_volume": ident.volume,
            }
        )
        lsec.write(_scope, ident.instance_id, _intent)

    # Port is resolved inside provision() — pass the raw explicit value (or 0
    # for auto).  provision() handles: reuse live port (running), reuse
    # previous binding (exited), or allocate from HOST_PORT_RANGE (new).
    db_host = readiness_host()  # set by activate() above via set_db_host()

    container, host_port, ready_confirmed = provision(
        profile,
        cfg,
        epoch_pin=epoch_pin,
        port=port,
        target=tgt,
        size=size,
        cpu=cpu,
        ram_gb=ram_gb,
        version=version,
        runtime=runtime,
        use_gvenzl=use_gvenzl,
        source=source,
        connection=rc.connection_name,
        vm_name=canonical_vm,
        parent_vm=canonical_vm,
        force_restart=force_restart,
        ref=ref,
    )
    # Print the actual resolved port, not the pre-provision allocation.
    # For a running container provision() returns its live port (may differ
    # from shared_port); for a stopped container the reuse-port logic picks
    # the previously-configured port.
    print(f"==> [host:{host.name}] dial {db_host}:{host_port}")

    # Update intent blob with the allocated port so --force-restart can reuse
    # the same port if configure() is interrupted before writing the full blob.
    _partial = lsec.read(_scope, ident.instance_id)
    if isinstance(_partial, dict) and not _partial.get("ready_at"):
        _partial["port"] = host_port
        lsec.write(_scope, ident.instance_id, _partial)

    _vm_flag = f" --server {canonical_vm}" if canonical_vm else ""
    try:
        blob = configure(
            profile,
            cfg,
            container,
            host_port,
            epoch_pin=epoch_pin,
            version=version,
            runtime=runtime,
            source=source,
            target=tgt,
            vm_name=canonical_vm,
            parent_vm=canonical_vm,
            ready_confirmed=ready_confirmed,
            ref=ref,
            _ssh=hosts.ssh_blob(host),
            _host_id=host.host_id,
            **configure_opts,
        )
    except (SystemExit, Exception) as _exc:
        # ident.instance_id is always valid — computed before provision().
        # The intent blob (written above) ensures teardown and --force-restart
        # can locate this instance even if configure() never completed.
        print(
            f"\n[ERROR] configure() failed for '{ident.instance_id}'.\n"
            f"  The container is running but LFC setup did not complete.\n"
            f"  Retry setup:  forgedb {profile.name} podman setup{_vm_flag}\n"
            f"  If it keeps failing, reprovision:\n"
            f"                forgedb {profile.name} podman setup --force-restart{_vm_flag}"
        )
        raise
    if save_snapshot:
        from forgedb.container import snapshots

        snapshots.autosave(operator, profile, container, blob, version, use_gvenzl)
    if vm:
        _open_db_firewall(vm, additional_cidrs)
    rc.close()
    return blob


def effective_source(profile: EngineProfile, source: str) -> str:
    """Resolve the source token embedded in the container name by provision().

    ``provision()`` calls this to decide which source token goes into the
    container / instance name.  ``stop`` / ``start`` / ``teardown`` and test
    helpers must call this with the same ``source`` argument so they find the
    correct container.

    Resolution order:
    1. Explicit ``source`` argument (e.g. ``"oci"``, ``"dockerhub"``): used as-is.
    2. Operator override (Oracle only): ``image_source(True)`` → ``"gvenzl"``
       or ``"oci"`` — used when the operator switches sources based on use_gvenzl.
    3. Engine default: ``profile.podman["image_source"]`` — the registry label
       declared in each engine's profile (e.g. ``"mcr"`` for SQL Server,
       ``"dockerhub"`` for MySQL/PostgreSQL, ``"icr"`` for DB2/Informix).
    """
    if source:
        return source
    op = _OPERATORS.get(profile.versions_key)
    return (op.image_source(True) if op else "") or profile.podman.get(
        "image_source", ""
    )


# Private alias so internal callers that haven't been updated yet still work.
_effective_source = effective_source


def engine_operator(db_type: str) -> "EngineOperator | None":
    """Return the EngineOperator for *db_type*, or None if unknown.

    Public accessor for test helpers and scripts that need operator fields
    (``pre_stop``, ``fail_logs``, etc.) without importing the private
    ``_OPERATORS`` dict.
    """
    return _OPERATORS.get(db_type)


def logs(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    runtime: str = "podman",
    source: str = "",
    server: str = "",
    vm_name: str = "",
    user: str = "",
    key_path: str = "",
    *,
    tail: int = 100,
    follow: bool = False,
) -> None:
    """Print container logs for a provisioned instance (--server)."""
    from forgedb.container.logs import podman_print_logs

    set_runtime(runtime)
    if not target:
        target = default_target()
    server = _resolve_lifecycle_server(
        profile,
        cfg,
        server,
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        vm_name=vm_name,
    )
    _instance_id, container, _container_only = _resolve_lifecycle_target(
        profile,
        cfg,
        server,
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        vm_name=vm_name,
    )
    if not container:
        raise SystemExit(f"No container for {server!r}.")
    podman_print_logs(container, tail=tail, follow=follow)


def teardown(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    runtime: str = "podman",
    source: str = "",
    server: str = "",
    delete_secret: bool = False,
    vm_name: str = "",
    user: str = "",
    key_path: str = "",
) -> str:
    set_runtime(runtime)
    return _lifecycle_by_server(
        profile,
        cfg,
        server,
        action="teardown",
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        delete_secret=delete_secret,
        vm_name=vm_name,
    )


def stop(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    runtime: str = "podman",
    source: str = "",
    server: str = "",
    vm_name: str = "",
    user: str = "",
    key_path: str = "",
) -> str:
    set_runtime(runtime)
    return _lifecycle_by_server(
        profile,
        cfg,
        server,
        action="stop",
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        vm_name=vm_name,
    )


def start(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    target: str = "",
    version: str = "lts",
    runtime: str = "podman",
    source: str = "",
    server: str = "",
    vm_name: str = "",
    user: str = "",
    key_path: str = "",
    ram_gb: int = 0,
    catalog: str = "",
) -> str:
    set_runtime(runtime)
    return _lifecycle_by_server(
        profile,
        cfg,
        server,
        action="start",
        epoch_pin=epoch_pin,
        target=target,
        version=version,
        source=source,
        vm_name=vm_name,
        ram_gb=ram_gb,
        catalog_override=catalog,
    )


# ── Operator registry (one import per engine) ─────────────────────────────────

from forgedb.engines.db2.podman_op import OPERATOR as _db2  # noqa: E402
from forgedb.engines.informix.podman_op import OPERATOR as _ifx  # noqa: E402
from forgedb.engines.mariadb.podman_op import OPERATOR as _mariadb  # noqa: E402
from forgedb.engines.mongodb.podman_op import OPERATOR as _mongo  # noqa: E402
from forgedb.engines.mysql.podman_op import OPERATOR as _mysql  # noqa: E402
from forgedb.engines.oracle.podman_op import OPERATOR as _oracle  # noqa: E402
from forgedb.engines.postgres.podman_op import OPERATOR as _pg  # noqa: E402
from forgedb.engines.spark.podman_op import OPERATOR as _spark  # noqa: E402
from forgedb.engines.spark_uc.podman_op import OPERATOR as _spark_uc  # noqa: E402
from forgedb.engines.sqlserver.podman_op import OPERATOR as _mssql  # noqa: E402

_OPERATORS: dict[str, EngineOperator] = {
    "db2": _db2,
    "informix": _ifx,
    "mariadb": _mariadb,
    "mongodb": _mongo,
    "mysql": _mysql,
    "oracle": _oracle,
    "postgres": _pg,
    "spark": _spark,
    "spark_uc": _spark_uc,
    "sqlserver": _mssql,
}

"""Spark + Unity Catalog Podman operator.

Single source of truth for both the CLI (providers/podman.py via _provision_fn)
and the Python context manager (providers/context.py SparkUnityContainer).
See THRIFT_UC_CMD for the Spark startup command used by both paths.

spark_uc requires two containers that must share a network so Spark can reach
the Unity Catalog REST API by hostname.  The generic provision() loop handles
one container; a provision_fn is used here to orchestrate both.

Container layout:
  {pfx}-spark-uc-{ver}-{src}-{tgt}-{epoch}       — Spark Thrift Server (port 10050)
  {pfx}-spark-uc-{ver}-{src}-{tgt}-{epoch}-uc    — Unity Catalog REST API (port 8085)

Both containers share a user-defined bridge network named after the spark-uc
container so they can reach each other by container name (Podman user-defined
networks provide automatic DNS for container names).
"""
from __future__ import annotations

import socket
import time
from typing import TYPE_CHECKING, Any

from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile

from forgedb.engines._maven import maven_container_env
from forgedb.engines.spark_uc._cmd import (  # re-exported for callers
    THRIFT_UC_CMD,
    UC_ALIAS,
    UC_API_PORT as _UC_API_PORT,
    build_thrift_uc_cmd,
)

__all__ = ["THRIFT_UC_CMD", "UC_ALIAS", "OPERATOR"]

# Thrift Server port inside the spark-uc container (same image as spark).
_THRIFT_PORT = 10000
# Host port exposed by spark-uc (avoids Qualys Cloud Agent on 10001).
_HOST_THRIFT_PORT = 10050
# Host port for Unity Catalog (avoids common local service conflicts).
_HOST_UC_PORT = 8085


def _env(pw: str) -> dict[str, str]:
    return {"SPARK_LOG_DIR": "/tmp/spark-logs"}


def _configure(
    profile: "EngineProfile",
    scope: str,
    host: str,
    host_port: int,
    admin_pw: str,
    db_arg: str,
    instance_id: str,
    container: str,
    **kw: object,
) -> dict:
    # pyhive sends the database arg as an initial USE statement.
    # "unity.default" is a two-part name (catalog.schema) and Spark resolves
    # it under spark_catalog, not unity, causing SCHEMA_NOT_FOUND.
    # Always connect to "default" and switch catalog explicitly after connecting.
    catalog = db_arg or "unity.default"
    url = f"hive://{host}:{host_port}/default"
    print(f"    URL     : {url}")
    print(f"    Catalog : USE {catalog}; SHOW TABLES")
    print(f"    Connect : forgedb.dbkit.create_engine('{url}')")
    return {
        "host_fqdn":      host,
        "port":           host_port,
        "db_type":        "spark",
        "catalog":        "default",   # hive connect db; USE unity.default after
        "uc_catalog":     catalog,     # informational: the UC namespace to USE
        "schema":         "default",
        "user":           "",          # Thrift Server: no auth (auth=NONE)
        "password":       "",
        "server_name":    instance_id,
        "connection_url": url,
    }


def _ready(
    container: str,
    host_port: int,
    admin_pw: str,
    profile: "EngineProfile",
):
    """Return a callable that returns True once HiveServer2 accepts a Thrift handshake."""
    from forgedb.container.runtime import readiness_host
    _h, _p = readiness_host(), host_port

    def _check() -> bool:
        try:
            with socket.create_connection((_h, _p), timeout=3):
                pass
        except OSError:
            return False
        try:
            from pyhive import hive  # type: ignore[import-untyped]
            conn = hive.connect(host=_h, port=_p, auth="NONE", database="default")
            conn.close()
            return True
        except Exception:
            return False

    return _check


def _wait_for_uc(host_port: int, timeout: int = 300) -> None:
    """Block until the Unity Catalog REST API responds on *host_port*."""
    import urllib.request
    url = f"http://localhost:{host_port}/api/2.1/unity-catalog/catalogs"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                if r.status < 500:
                    return
        except Exception:
            pass
        time.sleep(5)
    raise TimeoutError(f"Unity Catalog REST API not ready after {timeout}s")


def _provision_fn(
    profile: "EngineProfile",
    cfg: object,
    epoch_pin: str = "",
    port: int = 0,
    target: str = "",
    **kwargs: Any,
) -> tuple[str, int, bool]:
    """Provision spark-uc: UC sidecar + Spark on a shared Podman network.

    Returns ``(spark_container, host_port, ready_confirmed)`` to match
    ``provision()``'s contract (see EngineOperator.provision_fn).
    """
    import docker  # type: ignore[import-untyped]

    from forgedb.container import (
        container_state,
        default_target,
        get_connection,
        podman_rm,
        podman_run,
        podman_stream_ready,
        resolve_target,
        set_connection,
        set_runtime,
    )
    from forgedb.container.client import client
    from forgedb.container.identity import resolve_podman_identity
    from forgedb.core import versions
    from forgedb.core.state import gen_password, open_state, resolve_local_scope
    from forgedb.core import local_secrets as lsec
    from forgedb.providers.podman import _resolve_provision_port, effective_source

    from forgedb.container.identity import pod_location

    set_runtime(kwargs.get("runtime", "podman"))
    _version = kwargs.get("version", "lts")
    _source = kwargs.get("source", "")
    arm64_nat = versions.arm64_native(profile.versions_key, _version, _source)
    tgt = target or default_target()
    ver = versions.resolve_version(
        profile.versions_key, _version,
        deployment=versions.detect_deployment(tgt, arm64_native=arm64_nat),
    )
    # Prefer the explicit connection name forwarded from provision() (e.g. the
    # full registered Podman connection for a remote VM) over the slug derived
    # from the target string, which may be truncated for container naming.
    set_connection(kwargs.get("connection") or resolve_target(tgt))

    scope = resolve_local_scope(cfg)
    source_token = effective_source(profile, kwargs.get("source", ""))
    vm_name = kwargs.get("vm_name", "")
    location = pod_location(vm_name)
    with open_state(cfg, cloud="local") as state:
        epoch = state.epoch(epoch_pin or getattr(getattr(cfg, "app", None), "instance_key", "") or "")
        ident = resolve_podman_identity(
            state.user_prefix, profile.service_short, ver.major,
            source_token, epoch,
            location=location, mac_target=tgt,
        )
    spark_container = ident.container

    uc_container = f"{spark_container}-uc"
    network_name = spark_container  # network named after the spark container

    spark_state = container_state(spark_container)

    # ── idempotency: already running? ────────────────────────────────────────
    if spark_state == "running":
        from forgedb.container import hosts as _hosts
        host_port = _get_host_port(client(get_connection()), spark_container, _THRIFT_PORT)
        # Self-heal: a container started by older code (or a different port
        # policy) may be bound to a port outside the firewall-open range. On a
        # remote VM that port is permanently unreachable (NSG only opens
        # HOST_PORT_RANGE), so the connect test would always fail. Recreate it
        # on a valid port instead of reusing the broken binding. Local targets
        # reach any port via gvproxy, so only re-home for remote.
        if target.startswith("remote:") and host_port not in _hosts.HOST_PORT_RANGE:
            print(
                f"    [recreate] '{spark_container}' running on out-of-range port "
                f"{host_port} (need {_hosts.PORT_RANGE_STR}) — recreating on a reachable port"
            )
            podman_rm(spark_container)
            spark_state = ""  # fall through to fresh provision on an allocated port
        else:
            print(f"==> Container '{spark_container}' already running on port {host_port} - skipping start")
            # ready_confirmed=False: reusing a live container without re-running the
            # readiness check (mirrors provision()'s skip-start path).
            return spark_container, host_port, False

    # Resolve the host port the SAME way the generic provider does — i.e. a port
    # inside the firewall-open range (HOST_PORT_RANGE, 30000-30063), reusing the
    # exited container binding / recorded blob port for stability.  The custom
    # provision_fn bypasses provision()'s port allocation, so without this the
    # Thrift Server would publish on the hardcoded _HOST_THRIFT_PORT (10050),
    # which is OUTSIDE the remote-VM NSG range — readiness (and any third-party
    # consumer) could never reach it, so setup would hang at "HiveThriftServer2
    # started".  Computed before the stale-container cleanup below so an exited
    # container's existing binding can be reused.
    host_port = _resolve_provision_port(
        profile,
        container=spark_container,
        cstate=spark_state,
        scope=scope,
        instance_id=ident.instance_id,
        explicit_port=port,
    )

    # Not running, but a leftover container in any non-running state
    # (exited/created) would make `podman run --name` fail with "name already in
    # use".  Remove the stale one and recreate — mirrors the generic provider's
    # exited-container cleanup in _start_container.  The /data volume is named
    # separately and survives this removal, so persisted state is preserved.
    if spark_state:
        print(f"    [recreate] removing stale container '{spark_container}'")
        podman_rm(spark_container)

    # ── ensure shared network ─────────────────────────────────────────────────
    docker_client = client(get_connection())
    try:
        docker_client.networks.get(network_name)
    except docker.errors.NotFound:
        docker_client.networks.create(network_name, driver="bridge")
        print(f"    [network] created: {network_name}")

    uc_image = _uc_sidecar_image()

    # ── start Unity Catalog sidecar ───────────────────────────────────────────
    uc_state = container_state(uc_container)
    if uc_state == "running":
        print(f"==> Container '{uc_container}' already running — reusing")
    else:
        if uc_state:
            # Exists but not running: `podman run --name` would fail with "name
            # already in use".  UC is stateless — remove the stale one + recreate.
            print(f"    [recreate] removing stale container '{uc_container}'")
            podman_rm(uc_container)
        host_uc_port = _HOST_UC_PORT
        # Podman user-defined networks resolve containers by container name — no
        # DNS alias is needed.  Start UC on the shared network; Spark reaches it
        # by the full container name (uc_container) embedded in THRIFT_UC_CMD.
        podman_run(
            uc_image, uc_container, host_uc_port, _UC_API_PORT, env={},
            extra_flags=[f"--network={network_name}"],
        )
        # Skip localhost HTTP check for remote targets — UC port is not forwarded
        # to the local machine. Spark's startup will fail naturally if UC is down.
        if not target.startswith("remote:"):
            print(f"    Waiting for Unity Catalog REST API on port {host_uc_port}…")
            _wait_for_uc(host_uc_port, timeout=180)
            print("    Unity Catalog ready")

    # ── start Spark + UC ─────────────────────────────────────────────────────
    spark_image = versions.get_image(profile.versions_key, kwargs.get("version", "lts"))
    admin_pw = lsec.get_dba_password(scope, ident.instance_id) or gen_password()
    lsec.set_dba_password(scope, ident.instance_id, profile.default_admin, admin_pw)

    # Build the command with the actual UC container name as the UC hostname.
    # Podman user-defined networks resolve by container name, so no alias is needed.
    thrift_cmd = build_thrift_uc_cmd(uc_container, _UC_API_PORT)

    # Persistent /data volume (chowned to the container user via :U): caches the
    # resolved Delta + UC JARs so warm starts skip Ivy resolution, and holds the
    # local spark_catalog warehouse + Derby metastore. NOTE: tables created in
    # the `unity` catalog live in the UC sidecar, which is persisted separately
    # (see the sidecar block above) — this volume covers the Spark side only.
    podman_run(
        spark_image, spark_container, host_port, _THRIFT_PORT,
        env={"SPARK_LOG_DIR": "/tmp/spark-logs", **maven_container_env(kwargs.get("maven_repo", ""))},
        volumes=[f"{ident.volume}:/data:U"],
        extra_flags=[f"--network={network_name}"],
        entrypoint=["bash"],
        cmd_args=["-c", thrift_cmd],
    )

    # Wait for Thrift Server to become ready (jar download + JVM init can take ~5 min).
    ready_fn = _ready(spark_container, host_port, admin_pw, profile)
    podman_stream_ready(
        spark_container, ready_fn,
        label=f"spark_uc localhost:{host_port}",
        timeout=profile.podman.get("ready_timeout", 600),
        fn_timeout=profile.podman.get("ready_fn_timeout", 60),
    )

    # ready_confirmed=True: podman_stream_ready blocked until the handshake passed.
    return spark_container, host_port, True


def _get_host_port(docker_client: Any, container: str, container_port: int) -> int:
    """Return the host port mapped to *container_port* inside *container*."""
    try:
        c = docker_client.containers.get(container)
        ports = c.ports.get(f"{container_port}/tcp") or []
        return int(ports[0]["HostPort"]) if ports else container_port
    except Exception:
        return container_port


def _uc_sidecar_image() -> str:
    from forgedb.core.versions import _raw as _yaml_raw
    return (_yaml_raw.get("engines", {}).get("spark_uc", {})
            .get("uc_sidecar_image", "docker.io/unitycatalog/unitycatalog:latest"))


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="",
    configure_fn=_configure,
    db_arg_key="db",
    default_db="unity.default",  # UC default catalog and database
    readiness=_ready,
    provision_fn=_provision_fn,
)

"""Informix Podman operator — all container-specific Informix behavior."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.engines.informix.constants import CONTAINER_HOSTNAME
from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile

_CATALOG = "lfctest"


def _env(pw: str) -> dict[str, str]:
    return {
        "LICENSE":            "accept",
        "INFORMIX_PASSWORD":  pw,
        # DB_INIT=1 tells the IBM entrypoint to initialize the Informix
        # instance (onbar -r, oninit -iy) on first container start.
        # Without it the container starts but the database is never created
        # and the readiness dbaccess probe always fails.  Ported from azure_png_demo.
        "DB_INIT":            "1",
        "DBNAME":             _CATALOG,
    }


def _extra(spec, sku) -> list[str]:
    # Podman defaults hostname to the container name, which includes "14.10" (a dot).
    # That breaks IBM's oninit DBSERVERNAME validation ("Bad DBSERVERNAME").  Use a
    # short dot-free hostname; INFORMIXSERVER stays "informix" (onconfig.std default).
    return ["--privileged", "--hostname", CONTAINER_HOSTNAME,
            "--user", "root",      # dinit runs as root; default USER informix blocks writes
            "--cpus", str(sku["cpus"]), "--memory", sku["memory"]]


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    from forgedb.container.client import client as _ctr_client
    from forgedb.container.runtime import get_connection
    def _check() -> bool:
        try:
            ctr = _ctr_client(get_connection()).containers.get(container)
            # Run a real SQL query — rc=0 only when oninit is fully online.
            # Error 27002 ("No connections in quiescent mode") means still starting.
            rc, _ = ctr.exec_run(
                ["bash", "-l", "-c",
                 "echo 'SELECT COUNT(*) FROM systables;' | dbaccess sysmaster - 2>&1"],
                user="informix", stdout=True, stderr=True,
            )
            return rc == 0
        except Exception:
            return False
    return _check


def _configure(profile, scope, host, host_port, admin_pw, catalog, instance_id, container, **kw):
    return profile.configure(
        scope, host, host_port, "informix", admin_pw, catalog,
        instance_id, "local", "local", host,
        container=container,
    )


def _pre_stop(container: str) -> None:
    """Force Informix checkpoint (onmode -c) before podman_stop.

    onmode -c triggers an immediate Informix checkpoint, flushing all dirty
    buffer-cache pages to disk and advancing the checkpoint LSN. After the
    checkpoint, oninit can be stopped (via SIGTERM) and the resulting volume
    state is crash-consistent — the same quiesce step IBM recommends for
    NetApp SnapCenter Informix backups.

    Uses the 'informix' OS user inside the container so no explicit password
    is required (oninit trusts the informix unix UID for administrative commands).
    """
    from forgedb.container.exec import podman_exec

    out = podman_exec(
        container,
        "bash", "-l", "-c", "onmode -c 2>&1; echo EXIT:$?",
        user="informix", stderr=True, check=False,
    )
    stripped = out.strip()
    if stripped.endswith("EXIT:0"):
        print(f"  [informix] onmode -c checkpoint — stopping '{container}'")
    else:
        print(f"  [informix] [warn] onmode -c: {stripped[:200]}")


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/opt/ibm/data",
    configure_fn=_configure,
    db_arg_key="catalog",
    default_db=_CATALOG,
    extra_flags=_extra,
    readiness=_ready,
    pre_stop=_pre_stop,
)

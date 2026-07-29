"""PostgreSQL Podman operator — all container-specific PostgreSQL behavior."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.engines.postgres._volume import volume_path_for_ver as _volume_path
from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile


def _env(pw: str) -> dict[str, str]:
    return {"POSTGRES_PASSWORD": pw}


def _extra(spec, sku) -> list[str]:
    return ["--cpus", str(sku["cpus"]), "--memory", sku["memory"]]


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    from forgedb.engines.postgres.configure import _pool
    from forgedb.container.runtime import readiness_host
    return _pool(readiness_host(), host_port, "postgres", admin_pw, "postgres", "disable").ready_check()


def _configure(profile, scope, host, host_port, admin_pw, db, instance_id, container,
               sslmode="disable", **kw):
    return profile.configure(
        scope, host, host_port, "postgres", admin_pw, db,
        instance_id, "local", "local", host, sslmode=sslmode,
    )


def _pre_stop(container: str) -> None:
    """CHECKPOINT + pg_switch_wal() before podman_stop.

    CHECKPOINT forces PostgreSQL to flush all dirty shared-buffer pages to
    disk immediately. pg_switch_wal() archives the current WAL segment, so
    the volume contains a complete, sealed WAL stream with no partial segment.
    Together, PostgreSQL can start from the volume without any WAL crash
    recovery — the same two-step quiesce recommended by NetApp ONTAP for
    single-PGDATA-volume snapshots (pg_start_backup not required when the
    entire PGDATA lives on one atomically snapshotted volume).

    Uses peer authentication via the 'postgres' OS user — no password needed.
    """
    from forgedb.container.exec import podman_exec

    out = podman_exec(
        container,
        "psql", "-U", "postgres", "-c", "CHECKPOINT; SELECT pg_switch_wal();",
        user="postgres", stderr=True, check=False,
    )
    if "pg_switch_wal" in out or "1 row" in out:
        print(f"  [postgres] CHECKPOINT + pg_switch_wal — stopping '{container}'")
    else:
        print(f"  [postgres] [warn] pre_stop: {out.strip()[:200]}")


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path=_volume_path,
    configure_fn=_configure,
    db_arg_key="db",
    extra_flags=_extra,
    readiness=_ready,
    configure_kwargs={"sslmode": "disable"},
    pre_stop=_pre_stop,
)

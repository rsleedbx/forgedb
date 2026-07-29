"""MariaDB Podman operator — all container-specific MariaDB behavior."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile


def _env(pw: str) -> dict[str, str]:
    return {"MARIADB_ROOT_PASSWORD": pw}


def _extra(spec, sku) -> list[str]:
    return ["--cpus", str(sku["cpus"]), "--memory", sku["memory"]]


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    from forgedb.engines.mariadb.configure import _pool
    from forgedb.container.runtime import readiness_host
    return _pool(readiness_host(), host_port, "root", admin_pw, "information_schema").ready_check()


def _configure(profile, scope, host, host_port, admin_pw, schema, instance_id, container, **kw):
    return profile.configure(
        scope, host, host_port, "root", admin_pw, schema,
        instance_id, "local", "local", host,
    )


def _pre_stop(container: str) -> None:
    """Set innodb_fast_shutdown=0 + FLUSH TABLES before podman_stop.

    Identical strategy to MySQL: innodb_fast_shutdown=0 (InnoDB slow shutdown)
    forces MariaDB to flush all dirty buffer-pool pages, merge the change buffer,
    and purge all undo logs before the server process exits on SIGTERM. The
    volume then requires no InnoDB crash recovery on the next start.

    Mirrors the Percona / NetApp ONTAP MariaDB snapshot recommendation.
    """
    from forgedb.container.exec import podman_exec, podman_get_env

    try:
        root_pw = podman_get_env(container, "MARIADB_ROOT_PASSWORD")
    except Exception as exc:
        print(f"  [mariadb] [warn] pre_stop: could not read container env: {exc}")
        return

    sql = "SET GLOBAL innodb_fast_shutdown = 0; FLUSH TABLES;"
    # Try mariadb binary first; fall back to mysql (older images).
    for binary in ("mariadb", "mysql"):
        out = podman_exec(
            container,
            binary, "-u", "root", f"-p{root_pw}", "--host=127.0.0.1",
            "-e", sql,
            stderr=True, check=False,
        )
        if "executable file not found" in out or "No such file" in out:
            continue
        if out.strip():
            print(f"  [mariadb] [warn] pre_stop SQL: {out.strip()[:200]}")
        else:
            print(f"  [mariadb] innodb_fast_shutdown=0 + FLUSH TABLES — stopping '{container}'")
        return
    print("  [mariadb] [warn] mariadb/mysql binary not found — skipping pre_stop")


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/var/lib/mysql",
    configure_fn=_configure,
    db_arg_key="schema",
    extra_flags=_extra,
    readiness=_ready,
    pre_stop=_pre_stop,
)

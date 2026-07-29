"""MySQL Podman operator — all container-specific MySQL behavior."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile


def _env(pw: str) -> dict[str, str]:
    return {"MYSQL_ROOT_PASSWORD": pw}


def _extra(spec, sku) -> list[str]:
    return ["--cpus", str(sku["cpus"]), "--memory", sku["memory"]]


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    from forgedb.engines.mysql.configure import _pool
    from forgedb.container.runtime import readiness_host
    return _pool(readiness_host(), host_port, "root", admin_pw, "information_schema").ready_check()


def _configure(profile, scope, host, host_port, admin_pw, schema, instance_id, container, **kw):
    return profile.configure(
        scope, host, host_port, "root", admin_pw, schema,
        instance_id, "local", "local", host,
    )


def _pre_stop(container: str) -> None:
    """Set innodb_fast_shutdown=0 + FLUSH TABLES before podman_stop.

    innodb_fast_shutdown=0 (InnoDB slow shutdown) forces MySQL to flush all
    dirty buffer-pool pages, merge the change buffer, and purge all undo logs
    before mysqld exits on SIGTERM. The volume then requires no InnoDB crash
    recovery on the next start — equivalent to Oracle SHUTDOWN NORMAL.

    Mirrors the Percona / NetApp ONTAP MySQL snapshot recommendation:
    "Set innodb_fast_shutdown=0 before stopping MySQL to guarantee all InnoDB
    data is written to disk."

    FLUSH TABLES additionally closes all open table file descriptors so the
    tablespace files are fully flushed to the OS page cache before stop.
    """
    from forgedb.container.exec import podman_exec, podman_get_env

    try:
        root_pw = podman_get_env(container, "MYSQL_ROOT_PASSWORD")
    except Exception as exc:
        print(f"  [mysql] [warn] pre_stop: could not read container env: {exc}")
        return

    out = podman_exec(
        container,
        "mysql", "-u", "root", f"-p{root_pw}", "--host=127.0.0.1",
        "-e", "SET GLOBAL innodb_fast_shutdown = 0; FLUSH TABLES;",
        stderr=True, check=False,
    )
    if out.strip():
        print(f"  [mysql] [warn] pre_stop SQL: {out.strip()[:200]}")
    else:
        print(f"  [mysql] innodb_fast_shutdown=0 + FLUSH TABLES — stopping '{container}'")


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/var/lib/mysql",
    configure_fn=_configure,
    db_arg_key="schema",
    extra_flags=_extra,
    readiness=_ready,
    pre_stop=_pre_stop,
)

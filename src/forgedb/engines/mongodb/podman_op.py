"""MongoDB Podman operator — all container-specific MongoDB behavior."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile


def _env(pw: str) -> dict[str, str]:
    return {"MONGO_INITDB_ROOT_USERNAME": "admin", "MONGO_INITDB_ROOT_PASSWORD": pw}


def _extra(spec, sku) -> list[str]:
    return ["--cpus", str(sku["cpus"]), "--memory", sku["memory"]]


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    from forgedb.engines.mongodb.configure import can_connect
    from forgedb.container.runtime import readiness_host
    h = readiness_host()
    def _check() -> bool:
        try:
            return can_connect(h, host_port, "admin", admin_pw)
        except RuntimeError:
            return False
    return _check


def _post(container: str, host_port: int,
          admin_pw: str, profile: "EngineProfile") -> None:
    from forgedb.engines.mongodb.configure import rs_initiate
    from forgedb.container.runtime import readiness_host
    rs_initiate(readiness_host(), host_port, "admin", admin_pw)


def _configure(profile, scope, host, host_port, admin_pw, db, instance_id, container, **kw):
    return profile.configure(
        scope, host, host_port, "admin", admin_pw, db,
        instance_id, "local", "local", host,
    )


def _pre_stop(container: str) -> None:
    """Force WiredTiger checkpoint (fsync) before podman_stop.

    db.adminCommand({ fsync: 1 }) triggers an immediate WiredTiger checkpoint,
    flushing all dirty data pages from the cache to the data files on disk.
    Combined with the journal (always enabled in replica-set mode), this ensures
    all committed operations are persisted to the volume before stop, eliminating
    journal replay on the next start.

    Mirrors MongoDB documentation for filesystem snapshot backups: "Issue a
    db.fsyncLock() before taking snapshots to ensure consistent data files."
    Since the container is stopped immediately after the checkpoint (not a
    hot snapshot), fsync without lock is sufficient — no new writes can arrive
    between the checkpoint completion and the SIGTERM.
    """
    from forgedb.container.exec import podman_exec, podman_get_env

    try:
        admin_user = podman_get_env(container, "MONGO_INITDB_ROOT_USERNAME", "admin")
        admin_pw   = podman_get_env(container, "MONGO_INITDB_ROOT_PASSWORD")
    except Exception as exc:
        print(f"  [mongodb] [warn] pre_stop: could not read container env: {exc}")
        return

    base_args = [
        "--username", admin_user, "--password", admin_pw,
        "--authenticationDatabase", "admin",
        "--quiet", "--eval", "db.adminCommand({ fsync: 1 })",
    ]
    # Try mongosh (modern) then mongo (legacy) client.
    for client_bin in ("mongosh", "mongo"):
        out = podman_exec(
            container, client_bin, *base_args,
            stderr=True, check=False,
        )
        if "executable file not found" in out or "No such file" in out:
            continue
        if out.strip() and "ok" not in out.lower():
            print(f"  [mongodb] [warn] fsync failed: {out.strip()[:200]}")
        else:
            print(f"  [mongodb] WiredTiger fsync checkpoint — stopping '{container}'")
        return
    print("  [mongodb] [warn] mongosh/mongo not found in container — skipping pre_stop")


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/data/db",
    configure_fn=_configure,
    db_arg_key="db",
    extra_flags=_extra,
    readiness=_ready,
    post_provision=_post,
    pre_stop=_pre_stop,
)

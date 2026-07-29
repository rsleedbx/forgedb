"""SQL Server Podman operator — all container-specific SQL Server behavior."""

from __future__ import annotations

import json
import subprocess
import time
from typing import TYPE_CHECKING, Callable

from forgedb.container.client import cli_base
from forgedb.container.runtime import get_connection
from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile

# sqlcmd moved to mssql-tools18 in SQL Server 2022+ images.
_SQLCMD_PATHS = [
    "/opt/mssql-tools18/bin/sqlcmd",
    "/opt/mssql-tools/bin/sqlcmd",
]


def _env(pw: str) -> dict[str, str]:
    return {
        "ACCEPT_EULA": "Y",
        "MSSQL_SA_PASSWORD": pw,
        "MSSQL_AGENT_ENABLED": "true",
    }


def _extra(spec, sku) -> list[str]:
    return [
        "--platform",
        "linux/amd64",
        "--cpus",
        str(sku["cpus"]),
        "--memory",
        sku["memory"],
    ]


def _ready(
    container: str,
    host_port: int,
    admin_pw: str,
    profile: "EngineProfile",
    catalog: str = "",
) -> Callable[[], bool]:
    """Return a readiness callable that logs in to *catalog* (or master when empty).

    Provision passes catalog="" so readiness only waits for the server to
    accept SA logins on master — the LFC catalog does not exist until
    configure() runs afterwards.

    ``forgedb start`` passes the instance's own catalog so readiness waits
    until that database is open and accepting connections.
    """
    from forgedb.engines.sqlserver.configure import can_connect
    from forgedb.container.runtime import readiness_host

    def _check() -> bool:
        try:
            return can_connect(
                readiness_host(),
                host_port,
                "sa",
                admin_pw,
                catalog=catalog,
            )
        except Exception:
            return False

    return _check


_SQLPACKAGE_DIR = "/var/opt/mssql/sqlpackage"
_SQLPACKAGE_BIN = f"{_SQLPACKAGE_DIR}/sqlpackage"
_SQLPACKAGE_LINK = "/usr/local/bin/sqlpackage"
_SQLPACKAGE_URL = "https://aka.ms/sqlpackage-linux"


def _install_sqlpackage(container: str) -> None:
    """Install sqlpackage into the container's persistent volume.

    Stores the binary under /var/opt/mssql/sqlpackage/ so it survives
    stop/start cycles.  The symlink at /usr/local/bin/sqlpackage is
    recreated on each configure call (it lives in the container writable
    layer and is lost on teardown, but costs nothing to re-create).
    """
    from forgedb.container.exec import podman_exec

    check = podman_exec(
        container,
        "/bin/sh",
        "-c",
        f"test -x {_SQLPACKAGE_BIN} && echo OK || echo MISSING",
        check=False,
    )
    if "OK" in check:
        podman_exec(
            container,
            "/bin/sh",
            "-c",
            f"ln -sf {_SQLPACKAGE_BIN} {_SQLPACKAGE_LINK}",
            check=False,
        )
        ver = podman_exec(container, _SQLPACKAGE_BIN, "--version", check=False)
        print(f"  [sqlserver] sqlpackage already installed: {ver.strip()[:80]}")
        return

    print("  [sqlserver] installing sqlpackage ...")
    # Use Python's zipfile module to avoid the unzip dependency (missing or
    # outdated on Ubuntu 18.04/20.04 images where apt-get update may be stale).
    script = (
        f"mkdir -p {_SQLPACKAGE_DIR} && "
        f"wget -q --tries=3 --waitretry=5 -O {_SQLPACKAGE_DIR}/sqlpackage.zip {_SQLPACKAGE_URL} && "
        f'python3 -c "'
        f"import zipfile, os; "
        f"zipfile.ZipFile('{_SQLPACKAGE_DIR}/sqlpackage.zip').extractall('{_SQLPACKAGE_DIR}')\" && "
        f"rm -f {_SQLPACKAGE_DIR}/sqlpackage.zip && "
        f"chmod +x {_SQLPACKAGE_BIN} && "
        f"ln -sf {_SQLPACKAGE_BIN} {_SQLPACKAGE_LINK}"
    )
    out = podman_exec(container, "/bin/bash", "-c", script, check=False, stderr=True)
    if out.strip():
        print(f"  [sqlserver] sqlpackage install output: {out.strip()[:400]}")
    check = podman_exec(
        container,
        "/bin/sh",
        "-c",
        f"test -x {_SQLPACKAGE_BIN} && echo OK || echo MISSING",
        check=False,
    )
    if "MISSING" in check:
        print(
            f"  [sqlserver] sqlpackage install failed — binary not found at {_SQLPACKAGE_BIN}"
        )
        return
    podman_exec(
        container,
        "/bin/sh",
        "-c",
        f"ln -sf {_SQLPACKAGE_BIN} {_SQLPACKAGE_LINK}",
        check=False,
    )
    ver = podman_exec(container, _SQLPACKAGE_BIN, "--version", check=False)
    print(f"  [sqlserver] sqlpackage installed: {ver.strip()[:80]}")


def _configure(
    profile,
    scope,
    host,
    host_port,
    admin_pw,
    catalog,
    instance_id,
    container,
    mode="BOTH",
    platform="local",
    **kw,
):
    result = profile.configure(
        scope,
        host,
        host_port,
        "sa",
        admin_pw,
        catalog,
        instance_id,
        "local",
        "local",
        host,
        mode=mode,
        platform=platform,
    )
    _install_sqlpackage(container)
    return result


def _pre_stop(container: str) -> None:
    """CHECKPOINT all databases before podman_stop.

    T-SQL CHECKPOINT flushes dirty buffer-cache pages from memory to disk for
    every database. SQL Server's own SIGTERM shutdown is already transactionally
    safe, but starting from a fully checkpointed state eliminates the WAL
    roll-forward phase entirely on the next start — equivalent to the NetApp
    SnapCenter / VSS freeze-and-flush step used before storage snapshots.

    sp_MSforeachdb iterates all databases (system + user) and issues CHECKPOINT
    in each. The SA password is read from the container's environment so no
    external credential store is required.
    """
    from forgedb.container.exec import podman_exec, podman_get_env

    try:
        sa_pw = podman_get_env(container, "MSSQL_SA_PASSWORD")
    except Exception as exc:
        print(f"  [sqlserver] [warn] pre_stop: could not read container env: {exc}")
        return

    sql = "EXEC sp_MSforeachdb 'USE ?; CHECKPOINT'"
    for sqlcmd in _SQLCMD_PATHS:
        out = podman_exec(
            container,
            sqlcmd,
            "-S",
            "127.0.0.1,1433",
            "-U",
            "sa",
            "-P",
            sa_pw,
            "-C",
            "-Q",
            sql,
            stderr=True,
            check=False,
        )
        if "executable file not found" in out or "No such file" in out:
            continue
        if out.strip():
            print(f"  [sqlserver] [warn] CHECKPOINT failed: {out.strip()[:200]}")
        else:
            print(f"  [sqlserver] CHECKPOINT all databases — stopping '{container}'")
        return
    print("  [sqlserver] [warn] sqlcmd not found in container — skipping pre_stop")


def change_sa_password_in_container(
    container: str, current_pw: str, new_pw: str
) -> None:
    """Change the SQL Server SA password inside a running container via sqlcmd.

    Uses ``podman exec`` to run sqlcmd inside the container.  Requires the
    container to be running and ``current_pw`` to authenticate as sa.

    Raises
    ------
    RuntimeError
        If sqlcmd is not found in the container, or if ALTER LOGIN fails.
    """
    from forgedb.container.exec import podman_exec

    sql = (
        f"ALTER LOGIN [sa] WITH PASSWORD = N'{new_pw}', "
        "CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF"
    )
    for sqlcmd_path in _SQLCMD_PATHS:
        out = podman_exec(
            container,
            sqlcmd_path,
            "-S",
            "127.0.0.1,1433",
            "-U",
            "sa",
            "-P",
            current_pw,
            "-C",
            "-Q",
            sql,
            stderr=True,
            check=False,
        )
        if "executable file not found" in out or "No such file" in out:
            continue
        stripped = out.strip()
        if stripped and "Changed database context" not in stripped:
            raise RuntimeError(
                f"[sqlserver] change_sa_password failed: {stripped[:200]}"
            )
        return
    raise RuntimeError(
        "[sqlserver] sqlcmd not found in container — cannot change SA password"
    )


def reset_local_sa_password(container: str, new_pw: str, timeout: int = 120) -> None:
    """Reset the SQL Server SA password for a local Podman container.

    Last-resort SA password reset when the current password is completely unknown.

    ``MSSQL_SA_PASSWORD`` is only applied by the SQL Server Linux container
    entrypoint during **first-time initialization** (when no ``master.mdf``
    exists).  On an existing volume it is silently ignored.  Starting a new
    container with ``MSSQL_SA_PASSWORD=new_pw`` therefore does NOT change the
    SA password.

    The working approach (mirrors ``azure_vm_install.reset_password()``) is:
      1. Inspect: capture image, host port, and data volume name.
      2. Stop and remove the original container.
      3. Run a one-shot ``mssql-conf -n setup`` container **with**
         ``MSSQL_SA_PASSWORD=new_pw``.  This updates the password in the
         offline database files and/or ``mssql.conf``.
      4. Start a **new** container **without** ``MSSQL_SA_PASSWORD``.  Because
         the env var is absent, the entrypoint does not override the password
         that step 3 set, and SQL Server starts with ``new_pw`` as the SA
         password.
      5. Poll ``can_connect("sa", new_pw)`` until the server accepts connections.

    Prefer ``change_sa_password_in_container()`` when the current password is
    known — it is faster (no restart required) and avoids potential entrypoint
    edge cases.

    Raises
    ------
    RuntimeError
        If the container cannot be inspected, either container operation fails,
        or the server is not connectable within *timeout* seconds.
    """
    from forgedb.engines.sqlserver.configure import can_connect

    conn = get_connection()
    base = cli_base(conn)

    # ── 1. Inspect: find image, host port, and data volume ────────────────────
    r = subprocess.run(
        base + ["inspect", "--type", "container", "--format", "json", container],
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"[sqlserver-reset] cannot inspect container {container!r}: {r.stderr.strip()}"
        )
    info = json.loads(r.stdout)[0]
    image = info["Config"]["Image"]
    host_port = int(
        next(iter(info["NetworkSettings"]["Ports"].get("1433/tcp", [{}])), {}).get(
            "HostPort", 0
        )
    )
    data_vol: str = ""
    for m in info.get("Mounts", []):
        if m.get("Destination") == "/var/opt/mssql":
            data_vol = m.get("Name", m.get("Source", ""))
            break
    if not data_vol or not host_port:
        raise RuntimeError(
            f"[sqlserver-reset] cannot determine volume/port for container {container!r}"
        )

    # ── 2. Stop and remove the original container ─────────────────────────────
    print(f"  [sqlserver-reset] stopping and removing '{container}' ...")
    subprocess.run(base + ["stop", container], capture_output=True, check=False)
    subprocess.run(base + ["rm", container], capture_output=True, check=False)

    # ── 3. One-shot mssql-conf -n setup to write new_pw into the offline DB ───
    # This updates the SA password in the database files (master.mdf / mssql.conf)
    # while SQL Server is not running.
    print(f"  [sqlserver-reset] running mssql-conf -n setup on volume '{data_vol}' ...")
    setup_cmd = base + [
        "run",
        "--rm",
        "--platform",
        "linux/amd64",
        "-e",
        "ACCEPT_EULA=Y",
        "-e",
        f"MSSQL_SA_PASSWORD={new_pw}",
        "-e",
        "MSSQL_PID=developer",
        "-v",
        f"{data_vol}:/var/opt/mssql",
        image,
        "/opt/mssql/bin/mssql-conf",
        "-n",
        "setup",
    ]
    result = subprocess.run(setup_cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"[sqlserver-reset] mssql-conf setup failed (exit {result.returncode}):\n"
            f"{result.stdout[-800:]}\n{result.stderr[-400:]}"
        )

    # ── 4. Start a new container WITHOUT MSSQL_SA_PASSWORD ────────────────────
    # MSSQL_SA_PASSWORD is only applied by the entrypoint during first-time
    # initialization (no master.mdf).  On an existing volume the env var is
    # silently ignored, so passing new_pw here would NOT change the SA password.
    # Omitting the variable ensures the entrypoint does not override the password
    # that mssql-conf set in step 3.
    print(f"  [sqlserver-reset] starting '{container}' without MSSQL_SA_PASSWORD ...")
    run_cmd = base + [
        "run",
        "-d",
        "--name",
        container,
        "--platform",
        "linux/amd64",
        "-p",
        f"127.0.0.1:{host_port}:1433",
        "-e",
        "ACCEPT_EULA=Y",
        "-e",
        "MSSQL_AGENT_ENABLED=true",
        "-e",
        "MSSQL_PID=developer",
        "-v",
        f"{data_vol}:/var/opt/mssql",
        image,
    ]
    r = subprocess.run(run_cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(
            f"[sqlserver-reset] failed to start container: {r.stderr.strip()}"
        )

    # ── 4. Poll until SA login succeeds ───────────────────────────────────────
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if can_connect("127.0.0.1", host_port, "sa", new_pw):
                print(
                    f"  [sqlserver-reset] SA password reset complete for '{container}'"
                )
                return
        except Exception:
            pass
        time.sleep(3)

    raise RuntimeError(
        f"[sqlserver-reset] '{container}' not connectable with new SA password "
        f"after {timeout}s"
    )


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/var/opt/mssql",
    configure_fn=_configure,
    db_arg_key="catalog",
    bind_host="127.0.0.1",
    extra_flags=_extra,
    readiness=_ready,
    readiness_verifies_catalog=True,
    configure_kwargs={"mode": "BOTH", "platform": "local"},
    pre_stop=_pre_stop,
)

"""DB2 Podman operator — all container-specific DB2 behavior."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Callable

from forgedb.providers.podman import EngineOperator
from forgedb.container import podman_logs_contain, podman_wait_for_log
from forgedb.container.exec import podman_exec

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile

_SETUP_DONE = "Setup has completed"
_USER       = "db2inst1"
_CATALOG    = "lfctest"


def _env(pw: str) -> dict[str, str]:
    return {
        "LICENSE":       "accept",
        "DB2INSTANCE":   _USER,
        "DB2INST1_PASSWORD": pw,
        "DBNAME":        _CATALOG,
        # Disable DB2's built-in archiving and auto-configuration so the
        # container starts faster and forgedb controls all parameters.
        # Without these the IBM entrypoint enables archiving and runs
        # AUTOCONFIGURE, adding minutes to first boot and changing settings
        # forgedb's configure() then has to undo.  Ported from azure_png_demo.
        "ARCHIVE_LOGS":  "false",
        "AUTOCONFIG":    "false",
    }


def _extra(spec, sku) -> list[str]:
    return ["--privileged", "--cpus", str(sku["cpus"]), "--memory", sku["memory"]]


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    """DB2 readiness signal = "Setup has completed" log line.

    The DB2 entrypoint runs db2icrt + db2start internally; "Setup has completed"
    is logged once both finish. SQL connectivity is handled in _post, which
    re-runs db2start via a login shell (the entrypoint's non-login shell does
    not have /opt/ibm/db2/V11.5/bin on PATH).
    """
    def _check() -> bool:
        return podman_logs_contain(container, _SETUP_DONE)
    return _check


def _exit_handler(container: str, vol: str) -> bool:
    """Return True if the volume should be wiped alongside the container.

    DB2 12.x init crashes on the second boot if "Setup has completed" was never
    logged on the first run (DBI20187E fencedid bug). A volume created in that
    state has corrupted state and must be wiped. If init did complete, keep
    the volume — a fresh container against it will fast-path through init.
    """
    return not podman_logs_contain(container, _SETUP_DONE)


def _post(container: str, host_port: int,
          admin_pw: str, profile: "EngineProfile") -> None:
    """After "Setup has completed": run db2start, ensure catalog, verify can_connect."""
    from forgedb.engines.db2.configure import can_connect

    # Podman accumulates logs across stop/start cycles for the same container.
    # Pass since_container_start=True so "Setup has completed" from a previous
    # run doesn't trigger a false-positive match before IBM entrypoint finishes.
    podman_wait_for_log(
        container, _SETUP_DONE,
        label=f"DB2 '{container}' init",
        timeout=2100, interval=15, progress_interval=30,
        since_container_start=True,
    )
    print(f"==> DB2 init complete — '{container}' is ready")

    # Check if the IBM entrypoint already started the DB2 instance manager.
    # The entrypoint runs db2icrt AND db2start; if DB2 is already up we must
    # NOT clear IPC or re-run db2start — doing so would crash the running instance.
    _running_check = podman_exec(
        container, "bash", "-lc",
        "db2 list active databases 2>&1; echo EXIT:$?",
        user=_USER, stderr=True, check=False,
    ).strip()
    _db2_already_running = (
        "SQL1611W" in _running_check   # no databases active but instance is up
        or "Database name" in _running_check
        or "SQL1026N" in _running_check   # instance already started
        or ("EXIT:0" in _running_check and "SQL1032N" not in _running_check)
    )

    if _db2_already_running:
        print("    DB2 engine already running — skipping IPC cleanup + db2start")
    else:
        # The IBM entrypoint runs db2icrt (instance creation) on every start,
        # which allocates IPC shared-memory segments.  Those segments remain
        # after db2icrt exits, blocking a subsequent db2start from allocating
        # its own segments (SQL1220N).  Clean up the orphaned segments before
        # calling db2start.  Only DB2-owned segments need to be removed.
        print("    Clearing orphaned DB2 IPC resources …", end="", flush=True)
        _ipc_out = podman_exec(
            container, "bash", "-lc",
            "for id in $(ipcs -m | awk 'NR>3 && $3==\"db2inst1\"{print $2}'); do ipcrm -m $id 2>/dev/null; done; "
            "for id in $(ipcs -s | awk 'NR>3 && $3==\"db2inst1\"{print $2}'); do ipcrm -s $id 2>/dev/null; done; "
            "echo done",
            user="root", stderr=True, check=False,
        ).strip()
        print(f" {_ipc_out}")

        # db2start: SQL1063N = started OK; SQL1026N = already active.
        print("    Starting DB2 engine …", end="", flush=True)
        out = podman_exec(
            container, "bash", "-lc", "db2start 2>&1; echo EXIT:$?",
            user=_USER, stderr=True, check=False,
        ).strip()
        if "SQL1063N" in out or "SQL1026N" in out:
            print(" up")
        else:
            print(f" unexpected output: {out[:160]}")
        time.sleep(5)

    # Diagnostics: check DBM TCP config and attempt a local connection.
    # This reveals whether db2start brought up the TCP listener.
    _diag_dbm = podman_exec(
        container, "bash", "-lc",
        'db2 get dbm cfg 2>&1 | grep -E "SVCENAME|DB2COMM|TCP" | head -5',
        user=_USER, stderr=True, check=False,
    ).strip()
    print(f"  [db2-diag] DBM cfg: {_diag_dbm}")

    _diag_local = podman_exec(
        container, "bash", "-lc",
        f"db2 connect to {_CATALOG} 2>&1; db2 terminate 2>/dev/null; echo EXIT:$?",
        user=_USER, stderr=True, check=False,
    ).strip()
    print(f"  [db2-diag] local connect: {_diag_local[:200]}")

    # Explicitly activate the database so TCP connections can reach it.
    # db2start starts the instance manager but does not auto-activate databases
    # that were stopped cleanly (db2stop force).  db2 activate database is
    # idempotent: SQL1226N = already active is harmless.
    print(f"    Activating DB2 catalog '{_CATALOG}' …", end="", flush=True)
    out_act = podman_exec(
        container, "bash", "-lc",
        f"db2 activate database {_CATALOG} 2>&1; echo EXIT:$?",
        user=_USER, stderr=True, check=False,
    ).strip()
    if "SQL1226N" in out_act or "DB20000I" in out_act:
        print(" active")
    else:
        print(f" {out_act[:200]}")

    from forgedb.container.runtime import readiness_host
    _rhost = readiness_host()
    print(f"    Waiting for DB2 catalog '{_CATALOG}' …", end="", flush=True)
    catalog_created = False
    deadline = time.monotonic() + 180
    while not can_connect(_rhost, host_port, _USER, admin_pw, _CATALOG):
        if time.monotonic() > deadline:
            if catalog_created:
                raise RuntimeError(
                    f"\n[ERROR] DB2 catalog '{_CATALOG}' not accessible after creation.\n"
                    f"  Check container logs: podman logs {container}"
                )
            print("\n    Catalog not in directory — creating …", end="", flush=True)
            out = podman_exec(
                container, "bash", "-lc",
                f"db2 create database {_CATALOG} PAGESIZE 32768 2>&1; echo EXIT:$?",
                user=_USER, stderr=True, check=False,
            ).strip()
            # DB20000I = created; EXIT:4 = already exists (snapshot restore path)
            if "DB20000I" in out or "already exists" in out or "EXIT:4" in out:
                print(" created" if "DB20000I" in out else " already exists (restored)")
            else:
                print(f" output: {out[-120:]}")
            catalog_created = True
            time.sleep(30)
            deadline = time.monotonic() + 180
        print(".", end="", flush=True)
        time.sleep(5)
    print(" accessible")


def _read_admin_pw(container: str) -> str:
    """Return the stored DBA password for *container* by scanning all secret scopes."""
    import json
    from forgedb.core.paths import SECRETS_DIR
    if not SECRETS_DIR.exists():
        return ""
    for scope_dir in SECRETS_DIR.iterdir():
        if not scope_dir.is_dir():
            continue
        secret_file = scope_dir / f"{container}.json"
        if secret_file.exists():
            try:
                data = json.loads(secret_file.read_text())
                if isinstance(data, dict):
                    return data.get("dba", {}).get("password", "")
            except Exception:
                pass
    return ""


def _post_start(container: str) -> None:
    """Re-start the DB2 engine after a container resume.

    The IBM entrypoint calls db2start before sourcing db2profile so the
    binary is not on PATH — "command not found" is logged and the engine
    never comes up.  We fix this by running db2start ourselves via a login
    shell once the container's init script has finished.
    """
    from forgedb.container.exec import podman_get_port

    print(f"  [db2] post-start: starting DB2 engine inside '{container}'")
    podman_wait_for_log(
        container, _SETUP_DONE,
        label=f"DB2 '{container}' init",
        timeout=2100, interval=15, progress_interval=30,
        since_container_start=True,
    )

    print("    Clearing orphaned DB2 IPC resources …", end="", flush=True)
    podman_exec(
        container, "bash", "-lc",
        "for id in $(ipcs -m | awk 'NR>3 && $3==\"db2inst1\"{print $2}'); do ipcrm -m $id 2>/dev/null; done; "
        "for id in $(ipcs -s | awk 'NR>3 && $3==\"db2inst1\"{print $2}'); do ipcrm -s $id 2>/dev/null; done; "
        "echo done",
        user="root", stderr=True, check=False,
    )
    print(" done")

    # Re-assert TCP listener config in case the IPC crash cycle wiped the DBM cfg.
    podman_exec(
        container, "bash", "-lc",
        "db2 update dbm cfg using DB2COMM TCPIP 2>&1; "
        "db2 update dbm cfg using SVCENAME 50000 2>&1",
        user=_USER, stderr=True, check=False,
    )

    print("    Starting DB2 engine …", end="", flush=True)
    out = podman_exec(
        container, "bash", "-lc", "db2start 2>&1; echo EXIT:$?",
        user=_USER, stderr=True, check=False,
    ).strip()
    if "SQL1063N" in out or "SQL1026N" in out:
        print(" up")
    else:
        print(f" unexpected: {out[:160]}")
    time.sleep(5)

    print(f"    Activating DB2 catalog '{_CATALOG}' …", end="", flush=True)
    out_act = podman_exec(
        container, "bash", "-lc",
        f"db2 activate database {_CATALOG} 2>&1; echo EXIT:$?",
        user=_USER, stderr=True, check=False,
    ).strip()
    if "SQL1226N" in out_act or "DB20000I" in out_act:
        print(" active")
    else:
        print(f" {out_act[:200]}")

    # Verify readiness quickly: if catalog activation succeeded and in-container
    # DB2 connect succeeds, startup is functionally complete. Then do a short
    # external TCP smoke check (without long auth retries) so start doesn't
    # block for minutes when TCP auth lags behind activation.
    host_port = podman_get_port(container, 50000)
    out_local = podman_exec(
        container, "bash", "-lc",
        f"db2 connect to {_CATALOG} 2>&1; db2 terminate 2>/dev/null; echo EXIT:$?",
        user=_USER, stderr=True, check=False,
    ).strip()
    if "SQLSTATE=00000" in out_local or "EXIT:0" in out_local:
        print(f"    Catalog '{_CATALOG}' local connect … ready")
    else:
        raise RuntimeError(
            f"\n[ERROR] DB2 '{container}' catalog activation did not become queryable.\n"
            f"  Local connect output: {out_local[-200:]}"
        )

    from forgedb.core.net_probe import tcp_reachable
    from forgedb.container.runtime import readiness_host
    print(f"    TCP smoke check on port {host_port} …", end="", flush=True)
    smoke_deadline = time.monotonic() + 30
    while not tcp_reachable(readiness_host(), host_port):
        if time.monotonic() > smoke_deadline:
            print(" delayed (continuing; catalog is active)")
            break
        print(".", end="", flush=True)
        time.sleep(2)
    else:
        print(" reachable")
    print(f"==> DB2 '{container}' engine ready")


def _pre_stop(container: str) -> None:
    """Clean DB2 shutdown + fencedid ownership fix before podman_stop.

    db2stop force ensures all DB2 engine processes flush their buffers and
    release file locks before the container is stopped.  The fencedid chown
    is required because DB2 resets fencedid ownership during init; without it
    the next container start fails with DBI20187E.
    """
    print(f"  [db2] db2stop force + fencedid fix — stopping '{container}'")
    out = podman_exec(
        container, "/bin/bash", "-c",
        "source ~db2inst1/sqllib/db2profile && db2 force applications all; db2stop force",
        user=_USER, stderr=True, check=False,
    )
    last_line = out.strip().splitlines()[-1] if out.strip() else ""
    if last_line not in ("", "SQL1064N  DB2STOP processing was successful."):
        print(f"  [db2] [warn] db2stop: {out[-200:]}")

    podman_exec(
        container, "chown", "root:db2iadm1",
        f"/database/config/{_USER}/sqllib/adm/fencedid",
        user="root", stderr=True, check=False,
    )


def _create_lfc_os_users(container: str, lfc_pws: dict[str, str]) -> None:
    """Ensure each LFC user exists as an OS user with the right password.

    DB2 community Docker uses OS-level authentication.  Every user that
    connects via TCP must exist in /etc/passwd inside the container with the
    correct /etc/shadow password.  This function is idempotent: it creates
    the user if absent (useradd -M) and always resets the password so the
    stored secrets stay in sync.  Runs before db2_configure so that the SQL
    GRANT DBADM and the OS login are consistent.
    """
    for user, pw in lfc_pws.items():
        podman_exec(
            container, "bash", "-c",
            f"id {user} &>/dev/null || useradd -M {user}",
            user="root", stderr=True, check=False,
        )
        podman_exec(
            container, "bash", "-c",
            f"echo '{user}:{pw}' | chpasswd",
            user="root", stderr=True, check=False,
        )
    print(f"  [db2] OS users ensured: {', '.join(lfc_pws)}")


def _configure(profile, scope, host, host_port, admin_pw, catalog, instance_id, container, **kw):
    # DB2 uses OS authentication — LFC users must exist as OS users in the
    # container with matching passwords before SQL DBADM can be exercised.
    from forgedb.core import local_secrets as _lsec
    policy = kw.get("_credential_policy")
    lfc_pws = _lsec.materialize_lfc_passwords(scope, instance_id)
    db_pws = policy.to_db_user_passwords(lfc_pws) if policy is not None else lfc_pws
    _create_lfc_os_users(container, db_pws)
    return profile.configure(
        scope, host, host_port, _USER, admin_pw, catalog,
        instance_id, "local", "local", host,
        _credential_policy=policy,
    )


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/database",
    configure_fn=_configure,
    db_arg_key="catalog",
    default_db=_CATALOG,
    extra_flags=_extra,
    readiness=_ready,
    post_provision=_post,
    exit_handler=_exit_handler,
    pre_stop=_pre_stop,
    post_start=_post_start,
    fail_logs=[
        "DBI20187E",   # fencedid ownership bug — init can never complete on this boot
        "DBI20081E",   # not enough free disk space in /tmp — container cannot init
        # DO NOT add "command not found" patterns here.  On Podman Machine
        # rootful (native target), IBM's entrypoint script calls db2stop / db2 /
        # db2gcf / db2start in subshells where /opt/ibm/db2/V11.5/bin is not on
        # PATH.  These lines appear in the container log during SUCCESSFUL init —
        # supervisord starts DB2 independently of these shell failures.  Adding
        # them to fail_logs would cause every native --fast run to exit early.
    ],
)

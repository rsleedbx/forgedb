"""
Post-provision IBM Informix setup for LakeFlow Connect.

Informix uses PAM / OS authentication on Linux. This module creates OS users
inside the container (via root exec) and sets their passwords so that client
drivers (informix_db) can authenticate, then handles the SQL side via dbaccess
(no host-side CSDK install needed).

The Developer Image only initialises system databases - lfctest must be created
explicitly via sysmaster. bash -l (login shell) is required so the informix
user's profile sets INFORMIXDIR / INFORMIXSERVER / PATH.

Uses the Docker SDK (exec_run) rather than CLI subprocess so that the container's
own environment (APP_VENDOR_DIR, INFORMIXDIR, PATH) is used cleanly without any
host environment leakage.
"""
from __future__ import annotations

import shlex

from forgedb.container.client import client as _sdk_client
from forgedb.container.runtime import get_connection
from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable
from forgedb.dbkit import DBAPIPool
from forgedb.engines.informix.constants import INFORMIXSERVER, informix_env_exports

DEFAULT_CATALOG = "lfctest"


def _pool(host: str, port: int, user: str, password: str,
          catalog: str = DEFAULT_CATALOG, server: str = INFORMIXSERVER) -> DBAPIPool:
    """DBAPIPool backed by informix_db.

    The *server* parameter is the Informix server name from sqlhosts — it
    defaults to INFORMIXSERVER (onconfig.std DBSERVERNAME).
    """
    return DBAPIPool(
        creator=lambda: __import__("informix_db").connect(
            host=host, port=port,
            user=user, password=password,
            database=catalog,
            server=server,
        ),
        pool_size=1,
    )


def _user_granted(container: str, catalog: str, user: str) -> bool:
    """True if *user* has an entry in sysusers for *catalog*.

    Structural catalog check — confirms the GRANT CONNECT/DBA landed in the
    Informix system catalog.  Queried via dbaccess from inside the container.
    """
    cmd = (
        f"echo \"SELECT COUNT(*) FROM sysusers WHERE username='{user.lower()}';\" "
        f"| dbaccess {catalog} - 2>&1"
    )
    _, out = _exec(container, cmd)
    return any(
        line.strip().isdigit() and int(line.strip()) > 0
        for line in out.splitlines()
    )


def can_connect(host: str, port: int, user: str = "", password: str = "",
                catalog: str = DEFAULT_CATALOG, server: str = INFORMIXSERVER) -> bool:
    """True if the host is TCP-reachable and, when credentials are supplied,
    a SELECT COUNT(*) FROM systables succeeds."""
    if not tcp_reachable(host, port):
        raise RuntimeError(
            f"TCP connection to {host}:{port} failed — host unreachable or firewall blocking"
        )
    if not user:
        return True
    pool = _pool(host, port, user, password, catalog, server)
    try:
        pool.scalar("SELECT COUNT(*) FROM systables")
        return True
    except Exception:
        return False
    finally:
        pool.dispose()


def _exec(container: str, cmd: str, *, user: str = "informix") -> tuple[int, str]:
    """Run a bash -l shell command inside the container as *user* (default: informix)."""
    ctr = _sdk_client(get_connection()).containers.get(container)
    exit_code, output = ctr.exec_run(
        ["bash", "-l", "-c", cmd],
        user=user,
        stdout=True,
        stderr=True,
    )
    return exit_code, (output or b"").decode(errors="replace")


def _ensure_os_users(container: str, users: dict[str, str]) -> None:
    """Create OS users and set their passwords (idempotent via useradd -m || true).

    Informix uses PAM / OS authentication — the OS user must exist and the
    password sent by the client driver must match the OS shadow password.

    The entrypoint shim (profile.py _ENTRYPOINT_SHIM) replaces pam_sss.so with
    pam_permit.so in all PAM configs before dinit starts, so chpasswd works
    without a running SSSD daemon.
    """
    for username, password in users.items():
        pw_q = shlex.quote(password)
        un_q = shlex.quote(username)
        cmd = (
            f"useradd -m {un_q} 2>/dev/null || true && "
            f"echo {un_q}:{pw_q} | chpasswd"
        )
        exit_code, out = _exec(container, cmd, user="root")
        if exit_code != 0:
            raise RuntimeError(
                f"OS user setup failed for '{username}' (rc={exit_code}):\n{out.strip()}"
            )
    print(f"==> OS users ensured: {', '.join(users)}")


def _run(container: str, database: str, sql: str,
         ignore_codes: tuple[int, ...] = (), *, user: str = "informix") -> None:
    """Run one SQL statement via dbaccess inside the container as *user*.

    Explicitly sources the Informix environment because non-informix OS users
    (e.g. lfc_user) don't have INFORMIXDIR in their login profile.
    """
    stmt = sql.strip().rstrip(";") + ";"
    cmd = (
        informix_env_exports()
        + f"echo {shlex.quote(stmt)} | dbaccess {database} - 2>&1"
    )
    exit_code, out = _exec(container, cmd, user=user)
    if exit_code != 0:
        for code in ignore_codes:
            if f"{abs(code)}:" in out:
                return
        raise RuntimeError(f"dbaccess error (rc={exit_code}):\n{out.strip()}")


def _ensure_catalog(container: str, catalog: str) -> None:
    """Create the catalog database WITH LOG (required for CDC) if absent."""
    cmd = (
        f"echo \"SELECT COUNT(*) FROM sysdatabases WHERE name='{catalog}';\" "
        f"| dbaccess sysmaster - 2>&1"
    )
    _, out = _exec(container, cmd)
    exists = any(
        line.strip().isdigit() and int(line.strip()) > 0
        for line in out.splitlines()
    )
    if not exists:
        _run(container, "sysmaster", f"CREATE DATABASE {catalog} WITH LOG")
        print(f"==> Created Informix database '{catalog}' WITH LOG")
    else:
        print(f"==> Database '{catalog}' already exists")


def _table_count(container: str, catalog: str, table: str,
                 *, user: str = "informix") -> int:
    """Return the row count of *table* (uses dbaccess COUNT query)."""
    cmd = (
        informix_env_exports()
        + f"echo \"SELECT COUNT(*) FROM {table};\" "
        f"| dbaccess {catalog} - 2>&1"
    )
    _, out = _exec(container, cmd, user=user)
    for line in out.splitlines():
        if line.strip().isdigit():
            return int(line.strip())
    return 0


def _index_exists(container: str, catalog: str, idx_name: str) -> bool:
    cmd = (
        f"echo \"SELECT COUNT(*) FROM sysindexes WHERE idxname='{idx_name}';\" "
        f"| dbaccess {catalog} - 2>&1"
    )
    _, out = _exec(container, cmd)
    return any(
        line.strip().isdigit() and int(line.strip()) > 0
        for line in out.splitlines()
    )


def informix_configure(
    host: str, port: int, admin_user: str, admin_pw: str,
    catalog: str, lfc_users: dict[str, str],
    container: str = "",
) -> None:
    """Idempotent: safe to re-run. container is required (dbaccess via podman exec)."""
    if not container:
        raise ValueError(
            "container is required for Informix configure (dbaccess approach)"
        )

    _ensure_catalog(container, catalog)
    _ensure_os_users(container, lfc_users)

    lfc_u = next(iter(lfc_users))
    schema = lfc_u.upper()

    for user, pw in lfc_users.items():
        u = user.upper()
        _run(container, catalog, f"GRANT CONNECT TO {u}")
        _run(container, catalog, f"GRANT RESOURCE TO {u}")
        _run(container, catalog, f"GRANT DBA TO {u}")
        if not _user_granted(container, catalog, user):
            raise RuntimeError(
                f"[informix-configure] USER '{user}' not found in sysusers after GRANT"
            )
        _pool(host, port, user, pw, catalog).scalar("SELECT COUNT(*) FROM systables")
        print(f"==> User '{user}' granted CONNECT/RESOURCE/DBA and verified")

    _run(container, catalog, f"""
        CREATE TABLE IF NOT EXISTS {schema}.intpk (
            pk  SERIAL NOT NULL PRIMARY KEY,
            dt  DATETIME YEAR TO FRACTION DEFAULT CURRENT,
            ops VARCHAR(255) DEFAULT 'insert'
        )
    """, user=lfc_u)
    _run(container, catalog, f"""
        CREATE TABLE IF NOT EXISTS {schema}.dtix (
            pk  INTEGER,
            dt  DATETIME YEAR TO FRACTION DEFAULT CURRENT,
            ops VARCHAR(255) DEFAULT 'insert'
        )
    """, user=lfc_u)

    if not _index_exists(container, catalog, "idx_intpk_dt"):
        _run(container, catalog,
             f"CREATE INDEX idx_intpk_dt ON {schema}.intpk (dt)", user=lfc_u)
    if not _index_exists(container, catalog, "idx_dtix_dt"):
        _run(container, catalog,
             f"CREATE INDEX idx_dtix_dt ON {schema}.dtix (dt)", user=lfc_u)
    print("==> Tables 'intpk' and 'dtix' ready (idx_dt ensured)")

    _intpk_count = _table_count(container, catalog, f"{schema}.intpk", user=lfc_u)
    if not _intpk_count:
        # Informix does not support multi-row VALUES (...), (...) syntax.
        for _ in range(10):
            _run(container, catalog,
                 f"INSERT INTO {schema}.intpk (dt) VALUES (CURRENT)", user=lfc_u)
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = _table_count(container, catalog, f"{schema}.dtix", user=lfc_u)
    if not _dtix_count:
        for i in range(1, 11):
            _run(container, catalog,
                 f"INSERT INTO {schema}.dtix (pk, dt) VALUES ({i}, CURRENT)",
                 user=lfc_u)
        print("==> Seeded 10 rows into 'dtix'")
    else:
        print(f"==> 'dtix' already has {_dtix_count} rows - skipping seed")

    for user in lfc_users:
        u = user.upper()
        for tbl in ("intpk", "dtix"):
            _run(container, catalog,
                 f"GRANT SELECT, INSERT, UPDATE, DELETE ON {schema}.{tbl} TO {u}")


def configure(
    scope: str,
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    catalog: str,
    server_name: str,
    access_type: str,
    cloud_provider: str,
    cloud_location: str,
    container: str = "",
    configure_host: str = "",
    service: str = "ifx",
    **extra: object,
) -> dict:
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    informix_configure(
        configure_host or host, port, admin_user, admin_pw, catalog, lfc_pws,
        container=container,
    )
    lfc_u = next(iter(lfc_pws))
    return make_lfc_conn_blob(
        host, port, "informix", catalog, lfc_u.upper(), "sqlrep",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "sysmaster", server_name, lfc_pws,
        service=service,
        informix_server=INFORMIXSERVER,
        **extra,
    )

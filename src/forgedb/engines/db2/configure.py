"""
Post-provision IBM Db2 CE setup.

DB2 uses OS-level authentication: every database user must exist as an OS user
inside the container. This module handles only the SQL side; OS user creation
is done by the Podman provider via `podman exec`.
"""
from __future__ import annotations

from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable  # noqa: F401 — re-exported for providers
from forgedb.dbkit import DBAPIPool

DEFAULT_CATALOG = "lfctest"  # DB2 database name max 8 chars


def _pool(host: str, port: int, user: str, password: str, catalog: str):
    # localhost → 127.0.0.1: macOS IPv6 resolves localhost to ::1 which causes
    # SQL30081N / ECONNRESET with ibm_db_dbi.
    h = "127.0.0.1" if host == "localhost" else host
    return DBAPIPool(
        creator=lambda: __import__("ibm_db_dbi").connect(
            f"DATABASE={catalog};HOSTNAME={h};PORT={port};"
            f"PROTOCOL=TCPIP;UID={user};PWD={password};",
            "", "",
        ),
        pool_size=1,
    )


def _run_ignore(pool, sql: str, *sqlstates: str) -> None:
    """pool.run() ignoring specific DB2 SQLSTATE codes (e.g. '42710' = already exists)."""
    try:
        pool.run(sql.rstrip(";").strip())
    except Exception as exc:
        if any(state in str(exc) for state in sqlstates):
            return
        raise


def can_connect(host: str, port: int, user: str, password: str,
                catalog: str = DEFAULT_CATALOG) -> bool:
    if not tcp_reachable(host, port):
        raise RuntimeError(
            f"TCP connection to {host}:{port} failed — host unreachable or firewall blocking"
        )
    pool = _pool(host, port, user, password, catalog)
    try:
        pool.scalar("SELECT 1 FROM SYSIBM.SYSDUMMY1")
        return True
    except Exception:
        return False
    finally:
        pool.dispose()


def _dbauth_granted(pool: DBAPIPool, user: str) -> bool:
    """True if *user* has DBADM recorded in SYSCAT.DBAUTH.

    Structural catalog check — confirms the GRANT landed in the DB2 system
    catalog, not just that the SQL command returned no error.  Used as
    post-grant verification in db2_configure and as a guard in rotate.py.
    DB2 uses OS-level authentication so there is no CREATE USER; DBADM is
    granted directly to the OS username.
    """
    return bool(pool.scalar(
        "SELECT 1 FROM SYSCAT.DBAUTH "
        f"WHERE GRANTEETYPE = 'U' AND GRANTEE = UPPER('{user}') AND DBADMAUTH = 'Y'"
    ))


def db2_configure(
    host: str, port: int, admin_user: str, admin_pw: str,
    catalog: str, lfc_users: dict[str, str],
) -> None:
    """Idempotent: safe to re-run.

    Connects as admin (db2inst1) to grant DBADM to each LFC OS user, create
    the intpk/dtix tables in the primary LFC user's schema (DB2 schema =
    username uppercase), and grant table access.
    """
    adm = _pool(host, port, admin_user, admin_pw, catalog)
    lfc_u  = next(iter(lfc_users))
    lfc_pw = lfc_users[lfc_u]
    schema = lfc_u.upper()

    for user, pw in lfc_users.items():
        adm.run(f"GRANT DBADM ON DATABASE TO USER {user.upper()}")
        if not _dbauth_granted(adm, user):
            raise RuntimeError(
                f"[db2-configure] DBADM grant for '{user}' not found in SYSCAT.DBAUTH"
            )
        _pool(host, port, user, pw, catalog).scalar("SELECT 1 FROM SYSIBM.SYSDUMMY1")
        print(f"==> User '{user}' granted DBADM and verified")

    _run_ignore(adm, f"CREATE SCHEMA {schema} AUTHORIZATION {lfc_u.upper()}", "42710")

    lfc = _pool(host, port, lfc_u, lfc_pw, catalog)

    lfc.run(f"""CREATE TABLE IF NOT EXISTS {schema}.intpk (
        pk  INTEGER NOT NULL GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        dt  TIMESTAMP DEFAULT CURRENT TIMESTAMP,
        ops VARCHAR(255) DEFAULT 'insert'
    )""")
    lfc.run(f"""CREATE TABLE IF NOT EXISTS {schema}.dtix (
        pk  INTEGER,
        dt  TIMESTAMP DEFAULT CURRENT TIMESTAMP,
        ops VARCHAR(255) DEFAULT 'insert'
    )""")
    _run_ignore(lfc, f"CREATE INDEX {schema}.idx_intpk_dt ON {schema}.intpk (dt)", "42711", "01550")
    _run_ignore(lfc, f"CREATE INDEX {schema}.idx_dtix_dt  ON {schema}.dtix  (dt)", "42711", "01550")
    print("==> Tables 'intpk' and 'dtix' ready (idx_dt ensured)")

    _intpk_count = lfc.scalar(f"SELECT COUNT(*) FROM {schema}.intpk")
    if not _intpk_count:
        lfc.run(f"INSERT INTO {schema}.intpk (dt) VALUES "
                + ", ".join(["(CURRENT TIMESTAMP)"] * 10))
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = lfc.scalar(f"SELECT COUNT(*) FROM {schema}.dtix")
    if not _dtix_count:
        lfc.run(f"INSERT INTO {schema}.dtix (pk, dt) VALUES "
                + ", ".join([f"({i}, CURRENT TIMESTAMP)" for i in range(1, 11)]))
        print("==> Seeded 10 rows into 'dtix'")
    else:
        print(f"==> 'dtix' already has {_dtix_count} rows - skipping seed")

    adm.dispose()
    lfc.dispose()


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
    configure_host: str = "",
    service: str = "db2",
    **extra: object,
) -> dict:
    policy = extra.pop("_credential_policy", None)
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    db_pws = policy.to_db_user_passwords(lfc_pws) if policy is not None else lfc_pws
    db2_configure(configure_host or host, port, admin_user, admin_pw, catalog, db_pws)
    lfc_u = next(iter(db_pws))
    return make_lfc_conn_blob(
        host, port, "db2", catalog, lfc_u.upper(), "sqlrep",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "db2", server_name, lfc_pws,
        service=service,
        credential_policy=policy,
        **extra,
    )

"""
Post-provision MariaDB setup for LakeFlow Connect.

MariaDB is MySQL-protocol compatible (pymysql) but has its own Debezium
connector. Notable differences from MySQL:
    - GTID: @@gtid_binlog_pos / @@gtid_slave_pos (not @@gtid_executed)
    - auth_plugin: mysql_native_password or ed25519
    - log_bin is OFF by default and is READ-ONLY at runtime (unlike MySQL 8
      which defaults to log_bin=ON). It must be enabled via --log-bin at
      mariadbd startup — see profile.py podman.cmd_args.
    - binlog_format / binlog_row_image are runtime-settable via SET GLOBAL.
"""
from __future__ import annotations

import pymysql  # type: ignore[import-untyped]

from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable  # noqa: F401 — re-exported for providers
from forgedb.dbkit import DBAPIPool


def _pool(host: str, port: int, user: str, password: str, schema: str = "mysql"):
    return DBAPIPool(
        creator=lambda: pymysql.connect(
            host=host, port=port,
            user=user, password=password,
            database=schema,
            charset="utf8mb4",
            autocommit=False,
        ),
        pool_size=1,
        host=host,
        port=port,
    )


def can_connect(host: str, port: int, user: str, password: str,
                catalog: str = "") -> bool:
    """True if SELECT 1 succeeds. Raises RuntimeError if the host isn't TCP-reachable."""
    return _pool(host, port, user, password, "information_schema").probe()


def _user_exists(pool: DBAPIPool, user: str) -> bool:
    """True if *user*@'%' has at least one privilege row in USER_PRIVILEGES.

    Structural catalog check — confirms the row is present, not just that the
    password is correct.  Used as post-create verification in mariadb_configure
    and as a pre-rotate guard in rotate.py.
    """
    return bool(pool.scalar(
        "SELECT 1 FROM information_schema.USER_PRIVILEGES "
        f"WHERE GRANTEE = \"'{user}'@'%'\""
    ))


_RUNTIME_SETTABLE_PARAMS: list[tuple[str, str]] = [
    ("binlog_format", "row"),
    ("binlog_row_image", "full"),
]


def check_server_params(host: str, port: int, admin_user: str, admin_pw: str) -> None:
    """Verify required MariaDB server parameters for LFC binlog CDC; prints status per param.

    Read-only — reports current values without changing them.  To fix bad
    values, re-provision with --log-bin in cmd_args (log_bin) or run
    mariadb_configure() which calls _ensure_binlog_params() for the runtime
    settable ones (binlog_format, binlog_row_image).
    """
    pool = _pool(host, port, admin_user, admin_pw)
    ok = True
    params = [("log_bin", "on"), *_RUNTIME_SETTABLE_PARAMS]
    for var, want in params:
        try:
            raw = str(pool.scalar(f"SELECT @@global.{var}") or "").lower()
            got = "on" if raw == "1" else "off" if raw == "0" else raw
            if got == want:
                print(f"==>   ok {var} = {got}")
            else:
                print(f"==>   bad {var} = {raw!r}  (want {want!r})")
                ok = False
        except Exception as e:
            print(f"==>   ?? {var} - could not read: {e}")
    if ok:
        print("==> MariaDB server parameters OK for LFC binlog CDC")
    else:
        print("==> WARNING: one or more MariaDB server parameters may prevent LFC from working")
    pool.dispose()


def _ensure_binlog_params(pool) -> None:
    row = pool.query("SHOW GLOBAL VARIABLES LIKE 'log_bin'")
    got = (row[0][1] if row else "").casefold()
    if got != "on":
        raise RuntimeError(
            f"MariaDB log_bin={got!r}, expected 'on'. log_bin is a read-only "
            f"variable and must be enabled at startup via --log-bin. "
            f"Check profile.py podman.cmd_args."
        )
    print(f"==> log_bin = {got}  (ok)")

    for var, want in _RUNTIME_SETTABLE_PARAMS:
        row = pool.query(f"SHOW GLOBAL VARIABLES LIKE '{var}'")
        got = (row[0][1] if row else "").casefold()
        if got != want:
            pool.run(f"SET GLOBAL {var} = '{want}'")
            print(f"==> Set {var} = {want}")
        else:
            print(f"==> {var} = {got}  (ok)")


def mariadb_configure(
    host: str, port: int, admin_user: str, admin_pw: str,
    schema: str, lfc_users: dict[str, str],
) -> None:
    """Idempotent: safe to re-run."""
    adm = _pool(host, port, admin_user, admin_pw)

    adm.run("SET GLOBAL require_secure_transport = 0")
    _ensure_binlog_params(adm)
    adm.run(
        f"CREATE DATABASE IF NOT EXISTS `{schema}` "
        f"CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    )

    for user, pw in lfc_users.items():
        with adm.connection() as conn:
            cur = conn.cursor()
            cur.execute(f"CREATE USER IF NOT EXISTS '{user}'@'%%' IDENTIFIED BY %s", (pw,))
            cur.execute(f"ALTER USER '{user}'@'%%' IDENTIFIED BY %s", (pw,))
            cur.execute(
                f"GRANT REPLICATION CLIENT, REPLICATION SLAVE, "
                f"RELOAD, SHOW DATABASES ON *.* TO '{user}'@'%'"
            )
            cur.execute(
                f"GRANT ALTER, CREATE, CREATE ROUTINE, ALTER ROUTINE, DROP, EXECUTE, "
                f"INDEX, SELECT, INSERT, DELETE, UPDATE ON `{schema}`.* TO '{user}'@'%'"
            )
            cur.execute("FLUSH PRIVILEGES")
            conn.commit()
        if not _user_exists(adm, user):
            raise RuntimeError(
                f"[mariadb-configure] USER '{user}'@'%' not found after creation"
            )
        _pool(host, port, user, pw, schema).scalar("SELECT 1")
        print(f"==> User '{user}' created/updated and verified")

    lfc_u  = next(iter(lfc_users))
    lfc_pw = lfc_users[lfc_u]
    lfc    = _pool(host, port, lfc_u, lfc_pw, schema)
    lfc.run_many([
        """CREATE TABLE IF NOT EXISTS intpk (
               pk  INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
               dt  DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6),
               ops VARCHAR(255) DEFAULT 'insert',
               INDEX idx_dt (dt)
           )""",
        """CREATE TABLE IF NOT EXISTS dtix (
               pk  INT,
               dt  DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6),
               ops VARCHAR(255) DEFAULT 'insert',
               INDEX idx_dt (dt)
           )""",
    ])
    for table in ("intpk", "dtix"):
        if not lfc.scalar(
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.STATISTICS"
            " WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND INDEX_NAME = 'idx_dt'",
            (schema, table),
        ):
            lfc.run(f"ALTER TABLE `{table}` ADD INDEX idx_dt (dt)")
    print("==> Tables 'intpk' and 'dtix' ready (idx_dt ensured)")

    _intpk_count = lfc.scalar("SELECT COUNT(*) FROM intpk")
    if not _intpk_count:
        lfc.run("INSERT INTO intpk (dt) VALUES "
                + ", ".join(["(CURRENT_TIMESTAMP(6))"] * 10))
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = lfc.scalar("SELECT COUNT(*) FROM dtix")
    if not _dtix_count:
        lfc.run("INSERT INTO dtix (pk, dt) VALUES "
                + ", ".join([f"({i}, CURRENT_TIMESTAMP(6))" for i in range(1, 11)]))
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
    schema: str,
    server_name: str,
    access_type: str,
    cloud_provider: str,
    cloud_location: str,
    configure_host: str = "",
    service: str = "mariadb",
    **extra: object,
) -> dict:
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    mariadb_configure(configure_host or host, port, admin_user, admin_pw, schema, lfc_pws)
    return make_lfc_conn_blob(
        host, port, "mariadb", schema, schema, "binlog",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "mariadb", server_name, lfc_pws,
        service=service,
        **extra,
    )

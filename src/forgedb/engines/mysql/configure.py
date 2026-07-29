"""
Post-provision MySQL setup for LakeFlow Connect.

Creates LFC users, schema, intpk/dtix tables, and the endless_dml_loop stored
procedure. Idempotent: safe to re-run.

configure() wraps mysql_configure() and returns the v2 LfcCredential conn_blob.
"""
from __future__ import annotations

import pymysql  # type: ignore[import-untyped]

from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable  # noqa: F401 — re-exported for providers
from forgedb.dbkit import DBAPIPool


_ENDLESS_DML_LOOP = """
CREATE PROCEDURE endless_dml_loop(
  IN dml_interval_sec INT,
  IN max_iterations   INT
)
BEGIN
  DECLARE counter        INT DEFAULT 0;
  DECLARE sleep_interval INT DEFAULT COALESCE(dml_interval_sec, 60);
  DECLARE stop_after     INT DEFAULT COALESCE(max_iterations, 30);
  WHILE counter < stop_after DO
    INSERT INTO intpk (dt) VALUES (CURRENT_TIMESTAMP()), (CURRENT_TIMESTAMP()), (CURRENT_TIMESTAMP());
    COMMIT;
    DELETE FROM intpk WHERE pk = (SELECT min_pk FROM (SELECT MIN(pk) AS min_pk FROM intpk) AS t);
    COMMIT;
    UPDATE intpk SET dt = CURRENT_TIMESTAMP()
      WHERE pk = (SELECT min_pk FROM (SELECT MIN(pk) AS min_pk FROM intpk) AS t);
    COMMIT;
    INSERT INTO dtix (pk, dt) VALUES (1, CURRENT_TIMESTAMP()), (2, CURRENT_TIMESTAMP()), (3, CURRENT_TIMESTAMP());
    COMMIT;
    SELECT CONCAT('Counter ', counter, ' of ', stop_after, ' (sleeping ', sleep_interval, 's)') AS notice;
    SET counter = counter + 1;
    DO SLEEP(sleep_interval);
  END WHILE;
  SELECT CONCAT('Completed ', counter, ' iterations') AS final_notice;
END
"""

_REQUIRED_SERVER_PARAMS: list[tuple[str, str]] = [
    ("log_bin", "on"),
    ("binlog_format", "row"),
    ("binlog_row_image", "full"),
    ("require_secure_transport", "off"),
]

# MySQL 8.0.23+ only; absent on older versions.
_OPTIONAL_SERVER_PARAMS: list[tuple[str, str]] = [
    ("sql_generate_invisible_primary_key", "off"),
]

# ── security / audit ──────────────────────────────────────────────────────────

# performance_schema consumers enabled at configure time.  Works on every
# platform (AWS RDS, GCP Cloud SQL, Azure Flexible Server, self-managed) via
# plain SQL — no cloud API required.
#
# MySQL 8.0 has no events_connections_* table.  Connection tracking is done via
# performance_schema.accounts (always-on) plus socket wait events via
# events_waits_history_long.  Statement history provides query-level audit.
_PERF_SCHEMA_CONSUMERS: list[str] = [
    "events_statements_history_long",
    "events_waits_history_long",
]


def configure_security(host: str, port: int, admin_user: str, admin_pw: str) -> None:
    """Enable and verify connection-level audit logging.

    Three layers are activated, depending on the platform:

    1. performance_schema consumers (all platforms, SQL-only):
       Enables socket and statement history so ``forgedb audit`` can show
       recent connections and queries even without a native audit plugin.

    2. general_log to TABLE (self-managed / Podman only):
       SET GLOBAL general_log = ON + log_output = TABLE writes every login,
       query, and disconnect to mysql.general_log — fully SQL-queryable.
       Skipped on cloud platforms where the native audit plugin handles this.
       MariaDB Audit Plugin is NOT available in community MySQL; general_log
       is the only built-in equivalent.

    3. Native audit plugin (cloud-managed instances, via profile.py params):
       Activated at provision time per cloud:
           GCP   : database_flags  cloudsql.enable_audit_plugin = on
           Azure : params_str      audit_log_enabled = ON
           AWS   : option group    MARIADB_AUDIT_PLUGIN (automated via option_group_options)
       Logs write to CloudWatch / Cloud Logging / Azure Monitor (30d default).
    """
    pool = _pool(host, port, admin_user, admin_pw)

    # Enable socket instruments so that events_waits_history_long records
    # connection open/close events (connect = wait/io/socket/sql/accept).
    try:
        pool.run(
            "UPDATE performance_schema.setup_instruments "
            "SET ENABLED = 'YES', TIMED = 'YES' "
            "WHERE NAME LIKE 'wait/io/socket/%'"
        )
        print("==> security: enabled performance_schema socket instruments")
    except Exception as exc:
        print(f"    [warn] security: could not enable socket instruments: {exc}")

    for consumer in _PERF_SCHEMA_CONSUMERS:
        try:
            current = pool.scalar(
                "SELECT ENABLED FROM performance_schema.setup_consumers WHERE NAME = %s",
                (consumer,),
            )
            if current is None:
                print(f"    [warn] security: consumer {consumer!r} not found")
                continue
            if str(current).upper() != "YES":
                pool.run(
                    "UPDATE performance_schema.setup_consumers "
                    "SET ENABLED = 'YES' WHERE NAME = %s",
                    (consumer,),
                )
                print(f"==> security: enabled performance_schema.{consumer}")
            else:
                print(f"==>   ok performance_schema.{consumer} = YES")
        except Exception as exc:
            print(f"    [warn] security: could not configure {consumer!r}: {exc}")

    # On self-managed / Podman, enable general_log to TABLE.
    # This is the only SQL-queryable persistent login + query log available in
    # community MySQL (MariaDB Audit Plugin requires MariaDB or a custom AWS build;
    # MySQL Enterprise Audit requires the commercial edition).
    # mysql.general_log has event_time, user_host, command_type, and argument.
    # On cloud-managed instances the cloud audit plugin handles this instead;
    # general_log is not enabled there to avoid CloudWatch/Stackdriver noise.
    try:
        plugin_rows = pool.query(
            "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS "
            "WHERE PLUGIN_NAME IN ('SERVER_AUDIT', 'audit_log')"
        )
        has_audit_plugin = bool(plugin_rows)
    except Exception:
        has_audit_plugin = False
        plugin_rows = []

    if has_audit_plugin:
        for name, status in plugin_rows:
            print(f"==>   ok audit plugin {name!r} status={status}")
    else:
        # No cloud audit plugin — enable general_log to TABLE for persistent history.
        try:
            pool.run("SET GLOBAL log_output = 'TABLE'")
            pool.run("SET GLOBAL general_log = 'ON'")
            log_enabled = pool.scalar(
                "SELECT @@global.general_log"
            )
            print(
                f"==>   ok general_log to TABLE (value={log_enabled}) — "
                "login/query history queryable via mysql.general_log"
            )
        except Exception as exc:
            print(f"    [warn] security: could not enable general_log: {exc}")
        print(
            "    [info] no cloud audit plugin active (expected on self-managed/Podman); "
            "cloud instances use: GCP cloudsql.enable_audit_plugin=on, "
            "Azure audit_log_enabled=ON, AWS MARIADB_AUDIT_PLUGIN option group"
        )

    pool.dispose()


def _pool(host: str, port: int, user: str, password: str, schema: str = "mysql"):
    return DBAPIPool(
        creator=lambda: pymysql.connect(
            host=host, port=port,
            user=user, password=password,
            database=schema,
            charset="utf8mb4",
            autocommit=False,
            connect_timeout=10,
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

    Used as a structural existence check after CREATE USER and as a pre-rotate
    guard in rotate.py — tests that the row is present in the system catalog,
    not merely that the password is correct.
    """
    return bool(pool.scalar(
        "SELECT 1 FROM information_schema.USER_PRIVILEGES "
        f"WHERE GRANTEE = \"'{user}'@'%'\""
    ))


def _normalize_bool(val: str) -> str:
    v = val.strip().lower()
    if v == "1":
        return "on"
    if v == "0":
        return "off"
    return v


def check_server_params(host: str, port: int, admin_user: str, admin_pw: str) -> None:
    """Verify required MySQL server parameters for LFC binlog CDC; prints status per param."""
    pool = _pool(host, port, admin_user, admin_pw)
    ok = True
    for var, want in _REQUIRED_SERVER_PARAMS:
        try:
            raw = str(pool.scalar(f"SELECT @@{var}")).lower()
            got = _normalize_bool(raw)
            if got == want:
                print(f"==>   ok {var} = {got}")
            else:
                print(f"==>   bad {var} = {raw!r}  (want {want!r})")
                ok = False
        except Exception as e:
            print(f"==>   ?? {var} - could not read: {e}")

    for var, want in _OPTIONAL_SERVER_PARAMS:
        try:
            raw = str(pool.scalar(f"SELECT @@{var}")).lower()
            got = _normalize_bool(raw)
            if got == want:
                print(f"==>   ok {var} = {got}")
            else:
                print(f"==>   bad {var} = {got!r}  (want {want!r})")
                ok = False
        except Exception:
            pass

    if ok:
        print("==> MySQL server parameters OK for LFC binlog CDC")
    else:
        print("==> WARNING: one or more MySQL server parameters may prevent LFC from working")
    pool.dispose()


def mysql_configure(
    host: str, port: int, admin_user: str, admin_pw: str,
    schema: str, lfc_users: dict[str, str],
) -> None:
    """Idempotent post-provision MySQL setup. lfc_users maps username -> password.

    The first key (typically 'lfc_user') owns the tables + the stored procedure.
    """
    adm = _pool(host, port, admin_user, admin_pw)
    lfc_user = next(iter(lfc_users))
    lfc_pass = lfc_users[lfc_user]
    lfc = _pool(host, port, lfc_user, lfc_pass, schema)

    check_server_params(host, port, admin_user, admin_pw)

    # ── security / audit ──────────────────────────────────────────────────────
    configure_security(host, port, admin_user, admin_pw)

    adm.run(f"CREATE SCHEMA IF NOT EXISTS `{schema}`")

    for user, pw in lfc_users.items():
        adm.run_many([
            f"CREATE USER IF NOT EXISTS '{user}'@'%' IDENTIFIED BY '{pw}'",
            f"ALTER  USER '{user}'@'%' IDENTIFIED BY '{pw}'",
            f"GRANT ALTER, CREATE, CREATE ROUTINE, ALTER ROUTINE, DROP, EXECUTE,"
            f" INDEX, SELECT, INSERT, DELETE, UPDATE ON `{schema}`.* TO '{user}'@'%'",
            f"GRANT REPLICATION CLIENT ON *.* TO '{user}'@'%'",
            f"GRANT REPLICATION SLAVE  ON *.* TO '{user}'@'%'",
            f"GRANT RELOAD, SHOW DATABASES ON *.* TO '{user}'@'%'",
            "FLUSH PRIVILEGES",
        ])
        if not _user_exists(adm, user):
            raise RuntimeError(
                f"[mysql-configure] USER '{user}'@'%' not found after creation"
            )
        _pool(host, port, user, pw, schema).scalar("SELECT 1")
        print(f"==> User '{user}' created/updated and verified")

    lfc.run_many([
        """CREATE TABLE IF NOT EXISTS intpk (
              pk  SERIAL PRIMARY KEY,
              dt  TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              ops VARCHAR(255) DEFAULT 'insert',
              INDEX idx_dt (dt)
           )""",
        """CREATE TABLE IF NOT EXISTS dtix (
              pk  BIGINT,
              dt  TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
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
                + ", ".join(["(CURRENT_TIMESTAMP())"] * 10))
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = lfc.scalar("SELECT COUNT(*) FROM dtix")
    if not _dtix_count:
        lfc.run("INSERT INTO dtix (pk, dt) VALUES "
                + ", ".join([f"({i}, CURRENT_TIMESTAMP())" for i in range(1, 11)]))
        print("==> Seeded 10 rows into 'dtix'")
    else:
        print(f"==> 'dtix' already has {_dtix_count} rows - skipping seed")

    adm.run(f"DROP PROCEDURE IF EXISTS `{schema}`.`endless_dml_loop`")
    lfc.run(_ENDLESS_DML_LOOP)
    print("==> Stored procedure 'endless_dml_loop' ready")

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
    service: str = "mysql",
    **extra: object,
) -> dict:
    """Configure MySQL for LFC and return a v2 LfcCredential conn_blob.

    configure_host overrides the host for the database configure step (used by
    VM modules where the public FQDN configures but the internal DNS name lands
    in the conn_blob). When omitted, host is used for both.
    """
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    mysql_configure(configure_host or host, port, admin_user, admin_pw, schema, lfc_pws)
    return make_lfc_conn_blob(
        host, port, "mysql", schema, schema, "binlog",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "mysql", server_name, lfc_pws,
        service=service,
        **extra,
    )

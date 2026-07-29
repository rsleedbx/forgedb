"""
Post-provision SQL Server setup for LakeFlow Connect.

T-SQL scripts with GO batch separators are split in Python before being sent to
the server — GO is a sqlcmd/SSMS client directive, not actual T-SQL.

platform selector chooses the right CDC stored procedure:
    azure -> sys.sp_cdc_enable_db
    aws   -> msdb.dbo.rds_cdc_enable_db (catalog as first positional arg)
    gcp   -> msdb.dbo.gcloudsql_cdc_enable_db (catalog as first positional arg)
"""

from __future__ import annotations

import re
from typing import Any

from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable  # noqa: F401 — re-exported for providers
from forgedb.dbkit import DBAPIPool
from forgedb.dbkit._pools import mssql_pool

_CT_RETENTION = "3 DAYS"

# ── security / audit ──────────────────────────────────────────────────────────

_AUDIT_NAME = "forgedb_login_audit"
_AUDIT_SPEC_NAME = "forgedb_login_spec"

# Audit writes to a file so sys.fn_get_audit_file() can query login history.
# /var/opt/mssql/log/ already exists on Linux (SQL Server writes errorlog there)
# and the mssql OS user has write access — no directory creation needed.
# On Windows the path separator is backslash; backslash also works on Linux SQL Server.
_AUDIT_DIR = "/var/opt/mssql/log/"
_AUDIT_FILE_GLOB = "/var/opt/mssql/log/*.sqlaudit"

_CREATE_SERVER_AUDIT = f"""\
IF EXISTS (
  SELECT 1 FROM sys.server_audits
  WHERE name = N'{_AUDIT_NAME}' AND type != 'FL'
)
BEGIN
  IF EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name = N'{_AUDIT_SPEC_NAME}')
  BEGIN
    ALTER SERVER AUDIT SPECIFICATION [{_AUDIT_SPEC_NAME}] WITH (STATE = OFF)
    DROP SERVER AUDIT SPECIFICATION [{_AUDIT_SPEC_NAME}]
  END
  ALTER SERVER AUDIT [{_AUDIT_NAME}] WITH (STATE = OFF)
  DROP SERVER AUDIT [{_AUDIT_NAME}]
END
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_audits WHERE name = N'{_AUDIT_NAME}')
  CREATE SERVER AUDIT [{_AUDIT_NAME}]
  TO FILE (
    FILEPATH = N'{_AUDIT_DIR}',
    MAXSIZE = 100 MB,
    MAX_ROLLOVER_FILES = 30,
    RESERVE_DISK_SPACE = OFF
  )
  WITH (QUEUE_DELAY = 1000, ON_FAILURE = CONTINUE)
GO
ALTER SERVER AUDIT [{_AUDIT_NAME}] WITH (STATE = ON)
GO
IF NOT EXISTS (
  SELECT 1 FROM sys.server_audit_specifications WHERE name = N'{_AUDIT_SPEC_NAME}'
)
  CREATE SERVER AUDIT SPECIFICATION [{_AUDIT_SPEC_NAME}]
  FOR SERVER AUDIT [{_AUDIT_NAME}]
  ADD (FAILED_LOGIN_GROUP),
  ADD (SUCCESSFUL_LOGIN_GROUP),
  ADD (LOGOUT_GROUP)
  WITH (STATE = ON)
GO"""


def configure_security(
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    trust: bool = True,
) -> None:
    """Enable SQL Server Audit to track login, logout, and failed-login events.

    Creates a server audit named ``forgedb_login_audit`` that writes to the
    Windows Application Log (supported on Azure SQL, AWS RDS SE/EE, and
    self-managed instances).  The call is wrapped in a try/except so it does
    not abort configure on platforms that restrict server-level audits (e.g.
    GCP Cloud SQL SQL Server, SQL Server Express).
    """
    blob = {
        "host_fqdn": host,
        "port": port,
        "dba": {"user": admin_user, "password": admin_pw},
        "catalog": "master",
        "trust": trust,
    }
    pool = mssql_pool(blob, database="master")
    try:
        _exec(pool, _CREATE_SERVER_AUDIT)
        is_on = bool(
            pool.scalar(
                f"SELECT is_state_enabled FROM sys.server_audits "
                f"WHERE name = N'{_AUDIT_NAME}'"
            )
        )
        print(f"==>   ok server audit {_AUDIT_NAME!r} state={'ON' if is_on else 'OFF'}")
    except Exception as exc:
        print(
            f"    [warn] security: server audit not available on this platform "
            f"({type(exc).__name__}: {exc})"
        )
    finally:
        pool.dispose()


def _batches(sql: str) -> list[str]:
    """Split T-SQL on GO (sqlcmd batch separator)."""
    return [
        b.strip()
        for b in re.split(r"^\s*go\s*$", sql, flags=re.IGNORECASE | re.MULTILINE)
        if b.strip()
    ]


def _exec(pool_ac: DBAPIPool, sql: str) -> None:
    pool_ac.run_many(_batches(sql))


def can_connect(
    host: str,
    port: int,
    user: str,
    password: str,
    catalog: str = "",
    trust: bool = True,
) -> bool:
    """True if a login to *catalog* (or master when empty) succeeds.

    Connects directly to the target database and runs SELECT 1 — the same
    proof that ``forgedb connect --dba`` performs.

    - No catalog -> connects to master (server-up check).
    - Catalog given -> connects with ``Database=<catalog>``; DB absent or
      offline causes the login to fail (returns False); opens -> True.

    Callers that pass no catalog keep pure server-up semantics; callers that
    pass a catalog get a direct-login proof that the database is open for that
    user.
    """
    target_db = catalog or "master"
    blob = {
        "host_fqdn": host,
        "port": port,
        "dba": {"user": user, "password": password},
        "catalog": target_db,
        "trust": trust,
    }
    return mssql_pool(blob, database=target_db).probe()


# ── shared existence checks ────────────────────────────────────────────────────
# These queries are the single source of truth for "does this object exist?".
# They are used by sqlserver_configure (post-create verification), _introspect
# (pre-act snapshot), and rotate_users (pre-rotate guard).  Testing them during
# every configure run means bugs surface immediately rather than during recovery.


def _login_exists(pool_ac: DBAPIPool, user: str) -> bool:
    """True if a SQL Server login with *user* exists in master."""
    return bool(pool_ac.scalar(f"SELECT 1 FROM sys.sql_logins WHERE name = N'{user}'"))


def _catalog_user_exists(pool_cat: DBAPIPool, user: str) -> bool:
    """True if a database principal with *user* exists in the connected catalog."""
    return bool(
        pool_cat.scalar(f"SELECT 1 FROM sys.database_principals WHERE name = N'{user}'")
    )


# ── naming helpers ─────────────────────────────────────────────────────────────


def _derive_catalog(server_name: str, service: str) -> str:
    """Derive the catalog name forgedb used when provisioning this instance.

    Naming convention (names.py):
        server_name : {arm}-{service}-{loc}-{epoch}
        catalog     : {sql}_{service_sql}_db_{epoch}
    where sql = arm.replace("-", "_")

    Example:
        "robert-lee-mssql-uscentral1-1779207800", "mssql"
        → "robert_lee_mssql_db_1779207800"
    """
    parts = server_name.rsplit("-", 1)
    if len(parts) != 2 or not parts[1].isdigit():
        raise ValueError(
            f"Cannot derive catalog from server_name {server_name!r}: "
            "expected pattern {arm}-{service}-{loc}-{epoch}"
        )
    epoch = parts[1]
    marker = f"-{service}-"
    idx = parts[0].find(marker)
    if idx == -1:
        raise ValueError(
            f"Service segment '-{service}-' not found in server_name {server_name!r}"
        )
    arm = parts[0][:idx]
    sql = arm.replace("-", "_")
    service_sql = service.replace("-", "_")
    return f"{sql}_{service_sql}_db_{epoch}"


class _UserState:
    """Snapshot of a single LFC user's state before sqlserver_configure_v2 acts."""

    __slots__ = (
        "login_existed",
        "catalog_user_existed",
        "role_names",
        "missing_roles",
        "extra_roles",
    )

    def __init__(self) -> None:
        self.login_existed = False
        self.catalog_user_existed = False
        self.role_names: set[str] = set()
        self.missing_roles: set[str] = set()
        self.extra_roles: set[str] = set()


def _introspect(
    adm_master_ac: DBAPIPool,
    adm_cat_ac: DBAPIPool | None,
    expected_users: list[str],
    catalog: str,
) -> dict[str, _UserState]:
    """Query actual state of logins, catalog users, and roles; log and return results.

    Called at the top of sqlserver_configure_v2 before any IF NOT EXISTS steps.
    Returns a per-user snapshot so the caller can print 'created' vs 'updated'.

    adm_cat_ac is None when the catalog does not yet exist (first provision).
    In that case only the master-level login state is reported.
    """
    catalog_exists = bool(
        adm_master_ac.scalar(f"SELECT 1 FROM sys.databases WHERE name = N'{catalog}'")
    )
    print(
        f"==> [introspect] catalog={catalog!r}  "
        f"catalog_exists={'yes' if catalog_exists else 'MISSING'}  "
        f"users={expected_users}"
    )
    state: dict[str, _UserState] = {}
    for user in expected_users:
        s = _UserState()
        s.login_existed = _login_exists(adm_master_ac, user)
        parts: list[str] = [f"login={'yes' if s.login_existed else 'MISSING'}"]

        if catalog_exists and adm_cat_ac is not None:
            s.catalog_user_existed = _catalog_user_exists(adm_cat_ac, user)
            rows: list = (
                adm_cat_ac.query(f"""
SELECT dp2.name
FROM sys.database_role_members drm
JOIN sys.database_principals dp  ON drm.member_principal_id = dp.principal_id
JOIN sys.database_principals dp2 ON drm.role_principal_id   = dp2.principal_id
WHERE dp.name = N'{user}'
""")
                or []
            )
            s.role_names = {r[0] for r in rows}
            expected_roles = {"db_owner", "db_ddladmin"}
            s.missing_roles = expected_roles - s.role_names
            s.extra_roles = s.role_names - expected_roles
            parts += [
                f"catalog_user={'yes' if s.catalog_user_existed else 'MISSING'}",
                f"roles={sorted(s.role_names) or 'none'}",
            ]
            if s.missing_roles:
                parts.append(f"missing_roles={sorted(s.missing_roles)}")
            if s.extra_roles:
                parts.append(f"extra_roles={sorted(s.extra_roles)}")
        else:
            parts.append("catalog_user=N/A (catalog missing)")

        print(f"    [introspect] {user}: {', '.join(parts)}")
        state[user] = s
    return state


def sqlserver_configure(
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    catalog: str,
    lfc_users: dict[str, str],
    schema: str = "dbo",
    mode: str = "CT",
    trust: bool = True,
    platform: str = "azure",
) -> None:
    """Idempotent SQL Server LFC setup.

    Introspects actual state before acting so both fresh provisioning and
    recovery produce clear output about what was found vs what was created.

    mode:     "CT" (Change Tracking), "CDC", or "BOTH"
    platform: "azure" | "aws" | "gcp" — selects the correct CDC stored proc.
    """
    _CDC_DB_CMD = {
        "azure": "EXEC sys.sp_cdc_enable_db",
        "aws": f"EXEC msdb.dbo.rds_cdc_enable_db '{catalog}'",
        "gcp": f"EXEC msdb.dbo.gcloudsql_cdc_enable_db '{catalog}'",
    }.get(platform, "EXEC sys.sp_cdc_enable_db")

    _blob = {
        "host_fqdn": host,
        "port": port,
        "dba": {"user": admin_user, "password": admin_pw},
        "catalog": catalog,
        "trust": trust,
    }

    adm_master_ac = mssql_pool(_blob, database="master")

    # ── Introspect: report actual state before acting ──────────────────────────
    # adm_cat_ac is created only if the catalog already exists — connecting to a
    # non-existent database raises a login error.
    _catalog_exists = bool(
        adm_master_ac.scalar(f"SELECT 1 FROM sys.databases WHERE name = N'{catalog}'")
    )
    adm_cat_ac_pre: DBAPIPool | None = mssql_pool(_blob) if _catalog_exists else None
    _pre = _introspect(adm_master_ac, adm_cat_ac_pre, list(lfc_users), catalog)
    if adm_cat_ac_pre is not None:
        adm_cat_ac_pre.dispose()

    _exec(
        adm_master_ac,
        f"IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = N'{catalog}')\n"
        f"  CREATE DATABASE [{catalog}]",
    )
    print(f"==> Database '{catalog}' ready")

    # Catalog is now guaranteed to exist — open the working pool.
    adm_cat_ac = mssql_pool(_blob)

    _MASTER_USER_FAIL_HINT = {
        "gcp": "GCP Cloud SQL restricts CREATE USER in master to the service account — LOGIN is sufficient for LFC",
        "aws": "AWS RDS restricts CREATE USER in master for non-sysadmin accounts — LOGIN is sufficient for LFC",
    }

    for user, pw in lfc_users.items():
        _exec(
            adm_master_ac,
            f"""\
IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'{user}')
  CREATE LOGIN [{user}] WITH PASSWORD = N'{pw}';""",
        )
        try:
            _exec(adm_master_ac, f"ALTER LOGIN [{user}] WITH PASSWORD = N'{pw}';")
        except Exception as e:
            print(f"    [warn] ALTER LOGIN skipped for '{user}' (not critical): {e}")

        try:
            _exec(
                adm_master_ac,
                f"""\
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'{user}')
  CREATE USER [{user}] FOR LOGIN [{user}] WITH DEFAULT_SCHEMA = dbo;""",
            )
        except Exception as e:
            hint = _MASTER_USER_FAIL_HINT.get(platform, "")
            suffix = f" — {hint}" if hint else ""
            print(f"    [warn] CREATE USER in master skipped for '{user}'{suffix}: {e}")

        _exec(
            adm_cat_ac,
            f"""\
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'{user}')
  CREATE USER [{user}] FOR LOGIN [{user}] WITH DEFAULT_SCHEMA = dbo;
ALTER USER [{user}] WITH LOGIN = [{user}];
ALTER ROLE db_owner    ADD MEMBER [{user}];
ALTER ROLE db_ddladmin ADD MEMBER [{user}];""",
        )

        # Post-create verification using the same shared helpers used by
        # rotate_users (pre-rotate guard) and _introspect (pre-act snapshot).
        # Testing them here means bugs in the recovery/rotate path surface on
        # every configure run, not later during an incident.
        if not _login_exists(adm_master_ac, user):
            raise RuntimeError(
                f"[sqlserver-configure] LOGIN '{user}' not found after creation"
            )
        if not _catalog_user_exists(adm_cat_ac, user):
            raise RuntimeError(
                f"[sqlserver-configure] catalog USER '{user}' not found in "
                f"'{catalog}' after creation"
            )
        _test_blob = {
            "host_fqdn": host,
            "port": port,
            "dba": {"user": user, "password": pw},
            "catalog": catalog,
            "trust": trust,
        }
        mssql_pool(_test_blob).scalar("SELECT 1")
        pre = _pre.get(user, _UserState())
        login_verb = "updated" if pre.login_existed else "created"
        cat_verb = "updated" if pre.catalog_user_existed else "created"
        print(
            f"==> User '{user}' login={login_verb}  catalog_user={cat_verb}  verified"
        )

    if mode in ("CT", "BOTH"):
        _exec(
            adm_cat_ac,
            f"""\
IF NOT EXISTS (SELECT * FROM sys.change_tracking_databases WHERE database_id = db_id())
  EXEC ('ALTER DATABASE [{catalog}] SET CHANGE_TRACKING = ON \
(CHANGE_RETENTION = {_CT_RETENTION}, AUTO_CLEANUP = ON)')""",
        )
        print(f"==> Change Tracking enabled on '{catalog}'")

    if mode in ("CDC", "BOTH"):
        _exec(
            adm_cat_ac,
            f"""\
IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = db_name() AND is_cdc_enabled = 1)
  {_CDC_DB_CMD}""",
        )
        print(f"==> CDC enabled on '{catalog}'")

    if schema != "dbo":
        _exec(
            adm_cat_ac,
            f"IF SCHEMA_ID('{schema}') IS NULL EXEC ('CREATE SCHEMA [{schema}]')",
        )

    lfc_u = next(iter(lfc_users))
    lfc_pw = lfc_users[lfc_u]
    _lfc_blob = {
        "host_fqdn": host,
        "port": port,
        "dba": {"user": lfc_u, "password": lfc_pw},
        "catalog": catalog,
        "trust": trust,
    }
    lfc_pool = mssql_pool(_lfc_blob)

    _exec(
        lfc_pool,
        f"""\
IF OBJECT_ID(N'{schema}.intpk', N'U') IS NULL
  CREATE TABLE [{schema}].[intpk] (
    pk  INT IDENTITY NOT NULL PRIMARY KEY,
    dt  DATETIME,
    ops VARCHAR(255) DEFAULT 'insert'
  )""",
    )
    _exec(
        lfc_pool,
        f"""\
IF OBJECT_ID(N'{schema}.dtix', N'U') IS NULL
  CREATE TABLE [{schema}].[dtix] (
    pk  BIGINT,
    dt  DATETIME,
    ops VARCHAR(255) DEFAULT 'insert'
  )""",
    )

    _exec(
        lfc_pool,
        f"""\
IF NOT EXISTS (
  SELECT 1 FROM sys.indexes i
  JOIN sys.tables t ON i.object_id = t.object_id
  JOIN sys.schemas s ON t.schema_id = s.schema_id
  WHERE s.name = '{schema}' AND t.name = 'intpk' AND i.name = 'idx_dt'
)
  CREATE INDEX idx_dt ON [{schema}].[intpk] (dt)""",
    )
    _exec(
        lfc_pool,
        f"""\
IF NOT EXISTS (
  SELECT 1 FROM sys.indexes i
  JOIN sys.tables t ON i.object_id = t.object_id
  JOIN sys.schemas s ON t.schema_id = s.schema_id
  WHERE s.name = '{schema}' AND t.name = 'dtix' AND i.name = 'idx_dt'
)
  CREATE INDEX idx_dt ON [{schema}].[dtix] (dt)""",
    )
    print("==> Tables 'intpk' and 'dtix' ready (idx_dt ensured)")

    _intpk_count = lfc_pool.scalar(f"SELECT COUNT(*) FROM [{schema}].[intpk]")
    if not _intpk_count:
        lfc_pool.run(
            f"INSERT INTO [{schema}].[intpk] (dt) VALUES "
            + ", ".join(["(GETDATE())"] * 10)
        )
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = lfc_pool.scalar(f"SELECT COUNT(*) FROM [{schema}].[dtix]")
    if not _dtix_count:
        lfc_pool.run(
            f"INSERT INTO [{schema}].[dtix] (pk, dt) VALUES "
            + ", ".join([f"({i}, GETDATE())" for i in range(1, 11)])
        )
        print("==> Seeded 10 rows into 'dtix'")
    else:
        print(f"==> 'dtix' already has {_dtix_count} rows - skipping seed")

    if mode in ("CT", "BOTH"):
        _exec(
            adm_cat_ac,
            f"""\
IF NOT EXISTS (
  SELECT 1 FROM sys.change_tracking_tables ctt
  JOIN sys.tables t ON ctt.object_id = t.object_id
  WHERE t.schema_id = SCHEMA_ID('{schema}') AND t.name = 'intpk'
)
  ALTER TABLE [{schema}].[intpk] ENABLE CHANGE_TRACKING \
WITH (TRACK_COLUMNS_UPDATED = ON)""",
        )
        print("==> Change Tracking enabled on 'intpk'")

    if mode in ("CDC", "BOTH"):
        _exec(
            adm_cat_ac,
            f"""\
IF NOT EXISTS (
  SELECT 1 FROM sys.tables t
  JOIN sys.schemas s ON t.schema_id = s.schema_id
  WHERE t.is_tracked_by_cdc = 1 AND s.name = '{schema}' AND t.name = 'dtix'
)
  EXEC sys.sp_cdc_enable_table
    @source_schema = N'{schema}',
    @source_name   = N'dtix',
    @role_name     = NULL,
    @supports_net_changes = 0""",
        )
        print("==> CDC enabled on 'dtix'")

    # ── security / audit ──────────────────────────────────────────────────────
    configure_security(host, port, admin_user, admin_pw, trust=trust)

    adm_master_ac.dispose()
    adm_cat_ac.dispose()
    lfc_pool.dispose()
    print(f"==> [sqlserver-configure] Done.  catalog={catalog}  mode={mode}")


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
    schema: str = "dbo",
    mode: str = "CT",
    trust: bool = True,
    platform: str = "azure",
    configure_host: str = "",
    service: str = "mssql",
    **extra: Any,
) -> dict:
    """Configure SQL Server for LFC and return a v2 LfcCredential conn_blob."""
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    sqlserver_configure(
        configure_host or host,
        port,
        admin_user,
        admin_pw,
        catalog,
        lfc_pws,
        schema=schema,
        mode=mode,
        trust=trust,
        platform=platform,
    )
    cdc_label = "ct" if mode == "CT" else "cdc" if mode == "CDC" else "ct"
    return make_lfc_conn_blob(
        host,
        port,
        "sqlserver",
        catalog,
        schema,
        cdc_label,
        access_type,
        cloud_provider,
        cloud_location,
        admin_user,
        admin_pw,
        "sqlserver",
        server_name,
        lfc_pws,
        service=service,
        trust=trust,
        **extra,
    )

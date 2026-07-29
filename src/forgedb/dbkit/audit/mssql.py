"""
forgedb.dbkit.audit.mssql — SQL Server security audit checks.

Mirrors the security focus of ``audit/pg.py``:
  • Active sessions — who is connected, from where, doing what.
  • Sysadmin / privileged logins — server-level roles with elevated rights.
  • Dangerous permissions — CONTROL SERVER, ALTER ANY LOGIN, etc.
  • Database users and their roles.
  • Guest user status per database.

Replication status (CDC/CT lag, scan sessions) lives in
``forgedb.dbkit.repl.mssql``.
"""
from __future__ import annotations

from typing import Any

from forgedb.dbkit.audit._base import audit_header, audit_summary, flag, query, section
from forgedb.engines.sqlserver.configure import _AUDIT_FILE_GLOB

SUPPORTED_TYPES: frozenset[str] = frozenset({"sqlserver", "mssql"})


# ── connection / session checks ───────────────────────────────────────────────

def check_active_sessions(conn: Any) -> list[dict]:
    """All non-background sessions: login, host, program, status, query age."""
    return [r for r in query(conn, """
        SELECT
            s.login_name,
            s.host_name,
            s.program_name,
            s.status,
            s.login_time,
            DATEDIFF(second, s.last_request_start_time, GETUTCDATE()) AS idle_secs,
            s.cpu_time,
            s.logical_reads,
            LEFT(r.text, 120)                                         AS current_sql
        FROM sys.dm_exec_sessions s
        OUTER APPLY sys.dm_exec_sql_text(s.most_recent_sql_handle) AS r
        WHERE s.is_user_process = 1
          AND s.session_id <> @@SPID
        ORDER BY s.login_time
    """) if r.get("login_name")]


def check_long_running(conn: Any, threshold_seconds: int = 60) -> list[dict]:
    """Active requests running longer than *threshold_seconds*."""
    return query(conn, """
        SELECT
            s.login_name,
            s.host_name,
            s.program_name,
            DATEDIFF(second, r.start_time, GETUTCDATE()) AS running_secs,
            r.wait_type,
            LEFT(t.text, 200)                            AS query
        FROM sys.dm_exec_requests r
        JOIN sys.dm_exec_sessions s ON s.session_id = r.session_id
        OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) AS t
        WHERE s.is_user_process = 1
          AND s.session_id <> @@SPID
          AND DATEDIFF(second, r.start_time, GETUTCDATE()) > %(secs)s
        ORDER BY running_secs DESC
    """, {"secs": threshold_seconds})


# ── privilege checks ──────────────────────────────────────────────────────────

def check_sysadmin_logins(conn: Any) -> list[dict]:
    """Server-level logins that are members of sysadmin or securityadmin."""
    return query(conn, """
        SELECT
            sp.name                                           AS login_name,
            sp.type_desc                                     AS login_type,
            srm.role_principal_id,
            sr.name                                          AS server_role,
            sp.is_disabled,
            CONVERT(varchar(23), sp.create_date, 121)        AS created_at,
            CONVERT(varchar(23), sp.modify_date, 121)        AS modified_at
        FROM sys.server_principals sp
        JOIN sys.server_role_members srm ON srm.member_principal_id = sp.principal_id
        JOIN sys.server_principals sr    ON sr.principal_id = srm.role_principal_id
        WHERE sr.name IN ('sysadmin', 'securityadmin', 'serveradmin', 'processadmin')
          AND sp.type NOT IN ('R')
        ORDER BY sr.name, sp.name
    """)


def check_dangerous_server_permissions(conn: Any) -> list[dict]:
    """Explicit CONTROL SERVER, ALTER ANY LOGIN, or IMPERSONATE ANY LOGIN grants."""
    return query(conn, """
        SELECT
            sp.name                 AS grantee,
            sp.type_desc            AS login_type,
            perm.permission_name,
            perm.state_desc         AS grant_state
        FROM sys.server_permissions perm
        JOIN sys.server_principals sp ON sp.principal_id = perm.grantee_principal_id
        WHERE perm.permission_name IN (
                'CONTROL SERVER', 'ALTER ANY LOGIN',
                'IMPERSONATE ANY LOGIN', 'ALTER ANY CREDENTIAL',
                'VIEW ANY DATABASE', 'SHUTDOWN')
          AND perm.state IN ('G', 'W')
          AND sp.type NOT IN ('R')
        ORDER BY perm.permission_name, sp.name
    """)


def check_db_users_and_roles(conn: Any) -> list[dict]:
    """Database users with their role memberships in the current database."""
    return query(conn, """
        SELECT
            dp.name                                           AS db_user,
            dp.type_desc,
            COALESCE(sp.name, '')                            AS mapped_login,
            sp.is_disabled                                   AS login_disabled,
            COALESCE(
                STRING_AGG(dr.name, ', ') WITHIN GROUP (ORDER BY dr.name), ''
            )                                                AS db_roles
        FROM sys.database_principals dp
        LEFT JOIN sys.server_principals sp
               ON sp.sid = dp.sid AND sp.type NOT IN ('R')
        LEFT JOIN sys.database_role_members drm
               ON drm.member_principal_id = dp.principal_id
        LEFT JOIN sys.database_principals dr
               ON dr.principal_id = drm.role_principal_id
        WHERE dp.type IN ('S', 'U', 'G')
          AND dp.name NOT IN ('dbo', 'guest', 'INFORMATION_SCHEMA', 'sys')
          AND dp.name NOT LIKE '##%'
        GROUP BY dp.name, dp.type_desc, sp.name, sp.is_disabled
        ORDER BY dp.name
    """)


def check_guest_access(conn: Any) -> list[dict]:
    """Databases where the guest user has CONNECT permission (widens access)."""
    return query(conn, """
        SELECT
            db.name             AS database_name,
            perm.permission_name,
            perm.state_desc     AS grant_state
        FROM sys.databases db
        CROSS APPLY (
            SELECT TOP 1 permission_name, state_desc
            FROM sys.database_permissions
            WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID('guest')
              AND permission_name = 'CONNECT'
        ) perm
        ORDER BY db.name
    """)


def check_login_history(conn: Any, limit: int = 200) -> list[dict]:
    """Historical login and logout events from the forgedb server audit file.

    Reads from sys.fn_get_audit_file() — only available when the audit target
    is FILE (not APPLICATION_LOG).  Returns an empty list if the audit file
    does not yet exist or the platform does not support file-based audit.
    """
    try:
        return query(conn, f"""
            SELECT TOP {limit}
                CONVERT(varchar(23), event_time, 121)  AS event_time,
                server_principal_name                  AS login_name,
                client_ip,
                CASE action_id
                    WHEN 'LGIS' THEN 'LOGIN_SUCCESS'
                    WHEN 'LGIF' THEN 'LOGIN_FAILED'
                    WHEN 'LGOF' THEN 'LOGOUT'
                    ELSE action_id
                END                                    AS event_type,
                CASE succeeded WHEN 1 THEN 'yes' ELSE 'no' END AS succeeded,
                session_id
            FROM sys.fn_get_audit_file(N'{_AUDIT_FILE_GLOB}', DEFAULT, DEFAULT)
            WHERE action_id IN ('LGIS', 'LGIF', 'LGOF')
            ORDER BY event_time DESC
        """)
    except Exception:
        return []


def check_orphaned_users(conn: Any) -> list[dict]:
    """Database users with no matching server login (orphaned after restore/migration)."""
    return query(conn, """
        SELECT
            dp.name     AS db_user,
            dp.type_desc,
            dp.create_date
        FROM sys.database_principals dp
        LEFT JOIN sys.server_principals sp ON sp.sid = dp.sid
        WHERE dp.type IN ('S', 'U')
          AND dp.name NOT IN ('dbo', 'guest', 'INFORMATION_SCHEMA', 'sys')
          AND dp.name NOT LIKE '##%'
          AND sp.sid IS NULL
        ORDER BY dp.name
    """)


# ── main report ───────────────────────────────────────────────────────────────

def run_audit(
    conn: Any,
    *,
    secret: dict | None = None,
    idle_threshold_hours: int = 1,
    long_query_threshold_secs: int = 60,
    trusted_cidrs: list[str] | None = None,  # noqa: ARG001
) -> dict[str, list[dict]]:
    """Run SQL Server security checks on *conn* and print a formatted report.

    For CDC / CT replication status, use ``forgedb.dbkit.repl.mssql``.
    """
    host = (secret or {}).get("host_fqdn") or (secret or {}).get("host", "")
    audit_header(host)

    results: dict[str, list[dict]] = {}

    section("1. Login history (file audit — last 200 events)  ⚠")
    rows = check_login_history(conn)
    results["login_history"] = rows
    if rows:
        flag("login_history", rows,
             ["event_time", "login_name", "client_ip", "event_type", "succeeded"])
    else:
        print("  (no audit file yet — events appear after first login post-configure)")

    section("2. Active user sessions")
    rows = check_active_sessions(conn)
    results["active_sessions"] = rows
    flag("active_sessions", rows,
         ["login_name", "host_name", "program_name", "status", "idle_secs"])

    section(f"3. Long-running requests (> {long_query_threshold_secs}s)  ⚠")
    rows = check_long_running(conn, long_query_threshold_secs)
    results["long_running"] = rows
    flag("long_running", rows,
         ["login_name", "host_name", "running_secs", "wait_type", "query"])

    section("4. Sysadmin / privileged server-role members  ⚠")
    rows = check_sysadmin_logins(conn)
    results["sysadmin_logins"] = rows
    flag("sysadmin_logins", rows,
         ["login_name", "login_type", "server_role", "is_disabled"])

    section("5. Dangerous server-level permissions  ⚠")
    rows = check_dangerous_server_permissions(conn)
    results["dangerous_perms"] = rows
    flag("dangerous_perms", rows,
         ["grantee", "login_type", "permission_name", "grant_state"])

    section("6. Database users and role memberships")
    rows = check_db_users_and_roles(conn)
    results["db_users"] = rows
    flag("db_users", rows,
         ["db_user", "type_desc", "mapped_login", "login_disabled", "db_roles"])

    section("7. Orphaned database users (no matching login)  ⚠")
    rows = check_orphaned_users(conn)
    results["orphaned_users"] = rows
    flag("orphaned_users", rows, ["db_user", "type_desc", "create_date"])

    section("8. Databases with guest CONNECT permission  ⚠")
    rows = check_guest_access(conn)
    results["guest_access"] = rows
    flag("guest_access", rows, ["database_name", "permission_name", "grant_state"])

    audit_summary(results, always_show={
        "active_sessions", "db_users",
    })
    return results

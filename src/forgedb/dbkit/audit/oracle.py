"""
forgedb.dbkit.audit.oracle — Oracle security audit checks.

Oracle provides the richest SQL-queryable audit history of all forgedb engines:

  • Login history    — unified_audit_trail (12c+) with CLIENT_IP, timestamp,
                       action name, and return code.  Falls back to
                       dba_audit_trail (Standard Auditing / 11g).
  • Active sessions  — v$session (current connections with machine, logon_time,
                       last_call_et, OS user, SQL ID)
  • Long-running     — v$session + v$sql (active sessions with elapsed time)
  • Privilege audit  — dba_sys_privs, dba_role_privs, session_privs
  • Non-system users — dba_users filtered to forgedb accounts
  • Failed logins    — from unified_audit_trail RETURN_CODE != 0

Both audit targets (Unified and Standard) are activated in configure_security():
  Unified (12c+):  CREATE AUDIT POLICY forgedb_session_policy ACTIONS LOGON, LOGOFF
  Standard (11g):  AUDIT SESSION

Replication status (LogMiner, supplemental logging) lives in
``forgedb.dbkit.repl.oracle``.
"""
from __future__ import annotations

from typing import Any

from forgedb.dbkit.audit._base import audit_header, audit_summary, flag, query, section

SUPPORTED_TYPES: frozenset[str] = frozenset({"oracle"})


# ── login history ─────────────────────────────────────────────────────────────

def check_login_history(conn: Any, limit: int = 200) -> list[dict]:
    """Historical login/logout events from unified_audit_trail (12c+).

    CLIENT_IP is available from Oracle 12.2+.  Earlier versions return NULL.
    Falls back to dba_audit_trail (Standard Auditing) if unified trail is absent.
    """
    try:
        return query(conn, f"""
            SELECT *
            FROM (
                SELECT
                    TO_CHAR(event_timestamp, 'YYYY-MM-DD HH24:MI:SS') AS event_time,
                    dbusername          AS login_name,
                    client_ip,
                    os_username,
                    authentication_type,
                    action_name,
                    CASE WHEN return_code = 0 THEN 'yes' ELSE 'no' END AS succeeded,
                    return_code
                FROM unified_audit_trail
                WHERE action_name IN ('LOGON', 'LOGOFF')
                ORDER BY event_timestamp DESC
            )
            WHERE ROWNUM <= {limit}
        """)
    except Exception:
        pass

    # Standard Audit fallback (11g / mixed-mode)
    try:
        return query(conn, f"""
            SELECT *
            FROM (
                SELECT
                    TO_CHAR(timestamp, 'YYYY-MM-DD HH24:MI:SS') AS event_time,
                    username        AS login_name,
                    terminal        AS client_ip,
                    os_username,
                    NULL            AS authentication_type,
                    action_name,
                    CASE WHEN returncode = 0 THEN 'yes' ELSE 'no' END AS succeeded,
                    returncode      AS return_code
                FROM dba_audit_trail
                WHERE action_name IN ('LOGON', 'LOGOFF', 'CONNECT')
                ORDER BY timestamp DESC
            )
            WHERE ROWNUM <= {limit}
        """)
    except Exception:
        return []


def check_failed_logins(conn: Any, limit: int = 50) -> list[dict]:
    """Failed login attempts from unified_audit_trail (return_code != 0).

    Failed logins (ORA-01017 wrong password, ORA-28000 locked account, etc.)
    are the primary indicator of credential-scanning attacks.
    """
    try:
        return query(conn, f"""
            SELECT *
            FROM (
                SELECT
                    TO_CHAR(event_timestamp, 'YYYY-MM-DD HH24:MI:SS') AS event_time,
                    dbusername      AS login_name,
                    client_ip,
                    os_username,
                    action_name,
                    return_code,
                    'ORA-' || LPAD(return_code, 5, '0') AS ora_error
                FROM unified_audit_trail
                WHERE action_name = 'LOGON'
                  AND return_code != 0
                ORDER BY event_timestamp DESC
            )
            WHERE ROWNUM <= {limit}
        """)
    except Exception:
        try:
            return query(conn, f"""
                SELECT *
                FROM (
                    SELECT
                        TO_CHAR(timestamp, 'YYYY-MM-DD HH24:MI:SS') AS event_time,
                        username        AS login_name,
                        terminal        AS client_ip,
                        os_username,
                        action_name,
                        returncode      AS return_code,
                        'ORA-' || LPAD(returncode, 5, '0') AS ora_error
                    FROM dba_audit_trail
                    WHERE action_name IN ('LOGON', 'CONNECT')
                      AND returncode != 0
                    ORDER BY timestamp DESC
                )
                WHERE ROWNUM <= {limit}
            """)
        except Exception:
            return []


# ── active sessions ───────────────────────────────────────────────────────────

def check_active_sessions(conn: Any) -> list[dict]:
    """Current sessions from v$session with connection age and last activity."""
    return query(conn, """
        SELECT
            s.sid,
            s.serial#                                          AS serial_num,
            s.username,
            s.osuser,
            s.machine,
            s.terminal,
            s.program,
            s.status,
            TO_CHAR(s.logon_time, 'YYYY-MM-DD HH24:MI:SS')   AS logon_time,
            s.last_call_et                                     AS idle_secs,
            s.sql_id                                          AS current_sql_id
        FROM v$session s
        WHERE s.type = 'USER'
          AND s.username IS NOT NULL
        ORDER BY s.logon_time
    """)


def check_long_running(conn: Any, threshold_seconds: int = 60) -> list[dict]:
    """Active queries running longer than *threshold_seconds*."""
    return query(conn, f"""
        SELECT
            s.username,
            s.machine,
            s.program,
            s.last_call_et              AS running_secs,
            s.status,
            q.sql_text
        FROM v$session s
        LEFT JOIN v$sql q ON q.sql_id = s.sql_id AND q.child_number = 0
        WHERE s.type = 'USER'
          AND s.status = 'ACTIVE'
          AND s.username IS NOT NULL
          AND s.last_call_et > {threshold_seconds}
        ORDER BY s.last_call_et DESC
    """)


# ── privilege checks ──────────────────────────────────────────────────────────

def check_dba_users(conn: Any) -> list[dict]:
    """Users with DBA role."""
    try:
        return query(conn, """
            SELECT
                grantee,
                granted_role,
                admin_option,
                default_role
            FROM dba_role_privs
            WHERE granted_role IN ('DBA', 'SYSDBA', 'SYSOPER')
              AND grantee NOT IN ('SYS', 'SYSTEM')
            ORDER BY grantee
        """)
    except Exception:
        return []


def check_non_system_users(conn: Any) -> list[dict]:
    """Non-Oracle-system database accounts with status and lock info."""
    try:
        return query(conn, """
            SELECT
                username,
                account_status,
                TO_CHAR(lock_date,     'YYYY-MM-DD') AS lock_date,
                TO_CHAR(expiry_date,   'YYYY-MM-DD') AS expiry_date,
                TO_CHAR(created,       'YYYY-MM-DD') AS created,
                profile
            FROM dba_users
            WHERE username NOT IN (
                'SYS','SYSTEM','DBSNMP','APPQOSSYS','AUDSYS','CTXSYS',
                'DVSYS','GSMADMIN_INTERNAL','LBACSYS','MDSYS','OJVMSYS',
                'OLAPSYS','ORACLE_OCM','ORDPLUGINS','ORDSYS','OUTLN',
                'REMOTE_SCHEDULER_AGENT','SI_INFORMTN_SCHEMA','SPATIAL_CSW_ADMIN_USR',
                'SPATIAL_WFS_ADMIN_USR','SYS$UMF','SYSBACKUP','SYSDG',
                'SYSKM','SYSRAC','WMSYS','XDB','XS$NULL','ANONYMOUS',
                'APEX_PUBLIC_USER','FLOWS_FILES','HR','IX','OE','PM','SCOTT',
                'SH','BI','ADMIN','RDSADMIN','GCADMIN','CLOUDSQLADMIN'
            )
            ORDER BY username
        """)
    except Exception:
        return []


# ── main report ───────────────────────────────────────────────────────────────

def run_audit(
    conn: Any,
    *,
    secret: dict | None = None,
    idle_threshold_hours: int = 1,
    long_query_threshold_secs: int = 60,
    trusted_cidrs: list[str] | None = None,  # noqa: ARG001
) -> dict[str, list[dict]]:
    """Run Oracle security checks on *conn* and print a formatted report."""
    host = (secret or {}).get("host_fqdn") or (secret or {}).get("host", "")
    audit_header(host)

    results: dict[str, list[dict]] = {}

    section("1. Login history — last 200 events (unified_audit_trail)  ⚠")
    rows = check_login_history(conn)
    results["login_history"] = rows
    if rows:
        flag("login_history", rows,
             ["event_time", "login_name", "client_ip", "action_name",
              "succeeded", "return_code"])
    else:
        print(
            "  (no audit records — run configure_security() to enable "
            "FORGEDB_SESSION_POLICY or AUDIT SESSION)"
        )

    section("2. Failed login attempts  ⚠")
    rows = check_failed_logins(conn)
    results["failed_logins"] = rows
    flag("failed_logins", rows,
         ["event_time", "login_name", "client_ip", "ora_error"])

    section("3. Active sessions")
    rows = check_active_sessions(conn)
    results["active_sessions"] = rows
    flag("active_sessions", rows,
         ["username", "machine", "status", "logon_time", "idle_secs"])

    section(f"4. Long-running queries (> {long_query_threshold_secs}s)  ⚠")
    rows = check_long_running(conn, long_query_threshold_secs)
    results["long_running"] = rows
    flag("long_running", rows,
         ["username", "machine", "running_secs", "sql_text"])

    section("5. DBA role members  ⚠")
    rows = check_dba_users(conn)
    results["dba_users"] = rows
    flag("dba_users", rows,
         ["grantee", "granted_role", "admin_option", "default_role"])

    section("6. Non-system database users")
    rows = check_non_system_users(conn)
    results["non_system_users"] = rows
    flag("non_system_users", rows,
         ["username", "account_status", "expiry_date", "created", "profile"])

    audit_summary(results, always_show={
        "active_sessions", "non_system_users",
    })
    return results

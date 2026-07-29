"""
forgedb.dbkit.audit.mysql — MySQL / MariaDB security audit checks.

MySQL has no SQL-queryable persistent login log without a native audit plugin
(MariaDB Audit Plugin on GCP/Azure/AWS; absent on self-managed Podman).

What is available via plain SQL on every platform:

  • Active sessions       — INFORMATION_SCHEMA.PROCESSLIST
  • Connection summary    — performance_schema.accounts (cumulative counts)
  • Statement history     — performance_schema.events_statements_history_long
                            (ring buffer, ~10 000 rows, thread-level tracking)
  • Socket connections    — performance_schema.socket_instances (open sockets
                            with source IP:port; active connections only)
  • Privilege inventory   — mysql.user, information_schema.USER_PRIVILEGES
  • Audit plugin status   — information_schema.PLUGINS (SERVER_AUDIT / audit_log)
                            Present on GCP (cloudsql_mysql_audit=ON),
                            Azure (audit_log_enabled=ON), and AWS (option group).
                            Absent on self-managed / Podman.

Replication status (binlog position, replica grants) lives in
``forgedb.dbkit.repl.mysql``.
"""
from __future__ import annotations

from typing import Any

from forgedb.dbkit.audit._base import audit_header, audit_summary, flag, query, section

SUPPORTED_TYPES: frozenset[str] = frozenset({"mysql", "mariadb"})


# ── active sessions ───────────────────────────────────────────────────────────

def check_active_sessions(conn: Any) -> list[dict]:
    """Current sessions from INFORMATION_SCHEMA.PROCESSLIST.

    HOST column is ``ip:port`` for TCP connections and
    ``localhost`` for socket connections.
    """
    return [r for r in query(conn, """
        SELECT
            ID            AS session_id,
            USER          AS login_name,
            HOST          AS client_host,
            DB            AS current_db,
            COMMAND       AS command,
            TIME          AS age_secs,
            STATE         AS state,
            LEFT(INFO, 120) AS current_sql
        FROM INFORMATION_SCHEMA.PROCESSLIST
        WHERE USER != 'system user'
          AND ID != CONNECTION_ID()
        ORDER BY TIME DESC
    """) if r.get("login_name")]


def check_long_running(conn: Any, threshold_seconds: int = 60) -> list[dict]:
    """Sessions running a query longer than *threshold_seconds*."""
    return [
        r for r in check_active_sessions(conn)
        if int(r.get("age_secs") or 0) >= threshold_seconds
        and str(r.get("command", "")).upper() != "SLEEP"
    ]


# ── connection summary ────────────────────────────────────────────────────────

def check_connection_summary(conn: Any) -> list[dict]:
    """Cumulative connection counts per user@host from performance_schema.accounts.

    HOST is the client IP (not ip:port).  TOTAL_CONNECTIONS is the all-time
    count since the last server restart or TRUNCATE TABLE.
    """
    try:
        return query(conn, """
            SELECT
                USER                 AS login_name,
                HOST                 AS client_ip,
                CURRENT_CONNECTIONS  AS current_conns,
                TOTAL_CONNECTIONS    AS total_conns
            FROM performance_schema.accounts
            WHERE USER IS NOT NULL
            ORDER BY TOTAL_CONNECTIONS DESC
        """)
    except Exception:
        return []


# ── statement history (ring buffer) ──────────────────────────────────────────

def check_recent_statements(conn: Any, limit: int = 100) -> list[dict]:
    """Recent statements from events_statements_history_long joined to threads.

    Provides a short audit trail of recent queries with the originating user.
    Ring buffer holds ~10 000 rows; older rows are overwritten automatically.
    """
    try:
        return query(conn, f"""
            SELECT
                FROM_UNIXTIME(h.TIMER_START / 1000000000000) AS approx_start,
                t.PROCESSLIST_USER                            AS login_name,
                t.PROCESSLIST_HOST                            AS client_host,
                h.CURRENT_SCHEMA                             AS db_name,
                h.SQL_TEXT                                   AS sql_text,
                ROUND(h.TIMER_WAIT / 1000000000, 3)          AS duration_ms
            FROM performance_schema.events_statements_history_long h
            JOIN performance_schema.threads t ON t.THREAD_ID = h.THREAD_ID
            WHERE t.PROCESSLIST_USER IS NOT NULL
              AND h.SQL_TEXT IS NOT NULL
            ORDER BY h.TIMER_START DESC
            LIMIT {limit}
        """)
    except Exception:
        return []


# ── open socket connections ───────────────────────────────────────────────────

def check_socket_connections(conn: Any) -> list[dict]:
    """Open TCP sockets from performance_schema.socket_instances.

    Shows which IP:port pairs currently have open connections to the server.
    """
    try:
        return query(conn, """
            SELECT
                OBJECT_NAME         AS socket_type,
                IP                  AS client_ip,
                PORT                AS client_port,
                THREAD_ID           AS thread_id
            FROM performance_schema.socket_instances
            WHERE IP NOT IN ('', '127.0.0.1', '::1', '::ffff:127.0.0.1')
              AND OBJECT_NAME = 'client_connection'
            ORDER BY IP
        """)
    except Exception:
        return []


# ── privilege checks ──────────────────────────────────────────────────────────

def check_privileged_users(conn: Any) -> list[dict]:
    """MySQL accounts with SUPER, GRANT OPTION, or global ALL PRIVILEGES."""
    try:
        return query(conn, """
            SELECT
                User                                   AS login_name,
                Host                                   AS host,
                IF(Super_priv       = 'Y', 'Y', '')   AS super,
                IF(Grant_priv       = 'Y', 'Y', '')   AS grant_option,
                IF(Repl_slave_priv  = 'Y', 'Y', '')   AS replication,
                IF(account_locked   = 'Y', 'Y', '')   AS locked,
                password_expired                       AS pw_expired
            FROM mysql.user
            WHERE User != ''
            ORDER BY super DESC, login_name
        """)
    except Exception:
        return []


def check_anonymous_users(conn: Any) -> list[dict]:
    """MySQL anonymous accounts (User='') that bypass credential checks."""
    try:
        return query(conn, "SELECT Host FROM mysql.user WHERE User = ''")
    except Exception:
        return []


# ── general_log (self-managed / Podman) ──────────────────────────────────────

def check_login_history(conn: Any, limit: int = 200) -> list[dict]:
    """Historical login and disconnect events from mysql.general_log.

    Available on self-managed / Podman when configure_security() enabled
    general_log to TABLE (SET GLOBAL general_log=ON + log_output=TABLE).
    Returns an empty list when general_log is disabled or on cloud instances
    that use a native audit plugin instead.

    user_host format: ``user[user] @ hostname [ip]``
    command_type: 'Connect' = login, 'Quit' = disconnect.
    """
    try:
        gen_on = conn.execute("SELECT @@global.general_log").fetchone()
        if not gen_on or not int(gen_on[0] or 0):
            return []
    except Exception:
        return []

    try:
        return query(conn, f"""
            SELECT
                event_time,
                user_host,
                command_type,
                CONVERT(argument USING utf8mb4) AS detail
            FROM mysql.general_log
            WHERE command_type IN ('Connect', 'Quit', 'Init DB')
            ORDER BY event_time DESC
            LIMIT {limit}
        """)
    except Exception:
        return []


# ── audit plugin ──────────────────────────────────────────────────────────────

def check_audit_plugin(conn: Any) -> list[dict]:
    """Native audit plugin status (SERVER_AUDIT / audit_log).

    Absent on self-managed / Podman.  Present on GCP, Azure, AWS when enabled
    via profile.py params at provision time.
    """
    try:
        return query(conn, """
            SELECT PLUGIN_NAME AS plugin_name, PLUGIN_STATUS AS status
            FROM information_schema.PLUGINS
            WHERE PLUGIN_NAME IN ('SERVER_AUDIT', 'audit_log')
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
    """Run MySQL security checks on *conn* and print a formatted report."""
    host = (secret or {}).get("host_fqdn") or (secret or {}).get("host", "")
    audit_header(host)

    results: dict[str, list[dict]] = {}

    section("1. Login history — general_log (self-managed / Podman, last 200)  ⚠")
    rows = check_login_history(conn)
    results["login_history"] = rows
    if rows:
        flag("login_history", rows,
             ["event_time", "user_host", "command_type", "detail"])
    else:
        print(
            "  (general_log disabled or cloud instance — "
            "cloud login history is in CloudWatch / Cloud Logging / Azure Monitor)"
        )

    section("2. Audit plugin status")
    rows = check_audit_plugin(conn)
    results["audit_plugin"] = rows
    if rows:
        flag("audit_plugin", rows, ["plugin_name", "status"])
    else:
        print(
            "  (no native audit plugin — expected on self-managed/Podman; "
            "general_log provides login history there instead)"
        )

    section("3. Connection summary (all-time per user@host)  ⚠")
    rows = check_connection_summary(conn)
    results["connection_summary"] = rows
    flag("connection_summary", rows,
         ["login_name", "client_ip", "current_conns", "total_conns"])

    section("4. Active sessions")
    rows = check_active_sessions(conn)
    results["active_sessions"] = rows
    flag("active_sessions", rows,
         ["login_name", "client_host", "current_db", "command", "age_secs"])

    section(f"5. Long-running queries (> {long_query_threshold_secs}s)  ⚠")
    rows = check_long_running(conn, long_query_threshold_secs)
    results["long_running"] = rows
    flag("long_running", rows,
         ["login_name", "client_host", "age_secs", "current_db", "current_sql"])

    section("6. Open socket connections (external IPs)")
    rows = check_socket_connections(conn)
    results["socket_connections"] = rows
    flag("socket_connections", rows, ["socket_type", "client_ip", "client_port"])

    section("7. Recent statement history (ring buffer, last 100)  ⚠")
    rows = check_recent_statements(conn)
    results["recent_statements"] = rows
    flag("recent_statements", rows,
         ["approx_start", "login_name", "client_host", "db_name", "sql_text"])

    section("8. Privileged accounts  ⚠")
    rows = check_privileged_users(conn)
    results["privileged_users"] = rows
    flag("privileged_users", rows,
         ["login_name", "host", "super", "grant_option", "replication", "locked"])

    section("9. Anonymous accounts (no username)  ⚠")
    rows = check_anonymous_users(conn)
    results["anonymous_users"] = rows
    flag("anonymous_users", rows, ["Host"])

    audit_summary(results, always_show={
        "connection_summary", "active_sessions", "privileged_users",
    })
    return results

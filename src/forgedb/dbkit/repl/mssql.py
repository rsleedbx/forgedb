"""
forgedb.dbkit.repl.mssql — SQL Server CDC and CT replication status checks.

Surfaces:
  • CDC database status — is CDC enabled.
  • CDC capture instances — per-instance LSN lag vs the current log frontier.
  • CDC scan session history — the last N capture-agent scan commands.
  • CDC errors — last 10 CDC agent errors.
  • CT database retention settings.
  • CT tables — version range and consumer-cursor gap.

Note on CT consumer cursor
--------------------------
SQL Server tracks *which versions exist*, not *which version LFC last
consumed*.  The consumer cursor is managed by LFC externally.  ``version_range``
(current_version − min_valid_version) shows how many versions are available
for consumers; actual consumer lag is only visible via LFC pipeline metrics.

For security checks (logins, permissions, sessions) see
``forgedb.dbkit.audit.mssql``.
"""
from __future__ import annotations

from typing import Any

from forgedb.dbkit.repl._base import flag, query, repl_header, repl_summary, section

SUPPORTED_TYPES: frozenset[str] = frozenset({"sqlserver", "mssql"})

# Sentinel: SQL Server uses datetime(1900-01-01) as NULL placeholder in some DMVs.
_SQL_NULL_DATE = "1900-01-01"


# ── CDC checks ────────────────────────────────────────────────────────────────

def check_cdc_database_status(conn: Any) -> list[dict]:
    """Whether CDC is enabled on the current database."""
    return query(conn, """
        SELECT DB_NAME() AS db_name, is_cdc_enabled
        FROM sys.databases
        WHERE database_id = DB_ID()
    """)


def check_cdc_capture_instances(conn: Any) -> list[dict]:
    """Per-capture-instance CDC lag vs the current log frontier.

    ``max_captured_time`` is the commit time of the last LSN captured into the
    change table.  ``log_frontier_time`` is the time of the latest LSN in the
    transaction log (``sys.fn_cdc_get_max_lsn``).  ``lag_secs`` is the gap;
    ``-1`` means the change table no longer exists (CDC cleanup removed it).
    """
    instances = query(conn, """
        SELECT
            ct.capture_instance,
            OBJECT_SCHEMA_NAME(ct.source_object_id)             AS source_schema,
            OBJECT_NAME(ct.source_object_id)                    AS source_table,
            CONVERT(varchar(23),
                sys.fn_cdc_map_lsn_to_time(ct.start_lsn), 121) AS enabled_at,
            CONVERT(varchar(40), ct.start_lsn, 1)               AS start_lsn_hex
        FROM cdc.change_tables ct
        ORDER BY source_schema, source_table
    """)

    frontier_rows = query(conn, """
        SELECT
            CONVERT(varchar(23),
                sys.fn_cdc_map_lsn_to_time(sys.fn_cdc_get_max_lsn()), 121)
                AS frontier_time,
            CONVERT(varchar(40), sys.fn_cdc_get_max_lsn(), 1)
                AS frontier_lsn_hex
    """)
    frontier_time = frontier_rows[0]["frontier_time"] if frontier_rows else None
    frontier_lsn  = frontier_rows[0]["frontier_lsn_hex"] if frontier_rows else None

    for inst in instances:
        ci = inst["capture_instance"]
        try:
            rows = query(conn, f"""
                SELECT
                    CONVERT(varchar(23),
                        sys.fn_cdc_map_lsn_to_time(MAX(__$start_lsn)), 121)
                        AS max_captured_time,
                    CONVERT(varchar(40), MAX(__$start_lsn), 1)
                        AS max_captured_lsn_hex
                FROM cdc.[{ci}]
            """)
            max_time = rows[0]["max_captured_time"] if rows else None
            max_lsn  = rows[0]["max_captured_lsn_hex"] if rows else None
        except Exception as exc:
            errmsg = str(exc)
            max_time = "cleaned up" if "object name" in errmsg.lower() else f"error: {errmsg[:60]}"
            max_lsn  = None

        inst["max_captured_time"] = max_time or "no rows"
        inst["max_captured_lsn"]  = max_lsn  or ""
        inst["log_frontier_time"] = frontier_time or ""
        inst["log_frontier_lsn"]  = frontier_lsn  or ""

        if (max_time and frontier_time
                and not str(max_time).startswith(("error:", "cleaned", "no row"))):
            try:
                from datetime import datetime
                _parse = lambda s: datetime.strptime(s[:23], "%Y-%m-%d %H:%M:%S.%f"
                                   if "." in s else "%Y-%m-%d %H:%M:%S")
                lag = (_parse(frontier_time) - _parse(max_time)).total_seconds()
                inst["lag_secs"] = int(max(lag, 0))
            except Exception:
                inst["lag_secs"] = -1
        else:
            inst["lag_secs"] = -1

    return instances


def check_cdc_scan_sessions(conn: Any, limit: int = 20) -> list[dict]:
    """Recent CDC log-scan sessions — the 'commands' the capture agent issued.

    Each row is one scan pass: ``scan_start_lsn`` → ``scan_end_lsn`` is the
    LSN range, ``tran_count`` is committed transactions found, ``duration_secs``
    is elapsed time.  A high ``empty_scan_count`` means the agent is polling
    but finding no changes.

    Requires ``VIEW SERVER STATE`` privilege; returns an error row if denied.
    """
    try:
        rows = query(conn, f"""
            SELECT TOP {limit}
                session_id,
                CONVERT(varchar(23), start_time, 121)        AS start_time,
                CONVERT(varchar(23), end_time, 121)          AS end_time,
                duration                                     AS duration_secs,
                phase_name,
                CONVERT(varchar(40), start_lsn, 1)          AS scan_start_lsn,
                CONVERT(varchar(40), current_lsn, 1)        AS scan_end_lsn,
                tran_count,
                CONVERT(varchar(23), last_commit_time, 121) AS last_commit_time,
                error_count,
                empty_scan_count
            FROM sys.dm_cdc_log_scan_sessions
            WHERE start_time IS NOT NULL
            ORDER BY session_id DESC
        """)
        # Filter out the epoch-1900 placeholder row SQL Server emits for the
        # "current" slot when no scan has started yet.
        return [r for r in rows
                if r.get("start_time") and not str(r.get("start_time", "")).startswith(_SQL_NULL_DATE)]
    except Exception as exc:
        return [{"error": str(exc), "hint": "Requires VIEW SERVER STATE privilege"}]


def check_cdc_errors(conn: Any) -> list[dict]:
    """Last 10 CDC agent errors from sys.dm_cdc_errors.

    Requires ``VIEW SERVER STATE`` privilege; returns an error row if denied.
    """
    try:
        rows = query(conn, """
            SELECT TOP 10
                CONVERT(varchar(23), entry_time, 121) AS entry_time,
                error_number,
                error_severity,
                LEFT(error_message, 200)              AS error_message,
                source_schema,
                capture_instance,
                service_name
            FROM sys.dm_cdc_errors
            WHERE entry_time IS NOT NULL
            ORDER BY entry_time DESC
        """)
        return [r for r in rows
                if r.get("entry_time") and not str(r.get("entry_time", "")).startswith(_SQL_NULL_DATE)]
    except Exception as exc:
        return [{"error": str(exc), "hint": "Requires VIEW SERVER STATE privilege"}]


# ── CT checks ─────────────────────────────────────────────────────────────────

def check_ct_database_status(conn: Any) -> list[dict]:
    """CT retention settings for the current database."""
    return query(conn, """
        SELECT
            DB_NAME()               AS db_name,
            retention_period,
            retention_period_units_desc AS retention_units,
            is_auto_cleanup_on
        FROM sys.change_tracking_databases
        WHERE database_id = DB_ID()
    """)


def check_ct_tables(conn: Any) -> list[dict]:
    """CT-enabled tables: current version, available range, and retention.

    ``version_range`` = current_version − min_valid_version is the count of
    CT versions still available.  A consumer whose last-sync version falls
    below ``min_valid_version`` must perform a full resync.
    """
    return query(conn, """
        SELECT
            OBJECT_SCHEMA_NAME(ct.object_id)              AS schema_name,
            OBJECT_NAME(ct.object_id)                     AS table_name,
            CHANGE_TRACKING_CURRENT_VERSION()             AS current_version,
            ct.min_valid_version,
            CHANGE_TRACKING_MIN_VALID_VERSION(ct.object_id) AS min_valid_ver,
            CHANGE_TRACKING_CURRENT_VERSION()
                - ct.min_valid_version                    AS version_range,
            ct.is_track_columns_updated_on,
            ctdb.retention_period,
            ctdb.retention_period_units_desc              AS retention_units
        FROM sys.change_tracking_tables ct
        CROSS JOIN sys.change_tracking_databases ctdb
        WHERE ctdb.database_id = DB_ID()
        ORDER BY schema_name, table_name
    """)


# ── main report ───────────────────────────────────────────────────────────────

def run_repl(
    conn: Any,
    *,
    secret: dict | None = None,
    **_opts: object,
) -> dict[str, list[dict]]:
    """Run CDC and CT replication checks on *conn* and print a formatted report.

    For security checks (logins, permissions, sessions) use
    ``forgedb.dbkit.audit.mssql``.
    """
    host = (secret or {}).get("host_fqdn") or (secret or {}).get("host", "")
    repl_header(host, engine="sqlserver")

    results: dict[str, list[dict]] = {}

    # ── CDC ──────────────────────────────────────────────────────────────────

    section("1. CDC database status")
    rows = check_cdc_database_status(conn)
    results["cdc_status"] = rows
    flag("cdc_status", rows, ["db_name", "is_cdc_enabled"])

    cdc_enabled = bool(rows and rows[0].get("is_cdc_enabled"))

    if cdc_enabled:
        section("2. CDC capture instances — LSN lag vs log frontier  ⚠")
        rows = check_cdc_capture_instances(conn)
        results["cdc_instances"] = rows
        flag("cdc_instances", rows,
             ["source_schema", "source_table", "capture_instance",
              "max_captured_time", "log_frontier_time", "lag_secs"])

        section("3. CDC scan session history (most recent first)")
        rows = check_cdc_scan_sessions(conn)
        results["cdc_scan_sessions"] = rows
        flag("cdc_scan_sessions", rows,
             ["start_time", "end_time", "duration_secs",
              "phase_name", "tran_count", "scan_start_lsn", "scan_end_lsn"])

        section("4. CDC errors  ⚠")
        rows = check_cdc_errors(conn)
        results["cdc_errors"] = rows
        flag("cdc_errors", rows,
             ["entry_time", "error_number", "error_message", "capture_instance"])
    else:
        print("  CDC is not enabled on this database — skipping CDC checks")
        results["cdc_instances"]     = []
        results["cdc_scan_sessions"] = []
        results["cdc_errors"]        = []

    # ── CT ──────────────────────────────────────────────────────────────────

    section("5. CT database retention settings")
    rows = check_ct_database_status(conn)
    results["ct_status"] = rows
    if rows:
        flag("ct_status", rows,
             ["db_name", "retention_period", "retention_units", "is_auto_cleanup_on"])
    else:
        print("  Change Tracking is not enabled on this database")

    section("6. CT tables — version range  ⚠")
    rows = check_ct_tables(conn)
    results["ct_tables"] = rows
    flag("ct_tables", rows,
         ["schema_name", "table_name", "current_version",
          "min_valid_version", "version_range",
          "retention_period", "retention_units"])

    repl_summary(results, always_show={
        "cdc_status", "ct_status",
        "cdc_scan_sessions",
        "cdc_instances",
        "ct_tables",
    })
    return results

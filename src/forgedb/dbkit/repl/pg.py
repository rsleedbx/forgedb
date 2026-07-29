"""
forgedb.dbkit.repl.pg — PostgreSQL replication status checks.

Surfaces:
  • Replication slots — lag in bytes/WAL, active state, stale risk.
  • WAL sender processes — connected standbys/consumers and their flush lag.
  • Publication summary — tables enrolled in each logical publication.
  • Subscription status (if this is a subscriber) — worker state and lag.

For security checks (roles, external IPs, unusual apps) see
``forgedb.dbkit.audit.pg``.
"""
from __future__ import annotations

from typing import Any

from forgedb.dbkit.repl._base import flag, query, repl_header, repl_summary, section

SUPPORTED_TYPES: frozenset[str] = frozenset({"postgresql", "postgres"})


# ── slot checks ───────────────────────────────────────────────────────────────

def check_replication_slots(conn: Any) -> list[dict]:
    """All replication slots: WAL lag in bytes, active state, and flush LSN.

    ``lag_bytes`` is the WAL retained on disk for this slot; a large value
    means the consumer is far behind and disk may fill up if not addressed.
    """
    return query(conn, """
        SELECT
            slot_name,
            plugin,
            slot_type,
            database,
            active,
            active_pid,
            pg_size_pretty(
                pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)
            )                                              AS lag_size,
            pg_wal_lsn_diff(
                pg_current_wal_lsn(), restart_lsn
            )                                              AS lag_bytes,
            pg_current_wal_lsn()::text                     AS current_wal_lsn,
            restart_lsn::text,
            confirmed_flush_lsn::text
        FROM pg_replication_slots
        ORDER BY lag_bytes DESC NULLS LAST
    """)


def check_wal_senders(conn: Any) -> list[dict]:
    """WAL sender processes: connected standbys and logical consumers.

    ``sent_lag`` / ``write_lag`` / ``flush_lag`` / ``replay_lag`` are the
    wall-clock delay at each pipeline stage (only populated for streaming
    replication standbys; logical consumers expose ``sent_lag`` only).
    """
    return query(conn, """
        SELECT
            application_name,
            client_addr::text                              AS client_addr,
            state,
            sent_lsn::text,
            write_lsn::text,
            flush_lsn::text,
            replay_lsn::text,
            EXTRACT(EPOCH FROM write_lag)::int             AS write_lag_secs,
            EXTRACT(EPOCH FROM flush_lag)::int             AS flush_lag_secs,
            EXTRACT(EPOCH FROM replay_lag)::int            AS replay_lag_secs,
            sync_state
        FROM pg_stat_replication
        ORDER BY application_name
    """)


def check_publications(conn: Any) -> list[dict]:
    """Logical publications and the tables enrolled in each one."""
    return query(conn, """
        SELECT
            pub.pubname                                    AS publication,
            pub.puballtables,
            n.nspname                                      AS schema,
            c.relname                                      AS table,
            pt.attnames                                    AS published_columns
        FROM pg_publication pub
        LEFT JOIN pg_publication_tables pt
               ON pt.pubname = pub.pubname
        LEFT JOIN pg_class c ON c.relname = pt.tablename
               AND c.relnamespace = (
                   SELECT oid FROM pg_namespace WHERE nspname = pt.schemaname)
        LEFT JOIN pg_namespace n ON n.nspname = pt.schemaname
        ORDER BY pub.pubname, n.nspname, c.relname
    """)


def check_subscriptions(conn: Any) -> list[dict]:
    """Logical subscriptions on this node: worker status and received LSN."""
    try:
        return query(conn, """
            SELECT
                s.subname,
                s.subenabled,
                s.subconninfo,
                ss.received_lsn::text,
                ss.latest_end_lsn::text,
                EXTRACT(EPOCH FROM (now() - ss.last_msg_receipt_time))::int
                                                           AS secs_since_heartbeat,
                ss.worker_type
            FROM pg_subscription s
            LEFT JOIN pg_stat_subscription ss ON ss.subname = s.subname
            ORDER BY s.subname
        """)
    except Exception:
        return []


# ── main report ───────────────────────────────────────────────────────────────

def run_repl(
    conn: Any,
    *,
    secret: dict | None = None,
    **_opts: object,
) -> dict[str, list[dict]]:
    """Run PostgreSQL replication checks on *conn* and print a formatted report."""
    host = (secret or {}).get("host_fqdn") or (secret or {}).get("host", "")
    repl_header(host, engine="postgresql")

    results: dict[str, list[dict]] = {}

    section("1. Replication slots — WAL lag  ⚠")
    rows = check_replication_slots(conn)
    results["slots"] = rows
    flag("slots", rows,
         ["slot_name", "plugin", "active", "lag_size", "lag_bytes",
          "restart_lsn", "confirmed_flush_lsn"])

    section("2. WAL senders (streaming / logical consumers)")
    rows = check_wal_senders(conn)
    results["wal_senders"] = rows
    flag("wal_senders", rows,
         ["application_name", "client_addr", "state",
          "flush_lag_secs", "replay_lag_secs", "sync_state"])

    section("3. Logical publications and enrolled tables")
    rows = check_publications(conn)
    results["publications"] = rows
    flag("publications", rows,
         ["publication", "puballtables", "schema", "table"])

    section("4. Logical subscriptions (if subscriber)")
    rows = check_subscriptions(conn)
    results["subscriptions"] = rows
    flag("subscriptions", rows,
         ["subname", "subenabled", "received_lsn", "secs_since_heartbeat"])

    repl_summary(results, always_show={
        "wal_senders", "publications", "subscriptions",
    })
    return results

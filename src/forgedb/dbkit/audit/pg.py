"""
forgedb.dbkit.audit.pg — PostgreSQL security audit checks.

Accepts any open DBAPI-2 connection to PostgreSQL (psycopg2, psycopg3, …).
All check functions return ``list[dict]`` and print nothing — output is
produced only by ``run_audit``.

Typical usage::

    from forgedb.dbkit.audit import run_audit_from_secret
    run_audit_from_secret(secret)

    # or, with an existing connection:
    from forgedb.dbkit.audit.pg import run_audit
    run_audit(conn, secret=secret)
"""
from __future__ import annotations

from typing import Any

from forgedb.dbkit.audit._base import audit_header, audit_summary, flag, query, section
# Replication slot details (lag, WAL size) live in forgedb.dbkit.repl.pg.

SUPPORTED_TYPES: frozenset[str] = frozenset({"postgresql", "postgres"})


# ── connection checks ─────────────────────────────────────────────────────────

def check_connections(conn: Any) -> list[dict]:
    """All non-background client connections: user, IP, app, state, age."""
    return query(conn, """
        SELECT
            usename,
            host(client_addr) AS client_addr,
            application_name,
            state,
            wait_event_type,
            wait_event,
            now() - backend_start                        AS age,
            now() - COALESCE(query_start, backend_start) AS query_age,
            left(query, 120)                             AS current_query
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid()
          AND backend_type IN ('client backend', 'walsender')
        ORDER BY backend_start
    """)


def check_idle_old(conn: Any, threshold_hours: int = 1) -> list[dict]:
    """Connections idle longer than *threshold_hours*."""
    return query(conn, """
        SELECT
            usename,
            host(client_addr) AS client_addr,
            application_name,
            state,
            EXTRACT(EPOCH FROM (now() - state_change)) / 3600 AS idle_hours,
            backend_start
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid()
          AND state = 'idle'
          AND state_change < now() - (%(h)s || ' hours')::interval
        ORDER BY state_change
    """, {"h": threshold_hours})


def check_long_running(conn: Any, threshold_seconds: int = 60) -> list[dict]:
    """Active queries running longer than *threshold_seconds*."""
    return query(conn, """
        SELECT
            usename,
            host(client_addr) AS client_addr,
            EXTRACT(EPOCH FROM (now() - query_start))::int AS running_secs,
            wait_event_type,
            wait_event,
            left(query, 200) AS query
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid()
          AND state = 'active'
          AND query_start < now() - (%(s)s || ' seconds')::interval
        ORDER BY query_start
    """, {"s": threshold_seconds})


# ── privilege and role checks ─────────────────────────────────────────────────

def check_dba_logins(conn: Any, secret: dict | None = None) -> list[dict]:
    """Cross-reference connected sessions with role privileges.

    Classifies each (user, ip, app) group as:
        role_class  superuser | replication | elevated | user
        blob_role   dba | lfc | unknown          (only when secret provided)
        suspicious  True when privileged + external IP
    """
    dba_user: str = ""
    lfc_users: set[str] = set()
    if secret and isinstance(secret, dict):
        dba_user  = (secret.get("dba") or {}).get("user", "")
        lfc_users = set((secret.get("users") or {}).keys())

    rows = query(conn, """
        SELECT
            a.usename,
            host(a.client_addr)                          AS ip,
            a.application_name,
            count(*)                                     AS conn_count,
            bool_or(r.rolsuper)                          AS is_superuser,
            bool_or(r.rolreplication AND NOT r.rolsuper) AS is_replication,
            bool_or((r.rolcreaterole OR r.rolcreatedb)
                    AND NOT r.rolsuper)                  AS is_elevated,
            min(a.backend_start)::text                   AS oldest_conn,
            max(a.backend_start)::text                   AS newest_conn
        FROM pg_stat_activity a
        LEFT JOIN pg_roles r ON r.rolname = a.usename
        WHERE a.pid <> pg_backend_pid()
          AND a.backend_type IN ('client backend', 'walsender')
        GROUP BY a.usename, a.client_addr, a.application_name
        ORDER BY is_superuser DESC, is_elevated DESC, a.usename
    """)

    enriched: list[dict] = []
    for r in rows:
        uname = str(r.get("usename") or "")
        ip    = str(r.get("ip") or "")

        if r.get("is_superuser"):
            role_class = "superuser"
        elif r.get("is_replication"):
            role_class = "replication"
        elif r.get("is_elevated"):
            role_class = "elevated"
        else:
            role_class = "user"

        if dba_user and uname == dba_user:
            blob_role = "dba"
        elif uname in lfc_users:
            blob_role = "lfc"
        elif uname:
            blob_role = "unknown"
        else:
            blob_role = ""

        is_external = ip not in ("127.0.0.1", "::1", "None", "")
        suspicious  = role_class in ("superuser", "elevated") and is_external

        enriched.append({**r, "role_class": role_class,
                         "blob_role": blob_role, "suspicious": suspicious})
    return enriched


def check_superusers(conn: Any) -> list[dict]:
    """All roles with superuser privilege."""
    return query(conn, """
        SELECT rolname, rolsuper, rolreplication, rolcreaterole, rolcreatedb,
               rolcanlogin, rolconnlimit,
               CASE WHEN rolvaliduntil IS NULL THEN 'never'
                    ELSE rolvaliduntil::text END AS password_expires
        FROM pg_roles
        WHERE rolsuper = true
        ORDER BY rolname
    """)


def check_roles_no_expiry(conn: Any) -> list[dict]:
    """Login roles with no password expiry (potential stale credentials)."""
    return query(conn, """
        SELECT rolname, rolsuper, rolreplication, rolcreaterole, rolcanlogin
        FROM pg_roles
        WHERE rolcanlogin = true
          AND rolvaliduntil IS NULL
          AND rolname NOT LIKE 'pg_%%'
          AND rolname NOT IN ('azuresu', 'azure_pg_admin', 'replication')
        ORDER BY rolname
    """)


# ── schema checks ─────────────────────────────────────────────────────────────

def check_replication_slots(conn: Any) -> list[dict]:
    """Active replication slots — stale slots (large lag) risk WAL disk bloat.

    For full lag analysis (consumer LSN delta, per-slot timing) use
    ``forgedb.dbkit.repl.pg``.
    """
    return query(conn, """
        SELECT
            slot_name,
            plugin,
            slot_type,
            active,
            active_pid,
            pg_size_pretty(pg_wal_lsn_diff(
                pg_current_wal_lsn(), restart_lsn)) AS lag_size,
            restart_lsn::text,
            confirmed_flush_lsn::text
        FROM pg_replication_slots
        ORDER BY restart_lsn NULLS LAST
    """)


def check_public_schema_grants(conn: Any) -> list[dict]:
    """Grants on public schema to PUBLIC (CVE-2018-1058 pattern).

    Queries pg_namespace ACL directly — information_schema.role_schema_grants
    is absent on Azure Database for PostgreSQL and some other managed services.
    Grantee OID 0 is the PUBLIC pseudo-role.
    """
    return query(conn, """
        SELECT
            n.nspname       AS schema,
            'PUBLIC'        AS grantee,
            e.privilege_type
        FROM pg_namespace n,
             aclexplode(COALESCE(n.nspacl,
                 acldefault('n', n.nspowner))) AS e(grantor, grantee, privilege_type, is_grantable)
        WHERE n.nspname = 'public'
          AND e.grantee = 0
        ORDER BY e.privilege_type
    """)


# ── external access checks ────────────────────────────────────────────────────

def check_external_ips(conn: Any, trusted_cidrs: list[str] | None = None) -> list[dict]:
    """Connections from non-localhost IPs.

    Pass *trusted_cidrs* as prefix strings (e.g. ``['10.', '34.218.']``) to
    exclude known-good ranges from the flagged list.
    """
    rows = query(conn, """
        SELECT
            usename,
            host(client_addr) AS ip,
            application_name,
            count(*)          AS conn_count
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid()
          AND client_addr IS NOT NULL
          AND client_addr NOT IN ('127.0.0.1'::inet, '::1'::inet)
        GROUP BY usename, host(client_addr), application_name
        ORDER BY host(client_addr)
    """)
    if trusted_cidrs:
        rows = [r for r in rows if not any(
            str(r.get("ip", "")).startswith(p) for p in trusted_cidrs
        )]
    return rows


def check_unusual_apps(conn: Any) -> list[dict]:
    """Client backend connections with an empty application_name."""
    return query(conn, """
        SELECT
            usename,
            host(client_addr) AS ip,
            application_name,
            count(*) AS conn_count
        FROM pg_stat_activity
        WHERE pid <> pg_backend_pid()
          AND backend_type = 'client backend'
          AND (application_name = '' OR application_name IS NULL)
          AND client_addr IS NOT NULL
        GROUP BY usename, host(client_addr), application_name
        ORDER BY usename
    """)


def check_temp_tables(conn: Any) -> list[dict]:
    """Sessions that have created temporary tables (can stage exfiltration)."""
    return query(conn, """
        SELECT
            a.usename,
            a.client_addr::text AS ip,
            a.application_name,
            count(c.relname)    AS temp_table_count
        FROM pg_stat_activity a
        JOIN pg_class c ON c.relpersistence = 't'
        WHERE a.pid <> pg_backend_pid()
        GROUP BY a.usename, a.client_addr, a.application_name
        HAVING count(c.relname) > 0
    """)


# ── inventory checks ─────────────────────────────────────────────────────────

_SYSTEM_ROLES = frozenset({
    "azuresu", "azure_pg_admin", "replication",
    "rdsadmin", "rds_superuser", "rds_replication",
    "cloudsqladmin", "postgres",
})


def check_non_system_users(conn: Any) -> list[dict]:
    """All non-system login roles with attributes and group memberships.

    Excludes built-in pg_* roles and cloud-provider admin accounts so the
    report focuses on human/service accounts created by the operator.
    """
    return query(conn, """
        SELECT
            r.rolname,
            CASE WHEN r.rolsuper     THEN 'Y' ELSE '' END AS superuser,
            CASE WHEN r.rolreplication THEN 'Y' ELSE '' END AS replication,
            CASE WHEN r.rolcreaterole THEN 'Y' ELSE '' END AS createrole,
            CASE WHEN r.rolcreatedb   THEN 'Y' ELSE '' END AS createdb,
            CASE WHEN r.rolvaliduntil IS NULL
                 THEN 'never'
                 ELSE r.rolvaliduntil::text END            AS pw_expires,
            COALESCE(
                string_agg(g.rolname::text, ',' ORDER BY g.rolname::text), ''
            )                                              AS member_of
        FROM pg_roles r
        LEFT JOIN pg_auth_members m ON m.member = r.oid
        LEFT JOIN pg_roles g ON g.oid = m.roleid
        WHERE r.rolcanlogin = true
          AND r.rolname NOT LIKE 'pg_%%'
          AND r.rolname NOT IN %(system_roles)s
        GROUP BY r.rolname, r.rolsuper, r.rolreplication,
                 r.rolcreaterole, r.rolcreatedb, r.rolvaliduntil
        ORDER BY r.rolsuper DESC, r.rolname
    """, {"system_roles": tuple(_SYSTEM_ROLES)})


def check_table_sizes(conn: Any) -> list[dict]:
    """Per-table estimated row count and total size from pg_class statistics.

    Uses ``reltuples`` (updated by ANALYZE / autovacuum) and
    ``pg_total_relation_size`` (heap + TOAST + indexes).  Excludes catalog and
    internal schemas.  Results are ordered largest-first, capped at 100 rows.
    """
    return query(conn, """
        SELECT
            n.nspname                                         AS schema,
            c.relname                                         AS table,
            r.rolname                                         AS owner,
            c.reltuples::bigint                               AS est_rows,
            pg_size_pretty(pg_total_relation_size(c.oid))     AS total_size,
            pg_size_pretty(pg_relation_size(c.oid))           AS table_size,
            to_char(s.last_analyze,  'YYYY-MM-DD')            AS last_analyzed,
            to_char(s.last_vacuum,   'YYYY-MM-DD')            AS last_vacuumed
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_roles     r ON r.oid = c.relowner
        LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
        WHERE c.relkind = 'r'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
          AND n.nspname NOT LIKE 'pg_%%'
        ORDER BY pg_total_relation_size(c.oid) DESC
        LIMIT 100
    """)


def check_table_grants(conn: Any) -> list[dict]:
    """Explicit per-table privileges from pg_class ACLs.

    Only tables with a non-default ACL are shown (NULL relacl means only the
    owner has access — no external grants).  Grantee OID 0 is PUBLIC.
    """
    return query(conn, """
        SELECT
            n.nspname || '.' || c.relname                         AS table,
            CASE WHEN e.grantee = 0 THEN 'PUBLIC'
                 ELSE g.rolname END                               AS grantee,
            e.privilege_type                                      AS privilege,
            CASE WHEN e.is_grantable THEN 'Y' ELSE '' END         AS grantable
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(c.relacl)
              AS e(grantor, grantee, privilege_type, is_grantable)
        LEFT JOIN pg_roles g ON g.oid = e.grantee
        WHERE c.relkind IN ('r', 'v', 'm')
          AND c.relacl IS NOT NULL
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_%%'
          AND (e.grantee = 0 OR g.rolname NOT LIKE 'pg_%%')
        ORDER BY n.nspname, c.relname, grantee, e.privilege_type
    """)


# ── main report ───────────────────────────────────────────────────────────────

def run_audit(
    conn: Any,
    *,
    secret: dict | None = None,
    idle_threshold_hours: int = 1,
    long_query_threshold_secs: int = 60,
    trusted_cidrs: list[str] | None = None,
) -> dict[str, list[dict]]:
    """Run all PostgreSQL checks on *conn* and print a formatted report.

    Args:
        conn: Open DBAPI-2 connection.  Must be a superuser or have
              ``pg_monitor`` to see all sessions in ``pg_stat_activity``.
        secret: The forgedb conn_blob (with passwords).  When provided,
                ``check_dba_logins`` can classify connections against blob roles.
        idle_threshold_hours: Flag idle connections older than this.
        long_query_threshold_secs: Flag active queries longer than this.
        trusted_cidrs: IP prefixes to exclude from the external-IP check.

    Returns:
        ``dict[check_name, rows]`` — same data that was printed.
    """
    host = (secret or {}).get("host_fqdn") or (secret or {}).get("host", "")
    audit_header(host)

    results: dict[str, list[dict]] = {}

    section("1. DBA vs user logins  ⚠")
    rows = check_dba_logins(conn, secret)
    results["dba_logins"] = rows
    suspicious = [r for r in rows if r.get("suspicious")]
    if suspicious:
        print(f"  !! {len(suspicious)} SUSPICIOUS: privileged user from external IP")
    flag("dba_logins", rows,
         ["usename", "ip", "role_class", "blob_role", "conn_count", "suspicious"])

    section("2. Active client connections")
    rows = check_connections(conn)
    results["connections"] = rows
    flag("connections", rows, ["usename", "client_addr", "application_name", "state", "age"])

    section(f"3. Idle connections held > {idle_threshold_hours}h  ⚠")
    rows = check_idle_old(conn, idle_threshold_hours)
    results["idle_old"] = rows
    flag("idle_old", rows, ["usename", "client_addr", "application_name", "idle_hours"])

    section(f"4. Long-running queries (> {long_query_threshold_secs}s)  ⚠")
    rows = check_long_running(conn, long_query_threshold_secs)
    results["long_running"] = rows
    flag("long_running", rows, ["usename", "client_addr", "running_secs", "query"])

    section("5. External / unexpected IPs  ⚠")
    rows = check_external_ips(conn, trusted_cidrs)
    results["external_ips"] = rows
    flag("external_ips", rows, ["usename", "ip", "application_name", "conn_count"])

    section("6. Connections with no application_name  ⚠")
    rows = check_unusual_apps(conn)
    results["unusual_apps"] = rows
    flag("unusual_apps", rows, ["usename", "ip", "conn_count"])

    section("7. Superuser roles")
    rows = check_superusers(conn)
    results["superusers"] = rows
    flag("superusers", rows,
         ["rolname", "rolsuper", "rolreplication", "rolcreaterole", "password_expires"])

    section("8. Login roles with no password expiry")
    rows = check_roles_no_expiry(conn)
    results["roles_no_expiry"] = rows
    flag("roles_no_expiry", rows, ["rolname", "rolsuper", "rolreplication", "rolcreaterole"])

    section("9. Replication slots (watch for lag)  ⚠")
    rows = check_replication_slots(conn)
    results["replication_slots"] = rows
    flag("replication_slots", rows, ["slot_name", "plugin", "active", "lag_size"])

    section("10. PUBLIC grants on public schema (CVE-2018-1058)")
    rows = check_public_schema_grants(conn)
    results["public_grants"] = rows
    flag("public_grants", rows, ["schema", "grantee", "privilege_type"])

    section("11. Sessions with temp tables (exfiltration staging?)")
    rows = check_temp_tables(conn)
    results["temp_tables"] = rows
    flag("temp_tables", rows, ["usename", "ip", "application_name", "temp_table_count"])

    section("12. Non-system login roles")
    rows = check_non_system_users(conn)
    results["non_system_users"] = rows
    flag("non_system_users", rows,
         ["rolname", "superuser", "replication", "createrole", "createdb",
          "pw_expires", "member_of"])

    section("13. Tables — estimated size (largest first)")
    rows = check_table_sizes(conn)
    results["table_sizes"] = rows
    flag("table_sizes", rows,
         ["schema", "table", "owner", "est_rows", "total_size",
          "last_analyzed", "last_vacuumed"])

    section("14. Explicit table grants (non-default ACLs)")
    rows = check_table_grants(conn)
    results["table_grants"] = rows
    flag("table_grants", rows, ["table", "grantee", "privilege", "grantable"])

    audit_summary(results, always_show={
        "connections", "superusers",
        "non_system_users", "table_sizes", "table_grants",
    })
    return results

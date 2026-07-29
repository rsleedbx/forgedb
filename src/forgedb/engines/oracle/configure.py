"""
Post-provision Oracle setup for LakeFlow Connect (thin-mode oracledb, no Instant Client).

Database-level supplemental logging requires CDB root access:
    platform="local" -> connect to the CDB root service derived from the PDB name
    platform="rds"   -> use rdsadmin.rdsadmin_util.alter_supplemental_logging()
"""
from __future__ import annotations

import re
import subprocess
import oracledb

from forgedb.container.client import cli_base
from forgedb.container.runtime import get_connection
from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable
from forgedb.dbkit import DBAPIPool

oracledb.init_oracle_client = lambda *a, **kw: None


def _pool(host: str, port: int, user: str, password: str, service: str,
          tcp_connect_timeout: float = 10.0):
    """tcp_connect_timeout caps connect attempts so Oracle's slow PDB-register
    phase doesn't burn the entire poll budget."""
    return DBAPIPool(
        creator=lambda: oracledb.connect(
            user=user, password=password,
            dsn=f"{host}:{port}/{service}",
            tcp_connect_timeout=tcp_connect_timeout,
        ),
        pool_size=1,
    )


def _user_exists(pool: DBAPIPool, user: str) -> bool:
    """True if *user* exists in ALL_USERS within the current PDB.

    Structural catalog check — confirms the row is present, not just that
    the password is correct.  Used as post-create verification in
    oracle_configure and as a pre-rotate guard in rotate.py.
    """
    return bool(pool.scalar(
        f"SELECT 1 FROM ALL_USERS WHERE USERNAME = UPPER('{user}')"
    ))


def _run_ignore(pool, sql: str, *ora_codes: int) -> None:
    """pool.run() silently ignoring listed ORA-<code> errors."""
    try:
        pool.run(sql)
    except oracledb.DatabaseError as e:
        msg = str(e)
        if any(f"ORA-{c:05d}" in msg or f"-{c:05d}" in msg for c in ora_codes):
            return
        raise


def can_connect(host: str, port: int, user: str, password: str,
                catalog: str = "") -> bool:
    service = catalog
    if not tcp_reachable(host, port):
        raise RuntimeError(
            f"TCP connection to {host}:{port} failed - host unreachable or firewall blocking"
        )
    pool = _pool(host, port, user, password, service)
    try:
        pool.scalar("SELECT 1 FROM DUAL")
        return True
    except Exception:
        return False
    finally:
        pool.dispose()


def _sqlplus_tcp(container: str, admin_pw: str, cdb_service: str,
                  sql: str, timeout: int = 30) -> str:
    """Run sql via sqlplus inside the container using a TCP sys connection.

    Connecting via TCP (sys/pw@localhost:1521/CDB as sysdba) rather than
    bequeath (/ as sysdba) avoids the ORACLE_SID requirement.  podman exec
    does not source the oracle user's shell profile, so environment variables
    like ORACLE_SID that are set by runOracle.sh are not guaranteed to be
    present in the exec subprocess.  A TCP logon works regardless.
    """
    logon = f"sys/{admin_pw}@localhost:1521/{cdb_service}"
    cmd = cli_base(get_connection()) + [
        "exec", "-i", container,
        "sqlplus", "-S", logon, "as", "sysdba",
    ]
    result = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=timeout)
    return result.stdout + result.stderr


def _check_archivelog_podman(container: str, admin_pw: str, cdb_service: str) -> bool:
    """Check archivelog mode via TCP — works for any container state."""
    out = _sqlplus_tcp(container, admin_pw, cdb_service,
                       "SELECT LOG_MODE FROM V$DATABASE;\nEXIT;\n", timeout=30)
    return "ARCHIVELOG" in out and "NOARCHIVELOG" not in out


def enable_archivelog_podman(container: str, admin_pw: str, cdb_service: str) -> None:
    """Enable ARCHIVELOG mode on the CDB.

    Uses two separate sqlplus invocations to handle Oracle 23c+ behavior where
    sqlplus exits after SHUTDOWN IMMEDIATE instead of continuing in the same
    session.  Both invocations use a bequeath connection (/ as sysdba), which
    bypasses the listener (necessary because it is down between shutdown and
    startup).

    ORACLE_SID and ORACLE_HOME must both be set for bequeath to work.
    OCI Enterprise images (23c+) do not expose ORACLE_HOME as a static
    Dockerfile ENV — it is set dynamically by the entrypoint.  We therefore
    read both vars from PID 1's environment (/proc/1/environ) and fall back
    to ~/.bash_profile, matching the same pattern used in _pre_stop().

    STARTUP MOUNT is issued without PFILE/SPFILE.  Oracle automatically locates
    the spfile from $ORACLE_HOME/dbs/spfile<SID>.ora.  SQL*Plus does not accept
    a SPFILE= option on the STARTUP command (doing so raises SP2-0714 "invalid
    combination of STARTUP options").
    """
    if _check_archivelog_podman(container, admin_pw, cdb_service):
        print("==> ARCHIVELOG mode already enabled — skipping restart")
        return

    # Discover ORACLE_HOME and confirm ORACLE_SID from running Oracle processes.
    # OCI Enterprise images (21c/23c) set ORACLE_HOME in a subshell only, so it
    # is absent from /proc/1/environ and the pmon environment.  The exe-symlink
    # is the most reliable source, but OCI EE images rename the oracle binary
    # to oracle<SID> (e.g. oracleORCLCDB), so the sed pattern must match any
    # suffix after /bin/oracle.  The spfile for 21c-ee-oci lives in
    # /opt/oracle/dbs/ (ORACLE_BASE/dbs), not ORACLE_HOME/dbs.
    env_setup = (
        f"export ORACLE_SID={cdb_service}; "
        # Step 1: locate pmon PID — prctl PR_SET_NAME on EE images empties
        # cmdline, so fall back to scanning /proc/*/comm.
        "PMON_PID=$(pgrep -f ora_pmon 2>/dev/null | head -1);"
        " [ -z \"$PMON_PID\" ]"
        " && PMON_PID=$(grep -l '^ora_pmon' /proc/[0-9]*/comm 2>/dev/null"
        " | head -1 | grep -oE '[0-9]+');"
        # Step 2: /etc/oratab — FIRST and most reliable source when SID is known.
        # dbca writes this on all OCI Enterprise containers (19c/21c/23c).
        # Must run BEFORE exe-symlink: OCI EE images set the oracle binary path
        # to ORACLE_BASE/bin (e.g. /opt/oracle/bin/oracleORCLCDB) instead of
        # ORACLE_HOME/bin, so the symlink resolves to /opt/oracle (ORACLE_BASE)
        # rather than the actual dbhome — poisoning OH and causing ORA-12162.
        " OH=$(grep \"^${ORACLE_SID}:\" /etc/oratab 2>/dev/null | head -1 | cut -d: -f2);"
        # Step 2b: exe-symlink fallback (only if oratab had no entry).
        " [ -z \"$OH\" ] && [ -n \"$PMON_PID\" ]"
        " && OH=$(readlink /proc/${PMON_PID}/exe 2>/dev/null | sed 's|/bin/oracle[^/]*$||');"
        # Step 2c: pmon environment fallback (gvenzl / older OCI images).
        " [ -z \"$OH\" ] && [ -n \"$PMON_PID\" ]"
        " && OH=$(cat /proc/${PMON_PID}/environ 2>/dev/null | tr '\\0' '\\n' | grep ^ORACLE_HOME= | cut -d= -f2);"
        # Step 3: /proc/1/environ fallback.
        " [ -z \"$OH\" ] && OH=$(cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep ^ORACLE_HOME= | cut -d= -f2);"
        # Step 4: ~/.bash_profile fallback (gvenzl XE/Free images).
        " if [ -z \"$OH\" ]; then source /home/oracle/.bash_profile 2>/dev/null || true; OH=$ORACLE_HOME; fi;"
        # Step 5b: broad spfile search — 21c-ee-oci puts spfile in
        # /opt/oracle/dbs/ (ORACLE_BASE/dbs), not ORACLE_HOME/dbs.
        " if [ -z \"$ORACLE_SID\" ] || [ \"$ORACLE_SID\" = 'None' ];"
        " then ORACLE_SID=$(ls /opt/oracle/dbs/spfile*.ora"
        "   /opt/oracle/product/*/dbhome*/dbs/spfile*.ora 2>/dev/null | head -1"
        "   | sed 's|.*/spfile||;s|\\.ora$||');"
        " fi;"
        # Step 5c: if OH still empty, derive it from the spfile path.
        " if [ -z \"$OH\" ] && [ -n \"$ORACLE_SID\" ];"
        " then OH=$(ls /opt/oracle/dbs/spfile${ORACLE_SID}.ora"
        "   /opt/oracle/product/*/dbhome*/dbs/spfile${ORACLE_SID}.ora 2>/dev/null"
        "   | head -1 | sed \"s|/dbs/spfile${ORACLE_SID}.ora$||\"); fi;"
        " export ORACLE_HOME=$OH;"
        " export LD_LIBRARY_PATH=${ORACLE_HOME}/lib:${LD_LIBRARY_PATH:-}; "
        " export PATH=${ORACLE_HOME}/bin:${PATH}; "
    )

    def _exec_sql(sql: str, timeout: int = 300) -> str:
        sql_escaped = sql.replace("'", r"'\''")
        cmd = cli_base(get_connection()) + [
            "exec", "-i", container,
            "bash", "-c", env_setup + f"printf '%s' '{sql_escaped}' | sqlplus -S / as sysdba",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout + result.stderr

    print(f"==> Enabling ARCHIVELOG mode on '{container}' (may take 2-5 min on first run) ...")

    # Step 1: shutdown.  Oracle 23c+ exits sqlplus after SHUTDOWN IMMEDIATE so
    # this must be a separate invocation from the STARTUP MOUNT below.
    shutdown_out = _exec_sql("SHUTDOWN IMMEDIATE;\nEXIT;\n", timeout=120)
    print(shutdown_out)
    if "ORA-" in shutdown_out and "ORA-01507" not in shutdown_out:
        # ORA-01507 means database already unmounted — treat as success
        raise RuntimeError(
            f"Unexpected error during SHUTDOWN IMMEDIATE.\nOutput:\n{shutdown_out}"
        )

    # Step 2: mount, enable ARCHIVELOG, open.
    startup_sql = (
        "STARTUP MOUNT;\n"
        "ALTER DATABASE ARCHIVELOG;\n"
        "ALTER DATABASE OPEN;\n"
        "SELECT LOG_MODE FROM V$DATABASE;\n"
        "EXIT;\n"
    )
    startup_out = _exec_sql(startup_sql, timeout=300)
    print(startup_out)
    if "ORA-" in startup_out or "SP2-" in startup_out or "NOARCHIVELOG" in startup_out or "ARCHIVELOG" not in startup_out:
        raise RuntimeError(
            f"ARCHIVELOG mode was not enabled (Oracle returned unexpected output).\n"
            f"Output:\n{startup_out}"
        )
    print("==> ARCHIVELOG mode enabled")


def archivelog_mode(host: str, port: int, admin_user: str, admin_pw: str,
                    service: str) -> str:
    """Return 'ARCHIVELOG' or 'NOARCHIVELOG'. Verify after configure() for LogMiner readiness."""
    pool = _pool(host, port, admin_user, admin_pw, service)
    try:
        return str(pool.scalar("SELECT LOG_MODE FROM V$DATABASE") or "UNKNOWN")
    finally:
        pool.dispose()


def _cdb_service_for(pdb: str) -> str:
    """Return the CDB root service name for a PDB service name.

    Looks up the engines.yaml topology table first (authoritative for all
    forgedb images).  Falls back to regex-stripping for unknown PDB names —
    works for *PDB1-style names but NOT for ORCLPDB1→ORCLCDB, which is why
    the YAML lookup is the primary path.
    """
    from forgedb.core.versions import ORACLE_CDB_BY_PDB
    canon = ORACLE_CDB_BY_PDB.get(pdb.upper())
    if canon:
        return canon
    m = re.match(r"^(.+?)PDB\d*$", pdb, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    if "_" in pdb:
        return pdb.rsplit("_", 1)[0].upper()
    return pdb.upper()


# ── security / audit ──────────────────────────────────────────────────────────

_AUDIT_POLICY = "FORGEDB_SESSION_POLICY"


def configure_security(
    host: str, port: int, admin_user: str, admin_pw: str, pdb: str,
) -> None:
    """Enable Oracle session audit logging.

    Tries Unified Auditing (12c+, requires AUDIT_ADMIN role) first, then
    falls back to Standard Auditing AUDIT SESSION (requires AUDIT ANY, which
    is included in the DBA role).

    Both methods persist login/logout events with username, timestamp, and
    client IP to a SQL-queryable table (unified_audit_trail or dba_audit_trail),
    satisfying the 30-day retention requirement when Oracle's audit trail
    management is configured (DBMS_AUDIT_MGMT).
    """
    pool = _pool(host, port, admin_user, admin_pw, pdb)
    try:
        _run_ignore(pool, f"""
            DECLARE
                n PLS_INTEGER;
            BEGIN
                SELECT COUNT(*) INTO n
                FROM audit_unified_policies
                WHERE policy_name = '{_AUDIT_POLICY}';
                IF n = 0 THEN
                    EXECUTE IMMEDIATE
                        'CREATE AUDIT POLICY {_AUDIT_POLICY}
                         ACTIONS LOGON, LOGOFF';
                END IF;
            END;
        """, 46353, 46358)  # ORA-46353: policy exists, ORA-46358: insufficient privs
        _run_ignore(pool, f"AUDIT POLICY {_AUDIT_POLICY}", 46355)  # already audited
        print(f"==>   ok unified audit policy {_AUDIT_POLICY!r} active")
    except Exception as exc:
        print(f"    [warn] security: unified audit not available ({exc})")
        try:
            pool.run("AUDIT SESSION")
            print("==> security: standard session audit enabled (AUDIT SESSION)")
        except Exception as exc2:
            print(f"    [warn] security: standard session audit also failed: {exc2}")
    finally:
        pool.dispose()


def oracle_configure(
    host: str, port: int, admin_user: str, admin_pw: str,
    pdb: str, lfc_users: dict[str, str],
    platform: str = "local",
    cdb_service: str = "",
) -> None:
    """Idempotent Oracle LFC setup.

    platform="local" -> connect to CDB root for ALTER DATABASE ADD SUPPLEMENTAL.
    platform="rds"   -> use rdsadmin.rdsadmin_util procedures from the PDB.
    """
    adm = _pool(host, port, admin_user, admin_pw, pdb)
    lfc_u = next(iter(lfc_users))

    for user, pw in lfc_users.items():
        _run_ignore(adm, f'CREATE USER {user} IDENTIFIED BY "{pw}"', 1920)
        adm.run(f'ALTER USER {user} IDENTIFIED BY "{pw}"')

        adm.run_many([
            f"GRANT CONNECT, RESOURCE, CREATE SESSION TO {user}",
            f"GRANT CREATE TABLE, CREATE VIEW, CREATE SEQUENCE, CREATE PROCEDURE TO {user}",
            f"GRANT UNLIMITED TABLESPACE TO {user}",
            f"GRANT SELECT ANY DICTIONARY TO {user}",
            f"GRANT EXECUTE_CATALOG_ROLE TO {user}",
            f"GRANT SELECT ANY TRANSACTION TO {user}",
            f"GRANT FLASHBACK ANY TABLE TO {user}",
        ])

        _run_ignore(adm, f"GRANT LOGMINING TO {user}", 1031)

        # V_$ views are CDB-level objects — ORA-00942 (not found) is expected in PDB.
        for grant in [
            f"GRANT SELECT ON v_$logmnr_contents TO {user}",
            f"GRANT SELECT ON gv_$archived_log TO {user}",
            f"GRANT SELECT ON v_$logfile TO {user}",
            f"GRANT SELECT ON v_$log TO {user}",
            f"GRANT SELECT ON v_$archived_log TO {user}",
        ]:
            _run_ignore(adm, grant, 942)

        if not _user_exists(adm, user):
            raise RuntimeError(
                f"[oracle-configure] USER '{user}' not found after creation"
            )
        _pool(host, port, user, pw, pdb).scalar("SELECT 1 FROM DUAL")
        print(f"==> User '{user}' created/updated and verified")

    if platform == "rds":
        for call, label in [
            ("rdsadmin.rdsadmin_util.alter_supplemental_logging('ADD')", "minimal"),
            ("rdsadmin.rdsadmin_util.alter_supplemental_logging('ADD','PRIMARY KEY')", "PRIMARY KEY"),
            ("rdsadmin.rdsadmin_util.alter_supplemental_logging('ADD','ALL')", "ALL"),
        ]:
            _run_ignore(adm, f"BEGIN {call}; END;", 20010)
            print(f"==> Supplemental logging {label} enabled (rdsadmin)")
    else:
        _cdb = cdb_service or _cdb_service_for(pdb)
        try:
            cdb = _pool(host, port, admin_user, admin_pw, _cdb)
            for sql, _label in [
                ("ALTER DATABASE ADD SUPPLEMENTAL LOG DATA", "minimal"),
                ("ALTER DATABASE ADD SUPPLEMENTAL LOG DATA (PRIMARY KEY) COLUMNS", "PRIMARY KEY"),
                ("ALTER DATABASE ADD SUPPLEMENTAL LOG DATA (ALL) COLUMNS", "ALL columns"),
            ]:
                _run_ignore(cdb, sql, 32589)
            cdb.dispose()
            print(f"==> Supplemental logging enabled via CDB root ({_cdb})")
        except Exception as e:
            print(f"==> WARNING: Could not enable supplemental logging via CDB ({_cdb}): {e}")
            print("    Run: ALTER DATABASE ARCHIVELOG + ALTER DATABASE ADD SUPPLEMENTAL LOG DATA")
            print("    from CDB root (sqlplus / as sysdba) to complete the setup.")

    lfc_pw = lfc_users[lfc_u]
    lfc_p  = _pool(host, port, lfc_u, lfc_pw, pdb)

    _run_ignore(lfc_p, """CREATE TABLE intpk (
        pk  NUMBER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        dt  TIMESTAMP DEFAULT SYSTIMESTAMP,
        ops VARCHAR2(255) DEFAULT 'insert'
    )""", 955)
    _run_ignore(lfc_p, """CREATE TABLE dtix (
        pk  NUMBER,
        dt  TIMESTAMP DEFAULT SYSTIMESTAMP,
        ops VARCHAR2(255) DEFAULT 'insert'
    )""", 955)
    _run_ignore(lfc_p, "CREATE INDEX idx_intpk_dt ON intpk (dt)", 955)
    _run_ignore(lfc_p, "CREATE INDEX idx_dtix_dt  ON dtix  (dt)", 955)
    print("==> Tables 'intpk' and 'dtix' ready (idx_dt ensured)")

    _intpk_count = lfc_p.scalar("SELECT COUNT(*) FROM intpk")
    if not _intpk_count:
        lfc_p.run("INSERT INTO intpk (dt)"
                  " SELECT SYSTIMESTAMP FROM DUAL CONNECT BY LEVEL <= 10")
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = lfc_p.scalar("SELECT COUNT(*) FROM dtix")
    if not _dtix_count:
        lfc_p.run("INSERT INTO dtix (pk, dt)"
                  " SELECT LEVEL, SYSTIMESTAMP FROM DUAL CONNECT BY LEVEL <= 10")
        print("==> Seeded 10 rows into 'dtix'")
    else:
        print(f"==> 'dtix' already has {_dtix_count} rows - skipping seed")

    _run_ignore(adm, f"ALTER TABLE {lfc_u}.INTPK ADD SUPPLEMENTAL LOG DATA (PRIMARY KEY) COLUMNS", 32589, 32588)
    _run_ignore(adm, f"ALTER TABLE {lfc_u}.DTIX  ADD SUPPLEMENTAL LOG DATA (ALL) COLUMNS", 32589, 32588)
    print("==> Table-level supplemental logging enabled")

    # ── security / audit ──────────────────────────────────────────────────────
    configure_security(host, port, admin_user, admin_pw, pdb)

    adm.dispose()
    lfc_p.dispose()


def configure(
    scope: str,
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    pdb: str,
    server_name: str,
    access_type: str,
    cloud_provider: str,
    cloud_location: str,
    platform: str = "local",
    cdb_service: str = "",
    configure_host: str = "",
    service: str = "ora",
    **extra: object,
) -> dict:
    """Configure Oracle for LFC LogMiner and return a v2 LfcCredential conn_blob."""
    policy = extra.pop("_credential_policy", None)
    max_len = policy.user_password_max_len if policy is not None else 128
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name, max_len=max_len)
    oracle_configure(
        configure_host or host, port, admin_user, admin_pw, pdb, lfc_pws,
        platform=platform, cdb_service=cdb_service,
    )
    return make_lfc_conn_blob(
        host, port, "oracle", pdb, pdb, "logminer",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "oracle", server_name, lfc_pws,
        service=service,
        credential_policy=policy,
        **extra,
    )

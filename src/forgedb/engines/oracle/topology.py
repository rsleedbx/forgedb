"""
Oracle topology detection — CDB/PDB vs non-CDB vs legacy.

Oracle has three distinct connection and capability tiers that must be
positively confirmed before any setup step assumes CDB or PDB semantics.

  Tier 1 – CDB root  (Oracle 12c+)
      Service:  e.g. ORCLCDB, FREE, XE  (the CDB container DB itself)
      Auth:     sys/password as SYSDBA  (requires REMOTE_LOGIN_PASSWORDFILE)
      Used for: ALTER DATABASE ARCHIVELOG, ALTER DATABASE ADD SUPPLEMENTAL LOG DATA,
                SHUTDOWN / STARTUP, V$DATABASE CDB-level views.

  Tier 2 – PDB  (Oracle 12c+)
      Service:  e.g. ORCLPDB1, FREEPDB1, XEPDB1  (pluggable database)
      Auth:     system/password  (local PDB admin)
      Used for: DDL, DML, LFC user creation, SELECT 1 readiness probe.

  Tier 3 – non-CDB  (Oracle 11g and earlier, or non-container 12c)
      Service:  plain SID / service name, no PDB concept
      Auth:     system/password
      Used for: same as PDB tier but CDB operations are not available.

Detection is done by positive query — connecting then running
SELECT CDB, NAME FROM V$DATABASE — never by guessing the service name
from a list.  Topology is written to vol_meta so subsequent restarts
never need to re-probe.

Known PDB/CDB pairs for forgedb container images:
    ORCLPDB1  ↔  ORCLCDB     (Oracle 19c Enterprise OCI)
    XEPDB1    ↔  XE           (Oracle 21c XE gvenzl)
    FREEPDB1  ↔  FREE         (Oracle 23ai Free gvenzl / OCI)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import oracledb

# ── Topology tables loaded from engines.yaml (single source of truth) ─────────
# Do NOT add PDB/CDB names here.  Add them to engines.yaml oracle.specs and they
# will be available via ORACLE_TOPOLOGY / ORACLE_CDB_BY_PDB at import time.
from forgedb.core.versions import ORACLE_TOPOLOGY as _PDB_BY_CDB    # cdb → pdb
from forgedb.core.versions import ORACLE_CDB_BY_PDB as _CDB_BY_PDB  # pdb → cdb

# CDB service names to probe as SYSDBA when no hints are supplied.
# Derived from engines.yaml so no separate maintenance is needed.
_CDB_CANDIDATES: list[str] = list(_PDB_BY_CDB.keys())


@dataclass
class OracleTopology:
    """Positively confirmed Oracle instance topology.

    pdb:     PDB service name — empty string for non-CDB instances.
    cdb:     CDB root service name — empty string for non-CDB instances.
    non_cdb: True for Oracle 11g / non-container 12c — no CDB/PDB hierarchy.
    db_name: V$DATABASE.NAME (the raw DB name, e.g. "ORCLCDB", "FREE", "ORCL").
    """
    pdb: str
    cdb: str
    non_cdb: bool
    db_name: str
    admin_user: str = "system"
    probe_errors: list[str] = field(default_factory=list)

    @property
    def connect_service(self) -> str:
        """Service to use for application (LFC) connections."""
        return self.pdb if self.pdb else self.db_name

    @property
    def sysdba_service(self) -> str:
        """Service to use for CDB root / SYSDBA admin operations."""
        return self.cdb if self.cdb else self.db_name


def _tcp_open(host: str, port: int, timeout: float = 5.0) -> bool:
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _try_connect(
    host: str, port: int, user: str, password: str, service: str,
    mode: int = 0,
    timeout: float = 10.0,
) -> "tuple[Optional[oracledb.Connection], Optional[str]]":
    """Return (connection, None) on success or (None, error_string) on failure."""
    try:
        conn = oracledb.connect(
            user=user, password=password,
            dsn=f"{host}:{port}/{service}",
            mode=mode,
            tcp_connect_timeout=timeout,
        )
        return conn, None
    except oracledb.DatabaseError as e:
        return None, str(e)


def _query_cdb_flag(conn: "oracledb.Connection") -> "tuple[str, str]":
    """Return (CDB_flag, DB_NAME) from V$DATABASE.  CDB_flag is 'YES'/'NO'."""
    cur = conn.cursor()
    cur.execute("SELECT CDB, NAME FROM V$DATABASE")
    row = cur.fetchone()
    cur.close()
    if not row:
        return "NO", ""
    return str(row[0]).upper(), str(row[1]).upper()


def detect(
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    hint_pdb: str = "",
    hint_cdb: str = "",
) -> OracleTopology:
    """Positively detect Oracle topology by querying V$DATABASE.

    Strategy
    --------
    1. If hint_pdb is supplied (from vol_meta), probe that service first and
       confirm with V$DATABASE.CDB.  This is the fast path for warm restarts.

    2. If hint_cdb is supplied, probe the CDB service as SYSDBA to confirm
       topology and derive the PDB name.

    3. No hints: probe each known CDB candidate as SYSDBA, then each known PDB
       service as system.  First hit wins.

    4. Fallback for non-CDB (11g / non-container 12c): if none of the known
       services answer but something answers via the plain user/password combo
       and V$DATABASE.CDB='NO', mark as non-CDB.

    Returns OracleTopology with confirmed pdb, cdb, and non_cdb fields.
    Raises RuntimeError if nothing answers within the timeout.
    """
    if not _tcp_open(host, port):
        raise RuntimeError(f"TCP {host}:{port} not reachable — Oracle listener is down")

    errors: list[str] = []

    # ── Fast path: both hints supplied (validate against live V$DATABASE) ───────
    if hint_pdb and hint_cdb:
        conn, err = _try_connect(host, port, admin_user, admin_pw, hint_pdb)
        if conn:
            cdb_flag, db_name = _query_cdb_flag(conn)
            conn.close()
            # V$DATABASE.NAME is the authoritative CDB name — accept the hints
            # when the live DB name matches hint_cdb (case-insensitive).
            if cdb_flag == "YES" and db_name.upper() == hint_cdb.upper():
                return OracleTopology(pdb=hint_pdb, cdb=hint_cdb,
                                      non_cdb=False, db_name=db_name,
                                      admin_user=admin_user)
        if err:
            errors.append(f"{hint_pdb}: {err}")

    # ── Probe PDB hint first (vol_meta has PDB but not CDB) ───────────────────
    if hint_pdb and not hint_cdb:
        conn, err = _try_connect(host, port, admin_user, admin_pw, hint_pdb)
        if conn:
            cdb_flag, db_name = _query_cdb_flag(conn)
            conn.close()
            derived_cdb = _CDB_BY_PDB.get(hint_pdb, "")
            if cdb_flag == "YES":
                return OracleTopology(pdb=hint_pdb, cdb=derived_cdb,
                                      non_cdb=False, db_name=db_name,
                                      admin_user=admin_user)
            # CDB=NO → non-CDB; the hint_pdb was a service name, not a PDB
            return OracleTopology(pdb="", cdb="", non_cdb=True,
                                  db_name=db_name, admin_user=admin_user)
        if err:
            errors.append(f"{hint_pdb}: {err}")

    # ── Probe CDB candidates as SYSDBA ────────────────────────────────────────
    for cdb_svc in _CDB_CANDIDATES:
        conn, err = _try_connect(
            host, port, "sys", admin_pw, cdb_svc,
            mode=oracledb.AUTH_MODE_SYSDBA,
        )
        if conn:
            cdb_flag, db_name = _query_cdb_flag(conn)
            conn.close()
            if cdb_flag == "YES":
                pdb_svc = _PDB_BY_CDB.get(cdb_svc, "")
                return OracleTopology(pdb=pdb_svc, cdb=cdb_svc,
                                      non_cdb=False, db_name=db_name,
                                      admin_user=admin_user)
        if err:
            errors.append(f"sys@{cdb_svc} SYSDBA: {err}")

    # ── Probe known PDB services as system ────────────────────────────────────
    for pdb_svc in _PDB_BY_CDB.values():
        conn, err = _try_connect(host, port, admin_user, admin_pw, pdb_svc)
        if conn:
            cdb_flag, db_name = _query_cdb_flag(conn)
            conn.close()
            if cdb_flag == "YES":
                # V$DATABASE.NAME when connected to a PDB returns the CDB root
                # name (e.g. "XE"), which is always authoritative.  The static
                # _CDB_BY_PDB lookup can be wrong when an image registers an
                # alias service (e.g. gvenzl oracle-xe:21 registers "freepdb1"
                # inside XEPDB1, making "FREEPDB1" reachable even though the
                # real CDB is XE, not FREE).
                actual_cdb = db_name  # V$DATABASE.NAME IS the CDB root name
                canonical_pdb = _PDB_BY_CDB.get(actual_cdb, pdb_svc)
                return OracleTopology(pdb=canonical_pdb, cdb=actual_cdb,
                                      non_cdb=False, db_name=db_name,
                                      admin_user=admin_user)
        if err:
            errors.append(f"{admin_user}@{pdb_svc}: {err}")

    # ── Non-CDB fallback: try arbitrary service via system ─────────────────────
    # Covers 11g / non-container 12c where the service == SID (e.g. "ORCL").
    # The caller can also supply hint_pdb as the legacy SID string.
    for svc in ([hint_pdb] if hint_pdb else []):
        conn, err = _try_connect(host, port, admin_user, admin_pw, svc)
        if conn:
            try:
                cdb_flag, db_name = _query_cdb_flag(conn)
            except Exception:
                # Pre-12c: V$DATABASE has no CDB column → definitely non-CDB
                cdb_flag, db_name = "NO", svc
            conn.close()
            return OracleTopology(pdb="", cdb="", non_cdb=True,
                                  db_name=db_name, admin_user=admin_user,
                                  probe_errors=errors)

    raise RuntimeError(
        f"Could not detect Oracle topology on {host}:{port}.\n"
        f"Probe errors:\n" + "\n".join(f"  {e}" for e in errors)
    )

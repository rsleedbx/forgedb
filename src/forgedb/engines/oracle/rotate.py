"""Oracle password rotation — ALTER USER … IDENTIFIED BY.

DBA user (e.g. SYSTEM) is a CDB common user and must be altered from the CDB
root service.  LFC users (lfc_user, etc.) are PDB-local and must be altered
from within the PDB.  Two pools are opened — one per service — and each user
is routed to the correct one.
"""
from __future__ import annotations

from forgedb.engines.oracle.configure import _cdb_service_for, _pool, _user_exists


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:
    """ALTER USER for each entry in *new_passwords*.

    DBA password changes use the CDB root connection; LFC password changes use
    the PDB connection.  Missing LFC users are warned and skipped.
    """
    dba     = conn_blob["dba"]
    host    = conn_blob["host_fqdn"]
    port    = int(conn_blob["port"])
    pdb     = conn_blob["catalog"]
    cdb     = _cdb_service_for(pdb)
    admin   = dba["user"]

    pdb_pool = _pool(host, port, admin, dba["password"], pdb)
    cdb_pool = _pool(host, port, admin, dba["password"], cdb)
    try:
        for user, pw in new_passwords.items():
            if user == admin:
                # Common CDB user — ALTER from CDB root
                cdb_pool.run(f'ALTER USER {user.upper()} IDENTIFIED BY "{pw}"')
            else:
                if not _user_exists(pdb_pool, user):
                    print(f"    [warn] Oracle USER '{user}' not found — skipping rotate")
                    continue
                pdb_pool.run(f'ALTER USER {user.upper()} IDENTIFIED BY "{pw}"')
    finally:
        pdb_pool.dispose()
        cdb_pool.dispose()

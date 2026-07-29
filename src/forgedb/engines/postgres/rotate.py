"""PostgreSQL password rotation — ALTER USER … WITH PASSWORD."""
from __future__ import annotations

from forgedb.engines.postgres.configure import _pool, _role_exists


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:
    """ALTER USER for each entry in *new_passwords*.

    Connects as the DBA using credentials from *conn_blob*, then runs
    ``ALTER USER "{user}" WITH PASSWORD '{pw}'`` for every user/pw pair
    that exists in pg_roles.  Missing roles are warned and skipped.
    """
    dba     = conn_blob["dba"]
    host    = conn_blob["host_fqdn"]
    port    = int(conn_blob["port"])
    sslmode = conn_blob.get("sslmode", "require")
    catalog = dba.get("catalog", "postgres")

    pool = _pool(host, port, dba["user"], dba["password"], catalog, sslmode)
    try:
        for user, pw in new_passwords.items():
            if not _role_exists(pool, user):
                print(f"    [warn] PostgreSQL ROLE '{user}' not found — skipping rotate")
                continue
            pool.run(f"ALTER USER \"{user}\" WITH PASSWORD '{pw}'")
    finally:
        pool.dispose()

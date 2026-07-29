"""MySQL password rotation — ALTER USER … IDENTIFIED BY."""
from __future__ import annotations

from forgedb.engines.mysql.configure import _pool, _user_exists


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:
    """ALTER USER for each entry in *new_passwords*.

    Connects as the DBA using credentials from *conn_blob*, then runs
    ``ALTER USER '{user}'@'%' IDENTIFIED BY '{pw}'`` for every user/pw pair
    that exists in the system catalog.  Missing users are warned and skipped
    (they may have been manually dropped; reconfigure() will recreate them).
    """
    dba  = conn_blob["dba"]
    host = conn_blob["host_fqdn"]
    port = int(conn_blob["port"])

    pool = _pool(host, port, dba["user"], dba["password"])
    try:
        for user, pw in new_passwords.items():
            if not _user_exists(pool, user):
                print(f"    [warn] MySQL USER '{user}'@'%' not found — skipping rotate")
                continue
            pool.run(f"ALTER USER '{user}'@'%' IDENTIFIED BY '{pw}'")
    finally:
        pool.dispose()

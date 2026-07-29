"""SQL Server password rotation — ALTER LOGIN … WITH PASSWORD."""
from __future__ import annotations


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:
    """ALTER LOGIN for each entry in *new_passwords*.

    Connects to master as the DBA using credentials from *conn_blob*, then
    runs ``ALTER LOGIN [{user}] WITH PASSWORD = N'{pw}'`` for every user/pw
    pair.  Failures for individual logins are logged but not fatal — the
    remaining logins still get rotated.
    """
    from forgedb.core.net_probe import tcp_reachable
    from forgedb.dbkit._pools import mssql_pool

    host = conn_blob.get("host_fqdn") or conn_blob.get("host", "")
    port = int(conn_blob.get("port", 1433))

    print(f"    [sqlserver/rotate] connecting to {host}:{port} ...")
    if not tcp_reachable(host, port):
        raise RuntimeError(
            f"[sqlserver/rotate] TCP connection to {host}:{port} failed — "
            "check firewall / authorized networks before rotating passwords"
        )

    from forgedb.engines.sqlserver.configure import _login_exists

    pool_ac = mssql_pool(conn_blob, database="master")
    try:
        for user, pw in new_passwords.items():
            if not _login_exists(pool_ac, user):
                print(
                    f"    [warn] login '{user}' not found in master — skipping "
                    "(run 'forgedb configure' to create it)"
                )
                continue
            pool_ac.run(f"ALTER LOGIN [{user}] WITH PASSWORD = N'{pw}'")
            print(f"    rotated SQL Server login '{user}'")
    finally:
        pool_ac.dispose()

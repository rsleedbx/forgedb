"""MongoDB password rotation — db.updateUser()."""
from __future__ import annotations


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:
    """updateUser for each entry in *new_passwords*.

    Connects to the admin database using DBA credentials from *conn_blob*,
    then calls ``db.command("updateUser", user, pwd=pw)`` for every user/pw
    pair.
    """
    import pymongo  # type: ignore[import-untyped]

    dba     = conn_blob["dba"]
    host    = conn_blob["host_fqdn"]
    port    = int(conn_blob["port"])
    auth_db = conn_blob.get("auth_db", "admin")

    client = pymongo.MongoClient(
        host=host, port=port,
        username=dba["user"], password=dba["password"],
        authSource=auth_db,
        directConnection=True,
        serverSelectionTimeoutMS=10_000,
    )
    try:
        admin_db = client["admin"]
        for user, pw in new_passwords.items():
            admin_db.command("updateUser", user, pwd=pw)
            print(f"    rotated MongoDB user '{user}'")
    finally:
        client.close()

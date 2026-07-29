"""
Post-provision MongoDB setup for LakeFlow Connect.

MongoDB CDC uses change streams (oplog). Requirements:
    - Replica set mode (--replSet rs0) - required for change streams.
    - LFC user roles: readAnyDatabase + clusterMonitor on admin db.
    - changeStreamPreAndPostImages enabled on each tracked collection.
"""
from __future__ import annotations

import time

from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable


def _client(host: str, port: int, user: str, password: str, auth_db: str = "admin"):
    import pymongo
    return pymongo.MongoClient(
        host=host, port=port,
        username=user, password=password,
        authSource=auth_db,
        directConnection=True,
        serverSelectionTimeoutMS=10_000,
    )


def can_connect(host: str, port: int, user: str, password: str,
                catalog: str = "", auth_db: str = "admin") -> bool:
    import pymongo.errors

    if not tcp_reachable(host, port):
        raise RuntimeError(f"TCP {host}:{port} unreachable")
    try:
        _client(host, port, user, password, auth_db).admin.command("ping")
        return True
    except pymongo.errors.PyMongoError:
        return False


def rs_initiate(host: str, port: int, user: str, password: str) -> None:
    """Initiate the replica set (rs.initiate()). No-op if already initiated.

    Handles three cases:
      - Already initiated: log state and return.
      - Code 93 (InvalidReplicaSetConfig): old hostname after L2 snapshot restore
        -> replSetReconfig with current hostname (force).
      - Code 94 / 76 / "no replset config": mongod is up and answering but the
        replica set was never initiated -> initiate immediately. On a single-node
        bootstrap this is never a transient state, so we do NOT burn retries
        waiting for it to "settle".

    The retry loop only covers the genuinely transient case: mongod not yet
    accepting connections (ConnectionFailure / ServerSelectionTimeoutError).
    """
    import pymongo.errors

    _CONN_RETRIES = 8
    _CONN_SLEEP = 3
    for attempt in range(_CONN_RETRIES):
        client = _client(host, port, user, password)
        try:
            status = client.admin.command("replSetGetStatus")
            print(f"==> Replica set already initiated - state: {status.get('myState')}")
            return
        except pymongo.errors.OperationFailure as e:
            if e.code == 93:
                print(
                    "==> Replica set config invalid (hostname mismatch after "
                    "container recreation) - reconfiguring ..."
                )
                hello = client.admin.command("hello")
                cur_host = hello.get("me", f"{host}:27017")
                new_cfg = {"_id": "rs0", "version": 1,
                           "members": [{"_id": 0, "host": cur_host}]}
                client.admin.command("replSetReconfig", new_cfg, force=True)
                print(f"==> Replica set rs0 reconfigured -> member: {cur_host}")
                return
            if "no replset config" in str(e).lower() or e.code in (94, 76):
                # mongod is answering (auth succeeded) but the replica set has
                # never been initiated — do it now, no waiting.
                print("==> Initiating replica set rs0 ...")
                client.admin.command("replSetInitiate", {})
                print("==> Replica set rs0 initiated — waiting for PRIMARY election ...")
                # replSetInitiate returns immediately; the election takes 1–5 s.
                # configure() must not run until myState == 1 (PRIMARY) or writes fail.
                for _p in range(20):
                    time.sleep(1)
                    try:
                        st = client.admin.command("replSetGetStatus")
                        if st.get("myState") == 1:
                            print("==> Replica set rs0 PRIMARY ready")
                            return
                    except Exception:
                        pass
                print("==> [warn] rs0 PRIMARY election timed out — proceeding anyway")
                return
            raise
        except pymongo.errors.ConnectionFailure as e:
            # mongod not accepting connections yet — the one truly transient case.
            if attempt < _CONN_RETRIES - 1:
                print(
                    f"==> mongod not reachable yet ({type(e).__name__}), "
                    f"retrying in {_CONN_SLEEP}s "
                    f"(attempt {attempt + 1}/{_CONN_RETRIES}) ..."
                )
                time.sleep(_CONN_SLEEP)
                continue
            raise


def mongodb_configure(
    host: str, port: int, admin_user: str, admin_pw: str,
    db_name: str, lfc_users: dict[str, str],
) -> None:
    """Idempotent: safe to re-run."""
    client = _client(host, port, admin_user, admin_pw)
    admin_db = client["admin"]

    existing = {u["user"] for u in admin_db.command("usersInfo")["users"]}
    for user, pw in lfc_users.items():
        roles = [
            {"role": "readAnyDatabase", "db": "admin"},
            {"role": "clusterMonitor", "db": "admin"},
            {"role": "readWrite", "db": db_name},
        ]
        if user in existing:
            admin_db.command("updateUser", user, pwd=pw, roles=roles)
        else:
            admin_db.command("createUser", user, pwd=pw, roles=roles)
        print(f"==> User '{user}' created/updated")

    db = client[db_name]
    existing_cols = db.list_collection_names()
    for col in ("intpk", "dtix"):
        if col not in existing_cols:
            db.create_collection(col)
            print(f"==> Collection '{col}' created in {db_name}")
        try:
            db.command({"collMod": col,
                        "changeStreamPreAndPostImages": {"enabled": True}})
            print(f"==> changeStreamPreAndPostImages enabled on '{col}'")
        except Exception as exc:
            print(f"    [warn] changeStreamPreAndPostImages not supported: {exc}")

    if db["intpk"].count_documents({}) == 0:
        db["intpk"].insert_one({"ops": "seed"})
    if db["dtix"].count_documents({}) == 0:
        db["dtix"].insert_one({"ops": "seed"})
    print("==> Collections 'intpk' and 'dtix' ready")

    client.close()


def configure(
    scope: str,
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    db_name: str,
    server_name: str,
    access_type: str,
    cloud_provider: str,
    cloud_location: str,
    configure_host: str = "",
    service: str = "mongo",
    **extra: object,
) -> dict:
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    mongodb_configure(configure_host or host, port, admin_user, admin_pw, db_name, lfc_pws)
    return make_lfc_conn_blob(
        host, port, "mongodb", db_name, db_name, "change_streams",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "mongodb", server_name, lfc_pws,
        service=service,
        auth_db="admin",
        **extra,
    )

"""
forgedb.dbkit._pools — shared DBAPI connection-pool builders.

Both ``forgedb.dbkit.audit`` and ``forgedb.dbkit.repl`` need pools built from
forgedb conn_blobs; centralising them here eliminates duplication.

Each builder accepts a forgedb conn_blob dict and returns a ``DBAPIPool``
(pool_size=1).  The caller is responsible for calling ``.dispose()``.
"""
from __future__ import annotations

from forgedb.dbkit import DBAPIPool


def pg_pool(secret: dict) -> DBAPIPool:
    """Open a psycopg2 pool from a PostgreSQL conn_blob."""
    import psycopg2  # type: ignore[import-untyped]

    host     = secret.get("host_fqdn") or secret.get("host", "")
    port     = int(secret.get("port", 5432))
    dba      = secret.get("dba") or {}
    user     = dba.get("user") or secret.get("user", "")
    password = dba.get("password") or secret.get("password", "")
    database = dba.get("catalog") or secret.get("catalog", "postgres")
    sslmode  = str(secret.get("sslmode", "require"))
    if not host or not user:
        raise ValueError("secret must contain host_fqdn/host and dba.user for PostgreSQL")
    return DBAPIPool(
        creator=lambda: psycopg2.connect(
            host=host, port=port, dbname=database,
            user=user, password=password, sslmode=sslmode,
        ),
        pool_size=1,
        host=host,
        port=port,
    )


def mysql_pool(secret: dict) -> DBAPIPool:
    """Open a pymysql pool from a MySQL / MariaDB conn_blob."""
    import pymysql  # type: ignore[import-untyped]

    host     = secret.get("host_fqdn") or secret.get("host", "")
    port     = int(secret.get("port", 3306))
    dba      = secret.get("dba") or {}
    user     = dba.get("user") or secret.get("user", "")
    password = dba.get("password") or secret.get("password", "")
    database = dba.get("catalog") or secret.get("catalog", "mysql")
    if not host or not user:
        raise ValueError("secret must contain host_fqdn/host and dba.user for MySQL")
    return DBAPIPool(
        creator=lambda: pymysql.connect(
            host=host, port=port, user=user, password=password,
            database=database, charset="utf8mb4", autocommit=False,
        ),
        pool_size=1,
        host=host,
        port=port,
    )


def oracle_pool(secret: dict) -> DBAPIPool:
    """Open an oracledb (thin) pool from an Oracle conn_blob."""
    import oracledb  # type: ignore[import-untyped]

    host     = secret.get("host_fqdn") or secret.get("host", "")
    port     = int(secret.get("port", 1521))
    dba      = secret.get("dba") or {}
    user     = dba.get("user") or secret.get("user", "")
    password = dba.get("password") or secret.get("password", "")
    service  = dba.get("catalog") or secret["catalog"]
    if not host or not user:
        raise ValueError("secret must contain host_fqdn/host and dba.user for Oracle")
    return DBAPIPool(
        creator=lambda: oracledb.connect(
            user=user, password=password,
            dsn=f"{host}:{port}/{service}",
            tcp_connect_timeout=10.0,
        ),
        pool_size=1,
        host=host,
        port=port,
    )


def mssql_pool(secret: dict, *, database: str = "") -> DBAPIPool:
    """Open an mssql_python pool from a SQL Server conn_blob.

    ``database`` overrides the catalog from the blob, useful for connecting to
    ``master`` regardless of what the blob's catalog field contains.
    """
    host     = secret.get("host_fqdn") or secret.get("host", "")
    port     = int(secret.get("port", 1433))
    dba      = secret.get("dba") or {}
    user     = dba.get("user") or secret.get("user", "")
    password = dba.get("password") or secret.get("password", "")
    catalog  = database or dba.get("catalog") or secret.get("catalog", "master")
    if not host or not user:
        raise ValueError("secret must contain host_fqdn/host and dba.user for SQL Server")
    trust    = bool(secret.get("trust", True))
    tsc      = "yes" if trust else "no"
    conn_str = (
        f"Server={host},{port};Database={catalog};"
        f"Encrypt=yes;TrustServerCertificate={tsc};UID={user};PWD={password}"
    )
    return DBAPIPool(
        creator=lambda: __import__("mssql_python").connect(conn_str, autocommit=True),
        autocommit=True,
        pool_size=1,
        host=host,
        port=port,
    )

"""
forgedb.dbkit._url — SQLAlchemy-style URL parser for DBAPIPool.from_url().

Kept separate from dbapikit.py so that the pool layer itself has no driver
imports; drivers are only touched when from_url() is actually called.
"""
from __future__ import annotations

from typing import Callable
from urllib.parse import unquote, urlparse

def creator_from_url(url: str) -> tuple[Callable[[], object], str, int]:
    """Parse a SQLAlchemy-style URL and return (creator, host, port).

    Supports the URL formats returned by testcontainers' get_connection_url():
        postgresql+psycopg2://user:pass@host:port/db
        mysql+pymysql://user:pass@host:port/db
        mariadb+pymysql://user:pass@host:port/db
        mssql+mssql_python://user:pass@host:port/db
        oracle+oracledb://user:pass@host:port/db

    The port must be present in the URL — no default fallback.
    The creator is a zero-argument callable that opens a fresh connection
    using the appropriate installed DBAPI driver.
    """
    parsed   = urlparse(url)
    dialect  = parsed.scheme.split("+")[0].lower()
    user     = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    host     = parsed.hostname or "localhost"
    if parsed.port is None:
        raise ValueError(
            f"DBAPIPool.from_url: port is required in the URL (got {url!r})"
        )
    port     = parsed.port
    database = parsed.path.lstrip("/")

    if dialect == "postgresql":
        import psycopg2
        _h, _p, _u, _pw, _db = host, port, user, password, database
        creator: Callable[[], object] = lambda: psycopg2.connect(
            host=_h, port=_p, user=_u, password=_pw, dbname=_db,
        )
    elif dialect in ("mysql", "mariadb"):
        import pymysql  # type: ignore[import-untyped]
        _h, _p, _u, _pw, _db = host, port, user, password, database
        creator = lambda: pymysql.connect(
            host=_h, port=_p, user=_u, password=_pw,
            database=_db, charset="utf8mb4",
        )
    elif dialect == "mssql":
        import mssql_python  # type: ignore[import-untyped]
        _h, _p, _u, _pw, _db = host, port, user, password, database
        creator = lambda: mssql_python.connect(
            server=_h, port=_p, user=_u, password=_pw, database=_db,
        )
    elif dialect == "oracle":
        import oracledb  # type: ignore[import-untyped]
        _u, _pw, _dsn = user, password, f"{host}:{port}/{database}"
        creator = lambda: oracledb.connect(user=_u, password=_pw, dsn=_dsn)
    elif dialect == "hive":
        # hive://host:port/database — connects via pyhive to Spark Thrift Server
        # (HiveServer2 protocol).  Install with: pip install 'forgedb[spark]'
        try:
            from pyhive import hive  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ImportError(
                "pyhive + thrift are required for hive:// URLs. "
                "Install with: pip install 'pyhive>=0.7.0' thrift"
            ) from exc
        _h, _p, _db = host, port, database or "default"
        _auth = "NONE" if not user else "CUSTOM"
        _u, _pw = user, password

        def _hive_creator() -> object:
            kw: dict[str, object] = {
                "host": _h, "port": int(_p), "auth": _auth, "database": _db,
            }
            if _u:
                kw["username"] = _u
            if _pw:
                kw["password"] = _pw
            return hive.connect(**kw)

        creator = _hive_creator
    else:
        raise ValueError(
            f"DBAPIPool.from_url: unsupported dialect {dialect!r}. "
            f"Supported: postgresql, mysql, mariadb, mssql, oracle, hive."
        )

    return creator, host, port

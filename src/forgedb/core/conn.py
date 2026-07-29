"""
v2 conn blob -> connection URL string or SQL Server ODBC string.

Pure blob-to-string transformation; no I/O.
conn_url() builds a dialect://user:pw@host:port/db URL suitable for
sqlit-tui or any tool that accepts a URL.  conn_odbc_str() builds an
ODBC connection string consumed by mssql_python.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_UNSET: Any = object()


@dataclass(frozen=True)
class _RouteCred:
    user: str
    password: str
    catalog: str
    host: str


_DEFAULT_DRIVERS: dict[str, str] = {
    "mysql":      "pymysql",
    "mariadb":    "pymysql",
    "postgresql": "psycopg2",
    "sqlserver":  "mssql_python",
    "oracle":     "cx_oracle",
}

_DIALECT_PREFIX: dict[str, str] = {
    "mysql":      "mysql",
    "mariadb":    "mariadb",
    "postgresql": "postgresql",
    "sqlserver":  "mssql",
    "oracle":     "oracle",
}


def _cred_from_blob(blob: dict, routing_key: str, user_id: str | None) -> _RouteCred:
    catalog = blob["catalog"]
    if user_id == "dba":
        dba = blob["dba"]
        return _RouteCred(
            user=dba["user"],
            password=dba["password"],
            catalog=dba.get("catalog") or catalog,
            host=blob["host_fqdn"],
        )
    route = blob.get("routing", {}).get(routing_key, {})
    return _RouteCred(
        user=route.get("user") or blob["user"],
        password=route.get("password") or blob["password"],
        catalog=catalog,
        host=route.get("host") or blob["host_fqdn"],
    )


def conn_url(
    blob: dict,
    routing_key: str = "public",
    user_id: str | None = None,
    driver: Any = _UNSET,
) -> str:
    """
    Build a dialect://user:pw@host:port/db URL from a v2 conn blob.

    Consumed by sqlit-tui and any tool that accepts a URL string.

    routing_key  "public" or "png" - selects lfc_user* credential and host override.
                 Ignored when user_id="dba".
    user_id      "dba" for an admin URL. None uses routing_key.
    driver       Override driver suffix (e.g. "psycopg2"); pass driver=None for bare dialect.
    """
    from urllib.parse import quote

    db_type = blob["db_type"]
    cred = _cred_from_blob(blob, routing_key, user_id)
    port = blob["port"]

    dialect_base = _DIALECT_PREFIX.get(db_type, db_type)
    if driver is _UNSET:
        default = _DEFAULT_DRIVERS.get(db_type)
        driver_str = f"+{default}" if default else ""
    else:
        driver_str = f"+{driver}" if driver else ""

    quoted_pw = quote(str(cred.password), safe=" +")
    url = f"{dialect_base}{driver_str}://{cred.user}:{quoted_pw}@{cred.host}:{port}/{cred.catalog}"

    if db_type == "postgresql":
        sslmode = blob.get("sslmode", "require")
        url = f"{url}?sslmode={sslmode}"

    return url


def conn_odbc_str(blob: dict, routing_key: str = "public",
                  user_id: str | None = None) -> str:
    """ODBC connection string for SQL Server consumed by mssql_python."""
    cred = _cred_from_blob(blob, routing_key, user_id)
    host = "127.0.0.1" if cred.host == "localhost" else cred.host
    port = blob["port"]
    trust = bool(blob.get("trust", blob.get("trustServerCertificate", False)))
    yn = "yes" if trust else "no"
    return (
        f"Server={host},{port};"
        f"Database={cred.catalog};"
        f"Encrypt={yn};"
        f"TrustServerCertificate={yn};"
        f"UID={cred.user};"
        f"PWD={cred.password}"
    )

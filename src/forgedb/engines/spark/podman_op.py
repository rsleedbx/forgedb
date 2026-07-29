"""Spark Podman operator — container-specific Spark Thrift Server behavior."""
from __future__ import annotations

import socket
from typing import TYPE_CHECKING

from forgedb.providers.podman import EngineOperator

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile

from forgedb.engines.spark._cmd import THRIFT_CMD  # re-exported for callers

__all__ = ["THRIFT_CMD", "OPERATOR"]


def _env(pw: str) -> dict[str, str]:
    return {"SPARK_LOG_DIR": "/tmp/spark-logs"}


def _configure(
    profile: "EngineProfile",
    scope: str,
    host: str,
    host_port: int,
    admin_pw: str,
    db_arg: str,
    instance_id: str,
    container: str,
    **kw: object,
) -> dict:
    catalog = db_arg or "default"
    url = f"hive://{host}:{host_port}/{catalog}"
    print(f"    URL: {url}")
    print(f"    Connect: forgedb.dbkit.create_engine('{url}')")
    return {
        "host_fqdn":   host,
        "port":        host_port,
        "db_type":     "spark",
        "catalog":     catalog,
        "schema":      "default",
        "user":        "",        # Thrift Server: no auth (auth=NONE)
        "password":    "",
        "server_name": instance_id,
        "connection_url": url,
    }


def _ready(
    container: str,
    host_port: int,
    admin_pw: str,
    profile: "EngineProfile",
):
    """Return a callable that returns True once HiveServer2 accepts a Thrift handshake.

    A plain TCP connect succeeds before HiveServer2 finishes initializing.
    pyhive.hive.connect() performs the full Thrift OpenSession handshake, which
    only succeeds once the server is ready to serve queries.
    """
    from forgedb.container.runtime import readiness_host
    _h, _p = readiness_host(), host_port

    def _check() -> bool:
        # Fast TCP gate first — avoid the pyhive import overhead on every poll.
        try:
            with socket.create_connection((_h, _p), timeout=3):
                pass
        except OSError:
            return False
        # Full HiveServer2 protocol handshake via pyhive.
        try:
            from pyhive import hive  # type: ignore[import-untyped]
            conn = hive.connect(host=_h, port=_p, auth="NONE", database="default")
            conn.close()
            return True
        except Exception:
            return False

    return _check


OPERATOR = EngineOperator(
    env_builder=_env,
    # Persistent data volume mounted at /data: Delta JARs, the SQL warehouse
    # (managed table data), and the Derby metastore all live here so stop/start
    # and recreate preserve tables — same contract as the other engines.
    # :U chowns the fresh volume to the container user (NBuser); /data is not an
    # image-owned dir, so without :U NBuser could not write to it.
    volume_path="/data",
    volume_opts="U",
    configure_fn=_configure,
    db_arg_key="db",
    default_db="default",       # Hive default database
    readiness=_ready,
)

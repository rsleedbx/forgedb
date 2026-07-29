"""Shared Spark Thrift Server command fragments — no forgedb-engine imports.

Both ``engines/spark/_cmd.py`` and ``engines/spark_uc/_cmd.py`` assemble their
``start-thriftserver.sh`` command from these fragments. The two engines differ
only in how the Delta / UC JARs are placed on the driver classpath:

  • spark    — pinned ``wget`` downloads into /data/spark-jars
  • spark_uc — Ivy ``--packages`` resolution (warm-start cached on /data)

Everything else — the persistent /data layout, the embedded Derby Hive
metastore, the warehouse dir, and the HiveServer2 SASL settings — is identical
and lives here so it is edited once. Kept import-light (only ``_maven``, which
is itself stdlib-only) so the ``_cmd.py`` modules can import it without
re-introducing the circular import they are structured to avoid.

Persistent state on the /data volume (see each engine's podman_op.py):
  /data/spark-jars     Delta (+ UC) JARs, cached so warm starts skip resolution
  /data/warehouse      spark.sql.warehouse.dir — managed table data
  /data/metastore_db   embedded Derby Hive metastore (table definitions)
Logs stay in /tmp (ephemeral, regenerated each run).
"""
from __future__ import annotations

from forgedb.engines._maven import maven_proxy_shell


def spark_prefix() -> str:
    """Shell prefix run before ``start-thriftserver.sh``.

    Creates the persistent /data layout, best-effort sources the cargo env, and
    exports ``$PROXY`` (the in-container Maven repo URL — see ``maven_proxy_shell``).
    Ends with ``' && '`` so it chains directly into the engine-specific JAR step.
    """
    return (
        "set -e && mkdir -p /tmp/spark-logs /data/spark-jars /data/warehouse && "
        "source $HOME/.cargo/env 2>/dev/null || true && "
        + maven_proxy_shell("PROXY")
    )


# Delta Lake SQL extension + catalog override for the default spark_catalog.
# Identical for both engines; spark_uc appends its own `unity` catalog confs
# between this fragment and SPARK_THRIFT_TAIL.
DELTA_CATALOG_CONF: str = (
    "--conf spark.sql.extensions=io.delta.sql.DeltaSparkSessionExtension "
    "--conf spark.sql.catalog.spark_catalog=org.apache.spark.sql.delta.catalog.DeltaCatalog "
)


# Warehouse dir, embedded Derby Hive metastore, and the HiveServer2 SASL
# settings, followed by the log tail that keeps the container in the
# foreground. hive.server2.authentication=NONE enables SASL framing so pyhive's
# auth="NONE" (thrift_sasl / pure-sasl) can negotiate. The Derby URL is
# single-quoted so its ';' separators survive the surrounding sh -c.
SPARK_THRIFT_TAIL: str = (
    "--conf spark.sql.warehouse.dir=file:///data/warehouse "
    "--conf spark.sql.shuffle.partitions=4 "
    "--hiveconf 'javax.jdo.option.ConnectionURL=jdbc:derby:;databaseName=/data/metastore_db;create=true' "
    "--hiveconf hive.server2.authentication=NONE "
    "--hiveconf hive.server2.thrift.port=10000 "
    "--hiveconf hive.server2.thrift.bind.host=0.0.0.0 && "
    "tail -f /tmp/spark-logs/*"
)

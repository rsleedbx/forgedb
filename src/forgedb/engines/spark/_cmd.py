"""Spark Thrift Server startup command string — no forgedb imports.

Kept in a separate file so both engines/spark/podman_op.py and
providers/context.py can import it without triggering a circular import.

Both the CLI (profile.py cmd_args) and the Python context manager
(context.py SparkContainer) use this constant; edit once, applies everywhere.

Strategy: download Delta + Antlr jars to /tmp/spark-jars/ (writable by
NBuser) via wget, then pass them via --driver-class-path so the Thrift
Server JVM sees them on startup.  Using --packages instead would put jars
only in the executor classloader, which is invisible to HiveServer2's
optimizer threads and causes NoClassDefFoundError at query time.
hive.server2.authentication=NONE enables SASL framing so pyhive's
auth="NONE" (thrift_sasl / pure-sasl) can negotiate successfully.

The Maven repo URL is resolved INSIDE the container from its own environment
(see forgedb.engines._maven.maven_proxy_shell): ``$FORGEDB_MAVEN_REPO`` if
injected, else public Maven Central. The proxy URL (when needed) is carried as
data on the vmp blob and injected as ``-e FORGEDB_MAVEN_REPO`` at provision
time — no site-specific URL is ever baked into this command.
"""

from forgedb.engines._spark_common import (
    DELTA_CATALOG_CONF,
    SPARK_THRIFT_TAIL,
    spark_prefix,
)


def _build_thrift_cmd() -> str:
    # The /data layout, Derby metastore, warehouse dir, and HiveServer2 SASL
    # settings are shared with spark_uc and live in engines/_spark_common.py.
    # This engine pins the Delta JARs and downloads them via wget so the driver
    # classpath is explicit; using --packages would only populate the executor
    # classloader, invisible to HiveServer2's optimizer threads.
    return (
        spark_prefix()
        + "D1=/data/spark-jars/delta-spark_2.13-4.0.1.jar && "
        "D2=/data/spark-jars/delta-storage-4.0.1.jar && "
        "D3=/data/spark-jars/antlr4-runtime-4.13.1.jar && "
        "[ -f $D1 ] || wget -nv --tries=3 --waitretry=5 -O $D1 $PROXY/io/delta/delta-spark_2.13/4.0.1/delta-spark_2.13-4.0.1.jar && "
        "[ -f $D2 ] || wget -nv --tries=3 --waitretry=5 -O $D2 $PROXY/io/delta/delta-storage/4.0.1/delta-storage-4.0.1.jar && "
        "[ -f $D3 ] || wget -nv --tries=3 --waitretry=5 -O $D3 $PROXY/org/antlr/antlr4-runtime/4.13.1/antlr4-runtime-4.13.1.jar && "
        '/opt/spark/sbin/start-thriftserver.sh '
        '--driver-memory 512m '
        '--driver-class-path "/data/spark-jars/delta-spark_2.13-4.0.1.jar:'
        '/data/spark-jars/delta-storage-4.0.1.jar:'
        '/data/spark-jars/antlr4-runtime-4.13.1.jar" '
        + DELTA_CATALOG_CONF
        + SPARK_THRIFT_TAIL
    )


THRIFT_CMD: str = _build_thrift_cmd()

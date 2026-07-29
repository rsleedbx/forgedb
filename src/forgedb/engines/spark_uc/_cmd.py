"""Spark + UC Thrift Server startup command builder — no forgedb imports.

Kept in a separate file so both engines/spark_uc/podman_op.py and
providers/context.py can import it without triggering a circular import.

Both the CLI (_provision_fn) and the Python context manager
(context.py SparkUnityContainer) call build_thrift_uc_cmd(); edit once.

Stage 1: resolve Delta + UC packages into ~/.ivy2.5.2/jars/ via spark-submit
  (the dummy script exits immediately; Ivy still resolves transitive deps).
Stage 2: copy resolved jars to writable /tmp/spark-jars/.
Stage 3: build colon-separated --driver-class-path from those jars.
Stage 4: start Thrift Server with all jars on the driver JVM classpath.
hive.server2.authentication=NONE enables SASL framing so pyhive's
auth="NONE" (thrift_sasl / pure-sasl) can negotiate successfully.

Networking: Podman user-defined networks resolve containers by container name.
No DNS alias is required — the full UC container name is passed as uc_host and
embedded in the Spark catalog config at provision time.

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


# Unity Catalog REST API port inside the UC container.
UC_API_PORT: int = 8080

# Legacy alias name kept for the Docker/testcontainers path in context.py
# where with_network_aliases() sets the alias on a named network.
UC_ALIAS: str = "unity-catalog"


def build_thrift_uc_cmd(uc_host: str, uc_port: int = UC_API_PORT) -> str:
    """Return the Spark Thrift Server startup command pointing at *uc_host*.

    *uc_host* is the hostname Spark uses to reach UC inside the container
    network.  For the CLI path (Podman) this is the full UC container name
    (Podman user-defined networks resolve by container name).  For the Python
    API path (Docker / testcontainers) this is UC_ALIAS ('unity-catalog').
    """
    # The /data layout, Derby metastore, warehouse dir, and HiveServer2 SASL
    # settings are shared with the plain spark engine via engines/_spark_common.py.
    # This engine resolves Delta + UC JARs via Ivy --packages (warm starts skip
    # the slow resolution when /data/spark-jars is already populated) and adds
    # the `unity` catalog confs that plain spark does not.
    return (
        spark_prefix()
        + "if [ -z \"$(ls -A /data/spark-jars 2>/dev/null)\" ]; then "
        "echo 'import sys; sys.exit(0)' > /tmp/dummy.py && "
        "/opt/spark/bin/spark-submit "
        "--driver-memory 512m "
        '--repositories "$PROXY" '
        "--packages 'io.delta:delta-spark_2.13:4.0.1,io.unitycatalog:unitycatalog-spark_2.13:0.4.1' "
        "--master local[1] "
        "/tmp/dummy.py 2>&1 | tee /tmp/spark-pkg-resolve.log || true && "
        "cp $HOME/.ivy2.5.2/jars/io.delta_*.jar /data/spark-jars/ 2>/dev/null || true && "
        "cp $HOME/.ivy2.5.2/jars/io.unitycatalog_*.jar /data/spark-jars/ 2>/dev/null || true && "
        "cp $HOME/.ivy2.5.2/jars/org.antlr_antlr4-runtime-*.jar /data/spark-jars/ 2>/dev/null || true; "
        "fi && "
        r"EXTRA_CP=$(find /data/spark-jars -name '*.jar' | sort | tr '\n' ':' | sed 's/:$//') && "
        "/opt/spark/sbin/start-thriftserver.sh "
        "--driver-memory 512m "
        '--driver-class-path "$EXTRA_CP" '
        + DELTA_CATALOG_CONF
        + "--conf spark.sql.catalog.unity=io.unitycatalog.spark.UCSingleCatalog "
        f"--conf spark.sql.catalog.unity.uri=http://{uc_host}:{uc_port} "
        "--conf spark.sql.catalog.unity.token=not-used "
        "--conf spark.sql.catalog.unity.type=static "
        + SPARK_THRIFT_TAIL
    )


# Default constant: UC hostname is the alias, used by the Docker/testcontainers path.
THRIFT_UC_CMD: str = build_thrift_uc_cmd(UC_ALIAS)

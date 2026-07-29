"""EngineProfile for OSS Apache Spark (Thrift Server / Delta Lake)."""
from __future__ import annotations

from typing import Any

from forgedb.engines.base import EngineProfile
from forgedb.engines.spark._cmd import THRIFT_CMD


def _configure(*args: Any, **kwargs: Any) -> dict:
    from forgedb.engines.spark.podman_op import _configure
    return _configure(*args, **kwargs)


PROFILE = EngineProfile(
    name="spark",
    service_short="spark",
    versions_key="spark",
    default_port=10000,
    default_admin="NBuser",
    cdc_kind="",           # Spark is not a CDC source
    configure=_configure,
    podman={
        "image_source": "dockerhub",
        "container_port": 10000,
        "env": {"SPARK_LOG_DIR": "/tmp/spark-logs"},
        "volume_path": "/data",  # persistent volume: Delta JARs + warehouse + Derby metastore
        "entrypoint": ["bash"],  # override delta-docker's default entrypoint
        "cmd_args": ["-c", THRIFT_CMD],
        # Cold start downloads 3 Delta JARs via wget (~200 MB); subsequent starts
        # skip the download because the volume persists /tmp/spark-jars.
        # Allow 30 minutes for first-run JAR download + Thrift Server startup.
        "ready_timeout": 1800,
    },
)

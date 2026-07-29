"""EngineProfile for OSS Spark + Unity Catalog."""
from __future__ import annotations

from typing import Any

from forgedb.engines.base import EngineProfile


def _configure(*args: Any, **kwargs: Any) -> dict:
    from forgedb.engines.spark_uc.podman_op import _configure
    return _configure(*args, **kwargs)


PROFILE = EngineProfile(
    name="spark_uc",
    service_short="spark-uc",
    versions_key="spark_uc",
    default_port=10050,    # avoids Qualys (agentid-service) on macOS port 10001
    default_admin="NBuser",
    cdc_kind="",           # Spark is not a CDC source
    configure=_configure,
    podman={
        "image_source": "dockerhub",
        # provision_fn manages both containers; container_port here is the Thrift Server
        # port inside the spark-uc container used by podman_get_port() on restart.
        "container_port": 10000,
        "env": {"SPARK_LOG_DIR": "/tmp/spark-logs"},
        "volume_path": "/data",  # persistent volume: JARs + warehouse + Derby metastore (mounted in _provision_fn)
        # Startup command is embedded in provision_fn's podman_run call; these fields
        # are kept for reference and used if the generic _start_container path is hit.
        "entrypoint": ["bash"],
        "cmd_args": [],
        # Cold start: UC sidecar starts, then Spark downloads Delta JARs + JVM init.
        # Remote VMs are slower than local Podman — allow 30 min for first-run startup.
        "ready_timeout": 1800,
    },
)

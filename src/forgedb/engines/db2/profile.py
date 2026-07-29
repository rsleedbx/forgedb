"""DB2 EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.db2.configure import configure


PROFILE = EngineProfile(
    name="db2",
    service_short="db2",
    versions_key="db2",
    default_port=50000,
    default_admin="db2inst1",
    cdc_kind="sqlrep",
    configure=configure,

    podman={
        "image_source": "icr",
        "container_port": 50000,
        "env": {
            "LICENSE": "accept",
            "DB2INSTANCE": "db2inst1",
            "DB2INST1_PASSWORD_VAR": "DB2INST1_PASSWORD",
            "DBNAME": "lfctest",
        },
        "privileged": True,
        "stop_before_snapshot": True,
        # DB2 full first-boot (db2icrt + db2start + CREATE DATABASE) takes
        # 13–15 min on QEMU x86_64. Default 600 s hits before "Setup has
        # completed" is logged. 2100 s (35 min) covers the worst case.
        "ready_timeout": 2100,
    },
)

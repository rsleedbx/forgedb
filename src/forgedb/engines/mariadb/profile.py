"""MariaDB EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.mariadb.configure import configure


PROFILE = EngineProfile(
    name="mariadb",
    service_short="mariadb",
    versions_key="mariadb",
    default_port=3306,
    default_admin="root",
    cdc_kind="binlog",
    configure=configure,

    podman={
        "image_source": "dockerhub",
        "container_port": 3306,
        "env": {"MARIADB_ROOT_PASSWORD_VAR": "MARIADB_ROOT_PASSWORD"},
        "volume_path": "/var/lib/mysql",
        "cmd_args": [
            "mariadbd",
            "--log-bin=mysql-bin",
            "--server-id=1",
            "--binlog-format=ROW",
            "--binlog-row-image=FULL",
        ],
    },
)

"""Oracle EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.oracle.configure import configure


PROFILE = EngineProfile(
    name="oracle",
    service_short="ora",
    versions_key="oracle",
    default_port=1521,
    default_admin="admin",
    cdc_kind="logminer",
    configure=configure,

    aws_rds={
        "engine_id": "oracle-se2",
        "family_template": "oracle-se2-{major}",
        "port": 1521,
        "sku_db_type": "oracle",
        "license_model": "license-included",
        "use_option_group": False,
        "needs_db_name": True,
        "db_name_arg": "ORCL",        # RDS uses DBName as the PDB service name for all versions
        "char_set": "AL32UTF8",
        "use_version_lookup": True,
        "version_lookup": "latest_oracle_version",
        "configure_args": {"access_type": "public", "platform": "rds"},
    },
    podman={
        "image_source": "gvenzl",
        "container_port": 1521,
        "admin": "system",        # container admin is system; default_admin="admin" is for managed cloud
        "env": {"ORACLE_PASSWORD_VAR": "ORACLE_PASSWORD"},
        # pdb_name and cdb_name come from the VersionSpec (engines.yaml specs section)
        # so they are version-specific and don't need a hardcoded default here.
    },
)

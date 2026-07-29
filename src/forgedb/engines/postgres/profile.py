"""PostgreSQL EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.postgres.configure import configure

# Install pgaudit + PostGIS from the Debian repo using the $PG_MAJOR env var the
# official postgres image always exports (e.g. "16", "17").  This avoids
# hardcoding a version and works across postgres:15, :16, :17, etc.  The base
# postgres image ships neither package, so the local container installs them on
# first boot; PostGIS is then activated per-database via CREATE EXTENSION in
# configure (gated to the local/podman path).  shared_preload_libraries must be
# set at server startup, not via ALTER SYSTEM (PostGIS needs no preload).
_PG_INIT_SHIM = (
    "apt-get update -qq && "
    "apt-get install -y -qq postgresql-${PG_MAJOR}-pgaudit "
    "postgresql-${PG_MAJOR}-postgis-3 >/dev/null 2>&1 && "
    "exec docker-entrypoint.sh postgres -c shared_preload_libraries=pgaudit"
)

PROFILE = EngineProfile(
    name="postgres",
    service_short="pg",
    versions_key="postgres",
    default_port=5432,
    default_admin="pgadmin",
    cdc_kind="logical_replication",
    configure=configure,

    azure_flex={
        "resource_type": "Microsoft.DBforPostgreSQL/flexibleServers",
        "pe_group_id": "postgresqlServer",
        "dns_zone": "privatelink.postgres.database.azure.com",
        "dns_suffix": "postgres.database.azure.com",
        "pe_subnet_cidr_attr": "pg_pe_subnet_cidr",
        "db_body": {"properties": {"charset": "UTF8", "collation": "en_US.utf8"}},
        "params_field": "value",
        "params_str": {
            "wal_level": "logical",
            "require_secure_transport": "off",
            "pgaudit.log": "connections,role,ddl",
        },
        "params_preload_append": ["pgaudit"],
        "params_int_min": {},
        "sku_db_type": "postgres",
        "live_wal_level_check": True,
        "configure_args": {"access_type": "private-endpoint"},
    },
    azure_vm={
        "vm_short": "pg",
        "service_name": "postgresql",
        "vm_user": "postgres",
        "default_db": "lfc_test_db",
        "versions_cloud": "azure_vm",
    },

    aws_rds={
        "engine_id": "postgres",
        "family_template": "postgres{major}",
        "port": 5432,
        "sku_db_type": "postgres",
        "param_group_suffix": "pg-params",
        "params": {
            "rds.logical_replication": "1",
            "max_replication_slots": "10",
            "max_wal_senders": "15",
            "max_worker_processes": "10",
            "max_slot_wal_keep_size": "10240",
            "rds.force_ssl": "0",
            "pgaudit.log": "connections,role,ddl",
        },
        "params_preload_append": ["pgaudit"],
        "apply_methods": {"rds.force_ssl": "immediate"},
        "use_option_group": False,
        "needs_db_name": True,
        "reboot_on_pending": True,
        "configure_args": {"access_type": "public"},
    },
    aws_aurora={
        "engine_id": "aurora-postgresql",
        "family_template": "aurora-postgresql{major}",
        "port": 5432,
        "sku_db_type": "postgres",
        "service_short": "pg-aurora",
        "cpg_suffix": "aurora-pg-cpg",
        "params": {
            "rds.logical_replication": "1",
            "max_replication_slots": "10",
            "max_wal_senders": "15",
            "max_worker_processes": "10",
            "max_slot_wal_keep_size": "10240",
            "rds.force_ssl": "0",
            "pgaudit.log": "connections,role,ddl",
        },
        "params_preload_append": ["pgaudit"],
        "apply_methods": {"rds.force_ssl": "immediate"},
        "needs_db_name": True,
        "version_lookup": "latest_aurora_pg_version",
        "configure_args": {"access_type": "public"},
    },
    gcp_cloud_sql={
        "database_version_template": "POSTGRES_{major}",
        "sku_db_type": "postgres",
        "port": 5432,
        "data_disk_type": "PD_SSD",
        "pitr": True,
        "database_flags": [
            {"name": "cloudsql.logical_decoding", "value": "on"},
            {"name": "max_replication_slots", "value": "10"},
            {"name": "max_wal_senders", "value": "10"},
            {"name": "cloudsql.enable_pgaudit", "value": "on"},
            {"name": "pgaudit.log", "value": "connections,role,ddl"},
        ],
        "needs_root_password": False,
        "needs_admin_user": True,
        "charset": "UTF8",
        "collation": "en_US.UTF8",
        "configure_args": {"access_type": "public"},
        "platform": "",
    },
    podman={
        "image_source": "dockerhub",
        "container_port": 5432,
        "admin": "postgres",      # container admin is postgres; default_admin="pgadmin" is for Azure Flex
        "env": {"POSTGRES_PASSWORD_VAR": "POSTGRES_PASSWORD"},
        "volume_path": "/var/lib/postgresql/data",
        "entrypoint": ["sh", "-c", _PG_INIT_SHIM],
    },
)

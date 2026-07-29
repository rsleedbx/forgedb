"""SQL Server EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.sqlserver.configure import configure


PROFILE = EngineProfile(
    name="sqlserver",
    service_short="mssql",
    versions_key="sqlserver",
    default_port=1433,
    default_admin="sqladmin",
    cdc_kind="ct",
    configure=configure,

    azure_sql={
        "resource_type": "Microsoft.Sql/servers",
        "pe_group_id": "sqlServer",
        "dns_zone": "privatelink.database.windows.net",
        "dns_suffix": "database.windows.net",
        "admin": "sqladmin",
        "sku_db_type": "sqlserver",
    },
    azure_mi={
        "resource_type": "Microsoft.Sql/managedInstances",
        "pe_group_id": "managedInstance",
        "dns_zone": "privatelink.database.windows.net",
        "dns_suffix": "database.windows.net",
        "admin": "sqladmin",
        "sku_db_type": "sqlserver",
    },
    azure_vm={
        "vm_short": "mssql",
        "service_name": "mssql-server",
        "vm_user": "sa",
        "default_db": "lfc_test_db",
        "versions_cloud": "azure_vm",
    },

    aws_rds={
        "engine_id": "sqlserver-se",
        "family_template": "sqlserver-se-{major}",
        "port": 1433,
        "sku_db_type": "sqlserver",
        "license_model": "license-included",
        "use_option_group": True,
        "option_group_suffix": "sql-opts",
        "use_version_lookup": True,
        "version_lookup": "latest_sqlserver_version",
        "needs_db_name": False,
        "configure_args": {"access_type": "public", "mode": "CT", "platform": "aws"},
    },
    gcp_cloud_sql={
        "database_version_template": "SQLSERVER_{major}_STANDARD",
        "sku_db_type": "sqlserver",
        "port": 1433,
        "data_disk_type": "PD_SSD",
        "needs_root_password": True,
        "needs_admin_user": True,
        "needs_db_create": False,
        "configure_args": {"access_type": "public", "mode": "CT", "platform": "gcp"},
        "platform": "gcp",
        "can_connect_trust": True,
    },
    podman={
        "image_source": "mcr",
        "container_port": 1433,
        # The container's only sysadmin login is the built-in ``sa`` (set via
        # MSSQL_SA_PASSWORD); ``sqladmin`` (default_admin) is the managed-cloud
        # master user and is never created in the container. The blob's dba.user
        # must therefore be ``sa`` for `forgedb connect --dba`/rotate/sqlcli.
        "admin": "sa",
        "env": {"ACCEPT_EULA": "Y", "SA_PASSWORD_VAR": "SA_PASSWORD"},
    },
)

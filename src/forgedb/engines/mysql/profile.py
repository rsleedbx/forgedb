"""MySQL EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.mysql.configure import configure


PROFILE = EngineProfile(
    name="mysql",
    service_short="mysql",
    versions_key="mysql",
    default_port=3306,
    default_admin="mysqladmin",
    cdc_kind="binlog",
    configure=configure,

    azure_flex={
        "resource_type": "Microsoft.DBforMySQL/flexibleServers",
        "pe_group_id": "mysqlServer",
        "dns_zone": "privatelink.mysql.database.azure.com",
        "dns_suffix": "mysql.database.azure.com",
        "pe_subnet_cidr_attr": "mysql_pe_subnet_cidr",
        "db_body": {"properties": {"charset": "utf8mb4", "collation": "utf8mb4_unicode_ci"}},
        "params_field": "currentValue",
        "params_str": {
            "require_secure_transport": "off",
            "binlog_row_image": "full",
            "binlog_format": "row",
            "sql_generate_invisible_primary_key": "off",
            # ── security / audit ─────────────────────────────────────────────
            # Enables Azure MySQL native audit log (CONNECTION events + DML/DDL).
            # Retention is set via Azure Monitor diagnostic settings (default: 30d).
            "audit_log_enabled": "ON",
            "audit_log_events": "CONNECTION,DML_SELECT,DML_NONSELECT,DDL,DCL",
        },
        "params_int_min": {"binlog_expire_logs_seconds": 604800},
        "sku_db_type": "mysql",
        "configure_args": {"access_type": "private-endpoint"},
    },
    azure_vm={
        "vm_short": "mysql",
        "service_name": "mysql",
        "vm_user": "root",
        "default_db": "lfc_test_db",
        "versions_cloud": "azure_vm",
    },

    aws_rds={
        "engine_id": "mysql",
        "family_template": "mysql{major}",
        "port": 3306,
        "sku_db_type": "mysql",
        "param_group_suffix": "mysql-params",
        "params": {
            "binlog_format": "ROW",
            "binlog_row_image": "FULL",
            "require_secure_transport": "0",
        },
        "apply_methods": {
            "binlog_format": "immediate",
            "binlog_row_image": "immediate",
            "require_secure_transport": "immediate",
        },
        # ── security / audit ─────────────────────────────────────────────────
        # MARIADB_AUDIT_PLUGIN is the open-source audit plugin AWS ships for
        # RDS MySQL (MySQL Enterprise Audit requires the commercial edition).
        # It is added to the instance's option group so RDS manages the plugin
        # lifecycle.  SERVER_AUDIT_EXCL_USERS excludes the internal rdsadmin
        # account to avoid log noise.  Logs write to CloudWatch Logs (30d
        # retention by default when enabled via option group).
        "use_option_group": True,
        "option_group_suffix": "mysql-audit-og",
        "option_group_options": [
            {
                "OptionName": "MARIADB_AUDIT_PLUGIN",
                "OptionSettings": [
                    {"Name": "SERVER_AUDIT_EVENTS",
                     "Value": "CONNECT,QUERY,TABLE"},
                    {"Name": "SERVER_AUDIT_EXCL_USERS",
                     "Value": "rdsadmin"},
                ],
            }
        ],
        "needs_db_name": True,
        "ensure_backup_retention": True,
        "configure_args": {"access_type": "public", "platform": ""},
    },
    aws_aurora={
        "engine_id": "aurora-mysql",
        "family_template": "aurora-mysql{major}",
        "port": 3306,
        "sku_db_type": "mysql",
        "service_short": "mysql-aurora",
        "cpg_suffix": "aurora-mysql-cpg",
        "params": {
            "binlog_format": "ROW",
            "binlog_row_image": "FULL",
            "require_secure_transport": "0",
        },
        "apply_methods": {
            "binlog_format": "pending-reboot",
            "binlog_row_image": "pending-reboot",
            "require_secure_transport": "pending-reboot",
        },
        "needs_db_name": True,
        "version_lookup": "latest_aurora_mysql_version",
        "configure_args": {"access_type": "public"},
    },
    gcp_cloud_sql={
        "database_version_template": "MYSQL_{major}",
        "sku_db_type": "mysql",
        "port": 3306,
        "data_disk_type": "PD_HDD",
        "binary_log": True,
        "database_flags": [
            {"name": "binlog_row_image", "value": "full"},
            {"name": "binlog_expire_logs_seconds", "value": "604800"},
            # ── security / audit ─────────────────────────────────────────────
            # Enables Cloud SQL MySQL auditing (audit_log plugin) on MySQL 8.0.
            # Logs connection and query events to Cloud Logging.  The legacy
            # MariaDB-audit flag (cloudsql.enable_audit_plugin) is 5.6/5.7-only
            # and is rejected by Cloud SQL for MYSQL_8_0.
            {"name": "cloudsql_mysql_audit", "value": "ON"},
        ],
        "needs_root_password": False,
        "needs_admin_user": True,
        "charset": "utf8mb4",
        "collation": "utf8mb4_unicode_ci",
        "configure_args": {"access_type": "public"},
        "platform": "",
    },
    podman={
        "image_source": "dockerhub",
        "container_port": 3306,
        "admin": "root",          # container admin is root; default_admin="mysqladmin" is for Azure Flex
        "env": {"MYSQL_ROOT_PASSWORD_VAR": "MYSQL_ROOT_PASSWORD"},
        "volume_path": "/var/lib/mysql",
    },
)

"""forgedb.providers - generic provisioners driven by EngineProfile.

Providers expose `setup`, `teardown`, and (where supported) `stop`/`start`
functions that each take an EngineProfile as the first argument:

    from forgedb.engines import get_profile
    from forgedb.providers import aws as aws_provider

    aws_provider.setup(get_profile("mysql"), cfg, size="small", env="dev")


Each provider exposes:
    setup(profile, cfg, **opts)       -> conn_blob
    provision(profile, cfg, **opts)   -> (container_or_endpoint, host_port_or_url)
                                          (podman only)
    configure(profile, cfg, ...)      -> conn_blob          (podman only)
    teardown(profile, cfg, **opts)
    stop(profile, cfg, **opts)        (if supported by the cloud)
    start(profile, cfg, **opts)       (if supported by the cloud)

Providers:
    podman       - local Podman / Docker / Lima
    aws          - AWS RDS (mysql, postgres, sqlserver, oracle)
    aurora_aws   - AWS Aurora cluster (mysql, postgres)
    azure        - Azure Database Flexible Server (mysql, postgres)
    azure_sql    - Azure SQL Database (sqlserver)
    azure_sql_mi - Azure SQL Managed Instance (sqlserver)
    azure_vm     - Azure VM-hosted (mysql, postgres, sqlserver)
    gcp          - GCP Cloud SQL (mysql, postgres, sqlserver)

Context managers (testcontainers-compatible API across all deployment targets):

    from forgedb.providers import Postgres, MySQL, SqlServer, MariaDB, Spark, SparkUnity

    with Postgres.local() as pg:                  # local Docker (testcontainers)
        url = pg.get_connection_url()

    with Postgres.aws_rds(version="16") as pg:    # AWS RDS
    with Postgres.aws_aurora() as pg:             # AWS Aurora
    with Postgres.gcp_cloud_sql() as pg:          # GCP Cloud SQL
    with Postgres.azure_flexible() as pg:         # Azure Flexible Server

    with SqlServer.azure_sql() as sql:            # Azure SQL
    with SqlServer.azure_mi() as sql:             # Azure SQL Managed Instance
    with SqlServer.aws_rds() as sql:              # AWS RDS SE

    with Spark.local() as sp:                     # OSS Spark + Delta (port 10000)
        url = sp.get_connection_url()             # hive://localhost:<port>/default

    with SparkUnity.local() as sp:                # OSS Spark + Unity Catalog (port 10050)
        url = sp.get_connection_url()             # hive://localhost:<port>/unity.default

    with Postgres.make() as pg:   # reads $DB_BACKEND, defaults to "local"
"""
from __future__ import annotations

from forgedb.providers.context import (
    CloudDbContainer,
    MariaDB,
    MySQL,
    Postgres,
    Spark,
    SparkUnity,
    SqlServer,
)

__all__ = [
    "CloudDbContainer",
    "Postgres",
    "MySQL",
    "SqlServer",
    "MariaDB",
    "Spark",
    "SparkUnity",
]

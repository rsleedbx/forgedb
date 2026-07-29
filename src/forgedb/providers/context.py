"""
forgedb.providers.context — testcontainers-compatible context managers for every deployment.

Mirrors the testcontainers DbContainer API (get_connection_url, get_container_host_ip,
get_exposed_port, __enter__/__exit__) across all forgedb deployment targets, so the
same test or script runs against local Docker, AWS RDS, Aurora, GCP, or any Azure
variant by changing one env var or one method call.

Usage — pick a backend explicitly::

    from forgedb.providers.context import Postgres, MySQL, SqlServer

    with Postgres.local("16") as pg:           # testcontainers (local Docker)
        ...

    with Postgres.aws(version="16") as pg:     # AWS RDS
        ...

    with Postgres.aws_aurora() as pg:          # AWS Aurora (cluster endpoint)
        ...

    with Postgres.gcp() as pg:                 # GCP Cloud SQL
        ...

    with Postgres.azure() as pg:               # Azure Flexible Server
        ...

Usage — switch backend via $DB_BACKEND::

    DB_BACKEND=aws forgedb-test ...

    with Postgres.make() as pg:                # reads $DB_BACKEND, default "local"
        url = pg.get_connection_url()
        engine = DBAPIPool.from_url(url)

SQL Server variants::

    with SqlServer.azure() as sql:             # Azure SQL (serverless / DTU)
        ...

    with SqlServer.azure_mi() as sql:          # Azure SQL Managed Instance
        ...

    with SqlServer.aws() as sql:               # AWS RDS SE (required for CDC)
        ...

All context managers expose the same API as testcontainers' DbContainer:

    pg.get_connection_url()          -> "postgresql+psycopg2://user:pw@host:port/db"
    pg.get_container_host_ip()       -> "hostname"
    pg.get_exposed_port(5432)        -> 5432
    pg.username / pg.password        -> credential properties

Provider-to-variant mapping:

    forgedb.providers.aws          -> AWS RDS (MySQL, PostgreSQL, SQL Server, Oracle)
    forgedb.providers.aurora_aws   -> AWS Aurora (MySQL, PostgreSQL only)
    forgedb.providers.gcp          -> GCP Cloud SQL (MySQL, PostgreSQL, SQL Server)
    forgedb.providers.azure        -> Azure Flexible Server (MySQL, PostgreSQL)
    forgedb.providers.azure_sql    -> Azure SQL (SQL Server)
    forgedb.providers.azure_sql_mi -> Azure SQL Managed Instance (SQL Server)
    forgedb.providers.azure_vm     -> Azure VM (any engine)
    forgedb.providers.podman       -> Local Podman (all engines)
    testcontainers.*               -> Local Docker (Postgres, MySQL, MSSQL, ...)
"""
from __future__ import annotations

import os
import time
from types import ModuleType
from typing import Any


# ── Base context manager ──────────────────────────────────────────────────────


class CloudDbContainer:
    """Wraps a forgedb cloud provider as a testcontainers-compatible context manager.

    On ``__enter__``: calls ``provider.setup(profile, cfg, **setup_kwargs)``
    and stores the returned conn_blob.

    On ``__exit__``: calls ``provider.teardown(profile, cfg, epoch_pin=...)``.

    All four public methods mirror ``testcontainers.core.generic.DbContainer``
    so code written for testcontainers works unchanged against real cloud databases.
    """

    def __init__(
        self,
        provider: ModuleType,
        profile_name: str,
        *,
        dialect: str,
        driver: str,
        cfg_profile: str = "",
        **setup_kwargs: Any,
    ) -> None:
        self._provider   = provider
        self._profile_name = profile_name
        self._dialect    = dialect
        self._driver     = driver
        # Profile name: explicit arg → $CLOUDKIT_PROFILE → "default"
        self._cfg_profile = cfg_profile or os.environ.get("CLOUDKIT_PROFILE", "")
        self._setup_kwargs = setup_kwargs
        self._blob: dict = {}
        self._epoch: str = ""

    # ── testcontainers DbContainer-compatible API ─────────────────────────────

    def get_connection_url(self, driver: str | None = None) -> str:
        """Return a SQLAlchemy-style URL for the provisioned database.

        Compatible with ``DBAPIPool.from_url()`` and ``sqlalchemy.create_engine()``.
        Pass ``driver=None`` to get a driver-less URL (e.g. for psycopg3).
        """
        drv   = driver if driver is not None else self._driver
        user  = self._blob.get("user") or self._blob.get("dba", {}).get("user", "")
        pw    = self._blob.get("password") or self._blob.get("dba", {}).get("password", "")
        host  = self._blob.get("host", "")
        port  = self._blob.get("port", "")
        db    = (
            self._blob.get("dbname")
            or self._blob.get("catalog")
            or self._blob.get("db_name", "")
        )
        scheme = f"{self._dialect}+{drv}" if drv else self._dialect
        return f"{scheme}://{user}:{pw}@{host}:{port}/{db}"

    def get_container_host_ip(self) -> str:
        """Return the database hostname (mirrors testcontainers naming)."""
        return str(self._blob.get("host", "localhost"))

    def get_exposed_port(self, port: int) -> int:  # noqa: ARG002
        """Return the database port (mirrors testcontainers naming)."""
        return int(self._blob.get("port", port))

    @property
    def username(self) -> str:
        return str(self._blob.get("user", ""))

    @property
    def password(self) -> str:
        return str(self._blob.get("password", ""))

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def __enter__(self) -> "CloudDbContainer":
        from forgedb.cloudkit.settings import load_settings
        from forgedb.engines import get_profile

        profile = get_profile(self._profile_name)
        cfg = load_settings(self._cfg_profile or None)
        self._blob = self._provider.setup(profile, cfg, **self._setup_kwargs)
        self._epoch = self._blob.get("epoch_pin", "")
        return self

    def __exit__(self, *exc: Any) -> None:
        from forgedb.cloudkit.settings import load_settings
        from forgedb.engines import get_profile

        profile = get_profile(self._profile_name)
        cfg = load_settings(self._cfg_profile or None)
        try:
            self._provider.teardown(profile, cfg, epoch_pin=self._epoch)
        except Exception as e:
            print(f"[{type(self).__name__}] teardown warning: {e}")

    def __repr__(self) -> str:
        host = self._blob.get("host", "not-started")
        return (
            f"{type(self).__name__}("
            f"profile={self._profile_name!r}, "
            f"provider={self._provider.__name__.split('.')[-1]!r}, "
            f"host={host!r})"
        )


# ── Private factory helper ────────────────────────────────────────────────────


def _cloud(
    provider_name: str,
    profile_name: str,
    dialect: str,
    driver: str,
    **setup_kwargs: Any,
) -> CloudDbContainer:
    """Import ``forgedb.providers.<provider_name>`` and return a CloudDbContainer."""
    import importlib
    provider = importlib.import_module(f"forgedb.providers.{provider_name}")
    return CloudDbContainer(
        provider, profile_name,
        dialect=dialect, driver=driver,
        **setup_kwargs,
    )


def _podman(
    profile_name: str,
    dialect: str,
    driver: str,
    **setup_kwargs: Any,
) -> CloudDbContainer:
    """Return a CloudDbContainer backed by ``forgedb.providers.podman``.

    Identical call path to CLI (``forgedb <engine> podman setup``) and MCP
    (``setup_<engine>_podman``): calls ``podman.setup()`` which runs
    ``provision()`` + ``configure()`` — the same EngineProfile, EngineOperator,
    readiness checks, grants, and secrets as every other entry point.
    """
    import importlib
    provider = importlib.import_module("forgedb.providers.podman")
    return CloudDbContainer(
        provider, profile_name,
        dialect=dialect, driver=driver,
        **setup_kwargs,
    )


# ── Engine namespace classes ──────────────────────────────────────────────────
#
# Each class is a namespace (no instances) with one static method per variant.
# make() is the backend-switching entry point driven by $DB_BACKEND.
#
# Variant → provider module mapping:
#
#   .local()      providers/podman.py       (local Podman — same path as CLI + MCP)
#   .aws_rds()    providers/aws.py          (RDS)
#   .aws_aurora() providers/aurora_aws.py   (Aurora cluster)
#   .gcp()        providers/gcp.py          (Cloud SQL)
#   .azure()      providers/azure.py        (Flexible Server)
#   .azure_sql()  providers/azure_sql.py    (Azure SQL / SQL Server)
#   .azure_mi()   providers/azure_sql_mi.py (SQL Managed Instance)
#   .azure_vm()   providers/azure_vm.py     (VM-hosted)
#
# All variants go through CloudDbContainer → provider.setup() → provision() +
# configure().  CLI, MCP, and Python API all reach the same EngineProfile /
# EngineOperator code.


class Postgres:
    """Postgres context managers across all deployment targets.

    All variants expose the same testcontainers DbContainer API.
    Use ``make()`` to switch backends via ``$DB_BACKEND``.
    """

    @staticmethod
    def local(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Local Podman container — same provision/configure path as CLI and MCP."""
        return _podman("postgres", "postgresql", "psycopg2", version=version, **kw)

    @staticmethod
    def aws_rds(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """AWS RDS PostgreSQL."""
        return _cloud("aws", "postgres", "postgresql", "psycopg2", version=version, **kw)

    @staticmethod
    def aws_aurora(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """AWS Aurora PostgreSQL (cluster endpoint, auto-scaling storage)."""
        return _cloud("aurora_aws", "postgres", "postgresql", "psycopg2", version=version, **kw)

    @staticmethod
    def gcp_cloud_sql(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """GCP Cloud SQL PostgreSQL."""
        return _cloud("gcp", "postgres", "postgresql", "psycopg2", version=version, **kw)

    @staticmethod
    def gcp_alloy(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """GCP AlloyDB (PostgreSQL-compatible, high-performance managed cluster).

        Not yet implemented — AlloyDB provider is on the roadmap.
        """
        raise NotImplementedError(
            "Postgres.gcp_alloy: AlloyDB provider not yet implemented. "
            "Track progress in docs/testcontainers-contribution-plan.md."
        )

    @staticmethod
    def azure_flexible(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Azure Database for PostgreSQL — Flexible Server."""
        return _cloud("azure", "postgres", "postgresql", "psycopg2", version=version, **kw)

    @staticmethod
    def make(backend: str = "", version: str = "lts", **kw: Any):
        """Return the right context manager for *backend* (or ``$DB_BACKEND``).

        Valid backends: ``local``, ``aws-rds``, ``aws-aurora``, ``gcp-cloud-sql``,
        ``gcp-alloy``, ``azure-flexible``.
        """
        b = backend or os.environ.get("DB_BACKEND", "local")
        match b:
            case "local":           return Postgres.local(version=version, **kw)
            case "aws-rds":         return Postgres.aws_rds(version=version, **kw)
            case "aws-aurora":      return Postgres.aws_aurora(version=version, **kw)
            case "gcp-cloud-sql":   return Postgres.gcp_cloud_sql(version=version, **kw)
            case "gcp-alloy":       return Postgres.gcp_alloy(version=version, **kw)
            case "azure-flexible":  return Postgres.azure_flexible(version=version, **kw)
            case _:
                raise ValueError(
                    f"Postgres.make: unknown backend {b!r}. "
                    "Valid: local, aws-rds, aws-aurora, gcp-cloud-sql, gcp-alloy, azure-flexible"
                )


class MySQL:
    """MySQL context managers across all deployment targets.

    All variants expose the same testcontainers DbContainer API.
    Use ``make()`` to switch backends via ``$DB_BACKEND``.
    """

    @staticmethod
    def local(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Local Podman container — same provision/configure path as CLI and MCP."""
        return _podman("mysql", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def aws_rds(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """AWS RDS MySQL."""
        return _cloud("aws", "mysql", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def aws_aurora(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """AWS Aurora MySQL (cluster endpoint, auto-scaling storage)."""
        return _cloud("aurora_aws", "mysql", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def gcp_cloud_sql(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """GCP Cloud SQL MySQL."""
        return _cloud("gcp", "mysql", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def azure_flexible(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Azure Database for MySQL — Flexible Server."""
        return _cloud("azure", "mysql", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def azure_vm(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """MySQL on Azure VM."""
        return _cloud("azure_vm", "mysql", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def make(backend: str = "", version: str = "lts", **kw: Any):
        """Return the right context manager for *backend* (or ``$DB_BACKEND``).

        Valid backends: ``local``, ``aws-rds``, ``aws-aurora``, ``gcp-cloud-sql``,
        ``azure-flexible``, ``azure-vm``.
        """
        b = backend or os.environ.get("DB_BACKEND", "local")
        match b:
            case "local":           return MySQL.local(version=version, **kw)
            case "aws-rds":         return MySQL.aws_rds(version=version, **kw)
            case "aws-aurora":      return MySQL.aws_aurora(version=version, **kw)
            case "gcp-cloud-sql":   return MySQL.gcp_cloud_sql(version=version, **kw)
            case "azure-flexible":  return MySQL.azure_flexible(version=version, **kw)
            case "azure-vm":        return MySQL.azure_vm(version=version, **kw)
            case _:
                raise ValueError(
                    f"MySQL.make: unknown backend {b!r}. "
                    "Valid: local, aws-rds, aws-aurora, gcp-cloud-sql, azure-flexible, azure-vm"
                )


class SqlServer:
    """SQL Server context managers across all deployment targets.

    Variants:
        local           — testcontainers Docker container
        aws_rds         — AWS RDS SQL Server SE (SE required for CDC)
        gcp_cloud_sql   — GCP Cloud SQL SQL Server
        azure_sql       — Azure SQL (serverless / DTU / vCore)
        azure_mi        — Azure SQL Managed Instance (full SQL Server compat)
        azure_vm        — SQL Server on Azure VM
    """

    @staticmethod
    def local(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Local Podman container — same provision/configure path as CLI and MCP."""
        return _podman("sqlserver", "mssql", "mssql_python", version=version, **kw)

    @staticmethod
    def aws_rds(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """AWS RDS SQL Server (SE edition — required for CDC via native backup)."""
        return _cloud("aws", "sqlserver", "mssql", "mssql_python", version=version, **kw)

    @staticmethod
    def gcp_cloud_sql(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """GCP Cloud SQL SQL Server."""
        return _cloud("gcp", "sqlserver", "mssql", "mssql_python", version=version, **kw)

    @staticmethod
    def azure_sql(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Azure SQL (serverless / DTU / vCore — logical server + database model)."""
        return _cloud("azure_sql", "sqlserver", "mssql", "mssql_python", version=version, **kw)

    @staticmethod
    def azure_mi(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Azure SQL Managed Instance (full SQL Server, private endpoint, MI link)."""
        return _cloud("azure_sql_mi", "sqlserver", "mssql", "mssql_python", version=version, **kw)

    @staticmethod
    def azure_vm(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """SQL Server 2022 on Azure Ubuntu VM."""
        return _cloud("azure_vm", "sqlserver", "mssql", "mssql_python", version=version, **kw)

    @staticmethod
    def make(backend: str = "", version: str = "lts", **kw: Any):
        """Return the right context manager for *backend* (or ``$DB_BACKEND``).

        Valid backends: ``local``, ``aws-rds``, ``gcp-cloud-sql``, ``azure-sql``,
        ``azure-mi``, ``azure-vm``.
        """
        b = backend or os.environ.get("DB_BACKEND", "local")
        match b:
            case "local":           return SqlServer.local(version=version, **kw)
            case "aws-rds":         return SqlServer.aws_rds(version=version, **kw)
            case "gcp-cloud-sql":   return SqlServer.gcp_cloud_sql(version=version, **kw)
            case "azure-sql":       return SqlServer.azure_sql(version=version, **kw)
            case "azure-mi":        return SqlServer.azure_mi(version=version, **kw)
            case "azure-vm":        return SqlServer.azure_vm(version=version, **kw)
            case _:
                raise ValueError(
                    f"SqlServer.make: unknown backend {b!r}. "
                    "Valid: local, aws-rds, gcp-cloud-sql, azure-sql, azure-mi, azure-vm"
                )


class MariaDB:
    """MariaDB context managers (local Podman or Azure VM)."""

    @staticmethod
    def local(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """Local Podman container — same provision/configure path as CLI and MCP."""
        return _podman("mariadb", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def azure_vm(version: str = "lts", **kw: Any) -> CloudDbContainer:
        """MariaDB on Azure VM."""
        return _cloud("azure_vm", "mariadb", "mysql", "pymysql", version=version, **kw)

    @staticmethod
    def make(backend: str = "", version: str = "lts", **kw: Any):
        b = backend or os.environ.get("DB_BACKEND", "local")
        match b:
            case "local":     return MariaDB.local(version=version, **kw)
            case "azure-vm":  return MariaDB.azure_vm(version=version, **kw)
            case _:
                raise ValueError(
                    f"MariaDB.make: unknown backend {b!r}. Valid: local, azure-vm"
                )


# ---------------------------------------------------------------------------
# OSS Spark + OSS Unity Catalog — local container helpers
# ---------------------------------------------------------------------------

class SparkContainer:
    """Single-node OSS Spark Thrift Server (HiveServer2) via deltaio/delta-docker.

    Wraps a testcontainers ``DockerContainer`` so it exposes the same
    ``get_connection_url()`` / context-manager API as every other forgedb
    provider.  The connection URL uses the ``hive://`` scheme, which
    ``forgedb.dbkit.create_engine`` and pyhive both understand.

    Cold start downloads Delta jars via wget (~30 s); subsequent starts skip
    the download (jars cached in the container volume).
    """

    _READY_LOG = "ThriftBinaryCLIService started"
    _PORT = 10000
    _STARTUP_TIMEOUT = 300  # seconds

    @staticmethod
    def _image(version: str = "lts") -> str:
        from forgedb.core.versions import get_image
        return get_image("spark", version)

    # Single source of truth: engines/spark/_cmd.py (no forgedb deps → no circular import).
    from forgedb.engines.spark._cmd import THRIFT_CMD as _CMD

    def __init__(self, image: str = "") -> None:
        from testcontainers.core.container import DockerContainer

        self._inner: DockerContainer = (
            DockerContainer(image or self._image(), entrypoint="bash")
            .with_command(["-c", self._CMD])
            .with_exposed_ports(self._PORT)
            .with_env("SPARK_LOG_DIR", "/tmp/spark-logs")
        )

    def get_connection_url(self, database: str = "default") -> str:
        host = self._inner.get_container_host_ip()
        port = self._inner.get_exposed_port(self._PORT)
        return f"hive://{host}:{port}/{database}"

    def get_container_host_ip(self) -> str:
        return self._inner.get_container_host_ip()

    def get_exposed_port(self, port: int) -> int:
        return self._inner.get_exposed_port(port)

    def __enter__(self) -> "SparkContainer":
        from testcontainers.core.waiting_utils import wait_for_logs

        self._inner.start()
        wait_for_logs(self._inner, self._READY_LOG, timeout=self._STARTUP_TIMEOUT)
        return self

    def __exit__(self, *exc: Any) -> None:
        self._inner.stop()


class SparkUnityContainer:
    """OSS Spark + OSS Unity Catalog via two DockerContainer instances.

    Two containers share a testcontainers ``Network`` (no Docker Compose
    required):

    * ``unity-catalog`` — UC REST API (container port 8080)
    * ``spark-uc``      — Spark Thrift Server (container port 10000)

    Spark resolves Delta + UC jars from the Databricks Maven proxy via
    ``spark-submit --packages``, copies them to ``/tmp/spark-jars/``, then
    starts the Thrift Server with ``--driver-class-path`` so the jars are
    visible to HiveServer2's optimizer threads (not just the executor
    classloader).

    Connection URL: ``hive://<host>:<port>/unity.default``
    """

    _READY_LOG = "ThriftBinaryCLIService started"
    _THRIFT_PORT = 10000
    _STARTUP_TIMEOUT = 300  # seconds

    # Single source of truth: imported from engines/spark_uc/podman_op.py.
    # Both the CLI (_provision_fn) and this context manager use the same command,
    # UC_ALIAS, and UC_API_PORT so the UC hostname is identical in both paths.
    # engines/spark_uc/_cmd.py has no forgedb deps → no circular import.
    from forgedb.engines.spark_uc._cmd import THRIFT_UC_CMD as _SPARK_UC_CMD
    from forgedb.engines.spark_uc._cmd import UC_ALIAS as _UC_ALIAS
    from forgedb.engines.spark_uc._cmd import UC_API_PORT as _UC_API_PORT

    @staticmethod
    def _spark_image(version: str = "lts") -> str:
        from forgedb.core.versions import get_image
        return get_image("spark", version)

    @staticmethod
    def _uc_image() -> str:
        from forgedb.core.versions import _raw as _yaml_raw
        return (_yaml_raw.get("engines", {}).get("spark_uc", {})
                .get("uc_sidecar_image", "docker.io/unitycatalog/unitycatalog:latest"))

    def __init__(self, version: str = "lts") -> None:
        from testcontainers.core.container import DockerContainer
        from testcontainers.core.network import Network

        self._network: Network = Network()
        self._uc: DockerContainer = (
            DockerContainer(self._uc_image())
            .with_exposed_ports(self._UC_API_PORT)
            .with_network(self._network)
            .with_network_aliases(self._UC_ALIAS)
        )
        self._spark: DockerContainer = (
            DockerContainer(self._spark_image(version), entrypoint="bash")
            .with_command(["-c", self._SPARK_UC_CMD])
            .with_exposed_ports(self._THRIFT_PORT)
            .with_env("SPARK_LOG_DIR", "/tmp/spark-logs")
            .with_network(self._network)
        )

    def get_connection_url(self, database: str = "unity.default") -> str:
        host = self._spark.get_container_host_ip()
        port = self._spark.get_exposed_port(self._THRIFT_PORT)
        return f"hive://{host}:{port}/{database}"

    def get_container_host_ip(self) -> str:
        return self._spark.get_container_host_ip()

    def get_exposed_port(self, port: int) -> int:
        return self._spark.get_exposed_port(port)

    def __enter__(self) -> "SparkUnityContainer":
        import urllib.request
        from testcontainers.core.waiting_utils import wait_for_logs

        self._network.create()
        self._uc.start()

        # Wait for UC REST API before starting Spark.
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                uc_port = self._uc.get_exposed_port(self._UC_API_PORT)
                url = f"http://localhost:{uc_port}/api/2.1/unity-catalog/catalogs"
                with urllib.request.urlopen(url, timeout=5) as r:
                    if r.status < 500:
                        break
            except Exception:
                pass
            time.sleep(3)
        else:
            raise TimeoutError("Unity Catalog REST API not ready after 180 s")

        self._spark.start()
        wait_for_logs(self._spark, self._READY_LOG, timeout=self._STARTUP_TIMEOUT)
        return self

    def __exit__(self, *exc: Any) -> None:
        try:
            self._spark.stop()
        finally:
            try:
                self._uc.stop()
            finally:
                self._network.remove()


class Spark:
    """OSS Apache Spark (Delta Lake) context managers.

    Variants:
        local   — deltaio/delta-docker via testcontainers DockerContainer

    Usage::

        with Spark.local() as sp:
            import forgedb.dbkit as sa
            engine = sa.create_engine(sp.get_connection_url())
            with engine.begin() as conn:
                rows = conn.execute(sa.text("SHOW DATABASES")).fetchall()
    """

    @staticmethod
    def local(version: str = "lts") -> SparkContainer:
        """Local Spark Thrift Server (Delta Lake).  Port 10000."""
        return SparkContainer(SparkContainer._image(version))

    @staticmethod
    def make(backend: str = "", version: str = "lts", **kw: Any) -> SparkContainer:
        """Return the right context manager for *backend* (or ``$DB_BACKEND``).

        Valid backends: ``local``.
        """
        b = backend or os.environ.get("DB_BACKEND", "local")
        match b:
            case "local": return Spark.local(version=version, **kw)
            case _:
                raise ValueError(
                    f"Spark.make: unknown backend {b!r}. Valid: local"
                )


class SparkUnity:
    """OSS Spark + OSS Unity Catalog context managers.

    Variants:
        local   — Spark + UC sidecar via two DockerContainer instances
                  on a shared network (no Docker Compose required).

    Usage::

        with SparkUnity.local() as sp:
            import forgedb.dbkit as sa
            engine = sa.create_engine(sp.get_connection_url())
            with engine.begin() as conn:
                conn.execute(sa.text("USE unity.default"))
                tables = conn.execute(sa.text("SHOW TABLES")).fetchall()
    """

    @staticmethod
    def local(version: str = "lts") -> SparkUnityContainer:
        """Local Spark + UC (two containers, shared network).  Port 10000."""
        return SparkUnityContainer(version=version)

    @staticmethod
    def make(backend: str = "", version: str = "lts", **kw: Any) -> SparkUnityContainer:
        """Return the right context manager for *backend* (or ``$DB_BACKEND``).

        Valid backends: ``local``.
        """
        b = backend or os.environ.get("DB_BACKEND", "local")
        match b:
            case "local": return SparkUnity.local(version=version, **kw)
            case _:
                raise ValueError(
                    f"SparkUnity.make: unknown backend {b!r}. Valid: local"
                )

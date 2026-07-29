"""
EngineProfile - the data side of the engine x cloud matrix.

Architecture SSOT (layers, axes, where to edit): docs/architecture-ssot.md

Providers (forgedb.providers.*) drive engine-agnostic provisioning logic;
EngineProfile carries every engine-specific knob they consult:

    name            "mysql", "postgres", "sqlserver", "oracle", "db2",
                    "informix", "mariadb", "mongodb"
    service_short   "mysql", "pg", "mssql", "ora", "db2", "ifx",
                    "mariadb", "mongo"   (used in CONVENTION.db_names)
    versions_key    Key passed to versions.resolve_version() (engines like
                    SQL Server map this to a single shared catalog entry).
    default_port    Wire port for the engine.
    default_admin   Default admin username (overridden per-cloud below).
    cdc_kind        Friendly CDC label for blob.cdc_mode field: "binlog",
                    "logical_replication", "ct", "cdc", "logminer",
                    "change_streams", "sqlrep", "sqlrep".
    azure_flex      Optional dict with ARM-side knobs:
                        resource_type, pe_group_id, dns_zone, db_body,
                        params_str (dict of string params), params_int,
                        admin (override of default_admin), version_attr
                        ("arm_value" or "major"), sku_db_type
    azure_sql       Same shape as azure_flex, for Microsoft.Sql/servers.
    azure_mi        Same shape as azure_flex, for managedInstances.
    azure_vm        VM-side hints: vm_short, install_recipe.
    aws_rds         dict: engine_id, family, params, options, port, sku_db_type
    aws_aurora      dict: engine_id (e.g. "aurora-mysql"), family, params, port
    gcp_cloud_sql   dict: database_version_template, db_flags, sku_db_type
    podman          dict: image_source, env, ports, volume_path, configure hints

Engines simply assign whichever cloud dicts they support; providers branch on
presence (e.g. AWS Aurora MySQL/PG only).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Optional

if TYPE_CHECKING:
    from typing import Protocol


# ── Engine configure module Protocol ─────────────────────────────────────────
#
# Providers use importlib.import_module() to load engine configure modules
# dynamically.  Returning ModuleType gives pyright no attribute information,
# so all engine_mod.* calls silently become Any.
#
# The Protocol here gives call sites a concrete type.  Use get_engine_configure()
# instead of import_module() directly so pyright can see the contract.

class EngineConfigureModule:
    """
    Structural interface every forgedb.engines.<name>.configure module must satisfy.

    This is a plain class used as a type alias via cast(); it is NOT an abstract
    base class and engines do NOT subclass it.  The contract test
    tests/test_engine_configure_contract.py verifies implementations at pytest time.

    Functions required on every module
    -----------------------------------
    can_connect    All cloud providers call this to verify credentials after setup.
    tcp_reachable  Azure Flexible Server and Azure VM providers call this to poll
                   TCP readiness before attempting DB connections.
    configure      The main LFC setup function; called by EngineProfile.configure.
    """

    @staticmethod
    def can_connect(host: str, port: int, user: str, password: str,
                    **kw: Any) -> bool: ...

    @staticmethod
    def tcp_reachable(host: str, port: int) -> bool: ...

    @staticmethod
    def configure(scope: str, host: str, port: int, admin_user: str,
                  admin_pw: str, db_name: str, server_name: str,
                  access_type: str, cloud_provider: str,
                  cloud_location: str, **extra: Any) -> dict: ...


def get_engine_configure(engine_name: str) -> EngineConfigureModule:
    """Import forgedb.engines.<engine_name>.configure and return it as EngineConfigureModule.

    Use this instead of importlib.import_module() directly so that pyright
    sees the full EngineConfigureModule interface at every call site.
    """
    from importlib import import_module
    from typing import cast
    mod = import_module(f"forgedb.engines.{engine_name}.configure")
    return cast(EngineConfigureModule, mod)


# ── Azure VM install module Protocol ─────────────────────────────────────────
#
# Each forgedb.engines.<name>.azure_vm_install module exposes a subset of
# these functions depending on the engine.  Not all engines implement all
# methods; callers always guard with `if profile.name == "..."` before
# calling engine-specific functions.  The contract test
# tests/test_engine_configure_contract.py verifies that install() is present
# on every module that has a azure_vm_install sibling.

class AzureVmInstallModule:
    """Structural interface for forgedb.engines.<name>.azure_vm_install modules."""

    @staticmethod
    def install(cfg: Any, names: Any, ver: Any, pw: str) -> None: ...

    @staticmethod
    def reconfigure(cfg: Any, names: Any, arg: Any) -> None:
        """postgres: arg=port (int); sqlserver: arg=sa_pw (str)."""
        ...

    @staticmethod
    def reconfigure_password(cfg: Any, names: Any, pw: str) -> None: ...

    @staticmethod
    def reset_password(cfg: Any, names: Any, pw: str) -> None: ...


def get_vm_install_module(engine_name: str) -> AzureVmInstallModule:
    """Import forgedb.engines.<engine_name>.azure_vm_install typed as AzureVmInstallModule."""
    from importlib import import_module
    from typing import cast
    mod = import_module(f"forgedb.engines.{engine_name}.azure_vm_install")
    return cast(AzureVmInstallModule, mod)


# Configure signature:
# configure(scope, host, port, admin_user, admin_pw, db_name, server_name,
#           access_type, cloud_provider, cloud_location, **extra) -> conn_blob dict
ConfigureFn = Callable[..., dict]


@dataclass(frozen=True)
class EngineProfile:
    name: str
    service_short: str
    versions_key: str
    default_port: int
    default_admin: str
    cdc_kind: str
    configure: ConfigureFn

    # Cloud-specific recipes - keep `None` when the engine isn't supported.
    azure_flex: Optional[dict[str, Any]] = None
    azure_sql: Optional[dict[str, Any]] = None
    azure_mi: Optional[dict[str, Any]] = None
    azure_vm: Optional[dict[str, Any]] = None
    aws_rds: Optional[dict[str, Any]] = None
    aws_aurora: Optional[dict[str, Any]] = None
    gcp_cloud_sql: Optional[dict[str, Any]] = None
    podman: dict[str, Any] = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        """Human-readable name for help/log output."""
        return self.name.capitalize() if self.name.islower() else self.name

    def require_recipe(self, attr: str, label: str) -> dict[str, Any]:
        """Return the named recipe dict, or raise SystemExit if not supported."""
        val: dict[str, Any] | None = getattr(self, attr, None)
        if val is None:
            raise SystemExit(f"{self.display_name} does not support {label}")
        return val

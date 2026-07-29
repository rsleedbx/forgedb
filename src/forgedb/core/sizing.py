"""
Database sizing: t-shirt size -> DbSpec -> per-cloud SKU body fragment.

Sizes: free, lowest, xs, s, m, l.
  free   - error if has_free_tier returns False for that cloud+engine
  lowest - try free first; fall back to xs (default)
  xs..l  - always paid
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DbSpec:
    cpu: int
    ram_gb: int
    storage_gb: int
    tier: str  # burstable | general | memory
    iops: int
    network_mbps: int
    disk_sku: str  # StandardSSD_LRS | Premium_LRS


SIZES: dict[str, DbSpec] = {
    "free": DbSpec(
        cpu=1,
        ram_gb=1,
        storage_gb=20,
        tier="burstable",
        iops=400,
        network_mbps=300,
        disk_sku="StandardSSD_LRS",
    ),
    "xs": DbSpec(
        cpu=1,
        ram_gb=2,
        storage_gb=32,
        tier="burstable",
        iops=400,
        network_mbps=300,
        disk_sku="StandardSSD_LRS",
    ),
    "s": DbSpec(
        cpu=2,
        ram_gb=8,
        storage_gb=64,
        tier="general",
        iops=1920,
        network_mbps=1500,
        disk_sku="Premium_LRS",
    ),
    "m": DbSpec(
        cpu=4,
        ram_gb=16,
        storage_gb=128,
        tier="general",
        iops=3840,
        network_mbps=4000,
        disk_sku="Premium_LRS",
    ),
    "l": DbSpec(
        cpu=8,
        ram_gb=32,
        storage_gb=256,
        tier="general",
        iops=7680,
        network_mbps=6000,
        disk_sku="Premium_LRS",
    ),
}

_VALID_SIZES = ("free", "lowest", "xs", "s", "m", "l")


def has_free_tier(cloud: str, db_type: str) -> bool:
    """Static lookup; never makes a cloud API call."""
    if cloud == "local":
        return True
    if cloud == "azure":
        return True
    if cloud == "gcp":
        return db_type != "sqlserver"
    if cloud == "aws":
        return db_type in ("mysql", "postgres")
    if cloud == "oci":
        return db_type == "oracle"
    return False


def resolve(
    size: str = "lowest",
    *,
    cloud: str = "",
    db_type: str = "",
    cpu: int = 0,
    ram_gb: int = 0,
    storage_gb: int = 0,
    tier: str = "",
) -> DbSpec:
    """Resolve a named size + optional overrides into a DbSpec."""
    if size not in _VALID_SIZES:
        raise ValueError(f"Unknown size {size!r}. Valid: {', '.join(_VALID_SIZES)}")

    if size == "free":
        if cloud and db_type and not has_free_tier(cloud, db_type):
            raise ValueError(
                f"No free tier for {db_type!r} on {cloud!r}. "
                "Use --size lowest to fall back to the cheapest paid tier."
            )
        base = SIZES["free"]
    elif size == "lowest":
        if not cloud or not db_type or has_free_tier(cloud, db_type):
            base = SIZES["free"]
        else:
            base = SIZES["xs"]
    else:
        base = SIZES[size]

    new_cpu = cpu if cpu > 0 else base.cpu
    new_ram_gb = ram_gb if ram_gb > 0 else base.ram_gb
    new_storage_gb = storage_gb if storage_gb > 0 else base.storage_gb
    new_tier = tier if tier else base.tier
    new_disk_sku = (
        "Premium_LRS" if new_tier in ("general", "memory") else "StandardSSD_LRS"
    )

    return DbSpec(
        cpu=new_cpu,
        ram_gb=new_ram_gb,
        storage_gb=new_storage_gb,
        tier=new_tier,
        iops=base.iops,
        network_mbps=base.network_mbps,
        disk_sku=new_disk_sku,
    )


# ── Azure Flexible Server per-engine constraints ──────────────────────────────
#
# These are Azure-imposed minimums, not engine preferences.  They live here
# (not in engine profile recipes) so there is one place to update when Azure
# changes them.
#
# Last verified: 2026-05
# Sources:
#   PostgreSQL — https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-compute
#   MySQL      — https://learn.microsoft.com/azure/mysql/flexible-server/concepts-service-tiers-storage
#
# To verify current limits:
#   az postgres flexible-server list-skus --location <region> -o table
#   az mysql flexible-server list-skus    --location <region> -o table

_AZURE_FLEX_MIN: dict[str, dict[str, int]] = {
    # engine key matches EngineProfile.versions_key / recipe "sku_db_type"
    "mysql": {
        "storage_gb": 20,  # Azure MySQL Flexible Server minimum
        "ram_gb": 1,  # Standard_B1s (1 vCPU, 1 GB) is valid for MySQL
        "backup_retention_days": 1,  # MySQL allows 1–35 days
    },
    "postgres": {
        "storage_gb": 32,  # Azure PostgreSQL Flexible Server minimum
        "ram_gb": 2,  # Smallest valid PG SKU is Standard_B1ms (1 vCPU, 2 GB)
        "backup_retention_days": 7,  # PostgreSQL requires 7–35 days
    },
    "mariadb": {
        "storage_gb": 20,
        "ram_gb": 1,
        "backup_retention_days": 1,
    },
}


def azure_flex_min(db_type: str) -> dict[str, int]:
    """Return per-engine Azure Flexible Server minimums.

    Falls back to the most permissive values when the engine is not listed
    so unknown engines don't crash (Azure will reject if still too low).
    """
    return _AZURE_FLEX_MIN.get(
        db_type, {"storage_gb": 20, "ram_gb": 1, "backup_retention_days": 1}
    )


# ── GCP Cloud SQL per-engine constraints ─────────────────────────────────────
#
# Last verified: 2026-05
# Source: https://cloud.google.com/sql/docs/mysql/instance-settings#storage-capacity
# To re-verify: gcloud sql tiers list --filter="kind=sql#tier"
#
# Note: GCP storage minimum is the same for MySQL and PostgreSQL (10 GB).
# SQL Server requires 20 GB minimum.  Oracle and DB2 are not on Cloud SQL.

_GCP_CLOUD_SQL_MIN: dict[str, dict[str, int]] = {
    "mysql": {"storage_gb": 10},
    "postgres": {"storage_gb": 10},
    "sqlserver": {"storage_gb": 20},
}


def gcp_cloud_sql_min(db_type: str) -> dict[str, int]:
    """Return per-engine GCP Cloud SQL minimums."""
    return _GCP_CLOUD_SQL_MIN.get(db_type, {"storage_gb": 10})


# ── AWS RDS per-engine constraints ────────────────────────────────────────────
#
# Last verified: 2026-05
# Source: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_Storage.html
# To re-verify: aws rds describe-orderable-db-instance-options \
#               --engine mysql --query 'OrderableDBInstanceOptions[0].MinStorageSize'
#
# AWS enforces 20 GB across all supported engines (MySQL, PostgreSQL, MariaDB,
# Oracle SE2, SQL Server SE).  Stored per-engine for documentation clarity.

_AWS_RDS_MIN: dict[str, dict[str, int]] = {
    "mysql": {"storage_gb": 20},
    "postgres": {"storage_gb": 20},
    "mariadb": {"storage_gb": 20},
    "oracle": {"storage_gb": 20},
    "sqlserver": {"storage_gb": 20},
}


def aws_rds_min(db_type: str) -> dict[str, int]:
    """Return per-engine AWS RDS minimums."""
    return _AWS_RDS_MIN.get(db_type, {"storage_gb": 20})


# ── Azure SKU resolution ──────────────────────────────────────────────────────

_AZURE_FLEXIBLE_TABLE: list[tuple[int, int, str, str, str]] = [
    (1, 1, "burstable", "Standard_B1s", "Burstable"),
    (1, 2, "burstable", "Standard_B1ms", "Burstable"),
    (2, 4, "burstable", "Standard_B2ms", "Burstable"),
    (2, 8, "general", "Standard_D2ds_v4", "GeneralPurpose"),
    (4, 16, "general", "Standard_D4ds_v4", "GeneralPurpose"),
    (8, 32, "general", "Standard_D8ds_v4", "GeneralPurpose"),
    (2, 16, "memory", "Standard_E2ds_v4", "MemoryOptimized"),
    (4, 32, "memory", "Standard_E4ds_v4", "MemoryOptimized"),
]

_AZURE_VM_TABLE: list[tuple[int, int, str]] = [
    (1, 1, "Standard_B1s"),
    (2, 4, "Standard_B2s"),
    (4, 8, "Standard_B4ms"),
    (4, 16, "Standard_D4s_v3"),
    (8, 32, "Standard_D8s_v3"),
]


def _azure_flexible_sku(spec: DbSpec) -> dict:
    for sku_cpu, sku_ram, sku_tier, name, arm_tier in _AZURE_FLEXIBLE_TABLE:
        if sku_cpu >= spec.cpu and sku_ram >= spec.ram_gb and sku_tier == spec.tier:
            return {"name": name, "tier": arm_tier}
    for sku_cpu, sku_ram, _sku_tier, name, arm_tier in _AZURE_FLEXIBLE_TABLE:
        if sku_cpu >= spec.cpu and sku_ram >= spec.ram_gb:
            return {"name": name, "tier": arm_tier}
    return {"name": "Standard_B1ms", "tier": "Burstable"}


def _azure_sql_sku(spec: DbSpec) -> dict:
    return {
        "name": "GP_S_Gen5",
        "tier": "GeneralPurpose",
        "family": "Gen5",
        "capacity": spec.cpu,
    }


_AZURE_MI_VCORES = (4, 8, 16, 24, 32, 40, 64, 80)


def _azure_mi_sku(spec: DbSpec) -> dict:
    needed = max(spec.cpu, 4)
    vcores = next((v for v in _AZURE_MI_VCORES if v >= needed), _AZURE_MI_VCORES[-1])
    storage_gb = max(spec.storage_gb, 32)
    return {"sku_name": "GP_Gen5", "vcores": vcores, "storage_gb": storage_gb}


def azure_vm_size(spec: DbSpec) -> str:
    for vm_cpu, vm_ram, size in _AZURE_VM_TABLE:
        if vm_cpu >= spec.cpu and vm_ram >= spec.ram_gb:
            return size
    return _AZURE_VM_TABLE[-1][2]


def azure_vm_disk(spec: DbSpec) -> dict:
    return {
        "lun": 0,
        "createOption": "Empty",
        "diskSizeGB": spec.storage_gb,
        "managedDisk": {"storageAccountType": spec.disk_sku},
    }


# ── GCP Compute Engine VM machine type ────────────────────────────────────────
#
# Smallest usable e2 type per (cpu, ram). e2-micro (1 GB) is intentionally
# omitted — a Podman host running DB containers needs >= 2 GB, so the floor is
# e2-small. Mirrors azure_vm_size: pick the first row whose cpu/ram both cover
# the spec.

_GCP_VM_TABLE: list[tuple[int, int, str]] = [
    (2, 2, "e2-small"),
    (2, 4, "e2-medium"),
    (2, 8, "e2-standard-2"),
    (4, 16, "e2-standard-4"),
    (8, 32, "e2-standard-8"),
]


def gcp_vm_machine_type(spec: DbSpec) -> str:
    for vm_cpu, vm_ram, name in _GCP_VM_TABLE:
        if vm_cpu >= spec.cpu and vm_ram >= spec.ram_gb:
            return name
    return _GCP_VM_TABLE[-1][2]


# ── AWS RDS instance class ────────────────────────────────────────────────────

_AWS_RDS_TABLE: list[tuple[int, int, str]] = [
    (1, 1, "db.t3.micro"),
    (1, 2, "db.t3.small"),
    (2, 4, "db.t3.medium"),
    (2, 8, "db.t3.large"),
    (4, 16, "db.m7g.large"),
    (8, 32, "db.m7g.xlarge"),
]

# Aurora MySQL 3.x / Aurora PostgreSQL 13+ dropped support for db.t3.micro and
# db.t3.small — minimum supported class is db.t3.medium.
_AWS_AURORA_TABLE: list[tuple[int, int, str]] = [
    (2, 4, "db.t3.medium"),
    (2, 8, "db.t3.large"),
    (4, 16, "db.m7g.large"),
    (8, 32, "db.m7g.xlarge"),
]

_AWS_ORACLE_TABLE: list[tuple[int, int, str]] = [
    (2, 4, "db.t3.medium"),
    (4, 16, "db.m7g.large"),
    (8, 32, "db.m7g.xlarge"),
]

_AWS_SQL_TABLE: list[tuple[int, int, str]] = [
    (2, 8, "db.m5.large"),
    (4, 16, "db.m5.xlarge"),
    (8, 32, "db.m5.2xlarge"),
]

# Aurora does not support db.t3.micro or db.t3.small; minimum is db.t3.medium.
_AWS_AURORA_TABLE: list[tuple[int, int, str]] = [
    (2, 4, "db.t3.medium"),
    (2, 8, "db.t3.large"),
    (4, 16, "db.m7g.large"),
    (8, 32, "db.m7g.xlarge"),
]


def _aws_instance_class(spec: DbSpec, db_type: str = "", cloud: str = "") -> str:
    if db_type == "sqlserver":
        table = _AWS_SQL_TABLE
    elif db_type == "oracle":
        table = _AWS_ORACLE_TABLE
    elif cloud == "aws_aurora":
        table = _AWS_AURORA_TABLE
    else:
        table = _AWS_RDS_TABLE
    for cpu, ram, cls in table:
        if cpu >= spec.cpu and ram >= spec.ram_gb:
            return cls
    return table[-1][2]


def resolve_sku(cloud: str, db_type: str, spec: DbSpec) -> dict:
    """Map (cloud, db_type, DbSpec) -> cloud-specific API body fragment.

    The `cloud` parameter accepts both legacy cloud names ("local", "azure", …)
    and new container deployment slugs ("linux_arm64", "linux_amd64", …).
    Container deployment slugs all map to the same local container SKU.
    """
    if cloud in ("azure_flex", "azure_sql", "azure_sql_mi", "azure"):
        if db_type == "sqlserver-mi" or cloud == "azure_sql_mi":
            return _azure_mi_sku(spec)
        if db_type == "sqlserver" or cloud == "azure_sql":
            return _azure_sql_sku(spec)
        return _azure_flexible_sku(spec)
    if cloud in (
        "local",
        "linux_arm64",
        "linux_amd64",
        "linux_amd64_rosetta",
        "linux_amd64_rosetta_lima",
        "linux_amd64_qemu_lima",
    ):
        from forgedb.core.versions import get_local_min_ram_gb

        ram_gb = max(spec.ram_gb, get_local_min_ram_gb(db_type))
        return {"cpus": str(spec.cpu), "memory": f"{ram_gb}g"}
    if cloud in ("gcp_cloud_sql", "gcp"):
        if (
            spec.tier == "burstable"
            and spec.cpu <= 1
            and spec.ram_gb <= 1
            and db_type != "sqlserver"
        ):
            return {"tier": "db-f1-micro", "edition": "ENTERPRISE"}
        ram_mb = spec.ram_gb * 1024
        if db_type == "sqlserver":
            ram_mb = max(ram_mb, 3840)
        return {"tier": f"db-custom-{spec.cpu}-{ram_mb}", "edition": "ENTERPRISE"}
    if cloud in ("aws_rds", "aws_aurora", "aws"):
        return {"instance_class": _aws_instance_class(spec, db_type, cloud)}
    if cloud in ("databricks_lakebase", "databricks"):
        cu = "CU_1" if spec.cpu <= 1 else ("CU_2" if spec.cpu <= 2 else "CU_4")
        return {"capacity": cu}
    return {}

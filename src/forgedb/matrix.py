"""
Single source of truth: which provider handles which (engine, cloud) combination.

Architecture context (layers, identity keys, edit boundaries):
  docs/architecture-ssot.md

The MATRIX list is consumed by:
  * forgedb.cli      - builds the Typer subcommand tree
  * forgedb.mcp      - auto-registers MCP tools
  * forgedb.tests    - parameterised pytest dimensions

Each entry pairs an engine name (matches forgedb.engines.<name>) with a cloud
key (matches forgedb.providers.<key>) plus capability hints used by the CLI to
expose only the options that are relevant for that combination.

Capability flags
----------------
supports_stop_start    Provider has stop/start commands (managed cloud pause).
supports_mode          SQL Server only: CT vs CDC replication mode.
supports_storage       Cloud storage sizing (--storage). False for podman/VM.
supports_env           Environment tag (dev/staging/prod). False for podman.
supports_sku_json      Azure PaaS only: raw sku JSON override.
supports_mi_subnet_cidr Azure SQL MI only: /27 subnet CIDR.
supports_target        Podman only: --target (canonical runtime id) + --source.
supports_host          Podman only: optional --vm <secret-name> + --user/--key to
                       run the container on a remote host instead of the laptop.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable


@dataclass(frozen=True)
class MatrixEntry:
    engine: str               # "mysql" | "postgres" | "sqlserver" | "oracle" | ...
    cloud: str                # "aws" | "aurora_aws" | "azure" | "azure_sql" |
                              # "azure_sql_mi" | "azure_vm" | "gcp" | "podman"
    provider_module: str      # importable dotted path to the provider module
    supports_stop_start: bool = False
    supports_mode: bool = False           # SQL Server CT/CDC mode flag
    supports_storage: bool = False        # cloud storage sizing
    supports_env: bool = False            # environment tag (dev/staging/prod)
    supports_sku_json: bool = False       # Azure PaaS raw sku JSON
    supports_mi_subnet_cidr: bool = False # Azure SQL MI /27 subnet CIDR
    supports_target: bool = False         # Podman canonical target + source
    supports_host: bool = False           # podman: optional --vm <secret-name> + ssh opts
    extra_kwargs: tuple[str, ...] = field(default_factory=tuple)

    @property
    def label(self) -> str:
        return f"{self.engine}/{self.cloud}"


_M = MatrixEntry

# Order chosen so the CLI/MCP show clouds first (the common case for setup),
# then local podman last. Adding a new (engine, cloud) combination here is
# sufficient to expose it in cli + mcp + tests.
MATRIX: tuple[MatrixEntry, ...] = (
    # ── MySQL ────────────────────────────────────────────────────────────────
    _M("mysql", "aws",       "forgedb.providers.aws",        supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("mysql", "aurora_aws","forgedb.providers.aurora_aws", supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("mysql", "azure",     "forgedb.providers.azure",      supports_stop_start=True, supports_storage=True, supports_env=True, supports_sku_json=True),
    _M("mysql", "azure_vm",  "forgedb.providers.azure_vm"),
    _M("mysql", "gcp",       "forgedb.providers.gcp",        supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("mysql", "podman",     "forgedb.providers.podman",      supports_stop_start=True, supports_target=True, supports_host=True),

    # ── PostgreSQL ───────────────────────────────────────────────────────────
    _M("postgres", "aws",       "forgedb.providers.aws",        supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("postgres", "aurora_aws","forgedb.providers.aurora_aws", supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("postgres", "azure",     "forgedb.providers.azure",      supports_stop_start=True, supports_storage=True, supports_env=True, supports_sku_json=True),
    _M("postgres", "azure_vm",  "forgedb.providers.azure_vm"),
    _M("postgres", "gcp",       "forgedb.providers.gcp",        supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("postgres", "podman",     "forgedb.providers.podman",      supports_stop_start=True, supports_target=True, supports_host=True),

    # ── SQL Server ───────────────────────────────────────────────────────────
    _M("sqlserver", "aws",          "forgedb.providers.aws",         supports_stop_start=True, supports_mode=True, supports_storage=True, supports_env=True),
    _M("sqlserver", "azure_sql",    "forgedb.providers.azure_sql",   supports_mode=True, supports_storage=True, supports_env=True, supports_sku_json=True),
    _M("sqlserver", "azure_sql_mi", "forgedb.providers.azure_sql_mi",supports_mode=True, supports_mi_subnet_cidr=True, supports_storage=True, supports_env=True, supports_sku_json=True),
    _M("sqlserver", "azure_vm",     "forgedb.providers.azure_vm",    supports_mode=True),
    _M("sqlserver", "gcp",          "forgedb.providers.gcp",         supports_stop_start=True, supports_mode=True, supports_storage=True, supports_env=True),
    _M("sqlserver", "podman",       "forgedb.providers.podman",      supports_mode=True, supports_stop_start=True, supports_target=True, supports_host=True),

    # ── Oracle ───────────────────────────────────────────────────────────────
    _M("oracle", "aws",       "forgedb.providers.aws",       supports_stop_start=True, supports_storage=True, supports_env=True),
    _M("oracle", "podman",   "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),

    # ── Single-cloud engines ─────────────────────────────────────────────────
    _M("mariadb",  "podman",    "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),
    _M("mongodb",  "podman",    "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),
    _M("db2",      "podman",    "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),
    _M("informix", "podman",    "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),

    # ── OSS Spark (same provider as all other engines) ───────────────────────
    # spark    — deltaio/delta-docker: Thrift Server + Delta Lake, port 10000.
    # spark_uc — Spark + OSS Unity Catalog sidecar on shared Podman network, port 10050.
    _M("spark",    "podman",    "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),
    _M("spark_uc", "podman",    "forgedb.providers.podman",    supports_stop_start=True, supports_target=True, supports_host=True),
)


# ── Lookup helpers ───────────────────────────────────────────────────────────

def all_engines() -> list[str]:
    seen: list[str] = []
    for e in MATRIX:
        if e.engine not in seen:
            seen.append(e.engine)
    return sorted(seen)


def all_clouds() -> list[str]:
    seen: list[str] = []
    for e in MATRIX:
        if e.cloud not in seen:
            seen.append(e.cloud)
    return seen


def clouds_for_engine(engine: str) -> list[str]:
    return [e.cloud for e in MATRIX if e.engine == engine]


def engines_for_cloud(cloud: str) -> list[str]:
    return [e.engine for e in MATRIX if e.cloud == cloud]


def find(engine: str, cloud: str) -> MatrixEntry | None:
    for e in MATRIX:
        if e.engine == engine and e.cloud == cloud:
            return e
    return None


def require(engine: str, cloud: str) -> MatrixEntry:
    e = find(engine, cloud)
    if e is None:
        raise SystemExit(f"Unsupported combination: {engine!r} on {cloud!r}")
    return e


def iter_entries() -> Iterable[MatrixEntry]:
    yield from MATRIX

"""
Engine version catalog + container image sources.

resolve_version(db_type, version, deployment, source) -> VersionSpec
get_image(db_type, version, source) -> image reference
get_source(db_type, source) -> EngineSource
resolve_container_image(db_type, version, source, *, ref) -> (VersionSpec, ImageSpec)
get_boot_cycle_settle(db_type) -> int   (seconds; see test_image_boot_cycle.py)
get_local_min_ram_gb(db_type) -> int    (GiB floor for local --memory cap)
detect_deployment(target) -> str        (deployment slug from podman target + host arch)

All engine data lives in engines.yaml (same directory as this file). Edit that
file to pin versions, add images, change routing flags, or add new engines.
No Python changes are needed for routine image updates.

User override: $FORGEDB_HOME/engines.yaml (default ~/.forgedb2/engines.yaml)
is deep-merged on top of the shipped file (your keys win). Lists are replaced
wholesale.

Deployment slugs
----------------
Container (self-deployed — capability tier of the host VM):
    linux_arm64                 Native ARM64 (Lima VZ VM native, Graviton, GCP T2A, …)
    linux_amd64                 Real x86_64 host (Linux native, remote amd64 VM)
    linux_amd64_rosetta_lima    amd64 image under Rosetta on a Lima VZ VM (macOS Apple Silicon)
                                Used for amd64-only engines (arm64_native: false) on macOS.
    linux_amd64_qemu_lima       amd64 image in full QEMU emulation (Lima QEMU VM, explicit --target)

Managed cloud (one slug per provider product):
    aws_rds               AWS RDS
    aws_aurora            AWS Aurora (MySQL / Postgres compat)
    gcp_cloud_sql         GCP Cloud SQL
    azure_flex            Azure Flexible Server (MySQL / Postgres)
    azure_sql             Azure SQL Database (PaaS)
    azure_sql_mi          Azure SQL Managed Instance
    databricks_lakebase   Databricks Lakebase

VersionSpec fields:
    major             Version key (e.g. "8.0", "16", "2022", "19c", "11.5").
    arm_value         Azure ARM API version string. Defaults to the version key.
    apt_package       Ubuntu package name. "" = not apt-installable.
    apt_repo          True = non-default APT repo required before install.
    arm64_native      True (default) = multi-arch image with ARM64 build.
                      False = x86_64-only; routes to Rosetta/QEMU on Apple Silicon.
    macos_backend     Deprecated. Previously "lima-native-podman" or "lima-qemu-podman".
                      Retained in the data model for backward compatibility with old conn
                      blobs, but no longer consulted for routing. All engines use the Lima
                      VZ backend (lima-rosetta2-podman) by default on macOS; use explicit
                      --target lima-qemu-podman to opt into QEMU.
    requires_x86_64v2 Currently False for all engines. Rosetta 2 satisfies
                      x86-64-v2 as of 2026-05.
    pdb_name          Oracle Pluggable Database name (Oracle only; "" otherwise).
    cdb_name          Oracle CDB root service name (Oracle only; "" otherwise).
                      Declared here so topology detection is a fallback, not the
                      primary path — the image vendor documents these names.
    rds_value         AWS RDS EngineVersion; "" = not on RDS.
    gcp_value         GCP Cloud SQL databaseVersion; "" = not on Cloud SQL.

Defaults: DEFAULT_VERSION = "lts" for all engines.
"""

from __future__ import annotations

import platform
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from forgedb.container.runtime_identity import (
    BACKEND_LIMA_QEMU_PODMAN,
    BACKEND_LIMA_ROSETTA2_PODMAN,
    BACKEND_NATIVE_PODMAN,
)
from forgedb.core.paths import USER_ENGINES_YAML as _USER_YAML

# Back-compat alias so modules that import BACKEND_LIMA_NATIVE_PODMAN from versions still work.
BACKEND_LIMA_NATIVE_PODMAN = BACKEND_NATIVE_PODMAN


# ── known deployment slugs ────────────────────────────────────────────────────


class Deployment(str, Enum):
    LINUX_ARM64 = "linux_arm64"
    LINUX_AMD64 = "linux_amd64"
    LINUX_AMD64_ROSETTA_LIMA = "linux_amd64_rosetta_lima"
    LINUX_AMD64_QEMU_LIMA = "linux_amd64_qemu_lima"
    AWS_RDS = "aws_rds"
    AWS_AURORA = "aws_aurora"
    GCP_CLOUD_SQL = "gcp_cloud_sql"
    AZURE_FLEX = "azure_flex"
    AZURE_SQL = "azure_sql"
    AZURE_SQL_MI = "azure_sql_mi"
    DATABRICKS_LAKEBASE = "databricks_lakebase"

    def __str__(self) -> str:
        return self.value


CONTAINER_DEPLOYMENTS: frozenset[Deployment] = frozenset(
    {
        Deployment.LINUX_ARM64,
        Deployment.LINUX_AMD64,
        Deployment.LINUX_AMD64_ROSETTA_LIMA,
        Deployment.LINUX_AMD64_QEMU_LIMA,
    }
)

MANAGED_DEPLOYMENTS: frozenset[Deployment] = frozenset(
    {
        Deployment.AWS_RDS,
        Deployment.AWS_AURORA,
        Deployment.GCP_CLOUD_SQL,
        Deployment.AZURE_FLEX,
        Deployment.AZURE_SQL,
        Deployment.AZURE_SQL_MI,
        Deployment.DATABRICKS_LAKEBASE,
    }
)

ALL_DEPLOYMENTS: frozenset[str] = CONTAINER_DEPLOYMENTS | MANAGED_DEPLOYMENTS

# Binding maximum for generated passwords (SQL Server CREATE/ALTER LOGIN hard cap).
# Per-version overrides live in engines.yaml sources.password_max_len (container init).
PASSWORD_MAX_LEN_DEFAULT = 128
READY_TIMEOUT_DEFAULT = 600

_DEFAULT_LFC_USERS: dict[str, dict[str, str]] = {
    "lfc_user": {"db_username": "lfc_user", "route": "primary"},
    "lfc_user_public": {"db_username": "lfc_user_public", "route": "public"},
    "lfc_user_png": {"db_username": "lfc_user_png", "route": "png"},
}


# ── data classes ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class CredentialUser:
    logical_id: str
    db_username: str
    route: str


@dataclass(frozen=True)
class CredentialPolicy:
    users: dict[str, CredentialUser] = field(default_factory=dict)
    username_max_len: int = 63
    init_password_max_len: int = PASSWORD_MAX_LEN_DEFAULT
    user_password_max_len: int = PASSWORD_MAX_LEN_DEFAULT

    def __post_init__(self) -> None:
        users = self.users or _build_default_credential_users()
        object.__setattr__(self, "users", users)
        too_long = [
            u.db_username
            for u in users.values()
            if len(u.db_username) > self.username_max_len
        ]
        if too_long:
            raise ValueError(
                "credential_policy usernames exceed username_max_len "
                f"{self.username_max_len}: {too_long}"
            )

    @property
    def role_ids(self) -> tuple[str, ...]:
        return tuple(self.users)

    def to_db_user_passwords(self, role_passwords: dict[str, str]) -> dict[str, str]:
        return {
            user.db_username: role_passwords[role] for role, user in self.users.items()
        }

    def db_username(self, logical_id: str) -> str:
        return self.users[logical_id].db_username


@dataclass(frozen=True)
class ImageSpec:
    ref: str
    ready_timeout: dict[Deployment, int] = field(default_factory=dict)
    credential_policy: CredentialPolicy = field(default_factory=CredentialPolicy)
    db_reported_version: str = ""


@dataclass(frozen=True)
class EngineSource:
    """A named registry/distribution source for an engine's container images."""

    name: str
    versions: dict[str, ImageSpec]
    lts: str
    latest: str
    requires_login: bool = False

    def resolve_alias(self, version: str) -> str:
        if version == "lts":
            return self.lts
        if version == "latest":
            return self.latest
        return version

    def image(self, version: str) -> str:
        return self.image_spec(version).ref

    def image_spec(self, version: str) -> ImageSpec:
        key = self.resolve_alias(version)
        if key not in self.versions:
            raise KeyError(
                f"Version {version!r} (resolved to {key!r}) is not available "
                f"in source {self.name!r}. Available: {sorted(self.versions)}"
            )
        return self.versions[key]


@dataclass(frozen=True)
class VersionSpec:
    major: str
    arm_value: str
    apt_package: str
    apt_repo: bool
    arm64_native: bool = True
    macos_backend: str = BACKEND_LIMA_NATIVE_PODMAN
    requires_x86_64v2: bool = False
    pdb_name: str = ""
    cdb_name: str = ""
    rds_value: str = ""
    gcp_value: str = ""


# ── YAML loading ──────────────────────────────────────────────────────────────

_ENGINES_YAML = Path(__file__).parent / "engines.yaml"


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into *base*; override values win on conflict.

    List values are replaced wholesale (not merged element-by-element) so that
    a user override can replace an entire source list by providing the full list.
    """
    result = dict(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def _load_yaml() -> dict[str, Any]:
    """Load engines.yaml; deep-merge $FORGEDB_HOME/engines.yaml on top if present."""
    import yaml  # PyYAML; listed in pyproject.toml dependencies

    data: dict = yaml.safe_load(_ENGINES_YAML.read_text()) or {}
    if _USER_YAML.exists():
        user: dict = yaml.safe_load(_USER_YAML.read_text()) or {}
        if user:
            data = _deep_merge(data, user)
    return data


def _deployment_key(value: str | Deployment) -> Deployment:
    if isinstance(value, Deployment):
        return value
    try:
        return Deployment(value)
    except ValueError as exc:
        raise ValueError(
            f"Unknown deployment slug {value!r}. Known: "
            f"{sorted(d.value for d in Deployment)}"
        ) from exc


def _build_default_credential_users() -> dict[str, CredentialUser]:
    return {
        role: CredentialUser(
            logical_id=role,
            db_username=str(info["db_username"]),
            route=str(info["route"]),
        )
        for role, info in _DEFAULT_LFC_USERS.items()
    }


def _build_ready_timeout(raw: Any) -> dict[Deployment, int]:
    if raw is None:
        return {}
    if isinstance(raw, int):
        return {Deployment.LINUX_AMD64: raw}
    if not isinstance(raw, dict):
        raise ValueError(f"ready_timeout must be a mapping, got {type(raw).__name__}")
    out: dict[Deployment, int] = {}
    for key, val in raw.items():
        if key == "default":
            # Stored under linux_amd64 as the common fallback; helper checks separately.
            out[Deployment.LINUX_AMD64] = int(val)
        else:
            out[_deployment_key(str(key))] = int(val)
    return out


def _build_credential_policy(raw: Any) -> CredentialPolicy:
    if raw is None:
        return CredentialPolicy()
    if not isinstance(raw, dict):
        raise ValueError(
            f"credential_policy must be a mapping, got {type(raw).__name__}"
        )
    users_raw = raw.get("users") or {}
    if users_raw:
        users: dict[str, CredentialUser] = {}
        for role, val in users_raw.items():
            if not isinstance(val, dict):
                raise ValueError(
                    "credential_policy.users entries must be mappings "
                    f"(got {role!r}: {type(val).__name__})"
                )
            logical_id = str(role)
            users[logical_id] = CredentialUser(
                logical_id=logical_id,
                db_username=str(val.get("db_username", logical_id)),
                route=str(val.get("route", logical_id)),
            )
    else:
        users = _build_default_credential_users()
    return CredentialPolicy(
        users=users,
        username_max_len=int(raw.get("username_max_len", 63)),
        init_password_max_len=int(
            raw.get("init_password_max_len", PASSWORD_MAX_LEN_DEFAULT)
        ),
        user_password_max_len=int(
            raw.get("user_password_max_len", PASSWORD_MAX_LEN_DEFAULT)
        ),
    )


def _build_image_spec(version_key: str, raw: Any) -> ImageSpec:
    if not isinstance(raw, dict):
        raise ValueError(
            f"engines.yaml images[{version_key!r}] must be a mapping with a ref"
        )
    ref = str(raw.get("ref", ""))
    if not ref:
        raise ValueError(f"engines.yaml images[{version_key!r}] missing required ref")
    return ImageSpec(
        ref=ref,
        ready_timeout=_build_ready_timeout(raw.get("ready_timeout")),
        credential_policy=_build_credential_policy(raw.get("credential_policy")),
        db_reported_version=str(raw.get("db_reported_version", "")),
    )


def _build_source(src: dict) -> EngineSource:
    return EngineSource(
        name=src["name"],
        versions={
            str(ver): _build_image_spec(str(ver), spec)
            for ver, spec in (src.get("images") or {}).items()
        },
        lts=src["lts"],
        latest=src["latest"],
        requires_login=bool(src.get("requires_login", False)),
    )


def _build_spec(version_key: str, spec: dict) -> VersionSpec:
    return VersionSpec(
        major=version_key,
        arm_value=str(spec.get("arm_value", version_key)),
        apt_package=str(spec.get("apt_package", "")),
        apt_repo=bool(spec.get("apt_repo", False)),
        arm64_native=bool(spec.get("arm64_native", True)),
        macos_backend=str(spec.get("macos_backend", BACKEND_LIMA_NATIVE_PODMAN)),
        requires_x86_64v2=bool(spec.get("requires_x86_64v2", False)),
        pdb_name=str(spec.get("pdb_name", "")),
        cdb_name=str(spec.get("cdb_name", "")),
        rds_value=str(spec.get("rds_value", "")),
        gcp_value=str(spec.get("gcp_value", "")),
    )


def _validate_aliases(eng: str, aliases: dict, source_names: set[str]) -> None:
    """Validate the structure of an engine's aliases block at load time.

    Raises ValueError immediately (before first resolve_version call) so that
    malformed engines.yaml is caught at import time, not at runtime.
    """
    container_block = aliases.get("container", {})
    managed_block = aliases.get("managed", {})

    # container block: {source: {deployment: {lts, latest}}}
    for src_name, tiers in (container_block or {}).items():
        if src_name not in source_names:
            raise ValueError(
                f"engines.yaml [{eng}]: aliases.container[{src_name!r}] "
                f"references unknown source. Available: {sorted(source_names)}"
            )
        if not isinstance(tiers, dict):
            raise ValueError(
                f"engines.yaml [{eng}]: aliases.container[{src_name!r}] "
                f"must be a mapping of deployment → {{lts, latest}}"
            )
        for dep, cell in tiers.items():
            try:
                dep_slug = _deployment_key(str(dep))
            except ValueError as exc:
                raise ValueError(
                    f"engines.yaml [{eng}]: aliases.container[{src_name!r}][{dep!r}] "
                    f"is not a known container deployment slug. "
                    f"Known: {sorted(d.value for d in CONTAINER_DEPLOYMENTS)}"
                ) from exc
            if dep_slug not in CONTAINER_DEPLOYMENTS:
                raise ValueError(
                    f"engines.yaml [{eng}]: aliases.container[{src_name!r}][{dep!r}] "
                    f"is not a container deployment slug. "
                    f"Known: {sorted(d.value for d in CONTAINER_DEPLOYMENTS)}"
                )
            if not isinstance(cell, dict) or not {"lts", "latest"} <= cell.keys():
                raise ValueError(
                    f"engines.yaml [{eng}]: aliases.container[{src_name!r}][{dep!r}] "
                    f"must have 'lts' and 'latest' keys"
                )

    # managed block: {product_slug: {lts, latest}}
    for slug, cell in (managed_block or {}).items():
        try:
            dep_slug = _deployment_key(str(slug))
        except ValueError as exc:
            raise ValueError(
                f"engines.yaml [{eng}]: aliases.managed[{slug!r}] "
                f"is not a known managed deployment slug. "
                f"Known: {sorted(d.value for d in MANAGED_DEPLOYMENTS)}"
            ) from exc
        if dep_slug not in MANAGED_DEPLOYMENTS:
            raise ValueError(
                f"engines.yaml [{eng}]: aliases.managed[{slug!r}] "
                f"is not a managed deployment slug. "
                f"Known: {sorted(d.value for d in MANAGED_DEPLOYMENTS)}"
            )
        if not isinstance(cell, dict) or not {"lts", "latest"} <= cell.keys():
            raise ValueError(
                f"engines.yaml [{eng}]: aliases.managed[{slug!r}] "
                f"must have 'lts' and 'latest' keys"
            )


def _parse_sources(cfg: dict) -> tuple[list[EngineSource], set[str]]:
    src_list = [_build_source(s) for s in (cfg.get("sources") or [])]
    return src_list, {s.name for s in src_list}


def _parse_versions(cfg: dict) -> dict[str, VersionSpec]:
    return {
        ver_key: _build_spec(ver_key, spec_dict or {})
        for ver_key, spec_dict in (cfg.get("specs") or {}).items()
    }


def _parse_container_aliases(
    aliases_raw: dict,
) -> dict[str, dict[Deployment, dict[str, str]]]:
    result: dict[str, dict[Deployment, dict[str, str]]] = {}
    for src_name, tiers in (aliases_raw.get("container") or {}).items():
        result[src_name] = {
            _deployment_key(str(dep)): {
                "lts": str(cell["lts"]),
                "latest": str(cell["latest"]),
            }
            for dep, cell in tiers.items()
        }
    return result


def _parse_managed_aliases(aliases_raw: dict) -> dict[Deployment, dict[str, str]]:
    return {
        _deployment_key(str(slug)): {
            "lts": str(cell["lts"]),
            "latest": str(cell["latest"]),
        }
        for slug, cell in (aliases_raw.get("managed") or {}).items()
    }


def _resolve_default_source(
    eng: str,
    cfg: dict,
    src_list: list[EngineSource],
    src_names: set[str],
) -> str:
    """Return the default source name for the engine, validating it if explicit."""
    if "default_source" not in cfg:
        return src_list[0].name if src_list else ""
    ds = str(cfg["default_source"])
    if ds not in src_names:
        raise ValueError(
            f"engines.yaml [{eng}]: default_source={ds!r} "
            f"not found in sources. Available: {sorted(src_names)}"
        )
    return ds


def _build_all(
    raw: dict,
) -> tuple[
    dict[str, list[EngineSource]],
    dict[str, dict[str, VersionSpec]],
    # container_aliases[engine][source][deployment] = {lts, latest}
    dict[str, dict[str, dict[Deployment, dict[str, str]]]],
    # managed_aliases[engine][product_slug] = {lts, latest}
    dict[str, dict[Deployment, dict[str, str]]],
    # default_source[engine] = source_name
    dict[str, str],
    dict[str, int],
    dict[str, int],
]:
    """Parse raw YAML dict into typed data structures, validating at load time."""
    engines: dict[str, Any] = raw.get("engines", {})

    sources: dict[str, list[EngineSource]] = {}
    versions: dict[str, dict[str, VersionSpec]] = {}
    container_aliases: dict[str, dict[str, dict[Deployment, dict[str, str]]]] = {}
    managed_aliases: dict[str, dict[Deployment, dict[str, str]]] = {}
    default_source: dict[str, str] = {}
    boot_settle: dict[str, int] = {}
    local_min_ram: dict[str, int] = {}

    for eng, cfg in engines.items():
        src_list, src_names = _parse_sources(cfg)
        sources[eng] = src_list
        versions[eng] = _parse_versions(cfg)

        aliases_raw = cfg.get("aliases") or {}
        _validate_aliases(eng, aliases_raw, src_names)
        container_aliases[eng] = _parse_container_aliases(aliases_raw)
        managed_aliases[eng] = _parse_managed_aliases(aliases_raw)

        ds = _resolve_default_source(eng, cfg, src_list, src_names)
        if ds:
            default_source[eng] = ds

        if "boot_cycle_settle_s" in cfg:
            boot_settle[eng] = int(cfg["boot_cycle_settle_s"])
        if "local_min_ram_gb" in cfg:
            local_min_ram[eng] = int(cfg["local_min_ram_gb"])

    return (
        sources,
        versions,
        container_aliases,
        managed_aliases,
        default_source,
        boot_settle,
        local_min_ram,
    )


_raw = _load_yaml()
(
    SOURCES,
    VERSIONS,
    CONTAINER_ALIASES,
    MANAGED_ALIASES,
    DEFAULT_SOURCE,
    BOOT_CYCLE_SETTLE,
    LOCAL_MIN_RAM_GB,
) = _build_all(_raw)

# Managed-cloud provisioning timeouts, parsed from an optional `ready_timeout`
# key on each `aliases.managed.<cloud_slug>` cell (seconds to reach the
# ready/RUNNABLE state).  Cloud provisioning time varies by engine × cloud, so
# this lives next to the cloud slug that already enumerates the managed targets
# (no separate catalogue).  Maps engine → cloud_slug → seconds.  Absent cells
# fall back to the caller-supplied default in get_cloud_ready_timeout().
MANAGED_READY_TIMEOUT: dict[str, dict[str, int]] = {
    eng: {
        str(slug): int(cell["ready_timeout"])
        for slug, cell in ((cfg.get("aliases") or {}).get("managed") or {}).items()
        if isinstance(cell, dict) and "ready_timeout" in cell
    }
    for eng, cfg in (_raw.get("engines") or {}).items()
}

# Registry catalogue parsed from the top-level `registries:` block.
# Maps source short-name → {"host": str, "requires_login": bool}.
# Used by the test suite to skip sources whose registry requires authentication
# when no stored credential is present in ~/.config/containers/auth.json.
REGISTRIES: dict[str, dict] = {
    name: {
        "host": str(info.get("host", "")),
        "requires_login": bool(info.get("requires_login", False)),
    }
    for name, info in (_raw.get("registries") or {}).items()
}

# Convenience: source → registry host for sources that need authentication.
# Derived entirely from engines.yaml — no hardcoding in test or Python code.
REGISTRY_AUTH_REQUIRED: dict[str, str] = {
    name: reg["host"] for name, reg in REGISTRIES.items() if reg["requires_login"]
}

# Per-engine seconds to wait after `podman start` in the boot-cycle test.
# Default 90 s covers engines with fast daemon restarts (MySQL, PostgreSQL, …).
# Engines with slow re-init (DB2, Informix, Oracle) specify higher values in YAML.
BOOT_CYCLE_SETTLE_DEFAULT = 90

# Per-engine minimum --memory cap (GiB) for local containers.
# Default 1 GiB matches SIZES["free"]; Oracle/DB2/SQL Server/Mongo/Informix
# specify higher floors in engines.yaml so they don't OOM at the "free" size.
LOCAL_MIN_RAM_GB_DEFAULT = 1

# Oracle PDB names, derived from per-version pdb_name in engines.yaml.
ORACLE_PDB: dict[str, str] = {
    ver: spec.pdb_name
    for ver, spec in VERSIONS.get("oracle", {}).items()
    if spec.pdb_name
}

# Oracle topology dicts derived from engines.yaml specs — single source of truth.
# Use these instead of any hardcoded PDB/CDB name tables in Python.
ORACLE_TOPOLOGY: dict[str, str] = {  # cdb_name  → pdb_name
    spec.cdb_name: spec.pdb_name
    for spec in VERSIONS.get("oracle", {}).values()
    if spec.cdb_name and spec.pdb_name
}
ORACLE_CDB_BY_PDB: dict[str, str] = {v: k for k, v in ORACLE_TOPOLOGY.items()}

DEFAULT_VERSION = "lts"


# ── arm64_native engine helper ────────────────────────────────────────────────


def arm64_native(engine: str, version: str = DEFAULT_VERSION, source: str = "") -> bool:
    """Return True if the (engine, version, source) spec ships an ARM64 image.

    Reads arm64_native directly from the VersionSpec — no deployment slug needed.
    Callers use this to choose between LINUX_ARM64 (arm64-native images) and
    LINUX_AMD64_ROSETTA_LIMA (amd64-only images on the Lima VZ backend) before
    calling detect_deployment.

    Defaults to True (multi-arch) when the engine or version is unknown.
    """
    try:
        src = get_source(engine, source)
    except ValueError:
        return True  # unknown engine/source → assume arm64-native
    key = {"lts": src.lts, "latest": src.latest}.get(version, version)
    spec = VERSIONS.get(engine, {}).get(key)
    return bool(getattr(spec, "arm64_native", True)) if spec is not None else True


# ── deployment detection ──────────────────────────────────────────────────────


def _resolve_host_arch(target: str, host_arch: str = "") -> tuple[str, bool]:
    """Return ``(normalised arch, is_remote_daemon)``.

    *is_remote_daemon* is True only for ``remote:<conn>`` targets (arch from the
    remote Podman host). Remote Linux arm64 VMs have no Rosetta — they map to
    ``linux_arm64``.
    """
    tgt = target or BACKEND_NATIVE_PODMAN
    is_remote = tgt.startswith("remote:")
    if is_remote:
        if host_arch:
            return host_arch.lower(), True
        from forgedb.container.images import _remote_host_arch

        conn = tgt[len("remote:"):]
        remote = _remote_host_arch(conn)
        if remote is None:
            raise RuntimeError(
                f"Cannot detect architecture of remote Podman host {conn!r}. "
                "Ensure the Podman connection is established before provisioning."
            )
        return remote, True
    if host_arch:
        return host_arch.lower(), False
    return platform.machine().lower(), False


def detect_deployment(
    target: str = "",
    host_arch: str = "",
    *,
    arm64_native: bool | None = None,
) -> Deployment:
    """Derive the container deployment slug from the podman target + host arch.

    Called automatically by resolve_version when deployment="" and the engine
    is not a managed cloud product. Managed providers always pass deployment
    explicitly (their own product slug) and never call this function.

    target values:
        "native-podman"        — Linux native daemon; deployment from host arch.
        "lima-native-podman"   — Back-compat alias for native-podman.
        "lima-qemu-podman"     — Lima QEMU VM → linux_amd64_qemu_lima.
        "lima-rosetta2-podman" — Lima VZ VM; deployment depends on arm64_native:
                                   True  → linux_arm64  (multi-arch image runs natively)
                                   False → linux_amd64_rosetta_lima  (x86-only via Rosetta)
                                   None  → linux_arm64 (default; most engines are multi-arch)
        "remote:<conn>"        — Remote host; arch read from Podman daemon.

    arm64_native:
        Pass versions.arm64_native(engine, version, source) when the target is
        lima-rosetta2-podman to get the exact deployment. When None the function
        defaults to linux_arm64 (correct for the majority of multi-arch engines).

    Slug mapping
    ------------
    target=lima-qemu-podman           → linux_amd64_qemu_lima
    target=lima-rosetta2-podman       → linux_arm64 (arm64_native=True or None)
                                      → linux_amd64_rosetta_lima (arm64_native=False)
    target=native-podman, x86_64     → linux_amd64
    target=native-podman, arm64      → linux_arm64
    target=remote:*, x86_64          → linux_amd64
    target=remote:*, arm64           → linux_arm64
    """
    from forgedb.container.runtime_identity import normalize_target

    if target:
        tgt = normalize_target(target)
    else:
        # Use the platform default: lima-rosetta2-podman on macOS, native-podman on Linux.
        from forgedb.container.runtime import default_target as _default_target
        tgt = normalize_target(_default_target())

    if tgt == BACKEND_LIMA_QEMU_PODMAN:
        return Deployment.LINUX_AMD64_QEMU_LIMA

    if tgt == BACKEND_LIMA_ROSETTA2_PODMAN:
        # arm64_native=None is treated as True (arm64-native is the common case).
        if arm64_native is False:
            return Deployment.LINUX_AMD64_ROSETTA_LIMA
        return Deployment.LINUX_ARM64

    raw, _ = _resolve_host_arch(target, host_arch)
    if raw in ("arm64", "aarch64"):
        return Deployment.LINUX_ARM64
    if raw in ("x86_64", "amd64"):
        return Deployment.LINUX_AMD64
    raise RuntimeError(f"Unrecognised host architecture: {raw!r}")


def detect_capability(target: str = "", host_arch: str = "") -> Deployment:
    """Widest deployment tier a Podman host can run.

    Unlike ``detect_deployment``, which returns the *native* tier for generic
    (multi-arch) engines, this returns the *fullest* tier — the rosetta2 Lima
    VM always reports ``linux_amd64_rosetta_lima`` because it can run amd64
    images via Rosetta regardless of which engines are multi-arch.

    Slug mapping
    ------------
    target=lima-rosetta2-podman  → linux_amd64_rosetta_lima (widest: Rosetta capable)
    target=lima-qemu-podman      → linux_amd64_qemu_lima
    target=native-podman, arm64  → linux_arm64
    target=native-podman, x86_64 → linux_amd64
    target=remote:*, arm64       → linux_arm64
    target=remote:*, x86_64      → linux_amd64
    """
    from forgedb.container.runtime_identity import normalize_target

    if target:
        tgt = normalize_target(target)
    else:
        from forgedb.container.runtime import default_target as _default_target
        tgt = normalize_target(_default_target())

    if tgt == BACKEND_LIMA_QEMU_PODMAN:
        return Deployment.LINUX_AMD64_QEMU_LIMA

    if tgt == BACKEND_LIMA_ROSETTA2_PODMAN:
        return Deployment.LINUX_AMD64_ROSETTA_LIMA

    raw, _ = _resolve_host_arch(target, host_arch)
    if raw in ("arm64", "aarch64"):
        return Deployment.LINUX_ARM64
    if raw in ("x86_64", "amd64"):
        return Deployment.LINUX_AMD64
    raise RuntimeError(f"Unrecognised host architecture: {raw!r}")


# ── public helpers ────────────────────────────────────────────────────────────


def get_source(db_type: str, source: str = "") -> EngineSource:
    """Return a named EngineSource, or the default source if name is empty."""
    engine_sources = SOURCES.get(db_type)
    if engine_sources is None:
        raise ValueError(f"Unknown db_type {db_type!r}. Supported: {sorted(SOURCES)}")
    if not source:
        # Use default_source if declared, else first in list.
        ds = DEFAULT_SOURCE.get(db_type, "")
        source = ds or (engine_sources[0].name if engine_sources else "")
    for src in engine_sources:
        if src.name == source:
            return src
    valid = [s.name for s in engine_sources]
    raise ValueError(f"Source {source!r} not found for {db_type!r}. Available: {valid}")


def get_image(db_type: str, version: str = DEFAULT_VERSION, source: str = "") -> str:
    """Return the full image reference for (db_type, version, source)."""
    return get_source(db_type, source).image(version)


def get_image_spec(
    db_type: str,
    version: str = DEFAULT_VERSION,
    source: str = "",
) -> ImageSpec:
    """Return ImageSpec for (db_type, version, source)."""
    return get_source(db_type, source).image_spec(version)


def _tag_from_ref(ref: str) -> str:
    """Extract the tag substring from a container ref, or return '' if untagged.

    Works on refs of the form ``registry/name:tag`` and ``registry/name@digest``.
    Returns '' for digest refs (``@sha256:…``) — caller should default to 'latest'.
    """
    # Digest refs: no usable human tag
    if "@" in ref:
        return ""
    # The tag lives after the last ':' in the final path segment.
    last_segment = ref.rsplit("/", 1)[-1]
    if ":" in last_segment:
        return last_segment.split(":", 1)[1]
    return ""


def _normalize_ref(ref: str) -> str:
    """Expand a short image name to a fully-qualified reference, mirroring Docker.

    Rules (applied in order):
    1. Already fully qualified (first path component contains a '.' or ':'): unchanged.
       Examples: ``docker.io/library/postgres:16``, ``mcr.microsoft.com/mssql/server:2022-latest``,
       ``localhost:5000/myimage``
    2. Two-component name with no registry host (e.g. ``myorg/myimage:tag``):
       prepend ``docker.io/``.
    3. Single-component name with no '/' (e.g. ``postgres:16``, ``postgres``):
       expand to ``docker.io/library/<name>``.

    In all cases the tag is left untouched (or absent — caller adds ``:latest`` later).
    """
    # Digest refs: preserve as-is
    if "@" in ref:
        return ref

    # Split on '/' to inspect the first component
    parts = ref.split("/")
    first = parts[0]

    # Single-component: 'name' or 'name:tag' — always an official library image.
    # (The ':' here is a tag separator, not a port; no registry prefix possible.)
    if len(parts) == 1:
        return f"docker.io/library/{ref}"

    # Multi-component: check whether the first segment is a registry hostname.
    # A registry host has a '.' (e.g. docker.io, mcr.microsoft.com) or ':' used
    # as a port separator (e.g. localhost:5000).  When neither is present the
    # first component is an org/user name on Docker Hub.
    if "." in first or ":" in first:
        return ref

    # Two-or-more components, no explicit registry host → docker.io/<rest>
    return f"docker.io/{ref}"


def resolve_container_image(
    db_type: str,
    version: str = "",
    source: str = "",
    *,
    ref: str = "",
) -> tuple[VersionSpec, ImageSpec]:
    """Resolve (VersionSpec, ImageSpec) for a Podman setup call.

    Two paths:

    * **ref path** (``ref`` non-empty): ad-hoc pull, bypasses YAML catalogue.
      Short names are expanded to fully-qualified refs following Docker conventions
      (``postgres:16`` → ``docker.io/library/postgres:16``;
      ``myorg/img`` → ``docker.io/myorg/img``; already-qualified refs are unchanged).
      The tag is extracted from *ref* (substring after the last ``:``) or
      defaults to ``"latest"`` for untagged refs.  The returned ``ImageSpec``
      borrows ``credential_policy`` and ``ready_timeout`` from the engine's LTS
      entry so engine-specific limits (Oracle password max, DB2 credential
      policy) are honoured even for ad-hoc images.  The ``VersionSpec`` is a
      clone of the LTS spec with ``major`` replaced by the tag.

    * **version path** (``ref`` empty): existing behaviour — resolves the
      version alias (``"lts"`` / ``"latest"`` / explicit key) and returns the
      YAML-catalogued ImageSpec.

    Raises ``ValueError`` if both *ref* and *version* are non-empty (mutually
    exclusive).
    """
    if ref and version:
        raise ValueError(
            "--ref and --version are mutually exclusive: "
            "pass --ref for an ad-hoc image or --version for a catalogued one, not both."
        )

    if ref:
        # Expand short names (e.g. "postgres:16") to fully-qualified refs
        # (e.g. "docker.io/library/postgres:16") following Docker conventions.
        ref = _normalize_ref(ref)
        tag = _tag_from_ref(ref) or "latest"
        # Normalise: ensure the pull ref always carries an explicit tag.
        pull_ref = ref if ":" in ref.rsplit("/", 1)[-1] else f"{ref}:latest"

        # Borrow policy fields from LTS so engine-specific limits are respected.
        lts_src = get_source(db_type, source)
        lts_image_spec = lts_src.image_spec(lts_src.lts)
        image_spec = ImageSpec(
            ref=pull_ref,
            credential_policy=lts_image_spec.credential_policy,
            ready_timeout=lts_image_spec.ready_timeout,
        )

        # Build a VersionSpec: use the known entry for *tag* if it exists in the
        # catalogue, otherwise clone the LTS VersionSpec with major=tag.
        lts_key = lts_src.lts
        lts_ver_spec = VERSIONS.get(db_type, {}).get(lts_key)
        if lts_ver_spec is None:
            raise ValueError(
                f"Cannot resolve LTS VersionSpec for {db_type!r} — engine not in catalogue"
            )
        known_spec = VERSIONS.get(db_type, {}).get(tag)
        if known_spec is not None:
            ver_spec = known_spec
        else:
            import dataclasses

            # Clear pdb_name/cdb_name so Oracle's _pre_ready skips topology
            # seeding for unknown images — live V$DATABASE detection takes over.
            ver_spec = dataclasses.replace(
                lts_ver_spec, major=tag, pdb_name="", cdb_name=""
            )

        return ver_spec, image_spec

    # Standard path: version alias or explicit key.
    resolved_version = version or DEFAULT_VERSION
    src = get_source(db_type, source)
    resolved_key = src.resolve_alias(resolved_version)
    ver_spec = VERSIONS.get(db_type, {}).get(resolved_key)
    if ver_spec is None:
        raise ValueError(
            f"Version {resolved_version!r} (resolved to {resolved_key!r}) "
            f"not found in VERSIONS for {db_type!r}"
        )
    image_spec = get_image_spec(db_type, resolved_key, source)
    return ver_spec, image_spec


def get_boot_cycle_settle(db_type: str) -> int:
    """Return the boot-cycle settle seconds for *db_type*.

    Returns BOOT_CYCLE_SETTLE_DEFAULT (90) if the engine does not override it.
    Used by tests/local/test_image_boot_cycle.py.
    """
    return BOOT_CYCLE_SETTLE.get(db_type, BOOT_CYCLE_SETTLE_DEFAULT)


def get_container_init_password_max_len(
    db_type: str,
    version: str = DEFAULT_VERSION,
    source: str = "",
) -> int:
    """Return max generated password length for container first-boot init."""
    return get_image_spec(
        db_type,
        version,
        source,
    ).credential_policy.init_password_max_len


def get_sql_user_password_max_len(
    db_type: str,
    version: str = DEFAULT_VERSION,
    source: str = "",
) -> int:
    """Return max generated password length for configured LFC users."""
    return get_image_spec(
        db_type,
        version,
        source,
    ).credential_policy.user_password_max_len


def get_credential_policy(
    db_type: str,
    version: str = DEFAULT_VERSION,
    source: str = "",
) -> CredentialPolicy:
    """Return credential policy for a container image."""
    return get_image_spec(db_type, version, source).credential_policy


def get_container_ready_timeout(
    db_type: str,
    version: str = DEFAULT_VERSION,
    source: str = "",
    deployment: str | Deployment = "",
    *,
    engine_default: int = 0,
    profile_default: int = 0,
) -> int:
    """Return readiness timeout seconds for a container image/deployment."""
    try:
        spec = get_image_spec(db_type, version, source)
    except (KeyError, ValueError):
        # Ad-hoc --ref tags (e.g. "19beta2") are not in engines.yaml; borrow
        # the LTS ready_timeout the same way resolve_container_image does.
        src = get_source(db_type, source)
        spec = src.image_spec(src.lts)
    dep = _deployment_key(deployment) if deployment else Deployment.LINUX_AMD64
    if dep in spec.ready_timeout:
        return spec.ready_timeout[dep]
    if engine_default:
        return engine_default
    if profile_default:
        return profile_default
    return READY_TIMEOUT_DEFAULT


def get_cloud_ready_timeout(
    db_type: str,
    cloud_slug: str,
    *,
    default: int = READY_TIMEOUT_DEFAULT,
) -> int:
    """Return the managed-cloud provisioning (ready/RUNNABLE) timeout in seconds.

    Resolved from the optional `ready_timeout` on the engine's
    aliases.managed[cloud_slug] cell in engines.yaml.  Falls back to *default*
    when the engine/cloud has no override, so providers tune timeouts via YAML
    (based on testing) rather than hardcoding them.
    """
    return MANAGED_READY_TIMEOUT.get(db_type, {}).get(cloud_slug, default)


def get_local_min_ram_gb(db_type: str) -> int:
    """Return the minimum container --memory cap (GiB) for *db_type* on local.

    Returns LOCAL_MIN_RAM_GB_DEFAULT (1) if the engine does not override it.
    Consumed by forgedb.core.sizing.resolve_sku for container deployments.
    """
    return LOCAL_MIN_RAM_GB.get(db_type, LOCAL_MIN_RAM_GB_DEFAULT)


def resolve_version(
    db_type: str,
    version: str = DEFAULT_VERSION,
    deployment: str | Deployment = "",
    source: str = "",
) -> VersionSpec:
    """Expand a version alias to an explicit key and return the VersionSpec.

    Parameters
    ----------
    db_type    : Engine name ("mysql", "oracle", …).
    version    : "lts", "latest", or an explicit version key ("8.0", "19c", …).
    deployment : One of the 10 deployment slugs (see module docstring).
                 For container deployments, auto-detected from host+target if "".
    source     : Container registry source ("dockerhub", "oci", "gvenzl", …).
                 Ignored for managed deployments.
                 Defaults to engine's default_source when "".
    """
    engine_versions = VERSIONS.get(db_type)
    if engine_versions is None:
        raise ValueError(f"Unknown db_type {db_type!r}. Supported: {sorted(VERSIONS)}")

    # ── resolve deployment slug ────────────────────────────────────────────────
    if deployment:
        effective_deployment = _deployment_key(deployment)
    else:
        # Auto-detect: pass arm64_native so lima-rosetta2-podman picks
        # linux_arm64 (multi-arch) vs linux_amd64_rosetta_lima (x86-only).
        an = arm64_native(db_type, version, source or DEFAULT_SOURCE.get(db_type, ""))
        effective_deployment = detect_deployment(arm64_native=an)

    # ── managed path ──────────────────────────────────────────────────────────
    if effective_deployment in MANAGED_DEPLOYMENTS:
        eng_managed = MANAGED_ALIASES.get(db_type, {})
        cell = eng_managed.get(effective_deployment)
        if cell is None:
            raise ValueError(
                f"{db_type!r} is not available on managed deployment "
                f"{effective_deployment!r}. "
                f"Available managed deployments: {sorted(eng_managed)}"
            )
        resolved = cell.get(version, version)
        spec = engine_versions.get(resolved)
        if spec is None:
            raise ValueError(
                f"Managed alias resolved version {resolved!r} for "
                f"({db_type!r}, {version!r}, {effective_deployment!r}) "
                f"not found in specs. Available: {sorted(engine_versions)}"
            )
        return spec

    # ── container path ────────────────────────────────────────────────────────
    effective_source = source or DEFAULT_SOURCE.get(db_type, "")
    if not effective_source:
        engine_srcs = SOURCES.get(db_type, [])
        effective_source = engine_srcs[0].name if engine_srcs else ""

    eng_container = CONTAINER_ALIASES.get(db_type, {})
    src_tiers = eng_container.get(effective_source)
    if src_tiers is None:
        valid_sources = sorted(eng_container)
        raise ValueError(
            f"{db_type!r}: no container aliases for source {effective_source!r}. "
            f"Available sources: {valid_sources}"
        )
    cell = src_tiers.get(effective_deployment)
    if cell is None:
        valid_deps = sorted(src_tiers)
        raise ValueError(
            f"{db_type!r} source {effective_source!r} is not available "
            f"on deployment {effective_deployment!r}. "
            f"Available deployments: {[d.value for d in valid_deps]}"
        )
    resolved = cell.get(version, version)
    spec = engine_versions.get(resolved)
    if spec is None:
        raise ValueError(
            f"Container alias resolved version {resolved!r} for "
            f"({db_type!r}, {version!r}, {effective_source!r}, {effective_deployment!r}) "
            f"not found in specs. Available: {sorted(engine_versions)}"
        )
    return spec

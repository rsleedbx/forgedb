"""
Resource naming convention.

Convention (default):
    pfx    = {user_prefix}-{scenario}   or   {user_prefix}
    server = {arm}-{service}-{loc}-{epoch}
    db     = {sql}_{service_sql}_db_{epoch}
    pe_sub = {arm}-{service}-pe-subnet-{epoch}
    pe     = {arm}-{service}-pe-{epoch}

Where:
    arm  = pfx with dots/underscores → hyphens, lowercased
    sql  = pfx with dots/hyphens → underscores, lowercased
    service_sql = service with hyphens replaced by underscores
    loc  = location with hyphens removed (us-east-1 -> useast1)

SharedNames vs DbNames:
    SharedNames — built from the SHARED prefix (app.shared_group_prefix, default "forgedb").
                  These resources outlive any individual database and may be shared across
                  all forgedb users in the same account/subscription.  See state.resolve_shared_prefix().
    DbNames     — built from the USER prefix (user_prefix + scenario).
                  These resources are per-database-instance.

Swap convention by assigning a new NamingConvention to CONVENTION.
"""
from __future__ import annotations

import warnings
from dataclasses import dataclass
from typing import Protocol

_MAX_SERVER = 63   # AWS/Azure DNS label max


@dataclass(frozen=True)
class SharedNames:
    """Names for shared infrastructure resources (one set per account/subscription).

    All fields are derived from a single shared prefix so that swapping
    app.shared_group_prefix atomically changes every shared resource name.
    """
    pfx: str          # raw shared prefix, e.g. "forgedb" or "robert-lee-test"
    arm: str          # ARM-safe: dots/underscores → hyphens, lowercased

    # ── Azure ────────────────────────────────────────────────────────────────
    vnet: str         # Virtual Network:           {arm}-vnet
    vm_subnet: str    # VM hosting subnet:         {arm}-vm-subnet
    mi_subnet: str    # Managed Instance subnet:   {arm}-mi-subnet

    # ── AWS (VPC-scoped; append vpc suffix at call site) ─────────────────────
    # Full names: f"{aws_subnet_grp}-{vpc_id}"
    #             f"{aws_lfc_sg}-vpc-{vpc_id.split('-')[-1][:8]}"
    #             f"{aws_user_sg}-vpc-{vpc_id.split('-')[-1][:8]}"
    aws_subnet_grp: str   # DB subnet group prefix:   {arm}
    aws_lfc_sg: str       # LFC security group prefix: {arm}-lfc
    aws_user_sg: str      # user security group prefix:{arm}-user
    aws_param_grp: str    # RDS parameter/option group prefix: {arm}

    # ── GCP ──────────────────────────────────────────────────────────────────
    gcp_fw_developer: str  # authorized network rule name:   {arm}-developer-slash24
    gcp_fw_extra: str      # extra CIDRs rule prefix:        {arm}-additional-cidr
                           # full: f"{gcp_fw_extra}-{i}"


@dataclass(frozen=True)
class DbNames:
    pfx: str
    arm: str
    server: str
    db: str
    pe_sub: str
    pe_name: str
    dns_link: str
    sql_dns: str = ""


class NamingConvention(Protocol):
    def pfx(self, user_prefix: str, scenario: str) -> str: ...
    def shared_names(self, shared_pfx: str) -> SharedNames: ...
    def db_names(self, pfx: str, service: str, location: str, epoch: int,
                 dns_suffix: str = "") -> DbNames: ...


@dataclass(frozen=True)
class DefaultNaming:
    def pfx(self, user_prefix: str, scenario: str) -> str:
        safe = user_prefix.replace(".", "-")
        result = f"{safe}-{scenario}" if scenario else safe
        return result.lower()

    def shared_names(self, shared_pfx: str) -> SharedNames:
        arm = shared_pfx.replace(".", "-").replace("_", "-").lower()
        return SharedNames(
            pfx=shared_pfx,
            arm=arm,
            # Azure
            vnet=f"{arm}-vnet",
            vm_subnet=f"{arm}-vm-subnet",
            mi_subnet=f"{arm}-mi-subnet",
            # AWS
            aws_subnet_grp=arm,
            aws_lfc_sg=f"{arm}-lfc",
            aws_user_sg=f"{arm}-user",
            aws_param_grp=arm,
            # GCP
            gcp_fw_developer=f"{arm}-developer-slash24",
            gcp_fw_extra=f"{arm}-additional-cidr",
        )

    def db_names(self, pfx: str, service: str, location: str, epoch: int,
                 dns_suffix: str = "") -> DbNames:
        arm = pfx.replace(".", "-").replace("_", "-").lower()
        sql = pfx.replace(".", "_").replace("-", "_").lower()
        service_sql = service.replace("-", "_")
        loc = location.replace("-", "")
        server = f"{arm}-{service}-{loc}-{epoch}"
        if len(server) > _MAX_SERVER:
            truncated = server[:_MAX_SERVER]
            warnings.warn(
                f"Generated server name {server!r} ({len(server)} chars) exceeds "
                f"{_MAX_SERVER}-char limit; truncating to {truncated!r}. "
                "Shorten user_prefix or scenario to avoid this.",
                stacklevel=3,
            )
            server = truncated
        return DbNames(
            pfx=pfx, arm=arm,
            server=server,
            db=f"{sql}_{service_sql}_db_{epoch}",
            pe_sub=f"{arm}-{service}-pe-subnet-{epoch}",
            pe_name=f"{arm}-{service}-pe-{epoch}",
            dns_link=f"{arm}-{service}-dns-link-{epoch}",
            sql_dns=f"{server}.{dns_suffix}" if dns_suffix else "",
        )


CONVENTION: NamingConvention = DefaultNaming()

#: The three routing users created by every engine's LFC configure step.
LFC_USERS: tuple[str, ...] = ("lfc_user", "lfc_user_public", "lfc_user_png")

#: Default database / schema / catalog name used by Podman and VM modules.
LFC_TEST_DB = "lfc_test_db"

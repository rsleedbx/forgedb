"""
Cloud provisioning context: capture CLI identifiers at setup() and resolve them
again at teardown() (blob -> state -> CLI -> cfg).

Setup captures via {azure,aws,gcp}_cloud_ctx(cfg) -> dict embedded in conn_blob.
Teardown reconstructs via {azure,aws,gcp}_ctx(blob, cfg, state=None) -> dataclass.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AzureCtx:
    subscription_id: str
    resource_group:  str
    location:        str


@dataclass(frozen=True)
class AwsCtx:
    region:  str
    profile: str
    vpc_id:  str


@dataclass(frozen=True)
class GcpCtx:
    project: str
    region:  str


def blob_cloud_ctx(blob: dict | str | None) -> dict:
    if not isinstance(blob, dict):
        return {}
    return dict(blob.get("cloud") or {})


def azure_ctx(blob: dict | str | None, cfg: Any) -> AzureCtx:
    c = blob_cloud_ctx(blob)
    az = cfg.azure
    return AzureCtx(
        subscription_id=c.get("subscription_id") or getattr(az, "subscription_id", ""),
        resource_group=c.get("resource_group") or getattr(az, "resource_group", ""),
        location=c.get("location") or getattr(az, "location", ""),
    )


def aws_ctx(blob: dict | str | None, cfg: Any, state: Any = None) -> AwsCtx:
    from forgedb.clouds.aws.resolve import resolve_aws_cfg  # lazy: avoids cycles
    c = blob_cloud_ctx(blob)
    region = c.get("region") or ""
    vpc_id = c.get("vpc_id") or ""
    profile = c.get("profile") or ""
    if not region or not vpc_id:
        _r, _v, _p = resolve_aws_cfg(cfg, state)
        region = region or _r
        vpc_id = vpc_id or _v
        profile = profile or _p
    return AwsCtx(region=region, vpc_id=vpc_id, profile=profile)


def gcp_ctx(blob: dict | str | None, cfg: Any, state: Any = None) -> GcpCtx:
    from forgedb.clouds.gcp.resolve import resolve_gcp_cfg  # lazy: avoids cycles
    c = blob_cloud_ctx(blob)
    project = c.get("project") or ""
    region = c.get("region") or ""
    if not project or not region:
        _p, _r = resolve_gcp_cfg(cfg, state)
        project = project or _p
        region = region or _r
    return GcpCtx(project=project, region=region)


def azure_cloud_ctx(cfg: Any) -> dict:
    azure = cfg.azure
    return {k: v for k, v in {
        "subscription_id": getattr(azure, "subscription_id", ""),
        "resource_group":  getattr(azure, "resource_group",  ""),
        "tenant_id":       getattr(azure, "tenant_id",       ""),
    }.items() if v}


def aws_cloud_ctx(cfg_or_resolved: Any) -> dict:
    """Accepts a cloudkit Settings or the resolved SimpleNamespace from require_aws_cfg."""
    aws = getattr(cfg_or_resolved, "aws", cfg_or_resolved)
    return {k: v for k, v in {
        "profile": getattr(aws, "profile", ""),
        "region":  getattr(aws, "region",  ""),
        "vpc_id":  getattr(aws, "vpc_id",  ""),
    }.items() if v}


def gcp_cloud_ctx(cfg: Any) -> dict:
    gcp = cfg.gcp
    return {k: v for k, v in {
        "project": getattr(gcp, "project", ""),
        "region":  getattr(gcp, "region",  ""),
    }.items() if v}

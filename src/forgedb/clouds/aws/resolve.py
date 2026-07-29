"""
Resolve AWS region / vpc_id / profile from state, cfg, or AWS CLI defaults.

resolve_aws_cfg(cfg, state=None) -> (region, vpc_id, profile)
require_aws_cfg(cfg, state=None) -> SimpleNamespace (region, vpc_id, profile)

Discovered values are written back to state (when provided) so subsequent runs
(re-run, teardown) skip the CLI subprocess.
"""
from __future__ import annotations

import os
import subprocess
import types
from typing import Protocol


class _HasGetPut(Protocol):
    def get(self, key: str) -> str: ...
    def put(self, key: str, value: str) -> None: ...


def _aws_cli(key: str) -> str:
    try:
        out = subprocess.run(
            ["aws", "configure", "get", key],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() if out.returncode == 0 else ""
    except Exception:
        return ""


def _default_vpc(region: str, profile: str) -> str:
    try:
        import boto3
        sess_kwargs: dict = {}
        if profile and profile != "default":
            sess_kwargs["profile_name"] = profile
        session = boto3.Session(**sess_kwargs)
        ec2 = session.client("ec2", region_name=region)
        vpcs = ec2.describe_vpcs(
            Filters=[{"Name": "isDefault", "Values": ["true"]}]
        )["Vpcs"]
        return vpcs[0]["VpcId"] if vpcs else ""
    except Exception:
        return ""


def _state_get(state: _HasGetPut | None, key: str) -> str:
    """Read a key from state; return '' if state is absent or key is unset."""
    return (state.get(key) if state is not None else None) or ""


def _first(*vals: str) -> str:
    """Return the first non-empty value from vals."""
    return next((v for v in vals if v), "")


def _state_put_new(state: _HasGetPut | None, key: str, value: str, saved: str) -> None:
    """Write value to state only when it was newly discovered (not already saved)."""
    if state is not None and value and not saved:
        state.put(key, value)


def resolve_aws_cfg(cfg: object, state: _HasGetPut | None = None) -> tuple[str, str, str]:
    """Resolve (region, vpc_id, profile). Writes discovered values back to state."""
    saved_region  = _state_get(state, "infra/aws_region")
    saved_vpc_id  = _state_get(state, "infra/aws_vpc_id")
    saved_profile = _state_get(state, "infra/aws_profile")

    cfg_aws = getattr(cfg, "aws", None)
    cfg_region  = getattr(cfg_aws, "region",  None) or ""
    cfg_vpc_id  = getattr(cfg_aws, "vpc_id",  None) or ""
    cfg_profile = getattr(cfg_aws, "profile", None) or ""

    profile = _first(saved_profile, cfg_profile, os.environ.get("AWS_PROFILE", ""), "default")
    region  = _first(saved_region, cfg_region, _aws_cli("region"), _aws_cli("aws_default_region"))

    if not region:
        raise SystemExit(
            "AWS region could not be determined.\n"
            "Set it in ~/.cloudkit/<profile>.json:\n"
            '  "aws": {"region": "us-east-1", ...}\n'
            "Or configure the AWS CLI: aws configure set region us-east-1"
        )

    vpc_id = _first(saved_vpc_id, cfg_vpc_id) or _resolve_vpc(region, profile)

    _state_put_new(state, "infra/aws_region",  region,  saved_region)
    _state_put_new(state, "infra/aws_vpc_id",  vpc_id,  saved_vpc_id)
    _state_put_new(state, "infra/aws_profile", profile, saved_profile)

    return region, vpc_id, profile


def _resolve_vpc(region: str, profile: str) -> str:
    """Discover the default VPC, printing status. Raises if none found."""
    print(f"==> aws.vpc_id not set - discovering default VPC in {region} ...")
    vpc_id = _default_vpc(region, profile)
    if vpc_id:
        print(f"==> Using default VPC: {vpc_id}")
        return vpc_id
    raise SystemExit(
        f"No default VPC found in {region} and aws.vpc_id is not set.\n"
        "Add it to your cloudkit profile (~/.cloudkit/<profile>.json):\n"
        f'  "aws": {{"region": "{region}", "vpc_id": "vpc-..."}}\n'
        "Or use the AWS console to identify your VPC."
    )


def require_aws_cfg(cfg: object, state: _HasGetPut | None = None):
    """Return SimpleNamespace(region, vpc_id, profile)."""
    region, vpc_id, profile = resolve_aws_cfg(cfg, state)
    return types.SimpleNamespace(region=region, vpc_id=vpc_id, profile=profile)

"""
forgedb.cloudkit.settings - Pydantic-validated config loaded from ~/.cloudkit/<profile>.json.

Sample ~/.cloudkit/forgedb.json:
    {
      "azure":      {"subscription_id": "...", "resource_group": "...", "location": "eastus"},
      "aws":        {"profile": "default", "region": "us-east-1"},
      "gcp":        {"project": "my-proj", "region": "us-central1", "zone": "us-central1-a"},
      "databricks": {"profile": "DEFAULT", "secret_scope": "forgedb"},
      "app":        {"user_prefix": "", "scenario": "lfc", "config_secret_scope": "forgedb"}
    }

Shared-resource prefix (app.shared_group_prefix):
  Controls the prefix used for cloud resources that are shared across ALL database
  instances — VNets, subnets, security groups, DB subnet groups, parameter groups,
  firewall rules.  Two modes:

    "forgedb" (default)
        All forgedb users in the same subscription / account / project share one
        set of these resources.  Avoids hitting per-subscription / per-account
        limits (Azure: 1,000 VNets; AWS: 50 parameter groups; see
        docs/cloud-resource-limits.md).

    "<personal prefix>"  e.g. "robert-lee-test"
        Each tester gets their own isolated shared-resource set.  Use this when
        you need to test infra changes without affecting other users.
        Set in your cloudkit profile:
            "app": {"shared_group_prefix": "robert-lee-test"}

Scope fields:
  app.config_secret_scope  - subdirectory under ~/.forgedb2/secrets/ for local conn_blobs (default: "forgedb")
  databricks.secret_scope  - Databricks secret scope for push operations           (default: "forgedb")
  app.secret_scope         - legacy Databricks scope override; prefer databricks.secret_scope
"""
from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field
from pydantic_settings import (
    BaseSettings,
    JsonConfigSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

_CLOUDKIT_DIR = Path.home() / ".cloudkit"


class AzureSettings(BaseModel):
    subscription_id: str = ""
    resource_group: str = ""
    location: str = ""
    tenant_id: str = ""
    # prefer_preview is accepted for backward compatibility but not currently used;
    # API version selection is cache-based (see clouds/azure/arm.py).
    prefer_preview: bool = False


class DatabricksSettings(BaseModel):
    profile: str = "DEFAULT"
    secret_scope: str = ""
    api: dict = Field(default_factory=dict)


class GcpSettings(BaseModel):
    project: str = ""
    region: str = ""
    # zone is required for GCE VM provisioning (Compute Engine is zonal). Empty
    # falls back to `gcloud config compute/zone` or region + "-a" (see
    # clouds/gcp_vm/resolve.py). Not used by Cloud SQL (regional).
    zone: str = ""
    # network is accepted for backward compatibility but not used — all Cloud SQL
    # instances are provisioned with public IP only; no VPC/private-IP path exists.
    network: str = "default"


class AwsSettings(BaseModel):
    profile: str = ""
    region: str = ""
    vpc_id: str = ""
    subnet_ids: list[str] = Field(default_factory=list)


class OciSettings(BaseModel):
    tenancy: str = ""
    region: str = ""
    compartment_id: str = ""


class AppSettings(BaseModel):
    """Project-specific settings (the 'app' block in cloudkit profiles).

    shared_group_prefix: prefix for shared cloud infrastructure (VNets, SGs,
        subnet groups, parameter groups, firewall rules).  Default "forgedb"
        shares resources across all forgedb users in the same account.
        Override with a personal prefix (e.g. "alice-test") for isolated testing.
        See module docstring and docs/cloud-resource-limits.md for limit details.

    config_secret_scope: subdirectory name under ~/.forgedb2/secrets/ where
        conn_blobs are stored locally.  Defaults to "forgedb".
    secret_scope: Databricks scope override (legacy); prefer databricks.secret_scope.
    """
    user_prefix: str = ""
    name_source: str = "auto"
    scenario: str = ""
    instance_key: str = ""
    shared_group_prefix: str = "forgedb"
    config_secret_scope: str = "forgedb"
    secret_scope: str = ""
    ttl_days: int = 1        # default 24h TTL for cloud resources; 0 = no expiry
    mysql_pe_subnet_cidr: str = "10.10.2.0/24"
    pg_pe_subnet_cidr: str = "10.10.3.0/24"
    sql_pe_subnet_cidr: str = "10.10.4.0/24"
    mi_subnet_cidr: str = "10.10.5.0/24"
    vm_subnet_cidr: str = "10.10.6.0/24"
    nsg_name: str = ""
    vm_subnet_name: str = ""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    azure: AzureSettings = Field(default_factory=AzureSettings)
    databricks: DatabricksSettings = Field(default_factory=DatabricksSettings)
    gcp: GcpSettings = Field(default_factory=GcpSettings)
    aws: AwsSettings = Field(default_factory=AwsSettings)
    oci: OciSettings = Field(default_factory=OciSettings)
    app: AppSettings = Field(default_factory=AppSettings)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        name = os.getenv("CLOUDKIT_PROFILE", "default")
        path = _CLOUDKIT_DIR / f"{name}.json"
        if not path.exists():
            if name != "default":
                raise FileNotFoundError(
                    f"cloudkit profile '{name}' not found: {path}\n"
                    f"Create it or set CLOUDKIT_PROFILE to a profile in {_CLOUDKIT_DIR}/"
                )
            print(f"    [cloudkit] no profile at {path} - using CLI defaults for all fields")
            return ()
        print(f"    [cloudkit] loaded profile '{name}' from {path}")
        return (JsonConfigSettingsSource(settings_cls, json_file=path),)


def load_settings(name: str | None = None) -> Settings:
    """Load ~/.cloudkit/<name>.json into a validated Settings."""
    if name:
        os.environ["CLOUDKIT_PROFILE"] = name
    return Settings()

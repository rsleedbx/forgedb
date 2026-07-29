"""
forgedb.cloudkit - thin REST clients + generic HTTP primitives for Azure, Databricks, GCP, AWS.

Lazy imports for auth and settings keep podman-only workflows free of cloud-SDK imports.
"""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from forgedb.core.paths import SECRETS_DIR

from .identity import discover_user_prefix, normalize_prefix

if TYPE_CHECKING:
    # Static-analysis-only imports so type checkers see the real symbol types.
    # At runtime these names are served lazily by ``__getattr__`` below (PEP 562),
    # which keeps podman-only workflows free of cloud-SDK imports.
    from .auth import (
        AzureAuth,
        AzureManagedIdentityAuth,
        DatabricksAuth,
        GCPAuth,
        arm_client,
        aws_session,
        dbx_client,
        dbx_token_notebook,
        gcp_client,
        graph_client,
    )
    from .settings import (
        AppSettings,
        AwsSettings,
        AzureSettings,
        DatabricksSettings,
        GcpSettings,
        load_settings,
        OciSettings,
        Settings,
    )

from .http import (
    ARM_DONE,
    ARM_PAGES,
    AWS_MARKER,
    AWS_PAGES,
    DBX_PAGES,
    GCP_PAGES,
    GRAPH_PAGES,
    OCI_PAGES,
    PaginationProfile,
    ResourcePlan,
    cidr_is_covered,
    collapse_cidrs,
    collapse_cidrs_to_limit,
    delete_resource,
    done_when,
    ensure,
    get_or_none,
    list_all,
    log_create,
    my_public_ip,
    parse_extra_cidrs,
    patch_resource,
    poll_until,
    raise_for_body,
)

# Back-compat re-export; new code should import SECRETS_DIR from forgedb.core.paths.
SECRETS_STORE: Path = SECRETS_DIR

__all__ = [
    "SECRETS_STORE",
    "discover_user_prefix", "normalize_prefix",
    # auth (lazy)
    "AzureAuth", "AzureManagedIdentityAuth", "DatabricksAuth", "GCPAuth",
    "arm_client", "graph_client", "dbx_client", "gcp_client", "aws_session",
    "dbx_token_notebook",
    # settings (lazy)
    "Settings", "AzureSettings", "DatabricksSettings", "GcpSettings",
    "AwsSettings", "OciSettings", "AppSettings", "load_settings",
    # http primitives
    "PaginationProfile",
    "ARM_PAGES", "GRAPH_PAGES", "DBX_PAGES", "GCP_PAGES", "OCI_PAGES",
    "AWS_PAGES", "AWS_MARKER",
    "get_or_none", "list_all", "ensure", "patch_resource", "delete_resource",
    "ResourcePlan", "poll_until", "done_when", "ARM_DONE", "my_public_ip", "log_create",
    "raise_for_body", "parse_extra_cidrs", "collapse_cidrs", "collapse_cidrs_to_limit", "cidr_is_covered",
]

_AUTH_NAMES = frozenset({
    "AzureAuth", "AzureManagedIdentityAuth", "DatabricksAuth", "GCPAuth",
    "arm_client", "graph_client", "dbx_client", "gcp_client", "aws_session",
    "dbx_token_notebook",
})

_SETTINGS_NAMES = frozenset({
    "AppSettings", "AwsSettings", "AzureSettings", "DatabricksSettings",
    "GcpSettings", "OciSettings", "Settings", "load_settings",
})


def __getattr__(name: str) -> object:
    if name in _AUTH_NAMES:
        from . import auth as _auth
        return getattr(_auth, name)
    if name in _SETTINGS_NAMES:
        from . import settings as _settings
        return getattr(_settings, name)
    raise AttributeError(f"module 'forgedb.cloudkit' has no attribute {name!r}")

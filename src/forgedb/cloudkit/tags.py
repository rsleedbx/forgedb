"""
forgedb resource tagging — follows the mist project convention.

Standard tag schema (AWS / Azure, PascalCase):
  Owner        <email>
  Creator      <email>   (same as Owner)
  Environment  dev
  Project      forgedb
  Service      forgedb
  ManagedBy    forgedb
  DateCreated  YYYY-MM-DD   (UTC)
  RemoveAfter  YYYY-MM-DD   (UTC, default: today + 1 day)
  Name         <resource-identifier>

GCP uses lowercase label keys with email transformation:
  @  → -at-
  .  → -

Default TTL is 1 day (24 h). Pass ttl_days=0 or ttl_days=None to skip expiry.
"""
from __future__ import annotations

import re
from datetime import date, timedelta
from typing import Any


# ── Constants ─────────────────────────────────────────────────────────────────

DEFAULT_TTL_DAYS: int = 1          # 24-hour default TTL for cloud resources

# Shared tag values (cloud-neutral)
MANAGED_BY:          str = "forgedb"
PROJECT:             str = "forgedb"
SERVICE:             str = "forgedb"
DEFAULT_ENVIRONMENT: str = "dev"

# AWS / Azure tag keys  (PascalCase per mist convention)
KEY_OWNER:        str = "Owner"
KEY_CREATOR:      str = "Creator"
KEY_ENVIRONMENT:  str = "Environment"
KEY_PROJECT:      str = "Project"
KEY_SERVICE:      str = "Service"
KEY_MANAGED_BY:   str = "ManagedBy"
KEY_DATE_CREATED: str = "DateCreated"
KEY_REMOVE_AFTER: str = "RemoveAfter"
KEY_NAME:         str = "Name"

# GCP label keys  (lowercase per mist convention)
GCP_KEY_OWNER:        str = "owner"
GCP_KEY_CREATOR:      str = "creator"
GCP_KEY_ENVIRONMENT:  str = "environment"
GCP_KEY_PROJECT:      str = "project"
GCP_KEY_SERVICE:      str = "service"
GCP_KEY_MANAGED_BY:   str = "managed_by"
GCP_KEY_DATE_CREATED: str = "datecreated"
GCP_KEY_REMOVE_AFTER: str = "removeafter"
GCP_KEY_DATABASE:     str = "database"
GCP_LABEL_MAX_LEN:    int = 63     # GCP label value length limit


# ── Owner detection ───────────────────────────────────────────────────────────

def _owner_azure() -> str:
    try:
        from forgedb.cloudkit.whoami import whoami_azure
        return whoami_azure().identity
    except Exception:
        pass
    from forgedb.cloudkit.identity import _cli
    return _cli("az", "account", "show", "--query", "user.name", "-o", "tsv")


def _owner_aws() -> str:
    try:
        from forgedb.cloudkit.whoami import whoami_aws
        arn = whoami_aws().identity          # arn:aws:iam::123:user/alice
        return arn.split("/")[-1]            # alice (or role name)
    except Exception:
        return ""


def _owner_gcp() -> str:
    try:
        from forgedb.cloudkit.whoami import whoami_gcp
        return whoami_gcp().identity
    except Exception:
        return ""


# ── GCP label-safe transformer ────────────────────────────────────────────────

def _gcp_label_value(v: str) -> str:
    """Convert an email to a GCP-safe label value (lowercase, @→-at-, .→-)."""
    v = v.lower().replace("@", "-at-").replace(".", "-")
    v = re.sub(r"[^a-z0-9_\-]", "-", v)
    v = re.sub(r"-{2,}", "-", v).strip("-")
    return v[:GCP_LABEL_MAX_LEN]


# ── Tag builders ──────────────────────────────────────────────────────────────

def _dates(ttl_days: int | None) -> tuple[str, str]:
    """Return (date_created, remove_after) as YYYY-MM-DD strings."""
    today = date.today()
    created = today.isoformat()
    if ttl_days and ttl_days > 0:
        remove = (today + timedelta(days=ttl_days)).isoformat()
    else:
        remove = ""
    return created, remove


def build_azure_tags(
    cfg: Any = None,
    name: str = "",
    ttl_days: int | None = DEFAULT_TTL_DAYS,
) -> dict[str, str]:
    """Return ARM resource tags dict following the mist PascalCase convention."""
    owner = _owner_azure()
    created, remove = _dates(ttl_days)
    tags: dict[str, str] = {
        KEY_OWNER:        owner,
        KEY_CREATOR:      owner,
        KEY_ENVIRONMENT:  DEFAULT_ENVIRONMENT,
        KEY_PROJECT:      PROJECT,
        KEY_SERVICE:      SERVICE,
        KEY_MANAGED_BY:   MANAGED_BY,
        KEY_DATE_CREATED: created,
    }
    if remove:
        tags[KEY_REMOVE_AFTER] = remove
    if name:
        tags[KEY_NAME] = name
    return {k: v for k, v in tags.items() if v}


def build_aws_tags(
    cfg: Any = None,
    name: str = "",
    ttl_days: int | None = DEFAULT_TTL_DAYS,
) -> list[dict[str, str]]:
    """Return boto3-style Tags list following the mist PascalCase convention."""
    owner = _owner_aws()
    created, remove = _dates(ttl_days)
    pairs: dict[str, str] = {
        KEY_OWNER:        owner,
        KEY_CREATOR:      owner,
        KEY_ENVIRONMENT:  DEFAULT_ENVIRONMENT,
        KEY_PROJECT:      PROJECT,
        KEY_SERVICE:      SERVICE,
        KEY_MANAGED_BY:   MANAGED_BY,
        KEY_DATE_CREATED: created,
    }
    if remove:
        pairs[KEY_REMOVE_AFTER] = remove
    if name:
        pairs[KEY_NAME] = name
    return [{"Key": k, "Value": v} for k, v in pairs.items() if v]


def build_gcp_labels(
    cfg: Any = None,
    engine: str = "",
    ttl_days: int | None = DEFAULT_TTL_DAYS,
) -> dict[str, str]:
    """Return GCP user_labels dict following the mist lowercase convention."""
    owner_raw = _owner_gcp()
    owner = _gcp_label_value(owner_raw)
    created, remove = _dates(ttl_days)
    labels: dict[str, str] = {
        GCP_KEY_OWNER:        owner,
        GCP_KEY_CREATOR:      owner,
        GCP_KEY_ENVIRONMENT:  DEFAULT_ENVIRONMENT,
        GCP_KEY_PROJECT:      PROJECT,
        GCP_KEY_SERVICE:      SERVICE,
        GCP_KEY_MANAGED_BY:   MANAGED_BY,
        GCP_KEY_DATE_CREATED: created,
    }
    if remove:
        labels[GCP_KEY_REMOVE_AFTER] = remove
    if engine:
        labels[GCP_KEY_DATABASE] = engine.lower()
    return {k: v for k, v in labels.items() if v}


def remove_after_date(ttl_days: int | None = DEFAULT_TTL_DAYS) -> str:
    """Return the RemoveAfter date string for storing in the conn blob."""
    _, remove = _dates(ttl_days)
    return remove

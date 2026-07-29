"""
forgedb.cloudkit.identity - User prefix discovery and normalization.

normalize_prefix(raw, max_len=12)
    Lowercase, strip @domain, replace dots/underscores/spaces with hyphens,
    drop non-alphanumeric characters, then shorten by removing vowels and
    finally truncating.  Yields a stable resource-name-safe prefix.

discover_user_prefix(cfg, cloud_hint="")
    Resolution order:
      1. cfg.app.user_prefix (explicit override)
      2. cfg.app.name_source: local|azure|aws|gcp|databricks|auto
      3. cloud_hint when name_source=auto
      4. fall back to local OS username

No cloud-SDK imports; subprocess-only.  Safe to import from anywhere.
"""
from __future__ import annotations

import getpass
import re
import subprocess

_MAX_LEN = 12
_VOWELS = frozenset("aeiou")


def _cli(*args: str) -> str:
    try:
        r = subprocess.run(list(args), capture_output=True, text=True, timeout=8)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _from_email(s: str) -> str:
    return s.split("@")[0] if "@" in s else s


def _clean(s: str) -> str:
    s = s.lower().replace(".", "-").replace("_", "-").replace(" ", "-")
    s = re.sub(r"[^a-z0-9-]", "", s)
    return re.sub(r"-+", "-", s).strip("-")


def _from_azure(cfg: object) -> str:
    az = getattr(cfg, "azure", None)
    sub = getattr(az, "subscription_id", "") or ""
    tenant = getattr(az, "tenant_id", "") or ""
    sub_flags = ["--subscription", sub] if sub else []
    tenant_flags = ["--tenant", tenant] if tenant else []
    return (
        _cli("az", "ad", "signed-in-user", "show",
             "--query", "userPrincipalName", "-o", "tsv",
             *sub_flags, *tenant_flags)
        or _cli("az", "account", "show",
                "--query", "user.name", "-o", "tsv",
                *sub_flags)
    )


def _from_aws(cfg: object) -> str:
    aws = getattr(cfg, "aws", None)
    profile = getattr(aws, "profile", "") or ""
    region = getattr(aws, "region", "") or ""
    profile_flags = ["--profile", profile] if profile else []
    region_flags = ["--region", region] if region else []
    arn = _cli("aws", "sts", "get-caller-identity",
               "--query", "Arn", "--output", "text",
               *profile_flags, *region_flags)
    return _from_email(arn.split("/")[-1]) if arn else ""


def _from_gcp(cfg: object) -> str:
    gcp = getattr(cfg, "gcp", None)
    project = getattr(gcp, "project", "") or ""
    project_flags = ["--project", project] if project else []
    return _cli("gcloud", "config", "get-value", "account", *project_flags)


def _databricks_me(cfg: object) -> str:
    profile = getattr(getattr(cfg, "databricks", None), "profile", "") or "DEFAULT"
    out = _cli("databricks", "api", "get", "/api/2.0/preview/scim/v2/Me",
               "--profile", profile)
    if not out:
        return ""
    try:
        import json
        me = json.loads(out)
        return me.get("displayName") or me.get("userName") or ""
    except Exception:
        return ""


def _remove_last_vowel(s: str) -> str:
    for i in range(len(s) - 1, -1, -1):
        if s[i] in _VOWELS:
            return s[:i] + s[i + 1:]
    return s


def _shorten(first: str, last: str, max_len: int) -> str:
    sep = "-" if last else ""

    def joined() -> str:
        return first + sep + last

    while len(joined()) > max_len and any(c in _VOWELS for c in first):
        first = _remove_last_vowel(first)
    while len(joined()) > max_len and last and any(c in _VOWELS for c in last):
        last = _remove_last_vowel(last)
    while len(joined()) > max_len and len(first) > 1:
        first = first[:-1]
    while len(joined()) > max_len and last and len(last) > 1:
        last = last[:-1]
    return joined()[:max_len]


def normalize_prefix(raw: str, max_len: int = _MAX_LEN) -> str:
    """Lowercase, strip @domain, sanitise, and shorten to <= max_len characters."""
    s = _clean(_from_email(raw))
    if not s:
        s = "user"
    if len(s) <= max_len:
        return s
    parts = s.split("-", 1)
    if len(parts) == 1:
        return _shorten(parts[0], "", max_len)
    return _shorten(parts[0], parts[1], max_len)


def discover_user_prefix(cfg: object, cloud_hint: str = "") -> str:
    """Discover the active user prefix for cfg, honouring cfg.app.user_prefix / name_source."""
    if cfg.app.user_prefix:
        return normalize_prefix(cfg.app.user_prefix)

    source = getattr(cfg.app, "name_source", "auto")
    if source == "auto" and cloud_hint:
        source = cloud_hint

    if source == "local":
        return normalize_prefix(getpass.getuser())

    if source == "azure":
        raw = _from_azure(cfg)
        if not raw:
            raise RuntimeError(
                "name_source='azure' but 'az' returned no identity. Run: az login"
            )
        return normalize_prefix(raw)

    if source == "aws":
        raw = _from_aws(cfg)
        if not raw:
            raise RuntimeError(
                "name_source='aws' but 'aws sts get-caller-identity' failed. "
                "Run: aws sso login (or configure credentials)"
            )
        return normalize_prefix(raw)

    if source == "gcp":
        raw = _from_gcp(cfg)
        if not raw:
            raise RuntimeError(
                "name_source='gcp' but 'gcloud config get-value account' returned nothing. "
                "Run: gcloud auth login"
            )
        return normalize_prefix(raw)

    if source == "databricks":
        raw = _databricks_me(cfg)
        if not raw:
            raise RuntimeError(
                "name_source='databricks' but Databricks SCIM /Me failed. "
                "Run: databricks auth login --profile <profile>"
            )
        return normalize_prefix(raw)

    return normalize_prefix(getpass.getuser())

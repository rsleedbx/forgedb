"""
forgedb reap — finds expired cloud resources and optionally tears them down.

Two strategies:
  --local (default)  Scan local conn blobs for remove_after < today.
                     Quick; works offline; only covers resources provisioned
                     on this machine.
  --cloud azure|aws|gcp
                     Query cloud APIs for resources tagged ManagedBy=forgedb
                     with RemoveAfter < today.  Catches orphaned resources
                     from other machines (lost local state).

Teardown behaviour
------------------
  Local resources     one confirmation prompt covers all (or --yes to skip).
  Cloud-sourced       individual prompt per resource, regardless of --yes,
                      because the user may not recognise a name with no
                      local context.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from datetime import date
from typing import Any

from forgedb.cloudkit.tags import (
    GCP_KEY_DATABASE,
    GCP_KEY_MANAGED_BY,
    GCP_KEY_REMOVE_AFTER,
    KEY_MANAGED_BY,
    KEY_REMOVE_AFTER,
    MANAGED_BY,
)

def _gcloud_project() -> str:
    """Return the active project from gcloud ADC, or empty string on failure."""
    try:
        result = subprocess.run(
            ["gcloud", "config", "get-value", "project"],
            capture_output=True, text=True, timeout=10,
        )
        return result.stdout.strip() if result.returncode == 0 else ""
    except Exception:
        return ""


# AWS default fallback region when none is configured
_AWS_DEFAULT_REGION = "us-east-1"

# Resource Graph API version (Azure)
_RESOURCE_GRAPH_API_VERSION = "2021-03-01"


# ── Result types ──────────────────────────────────────────────────────────────

@dataclass
class ExpiredResource:
    source: str          # "local" | "azure" | "aws" | "gcp"
    server_name: str
    cloud: str
    engine: str
    location: str
    remove_after: str    # YYYY-MM-DD
    blob: dict | None = None   # full conn blob; only set when source == "local"


# ── Local scan ────────────────────────────────────────────────────────────────

def scan_local(cfg: Any) -> list[ExpiredResource]:
    """Return local blobs whose remove_after date has passed.

    Covers both database secrets and VM secrets (db_type='vmp') — they share
    the same ``~/.forgedb2/secrets/<scope>/`` directory.
    """
    from forgedb.core import local_secrets as lsec
    from forgedb.core.state import resolve_local_scope

    scope = resolve_local_scope(cfg)
    today = date.today().isoformat()
    expired: list[ExpiredResource] = []

    for entry, blob in lsec.list_all(scope):
        if not blob:
            continue
        remove_after = blob.get("remove_after", "")
        if not remove_after or remove_after >= today:
            continue
        cloud_val = blob.get("cloud") or {}
        # DB blobs: cloud is a dict {"provider": ..., "location": ...}
        # VM blobs: cloud is a plain string ("azure"); location is a top-level field
        if isinstance(cloud_val, dict):
            cloud_str    = cloud_val.get("provider", "")
            location_str = cloud_val.get("location", "")
        else:
            cloud_str    = cloud_val
            location_str = blob.get("location", "")
        expired.append(ExpiredResource(
            source="local",
            server_name=blob.get("server_name") or blob.get("name") or entry,
            cloud=cloud_str,
            engine=blob.get("db_type", ""),
            location=location_str,
            remove_after=remove_after,
            blob=blob,
        ))
    return expired


# ── Cloud scan — Azure ────────────────────────────────────────────────────────

def _scan_azure(*, managed_only: bool = False) -> list[ExpiredResource]:
    """Use Azure Resource Graph to find ManagedBy=forgedb resources.

    managed_only=True  — return every resource tagged ManagedBy=forgedb
                         regardless of RemoveAfter.
    managed_only=False — only return resources whose RemoveAfter is past.
    """
    try:
        from forgedb.cloudkit.auth import arm_client
    except ImportError:
        return []
    today = date.today().isoformat()
    expiry_filter = (
        ""
        if managed_only
        else f" | where tags['{KEY_REMOVE_AFTER}'] <= '{today}'"
    )
    query = (
        "Resources"
        f" | where tags['{KEY_MANAGED_BY}'] == '{MANAGED_BY}'"
        f"{expiry_filter}"
        " | project name, type, location, tags"
        " | order by name asc"
    )
    try:
        with arm_client() as arm:
            resp = arm.post(
                "/providers/Microsoft.ResourceGraph/resources",
                params={"api-version": _RESOURCE_GRAPH_API_VERSION},
                json={"query": query},
            ).raise_for_status().json()
    except Exception as exc:
        print(f"    [reap/azure] WARNING: Azure scan failed — {exc}")
        return []

    data = resp.get("data", [])
    if isinstance(data, dict):
        rows = data.get("rows", [])
        cols = [c["name"] for c in data.get("columns", [])]
        data = [dict(zip(cols, r)) for r in rows]

    results: list[ExpiredResource] = []
    for row in data:
        tags = row.get("tags") or {}
        results.append(ExpiredResource(
            source="azure",
            server_name=row.get("name", ""),
            cloud="azure",
            engine=tags.get("Engine", row.get("type", "")),
            location=row.get("location", ""),
            remove_after=tags.get(KEY_REMOVE_AFTER, "") or "(no expiry)",
        ))
    return results


# ── Cloud scan — AWS ──────────────────────────────────────────────────────────

def _scan_aws(
    profile: str | None = None,
    region: str | None = None,
    *,
    managed_only: bool = False,
) -> list[ExpiredResource]:
    """Use Resource Groups Tagging API to find forgedb resources.

    managed_only=True  — return every RDS instance/cluster tagged
                         ManagedBy=forgedb regardless of RemoveAfter.
    managed_only=False — only return instances whose RemoveAfter is past.
    """
    today = date.today().isoformat()
    results: list[ExpiredResource] = []
    try:
        from forgedb.cloudkit import aws_session
        session = aws_session(profile)
        tagging = session.client(
            "resourcegroupstaggingapi",
            region_name=region or _AWS_DEFAULT_REGION,
        )
        paginator = tagging.get_paginator("get_resources")
        for page in paginator.paginate(
            TagFilters=[{"Key": KEY_MANAGED_BY, "Values": [MANAGED_BY]}],
            ResourceTypeFilters=["rds:db", "rds:cluster"],
        ):
            for r in page.get("ResourceTagMappingList", []):
                tags = {t["Key"]: t["Value"] for t in r.get("Tags", [])}
                ra = tags.get(KEY_REMOVE_AFTER, "")
                if not managed_only and (not ra or ra > today):
                    continue
                arn = r.get("ResourceARN", "")
                name = arn.split(":")[-1] if ":" in arn else arn
                results.append(ExpiredResource(
                    source="aws",
                    server_name=name,
                    cloud="aws",
                    engine=tags.get("Engine", ""),
                    location=region or _AWS_DEFAULT_REGION,
                    remove_after=ra or "(no expiry)",
                ))
    except Exception as exc:
        print(f"    [reap/aws] WARNING: AWS scan failed — {exc}")
    return results


# ── Cloud scan — GCP ──────────────────────────────────────────────────────────

def _scan_gcp(
    project: str,
    region: str | None = None,
    *,
    managed_only: bool = False,
) -> list[ExpiredResource]:
    """List Cloud SQL instances filtered by managed_by + removeafter labels.

    managed_only=True  — return every instance labelled managed_by=forgedb,
                         regardless of whether it has a removeafter date.
                         This is the default — catches orphaned instances that
                         were never given a TTL (e.g. failed test mid-setup).
    managed_only=False — only return instances whose removeafter date is in the
                         past (TTL-based reap; use --expired flag).
    """
    today = date.today().isoformat()
    results: list[ExpiredResource] = []
    try:
        from forgedb.cloudkit import gcp_client
        with gcp_client() as gcp:
            resp = gcp.get(
                f"https://sqladmin.googleapis.com/sql/v1beta4/projects/{project}/instances",
            ).raise_for_status().json()
            for inst in resp.get("items", []):
                labels = inst.get("settings", {}).get("userLabels") or {}
                if labels.get(GCP_KEY_MANAGED_BY) != MANAGED_BY:
                    continue
                ra = labels.get(GCP_KEY_REMOVE_AFTER, "")
                # ra > today: resources whose removeafter == today are already expired
                if not managed_only and (not ra or ra > today):
                    continue
                results.append(ExpiredResource(
                    source="gcp",
                    server_name=inst.get("name", ""),
                    cloud="gcp",
                    engine=labels.get(GCP_KEY_DATABASE, inst.get("databaseVersion", "")),
                    location=inst.get("region", ""),
                    remove_after=ra or "(no expiry)",
                ))
    except Exception as exc:
        print(f"    [reap/gcp] WARNING: GCP scan failed — {exc}")
    return results


# ── Display ───────────────────────────────────────────────────────────────────

def _print_expired(expired: list[ExpiredResource]) -> None:
    from rich.console import Console
    from rich.table import Table

    console = Console()
    if not expired:
        console.print("[green]No expired resources found.[/green]")
        return

    table = Table(title="Expired forgedb resources", show_lines=True)
    table.add_column("Source",      style="cyan",   no_wrap=True)
    table.add_column("Server",      style="white")
    table.add_column("Cloud",       style="blue",   no_wrap=True)
    table.add_column("Engine",      style="yellow", no_wrap=True)
    table.add_column("Location",    style="white",  no_wrap=True)
    table.add_column(KEY_REMOVE_AFTER, style="red", no_wrap=True)

    for r in expired:
        table.add_row(r.source, r.server_name, r.cloud, r.engine,
                      r.location, r.remove_after)
    console.print(table)


# ── Teardown helpers ──────────────────────────────────────────────────────────

def _infer_epoch(server_name: str) -> str:
    """Try to extract the epoch suffix from a forgedb server name (last '-NNN')."""
    parts = server_name.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        return parts[1]
    return ""


def _dispatch_teardown(cfg: Any, cloud: str, engine: str, server_name: str,
                       blob: dict | None) -> None:
    """Call the correct provider teardown; infer epoch from server_name."""
    from forgedb import engines as _engines
    profile = _engines.get_profile(engine)
    epoch_pin = _infer_epoch(server_name)

    if cloud == "azure":
        from forgedb.providers import azure, azure_sql, azure_sql_mi
        access = (blob or {}).get("access_type", "")
        if "managed-instance" in access or profile.azure_mi:
            azure_sql_mi.teardown(profile, cfg, epoch_pin=epoch_pin)
        elif profile.azure_flex:
            azure.teardown(profile, cfg, epoch_pin=epoch_pin)
        else:
            azure_sql.teardown(profile, cfg, epoch_pin=epoch_pin)
    elif cloud == "aws":
        aurora = (blob or {}).get("cloud", {}).get("aurora", False)
        if aurora:
            from forgedb.providers import aurora_aws
            aurora_aws.teardown(profile, cfg, epoch_pin=epoch_pin)
        else:
            from forgedb.providers import aws
            aws.teardown(profile, cfg, epoch_pin=epoch_pin)
    elif cloud == "gcp":
        from forgedb.providers import gcp
        gcp.teardown(profile, cfg, epoch_pin=epoch_pin)
    else:
        raise ValueError(f"Unknown cloud '{cloud}'")


def _teardown_one(cfg: Any, res: ExpiredResource) -> None:
    """Attempt teardown for a single resource; print outcome."""
    label = f"{res.cloud}/{res.engine} '{res.server_name}'"
    print(f"[reap] Tearing down {label} ...")
    try:
        _dispatch_teardown(cfg, res.cloud, res.engine, res.server_name, res.blob)
        print(f"[reap] ✓ Complete: {label}")
    except Exception as exc:
        print(f"[reap] ✗ Failed:   {label}\n       {exc}")


def _ask_one(res: ExpiredResource) -> bool:
    """Prompt for a single resource; return True if user confirms."""
    prompt = (
        f"\n  [{res.source}] {res.cloud}/{res.engine}"
        f" '{res.server_name}'"
        f"  (expired {res.remove_after})"
        f"\n  Tear down? [y/N] "
    )
    return input(prompt).strip().lower() == "y"


# ── Public API ────────────────────────────────────────────────────────────────

def run_reap(
    cfg: Any,
    *,
    local: bool = True,
    clouds: list[str] | None = None,
    execute: bool = False,
    yes: bool = False,
    managed_only: bool = True,
) -> None:
    """
    Scan for forgedb resources and optionally tear them down.

    local        -- scan local conn blobs (fast, offline)
    clouds       -- cloud names to also scan remotely: azure, aws, gcp
    execute      -- actually run teardown (dry-run by default)
    managed_only -- True (default): all managed_by=forgedb resources regardless of TTL
                    False (--expired): only resources whose removeafter date has passed
    yes          -- skip batch confirmation for local resources;
                    cloud-sourced resources always prompt individually
    managed_only -- list ALL managed_by=forgedb resources regardless of TTL
                    (finds orphaned instances with no removeafter label)
    """
    local_expired: list[ExpiredResource] = []
    cloud_expired: list[ExpiredResource] = []

    if local:
        local_expired = scan_local(cfg)

    for cloud_name in (clouds or []):
        if cloud_name == "azure":
            cloud_expired.extend(_scan_azure(managed_only=managed_only))
        elif cloud_name == "aws":
            aws_profile = getattr(getattr(cfg, "aws", None), "profile", None)
            aws_region  = getattr(getattr(cfg, "aws", None), "region", None)
            cloud_expired.extend(_scan_aws(aws_profile, aws_region, managed_only=managed_only))
        elif cloud_name == "gcp":
            project = getattr(getattr(cfg, "gcp", None), "project", "") or _gcloud_project()
            region  = getattr(getattr(cfg, "gcp", None), "region", None)
            if project:
                cloud_expired.extend(_scan_gcp(project, region, managed_only=managed_only))
            else:
                print("    [reap/gcp] WARNING: no GCP project configured — set gcp.project in cloudkit profile or run 'gcloud config set project PROJECT'")

    all_expired = local_expired + cloud_expired
    _print_expired(all_expired)

    if not all_expired:
        return

    if not execute:
        print("\nRun with --execute to tear down these resources.")
        return

    # ── Local resources: one batch prompt (unless --yes) ──────────────────────
    if local_expired:
        proceed = yes or (
            input(f"\nTear down {len(local_expired)} local resource(s)? [y/N] ")
            .strip().lower() == "y"
        )
        if proceed:
            for res in local_expired:
                _teardown_one(cfg, res)
        else:
            print("[reap] Skipped local resources.")

    # ── Cloud-sourced resources: individual prompt for each ───────────────────
    if cloud_expired:
        print(
            f"\n{len(cloud_expired)} cloud-sourced resource(s) found with no local state."
            "\nEach will be confirmed individually."
        )
        for res in cloud_expired:
            if _ask_one(res):
                _teardown_one(cfg, res)
            else:
                print(f"[reap] Skipped '{res.server_name}'.")

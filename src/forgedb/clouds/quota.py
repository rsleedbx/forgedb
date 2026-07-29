"""
forgedb.clouds.quota - Cloud shared-resource quota audit.

Checks current usage against known limits for the shared infrastructure
documented in docs/cloud-resource-limits.md.

Only count/aggregate API calls are made — no full resource detail fetches.

Azure:  ARM Network Usages API (1 GET) + Azure Resource Graph (1-4 POSTs)
AWS:    boto3 paginators for RDS/EC2 resources (each dataset ≤100 items)
GCP:    Cloud SQL list (1 GET) + project quotas (1 GET, optional)

When a required field (subscription_id, region, project) is absent from the
cloudkit profile, each cloud falls back to whatever the CLI login knows:
  Azure  →  az account show  (active subscription)
  AWS    →  boto3 default region  (~/.aws/config or AWS_DEFAULT_REGION)
  GCP    →  google.auth.default()  (ADC quota_project_id)
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any


# ── CLI-login fallbacks (no cloudkit profile required) ────────────────────────

def _detect_azure_subscription() -> str | None:
    """Return the active az subscription ID, or None if not logged in."""
    try:
        from forgedb.cloudkit.auth import arm_client
        with arm_client() as arm:
            resp = arm.get("/subscriptions", params={"api-version": "2020-01-01"})
            if resp.is_success:
                subs = resp.json().get("value", [])
                # Prefer the one marked isDefault, fall back to first
                for s in subs:
                    if s.get("state") == "Enabled" and s.get("isDefault"):
                        return s["subscriptionId"]
                if subs:
                    return subs[0]["subscriptionId"]
    except Exception:
        pass
    return None


def _detect_azure_location(sub: str, rg: str) -> str | None:
    """Return the location of the configured resource group, or None.

    Azure has no account-level default location — the only reliable way to
    detect it automatically is to read it from the resource group.
    Returns None if rg is not set, doesn't exist, or ARM is unreachable.
    """
    if not sub or not rg:
        return None
    try:
        from forgedb.cloudkit.auth import arm_client
        with arm_client() as arm:
            resp = arm.get(
                f"/subscriptions/{sub}/resourceGroups/{rg}",
                params={"api-version": "2021-04-01"},
            )
            if resp.is_success:
                return resp.json().get("location") or None
    except Exception:
        pass
    return None


def _detect_aws_region() -> str | None:
    """Return boto3's resolved region (env, ~/.aws/config, or instance metadata)."""
    try:
        from forgedb.cloudkit.auth import aws_session
        sess = aws_session()
        return sess.region_name or None
    except Exception:
        pass
    return None


def _detect_gcp_project() -> str | None:
    """Return the ADC quota project (google.auth.default second return value)."""
    try:
        import google.auth
        _, project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        return project or None
    except Exception:
        pass
    return None


# ── Data model ────────────────────────────────────────────────────────────────


@dataclass
class QuotaRow:
    resource: str
    scope_total: int | str   # all resources of this type in the cloud scope
    forgedb_count: int | str # resources whose name starts with the shared prefix
    limit: int | str         # hard limit for this resource type
    free: int | str          # limit - scope_total; "N/A" if limit unknown
    warn: bool = False       # True when free < 20% of limit


def _make_row(
    resource: str,
    scope_total: int,
    forgedb_count: int | str,
    limit: int,
) -> QuotaRow:
    free = limit - scope_total
    warn = free < limit * 0.20
    return QuotaRow(resource, scope_total, forgedb_count, limit, free, warn)


# ── Display ───────────────────────────────────────────────────────────────────

_COLS = ["Resource", "Total", "forgedb", "Limit", "Free", "%used"]
_WIDTHS = [44, 7, 9, 7, 7, 7]


def _pct_used(total: int | str, limit: int | str) -> str:
    try:
        return f"{int(total) / int(limit) * 100:.0f}%"
    except (ValueError, TypeError, ZeroDivisionError):
        return "N/A"


def _sep(char: str = "-") -> str:
    return "  " + "+".join(char * (w + 2) for w in _WIDTHS)


def _fmt_row(values: list[str], warn: bool = False) -> str:
    flag = " !" if warn else "  "
    return flag + "|".join(f" {str(v):<{w}} " for v, w in zip(values, _WIDTHS))


def print_table(title: str, rows: list[QuotaRow], subtitle: str | list[str] = "") -> None:
    """Print a quota table to stdout."""
    print()
    print(f"  {'━' * 84}")
    print(f"  {title}")
    lines = subtitle if isinstance(subtitle, list) else ([subtitle] if subtitle else [])
    for line in lines:
        print(f"    {line}")
    print(_sep())
    print(_fmt_row(_COLS))
    print(_sep("="))
    for r in rows:
        pct = _pct_used(r.scope_total, r.limit)
        vals = [r.resource, str(r.scope_total), str(r.forgedb_count),
                str(r.limit), str(r.free), pct]
        print(_fmt_row(vals, r.warn))
    print(_sep())
    warns = [r for r in rows if r.warn]
    if warns:
        print("  ! = less than 20% free — consider requesting a limit increase")


# ── Azure ─────────────────────────────────────────────────────────────────────

_AZURE_RG_LIMIT = 980
_AZURE_VNET_LIMIT = 1_000
_AZURE_DNS_LIMIT = 1_000


def _http_err(exc: Exception) -> str:
    """Return a concise error message for httpx HTTP errors, stripping noisy boilerplate."""
    msg = str(exc)
    # httpx raises "Client error '403 Forbidden' for url '...' \nFor more information..."
    # Keep only the status line.
    first_line = msg.split("\n")[0].strip()
    # Strip the long URL, keep just the status code and reason.
    import re
    m = re.match(r"(.*error\s+'[^']+').*", first_line, re.IGNORECASE)
    return m.group(1) if m else first_line


def _graph_count(arm: Any, sub: str, query: str) -> int:
    """Run a KQL count() query against Azure Resource Graph. Returns the integer count.

    Handles both response shapes:
      new (2021-03-01+): {"data": [{"Count": 5}]}
      old table format:  {"data": {"rows": [[5]]}}
    """
    resp = arm.post(
        "/providers/Microsoft.ResourceGraph/resources",
        params={"api-version": "2021-03-01"},
        json={"subscriptions": [sub], "query": query},
    )
    resp.raise_for_status()
    data = resp.json().get("data", {})
    if isinstance(data, list):
        # New format: list of row objects — take first value of first row
        if data:
            return int(next(iter(data[0].values()), 0))
        return 0
    # Old table format: {"rows": [[count]]}
    rows = data.get("rows", [[0]])
    return int(rows[0][0]) if rows else 0


def _network_usages(arm: Any, sub: str, loc: str) -> dict[str, tuple[int, int]]:
    """
    Call the ARM Network Usages API for a location (1 GET).
    Returns {name.value: (currentValue, limit)}.
    """
    resp = arm.get(
        f"/subscriptions/{sub}/providers/Microsoft.Network/locations/{loc}/usages",
        params={"api-version": "2024-01-01"},
    )
    resp.raise_for_status()
    result: dict[str, tuple[int, int]] = {}
    for item in resp.json().get("value", []):
        key = item.get("name", {}).get("value", "")
        current = int(item.get("currentValue", 0))
        limit = int(item.get("limit", 0))
        result[key] = (current, limit)
    return result


def audit_azure(cfg: Any) -> tuple[list[QuotaRow], str] | None:
    """Audit Azure shared-resource quotas. Returns (rows, subtitle) or None if not configured."""
    sub = cfg.azure.subscription_id
    rg = cfg.azure.resource_group
    loc = cfg.azure.location
    shared_pfx = cfg.app.shared_group_prefix

    if not sub:
        return None  # run_audit already reported why

    from forgedb.cloudkit.auth import arm_client

    arm = arm_client()
    rows: list[QuotaRow] = []

    # ── Resource Groups: 980/subscription ────────────────────────────────────
    # Resource Graph: 1 POST for total, 1 POST for forgedb-prefixed
    try:
        rg_total = _graph_count(
            arm, sub,
            "ResourceContainers | where type == 'microsoft.resources/subscriptions/resourcegroups' | count",
        )
        rg_forgedb = _graph_count(
            arm, sub,
            f"ResourceContainers "
            f"| where type == 'microsoft.resources/subscriptions/resourcegroups' "
            f"| where name startswith '{shared_pfx}' "
            f"| count",
        )
        rows.append(_make_row("Resource groups", rg_total, rg_forgedb, _AZURE_RG_LIMIT))
    except Exception as exc:
        print(f"  [azure] resource group count failed: {_http_err(exc)}", file=sys.stderr)
        rows.append(QuotaRow("Resource groups", "err", "err", _AZURE_RG_LIMIT, "N/A"))

    # ── VNets + Private DNS zones: Network Usages API — 1 GET ─────────────────
    try:
        usage = _network_usages(arm, sub, loc) if loc else {}

        vnet_current, vnet_limit = usage.get("VirtualNetworks", (0, 0))
        if not vnet_current and not vnet_limit:
            # No location set or Network Usages unavailable — use Resource Graph
            vnet_current = _graph_count(
                arm, sub,
                "Resources | where type == 'microsoft.network/virtualnetworks' | count",
            )
        vnet_forgedb = _graph_count(
            arm, sub,
            f"Resources "
            f"| where type == 'microsoft.network/virtualnetworks' "
            f"| where name startswith '{shared_pfx}' "
            f"| count",
        )
        rows.append(_make_row(
            "Virtual Networks",
            vnet_current,
            vnet_forgedb,
            vnet_limit if vnet_limit else _AZURE_VNET_LIMIT,
        ))

        # Private DNS zones — in Network Usages as "PrivateDnsZones"; fall back to Graph
        dns_current, dns_limit = usage.get("PrivateDnsZones", (0, 0))
        if not dns_current and not dns_limit:
            dns_current = _graph_count(
                arm, sub,
                "Resources | where type == 'microsoft.network/privatednszones' | count",
            )
        # Show breakdown by engine type (m=mysql, p=postgres, s=sql)
        dns_mysql = _graph_count(
            arm, sub,
            "Resources | where type == 'microsoft.network/privatednszones'"
            " | where name contains 'mysql' | count",
        )
        dns_pg = _graph_count(
            arm, sub,
            "Resources | where type == 'microsoft.network/privatednszones'"
            " | where name contains 'postgres' | count",
        )
        dns_sql = _graph_count(
            arm, sub,
            "Resources | where type == 'microsoft.network/privatednszones'"
            " | where name contains 'database.windows' | count",
        )
        rows.append(_make_row(
            "Private DNS zones",
            dns_current,
            f"{dns_mysql}m/{dns_pg}p/{dns_sql}s",
            dns_limit if dns_limit else _AZURE_DNS_LIMIT,
        ))

    except Exception as exc:
        print(f"  [azure] network usage count failed: {_http_err(exc)}", file=sys.stderr)
        rows.append(QuotaRow("Virtual Networks", "err", "err", _AZURE_VNET_LIMIT, "N/A"))
        rows.append(QuotaRow("Private DNS zones", "err", "err", _AZURE_DNS_LIMIT, "N/A"))

    # ── Resources inside the configured resource group (informational) ─────────
    if rg:
        try:
            rg_resource_count = _graph_count(
                arm, sub,
                f"Resources | where resourceGroup =~ '{rg}' | count",
            )
            rows.append(QuotaRow(
                f"Resources in RG '{rg}'",
                rg_resource_count, "all", "no limit", "N/A",
            ))
        except Exception as exc:
            print(f"  [azure] RG resource count failed: {_http_err(exc)}", file=sys.stderr)

    subtitle = [
        f"subscription = {sub}",
        f"location     = {loc or '(not set)'}",
        f"prefix       = {shared_pfx}",
    ]
    return rows, subtitle


# ── AWS ───────────────────────────────────────────────────────────────────────

_AWS_SUBNET_GROUP_LIMIT = 50
_AWS_PARAM_GROUP_LIMIT = 100
_AWS_OPTION_GROUP_LIMIT = 20
_AWS_CLUSTER_PG_LIMIT = 50
_AWS_SG_PER_VPC_LIMIT = 2_500


def _item_name(item: dict) -> str:
    for key in (
        "DBSubnetGroupName", "DBParameterGroupName", "OptionGroupName",
        "DBClusterParameterGroupName", "GroupName",
    ):
        if key in item:
            return item[key]
    return ""


def _count_pages(paginator: Any, item_key: str, name_prefix: str) -> tuple[int, int]:
    """Paginate and return (total, prefix_matching) counts."""
    total = 0
    matching = 0
    for page in paginator:
        items = page.get(item_key, [])
        total += len(items)
        matching += sum(1 for item in items if _item_name(item).startswith(name_prefix))
    return total, matching


def audit_aws(cfg: Any) -> tuple[list[QuotaRow], str] | None:
    """Audit AWS shared-resource quotas. Returns (rows, subtitle) or None if not configured."""
    region = cfg.aws.region
    shared_pfx = cfg.app.shared_group_prefix

    if not region:
        return None  # run_audit already reported why

    from forgedb.cloudkit.auth import aws_session

    sess = aws_session(cfg.aws.profile or None)
    rds = sess.client("rds", region_name=region)
    ec2 = sess.client("ec2", region_name=region)
    rows: list[QuotaRow] = []

    # ── Resolve VPC (needed for SG counts) ───────────────────────────────────
    effective_vpc = cfg.aws.vpc_id
    if not effective_vpc:
        try:
            vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])
            default_vpcs = vpcs.get("Vpcs", [])
            effective_vpc = default_vpcs[0]["VpcId"] if default_vpcs else ""
        except Exception:
            pass

    # ── DB subnet groups: 50/region ──────────────────────────────────────────
    try:
        pager = rds.get_paginator("describe_db_subnet_groups").paginate()
        total, forgedb = _count_pages(pager, "DBSubnetGroups", shared_pfx)
        rows.append(_make_row("DB subnet groups", total, forgedb, _AWS_SUBNET_GROUP_LIMIT))
    except Exception as exc:
        print(f"  [aws] DB subnet group count failed: {exc}", file=sys.stderr)
        rows.append(QuotaRow("DB subnet groups", "err", "err", _AWS_SUBNET_GROUP_LIMIT, "N/A"))

    # ── RDS parameter groups: 100/region (exclude AWS defaults) ──────────────
    try:
        pager = rds.get_paginator("describe_db_parameter_groups").paginate()
        all_pgs: list[dict] = []
        for page in pager:
            all_pgs.extend(page.get("DBParameterGroups", []))
        user_pgs = [p for p in all_pgs if not p["DBParameterGroupName"].startswith("default.")]
        fg_pgs = sum(1 for p in user_pgs if p["DBParameterGroupName"].startswith(shared_pfx))
        rows.append(_make_row(
            "RDS parameter groups (excl. defaults)", len(user_pgs), fg_pgs,
            _AWS_PARAM_GROUP_LIMIT,
        ))
    except Exception as exc:
        print(f"  [aws] parameter group count failed: {exc}", file=sys.stderr)
        rows.append(QuotaRow("RDS parameter groups", "err", "err", _AWS_PARAM_GROUP_LIMIT, "N/A"))

    # ── Option groups: 20/region (SQL Server; exclude AWS defaults) ───────────
    try:
        pager = rds.get_paginator("describe_option_groups").paginate()
        all_ogs: list[dict] = []
        for page in pager:
            all_ogs.extend(page.get("OptionGroupsList", []))
        user_ogs = [o for o in all_ogs if not o["OptionGroupName"].startswith("default:")]
        fg_ogs = sum(1 for o in user_ogs if o["OptionGroupName"].startswith(shared_pfx))
        rows.append(_make_row(
            "RDS option groups (excl. defaults)", len(user_ogs), fg_ogs,
            _AWS_OPTION_GROUP_LIMIT,
        ))
    except Exception as exc:
        print(f"  [aws] option group count failed: {exc}", file=sys.stderr)
        rows.append(QuotaRow("RDS option groups", "err", "err", _AWS_OPTION_GROUP_LIMIT, "N/A"))

    # ── Aurora cluster parameter groups: 50/region ────────────────────────────
    try:
        pager = rds.get_paginator("describe_db_cluster_parameter_groups").paginate()
        all_cpgs: list[dict] = []
        for page in pager:
            all_cpgs.extend(page.get("DBClusterParameterGroups", []))
        user_cpgs = [
            g for g in all_cpgs
            if not g["DBClusterParameterGroupName"].startswith("default.")
        ]
        fg_cpgs = sum(
            1 for g in user_cpgs
            if g["DBClusterParameterGroupName"].startswith(shared_pfx)
        )
        rows.append(_make_row(
            "Aurora cluster param groups (excl. defaults)", len(user_cpgs), fg_cpgs,
            _AWS_CLUSTER_PG_LIMIT,
        ))
    except Exception as exc:
        print(f"  [aws] cluster param group count failed: {exc}", file=sys.stderr)
        rows.append(QuotaRow("Aurora cluster param groups", "err", "err", _AWS_CLUSTER_PG_LIMIT, "N/A"))

    # ── Security groups in VPC: 2,500/VPC ────────────────────────────────────
    if effective_vpc:
        try:
            filters = [{"Name": "vpc-id", "Values": [effective_vpc]}]
            pager = ec2.get_paginator("describe_security_groups").paginate(Filters=filters)
            all_sgs: list[dict] = []
            for page in pager:
                all_sgs.extend(page.get("SecurityGroups", []))
            fg_sgs = sum(
                1 for sg in all_sgs
                if sg.get("GroupName", "").startswith(shared_pfx)
            )
            rows.append(_make_row(
                f"Security groups in {effective_vpc[-12:]}", len(all_sgs), fg_sgs,
                _AWS_SG_PER_VPC_LIMIT,
            ))
        except Exception as exc:
            print(f"  [aws] security group count failed: {exc}", file=sys.stderr)
            rows.append(QuotaRow("Security groups", "err", "err", _AWS_SG_PER_VPC_LIMIT, "N/A"))
    else:
        rows.append(QuotaRow(
            "Security groups (VPC unknown)", "N/A", "N/A", _AWS_SG_PER_VPC_LIMIT, "N/A",
        ))

    vpc_label = effective_vpc if effective_vpc else "default VPC not found"
    subtitle = [
        f"region = {region}",
        f"vpc    = {vpc_label}",
        f"prefix = {shared_pfx}",
    ]
    return rows, subtitle


# ── GCP ───────────────────────────────────────────────────────────────────────

_GCP_SQL_INSTANCE_LIMIT = 100   # default; may be higher if limit was increased
_GCP_SQL_BASE = "https://sqladmin.googleapis.com/sql/v1beta4"


def audit_gcp(cfg: Any) -> tuple[list[QuotaRow], str] | None:
    """Audit GCP shared-resource quotas. Returns (rows, subtitle) or None if not configured."""
    project = cfg.gcp.project
    shared_pfx = cfg.app.shared_group_prefix

    if not project:
        return None  # run_audit already reported why

    from forgedb.cloudkit.auth import gcp_client

    gcp = gcp_client()
    rows: list[QuotaRow] = []

    # ── Cloud SQL instances: ~100/project (default) ───────────────────────────
    # maxResults=500 fetches all in one call for practical instance counts.
    try:
        all_instances: list[dict] = []
        page_token: str | None = None
        while True:
            params: dict[str, Any] = {"maxResults": 500}
            if page_token:
                params["pageToken"] = page_token
            resp = gcp.get(f"{_GCP_SQL_BASE}/projects/{project}/instances", params=params)
            resp.raise_for_status()
            data = resp.json()
            all_instances.extend(data.get("items", []))
            page_token = data.get("nextPageToken")
            if not page_token:
                break

        user_pfx = cfg.app.user_prefix or ""
        fg_instances = sum(
            1 for inst in all_instances
            if inst.get("name", "").startswith(shared_pfx)
               or (user_pfx and inst.get("name", "").startswith(user_pfx))
        )

        # Try to get the actual configured limit from project quotas (Compute API, 1 GET optional)
        actual_limit = _GCP_SQL_INSTANCE_LIMIT
        try:
            q_resp = gcp.get(f"https://compute.googleapis.com/compute/v1/projects/{project}")
            if q_resp.is_success:
                for quota in q_resp.json().get("quotas", []):
                    if quota.get("metric") == "CLOUD_SQL_INSTANCES":
                        actual_limit = int(quota.get("limit", _GCP_SQL_INSTANCE_LIMIT))
                        break
        except Exception:
            pass

        rows.append(_make_row("Cloud SQL instances", len(all_instances), fg_instances, actual_limit))
    except Exception as exc:
        print(f"  [gcp] Cloud SQL instance count failed: {exc}", file=sys.stderr)
        rows.append(QuotaRow(
            "Cloud SQL instances", "err", "err", _GCP_SQL_INSTANCE_LIMIT, "N/A",
        ))

    subtitle = [
        f"project = {project}",
        f"prefix  = {shared_pfx}",
    ]
    return rows, subtitle


# ── Public runner (used by CLI and __main__) ──────────────────────────────────


def run_audit(cloud: str = "all", profile: str | None = None) -> bool:
    """
    Run the audit for the specified cloud(s). Returns True if at least one cloud ran.

    cloud: "azure" | "aws" | "gcp" | "all"
    profile: cloudkit profile name (None = use $CLOUDKIT_PROFILE or "default")
    """
    import os
    if profile:
        os.environ["CLOUDKIT_PROFILE"] = profile

    from forgedb.cloudkit.settings import load_settings

    cfg = load_settings()
    shared_pfx = cfg.app.shared_group_prefix
    print()
    print(f"forgedb quota audit  —  shared_group_prefix = '{shared_pfx}'")
    print("Columns: Total = all in scope; forgedb = matching shared prefix; Free = Limit - Total")

    # Resolve effective value for each cloud field, falling back to CLI login.
    # Collect a per-cloud status line to print just before that cloud's audit.
    _status: dict[str, str] = {}   # name → one-line summary printed before audit
    _skip: dict[str, str] = {}     # name → reason message when we must skip

    # Azure
    if cfg.azure.subscription_id:
        active = _detect_azure_subscription()
        if active and active != cfg.azure.subscription_id:
            _status["azure"] = (
                f"profile: {cfg.azure.subscription_id[:8]}… | "
                f"az active: {active[:8]}… (mismatch — run 'az account set -s {cfg.azure.subscription_id}')"
            )
        else:
            _status["azure"] = f"profile: {cfg.azure.subscription_id[:8]}…"
    else:
        active = _detect_azure_subscription()
        if active:
            cfg.azure.subscription_id = active
            _status["azure"] = f"login: {active[:8]}… (subscription_id not in profile)"
        else:
            _skip["azure"] = "not logged in — run: az login"

    # Azure location: no account-level default — detect from resource group if available
    if not cfg.azure.location and cfg.azure.subscription_id:
        detected_loc = _detect_azure_location(cfg.azure.subscription_id, cfg.azure.resource_group)
        if detected_loc:
            cfg.azure.location = detected_loc
            _status["azure"] += f" | location from RG: {detected_loc}"
        else:
            _status["azure"] += " | location: (not set — set azure.location in profile)"

    # AWS
    if cfg.aws.region:
        _status["aws"] = f"profile: region={cfg.aws.region}"
    else:
        detected = _detect_aws_region()
        if detected:
            cfg.aws.region = detected
            _status["aws"] = f"login: region={detected} (region not in profile)"
        else:
            _skip["aws"] = "region unknown — run: aws configure  or set AWS_DEFAULT_REGION"

    # GCP
    if cfg.gcp.project:
        _status["gcp"] = f"profile: project={cfg.gcp.project}"
    else:
        detected = _detect_gcp_project()
        if detected:
            cfg.gcp.project = detected
            _status["gcp"] = f"login: project={detected} (project not in profile)"
        else:
            _skip["gcp"] = "not logged in — run: gcloud auth application-default login"

    any_ran = False
    for name, fn in [("azure", audit_azure), ("aws", audit_aws), ("gcp", audit_gcp)]:
        if cloud not in (name, "all"):
            continue
        if name in _skip:
            print(f"\n  [{name}] skipped — {_skip[name]}")
            continue
        print(f"\n  Running {name.upper()} audit  ({_status[name]})...")
        result = fn(cfg)
        if result:
            rows, subtitle = result
            print_table(name.upper(), rows, subtitle)
            any_ran = True

    print()
    return any_ran


def _cli_main() -> None:
    """Entry point for `forgedb-quota` and `python -m forgedb.clouds.quota`."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        prog="forgedb-quota",
        description=(
            "Cloud shared-resource quota audit for forgedb. "
            "See docs/cloud-resource-limits.md for the full list of tracked resources."
        ),
    )
    parser.add_argument(
        "--profile", default=None,
        help="cloudkit profile name (default: $CLOUDKIT_PROFILE or 'default')",
    )
    parser.add_argument(
        "--cloud", choices=["azure", "aws", "gcp", "all"], default="all",
        help="which cloud to audit (default: all)",
    )
    args = parser.parse_args()
    ok = run_audit(cloud=args.cloud, profile=args.profile)
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    _cli_main()

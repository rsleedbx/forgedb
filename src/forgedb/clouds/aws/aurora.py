"""
Aurora cluster lifecycle + cluster parameter groups + engine version helpers.

Aurora is a separate RDS construct (DB cluster + member instances), so its
helpers are kept apart from RDS to avoid mixing the two control planes.
"""
from __future__ import annotations

from forgedb.cloudkit.http import poll_until


# ── Cluster parameter groups ──────────────────────────────────────────────────

def get_cluster_parameter_group_value(rds, group_name: str, param_name: str) -> str:
    """Return the current ParameterValue for *param_name* in *group_name*, or '' if absent."""
    try:
        pages = rds.get_paginator("describe_db_cluster_parameters").paginate(
            DBClusterParameterGroupName=group_name,
            Filters=[{"Name": "parameter-name", "Values": [param_name]}],
        )
        for page in pages:
            for p in page["Parameters"]:
                if p["ParameterName"] == param_name:
                    return p.get("ParameterValue") or ""
    except Exception:
        pass
    return ""


def ensure_cluster_parameter_group(
    rds,
    group_name: str,
    family: str,
    params: dict[str, str],
    apply_methods: dict[str, str] | None = None,
) -> str:
    """Idempotent create-or-update an Aurora DB cluster parameter group."""
    from botocore.exceptions import ClientError as _CE
    try:
        rds.describe_db_cluster_parameter_groups(DBClusterParameterGroupName=group_name)
        print(f"==> Cluster parameter group '{group_name}' already exists - skipping create")
    except _CE as _e:
        if "NotFound" not in _e.response["Error"]["Code"]:
            raise
        from forgedb.cloudkit import log_create
        log_create("rds.create_db_cluster_parameter_group", group_name, {
            "DBClusterParameterGroupName": group_name, "DBParameterGroupFamily": family,
        })
        rds.create_db_cluster_parameter_group(
            DBClusterParameterGroupName=group_name,
            DBParameterGroupFamily=family,
            Description=group_name,
        )
        print(f"==> Created cluster parameter group '{group_name}'")

    _am = apply_methods or {}
    applied = skipped = 0
    for k, v in (params or {}).items():
        method = _am.get(k, "pending-reboot")
        try:
            rds.modify_db_cluster_parameter_group(
                DBClusterParameterGroupName=group_name,
                Parameters=[{"ParameterName": k, "ParameterValue": v, "ApplyMethod": method}],
            )
            applied += 1
        except _CE as e:
            code = e.response["Error"]["Code"]
            if code in ("InvalidParameterValue", "InvalidParameterCombination"):
                print(f"    [warn] skipping param '{k}': {e.response['Error']['Message']}")
                skipped += 1
            else:
                raise
    if applied or skipped:
        print(f"==> Set {applied} parameter(s) in '{group_name}'" +
              (f" ({skipped} skipped - not modifiable in this family)" if skipped else ""))
    return group_name



# ── Cluster lifecycle ─────────────────────────────────────────────────────────

def _get_cluster(rds, cluster_id: str) -> dict | None:
    try:
        clusters = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"]
        return clusters[0] if clusters else None
    except rds.exceptions.DBClusterNotFoundFault:
        return None


def poll_aurora_cluster_available(rds, cluster_id: str, label: str = "", timeout: int = 1800) -> dict:
    _FAILED = {"failed", "inaccessible-encryption-credentials"}

    def _status(j: dict | None):
        if j is None:
            return f"Aurora cluster '{cluster_id}' disappeared"
        s = j.get("Status", "")
        if s == "available":
            return True
        if s in _FAILED:
            return f"Aurora cluster '{cluster_id}' failed: {s}"
        return None

    return poll_until(lambda: _get_cluster(rds, cluster_id), _status,
                      interval=15, timeout=timeout,
                      label=label or f"Aurora cluster '{cluster_id}'",
                      progress_fn=lambda j: (j or {}).get("Status", "unknown"))


def delete_aurora_cluster(rds, cluster_id: str, timeout: int = 1800) -> None:
    from botocore.exceptions import ClientError
    from forgedb.cloudkit import log_create
    try:
        log_create("rds.delete_db_cluster", cluster_id, {
            "DBClusterIdentifier": cluster_id, "SkipFinalSnapshot": True,
        })
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as e:
        if "DBClusterNotFoundFault" in e.response["Error"]["Code"]:
            print(f"==> Aurora cluster '{cluster_id}' already gone - skipping")
            return
        raise

    print(f"==> Deleting Aurora cluster '{cluster_id}' ...")
    poll_until(
        lambda: _get_cluster(rds, cluster_id),
        lambda j: True if j is None else None,
        interval=15, timeout=timeout,
        label=f"deleting cluster '{cluster_id}'",
        progress_fn=lambda j: j.get("Status", "deleting") if j else "deleted",
    )
    print(f"==> Deleted Aurora cluster '{cluster_id}'")


def stop_aurora_cluster(rds, cluster_id: str) -> None:
    """Stop an Aurora cluster (stops all member instances)."""
    try:
        info = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        status = info.get("Status", "")
        if status in ("stopped", "stopping"):
            print(f"==> Aurora cluster '{cluster_id}' is already {status} - skipping")
            return
    except rds.exceptions.DBClusterNotFoundFault:
        print(f"==> Aurora cluster '{cluster_id}' not found - skipping stop")
        return
    rds.stop_db_cluster(DBClusterIdentifier=cluster_id)
    print(f"==> Stopping Aurora cluster '{cluster_id}' (takes 5-10 min). Use --start to resume.")


def start_aurora_cluster(rds, cluster_id: str) -> None:
    """Start a previously stopped Aurora cluster; poll until available."""
    try:
        info = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        status = info.get("Status", "")
        if status == "available":
            print(f"==> Aurora cluster '{cluster_id}' is already available - skipping")
            return
        if status == "stopped":
            rds.start_db_cluster(DBClusterIdentifier=cluster_id)
            print(f"==> Starting Aurora cluster '{cluster_id}' ...")
    except rds.exceptions.DBClusterNotFoundFault:
        print(f"==> Aurora cluster '{cluster_id}' not found - skipping start")
        return
    poll_aurora_cluster_available(rds, cluster_id, label=f"start '{cluster_id}'", timeout=1800)
    print(f"==> Aurora cluster '{cluster_id}' is available.")


# ── Engine version helpers ────────────────────────────────────────────────────

def latest_aurora_mysql_version(rds, major: str = "8.0") -> str:
    """Return the latest aurora-mysql engine version like '8.0.mysql_aurora.3.07.1'."""
    prefix = f"{major}.mysql_aurora."
    all_vers = rds.describe_db_engine_versions(Engine="aurora-mysql")["DBEngineVersions"]
    matching = [v for v in all_vers
                if v["EngineVersion"].startswith(prefix) and "-limitless" not in v["EngineVersion"]]
    if not matching:
        raise ValueError(
            f"No Aurora MySQL engine version found for major {major!r}. "
            "Check the major version and your region."
        )
    return sorted(matching, key=lambda v: v["EngineVersion"])[-1]["EngineVersion"]


def latest_aurora_pg_version(rds, major: str) -> str:
    """Return the latest aurora-postgresql engine version like '16.2'."""
    all_vers = rds.describe_db_engine_versions(Engine="aurora-postgresql")["DBEngineVersions"]
    matching = [v for v in all_vers
                if v["EngineVersion"].startswith(f"{major}.") and "-limitless" not in v["EngineVersion"]]
    if not matching:
        raise ValueError(
            f"No Aurora PostgreSQL engine version found for major {major!r}. "
            "Check the major version and your region."
        )
    return sorted(matching, key=lambda v: v["EngineVersion"])[-1]["EngineVersion"]

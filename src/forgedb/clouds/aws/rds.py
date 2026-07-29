"""
AWS RDS instance lifecycle + parameter groups + engine version helpers.

All polling uses cloudkit.http.poll_until with custom status lambdas because
AWS RDS uses an async-by-describe pattern (no 202/Location header).
"""
from __future__ import annotations

from forgedb.cloudkit.http import poll_until


# ── RDS instance lifecycle ────────────────────────────────────────────────────

def rds_instance_exists(rds, identifier: str) -> bool:
    try:
        rds.describe_db_instances(DBInstanceIdentifier=identifier)
        return True
    except rds.exceptions.DBInstanceNotFoundFault:
        return False


def get_rds_instance(rds, identifier: str) -> dict | None:
    try:
        insts = rds.describe_db_instances(DBInstanceIdentifier=identifier)["DBInstances"]
        return insts[0] if insts else None
    except rds.exceptions.DBInstanceNotFoundFault:
        return None


def poll_rds_available(rds, identifier: str, label: str = "", timeout: int = 1800) -> dict:
    """Poll until status == 'available'. Auto-starts a 'stopped' instance once."""
    _FAILED = {"failed", "incompatible-parameters", "incompatible-restore",
               "incompatible-network", "restore-error",
               "inaccessible-encryption-credentials"}
    _started: set[str] = set()

    def _fetch() -> dict:
        return get_rds_instance(rds, identifier) or {}

    def _status(j: dict):
        s = j.get("DBInstanceStatus", "")
        if s == "available":
            return True
        if s in _FAILED:
            return f"RDS '{identifier}' failed: {s}"
        if s == "stopped" and identifier not in _started:
            print(f"==> RDS '{identifier}' is stopped - starting it now ...")
            rds.start_db_instance(DBInstanceIdentifier=identifier)
            _started.add(identifier)
        return None

    return poll_until(_fetch, _status, interval=15, timeout=timeout,
                      label=label or f"RDS '{identifier}'",
                      progress_fn=lambda j: j.get("DBInstanceStatus", ""))


def get_rds_endpoint(rds, identifier: str) -> tuple[str, int]:
    inst = rds.describe_db_instances(DBInstanceIdentifier=identifier)["DBInstances"][0]
    ep = inst["Endpoint"]
    return ep["Address"], ep["Port"]


def delete_rds_instance(rds, identifier: str, timeout: int = 3600) -> None:
    """Delete an RDS instance (no final snapshot). No-op if already gone.

    Timeout is 3600s: MySQL/Oracle with automated-backup cleanup can take 45-60 min.
    """
    from botocore.exceptions import ClientError
    try:
        from forgedb.cloudkit import log_create
        log_create("rds.delete_db_instance", identifier, {
            "DBInstanceIdentifier": identifier,
            "SkipFinalSnapshot": True,
            "DeleteAutomatedBackups": True,
        })
        rds.delete_db_instance(
            DBInstanceIdentifier=identifier,
            SkipFinalSnapshot=True,
            DeleteAutomatedBackups=True,
        )
        print(f"==> Deleting RDS instance '{identifier}' ...")
        # Wrap fetch so it never returns None — poll_until skips status_fn when
        # result is None, so we use {} as the sentinel for "instance gone".
        # Both {} (DBInstanceNotFoundFault) and {"DBInstanceStatus": ""} (AWS
        # backup-cleanup phase) map to falsy status → exit condition fires.
        poll_until(
            lambda: get_rds_instance(rds, identifier) or {},
            lambda j: True if not j.get("DBInstanceStatus") else None,
            interval=15, timeout=timeout,
            label=f"deleting '{identifier}'",
            progress_fn=lambda j: (j.get("DBInstanceStatus") or "deleting") if j else "deleted",
        )
        print(f"==> Deleted RDS instance '{identifier}'")
    except ClientError as e:
        if "DBInstanceNotFound" in e.response["Error"]["Code"]:
            print(f"==> RDS instance '{identifier}' already gone - skipping")
        else:
            raise


def stop_rds_instance(rds, instance_id: str) -> None:
    """Stop an RDS instance (pauses hourly compute charges; AWS auto-starts after 7 days)."""
    try:
        info = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        status = info.get("DBInstanceStatus", "")
        if status in ("stopped", "stopping"):
            print(f"==> RDS instance '{instance_id}' is already {status} - skipping")
            return
    except rds.exceptions.DBInstanceNotFoundFault:
        print(f"==> RDS instance '{instance_id}' not found - skipping stop")
        return
    rds.stop_db_instance(DBInstanceIdentifier=instance_id)
    print(f"==> Stopping '{instance_id}' (takes 5-10 min). Use --start to resume.")


def start_rds_instance(rds, instance_id: str) -> None:
    """Start a previously stopped RDS instance; poll until available."""
    try:
        info = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        status = info.get("DBInstanceStatus", "")
        if status == "available":
            print(f"==> RDS instance '{instance_id}' is already available - skipping")
            return
        if status == "stopped":
            rds.start_db_instance(DBInstanceIdentifier=instance_id)
            print(f"==> Starting '{instance_id}' ...")
    except rds.exceptions.DBInstanceNotFoundFault:
        print(f"==> RDS instance '{instance_id}' not found - skipping start")
        return
    poll_rds_available(rds, instance_id, label=f"start '{instance_id}'", timeout=1800)
    print(f"==> '{instance_id}' is available.")


# ── RDS parameter groups ──────────────────────────────────────────────────────

def get_parameter_group_value(rds, group_name: str, param_name: str) -> str:
    """Return the current ParameterValue for *param_name* in *group_name*, or '' if absent."""
    try:
        pages = rds.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=group_name,
            Filters=[{"Name": "parameter-name", "Values": [param_name]}],
        )
        for page in pages:
            for p in page["Parameters"]:
                if p["ParameterName"] == param_name:
                    return p.get("ParameterValue") or ""
    except Exception:
        pass
    return ""


def ensure_parameter_group(
    rds,
    group_name: str,
    family: str,
    params: dict[str, str],
    apply_methods: dict[str, str] | None = None,
) -> str:
    """Idempotent create-or-update of a DB parameter group.

    Each parameter is applied individually so a non-modifiable parameter skips
    with a warning instead of aborting the entire group update.
    """
    from botocore.exceptions import ClientError as _CE
    try:
        rds.describe_db_parameter_groups(DBParameterGroupName=group_name)
        print(f"==> Parameter group '{group_name}' already exists - skipping create")
    except rds.exceptions.DBParameterGroupNotFoundFault:
        from forgedb.cloudkit import log_create
        log_create("rds.create_db_parameter_group", group_name, {
            "DBParameterGroupName": group_name, "DBParameterGroupFamily": family,
        })
        rds.create_db_parameter_group(
            DBParameterGroupName=group_name,
            DBParameterGroupFamily=family,
            Description=group_name,
        )
        print(f"==> Created parameter group '{group_name}'")

    _am = apply_methods or {}
    applied = skipped = 0
    for k, v in (params or {}).items():
        method = _am.get(k, "pending-reboot")
        try:
            rds.modify_db_parameter_group(
                DBParameterGroupName=group_name,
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



# ── Engine-version helpers ────────────────────────────────────────────────────

def latest_engine_version(rds, engine: str, prefix: str) -> str:
    """Return the latest engine version whose string starts with `prefix`.

    Examples:
        latest_engine_version(rds, "oracle-se2", "19.0.0.0")
        latest_engine_version(rds, "sqlserver-se", "15.00")
        latest_engine_version(rds, "mysql", "8.0")
    """
    versions = rds.describe_db_engine_versions(Engine=engine)["DBEngineVersions"]
    matching = [v for v in versions if v["EngineVersion"].startswith(prefix)]
    if not matching:
        raise ValueError(
            f"No RDS engine versions found for {engine} {prefix!r}. "
            "Check that the engine and prefix are available in your region."
        )
    return sorted(matching, key=lambda v: v["EngineVersion"])[-1]["EngineVersion"]


def latest_oracle_version(rds, major_version: str, engine: str = "oracle-se2") -> str:
    return latest_engine_version(rds, engine, major_version)


def latest_sqlserver_version(rds, major_prefix: str, engine: str = "sqlserver-se") -> str:
    return latest_engine_version(rds, engine, major_prefix)

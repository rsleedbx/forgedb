"""
AWS networking: DB subnet groups, shared LFC and user security groups, ingress rules.

Shared infrastructure (one per VPC, never deleted on teardown):
    {shared}-lfc-vpc-<vpc_suffix>   carries Databricks LFC egress CIDRs
    {shared}-user-vpc-<vpc_suffix>  carries developer /24 CIDRs

where {shared} = SharedNames.arm (default: "forgedb").
"""
from __future__ import annotations

from forgedb.cloudkit.http import cidr_is_covered, collapse_cidrs, my_public_ip
from forgedb.core.names import SharedNames




def shared_subnet_group_name(vpc_id: str, shared: SharedNames) -> str:
    return f"{shared.aws_subnet_grp}-{vpc_id}"


def resolve_subnet_group(
    rds, vpc_id: str, shared: SharedNames,
    subnet_ids: list[str] | None = None,
) -> str:
    """Resolve the DB subnet group to use for RDS provisioning.

    Resolution order:
      1. AWS 'default' group (exists on default VPCs — no action needed).
      2. {shared.aws_subnet_grp}-{vpc_id} if it already exists.
      3. Create {shared.aws_subnet_grp}-{vpc_id} using subnet_ids when provided.
      4. Raise with a helpful error message if none of the above succeed.

    subnet_ids: list from aws.subnet_ids in the cloudkit profile.  Must contain
    at least 2 subnet IDs in different AZs.  When provided, the shared group is
    created automatically on first use.
    """
    try:
        rds.describe_db_subnet_groups(DBSubnetGroupName="default")
        print("==> Using existing 'default' DB subnet group")
        return "default"
    except rds.exceptions.DBSubnetGroupNotFoundFault:
        pass

    shared_name = shared_subnet_group_name(vpc_id, shared)
    try:
        rds.describe_db_subnet_groups(DBSubnetGroupName=shared_name)
        print(f"==> Reusing shared DB subnet group '{shared_name}'")
        return shared_name
    except rds.exceptions.DBSubnetGroupNotFoundFault:
        pass

    # Auto-create when subnet_ids are configured
    if subnet_ids:
        return ensure_db_subnet_group(rds, shared_name, subnet_ids)

    raise SystemExit(
        "No DB subnet group found to use for RDS provisioning.\n"
        "Expected one of:\n"
        f"  - 'default'    AWS default subnet group for the default VPC\n"
        f"  - '{shared_name}'  shared {shared.pfx} group for VPC {vpc_id}\n"
        "\n"
        "Add subnet_ids to ~/.cloudkit/<profile>.json to auto-create:\n"
        '  "aws": {"subnet_ids": ["subnet-aaa", "subnet-bbb", "subnet-ccc"]}\n'
        "\n"
        "Or create manually:\n"
        f"  aws rds create-db-subnet-group \\\n"
        f"    --db-subnet-group-name {shared_name} \\\n"
        f"    --db-subnet-group-description '{shared.pfx} shared group' \\\n"
        f"    --subnet-ids subnet-aaa subnet-bbb subnet-ccc\n"
    )


def ensure_db_subnet_group(rds, group_name: str, subnet_ids: list[str]) -> str:
    """Idempotent create-or-skip. Prefer resolve_subnet_group() in new code."""
    from botocore.exceptions import ClientError as _CE
    try:
        rds.describe_db_subnet_groups(DBSubnetGroupName=group_name)
        print(f"==> DB subnet group '{group_name}' already exists - skipping")
    except rds.exceptions.DBSubnetGroupNotFoundFault:
        if not subnet_ids:
            raise ValueError(
                "aws.subnet_ids must contain >=2 subnet IDs in different AZs to "
                "create an RDS DB subnet group. Add them to ~/.cloudkit/<profile>.json."
            )
        try:
            from forgedb.cloudkit import log_create
            log_create("rds.create_db_subnet_group", group_name, {
                "DBSubnetGroupName": group_name,
                "SubnetIds": subnet_ids,
            })
            rds.create_db_subnet_group(
                DBSubnetGroupName=group_name,
                DBSubnetGroupDescription=f"Shared forgedb subnet group ({group_name})",
                SubnetIds=subnet_ids,
            )
        except _CE as e:
            if "DBSubnetGroupQuotaExceeded" in e.response["Error"]["Code"]:
                raise SystemExit(
                    "AWS account has reached the 50 DB subnet group quota.\n"
                    "List forgedb groups to remove:\n"
                    "  aws rds describe-db-subnet-groups --query "
                    "'DBSubnetGroups[?starts_with(DBSubnetGroupName,`forgedb-`)].DBSubnetGroupName' "
                    "--output text\n"
                    "Or open: https://console.aws.amazon.com/rds/#/subnet-groups"
                ) from None
            raise
        print(f"==> Created DB subnet group '{group_name}'")
    return group_name


def delete_db_subnet_group(rds, group_name: str) -> None:
    """Delete; no-op if already gone or still in use."""
    from botocore.exceptions import ClientError
    from forgedb.cloudkit import log_create
    try:
        log_create("rds.delete_db_subnet_group", group_name, {"DBSubnetGroupName": group_name})
        rds.delete_db_subnet_group(DBSubnetGroupName=group_name)
        print(f"==> Deleted DB subnet group '{group_name}'")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("DBSubnetGroupNotFoundFault", "DBSubnetGroupNotFound"):
            print(f"==> DB subnet group '{group_name}' already gone - skipping")
        else:
            raise


# ── Shared security groups ────────────────────────────────────────────────────

def shared_lfc_sg_name(vpc_id: str, shared: SharedNames) -> str:
    return f"{shared.aws_lfc_sg}-vpc-{vpc_id.split('-')[-1][:8]}"


def shared_user_sg_name(vpc_id: str, shared: SharedNames) -> str:
    return f"{shared.aws_user_sg}-vpc-{vpc_id.split('-')[-1][:8]}"


def _sg_existing_cidrs(ec2, sg_id: str, port: int) -> set[str]:
    """Return the set of CIDRs already allowed on *port* in *sg_id*."""
    try:
        sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    except Exception:
        return set()
    existing: set[str] = set()
    for perm in sg.get("IpPermissions", []):
        if perm.get("IpProtocol") != "tcp":
            continue
        if perm.get("FromPort") != port or perm.get("ToPort") != port:
            continue
        for r in perm.get("IpRanges", []):
            cidr = r.get("CidrIp", "")
            if cidr:
                existing.add(cidr)
    return existing


def prune_redundant_sg_ingress(ec2, sg_id: str, port: int, covering_cidrs: list[str]) -> None:
    """Revoke all ingress rules on *port* covered by a wider CIDR in one batch call."""
    from botocore.exceptions import ClientError
    covering_set = set(covering_cidrs)
    existing = _sg_existing_cidrs(ec2, sg_id, port)
    to_revoke = [
        c for c in existing
        if c not in covering_set and cidr_is_covered(c, covering_cidrs)
    ]
    if not to_revoke:
        return
    try:
        ec2.revoke_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                "IpRanges": [{"CidrIp": c} for c in to_revoke],
            }],
        )
        for c in to_revoke:
            print(f"==> Pruned redundant rule {c} port {port} from SG {sg_id}"
                  f" (covered by wider CIDR)")
    except ClientError as e:
        if "InvalidPermission" in e.response["Error"]["Code"]:
            pass
        else:
            raise


def resolve_user_security_group(
    ec2, vpc_id: str, port: int, shared: SharedNames,
    extra_cidrs: list[str] | None = None,
) -> str:
    """Find or create the shared user SG, ensuring the developer /24 has port access.

    extra_cidrs: additional CIDRs (caller IPs) to also allow on this port.
    Collapses redundant narrow rules covered by a wider supernet in extra_cidrs.
    """
    ip = my_public_ip()
    parts = ip.split(".")
    dev_cidr = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

    name = shared_user_sg_name(vpc_id, shared)
    by_name = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [name]},
                 {"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroups"]

    if by_name:
        sg_id = by_name[0]["GroupId"]
        print(f"==> Reusing shared user security group '{name}' ({sg_id})")
    else:
        from forgedb.cloudkit import log_create
        log_create("ec2.create_security_group", name, {"GroupName": name, "VpcId": vpc_id})
        sg_id = ec2.create_security_group(
            GroupName=name,
            Description=f"{shared.pfx} shared security group for developer /24 CIDR access",
            VpcId=vpc_id,
        )["GroupId"]
        print(f"==> Created shared user security group '{name}' ({sg_id})")

    all_desired = collapse_cidrs([dev_cidr] + list(extra_cidrs or []))
    _sg_authorize_batch(
        ec2, sg_id, port, all_desired,
        desc_fn=lambda c: f"{shared.arm}-developer" if c == dev_cidr else f"{shared.arm}-additional-cidr",
    )
    prune_redundant_sg_ingress(ec2, sg_id, port, all_desired)
    return sg_id


def resolve_lfc_security_group(
    ec2, vpc_id: str, port: int, lfc_cidrs: list[str], shared: SharedNames,
) -> str:
    """Find or create the shared LFC SG, ensuring all LFC egress CIDRs have port access.

    Collapses redundant narrow rules covered by a wider supernet in lfc_cidrs,
    then prunes any pre-existing rules made redundant by the new set.
    """
    name = shared_lfc_sg_name(vpc_id, shared)

    by_name = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [name]},
                 {"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroups"]

    if by_name:
        sg_id = by_name[0]["GroupId"]
        print(f"==> Reusing shared LFC security group '{name}' ({sg_id})")
    else:
        from forgedb.cloudkit import log_create
        log_create("ec2.create_security_group", name, {"GroupName": name, "VpcId": vpc_id})
        sg_id = ec2.create_security_group(
            GroupName=name,
            Description=f"{shared.pfx} shared security group for Databricks LFC egress CIDRs",
            VpcId=vpc_id,
        )["GroupId"]
        print(f"==> Created shared LFC security group '{name}' ({sg_id})")

    desired = collapse_cidrs(lfc_cidrs)
    _sg_authorize_batch(ec2, sg_id, port, desired, desc_fn=lambda _: "databricks-lfc-egress")
    prune_redundant_sg_ingress(ec2, sg_id, port, desired)
    return sg_id


def ensure_security_group(ec2, vpc_id: str, group_name: str) -> str:
    if not vpc_id:
        raise ValueError(
            "aws.vpc_id is required to create a security group. "
            "Add it to ~/.cloudkit/<profile>.json."
        )
    sgs = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [group_name]},
                 {"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroups"]
    if sgs:
        sg_id = sgs[0]["GroupId"]
        print(f"==> Security group '{group_name}' ({sg_id}) already exists - skipping")
        return sg_id
    from forgedb.cloudkit import log_create
    log_create("ec2.create_security_group", group_name, {"GroupName": group_name, "VpcId": vpc_id})
    sg_id = ec2.create_security_group(
        GroupName=group_name, Description=group_name, VpcId=vpc_id
    )["GroupId"]
    print(f"==> Created security group '{group_name}' ({sg_id})")
    return sg_id


def _sg_authorize_batch(
    ec2, sg_id: str, port: int, cidrs: list[str],
    desc_fn: "Callable[[str], str] | None" = None,
) -> None:
    """Add multiple CIDRs to *sg_id* on *port* in one authorize call.

    Skips CIDRs already present (avoids InvalidPermission.Duplicate on the
    whole batch).  desc_fn maps each CIDR to its Description string.
    """
    from botocore.exceptions import ClientError
    from collections.abc import Callable  # noqa: F401 (used in annotation above)
    existing = _sg_existing_cidrs(ec2, sg_id, port)
    to_add = [c for c in cidrs if c not in existing]
    for c in cidrs:
        if c in existing:
            print(f"==> {c} port {port} already in SG {sg_id} - skipping")
    if not to_add:
        return
    ip_ranges = [{"CidrIp": c, "Description": (desc_fn(c) if desc_fn else c)} for c in to_add]
    try:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                "IpRanges": ip_ranges,
            }],
        )
        for c in to_add:
            print(f"==> Added {c} port {port} to SG {sg_id}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "InvalidPermission.Duplicate":
            # Race: another process added one of the CIDRs between our GET and PUT.
            # Fall back to one-at-a-time so the rest still land.
            for c in to_add:
                ensure_sg_ingress(ec2, sg_id, port, c, desc_fn(c) if desc_fn else c)
        else:
            raise


def ensure_sg_ingress(ec2, sg_id: str, port: int, cidr: str, description: str = "") -> None:
    """Idempotent add single TCP ingress rule (fallback; prefer _sg_authorize_batch)."""
    from botocore.exceptions import ClientError
    try:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                "IpRanges": [{"CidrIp": cidr, "Description": description or cidr}],
            }],
        )
        print(f"==> Added {cidr} port {port} to SG {sg_id}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "InvalidPermission.Duplicate":
            print(f"==> {cidr} port {port} already in SG {sg_id} - skipping")
        else:
            raise


def refresh_laptop_firewall_aws(ec2, sg_id: str, port: int, label: str = "") -> str:
    """Add current laptop public IP to the security group. Returns the IP."""
    ip = my_public_ip()
    ensure_sg_ingress(ec2, sg_id, port, f"{ip}/32", label or "my-ip")
    return ip


def delete_security_group(ec2, sg_id: str) -> None:
    from botocore.exceptions import ClientError
    from forgedb.cloudkit import log_create
    try:
        log_create("ec2.delete_security_group", sg_id, {"GroupId": sg_id})
        ec2.delete_security_group(GroupId=sg_id)
        print(f"==> Deleted security group {sg_id}")
    except ClientError as e:
        if "NotFound" in e.response["Error"]["Code"]:
            print(f"==> Security group {sg_id} already gone - skipping")
        else:
            raise


def get_sg_id(ec2, vpc_id: str, group_name: str) -> str:
    sgs = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [group_name]},
                 {"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroups"]
    return sgs[0]["GroupId"] if sgs else ""

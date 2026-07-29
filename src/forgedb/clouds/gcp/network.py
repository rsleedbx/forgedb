"""
GCP Cloud SQL networking: authorized networks (firewall).

refresh_laptop_firewall_gcp ensures the developer /24 is in the instance's
authorized networks. The rule is named '{shared.gcp_fw_developer}' so it
can be updated in place when the /24 changes (e.g. new VPN subnet).
"""
from __future__ import annotations

from forgedb.cloudkit.http import cidr_is_covered, collapse_cidrs, my_public_ip, raise_for_body
from forgedb.clouds.gcp.sql import instance_url, poll_gcp_op
from forgedb.core.names import SharedNames


def refresh_laptop_firewall_gcp(
    gcp, project: str, instance: str, shared: SharedNames,
    extra_cidrs: list[str] | None = None,
) -> str:
    """Ensure the current developer /24 (and any extra CIDRs) are in Cloud SQL
    authorized networks. All changes are applied in a single patch call.

    Redundant narrow CIDRs in extra_cidrs are collapsed before applying.
    Any unmanaged rules (e.g. connect-time /32s added by sqlcli) that are
    covered by a wider desired CIDR are pruned in the same patch call.
    """
    ip = my_public_ip()
    parts = ip.split(".")
    dev_cidr = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

    url = instance_url(project, instance)
    body = raise_for_body(gcp.get(url)).json()
    existing = body.get("settings", {}).get("ipConfiguration", {}).get("authorizedNetworks", [])

    # Build desired entries: developer /24 + any extras (collapse redundant narrow ones)
    collapsed_extras = collapse_cidrs(list(extra_cidrs or []))
    desired: dict[str, str] = {shared.gcp_fw_developer: dev_cidr}
    for i, cidr in enumerate(collapsed_extras):
        desired[f"{shared.gcp_fw_extra}-{i}"] = cidr

    # Check if already current (no prune needed either)
    existing_map = {n.get("name"): n.get("value") for n in existing}
    desired_values = list(desired.values())
    others_raw = [n for n in existing if n.get("name") not in desired]

    # Prune unmanaged rules covered by a wider desired CIDR
    pruned = [n for n in others_raw if cidr_is_covered(n.get("value", ""), desired_values)]
    others  = [n for n in others_raw if not cidr_is_covered(n.get("value", ""), desired_values)]
    for n in pruned:
        print(f"==> Pruning redundant rule '{n.get('name')}' ({n.get('value')}) in '{instance}'"
              f" — covered by wider CIDR")

    already_current = (
        all(existing_map.get(k) == v for k, v in desired.items()) and not pruned
    )
    if already_current:
        print(f"==> authorized networks for '{instance}' already current - skipping")
        return ip

    networks = others + [
        {"value": v, "name": k, "kind": "sql#aclEntry"} for k, v in desired.items()
    ]
    op = raise_for_body(
        gcp.patch(url, json={"settings": {"ipConfiguration": {"authorizedNetworks": networks}}})
    ).json()
    poll_gcp_op(gcp, project, op["name"], label=f"firewall '{instance}'")
    added = ", ".join(f"{k}={v}" for k, v in desired.items())
    print(f"==> Set authorized networks for '{instance}': {added}")
    return ip

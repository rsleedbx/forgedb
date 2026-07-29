"""
Azure NSG rule helpers for VM-hosted databases.

ensure_nsg_rule         - idempotent allow-port rule from a CIDR
check_vm_firewall       - confirm/update NSG rule for the laptop's current IP
"""
from __future__ import annotations

import sys
from typing import Any

import httpx

from forgedb.cloudkit.http import cidr_is_covered, collapse_cidrs, ensure, get_or_none, log_create, my_public_ip, raise_for_body



def ensure_nsg_rule(
    arm: httpx.Client,
    rule_url: str,
    port: int,
    source: str,
    priority: int,
    v: dict,
) -> None:
    ensure(
        arm,
        rule_url,
        {
            "properties": {
                "priority": priority,
                "direction": "Inbound",
                "access": "Allow",
                "protocol": "Tcp",
                "sourceAddressPrefix": source,
                "sourcePortRange": "*",
                "destinationAddressPrefix": "*",
                "destinationPortRange": str(port),
            }
        },
        label=f"NSG rule allow {port} from {source}",
        params=v,
    )


def check_vm_firewall(
    arm: httpx.Client,
    app: Any,
    nsg_rules_url: str,
    db_port: int | str,
    epoch: int,
    extra_cidrs: list[str] | None = None,
) -> str:
    """Batch-update NSG rules for the current laptop IP + extra CIDRs in one PUT.

    db_port may be an int (single port) or a string range like "30000-30063".
    For a range, Azure's destinationPortRange accepts "start-end" natively so
    a single rule per source CIDR covers all ports in the range.

    GET the NSG, merge desired rules into the existing rule list (replacing stale
    entries and pruning narrow rules covered by wider CIDRs), then PUT the whole NSG
    back in a single call.  Returns the current public IP, or "" if no URL given.
    """
    if not nsg_rules_url:
        return ""

    from forgedb.clouds.azure.arm import arm_api_version

    v_nsg = arm_api_version("Microsoft.Network/networkSecurityGroups", arm)
    try:
        ip = my_public_ip()
    except Exception:
        print("    [vm-firewall] could not determine public IP - skipping", file=sys.stderr)
        return ""

    # port_label is used in rule names; port_range_value goes into destinationPortRange.
    port_str = str(db_port)
    is_range = isinstance(db_port, str) and "-" in db_port
    port_label = port_str.replace("-", "_") if is_range else port_str

    suffix = f"-{epoch}" if epoch else ""
    # Priority: ranges get 700, single ports get 800 + (port % 100) as before.
    priority = 700 if is_range else (800 + (int(db_port) % 100))
    collapsed_extras = collapse_cidrs(list(extra_cidrs or []))

    # Build the complete set of rules we want to own, keyed by rule name.
    desired: dict[str, dict[str, Any]] = {}
    my_ip_name = f"Allow-{port_label}-My-IP{suffix}"
    # Only add a dedicated My-IP rule when the laptop IP is NOT already covered
    # by one of the extra CIDRs (e.g. 203.0.113.10 is inside 203.0.113.0/24).
    ip_covered_by_extras = cidr_is_covered(f"{ip}/32", collapsed_extras)
    if not ip_covered_by_extras:
        desired[my_ip_name] = {
            "name": my_ip_name,
            "properties": {
                "priority": priority, "direction": "Inbound", "access": "Allow",
                "protocol": "Tcp", "sourceAddressPrefix": f"{ip}/32",
                "sourcePortRange": "*", "destinationAddressPrefix": "*",
                "destinationPortRange": port_str,
            },
        }
    for i, cidr in enumerate(collapsed_extras):
        name = f"Allow-{port_label}-Additional-{i}{suffix}"
        desired[name] = {
            "name": name,
            "properties": {
                "priority": priority + 1 + i, "direction": "Inbound", "access": "Allow",
                "protocol": "Tcp", "sourceAddressPrefix": cidr,
                "sourcePortRange": "*", "destinationAddressPrefix": "*",
                "destinationPortRange": port_str,
            },
        }

    # When the laptop IP is already inside an extra CIDR, no need to include
    # the /32 separately — the extras alone cover the full desired set.
    all_desired_cidrs = (
        collapsed_extras
        if ip_covered_by_extras
        else collapse_cidrs([f"{ip}/32"] + collapsed_extras)
    )

    # GET the NSG (parent of the securityRules collection).
    nsg_url = nsg_rules_url.rsplit("/securityRules", 1)[0]
    nsg = get_or_none(arm, nsg_url, params=v_nsg)
    if nsg is None:
        print("    [vm-firewall] could not fetch NSG - skipping", file=sys.stderr)
        return ip

    existing_rules: list[dict[str, Any]] = nsg.get("properties", {}).get("securityRules", [])

    # Merge: retain unrelated rules; drop managed names (will be re-added from
    # desired); prune narrow rules for this exact destinationPortRange covered
    # by a wider desired CIDR.
    merged: list[dict[str, Any]] = []
    pruned: list[str] = []
    for rule in existing_rules:
        name: str = rule.get("name", "")
        if name in desired:
            continue  # replaced below
        props = rule.get("properties", {})
        if props.get("direction") == "Inbound" and props.get("access") == "Allow":
            dest_range = props.get("destinationPortRange", "")
            if dest_range == port_str:
                src = props.get("sourceAddressPrefix", "")
                if src and cidr_is_covered(src, all_desired_cidrs):
                    pruned.append(f"'{name}' ({src})")
                    continue
        merged.append(rule)

    # Check which desired rules are already correct so we can report accurately.
    confirmed: list[str] = []
    changes: list[str] = []
    for name, rule in desired.items():
        new_src: str = rule["properties"]["sourceAddressPrefix"]
        old = next((r for r in existing_rules if r.get("name") == name), None)
        if old and old.get("properties", {}).get("sourceAddressPrefix") == new_src:
            confirmed.append(f"{name} -> {new_src}")
        else:
            verb = "updated" if old else "added"
            changes.append(f"{name} ({new_src}) [{verb}]")
        merged.append(rule)

    if not changes and not pruned:
        print(f"==> NSG port {port_str}: {len(confirmed)} rules already up-to-date")
        return ip

    # Single PUT to NSG with the full merged securityRules list.
    nsg_body: dict[str, Any] = {
        "location": nsg.get("location", ""),
        "properties": {**nsg.get("properties", {}), "securityRules": merged},
    }
    log_create("PUT", nsg_url, {"securityRules": f"[{len(merged)} rules, {len(changes)} changed]"})
    raise_for_body(arm.put(nsg_url, params=v_nsg, json=nsg_body))
    if confirmed:
        print(f"==> NSG port {port_str}: {len(confirmed)} rules unchanged, {len(changes)} changed"
              + (f", {len(pruned)} pruned" if pruned else ""))
    for msg in changes:
        print(f"==> NSG rule {msg}")
    for msg in pruned:
        print(f"==> NSG pruned {msg} — covered by wider CIDR")
    return ip

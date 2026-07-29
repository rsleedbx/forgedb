"""
Azure networking: subnets, private endpoints, private DNS A records, MI subnet delegation.

All helpers integrate with cloudkit.http.ResourcePlan so teardown happens in
LIFO order via plan.destroy().
"""
from __future__ import annotations

import ipaddress
from typing import Any

from forgedb.cloudkit.http import (
    ResourcePlan,
    delete_resource,
    done_when,
    get_or_none,
    log_create,
    poll_until,
    raise_for_body,
)
from forgedb.clouds.azure.arm import arm_api_version


def ensure_subnet(
    arm: Any,
    plan: ResourcePlan,
    *,
    vnet_url: str,
    subnet_name: str,
    cidr: str,
    label: str,
    params: dict,
) -> str:
    """Idempotent PE-subnet ensure. Returns the subnet URL to wire the PE to.

    Azure rejects a PUT for a new subnet whose CIDR overlaps any existing subnet
    (NetcfgSubnetRangesOverlap). This helper checks first:
      - Exact name match: normal PUT (idempotent).
      - Overlapping CIDR with different name: reuse that subnet's URL, skip PUT.
      - No overlap: create normally.
    """
    desired = ipaddress.ip_network(cidr, strict=False)
    subnet_url = f"{vnet_url}/subnets/{subnet_name}"

    if not plan.destroying:
        resp = arm.get(f"{vnet_url}/subnets", params=params)
        if resp.is_success:
            for s in resp.json().get("value", []):
                existing_name = s["name"]
                existing_cidr = s.get("properties", {}).get("addressPrefix", "")
                if existing_name == subnet_name:
                    break
                try:
                    existing_net = ipaddress.ip_network(existing_cidr, strict=False)
                except ValueError:
                    continue
                if desired.overlaps(existing_net):
                    print(
                        f"==> {label}: CIDR {cidr} overlaps existing subnet "
                        f"'{existing_name}' ({existing_cidr}) - reusing it"
                    )
                    return f"{vnet_url}/subnets/{existing_name}"

    plan.ensure(
        arm,
        subnet_url,
        {
            "properties": {
                "addressPrefix": cidr,
                "privateEndpointNetworkPolicies": "Disabled",
            }
        },
        label=label,
        params=params,
    )
    return subnet_url


def ensure_private_endpoint(
    arm: Any,
    plan: ResourcePlan,
    *,
    pe_url: str,
    label: str,
    location: str,
    server_url: str,
    server_params: dict,
    subnet_url: str,
    subnet_params: dict,
    connection_name: str,
    group_id: str,
    params: dict,
) -> None:
    """Idempotent Private Endpoint create-or-skip with teardown registration.

    group_id - one of "mysqlServer", "postgresqlServer", "sqlServer", "managedInstance".
    """
    def _delete() -> None:
        delete_resource(arm, pe_url, label=label, params=params)

    plan.register(label, _delete)

    if plan.destroying:
        return
    if get_or_none(arm, pe_url, params=params) is not None:
        print(f"==> {label} already exists - skipping")
        return

    subnet_id = raise_for_body(arm.get(subnet_url, params=subnet_params)).json()["id"]
    server_id = raise_for_body(arm.get(server_url, params=server_params)).json()["id"]

    body: dict[str, Any] = {
        "location": location,
        "properties": {
            "subnet": {"id": subnet_id},
            "privateLinkServiceConnections": [
                {
                    "name": connection_name,
                    "properties": {
                        "privateLinkServiceId": server_id,
                        "groupIds": [group_id],
                    },
                }
            ],
        },
    }
    log_create("PUT", pe_url, body)
    r = raise_for_body(arm.put(pe_url, json=body, params=params))
    if r.status_code == 202:
        poll_until(
            lambda: raise_for_body(arm.get(pe_url, params=params)).json(),
            done_when("properties.provisioningState", "Succeeded"),
            timeout=900,
            label=label,
            progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
        )
    else:
        print(f"==> Created {label}")


def ensure_dns_a_record(
    arm: Any,
    plan: ResourcePlan,
    *,
    a_record_url: str,
    pe_url: str,
    label: str,
    v_net: dict,
    v_dns: dict,
) -> None:
    """Idempotent private-DNS A record pointing at a PE's NIC private IP."""
    def _delete() -> None:
        delete_resource(arm, a_record_url, label=label, params=v_dns)

    plan.register(label, _delete)

    if plan.destroying:
        return
    if get_or_none(arm, a_record_url, params=v_dns) is not None:
        print(f"==> {label} already exists - skipping")
        return

    pe = poll_until(
        lambda: raise_for_body(arm.get(pe_url, params=v_net)).json(),
        done_when("properties.provisioningState", "Succeeded"),
        timeout=900,
        label=f"{label} (waiting for PE)",
        progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
    )

    nic_id = pe["properties"]["networkInterfaces"][0]["id"]
    nic = raise_for_body(arm.get(nic_id, params=v_net)).json()
    private_ip = nic["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"]

    body: dict[str, Any] = {
        "properties": {"ttl": 300, "aRecords": [{"ipv4Address": private_ip}]}
    }
    log_create("PUT", a_record_url, body)
    raise_for_body(arm.put(a_record_url, json=body, params=v_dns))
    print(f"==> Created {label} -> {private_ip}")


def _mi_base_urls(vnet_url: str, subnet_name: str) -> tuple[str, str, str]:
    """Extract subscription ID, resource group, and base URL from a VNet URL."""
    parts = vnet_url.split("/")
    sub_id = parts[parts.index("subscriptions") + 1]
    rg_name = parts[parts.index("resourceGroups") + 1]
    base = f"/subscriptions/{sub_id}/resourceGroups/{rg_name}/providers/Microsoft.Network"
    return sub_id, rg_name, base


def _ensure_mi_nsg(arm: Any, vnet_url: str, subnet_name: str, location: str) -> str:
    """Create an empty NSG for the MI subnet if it doesn't already exist.

    Azure SQL MI requires an NSG attached to its subnet before provisioning.
    MI injects its own intent policy rules into the NSG automatically.
    Returns the NSG resource ID.
    """
    _, _, base = _mi_base_urls(vnet_url, subnet_name)
    nsg_name = f"{subnet_name}-nsg"
    nsg_url = f"{base}/networkSecurityGroups/{nsg_name}"
    v_nsg = arm_api_version("Microsoft.Network/networkSecurityGroups", arm)
    existing = get_or_none(arm, nsg_url, params=v_nsg)
    if existing:
        print(f"==> NSG '{nsg_name}' already exists - reusing")
        return existing["id"]
    body: dict[str, Any] = {"location": location, "properties": {}}
    log_create("PUT", nsg_url, body)
    nsg = raise_for_body(arm.put(nsg_url, json=body, params=v_nsg)).json()
    print(f"==> Created NSG '{nsg_name}'")
    return nsg["id"]


def _ensure_mi_route_table(arm: Any, vnet_url: str, subnet_name: str, location: str) -> str:
    """Create a Route Table with 0.0.0.0/0 → Internet for the MI subnet.

    Azure SQL MI requires a Route Table attached to its subnet. The single
    required route sends all traffic to the Internet next-hop so MI can reach
    Azure management endpoints. MI's network intent policy enforces its own
    management routes on top of this.
    Returns the Route Table resource ID.
    """
    _, _, base = _mi_base_urls(vnet_url, subnet_name)
    rt_name = f"{subnet_name}-rt"
    rt_url = f"{base}/routeTables/{rt_name}"
    v_rt = arm_api_version("Microsoft.Network/routeTables", arm)
    existing = get_or_none(arm, rt_url, params=v_rt)
    if existing:
        print(f"==> Route Table '{rt_name}' already exists - reusing")
        return existing["id"]
    body: dict[str, Any] = {
        "location": location,
        "properties": {
            "routes": [
                {
                    "name": "default-internet",
                    "properties": {
                        "addressPrefix": "0.0.0.0/0",
                        "nextHopType": "Internet",
                    },
                }
            ]
        },
    }
    log_create("PUT", rt_url, body)
    rt = raise_for_body(arm.put(rt_url, json=body, params=v_rt)).json()
    print(f"==> Created Route Table '{rt_name}' (0.0.0.0/0 → Internet)")
    return rt["id"]


def ensure_mi_subnet(
    arm: Any,
    *,
    vnet_url: str,
    subnet_name: str,
    cidr: str,
    location: str,
    params: dict,
) -> str:
    """Ensure a subnet delegated to Microsoft.Sql/managedInstances with NSG and Route Table.

    Returns the subnet resource ID (use as subnetId in the MI body).
    Azure SQL Managed Instance requires all three before provisioning starts:
      - addressPrefix: /27 recommended, /28 minimum
      - delegation: Microsoft.Sql/managedInstances
      - NSG attached (MI injects its own intent policy rules into it)
      - Route Table with 0.0.0.0/0 → Internet
    """
    nsg_id = _ensure_mi_nsg(arm, vnet_url, subnet_name, location)
    rt_id = _ensure_mi_route_table(arm, vnet_url, subnet_name, location)

    subnet_url = f"{vnet_url}/subnets/{subnet_name}"
    existing = get_or_none(arm, subnet_url, params=params)
    if existing:
        props = existing.get("properties", {})
        delegations = [
            d.get("properties", {}).get("serviceName", "")
            for d in props.get("delegations", [])
        ]
        has_nsg = bool((props.get("networkSecurityGroup") or {}).get("id"))
        has_rt = bool((props.get("routeTable") or {}).get("id"))
        if "Microsoft.Sql/managedInstances" in delegations and has_nsg and has_rt:
            print(f"==> MI subnet '{subnet_name}' already exists with delegation, NSG, and route table - reusing")
            return existing["id"]
        # Preserve existing CIDR — Azure rejects address-prefix changes on existing subnets.
        cidr = props.get("addressPrefix", cidr)
        print(f"==> MI subnet '{subnet_name}' exists ({cidr}) - ensuring delegation, NSG, and route table")

    body: dict[str, Any] = {
        "properties": {
            "addressPrefix": cidr,
            "networkSecurityGroup": {"id": nsg_id},
            "routeTable": {"id": rt_id},
            "delegations": [
                {
                    "name": "mi-delegation",
                    "properties": {"serviceName": "Microsoft.Sql/managedInstances"},
                }
            ],
        }
    }
    log_create("PUT", subnet_url, body)
    raise_for_body(arm.put(subnet_url, json=body, params=params))
    sub = raise_for_body(arm.get(subnet_url, params=params)).json()
    print(f"==> Ensured MI subnet '{subnet_name}' ({cidr}) with delegation, NSG, and route table")
    return sub["id"]

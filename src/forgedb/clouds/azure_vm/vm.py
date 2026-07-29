"""
Azure VM provisioning (public IP + NIC + VM + NSG association).

The order matters: NSG is attached to the NIC at creation time, then the
public IP is associated after the VM is ready - Azure Policy refuses a NIC+PIP
combination without an NSG.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any

import httpx

from forgedb.cloudkit.http import (
    done_when,
    ensure,
    get_or_none,
    patch_resource,
    poll_until,
    raise_for_body,
)
from forgedb.cloudkit.tags import KEY_MANAGED_BY, MANAGED_BY
from forgedb.clouds.azure.arm import arm_api_version
from forgedb.clouds.azure_vm.nsg import check_vm_firewall, ensure_nsg_rule
VM_ADMIN_USER = "azureuser"
VM_SIZE_DEFAULT = "Standard_B2s"

IMAGE_REFS: dict[str, dict] = {
    "Ubuntu2204": {
        "publisher": "Canonical",
        "offer": "0001-com-ubuntu-server-jammy",
        "sku": "22_04-lts-gen2",
        "version": "latest",
    },
    "Ubuntu2404": {
        "publisher": "Canonical",
        "offer": "ubuntu-24_04-lts",
        "sku": "server",
        "version": "latest",
    },
}


@dataclass(frozen=True)
class VmNames:
    vm_name: str
    pip_name: str
    nic_name: str
    internal_dns: str
    public_fqdn: str


_VM_NAME_MAX = 63  # Azure domainNameLabel and Linux computerName limit


def vm_names(arm_prefix: str, svc_short: str, location: str, epoch: int) -> VmNames:
    """svc_short is one of 'mysql', 'pg', 'sql'.

    ``location`` is normalised (hyphens stripped) to keep the name valid as an
    Azure DNS label; e.g. ``eastus`` stays ``eastus``, a future ``us-east-2``
    becomes ``useast2``.
    """
    loc = location.replace("-", "")
    vm = f"{arm_prefix}-{svc_short}-vm-{loc}-{epoch}"
    if len(vm) > _VM_NAME_MAX:
        raise SystemExit(
            f"VM name '{vm}' is {len(vm)} chars — exceeds Azure's {_VM_NAME_MAX}-char limit. "
            "Shorten your user prefix or choose a shorter region."
        )
    return VmNames(
        vm_name=vm,
        pip_name=f"{vm}-pip",
        nic_name=f"{vm}-nic",
        internal_dns=f"{vm}.internal.cloudapp.net",
        public_fqdn=f"{vm}.{location}.cloudapp.azure.com",
    )


def _lookup_nsg_id(arm: httpx.Client, net: str, app: Any, v_nsg: dict,
                   location: str = "") -> str:
    """Return the ARM resource ID of the NSG to attach to the VM NIC.

    Azure Policy requires every NIC with a public IP to have an NSG attached at
    the NIC level.  If ``app.nsg_name`` is set, that NSG is looked up (it must
    already exist).  If ``app.nsg_name`` is unset, a default NSG named
    ``forgedb-nsg`` is auto-created in the same resource group so the policy
    requirement is always satisfied transparently.
    """
    nsg_name = app.nsg_name if app.nsg_name else "forgedb-nsg"
    nsg_url  = f"{net}/networkSecurityGroups/{nsg_name}"
    nsg_resp = get_or_none(arm, nsg_url, params=v_nsg)
    if nsg_resp:
        return nsg_resp.get("id", "")

    if app.nsg_name:
        # Caller explicitly requested an NSG that doesn't exist — warn only.
        print(
            f"    [vm] WARNING: NSG '{app.nsg_name}' not found - skipping NSG association",
            file=sys.stderr,
        )
        return ""

    # Auto-create default NSG to satisfy the Azure Policy requirement.
    body: dict = {"location": location} if location else {}
    ensure(arm, nsg_url, body, label=f"NSG '{nsg_name}'", params=v_nsg)
    # Poll until NSG provisioning completes before we try to attach it to a NIC.
    poll_until(
        lambda: raise_for_body(arm.get(nsg_url, params=v_nsg)).json(),
        done_when("properties.provisioningState", "Succeeded"),
        label=f"NSG '{nsg_name}' provisioning",
    )
    nsg_id = raise_for_body(arm.get(nsg_url, params=v_nsg)).json().get("id", "")
    print(f"==> Default NSG '{nsg_name}' ready")
    return nsg_id


def _associate_pip_to_nic(
    arm: httpx.Client,
    nic_url: str,
    pip_url: str,
    nsg_id: str,
    v_nic: dict,
    v_pip: dict,
    pip_name: str,
) -> None:
    """Attach NSG then public IP to the NIC.

    Azure Policy "Denies NICs with Public IPs without NSG attached" requires
    the NSG to be present on the NIC BEFORE associating a public IP.  A single
    PUT with both NSG + PIP is still rejected because the policy evaluates the
    *before* state.  Two sequential PUTs are required:
      1. Attach NSG to NIC (no PIP yet).
      2. Attach PIP to NIC (NSG now satisfies the policy check).
    """
    pip_id   = raise_for_body(arm.get(pip_url, params=v_pip)).json().get("id", "")
    nic_body = raise_for_body(arm.get(nic_url, params=v_nic)).json()
    ip_cfgs  = nic_body.get("properties", {}).get("ipConfigurations", [])

    pip_current = next(
        (ic.get("properties", {}).get("publicIPAddress", {}).get("id") for ic in ip_cfgs),
        "",
    )
    nsg_current = nic_body.get("properties", {}).get("networkSecurityGroup", {}).get("id", "")

    if pip_current == pip_id and not (nsg_id and nsg_current != nsg_id):
        print(f"==> Public IP '{pip_name}' already associated - skipping")
        return

    # Step 1: attach NSG first (required by policy before PIP can be associated)
    if nsg_id and nsg_current != nsg_id:
        nic_body.setdefault("properties", {})["networkSecurityGroup"] = {"id": nsg_id}
        raise_for_body(arm.put(nic_url, params=v_nic, json=nic_body))
        print(f"==> Attached NSG to NIC (policy pre-condition)")
        # Poll until NIC update is complete before attempting to attach the PIP.
        # A concurrent PUT while NIC is still in Updating state returns 409.
        poll_until(
            lambda: raise_for_body(arm.get(nic_url, params=v_nic)).json(),
            done_when("properties.provisioningState", "Succeeded"),
            label="NIC NSG update",
        )
        # Re-fetch NIC body so ipConfigurations ETag is current
        nic_body = raise_for_body(arm.get(nic_url, params=v_nic)).json()
        ip_cfgs  = nic_body.get("properties", {}).get("ipConfigurations", [])

    # Step 2: now associate the public IP
    if pip_current != pip_id and ip_cfgs:
        ip_cfgs[0].setdefault("properties", {})["publicIPAddress"] = {"id": pip_id}
        nic_body["properties"]["ipConfigurations"] = ip_cfgs
        raise_for_body(arm.put(nic_url, params=v_nic, json=nic_body))
        print(f"==> Associated public IP '{pip_name}' with NIC")


def _apply_arm_tags(
    arm: httpx.Client,
    url: str,
    tags: dict[str, str] | None,
    label: str,
    params: dict,
) -> None:
    """Patch tags onto an existing ARM resource that was created without them."""
    if not tags:
        return
    existing = get_or_none(arm, url, params=params)
    if existing is None:
        return
    current = existing.get("tags") or {}
    if current.get(KEY_MANAGED_BY) == MANAGED_BY:
        return
    patch_resource(arm, url, {"tags": tags}, label=f"{label} tags", params=params)


def ensure_vm_base(
    arm: httpx.Client,
    azure: Any,
    app: Any,
    vnet_name: str,
    names: VmNames,
    db_port: int,
    admin_password: str,
    *,
    vm_size: str | None = None,
    data_disk: dict | None = None,
    extra_cidrs: list[str] | None = None,
    subnet_name: str = "",
    skip_firewall: bool = False,
    ssh_public_key: str = "",
    image_ref: str = "Ubuntu2204",
    tags: dict[str, str] | None = None,
    os_disk_gb: int = 128,
) -> None:
    """Idempotently provision public IP, NIC, VM, and NSG inbound rules.

    subnet_name: name of the subnet within vnet_name to use for the NIC.
        Falls back to app.vm_subnet_name for backward compatibility, then
        "{arm}-vm-subnet" which is the CONVENTION-derived default.
    """
    base = (
        f"/subscriptions/{azure.subscription_id}"
        f"/resourceGroups/{azure.resource_group}/providers"
    )
    net = f"{base}/Microsoft.Network"
    comp = f"{base}/Microsoft.Compute"

    v_comp = arm_api_version("Microsoft.Compute/virtualMachines", arm)
    v_pip = arm_api_version("Microsoft.Network/publicIPAddresses", arm)
    v_nic = arm_api_version("Microsoft.Network/networkInterfaces", arm)
    v_nsg = arm_api_version("Microsoft.Network/networkSecurityGroups", arm)

    pip_url = f"{net}/publicIPAddresses/{names.pip_name}"
    nic_url = f"{net}/networkInterfaces/{names.nic_name}"
    vm_url  = f"{comp}/virtualMachines/{names.vm_name}"

    # Ensure the shared VNet exists (azure_vm is the only provider that may run
    # without a prior MySQL/PostgreSQL/SQL Server setup that would have created it).
    vnet_url = f"{net}/virtualNetworks/{vnet_name}"
    ensure(
        arm, vnet_url,
        {"location": azure.location,
         "properties": {"addressSpace": {"addressPrefixes": ["10.10.0.0/16"]}}},
        label=f"VNet '{vnet_name}'",
        params=v_pip,
    )

    # Resolve subnet name: explicit arg > legacy settings field > CONVENTION default
    effective_subnet = subnet_name or getattr(app, "vm_subnet_name", "") or f"{vnet_name.replace('-vnet', '')}-vm-subnet"
    subnet_url = f"{vnet_url}/subnets/{effective_subnet}"
    ensure(
        arm, subnet_url,
        {"properties": {"addressPrefix": app.vm_subnet_cidr}},
        label=f"subnet '{effective_subnet}'",
        params=v_pip,
    )
    subnet_id = raise_for_body(arm.get(subnet_url, params=v_pip)).json().get("id", "")

    nsg_id = _lookup_nsg_id(arm, net, app, v_nsg, location=azure.location)

    # 1. Public IP
    pip_body: dict = {
        "location": azure.location,
        "sku": {"name": "Standard"},
        "properties": {
            "publicIPAllocationMethod": "Static",
            "dnsSettings": {"domainNameLabel": names.vm_name},
        },
    }
    if tags:
        pip_body["tags"] = tags
    ensure(
        arm, pip_url,
        pip_body,
        label=f"public IP '{names.pip_name}'",
        params=v_pip,
    )
    _apply_arm_tags(arm, pip_url, tags, f"public IP '{names.pip_name}'", v_pip)
    poll_until(
        lambda: raise_for_body(arm.get(pip_url, params=v_pip)).json(),
        done_when("properties.provisioningState", "Succeeded"),
        label=f"public IP '{names.pip_name}' provisioning",
        progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
    )

    # 2. NIC (NSG attached BEFORE public IP per Azure Policy)
    nic_props: dict = {
        "ipConfigurations": [
            {
                "name": "ipconfig1",
                "properties": {
                    "subnet": {"id": subnet_id},
                    "privateIPAllocationMethod": "Dynamic",
                },
            }
        ],
    }
    if nsg_id:
        nic_props["networkSecurityGroup"] = {"id": nsg_id}
    nic_body: dict = {"location": azure.location, "properties": nic_props}
    if tags:
        nic_body["tags"] = tags
    ensure(
        arm, nic_url,
        nic_body,
        label=f"NIC '{names.nic_name}'",
        params=v_nic,
    )
    _apply_arm_tags(arm, nic_url, tags, f"NIC '{names.nic_name}'", v_nic)
    nic_id = raise_for_body(arm.get(nic_url, params=v_nic)).json().get("id", "")

    # 3. VM
    storage_profile: dict = {
        "imageReference": IMAGE_REFS.get(image_ref, IMAGE_REFS["Ubuntu2204"]),
        # Auto-delete the managed OS disk when the VM is deleted.
        "osDisk": {"createOption": "FromImage", "deleteOption": "Delete",
                   "diskSizeGB": os_disk_gb},
    }
    if data_disk:
        storage_profile["dataDisks"] = [data_disk]
    vm_body: dict = {
        "location": azure.location,
        "properties": {
            "hardwareProfile": {"vmSize": vm_size or VM_SIZE_DEFAULT},
            "storageProfile": storage_profile,
            "osProfile": {
                "computerName": names.vm_name,
                "adminUsername": VM_ADMIN_USER,
                "adminPassword": admin_password,
                "linuxConfiguration": {
                    "disablePasswordAuthentication": bool(ssh_public_key),
                    **({"ssh": {"publicKeys": [
                        {"path": f"/home/{VM_ADMIN_USER}/.ssh/authorized_keys",
                         "keyData": ssh_public_key}
                    ]}} if ssh_public_key else {}),
                },
            },
            "networkProfile": {
                "networkInterfaces": [{"id": nic_id, "properties": {"primary": True}}]
            },
        },
    }
    if tags:
        vm_body["tags"] = tags
    ensure(
        arm, vm_url,
        vm_body,
        label=f"VM '{names.vm_name}'",
        params=v_comp,
    )
    _apply_arm_tags(arm, vm_url, tags, f"VM '{names.vm_name}'", v_comp)
    poll_until(
        lambda: raise_for_body(arm.get(vm_url, params=v_comp)).json(),
        done_when("properties.provisioningState", "Succeeded"),
        label=f"VM '{names.vm_name}' provisioning",
        progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
    )

    # 4. Associate public IP with NIC (attach NSG + PIP atomically)
    _associate_pip_to_nic(arm, nic_url, pip_url, nsg_id, v_nic, v_pip, names.pip_name)

    # 5. NSG rules — use app.nsg_name if set, otherwise fall back to the
    # auto-created default NSG so rules are always applied.
    effective_nsg = app.nsg_name if app.nsg_name else ("forgedb-nsg" if nsg_id else "")
    if effective_nsg:
        nsg_rules = f"{net}/networkSecurityGroups/{effective_nsg}/securityRules"
        ensure_nsg_rule(
            arm, f"{nsg_rules}/Allow-{db_port}-Inbound",
            db_port, "VirtualNetwork", 1000 + (db_port % 1000), v_nsg,
        )
        if not skip_firewall:
            # Open db_port (typically SSH 22) to the laptop /32 plus any extra_cidrs
            # supplied by the caller.  Callers that want laptop-only access pass
            # extra_cidrs=None (default).
            check_vm_firewall(arm, app, nsg_rules, db_port, epoch=0,
                              extra_cidrs=extra_cidrs)

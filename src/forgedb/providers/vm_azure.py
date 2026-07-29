"""
forgedb.providers.vm_azure — Provision a plain Ubuntu VM on Azure + install Podman.

This provider is the *compute layer only*.  It does NOT install any database.
After setup, the VM is reachable via SSH and has Podman running as a rootful
daemon.  The resulting vm-blob can be passed to ``forgedb mysql podman --vm``
(or any other engine) to install a database container on the VM.

Lifecycle
---------
    forgedb vm azure setup                          # provision VM + Podman
    forgedb mysql podman setup --vm <name>          # install MySQL container
    forgedb mysql podman teardown --server <name>
    forgedb vm azure teardown --server <name>       # destroy VM

VM secret naming
----------------
VM secrets follow the same ``db_names()`` convention as database secrets, using
the service short name ``vmp`` (VM + Podman):

    robert-lee-vmp-centralus-1779207800

This places VM secrets alongside database secrets in
``~/.forgedb2/secrets/<scope>/``.  The VM resource in Azure still uses
``vm_names()`` (which embeds ``-vm-``) to ensure no collision with Azure Flex names.

Reuse
-----
A single VM can host multiple databases simultaneously:

    forgedb mysql podman setup --vm robert-lee-vmp-centralus-1779207800
    forgedb postgres podman setup --vm robert-lee-vmp-centralus-1779207800
"""
from __future__ import annotations

from typing import Any

from forgedb.cloudkit import arm_client, delete_resource
from forgedb.cloudkit.http import parse_extra_cidrs
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_azure_tags, remove_after_date
from forgedb.clouds.azure.arm import arm_api_version, ensure_resource_group, require_azure_cfg
from forgedb.clouds.azure_vm.nsg import check_vm_firewall
from forgedb.clouds.azure_vm.ssh import find_ssh_keypair
from forgedb.clouds.azure_vm.vm import VmNames, ensure_vm_base, vm_names
from forgedb.container.remote_setup import setup_remote as _install_podman
from forgedb.cloudkit.identity import discover_user_prefix
from forgedb.core import local_secrets as lsec
from forgedb.core import sizing
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.container.hosts import PORT_RANGE_STR as _PORT_RANGE_STR


_VM_SVC_SHORT = "vmp"   # service short name for Podman VMs; used in both vm_names() and db_names()


def setup(
    cfg: object,
    epoch_pin: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    disk_gb: int = 128,
    additional_cidrs: str = "",
    ssh_port: int = 22,
) -> dict:
    """Provision an Azure Ubuntu VM and install Podman on it.

    Returns the vm-blob dict (also written to ~/.forgedb2/secrets/<scope>/).
    """
    require_azure_cfg(cfg)

    spec = sizing.resolve(size, cloud="azure", db_type="mysql",
                          cpu=cpu, ram_gb=ram_gb)

    with open_state(cfg, cloud="azure") as state:
        epoch, _pfx = state.init_run(epoch_pin, cfg)
        s           = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        user_prefix = discover_user_prefix(cfg, cloud_hint="azure")
        scope       = resolve_local_scope(cfg)
        # Azure resource names (VM, NIC, PIP) use vm_names() — the -vm- segment
        # prevents collision with Azure Flex server names in the same region.
        names: VmNames = vm_names(user_prefix, _VM_SVC_SHORT, cfg.azure.location, epoch)
        # Secret key = Azure VM resource name so secret key, Podman connection
        # name, and Azure resource name are all the same string.
        vm_instance_id = names.vm_name

        vm_admin_pw = (state.get(f"{epoch}/podman_vm_admin_password") or "")[:72]
        if not vm_admin_pw:
            vm_admin_pw = gen_password()[:72]
            state.put(f"{epoch}/podman_vm_admin_password", vm_admin_pw)

        ssh_pubkey, ssh_privkey = find_ssh_keypair()

        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        tags = build_azure_tags(cfg, name=names.vm_name, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)

    extra_cidrs = parse_extra_cidrs(additional_cidrs)
    nsg_name = cfg.app.nsg_name if cfg.app.nsg_name else "forgedb-nsg"

    with arm_client() as arm:
            ensure_resource_group(arm, cfg.azure.subscription_id,
                                  cfg.azure.resource_group, cfg.azure.location,
                                  tags=tags)

            ensure_vm_base(
                arm, cfg.azure, cfg.app, s.vnet, names,
                db_port=ssh_port,          # NSG rule: Allow-22-Inbound
                admin_password=vm_admin_pw,
                vm_size=sizing.azure_vm_size(spec),
                data_disk=None,
                extra_cidrs=extra_cidrs,
                subnet_name=s.vm_subnet,
                ssh_public_key=ssh_pubkey,
                image_ref="Ubuntu2404",
                tags=tags,
                os_disk_gb=disk_gb,
            )

            # Refresh the database port range rule in the same NSG so both SSH
            # and DB ports are updated whenever this command is re-run (e.g. after
            # a laptop IP change due to VPN or network switch).
            nsg_rules_url = (
                f"/subscriptions/{cfg.azure.subscription_id}"
                f"/resourceGroups/{cfg.azure.resource_group}"
                f"/providers/Microsoft.Network"
                f"/networkSecurityGroups/{nsg_name}/securityRules"
            )
            check_vm_firewall(arm, cfg.app, nsg_rules_url, _PORT_RANGE_STR,
                              epoch=0, extra_cidrs=extra_cidrs)

    public_fqdn = names.public_fqdn
    print(f"==> VM ready at {public_fqdn}")

    print(f"==> Installing Podman on {public_fqdn} ...")
    _install_podman(
        public_fqdn,
        user="azureuser",
        key_path=ssh_privkey or None,
        rootful=True,   # rootful required for DB2/Informix and matches native Podman Machine
    )

    blob: dict[str, Any] = {
        "instance_id":       vm_instance_id,
        "name":              vm_instance_id,       # display alias (same as instance_id)
        "vm_name":           names.vm_name,        # Azure resource name
        "db_type":           "vmp",                # identifies blob as a VM secret in lsec
        "cloud":             "azure",
        "host":              public_fqdn,
        "internal_host":     names.internal_dns,
        "user":              "azureuser",
        "key_path":          ssh_privkey,
        "podman":            True,
        "epoch":             epoch,
        "remove_after":      remove_after,
        "resource_group":    cfg.azure.resource_group,
        "subscription_id":   cfg.azure.subscription_id,
        "location":          cfg.azure.location,
        "nsg_name":          cfg.app.nsg_name if cfg.app.nsg_name else "forgedb-nsg",
    }
    lsec.write(scope, vm_instance_id, blob)
    print()
    print("=" * 60)
    print(f"  Secret:   {vm_instance_id}")
    print(f"  VM:       {names.vm_name}")
    print(f"  Host:     {public_fqdn}")
    print(f"  Podman:   ready (rootful)")
    print()
    print("  Install a database container:")
    print(f"    forgedb mysql podman setup --vm {vm_instance_id}")
    print(f"    forgedb postgres podman setup --vm {vm_instance_id}")
    print("=" * 60)
    return blob


def teardown(cfg: object, epoch_pin: str = "", server: str = "") -> None:
    """Delete the Azure VM, NIC, and PIP for *server* (vm secret name)."""
    require_azure_cfg(cfg)

    scope       = resolve_local_scope(cfg)
    user_prefix = discover_user_prefix(cfg, cloud_hint="azure")

    if server:
        blob   = lsec.read(scope, server) or {}
        _epoch = blob.get("epoch") or int(server.rsplit("-", 1)[-1])
    else:
        with open_state(cfg, cloud="azure") as state:
            _epoch, _ = state.init_run(epoch_pin, cfg)

    s     = CONVENTION.shared_names(resolve_shared_prefix(cfg))
    names = vm_names(user_prefix, _VM_SVC_SHORT, cfg.azure.location, _epoch)
    vm_instance_id = names.vm_name
    _base = (
        f"/subscriptions/{cfg.azure.subscription_id}"
        f"/resourceGroups/{cfg.azure.resource_group}/providers"
    )
    net  = f"{_base}/Microsoft.Network"
    comp = f"{_base}/Microsoft.Compute"

    with arm_client() as arm:
        v_comp = arm_api_version("Microsoft.Compute/virtualMachines", arm)
        v_nic  = arm_api_version("Microsoft.Network/networkInterfaces", arm)
        v_pip  = arm_api_version("Microsoft.Network/publicIPAddresses", arm)

        delete_resource(arm, f"{comp}/virtualMachines/{names.vm_name}",
                        label=f"VM '{names.vm_name}'", params=v_comp)
        delete_resource(arm, f"{net}/networkInterfaces/{names.nic_name}",
                        label=f"NIC '{names.nic_name}'", params=v_nic)
        delete_resource(arm, f"{net}/publicIPAddresses/{names.pip_name}",
                        label=f"public IP '{names.pip_name}'", params=v_pip)

    lsec.delete(scope, vm_instance_id)
    print(f"==> VM '{names.vm_name}' torn down.")

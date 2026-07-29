"""
forgedb.providers.vm_gcp — Provision a plain Ubuntu GCE VM on GCP + install Podman.

Compute-layer only (mirror of providers/vm_azure.py): it does NOT install any
database. After setup, the VM is reachable via SSH and has Podman running as a
rootful daemon. The resulting vm-blob can be passed to
``forgedb mysql podman --vm`` (or any other engine) to install a database
container on the VM.

All cloud calls go through cloudkit's ``gcp_client()`` (ADC bearer auth) — no
ad-hoc ``gcloud`` for provisioning. The only ``gcloud`` use is read-only config
discovery (project/region/zone) in ``clouds/gcp{,_vm}/resolve.py``.

Lifecycle
---------
    forgedb vm gcp setup                            # provision VM + Podman
    forgedb mysql podman setup --vm <name>          # install MySQL container
    forgedb vm gcp teardown --server <name>         # destroy VM + firewall rules
"""
from __future__ import annotations

from typing import Any

from forgedb.cloudkit import gcp_client
from forgedb.cloudkit.http import parse_extra_cidrs
from forgedb.cloudkit.identity import discover_user_prefix
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_gcp_labels, remove_after_date
from forgedb.clouds.azure_vm.ssh import find_ssh_keypair
from forgedb.clouds.gcp.resolve import resolve_gcp_cfg
from forgedb.clouds.gcp_vm.compute import (
    VmNames,
    delete_instance,
    ensure_instance,
    external_ip,
    vm_names,
)
from forgedb.clouds.gcp_vm.firewall import delete_firewall, desired_source_ranges, ensure_firewall
from forgedb.clouds.gcp_vm.resolve import resolve_gcp_zone
from forgedb.container.hosts import PORT_RANGE_STR as _PORT_RANGE_STR
from forgedb.container.remote_setup import setup_remote as _install_podman
from forgedb.core import local_secrets as lsec, sizing
from forgedb.core.state import open_state, resolve_local_scope

_VM_SVC_SHORT = "vmp"          # service short name for Podman VMs (matches vm_azure)
_SSH_USER = "forgedb"          # GCE metadata SSH user; added to google-sudoers (sudo works)
_IMAGE_PROJECT = "ubuntu-os-cloud"


def _image_url(image_family: str) -> str:
    return f"projects/{_IMAGE_PROJECT}/global/images/family/{image_family}"


def setup(
    cfg: object,
    epoch_pin: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    disk_gb: int = 128,
    additional_cidrs: str = "",
    ssh_port: int = 22,
    image_family: str = "ubuntu-2404-lts-amd64",
) -> dict:
    """Provision a GCE Ubuntu VM and install Podman on it.

    Returns the vm-blob dict (also written to ~/.forgedb2/secrets/<scope>/).
    """
    spec = sizing.resolve(size, cloud="azure", db_type="mysql", cpu=cpu, ram_gb=ram_gb)
    machine_type = sizing.gcp_vm_machine_type(spec)

    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="gcp") as state:
        epoch, _pfx = state.init_run(epoch_pin, cfg)
        project, region = resolve_gcp_cfg(cfg, state)
        zone = resolve_gcp_zone(cfg, state, region)
        user_prefix = discover_user_prefix(cfg, cloud_hint="gcp")
        names: VmNames = vm_names(user_prefix, _VM_SVC_SHORT, zone, epoch)

        ssh_pubkey, ssh_privkey = find_ssh_keypair()

        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        labels = build_gcp_labels(cfg, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)

    extra_cidrs = parse_extra_cidrs(additional_cidrs)
    instance_id = names.instance_name

    with gcp_client() as gcp:
        ensure_instance(
            gcp, project, zone, names,
            machine_type=machine_type,
            image=_image_url(image_family),
            ssh_user=_SSH_USER,
            ssh_pubkey=ssh_pubkey,
            labels=labels,
            disk_gb=disk_gb,
        )
        # Firewall: SSH (laptop /32 + extras) and the DB port range, both scoped
        # to this instance via its network tag. Re-run refreshes source ranges
        # (e.g. after a laptop IP change due to VPN or network switch).
        srcs = desired_source_ranges(extra_cidrs)
        ensure_firewall(gcp, project, names.fw_ssh_name,
                        target_tag=names.network_tag, ports=[str(ssh_port)], source_ranges=srcs)
        ensure_firewall(gcp, project, names.fw_db_name,
                        target_tag=names.network_tag, ports=[_PORT_RANGE_STR], source_ranges=srcs)
        host_ip = external_ip(gcp, project, zone, names.instance_name)

    print(f"==> VM ready at {host_ip}")
    print(f"==> Installing Podman on {host_ip} ...")
    _install_podman(
        host_ip,
        user=_SSH_USER,
        key_path=ssh_privkey or None,
        rootful=True,    # rootful required for DB2/Informix; matches native Podman Machine
    )

    blob: dict[str, Any] = {
        "instance_id":     instance_id,
        "name":            instance_id,
        "instance_name":   names.instance_name,
        "db_type":         "vmp",
        "cloud":           "gcp",
        "host":            host_ip,
        "user":            _SSH_USER,
        "key_path":        ssh_privkey,
        "podman":          True,
        "epoch":           epoch,
        "remove_after":    remove_after,
        "project":         project,
        "region":          region,
        "zone":            zone,
        "fw_ssh_name":     names.fw_ssh_name,
        "fw_db_name":      names.fw_db_name,
        "network_tag":     names.network_tag,
    }
    lsec.write(scope, instance_id, blob)
    print()
    print("=" * 60)
    print(f"  Secret:   {instance_id}")
    print(f"  VM:       {names.instance_name}")
    print(f"  Host:     {host_ip}")
    print("  Podman:   ready (rootful)")
    print()
    print("  Install a database container:")
    print(f"    forgedb mysql podman setup --vm {instance_id}")
    print(f"    forgedb postgres podman setup --vm {instance_id}")
    print("=" * 60)
    return blob


def teardown(cfg: object, epoch_pin: str = "", server: str = "") -> None:
    """Delete the GCE instance + both firewall rules for *server* (vm secret name)."""
    scope = resolve_local_scope(cfg)
    blob = lsec.read(scope, server) if server else {}

    if blob:
        project = blob.get("project", "")
        zone = blob.get("zone", "")
        instance_name = blob.get("instance_name", server)
        fw_ssh = blob.get("fw_ssh_name", "")
        fw_db = blob.get("fw_db_name", "")
    else:
        user_prefix = discover_user_prefix(cfg, cloud_hint="gcp")
        with open_state(cfg, cloud="gcp") as state:
            epoch, _ = state.init_run(epoch_pin, cfg)
            project, region = resolve_gcp_cfg(cfg, state)
            zone = resolve_gcp_zone(cfg, state, region)
        names = vm_names(user_prefix, _VM_SVC_SHORT, zone, epoch)
        instance_name = names.instance_name
        fw_ssh, fw_db = names.fw_ssh_name, names.fw_db_name

    if not project:
        raise SystemExit("GCP teardown requires a project (set gcp.project or pass --server).")

    with gcp_client() as gcp:
        delete_instance(gcp, project, zone, instance_name)
        if fw_ssh:
            delete_firewall(gcp, project, fw_ssh)
        if fw_db:
            delete_firewall(gcp, project, fw_db)

    lsec.delete(scope, instance_name)
    print(f"==> VM '{instance_name}' torn down.")

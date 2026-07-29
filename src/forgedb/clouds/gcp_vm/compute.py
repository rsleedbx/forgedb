"""GCE instance lifecycle on cloudkit: create / poll / external IP / delete.

Mirrors clouds/gcp/sql.py's REST + operation-poll rhythm against Compute Engine
v1. The client (cloudkit.gcp_client) has no base_url, so full absolute URLs are
passed. Compute operations return {"status": "DONE"} with the same error shape
as Cloud SQL ({"error": {"errors": [{"message": ...}]}}), so the done_when
predicate is identical.
"""
from __future__ import annotations

from dataclasses import dataclass

from forgedb.cloudkit.http import (
    done_when,
    get_or_none,
    log_create,
    poll_until,
    raise_for_body,
)

COMPUTE_BASE = "https://compute.googleapis.com/compute/v1"

_OP_DONE = done_when(
    "status", "DONE",
    error_when_fn=lambda j: (j.get("error", {}).get("errors") or [{}])[0].get("message"),
)


@dataclass(frozen=True)
class VmNames:
    instance_name: str
    network_tag: str
    fw_ssh_name: str
    fw_db_name: str


def vm_names(prefix: str, svc_short: str, location: str, epoch: int) -> VmNames:
    """RFC1035 names for the GCE instance, its network tag, and its firewall rules.

    *location* is a zone (e.g. "us-central1-a"); hyphens are RFC1035-legal so it
    is used verbatim. RFC1035: lowercase, starts with a letter, only [-a-z0-9],
    <= 63 chars.
    """
    base = f"{prefix}-{svc_short}-vm-{location}-{epoch}".lower()
    return VmNames(
        instance_name=base,
        network_tag=base,            # firewall targetTags match this instance only
        fw_ssh_name=f"{base}-ssh",
        fw_db_name=f"{base}-db",
    )


# ── URLs ──────────────────────────────────────────────────────────────────────

def instance_url(project: str, zone: str, name: str) -> str:
    return f"{COMPUTE_BASE}/projects/{project}/zones/{zone}/instances/{name}"


def instances_url(project: str, zone: str) -> str:
    return f"{COMPUTE_BASE}/projects/{project}/zones/{zone}/instances"


# ── Operation polling ─────────────────────────────────────────────────────────

def poll_zone_op(gcp, project: str, zone: str, op: str, label: str = "", timeout: int = 600) -> dict:
    url = f"{COMPUTE_BASE}/projects/{project}/zones/{zone}/operations/{op}"
    return poll_until(
        lambda: raise_for_body(gcp.get(url)).json(),
        _OP_DONE,
        interval=5, timeout=timeout, label=label or op,
        progress_fn=lambda j: j.get("status", ""),
    )


def poll_global_op(gcp, project: str, op: str, label: str = "", timeout: int = 300) -> dict:
    url = f"{COMPUTE_BASE}/projects/{project}/global/operations/{op}"
    return poll_until(
        lambda: raise_for_body(gcp.get(url)).json(),
        _OP_DONE,
        interval=5, timeout=timeout, label=label or op,
        progress_fn=lambda j: j.get("status", ""),
    )


# ── Instance lifecycle ────────────────────────────────────────────────────────

def ensure_instance(
    gcp, project: str, zone: str, names: VmNames, *,
    machine_type: str, image: str, ssh_user: str, ssh_pubkey: str,
    labels: dict[str, str], disk_gb: int = 128,
) -> None:
    """Create the instance if absent; poll the zone op to DONE. Idempotent on name.

    *image* is the full sourceImage reference, e.g.
    "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64".
    """
    if get_or_none(gcp, instance_url(project, zone, names.instance_name)) is not None:
        print(f"==> GCE instance '{names.instance_name}' exists - skipping create")
        return
    body = {
        "name": names.instance_name,
        "machineType": f"zones/{zone}/machineTypes/{machine_type}",
        "tags": {"items": [names.network_tag]},
        "labels": labels,
        "disks": [{
            "boot": True,
            "autoDelete": True,
            "initializeParams": {"sourceImage": image, "diskSizeGb": str(disk_gb)},
        }],
        "networkInterfaces": [{
            "network": f"projects/{project}/global/networks/default",
            "accessConfigs": [{"type": "ONE_TO_ONE_NAT", "name": "External NAT"}],
        }],
        "metadata": {"items": [{"key": "ssh-keys", "value": f"{ssh_user}:{ssh_pubkey}"}]},
    }
    url = instances_url(project, zone)
    log_create("POST", url, {"name": names.instance_name, "machineType": machine_type})
    op = raise_for_body(gcp.post(url, json=body)).json()
    poll_zone_op(gcp, project, zone, op["name"],
                 label=f"create '{names.instance_name}'", timeout=600)
    print(f"==> Created GCE instance '{names.instance_name}'")


def external_ip(gcp, project: str, zone: str, name: str) -> str:
    body = raise_for_body(gcp.get(instance_url(project, zone, name))).json()
    nat = body["networkInterfaces"][0]["accessConfigs"][0].get("natIP", "")
    if not nat:
        raise RuntimeError(f"GCE instance '{name}' has no external IP")
    return nat


def delete_instance(gcp, project: str, zone: str, name: str) -> None:
    url = instance_url(project, zone, name)
    log_create("DELETE", url)
    r = gcp.delete(url)
    if r.status_code == 404:
        print(f"==> GCE instance '{name}' already gone - skipping")
        return
    op = raise_for_body(r).json()
    poll_zone_op(gcp, project, zone, op["name"], label=f"delete '{name}'", timeout=600)
    print(f"==> Deleted GCE instance '{name}'")

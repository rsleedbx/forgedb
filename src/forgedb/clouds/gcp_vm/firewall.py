"""Global VPC firewall rules for a GCE Podman host VM (SSH + DB port range).

One INGRESS rule per port-spec, scoped to the VM via targetTags, with a flat
sourceRanges list (the laptop /32 plus any extra CIDRs, collapsed). This mirrors
the *intent* of clouds/azure_vm/nsg.py::check_vm_firewall, but GCP's flat rule
model is far simpler — no multi-rule merge/prune is needed.
"""
from __future__ import annotations

from forgedb.cloudkit.http import (
    collapse_cidrs,
    get_or_none,
    log_create,
    my_public_ip,
    raise_for_body,
)
from forgedb.clouds.gcp_vm.compute import COMPUTE_BASE, poll_global_op


def desired_source_ranges(extra_cidrs: list[str] | None = None) -> list[str]:
    """The laptop's public /32 plus any extra CIDRs, collapsed."""
    return collapse_cidrs([f"{my_public_ip()}/32", *(extra_cidrs or [])])


def _fw_url(project: str, name: str = "") -> str:
    base = f"{COMPUTE_BASE}/projects/{project}/global/firewalls"
    return f"{base}/{name}" if name else base


def ensure_firewall(
    gcp, project: str, name: str, *,
    target_tag: str, ports: list[str], source_ranges: list[str],
) -> None:
    """Create or update one allow rule for tcp:*ports* from *source_ranges*,
    scoped to instances tagged *target_tag*. Polls the global operation."""
    body = {
        "name": name,
        "network": f"projects/{project}/global/networks/default",
        "direction": "INGRESS",
        "allowed": [{"IPProtocol": "tcp", "ports": ports}],
        "sourceRanges": source_ranges,
        "targetTags": [target_tag],
    }
    existing = get_or_none(gcp, _fw_url(project, name))
    if existing is None:
        log_create("POST", _fw_url(project), {"name": name, "ports": ports})
        op = raise_for_body(gcp.post(_fw_url(project), json=body)).json()
        poll_global_op(gcp, project, op["name"], label=f"firewall create '{name}'")
    else:
        op = raise_for_body(gcp.patch(_fw_url(project, name), json=body)).json()
        poll_global_op(gcp, project, op["name"], label=f"firewall update '{name}'")
    print(f"==> Firewall '{name}': tcp:{','.join(ports)} from {len(source_ranges)} range(s)")


def delete_firewall(gcp, project: str, name: str) -> None:
    url = _fw_url(project, name)
    log_create("DELETE", url)
    r = gcp.delete(url)
    if r.status_code == 404:
        print(f"==> Firewall '{name}' already gone - skipping")
        return
    op = raise_for_body(r).json()
    poll_global_op(gcp, project, op["name"], label=f"firewall delete '{name}'")
    print(f"==> Deleted firewall '{name}'")
